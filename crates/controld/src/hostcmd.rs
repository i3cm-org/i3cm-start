//! The `exec` side of the commands that talk to the admin socket of the proxy first
//! (`add-cert`, `confirm-cert`, `remove-cert`, `dev-install`, and `invite` for another
//! account): the command runs as user 0 in the container,
//! speaks to `proxy-admin.sock` itself and to the controller as its user. The order keeps
//! trust where it belongs: the proxy decides what a list is trusted for, the controller only
//! fetches and hands over what the proxy then checks again.
//!
//! The steps are written against [`Host`], so that the same order runs in the tests against
//! the real proxy and the controller.

use crate::ctlsock::{Answer, CommandRequest};
use serde_json::{json, Value};

/// What the `exec` side can do.
pub trait Host {
    /// A call at the admin socket of the proxy: status and JSON answer.
    fn admin(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Value), String>;
    /// A command to the controller, as its user.
    fn controller(&self, req: &CommandRequest) -> Answer;
    /// Copies stdin (at most `max` bytes) as the controller's user into `ctl/incoming/` and
    /// returns the file name there and the SHA-256 of the content.
    fn stdin_to_incoming(&self, hint: &str, max: u64) -> Result<(String, String), Box<Answer>>;
    /// Shows `text` at the terminal and reads one line typed by the person.
    fn ask(&self, text: &str) -> Option<String>;
}

/// Exit code of a call in the wrong form.
const EXIT_USAGE: i32 = 2;
/// Exit code of a missing confirmation.
const EXIT_CONFIRMATION: i32 = 8;

fn admin_failed(call: &str, r: Result<(u16, Value), String>) -> Answer {
    match r {
        Ok((status, v)) => {
            let code = v["code"].as_str().unwrap_or("admin.refused").to_string();
            let exit = match code.as_str() {
                "cert.name_taken" => 4,
                "admin.not_development" => 3,
                "cert.root" | "cert.sha256" => 7,
                _ if status >= 500 => 1,
                _ => EXIT_USAGE,
            };
            Answer::fail(
                exit,
                &code,
                format!(
                    "the proxy refused {call}: {}",
                    v["detail"].as_str().or(v["message"].as_str()).unwrap_or("")
                ),
                "check the values; nothing was put in force",
            )
        }
        Err(e) => Answer::fail(
            1,
            "admin.unavailable",
            format!("the admin socket of the proxy does not answer: {e}"),
            "run the command with exec as the user of the container (0)",
        ),
    }
}

fn with_option(req: &CommandRequest, key: &str, value: &str) -> CommandRequest {
    let mut r = req.clone();
    r.options
        .entry(key.to_string())
        .or_default()
        .push(value.to_string());
    r
}

/// Runs one of the admin commands; anything else is not an admin command.
pub fn run(host: &dyn Host, req: &CommandRequest) -> Answer {
    // The short name of a list is checked for its form before anything is sent.
    if matches!(
        req.command.as_str(),
        "add-cert" | "confirm-cert" | "remove-cert"
    ) {
        if let Some(n) = req.value("--name") {
            if let Err(e) = crate::names::ShortName::new(n) {
                return Answer::from_stop(&e);
            }
        }
    }
    match req.command.as_str() {
        "add-cert" => add_cert(host, req),
        "confirm-cert" => confirm_cert(host, req),
        "remove-cert" => remove_cert(host, req),
        "dev-install" => dev_install(host, req),
        "invite" => invite(host, req),
        "reset-state" => reset_state(host, req),
        other => Answer::fail(
            1,
            "command.not_implemented",
            format!("{other} is not an admin command"),
            "i3cm-start help",
        ),
    }
}

/// `reset-state --confirm`: the controller checks that no data volume exists, the proxy goes
/// back to "before ready", then the controller sets `ctl/` aside and begins again.
fn reset_state(host: &dyn Host, req: &CommandRequest) -> Answer {
    let a = host.controller(&with_option(req, "--check", ""));
    if a.code != 0 {
        return a;
    }
    let r = host.admin("POST", "/admin/reset-state", b"");
    if !matches!(&r, Ok((s, _)) if *s < 300) {
        return admin_failed("reset-state", r);
    }
    host.controller(&with_option(req, "--commit", ""))
}

fn add_cert(host: &dyn Host, req: &CommandRequest) -> Answer {
    // 1. The root, from stdin, handed to the controller as a file.
    let (file, _) = match host.stdin_to_incoming("root.json", crate::certs::MAX_ROOT) {
        Ok(f) => f,
        Err(a) => return *a,
    };
    // 2. The controller checks, fetches and verifies the list and notes it.
    let a = host.controller(&with_option(req, "--root-file", &file));
    if a.code != 0 {
        return a;
    }
    // 3. The proxy notes it as pending after its own checks.
    let body = serde_json::to_vec(&a.data["admin"]).expect("JSON");
    match host.admin("POST", "/admin/cert-add", &body) {
        Ok((200, _)) => {
            let mut a = a;
            if let Some(o) = a.data.as_object_mut() {
                o.remove("admin");
            }
            a
        }
        other => {
            let name = a.data["name"].as_str().unwrap_or_default();
            if a.data["unchanged"] != true {
                let mut back = req.clone();
                back.options.clear();
                back.options.insert("--name".into(), vec![name.to_string()]);
                back.options
                    .insert("--rollback".into(), vec![String::new()]);
                let _ = host.controller(&back);
            }
            admin_failed("cert-add", other)
        }
    }
}

/// The pending list as the proxy holds it (not as the controller wrote it).
fn pending_at_proxy(host: &dyn Host, name: &str) -> Result<Option<Value>, Box<Answer>> {
    let (status, v) = host
        .admin("GET", "/admin/state", b"")
        .map_err(|e| Box::new(admin_failed("state", Err(e))))?;
    if status != 200 {
        return Err(Box::new(admin_failed("state", Ok((status, v)))));
    }
    Ok(v["ownLists"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|l| l["name"].as_str() == Some(name))
        .cloned())
}

fn confirm_cert(host: &dyn Host, req: &CommandRequest) -> Answer {
    let name = req.value("--name").unwrap_or_default().to_string();
    let cert = match pending_at_proxy(host, &name) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Answer::fail(
                EXIT_USAGE,
                "cert.unknown",
                format!("the proxy holds no list named {name}"),
                "note it first with i3cm-start add-cert",
            )
        }
        Err(a) => return *a,
    };
    if cert["confirmed"] == true {
        // Already in force: hand its state to the proxy again, nothing else.
        let a = host.controller(req);
        if a.code != 0 {
            return a;
        }
        return Answer::ok(
            format!("list {name} is already trusted\n"),
            json!({"name": name, "confirmed": true, "unchanged": true}),
        );
    }
    let list = |k: &str| {
        cert[k]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default()
    };
    let text = format!(
        "list            {name}\n\
         address         {}\n\
         registries      {}\n\
         module prefix   {}\n\
         root sha256     {}\n\
         module keys     {}\n\
         Until the kernel binds package keys to a prefix, a key of this list can sign a \
         package of any name, and the kernel takes it if it is installed by another way \
         than i3cm-start.\n\
         Type the short name of the list to put it in force: ",
        cert["url"].as_str().unwrap_or_default(),
        list("registries"),
        cert["modulePrefix"].as_str().unwrap_or_default(),
        cert["rootSha256"].as_str().unwrap_or_default(),
        list("moduleKeys"),
    );
    // ASSUMPTION: a typed name that does not match is a missing confirmation (exit 8).
    let typed = host.ask(&text);
    if typed.as_deref().map(str::trim) != Some(name.as_str()) {
        return Answer::fail(
            EXIT_CONFIRMATION,
            "confirm.mismatch",
            "the typed name does not match; nothing was put in force",
            format!("i3cm-start confirm-cert --name {name}"),
        );
    }
    let body = serde_json::to_vec(&json!({ "name": name })).expect("JSON");
    match host.admin("POST", "/admin/cert-confirm", &body) {
        Ok((200, _)) => host.controller(req),
        other => admin_failed("cert-confirm", other),
    }
}

fn remove_cert(host: &dyn Host, req: &CommandRequest) -> Answer {
    let name = req.value("--name").unwrap_or_default().to_string();
    // 1. What depends on it (without --confirm the controller answers 8).
    let a = host.controller(req);
    if a.code != 0 {
        return a;
    }
    // 2. The proxy strikes the list, its prefixes and keys.
    let body = serde_json::to_vec(&json!({ "name": name })).expect("JSON");
    match host.admin("POST", "/admin/cert-remove", &body) {
        Ok((200, _)) => {}
        // Unknown at the proxy: only the files of the controller are left.
        Ok((404, _)) => {}
        other => return admin_failed("cert-remove", other),
    }
    // 3. The controller removes its files and has trusted-keys written anew.
    host.controller(&with_option(req, "--commit", ""))
}

fn dev_install(host: &dyn Host, req: &CommandRequest) -> Answer {
    let usage = "i3cm-start dev-install <name>-<version>.tar.gz < dist/<name>-<version>.tar.gz";
    let Some(file) = req.positional.first().cloned() else {
        return Answer::fail(
            EXIT_USAGE,
            "call.invalid",
            "the package file name is required",
            usage,
        );
    };
    let Some((name, _)) = policy::names::split_package_file(&file) else {
        return Answer::fail(
            EXIT_USAGE,
            "call.invalid",
            format!("{file} is not of the form <name>-<version>.tar.gz"),
            usage,
        );
    };
    // 1. Only on a development instance, and never a name of a module prefix (the proxy
    //    decides again when it approves the file).
    let state = match host.admin("GET", "/admin/state", b"") {
        Ok((200, v)) => v,
        other => return admin_failed("state", other),
    };
    if state["development"] != true {
        return Answer::fail(
            3,
            "dev.not_development",
            "dev-install works only on a development instance",
            "sign the package and publish it in a list of one's own (add-cert, confirm-cert)",
        );
    }
    let reserved = state["modulePrefixes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str())
        .any(|p| reserved_by(name, p));
    if reserved {
        return Answer::fail(
            EXIT_USAGE,
            "admin.reserved",
            format!("{name} lies under the module prefix of a trusted list"),
            "choose a name outside the prefixes of i3cm-org and of the own lists",
        );
    }
    // 2. The controller's own checks (development, base set running) before stdin is read
    //    and before anything is approved.
    let a = host.controller(&with_option(req, "--check", ""));
    if a.code != 0 {
        return a;
    }
    // 3. The package, from stdin.
    let (incoming, sha) = match host.stdin_to_incoming(&file, policy::archive::MAX_PACKAGE_FILE) {
        Ok(f) => f,
        Err(a) => return *a,
    };
    let mut ctl = req.clone();
    ctl.options.insert("--sha256".into(), vec![sha.clone()]);
    ctl.options.insert("--package-file".into(), vec![incoming]);
    // 4. The same package again changes nothing.
    let a = host.controller(&with_option(&ctl, "--check", ""));
    if a.code != 0 || a.data["unchanged"] == true {
        return a;
    }
    // Installed already, only the restart of the kernel is missing: no new approval.
    if a.data["restartPending"] == true {
        return host.controller(&ctl);
    }
    // 5. The proxy approves exactly this file once.
    let body = serde_json::to_vec(&json!({ "file": file, "sha256": sha })).expect("JSON");
    match host.admin("POST", "/admin/dev-install", &body) {
        Ok((200, _)) => host.controller(&ctl),
        other => {
            let _ = host.controller(&with_option(&ctl, "--discard", ""));
            let mut a = admin_failed("dev-install", other);
            if a.id.as_deref() == Some("admin.not_development") {
                a.id = Some("dev.not_development".into());
            }
            a
        }
    }
}

/// Whether a package name lies under a module prefix (as the proxy decides it: both end in
/// a dash before they are compared, so the prefix's bare name counts too).
fn reserved_by(name: &str, prefix: &str) -> bool {
    let dash = |s: &str| {
        if s.ends_with('-') {
            s.to_string()
        } else {
            format!("{s}-")
        }
    };
    !prefix.trim_end_matches('-').is_empty() && dash(name).starts_with(&dash(prefix))
}

/// `invite`: the controller decides; for an account the proxy does not know it asks for the
/// one-time approval, which is given at the admin socket before the controller is called
/// again with `--approved`.
fn invite(host: &dyn Host, req: &CommandRequest) -> Answer {
    let a = host.controller(req);
    if a.id.as_deref() != Some("invite.not_allowed") || a.data["approvable"] != true {
        return a;
    }
    let body = serde_json::to_vec(&json!({
        "tenant": a.data["tenant"], "login": a.data["login"],
    }))
    .expect("JSON");
    match host.admin("POST", "/admin/invite", &body) {
        Ok((200, _)) => host.controller(&with_option(req, "--approved", "")),
        Err(_) => a,
        other => admin_failed("invite", other),
    }
}

#[cfg(test)]
mod tests {
    use super::reserved_by;

    #[test]
    fn module_prefixes_reserve_names_as_the_proxy_does() {
        assert!(reserved_by("base-mail", "base-"));
        assert!(reserved_by("base", "base-"));
        assert!(reserved_by("acme-x", "acme"));
        assert!(!reserved_by("baseline", "base-"));
        assert!(!reserved_by("acme", "-"));
    }
}
