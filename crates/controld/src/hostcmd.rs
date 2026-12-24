//! The `exec` side of the commands that talk to the admin socket of the proxy first
//! (`add-cert`, `confirm-cert`, `remove-cert`, `dev-install`, and `invite` for another
//! account): the command runs as user 0 in the container,
//! speaks to `proxy-admin.sock` itself and to the controller as its user. The order keeps
//! trust where it belongs: the proxy decides what a list is trusted for, the controller only
//! fetches and hands over what the proxy then checks again. The controller is asked before the
//! proxy changes anything: what it refuses has changed nothing.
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
    /// returns the file name and the SHA-256; with `keep` also the bytes. They come from stdin,
    /// never back from the file: user 0 has no right to read it in the hardened container, and
    /// the file belongs to the controller.
    fn stdin_to_incoming(
        &self,
        hint: &str,
        max: u64,
        keep: Option<&mut Vec<u8>>,
    ) -> Result<(String, String), Box<Answer>>;
    /// Removes a handed-over file the controller did not take (nothing if it is gone).
    fn drop_incoming(&self, name: &str);
    /// Shows `text` at the terminal and reads one line typed by the person.
    fn ask(&self, text: &str) -> Option<String>;
    /// The lock of `reset-state` for the whole command (`/run/i3cm/reset.lock`); `Ok(None)`
    /// when another call holds it. The lock falls with the returned value.
    fn lock_reset(&self) -> Result<Option<Box<dyn std::any::Any>>, String>;
    /// R3 of `reset-state`, as user 0: renames `ctl/` to `ctl.discarded-<time>-<id>/`, or
    /// finds a directory set aside under the id; its name.
    fn set_aside_ctl(&self, id: &str) -> Result<String, String>;
    /// A2 of `reset-state --abort`, as user 0: puts the directory set aside under the id
    /// back as `ctl/` (a newer `ctl/` goes to `ctl.unused-…`); `None` when nothing was set
    /// aside under the id.
    fn put_back_ctl(&self, id: &str) -> Result<Option<crate::reset::PutBack>, String>;
    /// A short wait between two looks at the controller.
    fn pause(&self) {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    /// How long `reset-state` begins new attempts after `409 reset.busy`: as long as the
    /// proxy's refusal of new calls can last (`gate_refuse_max`). Each attempt waits up to
    /// 30 s at the gate, so the command takes at most this plus 30 s.
    fn retry_window(&self) -> std::time::Duration {
        RETRY_WINDOW
    }
    /// The wait between two attempts after `409 reset.busy`.
    fn retry_pause(&self) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    /// A line for the person while the command waits (stderr).
    fn progress(&self, line: &str) {
        eprintln!("i3cm-start: {}", policy::text::visible_line(line));
    }
}

/// How long `reset-state` begins new attempts at the gate (the proxy's `gate_refuse_max`).
pub const RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);

/// A call at the admin socket that `409 reset.busy` turns away is repeated while the window
/// lasts, with one line per minute; `before` runs before each repetition (it renews the rest
/// of the controller) and ends the attempts with its answer. Only the proxy's `reset.busy`
/// is repeated, never the lock of the exec side.
fn admin_retrying(
    host: &dyn Host,
    path: &str,
    body: &[u8],
    before: &dyn Fn() -> Option<Answer>,
) -> Result<Result<(u16, Value), String>, Box<Answer>> {
    let started = std::time::Instant::now();
    let mut said: Option<std::time::Instant> = None;
    loop {
        let r = host.admin("POST", path, body);
        let busy = matches!(&r, Ok((409, v)) if v["code"] == "reset.busy");
        if !busy || started.elapsed() >= host.retry_window() {
            return Ok(r);
        }
        if said.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(60)) {
            said = Some(std::time::Instant::now());
            host.progress(&format!(
                "waiting reset.busy calls of the controller are still under way; trying again \
                 for up to {} min in all",
                host.retry_window().as_secs().div_ceil(60)
            ));
        }
        // The window is checked again after the pause and after the renewal: no attempt
        // begins after it, so the command ends at most one attempt (30 s) after it.
        host.retry_pause();
        if started.elapsed() >= host.retry_window() {
            return Ok(r);
        }
        if let Some(a) = before() {
            return Err(Box::new(a));
        }
        if started.elapsed() >= host.retry_window() {
            return Ok(r);
        }
    }
}

/// How often the `exec` side looks for the new controller after R4 (with a pause each).
const RESTART_LOOKS: u32 = 60;

/// Exit code of a call in the wrong form.
const EXIT_USAGE: i32 = 2;
/// Exit code of a missing prerequisite.
const EXIT_PREREQUISITE: i32 = 3;
/// Exit code of a refused content (also `admin.mismatch`).
const EXIT_REFUSED: i32 = 7;
/// Exit code of a missing confirmation.
const EXIT_CONFIRMATION: i32 = 8;

fn admin_failed(call: &str, r: Result<(u16, Value), String>) -> Answer {
    match r {
        Ok((status, v)) => {
            let code = v["code"].as_str().unwrap_or("admin.refused").to_string();
            let exit = match code.as_str() {
                "cert.name_taken" | "admin.too_many" | "admin.not_development" => 3,
                "cert.root" | "cert.sha256" => 7,
                // Nothing changed; the call can be repeated.
                "reset.busy" | "reset.in_progress" => 5,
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

/// The controller named other values than the person's call: nothing is approved.
fn mismatch(what: &str) -> Answer {
    Answer::fail(
        EXIT_REFUSED,
        "admin.mismatch",
        format!("the controller named another {what} than the call; nothing was approved"),
        "repeat the command; if it happens again, restart the container",
    )
}

/// Strikes the one-time approval of this call (after a failure). A missing one is fine.
fn revoke(host: &dyn Host, kind: &str, id: &str) {
    if id.is_empty() {
        return;
    }
    let body = serde_json::to_vec(&json!({ "kind": kind, "id": id })).expect("JSON");
    let _ = host.admin("POST", "/admin/revoke-once", &body);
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
        "trust-reset" => trust_reset(host, req),
        "list-certs" => list_certs(host, req),
        other => Answer::fail(
            1,
            "command.not_implemented",
            format!("{other} is not an admin command"),
            "i3cm-start help",
        ),
    }
}

/// `reset-state --confirm` (R1 to R6) and `--abort` (A1 to A4), under one lock.
///
/// - R1: the controller checks the case and rests under an id (no stage, no reconcile);
/// - R2: the proxy checks that no data volume and no container of the instance exists,
///   records its state, empties persons, host and the release choice (the serial stays as
///   the lower bound) and opens the window;
/// - R3: the state directory `ctl/` is set aside under the id (as user 0);
/// - R4: the controller ends, and PID 1 starts a new one;
/// - R5: the new controller finds no state and waits for the end of the window;
/// - R6: the proxy checks data volumes and containers again and closes the window.
/// - A1: without a reset at the proxy, only the controller's halt is lifted;
/// - A2: the directory set aside under the id becomes `ctl/` again;
/// - A3: the proxy restores what it recorded in R2 and closes the window;
/// - A4: the controller ends and begins again on the `ctl/` that is there.
fn reset_state(host: &dyn Host, req: &CommandRequest) -> Answer {
    let _lock = match host.lock_reset() {
        Ok(Some(l)) => l,
        Ok(None) => {
            return Answer::fail(
                5,
                "reset.busy",
                "another reset-state runs",
                "wait for it to end, then repeat the command",
            )
        }
        Err(e) => {
            return Answer::fail(
                1,
                "reset.lock",
                format!("the lock of reset-state cannot be taken: {e}"),
                "check /run/i3cm",
            )
        }
    };
    // The id of a reset the proxy has begun holds (also for `--abort`).
    let state = match host.admin("GET", "/admin/state", b"") {
        Ok((200, v)) => v,
        other => return admin_failed("state", other),
    };
    let begun = state["reset"]["id"].as_str().map(str::to_string);
    if req.has("--abort") {
        return reset_abort(host, req, begun);
    }
    // R1. The holder of the lock hands over `fresh`: a count from a call that died is reset.
    let mut hand: Vec<(&str, &str)> = vec![("fresh", "1")];
    if let Some(id) = &begun {
        hand.push(("id", id));
    }
    let a = host.controller(&req.at_step("prepare", &hand));
    if a.code != 0 {
        return a;
    }
    // The process that rested under the id: after R4 only another one counts as new.
    let rested = a.data["run"].clone();
    let finishing = a.data["state"] == "finishing";
    let Some(id) = a.data["id"].as_str().map(str::to_string) else {
        return Answer::fail(
            1,
            "reset.id",
            "the controller named no id",
            "repeat the command",
        );
    };
    let rollback = || {
        if begun.is_none() {
            let _ = host.controller(&req.at_step("rollback", &[("id", &id)]));
        }
    };
    // R2: the proxy checks data volumes and containers itself, records its state and opens
    // the window. Turned away at the gate, the call is repeated; before each repetition R1
    // is renewed, so the rest of the controller does not run out meanwhile.
    let body = serde_json::to_vec(&json!({ "id": id })).expect("JSON");
    let renew = || {
        let a = host.controller(&req.at_step("prepare", &[("id", &id), ("renew", "1")]));
        (a.code != 0).then(|| {
            rollback();
            a
        })
    };
    let r2 = match admin_retrying(host, "/admin/reset-state", &body, &renew) {
        Ok(r) => r,
        Err(a) => return *a,
    };
    match r2 {
        Ok((200, _)) => {}
        Ok((s, v)) => {
            rollback();
            let code = v["code"].as_str().unwrap_or("admin.refused").to_string();
            let exit = match code.as_str() {
                "reset.data_present" | "reset.containers_present" => EXIT_PREREQUISITE,
                "reset.in_progress" | "reset.busy" => 5,
                _ if s >= 500 => 1,
                _ => EXIT_USAGE,
            };
            let next = if begun.is_some() {
                "the begun reset stays open; end it with reset-state --abort"
            } else {
                "nothing was changed"
            };
            return Answer::fail(
                exit,
                &code,
                format!(
                    "the proxy refused reset-state: {}",
                    v["message"].as_str().unwrap_or("")
                ),
                next,
            );
        }
        Err(e) => {
            rollback();
            return admin_failed("reset-state", Err(e));
        }
    }
    // R3, as user 0: done by this call, or a directory set aside under the id exists;
    // anything else means nothing was set aside.
    let aside =
        match host.set_aside_ctl(&id) {
            Ok(a) => a,
            Err(e) => return Answer::fail(
                1,
                "reset.rename",
                format!("the state directory was not set aside: {e}"),
                "the controller halts with state.reset_incomplete; repeat reset-state --confirm \
                 or end it with reset-state --abort",
            ),
        };
    // R4, unless the controller waits for the end already. It is done only when a
    // controller other than the one that rested under the id answers "done" (the old one,
    // no longer resting, would answer the same); at most 30 s.
    if !finishing {
        let commit = req.at_step("commit", &[("id", &id)]);
        let a = host.controller(&commit);
        let new_one = |b: &Answer| b.code == 0 && b.data["done"] == true && b.data["run"] != rested;
        let mut restarted = new_one(&a);
        if a.code != 0 && a.data["run"] == rested {
            return a;
        }
        for _ in 0..RESTART_LOOKS {
            if restarted {
                break;
            }
            host.pause();
            restarted = new_one(&host.controller(&commit));
        }
        if !restarted {
            return Answer::fail(
                1,
                "reset.controller_alive",
                "the controller did not begin again after the state was set aside",
                "repeat reset-state --confirm, or restart the container of i3cm-start",
            );
        }
    }
    // R6: the proxy checks data volumes and containers again and ends the window.
    let r6 = match admin_retrying(host, "/admin/reset-done", &body, &|| None) {
        Ok(r) => r,
        Err(a) => return *a,
    };
    match r6 {
        // The proxy names the reset it holds afterwards: none, or the window is not over.
        Ok((200, v)) if v["reset"].is_null() => {}
        Ok((200, v)) => {
            return Answer::fail(
                5,
                "reset.in_progress",
                format!(
                    "the proxy still holds the reset {}",
                    v["reset"].as_str().unwrap_or("")
                ),
                "i3cm-start status",
            )
        }
        Ok((_, v)) if v["code"] == "reset.data_present" => {
            return Answer::fail(
                EXIT_PREREQUISITE,
                "reset.data_present",
                format!(
                    "the proxy refused to end the reset: {}",
                    v["message"].as_str().unwrap_or("")
                ),
                "data volumes exist again: go back with reset-state --abort",
            )
        }
        Ok((_, v)) if v["code"] == "reset.containers_present" => {
            return Answer::fail(
                EXIT_PREREQUISITE,
                "reset.containers_present",
                format!(
                    "the proxy refused to end the reset: {}",
                    v["message"].as_str().unwrap_or("")
                ),
                "containers of the instance exist again: remove them, then repeat \
                 reset-state --confirm; or go back with reset-state --abort",
            )
        }
        other => return admin_failed("reset-done", other),
    }
    let text = format!("state set aside as {aside}; the start begins again\n");
    Answer::ok(text, json!({"id": id, "setAside": aside}))
}

/// `reset-state --abort` (A1 to A4): the set-aside state comes back, and the proxy restores
/// its own snapshot; the controller ends and begins again on the `ctl/` that is there.
fn reset_abort(host: &dyn Host, req: &CommandRequest, begun: Option<String>) -> Answer {
    // A1: without a reset at the proxy, only the controller's halt can be lifted.
    let Some(id) = begun else {
        let a = host.controller(&req.at_step("rollback", &[("abort", "1")]));
        if a.code == 0 && a.data["lifted"] == true {
            return Answer::ok(
                "no reset-state is open; the halt is lifted\n",
                json!({"lifted": true}),
            );
        }
        return Answer::fail(
            EXIT_PREREQUISITE,
            "reset.not_applicable",
            "the proxy holds no begun reset-state",
            "i3cm-start status",
        );
    };
    // A2, as user 0: only if the state was set aside under the id.
    let back = match host.put_back_ctl(&id) {
        Ok(b) => b,
        Err(e) => {
            return Answer::fail(
                1,
                "reset.rename",
                format!("the set-aside state directory was not put back: {e}"),
                "repeat reset-state --abort",
            )
        }
    };
    // A3: the proxy restores its snapshot and closes the window (repeated while the gate
    // turns it away).
    let body = serde_json::to_vec(&json!({ "id": id })).expect("JSON");
    let a3 = match admin_retrying(host, "/admin/reset-abort", &body, &|| None) {
        Ok(r) => r,
        Err(a) => return *a,
    };
    match a3 {
        Ok((200, _)) => {}
        Ok((409, v)) => {
            return Answer::fail(
                5,
                v["code"].as_str().unwrap_or("reset.in_progress"),
                format!(
                    "the proxy refused reset-abort: {}",
                    v["message"].as_str().unwrap_or("")
                ),
                "repeat reset-state --abort",
            )
        }
        other => return admin_failed("reset-abort", other),
    }
    // A4: the controller checks the proxy itself and ends; without this step it ends within
    // 5 s on its own.
    let _ = host.controller(&req.at_step("rollback", &[("id", &id), ("abort", "1")]));
    let mut data = json!({"id": id, "aborted": true});
    let mut text =
        String::from("the begun reset-state is ended; the proxy holds its earlier state again\n");
    if let Some(b) = back {
        text.push_str(&format!(
            "the state directory {} is ctl/ again\n",
            b.restored
        ));
        data["restored"] = json!(b.restored);
        if let Some(u) = &b.unused {
            text.push_str(&format!("a newer ctl/ was moved aside as {u}\n"));
            data["unused"] = json!(u);
        }
    }
    Answer::ok(text, data)
}

/// `list-certs`: what the proxy trusts is the source; the controller's lists are laid
/// beside it. Each list is in one of four states.
fn list_certs(host: &dyn Host, req: &CommandRequest) -> Answer {
    let state = match host.admin("GET", "/admin/state", b"") {
        Ok((200, v)) => v,
        other => return admin_failed("state", other),
    };
    let a = host.controller(req);
    if a.code != 0 {
        return a;
    }
    let ctl_lists: Vec<Value> = a.data["lists"].as_array().cloned().unwrap_or_default();
    let proxy_lists: Vec<Value> = state["ownLists"].as_array().cloned().unwrap_or_default();
    let by_name = |v: &[Value], n: &str| v.iter().find(|l| l["name"] == n).cloned();
    let mut names: Vec<String> = vec!["org".into()];
    for l in proxy_lists.iter().chain(ctl_lists.iter()) {
        if let Some(n) = l["name"].as_str() {
            if !names.iter().any(|x| x == n) {
                names.push(n.to_string());
            }
        }
    }
    let mut rows = Vec::new();
    for n in &names {
        let ctl = by_name(&ctl_lists, n);
        let proxy = by_name(&proxy_lists, n);
        let st = match (n.as_str(), &proxy, &ctl) {
            ("org", _, _) => "trusted",
            (_, Some(p), _) if p["confirmed"] != true => "pending",
            (_, Some(_), Some(_)) => "trusted",
            (_, Some(_), None) => "trusted by the proxy, unknown to the controller",
            (_, None, _) => "known to the controller only",
        };
        let mut row = ctl.clone().unwrap_or_else(|| json!({ "name": n }));
        let o = row.as_object_mut().expect("object");
        if let Some(cache) = o.remove("state") {
            o.insert("cache".into(), cache);
        }
        if let Some(p) = &proxy {
            for k in [
                "url",
                "registries",
                "modulePrefix",
                "moduleKeys",
                "rootSha256",
            ] {
                o.insert(k.into(), p[k].clone());
            }
        }
        o.insert("pending".into(), json!(st == "pending"));
        o.insert("state".into(), json!(st));
        o.insert("targetsVersion".into(), state["targetsVersion"][n].clone());
        rows.push(row);
    }
    let text: String = rows
        .iter()
        .map(|l| {
            format!(
                "{:<10} {:<50} targets {} until {}\n",
                l["name"].as_str().unwrap_or(""),
                l["state"].as_str().unwrap_or(""),
                l["version"],
                l["expires"].as_str().unwrap_or("-")
            )
        })
        .collect();
    Answer::ok(text, json!({ "lists": rows }))
}

/// `trust-reset --list <k> --confirm`: the proxy forgets the version of this one list. The
/// controller does nothing but write the lines of the log (before with `exit` null, after
/// with the result).
fn trust_reset(host: &dyn Host, req: &CommandRequest) -> Answer {
    let list = req.value("--list").unwrap_or_default().to_string();
    if list != "org" {
        if let Err(e) = crate::names::ShortName::new(&list) {
            return Answer::from_stop(&e);
        }
    }
    let state = match host.admin("GET", "/admin/state", b"") {
        Ok((200, v)) => v,
        other => return admin_failed("state", other),
    };
    // A list the proxy knows but has not fetched yet has no version; the proxy decides
    // whether it knows the list.
    let previous = state["targetsVersion"][&list].as_u64().unwrap_or(0);
    let prev = previous.to_string();
    let a = host.controller(&req.at_step("log", &[("previous", &prev)]));
    if a.code != 0 {
        return a;
    }
    let body = serde_json::to_vec(&json!({ "list": list })).expect("JSON");
    let r = host.admin("POST", "/admin/forget-list-versions", &body);
    let answer = match r {
        Ok((200, _)) => {
            let mut text = format!(
                "the proxy forgot the version {previous} of the list {list}; it takes any valid, \
                 unexpired version of it again, also an older one\n"
            );
            if list == "org" {
                text.push_str(
                    "warning: an older version of the list of i3cm-org can undo withdrawals until \
                     the next fetch brings the newest\n",
                );
            }
            Answer::ok(text, json!({"list": list, "previousVersion": previous}))
        }
        other => admin_failed("forget-list-versions", other),
    };
    let exit = answer.code.to_string();
    let mut hand: Vec<(&str, &str)> = vec![("previous", &prev), ("exit", &exit)];
    let err = answer.id.clone().unwrap_or_default();
    if !err.is_empty() {
        hand.push(("error", &err));
    }
    let _ = host.controller(&req.at_step("log", &hand));
    answer
}

/// The values of `add-cert` from the person's call, in the form of the admin call.
fn cert_values(req: &CommandRequest) -> Value {
    let name = req.value("--name").unwrap_or_default();
    let all = |o: &str| req.options.get(o).cloned().unwrap_or_default();
    let prefix = req
        .value("--module-prefix")
        .map(str::to_string)
        .unwrap_or_else(|| format!("{name}-"));
    json!({
        "name": name,
        "url": req.value("--url").unwrap_or_default(),
        "registries": all("--registry"),
        "modulePrefix": prefix,
        "moduleKeys": all("--module-key"),
    })
}

fn add_cert(host: &dyn Host, req: &CommandRequest) -> Answer {
    let name = req.value("--name").unwrap_or_default().to_string();
    let expect = req.value("--expect-sha256").unwrap_or_default().to_string();
    // 1. The root, from stdin, written by the exec side; its own SHA-256.
    let mut root = Vec::new();
    let max = crate::certs::MAX_ROOT;
    let (file, sha) = match host.stdin_to_incoming("root.json", max, Some(&mut root)) {
        Ok(f) => f,
        Err(a) => return *a,
    };
    if sha != expect {
        host.drop_incoming(&file);
        return Answer::fail(
            EXIT_REFUSED,
            "cert.sha256",
            format!("the root on stdin has the SHA-256 {sha}, not {expect}"),
            "check the root and the fingerprint the publisher gave",
        );
    }
    // 2. The controller checks, fetches and verifies the list and notes it (prepare).
    let a = host.controller(&req.at_step("prepare", &[("rootFile", &file)]));
    if a.code != 0 {
        host.drop_incoming(&file);
        return a;
    }
    let back = || {
        if a.data["unchanged"] != true {
            let _ = host.controller(&req.at_step("rollback", &[]));
        }
    };
    // 3. The proxy notes it as pending: with the values of the call, never the
    //    controller's; the controller must have named the same.
    let mut values = cert_values(req);
    let named = &a.data["admin"];
    let same = ["name", "url", "registries", "modulePrefix", "moduleKeys"]
        .iter()
        .all(|k| named[*k] == values[*k]);
    if !same {
        back();
        return mismatch("list");
    }
    values["root"] = json!(String::from_utf8_lossy(&root));
    let body = serde_json::to_vec(&values).expect("JSON");
    match host.admin("POST", "/admin/cert-add", &body) {
        Ok((200, v)) => {
            // The proxy names the SHA-256 of the root it took.
            if v["rootSha256"].as_str() != Some(sha.as_str()) {
                if v["unchanged"] != true {
                    let b = serde_json::to_vec(&json!({ "name": name })).expect("JSON");
                    let _ = host.admin("POST", "/admin/cert-remove", &b);
                }
                back();
                return Answer::fail(
                    EXIT_REFUSED,
                    "cert.sha256",
                    "the proxy took a root with another SHA-256; nothing was noted",
                    "repeat the command",
                );
            }
            let mut a = a.clone();
            if let Some(o) = a.data.as_object_mut() {
                o.remove("admin");
            }
            a
        }
        other => {
            back();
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

/// The proxy may trust the list and the controller did not finish: one line in its log with the
/// exit the person sees. The controller asks the proxy itself what holds; its answer here
/// changes nothing for the person.
fn log_unfinished(host: &dyn Host, req: &CommandRequest, a: &Answer) {
    let exit = a.code.to_string();
    let error = a.id.as_deref().unwrap_or("unknown");
    let _ = host.controller(&req.at_step("log", &[("exit", &exit), ("error", error)]));
}

/// A text of visible ASCII characters (no control characters that move the cursor).
fn is_visible(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.bytes().all(|c| c.is_ascii_graphic()))
}

/// The values the proxy holds are shown, and the same values go back to the proxy and to the
/// controller: both put only them in force.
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
    let mut values = json!({});
    for k in [
        "url",
        "registries",
        "modulePrefix",
        "moduleKeys",
        "rootSha256",
    ] {
        values[k] = cert[k].clone();
    }
    let shown = values.to_string();
    let prepare = req.at_step("prepare", &[("shown", &shown)]);
    let commit = req.at_step("commit", &[("shown", &shown)]);
    if cert["confirmed"] == true {
        // Already in force: hand its state to the proxy again, nothing else.
        let a = host.controller(&commit);
        if a.code != 0 {
            log_unfinished(host, req, &a);
            return a;
        }
        return Answer::ok(
            format!("list {name} is already trusted\n"),
            json!({"name": name, "confirmed": true, "unchanged": true}),
        );
    }
    // A person can confirm only what a terminal shows as it is.
    let visible = |v: &Value| match v {
        Value::Array(a) => a.iter().all(is_visible),
        v => is_visible(v),
    };
    if !values.as_object().is_some_and(|o| o.values().all(visible)) {
        return Answer::fail(
            EXIT_REFUSED,
            "cert.url",
            format!(
                "the list {name} holds characters that cannot be shown; nothing was put in force"
            ),
            format!("i3cm-start remove-cert --name {name} --confirm"),
        );
    }
    // The controller refuses before the person reads and types, and again right before the
    // proxy: the person may take any time to type.
    let a = host.controller(&prepare);
    if a.code != 0 {
        return a;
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
        if cert["moduleKeys"].as_array().is_some_and(|k| k.is_empty()) {
            "none (no packages from this list)".to_string()
        } else {
            list("moduleKeys")
        },
    );
    let typed = host.ask(&text);
    if typed.as_deref().map(str::trim) != Some(name.as_str()) {
        return Answer::fail(
            EXIT_CONFIRMATION,
            "confirm.mismatch",
            "the typed name does not match; nothing was put in force",
            format!("i3cm-start confirm-cert --name {name}"),
        );
    }
    let a = host.controller(&prepare);
    if a.code != 0 {
        return a;
    }
    values["name"] = json!(name);
    let body = serde_json::to_vec(&values).expect("JSON");
    match host.admin("POST", "/admin/cert-confirm", &body) {
        Ok((200, _)) => {}
        Ok((409, v)) if v["code"] == "cert.name_taken" => {
            return Answer::fail(
                EXIT_CONFIRMATION,
                "confirm.mismatch",
                format!(
                    "the list {name} at the proxy is no longer the one shown; this command put \
                     nothing in force"
                ),
                format!(
                    "i3cm-start list-certs --json; then i3cm-start confirm-cert --name {name} \
                     again, or i3cm-start remove-cert --name {name} --confirm if the values are \
                     not yours"
                ),
            )
        }
        Err(e) => {
            // Sent, but no answer: the proxy may have done it.
            let a = Answer::fail(
                1,
                "admin.unavailable",
                format!("no answer from the proxy, it may trust the list {name} already: {e}"),
                format!("run i3cm-start confirm-cert --name {name} again"),
            );
            log_unfinished(host, req, &a);
            return a;
        }
        other => return admin_failed("cert-confirm", other),
    }
    let mut a = host.controller(&commit);
    if a.code != 0 {
        // The proxy trusts the list already, so none of the codes for "nothing was changed".
        a.code = crate::commands::EXIT_IN_STAGE;
        a.detail = format!(
            "the proxy trusts the list {name} now, but the controller did not finish: {}",
            a.detail
        );
        let again =
            format!("run i3cm-start confirm-cert --name {name} again (it does not ask again)");
        // With other values in `ctl/` the same command would never finish.
        if a.id.as_deref() != Some("confirm.mismatch") {
            a.next = if a.next.is_empty() {
                again
            } else {
                format!("{}; then {again}", a.next)
            };
        }
        log_unfinished(host, req, &a);
    }
    a
}

fn remove_cert(host: &dyn Host, req: &CommandRequest) -> Answer {
    let name = req.value("--name").unwrap_or_default().to_string();
    // 1. What depends on it (without --confirm the controller answers 8).
    let a = host.controller(&req.at_step("prepare", &[]));
    if a.code != 0 {
        return a;
    }
    // The proxy is asked only when the switch is in the person's call.
    if !req.has("--confirm") {
        let mut f = Answer::fail(
            EXIT_CONFIRMATION,
            "confirm.missing",
            format!("removing the list {name} needs the confirmation"),
            format!("i3cm-start remove-cert --name {name} --confirm"),
        );
        f.data = a.data;
        return f;
    }
    // 2. The proxy strikes the list, its prefixes and keys.
    let body = serde_json::to_vec(&json!({ "name": name })).expect("JSON");
    match host.admin("POST", "/admin/cert-remove", &body) {
        Ok((200, _)) => {}
        // Unknown at the proxy: only the files of the controller are left.
        Ok((404, _)) => {}
        other => return admin_failed("cert-remove", other),
    }
    // 3. The controller removes its files once the proxy no longer holds the list.
    host.controller(&req.at_step("commit", &[]))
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
            EXIT_PREREQUISITE,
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
    let a = host.controller(&req.at_step("prepare", &[]));
    if a.code != 0 {
        return a;
    }
    // 3. The package, from stdin; the SHA-256 is the exec side's own.
    let (incoming, sha) =
        match host.stdin_to_incoming(&file, policy::archive::MAX_PACKAGE_FILE, None) {
            Ok(f) => f,
            Err(a) => return *a,
        };
    let hand: [(&str, &str); 2] = [("packageFile", &incoming), ("sha256", &sha)];
    let discard = || {
        let _ = host.controller(&req.at_step("rollback", &hand));
        host.drop_incoming(&incoming);
    };
    // 4. The same package again changes nothing.
    let a = host.controller(&req.at_step("prepare", &hand));
    if a.code != 0 || a.data["unchanged"] == true {
        host.drop_incoming(&incoming);
        return a;
    }
    if a.data["file"].as_str() != Some(file.as_str()) || a.data["sha256"].as_str() != Some(&sha) {
        discard();
        return mismatch("package");
    }
    // Installed already, only the restart of the kernel is missing: no new approval.
    if a.data["restartPending"] == true {
        return host.controller(&req.at_step("commit", &hand));
    }
    // 5. The proxy approves exactly this file once (values of the call and of the exec side).
    let body = serde_json::to_vec(&json!({ "file": file, "sha256": sha })).expect("JSON");
    let id = match host.admin("POST", "/admin/dev-install", &body) {
        Ok((200, v)) => v["id"].as_str().unwrap_or_default().to_string(),
        other => {
            discard();
            let mut a = admin_failed("dev-install", other);
            if a.id.as_deref() == Some("admin.not_development") {
                a.id = Some("dev.not_development".into());
            }
            return a;
        }
    };
    // 6. The controller installs; after a failure the approval of this call is struck.
    let a = host.controller(&req.at_step("commit", &hand));
    if a.code != 0 {
        host.drop_incoming(&incoming);
        revoke(host, "dev", &id);
    }
    a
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

/// `invite`: the controller decides; for an account the proxy does not know it answers
/// "ready for approval" after all its checks, the exec side approves the pair of the
/// person's call once and the controller is called again (commit).
fn invite(host: &dyn Host, req: &CommandRequest) -> Answer {
    // Tenant and login go into a file name: their form is checked before anything is sent.
    for part in req
        .positional
        .first()
        .into_iter()
        .chain(req.options.get("--tenant").into_iter().flatten())
    {
        if let Err(e) = crate::names::person_part(part) {
            return Answer::from_stop(&e);
        }
    }
    let a = host.controller(&req.at_step("prepare", &[]));
    if a.id.as_deref() != Some("invite.not_allowed") || a.data["approvable"] != true {
        return a;
    }
    // The pair of the call; `--tenant` is required for another account.
    let (Some(login), Some(tenant)) = (req.positional.first(), req.value("--tenant")) else {
        return Answer::fail(
            EXIT_USAGE,
            "call.invalid",
            "another account needs the login and --tenant",
            "i3cm-start invite <login> --tenant <m>",
        );
    };
    if a.data["tenant"].as_str() != Some(tenant) || a.data["login"].as_str() != Some(login) {
        return mismatch("account");
    }
    let body = serde_json::to_vec(&json!({ "tenant": tenant, "login": login })).expect("JSON");
    let id = match host.admin("POST", "/admin/invite", &body) {
        Ok((200, v)) => v["id"].as_str().unwrap_or_default().to_string(),
        other => return admin_failed("invite", other),
    };
    let a = host.controller(&req.at_step("commit", &[]));
    if a.code != 0 {
        revoke(host, "invite", &id);
    }
    a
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
