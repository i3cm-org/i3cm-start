//! Lists of one's own: `add-cert`, `confirm-cert`, `remove-cert` and `list-certs` in the
//! order the `exec` side runs them, against the real proxy (its admin socket decides) and
//! the controller.

mod common;

use common::*;
use controld::commands::Shared;
use controld::ctlsock::{Answer, CommandRequest};
use controld::hostcmd::Host;
use controld::http::{self, Endpoint, Request};
use controld::run::Ctl;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use trustcheck::testing::{image_file, package_file};

const URL: &str = "https://lists.acme.example/tuf/";
/// On a terminal this shows another address than it names.
const UNSEEN: &str = "https://lists.acme.example/tuf/\u{1b}[2K\u{1b}[1Ghttps://good.example/";
const REGISTRY: &str = "registry.acme.example/i3cm/";

struct TestHost<'a> {
    f: &'a Fakes,
    shared: Shared,
    stdin: Vec<u8>,
    typed: RefCell<Vec<String>>,
    /// The texts the person was asked with.
    asked: RefCell<Vec<String>>,
    refuse_admin: bool,
    /// The answer to a confirmation is lost (the proxy did it).
    lose_confirm: bool,
    /// The proxy's state shows an address with control characters.
    unseen_url: bool,
    /// Changing admin calls are turned away by the gate (`409 reset.busy`).
    admin_busy: bool,
    /// The proxy's state answers `development: false`.
    not_development: bool,
    admin_calls: RefCell<Vec<String>>,
    /// Changes a request before and the answer after the controller (a controller that lies).
    tamper: Option<Tamper>,
    /// Makes a new controller when the old one asked to end (the restart by PID 1).
    restart_with: Option<fn(&Fakes) -> Shared>,
    /// The controller after a restart.
    restarted: RefCell<Option<Shared>>,
    /// R3 fails (the state directory cannot be renamed).
    fail_rename: bool,
    /// Runs just before R3 (another call overtakes this one).
    before_r3: Option<fn(&TestHost<'_>)>,
    /// Runs while the person types (the state changes meanwhile).
    on_ask: Option<fn(&TestHost<'_>)>,
    /// The next this many `reset-*` calls are turned away by the gate (`409 reset.busy`).
    busy_times: std::cell::Cell<u32>,
    /// How long `reset-state` repeats after `reset.busy` (short in the tests).
    retry_window: Duration,
    /// The lines the command showed while it waited.
    progress: RefCell<Vec<String>>,
}

type Tamper = fn(&TestHost<'_>, &mut CommandRequest, &mut Option<Answer>);

impl Host for TestHost<'_> {
    fn admin(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Value), String> {
        self.admin_calls.borrow_mut().push(path.to_string());
        if path.starts_with("/admin/reset-") && self.busy_times.get() > 0 {
            self.busy_times.set(self.busy_times.get() - 1);
            return Ok((
                409,
                serde_json::json!({"code": "reset.busy", "message": "calls are under way"}),
            ));
        }
        if self.admin_busy && method == "POST" {
            return Ok((
                409,
                serde_json::json!({"code": "reset.busy", "message": "a reset waits"}),
            ));
        }
        if self.refuse_admin && method == "POST" {
            return Ok((
                403,
                serde_json::json!({"code": "cert.registry", "message": "refused"}),
            ));
        }
        let r = http::send(
            &Endpoint::Unix(self.f.dir.join("run").join(proxyd::ADMIN_SOCKET)),
            &Request::new(method, path)
                .body(body)
                .timeout(Duration::from_secs(10)),
        )
        .map_err(|e| e.to_string())?;
        if self.lose_confirm && path == CONFIRM {
            return Err("timed out".into());
        }
        let mut v = r.json().unwrap_or(Value::Null);
        if self.unseen_url && path == "/admin/state" {
            v["ownLists"][0]["url"] = UNSEEN.into();
        }
        if self.not_development && path == "/admin/state" {
            v["development"] = Value::Bool(false);
        }
        Ok((r.status, v))
    }
    fn controller(&self, req: &CommandRequest) -> Answer {
        let mut r = req.clone();
        let mut out = None;
        if let Some(t) = self.tamper {
            t(self, &mut r, &mut out);
        }
        let target = self
            .restarted
            .borrow()
            .clone()
            .unwrap_or_else(|| self.shared.clone());
        let mut a = target.handle(r.clone());
        if let Some(t) = self.tamper {
            out = Some(a);
            t(self, &mut r, &mut out);
            a = out.unwrap();
        }
        a
    }
    fn drop_incoming(&self, name: &str) {
        let _ = std::fs::remove_file(self.f.ctl("incoming").join(name));
    }
    fn stdin_to_incoming(
        &self,
        hint: &str,
        _max: u64,
        keep: Option<&mut Vec<u8>>,
    ) -> Result<(String, String), Box<Answer>> {
        if let Some(k) = keep {
            k.extend_from_slice(&self.stdin);
        }
        let dir = self.f.ctl("incoming");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(hint), &self.stdin).unwrap();
        Ok((hint.to_string(), controld::files::sha256_hex(&self.stdin)))
    }
    fn ask(&self, text: &str) -> Option<String> {
        self.asked.borrow_mut().push(text.to_string());
        if let Some(hook) = self.on_ask {
            hook(self);
        }
        self.typed.borrow_mut().pop()
    }
    fn lock_reset(&self) -> Result<Option<Box<dyn std::any::Any>>, String> {
        controld::reset::take_lock(&self.f.dir.join("run").join("reset.lock"))
            .map(|l| l.map(|f| Box::new(f) as Box<dyn std::any::Any>))
            .map_err(|e| e.to_string())
    }
    fn put_back_ctl(&self, id: &str) -> Result<Option<controld::reset::PutBack>, String> {
        controld::reset::put_back(&self.f.dir.join("state").join("ctl"), id, now())
            .map_err(|e| e.to_string())
    }
    fn set_aside_ctl(&self, id: &str) -> Result<String, String> {
        if let Some(hook) = self.before_r3 {
            hook(self);
        }
        if self.fail_rename {
            return Err("permission denied".into());
        }
        controld::reset::set_aside(&self.f.dir.join("state").join("ctl"), id, now())
            .map(|p| p.display().to_string())
            .map_err(|e| e.to_string())
    }
    fn retry_window(&self) -> Duration {
        self.retry_window
    }
    fn retry_pause(&self) {
        std::thread::sleep(Duration::from_millis(20));
    }
    fn progress(&self, line: &str) {
        self.progress.borrow_mut().push(line.to_string());
    }
    fn pause(&self) {
        // A restart of the controller: the next answers come from a new one.
        if let Some(make) = self.restart_with {
            if self.restarted.borrow().is_none()
                && controld::commands::RESTART_ASKED.load(std::sync::atomic::Ordering::SeqCst)
            {
                *self.restarted.borrow_mut() = Some(make(self.f));
            }
        }
    }
}

fn own_repo() -> TestRepo {
    let mut files = BTreeMap::new();
    files.insert(
        "images/registry.acme.example/i3cm/mailer/1.0.0.json".to_string(),
        image_file(
            "registry.acme.example/i3cm/mailer",
            "1.0.0",
            &digest(0x41),
            &["drone"],
            "own",
        ),
    );
    files.insert(
        "modules/acme-mail/1.0.0.json".into(),
        package_file("module", "acme-mail", "1.0.0", b"p", b"s"),
    );
    files.insert("keys/wasm-1.pub".into(), "22".repeat(32).into_bytes());
    TestRepo::with_keys(files, 31)
}

fn sha(b: &[u8]) -> String {
    trustcheck::testing::target_entry(b)["hashes"]["sha256"]
        .as_str()
        .unwrap()
        .to_string()
}

fn req(name: &str, options: &[(&str, &str)]) -> CommandRequest {
    let mut o: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in options {
        o.entry(k.to_string()).or_default().push(v.to_string());
    }
    CommandRequest {
        command: name.into(),
        positional: vec![],
        options: o,
        ..Default::default()
    }
}

fn started(tag: &str) -> (Fakes, Shared, TestRepo) {
    let f = Fakes::with_real_proxy(tag);
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let shared = Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(true)),
    );
    let repo = own_repo();
    f.sources
        .own
        .lock()
        .unwrap()
        .insert(URL.into(), repo.mem.clone());
    (f, shared, repo)
}

fn host<'a>(f: &'a Fakes, shared: &Shared, root: &[u8]) -> TestHost<'a> {
    TestHost {
        f,
        shared: shared.clone(),
        stdin: root.to_vec(),
        typed: RefCell::new(vec![]),
        asked: RefCell::new(vec![]),
        refuse_admin: false,
        lose_confirm: false,
        unseen_url: false,
        admin_busy: false,
        not_development: false,
        admin_calls: RefCell::new(vec![]),
        tamper: None,
        restart_with: None,
        restarted: RefCell::new(None),
        fail_rename: false,
        before_r3: None,
        on_ask: None,
        busy_times: std::cell::Cell::new(0),
        retry_window: Duration::from_millis(300),
        progress: RefCell::new(vec![]),
    }
}

fn add_req(registry: &str, root: &[u8]) -> CommandRequest {
    let s = sha(root);
    let key = "22".repeat(32);
    req(
        "add-cert",
        &[
            ("--name", "acme"),
            ("--url", URL),
            ("--registry", registry),
            ("--module-key", &key),
            ("--expect-sha256", &s),
        ],
    )
}

#[test]
fn a_list_of_ones_own_is_added_confirmed_and_removed() {
    let (f, shared, repo) = started("certs-flow");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let h = host(&f, &shared, &repo.root);

    // add-cert: checked, fetched, noted as pending at the controller and the proxy.
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["pending"], true);
    assert_eq!(a.data["unchanged"], false);
    assert_eq!(a.data["modulePrefix"], "acme-");
    assert!(a.data.get("admin").is_none());
    assert!(proxy.is_pending("acme"));
    assert!(f.ctl("trust/lists/acme/list.json").exists());
    assert!(
        std::fs::read_dir(f.ctl("incoming"))
            .unwrap()
            .next()
            .is_none(),
        "the handed-over root is removed"
    );
    // Nothing of it is in force yet.
    assert!(!proxy.trust().lists.contains_key("acme"));

    // The same again: nothing changes.
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!(
        (a.code, a.data["unchanged"].as_bool()),
        (0, Some(true)),
        "{a:?}"
    );
    // Other data under the same name: the named case.
    let a = controld::hostcmd::run(&h, &add_req("registry.acme.example/other/", &repo.root));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("cert.name_taken")),
        "{a:?}"
    );
    assert!(proxy.is_pending("acme"));

    // list-certs shows the pending list beside the list of i3cm-org.
    let a = shared.handle(req("list-certs", &[]));
    assert_eq!(a.code, 0, "{a:?}");
    let lists = a.data["lists"].as_array().unwrap();
    assert_eq!(lists.len(), 2, "{lists:?}");
    assert_eq!(lists[1]["name"], "acme");
    assert_eq!(lists[1]["pending"], true);
    assert_eq!(lists[1]["version"], 1);
    assert_eq!(lists[1]["state"], "fresh");

    // confirm-cert: a wrong typed name puts nothing in force.
    h.typed.borrow_mut().push("acm".into());
    let a = controld::hostcmd::run(&h, &req("confirm-cert", &[("--name", "acme")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (8, Some("confirm.mismatch")),
        "{a:?}"
    );
    assert!(proxy.is_pending("acme"));
    h.typed.borrow_mut().push("acme\n".into());
    let a = controld::hostcmd::run(&h, &req("confirm-cert", &[("--name", "acme")]));
    assert_eq!(a.code, 0, "{a:?}");
    assert!(!proxy.is_pending("acme"));
    assert_eq!(proxy.latch().targets_version.get("acme"), Some(&1));
    assert!(proxy
        .latch()
        .images
        .iter()
        .any(|i| i.name.starts_with(REGISTRY)));
    let (l, _) = tuf::lists::load_list(&f.ctl("trust/lists/acme")).unwrap();
    assert!(!l.pending && l.confirmed.is_some());
    // Confirmed already: 0 without asking.
    let a = controld::hostcmd::run(&h, &req("confirm-cert", &[("--name", "acme")]));
    assert_eq!(
        (a.code, a.data["unchanged"].as_bool()),
        (0, Some(true)),
        "{a:?}"
    );

    // list-certs through the exec side: the proxy is the source, four states.
    let state_of = |h: &TestHost<'_>| -> String {
        let a = controld::hostcmd::run(h, &req("list-certs", &[]));
        assert_eq!(a.code, 0, "{a:?}");
        let lists = a.data["lists"].as_array().unwrap().clone();
        assert_eq!(lists[0]["state"], "trusted");
        lists
            .iter()
            .find(|l| l["name"] == "acme")
            .map(|l| l["state"].as_str().unwrap().to_string())
            .unwrap_or_default()
    };
    assert_eq!(state_of(&h), "trusted");
    let aside = f.dir.join("acme-aside");
    std::fs::rename(f.ctl("trust/lists/acme"), &aside).unwrap();
    assert_eq!(
        state_of(&h),
        "trusted by the proxy, unknown to the controller"
    );
    std::fs::rename(&aside, f.ctl("trust/lists/acme")).unwrap();
    // The hourly refresh fetches the confirmed list again without a notice of failure.
    shared.ctl.lock().unwrap().refresh_own_lists().unwrap();

    // remove-cert: entries depend on it, so only with --confirm.
    let a = controld::hostcmd::run(&h, &req("remove-cert", &[("--name", "acme")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (8, Some("confirm.missing")),
        "{a:?}"
    );
    assert!(proxy.trust().lists.contains_key("acme"));
    let aside_copy = f.dir.join("acme-copy");
    std::fs::create_dir_all(&aside_copy).unwrap();
    for e in std::fs::read_dir(f.ctl("trust/lists/acme")).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), aside_copy.join(e.file_name())).unwrap();
        }
    }
    let a = controld::hostcmd::run(
        &h,
        &req("remove-cert", &[("--name", "acme"), ("--confirm", "")]),
    );
    assert_eq!(a.code, 0, "{a:?}");
    assert!(!proxy.trust().lists.contains_key("acme"));
    assert!(proxy.latch().own_lists.is_empty());
    assert!(!f.ctl("trust/lists/acme").exists());
    // A list only the controller still knows (the rest of a half remove-cert).
    let copy = |from: &std::path::Path, to: &std::path::Path| {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    };
    copy(&aside_copy, &f.ctl("trust/lists/acme"));
    assert_eq!(state_of(&h), "known to the controller only");
    std::fs::remove_dir_all(f.ctl("trust/lists/acme")).unwrap();

    // Every changing step is in the audit log of the host.
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    for c in ["add-cert", "confirm-cert", "remove-cert"] {
        assert!(log.contains(&format!("\"{c}\"")), "{c}: {log}");
    }
}

#[test]
fn a_list_the_proxy_refuses_is_taken_back() {
    let (f, shared, repo) = started("certs-refused");
    let mut h = host(&f, &shared, &repo.root);
    h.refuse_admin = true;
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (2, Some("cert.registry")),
        "{a:?}"
    );
    assert!(!f.ctl("trust/lists/acme").exists());
    assert!(f
        .proxyd
        .as_ref()
        .unwrap()
        .proxy
        .latch()
        .own_lists
        .is_empty());
}

#[test]
fn a_wrong_root_or_an_unreachable_list_is_refused_before_the_proxy_is_asked() {
    let (f, shared, repo) = started("certs-wrong");
    let h = host(&f, &shared, &repo.root);
    // A checksum that does not match the root.
    let mut r = add_req(REGISTRY, &repo.root);
    r.options
        .insert("--expect-sha256".into(), vec!["00".repeat(32)]);
    let a = controld::hostcmd::run(&h, &r);
    assert_eq!((a.code, a.id.as_deref()), (7, Some("cert.sha256")), "{a:?}");
    // A registry under the namespace of i3cm-org.
    let a = controld::hostcmd::run(&h, &add_req("ghcr.io/i3cm-org/acme/", &repo.root));
    assert_eq!(a.code, 2, "{a:?}");
    // An address nobody answers.
    let mut r = add_req(REGISTRY, &repo.root);
    r.options
        .insert("--url".into(), vec!["https://nowhere.example/tuf/".into()]);
    let a = controld::hostcmd::run(&h, &r);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("list.unreachable")),
        "{a:?}"
    );
    assert!(h.admin_calls.borrow().is_empty());
    assert!(!f.ctl("trust/lists/acme").exists());
    let left = std::fs::read_dir(f.ctl("incoming")).unwrap().count();
    assert_eq!(left, 0, "no refused root stays behind");
}

#[test]
fn the_controller_alone_cannot_put_a_list_in_force() {
    let (f, shared, repo) = started("certs-alone");
    let h = host(&f, &shared, &repo.root);
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!(a.code, 0, "{a:?}");
    // confirm-cert straight at the command socket, without the admin socket.
    let a = shared.handle(req("confirm-cert", &[("--name", "acme")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("admin.not_approved")),
        "{a:?}"
    );
    let (l, _) = tuf::lists::load_list(&f.ctl("trust/lists/acme")).unwrap();
    assert!(l.pending);
}

// ------------------------------------------------------------ dev-install

const DEV_PKG: &[u8] = b"a package built at the desk";

fn dev(file: &str) -> CommandRequest {
    CommandRequest {
        command: "dev-install".into(),
        positional: vec![file.into()],
        options: BTreeMap::new(),
        ..Default::default()
    }
}

#[test]
fn a_development_package_is_installed_once() {
    let (f, shared, _) = started("dev-install");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let h = host(&f, &shared, DEV_PKG);
    let file = "acme-tool-1.0.0.tar.gz";
    let restarts = |f: &Fakes| {
        f.w()
            .runtime_requests
            .iter()
            .filter(|(m, t, _)| m == "POST" && t.split('?').next().unwrap().ends_with("/stop"))
            .count()
    };
    let before = restarts(&f);
    let a = controld::hostcmd::run(&h, &dev(file));
    assert_eq!(a.code, 0, "{a:?}\n{:#?}", f.lines());
    assert_eq!(a.data["name"], "acme-tool");
    assert_eq!(a.data["version"], "1.0.0");
    assert_eq!(a.data["sha256"], controld::files::sha256_hex(DEV_PKG));
    assert_eq!(a.data["size"], DEV_PKG.len());
    assert!(
        a.text.contains("/v1/modules/acme-tool/activate"),
        "{}",
        a.text
    );
    assert!(f.w().installed.contains(&file.to_string()));
    assert_eq!(restarts(&f), before + 1, "the kernel restarts at once");
    // The one-time approval is used up by the upload.
    assert!(proxy.latch().dev_packages.is_empty());
    let d = controld::certs::DevInstalled::read(&f.ctl("dev-installed.json")).unwrap();
    assert!(d.has(file, &controld::files::sha256_hex(DEV_PKG)));
    // The same package again: 0 without a change.
    let installs = f.w().installed.len();
    let a = controld::hostcmd::run(&h, &dev(file));
    assert_eq!(
        (a.code, a.data["unchanged"].as_bool()),
        (0, Some(true)),
        "{a:?}"
    );
    assert_eq!(f.w().installed.len(), installs);
    assert!(proxy.latch().dev_packages.is_empty());
    assert!(std::fs::read_dir(f.ctl("incoming"))
        .unwrap()
        .next()
        .is_none());
    // The trace: name, version, SHA-256 and size in the log of the host.
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    let line = log
        .lines()
        .find(|l| {
            l.contains("\"dev-install\"")
                && l.contains("\"size\"")
                && l.contains(&controld::files::sha256_hex(DEV_PKG))
        })
        .unwrap_or_else(|| panic!("{log}"));
    assert!(line.contains("acme-tool") && line.contains(&controld::files::sha256_hex(DEV_PKG)));
    // The same name with another content replaces it; the line names both checksums.
    let other = b"another build of the tool";
    let h2 = host(&f, &shared, other);
    let a = controld::hostcmd::run(&h2, &dev(file));
    assert_eq!(a.code, 0, "{a:?}");
    let old = controld::files::sha256_hex(DEV_PKG);
    assert_eq!(a.data["previousSha256"], old.as_str());
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    assert!(
        log.lines().any(|l| l.contains(&old)
            && l.contains(&controld::files::sha256_hex(other))
            && l.contains("previousSha256")),
        "{log}"
    );
}

#[test]
fn dev_install_refusals() {
    let (f, shared, _) = started("dev-refused");
    let mut h = host(&f, &shared, DEV_PKG);
    // A name of a module prefix of i3cm-org: exit 2, nothing approved.
    let a = controld::hostcmd::run(&h, &dev("base-mail-9.0.0.tar.gz"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (2, Some("admin.reserved")),
        "{a:?}"
    );
    // A file name of another form.
    let a = controld::hostcmd::run(&h, &dev("acme-tool.zip"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (2, Some("call.invalid")),
        "{a:?}"
    );
    // Another instance than a development instance: exit 3.
    h.not_development = true;
    let a = controld::hostcmd::run(&h, &dev("acme-tool-1.0.0.tar.gz"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("dev.not_development")),
        "{a:?}"
    );
    assert!(f.w().installed.iter().all(|i| !i.starts_with("acme-tool")));
    assert!(!h
        .admin_calls
        .borrow()
        .iter()
        .any(|c| c == "/admin/dev-install"));
    // The package volume takes no file without the approval at the admin socket.
    let mut c = shared.ctl.lock().unwrap();
    let e = c
        .dev_install(
            "acme-tool-1.0.0.tar.gz",
            &controld::files::sha256_hex(DEV_PKG),
            DEV_PKG,
        )
        .unwrap_err();
    assert!(e.to_string().contains("archive.package"), "{e}");
    assert!(f.w().installed.iter().all(|i| !i.starts_with("acme-tool")));
}

// ------------------------------------------------------------ invite for another account

#[test]
fn another_account_is_invited_after_a_one_time_approval() {
    let (f, shared, _) = started("invite-other");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let h = host(&f, &shared, b"");
    let bob = || req("invite", &[("--tenant", "dev"), ("--print", "")]);
    let mut r = bob();
    r.positional = vec!["bob".into()];
    // Straight at the command socket: refused, nothing created.
    let a = shared.handle(r.clone());
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("invite.not_allowed")),
        "{a:?}"
    );
    // Through the exec side: approved once at the admin socket, then invited.
    let a = controld::hostcmd::run(&h, &r);
    assert_eq!(a.code, 0, "{a:?}\n{:#?}", f.lines());
    assert!(a.secret.as_deref().is_some_and(|l| l.contains("#invite=")));
    assert!(f.ctl("secrets/invite-dev-bob.txt").exists());
    assert_eq!(h.admin_calls.borrow().as_slice(), ["/admin/invite"]);
    // The approval was used up by creating the kernel-cli container.
    assert!(proxy.latch().invite_once.is_empty());
    // A commit without the step at the admin socket: the proxy refuses the container.
    let a = shared.handle(r.at_step("commit", &[]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("admin.not_approved")),
        "{a:?}"
    );
    // The old internal switch is refused as such.
    let mut forged = r.clone();
    forged
        .options
        .insert("--approved".into(), vec![String::new()]);
    assert_eq!(shared.handle(forged).code, 2);
    // The person of the start needs no approval; a second invitation names the older one.
    let a = controld::hostcmd::run(&h, &req("invite", &[("--tenant", "dev")]));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(h.admin_calls.borrow().len(), 1);
    let a = controld::hostcmd::run(&h, &req("invite", &[("--tenant", "dev")]));
    assert!(a.data["previousValidUntil"].is_string(), "{a:?}");
    assert!(a.text.contains("at the latest until"), "{}", a.text);
    // Names that are not simple are refused before anything is approved.
    let long = "b".repeat(57);
    for name in ["Bob!", long.as_str(), "../x"] {
        let mut bad = bob();
        bad.positional = vec![name.into()];
        let a = controld::hostcmd::run(&h, &bad);
        assert_eq!(a.code, 2, "{name}: {a:?}");
        assert_eq!(shared.handle(bad).code, 2, "{name}");
    }
    let mut bad = bob();
    bad.positional = vec!["Bob!".into()];
    let a = controld::hostcmd::run(&h, &bad);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (2, Some("call.invalid")),
        "{a:?}"
    );
    assert_eq!(h.admin_calls.borrow().len(), 1);
}

fn restarted_controller(f: &Fakes) -> Shared {
    Shared::new(
        f.config(),
        Arc::new(Mutex::new(Ctl::new(f.config()))),
        Arc::new(AtomicBool::new(false)),
    )
}

/// The containers and the data volumes of the instance go (reset-state asks for both); the
/// controller halts in the state without data.
fn halt_without_data(f: &Fakes, shared: &Shared) {
    f.w()
        .view
        .volumes
        .retain(|v| !["i3cm_pgdata", "i3cm_modules", "i3cm_data"].contains(&v.name.as_str()));
    f.w()
        .view
        .containers
        .retain(|c| c.labels.get("i3cm.instance").map(String::as_str) != Some("i3cm"));
    halt_by_reconcile(shared, "state.state_without_data");
}

fn halt_by_reconcile(shared: &Shared, code: &str) {
    let e = shared.ctl.lock().unwrap().reconcile().unwrap_err();
    assert_eq!(e.code(), code, "{e}");
    *shared.halted.lock().unwrap() = Some(e);
}

#[test]
fn reset_state_sets_the_state_aside_only_without_data() {
    use std::sync::atomic::Ordering;
    let (f, shared, _) = started("reset-state");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, b"");
    h.restart_with = Some(restarted_controller);
    let reset = || req("reset-state", &[("--confirm", "")]);
    // Not in its named case: refused, nothing changed at the proxy.
    let a = controld::hostcmd::run(&h, &reset());
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("reset.not_applicable")),
        "{a:?}"
    );
    assert_eq!(h.admin_calls.borrow().as_slice(), ["/admin/state"]);
    assert!(proxy.latch().ready);
    h.admin_calls.borrow_mut().clear();
    // The state without data: R1 to R6.
    halt_without_data(&f, &shared);
    let a = controld::hostcmd::run(&h, &reset());
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(
        h.admin_calls.borrow().as_slice(),
        ["/admin/state", "/admin/reset-state", "/admin/reset-done"]
    );
    let l = proxy.latch();
    assert!(!l.ready && l.persons.is_empty() && l.host.is_empty());
    assert!(l.reset.is_none(), "R6 ended the reset");
    assert!(
        l.targets_version["org"] > 0,
        "the versions of the lists stay"
    );
    let aside = a.data["setAside"].as_str().unwrap().to_string();
    assert!(aside.contains("ctl.discarded-"), "{aside}");
    let aside = std::path::Path::new(&aside);
    assert!(aside.join("start.yaml").exists());
    assert!(aside
        .to_str()
        .unwrap()
        .ends_with(&format!("-{}", a.data["id"].as_str().unwrap())));
    assert!(!f.ctl("reset.id").exists() && !aside.join("reset.id").exists());
    assert!(!f.ctl("start.yaml").exists());
    assert!(controld::commands::RESTART_ASKED.load(Ordering::SeqCst));
    assert_eq!(
        shared.halt().map(|h| h.code().to_string()).as_deref(),
        Some("state.reset")
    );
}

#[test]
fn reset_state_repeats_while_the_gate_turns_it_away_and_renews_the_rest() {
    let (f, shared, _) = started("reset-retry");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, b"");
    h.restart_with = Some(restarted_controller);
    halt_without_data(&f, &shared);
    // R2 is turned away three times, then taken; the rest is renewed before each repetition
    // without counting another call.
    h.busy_times.set(3);
    h.retry_window = Duration::from_secs(5);
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    let r2 = h
        .admin_calls
        .borrow()
        .iter()
        .filter(|p| *p == "/admin/reset-state")
        .count();
    assert_eq!(r2, 4);
    assert_eq!(h.progress.borrow().len(), 1, "one line per minute");
    assert!(h.progress.borrow()[0].contains("reset.busy"));
    assert!(proxy.latch().reset.is_none() && !proxy.latch().ready);
}

#[test]
fn reset_state_gives_up_after_the_window_and_takes_r1_back() {
    let (f, shared, _) = started("reset-retry-gives-up");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let h = host(&f, &shared, b"");
    halt_without_data(&f, &shared);
    h.busy_times.set(u32::MAX);
    let t = std::time::Instant::now();
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!((a.code, a.id.as_deref()), (5, Some("reset.busy")), "{a:?}");
    assert!(t.elapsed() >= Duration::from_millis(300));
    assert_eq!(a.next, "nothing was changed");
    assert!(shared.pending().is_none(), "R1 is taken back");
    assert!(proxy.latch().ready, "nothing changed at the proxy");
    assert_eq!(
        shared.halt().map(|h| h.code().to_string()).as_deref(),
        Some("state.state_without_data")
    );
    // The lock of the exec side is never repeated: a second call at once ends with 5.
    let held = controld::reset::take_lock(&f.dir.join("run").join("reset.lock"))
        .unwrap()
        .unwrap();
    h.busy_times.set(0);
    let t = std::time::Instant::now();
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!((a.code, a.id.as_deref()), (5, Some("reset.busy")), "{a:?}");
    assert!(t.elapsed() < Duration::from_millis(300));
    drop(held);
}

#[test]
fn a_reset_that_stopped_after_the_proxy_is_continued_or_ended() {
    let (f, shared, _) = started("reset-incomplete");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let persons = proxy.latch().persons.clone();
    let mut h = host(&f, &shared, b"");
    h.fail_rename = true;
    halt_without_data(&f, &shared);
    // R3 fails: exit 1, the proxy holds the reset, ctl/ stays.
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("reset.rename")),
        "{a:?}"
    );
    let id = proxy.latch().reset.unwrap().id;
    assert!(!proxy.latch().ready);
    assert!(f.ctl("start.yaml").exists());
    // Every pass now halts with the begun reset first (also a new controller).
    let fresh = restarted_controller(&f);
    halt_by_reconcile(&fresh, "state.reset_incomplete");
    // --abort: the proxy restores its snapshot; the controller drops the id.
    let h2 = host(&f, &fresh, b"");
    let a = controld::hostcmd::run(&h2, &req("reset-state", &[("--abort", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    let l = proxy.latch();
    assert!(l.ready && l.reset.is_none());
    assert_eq!(l.persons, persons);
    assert!(f.ctl("start.yaml").exists(), "--abort touches no state");
    // Again without data: this time it is continued with the proxy's id.
    let mut h3 = host(&f, &fresh, b"");
    h3.fail_rename = true;
    *fresh.halted.lock().unwrap() = None;
    halt_by_reconcile(&fresh, "state.state_without_data");
    let a = controld::hostcmd::run(&h3, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(a.code, 1, "{a:?}");
    let id2 = proxy.latch().reset.unwrap().id;
    assert_ne!(id, id2);
    let again = restarted_controller(&f);
    halt_by_reconcile(&again, "state.reset_incomplete");
    let mut h4 = host(&f, &again, b"");
    h4.restart_with = Some(restarted_controller);
    let a = controld::hostcmd::run(&h4, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["id"], id2.as_str());
    assert!(proxy.latch().reset.is_none());
    assert!(!f.ctl("start.yaml").exists());
    // Another id while the proxy holds one: 409, exit 5 (the proxy refuses it directly).
    let body =
        serde_json::to_vec(&serde_json::json!({"id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})).unwrap();
    assert_eq!(
        h4.admin("POST", "/admin/reset-state", &body).unwrap().0,
        200
    );
    let other =
        serde_json::to_vec(&serde_json::json!({"id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})).unwrap();
    let (s, v) = h4.admin("POST", "/admin/reset-state", &other).unwrap();
    assert_eq!((s, v["code"].as_str()), (409, Some("reset.in_progress")));
}

#[test]
fn names_that_would_leave_their_directory_are_refused_everywhere() {
    let (f, shared, _) = started("cert-names");
    let h = host(&f, &shared, b"{}");
    std::fs::create_dir_all(f.ctl("trust/lists")).unwrap();
    let long = "a".repeat(200);
    let bad = ["..", "../..", "/etc", "a/b", "a\0b", "", long.as_str(), "."];
    for cmd in ["add-cert", "confirm-cert", "remove-cert"] {
        for n in bad {
            let mut opts = vec![("--name", n)];
            if cmd == "add-cert" {
                opts.push(("--url", "https://lists.acme.example/"));
            }
            // At the exec side, before anything is sent.
            let a = controld::hostcmd::run(&h, &req(cmd, &opts));
            assert_eq!(
                (a.code, a.id.as_deref()),
                (2, Some("call.invalid")),
                "{cmd} {n:?}"
            );
            // Straight at the command socket, also with the internal switches.
            for extra in [None, Some("--commit"), Some("--rollback")] {
                let mut o = opts.clone();
                if let Some(x) = extra {
                    o.push((x, ""));
                }
                let a = shared.handle(req(cmd, &o));
                assert_eq!(a.code, 2, "{cmd} {n:?} {extra:?}: {a:?}");
            }
        }
    }
    assert!(h.admin_calls.borrow().is_empty());
    // Nothing of the state is gone.
    assert!(f.ctl("start.yaml").exists());
    assert!(f.ctl("trust/org").exists());
    assert!(f.ctl("secrets").exists());
    // list-certs ignores a directory that does not have the name of a list.
    std::fs::create_dir_all(f.ctl("trust/lists/Bad.Name")).unwrap();
    let a = shared.handle(req("list-certs", &[]));
    assert_eq!(a.code, 0, "{a:?}");
    assert!(!a.text.contains("Bad.Name"));
}

#[test]
fn a_call_that_fails_anyway_leaves_no_approval() {
    let (f, shared, _) = started("no-approval-left");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let h = host(&f, &shared, DEV_PKG);
    // invite for another account with an invalid --ttl: refused before the approval.
    for ttl in ["999", "0", "x"] {
        let mut r = req("invite", &[("--tenant", "dev"), ("--ttl", ttl)]);
        r.positional = vec!["bob".into()];
        let a = controld::hostcmd::run(&h, &r);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (2, Some("call.invalid")),
            "{ttl}: {a:?}"
        );
    }
    let mut r = req(
        "invite",
        &[("--tenant", "dev"), ("--print", ""), ("--json", "")],
    );
    r.positional = vec!["bob".into()];
    assert_eq!(controld::hostcmd::run(&h, &r).code, 2);
    assert!(h.admin_calls.borrow().is_empty());
    assert!(proxy.latch().invite_once.is_empty());
    // A stopped base set: neither invite nor dev-install asks for an approval.
    assert_eq!(shared.handle(req("stop-all", &[])).code, 0);
    let mut r = req("invite", &[("--tenant", "dev")]);
    r.positional = vec!["bob".into()];
    let a = controld::hostcmd::run(&h, &r);
    assert_eq!(a.id.as_deref(), Some("instance.stopped"), "{a:?}");
    let a = controld::hostcmd::run(&h, &dev("acme-tool-1.0.0.tar.gz"));
    assert_eq!(a.id.as_deref(), Some("instance.stopped"), "{a:?}");
    assert!(!h
        .admin_calls
        .borrow()
        .iter()
        .any(|c| c == "/admin/invite" || c == "/admin/dev-install"));
    assert!(proxy.latch().invite_once.is_empty());
    assert!(proxy.latch().dev_packages.is_empty());
    // stdin was not read: nothing was handed over.
    assert!(std::fs::read_dir(f.ctl("incoming"))
        .map(|mut d| d.next().is_none())
        .unwrap_or(true));
}

#[test]
fn a_failed_kernel_restart_is_finished_by_the_next_dev_install() {
    let (f, shared, _) = started("dev-restart");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let h = host(&f, &shared, DEV_PKG);
    let file = "acme-tool-1.0.0.tar.gz";
    f.w().kernel_start_fails = true;
    let a = controld::hostcmd::run(&h, &dev(file));
    assert_ne!(a.code, 0, "{a:?}");
    let d = controld::certs::DevInstalled::read(&f.ctl("dev-installed.json")).unwrap();
    assert!(!d.packages[0].kernel_restarted);
    // The same call again: not "installed already", but the restart is finished, without a
    // new approval and without installing again.
    f.w().kernel_start_fails = false;
    let installs = f.w().installed.len();
    let a = controld::hostcmd::run(&h, &dev(file));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["restartFinished"], true, "{a:?}");
    assert_eq!(f.w().installed.len(), installs);
    let approvals = h
        .admin_calls
        .borrow()
        .iter()
        .filter(|c| *c == "/admin/dev-install")
        .count();
    assert_eq!(approvals, 1);
    assert!(proxy.latch().dev_packages.is_empty());
    assert!(!f.ctl("op.json").exists());
    let d = controld::certs::DevInstalled::read(&f.ctl("dev-installed.json")).unwrap();
    assert!(d.packages[0].kernel_restarted);
    // Now it is installed already.
    let a = controld::hostcmd::run(&h, &dev(file));
    assert_eq!(a.data["unchanged"], true, "{a:?}");
}

// ------------------------------------------------------------ values from the person's call

#[test]
fn the_exec_side_approves_only_what_the_person_called() {
    let (f, shared, _) = started("mismatch");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, DEV_PKG);
    // A controller that names another pair than the call: nothing is approved.
    h.tamper = Some(|_, _, a| {
        if let Some(a) = a {
            if a.data["approvable"] == true {
                a.data["login"] = serde_json::json!("mallory");
            }
        }
    });
    let mut r = req("invite", &[("--tenant", "dev")]);
    r.positional = vec!["bob".into()];
    let a = controld::hostcmd::run(&h, &r);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (7, Some("admin.mismatch")),
        "{a:?}"
    );
    assert!(h.admin_calls.borrow().is_empty());
    assert!(proxy.latch().invite_once.is_empty());
    // A controller that names another package: nothing is approved, the file is discarded.
    h.tamper = Some(|_, r, a| {
        if let Some(a) = a {
            if r.is_step("prepare") && a.data["sha256"].is_string() {
                a.data["file"] = serde_json::json!("other-1.0.0.tar.gz");
            }
        }
    });
    let a = controld::hostcmd::run(&h, &dev("acme-tool-1.0.0.tar.gz"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (7, Some("admin.mismatch")),
        "{a:?}"
    );
    assert!(!h
        .admin_calls
        .borrow()
        .iter()
        .any(|c| c == "/admin/dev-install"));
    assert!(proxy.latch().dev_packages.is_empty());
}

#[test]
fn a_failed_commit_strikes_the_approval_of_its_own_call() {
    let (f, shared, _) = started("revoke-once");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, DEV_PKG);
    // The handed-over package changes before the commit: the controller refuses, the exec
    // side strikes its approval.
    h.tamper = Some(|h, r, a| {
        if a.is_none() && r.is_step("commit") {
            let p = r.handed("packageFile").unwrap().to_string();
            std::fs::write(h.f.ctl("incoming").join(p), b"changed").unwrap();
        }
    });
    let a = controld::hostcmd::run(&h, &dev("acme-tool-1.0.0.tar.gz"));
    assert_eq!((a.code, a.id.as_deref()), (7, Some("dev.sha256")), "{a:?}");
    assert!(h
        .admin_calls
        .borrow()
        .iter()
        .any(|c| c == "/admin/revoke-once"));
    assert!(proxy.latch().dev_packages.is_empty());
    // invite: the approval is taken before the runtime call, also when the call fails;
    // a second commit finds none.
    h.tamper = None;
    f.w().exit_by_cmd.insert("invite".into(), 1);
    let mut r = req("invite", &[("--tenant", "dev")]);
    r.positional = vec!["bob".into()];
    let a = controld::hostcmd::run(&h, &r);
    assert_ne!(a.code, 0, "{a:?}");
    assert!(proxy.latch().invite_once.is_empty());
    f.w().exit_by_cmd.clear();
    let a = shared.handle(r.at_step("commit", &[]));
    assert_eq!(a.id.as_deref(), Some("admin.not_approved"), "{a:?}");
}

#[test]
fn add_cert_takes_the_values_of_the_call_and_its_own_checksum() {
    let (f, shared, repo) = started("cert-values");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, &repo.root);
    // The controller names another registry: nothing is noted at the proxy.
    h.tamper = Some(|_, _, a| {
        if let Some(a) = a {
            if a.data["admin"].is_object() {
                a.data["admin"]["registries"] = serde_json::json!(["registry.evil.example/x/"]);
            }
        }
    });
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (7, Some("admin.mismatch")),
        "{a:?}"
    );
    assert!(proxy.latch().own_lists.is_empty());
    assert!(!f.ctl("trust/lists/acme").exists());
    // A root on stdin that is not the expected one: refused before the controller is asked.
    h.tamper = None;
    h.stdin = b"{}".to_vec();
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!((a.code, a.id.as_deref()), (7, Some("cert.sha256")), "{a:?}");
    assert!(proxy.latch().own_lists.is_empty());
}

#[test]
fn trust_reset_forgets_the_version_of_one_list() {
    let (f, shared, _) = started("trust-reset");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let h = host(&f, &shared, b"");
    let before = proxy.latch().targets_version["org"];
    assert!(before > 0);
    let a = controld::hostcmd::run(
        &h,
        &req("trust-reset", &[("--list", "org"), ("--confirm", "")]),
    );
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.text.contains("warning"), "{}", a.text);
    assert_eq!(a.data["previousVersion"], before);
    assert_eq!(proxy.latch().targets_version["org"], 0);
    assert!(proxy.latch().ready);
    // Two lines: before the admin call with exit null, after it with the result.
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|v: &serde_json::Value| v["cmd"] == "trust-reset")
        .collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0]["exit"].is_null());
    assert_eq!(lines[1]["exit"], 0);
    // An unknown list, a name of another form, and the command socket alone.
    let a = controld::hostcmd::run(
        &h,
        &req("trust-reset", &[("--list", "nope"), ("--confirm", "")]),
    );
    assert_eq!(a.id.as_deref(), Some("trust.unknown_list"), "{a:?}");
    let a = controld::hostcmd::run(
        &h,
        &req("trust-reset", &[("--list", "../x"), ("--confirm", "")]),
    );
    assert_eq!(a.code, 2);
    let a = shared.handle(req("trust-reset", &[("--list", "org"), ("--confirm", "")]));
    assert_eq!(a.code, 2);
}

#[test]
fn a_reset_the_proxy_refuses_ends_the_rest_and_brings_back_the_case() {
    let (f, shared, _) = started("reset-refused");
    let mut h = host(&f, &shared, b"");
    h.refuse_admin = true;
    halt_without_data(&f, &shared);
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_ne!(a.code, 0, "{a:?}");
    assert!(!f.ctl("reset.id").exists());
    assert!(f.ctl("start.yaml").exists());
    assert_eq!(
        shared.halt().map(|h| h.code().to_string()).as_deref(),
        Some("state.state_without_data")
    );
    // While a reset rests, status names it.
    let fresh = host(&f, &shared, b"");
    let a = shared.handle(req("reset-state", &[("--confirm", "")]).at_step("prepare", &[]));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(
        shared.halt().map(|h| h.code().to_string()).as_deref(),
        Some("state.reset_pending")
    );
    let id = a.data["id"].as_str().unwrap().to_string();
    let a = controld::hostcmd::Host::controller(
        &fresh,
        &req("reset-state", &[]).at_step("rollback", &[("id", &id)]),
    );
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(
        shared.halt().map(|h| h.code().to_string()).as_deref(),
        Some("state.state_without_data")
    );
}

// Per test thread: the tests run at the same time.
thread_local! {
    static RACE_ID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    static RACE_ASIDE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn race_id() -> String {
    RACE_ID.with(|r| r.borrow().clone().unwrap())
}

/// A second `reset-state --confirm` (B) runs into the first (A): B starts its R1 right after
/// the R1 of A and overtakes A before its R3.
fn race(tag: &str, overtake: fn(&TestHost<'_>)) -> (Fakes, Shared, Answer) {
    let (f, shared, _) = started(tag);
    halt_without_data(&f, &shared);
    let mut h = host(&f, &shared, b"");
    h.restart_with = Some(restarted_controller);
    h.tamper = Some(|h, r, out| {
        if r.is_step("prepare") && out.is_some() {
            let b = h
                .shared
                .handle(req("reset-state", &[("--confirm", "")]).at_step("prepare", &[]));
            assert_eq!(b.code, 0, "{b:?}");
            // Both calls get the same id.
            assert_eq!(b.data["id"], out.as_ref().unwrap().data["id"]);
            RACE_ID.with(|r| *r.borrow_mut() = b.data["id"].as_str().map(str::to_string));
        }
    });
    h.before_r3 = Some(overtake);
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    (f, shared, a)
}

#[test]
fn two_resets_at_once_share_one_id_and_succeed_only_with_the_state_set_aside() {
    use std::sync::atomic::Ordering;
    // B does R2 and R3 before A's R3: A finds the directory B set aside.
    let (f, shared, a) = race("reset-race-r3", |h| {
        let id = race_id();
        let body = serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap();
        assert_eq!(h.admin("POST", "/admin/reset-state", &body).unwrap().0, 200);
        let to =
            controld::reset::set_aside(&h.f.dir.join("state").join("ctl"), &id, now()).unwrap();
        RACE_ASIDE.with(|r| *r.borrow_mut() = Some(to.display().to_string()));
    });
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(
        a.data["setAside"].as_str(),
        RACE_ASIDE.with(|r| r.borrow().clone()).as_deref()
    );
    assert!(!f.ctl("start.yaml").exists());
    assert!(controld::commands::RESTART_ASKED.load(Ordering::SeqCst));
    assert_eq!(
        shared.halt().map(|h| h.code().to_string()).as_deref(),
        Some("state.reset")
    );
    assert!(f.proxyd.as_ref().unwrap().proxy.latch().reset.is_none());
}

#[test]
fn a_reset_rolled_back_by_a_second_call_still_sets_the_state_aside() {
    // B does R2 with the same id and rolls back: A goes on and really sets ctl/ aside.
    let (f, _shared, a) = race("reset-race-rollback", |h| {
        let id = race_id();
        let body = serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap();
        assert_eq!(h.admin("POST", "/admin/reset-state", &body).unwrap().0, 200);
        let b = h
            .shared
            .handle(req("reset-state", &[("--confirm", "")]).at_step("rollback", &[("id", &id)]));
        assert_eq!(b.code, 0, "{b:?}");
    });
    assert_eq!(a.code, 0, "{a:?}");
    let aside = std::path::PathBuf::from(a.data["setAside"].as_str().unwrap());
    assert!(aside.join("start.yaml").exists());
    assert!(!f.ctl("start.yaml").exists());
}

#[test]
fn a_reset_whose_directory_is_no_longer_the_checked_one_fails() {
    let (f, shared, _) = started("reset-other-dir");
    halt_without_data(&f, &shared);
    let mut h = host(&f, &shared, b"");
    h.restart_with = Some(restarted_controller);
    // Just before R3, ctl/ is gone and nothing is set aside under the id.
    h.before_r3 = Some(|h| {
        let state = h.f.dir.join("state");
        std::fs::rename(state.join("ctl"), state.join("elsewhere")).unwrap();
    });
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("reset.rename")),
        "{a:?}"
    );
    let state = f.dir.join("state");
    std::fs::rename(state.join("elsewhere"), state.join("ctl")).unwrap();
    assert!(f.ctl("start.yaml").exists());
    // The proxy holds the reset, nothing is set aside under it: every pass halts.
    let fresh = restarted_controller(&f);
    halt_by_reconcile(&fresh, "state.reset_incomplete");
}

#[test]
fn a_controller_that_did_not_begin_again_is_reported() {
    // Without a restart (no new controller), R4 does not count as done.
    let (f, shared, _) = started("reset-alive");
    halt_without_data(&f, &shared);
    let h = host(&f, &shared, b"");
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("reset.controller_alive")),
        "{a:?}"
    );
}

#[test]
fn a_reset_whose_exec_side_died_after_the_proxy_is_continued_with_the_same_id() {
    use std::sync::atomic::Ordering;
    let (f, shared, _) = started("reset-died");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    halt_without_data(&f, &shared);
    let h = host(&f, &shared, b"");
    // R1 and R2, then the exec side is gone: no rollback, no R3.
    let a = shared.handle(req("reset-state", &[("--confirm", "")]).at_step("prepare", &[]));
    assert_eq!(a.code, 0, "{a:?}");
    let id = a.data["id"].as_str().unwrap().to_string();
    let body = serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap();
    assert_eq!(h.admin("POST", "/admin/reset-state", &body).unwrap().0, 200);
    assert_eq!(proxy.latch().reset.unwrap().id, id);
    // The controller is started anew: every pass halts with the begun reset.
    let fresh = restarted_controller(&f);
    halt_by_reconcile(&fresh, "state.reset_incomplete");
    // The next call takes the proxy's id and goes through R3 to R6.
    let mut h2 = host(&f, &fresh, b"");
    h2.restart_with = Some(restarted_controller);
    let a = controld::hostcmd::run(&h2, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["id"], id.as_str());
    assert_eq!(
        h2.admin_calls.borrow().as_slice(),
        ["/admin/state", "/admin/reset-state", "/admin/reset-done"]
    );
    assert!(proxy.latch().reset.is_none());
    assert!(!f.ctl("start.yaml").exists());
    assert!(controld::commands::RESTART_ASKED.load(Ordering::SeqCst));
}

#[test]
fn abort_brings_back_what_the_proxy_recorded() {
    let (f, shared, _) = started("reset-abort-snapshot");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    // The host id is set (in this build only a later stage would set it).
    let r = http::send(
        &Endpoint::Unix(f.dir.join("run").join(proxyd::PROXY_SOCKET)),
        &Request::new("POST", "/i3cm/host")
            .body(br#"{"host":"host-1"}"#)
            .timeout(Duration::from_secs(10)),
    )
    .unwrap();
    assert_eq!(r.status, 200);
    let before = proxy.latch();
    assert!(before.ready && !before.persons.is_empty() && before.host == "host-1");
    halt_without_data(&f, &shared);
    // R1 and R2 by hand: the proxy forgets "ready", the persons and the host.
    let h = host(&f, &shared, b"");
    let a = shared.handle(req("reset-state", &[("--confirm", "")]).at_step("prepare", &[]));
    let id = a.data["id"].as_str().unwrap().to_string();
    let body = serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap();
    assert_eq!(h.admin("POST", "/admin/reset-state", &body).unwrap().0, 200);
    let l = proxy.latch();
    assert!(!l.ready && l.persons.is_empty() && l.host.is_empty());
    // The state the controller reads names the begun reset.
    let (s, v) = h.admin("GET", "/admin/state", b"").unwrap();
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["reset"]["id"], id.as_str());
    // --abort: the snapshot comes back, the id goes, the state stays.
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--abort", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    let l = proxy.latch();
    assert!(l.ready && l.reset.is_none());
    assert_eq!((l.persons, l.host), (before.persons, before.host));
    assert!(!f.ctl("reset.id").exists());
    assert!(f.ctl("start.yaml").exists());
    // A second --abort finds nothing to end.
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--abort", "")]));
    assert_ne!(a.code, 0, "{a:?}");
}

/// R1 and R2 by hand; the id.
fn begin_reset(h: &TestHost<'_>, shared: &Shared) -> String {
    let a = shared.handle(req("reset-state", &[("--confirm", "")]).at_step("prepare", &[]));
    assert_eq!(
        (a.code, a.data["state"].as_str()),
        (0, Some("resting")),
        "{a:?}"
    );
    let id = a.data["id"].as_str().unwrap().to_string();
    let body = serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap();
    assert_eq!(h.admin("POST", "/admin/reset-state", &body).unwrap().0, 200);
    id
}

/// PID 1 makes a new ctl/ and starts a controller; it runs S0.
fn new_controller_on_new_ctl(f: &Fakes) -> (Shared, controld::stop::Stop) {
    std::fs::create_dir_all(f.dir.join("state").join("ctl")).unwrap();
    let s = restarted_controller(f);
    let e = s.ctl.lock().unwrap().run().unwrap_err();
    controld::report(&f.out, &e);
    *s.halted.lock().unwrap() = Some(e.clone());
    (s, e)
}

#[test]
fn reset_state_whole_run_leaves_a_proxy_before_ready_and_a_new_start() {
    let (f, shared, _) = started("reset-whole-run");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    halt_without_data(&f, &shared);
    let mut h = host(&f, &shared, b"");
    h.restart_with = Some(restarted_controller);
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    let id = a.data["id"].as_str().unwrap();
    assert!(a.data["setAside"]
        .as_str()
        .unwrap()
        .ends_with(&format!("-{id}")));
    let l = proxy.latch();
    assert!(!l.ready && l.reset.is_none());
    // PID 1 makes ctl/ anew: the new controller starts at S0 and reaches "ready".
    std::fs::create_dir_all(f.dir.join("state").join("ctl")).unwrap();
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(proxy.latch().ready);
}

#[test]
fn reset_abort_after_the_state_was_set_aside_puts_it_back() {
    let (f, shared, _) = started("reset-abort-after-aside");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let before = proxy.latch();
    halt_without_data(&f, &shared);
    let h = host(&f, &shared, b"");
    // After R3.
    let id = begin_reset(&h, &shared);
    h.set_aside_ctl(&id).unwrap();
    assert!(!f.ctl("start.yaml").exists());
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--abort", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.data["unused"].is_null());
    assert!(f.ctl("start.yaml").exists(), "the old ctl/ is back");
    let l = proxy.latch();
    assert!(l.ready && l.reset.is_none());
    assert_eq!(
        (&l.persons, &l.host, &l.release, &l.previous_release),
        (
            &before.persons,
            &before.host,
            &before.release,
            &before.previous_release
        )
    );
    // After R4: a new ctl/ and a controller waiting for the end.
    let id = begin_reset(&h, &shared);
    h.set_aside_ctl(&id).unwrap();
    let (fresh, e) = new_controller_on_new_ctl(&f);
    assert_eq!(e.code(), "reset.finishing", "{e}");
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: waiting reset.finishing")));
    // R1 on the waiting controller reports "finishing" with the proxy's id.
    let a =
        fresh.handle(req("reset-state", &[("--confirm", "")]).at_step("prepare", &[("id", &id)]));
    assert_eq!(
        (a.data["state"].as_str(), a.data["id"].as_str()),
        (Some("finishing"), Some(id.as_str())),
        "{a:?}"
    );
    let h2 = host(&f, &fresh, b"");
    let a = controld::hostcmd::run(&h2, &req("reset-state", &[("--abort", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    let unused = a.data["unused"].as_str().unwrap().to_string();
    assert!(
        unused.starts_with("ctl.unused-") && unused.ends_with(&id),
        "{unused}"
    );
    assert!(f.ctl("start.yaml").exists());
    assert!(f.dir.join("state").join(&unused).is_dir());
    assert!(proxy.latch().ready && proxy.latch().reset.is_none());
    // The next start writes a line for the unused directory into the restored log (the
    // controller that holds the lock of the restored ctl/ runs it here).
    let _ = shared.ctl.lock().unwrap().run();
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    assert!(log.contains(&unused), "{log}");
    // status names both kinds of directories.
    let s = restarted_controller(&f);
    let st = s.handle(req("status", &[("--json", "")]));
    assert_eq!(st.data["unused"][0], unused.as_str(), "{st:?}");
}

#[test]
fn reset_abort_survives_crashes_and_refuses_a_healthy_instance() {
    let (f, shared, _) = started("reset-abort-crashes");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    // On a healthy instance: exit 3, the controller keeps running.
    let h = host(&f, &shared, b"");
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--abort", "")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("reset.not_applicable")),
        "{a:?}"
    );
    assert!(shared.halt().is_none());
    let a = shared.handle(req("reset-state", &[]).at_step("rollback", &[("abort", "1")]));
    assert_eq!(a.data["lifted"], false, "{a:?}");
    // A crash between A2 and A3: the state is back, the proxy still holds the reset.
    halt_without_data(&f, &shared);
    let id = begin_reset(&h, &shared);
    h.set_aside_ctl(&id).unwrap();
    assert!(h.put_back_ctl(&id).unwrap().is_some());
    let fresh = restarted_controller(&f);
    halt_by_reconcile(&fresh, "state.reset_incomplete");
    let h2 = host(&f, &fresh, b"");
    let a = controld::hostcmd::run(&h2, &req("reset-state", &[("--abort", "")]));
    assert_eq!(a.code, 0, "{a:?}");
    assert!(proxy.latch().reset.is_none() && proxy.latch().ready);
    // A crash between A3 and A4: the controller that halts for the reset sees the proxy
    // without it at its next check and ends; --abort then lifts nothing more or the halt.
    let again = restarted_controller(&f);
    halt_without_data(&f, &again);
    let h3 = host(&f, &again, b"");
    let id = begin_reset(&h3, &again);
    let watcher = restarted_controller(&f);
    halt_by_reconcile(&watcher, "state.reset_incomplete");
    assert!(!watcher.reset_watch_tick(), "the situation began here");
    let body = serde_json::to_vec(&serde_json::json!({ "id": id })).unwrap();
    assert_eq!(
        h3.admin("POST", "/admin/reset-abort", &body).unwrap().0,
        200
    );
    assert!(
        watcher.reset_watch_tick(),
        "the proxy no longer names the id"
    );
    let a = controld::hostcmd::run(
        &host(&f, &watcher, b""),
        &req("reset-state", &[("--abort", "")]),
    );
    assert!(a.code == 0 || a.code == 3, "{a:?}");
}

#[test]
fn reset_state_a_second_call_at_once_is_busy() {
    let (f, shared, _) = started("reset-second-busy");
    halt_without_data(&f, &shared);
    let h = host(&f, &shared, b"");
    let held = controld::reset::take_lock(&f.dir.join("run").join("reset.lock"))
        .unwrap()
        .unwrap();
    for args in [[("--confirm", "")], [("--abort", "")]] {
        let a = controld::hostcmd::run(&h, &req("reset-state", &args));
        assert_eq!((a.code, a.id.as_deref()), (5, Some("reset.busy")), "{a:?}");
    }
    assert!(f.proxyd.as_ref().unwrap().proxy.latch().reset.is_none());
    drop(held);
}

#[test]
fn reset_state_data_restored_before_the_last_step_keep_the_window_closed() {
    let (f, shared, _) = started("reset-data-before-done");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    halt_without_data(&f, &shared);
    let mut h = host(&f, &shared, b"");
    h.restart_with = Some(restarted_controller);
    // The data volumes come back between R2 and R6.
    h.before_r3 = Some(|h| {
        let labels = h.f.w().view.volumes[0].labels.clone();
        h.f.w().view.volumes.push(policy::state::VolumeInfo {
            name: "i3cm_pgdata".into(),
            labels,
        });
    });
    let a = controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("reset.data_present")),
        "{a:?}"
    );
    assert!(proxy.latch().reset.is_some(), "the window stays closed");
    // --abort leads back: the old ctl/ and the proxy as before.
    let (fresh, _) = new_controller_on_new_ctl(&f);
    let a = controld::hostcmd::run(
        &host(&f, &fresh, b""),
        &req("reset-state", &[("--abort", "")]),
    );
    assert_eq!(a.code, 0, "{a:?}");
    assert!(proxy.latch().reset.is_none() && proxy.latch().ready);
    assert!(f.ctl("start.yaml").exists());
}

#[test]
fn handover_takes_only_the_keys_of_its_command() {
    let (_f, shared, _) = started("handover-keys");
    for (cmd, key) in [
        ("reset-state", "rootFile"),
        ("invite", "id"),
        ("add-cert", "sha256"),
        ("confirm-cert", "rootFile"),
    ] {
        let a = shared.handle(req(cmd, &[]).at_step("prepare", &[(key, "x")]));
        assert_eq!(
            (a.code, a.id.as_deref()),
            (2, Some("call.invalid")),
            "{cmd} {key}: {a:?}"
        );
        assert_eq!(a.data["run"], shared.run_id.as_str());
    }
}

const CONFIRM: &str = "/admin/cert-confirm";

fn named_case() -> controld::stop::Stop {
    controld::stop::Stop::halt("clock.backwards", "the clock lags", "set the clock")
}

/// The list is noted and nothing more, at the proxy and in `ctl/`.
fn only_noted(f: &Fakes, h: &TestHost<'_>, what: &str) {
    let calls = h.admin_calls.borrow();
    assert!(!calls.iter().any(|c| c == CONFIRM), "{what}: {calls:?}");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    assert!(proxy.is_pending("acme"), "{what}");
    let (l, _) = tuf::lists::load_list(&f.ctl("trust/lists/acme")).unwrap();
    assert!(l.pending, "{what}");
}

#[test]
fn confirm_cert_refused_by_the_controller_leaves_the_proxy_alone() {
    use controld::stop::Stop;
    use std::sync::atomic::Ordering::SeqCst;
    let (f, shared, repo) = started("confirm-refused");
    let mut h = host(&f, &shared, &repo.root);
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!(a.code, 0, "{a:?}");
    let confirm = |h: &TestHost<'_>| {
        *h.typed.borrow_mut() = vec!["acme".into()];
        let a = controld::hostcmd::run(h, &req("confirm-cert", &[("--name", "acme")]));
        (a.code, a.id.unwrap_or_default(), h.typed.borrow().len())
    };
    // Refused from the start: the person is not asked.
    let expect = |h: &TestHost<'_>, code: i32, id: &str| {
        assert_eq!(confirm(h), (code, id.to_string(), 1));
        only_noted(&f, h, id);
    };
    *shared.halted.lock().unwrap() = Some(named_case());
    expect(&h, 4, "clock.backwards");
    *shared.halted.lock().unwrap() = None;
    shared.proxy_down.store(true, SeqCst);
    expect(&h, 3, "proxy.unavailable");
    shared.proxy_down.store(false, SeqCst);
    shared.ready.store(false, SeqCst);
    expect(&h, 5, "start.in_stage");
    *shared.wait_state.lock().unwrap() = Some((
        Some(2),
        Stop::waiting("image.not_available", "no image", "load the image"),
    ));
    expect(&h, 3, "image.not_available");
    *shared.wait_state.lock().unwrap() = None;
    shared.ready.store(true, SeqCst);
    let guard = shared.ctl.lock().unwrap();
    expect(&h, 5, "ctl.busy");
    drop(guard);
    std::fs::write(
        f.ctl("op.json"),
        r#"{"format":1,"op":"repair","step":"i3cm-basis-ui","state":"running","started":"t","params":{}}"#,
    )
    .unwrap();
    expect(&h, 5, "ctl.busy");
    std::fs::remove_file(f.ctl("op.json")).unwrap();
    // Refused only while the person types.
    h.on_ask = Some(|h| *h.shared.halted.lock().unwrap() = Some(named_case()));
    assert_eq!(confirm(&h), (4, "clock.backwards".into(), 0));
    only_noted(&f, &h, "halt while typing");
    *shared.halted.lock().unwrap() = None;
    h.on_ask = Some(|h| h.shared.ready.store(false, SeqCst));
    assert_eq!(confirm(&h), (5, "start.in_stage".into(), 0));
    only_noted(&f, &h, "not ready while typing");
}

#[test]
fn confirm_cert_asks_twice_and_says_when_only_the_proxy_is_done() {
    use std::sync::atomic::Ordering::SeqCst;
    let (f, shared, repo) = started("confirm-order");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, &repo.root);
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!(a.code, 0, "{a:?}");
    // The first step straight at the command socket: it only looks.
    let values = shown(&f);
    let step = |name: &str| {
        shared.handle(
            req("confirm-cert", &[("--name", name)]).at_step("prepare", &[("shown", &values)]),
        )
    };
    let a = step("acme");
    assert_eq!(
        (a.code, a.data["confirmed"].as_bool()),
        (0, Some(false)),
        "{a:?}"
    );
    only_noted(&f, &h, "prepare");
    let a = step("other");
    assert_eq!(
        (a.code, a.id.as_deref()),
        (2, Some("cert.unknown")),
        "{a:?}"
    );
    // The controller stops being ready between the proxy and its own last step.
    h.admin_calls.borrow_mut().clear();
    h.typed.borrow_mut().push("acme".into());
    h.tamper = Some(|h, r, a| {
        if a.is_none() {
            let step = r.step.clone().unwrap_or_default();
            if step == "commit" {
                h.shared.ready.store(false, SeqCst);
            }
            h.admin_calls.borrow_mut().push(step);
        }
    });
    let again = req("confirm-cert", &[("--name", "acme")]);
    let a = controld::hostcmd::run(&h, &again);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (10, Some("start.in_stage")),
        "{a:?}"
    );
    assert!(a.detail.contains("the proxy trusts the list acme"), "{a:?}");
    assert!(a.detail.ends_with("is still running"), "{a:?}");
    assert!(
        a.next
            .contains("; then run i3cm-start confirm-cert --name acme again"),
        "{a:?}"
    );
    assert_eq!(
        *h.admin_calls.borrow(),
        [
            "/admin/state",
            "prepare",
            "prepare",
            CONFIRM,
            "commit",
            "log"
        ]
    );
    assert!(!proxy.is_pending("acme"));
    assert!(
        tuf::lists::load_list(&f.ctl("trust/lists/acme"))
            .unwrap()
            .0
            .pending
    );
    // The same command again finishes, without asking and without the proxy's change.
    h.tamper = None;
    shared.ready.store(true, SeqCst);
    h.admin_calls.borrow_mut().clear();
    let a = controld::hostcmd::run(&h, &again);
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(*h.admin_calls.borrow(), ["/admin/state"]);
    assert!(
        !tuf::lists::load_list(&f.ctl("trust/lists/acme"))
            .unwrap()
            .0
            .pending
    );
    assert_eq!(proxy.latch().targets_version.get("acme"), Some(&1));
}

#[test]
fn confirm_cert_ends_with_10_after_a_halt_and_names_a_lost_answer() {
    let (f, shared, repo) = started("confirm-late");
    let mut h = host(&f, &shared, &repo.root);
    let confirm = req("confirm-cert", &[("--name", "acme")]);
    let note = |h: &TestHost<'_>| {
        let a = controld::hostcmd::run(h, &add_req(REGISTRY, &repo.root));
        assert_eq!(a.code, 0, "{a:?}");
        h.typed.borrow_mut().push("acme".into());
    };
    // A named case without a next step, right before the last step.
    note(&h);
    h.tamper = Some(|h, r, a| {
        if a.is_none() && r.is_step("commit") {
            let case = controld::stop::Stop::halt("clock.backwards", "the clock lags", "");
            *h.shared.halted.lock().unwrap() = Some(case);
        }
    });
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (10, Some("clock.backwards")),
        "{a:?}"
    );
    assert!(a.detail.ends_with("the clock lags"), "{a:?}");
    assert_eq!(
        a.next,
        "run i3cm-start confirm-cert --name acme again (it does not ask again)"
    );
    h.tamper = None;
    *shared.halted.lock().unwrap() = None;
    let remove = req("remove-cert", &[("--name", "acme"), ("--confirm", "")]);
    assert_eq!(controld::hostcmd::run(&h, &remove).code, 0);
    // The proxy confirms, but its answer is lost: said, and the same command finishes.
    note(&h);
    h.lose_confirm = true;
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("admin.unavailable")),
        "{a:?}"
    );
    assert!(
        a.detail.contains("may trust the list acme already"),
        "{a:?}"
    );
    assert!(a.next.contains("confirm-cert --name acme again"), "{a:?}");
    // The log shows what holds, though no answer came.
    let last = confirm_lines(&f).pop().unwrap();
    assert_eq!(
        (last["exit"].as_i64(), &last["detail"]["proxyTrusts"]),
        (Some(1), &Value::Bool(true)),
        "{last}"
    );
    assert_eq!(controld::hostcmd::run(&h, &confirm).code, 0);
}

#[test]
fn an_address_a_terminal_would_not_show_as_it_is_cannot_be_confirmed() {
    let (f, shared, repo) = started("confirm-unseen");
    let mut h = host(&f, &shared, &repo.root);
    let mut add = add_req(REGISTRY, &repo.root);
    add.options.insert("--url".into(), vec![UNSEEN.into()]);
    let a = controld::hostcmd::run(&h, &add);
    assert_eq!((a.code, a.id.as_deref()), (2, Some("cert.url")), "{a:?}");
    // An entry that is there all the same is not even shown.
    note_and_type(&h, &repo.root);
    h.unseen_url = true;
    let a = controld::hostcmd::run(&h, &req("confirm-cert", &[("--name", "acme")]));
    assert_eq!((a.code, a.id.as_deref()), (7, Some("cert.url")), "{a:?}");
    assert!(h.asked.borrow().is_empty());
    only_noted(&f, &h, "unseen address");
}

/// A call at the admin socket beside the command under test.
fn at_proxy(f: &Fakes, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let r = http::send(
        &Endpoint::Unix(f.dir.join("run").join(proxyd::ADMIN_SOCKET)),
        &Request::new(method, path)
            .body(&serde_json::to_vec(body).unwrap())
            .timeout(Duration::from_secs(10)),
    )
    .unwrap();
    (r.status, r.json().unwrap_or(Value::Null))
}

/// The entry of the list at the proxy.
fn entry(f: &Fakes) -> Value {
    let (_, state) = at_proxy(f, "GET", "/admin/state", &Value::Null);
    let lists = state["ownLists"].as_array().unwrap();
    lists.iter().find(|c| c["name"] == "acme").unwrap().clone()
}

/// The entry without the fields named.
fn entry_without(f: &Fakes, drop: &[&str]) -> Value {
    let mut c = entry(f);
    for k in drop {
        c.as_object_mut().unwrap().remove(*k);
    }
    c
}

/// The hand-over of the values shown.
fn shown(f: &Fakes) -> String {
    entry_without(f, &["name", "root", "confirmed"]).to_string()
}

/// Takes the list out at the proxy and enters it again with one other value; `ctl/` stays.
fn enter_again(f: &Fakes, key: &str, value: Value) {
    let mut b = entry_without(f, &["rootSha256", "confirmed"]);
    b[key] = value;
    let name = serde_json::json!({"name": "acme"});
    assert_eq!(at_proxy(f, "POST", "/admin/cert-remove", &name).0, 200);
    let (s, a) = at_proxy(f, "POST", "/admin/cert-add", &b);
    assert_eq!(s, 200, "{a}");
}

/// Writes another address into the list in `ctl/`; the proxy stays.
fn other_address_in_ctl(f: &Fakes) {
    let dir = f.ctl("trust/lists/acme");
    let (mut l, root) = tuf::lists::load_list(&dir).unwrap();
    l.url = "https://lists.other.example/tuf/".into();
    tuf::lists::save_list(&dir, &l, &root).unwrap();
}

/// The lines of `confirm-cert` in the log.
fn confirm_lines(f: &Fakes) -> Vec<Value> {
    std::fs::read_to_string(f.ctl("log/host-actions.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|l| l["cmd"] == "confirm-cert")
        .collect()
}

fn note_and_type(h: &TestHost<'_>, root: &[u8]) {
    let a = controld::hostcmd::run(h, &add_req(REGISTRY, root));
    assert_eq!(a.code, 0, "{a:?}");
    h.typed.borrow_mut().push("acme".into());
}

#[test]
fn confirm_cert_puts_only_the_list_shown_in_force() {
    let (f, shared, repo) = started("confirm-shown");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, &repo.root);
    let confirm = req("confirm-cert", &[("--name", "acme")]);
    let ids = |a: &Answer| (a.code, a.id.clone().unwrap_or_default());
    let mismatch = (8, "confirm.mismatch".to_string());
    // Exchanged at the proxy while the person types.
    note_and_type(&h, &repo.root);
    h.on_ask = Some(|h| {
        let other = serde_json::json!(["registry.acme.example/other/"]);
        enter_again(h.f, "registries", other);
    });
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(ids(&a), mismatch, "{a:?}");
    assert!(a.detail.contains("no longer the one shown"), "{a:?}");
    // The last step never reached the controller.
    assert!(confirm_lines(&f)
        .iter()
        .all(|l| l["detail"]["step"] == "prepare"));
    assert!(a.next.contains("confirm-cert --name acme again"), "{a:?}");
    assert!(proxy.is_pending("acme"));
    assert!(proxy.latch().registries.iter().all(|r| r.source != "acme"));
    let (l, _) = tuf::lists::load_list(&f.ctl("trust/lists/acme")).unwrap();
    assert!(l.pending);
    // Now the controller holds other values than the proxy: not even asked.
    h.on_ask = None;
    h.admin_calls.borrow_mut().clear();
    h.typed.borrow_mut().push("acme".into());
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(ids(&a), mismatch, "{a:?}");
    assert!(a.next.contains("remove-cert --name acme"), "{a:?}");
    assert_eq!(h.typed.borrow().len(), 1);
    only_noted(&f, &h, "other values in ctl");
    let remove = req("remove-cert", &[("--name", "acme"), ("--confirm", "")]);
    let a = controld::hostcmd::run(&h, &remove);
    assert_eq!(a.code, 0, "{a:?}");
    assert!(!f.ctl("trust/lists/acme").exists() && !proxy.is_pending("acme"));
    // The same with another address at the proxy, before the command.
    h.typed.borrow_mut().clear();
    note_and_type(&h, &repo.root);
    enter_again(&f, "url", "https://lists.other.example/tuf/".into());
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(ids(&a), mismatch, "{a:?}");
    only_noted(&f, &h, "other address at the proxy");
    assert_eq!(controld::hostcmd::run(&h, &remove).code, 0);
    // Exchanged in ctl/ while the person types.
    h.typed.borrow_mut().clear();
    note_and_type(&h, &repo.root);
    h.on_ask = Some(|h| other_address_in_ctl(h.f));
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(ids(&a), mismatch, "{a:?}");
    assert!(h.typed.borrow().is_empty());
    only_noted(&f, &h, "other address in ctl");
    assert_eq!(controld::hostcmd::run(&h, &remove).code, 0);
    // Someone else confirmed the same values meanwhile: what was shown is in force.
    note_and_type(&h, &repo.root);
    h.on_ask = Some(|h| {
        let b = entry_without(h.f, &["root", "confirmed"]);
        let (s, a) = at_proxy(h.f, "POST", CONFIRM, &b);
        assert_eq!(s, 200, "{a}");
    });
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(a.code, 0, "{a:?}");
    let l = proxy.latch();
    assert_eq!(
        l.registries.iter().filter(|r| r.source == "acme").count(),
        1
    );
    assert_eq!(
        l.module_keys.iter().filter(|k| k.source == "acme").count(),
        1
    );
    let (l, _) = tuf::lists::load_list(&f.ctl("trust/lists/acme")).unwrap();
    assert!(!l.pending);
}

#[test]
fn confirm_cert_loads_nothing_when_ctl_changes_before_the_last_step() {
    let (f, shared, repo) = started("confirm-ctl-late");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let mut h = host(&f, &shared, &repo.root);
    let confirm = req("confirm-cert", &[("--name", "acme")]);
    note_and_type(&h, &repo.root);
    h.tamper = Some(|h, r, a| {
        if a.is_none() && r.is_step("commit") {
            other_address_in_ctl(h.f);
        }
    });
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (10, Some("confirm.mismatch")),
        "{a:?}"
    );
    assert!(a.detail.contains("the proxy trusts the list acme"), "{a:?}");
    assert!(a.next.contains("remove-cert --name acme"), "{a:?}");
    assert!(!a.next.contains("does not ask again"), "{a:?}");
    let still_pending = || {
        let (l, _) = tuf::lists::load_list(&f.ctl("trust/lists/acme")).unwrap();
        l.pending && !matches!(proxy.latch().targets_version.get("acme"), Some(v) if *v > 0)
    };
    assert!(still_pending());
    // Again: the same answer of the controller, nothing at the proxy.
    h.tamper = None;
    h.admin_calls.borrow_mut().clear();
    let a = controld::hostcmd::run(&h, &confirm);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (8, Some("confirm.mismatch")),
        "{a:?}"
    );
    assert_eq!(*h.admin_calls.borrow(), ["/admin/state"]);
    assert!(still_pending());
    let remove = req("remove-cert", &[("--name", "acme"), ("--confirm", "")]);
    let a = controld::hostcmd::run(&h, &remove);
    assert_eq!(a.code, 0, "{a:?}");
}

#[test]
fn confirm_cert_at_the_command_socket_needs_the_values_shown() {
    use std::sync::atomic::Ordering::SeqCst;
    let (f, shared, repo) = started("confirm-ctl-socket");
    let h = host(&f, &shared, &repo.root);
    note_and_type(&h, &repo.root);
    let call = |step: &str, name: &str, handed: &[(&str, &str)]| {
        let a = shared.handle(req("confirm-cert", &[("--name", name)]).at_step(step, handed));
        (a.code, a.id.clone().unwrap_or_default(), a.next.clone())
    };
    let bad = (2, "call.invalid".to_string());
    let good = shown(&f);
    let mut v: Value = serde_json::from_str(&good).unwrap();
    v["more"] = 1.into();
    let more = v.to_string();
    let less = entry_without(&f, &["name", "root", "confirmed", "url"]).to_string();
    for s in [&more, &less, "no json"] {
        let a = call("prepare", "acme", &[("shown", s)]);
        assert_eq!((a.0, a.1), bad, "{s}");
    }
    let a = call("prepare", "acme", &[]);
    assert_eq!((a.0, a.1), bad);
    assert_eq!(call("prepare", "acme", &[("shown", &good)]).0, 0);
    v.as_object_mut().unwrap().remove("more");
    for (k, other) in [
        ("url", Value::from("https://lists.other.example/tuf/")),
        (
            "registries",
            serde_json::json!(["registry.acme.example/other/"]),
        ),
        ("modulePrefix", "acmo-".into()),
        ("moduleKeys", serde_json::json!([])),
        ("rootSha256", "0".repeat(64).into()),
    ] {
        let mut v = v.clone();
        v[k] = other;
        let a = call("prepare", "acme", &[("shown", &v.to_string())]);
        assert_eq!((a.0, a.1.as_str()), (8, "confirm.mismatch"), "{k}");
        assert!(a.2.contains("remove-cert --name acme"), "{}", a.2);
    }
    // The proxy comes first at the last step, with and without the values.
    for handed in [&[("shown", good.as_str())][..], &[]] {
        let a = call("commit", "acme", handed);
        assert_eq!((a.0, a.1.as_str()), (3, "admin.not_approved"));
    }
    // The line of the log: its form, and nothing written for a wrong call.
    let before = confirm_lines(&f).len();
    let e = ("error", "start.in_stage");
    for handed in [
        &[e][..],
        &[("exit", "0"), e],
        &[("exit", "x"), e],
        &[("exit", "256"), e],
        &[("exit", "10")],
        &[("exit", "10"), ("error", "two words")],
        &[("exit", "10"), e, ("shown", &good)],
    ] {
        let a = call("log", "acme", handed);
        assert_eq!((a.0, a.1), bad, "{handed:?}");
    }
    let a = call("prepare", "acme", &[("shown", &good), ("exit", "10")]);
    assert_eq!((a.0, a.1), bad);
    let ok = &[("exit", "10"), e][..];
    assert_eq!(call("log", "A", ok).0, 2);
    assert_eq!(confirm_lines(&f).len(), before);
    let mut long = req("confirm-cert", &[("--name", "acme"), ("--more", "x")]).at_step("log", ok);
    long.positional = vec!["y".into()];
    assert_eq!(shared.handle(long).code, 0);
    shared.proxy_down.store(true, SeqCst);
    assert_eq!(call("log", "acme", ok).0, 0);
    shared.proxy_down.store(false, SeqCst);
    let lines = confirm_lines(&f);
    assert_eq!(lines.len(), before + 2);
    assert_eq!(lines[before]["detail"]["proxyTrusts"], false);
    assert_eq!(
        lines[before]["args"],
        serde_json::json!({"name": "acme"}),
        "only the name"
    );
    assert!(lines[before + 1]["detail"]["proxyTrusts"].is_null());
    only_noted(&f, &h, "at the command socket");
}

#[test]
fn an_unfinished_confirmation_is_always_in_the_log() {
    use std::sync::atomic::Ordering::SeqCst;
    let causes: [(&str, &str, Tamper); 3] = [
        ("stage", "start.in_stage", |h, r, a| {
            if a.is_none() && r.is_step("commit") {
                h.shared.ready.store(false, SeqCst);
            }
        }),
        ("halt", "clock.backwards", |h, r, a| {
            if a.is_none() && r.is_step("commit") {
                *h.shared.halted.lock().unwrap() = Some(named_case());
            }
        }),
        // The operation lock stays taken, also while the line is written.
        ("busy", "ctl.busy", |h, r, a| {
            if a.is_none() && r.is_step("commit") {
                std::mem::forget(h.shared.ctl.try_lock().unwrap());
            }
        }),
    ];
    for (tag, id, tamper) in causes {
        let (f, shared, repo) = started(&format!("confirm-log-{tag}"));
        let mut h = host(&f, &shared, &repo.root);
        let confirm = req("confirm-cert", &[("--name", "acme")]);
        note_and_type(&h, &repo.root);
        if tag == "stage" {
            // The same refusal within the hour before: later ones are only counted.
            shared.ready.store(false, SeqCst);
            assert_eq!(controld::hostcmd::run(&h, &confirm).code, 5);
            shared.ready.store(true, SeqCst);
        }
        h.tamper = Some(tamper);
        let a = controld::hostcmd::run(&h, &confirm);
        assert_eq!((a.code, a.id.as_deref()), (10, Some(id)), "{a:?}");
        let with_state = || {
            let mut l = confirm_lines(&f);
            let last = l.last().unwrap().clone();
            l.retain(|l| l["detail"].get("proxyTrusts").is_some());
            assert_eq!(l.last(), Some(&last), "{tag}: the line comes last");
            assert_eq!(
                last["detail"],
                serde_json::json!({"name": "acme", "proxyTrusts": true})
            );
            assert_eq!(last["error"], id, "{tag}");
            (l.len(), last["exit"].as_i64().unwrap())
        };
        assert_eq!(with_state(), (1, 10), "{tag}");
        if tag == "stage" {
            // Refused once more: counted, and still a line that shows what holds.
            h.tamper = None;
            assert_eq!(controld::hostcmd::run(&h, &confirm).code, 5);
            assert_eq!(with_state(), (2, 5));
        }
    }
}

#[test]
fn a_good_confirmation_writes_no_extra_line_and_names_missing_keys() {
    let (f, shared, repo) = started("confirm-good");
    let h = host(&f, &shared, &repo.root);
    let mut add = add_req(REGISTRY, &repo.root);
    add.options.remove("--module-key");
    let a = controld::hostcmd::run(&h, &add);
    assert_eq!(a.code, 0, "{a:?}");
    h.typed.borrow_mut().push("acme".into());
    let a = controld::hostcmd::run(&h, &req("confirm-cert", &[("--name", "acme")]));
    assert_eq!(a.code, 0, "{a:?}");
    let asked = h.asked.borrow().join("");
    assert!(
        asked.contains("module keys     none (no packages from this list)"),
        "{asked}"
    );
    let lines = confirm_lines(&f);
    let exits: Vec<_> = lines.iter().map(|l| l["exit"].as_i64()).collect();
    assert_eq!(exits, [Some(0); 3], "{lines:#?}");
    assert!(lines
        .iter()
        .all(|l| l["detail"].get("proxyTrusts").is_none()));
}

#[test]
fn commits_straight_at_the_command_socket_change_nothing() {
    let (f, shared, repo) = started("commits-at-ctl-socket");
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    // reset-state: no rest, no reset at the proxy.
    let id = "0123456789abcdef0123456789abcdef";
    let a =
        shared.handle(req("reset-state", &[("--confirm", "")]).at_step("commit", &[("id", id)]));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("admin.not_approved")),
        "{a:?}"
    );
    assert!(shared.halt().is_none());
    assert!(f.ctl("start.yaml").exists());
    // remove-cert: the proxy still holds the list.
    let h = host(&f, &shared, &repo.root);
    assert_eq!(
        controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root)).code,
        0
    );
    h.typed.borrow_mut().push("acme\n".into());
    assert_eq!(
        controld::hostcmd::run(&h, &req("confirm-cert", &[("--name", "acme")])).code,
        0
    );
    let a = shared.handle(
        req("remove-cert", &[("--name", "acme"), ("--confirm", "")]).at_step("commit", &[]),
    );
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("admin.not_approved")),
        "{a:?}"
    );
    assert!(proxy.trust().lists.contains_key("acme"));
    assert!(f.ctl("trust/lists/acme").exists());
}

#[test]
fn two_reset_calls_at_once_take_turns_at_the_lock() {
    let mut seen = std::collections::BTreeMap::<String, u32>::new();
    for round in 0..12 {
        let (f, shared, _) = started(&format!("reset-lock-{round}"));
        halt_without_data(&f, &shared);
        let second = if round % 2 == 0 {
            req("reset-state", &[("--confirm", "")])
        } else {
            req("reset-state", &[("--abort", "")])
        };
        let gate = std::sync::Barrier::new(2);
        let (a, b) = std::thread::scope(|s| {
            let x = s.spawn(|| {
                let mut h = host(&f, &shared, b"");
                h.restart_with = Some(restarted_controller);
                gate.wait();
                controld::hostcmd::run(&h, &req("reset-state", &[("--confirm", "")]))
            });
            let y = s.spawn(|| {
                let mut h = host(&f, &shared, b"");
                h.restart_with = Some(restarted_controller);
                gate.wait();
                controld::hostcmd::run(&h, &second)
            });
            (x.join().unwrap(), y.join().unwrap())
        });
        let l = f.proxyd.as_ref().unwrap().proxy.latch();
        let (discarded, unused) =
            controld::reset::set_aside_names(&f.dir.join("state").join("ctl"));
        let what = format!(
            "{:?} {:?} | {:?} {:?} | ready={} reset={} discarded={} unused={}",
            a.code,
            a.id,
            b.code,
            b.id,
            l.ready,
            l.reset.is_some(),
            discarded.len(),
            unused.len()
        );
        // Never both inside, never a broken half: no reset left at the proxy, at most one
        // directory set aside, nothing moved to ctl.unused-….
        assert!(a.code != 1 && b.code != 1, "{what}");
        assert!(!(a.code == 5 && b.code == 5), "{what}");
        assert!(
            l.reset.is_none() && discarded.len() <= 1 && unused.is_empty(),
            "{what}"
        );
        // A confirm that ran set the state aside; otherwise nothing changed.
        let confirmed = (a.code == 0) || (round % 2 == 0 && b.code == 0);
        assert_eq!(confirmed, discarded.len() == 1, "{what}");
        assert_eq!(confirmed, !l.ready, "{what}");
        *seen
            .entry(format!("{} {:?} | {} {:?}", a.code, a.id, b.code, b.id))
            .or_default() += 1;
    }
    eprintln!("{seen:?}");
}

#[test]
fn admin_commands_turned_away_by_the_gate_end_with_exit_5() {
    let (f, shared, repo) = started("admin-busy");
    let mut h = host(&f, &shared, b"");
    h.admin_busy = true;
    let mut r = req("invite", &[("--tenant", "dev")]);
    r.positional = vec!["bob".into()];
    let a = controld::hostcmd::run(&h, &r);
    assert_eq!((a.code, a.id.as_deref()), (5, Some("reset.busy")), "{a:?}");
    let mut h = host(&f, &shared, &repo.root);
    h.admin_busy = true;
    let a = controld::hostcmd::run(&h, &add_req(REGISTRY, &repo.root));
    assert_eq!((a.code, a.id.as_deref()), (5, Some("reset.busy")), "{a:?}");
    assert!(!f.ctl("trust/lists/acme").exists());
}

// ------------------------------------------------- a fixed choice before ready

/// Removes the containers of the base set and the data volumes, as the person would.
fn remove_base_and_data(f: &Fakes) {
    let mut w = f.w();
    w.view
        .containers
        .retain(|c| !c.name.starts_with("i3cm-basis-"));
    w.view
        .volumes
        .retain(|v| !["i3cm_pgdata", "i3cm_modules", "i3cm_data"].contains(&v.name.as_str()));
}

/// The directory of the state as PID 1 lays it out after a reset.
fn fresh_ctl(f: &Fakes) {
    use std::os::unix::fs::DirBuilderExt;
    let dir = f.dir.join("state").join("ctl");
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    }
}

#[test]
fn a_first_start_that_broke_off_never_becomes_ready_with_a_mixed_state() {
    for (abort, change) in [
        ("S5", "raised"),
        ("S5", "struck"),
        ("S5", "withdrawn"),
        ("S4", "raised"),
        ("S4", "withdrawn"),
    ] {
        let tag = format!("broken-first-start-{abort}-{change}");
        let mut f = Fakes::with_real_proxy(&tag);
        if abort == "S5" {
            f.w().kernel_start_fails = true;
        } else {
            f.w().fail_create.insert("i3cm-basis-db".into());
        }
        let mut c = Ctl::new(f.config());
        assert!(c.run().is_err(), "{tag}");
        drop(c);
        f.w().kernel_start_fails = false;
        match change {
            "raised" => {
                f.repo.files.insert(
                    "releases/2026.12.json".into(),
                    common::release_file("2026.12", 4, &[], false),
                );
            }
            "struck" => {
                f.repo.files.remove("releases/2026.12.json");
            }
            _ => {
                f.repo.files.insert(
                    "releases/2026.12.json".into(),
                    common::release_file("2026.12", 4, &[], true),
                );
            }
        }
        f.repo.publish(2);
        let mut c = Ctl::new(f.config());
        let e = c.run().unwrap_err();
        let want = if change == "withdrawn" {
            "release.withdrawn"
        } else {
            "release.gone"
        };
        assert_eq!(e.code(), want, "{tag}: {e}\n{:#?}", f.lines());
        let controld::stop::Stop::Waiting { next, .. } = &e else {
            panic!("{tag}: not waiting: {e}");
        };
        assert!(
            next.contains("reset-state --confirm")
                && next.contains("i3cm_pgdata")
                && next.contains("up --restore"),
            "{tag}: {next}"
        );
        let log = controld::state::StageLog::read(&f.ctl("stage.json")).unwrap();
        assert!(!log.ready && !log.done("S6"), "{tag}: {log:?}");
        let proxy = &f.proxyd.as_ref().unwrap().proxy;
        assert_eq!(proxy.latch().release.serial, 3, "{tag}: the choice holds");
        assert!(!proxy.latch().ready);
        // The way out with the person: while data volumes exist, the proxy refuses.
        let shared = Shared::new(
            f.config(),
            Arc::new(Mutex::new(c)),
            Arc::new(AtomicBool::new(false)),
        );
        let mut h = host(&f, &shared, b"");
        h.restart_with = Some(restarted_controller);
        let reset = req("reset-state", &[("--confirm", "")]);
        let a = controld::hostcmd::run(&h, &reset);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (3, Some("reset.data_present")),
            "{tag}: {a:?}"
        );
        remove_base_and_data(&f);
        let a = controld::hostcmd::run(&h, &reset);
        assert_eq!(a.code, 0, "{tag}: {a:?}");
        assert!(!f.ctl("start.yaml").exists());
        // The new start chooses freely.
        fresh_ctl(&f);
        let mut c = Ctl::new(f.config());
        match change {
            "raised" => {
                c.run()
                    .unwrap_or_else(|e| panic!("{tag}: {e}\n{:#?}", f.lines()));
                assert_eq!(proxy.latch().release.serial, 4, "{tag}");
            }
            _ => {
                let e = c.run().unwrap_err();
                assert_eq!(e.code(), "start.no_release", "{tag}: {e}");
            }
        }
    }
}

#[test]
fn a_package_of_the_same_version_with_another_checksum_is_put_anew() {
    let f = Fakes::with_real_proxy("package-same-version-new-sha");
    f.w().kernel_start_fails = true;
    let mut c = Ctl::new(f.config());
    assert!(c.run().is_err());
    drop(c);
    f.w().kernel_start_fails = false;
    // The log names the package of the same version with another checksum, under this choice.
    let path = f.ctl("stage.json");
    let mut log = controld::state::StageLog::read(&path).unwrap();
    log.packages = vec![format!("base-mail-1.4.0.tar.gz@sha256:{}", "0".repeat(64))];
    log.packages_for = Some("2026.12 3".into());
    log.write(&path).unwrap();
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(f.w().installed, ["base-mail-1.4.0.tar.gz"]);
    let log = controld::state::StageLog::read(&path).unwrap();
    assert_eq!(log.packages.len(), 1);
    assert!(!log.packages[0].ends_with(&"0".repeat(64)), "{log:?}");
}
