//! One run of the controller: the start stages S0 to S10 of this build stage (without S8,
//! the first desired state) and, once the instance was ready before, the short way back to
//! "ready" after a restart of the container.
//!
//! Every stage has the same form: check the precondition, read what exists, do only what is
//! missing, check the postcondition, write the entry in `stage.json`.

use crate::basis::{self, BaseSet, Images, Inputs, Member};
use crate::config::{ensure_dir, Config};
use crate::files::{self, read_optional, write_state};
use crate::kernel::{Kernel, TokenState};
use crate::names::FileName;
use crate::runtime::{basis_labels, Probe, Proxy};
use crate::state::{
    Issued, IssuedToken, Lock, Operation, StageLog, StartArgs, StartYaml, BACKEND, SINGLE,
};
use crate::stop::Stop;
use policy::archive::{build_archive, ArchiveTarget};
use policy::template::FreeValues;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use trustcheck::files::{parse_target_file, ReleaseTarget, TargetFile};
use tuf::lists::OrgNames;
use tuf::TrustedView;

/// UID of PostgreSQL in its image: owner of the database password files.
pub const POSTGRES_UID: u32 = 999;
/// Largest output read from a one-shot container.
pub const ONE_SHOT_OUTPUT: usize = 16 * 1024;
/// Lines asked for from the log of a one-shot container.
pub const ONE_SHOT_TAIL: u64 = 10_000;
/// Grace period when the kernel is stopped for a restart.
pub const KERNEL_STOP_GRACE: u64 = 30;
/// One start of a container: its id and `State.StartedAt`.
type ContainerStart = (String, String);
/// Grace period of the UI when it follows a restart of the kernel (it keeps no data).
pub const UI_STOP_GRACE: u64 = 5;

/// The networks of the base set: suffix and whether it is internal.
pub const NETWORKS: [(&str, bool); 4] = [
    ("db", true),
    ("basis", false),
    ("ctl", true),
    ("relay", true),
];
/// How often the list is fetched.
pub const LIST_PERIOD: Duration = Duration::from_secs(3600);
/// The volumes of the base set the controller creates (by suffix after the prefix).
pub const VOLUMES: [&str; 5] = ["_pgdata", "_modules", "_data", "_pkg", "-basis-secret"];
/// The volumes that hold data.
pub const DATA_VOLUMES: [&str; 3] = policy::state::DATA_VOLUME_SUFFIXES;
/// Deadline of the question to the proxy whether the instance is ready.
pub const PROXY_DEADLINE: Duration = Duration::from_secs(10);
/// The stages of this build stage, in order (without S8), as the output names them:
///
/// - S0 Checks: state directories, lock, the runtime (version, without root), a begun
///   reset, the start arguments against `start.yaml`, the data volumes against the proxy's
///   ready flag;
/// - S1 List: the signed list, and the release chosen for this version (or the one the
///   proxy holds);
/// - S2 Images: the images of the choice, present or pulled by digest;
/// - S3 Database password, S4 Database: the secret and the data volumes, then `db`;
/// - S5 Kernel: `kernel` (and `ui`) of the base set, healthy;
/// - S6 Packages: the packages of the choice installed in the kernel (only before ready);
/// - S7 Tenant and person: the first tenant and the person who started the instance;
/// - S9 Clean-up: images no choice names any more;
/// - S10 Invitation: the invitation link, then "ready" at the proxy.
pub const STAGES: [&str; 10] = ["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S9", "S10"];

/// What the start waits with, and the number of the stage that waited (none outside a stage).
/// The controller and its command handler share it: the commands read it without the
/// operation lock, which a running pass holds.
pub type WaitState = Arc<Mutex<Option<(Option<u32>, Stop)>>>;

/// Whether the commands name this stop as the wait of the start. Not `proxy.unavailable`
/// (an answer of its own) and not `reset.finishing` (the controller rests with it).
pub fn is_wait(e: &Stop) -> bool {
    matches!(e, Stop::Waiting { code, .. }
        if !matches!(*code, "proxy.unavailable" | "reset.finishing"))
}

/// The controller during one run.
pub struct Ctl {
    /// Configuration.
    pub cfg: Config,
    /// The proxy.
    pub proxy: Proxy,
    /// The code the last run waits with (a missing prerequisite), until a run passes again.
    pub waiting: Option<&'static str>,
    /// The wait the commands name, from the end of the stage that waited until the same
    /// stage ends `ok` in a later run. Apart from `waiting`, which every run empties at its
    /// begin and which only a holder of the operation lock (`reset-state`) reads.
    pub wait_state: WaitState,
    /// The starts of kernel and UI (id, `StartedAt`) last seen fitting together.
    ui_seen: std::sync::Mutex<Option<(ContainerStart, ContainerStart)>>,
    lock: Option<Lock>,
    /// `start.yaml`, once read or written.
    pub yaml: Option<StartYaml>,
    /// `stage.json`.
    pub log: StageLog,
    /// What the runtime is.
    pub probe: Option<Probe>,
    /// The verified list.
    pub view: Option<TrustedView>,
    /// Names of the list.
    pub org: Option<OrgNames>,
    /// The notices about the own container (restart rule, hardening) were given.
    pub self_noticed: bool,
    /// The list's copy of the chosen release, only when it is the very one the proxy holds
    /// (same set and serial): packages and versions for display.
    pub release: Option<ReleaseTarget>,
    /// The choice of the proxy (`GET /i3cm/trust`): the only source to render from.
    pub choice: Option<tuf::proxy::ChosenRelease>,
    /// The previous choice of the proxy.
    pub previous_choice: Option<tuf::proxy::ChosenRelease>,
    /// Image references of the base set.
    pub images: Images,
    /// An operation that was open when the run began.
    pub open_op: Option<Operation>,
    /// Members whose drift was reported by the reconcile already.
    pub drift_seen: std::collections::BTreeSet<String>,
    /// Why the reconcile last left the base set alone, once reported.
    pub skip_reported: Option<String>,
    /// This process counted its run in `stage.json`.
    counted: bool,
    /// The code and release last reported about the chosen release (once per change).
    release_reported: Option<(String, String)>,
    /// A release the list names that the proxy refused without approval ("set serial").
    pub release_newer: Option<String>,
    /// When this process last fetched the list (S1 is repeated only after the period of
    /// the list fetch).
    list_fetched: Option<Instant>,
    /// `ready` as the proxy told it at the begin of this run (`GET /i3cm/self`); never read
    /// from `stage.json`.
    pub proxy_ready: bool,
    /// The proxy answered with `ready` at least once in this process (the quiet period at
    /// the begin of the process is over then).
    pub proxy_answered: bool,
    /// When this process began.
    pub born: Instant,
    /// The notice that Docker rootless checks no signatures was given in this process.
    pub runtime_noticed: bool,
}

/// How a member of the base set was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ensured {
    /// Created now.
    Created,
    /// There, same hash.
    Present,
    /// There, different hash: drift, reported and left alone.
    Drift,
}

fn now_text(cfg: &Config) -> String {
    files::format_time(cfg.now())
}

/// An image of the choice that is neither local nor to be pulled: the stage waits, running
/// containers stay; the person loads the image with the runtime.
fn not_available(role: &str, name: &str, digest: &str, why: &str) -> Stop {
    Stop::waiting(
        "image.not_available",
        format!("the image of {role} {name}@{digest} is neither present nor to be pulled ({why})"),
        format!(
            "load it with the runtime: <runtime> pull {name}@{digest}; the start goes on by itself"
        ),
    )
}

fn tuf_stop(e: tuf::Error) -> Stop {
    Stop::failed(e.code, e.detail)
}

/// Whether version `v` lies within `min ..= max`.
pub fn version_in(v: &str, min: &str, max: &str) -> bool {
    policy::release::admits(min, max, v)
}

/// The release S1 chooses: the highest `serial` that is not withdrawn and whose
/// `start.min <= version <= start.max`.
pub fn choose_release(view: &TrustedView, version: &str) -> Option<ReleaseTarget> {
    let all = valid_releases(view);
    let candidates: Vec<policy::release::Candidate> = all
        .iter()
        .map(|r| policy::release::Candidate {
            set: &r.set,
            serial: r.serial,
            withdrawn: r.withdrawn,
            start: Some((r.start.min.as_str(), r.start.max.as_str())),
        })
        .collect();
    let set = policy::release::choose(&candidates, version)?.to_string();
    all.into_iter().find(|r| r.set == set)
}

/// The releases of a verified state whose references hold (a release that names a missing,
/// withdrawn or wrong target is not a release); none at all if two share a serial.
pub fn valid_releases(view: &TrustedView) -> Vec<ReleaseTarget> {
    let parsed: std::collections::BTreeMap<String, TargetFile> = view
        .files
        .iter()
        .filter_map(|(p, b)| parse_target_file(p, b).ok().map(|t| (p.clone(), t)))
        .collect();
    let releases: Vec<(&String, &ReleaseTarget)> = parsed
        .iter()
        .filter_map(|(p, t)| match t {
            TargetFile::Release(r) => Some((p, r)),
            _ => None,
        })
        .collect();
    if trustcheck::files::check_serials(releases.iter().map(|(p, r)| (p.as_str(), r.serial)))
        .is_err()
    {
        return Vec::new();
    }
    releases
        .into_iter()
        .filter(|(p, r)| trustcheck::files::check_release(p, r, &parsed).is_ok())
        .map(|(_, r)| r.clone())
        .collect()
}

/// A release by its set.
pub fn release_by_set(view: &TrustedView, set: &str) -> Option<ReleaseTarget> {
    valid_releases(view).into_iter().find(|r| r.set == set)
}

/// The start token in the output of `init-tenant` (JSON with `token`).
pub fn token_from_init(out: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(out).ok()?;
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    let v: serde_json::Value = serde_json::from_str(text.get(start..=end)?).ok()?;
    v["token"].as_str().map(str::to_string)
}

/// The first non-empty line of an output.
pub fn first_line(out: &[u8]) -> Option<String> {
    String::from_utf8_lossy(out)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

/// A token as a file holds it: not empty, printable, no white space.
pub fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 4096 && t.bytes().all(|c| c.is_ascii_graphic())
}

/// The invitation link in the output of `invite`: only a line with `#invite=` counts (an
/// error message of the kernel is never taken for a link).
pub fn link_from_invite(out: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(out).to_string();
    text.lines()
        .map(str::trim)
        .find(|l| l.contains("#invite="))
        .filter(|l| l.bytes().all(|c| c.is_ascii_graphic()))
        .map(str::to_string)
}

/// File name of the invitation link of a tenant and login below `ctl/secrets/`.
pub fn invite_file(tenant: &str, login: &str) -> Result<FileName, Stop> {
    let (t, l) = (
        crate::names::person_part(tenant)?,
        crate::names::person_part(login)?,
    );
    FileName::new(format!("invite-{t}-{l}.txt"))
}

/// File name of the start token of a tenant below `ctl/secrets/`.
pub fn bootstrap_file(tenant: &str) -> Result<FileName, Stop> {
    FileName::new(format!(
        "bootstrap-{}.token",
        crate::names::person_part(tenant)?
    ))
}

impl Ctl {
    /// A controller for one run.
    pub fn new(cfg: Config) -> Ctl {
        let proxy = Proxy::new(&cfg.paths.proxy_socket());
        Ctl {
            cfg,
            proxy,
            lock: None,
            yaml: None,
            log: StageLog::default(),
            probe: None,
            view: None,
            org: None,
            self_noticed: false,
            runtime_noticed: false,
            release: None,
            choice: None,
            previous_choice: None,
            images: Images::default(),
            open_op: None,
            drift_seen: Default::default(),
            skip_reported: None,
            counted: false,
            release_reported: None,
            release_newer: None,
            waiting: None,
            wait_state: Default::default(),
            ui_seen: Default::default(),
            list_fetched: None,
            proxy_ready: false,
            proxy_answered: false,
            born: Instant::now(),
        }
    }

    /// Gives the lock file up (the controller ends).
    pub fn release_lock(&mut self) {
        self.lock = None;
    }

    /// `start.yaml` as read in S0.
    pub fn yaml(&self) -> &StartYaml {
        self.yaml.as_ref().expect("start.yaml is read in S0")
    }

    /// The instance prefix.
    pub fn prefix(&self) -> String {
        self.inputs().prefix()
    }

    /// The rendering inputs.
    pub fn inputs(&self) -> Inputs {
        let features = self
            .choice
            .as_ref()
            .map(|r| r.features.clone())
            .unwrap_or_default();
        let kind = self
            .probe
            .as_ref()
            .map(Probe::kind)
            .unwrap_or(policy::state::RuntimeKind::Podman);
        Inputs::new(self.yaml(), kind, &features)
    }

    /// The kernel client.
    pub fn kernel(&self) -> Kernel {
        let addr =
            self.cfg.kernel.clone().unwrap_or_else(|| {
                format!("{}-basis-kernel:{}", self.prefix(), crate::kernel::PORT)
            });
        Kernel::new(&addr)
    }

    fn password(&self) -> Result<String, Stop> {
        let p = self.cfg.paths.secret("db-password");
        let Some(b) = read_optional(&p)? else {
            return Err(Stop::failed(
                "state.password_missing",
                "the database password is missing",
            ));
        };
        let s = String::from_utf8(b).unwrap_or_default();
        if s.len() != 32 || !s.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return Err(files::unknown_format(&p, "not 32 characters [A-Za-z0-9]"));
        }
        Ok(s)
    }

    /// Runs `f` with the base set.
    pub fn with_base<T>(&self, f: impl FnOnce(&BaseSet<'_>) -> T) -> Result<T, Stop> {
        let inputs = self.inputs();
        let pw = self.password()?;
        let b = BaseSet {
            inputs: &inputs,
            images: &self.images,
            yaml: self.yaml(),
            password: &pw,
        };
        Ok(f(&b))
    }

    /// Renders a member of the base set as it has to be now: the body of its create and the
    /// hash. The kernel of a single-user instance carries the subnet of `P-basis`, read from
    /// the runtime each time.
    pub fn render_member(&self, m: Member) -> Result<(policy::ContainerSpec, String), Stop> {
        let mut inputs = self.inputs();
        if m == Member::Kernel && inputs.mode == crate::state::SINGLE {
            inputs.basis_subnet = self
                .proxy
                .network_subnet(&format!("{}-basis", inputs.prefix()))?;
        }
        let pw = self.password()?;
        BaseSet {
            inputs: &inputs,
            images: &self.images,
            yaml: self.yaml(),
            password: &pw,
        }
        .render(m)
        .map_err(|d| Stop::failed("template.render", format!("{}: {}", d.code, d.detail)))
    }

    /// Renders free values to the body of a create.
    pub fn render(&self, f: &FreeValues) -> Result<policy::ContainerSpec, Stop> {
        basis::render(&self.inputs(), f)
            .map(|(s, _)| s)
            .map_err(|d| Stop::failed("template.render", format!("{}: {}", d.code, d.detail)))
    }

    fn sleep(&self, d: Duration) {
        if !d.is_zero() {
            std::thread::sleep(d);
        }
    }

    // ---------------------------------------------------------------- one-shots, helpers

    /// Runs a one-shot container: create, start, wait for its end, read its output once
    /// (at most 16 KiB), delete it. Returns the exit code and the output.
    pub fn one_shot(&self, f: FreeValues) -> Result<(i64, Vec<u8>), Stop> {
        let name = basis::one_shot_name(&self.prefix(), f.role);
        let spec = self.render(&f)?;
        self.proxy.create(&name, &spec)?;
        let res = (|| {
            self.proxy.start(&name)?;
            let deadline = Instant::now() + self.cfg.times.one_shot;
            let st = loop {
                match self.proxy.state(&name)? {
                    Some(s) if s.status == "exited" || s.status == "dead" => break s,
                    None => {
                        return Err(Stop::failed("oneshot.vanished", format!("{name} is gone")))
                    }
                    _ => {}
                }
                if Instant::now() >= deadline {
                    let _ = self.proxy.stop(&name, 10);
                    return Err(Stop::failed(
                        "oneshot.timeout",
                        format!("{name} did not end"),
                    ));
                }
                self.sleep(self.cfg.times.poll);
            };
            let mut out = self.proxy.logs(&name, ONE_SHOT_TAIL)?;
            out.truncate(ONE_SHOT_OUTPUT);
            Ok((st.exit_code, out))
        })();
        let _ = self.proxy.remove(&name);
        res
    }

    /// Writes files into a volume through a never started helper (`secret` or `pkg`):
    /// one archive per file, then the helper is deleted.
    pub fn with_helper(
        &self,
        f: FreeValues,
        target: ArchiveTarget,
        files: &[(&str, u32, u32, &[u8])],
    ) -> Result<(), Stop> {
        let name = basis::one_shot_name(&self.prefix(), f.role);
        let spec = self.render(&f)?;
        self.proxy.create(&name, &spec)?;
        let res = files.iter().try_for_each(|(file, mode, uid, content)| {
            let tar = build_archive(file, *mode, *uid, *uid, content);
            self.proxy.put_archive(&name, target.path(), &tar)
        });
        let rm = self.proxy.remove(&name);
        res.and(rm)
    }

    /// Creates a member of the base set if it is missing and starts it unless `stop-all` is
    /// in force. A member whose hash differs is drift: it is left as it is (and started).
    pub fn ensure_member(&self, m: Member) -> Result<Ensured, Stop> {
        let (spec, hash) = self.render_member(m)?;
        let name = m.name(&self.prefix());
        let containers = self.proxy.containers()?;
        let found = containers.iter().find(|c| c.name == name);
        let ensured = match found {
            None => {
                self.proxy.create(&name, &spec)?;
                Ensured::Created
            }
            Some(c) if c.label(policy::names::LABEL_SPEC) == Some(hash.as_str()) => {
                Ensured::Present
            }
            Some(_) => Ensured::Drift,
        };
        if !self.yaml().stopped {
            let running = found.is_some_and(|c| c.state == "running");
            if !running {
                self.proxy.start(&name)?;
            }
        }
        Ok(ensured)
    }

    /// [`Ctl::ensure_member`] with a notice for drift.
    pub fn ensure_reported(&self, m: Member) -> Result<Ensured, Stop> {
        let e = self.ensure_member(m)?;
        if e == Ensured::Drift {
            self.drift_notice(m);
        }
        Ok(e)
    }

    /// The notice for drift of a member. A container whose image neither the choice nor
    /// the previous choice names is never replaced: the notice says so.
    pub fn drift_notice(&self, m: Member) {
        let name = m.name(&self.prefix());
        let text = match self.container_image(&name) {
            Some(image) if !self.in_choices(&image) => format!(
                "{name} carries {image}, which neither the chosen release {} nor the previous \
                 one names; repair does not replace it",
                self.choice.as_ref().map(|c| c.set.as_str()).unwrap_or("-")
            ),
            _ => format!(
                "{name} differs from its template; it is left as it is (repair replaces it)"
            ),
        };
        self.cfg.out.notice("basis.drift", &text);
    }

    /// The image a container was created with (`Config.Image`), if it can be read.
    pub fn container_image(&self, name: &str) -> Option<String> {
        self.proxy
            .inspect(name)
            .ok()
            .flatten()
            .and_then(|v| v["Config"]["Image"].as_str().map(str::to_string))
    }

    /// Whether the choice or the previous choice of the proxy names the image reference.
    pub fn in_choices(&self, reference: &str) -> bool {
        [&self.choice, &self.previous_choice]
            .iter()
            .any(|c| c.as_ref().is_some_and(|c| c.names(reference)))
    }

    /// Waits until the kernel answers `/health`.
    pub fn wait_kernel(&self) -> Result<(), Stop> {
        let k = self.kernel();
        let deadline = Instant::now() + self.cfg.times.healthy;
        loop {
            if k.healthy() {
                self.renew_ui();
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Stop::failed_with(
                    "kernel.unavailable",
                    "the kernel did not answer /health in time",
                    6,
                ));
            }
            self.sleep(self.cfg.times.poll);
        }
    }

    /// Restarts the UI if the kernel was started after it. The UI looks the kernel's address
    /// up once, when it starts, and a runtime may give a started container a new address
    /// (Podman does): without this the UI answers 502 from then on. A failure is only
    /// reported; the next pass of the reconcile tries again or starts the stopped UI.
    pub(crate) fn renew_ui(&self) {
        let prefix = self.prefix();
        let kernel = Member::Kernel.name(&prefix);
        let ui = Member::Ui.name(&prefix);
        match self.renew_ui_of(&kernel, &ui) {
            Ok(false) => {}
            Ok(true) => self.cfg.out.notice(
                "ui.restarted",
                &format!("{ui} was restarted, because {kernel} was started after it"),
            ),
            Err(e) => self.cfg.out.notice(
                e.code(),
                &format!(
                    "{ui} could not be restarted after {kernel} ({}); tried again in the next pass",
                    e.detail()
                ),
            ),
        }
    }

    fn renew_ui_of(&self, kernel: &str, ui: &str) -> Result<bool, Stop> {
        // One start of a container: its id and its start time.
        let start_of = |v: &serde_json::Value| -> Option<ContainerStart> {
            (v["State"]["Status"].as_str() == Some("running")).then(|| {
                let text = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
                (text(&v["Id"]), text(&v["State"]["StartedAt"]))
            })
        };
        let (Some(k), Some(u)) = (self.proxy.inspect(kernel)?, self.proxy.inspect(ui)?) else {
            return Ok(false);
        };
        let (Some(ks), Some(us)) = (start_of(&k), start_of(&u)) else {
            return Ok(false);
        };
        let mut seen = self.ui_seen.lock().unwrap_or_else(|p| p.into_inner());
        let stale = match seen.as_ref() {
            Some((k0, _)) if *k0 == ks => false,
            Some((_, u0)) if *u0 == us => true,
            // The first look of this process, or both were started since the last one: only
            // here the times decide, because the clock of the host may have been set back.
            _ => match (
                trustcheck::time::parse_runtime(&ks.1),
                trustcheck::time::parse_runtime(&us.1),
            ) {
                (Some(tk), Some(tu)) => tk > tu,
                _ => false,
            },
        };
        if !stale {
            *seen = Some((ks, us));
            return Ok(false);
        }
        // An image neither choice names would be refused at the start: not stopped.
        if !self.in_choices(u["Config"]["Image"].as_str().unwrap_or("")) {
            return Ok(false);
        }
        self.proxy.stop(ui, UI_STOP_GRACE)?;
        if self.proxy.start(ui).is_err() {
            self.sleep(self.cfg.times.poll);
            self.proxy.start(ui)?;
        }
        if let Some(us) = self.proxy.inspect(ui)?.as_ref().and_then(start_of) {
            *seen = Some((ks, us));
        }
        Ok(true)
    }

    // ---------------------------------------------------------------- the stage frame

    fn stage(
        &mut self,
        n: u32,
        text: &str,
        f: impl FnOnce(&mut Ctl) -> Result<(), Stop>,
    ) -> Result<(), Stop> {
        let id = format!("S{n}");
        self.cfg.out.stage(n, text);
        let was_done = self.log.done(&id);
        let started = now_text(&self.cfg);
        match f(self) {
            Ok(()) => {
                let mut w = self.wait_state.lock().unwrap_or_else(|p| p.into_inner());
                if w.as_ref().is_some_and(|(stage, _)| *stage == Some(n)) {
                    *w = None;
                }
                drop(w);
                // A stage that became `ok` inside (S0 catches stage.json up) keeps its entry.
                if !was_done && !self.log.done(&id) {
                    self.log.begin(&id, &started);
                    self.log.end(&id, &now_text(&self.cfg), "ok", None);
                    self.write_log()?;
                }
                Ok(())
            }
            Err(e) => {
                if let Stop::Waiting { code, .. } = &e {
                    self.waiting = Some(code);
                }
                if is_wait(&e) {
                    *self.wait_state.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some((Some(n), e.clone()));
                }
                let result = match e {
                    Stop::Halt { .. } => "halted",
                    _ => "failed",
                };
                // A stage that ended `ok` before, or became `ok` inside in this pass (S0
                // catches stage.json up), keeps that entry; the failure is in the line.
                // Without the lock (a second controller) nothing is written, and on
                // `state.ready_without_data` stage.json stays as it is.
                // Nor on a halt of the check of the data volumes on a ready instance (S0):
                // that halt writes no file of the state.
                let data_halt_on_ready = n == 0
                    && self.proxy_ready
                    && matches!(e.code(), "state.state_without_data" | "state.partial_data");
                if !was_done
                    && !self.log.done(&id)
                    && self.lock.is_some()
                    && e.code() != "state.ready_without_data"
                    && !data_halt_on_ready
                {
                    self.log.begin(&id, &started);
                    self.log
                        .end(&id, &now_text(&self.cfg), result, Some(e.code()));
                    let _ = self.write_log();
                }
                Err(e)
            }
        }
    }

    fn write_log(&self) -> Result<(), Stop> {
        self.log.write(&self.cfg.paths.ctl_file("stage.json"))
    }

    // ---------------------------------------------------------------- the run

    /// The containers and volumes of the instance as the proxy lists them (filtered by the
    /// label of the instance), in the form the functions of the policy take.
    pub fn instance_view(&self) -> Result<policy::state::RuntimeView, Stop> {
        let containers = self
            .proxy
            .containers()?
            .into_iter()
            .map(|c| policy::state::ContainerInfo {
                id: c.id,
                name: c.name,
                labels: c.labels,
                ..Default::default()
            })
            .collect();
        let volumes = self
            .proxy
            .volumes()?
            .into_iter()
            .map(|v| policy::state::VolumeInfo {
                name: v.name,
                labels: v.labels,
            })
            .collect();
        Ok(policy::state::RuntimeView {
            containers,
            volumes,
            ..Default::default()
        })
    }

    /// The instance name as a name of the policy.
    pub fn instance_name(&self) -> Result<policy::names::InstanceName, Stop> {
        let instance = match &self.yaml {
            Some(y) => y.instance.clone(),
            None => StartArgs::read(&self.cfg.paths.start_args())?.instance,
        };
        policy::names::InstanceName::new(&instance).map_err(|_| {
            files::unknown_format(&self.cfg.paths.start_args(), "invalid instance name")
        })
    }

    /// Whether something of the instance is created, by the rule of the policy that the
    /// proxy asks too: a container of the roles `db`, `kernel`, `ui` of the base set or a
    /// data volume, by name and label.
    fn created(&self) -> Result<bool, Stop> {
        Ok(self.instance_view()?.created(&self.instance_name()?))
    }

    /// The way out of `release.gone`, `release.withdrawn` and `basis.drift` before "ready",
    /// for messages: it names what is there, and claims nothing about the content of the
    /// volumes. On an instance the proxy holds as ready no line advises to remove data
    /// volumes (this way exists only before "ready").
    fn rebuild_remedy(&self) -> String {
        let (containers, volumes) = match (self.instance_view(), self.instance_name()) {
            (Ok(v), Ok(n)) => (v.instance_containers(&n), v.data_volumes(&n)),
            _ => (vec![], vec![]),
        };
        let list = |v: &[String]| {
            if v.is_empty() {
                "none".to_string()
            } else {
                v.join(", ")
            }
        };
        format!(
            "the proxy does not hold the instance as ready; containers of the instance: {}; \
             data volumes: {}. Removing them with the runtime discards their content, whatever \
             it is (after `up --restore` the restored data; the backup stays). Then run \
             `reset-state --confirm`",
            list(&containers),
            list(&volumes)
        )
    }

    /// One run: the stages up to "ready". Returns the address.
    pub fn run(&mut self) -> Result<String, Stop> {
        self.waiting = None;
        // "Before ready" is what the proxy says, at the begin of every run; without an answer
        // that carries `ready` no stage runs and nothing is created (proxy.unavailable).
        let (ready, _) = self.proxy.ready_of_proxy(PROXY_DEADLINE)?;
        self.proxy_ready = ready;
        self.proxy_answered = true;
        let stage_path = self.cfg.paths.ctl_file("stage.json");
        self.log = StageLog::read(&stage_path)?;
        self.log.format = 1;
        self.stage(0, "Checks", Ctl::s0)?;
        // Counted once per process, once the lock is held.
        if !self.counted {
            self.log.run += 1;
            self.counted = true;
        }
        self.write_log()?;
        self.stage(1, "List", Ctl::s1)?;
        self.stage(2, "Images", Ctl::s2)?;
        // S3 to S10 never run on an instance the proxy holds as ready.
        if self.proxy_ready {
            return self.resume();
        }
        // A drift before "ready" holds until reset-state: checked before anything is created
        // (S3 to S5 would create a missing container with the image of the choice on the old
        // data volumes).
        self.stage(3, "Database password", |c| {
            c.hold_basis_drift()?;
            c.s3()
        })?;
        self.stage(4, "Database", Ctl::s4)?;
        self.stage(5, "Kernel", Ctl::s5)?;
        self.stage(6, "Packages", Ctl::s6)?;
        self.stage(7, "Tenant and person", Ctl::s7)?;
        self.stage(9, "Clean-up", Ctl::s9)?;
        self.stage(10, "Invitation", Ctl::s10)?;
        Ok(self.yaml().address())
    }

    /// The way back to "ready" for an instance that was ready before: objects and
    /// members of the base set are checked and started; nothing of the start is repeated.
    fn resume(&mut self) -> Result<String, Stop> {
        self.stage(4, "Database", |c| {
            c.ensure_objects()?;
            // At every process start the proxy writes `trusted-keys` afresh.
            c.write_trusted_keys()?;
            c.ensure_reported(Member::Db).map(|_| ())
        })?;
        self.stage(5, "Kernel", |c| {
            c.s6_open_restart()?;
            let (repaired, finished) = c.continue_repair()?;
            if finished && !repaired.is_empty() {
                c.cfg.out.notice(
                    "repair.continued",
                    &format!("finished the open repair of {}", repaired.join(", ")),
                );
            }
            let members = c.with_base(|b| b.members())?;
            for m in members.into_iter().filter(|m| *m != Member::Db) {
                c.ensure_reported(m)?;
            }
            if c.yaml().stopped {
                c.cfg.out.notice(
                    "basis.stopped",
                    "stop-all is in force; start-all starts the base set",
                );
                return Ok(());
            }
            c.wait_kernel()
        })?;
        self.proxy.ready()?;
        let addr = self.yaml().address();
        self.cfg.out.emit(crate::out::Event::Ready, &addr, "");
        Ok(addr)
    }

    // ---------------------------------------------------------------- S0

    /// A begun reset-state, judged by the proxy's id and the root of the state volume: a
    /// directory set aside under the id means this `ctl/` is new (R5), and the controller
    /// waits for the end of the reset (`reset.finishing`); otherwise `ctl/` is the old one,
    /// and the named case is `state.reset_incomplete`. Without a reset at the proxy nothing.
    pub fn check_reset_incomplete(&self) -> Result<(), Stop> {
        let (_, reset) = self.proxy.reset_of_proxy()?;
        let Some(id) = reset else {
            return Ok(());
        };
        match crate::reset::aside_of(&self.cfg.paths.ctl(), &id) {
            Some(aside) => {
                self.first_line_after_reset(&id, &aside);
                Err(Stop::waiting(
                    "reset.finishing",
                    format!("the state was set aside as {aside}; the reset {id} is not ended yet"),
                    "end it with `reset-state --confirm`, or go back with `reset-state --abort`",
                ))
            }
            None => Err(Stop::halt(
                "state.reset_incomplete",
                format!("a reset-state ({id}) stopped after the proxy was set back"),
                "continue it with `reset-state --confirm`, or end it with `reset-state --abort`",
            )),
        }
    }

    /// After R5 the first line of the new `host-actions.jsonl` names the reset-state and the
    /// set-aside directory.
    fn first_line_after_reset(&self, id: &str, aside: &str) {
        let log = self.cfg.paths.log().join("host-actions.jsonl");
        if log.exists() {
            return;
        }
        let a = crate::ctlsock::Answer::ok("", serde_json::json!({"id": id, "setAside": aside}));
        let v = crate::actions::line(
            self.cfg.now(),
            "reset-state",
            serde_json::json!({"confirm": true}),
            &a,
            None,
        );
        crate::actions::write_line(&self.cfg, &v);
    }

    /// After `--abort` put a set-aside `ctl/` back: one line `reset-state --abort` per
    /// `ctl.unused-…` that `host-actions.jsonl` does not name yet.
    fn note_unused_dirs(&self) {
        let (_, unused) = crate::reset::set_aside_names(&self.cfg.paths.ctl());
        if unused.is_empty() {
            return;
        }
        let log = self.cfg.paths.log().join("host-actions.jsonl");
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        for name in unused {
            if text.contains(&format!("\"{name}\"")) {
                continue;
            }
            let a = crate::ctlsock::Answer::ok("", serde_json::json!({"unused": name}));
            let v = crate::actions::line(
                self.cfg.now(),
                "reset-state",
                serde_json::json!({"abort": true}),
                &a,
                None,
            );
            crate::actions::write_line(&self.cfg, &v);
        }
    }

    /// The named case for missing data volumes (none missing: nothing). All missing: on a
    /// ready instance without the database stage in stage.json `state.ready_without_data`,
    /// which creates nothing and advises nothing; otherwise `state.state_without_data`, whose
    /// message names the containers of the instance that are still there (reset-state needs
    /// them gone). Part missing: `state.partial_data`.
    pub fn data_case(&self, missing: usize) -> Result<(), Stop> {
        if missing == 0 {
            return Ok(());
        }
        let containers = match (self.instance_view(), self.instance_name()) {
            (Ok(v), Ok(n)) => v.instance_containers(&n),
            _ => vec![],
        };
        let named = if containers.is_empty() {
            "no container of the instance is left".to_string()
        } else {
            format!("containers of the instance: {}", containers.join(", "))
        };
        if missing == DATA_VOLUMES.len() && self.proxy_ready && !self.log.done("S4") {
            let log = if self.log.stages.is_empty() {
                "stage.json is missing or empty".to_string()
            } else {
                format!(
                    "stage.json does not hold the database stage (last stage done: {})",
                    self.log.last_done().unwrap_or_else(|| "none".into())
                )
            };
            return Err(Stop::halt(
                "state.ready_without_data",
                format!(
                    "the proxy holds the instance as ready, but no data volume with the label of \
                     the instance exists; {log}; {named}"
                ),
                "nothing was created",
            ));
        }
        if missing == DATA_VOLUMES.len() {
            return Err(Stop::halt(
                "state.state_without_data",
                format!(
                    "the start reached the database stage before, but the data volumes are missing; {named}"
                ),
                "restore the data volumes; or remove every container of the instance and run \
                 `reset-state --confirm`",
            ));
        }
        data_volumes_case(missing)
    }

    /// On a ready instance with all data volumes: stage.json is caught up with the state of
    /// the proxy. Every stage up to S10 that is not `ok` gets an entry `ok` with the time of
    /// now as start and end, `ready` is set and `recovered` holds the time.
    fn catch_up_log(&mut self) -> Result<(), Stop> {
        if self.log.ready && STAGES.iter().all(|s| self.log.done(s)) {
            return Ok(());
        }
        let now = now_text(&self.cfg);
        for id in STAGES {
            if !self.log.done(id) {
                self.log.begin(id, &now);
                self.log.end(id, &now, "ok", None);
            }
        }
        self.log.ready = true;
        self.log.recovered = Some(now.clone());
        self.cfg.out.notice(
            "start.recovered",
            &format!("stage.json was caught up with the ready state of the proxy at {now}"),
        );
        self.write_log()
    }

    /// The runtime must run without root, or with root only inside the VM of Docker Desktop
    /// or of a podman machine (`policy::host::runtime_class`). The notices (root in a VM;
    /// Docker checks no signatures) appear once per process. Says whether the runtime runs
    /// without root.
    fn check_rootless(&mut self, probe: &Probe) -> Result<bool, Stop> {
        use policy::host::{self, RuntimeClass};
        let class = self.proxy.runtime_class(probe.podman).map_err(|e| {
            Stop::waiting(
                "runtime.unreachable",
                e.detail().to_string(),
                "check that the container runtime runs and its socket is mounted",
            )
        })?;
        let vm = match class {
            RuntimeClass::Root(why) => {
                return Err(Stop::waiting(
                    host::ROOT_SOCKET,
                    host::root_socket_detail(&why),
                    host::root_socket_next_in_container(&why),
                ))
            }
            RuntimeClass::RootInVm(vm) => Some(vm),
            RuntimeClass::Rootless => None,
        };
        if !self.runtime_noticed {
            self.runtime_noticed = true;
            if let Some(vm) = vm {
                self.cfg
                    .out
                    .notice(host::ROOT_IN_VM, &host::root_in_vm_text(vm));
            }
            if !probe.podman {
                self.cfg
                    .out
                    .notice(host::NO_SIGNATURE_CHECK, &host::no_signature_check_text());
            }
        }
        Ok(vm.is_none())
    }

    /// Before ready: a rootless Podman whose user has fewer subordinate IDs than one block
    /// starts no container of the base set. Named here, before anything is created. A ready
    /// instance is not held by it (its containers run); `check` names it always.
    fn check_subordinate_ids(&self) -> Result<(), Stop> {
        let ids = self.proxy.subordinate_ids().map_err(|e| {
            Stop::waiting(
                "runtime.unreachable",
                e.detail().to_string(),
                "check that the container runtime runs and its socket is mounted",
            )
        })?;
        match ids {
            Some(i) if !i.enough() => Err(Stop::waiting(
                policy::host::SUBORDINATE_IDS,
                i.detail(),
                policy::host::subordinate_ids_next(),
            )),
            _ => Ok(()),
        }
    }

    fn s0(&mut self) -> Result<(), Stop> {
        let paths = self.cfg.paths.clone();
        ensure_dir(&paths.ctl(), 0o700).map_err(|e| files::write_failed(&paths.ctl(), e))?;
        for d in [
            paths.secrets(),
            paths.log(),
            paths.ctl().join("trust"),
            paths.trust_org(),
        ] {
            ensure_dir(&d, 0o700).map_err(|e| files::write_failed(&d, e))?;
        }
        if self.lock.is_none() {
            self.lock = Some(Lock::take(&paths.ctl_file("lock"))?);
            // Temporary files of an interrupted write (they may hold secrets).
            remove_temporaries(&paths.ctl());
            // What a command handed over and did not see used (an interrupted command).
            let _ = std::fs::remove_dir_all(paths.incoming());
        }
        let probe = self.proxy.probe().map_err(|e| {
            Stop::waiting(
                "runtime.unreachable",
                e.detail().to_string(),
                "check that the container runtime runs and its socket is mounted",
            )
        })?;
        probe.check()?;
        let rootless = self.check_rootless(&probe)?;
        if rootless && probe.podman && !self.proxy_ready {
            self.check_subordinate_ids()?;
        }
        self.probe = Some(probe);
        // A begun reset-state is checked first, before anything else about the state.
        self.check_reset_incomplete()?;
        self.note_unused_dirs();
        self.open_op = Operation::read(&paths.ctl_file("op.json"))?;
        // An interrupted backup is never continued: its volume (without `complete`) goes.
        if self.open_op.as_ref().is_some_and(|o| o.op == "backup") {
            if let Some(c) = self.abandon_backup()? {
                self.report_cleanup(&c);
            }
        }
        if let Some(op) = &self.open_op {
            if op.op != "kernel-restart" && op.op != "repair" {
                return Err(Stop::halt(
                    "state.unknown_format",
                    format!(
                        "op.json names the operation {} that this build does not continue",
                        op.op
                    ),
                    "use the image of i3cm-start that began the operation",
                ));
            }
        }
        let args = StartArgs::read(&paths.start_args())?;
        let volumes = self.proxy.volumes()?;
        let prefix = policy::names::InstanceName::new(&args.instance)
            .map(|n| n.prefix())
            .map_err(|_| files::unknown_format(&paths.start_args(), "invalid instance name"))?;
        let has = |suffix: &str| {
            volumes
                .iter()
                .any(|v| v.name == format!("{prefix}{suffix}"))
        };
        // The data volumes. On a ready instance they are checked always, whatever stage.json
        // says (there a data volume never comes into being again), and before start.yaml is
        // written: a halt from this check leaves start.yaml, stage.json and clock.json as
        // they are. Only the comparison with an existing start.yaml and
        // `state.data_without_state` come before it.
        let missing = DATA_VOLUMES.iter().filter(|s| !has(s)).count();
        let yaml_path = paths.ctl_file("start.yaml");
        let yaml = match StartYaml::read(&yaml_path)? {
            Some(y) => {
                let d = y.differences(&args);
                if !d.is_empty() {
                    return Err(Stop::halt(
                        "start.args_differ",
                        format!("the start arguments differ from start.yaml in: {}", d.join(", ")),
                        "start with the arguments of the first start, or change the profile with `mode`",
                    ));
                }
                if self.proxy_ready {
                    self.data_case(missing)?;
                }
                y
            }
            None => {
                if has("_pgdata") {
                    return Err(Stop::halt(
                        "state.data_without_state",
                        format!("the volume {prefix}_pgdata exists, but ctl/start.yaml is missing"),
                        "restore the state volume, or start beside it with --instance <other name>",
                    ));
                }
                if self.proxy_ready {
                    self.data_case(missing)?;
                }
                let Some(y) = StartYaml::from_args(&args) else {
                    return Err(Stop::halt(
                        "start.no_mode",
                        "a start without a profile needs the state of an earlier start",
                        "start with a profile: `up single --development`",
                    ));
                };
                y.write(&yaml_path)?;
                y
            }
        };
        if yaml.mode == BACKEND {
            // ASSUMPTION: this build stage brings up development instances of the profile
            // `single` only; a backend instance waits for the next build stage.
            return Err(Stop::halt(
                "start.profile_unavailable",
                "this build of i3cm-start does not bring up the profile backend",
                "use `up single --development`",
            ));
        }
        // On a ready instance with all data volumes (checked above), stage.json is caught up
        // after start.yaml and before the clock. Otherwise the data volumes are checked
        // before anything is created.
        if self.proxy_ready {
            if missing == 0 {
                self.catch_up_log()?;
            }
        } else {
            // stage.json holds "ready", the proxy does not, and no reset is begun (checked
            // above): a state volume from two states. The stages would run as a first start
            // against an instance with data.
            if self.log.ready {
                return Err(Stop::halt(
                    "state.ready_mismatch",
                    "stage.json holds the instance as ready, the proxy does not, and no reset-state is begun",
                    "restore the matching state volume; without data volumes and containers \
                     `reset-state --confirm` starts anew",
                ));
            }
            if self.log.done("S4") {
                self.data_case(missing)?;
            }
        }
        // Clock.
        let clock_path = paths.ctl_file("clock.json");
        let highest = match read_optional(&clock_path)? {
            Some(b) => {
                Some(tuf::clock::parse(&b).map_err(|e| files::unknown_format(&clock_path, e))?)
            }
            None => None,
        };
        let check = tuf::clock::check(self.cfg.now(), highest);
        if check.backwards {
            return Err(Stop::halt(
                "clock.backwards",
                "the host clock lags more than 24 hours behind the highest time seen",
                "set the clock of the host; running containers keep running",
            ));
        }
        write_state(&clock_path, &tuf::clock::render(check.highest), 0o600)?;
        self.yaml = Some(yaml);
        // Left-over one-shot containers are deleted unread.
        let prefix = self.prefix();
        for c in self.proxy.containers()? {
            if basis::is_one_shot(&prefix, &c.name) {
                let _ = self.proxy.stop(&c.name, 0);
                self.proxy.remove(&c.name)?;
            }
        }
        // ASSUMPTION: whether the port is free cannot be read through the proxy; S0 does not
        // check it here.
        // The restart rule and the hardening of the own container, once per process.
        if !self.self_noticed {
            self.self_noticed = true;
            match self.proxy.own_image() {
                Ok(me) => {
                    if me["durable"] == false {
                        self.cfg.out.notice(
                            "start.not_durable",
                            "the container of i3cm-start has no restart rule (--restart always or a unit)",
                        );
                    }
                    if me["hardened"] == false {
                        self.cfg.out.notice(
                            "start.not_hardened",
                            "the container of i3cm-start runs without part of the documented hardening",
                        );
                    }
                }
                Err(e) => crate::out::log(&format!("GET /i3cm/self: {}", e.detail())),
            }
        }
        // The connection to the control network, as soon as it exists (a replaced container
        // of i3cm-start is not connected yet).
        if self
            .proxy
            .networks()?
            .iter()
            .any(|n| n.name == format!("{prefix}-ctl"))
        {
            self.proxy.self_connect()?;
        }
        // Left-over start tokens revoke themselves, if the kernel answers; otherwise S9.
        if !Issued::read(&paths.secret("issued.json"))?
            .tokens
            .is_empty()
            && self.log.done("S7")
            && self.kernel().healthy()
        {
            self.revoke_start_tokens()?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- S1

    /// The list fetched again when its period is over (after "ready": hourly, from the
    /// reconcile loop). The chosen release stays the one in `start.yaml`.
    pub fn refresh_list(&mut self) -> Result<(), Stop> {
        if self.list_fetched.is_some_and(|t| t.elapsed() < LIST_PERIOD) {
            return Ok(());
        }
        // A controller that became ready in an earlier process has no view yet: S1 fetches.
        self.list_fetched = None;
        self.s1()?;
        self.refresh_own_lists()
    }

    fn report_release_once(&mut self, code: &'static str, set: &str, text: &str) {
        let key = (code.to_string(), set.to_string());
        if self.release_reported.as_ref() != Some(&key) {
            self.cfg.out.notice(code, text);
            self.release_reported = Some(key);
        }
    }

    /// Makes the next [`Ctl::refresh_list`] fetch (the period is measured with the monotonic
    /// clock, which a test cannot advance).
    pub fn forget_list_fetch(&mut self) {
        if let Some(t) = self.list_fetched {
            self.list_fetched = t.checked_sub(LIST_PERIOD).or(Some(t));
        }
    }

    fn s1(&mut self) -> Result<(), Stop> {
        // A retry of the run (the kernel did not answer in S5, say) does not fetch the list
        // again before the period of the list fetch is over.
        if self.view.is_some()
            && self.choice.is_some()
            && self.list_fetched.is_some_and(|t| t.elapsed() < LIST_PERIOD)
        {
            return Ok(());
        }
        let paths = self.cfg.paths.clone();
        let anchor_path = paths.trust.join("root.json");
        let anchor = read_optional(&anchor_path)?.ok_or_else(|| {
            Stop::halt(
                "trust.anchor_missing",
                format!("{} is missing", anchor_path.display()),
                "use an image of i3cm-start with its trust anchors",
            )
        })?;
        let wasm_keys: Vec<String> = read_optional(&paths.trust.join("wasm-keys"))?
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let cfg = tuf::ListConfig {
            short: "org".into(),
            anchor_root: anchor,
            kind: tuf::ListKind::Org { wasm_keys },
        };
        let cache_dir = paths.trust_org();
        let mut cache =
            tuf::Cache::load(&cache_dir).map_err(|e| files::unknown_format(&cache_dir, e))?;
        let clock_path = paths.ctl_file("clock.json");
        let highest = read_optional(&clock_path)?.and_then(|b| tuf::clock::parse(&b).ok());
        let check = tuf::clock::check(self.cfg.now(), highest);
        let outcome = match self.cfg.sources.list() {
            Ok(fetch) => tuf::refresh(&cfg, fetch.as_ref(), &mut cache, check),
            Err(e) => {
                let off = tuf::MemoryRepo::new();
                off.set_offline(true);
                self.cfg.out.notice("list.unreachable", &e);
                tuf::refresh(&cfg, &off, &mut cache, check)
            }
        };
        cache
            .save(&cache_dir)
            .map_err(|e| files::write_failed(&cache_dir, std::io::Error::other(e.to_string())))?;
        for r in &outcome.reports {
            self.cfg.out.notice(r.code, &r.detail);
        }
        if outcome.clock_backwards {
            return Err(Stop::halt(
                "clock.backwards",
                "the host clock lags more than 24 hours behind the highest time seen",
                "set the clock of the host; running containers keep running",
            ));
        }
        if let Some(e) = &outcome.error {
            self.cfg.out.notice(e.code, &e.detail);
        }
        let Some(view) = outcome.view.clone() else {
            let e = outcome.error.clone().unwrap_or(tuf::Error {
                code: "list.unreachable",
                detail: "no trusted state of the list".into(),
            });
            return Err(tuf_stop(e));
        };
        if !outcome.may_fetch() && !self.proxy_ready {
            return Err(Stop::failed("list.expired", "the trusted list has expired"));
        }
        let org = OrgNames::from_view(&view);
        // Hand the list to the proxy.
        let pt = self.proxy.trust()?;
        let root_version = pt.root_version("org").map_err(tuf_stop)?;
        let (body, dropped) =
            tuf::trust_update_body("org", None, &cache, &view, &org, root_version)
                .map_err(tuf_stop)?;
        for r in dropped {
            self.cfg.out.notice(r.code, &r.detail);
        }
        let r = self.proxy.trust_update(&body)?;
        if !r.ok() {
            return Err(Proxy::refused("trust-update", &r));
        }
        tuf::proxy::check_update_answer("org", &view, &r.body).map_err(tuf_stop)?;
        // Ask the proxy for the release: the set chosen earlier (start.yaml), or the release
        // of the list for this version. Whatever the proxy answers, the controller renders
        // only from the choice the proxy holds afterwards; the list gives the notices.
        let yaml = self.yaml().clone();
        // Before "ready" the choice is fixed for a start once something is created (a
        // container of the base set or a data volume): S1 then asks only for the existing
        // choice, never for a new one without a person.
        let held = pt.release.clone().filter(|c| !c.set.is_empty());
        let fixed = match &held {
            Some(_) if !self.proxy_ready => self.created()?,
            _ => false,
        };
        if !self.proxy_ready {
            // The choice of this start: the existing one once something is created, else
            // the set start.yaml names (after a reset-state there is none: free choice).
            let chosen = if fixed {
                held.as_ref().map(|c| c.set.clone())
            } else {
                yaml.release.clone()
            };
            if let Some(set) = chosen {
                if release_by_set(&view, &set).is_some_and(|r| r.withdrawn) {
                    return Err(Stop::waiting(
                        "release.withdrawn",
                        format!(
                            "the chosen release {set} is withdrawn before the instance was ready"
                        ),
                        self.rebuild_remedy(),
                    ));
                }
            }
        }
        let wanted = if fixed {
            let c = held.clone().expect("held");
            // Only the existing choice itself (same set and serial) is asked for; a higher
            // serial is reported below, a set the list no longer names makes S6 wait.
            release_by_set(&view, &c.set).filter(|r| r.serial == c.serial)
        } else {
            match &yaml.release {
                Some(set) => match release_by_set(&view, set) {
                    Some(r) if r.withdrawn => {
                        self.report_release_once(
                            "release.withdrawn",
                            set,
                            &format!("the release {set} is withdrawn; it stays in use"),
                        );
                        None
                    }
                    Some(r) => Some(r),
                    None => {
                        self.report_release_once(
                            "release.unknown",
                            set,
                            &format!("the list no longer names the release {set}; it stays in use"),
                        );
                        None
                    }
                },
                // A free choice by the rule for the own version, never below the lower bound
                // of the serial (after a reset-state the choice is empty, and the bound stays:
                // `release: null` with a bound above 0 is not "never chosen").
                None => match choose_release(&view, &self.cfg.version) {
                    Some(r) if r.serial >= pt.serial_floor => Some(r),
                    other => {
                        let highest = other.map(|r| r.serial).unwrap_or(0);
                        return Err(Stop::waiting(
                            "start.no_release",
                            if pt.serial_floor > 0 {
                                format!(
                                    "the list names no release for i3cm-start {} with a serial of at \
                                     least {} (the lower bound kept since a reset-state); the \
                                     highest it offers is {highest}",
                                    self.cfg.version, pt.serial_floor
                                )
                            } else {
                                format!(
                                    "the list names no release for i3cm-start {}",
                                    self.cfg.version
                                )
                            },
                            "use an image of i3cm-start that a release of the list admits; the \
                             start goes on by itself when the list names one",
                        ));
                    }
                },
            }
        };
        if let Some(r) = &wanted {
            let answer = self.proxy.release(&r.set)?;
            match answer.code().as_deref() {
                _ if answer.ok() => {
                    self.release_newer = None;
                    self.release_reported = None;
                }
                // Before "ready" the proxy keeps the choice once something is created: the
                // start waits as for a choice the list no longer names.
                Some("release.fixed") => {
                    return Err(Stop::waiting(
                        "release.gone",
                        format!(
                            "the proxy keeps the chosen release because objects of the instance \
                             exist; the list asks for {} serial {}",
                            r.set, r.serial
                        ),
                        self.rebuild_remedy(),
                    ));
                }
                // After "ready" any other choice (also the same set with a higher serial)
                // needs the approval of a person: no error, the proxy's choice holds.
                Some("release.not_approved") => {
                    let key = format!("{} {}", r.set, r.serial);
                    if self.release_newer.as_deref() != Some(key.as_str()) {
                        self.cfg.out.notice(
                            "release.newer",
                            &format!(
                                "the list names the release {} serial {}; it is taken only with the approval of a person",
                                r.set, r.serial
                            ),
                        );
                        self.release_newer = Some(key);
                    }
                }
                Some(code @ ("release.unknown" | "release.withdrawn" | "release.stale")) => {
                    let code: &'static str = match code {
                        "release.unknown" => "release.unknown",
                        "release.withdrawn" => "release.withdrawn",
                        _ => "release.stale",
                    };
                    self.report_release_once(
                        code,
                        &r.set,
                        &format!("the proxy did not take the release {}", r.set),
                    );
                }
                _ => return Err(Proxy::refused("release", &answer)),
            }
        }
        let pt = self.proxy.trust()?;
        let Some(choice) = pt.release.clone() else {
            // Nothing was changed, and the remedy can come from outside (a new release in
            // the list): a missing prerequisite, checked again with the next fetch.
            return Err(Stop::waiting(
                "start.no_release",
                format!(
                    "the list names no release for i3cm-start {}",
                    self.cfg.version
                ),
                "use an image of i3cm-start that a release of the list admits",
            ));
        };
        if yaml.mode == SINGLE && !yaml.development && !choice.has("solo-http") {
            return Err(Stop::halt(
                "start.no_solo_http",
                format!(
                    "the kernel of release {} cannot serve a single instance without --development",
                    choice.set
                ),
                "start with `up single --development`",
            ));
        }
        if yaml.release.is_none() {
            let mut y = yaml.clone();
            y.release = Some(choice.set.clone());
            y.write(&paths.ctl_file("start.yaml"))?;
            self.yaml = Some(y);
        }
        // The controller forms release.newer itself from the comparison with the list.
        if let Some(listed) =
            release_by_set(&view, &choice.set).filter(|r| !r.withdrawn && r.serial > choice.serial)
        {
            let key = format!("{} {}", listed.set, listed.serial);
            if self.release_newer.as_deref() != Some(key.as_str()) {
                self.cfg.out.notice(
                    "release.newer",
                    &format!(
                        "the list names the release {} serial {}; it is taken only with the approval of a person",
                        listed.set, listed.serial
                    ),
                );
                self.release_newer = Some(key);
            }
        }
        // The list's own copy of the chosen release, only when it is the very one the proxy
        // holds (same set and serial): packages and versions for display come from it.
        let list_release = release_by_set(&view, &choice.set).filter(|r| r.serial == choice.serial);
        // The own image, once per process (the hourly fetch does not ask again). Only a proxy
        // that cannot identify the own container makes the image "cannot be checked"; any
        // other error fails the stage, which is repeated.
        let first = self.view.is_none();
        let me = if !first {
            serde_json::json!({ "listed": "yes" })
        } else {
            match self.proxy.own_image() {
                Ok(v) => v,
                Err(e) if e.code() == "self.not_self" => {
                    crate::out::log(&format!("GET /i3cm/self: {}", e.detail()));
                    serde_json::json!({ "listed": "unverifiable" })
                }
                Err(e) => return Err(e),
            }
        };
        let listed = me["listed"].as_str().unwrap_or("unverifiable");
        let (code, text) = match listed {
            "yes" => ("", ""),
            "no" => (
                "start.self_unlisted",
                "the own image is not named by the list",
            ),
            _ => (
                "start.self_unverifiable",
                "the own image cannot be checked against the list",
            ),
        };
        if !code.is_empty() {
            if self.yaml().mode == BACKEND {
                return Err(Stop::halt(
                    if listed == "no" {
                        "start.self_unlisted"
                    } else {
                        "start.self_unverifiable"
                    },
                    text,
                    "use a released image of i3cm-start",
                ));
            }
            self.cfg.out.notice(code, text);
        }
        self.view = Some(view);
        self.list_fetched = Some(Instant::now());
        self.org = Some(org);
        self.release = list_release;
        self.choice = Some(choice);
        self.previous_choice = pt.previous_release;
        Ok(())
    }

    // ---------------------------------------------------------------- S2

    fn s2(&mut self) -> Result<(), Stop> {
        let choice = self.choice.clone().expect("S1");
        let mut roles = vec!["db", "kernel", "drone"];
        if !choice.has("ui-in-kernel") {
            roles.push("ui");
        }
        let mut images = Images::default();
        for role in roles {
            let Some((name, digest)) = choice.image(role) else {
                return Err(Stop::failed(
                    "trust.target_invalid",
                    format!(
                        "the chosen release {} names no image for {role}",
                        choice.set
                    ),
                ));
            };
            let reference = self.ensure_image(role, &name, &digest)?;
            match role {
                "db" => images.db = reference,
                "kernel" => images.kernel = reference,
                "ui" => images.ui = Some(reference),
                _ => images.drone = reference,
            }
        }
        self.images = images;
        Ok(())
    }

    /// Makes the image `name@digest` of the choice present: by name and digest in the list
    /// (signature, then the pull), else the local image with that digest is enough, else a
    /// pull of `name@digest`; otherwise the stage waits with `image.not_available`. Only
    /// images of the proxy's choice come here, never those of a serial not taken.
    pub fn ensure_image(&mut self, role: &str, name: &str, digest: &str) -> Result<String, Stop> {
        let reference = format!("{name}@{digest}");
        let present = |c: &Self| -> Result<bool, Stop> {
            Ok(c.proxy
                .image(&reference)?
                .is_some_and(|v| repo_digest_matches(&v, &reference, digest)))
        };
        if present(self)? {
            return Ok(reference);
        }
        let view = self.view.clone().expect("S1");
        let org = self.org.clone().expect("S1");
        let images_path = self.cfg.paths.ctl_file("images.json");
        let mut images_file = match read_optional(&images_path)? {
            Some(b) => tuf::images::ImagesFile::parse(&b)
                .map_err(|e| files::unknown_format(&images_path, e))?,
            None => tuf::images::ImagesFile::default(),
        };
        self.cfg.out.stage(2, &format!("Images: {role}"));
        // In the list by name and digest: the usual way, with the signature.
        if let Some(version) = tuf::images::version_by_digest(&view, name, digest) {
            let plan = tuf::images::plan_pull(&view, "org", None, &org, name, &version)
                .map_err(tuf_stop)?;
            if let Some(pem) = &plan.cosign_key {
                let key = cosign::PublicKey::from_pem(pem)
                    .map_err(|e| Stop::failed_with("image.signature", e.detail, 7))?;
                cosign::registry::verify_image(
                    self.cfg.sources.registry(),
                    &key,
                    &plan.name,
                    &plan.digest,
                )
                .map_err(|e| match e.code {
                    "image.signature_unavailable" => Stop::failed(e.code, e.detail),
                    _ => {
                        Stop::failed_with("image.signature", format!("{}: {}", e.code, e.detail), 7)
                    }
                })?;
            }
        }
        // The digest binds the content; the proxy admits the pull for the choice.
        match self.proxy.pull(&reference) {
            Ok(()) => {}
            Err(e) if e.code() == "image.untrusted_registry" || e.code() == "image.role" => {
                return Err(e)
            }
            Err(e) => {
                return Err(not_available(
                    role,
                    name,
                    digest,
                    &format!("{}: {}", e.code(), e.detail()),
                ))
            }
        }
        if !present(self)? {
            return Err(not_available(
                role,
                name,
                digest,
                "the pull did not bring the digest",
            ));
        }
        images_file.record_pull(&reference, self.cfg.now());
        write_state(&images_path, &images_file.render(), 0o600)?;
        Ok(reference)
    }

    // ---------------------------------------------------------------- S3

    fn s3(&mut self) -> Result<(), Stop> {
        let p = self.cfg.paths.secret("db-password");
        if read_optional(&p)?.is_some() {
            return self.password().map(|_| ());
        }
        let prefix = self.prefix();
        if self
            .proxy
            .volumes()?
            .iter()
            .any(|v| v.name == format!("{prefix}_pgdata"))
        {
            // ASSUMPTION: a database volume without the password file is the same case as a
            // database volume without the state.
            return Err(Stop::halt(
                "state.data_without_state",
                format!("the volume {prefix}_pgdata exists, but the database password is missing"),
                "restore the state volume, or start beside it with --instance <other name>",
            ));
        }
        let pw = files::random_alnum(32).map_err(|e| files::write_failed(&p, e))?;
        write_state(&p, pw.as_bytes(), 0o600)?;
        self.password().map(|_| ())
    }

    // ---------------------------------------------------------------- S4

    /// Networks and volumes of the base set, and the own container in `P-ctl`.
    pub fn ensure_objects(&self) -> Result<(), Stop> {
        let inputs = self.inputs();
        let prefix = inputs.prefix();
        let labels = basis_labels(&inputs.instance, &inputs.host);
        let have: Vec<String> = self.proxy.networks()?.into_iter().map(|n| n.name).collect();
        for (suffix, internal) in NETWORKS {
            let name = format!("{prefix}-{suffix}");
            if !have.contains(&name) {
                self.proxy.network_create(&name, internal, &labels)?;
            }
        }
        let have: Vec<String> = self.proxy.networks()?.into_iter().map(|n| n.name).collect();
        if let Some((s, _)) = NETWORKS
            .iter()
            .find(|(s, _)| !have.contains(&format!("{prefix}-{s}")))
        {
            return Err(foreign(&format!("{prefix}-{s}")));
        }
        let have: Vec<String> = self.proxy.volumes()?.into_iter().map(|v| v.name).collect();
        // After "ready" a data volume is never created again: a missing one is a named case
        // (the proxy refuses the create as well).
        if self.proxy_ready {
            self.data_case(
                DATA_VOLUMES
                    .iter()
                    .filter(|s| !have.contains(&format!("{prefix}{s}")))
                    .count(),
            )?;
        }
        for suffix in VOLUMES {
            let name = format!("{prefix}{suffix}");
            if !have.contains(&name) {
                self.proxy.volume_create(&name, &labels)?;
            }
        }
        // A volume of the same name without our labels is taken over silently by the
        // runtime on create; the listing (filtered by label) shows whether it is ours.
        let have: Vec<String> = self.proxy.volumes()?.into_iter().map(|v| v.name).collect();
        if let Some(s) = VOLUMES
            .iter()
            .find(|s| !have.contains(&format!("{prefix}{s}")))
        {
            return Err(foreign(&format!("{prefix}{s}")));
        }
        self.proxy.self_connect()
    }

    fn s4(&mut self) -> Result<(), Stop> {
        self.ensure_objects()?;
        let pw = self.password()?;
        let prefix = self.prefix();
        if !self.log.done("S4") {
            let pgpass = format!("{prefix}-basis-db:5432:i3cm:i3cm:{pw}\n");
            let helper = self.with_base(|b| b.secret_helper())?;
            self.with_helper(
                helper,
                ArchiveTarget::BasisSecret,
                &[
                    ("db-password", 0o400, POSTGRES_UID, pw.as_bytes()),
                    ("pgpass", 0o600, POSTGRES_UID, pgpass.as_bytes()),
                ],
            )?;
        }
        // At every process start the proxy writes `trusted-keys` afresh from what it trusts.
        self.write_trusted_keys()?;
        self.ensure_reported(Member::Db)?;
        let deadline = Instant::now() + self.cfg.times.healthy;
        loop {
            let ready = self.with_base(|b| b.db_cli(policy::commands::DbCommand::Ready))?;
            if self.one_shot(ready)?.0 == 0 {
                break;
            }
            if Instant::now() >= deadline {
                return Err(Stop::failed(
                    "db.unhealthy",
                    "the database did not become ready in time",
                ));
            }
            self.sleep(self.cfg.times.poll);
        }
        let probe = self.with_base(|b| b.db_cli(policy::commands::DbCommand::Probe))?;
        let (code, _) = self.one_shot(probe)?;
        if code != 0 {
            return Err(Stop::failed(
                "db.password_refused",
                format!("the database refused the password (probe ended with {code})"),
            ));
        }
        Ok(())
    }

    // ---------------------------------------------------------------- S5

    fn s5(&mut self) -> Result<(), Stop> {
        let members = self.with_base(|b| b.members())?;
        for m in members.into_iter().filter(|m| *m != Member::Db) {
            self.ensure_reported(m)?;
        }
        self.wait_kernel()
    }

    // ---------------------------------------------------------------- S6

    fn download(&self, r: &trustcheck::files::PackageRef) -> Result<Vec<u8>, Stop> {
        let resp = self
            .cfg
            .sources
            .download()
            .get(&r.url, &[], r.length as usize, Duration::from_secs(300))
            .map_err(|e| Stop::failed("package.unavailable", format!("{}: {e}", r.url)))?;
        if resp.status != 200 {
            return Err(Stop::failed(
                "package.unavailable",
                format!("{}: answered {}", r.url, resp.status),
            ));
        }
        if resp.body.len() as u64 != r.length || files::sha256_hex(&resp.body) != r.sha256 {
            return Err(Stop::failed(
                "package.digest",
                format!("{}: length or SHA-256 differ from the list", r.url),
            ));
        }
        Ok(resp.body)
    }

    /// Finishes a restart of the kernel that `op.json` names as open: the kernel is started
    /// if it stands, and awaited; it is not restarted a second time.
    pub(crate) fn s6_open_restart(&mut self) -> Result<(), Stop> {
        if self
            .open_op
            .as_ref()
            .is_some_and(|o| o.op == "kernel-restart")
        {
            let op_path = self.cfg.paths.ctl_file("op.json");
            let name = Member::Kernel.name(&self.prefix());
            if self
                .proxy
                .state(&name)?
                .is_some_and(|s| s.status != "running")
            {
                self.proxy.start(&name)?;
            }
            self.wait_kernel()?;
            if let Some(mut op) = self.open_op.take() {
                op.state = "done".into();
                op.write(&op_path)?;
            }
            Operation::clear(&op_path)?;
        }
        Ok(())
    }

    /// Finishes a restart of the kernel that `op.json` holds open, read afresh (commands and
    /// the reconcile call it between passes). Returns whether one was open.
    pub fn continue_kernel_restart(&mut self) -> Result<bool, Stop> {
        let op = Operation::read(&self.cfg.paths.ctl_file("op.json"))?;
        if !op.as_ref().is_some_and(|o| o.op == "kernel-restart") {
            return Ok(false);
        }
        self.open_op = op;
        self.s6_open_restart()?;
        self.open_op = None;
        Ok(true)
    }

    /// Finishes a `repair` that `op.json` names as open (after a crash or a failed step):
    /// the containers it named are checked and created anew where needed. A failed check
    /// only bars further stops and deletes: what is missing is still created, the rest is
    /// reported as a notice (the drift stays and the reconcile names it).
    /// Returns the names of the open repair, and whether everything it named was replaced
    /// (a failed check leaves containers unreplaced: no "finished" then).
    pub fn continue_repair(&mut self) -> Result<(Vec<String>, bool), Stop> {
        let op_path = self.cfg.paths.ctl_file("op.json");
        let Some(op) = Operation::read(&op_path)?.filter(|o| o.op == "repair") else {
            return Ok((Vec::new(), false));
        };
        let names = repair_names(&op);
        match self.repair_members(&names) {
            Ok(()) => Ok((names, true)),
            Err(e) if e.exit_code() == 3 => {
                self.cfg.out.notice(e.code(), e.detail());
                Ok((names, false))
            }
            Err(e) => Err(e),
        }
    }

    /// Whether S1 and S2 of this process are through (the choice and its images known);
    /// otherwise exit 3 with the code the start waits with.
    pub fn images_ready(&self) -> Result<(), Stop> {
        let Some(choice) = &self.choice else {
            // ASSUMPTION: without the choice of this process the code is start.no_release,
            // the case S1 waits with when the proxy holds no choice.
            return Err(Stop::waiting(
                "start.no_release",
                "the list and the choice of the release are not taken in this process yet",
                "wait for the start (i3cm-start status), then repeat",
            ));
        };
        let i = &self.images;
        let ui_missing = !choice.has("ui-in-kernel") && i.ui.as_deref().unwrap_or("").is_empty();
        if i.db.is_empty() || i.kernel.is_empty() || i.drone.is_empty() || ui_missing {
            return Err(Stop::waiting(
                "image.not_available",
                "the images of the chosen release are not all present yet (stage Images waits)",
                "load the missing image with the runtime (see the waiting line), then repeat",
            ));
        }
        Ok(())
    }

    /// The checks before `repair` stops or deletes anything, for every name: the image of
    /// the present container is named by the choice or the previous choice; the image of
    /// the new one is present on the host; the proxy would admit the create
    /// (`check-create`). Members that already run as their template asks are left out.
    fn repair_plan(&self, names: &[String]) -> Result<(Vec<RepairItem>, Option<Stop>), Stop> {
        let prefix = self.prefix();
        let members = self.with_base(|b| b.members())?;
        let stopped = self.yaml().stopped;
        let containers = self.proxy.containers()?;
        let mut items = Vec::new();
        let mut blocked = None;
        for name in names {
            let Some(m) = members.iter().copied().find(|m| m.name(&prefix) == *name) else {
                continue;
            };
            let (spec, hash) = self.render_member(m)?;
            let found = containers.iter().find(|c| c.name == *name).cloned();
            let fine = found.as_ref().is_some_and(|c| {
                c.label(policy::names::LABEL_SPEC) == Some(hash.as_str())
                    && (stopped || c.state == "running")
            });
            if !fine && blocked.is_none() {
                blocked = self.repair_check(name, &spec, found.is_some()).err();
            }
            items.push(RepairItem {
                member: m,
                name: name.clone(),
                hash,
                found,
                fine,
            });
        }
        Ok((items, blocked))
    }

    fn repair_check(
        &self,
        name: &str,
        spec: &policy::ContainerSpec,
        present: bool,
    ) -> Result<(), Stop> {
        // 1. Never replace a container whose image neither choice names (it may be newer).
        if present {
            let image = self.container_image(name).unwrap_or_default();
            if !self.in_choices(&image) {
                return Err(Stop::failed_with(
                    "image.not_in_release",
                    format!(
                        "{name} carries {image}, which neither the chosen release nor the \
                         previous one names; repair does not replace it"
                    ),
                    3,
                ));
            }
        }
        // 2. The image of the new container is present on the host.
        let reference = spec.image.clone().unwrap_or_default();
        let (image, digest) = reference
            .split_once('@')
            .unwrap_or((reference.as_str(), ""));
        let here = self
            .proxy
            .image(&reference)?
            .is_some_and(|v| repo_digest_matches(&v, &reference, digest));
        if !here {
            let role = members_role(name, &self.prefix());
            return Err(not_available(
                &role,
                image,
                digest,
                "repair needs it before it deletes anything",
            ));
        }
        // 3. The proxy would admit the create (the exit code comes with the answer).
        self.proxy.check_create(name, spec)
    }

    /// Creates the named members of the base set anew from their template, one after the
    /// other, under the operation `repair` in `op.json` (`step` is the container's name,
    /// `running` before and `done` after it). Before the first stop every name is checked
    /// (see [`Ctl::repair_plan`]); a failed check ends with exit 3 and nothing stopped or
    /// deleted. When continuing an open `repair`, check 1 does not apply to a container
    /// already deleted, and a failed check still lets missing containers be created. A
    /// container that already runs with the hash its template asks for is left alone.
    /// When the runtime refuses the create of a container already deleted, `op.json`
    /// stays open and the call ends with exit 1 `repair.incomplete`.
    pub fn repair_members(&mut self, names: &[String]) -> Result<(), Stop> {
        // Nothing is rendered before S1 and S2 of this process took the choice and its
        // images: a member rendered with an empty image would look like drift.
        self.images_ready()?;
        let op_path = self.cfg.paths.ctl_file("op.json");
        let open = Operation::read(&op_path)?.filter(|o| o.op == "repair");
        let continuing = open.is_some();
        let started = open
            .as_ref()
            .map(|o| o.started.clone())
            .unwrap_or_else(|| now_text(&self.cfg));
        let mut params = serde_json::Map::new();
        params.insert("containers".into(), serde_json::json!(names));
        let write = |step: &str, state: &str, reason: Option<&str>| {
            let mut params = params.clone();
            if let Some(r) = reason {
                params.insert("incomplete".into(), serde_json::json!(r));
            }
            Operation {
                format: 1,
                op: "repair".into(),
                step: step.to_string(),
                state: state.into(),
                started: started.clone(),
                params,
            }
            .write(&op_path)
        };
        let (items, blocked) = self.repair_plan(names)?;
        if let Some(e) = &blocked {
            if !continuing {
                return Err(e.clone());
            }
        }
        let stopped = self.yaml().stopped;
        let mut kernel = false;
        for item in items.iter().filter(|i| !i.fine) {
            // A failed check bars every stop and delete; only missing ones are created.
            if blocked.is_some() && item.found.is_some() {
                continue;
            }
            let name = item.name.as_str();
            write(name, "running", None)?;
            if let Some(c) = &item.found {
                if c.label(policy::names::LABEL_SPEC) != Some(item.hash.as_str()) {
                    if c.state == "running" {
                        self.proxy.stop(name, crate::commands::STOP_GRACE)?;
                    }
                    self.proxy.remove(name)?;
                }
            }
            match self.ensure_member(item.member) {
                Ok(Ensured::Drift) => {
                    return Err(Stop::failed(
                        "repair.failed",
                        format!("{name} was not created anew"),
                    ))
                }
                Ok(_) => {}
                Err(e @ Stop::Halt { .. }) => return Err(e),
                Err(e) => {
                    // The container is gone, its data lie untouched in their volumes.
                    let still_missing = !self.proxy.containers()?.iter().any(|c| c.name == name);
                    if !still_missing {
                        return Err(e);
                    }
                    let reason = format!("{}: {}", e.code(), e.detail());
                    write(name, "running", Some(&reason))?;
                    let text = format!("{name} could not be created anew ({reason})");
                    self.cfg.out.emit(
                        crate::out::Event::Waiting,
                        "repair.incomplete",
                        &format!(
                            "{text}; the reconcile and repair --confirm go on once the cause is removed"
                        ),
                    );
                    return Err(Stop::failed("repair.incomplete", text));
                }
            }
            kernel |= item.member == Member::Kernel;
            write(name, "done", None)?;
        }
        Operation::clear(&op_path)?;
        if self.open_op.as_ref().is_some_and(|o| o.op == "repair") {
            self.open_op = None;
        }
        for n in names {
            self.drift_seen.remove(n);
        }
        if kernel && !stopped {
            self.wait_kernel()?;
        }
        match blocked {
            // When continuing, op.json is cleared once nothing it names is missing, even if
            // a failed check left containers unreplaced; they stay as drift.
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// The restart of the kernel after packages (operation `kernel-restart`).
    pub fn restart_kernel(&mut self) -> Result<(), Stop> {
        let op_path = self.cfg.paths.ctl_file("op.json");
        // Nothing is deleted here; before the stop only the image of the kernel is checked
        // against the choices, otherwise the proxy would refuse the start.
        let name = Member::Kernel.name(&self.prefix());
        let image = self.container_image(&name).unwrap_or_default();
        if !self.in_choices(&image) {
            return Err(Stop::failed_with(
                "image.not_in_release",
                format!(
                    "the kernel carries {image}, which neither choice names; it is not stopped"
                ),
                3,
            ));
        }
        Operation {
            format: 1,
            op: "kernel-restart".into(),
            step: "restart".into(),
            state: "running".into(),
            started: now_text(&self.cfg),
            params: Default::default(),
        }
        .write(&op_path)?;
        self.proxy.stop(&name, KERNEL_STOP_GRACE)?;
        self.proxy.start(&name)?;
        self.wait_kernel()?;
        Operation::clear(&op_path)?;
        self.open_op = None;
        Ok(())
    }

    /// Before "ready", a container of the base set whose image the choice does not name for
    /// its role would make the instance ready in a mixed state (the packages of the choice on
    /// a kernel of another release): S6 to S10 do not run. Checked before S6 and again before
    /// S10. Only the image counts; any other difference from the template stays a notice. The
    /// way out is only the one with the person: remove containers and data volumes, then
    /// `reset-state --confirm` (repair replaces only images of the choices, and before ready
    /// there is no previous choice).
    ///
    /// The first drift is kept in `stage.json` (`basisDrift`): the wait holds from then on,
    /// also over a restart of the controller and when the container is removed, and ends only
    /// with `reset-state`, which sets `ctl/` aside.
    fn wait_for_basis_images(&mut self) -> Result<(), Stop> {
        if self.proxy_ready {
            return Ok(());
        }
        // A choice of an earlier build without images cannot be compared.
        let Some(choice) = self.choice.as_ref().filter(|c| !c.images.is_empty()) else {
            return Ok(());
        };
        let prefix = self.prefix();
        for m in [
            crate::basis::Member::Db,
            crate::basis::Member::Kernel,
            crate::basis::Member::Ui,
        ] {
            let name = m.name(&prefix);
            let Some(image) = self.container_image(&name) else {
                continue;
            };
            let role = m.role().as_str();
            let Some(want) = choice.images.get(role) else {
                continue;
            };
            if *want != image {
                let detail = format!(
                    "{name} carries {image}; the chosen release {} serial {} names {} for \
                     {role}. The instance does not become ready in a mixed state",
                    choice.set, choice.serial, want
                );
                if self.log.basis_drift.is_none() && self.lock.is_some() {
                    self.log.basis_drift = Some(detail.clone());
                    self.write_log()?;
                }
                return Err(Stop::waiting("basis.drift", detail, self.rebuild_remedy()));
            }
        }
        Ok(())
    }

    /// Before S3: a drift seen before "ready" (kept in `stage.json`) holds, whatever the
    /// containers look like now; otherwise the images are compared as before S6, so that
    /// no pass creates or starts anything on a foreign state.
    fn hold_basis_drift(&mut self) -> Result<(), Stop> {
        if self.proxy_ready {
            return Ok(());
        }
        if let Some(seen) = self.log.basis_drift.clone() {
            return Err(Stop::waiting(
                "basis.drift",
                format!(
                    "{seen}. The wait holds until reset-state --confirm, also when the \
                     container is gone"
                ),
                self.rebuild_remedy(),
            ));
        }
        self.wait_for_basis_images()
    }

    fn s6(&mut self) -> Result<(), Stop> {
        self.wait_for_basis_images()?;
        // The packages of the chosen release, from the list's copy of exactly that release
        // (same set and serial). Without it the stage never ends silently: an open restart of
        // the kernel is completed, then it waits.
        let Some(release) = self.release.clone() else {
            self.s6_open_restart()?;
            let (set, serial) = self
                .choice
                .as_ref()
                .map(|c| (c.set.clone(), c.serial))
                .unwrap_or_default();
            let view = self.view.clone().expect("S1");
            let listed = match release_by_set(&view, &set) {
                Some(r) if r.withdrawn => format!("withdrawn at serial {}", r.serial),
                Some(r) => format!("names it with serial {}", r.serial),
                None => "no longer names it".to_string(),
            };
            return Err(Stop::waiting(
                "release.gone",
                format!(
                    "the packages of the chosen release {set} serial {serial} are not in the list any more (the list {listed})"
                ),
                self.rebuild_remedy(),
            ));
        };
        let view = self.view.clone().expect("S1");
        let under = format!("{} {}", release.set, release.serial);
        if self.log.packages_for.as_deref() != Some(under.as_str()) {
            self.log.packages.clear();
            self.log.packages_for = Some(under);
        }
        let mut installed = false;
        let kinds = [("module", &release.modules), ("worker", &release.workers)];
        for (kind, map) in kinds {
            for (name, version) in map {
                let path = format!("{kind}s/{name}/{version}.json");
                let t = match view.files.get(&path).map(|b| parse_target_file(&path, b)) {
                    Some(Ok(TargetFile::Package(_, t))) => t,
                    _ => {
                        return Err(Stop::failed(
                            "trust.target_invalid",
                            format!(
                                "release {} names {path}, which the list does not carry",
                                release.set
                            ),
                        ))
                    }
                };
                if t.withdrawn {
                    return Err(Stop::failed(
                        "package.withdrawn",
                        format!("{path} is withdrawn"),
                    ));
                }
                let file = format!("{name}-{version}.tar.gz");
                let entry = format!("{file}@sha256:{}", t.package.sha256);
                if self.log.packages.contains(&entry) {
                    continue;
                }
                self.cfg
                    .out
                    .stage(6, &format!("Packages: {name} {version}"));
                let pkg = self.download(&t.package)?;
                let sig = self.download(&t.sig)?;
                let sig_name = format!("{file}.sig");
                let helper = self.with_base(|b| b.pkg_helper())?;
                self.with_helper(
                    helper,
                    ArchiveTarget::Pkg,
                    &[(&file, 0o444, 0, &pkg), (&sig_name, 0o444, 0, &sig)],
                )?;
                let args = vec![
                    kind.to_string(),
                    "install".into(),
                    format!("{}/{file}", policy::commands::PKG_DIR),
                ];
                let cli = self.with_base(|b| b.kernel_cli(args))?;
                let (code, out) = self.one_shot(cli)?;
                if code != 0 {
                    let text: String = String::from_utf8_lossy(&out).chars().take(300).collect();
                    return Err(Stop::failed(
                        "package.install_failed",
                        format!("{kind} install {file} ended with {code}: {text}"),
                    ));
                }
                self.log
                    .packages
                    .retain(|p| p.split_once('@').map(|(f, _)| f) != Some(file.as_str()));
                self.log.packages.push(entry);
                self.write_log()?;
                installed = true;
            }
        }
        // ASSUMPTION: without a sync status of the kernel and before any tenant exists, the
        // end of the module synchronisation is the kernel answering `/health` again.
        if installed
            || self
                .open_op
                .as_ref()
                .is_some_and(|o| o.op == "kernel-restart")
        {
            self.restart_kernel()?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- S7

    /// Tenant and login of the start (in this build: the working tenant only).
    pub fn start_person(&self) -> Result<(String, String), Stop> {
        let y = self.yaml();
        let tenant = y.tenant.clone().ok_or_else(|| {
            Stop::halt(
                "start.no_tenant",
                "this build needs a working tenant (there is no operator tenant yet)",
                "start with `up single --development` (tenant `dev` by default) or name one with --tenant",
            )
        })?;
        Ok((tenant, y.login.clone()))
    }

    fn s7(&mut self) -> Result<(), Stop> {
        if self.log.done("S7") {
            return Ok(());
        }
        let (tenant, login) = self.start_person()?;
        self.proxy.persons(&[(tenant.clone(), login.clone())])?;
        let issued_path = self.cfg.paths.secret("issued.json");
        let mut issued = Issued::read(&issued_path)?;
        let file = bootstrap_file(&tenant)?;
        let token_path = self.cfg.paths.secret_file(&file);
        let k = self.kernel();
        // A token left by an earlier run counts only if it has the form of a token and the
        // kernel takes it; a refused one (expired after a long pause) is dropped with its
        // mark, and a new one is issued for the tenant that exists by then.
        let mut tenant_exists = false;
        let mut token = None;
        let mut orphan_since: Option<i64> = None;
        if let Some(b) = read_optional(&token_path)? {
            let t = String::from_utf8(b).unwrap_or_default();
            if valid_token(&t) && k.me(&t)?.is_valid() {
                token = Some(t);
            } else {
                self.cfg.out.notice(
                    "tenant.token_replaced",
                    &format!("the start token of {tenant} is no longer valid; a new one is issued"),
                );
                std::fs::remove_file(&token_path)
                    .map_err(|e| files::write_failed(&token_path, e))?;
                issued.tokens.retain(|t| t.tenant != tenant);
                issued.format = 1;
                issued.write(&issued_path)?;
                tenant_exists = true;
            }
        }
        let token = match token {
            Some(t) => {
                // A file without its mark (written by an older build): the mark is added.
                if !issued.tokens.iter().any(|t| t.tenant == tenant) {
                    issued
                        .tokens
                        .push(self.mark(&tenant, &login, file.as_str()));
                    issued.format = 1;
                    issued.write(&issued_path)?;
                }
                t
            }
            None => {
                // No new token once the controller is told to end.
                if crate::term::requested() {
                    return Err(Stop::failed(
                        "start.terminated",
                        "the controller is ending; no start token is issued",
                    ));
                }
                // A mark without a file: an earlier run asked for a token and ended before the
                // file was written. The token it may have got is found and revoked below, with
                // the new one (an administrator sees all tokens of the tenant).
                if let Some(m) = issued.tokens.iter().find(|t| t.tenant == tenant) {
                    orphan_since = trustcheck::time::parse(&m.issued);
                }
                // The mark comes first: whatever happens after it, the next run finds a record
                // that leads to the revocation of a token in the file.
                issued.tokens.retain(|t| t.tenant != tenant);
                issued
                    .tokens
                    .push(self.mark(&tenant, &login, file.as_str()));
                issued.format = 1;
                issued.write(&issued_path)?;
                let token = self.issue_start_token(&tenant, &login, tenant_exists)?;
                write_state(&token_path, token.as_bytes(), 0o600)?;
                token
            }
        };
        self.wait_synced(&token)?;
        let id = k.own_token_id(&token, self.cfg.now())?;
        if let Some(since) = orphan_since {
            self.revoke_orphans(&token, &id, since)?;
        }
        for t in issued.tokens.iter_mut().filter(|t| t.tenant == tenant) {
            t.token_id = id.clone();
        }
        issued.write(&issued_path)
    }

    /// Revokes the start tokens an interrupted run may have got without writing them: tokens
    /// of the own account, of kind `bearer`, valid, created since the mark of that run
    /// (`since`, with a tolerance of 5 seconds), other than the current one. Before "ready"
    /// nobody else holds a token of this account, so nothing else matches.
    fn revoke_orphans(&self, token: &str, current: &str, since: i64) -> Result<(), Stop> {
        let k = self.kernel();
        let TokenState::Valid(me) = k.me(token)? else {
            return Ok(());
        };
        for t in k.tokens(token)? {
            let created = t
                .created_at
                .as_deref()
                .and_then(crate::kernel::kernel_time)
                .map(|(c, _)| c);
            if t.account == me.account
                && t.kind == "bearer"
                && t.revoked_at.is_none()
                && t.id != current
                && created.is_some_and(|c| c >= since - 5)
            {
                k.revoke_self(token, &t.id)?;
                self.cfg.out.notice(
                    "tenant.token_revoked",
                    "revoked a start token of an interrupted run that never reached its file",
                );
            }
        }
        Ok(())
    }

    fn mark(&self, tenant: &str, login: &str, file: &str) -> IssuedToken {
        IssuedToken {
            tenant: tenant.to_string(),
            login: login.to_string(),
            token_id: String::new(),
            file: file.to_string(),
            issued: now_text(&self.cfg),
        }
    }

    /// `kernel-cli init-tenant`, or `create-token` for a tenant that exists already.
    fn issue_start_token(&self, tenant: &str, login: &str, exists: bool) -> Result<String, Stop> {
        let mut init_code = None;
        let mut token = None;
        if !exists {
            let y = self.yaml().clone();
            let mut args = vec![
                "init-tenant".into(),
                tenant.to_string(),
                "--admin".into(),
                login.to_string(),
            ];
            if y.development {
                args.push("--development".into());
            }
            if y.time_zone != "UTC" {
                args.push("--time-zone".into());
                args.push(y.time_zone.clone());
            }
            let cli = self.with_base(|b| b.kernel_cli(args))?;
            let (code, out) = self.one_shot(cli)?;
            if code == 0 {
                token = token_from_init(&out);
            } else {
                init_code = Some(code);
            }
        }
        if token.is_none() && (exists || init_code.is_some()) {
            // ASSUMPTION: an `init-tenant` that fails is taken as "the tenant exists" (an
            // earlier run ended before the token was stored; the kernel has no exit code of
            // its own for it) and followed by `create-token`; if that fails too, the stage
            // fails.
            let args = vec![
                "create-token".into(),
                tenant.to_string(),
                login.to_string(),
                "--ttl".into(),
                "1".into(),
            ];
            let cli = self.with_base(|b| b.kernel_cli(args))?;
            let (code, out) = self.one_shot(cli)?;
            if code != 0 {
                return Err(Stop::failed(
                    "tenant.init_failed",
                    match init_code {
                        Some(i) => format!("init-tenant ended with {i}, create-token with {code}"),
                        None => format!("create-token ended with {code}"),
                    },
                ));
            }
            token = first_line(&out);
        }
        token
            .filter(|t| valid_token(t))
            .ok_or_else(|| Stop::failed("tenant.no_token", "the kernel printed no start token"))
    }

    /// Waits while the kernel brings the tenant to its module versions (`GET /v1/me` says
    /// `syncing`; other calls answer `503 tenant.syncing`).
    fn wait_synced(&self, token: &str) -> Result<(), Stop> {
        let k = self.kernel();
        let deadline = Instant::now() + self.cfg.times.healthy;
        loop {
            match k.me(token)? {
                TokenState::Refused => {
                    return Err(Stop::failed(
                        "tenant.token_refused",
                        "the kernel refuses the start token",
                    ))
                }
                TokenState::Valid(me) if !me.syncing => return Ok(()),
                TokenState::Valid(_) => {}
            }
            if Instant::now() >= deadline {
                return Err(Stop::failed_with(
                    "tenant.syncing",
                    "the tenant is still being brought to its module versions",
                    6,
                ));
            }
            self.sleep(self.cfg.times.poll);
        }
    }

    // ---------------------------------------------------------------- S9

    /// Every start token revokes itself; files and marks are deleted.
    pub fn revoke_start_tokens(&self) -> Result<(), Stop> {
        let issued_path = self.cfg.paths.secret("issued.json");
        let mut issued = Issued::read(&issued_path)?;
        let k = self.kernel();
        while let Some(t) = issued.tokens.first().cloned() {
            let path = self.token_path(&t.file);
            if let Some(b) = self.token_bytes(&t.file)? {
                let token = String::from_utf8(b).unwrap_or_default();
                if valid_token(&token) && k.me(&token)?.is_valid() {
                    let id = if t.token_id.is_empty() {
                        match k.own_token_id(&token, self.cfg.now()) {
                            Ok(id) => Some(id),
                            Err(e) if e.code() == "token.not_identified" => {
                                // Nothing is revoked; the token expires within a day.
                                self.cfg.out.notice(
                                    "token.not_identified",
                                    &format!(
                                        "the start token of {} cannot be identified; it expires within a day",
                                        t.tenant
                                    ),
                                );
                                None
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        Some(t.token_id.clone())
                    };
                    if let Some(id) = id {
                        k.revoke_self(&token, &id)?;
                        if k.me(&token)? != TokenState::Refused {
                            return Err(Stop::failed(
                                "token.not_revoked",
                                format!("the start token of {} still works", t.tenant),
                            ));
                        }
                    }
                }
                if let Some(path) = &path {
                    std::fs::remove_file(path).map_err(|e| files::write_failed(path, e))?;
                }
            }
            issued.tokens.remove(0);
            issued.format = 1;
            issued.write(&issued_path)?;
        }
        Ok(())
    }

    /// Reads what [`Ctl::revoke_on_term`] needs (`start.yaml`, for the kernel address).
    pub fn load_for_term(&mut self) -> Result<(), Stop> {
        let y = StartYaml::read(&self.cfg.paths.ctl_file("start.yaml"))?
            .ok_or_else(|| Stop::failed("start.no_state", "no start.yaml"))?;
        self.yaml = Some(y);
        Ok(())
    }

    /// On `SIGTERM`: revokes the start tokens whose files exist, each with the token itself,
    /// within `until`. A mark without a file is kept (the token may be written right now; the
    /// next run finds the mark). Errors are reported, never raised: the process ends anyway.
    pub fn revoke_on_term(&self, until: Instant) {
        let issued_path = self.cfg.paths.secret("issued.json");
        let Ok(mut issued) = Issued::read(&issued_path) else {
            return;
        };
        let mut k = self.kernel();
        let mut revoked = Vec::new();
        for t in issued.tokens.clone() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            k.timeout = left;
            let Some(path) = self.token_path(&t.file) else {
                continue;
            };
            let Ok(Some(b)) = read_optional(&path) else {
                continue;
            };
            let token = String::from_utf8(b).unwrap_or_default();
            let gone = !valid_token(&token)
                || match k.me(&token) {
                    Ok(TokenState::Refused) => true,
                    Ok(TokenState::Valid(_)) => {
                        let id = if t.token_id.is_empty() {
                            k.own_token_id(&token, self.cfg.now()).ok()
                        } else {
                            Some(t.token_id.clone())
                        };
                        id.is_some_and(|id| k.revoke_self(&token, &id).is_ok())
                            && matches!(k.me(&token), Ok(TokenState::Refused))
                    }
                    Err(_) => false,
                };
            if gone {
                let _ = std::fs::remove_file(&path);
                revoked.push(t.file.clone());
            } else {
                self.cfg.out.notice(
                    "token.not_revoked",
                    &format!(
                        "the start token of {} is left to the next start; it expires within a day",
                        t.tenant
                    ),
                );
            }
        }
        if !revoked.is_empty() {
            issued.tokens.retain(|t| !revoked.contains(&t.file));
            issued.format = 1;
            let _ = issued.write(&issued_path);
        }
    }

    fn s9(&mut self) -> Result<(), Stop> {
        self.revoke_start_tokens()
    }

    // ---------------------------------------------------------------- S10

    fn s10(&mut self) -> Result<(), Stop> {
        self.wait_for_basis_images()?;
        let (tenant, login) = self.start_person()?;
        let path = self.cfg.paths.secret_file(&invite_file(&tenant, &login)?);
        if !(self.log.done("S10") && path.exists()) {
            let link = self.invite(&tenant, &login, None)?;
            write_state(&path, link.as_bytes(), 0o600)?;
        }
        self.proxy.ready()?;
        self.proxy_ready = true;
        self.log.ready = true;
        self.write_log()?;
        let addr = self.yaml().address();
        self.cfg.out.emit(crate::out::Event::Ready, &addr, "");
        self.cfg.out.notice(
            "start.next_step",
            &format!("i3cm-start invite --print --tenant {tenant}"),
        );
        Ok(())
    }

    /// `kernel-cli invite`; returns the link.
    pub fn invite(&self, tenant: &str, login: &str, ttl: Option<u32>) -> Result<String, Stop> {
        let mut args = vec!["invite".into(), tenant.to_string(), login.to_string()];
        if let Some(h) = ttl {
            args.push("--ttl".into());
            args.push(h.to_string());
        }
        let cli = self.with_base(|b| b.kernel_cli(args))?;
        let (code, out) = self.one_shot(cli)?;
        if code != 0 {
            return Err(Stop::failed(
                "invite.failed",
                format!("invite ended with {code}"),
            ));
        }
        link_from_invite(&out)
            .ok_or_else(|| Stop::failed("invite.no_link", "the kernel printed no link"))
    }

    /// The path of the link file of a tenant and login.
    pub fn invite_path(&self, tenant: &str, login: &str) -> Result<PathBuf, Stop> {
        Ok(self.cfg.paths.secret_file(&invite_file(tenant, login)?))
    }

    /// The content of a token file named in `issued.json`; a name that is not a plain file
    /// name counts as no file.
    fn token_bytes(&self, file: &str) -> Result<Option<Vec<u8>>, Stop> {
        match self.token_path(file) {
            Some(p) => read_optional(&p),
            None => Ok(None),
        }
    }

    /// The path of a token file named in `issued.json`, if the name is a plain file name.
    fn token_path(&self, file: &str) -> Option<PathBuf> {
        FileName::new(file)
            .ok()
            .map(|f| self.cfg.paths.secret_file(&f))
    }
}

/// Deletes temporary files (`.<name>.tmp-<pid>`) below `dir`, recursively.
pub fn remove_temporaries(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(t) = e.file_type() else { continue };
        if t.is_dir() {
            remove_temporaries(&e.path());
        } else if t.is_file() && name.starts_with('.') && name.contains(".tmp-") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// The containers an open `repair` named: `params.containers`, or else its `step`.
/// The named case for missing data volumes, from how many of the three are missing.
pub fn data_volumes_case(missing: usize) -> Result<(), Stop> {
    match missing {
        0 => Ok(()),
        3 => Err(Stop::halt(
            "state.state_without_data",
            "the start reached the database stage before, but the data volumes are missing",
            "restore the volumes with `restore`, or reset the state with `reset-state --confirm`",
        )),
        _ => Err(Stop::halt(
            "state.partial_data",
            "only part of the data volumes is there; no command removes data",
            "restore the missing data volumes, or remove the others with the runtime",
        )),
    }
}

/// One name of a `repair`, checked.
struct RepairItem {
    member: Member,
    name: String,
    hash: String,
    found: Option<crate::runtime::Container>,
    fine: bool,
}

/// The role in a member's name, for messages.
fn members_role(name: &str, prefix: &str) -> String {
    name.strip_prefix(&format!("{prefix}-basis-"))
        .unwrap_or(name)
        .to_string()
}

pub fn repair_names(op: &Operation) -> Vec<String> {
    let listed: Vec<String> = op
        .params
        .get("containers")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if listed.is_empty() {
        vec![op.step.clone()]
    } else {
        listed
    }
}

fn foreign(name: &str) -> Stop {
    Stop::halt(
        "state.foreign_container",
        format!("the name {name} is taken by an object without the label of this instance"),
        format!("remove or rename {name}; nothing was changed"),
    )
}

/// Whether an image answer names `reference` (or its digest) in `RepoDigests`.
pub fn repo_digest_matches(v: &serde_json::Value, reference: &str, digest: &str) -> bool {
    v["RepoDigests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d.as_str())
        .any(|d| d == reference || d.ends_with(&format!("@{digest}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(version_in("0.1.0", "0.1.0", "0.9.0"));
        assert!(version_in("0.1.0-rc1", "0.1.0-rc1", "0.9.0"));
        assert!(!version_in("0.1.0-rc1", "0.1.0", "0.9.0"));
        assert!(!version_in("1.0.0", "0.1.0", "0.9.0"));
        assert_eq!(
            token_from_init(b"{\n  \"tenant\": \"dev\",\n  \"token\": \"abc.def\"\n}\n").as_deref(),
            Some("abc.def")
        );
        assert_eq!(first_line(b"\n tok \nx").as_deref(), Some("tok"));
        assert!(valid_token("a.b-c") && !valid_token("a b") && !valid_token(""));
        assert_eq!(
            link_from_invite(b"note\nhttp://localhost:8090/#invite=xyz\n").as_deref(),
            Some("http://localhost:8090/#invite=xyz")
        );
        assert_eq!(link_from_invite(b"error: tenant unknown\n"), None);
        assert_eq!(
            invite_file("dev", "admin").unwrap().as_str(),
            "invite-dev-admin.txt"
        );
        assert!(invite_file("..", "x/y").is_err());
        let v = serde_json::json!({"RepoDigests": ["a/b@sha256:00"]});
        assert!(repo_digest_matches(&v, "a/b@sha256:00", "sha256:00"));
        assert!(!repo_digest_matches(&v, "a/c@sha256:11", "sha256:11"));
    }
}
