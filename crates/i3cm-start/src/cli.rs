//! The command line: the start of the container (`up single`, `up backend`, or no profile), the two
//! roles PID 1 starts (`proxyd`, `controld`), and the commands run through `exec`.

use std::collections::BTreeMap;
use std::fmt;

/// Default instance name.
pub const DEFAULT_INSTANCE: &str = "i3cm";
/// Default local port of the user interface.
pub const DEFAULT_PORT: u16 = 8090;
/// Most `--avoid-subnet` switches.
pub const MAX_AVOID_SUBNETS: usize = 8;

/// A wrong call (exit code 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn usage<T>(s: impl Into<String>) -> Result<T, UsageError> {
    Err(UsageError(s.into()))
}

/// Mode of the instance given at the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Single workstation.
    Single,
    /// Backend.
    Backend,
}

impl Mode {
    /// The name in the state files.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Single => "single",
            Mode::Backend => "backend",
        }
    }

    /// The word of the profile on the command line and in messages.
    pub fn word(self) -> &'static str {
        match self {
            Mode::Single => "single",
            Mode::Backend => "backend",
        }
    }
}

/// The arguments of the start command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartArgs {
    /// `up single`, `up backend`, or none (continue in the saved profile).
    pub mode: Option<Mode>,
    /// `--development` (only `single`).
    pub development: bool,
    /// `--tenant`: the working tenant the start creates (`single`: `main`, with
    /// `--development` `dev`; `backend`: none).
    pub tenant: Option<String>,
    /// The login of the first person (`--login`; in `backend` the same as `--operator`).
    pub login: String,
    /// `--port`.
    pub port: u16,
    /// `--name` (only `backend`).
    pub public_name: Option<String>,
    /// `--operator` (only `backend`).
    pub operator: Option<String>,
    /// `--behind-proxy` (only `backend`).
    pub behind_proxy: bool,
    /// `--http-port` (only `backend`).
    pub http_port: u16,
    /// `--https-port` (only `backend`).
    pub https_port: u16,
    /// `--tls-cert` (only `backend`).
    pub tls_cert: bool,
    /// `--instance`.
    pub instance: String,
    /// `--avoid-subnet`, IPv4 CIDR, at most eight.
    pub avoid_subnets: Vec<String>,
    /// `--restore <volume>`.
    pub restore: Option<String>,
    /// `--replace` (only for the launcher).
    pub replace: bool,
}

/// What a call asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// The start of the container (runs as PID 1).
    Start(StartArgs),
    /// The socket proxy, started by PID 1 with the path of its settings file.
    Proxyd(String),
    /// The controller, started by PID 1.
    Controld,
    /// A command run through `exec`.
    Command(Command),
    /// `help [<command>] [--json]`.
    Help {
        /// The command asked about.
        command: Option<String>,
        /// `--json`.
        json: bool,
    },
    /// `version [--json]`.
    Version {
        /// `--json`.
        json: bool,
    },
}

/// A command with its options, checked against its table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The command name.
    pub name: &'static str,
    /// Positional arguments.
    pub positional: Vec<String>,
    /// Options; a switch without value has an empty string, repeated options keep all values.
    pub options: BTreeMap<&'static str, Vec<String>>,
}

impl Command {
    /// Whether `--json` was given.
    pub fn json(&self) -> bool {
        self.options.contains_key("--json")
    }
}

/// How an option takes its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arity {
    /// A switch.
    Flag,
    /// One value, at most once.
    One,
    /// One value, repeatable.
    Many,
}

use Arity::{Flag, Many, One};

/// One command of the table: name, positional arguments (min, max), options, required
/// options, and a one-line summary for `help`.
pub struct CommandSpec {
    /// Name.
    pub name: &'static str,
    min: usize,
    max: usize,
    options: &'static [(&'static str, Arity)],
    required: &'static [&'static str],
    /// Usage line.
    pub usage: &'static str,
    /// Summary for `help`.
    pub summary: &'static str,
}

/// The commands run through `exec`.
pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "status",
        min: 0,
        max: 0,
        options: &[("--resources", Flag)],
        required: &[],
        usage: "status [--resources] [--json]",
        summary: "mode, stage, runtime, release, lists, deployments, messages",
    },
    CommandSpec {
        name: "check",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "check [--json]",
        summary: "prerequisites of the host and the runtime",
    },
    CommandSpec {
        name: "invite",
        min: 0,
        max: 1,
        options: &[
            ("--operator", Flag),
            ("--tenant", One),
            ("--ttl", One),
            ("--print", Flag),
        ],
        required: &[],
        usage: "invite [<login>] [--operator] [--tenant <t>] [--ttl <h>] [--print]",
        summary: "issue a new invitation link",
    },
    CommandSpec {
        name: "backup",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "backup [--json]",
        summary: "back up the instance into a new volume",
    },
    CommandSpec {
        name: "restore",
        min: 1,
        max: 1,
        options: &[("--confirm", Flag)],
        required: &[],
        usage: "restore <volume> --confirm",
        summary: "restore a backup",
    },
    CommandSpec {
        name: "mode",
        min: 1,
        max: 1,
        options: &[
            ("--name", One),
            ("--operator", One),
            ("--behind-proxy", Flag),
            ("--confirm", Flag),
        ],
        required: &[],
        usage: "mode backend --name <n> [--operator <l>] [--behind-proxy] | mode single --confirm",
        summary: "move between single workstation and backend",
    },
    CommandSpec {
        name: "upgrade",
        min: 1,
        max: 1,
        options: &[("--confirm", Flag)],
        required: &[],
        usage: "upgrade <set> --confirm",
        summary: "move the base set to another release",
    },
    CommandSpec {
        name: "add-cert",
        min: 0,
        max: 0,
        options: &[
            ("--name", One),
            ("--url", One),
            ("--registry", Many),
            ("--module-prefix", One),
            ("--module-key", Many),
            ("--expect-sha256", One),
        ],
        required: &["--name", "--url", "--registry", "--expect-sha256"],
        usage: "add-cert --name <k> --url <u> --registry <p>... [--module-prefix <m>] \
                [--module-key <hex>]... --expect-sha256 <hex>  (root.json on stdin)",
        summary: "note a list of one's own (confirm with confirm-cert)",
    },
    CommandSpec {
        name: "confirm-cert",
        min: 0,
        max: 0,
        options: &[("--name", One)],
        required: &["--name"],
        usage: "confirm-cert --name <k>",
        summary: "put a noted list into force (needs a terminal)",
    },
    CommandSpec {
        name: "list-certs",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "list-certs [--json]",
        summary: "trusted and noted lists",
    },
    CommandSpec {
        name: "remove-cert",
        min: 0,
        max: 0,
        options: &[("--name", One), ("--confirm", Flag)],
        required: &["--name"],
        usage: "remove-cert --name <k> [--confirm]",
        summary: "remove a list of one's own",
    },
    CommandSpec {
        name: "dev-install",
        min: 1,
        max: 1,
        options: &[],
        required: &[],
        usage: "dev-install <name>-<version>.tar.gz  (package on stdin)",
        summary: "install a locally built module package (development instance only)",
    },
    CommandSpec {
        name: "secret",
        min: 0,
        max: 2,
        options: &[("--basis", One)],
        required: &[],
        usage: "secret <deployment> <name> | secret --basis tls  (value on stdin)",
        summary: "store credentials for a deployment, or the own certificate",
    },
    CommandSpec {
        name: "repair",
        min: 0,
        max: 0,
        options: &[("--confirm", Flag)],
        required: &[],
        usage: "repair [--confirm]",
        summary: "show and repair drift of the base set",
    },
    CommandSpec {
        name: "rejoin",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "rejoin",
        summary: "a new token after the own account was revoked",
    },
    CommandSpec {
        name: "adopt",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "adopt  (database password on stdin)",
        summary: "rebuild the state for existing data",
    },
    CommandSpec {
        name: "reset-state",
        min: 0,
        max: 0,
        options: &[("--confirm", Flag), ("--abort", Flag)],
        required: &[],
        usage: "reset-state --confirm | reset-state --abort",
        summary: "set the state aside and begin again (state without data)",
    },
    CommandSpec {
        name: "trust-reset",
        min: 0,
        max: 0,
        options: &[("--list", One), ("--confirm", Flag)],
        required: &["--list"],
        usage: "trust-reset --list <k> --confirm",
        summary: "let the proxy forget the version of one list (the way out of trust.stale)",
    },
    CommandSpec {
        name: "stop-all",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "stop-all",
        summary: "stop all containers of the instance in order",
    },
    CommandSpec {
        name: "start-all",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "start-all",
        summary: "lift stop-all",
    },
    CommandSpec {
        name: "catalog",
        min: 0,
        max: 0,
        options: &[],
        required: &[],
        usage: "catalog [--json]",
        summary: "what the verified lists offer",
    },
];

/// Looks a command up.
pub fn command_spec(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|c| c.name == name)
}

fn parse_command(spec: &'static CommandSpec, args: &[String]) -> Result<Command, UsageError> {
    let mut positional = Vec::new();
    let mut options: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positional.extend(it.by_ref().cloned());
            break;
        }
        if !a.starts_with("--") {
            positional.push(a.clone());
            continue;
        }
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (a.as_str(), None),
        };
        // `--json` is open to every command.
        let found = spec
            .options
            .iter()
            .chain([("--json", Flag)].iter())
            .find(|(k, _)| *k == key);
        let Some(&(k, arity)) = found else {
            return usage(format!("{}: unknown option {key}", spec.name));
        };
        let value = match arity {
            Flag => {
                if inline.is_some() {
                    return usage(format!("{}: {k} takes no value", spec.name));
                }
                String::new()
            }
            One | Many => match inline.or_else(|| it.next().cloned()) {
                Some(v) if !v.is_empty() => v,
                _ => return usage(format!("{}: {k} needs a value", spec.name)),
            },
        };
        let entry = options.entry(k).or_default();
        if !entry.is_empty() && arity != Many {
            return usage(format!("{}: {k} given twice", spec.name));
        }
        entry.push(value);
    }
    if positional.len() < spec.min || positional.len() > spec.max {
        return usage(format!("usage: i3cm-start {}", spec.usage));
    }
    for r in spec.required {
        if !options.contains_key(r) {
            return usage(format!("{}: {r} is required", spec.name));
        }
    }
    let cmd = Command {
        name: spec.name,
        positional,
        options,
    };
    check_forms(&cmd)?;
    Ok(cmd)
}

/// The forms the table cannot express.
fn check_forms(c: &Command) -> Result<(), UsageError> {
    let has = |k: &str| c.options.contains_key(k);
    match c.name {
        "mode" => match c.positional[0].as_str() {
            "backend" if has("--name") && !has("--confirm") => Ok(()),
            "backend" => {
                usage("usage: i3cm-start mode backend --name <n> [--operator <l>] [--behind-proxy]")
            }
            "single" if !has("--name") && !has("--operator") && !has("--behind-proxy") => Ok(()),
            _ => usage("usage: i3cm-start mode backend --name <n> … | mode single --confirm"),
        },
        "secret" => match (c.positional.len(), c.options.get("--basis")) {
            (2, None) => Ok(()),
            (0, Some(v)) if v[0] == "tls" => Ok(()),
            _ => usage("usage: i3cm-start secret <deployment> <name> | secret --basis tls"),
        },
        _ => Ok(()),
    }
}

fn port(v: &str) -> Result<u16, UsageError> {
    match v.parse::<u16>() {
        Ok(n) if n > 0 && v.bytes().all(|c| c.is_ascii_digit()) => Ok(n),
        _ => usage(format!("{v:?} is not a port")),
    }
}

/// Parses the start command: `up single …`, `up backend …`, `up` with options only, or
/// options without a profile. There is no alias: `solo …` and `backend …` without `up`, and
/// `up solo`, are wrong calls.
pub fn parse_start(args: &[String]) -> Result<StartArgs, UsageError> {
    let args = match args.first().map(String::as_str) {
        Some("up") => &args[1..],
        Some(w @ ("solo" | "backend")) => {
            let p = if w == "solo" { "single" } else { "backend" };
            return usage(format!("{w:?} is not a command; the start is `up {p} …`"));
        }
        _ => args,
    };
    let (mode, rest) = match args.first().map(String::as_str) {
        Some("solo") => {
            return usage("the profile is called \"single\": `up single …`");
        }
        Some("single") => (Some(Mode::Single), &args[1..]),
        Some("backend") => (Some(Mode::Backend), &args[1..]),
        _ => (None, args),
    };
    let mut seen: Vec<&str> = Vec::new();
    let mut s = StartArgs {
        mode,
        development: false,
        tenant: None,
        login: "admin".into(),
        port: DEFAULT_PORT,
        public_name: None,
        operator: None,
        behind_proxy: false,
        http_port: 80,
        https_port: 443,
        tls_cert: false,
        instance: DEFAULT_INSTANCE.into(),
        avoid_subnets: Vec::new(),
        restore: None,
        replace: false,
    };
    let mut tenant = None;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let only = |m: Mode| -> Result<(), UsageError> {
            if mode == Some(m) {
                Ok(())
            } else {
                usage(format!("{key} is only for up {}", m.word()))
            }
        };
        let flags = ["--development", "--behind-proxy", "--tls-cert", "--replace"];
        if flags.contains(&key) && inline.is_some() {
            return usage(format!("{key} takes no value"));
        }
        let mut value = || -> Result<String, UsageError> {
            match inline.clone().or_else(|| it.next().cloned()) {
                Some(v) if !v.is_empty() => Ok(v),
                _ => usage(format!("{key} needs a value")),
            }
        };
        if key != "--avoid-subnet" && seen.contains(&key) {
            return usage(format!("{key} given twice"));
        }
        match key {
            "--development" => {
                only(Mode::Single)?;
                s.development = true;
            }
            "--tenant" => {
                if mode.is_none() {
                    return usage("--tenant needs a profile");
                }
                tenant = Some(simple(&value()?)?);
            }
            "--login" | "--operator" if mode == Some(Mode::Backend) => {
                if seen.contains(&"--login") || seen.contains(&"--operator") {
                    return usage("--login and --operator mean the same in backend; give one");
                }
                s.operator = Some(simple(&value()?)?);
            }
            "--login" => {
                only(Mode::Single)?;
                s.login = simple(&value()?)?;
            }
            "--port" => {
                if mode.is_none() {
                    return usage("--port needs a mode");
                }
                s.port = port(&value()?)?;
            }
            "--name" => {
                only(Mode::Backend)?;
                let v = value()?;
                if !policy::names::is_fqdn(&v) {
                    return usage(format!("{v:?} is not a public DNS name"));
                }
                s.public_name = Some(v);
            }
            "--operator" => {
                only(Mode::Backend)?;
            }
            "--replace" => s.replace = true,
            "--behind-proxy" => {
                only(Mode::Backend)?;
                s.behind_proxy = true;
            }
            "--http-port" => {
                only(Mode::Backend)?;
                s.http_port = port(&value()?)?;
            }
            "--https-port" => {
                only(Mode::Backend)?;
                s.https_port = port(&value()?)?;
            }
            "--tls-cert" => {
                only(Mode::Backend)?;
                s.tls_cert = true;
            }
            "--instance" => {
                let v = value()?;
                if policy::names::InstanceName::new(&v).is_err() {
                    return usage(format!("{v:?} is not a valid instance name"));
                }
                s.instance = v;
            }
            "--avoid-subnet" => {
                let v = value()?;
                if policy::state::Ipv4Net::parse(&v).is_none() {
                    return usage(format!("{v:?} is not an IPv4 network (CIDR)"));
                }
                if s.avoid_subnets.len() == MAX_AVOID_SUBNETS {
                    return usage("--avoid-subnet at most eight times");
                }
                s.avoid_subnets.push(v);
            }
            "--restore" => {
                let v = value()?;
                if !policy::names::is_simple_name(&v) {
                    return usage(format!("{v:?} is not a volume name"));
                }
                s.restore = Some(v);
            }
            k if k.starts_with("--") => return usage(format!("unknown option {k}")),
            k => return usage(format!("unknown command {k:?}")),
        }
        seen.push(key);
    }
    match mode {
        // ASSUMPTION: until the kernel supports TLS sign-in for a single workstation,
        // `single` without `--development` is a wrong call, not a missing prerequisite.
        Some(Mode::Single) if !s.development => {
            return usage("up single needs --development for now");
        }
        Some(Mode::Backend) if s.public_name.is_none() || s.operator.is_none() => {
            return usage("up backend needs --name and --operator");
        }
        // ASSUMPTION: `--behind-proxy` publishes only the local port; the ports of the
        // reverse proxy make no sense with it.
        Some(Mode::Backend)
            if s.behind_proxy
                && (seen.contains(&"--http-port") || seen.contains(&"--https-port")) =>
        {
            return usage("--http-port and --https-port do not go with --behind-proxy");
        }
        // ASSUMPTION: `--port` in `backend` only together with `--behind-proxy`.
        Some(Mode::Backend) if !s.behind_proxy && seen.contains(&"--port") => {
            return usage("--port in backend only with --behind-proxy");
        }
        _ => {}
    }
    s.tenant = match (mode, tenant) {
        (_, Some(t)) => Some(t),
        (Some(Mode::Single), None) => Some(if s.development { "dev" } else { "main" }.into()),
        _ => None,
    };
    if let Some(op) = &s.operator {
        s.login = op.clone();
    }
    Ok(s)
}

fn simple(v: &str) -> Result<String, UsageError> {
    if policy::names::is_simple_name(v) {
        Ok(v.to_string())
    } else {
        usage(format!(
            "{v:?} is not a simple name ([A-Za-z0-9-], at most 63)"
        ))
    }
}

/// Parses the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Invocation, UsageError> {
    let Some(first) = args.first() else {
        return parse_start(args).map(Invocation::Start);
    };
    match first.as_str() {
        "up" | "solo" | "backend" => parse_start(args).map(Invocation::Start),
        a if a.starts_with("--") && a != "--help" && a != "--version" => {
            parse_start(args).map(Invocation::Start)
        }
        "proxyd" => match args {
            [_, path] if path.starts_with('/') => Ok(Invocation::Proxyd(path.clone())),
            _ => usage("usage: i3cm-start proxyd <absolute path of the settings file>"),
        },
        "controld" => match args {
            [_] => Ok(Invocation::Controld),
            _ => usage("usage: i3cm-start controld"),
        },
        "help" | "--help" | "-h" => {
            let json = args[1..].iter().any(|a| a == "--json");
            let rest: Vec<&String> = args[1..].iter().filter(|a| *a != "--json").collect();
            match rest.as_slice() {
                [] => Ok(Invocation::Help {
                    command: None,
                    json,
                }),
                [c] if command_spec(c).is_some() => Ok(Invocation::Help {
                    command: Some((*c).clone()),
                    json,
                }),
                [c] => usage(format!("unknown command {c:?}")),
                _ => usage("usage: i3cm-start help [<command>] [--json]"),
            }
        }
        "version" | "--version" => match &args[1..] {
            [] => Ok(Invocation::Version { json: false }),
            [j] if j == "--json" => Ok(Invocation::Version { json: true }),
            _ => usage("usage: i3cm-start version [--json]"),
        },
        name => match command_spec(name) {
            Some(spec) => parse_command(spec, &args[1..]).map(Invocation::Command),
            None => usage(format!("unknown command {name:?}; see i3cm-start help")),
        },
    }
}

/// Commands that change something only with `--confirm`; without it they end with exit 8
/// before anything else happens.
pub fn confirm_missing(c: &Command) -> bool {
    let needs = match c.name {
        "restore" | "upgrade" | "trust-reset" => true,
        // ASSUMPTION: `--abort` ends a begun reset and touches no data: no confirmation.
        "reset-state" => !c.options.contains_key("--abort"),
        "mode" => c.positional[0] == "single",
        _ => false,
    };
    needs && !c.options.contains_key("--confirm")
}

/// Commands that need a terminal at stdin and stdout (`invite --print`, `confirm-cert`).
pub fn needs_terminal(c: &Command) -> bool {
    c.name == "confirm-cert" || (c.name == "invite" && c.options.contains_key("--print"))
}

/// Whether the arguments ask for the start of the container (a mode, a start option, or
/// nothing), as opposed to a command.
pub fn is_start_call(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        None | Some("up") | Some("solo") | Some("backend") => true,
        Some(a) => a.starts_with("--") && a != "--help" && a != "--version",
    }
}

/// The text of `help`.
pub fn help_text(command: Option<&str>) -> String {
    if let Some(spec) = command.and_then(command_spec) {
        return format!("usage: i3cm-start {}\n\n{}\n", spec.usage, spec.summary);
    }
    let mut out = String::from(
        "i3cm-start: starts and keeps an i3cm instance.\n\n\
         Start of the container (entry point):\n  \
         up single --development [--tenant <t>] [--login <l>] [--port <n>]\n  \
         up backend --name <public name> --operator <login> [--tenant <t>]\n             \
         [--behind-proxy [--port <n>]] [--http-port <n> --https-port <m>] [--tls-cert]\n  \
         common: [--instance <name>] [--avoid-subnet <CIDR>]... [--restore <volume>]\n  \
         up without a profile: continue in the saved profile\n\n\
         Commands (through `exec`):\n",
    );
    for c in COMMANDS {
        out.push_str(&format!("  {:<13} {}\n", c.name, c.summary));
    }
    out.push_str("  help          this text, or `help <command>`\n");
    out.push_str("  version       version of this program (`--json`)\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    fn start(s: &str) -> Result<StartArgs, UsageError> {
        match parse(&a(s))? {
            Invocation::Start(s) => Ok(s),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_documented_start_line() {
        let s = start("up single --development --tenant dev --login admin --port 8090").unwrap();
        assert_eq!(s.mode, Some(Mode::Single));
        assert!(s.development);
        assert_eq!(
            (s.tenant.as_deref(), s.login.as_str(), s.port),
            (Some("dev"), "admin", 8090)
        );
        assert_eq!(s.instance, "i3cm");
        // No alias, and no form without `up`.
        for bad in [
            "solo --development --tenant dev --login admin --port 8090",
            "up solo --development",
            "backend --name i3cm.example.org --operator ops",
        ] {
            assert!(start(bad).is_err(), "{bad}");
            assert!(parse(&a(bad)).is_err(), "{bad}");
            assert!(is_start_call(&a(bad)), "{bad}");
        }
    }

    #[test]
    fn profiles_and_up() {
        assert_eq!(start("up").unwrap().mode, None);
        assert_eq!(start("up --instance prod").unwrap().instance, "prod");
        let b = start("up backend --name i3cm.example.org --login ops").unwrap();
        assert_eq!(
            (b.operator.as_deref(), b.login.as_str()),
            (Some("ops"), "ops")
        );
        assert_eq!(b.tenant, None);
        let b = start("up backend --name i3cm.example.org --operator ops --tenant acme").unwrap();
        assert_eq!(b.tenant.as_deref(), Some("acme"));
        assert!(start("up backend --name i3cm.example.org --operator a --login b").is_err());
        assert!(start("up single --development --replace").unwrap().replace);
        assert!(start("up single --development --replace=yes").is_err());
        assert!(start("up --tenant x").is_err());
        assert!(start("up up single --development").is_err());
        let e = start("up single").unwrap_err();
        assert!(e.0.contains("up single"), "{}", e.0);
        assert!(is_start_call(&a("up single")));
    }

    #[test]
    fn defaults_and_backend() {
        let s = start("up single --development").unwrap();
        assert_eq!(s.tenant.as_deref(), Some("dev"));
        let b = start("up backend --name i3cm.example.org --operator ops --instance prod").unwrap();
        assert_eq!(b.mode, Some(Mode::Backend));
        assert_eq!(b.public_name.as_deref(), Some("i3cm.example.org"));
        assert_eq!((b.http_port, b.https_port, b.port), (80, 443, 8090));
        let b =
            start("up backend --name i3cm.example.org --operator ops --behind-proxy --port=9000")
                .unwrap();
        assert!(b.behind_proxy);
        assert_eq!(b.port, 9000);
        let none = start("--avoid-subnet 192.168.178.0/24 --avoid-subnet 10.8.0.0/16").unwrap();
        assert_eq!(none.mode, None);
        assert_eq!(none.avoid_subnets.len(), 2);
        assert_eq!(parse(&[]).unwrap(), Invocation::Start(start("").unwrap()));
    }

    #[test]
    fn wrong_start_calls() {
        for bad in [
            "up single",
            "up single --development --name x.example.org",
            "up single --development --port 0",
            "up single --development --port +80",
            "up single --development --port 70000",
            "up single --development --tenant bad_name",
            "up single --development --development",
            "up single --development=yes",
            "backend --name x.example.org",
            "backend --operator ops",
            "backend --name localhost --operator ops",
            "backend --name x.example.org --operator ops --development",
            "backend --name x.example.org --operator ops --port 9000",
            "backend --name x.example.org --operator ops --behind-proxy --http-port 8080",
            "up single --development --instance Bad!",
            "up single --development --avoid-subnet 10.0.0.0",
            "up single --development --avoid-subnet fd00::/8",
            "up single --development --unknown",
            "up single --development extra",
            "--port 9000",
            "--tenant x",
        ] {
            assert!(parse(&a(bad)).is_err(), "{bad}");
        }
        let nine = "up single --development".to_string() + &" --avoid-subnet 10.0.0.0/24".repeat(9);
        assert!(parse(&a(&nine)).is_err());
    }

    #[test]
    fn roles() {
        assert_eq!(
            parse(&a("proxyd /run/i3cm/proxyd.json")).unwrap(),
            Invocation::Proxyd("/run/i3cm/proxyd.json".into())
        );
        assert!(parse(&a("proxyd relative.json")).is_err());
        assert!(parse(&a("proxyd")).is_err());
        assert_eq!(parse(&a("controld")).unwrap(), Invocation::Controld);
        assert!(parse(&a("controld x")).is_err());
    }

    #[test]
    fn help_and_version() {
        assert_eq!(
            parse(&a("help")).unwrap(),
            Invocation::Help {
                command: None,
                json: false
            }
        );
        assert_eq!(
            parse(&a("help add-cert --json")).unwrap(),
            Invocation::Help {
                command: Some("add-cert".into()),
                json: true
            }
        );
        assert!(parse(&a("help nothing")).is_err());
        assert_eq!(
            parse(&a("version")).unwrap(),
            Invocation::Version { json: false }
        );
        assert_eq!(
            parse(&a("version --json")).unwrap(),
            Invocation::Version { json: true }
        );
        assert!(parse(&a("version --yaml")).is_err());
        let h = help_text(None);
        for c in COMMANDS {
            assert!(h.contains(c.name), "{}", c.name);
        }
    }

    fn cmd(s: &str) -> Result<Command, UsageError> {
        match parse(&a(s))? {
            Invocation::Command(c) => Ok(c),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn internal_steps_are_no_switches() {
        for sw in controld::ctlsock::INTERNAL_SWITCHES {
            for c in [
                "remove-cert --name acme",
                "invite bob --tenant dev",
                "dev-install a-1.0.0.tar.gz",
                "reset-state --confirm",
            ] {
                assert!(cmd(&format!("{c} {sw}")).is_err(), "{c} {sw}");
                assert!(cmd(&format!("{c} {sw} x")).is_err(), "{c} {sw} x");
            }
            assert!(!help_text(None).contains(sw), "{sw}");
            for c in COMMANDS {
                assert!(!help_text(Some(c.name)).contains(sw), "{} {sw}", c.name);
            }
        }
    }

    #[test]
    fn commands_follow_their_table() {
        let c = cmd("status --resources --json").unwrap();
        assert!(c.json() && c.options.contains_key("--resources"));
        let c = cmd(
            "add-cert --name acme --url https://l.acme.example/ --registry r.acme.example/a/ \
             --registry r.acme.example/b/ --module-key ab --expect-sha256 00",
        )
        .unwrap();
        assert_eq!(c.options["--registry"].len(), 2);
        assert_eq!(
            cmd("invite eve --tenant=main --ttl 24").unwrap().positional,
            ["eve"]
        );
        cmd("mode backend --name i3cm.example.org").unwrap();
        cmd("mode single --confirm").unwrap();
        cmd("secret E1 smtp-credentials").unwrap();
        cmd("secret --basis tls").unwrap();
        cmd("dev-install my-tool-0.1.0.tar.gz").unwrap();
        for bad in [
            "status --nope",
            "status extra",
            "status --json=1",
            "add-cert --name acme",
            "confirm-cert",
            "confirm-cert --name a --name b",
            "invite a b",
            "invite --tenant",
            "restore",
            "mode backend",
            "mode single --name x",
            "mode solo --confirm",
            "mode sideways",
            "secret E1",
            "secret --basis other",
            "secret E1 x --basis tls",
            "dev-install",
            "down",
        ] {
            assert!(parse(&a(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn start_calls() {
        assert!(is_start_call(&[]));
        assert!(is_start_call(&a("up single --developmnt")));
        assert!(is_start_call(&a("--instance x")));
        assert!(!is_start_call(&a("stauts")));
        assert!(!is_start_call(&a("version --jsn")));
        assert!(!is_start_call(&a("--help")));
    }

    #[test]
    fn confirmation_and_terminal() {
        for c in [
            "restore P-backup-1",
            "upgrade 2026.12",
            "reset-state",
            "mode single",
        ] {
            assert!(confirm_missing(&cmd(c).unwrap()), "{c}");
            assert!(
                !confirm_missing(&cmd(&format!("{c} --confirm")).unwrap()),
                "{c}"
            );
        }
        assert!(!confirm_missing(
            &cmd("mode backend --name i3cm.example.org").unwrap()
        ));
        assert!(!confirm_missing(&cmd("remove-cert --name acme").unwrap()));
        assert!(needs_terminal(&cmd("invite --print").unwrap()));
        assert!(needs_terminal(&cmd("confirm-cert --name acme").unwrap()));
        assert!(!needs_terminal(&cmd("invite").unwrap()));
    }
}
