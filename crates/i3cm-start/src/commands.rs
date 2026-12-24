//! The `exec` side of the commands the controller serves: the parsed command goes over the
//! command socket (`/run/i3cm/ctl/ctl.sock`, owner 10001, mode 0600); the answer is printed as
//! text or as one JSON object.

use crate::cli::Command;
use crate::{exit, output, sys};
use controld::ctlsock::{Answer, CommandRequest};
use std::time::Duration;

/// The command socket, at the same place the controller binds it.
pub fn ctl_socket() -> std::path::PathBuf {
    controld::config::Paths::container().ctl_socket()
}

/// Whether the controller serves `name`.
pub fn served(name: &str) -> bool {
    controld::commands::SERVED.contains(&name)
}

/// The request for a parsed command.
pub fn request(c: &Command) -> CommandRequest {
    CommandRequest {
        command: c.name.to_string(),
        positional: c.positional.clone(),
        options: c
            .options
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
        ..Default::default()
    }
}

/// The socket belongs to the controller's user: an `exec` as user 0 (without the capability
/// to override file modes) takes that user first.
fn become_controller() {
    if sys::euid() == 0 {
        let _ = sys::set_no_new_privs();
        let _ = sys::set_identity(
            crate::layout::CONTROLLER_UID,
            crate::layout::CONTROLLER_GID,
            &[],
        );
    }
}

/// Prints an answer and returns the exit code.
pub fn print(c: &Command, a: &Answer, terminal: bool) -> i32 {
    if c.json() {
        let v = if a.code == 0 {
            output::ok_json(a.data.clone())
        } else {
            let mut v = output::error_json(
                a.code,
                a.id.as_deref().unwrap_or("error"),
                &a.detail,
                &a.next,
            );
            v["data"] = a.data.clone();
            v
        };
        println!("{}", output::visible(&v.to_string()));
    } else {
        print!("{}", output::visible(&a.text));
    }
    // The one secret a command prints: the link of `invite --print`, only to a terminal.
    if let Some(link) = &a.secret {
        if terminal && !c.json() {
            println!("{}", output::visible(link));
        }
    }
    if a.code != 0 {
        eprintln!(
            "{}",
            output::error_line(a.id.as_deref().unwrap_or("error"), &a.detail, &a.next)
        );
    }
    a.code
}

/// `version`: always answers. Inside the container the controller adds the release and the
/// images (`--json`); without an answer only the own version is printed.
pub fn version(json: bool) -> i32 {
    let req = CommandRequest {
        command: "version".into(),
        positional: vec![],
        options: Default::default(),
        ..Default::default()
    };
    // Not asked for first whether the socket exists: user 0 may not look into the controller's
    // directory in the hardened container. Without a socket the call ends at once.
    become_controller();
    let answer = controld::ctlsock::call(&ctl_socket(), &req, Duration::from_secs(5)).ok();
    match answer.filter(|a| a.code == 0) {
        Some(a) if json => println!("{}", output::visible(&output::ok_json(a.data).to_string())),
        Some(a) => print!("{}", output::visible(&a.text)),
        None => println!("{}", output::version(json)),
    }
    crate::exit::OK
}

/// Runs a served command against the controller.
pub fn run(c: &Command, terminal: bool) -> i32 {
    become_controller();
    match controld::ctlsock::call(&ctl_socket(), &request(c), Duration::from_secs(900)) {
        Ok(a) => print(c, &a, terminal),
        Err(e) => {
            let state = crate::pidstate::read(&crate::layout::Layout::container().run_dir);
            print(c, &unanswered(&e, state.as_ref()), terminal)
        }
    }
}

/// The answer when the controller does not answer, after `state.json` of PID 1: a halt is
/// exit 4 with the child's reason (or the code of PID 1), a missing prerequisite exit 3,
/// anything else (also a missing or unreadable file) exit 1 `ctl.unavailable`. The content
/// of the file is the data of the answer (`status --json` shows it).
pub fn unanswered(err: &str, state: Option<&crate::pidstate::Pid1State>) -> Answer {
    let detail = format!("the controller does not answer: {err}");
    let next = "read the log of the container i3cm-start";
    let mut a = match state {
        Some(s) if s.halted.is_some() => {
            let code = s.reason.clone().or(s.halted.clone()).unwrap_or_default();
            Answer::fail(exit::STOPPED, &code, detail, next)
        }
        Some(s) if s.waiting.is_some() => Answer::fail(
            exit::PREREQUISITE,
            s.waiting.as_deref().unwrap_or_default(),
            detail,
            next,
        ),
        _ => Answer::fail(exit::ERROR, "ctl.unavailable", detail, next),
    };
    if let Some(s) = state {
        a.data = s.to_json();
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{parse, Invocation};

    fn command(args: &[&str]) -> Command {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        match parse(&a).unwrap() {
            Invocation::Command(c) => c,
            _ => panic!("not a command"),
        }
    }

    #[test]
    fn requests_and_answers() {
        let c = command(&["invite", "admin", "--tenant", "dev", "--json"]);
        assert!(served(c.name));
        assert!(!served("restore"));
        let r = request(&c);
        assert_eq!(r.command, "invite");
        assert_eq!(r.positional, ["admin"]);
        assert_eq!(r.value("--tenant"), Some("dev"));
        assert!(r.has("--json"));
        let mut a = Answer::fail(8, "confirm.missing", "d", "n");
        a.secret = Some("link".into());
        assert_eq!(print(&c, &a, true), 8);
    }

    #[test]
    fn without_the_controller_the_state_of_pid1_decides() {
        use crate::pidstate::Pid1State;
        let a = unanswered("refused", None);
        assert_eq!((a.code, a.id.as_deref()), (1, Some("ctl.unavailable")));
        let mut s = Pid1State {
            halted: Some("child.stopped".into()),
            child: Some("controld".into()),
            reason: Some("ctl.socket".into()),
            ..Default::default()
        };
        let a = unanswered("refused", Some(&s));
        assert_eq!((a.code, a.id.as_deref()), (4, Some("ctl.socket")));
        assert_eq!(a.data["child"], "controld");
        s.reason = None;
        assert_eq!(
            unanswered("x", Some(&s)).id.as_deref(),
            Some("child.stopped")
        );
        let w = Pid1State {
            waiting: Some("runtime.socket_missing".into()),
            ..Default::default()
        };
        assert_eq!(unanswered("x", Some(&w)).code, 3);
        assert_eq!(unanswered("x", Some(&Pid1State::default())).code, 1);
    }
}
