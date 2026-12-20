//! The entry point of `i3cm-start`.

use i3cm_start::cli::{self, Invocation};
use i3cm_start::{exit, output};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let pid1 = i3cm_start::sys::pid() == 1;
    let inv = match cli::parse(&args) {
        Ok(i) => i,
        // As PID 1 a wrong start command must not end the container: `--restart always`
        // would start it again and again.
        Err(e) if pid1 && cli::is_start_call(&args) => {
            let _ = i3cm_start::pid1::limit_self();
            i3cm_start::pid1::halt_forever(i3cm_start::layout::Halt {
                lasting: false,
                code: output::CALL_INVALID,
                detail: e.0,
                next: "fix the start command; see the documented command and i3cm-start help",
            })
        }
        Err(e) => std::process::exit(output::fail(
            exit::USAGE,
            output::CALL_INVALID,
            &e.0,
            "see i3cm-start help",
            json,
        )),
    };
    let code = match inv {
        Invocation::Help { command, json } => {
            let text = cli::help_text(command.as_deref());
            if json {
                println!("{}", output::ok_json(serde_json::json!({ "help": text })));
            } else {
                print!("{text}");
            }
            exit::OK
        }
        Invocation::Version { json } => i3cm_start::commands::version(json),
        Invocation::Start(start) => {
            if !pid1 {
                output::fail(
                    exit::USAGE,
                    output::CALL_INVALID,
                    "the start runs only as the entry point of the container (PID 1)",
                    "see i3cm-start help",
                    json,
                )
            } else {
                i3cm_start::pid1::run(start)
            }
        }
        Invocation::Proxyd(path) => i3cm_start::roles::proxyd(&path),
        Invocation::Controld => i3cm_start::roles::controld(),
        Invocation::Command(c) if cli::confirm_missing(&c) => output::fail(
            exit::CONFIRMATION,
            output::CONFIRM_MISSING,
            &format!("{} changes the instance only with --confirm", c.name),
            &format!("i3cm-start {} … --confirm", c.name),
            c.json(),
        ),
        Invocation::Command(c) if cli::needs_terminal(&c) && !terminal() => output::fail(
            exit::USAGE,
            output::TERMINAL_MISSING,
            &format!("{} needs a terminal at stdin and stdout", c.name),
            "run it with exec -it",
            c.json(),
        ),
        Invocation::Command(c) if i3cm_start::admin::is_admin(c.name) => {
            i3cm_start::admin::run(&c, terminal())
        }
        Invocation::Command(c) if i3cm_start::commands::served(c.name) => {
            i3cm_start::commands::run(&c, terminal())
        }
        Invocation::Command(c) => output::not_implemented(c.name, c.json()),
    };
    std::process::exit(code)
}

fn terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}
