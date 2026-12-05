//! The entry point of `i3cm-start`.

use i3cm_start::cli::{self, Invocation};
use i3cm_start::{exit, output};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let inv = match cli::parse(&args) {
        Ok(i) => i,
        Err(e) => {
            if json {
                println!("{}", output::error_json(exit::USAGE, "usage", &e.0));
            }
            eprintln!("i3cm-start: {e}");
            std::process::exit(exit::USAGE);
        }
    };
    let code = match inv {
        Invocation::Help(c) => {
            print!("{}", cli::help_text(c.as_deref()));
            exit::OK
        }
        Invocation::Version { json } => {
            println!("{}", output::version(json));
            exit::OK
        }
        Invocation::Start(start) => {
            if i3cm_start::sys::pid() != 1 {
                eprintln!(
                    "i3cm-start: the start runs only as the entry point of the container (PID 1); \
                     see i3cm-start help"
                );
                exit::USAGE
            } else {
                i3cm_start::pid1::run(start)
            }
        }
        Invocation::Proxyd(path) => i3cm_start::roles::proxyd(&path),
        Invocation::Controld => i3cm_start::roles::controld(),
        Invocation::Command(c) => output::not_implemented(c.name, c.json()),
    };
    std::process::exit(code)
}
