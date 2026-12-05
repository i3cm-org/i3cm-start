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
        Invocation::Start(_) => output::not_implemented("start", false),
        Invocation::Proxyd(path) => proxyd::entry::run(&path),
        Invocation::Controld => output::not_implemented("controld", false),
        Invocation::Command(c) => output::not_implemented(c.name, c.json()),
    };
    std::process::exit(code)
}
