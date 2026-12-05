//! `proxyd`: the socket proxy as a program of its own (the image runs the same code as
//! `i3cm-start proxyd`).
//!
//! Usage: `proxyd /run/i3cm/proxyd.json`.

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        eprintln!("usage: proxyd <settings.json>");
        std::process::exit(2);
    };
    proxyd::entry::run(&path)
}
