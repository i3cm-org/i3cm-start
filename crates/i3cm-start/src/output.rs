//! Answers of commands: text for people on stdout, errors on stderr, or one JSON object
//! with `--json` (`ok`, `code`, `error` with `id` and `next`, `data`).

use serde_json::{json, Value};

/// The version of this program.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The JSON object of a failed command.
pub fn error_json(code: i32, id: &str, next: &str) -> Value {
    json!({"ok": false, "code": code, "error": {"id": id, "next": next}, "data": null})
}

/// The JSON object of a successful command.
pub fn ok_json(data: Value) -> Value {
    json!({"ok": true, "code": 0, "error": null, "data": data})
}

/// The answer of `version`.
pub fn version(json: bool) -> String {
    if json {
        ok_json(json!({"version": VERSION})).to_string()
    } else {
        format!("i3cm-start {VERSION}")
    }
}

/// Error id of a command this build does not have yet.
pub const NOT_IMPLEMENTED: &str = "command.not_implemented";

/// Reports that `name` is not implemented yet and returns the exit code.
// ASSUMPTION: exit code 1 (error without a class of its own); none of the classes fits a
// command that does not exist in this build, and code 3 would point to the host.
pub fn not_implemented(name: &str, json: bool) -> i32 {
    let next = "use a later release of i3cm-start";
    if json {
        println!("{}", error_json(crate::exit::ERROR, NOT_IMPLEMENTED, next));
    }
    eprintln!("i3cm-start: {name}: not implemented yet ({NOT_IMPLEMENTED}); {next}");
    crate::exit::ERROR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_forms() {
        let e = error_json(1, NOT_IMPLEMENTED, "x");
        assert_eq!(e["ok"], false);
        assert_eq!(e["error"]["id"], NOT_IMPLEMENTED);
        let v: Value = serde_json::from_str(&version(true)).unwrap();
        assert_eq!(v["data"]["version"], VERSION);
        assert!(version(false).starts_with("i3cm-start "));
    }
}
