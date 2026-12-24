//! Answers of commands: text for people on stdout, errors on stderr, or one JSON object
//! with `--json` (`ok`, `code`, `error` with `id` and `next`, `data`).

use serde_json::{json, Value};

/// The version of this program.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The text as a terminal may show it: a character that moves the cursor, changes the display
/// or the direction of the text is written as `\\u` and its number (in JSON the same
/// character). Lines stay lines. Values from a list or a runtime may carry such characters.
pub fn visible(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let hidden = (c.is_control() && c != '\n')
            || matches!(c, '\u{61c}' | '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if hidden {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The line of a failed command for people: one line, whatever the parts carry.
pub fn error_line(id: &str, detail: &str, next: &str) -> String {
    visible(&format!("i3cm-start: {detail} ({id}); next: {next}")).replace('\n', "\\u000a")
}

/// The JSON object of a failed command.
pub fn error_json(code: i32, id: &str, detail: &str, next: &str) -> Value {
    json!({
        "ok": false, "code": code,
        "error": {"id": id, "detail": detail, "next": next},
        "data": null
    })
}

/// Reports a failed command (stderr, and stdout with `--json`) and returns its exit code.
pub fn fail(code: i32, id: &str, detail: &str, next: &str, json: bool) -> i32 {
    if json {
        println!(
            "{}",
            visible(&error_json(code, id, detail, next).to_string())
        );
    }
    eprintln!("{}", error_line(id, detail, next));
    code
}

/// Error id of a wrong call.
// ASSUMPTION: the ids `call.invalid`, `confirm.missing` and `terminal.missing` are new.
pub const CALL_INVALID: &str = "call.invalid";
/// Error id of a missing `--confirm`.
pub const CONFIRM_MISSING: &str = "confirm.missing";
/// Error id of a command that needs a terminal and has none.
pub const TERMINAL_MISSING: &str = "terminal.missing";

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
    fail(
        crate::exit::ERROR,
        NOT_IMPLEMENTED,
        &format!("{name}: not implemented yet"),
        "use a later release of i3cm-start",
        json,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_moves_the_cursor() {
        let t = "a\u{1b}[2K\rb\u{9b}1G\u{7f}\u{202e}\u{61c}\u{2028}c\nd \u{fc}";
        let v = visible(t);
        assert_eq!(
            v,
            "a\\u001b[2K\\u000db\\u009b1G\\u007f\\u202e\\u061c\\u2028c\nd \u{fc}"
        );
        // One line for an error; the same value back from JSON.
        let l = error_line("x.y", t, "n\ni3cm-start: ready");
        assert!(!l.contains(char::is_control), "{l}");
        let j = visible(&error_json(1, "x.y", t, "n").to_string());
        assert!(!j.contains(char::is_control), "{j}");
        let back: Value = serde_json::from_str(&j).unwrap();
        assert_eq!(back["error"]["detail"], t);
    }

    #[test]
    fn json_forms() {
        let e = error_json(1, NOT_IMPLEMENTED, "d", "x");
        assert_eq!(e["error"]["next"], "x");
        assert_eq!(e["ok"], false);
        assert_eq!(e["error"]["id"], NOT_IMPLEMENTED);
        let v: Value = serde_json::from_str(&version(true)).unwrap();
        assert_eq!(v["data"]["version"], VERSION);
        assert!(version(false).starts_with("i3cm-start "));
    }
}
