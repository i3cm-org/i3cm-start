//! `/run/i3cm/state.json`: what PID 1 knows, for commands when the controller does not
//! answer. Owner 0, mode 0644, written beside and renamed so that no command reads half a
//! document. It never holds a secret.
//!
//! Fields: `format` (1), `halted` (a code of PID 1 or `null`), `waiting` (a code or `null`),
//! `children` (each child `running`, `stopped` or `restarting`), and with `halted:
//! "child.stopped"` also `child` and `reason`: the code of the last `halted` line of that
//! child.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// File name below the run directory.
pub const STATE_FILE: &str = "state.json";

/// The state of PID 1.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pid1State {
    /// A named case of PID 1.
    pub halted: Option<String>,
    /// A missing prerequisite of PID 1.
    pub waiting: Option<String>,
    /// Each child and its state.
    pub children: BTreeMap<String, String>,
    /// The child that stopped with exit 4.
    pub child: Option<String>,
    /// The code of its last `halted` line.
    pub reason: Option<String>,
}

/// Whether `code` may stand in the file as a reason: `[a-z0-9._]`, 1 to 64 characters.
pub fn valid_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_')
}

/// The code of an output line `i3cm-start: halted <code> …`, if it is one and the code is
/// valid.
pub fn halted_code(line: &str) -> Option<String> {
    let rest = line.strip_prefix("i3cm-start: halted ")?;
    let code = rest.split(' ').next()?;
    valid_code(code).then(|| code.to_string())
}

impl Pid1State {
    /// The document.
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "format": 1,
            "halted": self.halted,
            "waiting": self.waiting,
            "children": self.children,
        });
        if let Some(c) = &self.child {
            v["child"] = json!(c);
        }
        if let Some(r) = self.reason.as_ref().filter(|r| valid_code(r)) {
            v["reason"] = json!(r);
        }
        v
    }

    /// Reads a document; `None` if it is not one of format 1.
    pub fn from_json(v: &Value) -> Option<Pid1State> {
        let o: &Map<String, Value> = v.as_object()?;
        if o.get("format")? != 1 {
            return None;
        }
        let text = |k: &str| -> Option<Option<String>> {
            match o.get(k) {
                None | Some(Value::Null) => Some(None),
                Some(Value::String(s)) if valid_code(s) || k == "child" => Some(Some(s.clone())),
                _ => None,
            }
        };
        let mut children = BTreeMap::new();
        for (k, v) in o.get("children")?.as_object()? {
            children.insert(k.clone(), v.as_str()?.to_string());
        }
        Some(Pid1State {
            halted: text("halted")?,
            waiting: text("waiting")?,
            children,
            child: text("child")?,
            reason: text("reason")?,
        })
    }
}

/// The path of the file in `run_dir`.
pub fn path(run_dir: &Path) -> PathBuf {
    run_dir.join(STATE_FILE)
}

/// Writes the file (beside, rename; then mode 0644).
pub fn write(run_dir: &Path, s: &Pid1State) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let p = path(run_dir);
    let tmp = run_dir.join(format!(".{STATE_FILE}.tmp"));
    crate::layout::write_private(&tmp, s.to_json().to_string().as_bytes())?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, &p)
}

/// Reads the file; `None` if it is missing or not readable.
pub fn read(run_dir: &Path) -> Option<Pid1State> {
    let b = std::fs::read(path(run_dir)).ok()?;
    Pid1State::from_json(&serde_json::from_slice(&b).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_from_lines() {
        assert_eq!(
            halted_code("i3cm-start: halted ctl.socket restore owner").as_deref(),
            Some("ctl.socket")
        );
        assert_eq!(
            halted_code("i3cm-start: waiting runtime.socket_missing x"),
            None
        );
        assert_eq!(halted_code("i3cm-start: halted Bad;code x"), None);
        assert_eq!(
            halted_code(&format!("i3cm-start: halted {} x", "a".repeat(65))),
            None
        );
    }

    #[test]
    fn written_and_read_back() {
        use std::os::unix::fs::MetadataExt;
        let d = crate::layout::temp_dir("pidstate");
        assert_eq!(read(&d), None);
        let mut s = Pid1State {
            halted: Some("child.stopped".into()),
            child: Some("controld".into()),
            reason: Some("ctl.socket".into()),
            ..Default::default()
        };
        s.children.insert("controld".into(), "stopped".into());
        s.children.insert("proxyd".into(), "running".into());
        write(&d, &s).unwrap();
        assert_eq!(read(&d), Some(s.clone()));
        assert_eq!(std::fs::metadata(path(&d)).unwrap().mode() & 0o777, 0o644);
        // An invalid reason is left out.
        s.reason = Some("NOT A CODE".into());
        assert!(s.to_json().get("reason").is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
