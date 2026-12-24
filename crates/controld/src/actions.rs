//! `ctl/log/host-actions.jsonl`: one line per changing command at the host, also when it was
//! refused (`ctl.busy`, `start.in_stage`, exit 4); reading commands are not logged. Only
//! appended, mode 0600. Form of a line:
//!
//! `{"format":1,"t":"…","cmd":"stop-all","args":{},"detail":null,"exit":5,"error":"start.in_stage"}`
//!
//! Limit: the same refusal (same command, same code) within an hour is written once; the
//! further ones are counted and appended as one line with `repeated` when the hour ends.
//! Above 16 MiB only commands that ran are written, and `log.full` is reported once. A line the
//! `exec` side asks for (`log_step`) is never counted and always written.

use crate::config::Config;
use crate::ctlsock::{Answer, CommandRequest};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Write;

/// Size above which refusals are no longer written.
pub const MAX_BYTES: u64 = 16 * 1024 * 1024;
/// The window in which equal refusals are counted.
pub const WINDOW: i64 = 3600;

/// The log, with the counts of refusals in their current hour.
#[derive(Debug, Default)]
pub struct ActionLog {
    /// (command, code) → (start of the window, refusals counted since its first line).
    windows: BTreeMap<(String, String), (i64, u64)>,
    /// The exit code of each counted refusal.
    exits: BTreeMap<(String, String), i32>,
    full_reported: bool,
}

/// The arguments of a command as the line keeps them: options without their dashes, with
/// their value (a flag is `true`, an option given more than once a list), and the
/// positional arguments under `positional`. No command served here takes a secret as an
/// argument.
pub fn args(req: &CommandRequest) -> Value {
    let mut m = Map::new();
    for (k, v) in &req.options {
        let key = k.trim_start_matches('-').to_string();
        let val = match v.as_slice() {
            [one] if one.is_empty() => Value::Bool(true),
            [one] => Value::String(one.clone()),
            many => json!(many),
        };
        m.insert(key, val);
    }
    if !req.positional.is_empty() {
        m.insert("positional".into(), json!(req.positional));
    }
    Value::Object(m)
}

/// One line.
pub fn line(t: i64, cmd: &str, args: Value, a: &Answer, repeated: Option<u64>) -> Value {
    let mut v = json!({
        "format": 1,
        "t": crate::files::format_time(t),
        "cmd": cmd,
        "args": args,
        "detail": if a.code == 0 && a.data.is_object() { a.data.clone() } else { Value::Null },
        "exit": a.code,
        "error": a.id,
    });
    if let Some(n) = repeated {
        v["repeated"] = json!(n);
    }
    v
}

/// Appends one line to `host-actions.jsonl` outside the log of a command handler.
pub fn write_line(cfg: &Config, v: &Value) {
    ActionLog::default().append(cfg, v, true);
}

impl ActionLog {
    fn append(&mut self, cfg: &Config, v: &Value, ran: bool) {
        let p = cfg.paths.log().join("host-actions.jsonl");
        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if size > MAX_BYTES {
            if !self.full_reported {
                cfg.out.notice(
                    "log.full",
                    &format!(
                        "{} is above 16 MiB; refused commands are no longer logged",
                        p.display()
                    ),
                );
                self.full_reported = true;
            }
            if !ran {
                return;
            }
        }
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&p)
        {
            let _ = writeln!(f, "{v}");
        }
    }

    /// Appends the counts of windows whose hour has ended.
    pub fn flush(&mut self, cfg: &Config) {
        let now = cfg.now();
        let ended: Vec<(String, String)> = self
            .windows
            .iter()
            .filter(|(_, (start, _))| now - start >= WINDOW)
            .map(|(k, _)| k.clone())
            .collect();
        for k in ended {
            let (_, n) = self.windows.remove(&k).unwrap_or_default();
            if n > 0 {
                let a = Answer::fail(0, &k.1, "", "");
                let mut v = line(now, &k.0, json!({}), &a, Some(n));
                v["exit"] = json!(self.exits.get(&k).copied().unwrap_or(1));
                self.append(cfg, &v, false);
            }
            self.exits.remove(&k);
        }
    }

    /// Writes one line the `exec` side asks for (`step: log`): the command with its
    /// arguments, `exit` null before the admin call and the result after it.
    pub fn log_step(
        &mut self,
        cfg: &Config,
        req: &CommandRequest,
        detail: Value,
        exit: Option<i32>,
        error: Option<String>,
    ) {
        let mut v = line(
            cfg.now(),
            &req.command,
            args(req),
            &Answer::ok("", detail),
            None,
        );
        v["exit"] = json!(exit);
        v["error"] = json!(error);
        self.append(cfg, &v, true);
    }

    /// Logs one changing command and its answer; `refused`: it did not run (busy, start
    /// running, a named case).
    pub fn log(&mut self, cfg: &Config, req: &CommandRequest, a: &Answer, refused: bool) {
        self.flush(cfg);
        let now = cfg.now();
        let ran = !refused;
        if refused {
            let key = (req.command.clone(), a.id.clone().unwrap_or_default());
            if let Some((_, n)) = self.windows.get_mut(&key) {
                *n += 1;
                return;
            }
            self.windows.insert(key.clone(), (now, 0));
            self.exits.insert(key, a.code);
        }
        let v = line(now, &req.command, args(req), a, None);
        self.append(cfg, &v, ran);
    }
}
