//! The fixed output lines on stdout of the container:
//! `i3cm-start: <event> <code>[ <rest>]`, with the events `stage`, `ready`, `halted`,
//! `waiting` and `notice`. The launcher, the start prompts and `logs` read these lines.
//! Secrets never appear in them.

use std::io::Write;
use std::sync::{Arc, Mutex};

/// The five events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Progress of a stage: code `<n>/10`.
    Stage,
    /// The instance is ready: code is the address.
    Ready,
    /// A named case: code, then the next step.
    Halted,
    /// A missing prerequisite: code, then the next step.
    Waiting,
    /// A notice: code, then text.
    Notice,
}

impl Event {
    /// The word on the line.
    pub fn word(self) -> &'static str {
        match self {
            Event::Stage => "stage",
            Event::Ready => "ready",
            Event::Halted => "halted",
            Event::Waiting => "waiting",
            Event::Notice => "notice",
        }
    }
}

/// Makes one line: the rest is kept on one line and printable.
pub fn line(event: Event, code: &str, rest: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
            .trim()
            .to_string()
    };
    let code = clean(code).replace(' ', "_");
    let rest = clean(rest);
    if rest.is_empty() {
        format!("i3cm-start: {} {code}", event.word())
    } else {
        format!("i3cm-start: {} {code} {rest}", event.word())
    }
}

/// Where the lines go: stdout in the container, a buffer in tests.
#[derive(Clone)]
pub struct Out {
    sink: Arc<Mutex<Box<dyn Write + Send>>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Out {
    /// Lines to stdout.
    pub fn stdout() -> Out {
        Out::to(Box::new(std::io::stdout()))
    }

    /// Lines to any writer.
    pub fn to(w: Box<dyn Write + Send>) -> Out {
        Out {
            sink: Arc::new(Mutex::new(w)),
            seen: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Lines kept in memory only.
    pub fn memory() -> Out {
        Out::to(Box::new(std::io::sink()))
    }

    /// Writes one line.
    pub fn emit(&self, event: Event, code: &str, rest: &str) {
        let l = line(event, code, rest);
        if let Ok(mut w) = self.sink.lock() {
            let _ = writeln!(w, "{l}");
            let _ = w.flush();
        }
        if let Ok(mut s) = self.seen.lock() {
            s.push(l);
        }
    }

    /// `stage <n>/10 <text>`.
    pub fn stage(&self, n: u32, text: &str) {
        self.emit(Event::Stage, &format!("{n}/10"), text);
    }

    /// `notice <code> <text>`.
    pub fn notice(&self, code: &str, text: &str) {
        self.emit(Event::Notice, code, text);
    }

    /// All lines written so far.
    pub fn lines(&self) -> Vec<String> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Forgets the lines kept so far.
    pub fn clear(&self) {
        if let Ok(mut s) = self.seen.lock() {
            s.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_format() {
        assert_eq!(
            line(Event::Stage, "3/10", "Images: kernel"),
            "i3cm-start: stage 3/10 Images: kernel"
        );
        assert_eq!(
            line(Event::Ready, "http://localhost:8090", ""),
            "i3cm-start: ready http://localhost:8090"
        );
        assert_eq!(
            line(Event::Halted, "start.args_differ", "a\nb"),
            "i3cm-start: halted start.args_differ a b"
        );
        let o = Out::memory();
        o.notice("x.y", "text");
        assert_eq!(o.lines(), ["i3cm-start: notice x.y text"]);
    }
}
