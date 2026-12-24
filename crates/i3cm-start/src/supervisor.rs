//! Keeping the two children alive: start, restart after a crash with a growing pause,
//! pass signals on, and end them in order.

use crate::sys::{self, Exit};
use std::time::{Duration, Instant};

/// Starts one child and returns its process id.
pub type Spawn = Box<dyn Fn() -> Result<u32, SpawnError>>;

/// Why a child was not started.
#[derive(Debug)]
pub enum SpawnError {
    /// The start failed; it is tried again after a pause.
    Io(std::io::Error),
    /// A named case before the start (the output line after `halted `): the child stays
    /// stopped until the container restarts.
    Halt(String),
}

impl From<std::io::Error> for SpawnError {
    fn from(e: std::io::Error) -> SpawnError {
        SpawnError::Io(e)
    }
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::Io(e) => write!(f, "{e}"),
            SpawnError::Halt(l) => write!(f, "{l}"),
        }
    }
}

/// A child PID 1 keeps.
pub struct ChildSpec {
    /// Name in the log.
    pub name: &'static str,
    /// How it is started.
    pub spawn: Spawn,
    /// From which run time on an end with 0 is an intended end (started again at once);
    /// `None`: the child knows no intended end, an end with 0 counts as a crash.
    pub intended_exit: Option<Duration>,
    /// User and group the child runs as, when they differ from PID 1's: signals to it go
    /// through a helper of that identity ([`sys::send_as`]). `None`: the same user.
    pub identity: Option<(u32, u32)>,
}

struct Slot {
    spec: ChildSpec,
    pid: Option<i32>,
    started: Option<Instant>,
    failures: u32,
    quick: u32,
    stopped: bool,
    reminded: Option<Instant>,
    next_start: Instant,
    /// When the intended ends (exit 0 after the minimum run) of the last [`ZERO_WINDOW`]
    /// happened.
    zero_ends: std::collections::VecDeque<Instant>,
}

/// The pause before the next start after `failures` crashes in a row: 1 s, doubling, at
/// most 60 s.
pub fn backoff(failures: u32) -> Duration {
    match failures {
        0 => Duration::ZERO,
        f => Duration::from_secs((1u64 << (f - 1).min(6)).min(60)),
    }
}

/// An end within this time after the start counts toward `child.crash_loop`, whatever the
/// exit code (except exit 4); a longer run resets this count only.
pub const QUICK: Duration = Duration::from_secs(1);
/// Ends within [`QUICK`] in a row after which a child is reported as `child.crash_loop` and
/// tried again only every [`SLOW_RETRY`]. Only exit 4 stops a child for good.
pub const MAX_QUICK: u32 = 3;
/// A run after which the pause after a crash starts over at its first step.
pub const CALM: Duration = Duration::from_secs(60);
/// Pause between tries of a child in `child.crash_loop`.
pub const SLOW_RETRY: Duration = Duration::from_secs(60);
/// Intended ends (exit 0) are bounded, not recognised: more than [`MAX_ZERO_ENDS`] of them
/// within [`ZERO_WINDOW`] are `child.crash_loop` (a controller that ends with 0 by mistake
/// would otherwise be started again at once without end).
pub const MAX_ZERO_ENDS: usize = 12;
/// The window in which intended ends are counted.
pub const ZERO_WINDOW: Duration = Duration::from_secs(60);
/// How often a child stopped for good is reported again.
pub const REMIND: Duration = Duration::from_secs(600);
/// Exit code with which a child reports a case a person has to decide (not restarted).
pub const EXIT_STOPPED: i32 = crate::exit::STOPPED;
/// How long PID 1 waits for a child after `SIGKILL`.
pub const KILL_WAIT: Duration = Duration::from_secs(1);

/// How a signal is sent to a child: its description, its process id, the signal.
pub type SendSignal = Box<dyn Fn(&ChildSpec, i32, i32) -> std::io::Result<()>>;

/// The children of PID 1.
pub struct Supervisor {
    slots: Vec<Slot>,
    log: Box<dyn FnMut(String)>,
    send: SendSignal,
}

impl Supervisor {
    /// Children in the order they start.
    pub fn new(specs: Vec<ChildSpec>, log: Box<dyn FnMut(String)>) -> Supervisor {
        let now = Instant::now();
        Supervisor {
            slots: specs
                .into_iter()
                .map(|spec| Slot {
                    spec,
                    pid: None,
                    started: None,
                    failures: 0,
                    quick: 0,
                    stopped: false,
                    reminded: None,
                    next_start: now,
                    zero_ends: std::collections::VecDeque::new(),
                })
                .collect(),
            log,
            send: Box::new(Supervisor::signal),
        }
    }

    /// Tests only: replaces how signals are sent to the children (a signal that cannot be
    /// delivered).
    #[doc(hidden)]
    pub fn set_send(&mut self, send: SendSignal) {
        self.send = send;
    }

    /// The process id of a running child.
    pub fn pid_of(&self, name: &str) -> Option<i32> {
        self.slots
            .iter()
            .find(|s| s.spec.name == name)
            .and_then(|s| s.pid)
    }

    /// Each child and its state: `running`, `stopped` (for good, after exit 4) or
    /// `restarting`.
    pub fn children(&self) -> Vec<(&'static str, &'static str)> {
        self.slots
            .iter()
            .map(|s| {
                let state = if s.stopped {
                    "stopped"
                } else if s.pid.is_some() {
                    "running"
                } else {
                    "restarting"
                };
                (s.spec.name, state)
            })
            .collect()
    }

    /// Whether a child is stopped for good (until the container restarts).
    pub fn is_stopped(&self, name: &str) -> bool {
        self.slots.iter().any(|s| s.spec.name == name && s.stopped)
    }

    /// Starts every child that is not running and whose pause is over.
    pub fn start_due(&mut self, now: Instant) {
        for s in &mut self.slots {
            if s.stopped || s.pid.is_some() || now < s.next_start {
                continue;
            }
            match (s.spec.spawn)() {
                Ok(pid) => {
                    s.pid = Some(pid as i32);
                    s.started = Some(now);
                    (self.log)(format!("notice child.started {} pid {pid}", s.spec.name));
                }
                Err(SpawnError::Halt(line)) => {
                    s.stopped = true;
                    (self.log)(format!("halted {line}"));
                }
                Err(e) => {
                    // A start that does not succeed counts as an end in the first second.
                    s.failures += 1;
                    s.quick += 1;
                    let looping = s.quick >= MAX_QUICK || backoff(s.failures) >= SLOW_RETRY;
                    let pause = if looping {
                        SLOW_RETRY
                    } else {
                        backoff(s.failures)
                    };
                    s.next_start = now + pause;
                    let what = if looping {
                        "child.crash_loop"
                    } else {
                        "child.start_failed"
                    };
                    (self.log)(format!(
                        "notice {what} {} could not be started: {e}; next try in {} s; next: \
                         check the start command of the container",
                        s.spec.name,
                        pause.as_secs()
                    ));
                }
            }
        }
    }

    /// Takes note of an ended process; `true` if it was one of the children.
    pub fn ended(&mut self, pid: i32, exit: Exit, now: Instant) -> bool {
        let Some(s) = self.slots.iter_mut().find(|s| s.pid == Some(pid)) else {
            return false;
        };
        s.pid = None;
        let ran = s.started.map(|t| now.duration_since(t)).unwrap_or_default();
        if exit == Exit::Code(EXIT_STOPPED) {
            s.stopped = true;
            (self.log)(format!(
                "halted child.stopped {} reported a case a person has to decide (see its last \
                 line); next: resolve it, then restart the container",
                s.spec.name
            ));
            return true;
        }
        let code = match exit {
            Exit::Code(c) => format!("exit {c}"),
            Exit::Signal(n) => format!("signal {n}"),
        };
        // Two counters: ends within the first second (reset by a longer run), and the pause
        // (1 s, doubling to 60 s; it starts over only after a run of 60 s). An intended end
        // starts the child again at once and leaves the pause as it is: it is bounded, not
        // recognised, so a child that ends with 0 by mistake does not reset its pause.
        if ran >= QUICK {
            s.quick = 0;
        } else {
            s.quick += 1;
        }
        if ran >= CALM {
            s.failures = 0;
        }
        let intended = exit == Exit::Code(0) && s.spec.intended_exit.is_some_and(|d| ran >= d);
        if intended {
            while s
                .zero_ends
                .front()
                .is_some_and(|t| now.duration_since(*t) >= ZERO_WINDOW)
            {
                s.zero_ends.pop_front();
            }
            s.zero_ends.push_back(now);
            if s.zero_ends.len() > MAX_ZERO_ENDS {
                s.next_start = now + SLOW_RETRY;
                (self.log)(format!(
                    "notice child.crash_loop {} ended with exit 0 {} times within {} s; next \
                     try in {} s; next: read its last lines and fix the cause",
                    s.spec.name,
                    s.zero_ends.len(),
                    ZERO_WINDOW.as_secs(),
                    SLOW_RETRY.as_secs()
                ));
                return true;
            }
            s.next_start = now;
            (self.log)(format!(
                "notice child.ended {} (exit 0); started again at once",
                s.spec.name
            ));
            return true;
        }
        s.failures += 1;
        let pause = backoff(s.failures);
        if s.quick >= MAX_QUICK || pause >= SLOW_RETRY {
            s.next_start = now + SLOW_RETRY;
            let why = if s.quick >= MAX_QUICK {
                format!("ended {} times within its first second", s.quick)
            } else {
                format!("ended {} times in a row after a short run", s.failures)
            };
            (self.log)(format!(
                "notice child.crash_loop {} {why} (last: {code}); next try in {} s; next: read \
                 its last lines and fix the cause",
                s.spec.name,
                SLOW_RETRY.as_secs()
            ));
            return true;
        }
        s.next_start = now + pause;
        (self.log)(format!(
            "notice child.ended {} ({code}); next start in {} s",
            s.spec.name,
            pause.as_secs()
        ));
        true
    }

    /// Reports children stopped for good again, every [`REMIND`].
    pub fn remind(&mut self, now: Instant) {
        for s in &mut self.slots {
            if s.stopped && s.reminded.is_none_or(|t| now.duration_since(t) >= REMIND) {
                if s.reminded.is_some() {
                    (self.log)(format!(
                        "halted child.stopped {} is still stopped after reporting a case \
                         (exit 4); next: resolve it, then restart the container",
                        s.spec.name
                    ));
                }
                s.reminded = Some(now);
            }
        }
    }

    /// Collects every ended process: the children are noted, other orphans just reaped.
    pub fn reap(&mut self, now: Instant) {
        for (pid, exit) in sys::reap() {
            self.ended(pid, exit, now);
        }
    }

    /// Sends `signal` to a child: directly, or through a helper of its identity when it runs
    /// as another user.
    fn signal(spec: &ChildSpec, pid: i32, signal: i32) -> std::io::Result<()> {
        match spec.identity {
            Some((uid, gid)) if uid != sys::euid() => sys::send_as(pid, signal, uid, gid),
            _ => sys::send(pid, signal),
        }
    }

    /// Passes a signal on to every running child; a signal that could not be delivered is
    /// reported on standard error (a diagnostic line, no code), never dropped silently.
    pub fn forward(&self, signal: i32) {
        for s in &self.slots {
            if let Some(pid) = s.pid {
                if let Err(e) = (self.send)(&s.spec, pid, signal) {
                    eprintln!(
                        "{}",
                        policy::text::visible_line(&format!(
                            "pid1: signal {signal} to {} not delivered: {e}",
                            s.spec.name
                        ))
                    );
                }
            }
        }
    }

    /// Ends the children in the order given: `SIGTERM`, up to `grace` to end, then
    /// `SIGKILL`. Children not named end last, with no grace.
    pub fn shutdown(&mut self, order: &[(&str, Duration)]) {
        let mut plan: Vec<(usize, Duration)> = order
            .iter()
            .filter_map(|(n, g)| {
                self.slots
                    .iter()
                    .position(|s| s.spec.name == *n)
                    .map(|i| (i, *g))
            })
            .collect();
        for i in 0..self.slots.len() {
            if !plan.iter().any(|(j, _)| *j == i) {
                plan.push((i, Duration::ZERO));
            }
        }
        for (i, grace) in plan {
            let Some(pid) = self.slots[i].pid else {
                continue;
            };
            let name = self.slots[i].spec.name;
            let not_delivered = |what: &str, r: &std::io::Result<()>| match r {
                Ok(()) => String::new(),
                Err(e) => format!(" ({what} not delivered: {e})"),
            };
            let term = (self.send)(&self.slots[i].spec, pid, libc::SIGTERM);
            // The grace is time for a child that got the signal: without it, SIGKILL at once.
            if term.is_ok() {
                let until = Instant::now() + grace;
                while self.slots[i].pid.is_some() && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(20));
                    self.reap_quietly();
                }
            } else {
                self.reap_quietly();
            }
            if self.slots[i].pid.is_some() {
                let within = if term.is_ok() {
                    format!("within {} s", grace.as_secs())
                } else {
                    "at once".to_string()
                };
                (self.log)(format!(
                    "notice child.killed {name} did not end {within}{}",
                    not_delivered("SIGTERM", &term)
                ));
                let kill = (self.send)(&self.slots[i].spec, pid, libc::SIGKILL);
                let until = Instant::now() + KILL_WAIT;
                while self.slots[i].pid.is_some() && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(20));
                    self.reap_quietly();
                }
                if self.slots[i].pid.is_some() {
                    (self.log)(format!(
                        "notice child.left {name} did not end after SIGKILL{}",
                        not_delivered("SIGKILL", &kill)
                    ));
                    self.slots[i].pid = None;
                }
            }
        }
    }

    fn reap_quietly(&mut self) {
        for (pid, _) in sys::reap() {
            if let Some(s) = self.slots.iter_mut().find(|s| s.pid == Some(pid)) {
                s.pid = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::backoff;
    use std::time::Duration;

    #[test]
    fn pauses_grow_and_stop_at_a_minute() {
        let s = |n| Duration::from_secs(n);
        assert_eq!(backoff(0), s(0));
        assert_eq!(backoff(1), s(1));
        assert_eq!(backoff(2), s(2));
        assert_eq!(backoff(6), s(32));
        assert_eq!(backoff(7), s(60));
        assert_eq!(backoff(1000), s(60));
    }
}
