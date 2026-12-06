//! Why a run does not go on: a named case (the controller ends with exit 4 and PID 1 stops
//! it until a person decides), a missing prerequisite (retried every 60 seconds), or a
//! failure of a stage (retried later; the same run continues where it stood).

/// Exit code of a named case.
pub const EXIT_STOPPED: i32 = 4;

/// Why a step did not go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// A named case: a person has to decide.
    Halt {
        /// Stable code.
        code: &'static str,
        /// What exactly.
        detail: String,
        /// The next step for a person.
        next: String,
    },
    /// A missing prerequisite: nothing was changed, the controller checks again.
    Waiting {
        /// Stable code.
        code: &'static str,
        /// What exactly.
        detail: String,
        /// The next step for a person.
        next: String,
    },
    /// A failure without a class of its own; the stage is repeated.
    Failed {
        /// Stable code.
        code: &'static str,
        /// What exactly.
        detail: String,
        /// Exit code a command reports for it (1, 5, 6, 7, 9 or 10).
        exit: i32,
    },
}

impl Stop {
    /// A named case.
    pub fn halt(code: &'static str, detail: impl Into<String>, next: impl Into<String>) -> Stop {
        Stop::Halt {
            code,
            detail: detail.into(),
            next: next.into(),
        }
    }

    /// A missing prerequisite.
    pub fn waiting(code: &'static str, detail: impl Into<String>, next: impl Into<String>) -> Stop {
        Stop::Waiting {
            code,
            detail: detail.into(),
            next: next.into(),
        }
    }

    /// A failure.
    pub fn failed(code: &'static str, detail: impl Into<String>) -> Stop {
        Stop::Failed {
            code,
            detail: detail.into(),
            exit: 1,
        }
    }

    /// A failure with an exit code of its own.
    pub fn failed_with(code: &'static str, detail: impl Into<String>, exit: i32) -> Stop {
        Stop::Failed {
            code,
            detail: detail.into(),
            exit,
        }
    }

    /// The code.
    pub fn code(&self) -> &'static str {
        match self {
            Stop::Halt { code, .. } | Stop::Waiting { code, .. } | Stop::Failed { code, .. } => {
                code
            }
        }
    }

    /// The detail.
    pub fn detail(&self) -> &str {
        match self {
            Stop::Halt { detail, .. }
            | Stop::Waiting { detail, .. }
            | Stop::Failed { detail, .. } => detail,
        }
    }

    /// The next step (empty for a failure).
    pub fn next(&self) -> &str {
        match self {
            Stop::Halt { next, .. } | Stop::Waiting { next, .. } => next,
            Stop::Failed { .. } => "",
        }
    }

    /// The exit code a command reports for it.
    pub fn exit_code(&self) -> i32 {
        match self {
            Stop::Halt { .. } => EXIT_STOPPED,
            Stop::Waiting { .. } => 3,
            Stop::Failed { exit, .. } => *exit,
        }
    }
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}
