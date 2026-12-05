//! Exit codes of all commands.

/// Done, or nothing to do.
pub const OK: i32 = 0;
/// Error without a class of its own.
pub const ERROR: i32 = 1;
/// Wrong call: command, option, or the form of a value.
pub const USAGE: i32 = 2;
/// A prerequisite is missing; nothing was changed.
pub const PREREQUISITE: i32 = 3;
/// Stopped: a named case is open and a person has to decide.
pub const STOPPED: i32 = 4;
/// Busy: another operation runs, or the start is not ready yet.
pub const BUSY: i32 = 5;
/// The kernel is not reachable for the moment.
pub const KERNEL_UNAVAILABLE: i32 = 6;
/// List, signature, digest or checksum refused.
pub const REFUSED: i32 = 7;
/// Confirmation missing, or the input at the terminal does not match.
pub const CONFIRMATION: i32 = 8;
/// Failed and rolled back: the state from before holds again.
pub const ROLLED_BACK: i32 = 9;
/// Stands in a stage: the same command continues.
pub const IN_STAGE: i32 = 10;
