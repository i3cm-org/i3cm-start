//! The highest time the controller has seen (`ctl/clock.json`) and the case `clock.backwards`.

use crate::{fail, Result, DAY};
use serde::{Deserialize, Serialize};

/// How far the host clock may lag behind the highest time seen.
pub const BACKWARDS_TOLERANCE: i64 = DAY;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClockFile {
    format: u32,
    highest: String,
}

/// The result of comparing the host clock with the highest time seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockCheck {
    /// The time to check expiry against: the later of host clock and highest time seen.
    pub effective: i64,
    /// The new highest time seen, to be written back.
    pub highest: i64,
    /// The host clock lags more than 24 hours behind the highest time seen.
    pub backwards: bool,
}

/// Compares the host clock with the highest time seen so far.
// ASSUMPTION: expiry is checked against the later of host clock and highest time seen (as the
// proxy does), so a clock set back never revives expired metadata.
pub fn check(host_now: i64, highest: Option<i64>) -> ClockCheck {
    let h = highest.unwrap_or(host_now);
    ClockCheck {
        effective: host_now.max(h),
        highest: host_now.max(h),
        backwards: host_now < h.saturating_sub(BACKWARDS_TOLERANCE),
    }
}

/// Reads `clock.json`.
pub fn parse(bytes: &[u8]) -> Result<i64> {
    let f: ClockFile = trustcheck::strict::from_slice(bytes).map_err(|e| crate::Error {
        code: "clock.invalid",
        detail: e,
    })?;
    if f.format != 1 {
        return fail("clock.invalid", "format must be 1");
    }
    trustcheck::time::parse(&f.highest).ok_or_else(|| crate::Error {
        code: "clock.invalid",
        detail: "highest is not a valid time".into(),
    })
}

/// Writes `clock.json`.
pub fn render(highest: i64) -> Vec<u8> {
    serde_json::to_vec(&ClockFile {
        format: 1,
        highest: crate::format_time(highest),
    })
    .expect("JSON")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backwards_only_beyond_a_day() {
        let t = 1_800_000_000;
        assert!(!check(t - DAY, Some(t)).backwards);
        assert!(check(t - DAY - 1, Some(t)).backwards);
        let c = check(t - 2 * DAY, Some(t));
        assert_eq!(c.effective, t);
        assert_eq!(c.highest, t);
        let c = check(t + 5, Some(t));
        assert_eq!((c.effective, c.highest, c.backwards), (t + 5, t + 5, false));
        assert_eq!(parse(&render(t)).unwrap(), t);
        assert!(parse(br#"{"format":1,"highest":"x"}"#).is_err());
        assert!(parse(br#"{"format":1,"highest":"2026-12-05T18:00:00Z","x":1}"#).is_err());
    }
}
