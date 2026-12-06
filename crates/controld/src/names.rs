//! Names that end up in a path. A path below the state directory is only ever built from a
//! value of one of these types, and a value only exists after its form was checked: no
//! separator, no `..`, no NUL, no leading dot, bounded length.

use crate::stop::Stop;
use std::fmt;

/// Exit code of a call in the wrong form.
const EXIT_USAGE: i32 = 2;

/// The short name of a list of one's own: `[a-z][a-z0-9]{1,11}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortName(String);

/// `true` if `s` has the form of a short name.
pub fn is_short_name(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=12).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

impl ShortName {
    /// Checks the form; otherwise exit 2 `call.invalid`.
    pub fn new(s: &str) -> Result<ShortName, Stop> {
        if is_short_name(s) {
            Ok(ShortName(s.to_string()))
        } else {
            Err(Stop::failed_with(
                "call.invalid",
                format!(
                    "{:?} is not a short name (a lowercase letter, then 1 to 11 lowercase \
                     letters or digits)",
                    printable(s)
                ),
                EXIT_USAGE,
            ))
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ShortName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Longest file name accepted.
pub const MAX_FILE_NAME: usize = 128;

/// One plain file name: 1 to 128 bytes of `[A-Za-z0-9._-]`, not starting with a dot (so
/// neither `.` nor `..`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileName(String);

/// `true` if `s` has the form of a plain file name.
pub fn is_file_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_FILE_NAME
        && !s.starts_with('.')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

impl FileName {
    /// Checks the form; otherwise exit 2 `call.invalid`.
    pub fn new(s: impl Into<String>) -> Result<FileName, Stop> {
        let s = s.into();
        if is_file_name(&s) {
            Ok(FileName(s))
        } else {
            Err(Stop::failed_with(
                "call.invalid",
                format!("{:?} is not a plain file name", printable(&s)),
                EXIT_USAGE,
            ))
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Longest tenant or login that goes into a file name (`invite-<tenant>-<login>.txt` stays
/// below 128 bytes).
pub const MAX_PERSON_PART: usize = 56;

/// A tenant or login for a file name: a plain file name of at most 56 bytes.
pub fn person_part(s: &str) -> Result<&str, Stop> {
    if s.len() <= MAX_PERSON_PART && is_file_name(s) {
        Ok(s)
    } else {
        Err(Stop::failed_with(
            "call.invalid",
            format!(
                "{:?} is not a tenant or login of at most {MAX_PERSON_PART} bytes",
                printable(s)
            ),
            EXIT_USAGE,
        ))
    }
}

/// A value for a message: control characters replaced, at most 64 characters.
fn printable(s: &str) -> String {
    s.chars()
        .take(64)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        let long = "a".repeat(129);
        for bad in [
            "",
            ".",
            "..",
            "../..",
            "/etc",
            "a/b",
            "a\0b",
            ".hidden",
            long.as_str(),
        ] {
            assert!(FileName::new(bad).is_err(), "{bad:?}");
            assert!(ShortName::new(bad).is_err(), "{bad:?}");
        }
        assert_eq!(FileName::new("../x").unwrap_err().exit_code(), 2);
        assert!(FileName::new("base-mail-1.4.0.wasm").is_ok());
        assert!(FileName::new("a".repeat(128)).is_ok());
        for bad in ["A1", "1a", "a", "abcdefghijklm", "a-b", "a.b"] {
            assert!(ShortName::new(bad).is_err(), "{bad:?}");
        }
        assert!(ShortName::new("acme").is_ok());
        assert!(person_part(&"a".repeat(56)).is_ok());
        assert!(person_part(&"a".repeat(57)).is_err());
        assert!(person_part("../x").is_err());
        assert!(ShortName::new("abcdefghijkl").is_ok());
    }
}
