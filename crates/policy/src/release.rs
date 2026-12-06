//! The choice of a release by the version of i3cm-start, one function for the controller
//! and the proxy: the release with the highest serial among those that are not withdrawn
//! and whose `start.min <= version <= start.max` (SemVer with pre-release, both bounds
//! included). A release without a start range never matches.

use std::cmp::Ordering;

/// One release as the choice sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate<'a> {
    /// Name of the set.
    pub set: &'a str,
    /// Serial number.
    pub serial: u64,
    /// Withdrawn.
    pub withdrawn: bool,
    /// `start.min` and `start.max`, if the release names them.
    pub start: Option<(&'a str, &'a str)>,
}

/// The set of the release chosen for `version`, if any matches.
pub fn choose<'a>(candidates: &[Candidate<'a>], version: &str) -> Option<&'a str> {
    candidates
        .iter()
        .filter(|c| !c.withdrawn)
        .filter(|c| c.start.is_some_and(|(min, max)| admits(min, max, version)))
        .max_by_key(|c| c.serial)
        .map(|c| c.set)
}

/// Whether `min <= version <= max` by SemVer precedence; false if any of them is not a
/// version.
pub fn admits(min: &str, max: &str, version: &str) -> bool {
    matches!(
        compare(min, version),
        Some(Ordering::Less | Ordering::Equal)
    ) && matches!(
        compare(version, max),
        Some(Ordering::Less | Ordering::Equal)
    )
}

/// SemVer precedence of two versions; the one reading of versions, shared with the check of
/// the list.
pub use trustcheck::version::compare;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_follows_semver() {
        let order = [
            "0.1.0-alpha",
            "0.1.0-alpha.1",
            "0.1.0-alpha.beta",
            "0.1.0-beta",
            "0.1.0-beta.2",
            "0.1.0-beta.11",
            "0.1.0-rc.1",
            "0.1.0-rc1",
            "0.1.0",
            "0.1.1",
            "0.2.0",
            "1.0.0",
        ];
        for w in order.windows(2) {
            assert_eq!(compare(w[0], w[1]), Some(Ordering::Less), "{w:?}");
        }
        assert_eq!(compare("1.0.0+a", "1.0.0+b"), Some(Ordering::Equal));
        for bad in ["1.0", "01.0.0", "1.0.0-", "1.0.0-a..b", "x.y.z", "1.0.0.0"] {
            assert_eq!(compare(bad, "1.0.0"), None, "{bad}");
        }
    }

    #[test]
    fn bounds_are_included_and_the_highest_matching_serial_wins() {
        assert!(admits("0.1.0", "0.1.0", "0.1.0"));
        assert!(admits("0.1.0-rc1", "0.1.0", "0.1.0-rc2"));
        assert!(!admits("0.1.0", "0.2.0", "0.1.0-rc1"));
        let c = |set, serial, withdrawn, start| Candidate {
            set,
            serial,
            withdrawn,
            start,
        };
        let list = [
            c("a", 3, false, Some(("0.1.0", "0.1.9"))),
            c("b", 9, false, Some(("0.2.0", "0.2.9"))),
            c("c", 5, true, Some(("0.1.0", "0.1.9"))),
            c("d", 7, false, None),
            c("e", 4, false, Some(("0.1.0", "0.1.9"))),
        ];
        assert_eq!(choose(&list, "0.1.0"), Some("e"));
        assert_eq!(choose(&list, "0.2.1"), Some("b"));
        assert_eq!(choose(&list, "0.3.0"), None);
    }
}
