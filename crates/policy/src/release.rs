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

/// SemVer precedence of two versions (`major.minor.patch[-pre][+build]`); build metadata
/// does not count. `None` if one is not a version.
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    let (ac, ap) = parse(a)?;
    let (bc, bp) = parse(b)?;
    Some(ac.cmp(&bc).then_with(|| match (ap, bp) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(x), Some(y)) => compare_pre(&x, &y),
    }))
}

type Core = (u64, u64, u64);

fn parse(v: &str) -> Option<(Core, Option<Vec<&str>>)> {
    // Build metadata does not count, but must have the form of identifiers.
    let v = match v.split_once('+') {
        Some((x, b)) => {
            let ok = b.split('.').all(|i| {
                !i.is_empty() && i.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            });
            if !ok {
                return None;
            }
            x
        }
        None => v,
    };
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut parts = core.split('.');
    let mut num = || -> Option<u64> {
        let p = parts.next()?;
        let numeric = !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit());
        if !numeric || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        p.parse().ok()
    };
    let core = (num()?, num()?, num()?);
    if parts.next().is_some() {
        return None;
    }
    let pre = match pre {
        None => None,
        Some(p) => {
            let ids: Vec<&str> = p.split('.').collect();
            let valid = ids.iter().all(|i| {
                !i.is_empty() && i.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            });
            if !valid {
                return None;
            }
            Some(ids)
        }
    };
    Some((core, pre))
}

fn compare_pre(a: &[&str], b: &[&str]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let nx = x.bytes().all(|c| c.is_ascii_digit());
        let ny = y.bytes().all(|c| c.is_ascii_digit());
        let o = match (nx, ny) {
            (true, true) => x
                .parse::<u128>()
                .unwrap_or(u128::MAX)
                .cmp(&y.parse::<u128>().unwrap_or(u128::MAX)),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the list check takes as a version is what the choice can compare.
    #[test]
    fn the_list_check_and_the_choice_read_versions_alike() {
        for v in [
            "0.1.0",
            "1.2.3-rc.1",
            "1.2.3+b.7",
            "1.2.3-x-y+z",
            "0.1",
            "01.0.0",
            "1.0.0-",
            "1.0.0+",
            "a.b.c",
            "1.0.0.0",
            "",
            "1.0.0-a..b",
        ] {
            assert_eq!(
                trustcheck::files::is_semver(v),
                compare(v, v).is_some(),
                "{v:?}"
            );
        }
    }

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
