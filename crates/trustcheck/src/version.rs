//! Versions `major.minor.patch[-pre][+build]` by SemVer precedence: one reading for the
//! check of the list and the choice of a release.

use std::cmp::Ordering;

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

/// Whether `v` is a version in that form.
pub fn is_version(v: &str) -> bool {
    parse(v).is_some()
}
