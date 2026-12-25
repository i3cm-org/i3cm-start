//! Expiry times of TUF metadata: `YYYY-MM-DDTHH:MM:SSZ`, as Unix seconds.

/// Parses `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fraction, no offset).
// ASSUMPTION: only this form is accepted; it is what TUF tooling writes for `expires`.
pub fn parse(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = &s[r];
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 59
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Parses an RFC 3339 time as container runtimes write it (`State.StartedAt`): with an
/// optional fraction and `Z` or an offset. Unix seconds and nanoseconds, which compare in order.
pub fn parse_runtime(s: &str) -> Option<(i64, u32)> {
    let base = parse(&format!("{}Z", s.get(..19)?))?;
    let rest = s.get(19..)?;
    let (nanos, zone) = match rest.strip_prefix('.') {
        Some(r) => {
            let n = r.bytes().take_while(u8::is_ascii_digit).count();
            if !(1..=9).contains(&n) {
                return None;
            }
            (format!("{:0<9}", &r[..n]).parse().ok()?, &r[n..])
        }
        None => (0, rest),
    };
    if zone == "Z" {
        return Some((base, nanos));
    }
    let b = zone.as_bytes();
    let digits = [1, 2, 4, 5];
    if b.len() != 6 || b[3] != b':' || !digits.iter().all(|&i| b[i].is_ascii_digit()) {
        return None;
    }
    let d = |i: usize| i64::from(b[i] - b'0');
    let offset = (d(1) * 10 + d(2)) * 3600 + (d(4) * 10 + d(5)) * 60;
    match b[0] {
        b'+' => Some((base - offset, nanos)),
        b'-' => Some((base + offset, nanos)),
        _ => None,
    }
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (proleptic Gregorian calendar).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::{parse, parse_runtime};

    #[test]
    fn known_values() {
        assert_eq!(parse("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(parse("2026-12-05T18:00:00Z"), Some(1_796_493_600));
        assert_eq!(parse("2024-02-29T23:59:59Z"), Some(1_709_251_199));
    }

    #[test]
    fn invalid_forms() {
        for s in [
            "2023-02-29T00:00:00Z",
            "2026-12-05T18:00:00",
            "2026-12-05T18:00:00.5Z",
            "2026-12-05T18:00:00+00:00",
            "2026-13-01T00:00:00Z",
            "2026-12-05t18:00:00Z",
            "+026-12-05T18:00:00Z",
        ] {
            assert_eq!(parse(s), None, "{s}");
        }
    }

    #[test]
    fn runtime_times_compare_across_fractions_and_offsets() {
        let t = |s| parse_runtime(s).unwrap();
        assert_eq!(
            t("2026-12-25T20:10:07Z"),
            t("2026-12-25T21:10:07.000+01:00")
        );
        assert!(t("2026-12-25T20:10:07.5Z") > t("2026-12-25T20:10:07.123456789Z"));
        assert!(t("2026-12-25T18:10:08-02:00") > t("2026-12-25T20:10:07.9Z"));
        for bad in [
            "",
            "2026-12-25T20:10:07",
            "2026-12-25T20:10:07.Z",
            "2026-12-25T20:10:07+0100",
            "2026-12-25T20:10:07+1é:0",
        ] {
            assert_eq!(parse_runtime(bad), None, "{bad}");
        }
    }
}
