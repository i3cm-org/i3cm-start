//! Lowercase hexadecimal.

/// Decodes exactly `N` bytes from `2 * N` lowercase hex digits.
pub fn decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Encodes bytes as lowercase hex.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

/// Whether `s` is exactly `len` lowercase hex digits.
pub fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| digit(c).is_some())
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trip_and_case() {
        assert_eq!(super::decode::<2>("0aff"), Some([0x0a, 0xff]));
        assert_eq!(super::decode::<2>("0AFF"), None);
        assert_eq!(super::decode::<2>("0af"), None);
        assert_eq!(super::encode(&[0x0a, 0xff]), "0aff");
    }
}
