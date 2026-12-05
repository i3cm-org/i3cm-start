//! Canonical JSON as signed by TUF tooling (the "OLPC" form used by python-tuf and
//! securesystemslib).
//!
//! Objects with keys sorted by code point, no whitespace, integers only (no floats), strings
//! with only `\` and `"` escaped and every other character written as is, in UTF-8.
//!
//! Signatures are made over these bytes, so the form must match the signing tool byte for
//! byte; a difference makes every signature fail, never pass.

use crate::{fail, Result};
use serde_json::Value;

/// The canonical bytes of a JSON value.
pub fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write(v, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut Vec<u8>) -> Result<()> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return fail(
                    "trust.canonical",
                    "floating point numbers have no canonical form",
                );
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(o) => {
            // Sorted by code point; for UTF-8 that is byte order.
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out);
                out.push(b':');
                write(&o[k], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for b in s.bytes() {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_and_drops_whitespace() {
        let v = json!({"b": 1, "a": [true, null, "x"], "c": {"z": -2, "y": "q\"\\"}});
        let got = String::from_utf8(encode(&v).unwrap()).unwrap();
        assert_eq!(
            got,
            r#"{"a":[true,null,"x"],"b":1,"c":{"y":"q\"\\","z":-2}}"#
        );
    }

    #[test]
    fn keeps_control_and_unicode_characters_raw() {
        let v = json!({"k": "line\nä"});
        assert_eq!(encode(&v).unwrap(), "{\"k\":\"line\nä\"}".as_bytes());
    }

    #[test]
    fn refuses_floats() {
        assert!(encode(&json!({"x": 1.5})).is_err());
    }
}
