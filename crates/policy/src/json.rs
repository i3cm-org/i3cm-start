//! Strict JSON helpers: duplicate keys, empty values, structural comparison.

use serde_json::Value;

/// Fails on a duplicate key in any object of the document.
pub(crate) fn check_no_duplicate_keys(bytes: &[u8]) -> Result<(), String> {
    trustcheck::strict::check_no_duplicate_keys(bytes)
}

/// `true` for null, false, 0, "", [] and {}.
pub(crate) fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// The path of the first difference between two values, if any.
pub(crate) fn first_difference(a: &Value, b: &Value) -> Option<String> {
    diff_at(a, b, String::new())
}

fn diff_at(a: &Value, b: &Value, path: String) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let mut keys: Vec<&String> = x.keys().chain(y.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match (x.get(k), y.get(k)) {
                    (Some(xv), Some(yv)) => {
                        if let Some(d) = diff_at(xv, yv, p) {
                            return Some(d);
                        }
                    }
                    _ => return Some(p),
                }
            }
            None
        }
        _ if a == b => None,
        _ => Some(if path.is_empty() {
            "(root)".to_string()
        } else {
            path
        }),
    }
}
