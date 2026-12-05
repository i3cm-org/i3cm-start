//! Strict JSON helpers: duplicate keys, empty values, structural comparison.

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fmt;

/// Fails on a duplicate key in any object of the document.
pub(crate) fn check_no_duplicate_keys(bytes: &[u8]) -> Result<(), String> {
    serde_json::from_slice::<NoDup>(bytes)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

struct NoDup;

impl<'de> Deserialize<'de> for NoDup {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = NoDup;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: Error>(self, _: bool) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_str<E: Error>(self, _: &str) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_unit<E: Error>(self) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_none<E: Error>(self) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<NoDup, D::Error> {
        NoDup::deserialize(d)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoDup, A::Error> {
        while seq.next_element::<NoDup>()?.is_some() {}
        Ok(NoDup)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoDup, A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(A::Error::custom(format!("duplicate key {key:?}")));
            }
            map.next_value::<NoDup>()?;
        }
        Ok(NoDup)
    }
}

/// Object keys whose entries are data (names), not fields: their entries are kept even when
/// the entry's value is empty.
const DATA_MAPS: [&str; 8] = [
    "Labels",
    "EndpointsConfig",
    "ExposedPorts",
    "Tmpfs",
    "Sysctls",
    "PortBindings",
    "Config",
    "StorageOpt",
];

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

/// Removes empty fields recursively, so that `"Binds": []` and an absent `Binds` compare equal.
/// Entries of data maps (labels, networks, ...) are kept.
pub(crate) fn prune(v: Value) -> Value {
    prune_inner(v, false)
}

fn prune_inner(v: Value, keep_entries: bool) -> Value {
    match v {
        Value::Object(o) => {
            let mut out = Map::new();
            for (k, val) in o {
                let data_map = DATA_MAPS.contains(&k.as_str());
                let pruned = if keep_entries {
                    prune_inner(val, false)
                } else {
                    prune_inner(val, data_map)
                };
                if keep_entries || !is_empty(&pruned) {
                    out.insert(k, pruned);
                }
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(|x| prune_inner(x, false)).collect()),
        other => other,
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
