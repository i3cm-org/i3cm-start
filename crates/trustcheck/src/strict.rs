//! Strict JSON reading: a duplicate key anywhere in a document is an error.
//!
//! `serde_json` keeps the last of two equal keys; a signer and a verifier could then read
//! different documents from the same bytes.

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

/// Fails on a duplicate key in any object of the document (or on invalid JSON).
pub fn check_no_duplicate_keys(bytes: &[u8]) -> Result<(), String> {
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

/// Reads a document strictly: no duplicate keys, then the typed form (which should deny
/// unknown fields itself).
pub fn from_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    check_no_duplicate_keys(bytes)?;
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}
