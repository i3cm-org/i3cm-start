//! The body of `POST /i3cm/trust-update`: every document as a string with exactly the bytes of
//! the file.

use crate::cache::Cache;
use crate::client::{Report, TrustedView};
use crate::lists::{select_files, ListFile, OrgNames};
use crate::{fail, Result};
use serde_json::{json, Map, Value};

/// The proxy's limit for the whole body.
pub const MAX_BODY: usize = 16 * 1024 * 1024;

fn doc(bytes: &[u8], what: &str) -> Result<Value> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Ok(Value::String(s.to_string())),
        Err(_) => fail(
            "trust.invalid",
            format!("{what} is not UTF-8 and cannot be passed on"),
        ),
    }
}

/// Builds the trust update for one list from its verified state.
///
/// `proxy_root_version` is the root version the proxy holds for this list (its last answer,
/// or the anchor's version after a restart); the chain starts after it. `own` is the
/// `list.json` of a list of one's own (`None` for the list of i3cm-org), `org` the names of
/// the list of i3cm-org for the checks on lists of one's own. Returns the body and the entries
/// that were dropped instead of being passed on.
// ASSUMPTION: the proxy's root version is not readable over the controller socket; the
// controller keeps it from the answer of the last trust update (`rootVersion`) and starts from
// the anchor's version otherwise.
pub fn trust_update_body(
    short: &str,
    own: Option<&ListFile>,
    cache: &Cache,
    view: &TrustedView,
    org: &OrgNames,
    proxy_root_version: u64,
) -> Result<(Vec<u8>, Vec<Report>)> {
    if own.is_some_and(|l| l.pending) {
        return fail(
            "trust.unknown_list",
            format!("the list {short} is not confirmed"),
        );
    }
    let mut root = Vec::new();
    for v in proxy_root_version.saturating_add(1)..=view.root.0 {
        let Some(b) = cache.roots.get(&v) else {
            return fail(
                "trust.chain_missing",
                format!("root version {v} is not in the cache"),
            );
        };
        root.push(doc(b, &format!("{v}.root.json"))?);
    }
    let Some(targets) = cache.targets.as_ref() else {
        return fail("trust.invalid", "no trusted targets");
    };
    let mut delegated = Map::new();
    for name in view.delegated.keys() {
        let Some(b) = cache.delegated.get(name) else {
            return fail("trust.invalid", format!("delegated role {name} is missing"));
        };
        delegated.insert(name.clone(), doc(b, name)?);
    }
    let (sent, dropped) = select_files(short, own, view, org);
    let mut files = Map::new();
    for (path, b) in sent {
        files.insert(path.clone(), doc(b, &path)?);
    }
    let body = json!({
        "format": 1,
        "list": short,
        "root": root,
        "targets": doc(targets, "targets")?,
        "delegated": delegated,
        "files": files,
    });
    let bytes = serde_json::to_vec(&body).expect("JSON");
    if bytes.len() > MAX_BODY {
        return fail("trust.too_large", "the trust update exceeds 16 MiB");
    }
    Ok((bytes, dropped))
}
