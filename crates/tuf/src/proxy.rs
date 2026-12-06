//! What the controller reads from and checks against the proxy: the answer of
//! `GET /i3cm/trust` (from which the root chain of a trust update starts) and the answer of
//! `POST /i3cm/trust-update`.

use crate::client::TrustedView;
use crate::{fail, Result};
use serde::Deserialize;
use std::collections::BTreeMap;

/// The proxy's state of one list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyList {
    /// Root version the proxy holds.
    pub root_version: u64,
    /// Last accepted `targets` version.
    pub targets_version: u64,
    /// Its expiry, Unix seconds.
    pub targets_expires: i64,
}

/// The answer of `GET /i3cm/trust`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTrust {
    /// Highest time the proxy has seen.
    pub highest_time: i64,
    /// Lists by short name.
    pub lists: BTreeMap<String, ProxyList>,
    /// The release chosen at the proxy, if any.
    pub release: Option<ChosenRelease>,
    /// The previous choice, if any.
    pub previous_release: Option<ChosenRelease>,
}

/// A release the proxy holds as chosen: set and serial.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChosenRelease {
    /// Name of the set.
    pub set: String,
    /// Serial of the release.
    pub serial: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ListDoc {
    root_version: u64,
    targets_version: u64,
    targets_expires: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TrustDoc {
    highest_time: String,
    lists: BTreeMap<String, ListDoc>,
    #[serde(default)]
    release: Option<ChosenRelease>,
    #[serde(default)]
    previous_release: Option<ChosenRelease>,
}

fn bad(detail: String) -> crate::Error {
    crate::Error {
        code: "proxy.invalid_answer",
        detail,
    }
}

impl ProxyTrust {
    /// Reads the answer strictly.
    pub fn parse(bytes: &[u8]) -> Result<ProxyTrust> {
        let d: TrustDoc = trustcheck::strict::from_slice(bytes).map_err(bad)?;
        let time = |s: &str| trustcheck::time::parse(s).ok_or_else(|| bad(format!("{s:?}")));
        let mut lists = BTreeMap::new();
        for (name, l) in d.lists {
            lists.insert(
                name,
                ProxyList {
                    root_version: l.root_version,
                    targets_version: l.targets_version,
                    targets_expires: time(&l.targets_expires)?,
                },
            );
        }
        Ok(ProxyTrust {
            highest_time: time(&d.highest_time)?,
            lists,
            release: d.release,
            previous_release: d.previous_release,
        })
    }

    /// The root version the chain of a trust update for `list` starts after.
    pub fn root_version(&self, list: &str) -> Result<u64> {
        match self.lists.get(list) {
            Some(l) => Ok(l.root_version),
            None => fail(
                "trust.unknown_list",
                format!("the proxy does not trust the list {list}"),
            ),
        }
    }
}

#[derive(Deserialize)]
struct UpdateAnswer {
    list: String,
    #[serde(rename = "rootVersion")]
    root_version: u64,
    #[serde(rename = "targetsVersion")]
    targets_version: u64,
}

/// Checks the proxy's answer to a trust update against the state the controller verified:
/// a different list, root or `targets` version is `trust.version_mismatch`.
pub fn check_update_answer(list: &str, view: &TrustedView, answer: &[u8]) -> Result<()> {
    let a: UpdateAnswer =
        serde_json::from_slice(answer).map_err(|e| bad(format!("trust-update answer: {e}")))?;
    if a.list != list || a.root_version != view.root.0 || a.targets_version != view.targets.0 {
        return fail(
            "trust.version_mismatch",
            format!(
                "the proxy holds {} root {} targets {}, the controller verified root {} targets {}",
                a.list, a.root_version, a.targets_version, view.root.0, view.targets.0
            ),
        );
    }
    Ok(())
}
