//! Before an image is pulled: the target decides (withdrawn, cosign key), and afterwards
//! `ctl/images.json` records it.

use crate::client::TrustedView;
use crate::lists::{select_files, ListFile, OrgNames};
use crate::{fail, Result};
use serde::{Deserialize, Serialize};
use trustcheck::files::{parse_target_file, TargetFile};

/// What to pull and how to check it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullPlan {
    /// `<name>@sha256:<hex>`.
    pub reference: String,
    /// Canonical name.
    pub name: String,
    /// `sha256:<hex>`.
    pub digest: String,
    /// The cosign public key (PEM) to verify with, if the target names one.
    pub cosign_key: Option<Vec<u8>>,
}

/// Reads `images/<name>/<version>.json` from the verified list and plans the pull. The
/// entry must pass the same rules as for the proxy ([`select_files`]): canonical name, and
/// for a list of one's own (`own`) its namespace, roles and no overlap with i3cm-org.
pub fn plan_pull(
    view: &TrustedView,
    short: &str,
    own: Option<&ListFile>,
    org: &OrgNames,
    name: &str,
    version: &str,
) -> Result<PullPlan> {
    let path = format!("images/{name}/{version}.json");
    let Some(b) = view.files.get(&path) else {
        return fail("image.unknown", format!("the list does not name {path}"));
    };
    let (sent, dropped) = select_files(short, own, view, org);
    if !sent.contains_key(&path) {
        let r = dropped.iter().find(|r| r.detail.contains(&path));
        return Err(crate::Error {
            code: r.map(|r| r.code).unwrap_or("list.invalid_entry"),
            detail: r
                .map(|r| r.detail.clone())
                .unwrap_or_else(|| format!("{path} is not admitted")),
        });
    }
    let TargetFile::Image(t) = parse_target_file(&path, b)? else {
        return fail("image.unknown", format!("{path} is not an image target"));
    };
    if t.withdrawn {
        return fail("image.withdrawn", format!("{name} {version} is withdrawn"));
    }
    let cosign_key = match &t.cosign_key {
        None => None,
        Some(k) => match view.key(k) {
            Some(pem) => Some(pem.to_vec()),
            // ASSUMPTION: a target naming a key the list does not carry counts as an invalid
            // signature, never as an image without cosign.
            None => {
                return fail(
                    "image.signature",
                    format!("{path} names the key {k}, which the list does not carry"),
                )
            }
        },
    };
    Ok(PullPlan {
        reference: format!("{}@{}", t.name, t.digest),
        name: t.name,
        digest: t.digest,
        cosign_key,
    })
}

/// The version under which the verified list names the image `name` with `digest`
/// (`sha256:<hex>`), if it names it and has not withdrawn it.
pub fn version_by_digest(view: &TrustedView, name: &str, digest: &str) -> Option<String> {
    let prefix = format!("images/{name}/");
    view.files
        .iter()
        .filter(|(p, _)| p.starts_with(&prefix) && p.ends_with(".json"))
        .filter_map(|(p, b)| match parse_target_file(p, b) {
            Ok(TargetFile::Image(t)) => Some(t),
            _ => None,
        })
        .find(|t| t.name == name && t.digest == digest && !t.withdrawn)
        .map(|t| t.version)
}

/// One entry of `ctl/images.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ImageEntry {
    /// `<name>@sha256:<hex>`.
    #[serde(rename = "ref")]
    pub reference: String,
    /// When this instance pulled it.
    pub pulled: String,
    /// When a desired state last named it.
    pub last_wanted: String,
}

/// `ctl/images.json`: the images this instance pulled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImagesFile {
    /// Always 1.
    pub format: u32,
    /// The entries.
    pub images: Vec<ImageEntry>,
}

impl Default for ImagesFile {
    fn default() -> Self {
        ImagesFile {
            format: 1,
            images: Vec::new(),
        }
    }
}

impl ImagesFile {
    /// Reads the file strictly.
    pub fn parse(bytes: &[u8]) -> Result<ImagesFile> {
        let f: ImagesFile = trustcheck::strict::from_slice(bytes).map_err(|e| crate::Error {
            code: "cache.invalid",
            detail: format!("images.json: {e}"),
        })?;
        if f.format != 1 {
            return fail("cache.invalid", "images.json: format must be 1");
        }
        Ok(f)
    }

    /// Writes the file.
    pub fn render(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("JSON")
    }

    /// Records a successful pull (or refreshes `lastWanted` of an existing entry).
    pub fn record_pull(&mut self, reference: &str, now: i64) {
        let t = crate::format_time(now);
        match self.images.iter_mut().find(|e| e.reference == reference) {
            Some(e) => e.last_wanted = t,
            None => self.images.push(ImageEntry {
                reference: reference.to_string(),
                pulled: t.clone(),
                last_wanted: t,
            }),
        }
    }

    /// Marks an image as named by a desired state now.
    pub fn mark_wanted(&mut self, reference: &str, now: i64) {
        if let Some(e) = self.images.iter_mut().find(|e| e.reference == reference) {
            e.last_wanted = crate::format_time(now);
        }
    }
}
