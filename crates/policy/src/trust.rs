//! The proxy's own operation `POST /i3cm/trust-update`: verified lists feed the tables of
//! released images, package files and module prefixes.
//!
//! The control process hands over the metadata and target files of one list; the proxy
//! verifies them itself with [`trustcheck`] (root chain, `targets`, target files; no network)
//! and only then rewrites the tables of that list. Nothing is merged: what is missing from
//! the new state or carries `withdrawn` is gone. For lists of one's own the namespace rules
//! apply (registry prefixes, roles, module prefix, overlap with i3cm-org, which always wins).

use crate::archive::{MAX_PACKAGE_FILE, MAX_SIGNATURE_FILE};
use crate::json;
use crate::names::split_package_file;
use crate::role::Role;
use crate::state::{ImageRule, ListTrust, ModulePrefix, PackageRule, ProxyState, Source};
use crate::{deny, Check, Denial};
use serde::Deserialize;
use std::collections::BTreeMap;
use trustcheck::{TargetFile, UpdateInput};

/// Path of the proxy's own operation `trust_update` (never forwarded to the runtime).
pub const TRUST_UPDATE_PATH: &str = "/i3cm/trust-update";

/// Largest body of a trust update.
// ASSUMPTION: 16 MiB; the specification gives no limit. Metadata and target files are small
// JSON documents.
pub const MAX_TRUST_UPDATE: usize = 16 * 1024 * 1024;

/// Body of `POST /i3cm/trust-update`. Every document is carried as its exact text, because
/// target files are checked byte for byte against `targets`.
// ASSUMPTION: the specification lists what the body carries but not its form; this is the
// form (all strings are the documents as published).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    format: u32,
    list: String,
    #[serde(default)]
    root: Vec<String>,
    targets: String,
    #[serde(default)]
    delegated: BTreeMap<String, String>,
    #[serde(default)]
    files: BTreeMap<String, String>,
}

/// An entry of a list that was verified but not taken over, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    /// The list.
    pub list: String,
    /// Target path, or the name of the entry.
    pub path: String,
    /// `list.out_of_namespace`, `list.shadowed` or `list.invalid_entry`.
    pub code: &'static str,
    /// Detail for the report.
    pub detail: String,
}

/// A release of the list of i3cm-org, as far as the proxy reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    /// Name of the set.
    pub set: String,
    /// Serial number.
    pub serial: u64,
    /// `kernel.features`.
    pub features: Vec<String>,
    /// Withdrawn.
    pub withdrawn: bool,
    /// `start.min` and `start.max`.
    pub start: (String, String),
    /// The image per role: canonical name and digest (64 hex digits), from the image targets
    /// of the same state.
    pub images: BTreeMap<String, (String, String)>,
    /// The version per role, as the release names it.
    pub versions: BTreeMap<String, String>,
}

/// A verified trust update, ready to be applied with [`ProxyState::apply_trust_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustUpdate {
    /// Short name of the list.
    pub list: String,
    /// The list as a source.
    pub source: Source,
    /// The new root, `targets` version and expiry of the list.
    pub trust: ListTrust,
    /// The new images of the list.
    pub images: Vec<ImageRule>,
    /// The new package files of the list.
    pub packages: Vec<PackageRule>,
    /// The new module prefixes of the list.
    pub module_prefixes: Vec<ModulePrefix>,
    /// The releases of the list (list of i3cm-org only).
    pub releases: Vec<ReleaseInfo>,
    /// Entries that were verified but not taken over.
    pub dropped: Vec<Dropped>,
    /// The time used for the expiry checks; the proxy keeps it as its highest time seen.
    pub seen_time: i64,
}

fn from_trust(e: trustcheck::Error) -> Denial {
    Denial {
        code: e.code,
        detail: e.detail,
    }
}

/// Checks a trust update completely. Nothing is applied here.
pub fn check_trust_update(state: &ProxyState, body: &[u8]) -> Check<TrustUpdate> {
    if body.len() > MAX_TRUST_UPDATE {
        return deny("trust.too_large", "trust update exceeds the size limit");
    }
    json::check_no_duplicate_keys(body).map_err(|e| Denial {
        code: "body.invalid",
        detail: e,
    })?;
    let b: Body = serde_json::from_slice(body).map_err(|e| Denial {
        code: "body.invalid",
        detail: e.to_string(),
    })?;
    if b.format != 1 {
        return deny("body.invalid", "trust update format must be 1");
    }
    let Some(known) = state.lists.get(&b.list) else {
        return deny(
            "trust.unknown_list",
            format!("{:?} is not a trusted list", b.list),
        );
    };
    let source = Source::of_list(&b.list);
    let input = UpdateInput {
        root_chain: b.root.iter().map(|s| s.as_bytes()).collect(),
        targets: b.targets.as_bytes(),
        delegated: b
            .delegated
            .iter()
            .map(|(k, v)| (k.clone(), v.as_bytes()))
            .collect(),
        files: b
            .files
            .iter()
            .map(|(k, v)| (k.clone(), v.as_bytes()))
            .collect(),
    };
    let now = state.effective_time();
    let verified = trustcheck::verify_update(&known.root, known.targets_version, now, &input)
        .map_err(from_trust)?;

    // ASSUMPTION: an update of the list of i3cm-org that leaves out `reserved.json` although
    // `targets` names it is refused: without it the block for `dev-install` would vanish.
    if source == Source::Org && verified.missing.contains("reserved.json") {
        return deny(
            "trust.reserved_missing",
            "the update of the list of i3cm-org must carry reserved.json",
        );
    }

    let org_prefixes: Vec<String> = if source == Source::Org {
        Vec::new()
    } else {
        state
            .module_prefixes
            .iter()
            .filter(|p| p.source == Source::Org)
            .map(ModulePrefix::bounded)
            .collect()
    };

    // Package files of i3cm-org: a list of one's own can never name the same file again.
    let org_files: Vec<&str> = state
        .packages
        .iter()
        .filter(|p| p.source == Source::Org)
        .map(|p| p.file.as_str())
        .collect();
    // A module prefix of one's own that overlaps one of i3cm-org releases no packages.
    let own_prefix_overlaps = known.module_prefix.as_deref().is_some_and(|p| {
        let b = bounded(p);
        org_prefixes
            .iter()
            .any(|o| o.starts_with(&b) || b.starts_with(o.as_str()))
    });

    let mut out = TrustUpdate {
        list: b.list.clone(),
        source: source.clone(),
        trust: ListTrust {
            root: verified.root.clone(),
            targets_version: verified.targets_version,
            targets_expires: verified.targets_expires,
            module_prefix: known.module_prefix.clone(),
        },
        images: Vec::new(),
        packages: Vec::new(),
        module_prefixes: Vec::new(),
        releases: Vec::new(),
        dropped: Vec::new(),
        seen_time: now,
    };
    let skip = |out: &mut TrustUpdate, path: &str, code: &'static str, detail: String| {
        out.dropped.push(Dropped {
            list: b.list.clone(),
            path: path.to_string(),
            code,
            detail,
        });
    };

    // No two releases of a state carry the same serial.
    if let Err(e) =
        trustcheck::files::check_serials(verified.files.iter().filter_map(|(p, f)| match f {
            TargetFile::Release(r) => Some((p.as_str(), r.serial)),
            _ => None,
        }))
    {
        return deny(e.code, e.detail);
    }
    for (path, file) in &verified.files {
        match file {
            TargetFile::Image(t) => {
                if t.withdrawn {
                    continue;
                }
                let mut roles = Vec::new();
                // ASSUMPTION: the image of i3cm-start itself is named in the list of i3cm-org
                // with the role `start`; it is no role of a container behind the proxy, so the
                // image is kept without roles (only `GET /i3cm/self` compares against it).
                let own_image = source == Source::Org
                    && t.name.ends_with("/i3cm-start")
                    && t.roles == ["start"];
                for r in t.roles.iter().filter(|_| !own_image) {
                    let Some(role) = Role::parse(r) else {
                        return deny(
                            "trust.target_invalid",
                            format!("{path}: unknown role {r:?}"),
                        );
                    };
                    roles.push(role);
                }
                if crate::image::canonical_name(&t.name).ok().as_deref() != Some(t.name.as_str()) {
                    return deny(
                        "trust.target_invalid",
                        format!("{path}: name is not in canonical form"),
                    );
                }
                if let Source::List(_) = &source {
                    if let Some(r) = roles.iter().find(|r| !r.allowed_for_own_list()) {
                        skip(
                            &mut out,
                            path,
                            "list.out_of_namespace",
                            format!("a list of one's own may not release role {r}"),
                        );
                        continue;
                    }
                    if state.registry_for(&t.name).map(|r| &r.source) != Some(&source) {
                        skip(
                            &mut out,
                            path,
                            "list.out_of_namespace",
                            format!("{} is not under a registry prefix of this list", t.name),
                        );
                        continue;
                    }
                    if state
                        .images
                        .iter()
                        .any(|i| i.source == Source::Org && i.name == t.name)
                    {
                        skip(
                            &mut out,
                            path,
                            "list.shadowed",
                            format!("{} is released by i3cm-org", t.name),
                        );
                        continue;
                    }
                }
                out.images.push(ImageRule {
                    name: t.name.clone(),
                    roles,
                    digests: vec![t.digest.trim_start_matches("sha256:").to_string()],
                    source: source.clone(),
                });
            }
            TargetFile::Package(_, t) => {
                if t.withdrawn {
                    continue;
                }
                let file = format!("{}-{}.tar.gz", t.name, t.version);
                if split_package_file(&file) != Some((t.name.as_str(), t.version.as_str())) {
                    skip(
                        &mut out,
                        path,
                        "list.invalid_entry",
                        format!("{file} is not a valid package file name"),
                    );
                    continue;
                }
                if t.package.length > MAX_PACKAGE_FILE || t.sig.length > MAX_SIGNATURE_FILE {
                    skip(
                        &mut out,
                        path,
                        "list.invalid_entry",
                        format!("{file}: package or signature exceeds the size limit"),
                    );
                    continue;
                }
                if let Source::List(_) = &source {
                    let own = out
                        .trust
                        .module_prefix
                        .as_deref()
                        .map(bounded)
                        .filter(|p| p.len() > 1);
                    if !own.as_ref().is_some_and(|p| t.name.starts_with(p.as_str())) {
                        skip(
                            &mut out,
                            path,
                            "list.out_of_namespace",
                            format!("{} is not under the module prefix of this list", t.name),
                        );
                        continue;
                    }
                    if own_prefix_overlaps
                        || org_prefixes.iter().any(|o| t.name.starts_with(o.as_str()))
                    {
                        skip(
                            &mut out,
                            path,
                            "list.shadowed",
                            format!("{} lies under a module prefix of i3cm-org", t.name),
                        );
                        continue;
                    }
                    let sig = format!("{file}.sig");
                    if org_files.contains(&file.as_str()) || org_files.contains(&sig.as_str()) {
                        skip(
                            &mut out,
                            path,
                            "list.shadowed",
                            format!("{file} is a package file of i3cm-org"),
                        );
                        continue;
                    }
                }
                out.packages.push(PackageRule {
                    file: file.clone(),
                    sha256: t.package.sha256.clone(),
                    length: t.package.length,
                    source: source.clone(),
                });
                out.packages.push(PackageRule {
                    file: format!("{file}.sig"),
                    sha256: t.sig.sha256.clone(),
                    length: t.sig.length,
                    source: source.clone(),
                });
            }
            TargetFile::Release(r) => {
                if source != Source::Org {
                    skip(
                        &mut out,
                        path,
                        "list.out_of_namespace",
                        "only the list of i3cm-org may carry releases".into(),
                    );
                    continue;
                }
                if let Err(e) = trustcheck::files::check_release(path, r, &verified.files) {
                    skip(&mut out, path, "trust.target_invalid", e.detail);
                    continue;
                }
                let images = r
                    .images
                    .iter()
                    .filter_map(|(role, i)| {
                        let target = format!("images/{}/{}.json", i.name, i.version);
                        match verified.files.get(&target) {
                            Some(TargetFile::Image(t)) => Some((
                                role.clone(),
                                (
                                    t.name.clone(),
                                    t.digest.trim_start_matches("sha256:").to_string(),
                                ),
                            )),
                            _ => None,
                        }
                    })
                    .collect();
                out.releases.push(ReleaseInfo {
                    set: r.set.clone(),
                    serial: r.serial,
                    features: r.kernel.features.clone(),
                    withdrawn: r.withdrawn,
                    start: (r.start.min.clone(), r.start.max.clone()),
                    images,
                    versions: r
                        .images
                        .iter()
                        .map(|(role, i)| (role.clone(), i.version.clone()))
                        .collect(),
                });
            }
            TargetFile::Reserved(r) => {
                if source != Source::Org {
                    skip(
                        &mut out,
                        path,
                        "list.out_of_namespace",
                        "only the list of i3cm-org may carry reserved.json".into(),
                    );
                    continue;
                }
                for p in &r.module_prefixes {
                    if !is_prefix(p) {
                        return deny(
                            "trust.target_invalid",
                            format!("{path}: invalid module prefix {p:?}"),
                        );
                    }
                    out.module_prefixes.push(ModulePrefix {
                        prefix: bounded(p),
                        source: Source::Org,
                    });
                }
            }
        }
    }

    if let (Source::List(_), Some(p)) = (&source, out.trust.module_prefix.clone()) {
        let b = bounded(&p);
        if !is_prefix(&p) {
            skip(
                &mut out,
                &p,
                "list.invalid_entry",
                "invalid module prefix".into(),
            );
        } else {
            if own_prefix_overlaps {
                skip(
                    &mut out,
                    &p,
                    "list.shadowed",
                    "the module prefix overlaps a prefix of i3cm-org; its packages are dropped"
                        .into(),
                );
            }
            // Kept even when it overlaps: it still blocks `dev-install` for its names.
            out.module_prefixes.push(ModulePrefix {
                prefix: b,
                source: source.clone(),
            });
        }
    }
    Ok(out)
}

fn bounded(p: &str) -> String {
    if p.ends_with('-') {
        p.to_string()
    } else {
        format!("{p}-")
    }
}

/// A module prefix: `[a-z][a-z0-9-]*`, at most 64 characters.
fn is_prefix(p: &str) -> bool {
    let b = p.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

impl ProxyState {
    /// Applies a verified trust update: replaces the tables of that list (no merging), keeps
    /// its new root and `targets` version, and raises the highest time seen. Then entries of
    /// lists of one's own that i3cm-org covers are removed; those are returned for the report.
    ///
    /// The update is checked once more against the current state: the root version and the
    /// `targets` version must not be lower than the ones known now (an equal root version
    /// must be the same root). This refuses an update that was checked against an older
    /// state. The proxy must still hold one lock across [`check_trust_update`] and this call,
    /// so that the tables are always the result of one verified state per list.
    pub fn apply_trust_update(&mut self, u: TrustUpdate) -> Result<Vec<Dropped>, Denial> {
        let Some(known) = self.lists.get(&u.list) else {
            return deny(
                "trust.unknown_list",
                format!("{:?} is not a trusted list", u.list),
            );
        };
        let (old, new) = (&known.root, &u.trust.root);
        if new.version < old.version || (new.version == old.version && new.sha256 != old.sha256) {
            return deny(
                "trust.stale",
                "the update carries an older root than the one known now",
            );
        }
        if u.trust.targets_version < known.targets_version {
            return deny(
                "trust.stale",
                "the update carries an older targets than the one known now",
            );
        }
        let src = u.source.clone();
        self.lists.insert(u.list.clone(), u.trust);
        self.images.retain(|r| r.source != src);
        self.packages.retain(|r| r.source != src);
        self.module_prefixes.retain(|r| r.source != src);
        self.images.extend(u.images);
        self.packages.extend(u.packages);
        self.module_prefixes.extend(u.module_prefixes);
        self.highest_time = self.highest_time.max(u.seen_time);
        Ok(self.drop_shadowed())
    }

    /// Removes entries of lists of one's own that i3cm-org covers: images with a name of
    /// i3cm-org, package files of i3cm-org or under its module prefixes, and every package of
    /// a list whose module prefix overlaps one of i3cm-org (the prefix itself stays and keeps
    /// blocking `dev-install`).
    fn drop_shadowed(&mut self) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        let org_images: Vec<String> = self
            .images
            .iter()
            .filter(|r| r.source == Source::Org)
            .map(|r| r.name.clone())
            .collect();
        let org_files: Vec<String> = self
            .packages
            .iter()
            .filter(|r| r.source == Source::Org)
            .map(|r| r.file.clone())
            .collect();
        let org_prefixes: Vec<String> = self
            .module_prefixes
            .iter()
            .filter(|p| p.source == Source::Org)
            .map(ModulePrefix::bounded)
            .collect();
        let overlapping: Vec<Source> = self
            .module_prefixes
            .iter()
            .filter(|p| p.source != Source::Org)
            .filter(|p| {
                let b = p.bounded();
                org_prefixes
                    .iter()
                    .any(|o| o.starts_with(&b) || b.starts_with(o.as_str()))
            })
            .map(|p| p.source.clone())
            .collect();
        let mut note = |source: &Source, path: &str, detail: &str| {
            dropped.push(Dropped {
                list: source.list_name().to_string(),
                path: path.to_string(),
                code: "list.shadowed",
                detail: detail.to_string(),
            });
        };
        self.images.retain(|r| {
            let keep = r.source == Source::Org || !org_images.contains(&r.name);
            if !keep {
                note(&r.source, &r.name, "image is released by i3cm-org");
            }
            keep
        });
        self.packages.retain(|r| {
            let keep = r.source == Source::Org
                || !(org_files.contains(&r.file)
                    || overlapping.contains(&r.source)
                    || org_prefixes.iter().any(|o| r.file.starts_with(o.as_str())));
            if !keep {
                note(&r.source, &r.file, "package file is covered by i3cm-org");
            }
            keep
        });
        dropped
    }
}
