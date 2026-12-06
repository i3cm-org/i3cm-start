//! Instance names, deployment ids, labels and the names of containers, volumes and networks.
//!
//! Ownership is always decided by labels, never by taking a name apart. Names are only checked
//! against the one name that the labels imply.

use crate::{deny, Check};
use std::collections::BTreeMap;

/// Default instance name; its prefix is `i3cm`.
pub const DEFAULT_INSTANCE: &str = "i3cm";

/// Instance names that would collide with names of the default instance.
pub const RESERVED_INSTANCE_NAMES: [&str; 5] = ["start", "basis", "runner", "assets", "backup"];

/// Label: instance name. The proxy shows and changes only what carries its own instance.
pub const LABEL_INSTANCE: &str = "i3cm.instance";
/// Label: id of the host object; empty before the host is registered.
pub const LABEL_HOST: &str = "i3cm.host";
/// Label: deployment id, or `basis` for the base set.
pub const LABEL_DEPLOYMENT: &str = "i3cm.deployment";
/// Label: role of a container.
pub const LABEL_ROLE: &str = "i3cm.role";
/// Label: SHA-256 over the filled-in template, 64 lowercase hex digits.
pub const LABEL_SPEC: &str = "i3cm.spec";
/// Label: number of the UID block.
pub const LABEL_BLOCK: &str = "i3cm.block";

/// Value of [`LABEL_DEPLOYMENT`] for the base set.
pub const BASIS: &str = "basis";

/// Labels as read from or sent to the runtime.
pub type Labels = BTreeMap<String, String>;

/// Why an instance name is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceNameError {
    /// Not of the form `[a-z][a-z0-9]{0,11}`.
    Form,
    /// One of [`RESERVED_INSTANCE_NAMES`].
    Reserved,
}

impl std::fmt::Display for InstanceNameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstanceNameError::Form => f.write_str("instance name must match [a-z][a-z0-9]{0,11}"),
            InstanceNameError::Reserved => f.write_str("instance name is reserved"),
        }
    }
}

impl std::error::Error for InstanceNameError {}

/// A valid instance name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstanceName(String);

impl InstanceName {
    /// Checks form and reserved names.
    pub fn new(name: &str) -> Result<Self, InstanceNameError> {
        let b = name.as_bytes();
        let form_ok = !b.is_empty()
            && b.len() <= 12
            && b[0].is_ascii_lowercase()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        if !form_ok {
            return Err(InstanceNameError::Form);
        }
        if RESERVED_INSTANCE_NAMES.contains(&name) {
            return Err(InstanceNameError::Reserved);
        }
        Ok(InstanceName(name.to_string()))
    }

    /// The name as given.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The prefix `P` of every object name: `i3cm` for the default, else `i3cm-<name>`.
    pub fn prefix(&self) -> String {
        if self.0 == DEFAULT_INSTANCE {
            DEFAULT_INSTANCE.to_string()
        } else {
            format!("i3cm-{}", self.0)
        }
    }
}

/// A deployment id `E`: `d` followed by ten characters `[a-z0-9]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeploymentId(String);

impl DeploymentId {
    /// Checks the form.
    pub fn new(id: &str) -> Option<Self> {
        let b = id.as_bytes();
        let ok = b.len() == 11
            && b[0] == b'd'
            && b[1..]
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        ok.then(|| DeploymentId(id.to_string()))
    }

    /// The id as given.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Owner of an object: the base set or one deployment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Deployment {
    /// The base set (`i3cm.deployment=basis`).
    Basis,
    /// A deployment of a drone.
    Id(DeploymentId),
}

impl Deployment {
    /// Parses a label value.
    pub fn parse(value: &str) -> Option<Self> {
        if value == BASIS {
            Some(Deployment::Basis)
        } else {
            DeploymentId::new(value).map(Deployment::Id)
        }
    }

    /// The label value.
    pub fn as_str(&self) -> &str {
        match self {
            Deployment::Basis => BASIS,
            Deployment::Id(id) => id.as_str(),
        }
    }
}

/// What a volume is, derived from its name relative to the instance prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeKind {
    /// `P_pgdata`
    PgData,
    /// `P_modules`
    Modules,
    /// `P_data`
    Data,
    /// `P_pkg`
    Pkg,
    /// `P_certs`
    Certs,
    /// `P-basis-secret`
    BasisSecret,
    /// `P-basis-out`
    BasisOut,
    /// `P-E-secret`
    DeploymentSecret(DeploymentId),
    /// `P-E-data`
    DeploymentData(DeploymentId),
    /// `P-runner-<12 hex>`
    Runner(String),
    /// `P-assets-<12 hex>`
    Assets(String),
    /// `P-backup-<YYYYMMDD>T<hhmmss>Z`
    Backup(String),
}

impl VolumeKind {
    /// The deployment that must own a volume of this kind.
    pub fn owner(&self) -> Deployment {
        match self {
            VolumeKind::DeploymentSecret(e) | VolumeKind::DeploymentData(e) => {
                Deployment::Id(e.clone())
            }
            _ => Deployment::Basis,
        }
    }

    /// Volumes the proxy never deletes: the data, the package volume and the certificates.
    pub fn never_deleted(&self) -> bool {
        matches!(
            self,
            VolumeKind::PgData
                | VolumeKind::Modules
                | VolumeKind::Data
                | VolumeKind::Pkg
                | VolumeKind::Certs
        )
    }
}

/// Classifies a volume name of this instance.
pub fn classify_volume(prefix: &str, name: &str) -> Option<VolumeKind> {
    if let Some(rest) = name.strip_prefix(prefix) {
        match rest {
            "_pgdata" => return Some(VolumeKind::PgData),
            "_modules" => return Some(VolumeKind::Modules),
            "_data" => return Some(VolumeKind::Data),
            "_pkg" => return Some(VolumeKind::Pkg),
            "_certs" => return Some(VolumeKind::Certs),
            "-basis-secret" => return Some(VolumeKind::BasisSecret),
            "-basis-out" => return Some(VolumeKind::BasisOut),
            _ => {}
        }
        let rest = rest.strip_prefix('-')?;
        if let Some(hex) = rest.strip_prefix("runner-") {
            return is_lower_hex(hex, 12).then(|| VolumeKind::Runner(hex.to_string()));
        }
        if let Some(hex) = rest.strip_prefix("assets-") {
            return is_lower_hex(hex, 12).then(|| VolumeKind::Assets(hex.to_string()));
        }
        if let Some(ts) = rest.strip_prefix("backup-") {
            return is_backup_stamp(ts).then(|| VolumeKind::Backup(ts.to_string()));
        }
        if let Some(e) = rest.strip_suffix("-secret") {
            return DeploymentId::new(e).map(VolumeKind::DeploymentSecret);
        }
        if let Some(e) = rest.strip_suffix("-data") {
            return DeploymentId::new(e).map(VolumeKind::DeploymentData);
        }
    }
    None
}

/// What a network is, derived from its name relative to the instance prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkKind {
    /// `P-db` (internal)
    Db,
    /// `P-basis` (not internal: ports are published from it)
    Basis,
    /// `P-ctl` (internal: kernel and the `i3cm-start` container)
    Ctl,
    /// `P-relay` (internal: kernel and the relays)
    Relay,
    /// `P-E-innen` (internal)
    Inner(DeploymentId),
    /// `P-E-aussen` (outbound)
    Outer(DeploymentId),
}

impl NetworkKind {
    /// Whether the network must be created as internal.
    pub fn internal(&self) -> bool {
        !matches!(self, NetworkKind::Basis | NetworkKind::Outer(_))
    }

    /// The deployment that must own a network of this kind.
    pub fn owner(&self) -> Deployment {
        match self {
            NetworkKind::Inner(e) | NetworkKind::Outer(e) => Deployment::Id(e.clone()),
            _ => Deployment::Basis,
        }
    }
}

/// Classifies a network name of this instance.
pub fn classify_network(prefix: &str, name: &str) -> Option<NetworkKind> {
    let rest = name.strip_prefix(prefix)?.strip_prefix('-')?;
    match rest {
        "db" => return Some(NetworkKind::Db),
        "basis" => return Some(NetworkKind::Basis),
        "ctl" => return Some(NetworkKind::Ctl),
        "relay" => return Some(NetworkKind::Relay),
        _ => {}
    }
    if let Some(e) = rest.strip_suffix("-innen") {
        return DeploymentId::new(e).map(NetworkKind::Inner);
    }
    if let Some(e) = rest.strip_suffix("-aussen") {
        return DeploymentId::new(e).map(NetworkKind::Outer);
    }
    None
}

/// Name of a network of the instance.
pub fn network_name(prefix: &str, kind: &NetworkKind) -> String {
    match kind {
        NetworkKind::Db => format!("{prefix}-db"),
        NetworkKind::Basis => format!("{prefix}-basis"),
        NetworkKind::Ctl => format!("{prefix}-ctl"),
        NetworkKind::Relay => format!("{prefix}-relay"),
        NetworkKind::Inner(e) => format!("{prefix}-{}-innen", e.as_str()),
        NetworkKind::Outer(e) => format!("{prefix}-{}-aussen", e.as_str()),
    }
}

/// Name of a fixed volume of the instance.
pub fn volume_name(prefix: &str, kind: &VolumeKind) -> String {
    match kind {
        VolumeKind::PgData => format!("{prefix}_pgdata"),
        VolumeKind::Modules => format!("{prefix}_modules"),
        VolumeKind::Data => format!("{prefix}_data"),
        VolumeKind::Pkg => format!("{prefix}_pkg"),
        VolumeKind::Certs => format!("{prefix}_certs"),
        VolumeKind::BasisSecret => format!("{prefix}-basis-secret"),
        VolumeKind::BasisOut => format!("{prefix}-basis-out"),
        VolumeKind::DeploymentSecret(e) => format!("{prefix}-{}-secret", e.as_str()),
        VolumeKind::DeploymentData(e) => format!("{prefix}-{}-data", e.as_str()),
        VolumeKind::Runner(h) => format!("{prefix}-runner-{h}"),
        VolumeKind::Assets(h) => format!("{prefix}-assets-{h}"),
        VolumeKind::Backup(t) => format!("{prefix}-backup-{t}"),
    }
}

/// `true` if `s` is exactly `n` lowercase hex digits.
pub fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The time of a backup stamp `<YYYYMMDD>T<hhmmss>Z` as RFC 3339, if it is one.
pub fn backup_stamp_rfc3339(s: &str) -> Option<String> {
    is_backup_stamp(s).then(|| {
        format!(
            "{}-{}-{}T{}:{}:{}Z",
            &s[0..4],
            &s[4..6],
            &s[6..8],
            &s[9..11],
            &s[11..13],
            &s[13..15]
        )
    })
}

/// `<YYYYMMDD>T<hhmmss>Z` with plausible ranges.
pub fn is_backup_stamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = &s[r];
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (Some(_y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) = (
        digits(0..4),
        digits(4..6),
        digits(6..8),
        digits(9..11),
        digits(11..13),
        digits(13..15),
    ) else {
        return false;
    };
    (1..=12).contains(&mo) && (1..=31).contains(&d) && h <= 23 && mi <= 59 && se <= 60
}

/// Tool name as in the drone manifest: `^[a-z]([a-z0-9-]{0,30}[a-z])?$`, not reserved.
pub fn is_tool_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    let ok = b[0].is_ascii_lowercase()
        && b[b.len() - 1].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
    ok && !["kern", "egress", "drone", "relay"].contains(&s)
}

/// Fully qualified host name as in the drone manifest (no wildcard, no IP literal).
pub fn is_fqdn(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let last = labels.len() - 1;
    for (i, l) in labels.iter().enumerate() {
        let b = l.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return false;
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return false;
        }
        if b[0] == b'-' || b[b.len() - 1] == b'-' {
            return false;
        }
        if i == last && (!b[0].is_ascii_lowercase() || b.len() < 2) {
            return false;
        }
    }
    true
}

/// Name of a tenant or login as accepted in commands: letters, digits and hyphen.
// `[A-Za-z0-9][A-Za-z0-9-]{0,62}` (build rules of the specification).
pub fn is_simple_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

/// Splits a package file name `<name>-<version>.tar.gz` into name and version.
// (build rules of the specification): name `[a-z][a-z0-9-]{0,63}` (not ending in `-`), version starting with a digit and
// made of `[0-9A-Za-z.]` (at most 32 characters, no hyphen), split at the last hyphen.
pub fn split_package_file(file: &str) -> Option<(&str, &str)> {
    let stem = file.strip_suffix(".tar.gz")?;
    let (name, version) = stem.rsplit_once('-')?;
    let nb = name.as_bytes();
    let name_ok = !nb.is_empty()
        && nb.len() <= 64
        && nb[0].is_ascii_lowercase()
        && nb[nb.len() - 1] != b'-'
        && nb
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
    let vb = version.as_bytes();
    let version_ok = !vb.is_empty()
        && vb.len() <= 32
        && vb[0].is_ascii_digit()
        && vb.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'.');
    (name_ok && version_ok).then_some((name, version))
}

/// Checks that a label set contains exactly the given keys.
pub(crate) fn check_label_keys(labels: &Labels, required: &[&str], optional: &[&str]) -> Check {
    for key in required {
        if !labels.contains_key(*key) {
            return deny("label.missing", format!("label {key} is missing"));
        }
    }
    for key in labels.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return deny("label.unknown", format!("label {key} is not allowed"));
        }
    }
    Ok(())
}

/// Parses the block label: a decimal number without leading zeros.
pub fn parse_block(value: &str) -> Option<u32> {
    if value.is_empty() || (value.len() > 1 && value.starts_with('0')) {
        return None;
    }
    if !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_stamp_as_time() {
        assert_eq!(
            backup_stamp_rfc3339("20261205T180101Z").as_deref(),
            Some("2026-12-05T18:01:01Z")
        );
        assert_eq!(backup_stamp_rfc3339("20261305T180101Z"), None);
        assert_eq!(backup_stamp_rfc3339("2026-12-05"), None);
    }

    #[test]
    fn classify() {
        let e = DeploymentId::new("d0123456789").unwrap();
        assert_eq!(
            classify_volume("i3cm", "i3cm_pgdata"),
            Some(VolumeKind::PgData)
        );
        assert_eq!(
            classify_volume("i3cm", "i3cm-d0123456789-data"),
            Some(VolumeKind::DeploymentData(e.clone()))
        );
        assert_eq!(classify_volume("i3cm", "i3cm-t2_pgdata"), None);
        assert_eq!(
            classify_volume("i3cm", "i3cm-backup-20261332T000000Z"),
            None
        );
        assert_eq!(
            classify_network("i3cm-t2", "i3cm-t2-d0123456789-aussen"),
            Some(NetworkKind::Outer(e))
        );
        assert_eq!(classify_network("i3cm", "i3cm-t2-db"), None);
    }

    #[test]
    fn host_names_and_packages() {
        assert!(is_fqdn("smtp.example.org"));
        assert!(is_fqdn("xn--bcher-kva.example"));
        assert!(!is_fqdn("localhost"));
        assert!(!is_fqdn("10.0.0.1"));
        assert!(!is_fqdn("*.example.org"));
        assert_eq!(
            split_package_file("base-mail-1.2.3.tar.gz"),
            Some(("base-mail", "1.2.3"))
        );
        assert_eq!(split_package_file("base-mail.tar.gz"), None);
        assert_eq!(parse_block("0"), Some(0));
        assert_eq!(parse_block("01"), None);
    }
}
