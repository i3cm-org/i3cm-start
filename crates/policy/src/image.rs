//! Canonical image names and references pinned by digest.
//!
//! Canonical form: registry in lower case, without port 443 and without a trailing dot;
//! `index.docker.io` and `registry-1.docker.io` become `docker.io`; a name without registry is
//! invalid; on `docker.io` a one-part path becomes `library/<name>`; no tag; path in lower case.
//! A name that is not already canonical is denied, never rewritten.

use crate::names::is_lower_hex;
use crate::{deny, Check};

/// An image reference `<canonical name>@sha256:<64 hex>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedImage {
    /// Canonical name without digest.
    pub name: String,
    /// The 64 hex digits of the SHA-256 digest.
    pub digest: String,
}

impl PinnedImage {
    /// The full reference.
    pub fn reference(&self) -> String {
        format!("{}@sha256:{}", self.name, self.digest)
    }
}

/// Computes the canonical form of an image name (without digest).
///
/// Returns a denial for names that cannot be made canonical at all (no registry, tag, bad
/// characters). Callers compare the result with the input to reject non-canonical spellings.
pub fn canonical_name(input: &str) -> Check<String> {
    if input.is_empty() || input.len() > 255 {
        return deny("image.invalid", "image name is empty or too long");
    }
    if input.contains('@') {
        return deny("image.invalid", "image name must not contain '@'");
    }
    let Some((registry, path)) = input.split_once('/') else {
        return deny("image.no_registry", "image name has no registry");
    };
    let looks_like_registry =
        registry.contains('.') || registry.contains(':') || registry == "localhost";
    if !looks_like_registry {
        return deny("image.no_registry", "image name has no registry");
    }
    let registry = canonical_registry(registry)?;
    if path.is_empty() {
        return deny("image.invalid", "image name has no path");
    }
    let mut parts: Vec<String> = Vec::new();
    for part in path.split('/') {
        if part.contains(':') {
            return deny("image.tag", "image name must not carry a tag");
        }
        let lower = part.to_ascii_lowercase();
        if !is_path_component(&lower) {
            return deny(
                "image.invalid",
                format!("invalid path component in image name: {part:?}"),
            );
        }
        parts.push(lower);
    }
    if registry == "docker.io" && parts.len() == 1 {
        parts.insert(0, "library".to_string());
    }
    Ok(format!("{registry}/{}", parts.join("/")))
}

fn canonical_registry(registry: &str) -> Check<String> {
    let lower = registry.to_ascii_lowercase();
    let (host, port) = match lower.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), Some(p.to_string())),
        None => (lower.clone(), None),
    };
    let host = host.strip_suffix('.').unwrap_or(&host).to_string();
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
        || host.starts_with('.')
        || host.contains("..")
    {
        return deny("image.invalid", "invalid registry in image name");
    }
    let port = match port {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return deny("image.invalid", "invalid registry port in image name");
            }
            if p == "443" {
                None
            } else {
                Some(p)
            }
        }
    };
    let host = match host.as_str() {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
        _ => host,
    };
    Ok(match port {
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

fn is_path_component(s: &str) -> bool {
    // [a-z0-9]+([._-][a-z0-9]+)* in a slightly relaxed form that still forbids leading,
    // trailing and doubled separators except "__" as Docker allows.
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    let mut prev_sep = false;
    for (i, c) in b.iter().enumerate() {
        let sep = matches!(c, b'.' | b'_' | b'-');
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || sep) {
            return false;
        }
        if sep && prev_sep && !(*c == b'_' && b[i - 1] == b'_') {
            return false;
        }
        prev_sep = sep;
    }
    true
}

/// Parses `<name>@sha256:<64 hex>` and requires the name to be canonical already.
pub fn parse_pinned(input: &str) -> Check<PinnedImage> {
    let Some((name, digest)) = input.split_once('@') else {
        return deny("image.no_digest", "image reference must carry a digest");
    };
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return deny("image.no_digest", "image digest must be sha256");
    };
    if !is_lower_hex(hex, 64) {
        return deny(
            "image.no_digest",
            "image digest must be 64 lowercase hex digits",
        );
    }
    let canonical = canonical_name(name)?;
    if canonical != name {
        return deny(
            "image.not_canonical",
            format!("image name {name:?} is not in canonical form ({canonical:?})"),
        );
    }
    Ok(PinnedImage {
        name: canonical,
        digest: hex.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_forms() {
        let c = |s: &str| canonical_name(s).unwrap();
        assert_eq!(
            c("GHCR.IO/i3cm-org/i3cm-drone"),
            "ghcr.io/i3cm-org/i3cm-drone"
        );
        assert_eq!(c("ghcr.io:443/i3cm-org/x"), "ghcr.io/i3cm-org/x");
        assert_eq!(c("ghcr.io./i3cm-org/x"), "ghcr.io/i3cm-org/x");
        assert_eq!(c("index.docker.io/postgres"), "docker.io/library/postgres");
        assert_eq!(
            c("registry-1.docker.io/library/caddy"),
            "docker.io/library/caddy"
        );
        assert_eq!(c("localhost:5000/a/b"), "localhost:5000/a/b");
        assert!(canonical_name("postgres").is_err());
        assert!(canonical_name("library/postgres").is_err());
        assert!(canonical_name("ghcr.io/a/b:latest").is_err());
        assert!(canonical_name("ghcr.io/a//b").is_err());
        assert!(canonical_name("ghcr.io/a/-b").is_err());
    }

    #[test]
    fn pinned_reference() {
        let d = "a".repeat(64);
        let p = parse_pinned(&format!("ghcr.io/i3cm-org/x@sha256:{d}")).unwrap();
        assert_eq!(p.reference(), format!("ghcr.io/i3cm-org/x@sha256:{d}"));
        assert!(parse_pinned(&format!("ghcr.io/i3cm-org/x@sha512:{d}")).is_err());
        assert!(parse_pinned(&format!("ghcr.io/i3cm-org/x@sha256:{}", "A".repeat(64))).is_err());
    }
}
