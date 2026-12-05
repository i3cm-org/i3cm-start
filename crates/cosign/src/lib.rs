//! Verification of cosign signatures made with a fixed key.
//!
//! cosign ("simple signing", no transparency log) stores the signature of an image in the
//! same registry under the tag `sha256-<hex>.sig`: an OCI manifest whose layers each hold a
//! payload JSON (media type `application/vnd.dev.cosign.simplesigning.v1+json`), with the
//! signature in the layer annotation `dev.cosignproject.cosign/signature`. The signature is
//! ECDSA P-256 over SHA-256 of the payload bytes, DER-encoded, then base64; the key is the PEM
//! public key that `cosign generate-key-pair` writes. The payload must name the image digest
//! in `critical.image.docker-manifest-digest` and have `critical.type` set to
//! `cosign container image signature`.
//!
//! [`verify_payload`] checks one payload and signature; [`registry::verify_image`] fetches
//! the signature object anonymously (token flow) and checks it. Registry access sits behind
//! [`registry::Http`]; the real HTTPS transport is behind the feature `https`.

pub mod registry;

use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;

/// The `critical.type` of a cosign image signature.
pub const SIGNATURE_TYPE: &str = "cosign container image signature";
/// Media type of a simple-signing layer.
pub const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
/// Annotation holding the signature.
pub const SIGNATURE_ANNOTATION: &str = "dev.cosignproject.cosign/signature";

/// Why verification failed: a stable code and a detail.
///
/// `image.signature`: the signature is invalid (no fallback). `image.signature_unavailable`:
/// the signature could not be fetched; try again later. `cosign.key_invalid`: the public key
/// from the list cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Stable code.
    pub code: &'static str,
    /// What exactly.
    pub detail: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Error {}

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid<T>(detail: impl Into<String>) -> Result<T> {
    Err(Error {
        code: "image.signature",
        detail: detail.into(),
    })
}

pub(crate) fn unavailable<T>(detail: impl Into<String>) -> Result<T> {
    Err(Error {
        code: "image.signature_unavailable",
        detail: detail.into(),
    })
}

/// A cosign public key: ECDSA P-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Reads a PEM `PUBLIC KEY` (SubjectPublicKeyInfo); only P-256 keys are accepted.
    pub fn from_pem(pem: &[u8]) -> Result<PublicKey> {
        let text = std::str::from_utf8(pem).map_err(|_| Error {
            code: "cosign.key_invalid",
            detail: "the key is not text".into(),
        })?;
        let text = text.trim();
        if !text.starts_with("-----BEGIN PUBLIC KEY-----")
            || !text.ends_with("-----END PUBLIC KEY-----")
        {
            return Err(Error {
                code: "cosign.key_invalid",
                detail: "the key is not one PEM PUBLIC KEY block".into(),
            });
        }
        VerifyingKey::from_public_key_pem(text)
            .map(PublicKey)
            .map_err(|e| Error {
                code: "cosign.key_invalid",
                detail: format!("not a P-256 public key: {e}"),
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    critical: Critical,
    #[serde(default)]
    #[allow(dead_code)]
    optional: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Critical {
    #[allow(dead_code)]
    identity: Identity,
    image: ImageRef,
    #[serde(rename = "type")]
    typ: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    #[serde(rename = "docker-reference")]
    #[allow(dead_code)]
    docker_reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageRef {
    #[serde(rename = "docker-manifest-digest")]
    docker_manifest_digest: String,
}

/// Checks an ECDSA P-256 / SHA-256 signature in DER form over `msg`.
pub fn verify_der(key: &PublicKey, msg: &[u8], der: &[u8]) -> bool {
    Signature::from_der(der).is_ok_and(|sig| key.0.verify(msg, &sig).is_ok())
}

/// Checks a payload and its signature (base64 of the DER form) against `key` and the
/// expected image digest (`sha256:<hex>`).
// ASSUMPTION: `critical.identity.docker-reference` must be present but is not compared with
// the image name: the digest binds the content, and cosign writes the reference in the
// spelling used at signing time.
pub fn verify_payload(
    key: &PublicKey,
    payload: &[u8],
    signature_b64: &str,
    digest: &str,
) -> Result<()> {
    let der = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .or_else(|_| invalid("the signature is not base64"))?;
    let sig = Signature::from_der(&der).or_else(|_| invalid("the signature is not DER"))?;
    key.0
        .verify(payload, &sig)
        .or_else(|_| invalid("the signature does not match the key"))?;
    // Read only after the signature holds, strictly and without duplicate keys.
    let p: Payload = trustcheck::strict::from_slice(payload).map_err(|e| Error {
        code: "image.signature",
        detail: format!("payload: {e}"),
    })?;
    if p.critical.typ != SIGNATURE_TYPE {
        return invalid(format!("payload type is {:?}", p.critical.typ));
    }
    if p.critical.image.docker_manifest_digest != digest {
        return invalid(format!(
            "payload names {}, not {digest}",
            p.critical.image.docker_manifest_digest
        ));
    }
    Ok(())
}
