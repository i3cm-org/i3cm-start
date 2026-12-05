//! Tests with keys generated here and a registry in memory.

use base64::Engine;
use cosign::registry::{registry_of, signature_tag, verify_image, Http, Response};
use cosign::{verify_payload, PublicKey, SIMPLE_SIGNING};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{EncodePublicKey, LineEnding};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Known answer, made outside this code base with OpenSSL, so that it does not depend on the
/// library under test:
///
/// ```text
/// openssl ecparam -name prime256v1 -genkey -noout -out k.pem
/// openssl ec -in k.pem -pubout -out pub.pem
/// printf '%s' '<KAT_PAYLOAD>' > payload.json
/// openssl dgst -sha256 -sign k.pem -out sig.der payload.json
/// base64 -w0 sig.der
/// ```
///
/// The private key was deleted right after; it signed nothing else. This is the same form
/// cosign writes: ECDSA P-256 over SHA-256 of the payload, DER, base64.
const KAT_PUB: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKZwHyp2G5BWqx5/xxssr137YTtlZ
MBVCCzKVi8EsqkPUzmnmDk9+1aB1cocxMzusMVudesTP1Y7FHziyXHpUcA==
-----END PUBLIC KEY-----
";
const KAT_PAYLOAD: &str = r#"{"critical":{"identity":{"docker-reference":"ghcr.io/example/app"},"image":{"docker-manifest-digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"type":"cosign container image signature"},"optional":null}"#;
const KAT_SIG: &str = "MEUCIQDJf1mCU1ErWRmKBqqqc2SKLVBkgzrPFpUq4W1YaMr+OAIgR0Gu8s3gssrkkmtVBnIL4XaXzWheX8CydBtMW0Ym4Ug=";
const KAT_DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn known_answer_from_openssl() {
    let key = PublicKey::from_pem(KAT_PUB.as_bytes()).unwrap();
    verify_payload(&key, KAT_PAYLOAD.as_bytes(), KAT_SIG, KAT_DIGEST).unwrap();
    let mut changed = KAT_PAYLOAD.as_bytes().to_vec();
    changed[3] ^= 1;
    assert_eq!(
        verify_payload(&key, &changed, KAT_SIG, KAT_DIGEST)
            .unwrap_err()
            .code,
        "image.signature"
    );
    let other = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(
        verify_payload(&key, KAT_PAYLOAD.as_bytes(), KAT_SIG, &other)
            .unwrap_err()
            .code,
        "image.signature"
    );
}

fn test_key(seed: u8) -> (SigningKey, PublicKey, String) {
    let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
    let pem = sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    (sk, PublicKey::from_pem(pem.as_bytes()).unwrap(), pem)
}

fn payload(digest: &str, typ: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "critical": {
            "identity": {"docker-reference": "ghcr.io/acme/app"},
            "image": {"docker-manifest-digest": digest},
            "type": typ
        },
        "optional": {"creator": "test"}
    }))
    .unwrap()
}

fn sign(sk: &SigningKey, msg: &[u8]) -> String {
    let sig: Signature = sk.sign(msg);
    base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes())
}

fn digest() -> String {
    format!("sha256:{}", "cd".repeat(32))
}

#[test]
fn payload_rules() {
    let (sk, key, _) = test_key(7);
    let d = digest();
    let good = payload(&d, cosign::SIGNATURE_TYPE);
    verify_payload(&key, &good, &sign(&sk, &good), &d).unwrap();
    // Signed, but the wrong type.
    let p = payload(&d, "something else");
    assert!(verify_payload(&key, &p, &sign(&sk, &p), &d).is_err());
    // An unknown field in `critical`.
    let p = br#"{"critical":{"identity":{"docker-reference":"x"},"image":{"docker-manifest-digest":"D"},"type":"cosign container image signature","extra":1}}"#
        .to_vec();
    let p = String::from_utf8(p).unwrap().replace('D', &d).into_bytes();
    assert!(verify_payload(&key, &p, &sign(&sk, &p), &d).is_err());
    // A duplicate digest key: the second could otherwise win.
    let p = format!(
        r#"{{"critical":{{"identity":{{"docker-reference":"x"}},"image":{{"docker-manifest-digest":"{}","docker-manifest-digest":"{d}"}},"type":"cosign container image signature"}}}}"#,
        format_args!("sha256:{}", "ee".repeat(32))
    )
    .into_bytes();
    assert!(verify_payload(&key, &p, &sign(&sk, &p), &d).is_err());
    // Another key; not base64; not DER.
    let (sk2, _, _) = test_key(8);
    assert!(verify_payload(&key, &good, &sign(&sk2, &good), &d).is_err());
    assert!(verify_payload(&key, &good, "%%%", &d).is_err());
    assert!(verify_payload(&key, &good, "AAAA", &d).is_err());
}

#[test]
fn high_s_signature_is_accepted() {
    // cosign is written in Go, whose ECDSA does not normalize s.
    let (sk, key, _) = test_key(9);
    let d = digest();
    let p = payload(&d, cosign::SIGNATURE_TYPE);
    let sig: Signature = sk.sign(&p);
    let (r, s) = sig.split_scalars();
    let high = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    assert_ne!(high, sig);
    let b64 = base64::engine::general_purpose::STANDARD.encode(high.to_der().as_bytes());
    verify_payload(&key, &p, &b64, &d).unwrap();
}

#[test]
fn keys_that_are_not_p256_are_refused() {
    assert_eq!(
        PublicKey::from_pem(b"not a key").unwrap_err().code,
        "cosign.key_invalid"
    );
    // An ed25519 public key in PEM.
    let ed = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n";
    assert_eq!(
        PublicKey::from_pem(ed).unwrap_err().code,
        "cosign.key_invalid"
    );
}

/// A registry in memory that wants an anonymous bearer token, like ghcr.io.
#[derive(Default)]
struct FakeRegistry {
    routes: Mutex<BTreeMap<String, (u16, Vec<u8>)>>,
    log: Mutex<Vec<String>>,
    offline: bool,
    realm: String,
}

const TOKEN: &str = "anon-token";

impl FakeRegistry {
    fn new() -> FakeRegistry {
        FakeRegistry {
            realm: "https://ghcr.io/token".into(),
            ..Default::default()
        }
    }

    fn put(&self, url: &str, status: u16, body: Vec<u8>) {
        self.routes
            .lock()
            .unwrap()
            .insert(url.to_string(), (status, body));
    }

    /// Publishes a signature object with the given (payload, signature) layers.
    fn sign_object(&self, repo: &str, digest: &str, layers: &[(Vec<u8>, String)]) {
        let tag = signature_tag(digest).unwrap();
        let mut ls = Vec::new();
        for (p, sig) in layers {
            let ld = format!("sha256:{}", hex(&Sha256::digest(p)));
            self.put(
                &format!("https://ghcr.io/v2/{repo}/blobs/{ld}"),
                200,
                p.clone(),
            );
            ls.push(json!({
                "mediaType": SIMPLE_SIGNING, "digest": ld, "size": p.len(),
                "annotations": {"dev.cosignproject.cosign/signature": sig}
            }));
        }
        let m = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": format!("sha256:{}", "00".repeat(32)), "size": 233},
            "layers": ls
        });
        self.put(
            &format!("https://ghcr.io/v2/{repo}/manifests/{tag}"),
            200,
            serde_json::to_vec(&m).unwrap(),
        );
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Http for FakeRegistry {
    fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        limit: usize,
        _timeout: std::time::Duration,
    ) -> Result<Response, String> {
        self.log.lock().unwrap().push(url.to_string());
        if self.offline {
            return Err("connection refused".into());
        }
        if let Some(q) = url.strip_prefix("https://ghcr.io/token?") {
            assert!(q.contains("scope=repository%3Aacme%2Fapp%3Apull"), "{q}");
            assert!(q.contains("service=ghcr.io"), "{q}");
            return Ok(Response {
                status: 200,
                www_authenticate: None,
                body: format!(r#"{{"token":"{TOKEN}"}}"#).into_bytes(),
            });
        }
        let authorized = headers
            .iter()
            .any(|(k, v)| *k == "Authorization" && *v == format!("Bearer {TOKEN}"));
        if !authorized {
            return Ok(Response {
                status: 401,
                www_authenticate: Some(format!(
                    r#"Bearer realm="{}",service="ghcr.io",scope="repository:acme/app:pull""#,
                    self.realm
                )),
                body: Vec::new(),
            });
        }
        match self.routes.lock().unwrap().get(url) {
            Some((s, b)) if b.len() > limit => Err(format!("too large ({s})")),
            Some((s, b)) => Ok(Response {
                status: *s,
                www_authenticate: None,
                body: b.clone(),
            }),
            None => Ok(Response {
                status: 404,
                www_authenticate: None,
                body: Vec::new(),
            }),
        }
    }
}

const NAME: &str = "ghcr.io/acme/app";

#[test]
fn registry_flow_with_anonymous_token() {
    let (sk, key, _) = test_key(7);
    let d = digest();
    let p = payload(&d, cosign::SIGNATURE_TYPE);
    let reg = FakeRegistry::new();
    reg.sign_object("acme/app", &d, &[(p.clone(), sign(&sk, &p))]);
    verify_image(&reg, &key, NAME, &d).unwrap();
    let log = reg.log.lock().unwrap().clone();
    assert_eq!(log.len(), 4, "{log:?}");
    assert!(log[0].ends_with(&format!("/manifests/sha256-{}.sig", "cd".repeat(32))));
    assert!(log[1].starts_with("https://ghcr.io/token?"));
    assert!(log[3].contains("/blobs/sha256:"));
}

#[test]
fn missing_or_unreachable_signature_is_unavailable() {
    let (_, key, _) = test_key(7);
    let reg = FakeRegistry::new();
    assert_eq!(
        verify_image(&reg, &key, NAME, &digest()).unwrap_err().code,
        "image.signature_unavailable"
    );
    let reg = FakeRegistry {
        offline: true,
        ..FakeRegistry::new()
    };
    assert_eq!(
        verify_image(&reg, &key, NAME, &digest()).unwrap_err().code,
        "image.signature_unavailable"
    );
    // A token realm over plain http is not used.
    let reg = FakeRegistry {
        realm: "http://ghcr.io/token".into(),
        ..FakeRegistry::new()
    };
    assert_eq!(
        verify_image(&reg, &key, NAME, &digest()).unwrap_err().code,
        "image.signature_unavailable"
    );
}

#[test]
fn wrong_signatures_are_invalid() {
    let (sk, key, _) = test_key(7);
    let (sk2, _, _) = test_key(8);
    let d = digest();
    let p = payload(&d, cosign::SIGNATURE_TYPE);
    // Signed by another key.
    let reg = FakeRegistry::new();
    reg.sign_object("acme/app", &d, &[(p.clone(), sign(&sk2, &p))]);
    assert_eq!(
        verify_image(&reg, &key, NAME, &d).unwrap_err().code,
        "image.signature"
    );
    // Correctly signed, but for another digest.
    let other = format!("sha256:{}", "ef".repeat(32));
    let p2 = payload(&other, cosign::SIGNATURE_TYPE);
    let reg = FakeRegistry::new();
    reg.sign_object("acme/app", &d, &[(p2.clone(), sign(&sk, &p2))]);
    assert_eq!(
        verify_image(&reg, &key, NAME, &d).unwrap_err().code,
        "image.signature"
    );
    // The layer served does not match its digest.
    let reg = FakeRegistry::new();
    reg.sign_object("acme/app", &d, &[(p.clone(), sign(&sk, &p))]);
    let ld = format!("sha256:{}", hex(&Sha256::digest(&p)));
    let mut changed = p.clone();
    changed[2] ^= 1;
    reg.put(
        &format!("https://ghcr.io/v2/acme/app/blobs/{ld}"),
        200,
        changed,
    );
    assert_eq!(
        verify_image(&reg, &key, NAME, &d).unwrap_err().code,
        "image.signature"
    );
    // A signature object without signature layers.
    let reg = FakeRegistry::new();
    reg.sign_object("acme/app", &d, &[]);
    assert_eq!(
        verify_image(&reg, &key, NAME, &d).unwrap_err().code,
        "image.signature"
    );
}

#[test]
fn one_valid_layer_among_several_is_enough() {
    let (sk, key, _) = test_key(7);
    let (sk2, _, _) = test_key(8);
    let d = digest();
    let p = payload(&d, cosign::SIGNATURE_TYPE);
    let mut p_other = p.clone();
    p_other.push(b' ');
    let reg = FakeRegistry::new();
    reg.sign_object(
        "acme/app",
        &d,
        &[
            (p_other.clone(), sign(&sk2, &p_other)),
            (p.clone(), sign(&sk, &p)),
        ],
    );
    verify_image(&reg, &key, NAME, &d).unwrap();
}

#[test]
fn names_and_tags() {
    assert_eq!(
        registry_of("docker.io/library/postgres").unwrap(),
        ("registry-1.docker.io".into(), "library/postgres".into())
    );
    assert_eq!(
        registry_of("ghcr.io/i3cm-org/i3cm-drone").unwrap(),
        ("ghcr.io".into(), "i3cm-org/i3cm-drone".into())
    );
    assert!(registry_of("postgres").is_err());
    assert!(registry_of("ghcr.io/a/b:1").is_err());
    assert!(signature_tag("sha256:ABC").is_err());
    assert!(signature_tag(&format!("sha512:{}", "00".repeat(32))).is_err());
}

#[test]
fn non_canonical_names_are_refused() {
    for n in [
        "ghcr.io/Acme/app",
        "GHCR.io/acme/app",
        "ghcr.io/acme/../app",
        "ghcr.io/acme/app:1.0",
        "acme/app",
        "postgres",
    ] {
        assert!(registry_of(n).is_err(), "{n}");
    }
    assert_eq!(
        registry_of("docker.io/library/postgres").unwrap(),
        (
            "registry-1.docker.io".to_string(),
            "library/postgres".to_string()
        )
    );
}

#[test]
fn pem_must_be_one_public_key_block() {
    assert!(PublicKey::from_pem(KAT_PUB.as_bytes()).is_ok());
    let junk = format!("comment\n{KAT_PUB}");
    assert!(PublicKey::from_pem(junk.as_bytes()).is_err());
    let trailing = format!("{KAT_PUB}more\n");
    assert!(PublicKey::from_pem(trailing.as_bytes()).is_err());
}

/// Slow registry: every answer takes a while.
struct Slow(FakeRegistry);

impl Http for Slow {
    fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        limit: usize,
        timeout: std::time::Duration,
    ) -> Result<Response, String> {
        assert!(timeout <= std::time::Duration::from_secs(60));
        std::thread::sleep(std::time::Duration::from_millis(30));
        self.0.get(url, headers, limit, timeout)
    }
}

#[test]
fn a_verification_has_an_overall_deadline() {
    let (sk, key, _) = test_key(7);
    let d = digest();
    let p = payload(&d, cosign::SIGNATURE_TYPE);
    let reg = FakeRegistry::new();
    reg.sign_object("acme/app", &d, &[(p.clone(), sign(&sk, &p))]);
    let slow = Slow(reg);
    let e = cosign::registry::verify_image_within(
        &slow,
        &key,
        NAME,
        &d,
        std::time::Duration::from_millis(50),
    )
    .unwrap_err();
    assert_eq!(e.code, "image.signature_unavailable");
    assert!(e.detail.contains("used up"), "{}", e.detail);
    verify_image(&slow, &key, NAME, &d).unwrap();
}
