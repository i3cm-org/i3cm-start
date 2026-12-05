//! Independent vectors for the one ECDSA check of this crate, and a signature object
//! written by the real `cosign` tool.
//!
//! Vendored file (unchanged, under `tests/vectors/`):
//! - `wycheproof_ecdsa_secp256r1_sha256_test.json`, from
//!   <https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdsa_secp256r1_sha256_test.json>,
//!   SHA-256 `182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332`.

use base64::Engine;
use cosign::{verify_der, verify_payload, PublicKey};
use sha2::{Digest, Sha256};

const WYCHEPROOF_SHA256: &str = "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn wycheproof_ecdsa_p256_sha256() {
    let path = format!(
        "{}/tests/vectors/wycheproof_ecdsa_secp256r1_sha256_test.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(path).unwrap();
    let h: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(h, WYCHEPROOF_SHA256, "vendored file changed");
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let mut count = 0;
    for g in v["testGroups"].as_array().unwrap() {
        let key = PublicKey::from_pem(g["publicKeyPem"].as_str().unwrap().as_bytes()).unwrap();
        for t in g["tests"].as_array().unwrap() {
            let msg = unhex(t["msg"].as_str().unwrap());
            let sig = unhex(t["sig"].as_str().unwrap());
            let want = match t["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                r => panic!("unexpected result {r}"),
            };
            assert_eq!(
                verify_der(&key, &msg, &sig),
                want,
                "tcId {} ({})",
                t["tcId"],
                t["comment"]
            );
            count += 1;
        }
    }
    assert_eq!(count, v["numberOfTests"].as_u64().unwrap() as usize);
}

/// Made with the real `cosign` (v3.1.6, release binary checked against its published
/// checksum) and a key pair generated for this purpose only (`cosign generate-key-pair`;
/// the private key was deleted right after):
///
/// ```text
/// cosign sign --key cosign.key --upload=false --tlog-upload=false \
///   --new-bundle-format=false --use-signing-config=false \
///   --output-payload payload.json --output-signature sig.b64 -y <IMAGE>@<DIGEST>
/// ```
///
/// The image is a public one; only its name and digest enter the payload.
const COSIGN_PUB: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEt9YBhwHYRd+oTxyVOZ+/0Injdzao
csR9LTkhP4begQJqKqtx2Gt98BbZ27LKjHV9kc4AEE2/PkAi/NWQ929kmA==
-----END PUBLIC KEY-----
";
const COSIGN_PAYLOAD: &str = r#"{"critical":{"identity":{"docker-reference":"ghcr.io/sigstore/cosign/cosign"},"image":{"docker-manifest-digest":"sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769"},"type":"cosign container image signature"},"optional":null}"#;
const COSIGN_SIG: &str =
    "MEYCIQDmjF3lBsdKLVVWsIPg/V0f5PY0PZ5JXq+dB5SVaHhbRgIhAM3AVnzs4sS/doN6z3qnuqL+jZKpVl0CE2RDQsKvVRq2";
const COSIGN_DIGEST: &str =
    "sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769";

#[test]
fn signature_written_by_cosign() {
    let key = PublicKey::from_pem(COSIGN_PUB.as_bytes()).unwrap();
    verify_payload(&key, COSIGN_PAYLOAD.as_bytes(), COSIGN_SIG, COSIGN_DIGEST).unwrap();
    // Another digest, a changed payload, a changed signature: all refused.
    let other = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(
        verify_payload(&key, COSIGN_PAYLOAD.as_bytes(), COSIGN_SIG, &other)
            .unwrap_err()
            .code,
        "image.signature"
    );
    let changed = COSIGN_PAYLOAD.replace("sigstore", "sigst0re");
    assert!(verify_payload(&key, changed.as_bytes(), COSIGN_SIG, COSIGN_DIGEST).is_err());
    let mut der = base64::engine::general_purpose::STANDARD
        .decode(COSIGN_SIG)
        .unwrap();
    let last = der.len() - 1;
    der[last] ^= 1;
    let flipped = base64::engine::general_purpose::STANDARD.encode(&der);
    assert!(verify_payload(&key, COSIGN_PAYLOAD.as_bytes(), &flipped, COSIGN_DIGEST).is_err());
}

/// The whole object as a registry serves it (manifest, layer, annotation), fetched from a
/// public registry. Needs network and an image signed with a published key; run by hand
/// with `cargo test -p cosign --features https -- --ignored`.
#[cfg(feature = "https")]
#[test]
#[ignore = "needs network and a published signed image"]
fn real_registry_signature_object() {
    let (Ok(name), Ok(digest), Ok(pem)) = (
        std::env::var("COSIGN_TEST_IMAGE"),
        std::env::var("COSIGN_TEST_DIGEST"),
        std::env::var("COSIGN_TEST_PUBKEY_FILE"),
    ) else {
        panic!("set COSIGN_TEST_IMAGE, COSIGN_TEST_DIGEST and COSIGN_TEST_PUBKEY_FILE");
    };
    let key = PublicKey::from_pem(&std::fs::read(pem).unwrap()).unwrap();
    cosign::registry::verify_image(&cosign::registry::UreqHttp::default(), &key, &name, &digest)
        .unwrap();
}
