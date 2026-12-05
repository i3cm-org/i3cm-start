//! Independent test vectors for the one ed25519 check of this crate.
//!
//! Vendored files (unchanged, under `tests/vectors/`):
//!
//! - `wycheproof_ed25519_test.json`: from the Wycheproof project,
//!   <https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ed25519_test.json>,
//!   SHA-256 `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`
//!   (Apache License 2.0).
//! - `rfc8032_ed25519.json`: the five vectors of RFC 8032 section 7.1, transcribed by a script
//!   from <https://www.rfc-editor.org/rfc/rfc8032.txt> (SHA-256 of that text
//!   `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`); SHA-256 of the
//!   JSON file `957b2c24425a7b7955b6e8f88411ef788a26d40213f7c63f6e82587b277fe39e`.

use serde_json::Value;
use sha2::{Digest, Sha256};
use trustcheck::hex;
use trustcheck::metadata::verify_ed25519;

fn load(name: &str, sha256: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        hex::encode(&Sha256::digest(&bytes)),
        sha256,
        "{name} changed"
    );
    serde_json::from_slice(&bytes).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc8032_vectors() {
    let v = load(
        "rfc8032_ed25519.json",
        "957b2c24425a7b7955b6e8f88411ef788a26d40213f7c63f6e82587b277fe39e",
    );
    let vectors = v["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 5);
    for t in vectors {
        let seed: [u8; 32] = unhex(t["secretKey"].as_str().unwrap()).try_into().unwrap();
        let public: [u8; 32] = unhex(t["publicKey"].as_str().unwrap()).try_into().unwrap();
        let sig: [u8; 64] = unhex(t["signature"].as_str().unwrap()).try_into().unwrap();
        let msg = unhex(t["message"].as_str().unwrap());
        // The test keys of this crate derive the same public key from the secret.
        assert_eq!(
            trustcheck::testing::TestKey::from_seed(seed).public_hex(),
            t["publicKey"].as_str().unwrap()
        );
        assert!(verify_ed25519(&public, &msg, &sig), "{}", t["name"]);
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(!verify_ed25519(&public, &msg, &bad));
        let mut other = msg.clone();
        other.push(0);
        assert!(!verify_ed25519(&public, &other, &sig));
    }
}

#[test]
fn wycheproof_vectors() {
    let v = load(
        "wycheproof_ed25519_test.json",
        "ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3",
    );
    let (mut valid, mut invalid, mut acceptable) = (0, 0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let pk = unhex(g["publicKey"]["pk"].as_str().unwrap());
        let Ok(public) = <[u8; 32]>::try_from(pk.as_slice()) else {
            continue;
        };
        for t in g["tests"].as_array().unwrap() {
            let msg = unhex(t["msg"].as_str().unwrap());
            let sig = unhex(t["sig"].as_str().unwrap());
            let ok = <[u8; 64]>::try_from(sig.as_slice())
                .map(|s| verify_ed25519(&public, &msg, &s))
                .unwrap_or(false);
            let id = &t["tcId"];
            let flags: Vec<&str> = t["flags"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap())
                .collect();
            match t["result"].as_str().unwrap() {
                "valid" => {
                    valid += 1;
                    assert!(ok, "valid vector {id} refused");
                }
                "invalid" => {
                    invalid += 1;
                    assert!(!ok, "invalid vector {id} accepted");
                }
                _ => {
                    acceptable += 1;
                    // Strict verification: signatures under small-order keys never count.
                    if flags.contains(&"SmallOrderPublicKey") {
                        assert!(!ok, "small-order key accepted in vector {id}");
                    }
                }
            }
        }
    }
    assert!(valid > 0 && invalid > 50 && acceptable > 0);
    assert_eq!(
        valid + invalid + acceptable,
        v["numberOfTests"].as_u64().unwrap()
    );
}
