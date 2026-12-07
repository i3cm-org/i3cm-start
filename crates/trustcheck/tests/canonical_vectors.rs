//! Canonical JSON against the output of securesystemslib (`encode_canonical`), the library that
//! signs TUF metadata in python-tuf. The vectors are generated, not written by hand:
//! `trust-vectors/canonical.json`, made by `trust-vectors/gen/canonical.py` with the versions
//! pinned in `trust-vectors/gen/requirements.txt`.

use serde_json::Value;
use sha2::{Digest, Sha256};
use trustcheck::{canonical, hex};

const FILE: &str = "canonical.json";
const SHA256: &str = "d4cdfca657a3ea0f4e2897067ddeac49e5d2c5d1caddded46def8fd0714dad4c";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn securesystemslib_canonical_vectors() {
    let path = format!("{}/../../trust-vectors/{FILE}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        hex::encode(&Sha256::digest(&bytes)),
        SHA256,
        "{FILE} changed"
    );
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["source"]
        .as_str()
        .unwrap()
        .starts_with("securesystemslib "));
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 29);
    let (mut same, mut refused) = (0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let input = c["input"].as_str().unwrap();
        let got = serde_json::from_str::<Value>(input)
            .ok()
            .and_then(|v| canonical::encode(&v).ok());
        if c["refuse"].as_bool().unwrap() {
            assert!(got.is_none(), "{name}: accepted, must be refused");
            refused += 1;
        } else {
            let want = unhex(c["canonical"].as_str().unwrap());
            assert_eq!(
                got.as_deref(),
                Some(want.as_slice()),
                "{name}: differs from securesystemslib"
            );
            same += 1;
        }
    }
    assert!(same >= 20 && refused >= 6, "{same} {refused}");
}
