//! Property tests with a seeded generator (no extra dependencies) and a known-answer vector.

use serde_json::Value;
use std::collections::BTreeMap;
use trustcheck::metadata::path_matches;
use trustcheck::testing::*;
use trustcheck::{canonical, verify_update, TrustedRoot, UpdateInput};

const FAR: &str = "2030-01-01T00:00:00Z";
const NOW: i64 = 1_796_493_600;

/// xorshift64*: deterministic, so every failure is reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn key(n: u8) -> TestKey {
    let mut seed = [0x33u8; 32];
    seed[0] = n;
    TestKey::from_seed(seed)
}

fn setup() -> (TrustedRoot, Vec<u8>, BTreeMap<String, Vec<u8>>) {
    let (rk, tk) = (key(1), key(2));
    let root = envelope(&root_signed(1, FAR, &[&rk], &[&tk]), &[&rk]);
    let mut files = BTreeMap::new();
    files.insert(
        "reserved.json".to_string(),
        reserved_file(&["org"], &["base-"]),
    );
    let targets = envelope(&targets_signed(3, FAR, &files), &[&tk]);
    (
        TrustedRoot::from_trusted_bytes(&root).unwrap(),
        targets,
        files,
    )
}

fn input<'a>(t: &'a [u8], f: &'a BTreeMap<String, Vec<u8>>) -> UpdateInput<'a> {
    UpdateInput {
        root_chain: vec![],
        targets: t,
        delegated: BTreeMap::new(),
        files: f.iter().map(|(k, v)| (k.clone(), v.as_slice())).collect(),
    }
}

#[test]
fn arbitrary_bytes_never_verify() {
    let (root, _, files) = setup();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..2000 {
        let len = rng.below(300);
        let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        assert!(verify_update(&root, 0, NOW, &input(&bytes, &files)).is_err());
        assert!(TrustedRoot::from_trusted_bytes(&bytes).is_err());
        let chain = UpdateInput {
            root_chain: vec![&bytes],
            ..input(&bytes, &files)
        };
        assert!(verify_update(&root, 0, NOW, &chain).is_err());
    }
}

/// Flipping any single byte of signed metadata either makes it unreadable or changes what
/// is signed: it never verifies with a different meaning.
#[test]
fn flipping_any_byte_of_signed_metadata_invalidates_it() {
    let (root, targets, files) = setup();
    let original: Value = serde_json::from_slice(&targets).unwrap();
    let original_signed = canonical::encode(&original["signed"]).unwrap();
    let mut rng = Rng(42);
    for i in 0..targets.len() {
        let mut t = targets.clone();
        let flip = 1u8 << rng.below(8);
        t[i] ^= flip;
        if let Ok(u) = verify_update(&root, 0, NOW, &input(&t, &files)) {
            // Only a change outside `signed` that keeps a valid document could pass, e.g.
            // nothing at all; the signed meaning must be unchanged.
            let v: Value = serde_json::from_slice(&t).unwrap();
            assert_eq!(
                canonical::encode(&v["signed"]).unwrap(),
                original_signed,
                "byte {i}"
            );
            assert_eq!(u.targets_version, 3);
        }
    }
    // The same for every byte of the trusted root document.
    let (rk, tk) = (key(1), key(2));
    let root_doc = envelope(&root_signed(1, FAR, &[&rk], &[&tk]), &[&rk]);
    let root_signed_bytes =
        canonical::encode(&serde_json::from_slice::<Value>(&root_doc).unwrap()["signed"]).unwrap();
    for i in 0..root_doc.len() {
        let mut d = root_doc.clone();
        d[i] ^= 1;
        if TrustedRoot::from_trusted_bytes(&d).is_ok() {
            let v: Value = serde_json::from_slice(&d).unwrap();
            assert_eq!(
                canonical::encode(&v["signed"]).unwrap(),
                root_signed_bytes,
                "byte {i}"
            );
        }
    }
}

#[test]
fn canonical_form_is_stable() {
    let mut rng = Rng(7);
    for _ in 0..500 {
        let v = random_value(&mut rng, 3);
        let once = canonical::encode(&v).unwrap();
        let again: Value = serde_json::from_slice(&once).unwrap();
        assert_eq!(canonical::encode(&again).unwrap(), once);
    }
}

fn random_string(rng: &mut Rng) -> String {
    // Without control characters: the canonical form writes them raw (as securesystemslib
    // does), which is not valid JSON and so cannot be read back.
    const CHARS: [&str; 8] = ["a", "z", "é", "\"", "\\", "😀", "A", "-"];
    (0..rng.below(5))
        .map(|_| CHARS[rng.below(CHARS.len())])
        .collect()
}

fn random_value(rng: &mut Rng, depth: u32) -> Value {
    match if depth == 0 {
        rng.below(4)
    } else {
        rng.below(6)
    } {
        0 => Value::Null,
        1 => Value::Bool(rng.below(2) == 1),
        2 => Value::from(rng.next() as i64),
        3 => Value::String(random_string(rng)),
        4 => Value::Array(
            (0..rng.below(4))
                .map(|_| random_value(rng, depth - 1))
                .collect(),
        ),
        _ => Value::Object(
            (0..rng.below(4))
                .map(|_| (random_string(rng), random_value(rng, depth - 1)))
                .collect(),
        ),
    }
}

/// Reference: shell-style match of one segment with `*` and `?`, by plain recursion.
fn reference_segment(p: &[u8], t: &[u8]) -> bool {
    match (p.first(), t.first()) {
        (None, None) => true,
        (Some(b'*'), _) => {
            reference_segment(&p[1..], t) || (!t.is_empty() && reference_segment(p, &t[1..]))
        }
        (Some(b'?'), Some(_)) => reference_segment(&p[1..], &t[1..]),
        (Some(a), Some(b)) if a == b => reference_segment(&p[1..], &t[1..]),
        _ => false,
    }
}

fn reference(pattern: &str, path: &str) -> bool {
    let ps: Vec<&str> = pattern.split('/').collect();
    let ts: Vec<&str> = path.split('/').collect();
    ps.len() == ts.len()
        && ps
            .iter()
            .zip(&ts)
            .all(|(p, t)| reference_segment(p.as_bytes(), t.as_bytes()))
}

#[test]
fn glob_matches_the_reference() {
    let mut rng = Rng(1234);
    let pat_chars = *b"ab*?/";
    let path_chars = *b"ab/";
    for _ in 0..20_000 {
        let p: String = (0..rng.below(7))
            .map(|_| pat_chars[rng.below(pat_chars.len())] as char)
            .collect();
        let t: String = (0..rng.below(7))
            .map(|_| path_chars[rng.below(path_chars.len())] as char)
            .collect();
        assert_eq!(path_matches(&p, &t), reference(&p, &t), "{p:?} {t:?}");
    }
}

/// Known answer, derived outside this crate.
///
/// Key: the secret key of RFC 8032, section 7.1, TEST 1 (a published test vector, not a real
/// key); its public key is the one listed there. The expected bytes were produced with
/// Python's `json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
/// encoded as UTF-8. That is plain Python, not output of python-tuf or securesystemslib; for
/// documents without `"` or `\` in strings it gives the same bytes as the canonical encoder
/// of securesystemslib. The key id is SHA-256 over the same encoding of the key object; the
/// signature is pure ed25519 (RFC 8032) over those bytes, made with the Python
/// `cryptography` package. The document
/// carries an `x-` field with a non-ASCII value, so raw UTF-8 and key order by code point
/// are covered too.
#[test]
fn known_answer_canonical_json_and_signature() {
    const PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const KID: &str = "74c181c7ad8a0855d4b55e44d2ba87aabdddb196832571f15f92fece332e4916";
    const SIG: &str = "2e2f446e92880b7df5807e0227d9ab0899834dfc967c19f1a003933f6aef91cd\
                       9df9da383974169d11cb6ef234916c7c3611a853b009f88ca6517035e225eb05";
    let role = format!(r#"{{"keyids":["{KID}"],"threshold":1}}"#);
    let canonical = format!(
        concat!(
            r#"{{"_type":"root","consistent_snapshot":true,"expires":"2030-01-01T00:00:00Z","#,
            r#""keys":{{"{kid}":{{"keytype":"ed25519","keyval":{{"public":"{pk}"}},"scheme":"ed25519"}}}},"#,
            r#""roles":{{"root":{r},"snapshot":{r},"targets":{r},"timestamp":{r}}},"#,
            r#""spec_version":"1.0.31","version":1,"x-note":"zé"}}"#
        ),
        kid = KID,
        pk = PUB,
        r = role
    );
    // A differently formatted document with the same content.
    let signed: Value = serde_json::from_str(&canonical).unwrap();
    let pretty = serde_json::to_string_pretty(&serde_json::json!({
        "signed": signed,
        "signatures": [{"keyid": KID, "sig": SIG}]
    }))
    .unwrap();
    assert_eq!(canonical::encode(&signed).unwrap(), canonical.as_bytes());
    let root = TrustedRoot::from_trusted_bytes(pretty.as_bytes()).unwrap();
    assert_eq!(root.root_role().keyids, vec![KID.to_string()]);
    // The test key of this crate derives the same public key and key id from the seed.
    let k = TestKey::from_seed(
        trustcheck::hex::decode::<32>(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap(),
    );
    assert_eq!(k.public_hex(), PUB);
    assert_eq!(k.keyid(), KID);
    assert_eq!(k.sign(&signed)["sig"], SIG);
}
