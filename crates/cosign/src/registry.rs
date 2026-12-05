//! Fetching the signature object from an OCI registry, anonymously.

use crate::{
    invalid, unavailable, verify_payload, PublicKey, Result, SIGNATURE_ANNOTATION, SIMPLE_SIGNING,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// ASSUMPTION: limits for the signature manifest, a signature layer and a token answer.
/// Largest signature manifest.
pub const MAX_MANIFEST: usize = 256 * 1024;
/// Largest payload layer.
pub const MAX_LAYER: usize = 64 * 1024;
/// Largest token answer.
pub const MAX_TOKEN: usize = 64 * 1024;
/// Most signature layers looked at.
pub const MAX_LAYERS: usize = 16;

const ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

/// An HTTP answer, as far as the registry flow needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// The `WWW-Authenticate` header, if any.
    pub www_authenticate: Option<String>,
    /// The body (at most the limit asked for).
    pub body: Vec<u8>,
}

/// A blocking HTTPS GET.
pub trait Http {
    /// Fetches `url` with the given headers; a body longer than `limit` is an error.
    fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        limit: usize,
    ) -> std::result::Result<Response, String>;
}

/// Registry host and repository path of a canonical image name.
pub fn registry_of(name: &str) -> Result<(String, String)> {
    let Some((host, repo)) = name.split_once('/') else {
        return invalid(format!("{name} has no registry"));
    };
    if repo.is_empty() || name.contains('@') || repo.contains(':') {
        return invalid(format!("{name} is not a canonical image name"));
    }
    let host = if host == "docker.io" {
        "registry-1.docker.io"
    } else {
        host
    };
    Ok((host.to_string(), repo.to_string()))
}

/// The tag cosign stores the signature of `digest` under: `sha256-<hex>.sig`.
pub fn signature_tag(digest: &str) -> Result<String> {
    match digest.strip_prefix("sha256:") {
        Some(h) if trustcheck::hex::is_lower_hex(h, 64) => Ok(format!("sha256-{h}.sig")),
        _ => invalid(format!("{digest:?} is not a sha256 digest")),
    }
}

fn challenge_params(h: &str) -> Option<BTreeMap<String, String>> {
    let rest = h.trim();
    let rest = rest
        .strip_prefix("Bearer ")
        .or_else(|| rest.strip_prefix("bearer "))?;
    let mut out = BTreeMap::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let (k, v) = s.split_once('=')?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim_start();
        let (val, after) = if let Some(q) = v.strip_prefix('"') {
            let end = q.find('"')?;
            (q[..end].to_string(), &q[end + 1..])
        } else {
            let end = v.find(',').unwrap_or(v.len());
            (v[..end].trim().to_string(), &v[end..])
        };
        out.insert(k, val);
        s = after.trim_start().trim_start_matches(',').trim_start();
    }
    Some(out)
}

fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Deserialize)]
struct TokenAnswer {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

/// One registry session: anonymous, with a pull token fetched when the registry asks.
struct Session<'a> {
    http: &'a dyn Http,
    repo: String,
    token: Option<String>,
}

impl Session<'_> {
    fn get(&mut self, url: &str, accept: Option<&str>, limit: usize) -> Result<Response> {
        for _ in 0..2 {
            let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
            let mut headers: Vec<(&str, &str)> = Vec::new();
            if let Some(a) = accept {
                headers.push(("Accept", a));
            }
            if let Some(a) = &auth {
                headers.push(("Authorization", a));
            }
            let r = match self.http.get(url, &headers, limit) {
                Ok(r) => r,
                Err(e) => return unavailable(format!("{url}: {e}")),
            };
            if r.status != 401 || self.token.is_some() {
                return Ok(r);
            }
            let Some(p) = r.www_authenticate.as_deref().and_then(challenge_params) else {
                return unavailable(format!("{url}: 401 without a bearer challenge"));
            };
            self.token = Some(self.fetch_token(&p)?);
        }
        unavailable(format!("{url}: still unauthorized with an anonymous token"))
    }

    // ASSUMPTION: the token realm must be https; the scope is always pull on this one
    // repository, whatever the challenge names.
    fn fetch_token(&self, p: &BTreeMap<String, String>) -> Result<String> {
        let Some(realm) = p.get("realm").filter(|r| r.starts_with("https://")) else {
            return unavailable("the token realm is missing or not https");
        };
        let mut url = format!(
            "{realm}{}scope={}",
            if realm.contains('?') { "&" } else { "?" },
            encode(&format!("repository:{}:pull", self.repo))
        );
        if let Some(svc) = p.get("service") {
            url.push_str(&format!("&service={}", encode(svc)));
        }
        let r = match self.http.get(&url, &[], MAX_TOKEN) {
            Ok(r) => r,
            Err(e) => return unavailable(format!("token: {e}")),
        };
        if r.status != 200 {
            return unavailable(format!("token: HTTP {}", r.status));
        }
        let t: TokenAnswer = serde_json::from_slice(&r.body)
            .or_else(|e| unavailable(format!("token answer: {e}")))?;
        match t.token.or(t.access_token) {
            Some(t) if !t.is_empty() => Ok(t),
            _ => unavailable("token answer carries no token"),
        }
    }
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    layers: Vec<Layer>,
}

#[derive(Deserialize)]
struct Layer {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

/// Fetches the cosign signature of `name@digest` and verifies it with `key`.
///
/// Succeeds when one simple-signing layer carries a valid signature over a payload naming
/// `digest`. A missing signature object or an unreachable registry is
/// `image.signature_unavailable`; anything present but wrong is `image.signature`.
// ASSUMPTION: a signature manifest that exists but holds no simple-signing layer with a
// signature counts as an invalid signature, not as an unavailable one.
pub fn verify_image(http: &dyn Http, key: &PublicKey, name: &str, digest: &str) -> Result<()> {
    let (host, repo) = registry_of(name)?;
    let tag = signature_tag(digest)?;
    let mut s = Session {
        http,
        repo: repo.clone(),
        token: None,
    };
    let url = format!("https://{host}/v2/{repo}/manifests/{tag}");
    let r = s.get(&url, Some(ACCEPT), MAX_MANIFEST)?;
    if r.status != 200 {
        return unavailable(format!("{url}: HTTP {}", r.status));
    }
    let m: Manifest =
        serde_json::from_slice(&r.body).or_else(|e| invalid(format!("signature manifest: {e}")))?;
    let mut last_invalid = None;
    let mut last_unavailable = None;
    let layers: Vec<&Layer> = m
        .layers
        .iter()
        .filter(|l| {
            l.media_type == SIMPLE_SIGNING && l.annotations.contains_key(SIGNATURE_ANNOTATION)
        })
        .take(MAX_LAYERS)
        .collect();
    for l in layers {
        let Some(hex) = l
            .digest
            .strip_prefix("sha256:")
            .filter(|h| trustcheck::hex::is_lower_hex(h, 64))
        else {
            last_invalid = Some(format!("layer digest {:?} is not sha256", l.digest));
            continue;
        };
        if l.size > MAX_LAYER as u64 {
            last_invalid = Some(format!("layer {} is too large", l.digest));
            continue;
        }
        let blob_url = format!("https://{host}/v2/{repo}/blobs/{}", l.digest);
        let b = match s.get(&blob_url, None, MAX_LAYER) {
            Ok(b) if b.status == 200 => b.body,
            Ok(b) => {
                last_unavailable = Some(format!("{blob_url}: HTTP {}", b.status));
                continue;
            }
            Err(e) => {
                last_unavailable = Some(e.detail);
                continue;
            }
        };
        if b.len() as u64 != l.size || trustcheck::hex::encode(&Sha256::digest(&b)) != hex {
            last_invalid = Some(format!("layer {} does not match its digest", l.digest));
            continue;
        }
        match verify_payload(key, &b, &l.annotations[SIGNATURE_ANNOTATION], digest) {
            Ok(()) => return Ok(()),
            Err(e) => last_invalid = Some(e.detail),
        }
    }
    match (last_invalid, last_unavailable) {
        (Some(d), _) => invalid(d),
        (None, Some(d)) => unavailable(d),
        (None, None) => invalid("the signature object holds no signature"),
    }
}

#[cfg(feature = "https")]
pub use https::UreqHttp;

#[cfg(feature = "https")]
mod https {
    //! Blocking HTTPS with `ureq` 2 and rustls, trusting the built-in Mozilla roots. Redirects
    //! are followed (registries send blobs from a CDN), https only; `ureq` drops the
    //! `Authorization` header when a redirect leaves the host. The blob is checked against
    //! its digest anyway.

    use super::{Http, Response};
    use std::io::Read;
    use std::time::Duration;

    /// The real transport.
    pub struct UreqHttp {
        agent: ureq::Agent,
    }

    impl Default for UreqHttp {
        fn default() -> Self {
            UreqHttp {
                agent: ureq::AgentBuilder::new()
                    .https_only(true)
                    .redirects(5)
                    .timeout_connect(Duration::from_secs(10))
                    .timeout(Duration::from_secs(60))
                    .build(),
            }
        }
    }

    impl Http for UreqHttp {
        fn get(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            limit: usize,
        ) -> Result<Response, String> {
            let mut req = self.agent.get(url);
            for (k, v) in headers {
                req = req.set(k, v);
            }
            let resp = match req.call() {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(e.to_string()),
            };
            let status = resp.status();
            let www_authenticate = resp.header("www-authenticate").map(str::to_string);
            let mut body = Vec::new();
            resp.into_reader()
                .take(limit as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|e| e.to_string())?;
            if body.len() > limit {
                return Err("answer is larger than the limit".into());
            }
            Ok(Response {
                status,
                www_authenticate,
                body,
            })
        }
    }
}
