//! The operator API of the kernel, as the account of i3cm-start uses it: the lock and the
//! desired state of the own host, the catalog of a source with the version of its list, the
//! state of installations, the report, and the bridge for drone tokens.
//!
//! Writing calls carry an `Idempotency-Key` that belongs to the intent, not to the content:
//! the caller creates an [`Intent`] once (random), keeps it with the intent (in `op.json` or
//! for the pass) and passes it again only when it repeats the same intent after an answer
//! that did not arrive. A new intent gets a new key, even with the same body. The lock, the
//! bridge and its acknowledgement carry no key: the lock is extended by repeating it, and
//! the bridge's answer is a secret that the kernel keeps in no store.
//!
//! This build stage does not call these routes yet (the kernel of the development instance
//! does not have them); they are here, with their types, for the next one.

use crate::http::Response;
use crate::kernel::Kernel;
use crate::stop::Stop;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// What a call to the operator API ended with, besides success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// No answer (kernel unreachable or a broken answer).
    Transport(Stop),
    /// The kernel refused: status, error id, and its parameters.
    Refused {
        /// HTTP status.
        status: u16,
        /// Error id (`host.locked`, `bridge.cap`, …).
        id: String,
        /// `params` of the answer.
        params: Value,
    },
    /// The answer did not have the documented form (`desired.invalid` and the like).
    Invalid(String),
}

impl ApiError {
    /// The error id, if the kernel refused.
    pub fn id(&self) -> Option<&str> {
        match self {
            ApiError::Refused { id, .. } => Some(id),
            _ => None,
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Transport(s) => write!(f, "{s}"),
            ApiError::Refused { status, id, .. } => write!(f, "{id} ({status})"),
            ApiError::Invalid(d) => write!(f, "invalid answer: {d}"),
        }
    }
}

/// The idempotency key of one intent: 32 random hex digits, created once and reused only for
/// a retry of the same intent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Intent(String);

impl Intent {
    /// A new intent.
    pub fn new() -> Result<Intent, ApiError> {
        crate::files::random_hex(32)
            .map(Intent)
            .map_err(|e| ApiError::Transport(Stop::failed("random.unavailable", e.to_string())))
    }

    /// The key as it goes into the header.
    pub fn key(&self) -> &str {
        &self.0
    }
}

fn refused(r: &Response) -> ApiError {
    let v = r.json().unwrap_or(Value::Null);
    let id = r.code().unwrap_or_else(|| format!("http.{}", r.status));
    let params = v
        .get("params")
        .or_else(|| v.get("error").and_then(|e| e.get("params")))
        .cloned()
        .unwrap_or(Value::Null);
    ApiError::Refused {
        status: r.status,
        id,
        params,
    }
}

// ------------------------------------------------------------------ lock

/// The answer to taking the lock.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockHeld {
    /// Until when the lock is held.
    #[serde(default)]
    pub expires: Option<String>,
}

// ------------------------------------------------------------------ desired state

/// The host in the desired state.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DesiredHost {
    /// Id of the host object.
    pub id: String,
    /// Restart window set by the operator (`always`, or a window), if any.
    #[serde(default)]
    pub restart_window: Option<Value>,
    /// Generation the operator confirmed after a stale one or a mass change.
    #[serde(default)]
    pub confirm_generation: Option<u64>,
}

/// One deployment in the desired state.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DesiredDeployment {
    /// Id.
    pub id: String,
    /// Tenant the drone serves.
    pub tenant: String,
    /// `approved`, `running`, `stopped`, `removed`, …
    pub state: String,
    /// Form (template name) of the drone.
    #[serde(default)]
    pub form: Option<String>,
    /// The form is signed by a trusted list.
    #[serde(default)]
    pub form_trusted: bool,
    /// Id of the current token; `None` before the first acknowledged token.
    #[serde(default)]
    pub token_id: Option<String>,
    /// The current token is due for replacement.
    #[serde(default)]
    pub token_due: Option<String>,
    /// The operator allowed one recovery.
    #[serde(default)]
    pub recover_allowed: bool,
    /// A booked move to this host, newer than the last acknowledged token.
    #[serde(default)]
    pub host_change: Option<String>,
    /// Approved egress (at most 30 targets).
    #[serde(default)]
    pub egress: Vec<String>,
    /// Further settings of the deployment, taken as they are.
    #[serde(default)]
    pub config: Option<Value>,
}

/// An installation in work.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DesiredInstall {
    /// Id.
    pub id: String,
    /// Tenant.
    pub tenant: String,
    /// Package name.
    pub name: String,
    /// Version.
    pub version: String,
    /// `requested`, `waiting_restart`, `syncing`, …
    pub state: String,
    /// The operator confirmed the restart for this installation.
    #[serde(default)]
    pub confirm_restart: bool,
}

/// `GET /v1/operator/hosts/me/desired`.
// ASSUMPTION: the field names follow the listing of the specification (host, deployments with
// `tokenId`, `tokenDue`, `recoverAllowed`, the booked move, `formTrusted`, installations in
// work); unknown fields make the answer invalid (`desired.invalid`), as the specification asks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desired {
    /// Generation; never falls.
    pub generation: u64,
    /// The host.
    pub host: DesiredHost,
    /// Deployments of this host.
    #[serde(default)]
    pub deployments: Vec<DesiredDeployment>,
    /// Installations in work.
    #[serde(default)]
    pub installs: Vec<DesiredInstall>,
}

/// What to do with the generation of a desired state, given the highest one seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationCheck {
    /// Newer or equal: go on, remember it.
    Go,
    /// Smaller than the remembered one and not confirmed: change nothing
    /// (`generation.stale`).
    Stale,
}

impl Desired {
    /// Compares the generation with the highest one seen (`None`: the first one counts).
    pub fn check_generation(&self, highest: Option<u64>) -> GenerationCheck {
        match highest {
            Some(h)
                if self.generation < h && self.host.confirm_generation != Some(self.generation) =>
            {
                GenerationCheck::Stale
            }
            _ => GenerationCheck::Go,
        }
    }
}

// ------------------------------------------------------------------ catalog

/// One entry of the catalog of a source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryEntry {
    /// `image`, `module` or `worker`.
    pub kind: String,
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Images: `sha256:<hex>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Packages: SHA-256 of the package file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Packages: length of the package file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// Images: roles.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// `own`, `foreign`, `mirror` (images), or the list (packages).
    pub source: String,
    /// Withdrawn.
    pub withdrawn: bool,
}

impl RegistryEntry {
    /// Exactly one kind of check value: `digest` for images, `sha256` and `length` for
    /// packages.
    pub fn check(&self) -> Result<(), String> {
        let image = self.kind == "image";
        let package = matches!(self.kind.as_str(), "module" | "worker");
        let ok = (image && self.digest.is_some() && self.sha256.is_none() && self.length.is_none())
            || (package && self.digest.is_none() && self.sha256.is_some() && self.length.is_some());
        if ok {
            Ok(())
        } else {
            Err(format!(
                "{} {} {}: wrong check value for its kind",
                self.kind, self.name, self.version
            ))
        }
    }
}

/// `PUT /v1/operator/registry/{source}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    /// Version of the signed list (`targets`).
    pub list_version: u64,
    /// All entries of the source.
    pub entries: Vec<RegistryEntry>,
}

/// The catalog of a verified list: every image and package target, withdrawn ones included.
pub fn catalog_from_view(view: &tuf::TrustedView, source: &str) -> Catalog {
    use trustcheck::files::{parse_target_file, TargetFile};
    let mut entries = Vec::new();
    for (path, b) in &view.files {
        match parse_target_file(path, b) {
            Ok(TargetFile::Image(t)) => entries.push(RegistryEntry {
                kind: "image".into(),
                name: t.name,
                version: t.version,
                digest: Some(t.digest),
                sha256: None,
                length: None,
                roles: t.roles,
                source: t.source,
                withdrawn: t.withdrawn,
            }),
            Ok(TargetFile::Package(_, t)) => entries.push(RegistryEntry {
                kind: t.kind,
                name: t.name,
                version: t.version,
                digest: None,
                sha256: Some(t.package.sha256),
                length: Some(t.package.length),
                roles: vec![],
                source: source.to_string(),
                withdrawn: t.withdrawn,
            }),
            _ => {}
        }
    }
    Catalog {
        list_version: view.targets.0,
        entries,
    }
}

// ------------------------------------------------------------------ installations

/// The states i3cm-start sets at an installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallState {
    /// The package is fetched and checked.
    Fetching,
    /// The package is in the module directory; the restart is pending.
    WaitingRestart,
    /// The kernel synchronises.
    Syncing,
    /// Failed, with `error` and `next`.
    Failed,
}

/// `PATCH /v1/operator/installs/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstallPatch {
    /// New state.
    pub state: InstallState,
    /// Error id (with `failed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Next step (with `failed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

// ------------------------------------------------------------------ report

/// An image of the base set in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BasisReport {
    /// Role.
    pub role: String,
    /// Container state.
    pub state: String,
    /// Image digest.
    pub digest: String,
    /// Starts counted.
    pub starts: u32,
    /// The image is withdrawn.
    pub withdrawn: bool,
}

/// A message in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Message {
    /// Id.
    pub id: String,
    /// Next step.
    pub next: String,
}

/// One container of a deployment in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerReport {
    /// Role.
    pub role: String,
    /// State.
    pub state: String,
    /// Image digest.
    pub digest: String,
    /// Start time.
    pub started: Option<String>,
    /// Starts counted.
    pub starts: u32,
    /// Last exit code.
    pub exit: Option<i64>,
    /// Ended for lack of memory.
    pub oom: bool,
}

/// One deployment in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeploymentReport {
    /// Id.
    pub id: String,
    /// `ok`, `pending`, `failed`, `drift`, `orphan` or `held`.
    pub state: String,
    /// Hash of the running drone.
    pub spec: Option<String>,
    /// UID block.
    pub block: Option<u32>,
    /// Containers.
    pub containers: Vec<ContainerReport>,
    /// Error.
    pub error: Option<Message>,
    /// Logs (never secrets).
    pub logs: Option<String>,
}

/// `POST /v1/operator/hosts/me/report`. Never secrets.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    /// Always 1.
    pub format: u32,
    /// Generation the report answers.
    pub generation: u64,
    /// The desired state was stale.
    pub stale: bool,
    /// The host: instance, versions, runtime, release, base set, lists, messages …
    pub host: BTreeMap<String, Value>,
    /// Deployments.
    pub deployments: Vec<DeploymentReport>,
}

// ------------------------------------------------------------------ bridge

/// The occasion for a drone token, as the desired state gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeReason {
    /// No token was ever acknowledged.
    Start,
    /// `tokenDue` is set.
    Due,
    /// A move to this host is booked.
    Replace,
    /// The operator allowed one recovery.
    Recover,
}

impl BridgeReason {
    /// The occasion the desired state gives for a deployment, if any. Never guessed.
    pub fn for_deployment(d: &DesiredDeployment) -> Option<BridgeReason> {
        if d.recover_allowed {
            Some(BridgeReason::Recover)
        } else if d.host_change.is_some() {
            Some(BridgeReason::Replace)
        } else if d.token_id.is_none() {
            Some(BridgeReason::Start)
        } else if d.token_due.is_some() {
            Some(BridgeReason::Due)
        } else {
            None
        }
    }
}

/// The answer of the bridge. The token is a secret: it is not printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BridgeToken {
    /// The token.
    pub token: String,
    /// Its id.
    pub token_id: String,
    /// Expiry.
    pub expires: String,
    /// Always true: valid at once, but provisional until acknowledged.
    pub provisional: bool,
}

impl std::fmt::Debug for BridgeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeToken")
            .field("token", &"<secret>")
            .field("token_id", &self.token_id)
            .field("expires", &self.expires)
            .field("provisional", &self.provisional)
            .finish()
    }
}

// ------------------------------------------------------------------ client

/// The account of i3cm-start at the kernel.
#[derive(Clone)]
pub struct Operator {
    /// The kernel.
    pub kernel: Kernel,
    token: String,
}

impl std::fmt::Debug for Operator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Operator")
            .field("kernel", &self.kernel)
            .finish_non_exhaustive()
    }
}

/// Valid ids in paths.
fn path_id(id: &str) -> Result<&str, ApiError> {
    if !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && id != "."
        && id != ".."
    {
        Ok(id)
    } else {
        Err(ApiError::Invalid(format!("invalid id {id:?}")))
    }
}

impl Operator {
    /// The account with its token.
    pub fn new(kernel: Kernel, token: &str) -> Operator {
        Operator {
            kernel,
            token: token.to_string(),
        }
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        intent: Option<&Intent>,
    ) -> Result<Response, ApiError> {
        let mut headers = Vec::new();
        if let Some(i) = intent {
            headers.push(("Idempotency-Key", i.key().to_string()));
        }
        let r = self
            .kernel
            .call(method, path, Some(&self.token), &headers, body)
            .map_err(ApiError::Transport)?;
        if r.ok() {
            Ok(r)
        } else {
            Err(refused(&r))
        }
    }

    fn parse<T: serde::de::DeserializeOwned>(r: &Response) -> Result<T, ApiError> {
        trustcheck::strict::from_slice(&r.body).map_err(ApiError::Invalid)
    }

    /// `PUT /v1/operator/hosts/me/lock`: take or extend the lock (5 minutes), without a key
    /// (a stored answer would extend nothing). `host.locked` (409) names the holder in
    /// `params.holder`.
    pub fn lock(&self) -> Result<LockHeld, ApiError> {
        let r = self.send("PUT", "/v1/operator/hosts/me/lock", b"", None)?;
        if r.body.is_empty() {
            return Ok(LockHeld { expires: None });
        }
        serde_json::from_slice(&r.body).map_err(|e| ApiError::Invalid(e.to_string()))
    }

    /// `GET /v1/operator/hosts/me/desired`, read strictly.
    pub fn desired(&self) -> Result<Desired, ApiError> {
        let r = self.send("GET", "/v1/operator/hosts/me/desired", b"", None)?;
        Operator::parse(&r).map_err(|e| ApiError::Invalid(format!("desired.invalid: {e}")))
    }

    /// `PUT /v1/operator/registry/{source}`. `registry.stale_list` (409) when the list
    /// version is older than the stored one.
    pub fn put_catalog(&self, source: &str, c: &Catalog, intent: &Intent) -> Result<(), ApiError> {
        for e in &c.entries {
            e.check().map_err(ApiError::Invalid)?;
        }
        let body = serde_json::to_vec(c).expect("JSON");
        self.send(
            "PUT",
            &format!("/v1/operator/registry/{}", path_id(source)?),
            &body,
            Some(intent),
        )
        .map(|_| ())
    }

    /// `PATCH /v1/operator/installs/{id}`. `install.window_closed` (409) for
    /// `waiting_restart` outside the window.
    pub fn patch_install(
        &self,
        id: &str,
        p: &InstallPatch,
        intent: &Intent,
    ) -> Result<(), ApiError> {
        let body = serde_json::to_vec(p).expect("JSON");
        self.send(
            "PATCH",
            &format!("/v1/operator/installs/{}", path_id(id)?),
            &body,
            Some(intent),
        )
        .map(|_| ())
    }

    /// `POST /v1/operator/hosts/me/report`.
    pub fn report(&self, r: &Report, intent: &Intent) -> Result<(), ApiError> {
        let body = serde_json::to_vec(r).expect("JSON");
        self.send("POST", "/v1/operator/hosts/me/report", &body, Some(intent))
            .map(|_| ())
    }

    /// The bridge: `POST /v1/operator/hosts/me/deployments/{id}/token`, without
    /// `Idempotency-Key`. Errors: `deployment.not_approved`, `bridge.reason_mismatch`
    /// (409), `bridge.cap`, `bridge.retry_limit` (429), `object.not_found` (404).
    pub fn bridge_token(
        &self,
        deployment: &str,
        reason: BridgeReason,
        note: Option<&str>,
    ) -> Result<BridgeToken, ApiError> {
        let mut body = serde_json::json!({ "reason": reason });
        if let Some(n) = note {
            body["note"] = n.into();
        }
        let path = format!(
            "/v1/operator/hosts/me/deployments/{}/token",
            path_id(deployment)?
        );
        let r = self.send("POST", &path, body.to_string().as_bytes(), None)?;
        let t: BridgeToken = Operator::parse(&r)?;
        if !crate::token::valid_content(t.token.as_bytes()) || !t.provisional {
            return Err(ApiError::Invalid(
                "the bridge answered an unusable token".into(),
            ));
        }
        Ok(t)
    }

    /// `POST /v1/operator/hosts/me/deployments/{id}/token/ack`, without `Idempotency-Key`
    /// (the acknowledgement belongs to the bridge).
    // ASSUMPTION: the acknowledgement is sent without a key like the bridge call itself; a
    // repeated acknowledgement of the same token is harmless.
    pub fn bridge_ack(&self, deployment: &str, token_id: &str) -> Result<(), ApiError> {
        let path = format!(
            "/v1/operator/hosts/me/deployments/{}/token/ack",
            path_id(deployment)?
        );
        let body = serde_json::json!({ "tokenId": token_id }).to_string();
        self.send("POST", &path, body.as_bytes(), None).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Vec<u8>)>>>;

    /// A mock kernel: answers each request with the next canned answer.
    fn mock(answers: Vec<(u16, &'static str)>) -> (String, Seen) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for (status, body) in answers {
                let (s, _) = l.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let mut it = line.split_whitespace();
                let (m, t) = (
                    it.next().unwrap().to_string(),
                    it.next().unwrap().to_string(),
                );
                let mut headers = Vec::new();
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    let h = h.trim_end().to_string();
                    if h.is_empty() {
                        break;
                    }
                    let (k, v) = h.split_once(':').unwrap();
                    headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
                let n: usize = headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .map(|(_, v)| v.parse().unwrap())
                    .unwrap_or(0);
                let mut b = vec![0; n];
                r.read_exact(&mut b).unwrap();
                s2.lock().unwrap().push((m, t, headers, b));
                let mut s = s;
                write!(
                    s,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        (addr, seen)
    }

    fn op(addr: &str) -> Operator {
        Operator::new(Kernel::new(addr), "acct-token")
    }

    fn header<'a>(h: &'a [(String, String)], k: &str) -> Option<&'a str> {
        h.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    #[test]
    fn desired_state_is_read_strictly() {
        let body = r#"{"generation": 412,
            "host": {"id": "h1", "restartWindow": "always"},
            "deployments": [{"id": "d1", "tenant": "acme", "state": "approved", "formTrusted": true,
                             "tokenId": null, "egress": ["imap.example.org:993"]}],
            "installs": [{"id": "i1", "tenant": "acme", "name": "base-mail", "version": "1.4.0",
                          "state": "requested"}]}"#;
        let (addr, seen) = mock(vec![
            (200, body),
            (200, r#"{"generation":1,"host":{"id":"h"},"x":1}"#),
        ]);
        let d = op(&addr).desired().unwrap();
        assert_eq!(d.generation, 412);
        assert_eq!(
            BridgeReason::for_deployment(&d.deployments[0]),
            Some(BridgeReason::Start)
        );
        assert_eq!(d.check_generation(Some(500)), GenerationCheck::Stale);
        assert_eq!(d.check_generation(Some(412)), GenerationCheck::Go);
        assert_eq!(d.check_generation(None), GenerationCheck::Go);
        let s = seen.lock().unwrap().clone();
        assert_eq!(
            (s[0].0.as_str(), s[0].1.as_str()),
            ("GET", "/v1/operator/hosts/me/desired")
        );
        assert_eq!(header(&s[0].2, "authorization"), Some("Bearer acct-token"));
        assert_eq!(header(&s[0].2, "idempotency-key"), None);
        // An unknown field makes the answer invalid.
        match op(&addr).desired() {
            Err(ApiError::Invalid(d)) => assert!(d.starts_with("desired.invalid")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn keys_belong_to_the_intent_and_errors_carry_their_id() {
        let (addr, seen) = mock(vec![
            (200, ""),
            (200, ""),
            (
                409,
                r#"{"error_id":"registry.stale_list","message":"older"}"#,
            ),
            (
                409,
                r#"{"error_id":"host.locked","params":{"holder":"other"}}"#,
            ),
            (200, "{}"),
        ]);
        let o = op(&addr);
        let p = InstallPatch {
            state: InstallState::WaitingRestart,
            error: None,
            next: None,
        };
        // A retry of the same intent repeats its key.
        let first = Intent::new().unwrap();
        o.patch_install("i1", &p, &first).unwrap();
        o.patch_install("i1", &p, &first).unwrap();
        let c = Catalog {
            list_version: 88,
            entries: vec![RegistryEntry {
                kind: "module".into(),
                name: "base-mail".into(),
                version: "1.4.0".into(),
                digest: None,
                sha256: Some("ab".repeat(32)),
                length: Some(10),
                roles: vec![],
                source: "org".into(),
                withdrawn: false,
            }],
        };
        assert_eq!(
            o.put_catalog("org", &c, &Intent::new().unwrap())
                .unwrap_err()
                .id(),
            Some("registry.stale_list")
        );
        match o.lock().unwrap_err() {
            ApiError::Refused { status, id, params } => {
                assert_eq!((status, id.as_str()), (409, "host.locked"));
                assert_eq!(params["holder"], "other");
            }
            e => panic!("{e:?}"),
        }
        let r = Report {
            format: 1,
            generation: 412,
            stale: false,
            host: BTreeMap::new(),
            deployments: vec![],
        };
        // The same body as a new intent: a new key.
        let p2 = Intent::new().unwrap();
        o.report(&r, &p2).unwrap();
        let s = seen.lock().unwrap().clone();
        let k0 = header(&s[0].2, "idempotency-key").unwrap().to_string();
        let k1 = header(&s[1].2, "idempotency-key").unwrap().to_string();
        assert_eq!(k0, k1);
        assert_eq!(k0, first.key());
        assert_eq!(k0.len(), 32);
        assert_eq!(
            String::from_utf8_lossy(&s[0].3),
            r#"{"state":"waiting_restart"}"#
        );
        let cat: Value = serde_json::from_slice(&s[2].3).unwrap();
        assert_eq!(cat["listVersion"], 88);
        assert!(cat["entries"][0].get("digest").is_none());
        assert_ne!(header(&s[2].2, "idempotency-key").unwrap(), k0);
        assert_eq!(
            (s[3].0.as_str(), s[3].1.as_str()),
            ("PUT", "/v1/operator/hosts/me/lock")
        );
        assert_eq!(
            header(&s[3].2, "idempotency-key"),
            None,
            "the lock has no key"
        );
        assert_eq!(s[4].1, "/v1/operator/hosts/me/report");
        assert_eq!(header(&s[4].2, "idempotency-key"), Some(p2.key()));
        assert_ne!(p2, Intent::new().unwrap());
        // A wrong check value never leaves the controller.
        let mut bad = c.clone();
        bad.entries[0].digest = Some("sha256:00".into());
        assert!(matches!(
            o.put_catalog("org", &bad, &Intent::new().unwrap()),
            Err(ApiError::Invalid(_))
        ));
    }

    #[test]
    fn the_bridge_sends_no_key_and_hides_the_token() {
        let (addr, seen) = mock(vec![
            (
                200,
                r#"{"token":"drone-secret","tokenId":"t9","expires":"2026-12-06T12:00:00Z","provisional":true}"#,
            ),
            (200, "{}"),
            (429, r#"{"error_id":"bridge.cap"}"#),
            (
                200,
                r#"{"token":"","tokenId":"t9","expires":"x","provisional":true}"#,
            ),
        ]);
        let o = op(&addr);
        let t = o
            .bridge_token("d1", BridgeReason::Due, Some("due"))
            .unwrap();
        assert_eq!(t.token_id, "t9");
        assert!(!format!("{t:?}").contains("drone-secret"));
        assert!(!format!("{o:?}").contains("acct-token"));
        o.bridge_ack("d1", "t9").unwrap();
        assert_eq!(
            o.bridge_token("d1", BridgeReason::Due, None)
                .unwrap_err()
                .id(),
            Some("bridge.cap")
        );
        assert!(matches!(
            o.bridge_token("d1", BridgeReason::Due, None),
            Err(ApiError::Invalid(_))
        ));
        let s = seen.lock().unwrap().clone();
        assert_eq!(s[0].1, "/v1/operator/hosts/me/deployments/d1/token");
        assert_eq!(header(&s[0].2, "idempotency-key"), None);
        assert_eq!(
            String::from_utf8_lossy(&s[0].3),
            r#"{"note":"due","reason":"due"}"#
        );
        assert_eq!(s[1].1, "/v1/operator/hosts/me/deployments/d1/token/ack");
        assert_eq!(String::from_utf8_lossy(&s[1].3), r#"{"tokenId":"t9"}"#);
        assert_eq!(header(&s[1].2, "idempotency-key"), None);
        assert!(matches!(
            o.bridge_token("../x", BridgeReason::Start, None),
            Err(ApiError::Invalid(_))
        ));
    }

    #[test]
    fn reasons_follow_the_desired_state() {
        let mut d = DesiredDeployment {
            id: "d".into(),
            tenant: "t".into(),
            state: "running".into(),
            form: None,
            form_trusted: true,
            token_id: Some("t1".into()),
            token_due: None,
            recover_allowed: false,
            host_change: None,
            egress: vec![],
            config: None,
        };
        assert_eq!(BridgeReason::for_deployment(&d), None);
        d.token_due = Some("2026-12-07T00:00:00Z".into());
        assert_eq!(BridgeReason::for_deployment(&d), Some(BridgeReason::Due));
        d.host_change = Some("2026-12-06T00:00:00Z".into());
        assert_eq!(
            BridgeReason::for_deployment(&d),
            Some(BridgeReason::Replace)
        );
        d.recover_allowed = true;
        assert_eq!(
            BridgeReason::for_deployment(&d),
            Some(BridgeReason::Recover)
        );
    }

    #[test]
    fn the_catalog_follows_the_list() {
        let mut files = BTreeMap::new();
        files.insert(
            "images/ghcr.io/i3cm-org/i3cm-drone/0.3.0.json".to_string(),
            trustcheck::testing::image_file(
                "ghcr.io/i3cm-org/i3cm-drone",
                "0.3.0",
                &"ab".repeat(32),
                &["drone"],
                "own",
            ),
        );
        files.insert(
            "modules/base-mail/1.4.0.json".to_string(),
            trustcheck::testing::package_file("module", "base-mail", "1.4.0", b"pkg", b"sig"),
        );
        let view = tuf::TrustedView {
            root: (1, 0),
            timestamp: (1, 0),
            snapshot: (1, 0),
            targets: (88, 0),
            delegated: BTreeMap::new(),
            files,
        };
        let c = catalog_from_view(&view, "org");
        assert_eq!(c.list_version, 88);
        assert_eq!(c.entries.len(), 2);
        assert!(c.entries.iter().all(|e| e.check().is_ok()));
        let img = c.entries.iter().find(|e| e.kind == "image").unwrap();
        assert_eq!(
            img.digest.as_deref(),
            Some(format!("sha256:{}", "ab".repeat(32)).as_str())
        );
        let pkg = c.entries.iter().find(|e| e.kind == "module").unwrap();
        assert_eq!(pkg.length, Some(3));
    }
}
