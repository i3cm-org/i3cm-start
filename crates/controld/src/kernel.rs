//! The kernel's HTTP API, over plain HTTP in the internal network (`P-ctl`).
//!
//! This build uses the kernel only for its health, `GET /v1/me` and the revocation of the
//! start tokens. The operator API (desired state of the host, catalog, installations,
//! report, token bridge) is in the module `operator`.

use crate::http::{self, Endpoint, Request, Response};
use crate::stop::Stop;
use serde::Deserialize;
use std::time::Duration;

/// The port of the kernel.
pub const PORT: u16 = 8480;

/// A client for one kernel.
#[derive(Debug, Clone)]
pub struct Kernel {
    /// `host:port`.
    pub address: String,
    /// Timeout of one call.
    pub timeout: Duration,
}

/// A token as `GET /v1/tokens` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TokenInfo {
    /// Id.
    pub id: String,
    /// Label, if any.
    #[serde(default)]
    pub label: Option<String>,
    /// Creation time.
    #[serde(default)]
    pub created_at: Option<String>,
    /// Expiry.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Revocation time.
    #[serde(default)]
    pub revoked_at: Option<String>,
    /// Last use.
    #[serde(default)]
    pub last_used: Option<String>,
    /// Kind of token.
    #[serde(default)]
    pub kind: Option<String>,
}

/// What the kernel said about a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenState {
    /// The token is valid.
    Valid,
    /// The kernel refuses it (`401`).
    Refused,
}

impl Kernel {
    /// A client for `address` (`host:port`).
    pub fn new(address: &str) -> Kernel {
        Kernel {
            address: address.to_string(),
            timeout: Duration::from_secs(30),
        }
    }

    /// One call; a transport failure is `kernel.unavailable` (exit 6).
    pub fn call(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Response, Stop> {
        let mut req = Request::new(method, target)
            .body(body)
            .timeout(self.timeout);
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        for (k, v) in headers {
            req = req.header(k, v.clone());
        }
        http::send(&Endpoint::Tcp(self.address.clone()), &req).map_err(|e| {
            Stop::failed_with("kernel.unavailable", format!("{method} {target}: {e}"), 6)
        })
    }

    /// `GET /health` answers 200.
    pub fn healthy(&self) -> bool {
        self.call("GET", "/health", None, &[], &[])
            .map(|r| r.status == 200)
            .unwrap_or(false)
    }

    /// `GET /v1/me` with `token`.
    pub fn me(&self, token: &str) -> Result<TokenState, Stop> {
        let r = self.call("GET", "/v1/me", Some(token), &[], &[])?;
        match r.status {
            200 => Ok(TokenState::Valid),
            401 => Ok(TokenState::Refused),
            s => Err(Stop::failed(
                "kernel.unexpected",
                format!("GET /v1/me answered {s}"),
            )),
        }
    }

    /// `GET /v1/tokens` with `token`: the tokens of the own account.
    pub fn tokens(&self, token: &str) -> Result<Vec<TokenInfo>, Stop> {
        let r = self.call("GET", "/v1/tokens", Some(token), &[], &[])?;
        if r.status != 200 {
            return Err(Stop::failed(
                "kernel.unexpected",
                format!("GET /v1/tokens answered {}", r.status),
            ));
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum List {
            Plain(Vec<TokenInfo>),
            Wrapped { tokens: Vec<TokenInfo> },
        }
        // ASSUMPTION: the list is a JSON array, or an object with the array under `tokens`.
        match serde_json::from_slice::<List>(&r.body) {
            Ok(List::Plain(v)) | Ok(List::Wrapped { tokens: v }) => Ok(v),
            Err(e) => Err(Stop::failed(
                "kernel.invalid_answer",
                format!("GET /v1/tokens: {e}"),
            )),
        }
    }

    /// `DELETE /v1/tokens/{id}` with the token itself. `401` and `404` count as done.
    pub fn revoke_self(&self, token: &str, id: &str) -> Result<(), Stop> {
        if id.is_empty()
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(Stop::failed("kernel.token_id", "invalid token id"));
        }
        let r = self.call("DELETE", &format!("/v1/tokens/{id}"), Some(token), &[], &[])?;
        match r.status {
            200..=299 | 401 | 404 => Ok(()),
            s => Err(Stop::failed(
                "kernel.unexpected",
                format!("DELETE /v1/tokens answered {s}"),
            )),
        }
    }

    /// The id of `token`: the newest live token of its account.
    // ASSUMPTION: the kernel 0.11.3 prints no token id with `init-tenant` or `create-token`;
    // the start token is the account's newest token that is neither revoked nor expired, as
    // `GET /v1/tokens` lists it with that very token (the account is new and has no other).
    pub fn own_token_id(&self, token: &str) -> Result<String, Stop> {
        let list = self.tokens(token)?;
        list.into_iter()
            .filter(|t| t.revoked_at.is_none())
            .max_by(|a, b| a.created_at.cmp(&b.created_at))
            .map(|t| t.id)
            .ok_or_else(|| Stop::failed("kernel.token_id", "the kernel lists no live token"))
    }
}
