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
/// Largest answer of the kernel read (its answers are a few KiB).
pub const MAX_ANSWER: usize = 1024 * 1024;
/// Largest answer of `GET /health`.
pub const MAX_HEALTH: usize = 4096;

/// A client for one kernel.
#[derive(Debug, Clone)]
pub struct Kernel {
    /// `host:port`.
    pub address: String,
    /// Timeout of one call.
    pub timeout: Duration,
}

/// A token as `GET /v1/tokens` lists it (the kernel writes its fields in camelCase). The
/// list is read leniently: the kernel may add fields.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenInfo {
    /// Id.
    pub id: String,
    /// The account the token belongs to.
    pub account: String,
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
    /// `bearer` (a token) or `device` (the cookie of a signed-in browser).
    #[serde(default)]
    pub kind: String,
}

/// Who a token belongs to, as `GET /v1/me` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Me {
    /// The id of the account.
    pub account: String,
    /// The tenant is still being brought to its module versions (`_tenant.syncing`); other
    /// calls answer `503 tenant.syncing` meanwhile.
    pub syncing: bool,
}

/// What the kernel said about a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenState {
    /// The token is valid.
    Valid(Me),
    /// The kernel refuses it (`401`).
    Refused,
}

impl TokenState {
    /// Whether the token is valid.
    pub fn is_valid(&self) -> bool {
        matches!(self, TokenState::Valid(_))
    }
}

/// A time as the kernel writes it (RFC 3339 in UTC, `Z` or `+00:00`, with or without a
/// fraction of a second): seconds since the epoch and nanoseconds.
pub fn kernel_time(s: &str) -> Option<(i64, u32)> {
    let head = s.get(..19)?;
    let secs = trustcheck::time::parse(&format!("{head}Z"))?;
    let mut rest = &s[19..];
    let mut nanos = 0u32;
    if let Some(r) = rest.strip_prefix('.') {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        nanos = r[..digits].parse::<u32>().ok()? * 10u32.pow(9 - digits as u32);
        rest = &r[digits..];
    }
    matches!(rest, "Z" | "+00:00").then_some((secs, nanos))
}

/// Picks the id of a start token from the list: the entry of the own account, neither
/// revoked nor expired at `now`, of kind `bearer`; of several the newest. `None` if no entry
/// fits (`token.not_identified`): then nothing is revoked.
pub fn pick_own_token(list: &[TokenInfo], account: &str, now: i64) -> Option<String> {
    list.iter()
        .filter(|t| t.account == account && t.kind == "bearer" && t.revoked_at.is_none())
        .filter(|t| match &t.expires_at {
            None => true,
            Some(e) => kernel_time(e).is_some_and(|(s, _)| s > now),
        })
        .filter_map(|t| Some((kernel_time(t.created_at.as_deref()?)?, t)))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, t)| t.id.clone())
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
        let limit = if target == "/health" {
            MAX_HEALTH
        } else {
            MAX_ANSWER
        };
        let mut req = Request::new(method, target)
            .body(body)
            .timeout(self.timeout)
            .limit(limit);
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

    /// `GET /v1/me` with `token`: the account and whether the tenant is still syncing.
    pub fn me(&self, token: &str) -> Result<TokenState, Stop> {
        let r = self.call("GET", "/v1/me", Some(token), &[], &[])?;
        match r.status {
            200 => {
                let v: serde_json::Value = serde_json::from_slice(&r.body).map_err(|e| {
                    Stop::failed("kernel.invalid_answer", format!("GET /v1/me: {e}"))
                })?;
                let account = v["id"].as_str().unwrap_or("").to_string();
                if account.is_empty() {
                    return Err(Stop::failed(
                        "kernel.invalid_answer",
                        "GET /v1/me names no account id",
                    ));
                }
                Ok(TokenState::Valid(Me {
                    account,
                    syncing: v["_tenant"]["syncing"] == true,
                }))
            }
            401 => Ok(TokenState::Refused),
            s => Err(Stop::failed(
                "kernel.unexpected",
                format!("GET /v1/me answered {s}"),
            )),
        }
    }

    /// `GET /v1/tokens` with `token`: the tokens of the own account, or, for an
    /// administrator, of the whole tenant.
    pub fn tokens(&self, token: &str) -> Result<Vec<TokenInfo>, Stop> {
        let r = self.call("GET", "/v1/tokens", Some(token), &[], &[])?;
        if r.status == 503 {
            return Err(Stop::failed_with(
                "tenant.syncing",
                "the tenant is still being brought to its module versions",
                6,
            ));
        }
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

    /// The id of `token` by the rule of [`pick_own_token`]; `now` in seconds since the epoch.
    // ASSUMPTION: the kernel 0.11.3 prints no token id with `init-tenant` or `create-token`,
    // and `GET /v1/me` does not name it; the id is taken from the list.
    pub fn own_token_id(&self, token: &str, now: i64) -> Result<String, Stop> {
        let TokenState::Valid(me) = self.me(token)? else {
            return Err(Stop::failed(
                "tenant.token_refused",
                "the kernel refuses the start token",
            ));
        };
        let list = self.tokens(token)?;
        pick_own_token(&list, &me.account, now).ok_or_else(|| {
            Stop::failed(
                "token.not_identified",
                "the kernel lists no live token of the own account; it expires within a day",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, account: &str, created: &str) -> TokenInfo {
        TokenInfo {
            id: id.into(),
            account: account.into(),
            label: None,
            created_at: Some(created.into()),
            expires_at: Some("2026-12-07T12:00:00Z".into()),
            revoked_at: None,
            last_used: None,
            kind: "bearer".into(),
        }
    }

    #[test]
    fn the_kernel_list_is_read_in_camel_case() {
        let body = br#"[{"id":"t1","account":"a1","label":null,
            "createdAt":"2026-12-06T10:00:00.5Z","expiresAt":"2026-12-07T10:00:00Z",
            "revokedAt":null,"lastUsed":null,"kind":"bearer","more":1}]"#;
        let v: Vec<TokenInfo> = serde_json::from_slice(body).unwrap();
        assert_eq!(v[0].created_at.as_deref(), Some("2026-12-06T10:00:00.5Z"));
        assert_eq!(v[0].expires_at.as_deref(), Some("2026-12-07T10:00:00Z"));
        assert_eq!(v[0].kind, "bearer");
    }

    #[test]
    fn times_of_the_kernel() {
        let base = trustcheck::time::parse("2026-12-06T10:00:00Z").unwrap();
        assert_eq!(kernel_time("2026-12-06T10:00:00Z"), Some((base, 0)));
        assert_eq!(
            kernel_time("2026-12-06T10:00:00.5Z"),
            Some((base, 500_000_000))
        );
        assert_eq!(
            kernel_time("2026-12-06T10:00:00.123456789+00:00"),
            Some((base, 123_456_789))
        );
        for bad in [
            "2026-12-06T10:00:00",
            "2026-12-06T10:00:00.Z",
            "2026-12-06T10:00:00+01:00",
        ] {
            assert_eq!(kernel_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_own_newest_live_bearer_token_is_picked() {
        let now = trustcheck::time::parse("2026-12-06T12:00:00Z").unwrap();
        let mut list = vec![
            entry("old", "me", "2026-12-06T10:00:00Z"),
            // A fraction of a second sorts after the whole second.
            entry("new", "me", "2026-12-06T10:00:00.5Z"),
            // Newer, but of another account (an administrator sees the whole tenant).
            entry("foreign", "other", "2026-12-06T11:00:00Z"),
        ];
        let mut revoked = entry("revoked", "me", "2026-12-06T11:30:00Z");
        revoked.revoked_at = Some("2026-12-06T11:31:00Z".into());
        let mut expired = entry("expired", "me", "2026-12-06T11:40:00Z");
        expired.expires_at = Some("2026-12-06T11:50:00Z".into());
        let mut device = entry("device", "me", "2026-12-06T11:45:00Z");
        device.kind = "device".into();
        list.extend([revoked, expired, device]);
        assert_eq!(pick_own_token(&list, "me", now).as_deref(), Some("new"));
        assert_eq!(pick_own_token(&list, "nobody", now), None);
        let mut never = entry("never", "me", "2026-12-06T11:55:00Z");
        never.expires_at = None;
        list.push(never);
        assert_eq!(pick_own_token(&list, "me", now).as_deref(), Some("never"));
    }
}
