//! The token file of a drone and the restart rule that protects the daily token budget.
//!
//! A drone reads its token from `/run/secrets/token`. The file is never empty, holds no white
//! space and no control characters, and ends without a newline; a token that would break
//! these rules is refused before anything is written.
//!
//! A drone whose token was revoked or expired, and that found no new file within 120
//! seconds, ends with exit 4. Restarting it would only end the same way, and every new token
//! counts against the budget of the deployment (6 per day). So a drone that ended with exit 4
//! is not restarted until a new token file was written: the controller counts the files it
//! wrote (the generation) and remembers the generation at which the drone ended. A drone
//! whose login was refused without a grace period ends with exit 3; it is not restarted in a
//! loop either: only after a new token file or on an explicit `repair --confirm`.
//!
//! The file is not replaced atomically: the runtime unpacks the archive by removing or
//! truncating the old file, creating it, writing and setting the owner. A drone may see a
//! missing file, a file it cannot read, an empty file or a printable prefix of the token in
//! between; it keeps its previous token in all these cases, and the previous token stays
//! valid until the new one is acknowledged, so the window interrupts nothing. The generation
//! is kept in `ctl/drone-tokens.json`, so a restart of the controller does not forget a
//! blocked drone.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::stop::Stop;

/// Exit code of a drone without a usable token (rejected, and no new file within the grace
/// period).
pub const EXIT_NO_TOKEN: i64 = 4;
/// Exit code of a drone whose login was refused without a grace period.
pub const EXIT_AUTH_REFUSED: i64 = 3;
/// How often a drone reads its token file again (at once after a `401`).
pub const DRONE_REREAD: Duration = Duration::from_secs(60);
/// How long a provisional token is valid without an acknowledgement.
pub const PROVISIONAL_VALID: Duration = Duration::from_secs(600);
/// How long a drone waits for a new file after its token was rejected, before exit 4.
pub const REJECT_GRACE: Duration = Duration::from_secs(120);
/// Longest pass of the controller; at least one pass falls into the grace period.
pub const PASS_MAX: Duration = Duration::from_secs(60);
/// Name of the file below `ctl/` that keeps the generations.
pub const TRACK_FILE: &str = "drone-tokens.json";
/// Largest token accepted.
pub const MAX_TOKEN: usize = 4096;
/// Name of the token file in the secret volume of a deployment.
pub const TOKEN_FILE: &str = "token";
/// Mode of the token file.
pub const TOKEN_MODE: u32 = 0o400;

/// Why a token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// Empty.
    Empty,
    /// Longer than [`MAX_TOKEN`].
    TooLong,
    /// Contains white space, a control character or a byte outside printable ASCII.
    BadCharacter,
}

impl TokenError {
    /// The code reported when a token is refused before writing.
    pub fn code(&self) -> &'static str {
        "token.invalid"
    }
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TokenError::Empty => "token.invalid: the token is empty",
            TokenError::TooLong => "token.invalid: the token is longer than 4096 bytes",
            TokenError::BadCharacter => {
                "token.invalid: the token contains white space or control characters"
            }
        })
    }
}

/// Whether bytes are a valid token file content.
pub fn valid_content(b: &[u8]) -> bool {
    check(b).is_ok()
}

fn check(b: &[u8]) -> Result<(), TokenError> {
    if b.is_empty() {
        return Err(TokenError::Empty);
    }
    if b.len() > MAX_TOKEN {
        return Err(TokenError::TooLong);
    }
    // Printable ASCII without space: no white space, no control characters, no newline.
    if !b.iter().all(|c| (0x21..=0x7e).contains(c)) {
        return Err(TokenError::BadCharacter);
    }
    Ok(())
}

/// The exact content of the token file: the token, without a trailing newline. A token with
/// a trailing newline is refused like any other white space (it is not trimmed: a token the
/// kernel did not send that way is not repaired silently).
pub fn file_content(token: &str) -> Result<Vec<u8>, TokenError> {
    check(token.as_bytes())?;
    Ok(token.as_bytes().to_vec())
}

/// The archive that writes the token file through the `secret` helper of a deployment
/// (owner 10001, mode 0400).
pub fn token_archive(token: &str) -> Result<Vec<u8>, TokenError> {
    let content = file_content(token)?;
    Ok(policy::archive::build_archive(
        TOKEN_FILE,
        TOKEN_MODE,
        policy::template::SERVICE_UID,
        policy::template::SERVICE_UID,
        &content,
    ))
}

/// The token files written for one deployment, and whether its drone may be restarted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TokenTrack {
    /// Number of token files written so far (the generation of the file).
    pub generation: u64,
    /// The generation at which the drone last ended with exit 4, if it did.
    pub ended_without_token: Option<u64>,
    /// The generation at which the drone last ended with exit 3, if it did.
    #[serde(default)]
    pub auth_refused: Option<u64>,
}

/// Why a drone stays stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// Exit 4: the token was rejected and no new file came (`drone.token_rejected`).
    TokenRejected,
    /// Exit 3: the login was refused without a grace period (`drone.auth_refused`).
    AuthRefused,
}

impl Blocked {
    /// The code of the deployment state `failed`.
    pub fn code(&self) -> &'static str {
        match self {
            Blocked::TokenRejected => "drone.token_rejected",
            Blocked::AuthRefused => "drone.auth_refused",
        }
    }
}

impl TokenTrack {
    /// A new token file was written.
    pub fn token_written(&mut self) {
        self.generation += 1;
    }

    /// The drone container ended with `exit`.
    pub fn container_ended(&mut self, exit: i64) {
        match exit {
            EXIT_NO_TOKEN => self.ended_without_token = Some(self.generation),
            EXIT_AUTH_REFUSED => self.auth_refused = Some(self.generation),
            _ => {}
        }
    }

    /// Why the drone may not be (re)started now, if it may not: after exit 4 or exit 3 only
    /// once a newer token file was written.
    pub fn blocked(&self) -> Option<Blocked> {
        let stale = |g: Option<u64>| g.is_some_and(|g| self.generation <= g);
        if stale(self.auth_refused) {
            Some(Blocked::AuthRefused)
        } else if stale(self.ended_without_token) {
            Some(Blocked::TokenRejected)
        } else {
            None
        }
    }

    /// Whether the drone may be (re)started now.
    pub fn may_restart(&self) -> bool {
        self.blocked().is_none()
    }

    /// The drone was started with the current file; earlier exits are settled.
    pub fn started(&mut self) {
        if self.may_restart() {
            self.ended_without_token = None;
            self.auth_refused = None;
        }
    }

    /// `repair --confirm` of the deployment: a drone refused at login may start again with
    /// the file it has (a rejected token still needs a new file).
    pub fn confirmed(&mut self) {
        self.auth_refused = None;
    }
}

/// `ctl/drone-tokens.json`: the generations of all deployments.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenTracks {
    /// Always 1.
    pub format: u32,
    /// By deployment id.
    pub deployments: BTreeMap<String, TokenTrack>,
}

impl TokenTracks {
    /// Reads the file strictly; missing is empty.
    pub fn read(path: &Path) -> Result<TokenTracks, Stop> {
        Ok(crate::files::read_json(path)?.unwrap_or(TokenTracks {
            format: 1,
            deployments: BTreeMap::new(),
        }))
    }

    /// Writes it (0600), beside and renamed.
    pub fn write(&self, path: &Path) -> Result<(), Stop> {
        crate::files::write_state(path, &crate::files::to_json(self), 0o600)
    }

    /// The track of a deployment.
    pub fn get(&mut self, deployment: &str) -> &mut TokenTrack {
        self.deployments.entry(deployment.to_string()).or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_times_fit_together() {
        // The drone reads a new file long before the provisional token lapses, and the
        // controller has at least one pass within the grace period.
        assert!(DRONE_REREAD < PROVISIONAL_VALID);
        assert!(PASS_MAX < REJECT_GRACE);
    }

    #[test]
    fn exit_3_needs_a_new_file_or_a_confirmation() {
        let mut t = TokenTrack::default();
        t.token_written();
        t.container_ended(EXIT_AUTH_REFUSED);
        assert_eq!(t.blocked(), Some(Blocked::AuthRefused));
        assert_eq!(t.blocked().unwrap().code(), "drone.auth_refused");
        t.confirmed();
        assert!(t.may_restart());
        t.container_ended(EXIT_AUTH_REFUSED);
        t.token_written();
        assert!(t.may_restart());
        // A confirmation does not lift a rejected token.
        t.container_ended(EXIT_NO_TOKEN);
        t.confirmed();
        assert_eq!(t.blocked(), Some(Blocked::TokenRejected));
    }

    #[test]
    fn the_generations_survive_a_restart() {
        let dir = crate::testutil::temp_dir("tracks");
        let path = dir.join(TRACK_FILE);
        let mut all = TokenTracks::read(&path).unwrap();
        all.get("d0000000001").token_written();
        all.get("d0000000001").container_ended(EXIT_NO_TOKEN);
        all.write(&path).unwrap();
        let mut back = TokenTracks::read(&path).unwrap();
        assert_eq!(back, all);
        assert!(!back.get("d0000000001").may_restart());
        std::fs::write(&path, r#"{"format":2,"deployments":{}}"#).unwrap();
        assert_eq!(
            TokenTracks::read(&path).unwrap_err().code(),
            "state.unknown_format"
        );
    }

    #[test]
    fn token_content() {
        assert_eq!(file_content("abc.DEF-123_x").unwrap(), b"abc.DEF-123_x");
        assert_eq!(file_content(""), Err(TokenError::Empty));
        assert_eq!(TokenError::Empty.code(), "token.invalid");
        assert_eq!(file_content("abc\n"), Err(TokenError::BadCharacter));
        assert_eq!(file_content("a b"), Err(TokenError::BadCharacter));
        assert_eq!(file_content("a\tb"), Err(TokenError::BadCharacter));
        assert_eq!(file_content("a\u{7f}"), Err(TokenError::BadCharacter));
        assert_eq!(file_content("ä"), Err(TokenError::BadCharacter));
        assert_eq!(
            file_content(&"a".repeat(MAX_TOKEN + 1)),
            Err(TokenError::TooLong)
        );
        assert!(valid_content(b"x") && !valid_content(b"x\r"));
    }

    #[test]
    fn the_archive_passes_the_policy_rules() {
        let tar = token_archive("tok123").unwrap();
        // ustar: name, mode, owner, size; the content follows the header without newline.
        assert_eq!(&tar[..5], b"token");
        assert_eq!(&tar[512..518], b"tok123");
        assert_eq!(tar[518], 0);
        assert!(token_archive("tok 123").is_err());
    }

    #[test]
    fn no_restart_after_exit_4_until_a_new_file() {
        let mut t = TokenTrack::default();
        t.token_written();
        assert!(t.may_restart());
        t.container_ended(1);
        assert!(t.may_restart(), "other exits follow the usual restart rule");
        t.container_ended(EXIT_NO_TOKEN);
        assert!(!t.may_restart());
        t.started(); // a start attempt does not settle it
        assert!(!t.may_restart());
        t.token_written();
        assert!(t.may_restart());
        t.started();
        assert_eq!(t.ended_without_token, None);
        // Exit 4 again with the new file: blocked again until the next file.
        t.container_ended(EXIT_NO_TOKEN);
        assert!(!t.may_restart());
        let back: TokenTrack = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(back, t);
    }
}
