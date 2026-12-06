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
//! wrote (the generation) and remembers the generation at which the drone ended.

use serde::{Deserialize, Serialize};

/// Exit code of a drone without a usable token.
pub const EXIT_NO_TOKEN: i64 = 4;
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

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TokenError::Empty => "token.empty: the token is empty",
            TokenError::TooLong => "token.too_long: the token is too long",
            TokenError::BadCharacter => {
                "token.bad_character: the token contains white space or control characters"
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
}

impl TokenTrack {
    /// A new token file was written.
    pub fn token_written(&mut self) {
        self.generation += 1;
    }

    /// The drone container ended with `exit`.
    pub fn container_ended(&mut self, exit: i64) {
        if exit == EXIT_NO_TOKEN {
            self.ended_without_token = Some(self.generation);
        }
    }

    /// Whether the drone may be (re)started now: not after exit 4 until a newer token file
    /// was written.
    pub fn may_restart(&self) -> bool {
        match self.ended_without_token {
            Some(g) => self.generation > g,
            None => true,
        }
    }

    /// The drone was started with the current file; an earlier exit 4 is settled.
    pub fn started(&mut self) {
        if self.may_restart() {
            self.ended_without_token = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_content() {
        assert_eq!(file_content("abc.DEF-123_x").unwrap(), b"abc.DEF-123_x");
        assert_eq!(file_content(""), Err(TokenError::Empty));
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
