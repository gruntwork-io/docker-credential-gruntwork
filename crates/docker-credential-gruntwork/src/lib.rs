//! Docker credential helper for the Gruntwork OCI registry.

pub mod cache;
pub mod github;
pub mod http;
pub mod issuer;
pub mod login;

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

/// The audience a CI OIDC token must name: the Aperture URL, the same in every environment.
pub const OIDC_AUDIENCE: &str = "https://api.prod.app.gruntwork.io";

/// Why a credential helper action failed.
#[derive(Debug, thiserror::Error)]
pub enum HelperError {
    /// The server address names a registry other than ours.
    #[error("unsupported host {host}, only {registry} is supported")]
    UnsupportedHost {
        /// The server address without `https://`, with control characters escaped.
        host: String,
        /// The registry host this helper serves, with control characters escaped.
        registry: String,
    },
    /// A token supplied in an environment variable cannot be used.
    #[error("{var} {problem}")]
    InvalidToken {
        /// The environment variable.
        var: &'static str,
        /// What is wrong with the token.
        problem: TokenError,
    },
    /// The token cache cannot be used.
    #[error(transparent)]
    Cache(#[from] cache::CacheError),
    /// The `terragrunt login` token store cannot be read.
    #[error(transparent)]
    Login(#[from] login::LoginError),
    /// A URL in an environment variable cannot be used.
    #[error(transparent)]
    Url(#[from] http::UrlError),
    /// `ACTIONS_ID_TOKEN_REQUEST_TOKEN` cannot be used.
    #[error(transparent)]
    RequestToken(#[from] github::RequestTokenError),
    /// The GitHub Actions runner would not mint an OIDC token.
    #[error("minting a GitHub Actions OIDC token")]
    Mint(#[source] http::RequestError),
    /// The issuer would not exchange a credential for a registry token.
    #[error("exchanging {credential} for a registry token")]
    Exchange {
        /// Where the credential came from.
        credential: &'static str,
        /// Why the exchange failed.
        #[source]
        source: http::RequestError,
    },
    /// No source of credentials is available.
    #[error("no registry credentials found, run `terragrunt login`")]
    LoginRequired,
    /// No source of credentials is available in GitHub Actions.
    #[error(
        "no registry credentials found, grant the job `id-token: write` or run `terragrunt login`"
    )]
    IdTokenRequired,
    /// The action is not part of this helper.
    #[error("not implemented")]
    NotImplemented,
}

/// Why a JWT cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// It is not valid UTF-8.
    #[error("is not valid UTF-8")]
    NotUnicode(#[source] std::str::Utf8Error),
    /// It does not have three dot-separated parts.
    #[error("is not a JWT")]
    NotJwt,
    /// Its claims are not base64url.
    #[error("has claims that are not base64url")]
    ClaimsEncoding(#[source] base64::DecodeError),
    /// Its claims are not JSON.
    #[error("has claims that are not JSON")]
    ClaimsJson(#[source] serde_json::Error),
    /// `exp` is missing or not a non-negative integer.
    #[error("has no valid exp claim")]
    Exp,
    /// `nbf` is not a non-negative integer.
    #[error("has an invalid nbf claim")]
    Nbf,
    /// `aud` is neither a string nor an array of strings.
    #[error("has an invalid aud claim")]
    Aud,
    /// `aud` does not name the expected audience.
    #[error("has no aud claim of {0}")]
    WrongAudience(&'static str),
    /// `exp` has passed, less the margin.
    #[error("has expired")]
    Expired,
    /// `nbf` is in the future.
    #[error("is not valid yet")]
    NotYetValid,
}

/// A JWT whose time and audience claims have been read. Its signature is not checked.
pub struct Token {
    jwt: String,
    expires_at: u64,
    not_before: u64,
    audiences: Vec<String>,
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("expires_at", &self.expires_at)
            .field("not_before", &self.not_before)
            .finish_non_exhaustive()
    }
}

impl Token {
    /// Reads the `exp`, `nbf` and `aud` claims of `jwt`.
    ///
    /// # Errors
    ///
    /// A [`TokenError`] naming the first part that is malformed.
    pub fn parse(jwt: &[u8]) -> Result<Self, TokenError> {
        let jwt = str::from_utf8(jwt).map_err(TokenError::NotUnicode)?;
        let mut parts = jwt.split('.');
        let (Some(_), Some(claims), Some(_), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::NotJwt);
        };
        let claims = URL_SAFE_NO_PAD
            .decode(claims)
            .map_err(TokenError::ClaimsEncoding)?;
        let claims: Value = serde_json::from_slice(&claims).map_err(TokenError::ClaimsJson)?;
        let expires_at = claims
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or(TokenError::Exp)?;
        let not_before = match claims.get("nbf") {
            None => 0,
            Some(nbf) => nbf.as_u64().ok_or(TokenError::Nbf)?,
        };
        let audiences = match claims.get("aud") {
            None => Vec::new(),
            Some(Value::String(aud)) => vec![aud.clone()],
            Some(Value::Array(auds)) => auds
                .iter()
                .map(|aud| aud.as_str().map(str::to_owned).ok_or(TokenError::Aud))
                .collect::<Result<_, _>>()?,
            Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_)) => {
                return Err(TokenError::Aud);
            }
        };
        Ok(Self {
            jwt: jwt.to_owned(),
            expires_at,
            not_before,
            audiences,
        })
    }

    /// Returns the token if its `aud` claim names `audience`.
    ///
    /// # Errors
    ///
    /// [`TokenError::WrongAudience`].
    pub fn check_audience(self, audience: &'static str) -> Result<Self, TokenError> {
        if self.audiences.iter().any(|aud| aud == audience) {
            Ok(self)
        } else {
            Err(TokenError::WrongAudience(audience))
        }
    }

    /// Returns the token if it is usable at `now` and stays so for `margin`, both in Unix seconds.
    ///
    /// # Errors
    ///
    /// [`TokenError::NotYetValid`] or [`TokenError::Expired`].
    pub fn check(self, now: u64, margin: u64) -> Result<Self, TokenError> {
        if now < self.not_before {
            return Err(TokenError::NotYetValid);
        }
        if now.saturating_add(margin) >= self.expires_at {
            return Err(TokenError::Expired);
        }
        Ok(self)
    }

    /// The JWT.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.jwt
    }
}

/// Checks that `server_address` is `registry`, optionally preceded by `https://`, followed by
/// `:443` when `registry` has no port, and then by one `/`.
///
/// # Errors
///
/// [`HelperError::UnsupportedHost`] when it names any other host.
pub fn check_host(registry: &[u8], server_address: &[u8]) -> Result<(), HelperError> {
    let address = server_address.trim_ascii();
    let host = address.strip_prefix(b"https://").unwrap_or(address);
    let authority = host.strip_suffix(b"/").unwrap_or(host);
    let authority = if registry.contains(&b':') {
        authority
    } else {
        authority.strip_suffix(b":443").unwrap_or(authority)
    };
    if authority.eq_ignore_ascii_case(registry) {
        return Ok(());
    }
    Err(HelperError::UnsupportedHost {
        host: escape(host),
        registry: escape(registry),
    })
}

fn escape(text: &[u8]) -> String {
    String::from_utf8_lossy(text).escape_debug().to_string()
}
