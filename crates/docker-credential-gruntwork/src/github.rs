//! Minting a GitHub Actions OIDC token for the registry token issuer.

use std::fmt;

use crate::http::{self, Client, RequestError, Retry, UrlError};
use crate::{OIDC_AUDIENCE, Token};

const REQUEST_URL: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
/// [`OIDC_AUDIENCE`] as a query parameter, appended to the runner's URL.
const AUDIENCE_PARAMETER: &str = "&audience=https%3A%2F%2Fapi.prod.app.gruntwork.io";

/// `ACTIONS_ID_TOKEN_REQUEST_TOKEN` is not visible ASCII.
#[derive(Debug, thiserror::Error)]
#[error("ACTIONS_ID_TOKEN_REQUEST_TOKEN must be visible ASCII")]
pub struct RequestTokenError;

/// The runner's `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, which mints OIDC tokens for any audience.
pub struct RequestToken(String);

impl fmt::Debug for RequestToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestToken(..)")
    }
}

impl RequestToken {
    /// Wraps `token`.
    ///
    /// # Errors
    ///
    /// [`RequestTokenError`] when `token` is empty or not visible ASCII.
    pub fn new(token: &[u8]) -> Result<Self, RequestTokenError> {
        if token.is_empty() || !token.iter().all(u8::is_ascii_graphic) {
            return Err(RequestTokenError);
        }
        Ok(Self(token.iter().copied().map(char::from).collect()))
    }
}

/// The runner's OIDC token endpoint, `GET <ACTIONS_ID_TOKEN_REQUEST_URL>&audience=…`.
pub struct Minter {
    client: Client,
    url: String,
    authorization: String,
}

impl fmt::Debug for Minter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Minter").finish_non_exhaustive()
    }
}

impl Minter {
    /// A minter at `request_url`, the runner's `ACTIONS_ID_TOKEN_REQUEST_URL`.
    ///
    /// # Errors
    ///
    /// A [`UrlError`] naming `ACTIONS_ID_TOKEN_REQUEST_URL` when `request_url` is not https, or
    /// http to this machine, without credentials.
    pub fn new(request_url: &[u8], token: &RequestToken, retry: Retry) -> Result<Self, UrlError> {
        let uri = http::parse_url(REQUEST_URL, request_url)?;
        Ok(Self {
            client: Client::new(retry),
            url: format!("{uri}{AUDIENCE_PARAMETER}"),
            authorization: format!("Bearer {}", token.0),
        })
    }

    /// Mints an OIDC token for [`OIDC_AUDIENCE`], usable at `now`.
    ///
    /// # Errors
    ///
    /// A [`RequestError`] naming how minting failed.
    pub fn mint(&self, now: u64) -> Result<Token, RequestError> {
        self.client.token(
            "value",
            |token| token.check(now, 0)?.check_audience(OIDC_AUDIENCE),
            |agent| {
                agent
                    .get(&self.url)
                    .header("Authorization", &self.authorization)
                    .header("Accept", "application/json; api-version=2.0")
                    .call()
            },
        )
    }
}
