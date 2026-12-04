//! Exchanging a credential for a registry token.

use crate::Token;
use crate::http::{self, Client, RequestError, Retry, UrlError, UrlProblem};

const BASE_URL: &str = "GRUNTWORK_API_BASE_URL";

/// The registry token endpoint, `POST <api base url>/registry/token`.
#[derive(Debug)]
pub struct Issuer {
    client: Client,
    url: String,
}

impl Issuer {
    /// An issuer under `api_base_url`.
    ///
    /// # Errors
    ///
    /// A [`UrlError`] naming `GRUNTWORK_API_BASE_URL` when `api_base_url` is not https, or http
    /// to this machine, without credentials or a query.
    pub fn new(api_base_url: &[u8], retry: Retry) -> Result<Self, UrlError> {
        let uri = http::parse_url(BASE_URL, api_base_url)?;
        if uri.query().is_some() {
            return Err(UrlError {
                var: BASE_URL,
                problem: UrlProblem::Query,
            });
        }
        let url = format!("{}/registry/token", uri.to_string().trim_end_matches('/'));
        Ok(Self {
            client: Client::new(retry),
            url,
        })
    }

    /// Exchanges `credential` for a registry token usable at `now`.
    ///
    /// # Errors
    ///
    /// A [`RequestError`] naming how the issuer failed.
    pub fn exchange(&self, credential: &str, now: u64) -> Result<Token, RequestError> {
        let authorization = format!("Bearer {credential}");
        self.client.token(
            "token",
            |token| token.check(now, 0),
            |agent| {
                agent
                    .post(&self.url)
                    .header("Authorization", &authorization)
                    .send_empty()
            },
        )
    }
}
