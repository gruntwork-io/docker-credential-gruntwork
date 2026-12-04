//! Bounded, retried HTTP requests for tokens.

use std::hash::{BuildHasher as _, RandomState};
use std::thread;
use std::time::Duration;

use serde_json::Value;
use ureq::http::Uri;
use ureq::http::uri::InvalidUri;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::{Agent, Body};

use crate::{Token, TokenError};

const MAX_RESPONSE: u64 = 64 * 1024;
const LOOPBACK_HOSTS: [&str; 2] = ["localhost", "127.0.0.1"];

/// How requests are timed and retried.
#[derive(Debug, Clone, Copy)]
pub struct Retry {
    /// Requests sent before giving up.
    pub attempts: u32,
    /// The wait before the first retry. It doubles for each retry after, plus up to
    /// `base_delay` at random.
    pub base_delay: Duration,
    /// The limit on each request, from connecting to reading the response.
    pub timeout: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            attempts: 3,
            base_delay: Duration::from_millis(500),
            timeout: Duration::from_secs(10),
        }
    }
}

impl Retry {
    fn delay(&self, attempt: u32) -> Duration {
        let [a, b, c, d, ..] = RandomState::new().hash_one(attempt).to_le_bytes();
        let fraction = f64::from(u32::from_le_bytes([a, b, c, d])) / f64::from(u32::MAX);
        self.base_delay
            .saturating_mul(2_u32.saturating_pow(attempt.saturating_sub(1)))
            .saturating_add(self.base_delay.mul_f64(fraction))
    }
}

/// Why the URL in an environment variable cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("{var}")]
pub struct UrlError {
    /// The environment variable.
    pub var: &'static str,
    /// What is wrong with the URL.
    #[source]
    pub problem: UrlProblem,
}

/// What is wrong with a URL.
#[derive(Debug, thiserror::Error)]
pub enum UrlProblem {
    /// It does not parse.
    #[error("is not a URL")]
    Invalid(#[source] InvalidUri),
    /// It uses plain http to a host other than this machine, or another scheme.
    #[error("must use https, or http to localhost or 127.0.0.1")]
    Scheme,
    /// It has a user name or password.
    #[error("must not contain credentials")]
    Credentials,
    /// It has a query string.
    #[error("must not have a query")]
    Query,
}

/// Parses the URL in `var`, which must be https, or http to this machine, without credentials.
pub(crate) fn parse_url(var: &'static str, url: &[u8]) -> Result<Uri, UrlError> {
    let error = |problem| UrlError { var, problem };
    let uri = Uri::try_from(url).map_err(|err| error(UrlProblem::Invalid(err)))?;
    let authority = uri.authority().ok_or_else(|| error(UrlProblem::Scheme))?;
    if authority.as_str().contains('@') {
        return Err(error(UrlProblem::Credentials));
    }
    let loopback = LOOPBACK_HOSTS.contains(&authority.host());
    match uri.scheme_str() {
        Some("https") => Ok(uri),
        Some("http") if loopback => Ok(uri),
        Some(_) | None => Err(error(UrlProblem::Scheme)),
    }
}

/// Why a request for a token failed.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    /// The server answered 401 or 403.
    #[error("rejected (HTTP {status})")]
    Rejected {
        /// The status code.
        status: u16,
    },
    /// The server answered 5xx to the last attempt.
    #[error("unavailable (HTTP {status}), try again later")]
    Unavailable {
        /// The last status code.
        status: u16,
    },
    /// The server answered with another status.
    #[error("HTTP {status}")]
    Status {
        /// The status code.
        status: u16,
    },
    /// The last attempt failed before the server answered.
    #[error("reaching the server")]
    Transport(#[source] ureq::Error),
    /// The answer has no usable token.
    #[error("reading the response")]
    Response(#[source] ResponseError),
}

/// What is wrong with a token response.
#[derive(Debug, thiserror::Error)]
pub enum ResponseError {
    /// It is not JSON.
    #[error("it is not JSON")]
    Json(#[source] serde_json::Error),
    /// It has no token string.
    #[error("it has no token")]
    MissingToken,
    /// Its token is not a usable JWT.
    #[error("its token is unusable")]
    Token(#[source] TokenError),
}

/// Sends requests with a timeout, no redirects and the platform's root certificates.
#[derive(Debug)]
pub(crate) struct Client {
    agent: Agent,
    retry: Retry,
}

impl Client {
    pub(crate) fn new(retry: Retry) -> Self {
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let agent = Agent::config_builder()
            .timeout_global(Some(retry.timeout))
            .max_redirects(0)
            .tls_config(tls)
            .build()
            .into();
        Self { agent, retry }
    }

    /// Sends `request` until it succeeds, fails in a way a retry cannot fix, or has run
    /// `attempts` times, then returns the JWT in the response's JSON `field` if `check`
    /// accepts it.
    pub(crate) fn token(
        &self,
        field: &str,
        check: impl FnOnce(Token) -> Result<Token, TokenError>,
        mut request: impl FnMut(&Agent) -> Result<ureq::http::Response<Body>, ureq::Error>,
    ) -> Result<Token, RequestError> {
        let body = self
            .retried(|| request(&self.agent).and_then(read_success))
            .map_err(request_error)?;
        let body: Value = serde_json::from_slice(&body)
            .map_err(|err| RequestError::Response(ResponseError::Json(err)))?;
        let jwt = body
            .get(field)
            .and_then(Value::as_str)
            .ok_or(RequestError::Response(ResponseError::MissingToken))?;
        Token::parse(jwt.as_bytes())
            .and_then(check)
            .map_err(|err| RequestError::Response(ResponseError::Token(err)))
    }

    /// Runs `request` until it succeeds, fails in a way a retry cannot fix, or has run
    /// `attempts` times.
    fn retried<T>(
        &self,
        mut request: impl FnMut() -> Result<T, ureq::Error>,
    ) -> Result<T, ureq::Error> {
        for attempt in 1..self.retry.attempts {
            match request() {
                Err(err) if retryable(&err) => thread::sleep(self.retry.delay(attempt)),
                result => return result,
            }
        }
        request()
    }
}

/// The body of a 2xx response. ureq returns a 3xx as is when redirects are off.
fn read_success(mut response: ureq::http::Response<Body>) -> Result<Vec<u8>, ureq::Error> {
    let status = response.status();
    if !status.is_success() {
        return Err(ureq::Error::StatusCode(status.as_u16()));
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE)
        .read_to_vec()
}

const fn retryable(err: &ureq::Error) -> bool {
    matches!(
        err,
        ureq::Error::StatusCode(500..)
            | ureq::Error::Io(_)
            | ureq::Error::Timeout(_)
            | ureq::Error::ConnectionFailed
    )
}

fn request_error(err: ureq::Error) -> RequestError {
    let ureq::Error::StatusCode(status) = err else {
        return RequestError::Transport(err);
    };
    match status {
        401 | 403 => RequestError::Rejected { status },
        500.. => RequestError::Unavailable { status },
        _ => RequestError::Status { status },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Retry;

    #[test]
    fn delay_doubles_with_up_to_one_base_delay_of_jitter() {
        let retry = Retry {
            attempts: 5,
            base_delay: Duration::from_millis(100),
            timeout: Duration::ZERO,
        };
        for (attempt, floor) in [(1, 100), (2, 200), (3, 400), (4, 800)] {
            let delay = retry.delay(attempt);
            let floor = Duration::from_millis(floor);
            assert!(delay >= floor, "attempt {attempt}: {delay:?}");
            assert!(
                delay <= floor + retry.base_delay,
                "attempt {attempt}: {delay:?}"
            );
        }
    }
}
