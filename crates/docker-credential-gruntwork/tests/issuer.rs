//! Exchanging a credential with the registry token issuer.

use std::error::Error;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use docker_credential_gruntwork::http::{RequestError, Retry, UrlError, UrlProblem};
use docker_credential_gruntwork::issuer::Issuer;

#[path = "support/server.rs"]
mod server;
use server::FakeServer;

const NOW: u64 = 1000;
const NO_DELAY: Retry = Retry {
    attempts: 3,
    base_delay: Duration::ZERO,
    timeout: Duration::from_secs(5),
};

/// A token with as many `repos` as a large org is entitled to.
fn minted() -> String {
    let repos = (0..100)
        .map(|n| format!(r#""terraform-google-library-{n}/""#))
        .collect::<Vec<_>>()
        .join(",");
    let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":8200,"repos":[{repos}]}}"#));
    format!("e30.{claims}.c2ln")
}

fn issued() -> (u16, String) {
    (200, serde_json::json!({"token": minted()}).to_string())
}

const fn status(code: u16) -> (u16, String) {
    (code, String::new())
}

#[test]
fn exchange_retries_server_errors() -> Result<(), Box<dyn Error>> {
    let fake = FakeServer::start(vec![status(503), status(500), issued()])?;
    let token = Issuer::new(fake.base_url.as_bytes(), NO_DELAY)?.exchange("credential", NOW)?;
    assert_eq!(token.as_str(), minted());
    let requests = fake.finish()?;
    assert_eq!(requests.len(), 3);
    for request in requests {
        assert_eq!(request.line, "POST /api/v1/registry/token HTTP/1.1");
        assert_eq!(request.authorization.as_deref(), Some("Bearer credential"));
    }
    Ok(())
}

#[test]
fn exchange_gives_up_after_the_last_attempt() -> Result<(), Box<dyn Error>> {
    let fake = FakeServer::start(vec![status(503), status(502), status(504)])?;
    let result = Issuer::new(fake.base_url.as_bytes(), NO_DELAY)?.exchange("credential", NOW);
    assert!(matches!(
        result,
        Err(RequestError::Unavailable { status: 504 })
    ));
    assert_eq!(fake.finish()?.len(), 3);
    Ok(())
}

#[test]
fn exchange_does_not_retry_a_rejection() -> Result<(), Box<dyn Error>> {
    for code in [401, 403] {
        let fake = FakeServer::start(vec![status(code)])?;
        let result = Issuer::new(fake.base_url.as_bytes(), NO_DELAY)?.exchange("credential", NOW);
        assert!(
            matches!(result, Err(RequestError::Rejected { status }) if status == code),
            "{code}"
        );
        assert_eq!(fake.finish()?.len(), 1);
    }
    Ok(())
}

#[test]
fn exchange_rejects_a_redirect() -> Result<(), Box<dyn Error>> {
    let (_, body) = issued();
    let fake = FakeServer::start(vec![(302, body)])?;
    let result = Issuer::new(fake.base_url.as_bytes(), NO_DELAY)?.exchange("credential", NOW);
    assert!(matches!(result, Err(RequestError::Status { status: 302 })));
    assert_eq!(fake.finish()?.len(), 1);
    Ok(())
}

#[test]
fn exchange_rejects_a_malformed_response() -> Result<(), Box<dyn Error>> {
    for body in [
        "not json",
        r#"{"expires_at":"2026-11-17T20:00:00Z"}"#,
        r#"{"token":"x"}"#,
    ] {
        let fake = FakeServer::start(vec![(200, body.to_owned())])?;
        let result = Issuer::new(fake.base_url.as_bytes(), NO_DELAY)?.exchange("credential", NOW);
        assert!(matches!(result, Err(RequestError::Response(_))), "{body}");
        fake.finish()?;
    }
    Ok(())
}

#[test]
fn exchange_refuses_a_response_over_64_kib() -> Result<(), Box<dyn Error>> {
    let body = serde_json::json!({"token": minted(), "pad": "x".repeat(64 * 1024)}).to_string();
    let fake = FakeServer::start(vec![(200, body)])?;
    let result = Issuer::new(fake.base_url.as_bytes(), NO_DELAY)?.exchange("credential", NOW);
    assert!(matches!(
        result,
        Err(RequestError::Transport(ureq::Error::BodyExceedsLimit(_)))
    ));
    Ok(())
}

#[test]
fn exchange_retries_a_refused_connection() -> Result<(), Box<dyn Error>> {
    let fake = FakeServer::start(Vec::new())?;
    let base_url = fake.base_url.clone();
    fake.finish()?;
    let result = Issuer::new(base_url.as_bytes(), NO_DELAY)?.exchange("credential", NOW);
    assert!(matches!(result, Err(RequestError::Transport(_))));
    Ok(())
}

#[test]
fn base_url_must_be_https_or_loopback_http() {
    for url in [
        "https://api.prod.app.gruntwork.io/api/v1",
        "https://api.prod.app.gruntwork.io/api/v1/",
        "http://localhost:8080/api/v1",
        "http://127.0.0.1:8080/api/v1",
    ] {
        assert!(Issuer::new(url.as_bytes(), NO_DELAY).is_ok(), "{url}");
    }
    let rejected = [
        ("http://example.com/api/v1", "scheme"),
        ("http://localhost.example.com/api/v1", "scheme"),
        ("ftp://localhost/api/v1", "scheme"),
        ("https://user:secret@example.com/api/v1", "credentials"),
        ("https://example.com/api/v1?x=1", "query"),
        ("not a url", "invalid"),
        ("/api/v1", "scheme"),
    ];
    for (url, reason) in rejected {
        let matched = match Issuer::new(url.as_bytes(), NO_DELAY) {
            Err(UrlError { var, problem }) => {
                var == "GRUNTWORK_API_BASE_URL"
                    && match problem {
                        UrlProblem::Scheme => reason == "scheme",
                        UrlProblem::Credentials => reason == "credentials",
                        UrlProblem::Query => reason == "query",
                        UrlProblem::Invalid(_) => reason == "invalid",
                    }
            }
            Ok(_) => false,
        };
        assert!(matched, "{url}");
    }
}
