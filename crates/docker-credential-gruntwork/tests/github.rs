//! Minting a GitHub Actions OIDC token.

use std::error::Error;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use docker_credential_gruntwork::github::{Minter, RequestToken};
use docker_credential_gruntwork::http::{RequestError, Retry};

#[path = "support/server.rs"]
mod server;
use server::FakeServer;

const NOW: u64 = 1000;
const NO_DELAY: Retry = Retry {
    attempts: 3,
    base_delay: Duration::ZERO,
    timeout: Duration::from_secs(5),
};

fn jwt(claims: &serde_json::Value) -> String {
    format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

fn minter(github: &FakeServer) -> Result<Minter, Box<dyn Error>> {
    let url = format!("{}/_apis/token?api-version=2.0", github.base_url);
    let token = RequestToken::new(b"request-token")?;
    Ok(Minter::new(url.as_bytes(), &token, NO_DELAY)?)
}

#[test]
fn mint_returns_a_token_for_the_aperture_audience() -> Result<(), Box<dyn Error>> {
    let auds = serde_json::json!(["sts.amazonaws.com", "https://api.prod.app.gruntwork.io"]);
    let oidc = jwt(&serde_json::json!({"aud": auds, "exp": 1300}));
    let github = FakeServer::start(vec![(200, serde_json::json!({"value": oidc}).to_string())])?;
    assert_eq!(minter(&github)?.mint(NOW)?.as_str(), oidc);
    let requests = github.finish()?;
    let [request] = requests.as_slice() else {
        return Err(format!("{requests:?}").into());
    };
    assert_eq!(
        request.line,
        "GET /api/v1/_apis/token?api-version=2.0&audience=https%3A%2F%2Fapi.prod.app.gruntwork.io HTTP/1.1"
    );
    assert_eq!(
        request.authorization.as_deref(),
        Some("Bearer request-token")
    );
    Ok(())
}

#[test]
fn mint_rejects_an_unusable_token() -> Result<(), Box<dyn Error>> {
    let usable = serde_json::json!({"aud": "https://api.prod.app.gruntwork.io", "exp": 1300});
    let bodies = [
        serde_json::json!({"token": jwt(&usable)}),
        serde_json::json!({"value": "not a jwt"}),
        serde_json::json!({"value": jwt(&serde_json::json!({"aud": "sts.amazonaws.com", "exp": 1300}))}),
        serde_json::json!({"value": jwt(&serde_json::json!({"aud": "https://api.prod.app.gruntwork.io", "exp": 900}))}),
    ];
    for body in bodies {
        let github = FakeServer::start(vec![(200, body.to_string())])?;
        let result = minter(&github)?.mint(NOW);
        assert!(matches!(result, Err(RequestError::Response(_))), "{body}");
        github.finish()?;
    }
    Ok(())
}

#[test]
fn debug_hides_the_request_token() -> Result<(), Box<dyn Error>> {
    let token = RequestToken::new(b"request-token")?;
    let minter = Minter::new(
        b"https://example.com/token?api-version=2.0",
        &token,
        NO_DELAY,
    )?;
    assert_eq!(format!("{token:?}"), "RequestToken(..)");
    assert_eq!(format!("{minter:?}"), "Minter { .. }");
    Ok(())
}

#[test]
fn request_token_must_be_visible_ascii() -> Result<(), Box<dyn Error>> {
    RequestToken::new(b"eyJ0.abc-_~+/=")?;
    for token in [&b""[..], b"a b", b"a\nb", "\u{e9}".as_bytes(), b"\xff"] {
        assert!(RequestToken::new(token).is_err(), "{token:?}");
    }
    Ok(())
}
