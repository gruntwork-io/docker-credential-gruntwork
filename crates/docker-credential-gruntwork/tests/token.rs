//! When a token is usable.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use docker_credential_gruntwork::{Token, TokenError};

fn token(claims: &str) -> Result<Token, TokenError> {
    let claims = URL_SAFE_NO_PAD.encode(claims);
    Token::parse(format!("e30.{claims}.c2ln").as_bytes())
}

#[test]
fn token_is_usable_from_nbf_until_exp_less_the_margin() -> Result<(), TokenError> {
    let check = |now, margin| token(r#"{"nbf":100,"exp":200}"#)?.check(now, margin);

    assert!(matches!(check(99, 0), Err(TokenError::NotYetValid)));
    check(100, 0)?;
    check(199, 0)?;
    assert!(matches!(check(200, 0), Err(TokenError::Expired)));
    check(189, 10)?;
    assert!(matches!(check(190, 10), Err(TokenError::Expired)));
    Ok(())
}

#[test]
fn token_debug_shows_expiry_not_the_jwt() -> Result<(), TokenError> {
    let token = token(r#"{"exp":200}"#)?;
    let debug = format!("{token:?}");
    assert!(debug.contains("expires_at: 200"), "{debug}");
    assert!(
        !debug.contains(&URL_SAFE_NO_PAD.encode(r#"{"exp":200}"#)),
        "{debug}"
    );
    Ok(())
}
