//! Any bytes parse as a JWT or fail without panicking, and a parsed JWT is kept unchanged.
#![no_main]

use docker_credential_gruntwork::Token;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|jwt: &[u8]| {
    if let Ok(token) = Token::parse(jwt) {
        assert_eq!(token.as_str().as_bytes(), jwt);
    }
});
