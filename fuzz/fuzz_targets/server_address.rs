//! A server address from stdin never panics the host check, and a rejection never carries a
//! control character to the terminal.
#![no_main]

use docker_credential_gruntwork::check_host;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|address: &[u8]| {
    if let Err(err) = check_host(b"registry.gruntwork.io", address) {
        assert!(!err.to_string().chars().any(char::is_control));
    }
});
