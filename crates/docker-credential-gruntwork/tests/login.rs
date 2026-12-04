//! Reading `terragrunt login` tokens.

use std::error::Error;
#[cfg(target_os = "linux")]
use std::ffi::OsString;
use std::fs;
#[cfg(unix)]
use std::fs::Permissions;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use docker_credential_gruntwork::login::{self, LoginError};
use tempfile::TempDir;

const PORTAL: &str = "https://app.gruntwork.io";

#[test]
fn tokens_are_returned_until_they_expire() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let store = tmp.path().join("tokens.json");
    let entry = serde_json::json!({ "access_token": "gw-1", "expires_at": "1970-01-01T00:16:40Z" });
    fs::write(
        &store,
        serde_json::json!({ "portals": { PORTAL: { "1": entry } } }).to_string(),
    )?;

    let tokens = login::read_tokens(&store, PORTAL, 999)?;
    let [token] = tokens.as_slice() else {
        return Err("expected one token".into());
    };
    assert_eq!(token.as_str(), "gw-1");
    assert_eq!(format!("{token:?}"), "LoginToken(..)");
    assert!(login::read_tokens(&store, PORTAL, 1000)?.is_empty());
    Ok(())
}

#[test]
fn a_missing_store_has_no_tokens_and_an_unreadable_one_fails() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let store = tmp.path().join("tokens.json");
    assert!(login::read_tokens(&store, PORTAL, 0)?.is_empty());

    #[cfg(unix)]
    {
        fs::write(&store, "{}")?;
        fs::set_permissions(&store, Permissions::from_mode(0o000))?;
        assert!(matches!(
            login::read_tokens(&store, PORTAL, 0),
            Err(LoginError::Read { .. })
        ));
    }
    Ok(())
}

#[test]
fn a_malformed_entry_names_its_org_escaped() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let store = tmp.path().join("tokens.json");
    let portals = serde_json::json!({ PORTAL: { "org\u{1b}[31m": { "access_token": "gw-1" } } });
    fs::write(
        &store,
        serde_json::json!({ "portals": portals }).to_string(),
    )?;

    let result = login::read_tokens(&store, PORTAL, 0);
    assert!(
        matches!(&result, Err(LoginError::Entry { org, .. }) if org == r"org\u{1b}[31m"),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn portal_key_matches_terragrunt() -> Result<(), LoginError> {
    let cases = [
        ("https://app.gruntwork.io", "https://app.gruntwork.io"),
        ("HTTPS://App.Gruntwork.IO:443/", "https://app.gruntwork.io"),
        ("http://localhost:80", "http://localhost"),
        (
            "https://portal.example.com:8443/x",
            "https://portal.example.com:8443",
        ),
    ];
    for (url, key) in cases {
        assert_eq!(login::portal_key(url.as_bytes())?, key, "{url}");
    }
    assert!(matches!(
        login::portal_key(b"ftp://app.gruntwork.io"),
        Err(LoginError::PortalScheme)
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn config_dir_prefers_an_absolute_xdg_config_home() {
    let var = |xdg: &'static str| {
        move |name: &str| match name {
            "XDG_CONFIG_HOME" => Some(OsString::from(xdg)),
            "HOME" => Some(OsString::from("/home/dev")),
            _ => None,
        }
    };
    assert_eq!(login::config_dir(var("/xdg")), Some(PathBuf::from("/xdg")));
    assert_eq!(
        login::config_dir(var("relative")),
        Some(PathBuf::from("/home/dev/.config"))
    );
    assert_eq!(login::config_dir(|_: &str| None), None);
}
