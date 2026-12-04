//! Credentials `terragrunt login` keeps in `<config dir>/terragrunt/tokens.json`.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use ureq::http::Uri;
use ureq::http::uri::InvalidUri;

const MAX_STORE: u64 = 1024 * 1024;

/// Why the login token store cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// `GRUNTWORK_PORTAL_URL` does not parse.
    #[error("GRUNTWORK_PORTAL_URL is not a URL")]
    PortalUrl(#[source] InvalidUri),
    /// `GRUNTWORK_PORTAL_URL` is not an absolute http or https URL.
    #[error("GRUNTWORK_PORTAL_URL must be an http or https URL")]
    PortalScheme,
    /// The store could not be read.
    #[error("reading {}", path.display())]
    Read {
        /// The store.
        path: PathBuf,
        /// The failure.
        #[source]
        source: io::Error,
    },
    /// The store is not JSON.
    #[error("{} is not JSON, run `terragrunt login`", path.display())]
    Json {
        /// The store.
        path: PathBuf,
        /// The parse failure.
        #[source]
        source: serde_json::Error,
    },
    /// An org's entry lacks a string `access_token` or `expires_at`.
    #[error("{} has a malformed entry for org {org}, run `terragrunt login`", path.display())]
    Entry {
        /// The store.
        path: PathBuf,
        /// The org id, with control characters escaped.
        org: String,
    },
    /// An org's `expires_at` is not an RFC 3339 timestamp.
    #[error("{} has an invalid expires_at for org {org}, run `terragrunt login`", path.display())]
    ExpiresAt {
        /// The store.
        path: PathBuf,
        /// The org id, with control characters escaped.
        org: String,
        /// The parse failure.
        #[source]
        source: time::error::Parse,
    },
}

/// One org's `terragrunt login` access token.
pub struct LoginToken(String);

impl fmt::Debug for LoginToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginToken(..)")
    }
}

impl LoginToken {
    /// The access token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The user configuration directory: `%APPDATA%` on Windows,
/// `$HOME/Library/Application Support` on macOS, else `$XDG_CONFIG_HOME` when it is absolute,
/// else `$HOME/.config`.
pub fn config_dir(var: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if cfg!(windows) {
        return var("APPDATA").map(PathBuf::from);
    }
    let home = || var("HOME").map(PathBuf::from);
    if cfg!(target_os = "macos") {
        return home().map(|home| home.join("Library").join("Application Support"));
    }
    match var("XDG_CONFIG_HOME").map(PathBuf::from) {
        Some(xdg) if xdg.is_absolute() => Some(xdg),
        Some(_) | None => home().map(|home| home.join(".config")),
    }
}

/// The key `terragrunt login` files a portal's tokens under: scheme and lowercase host, with
/// any default port dropped.
///
/// # Errors
///
/// [`LoginError::PortalUrl`] or [`LoginError::PortalScheme`].
pub fn portal_key(portal_url: &[u8]) -> Result<String, LoginError> {
    let uri = Uri::try_from(portal_url).map_err(LoginError::PortalUrl)?;
    let (scheme, default_port) = match uri.scheme_str() {
        Some("https") => ("https", 443),
        Some("http") => ("http", 80),
        Some(_) | None => return Err(LoginError::PortalScheme),
    };
    let authority = uri.authority().ok_or(LoginError::PortalScheme)?;
    let host = authority.host().to_ascii_lowercase();
    Ok(match authority.port_u16() {
        Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
        Some(_) | None => format!("{scheme}://{host}"),
    })
}

/// The access tokens `store` has for `portal_key` that expire after `now`, in org id order.
///
/// # Errors
///
/// A [`LoginError`] when the store exists but cannot be read or parsed.
pub fn read_tokens(
    store: &Path,
    portal_key: &str,
    now: u64,
) -> Result<Vec<LoginToken>, LoginError> {
    let read_error = |source| LoginError::Read {
        path: store.to_owned(),
        source,
    };
    let file = match File::open(store) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(read_error(source)),
    };
    let mut json = Vec::new();
    file.take(MAX_STORE)
        .read_to_end(&mut json)
        .map_err(read_error)?;
    let json: Value = serde_json::from_slice(&json).map_err(|source| LoginError::Json {
        path: store.to_owned(),
        source,
    })?;
    let Some(orgs) = json
        .get("portals")
        .and_then(|portals| portals.get(portal_key))
        .and_then(Value::as_object)
    else {
        return Ok(Vec::new());
    };
    let mut tokens = Vec::new();
    for (org, entry) in orgs {
        let org = || org.escape_debug().to_string();
        let (Some(access_token), Some(expires_at)) = (
            entry.get("access_token").and_then(Value::as_str),
            entry.get("expires_at").and_then(Value::as_str),
        ) else {
            return Err(LoginError::Entry {
                path: store.to_owned(),
                org: org(),
            });
        };
        let expires_at = OffsetDateTime::parse(expires_at, &Rfc3339).map_err(|source| {
            LoginError::ExpiresAt {
                path: store.to_owned(),
                org: org(),
                source,
            }
        })?;
        if u64::try_from(expires_at.unix_timestamp()).is_ok_and(|expires_at| expires_at > now) {
            tokens.push(LoginToken(access_token.to_owned()));
        }
    }
    Ok(tokens)
}
