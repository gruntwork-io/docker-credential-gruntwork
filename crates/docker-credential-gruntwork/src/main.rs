//! Docker credential helper for the Gruntwork OCI registry.

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read as _, Write as _};
use std::process::ExitCode;
use std::time::{Duration, UNIX_EPOCH};
use std::{env, iter};

use anyhow::Context as _;
use clap::Parser;
use docker_credential_gruntwork::cache::{Cache, CacheError, Location, Lock};
use docker_credential_gruntwork::github::{Minter, RequestToken};
use docker_credential_gruntwork::http::{RequestError, Retry, UrlError};
use docker_credential_gruntwork::issuer::Issuer;
use docker_credential_gruntwork::login::{self, LoginError, LoginToken};
use docker_credential_gruntwork::{HelperError, OIDC_AUDIENCE, Token, TokenError, check_host};
use serde_json::{Map, Value};

/// The protocol's not-found reply.
const NOT_FOUND: &str = "credentials not found in native keychain";
const DEFAULT_REGISTRY_HOST: &str = "registry.gruntwork.io";
const MAX_SERVER_ADDRESS: u64 = 1024;
const ACCESS_TOKEN: &str = "GRUNTWORK_REGISTRY_ACCESS_TOKEN";
const OIDC_TOKEN: &str = "GRUNTWORK_OIDC_TOKEN";
const REQUEST_URL: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
const REQUEST_TOKEN: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";
const GITHUB_OIDC_TOKEN: &str = "the GitHub Actions OIDC token";
const API_BASE_URL: &str = "GRUNTWORK_API_BASE_URL";
const DEFAULT_API_BASE_URL: &str = "https://api.prod.app.gruntwork.io/api/v1";
const PORTAL_URL: &str = "GRUNTWORK_PORTAL_URL";
const DEFAULT_PORTAL_URL: &str = "https://app.gruntwork.io";
const LOGIN_TOKEN: &str = "the `terragrunt login` token";
const USERNAME: &str = "gruntwork";
/// How long a cached token must stay valid to be used.
const CACHE_MARGIN: u64 = 10 * 60;
/// Longer than minting a GitHub OIDC token and one exchange, with all their retries.
const LOCK_WAIT: Duration = Duration::from_secs(120);

/// Docker credential helper for the Gruntwork OCI registry.
#[derive(Debug, Parser)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

/// A credential helper protocol action.
#[derive(Debug, clap::Subcommand)]
enum Action {
    /// Print credentials for the server address read from stdin.
    Get,
    /// Print the registries with cached credentials.
    List,
    /// Unsupported.
    Store,
    /// Unsupported.
    Erase,
    /// Print the version.
    Version,
}

fn main() -> anyhow::Result<ExitCode> {
    let mut uncached = None;
    let outcome = match Cli::parse().action {
        Action::Get => get(&read_server_address()?, unix_now()?, &mut uncached),
        Action::List => Ok(list(unix_now()?, &mut uncached)),
        Action::Store | Action::Erase => Err(HelperError::NotImplemented),
        Action::Version => Ok(format!(
            "{} {}",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        )),
    };
    if let Some(err) = uncached {
        writeln!(
            io::stderr().lock(),
            "{}: skipping the token cache: {}",
            env!("CARGO_PKG_NAME"),
            chain(&err)
        )
        .context("reporting the cache failure")?;
    }
    match outcome {
        Ok(output) => {
            writeln!(io::stdout().lock(), "{output}").context("writing the output")?;
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            report(&err).context("reporting the failure")?;
            Ok(ExitCode::FAILURE)
        }
    }
}

/// The credentials reply. When the cache fails, `get` goes on without it and puts the failure in
/// `uncached`.
fn get(
    server_address: &[u8],
    now: u64,
    uncached: &mut Option<CacheError>,
) -> Result<String, HelperError> {
    let registry = registry_host();
    check_host(registry.as_encoded_bytes(), server_address)?;
    if let Some(token) = env_token(ACCESS_TOKEN, |token| token.check(now, 0))? {
        return Ok(reply(&token));
    }
    let miss = match cached(&registry, now) {
        Ok(Cached::Hit(token)) => return Ok(reply(&token)),
        Ok(Cached::Miss(cache, lock)) => Some((cache, lock)),
        Err(err) => {
            *uncached = Some(err);
            None
        }
    };
    let token = exchange(now)?;
    if let Some((cache, _lock)) = miss {
        *uncached = cache.write(&registry, &token).err();
    }
    Ok(reply(&token))
}

enum Cached {
    Hit(Token),
    /// Keep the lock until the new token is cached, so concurrent `get`s exchange once.
    Miss(Cache, Lock),
}

fn cached(registry: &OsStr, now: u64) -> Result<Cached, CacheError> {
    let cache = open_cache()?;
    if let Some(token) = cache.read(registry, now, CACHE_MARGIN)? {
        return Ok(Cached::Hit(token));
    }
    let lock = cache.lock(registry, LOCK_WAIT)?;
    if let Some(token) = cache.read(registry, now, CACHE_MARGIN)? {
        return Ok(Cached::Hit(token));
    }
    Ok(Cached::Miss(cache, lock))
}

fn exchange(now: u64) -> Result<Token, HelperError> {
    let oidc = env_token(OIDC_TOKEN, |token| {
        token.check(now, 0)?.check_audience(OIDC_AUDIENCE)
    })?;
    if let Some(oidc) = oidc {
        return issuer()?
            .exchange(oidc.as_str(), now)
            .map_err(|source| HelperError::Exchange {
                credential: OIDC_TOKEN,
                source,
            });
    }
    if let Some(minter) = github_minter()? {
        let oidc = minter.mint(now).map_err(HelperError::Mint)?;
        return issuer()?
            .exchange(oidc.as_str(), now)
            .map_err(|source| HelperError::Exchange {
                credential: GITHUB_OIDC_TOKEN,
                source,
            });
    }
    let login_tokens = login_tokens(now)?;
    if login_tokens.is_empty() {
        return Err(login_required());
    }
    let issuer = issuer()?;
    for login_token in login_tokens {
        match issuer.exchange(login_token.as_str(), now) {
            Err(RequestError::Rejected { .. }) => {}
            result => {
                return result.map_err(|source| HelperError::Exchange {
                    credential: LOGIN_TOKEN,
                    source,
                });
            }
        }
    }
    Err(login_required())
}

/// The runner's OIDC token endpoint, in a GitHub Actions job granted `id-token: write`.
fn github_minter() -> Result<Option<Minter>, HelperError> {
    let (true, Some(url), Some(token)) = (
        github_actions(),
        env_value(REQUEST_URL),
        env_value(REQUEST_TOKEN),
    ) else {
        return Ok(None);
    };
    let token = RequestToken::new(token.as_encoded_bytes())?;
    Ok(Some(Minter::new(
        url.as_encoded_bytes(),
        &token,
        Retry::default(),
    )?))
}

fn github_actions() -> bool {
    env_value("GITHUB_ACTIONS").is_some_and(|value| value == "true")
}

fn login_required() -> HelperError {
    if github_actions() {
        HelperError::IdTokenRequired
    } else {
        HelperError::LoginRequired
    }
}

/// The unexpired `terragrunt login` tokens for the portal, if the config directory is known.
fn login_tokens(now: u64) -> Result<Vec<LoginToken>, LoginError> {
    let Some(config_dir) = login::config_dir(env_value) else {
        return Ok(Vec::new());
    };
    let portal_url = env_value(PORTAL_URL).unwrap_or_else(|| OsString::from(DEFAULT_PORTAL_URL));
    let store = config_dir.join("terragrunt").join("tokens.json");
    login::read_tokens(
        &store,
        &login::portal_key(portal_url.as_encoded_bytes())?,
        now,
    )
}

/// The token in `var`, if it is set and `check` accepts it.
fn env_token(
    var: &'static str,
    check: impl FnOnce(Token) -> Result<Token, TokenError>,
) -> Result<Option<Token>, HelperError> {
    let Some(jwt) = env_value(var) else {
        return Ok(None);
    };
    Token::parse(jwt.as_encoded_bytes())
        .and_then(check)
        .map(Some)
        .map_err(|problem| HelperError::InvalidToken { var, problem })
}

fn issuer() -> Result<Issuer, UrlError> {
    let base_url = env_value(API_BASE_URL).unwrap_or_else(|| OsString::from(DEFAULT_API_BASE_URL));
    Issuer::new(base_url.as_encoded_bytes(), Retry::default())
}

/// The registries with a usable cached token. An unusable cache lists none, with the failure in
/// `uncached`.
fn list(now: u64, uncached: &mut Option<CacheError>) -> String {
    let registry = registry_host();
    let mut registries = Map::new();
    match open_cache().and_then(|cache| cache.read(&registry, now, CACHE_MARGIN)) {
        Ok(Some(_)) => {
            registries.insert(registry.to_string_lossy().into_owned(), USERNAME.into());
        }
        Ok(None) => {}
        Err(err) => *uncached = Some(err),
    }
    Value::Object(registries).to_string()
}

fn reply(token: &Token) -> String {
    serde_json::json!({"Username": USERNAME, "Secret": token.as_str()}).to_string()
}

fn registry_host() -> OsString {
    env_value("GRUNTWORK_REGISTRY_HOST").unwrap_or_else(|| OsString::from(DEFAULT_REGISTRY_HOST))
}

fn open_cache() -> Result<Cache, CacheError> {
    #[cfg(unix)]
    let base = env::temp_dir();
    #[cfg(windows)]
    let base = env_value("LOCALAPPDATA")
        .ok_or(CacheError::Unset("LOCALAPPDATA"))?
        .into();
    Cache::open(&Location::from_env(env_value, base)?)
}

/// An unset variable and an empty one mean the same.
fn env_value(name: &str) -> Option<OsString> {
    env::var_os(name).filter(|value| !value.is_empty())
}

fn unix_now() -> anyhow::Result<u64> {
    Ok(UNIX_EPOCH
        .elapsed()
        .context("reading the system clock")?
        .as_secs())
}

fn read_server_address() -> anyhow::Result<Vec<u8>> {
    let mut address = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_SERVER_ADDRESS)
        .read_to_end(&mut address)
        .context("reading the server address")?;
    Ok(address)
}

/// The error and its sources, joined by `: `.
fn chain(err: &(dyn Error + 'static)) -> String {
    iter::successors(Some(err), |&err| err.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

fn report(err: &HelperError) -> io::Result<()> {
    let message = chain(err);
    let reply = if matches!(err, HelperError::UnsupportedHost { .. }) {
        NOT_FOUND
    } else {
        &message
    };
    writeln!(io::stdout().lock(), "{reply}")?;
    writeln!(io::stderr().lock(), "{}: {message}", env!("CARGO_PKG_NAME"))
}
