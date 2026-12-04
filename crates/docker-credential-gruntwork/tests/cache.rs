//! Writing and reading the token cache.

use std::error::Error;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use docker_credential_gruntwork::Token;
use docker_credential_gruntwork::cache::{Cache, CacheError, Location};
use tempfile::TempDir;

/// A JWT that expires at `exp`, signature unchecked.
fn jwt(exp: u64) -> String {
    let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#));
    format!("e30.{claims}.c2ln")
}

#[test]
fn written_token_reads_back_and_only_its_owner_can_read_it() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let cache = Cache::open(&Location::Local {
        base: tmp.path().to_owned(),
    })?;
    let jwt = jwt(2000);
    let registry = OsStr::new("registry.gruntwork.io");

    cache.write(registry, &Token::parse(jwt.as_bytes())?)?;

    let token = cache.read(registry, 1000, 600)?.ok_or("cache miss")?;
    assert_eq!(token.as_str(), jwt);
    #[cfg(unix)]
    {
        let uid = fs::metadata(tmp.path())?.uid();
        let file = tmp
            .path()
            .join(format!("gruntwork-registry-{uid}"))
            .join("registry.gruntwork.io.jwt");
        assert_eq!(fs::metadata(file)?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

#[test]
fn hosts_that_differ_only_by_port_have_their_own_tokens() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let cache = Cache::open(&Location::Local {
        base: tmp.path().to_owned(),
    })?;
    let entries = [("localhost:5000", jwt(2000)), ("localhost:6000", jwt(3000))];
    for (host, jwt) in &entries {
        cache.write(OsStr::new(host), &Token::parse(jwt.as_bytes())?)?;
    }
    for (host, jwt) in &entries {
        let token = cache.read(OsStr::new(host), 1000, 0)?.ok_or("cache miss")?;
        assert_eq!(token.as_str(), jwt, "{host}");
    }
    Ok(())
}

#[test]
fn a_token_is_replaced_while_readers_hold_it_open() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let cache = Cache::open(&Location::Local {
        base: tmp.path().to_owned(),
    })?;
    let registry = OsStr::new("registry.gruntwork.io");
    let jwts = [jwt(2000), jwt(3000)];
    let tokens = jwts
        .iter()
        .map(|jwt| Token::parse(jwt.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    cache.write(registry, tokens.first().ok_or("no token")?)?;

    thread::scope(|scope| -> Result<(), Box<dyn Error>> {
        let readers: Vec<_> =
            std::iter::repeat_with(|| scope.spawn(|| read_repeatedly(&cache, registry, &jwts)))
                .take(4)
                .collect();
        for token in tokens.iter().cycle().take(200) {
            cache.write(registry, token)?;
        }
        for reader in readers {
            reader.join().map_err(|_panic| "a reader panicked")??;
        }
        Ok(())
    })
}

/// Reads `registry` 200 times, expecting one of `jwts` each time.
fn read_repeatedly(cache: &Cache, registry: &OsStr, jwts: &[String]) -> Result<(), CacheError> {
    for _ in 0..200 {
        let token = cache.read(registry, 1000, 0)?;
        assert!(token.is_some_and(|token| jwts.iter().any(|jwt| jwt == token.as_str())));
    }
    Ok(())
}

#[test]
fn lock_gives_up_after_the_wait_while_another_handle_holds_it() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let location = Location::Local {
        base: tmp.path().to_owned(),
    };
    let registry = OsStr::new("registry.gruntwork.io");
    let held = Cache::open(&location)?.lock(registry, Duration::ZERO)?;
    let cache = Cache::open(&location)?;
    let wait = Duration::from_millis(300);

    let (sender, receiver) = mpsc::channel();
    let start = Instant::now();
    thread::spawn(move || sender.send(cache.lock(registry, wait)));
    let result = receiver.recv_timeout(wait * 10)?;
    assert!(start.elapsed() >= wait);
    assert!(matches!(result, Err(CacheError::LockTimeout { .. })));

    drop(held);
    Cache::open(&location)?.lock(registry, Duration::ZERO)?;
    Ok(())
}

#[test]
fn registry_host_must_name_a_single_file() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let cache = Cache::open(&Location::Local {
        base: tmp.path().to_owned(),
    })?;
    #[cfg(unix)]
    let not_utf8: OsString = std::os::unix::ffi::OsStringExt::from_vec(vec![0xff]);
    #[cfg(windows)]
    let not_utf8: OsString = std::os::windows::ffi::OsStringExt::from_wide(&[0xd800]);
    let hosts = ["../../outside", "/abs/path", "..", "a/b", "a+1"].map(OsString::from);
    for host in hosts.iter().chain([&not_utf8]) {
        assert!(
            matches!(cache.read(host, 0, 0), Err(CacheError::HostName(_))),
            "{host:?}"
        );
    }
    Ok(())
}
