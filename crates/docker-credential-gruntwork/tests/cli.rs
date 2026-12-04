//! The binary's contract: its output and exit status.

use std::error::Error;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::fs::Permissions;
use std::fs::{self, DirBuilder};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, SystemTimeError, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tempfile::TempDir;

#[path = "support/server.rs"]
mod server;
use server::FakeServer;

const OIDC_TOKEN: &str = "GRUNTWORK_OIDC_TOKEN";
const API_BASE_URL: &str = "GRUNTWORK_API_BASE_URL";
const PROD_API: &str = "https://api.prod.app.gruntwork.io";
const NOT_FOUND: &[u8] = b"credentials not found in native keychain\n";
const ACCESS_TOKEN: &str = "GRUNTWORK_REGISTRY_ACCESS_TOKEN";
const REGISTRY: &[u8] = b"registry.gruntwork.io";
const CACHE_FILE: &str = "registry.gruntwork.io.jwt";
const NO_ENV: [(&str, &str); 0] = [];

/// Runs the helper with only the given environment and its own temp and home directories.
struct Sandbox {
    tmp: TempDir,
    #[cfg(unix)]
    uid: u32,
}

impl Sandbox {
    fn new() -> std::io::Result<Self> {
        let tmp = TempDir::new()?;
        #[cfg(unix)]
        let uid = fs::metadata(tmp.path())?.uid();
        let sandbox = Self {
            tmp,
            #[cfg(unix)]
            uid,
        };
        #[cfg(windows)]
        fs::create_dir_all(sandbox.local_app_data())?;
        Ok(sandbox)
    }

    fn path(&self) -> &Path {
        self.tmp.path()
    }

    fn home(&self) -> PathBuf {
        self.path().join("home")
    }

    /// Where the helper looks for `terragrunt/tokens.json`.
    fn config(&self) -> PathBuf {
        if cfg!(windows) {
            self.home().join("AppData").join("Roaming")
        } else if cfg!(target_os = "macos") {
            self.home().join("Library").join("Application Support")
        } else {
            self.home().join(".config")
        }
    }

    #[cfg(windows)]
    fn local_app_data(&self) -> PathBuf {
        self.home().join("AppData").join("Local")
    }

    fn run<V: AsRef<OsStr>>(
        &self,
        action: &str,
        stdin: &[u8],
        env: &[(&str, V)],
    ) -> std::io::Result<Output> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_docker-credential-gruntwork"));
        command.arg(action).env_clear();
        #[cfg(unix)]
        command.env("TMPDIR", self.path()).env("HOME", self.home());
        #[cfg(windows)]
        command
            .env("APPDATA", self.config())
            .env("LOCALAPPDATA", self.local_app_data())
            .envs(std::env::var_os("SYSTEMROOT").map(|root| ("SYSTEMROOT", root)));
        let mut child = command
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(stdin)?;
        }
        child.wait_with_output()
    }

    /// The local cache directory, `<TMPDIR>/gruntwork-registry-<uid>`.
    #[cfg(unix)]
    fn local_cache(&self) -> PathBuf {
        self.path().join(format!("gruntwork-registry-{}", self.uid))
    }

    /// The local cache directory, `%LOCALAPPDATA%\gruntwork-registry`.
    #[cfg(windows)]
    fn local_cache(&self) -> PathBuf {
        self.local_app_data().join("gruntwork-registry")
    }
}

fn cache(dir: &Path, token: &str) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)?;
    fs::write(dir.join(CACHE_FILE), token)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn now() -> Result<u64, SystemTimeError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// A JWT shaped like the issuer's: RS256 with a `kid`, signature unchecked.
fn jwt(claims: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(claims);
    let signature = URL_SAFE_NO_PAD.encode([0xa5; 256]);
    format!("{header}.{claims}.{signature}")
}

/// A JWT that expires `seconds` from now.
fn jwt_expiring_in(seconds: u64) -> Result<String, SystemTimeError> {
    Ok(jwt(&format!(r#"{{"exp":{}}}"#, now()? + seconds)))
}

fn assert_secret(out: &Output, token: &str) -> Result<(), Box<dyn Error>> {
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reply: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        reply,
        serde_json::json!({"Username": "gruntwork", "Secret": token})
    );
    Ok(())
}

#[test]
fn version_prints_name_and_version() -> std::io::Result<()> {
    let out = Sandbox::new()?.run("version", b"", &NO_ENV)?;
    assert!(out.status.success());
    assert_eq!(
        out.stdout,
        format!(
            "docker-credential-gruntwork {}\n",
            env!("CARGO_PKG_VERSION")
        )
        .into_bytes()
    );
    Ok(())
}

#[test]
fn get_reports_not_found_for_other_hosts() -> std::io::Result<()> {
    let inputs: [&[u8]; 15] = [
        b"ghcr.io",
        b"https://ghcr.io",
        b"",
        b"http://registry.gruntwork.io",
        b"http://registry.gruntwork.io:443",
        b"registry.gruntwork.io.evil.example",
        b"registry.gruntwork.io:443@evil.example",
        b"registry.gruntwork.io:4430",
        b"registry.gruntwork.io:0443",
        b"registry.gruntwork.io:443:443",
        b"registry.gruntwork.io//",
        b"registry.gruntwork.io/v2/",
        b"registry.gruntwork.io/:443",
        b"registry.gruntwork.io:8443",
        b"\xff\xfe",
    ];
    let sandbox = Sandbox::new()?;
    for input in inputs {
        let out = sandbox.run("get", input, &NO_ENV)?;
        assert_eq!(out.status.code(), Some(1), "input {input:?}");
        assert_eq!(out.stdout, NOT_FOUND, "input {input:?}");
    }
    Ok(())
}

#[test]
fn get_names_the_parsed_host_and_the_registry_it_serves() -> std::io::Result<()> {
    let out = Sandbox::new()?.run("get", b"https://ghcr.io\n", &NO_ENV)?;
    assert_eq!(out.stdout, NOT_FOUND);
    assert_eq!(
        out.stderr,
        b"docker-credential-gruntwork: unsupported host ghcr.io, \
          only registry.gruntwork.io is supported\n"
    );
    Ok(())
}

#[test]
fn get_escapes_control_characters_in_the_host() -> std::io::Result<()> {
    let out = Sandbox::new()?.run("get", b"evil\x1b[31m.example", &NO_ENV)?;
    assert_eq!(out.stdout, NOT_FOUND);
    assert!(!out.stderr.contains(&0x1b));
    assert!(contains(&out.stderr, br"evil\u{1b}[31m.example"));
    Ok(())
}

#[test]
fn get_requires_login_for_the_registry() -> std::io::Result<()> {
    let inputs: [&[u8]; 8] = [
        REGISTRY,
        b"https://registry.gruntwork.io",
        b"https://Registry.Gruntwork.IO\n",
        b"registry.gruntwork.io\r\n",
        b"https://registry.gruntwork.io/",
        b"registry.gruntwork.io:443",
        b"https://registry.gruntwork.io:443/",
        b"registry.gruntwork.io/",
    ];
    let sandbox = Sandbox::new()?;
    for input in inputs {
        let out = sandbox.run("get", input, &NO_ENV)?;
        assert_eq!(out.status.code(), Some(1), "input {input:?}");
        assert!(
            contains(&out.stdout, b"terragrunt login"),
            "input {input:?}"
        );
    }
    Ok(())
}

#[test]
fn registry_host_override_replaces_the_default() -> std::io::Result<()> {
    let sandbox = Sandbox::new()?;
    let env = [("GRUNTWORK_REGISTRY_HOST", "localhost:5000")];

    for input in [
        b"https://registry.gruntwork.io".as_slice(),
        b"localhost:5000:443",
        b"localhost",
    ] {
        let out = sandbox.run("get", input, &env)?;
        assert_eq!(out.stdout, NOT_FOUND, "input {input:?}");
    }

    for input in [b"localhost:5000".as_slice(), b"https://localhost:5000/"] {
        let out = sandbox.run("get", input, &env)?;
        assert!(
            contains(&out.stdout, b"terragrunt login"),
            "input {input:?}"
        );
    }
    Ok(())
}

#[test]
fn empty_registry_host_override_keeps_the_default() -> std::io::Result<()> {
    let env = [("GRUNTWORK_REGISTRY_HOST", "")];
    let out = Sandbox::new()?.run("get", REGISTRY, &env)?;
    assert!(contains(&out.stdout, b"terragrunt login"));
    Ok(())
}

#[test]
fn get_returns_the_access_token() -> Result<(), Box<dyn Error>> {
    let now = now()?;
    let token = jwt(&format!(
        r#"{{"exp":{},"nbf":{},"aud":"registry.gruntwork.io"}}"#,
        now + 3600,
        now - 600
    ));
    let out = Sandbox::new()?.run("get", REGISTRY, &[(ACCESS_TOKEN, &token)])?;
    assert_secret(&out, &token)
}

#[test]
fn get_rejects_unusable_access_tokens() -> Result<(), Box<dyn Error>> {
    let now = now()?;
    let mut tokens = [
        jwt(&format!(r#"{{"exp":{}}}"#, now - 1)),
        jwt(&format!(r#"{{"exp":{},"nbf":{}}}"#, now + 3600, now + 600)),
        jwt("{}"),
        jwt(r#"{"exp":"tomorrow"}"#),
        jwt("not json"),
        "not-a-jwt".to_owned(),
        "a.b.c".to_owned(),
    ]
    .map(OsString::from)
    .to_vec();
    #[cfg(unix)]
    tokens.push(OsStr::from_bytes(b"\xff.\xfe.\xfd").to_owned());
    #[cfg(windows)]
    tokens.push(std::os::windows::ffi::OsStringExt::from_wide(&[0xd800]));
    let sandbox = Sandbox::new()?;
    for token in tokens {
        let env = [(ACCESS_TOKEN, &token)];
        let out = sandbox.run("get", REGISTRY, &env)?;
        let token = token.as_encoded_bytes();
        assert_eq!(out.status.code(), Some(1), "token {token:?}");
        assert!(contains(&out.stdout, ACCESS_TOKEN.as_bytes()), "{out:?}");
        assert!(!contains(&out.stdout, token), "{out:?}");
        assert!(!contains(&out.stderr, token), "{out:?}");
    }
    Ok(())
}

#[test]
fn access_token_is_not_sent_to_other_hosts() -> Result<(), Box<dyn Error>> {
    let token = jwt_expiring_in(3600)?;
    let out = Sandbox::new()?.run("get", b"ghcr.io", &[(ACCESS_TOKEN, &token)])?;
    assert_eq!(out.stdout, NOT_FOUND);
    Ok(())
}

#[test]
fn get_returns_the_cached_token() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let repos = (0..100)
        .map(|n| format!(r#""terraform-google-library-{n}/""#))
        .collect::<Vec<_>>()
        .join(",");
    let token = jwt(&format!(r#"{{"exp":{},"repos":[{repos}]}}"#, now()? + 3600));
    cache(&sandbox.local_cache(), &token)?;
    let out = sandbox.run("get", REGISTRY, &NO_ENV)?;
    assert_secret(&out, &token)
}

#[test]
fn get_ignores_a_cached_token_within_ten_minutes_of_expiry() -> Result<(), Box<dyn Error>> {
    for token in [jwt_expiring_in(600)?, "corrupt".to_owned()] {
        let sandbox = Sandbox::new()?;
        cache(&sandbox.local_cache(), &token)?;
        let out = sandbox.run("get", REGISTRY, &NO_ENV)?;
        assert!(contains(&out.stdout, b"terragrunt login"), "token {token}");
    }
    Ok(())
}

#[test]
fn access_token_takes_precedence_over_the_cache() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    cache(&sandbox.local_cache(), &jwt_expiring_in(3600)?)?;
    let token = jwt_expiring_in(1800)?;
    let out = sandbox.run("get", REGISTRY, &[(ACCESS_TOKEN, &token)])?;
    assert_secret(&out, &token)
}

#[test]
fn cached_token_takes_precedence_over_an_expired_oidc_token() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let token = jwt_expiring_in(3600)?;
    cache(&sandbox.local_cache(), &token)?;
    let expired = jwt(&format!(r#"{{"aud":"{PROD_API}","exp":{}}}"#, now()? - 1));
    let out = sandbox.run("get", REGISTRY, &[(OIDC_TOKEN, &expired)])?;
    assert_secret(&out, &token)
}

#[test]
fn github_actions_caches_under_runner_temp() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let runner_temp = sandbox.path().join("runner");
    let token = jwt_expiring_in(3600)?;
    cache(&runner_temp.join("gruntwork-registry"), &token)?;
    let env = [
        ("GITHUB_ACTIONS", OsStr::new("true")),
        ("RUNNER_TEMP", runner_temp.as_os_str()),
    ];
    let out = sandbox.run("get", REGISTRY, &env)?;
    assert_secret(&out, &token)
}

#[test]
fn gitlab_ci_caches_per_job() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let token = jwt_expiring_in(3600)?;
    cache(&sandbox.local_cache().join("42"), &token)?;
    let job = |id| [("GITLAB_CI", "true"), ("CI_JOB_ID", id)];

    assert_secret(&sandbox.run("get", REGISTRY, &job("42"))?, &token)?;
    let out = sandbox.run("get", REGISTRY, &job("43"))?;
    assert!(contains(&out.stdout, b"terragrunt login"));
    Ok(())
}

#[test]
fn gitlab_ci_skips_the_cache_for_a_job_id_that_is_not_a_number() -> Result<(), Box<dyn Error>> {
    let env = [("GITLAB_CI", "true"), ("CI_JOB_ID", "../../outside")];
    let out = assert_exchanges(&Sandbox::new()?, &env)?;
    assert!(contains(&out.stderr, b"CI_JOB_ID"), "{out:?}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn get_skips_an_unsafe_cache_directory() -> Result<(), Box<dyn Error>> {
    let symlinked = Sandbox::new()?;
    let elsewhere = symlinked.path().join("elsewhere");
    cache(&elsewhere, &jwt_expiring_in(3600)?)?;
    symlink(&elsewhere, symlinked.local_cache())?;

    let writable = Sandbox::new()?;
    let dir = writable.local_cache();
    cache(&dir, &jwt_expiring_in(3600)?)?;
    fs::set_permissions(&dir, Permissions::from_mode(0o777))?;

    let writable_parent = Sandbox::new()?;
    fs::set_permissions(writable_parent.path(), Permissions::from_mode(0o777))?;

    let cases: [(Sandbox, &[u8]); 3] = [
        (symlinked, b"it is a symlink"),
        (
            writable,
            b"it is writable by its group or by others (mode 0o777)",
        ),
        (writable_parent, b"has no sticky bit (mode 0o777)"),
    ];
    for (sandbox, reason) in cases {
        let out = assert_exchanges(&sandbox, &NO_ENV)?;
        assert!(contains(&out.stderr, b"refusing"), "{out:?}");
        assert!(contains(&out.stderr, reason), "{out:?}");
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn get_skips_a_junction_in_place_of_the_cache_directory() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let elsewhere = sandbox.path().join("elsewhere");
    cache(&elsewhere, &jwt_expiring_in(3600)?)?;
    let status = Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(sandbox.local_cache())
        .arg(&elsewhere)
        .stdout(Stdio::null())
        .status()?;
    assert!(status.success());

    let out = assert_exchanges(&sandbox, &NO_ENV)?;
    assert!(contains(&out.stderr, b"refusing"), "{out:?}");
    assert!(contains(&out.stderr, b"it is a symlink"), "{out:?}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn get_exchanges_when_the_cached_token_cannot_be_read() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let dir = sandbox.local_cache();
    cache(&dir, &jwt_expiring_in(3600)?)?;
    fs::set_permissions(dir.join(CACHE_FILE), Permissions::from_mode(0o000))?;
    let out = assert_exchanges(&sandbox, &NO_ENV)?;
    assert!(contains(&out.stderr, CACHE_FILE.as_bytes()), "{out:?}");
    Ok(())
}

#[test]
fn store_and_erase_are_not_implemented() -> std::io::Result<()> {
    let sandbox = Sandbox::new()?;
    for action in ["store", "erase"] {
        let out = sandbox.run(action, b"", &NO_ENV)?;
        assert_eq!(out.status.code(), Some(1), "{action}");
        assert_eq!(out.stdout, b"not implemented\n", "{action}");
    }
    Ok(())
}

#[test]
fn list_names_the_registry_only_with_a_usable_cached_token() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    assert_eq!(sandbox.run("list", b"", &NO_ENV)?.stdout, b"{}\n");

    cache(&sandbox.local_cache(), &jwt_expiring_in(600)?)?;
    assert_eq!(sandbox.run("list", b"", &NO_ENV)?.stdout, b"{}\n");

    cache(&sandbox.local_cache(), &jwt_expiring_in(3600)?)?;
    let out = sandbox.run("list", b"", &NO_ENV)?;
    assert!(out.status.success());
    assert_eq!(out.stdout, b"{\"registry.gruntwork.io\":\"gruntwork\"}\n");
    Ok(())
}

#[test]
fn list_names_no_registry_when_the_cache_is_unusable() -> std::io::Result<()> {
    let env = [("GITLAB_CI", "true"), ("CI_JOB_ID", "../../outside")];
    let out = Sandbox::new()?.run("list", b"", &env)?;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"{}\n");
    assert!(
        contains(&out.stderr, b"skipping the token cache"),
        "{out:?}"
    );
    Ok(())
}

/// An OIDC token from a CI provider, with the given audience.
fn oidc_token(aud: &str) -> Result<String, SystemTimeError> {
    Ok(jwt(&format!(
        r#"{{"aud":"{aud}","exp":{},"repository":"acme/infra-live"}}"#,
        now()? + 300
    )))
}

fn issued(token: &str) -> (u16, String) {
    let body = serde_json::json!({"token": token, "expires_at": "2026-11-17T20:00:00Z"});
    (200, body.to_string())
}

/// Runs `get` with `env` and an OIDC token, and checks it returns the token the issuer mints.
fn assert_exchanges(sandbox: &Sandbox, env: &[(&str, &str)]) -> Result<Output, Box<dyn Error>> {
    let oidc = oidc_token(PROD_API)?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let mut env = env.to_vec();
    env.extend([
        (OIDC_TOKEN, oidc.as_str()),
        (API_BASE_URL, &issuer.base_url),
    ]);
    let out = sandbox.run("get", REGISTRY, &env)?;
    assert_secret(&out, &minted)?;
    issuer.finish()?;
    Ok(out)
}

#[test]
fn get_exchanges_the_oidc_token_and_caches_the_result() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let oidc = oidc_token(PROD_API)?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let base_url = issuer.base_url.clone();
    let env = [(OIDC_TOKEN, oidc.as_str()), (API_BASE_URL, &base_url)];

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)?;
    let requests = issuer.finish()?;
    assert_eq!(requests.len(), 1);
    let request = requests.first().ok_or("no request")?;
    assert_eq!(request.line, "POST /api/v1/registry/token HTTP/1.1");
    assert_eq!(request.authorization, Some(format!("Bearer {oidc}")));

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)
}

#[test]
fn get_returns_the_token_when_it_cannot_be_cached() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let dir = sandbox.local_cache();
    cache(&dir, &jwt_expiring_in(600)?)?;
    #[cfg(unix)]
    {
        fs::write(dir.join("registry.gruntwork.io.lock"), "")?;
        fs::set_permissions(&dir, Permissions::from_mode(0o500))?;
    }
    #[cfg(windows)]
    let _held = {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_SHARE_READ: u32 = 1;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(dir.join(CACHE_FILE))?
    };
    let oidc = oidc_token(PROD_API)?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let env = [
        (OIDC_TOKEN, oidc.as_str()),
        (API_BASE_URL, &issuer.base_url),
    ];

    let out = sandbox.run("get", REGISTRY, &env)?;
    #[cfg(unix)]
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    assert_secret(&out, &minted)?;
    issuer.finish()?;
    Ok(())
}

#[test]
fn concurrent_gets_exchange_the_oidc_token_once() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let oidc = oidc_token(PROD_API)?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let env = [
        (OIDC_TOKEN, oidc.as_str()),
        (API_BASE_URL, &issuer.base_url),
    ];

    let outputs = std::thread::scope(|scope| {
        let mut gets = Vec::new();
        for _ in 0..8 {
            gets.push(scope.spawn(|| sandbox.run("get", REGISTRY, &env)));
        }
        gets.into_iter()
            .map(|get| get.join().map_err(|_panic| "a get panicked"))
            .collect::<Result<Vec<_>, _>>()
    })?;
    for out in outputs {
        assert_secret(&out?, &minted)?;
    }
    assert_eq!(issuer.finish()?.len(), 1);
    Ok(())
}

#[test]
fn get_reports_an_oidc_token_the_issuer_rejects() -> Result<(), Box<dyn Error>> {
    let oidc = oidc_token(PROD_API)?;
    let issuer = FakeServer::start(vec![(401, "{}".to_owned())])?;
    let env = [
        (OIDC_TOKEN, oidc.as_str()),
        (API_BASE_URL, &issuer.base_url),
    ];

    let out = Sandbox::new()?.run("get", REGISTRY, &env)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(contains(&out.stdout, OIDC_TOKEN.as_bytes()), "{out:?}");
    assert!(contains(&out.stdout, b"401"), "{out:?}");
    assert_eq!(issuer.finish()?.len(), 1);
    Ok(())
}

#[test]
fn get_rejects_an_oidc_token_for_another_audience() -> Result<(), Box<dyn Error>> {
    let oidc = oidc_token("https://api.dev.app.gruntwork.io")?;
    let out = Sandbox::new()?.run("get", REGISTRY, &[(OIDC_TOKEN, oidc.as_str())])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(contains(&out.stdout, OIDC_TOKEN.as_bytes()), "{out:?}");
    assert!(contains(&out.stdout, b"aud"), "{out:?}");
    Ok(())
}

const REQUEST_URL: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
const REQUEST_TOKEN: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";

/// The environment of a GitHub Actions job granted `id-token: write`, minting at `github` and
/// exchanging at `issuer`.
fn github_job(
    sandbox: &Sandbox,
    github: &FakeServer,
    issuer: &FakeServer,
) -> std::io::Result<Vec<(&'static str, OsString)>> {
    let runner_temp = sandbox.path().join("runner");
    fs::create_dir_all(&runner_temp)?;
    Ok(vec![
        ("GITHUB_ACTIONS", "true".into()),
        ("RUNNER_TEMP", runner_temp.into()),
        (
            REQUEST_URL,
            format!("{}/_apis/token?api-version=2.0", github.base_url).into(),
        ),
        (REQUEST_TOKEN, "request-token".into()),
        (API_BASE_URL, issuer.base_url.clone().into()),
    ])
}

fn without(env: Vec<(&'static str, OsString)>, var: &str) -> Vec<(&'static str, OsString)> {
    env.into_iter().filter(|(name, _)| *name != var).collect()
}

fn minted_oidc(token: &str) -> (u16, String) {
    (200, serde_json::json!({"value": token}).to_string())
}

#[test]
fn get_mints_a_github_actions_oidc_token_and_exchanges_it() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let oidc = oidc_token(PROD_API)?;
    let minted = jwt_expiring_in(7200)?;
    let github = FakeServer::start(vec![minted_oidc(&oidc)])?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let env = github_job(&sandbox, &github, &issuer)?;

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)?;
    assert_eq!(
        authorizations(github)?,
        [Some("Bearer request-token".to_owned())]
    );
    assert_eq!(authorizations(issuer)?, [Some(format!("Bearer {oidc}"))]);

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)
}

#[test]
fn get_mints_a_new_oidc_token_for_each_exchange() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let oidcs = [oidc_token(PROD_API)?, format!("{}2", oidc_token(PROD_API)?)];
    let expiring = jwt_expiring_in(300)?;
    let github = FakeServer::start(oidcs.iter().map(|oidc| minted_oidc(oidc)).collect())?;
    let issuer = FakeServer::start(vec![issued(&expiring), issued(&expiring)])?;
    let env = github_job(&sandbox, &github, &issuer)?;

    for _ in 0..2 {
        assert_secret(&sandbox.run("get", REGISTRY, &env)?, &expiring)?;
    }
    assert_eq!(authorizations(github)?.len(), 2);
    assert_eq!(
        authorizations(issuer)?,
        oidcs.map(|oidc| Some(format!("Bearer {oidc}")))
    );
    Ok(())
}

#[test]
fn oidc_token_takes_precedence_over_github_minting() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let oidc = oidc_token(PROD_API)?;
    let minted = jwt_expiring_in(7200)?;
    let github = FakeServer::start(Vec::new())?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let mut env = github_job(&sandbox, &github, &issuer)?;
    env.push((OIDC_TOKEN, oidc.clone().into()));

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)?;
    assert!(github.finish()?.is_empty());
    assert_eq!(authorizations(issuer)?, [Some(format!("Bearer {oidc}"))]);
    Ok(())
}

#[test]
fn github_minting_needs_github_actions_and_both_request_variables() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let github = FakeServer::start(Vec::new())?;
    let issuer = FakeServer::start(Vec::new())?;
    let job = github_job(&sandbox, &github, &issuer)?;
    let cases = [
        (without(job.clone(), "GITHUB_ACTIONS"), false),
        (without(job.clone(), REQUEST_URL), true),
        (without(job.clone(), REQUEST_TOKEN), true),
    ];
    for (env, hint) in cases {
        let out = sandbox.run("get", REGISTRY, &env)?;
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(contains(&out.stdout, b"terragrunt login"), "{out:?}");
        assert_eq!(contains(&out.stdout, b"id-token: write"), hint, "{out:?}");
    }
    assert!(github.finish()?.is_empty());
    assert!(issuer.finish()?.is_empty());
    Ok(())
}

#[test]
fn get_reports_a_rejected_mint_without_echoing_the_request() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let github = FakeServer::start(vec![(401, String::new())])?;
    let issuer = FakeServer::start(Vec::new())?;
    let env = github_job(&sandbox, &github, &issuer)?;

    let out = sandbox.run("get", REGISTRY, &env)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(contains(&out.stdout, b"minting"), "{out:?}");
    assert!(contains(&out.stdout, b"401"), "{out:?}");
    for leak in [&b"request-token"[..], b"_apis"] {
        assert!(!contains(&out.stdout, leak), "{out:?}");
        assert!(!contains(&out.stderr, leak), "{out:?}");
    }
    assert_eq!(github.finish()?.len(), 1);
    assert!(issuer.finish()?.is_empty());
    Ok(())
}

#[test]
fn get_rejects_unusable_request_variables_without_echoing_them() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let github = FakeServer::start(Vec::new())?;
    let issuer = FakeServer::start(Vec::new())?;
    let job = github_job(&sandbox, &github, &issuer)?;
    let mut cases = vec![
        (
            REQUEST_URL,
            OsString::from("http://example.com/hunter2?api-version=2.0"),
        ),
        (REQUEST_TOKEN, OsString::from("hunter2 with spaces")),
    ];
    #[cfg(unix)]
    cases.push((REQUEST_TOKEN, OsStr::from_bytes(b"hunter2\xff").to_owned()));
    #[cfg(windows)]
    cases.push((
        REQUEST_TOKEN,
        std::os::windows::ffi::OsStringExt::from_wide(&[0x68, 0xd800]),
    ));
    for (var, value) in cases {
        let mut env = without(job.clone(), var);
        env.push((var, value));
        let out = sandbox.run("get", REGISTRY, &env)?;
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(contains(&out.stdout, var.as_bytes()), "{out:?}");
        assert!(!contains(&out.stdout, b"hunter2"), "{out:?}");
        assert!(!contains(&out.stderr, b"hunter2"), "{out:?}");
    }
    assert!(github.finish()?.is_empty());
    assert!(issuer.finish()?.is_empty());
    Ok(())
}

const VALID: &str = "2099-01-01T00:00:00.123456789-05:00";
const EXPIRED: &str = "2020-01-01T00:00:00Z";

/// One org's entry in `tokens.json`, as `terragrunt login` writes it.
fn login_entry(access_token: &str, expires_at: &str) -> serde_json::Value {
    serde_json::json!({
        "expires_at": expires_at,
        "access_token": access_token,
        "token_type": "Bearer",
        "scope": "catalog:read",
        "org_name": "Acme",
        "account_email": "dev@example.com",
    })
}

/// Writes `portals` to `<config>/terragrunt/tokens.json`.
fn login(config: &Path, portals: &serde_json::Value) -> std::io::Result<()> {
    let dir = config.join("terragrunt");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("tokens.json"),
        serde_json::json!({ "portals": portals }).to_string(),
    )
}

fn authorizations(issuer: FakeServer) -> std::io::Result<Vec<Option<String>>> {
    Ok(issuer
        .finish()?
        .into_iter()
        .map(|request| request.authorization)
        .collect())
}

#[test]
fn get_exchanges_the_terragrunt_login_token() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    login(
        &sandbox.config(),
        &serde_json::json!({ "https://app.gruntwork.io": { "123": login_entry("gw-1", VALID) } }),
    )?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let base_url = issuer.base_url.clone();
    let env = [(API_BASE_URL, &base_url)];

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)?;
    assert_eq!(authorizations(issuer)?, [Some("Bearer gw-1".to_owned())]);
    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)
}

#[test]
fn get_tries_each_unexpired_org_until_one_is_accepted() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let other_portal: serde_json::Map<_, _> = (100..150)
        .map(|org| (org.to_string(), login_entry("gw-other-portal", VALID)))
        .collect();
    login(
        &sandbox.config(),
        &serde_json::json!({
            "https://app.gruntwork.io": {
                "1": login_entry("gw-expired", EXPIRED),
                "2": login_entry("gw-unauthorized", VALID),
                "3": login_entry("gw-forbidden", VALID),
                "4": login_entry("gw-accepted", VALID),
            },
            "https://app.dev.gruntwork.io": other_portal,
        }),
    )?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![
        (401, String::new()),
        (403, String::new()),
        issued(&minted),
    ])?;
    let env = [(API_BASE_URL, &issuer.base_url)];

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)?;
    assert_eq!(
        authorizations(issuer)?,
        ["gw-unauthorized", "gw-forbidden", "gw-accepted"].map(|t| Some(format!("Bearer {t}")))
    );
    Ok(())
}

#[test]
fn get_requires_login_when_every_org_is_rejected() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    login(
        &sandbox.config(),
        &serde_json::json!({ "https://app.gruntwork.io": { "1": login_entry("gw-1", VALID) } }),
    )?;
    let issuer = FakeServer::start(vec![(401, String::new())])?;
    let env = [(API_BASE_URL, &issuer.base_url)];

    let out = sandbox.run("get", REGISTRY, &env)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(contains(&out.stdout, b"terragrunt login"), "{out:?}");
    assert!(!contains(&out.stdout, b"gw-1"), "{out:?}");
    issuer.finish()?;
    Ok(())
}

#[test]
fn get_stops_at_an_issuer_failure_other_than_rejection() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    login(
        &sandbox.config(),
        &serde_json::json!({ "https://app.gruntwork.io": {
            "1": login_entry("gw-1", VALID),
            "2": login_entry("gw-2", VALID),
        } }),
    )?;
    let issuer = FakeServer::start(vec![(400, String::new())])?;
    let env = [(API_BASE_URL, &issuer.base_url)];

    let out = sandbox.run("get", REGISTRY, &env)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(contains(&out.stdout, b"400"), "{out:?}");
    assert_eq!(authorizations(issuer)?.len(), 1);
    Ok(())
}

#[test]
fn portal_url_locates_the_login_token() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    login(
        &sandbox.config(),
        &serde_json::json!({ "https://portal.example.com": { "1": login_entry("gw-1", VALID) } }),
    )?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let env = [
        ("GRUNTWORK_PORTAL_URL", "HTTPS://Portal.Example.com:443/"),
        (API_BASE_URL, issuer.base_url.as_str()),
    ];

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)?;
    assert_eq!(authorizations(issuer)?, [Some("Bearer gw-1".to_owned())]);
    Ok(())
}

#[test]
fn oidc_token_takes_precedence_over_the_login_token() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    login(
        &sandbox.config(),
        &serde_json::json!({ "https://app.gruntwork.io": { "1": login_entry("gw-1", VALID) } }),
    )?;
    let oidc = oidc_token(PROD_API)?;
    let minted = jwt_expiring_in(7200)?;
    let issuer = FakeServer::start(vec![issued(&minted)])?;
    let env = [(OIDC_TOKEN, &oidc), (API_BASE_URL, &issuer.base_url)];

    assert_secret(&sandbox.run("get", REGISTRY, &env)?, &minted)?;
    assert_eq!(authorizations(issuer)?, [Some(format!("Bearer {oidc}"))]);
    Ok(())
}

#[test]
fn get_reports_an_unreadable_login_token_store() -> Result<(), Box<dyn Error>> {
    let sandbox = Sandbox::new()?;
    let dir = sandbox.config().join("terragrunt");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("tokens.json"), b"\xff not json")?;

    let out = sandbox.run("get", REGISTRY, &NO_ENV)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(contains(&out.stdout, b"tokens.json"), "{out:?}");
    Ok(())
}

#[test]
fn get_rejects_an_api_base_url_without_echoing_it() -> Result<(), Box<dyn Error>> {
    let oidc = oidc_token(PROD_API)?;
    let url = "https://user:hunter2@example.com/api/v1";
    let env = [(OIDC_TOKEN, oidc.as_str()), (API_BASE_URL, url)];
    let out = Sandbox::new()?.run("get", REGISTRY, &env)?;
    assert_eq!(out.status.code(), Some(1));
    assert!(contains(&out.stdout, API_BASE_URL.as_bytes()), "{out:?}");
    assert!(!contains(&out.stdout, b"hunter2"), "{out:?}");
    assert!(!contains(&out.stderr, b"hunter2"), "{out:?}");
    Ok(())
}
