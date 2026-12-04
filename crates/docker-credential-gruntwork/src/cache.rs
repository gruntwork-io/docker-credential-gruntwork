//! The registry token cache: per user locally, per job in CI.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::NamedTempFile;

use crate::Token;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::open_dir;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::open_dir;

const MAX_TOKEN: u64 = 64 * 1024;
const LOCK_POLL: Duration = Duration::from_millis(100);

/// Where the cache lives.
#[derive(Debug)]
pub enum Location {
    /// `$RUNNER_TEMP/gruntwork-registry` in GitHub Actions.
    GitHub {
        /// `$RUNNER_TEMP`.
        runner_temp: PathBuf,
    },
    /// `<base>/gruntwork-registry-<uid>/<job id>` on Unix and
    /// `<base>\gruntwork-registry\<job id>` on Windows, in GitLab CI.
    GitLab {
        /// The per-user base directory: the temp directory on Unix, `%LOCALAPPDATA%` on Windows.
        base: PathBuf,
        /// `$CI_JOB_ID`, all ASCII digits.
        job_id: OsString,
    },
    /// `<base>/gruntwork-registry-<uid>` on Unix and `<base>\gruntwork-registry` on Windows,
    /// elsewhere.
    Local {
        /// The per-user base directory: the temp directory on Unix, `%LOCALAPPDATA%` on Windows.
        base: PathBuf,
    },
}

/// Why the cache cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    /// A variable the cache location needs is unset.
    #[error("{0} is unset")]
    Unset(&'static str),
    /// `CI_JOB_ID` would not name a single directory.
    #[error("CI_JOB_ID is not a number")]
    JobId,
    /// The registry host would not name a single file.
    #[error("registry host {0} cannot name a cache file")]
    HostName(String),
    /// A directory could not be resolved, created or inspected.
    #[error("using {}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The failure.
        #[source]
        source: io::Error,
    },
    /// Another process held the lock for the whole wait.
    #[error("{} is still locked after {wait:?}", path.display())]
    LockTimeout {
        /// The lock file.
        path: PathBuf,
        /// How long [`Cache::lock`] waited.
        wait: Duration,
    },
    /// A directory another user could tamper with.
    #[error("refusing to use {}: {reason}", path.display())]
    Unsafe {
        /// The cache directory.
        path: PathBuf,
        /// What makes it unsafe.
        reason: Unsafe,
    },
}

/// What makes a cache directory unsafe.
#[derive(Debug, thiserror::Error)]
pub enum Unsafe {
    /// It is a symlink, or a junction on Windows.
    #[error("it is a symlink")]
    Symlink,
    /// It is not a directory.
    #[error("it is not a directory")]
    NotDirectory,
    /// Another user owns it.
    #[cfg(unix)]
    #[error("it is owned by user id {owner}, not {uid}")]
    Owner {
        /// Its owner.
        owner: u32,
        /// The current user.
        uid: u32,
    },
    /// Its group or others can write to it.
    #[cfg(unix)]
    #[error("it is writable by its group or by others (mode {mode:#o})")]
    Writable {
        /// Its permission bits.
        mode: u32,
    },
    /// An untrusted user owns an ancestor.
    #[cfg(unix)]
    #[error("{} is owned by user id {owner}, who can replace anything in it", dir.display())]
    AncestorOwner {
        /// The ancestor.
        dir: PathBuf,
        /// Its owner.
        owner: u32,
    },
    /// An ancestor's group or others can replace its entries.
    #[cfg(unix)]
    #[error(
        "{} is writable by its group or by others and has no sticky bit (mode {mode:#o})",
        dir.display()
    )]
    AncestorWritable {
        /// The ancestor.
        dir: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
}

impl Location {
    /// Picks the location for the CI system `var` describes, if any.
    ///
    /// # Errors
    ///
    /// [`CacheError::Unset`] when the CI system's directory variable is unset, and
    /// [`CacheError::JobId`] when `CI_JOB_ID` is not ASCII digits.
    pub fn from_env(
        var: impl Fn(&str) -> Option<OsString>,
        base: PathBuf,
    ) -> Result<Self, CacheError> {
        let is_true = |name| var(name).is_some_and(|value| value == "true");
        if is_true("GITHUB_ACTIONS") {
            let runner_temp = var("RUNNER_TEMP").ok_or(CacheError::Unset("RUNNER_TEMP"))?;
            return Ok(Self::GitHub {
                runner_temp: runner_temp.into(),
            });
        }
        if is_true("GITLAB_CI") {
            let job_id = var("CI_JOB_ID").ok_or(CacheError::Unset("CI_JOB_ID"))?;
            let digits = job_id.as_encoded_bytes();
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Err(CacheError::JobId);
            }
            return Ok(Self::GitLab { base, job_id });
        }
        Ok(Self::Local { base })
    }
}

/// An exclusive lock on one registry's cache entry, released on drop.
#[derive(Debug)]
pub struct Lock {
    _file: File,
}

/// The cache directory. On Unix, only the current user can change it.
#[derive(Debug)]
pub struct Cache {
    dir: PathBuf,
}

impl Cache {
    /// Creates the cache directory if needed, then refuses a symlink, a junction or a
    /// non-directory, and on Unix one another user could tamper with.
    ///
    /// # Errors
    ///
    /// [`CacheError::Unsafe`] when it refuses the directory, or [`CacheError::Io`].
    pub fn open(location: &Location) -> Result<Self, CacheError> {
        Ok(Self {
            dir: open_dir(location)?,
        })
    }

    /// The cached token for `registry`, if it is usable at `now` and stays so for `margin`.
    ///
    /// A token that cannot be parsed or is no longer usable is a miss, to be replaced.
    ///
    /// # Errors
    ///
    /// [`CacheError::HostName`] or [`CacheError::Io`].
    pub fn read(
        &self,
        registry: &OsStr,
        now: u64,
        margin: u64,
    ) -> Result<Option<Token>, CacheError> {
        let path = self.token_path(registry)?;
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(io_error(&path, source)),
        };
        let mut jwt = Vec::new();
        file.take(MAX_TOKEN)
            .read_to_end(&mut jwt)
            .map_err(|source| io_error(&path, source))?;
        Ok(Token::parse(&jwt)
            .and_then(|token| token.check(now, margin))
            .ok())
    }

    /// Waits up to `wait` until no other process holds the lock for `registry`, then holds it
    /// until the returned [`Lock`] is dropped.
    ///
    /// # Errors
    ///
    /// [`CacheError::LockTimeout`], [`CacheError::HostName`] or [`CacheError::Io`].
    pub fn lock(&self, registry: &OsStr, wait: Duration) -> Result<Lock, CacheError> {
        let mut path = self.token_path(registry)?;
        path.set_extension("lock");
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        options.mode(unix::PRIVATE_FILE_MODE);
        let file = options
            .open(&path)
            .map_err(|source| io_error(&path, source))?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Lock { _file: file }),
                Err(TryLockError::WouldBlock) if start.elapsed() < wait => thread::sleep(LOCK_POLL),
                Err(TryLockError::WouldBlock) => {
                    return Err(CacheError::LockTimeout { path, wait });
                }
                Err(TryLockError::Error(source)) => return Err(io_error(&path, source)),
            }
        }
    }

    /// Replaces the cached token for `registry` atomically, even while others read it. On Unix,
    /// only its owner can read it.
    ///
    /// # Errors
    ///
    /// [`CacheError::HostName`] or [`CacheError::Io`].
    pub fn write(&self, registry: &OsStr, token: &Token) -> Result<(), CacheError> {
        let path = self.token_path(registry)?;
        let mut file =
            NamedTempFile::new_in(&self.dir).map_err(|source| io_error(&self.dir, source))?;
        file.write_all(token.as_str().as_bytes())
            .map_err(|source| io_error(file.path(), source))?;
        let mut temp = file.into_temp_path();
        fs::rename(&temp, &path).map_err(|source| io_error(&path, source))?;
        temp.disable_cleanup(true);
        Ok(())
    }

    /// `<host>.jwt`, with `:` as `+`, since on NTFS `host:port.jwt` names a stream of `host`.
    /// Refuses a host with a `+`, so no two hosts share a file.
    fn token_path(&self, registry: &OsStr) -> Result<PathBuf, CacheError> {
        let mut components = Path::new(registry).components();
        let (Some(Component::Normal(host)), None) = (components.next(), components.next()) else {
            return Err(host_name_error(registry));
        };
        let host = host
            .to_str()
            .filter(|host| !host.contains('+'))
            .ok_or_else(|| host_name_error(registry))?;
        Ok(self.dir.join(format!("{}.jwt", host.replace(':', "+"))))
    }
}

fn host_name_error(registry: &OsStr) -> CacheError {
    CacheError::HostName(registry.to_string_lossy().escape_debug().to_string())
}

fn io_error(path: &Path, source: io::Error) -> CacheError {
    CacheError::Io {
        path: path.to_owned(),
        source,
    }
}

fn unsafe_dir(path: &Path, reason: Unsafe) -> CacheError {
    CacheError::Unsafe {
        path: path.to_owned(),
        reason,
    }
}
