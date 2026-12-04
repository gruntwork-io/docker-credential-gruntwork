//! Owner and mode checks.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use super::{CacheError, Location, Unsafe, io_error, unsafe_dir};

pub(super) const PRIVATE_FILE_MODE: u32 = 0o600;
const PRIVATE_DIR_MODE: u32 = 0o700;
const GROUP_OR_OTHER_WRITABLE: u32 = 0o022;
const STICKY: u32 = 0o1000;
const PERMISSIONS: u32 = 0o7777;
const ROOT_UID: u32 = 0;
/// The owner the kernel shows for a user outside the current user namespace.
const OVERFLOW_UID: u32 = 65534;
const UID_MAP: &str = "/proc/self/uid_map";

/// Creates the cache directory if needed, then checks no other user can tamper with it.
pub(super) fn open_dir(location: &Location) -> Result<PathBuf, CacheError> {
    let uid = rustix::process::getuid().as_raw();
    let (parent, name, job_id) = match location {
        Location::GitHub { runner_temp } => (runner_temp, "gruntwork-registry".to_owned(), None),
        Location::GitLab { base, job_id } => {
            (base, format!("gruntwork-registry-{uid}"), Some(job_id))
        }
        Location::Local { base } => (base, format!("gruntwork-registry-{uid}"), None),
    };
    let parent = fs::canonicalize(parent).map_err(|source| io_error(parent, source))?;
    let runner_temp_owner = match location {
        Location::GitHub { .. } => Some(
            fs::metadata(&parent)
                .map_err(|source| io_error(&parent, source))?
                .uid(),
        ),
        Location::GitLab { .. } | Location::Local { .. } => None,
    };
    let mut dir = parent.join(name);
    let uid_map = read_uid_map()?;
    let trusted = trusted_owners(uid, uid_map.as_deref(), runner_temp_owner);
    check_ancestors(&dir, &trusted)?;
    create_private(&dir, uid)?;
    if let Some(job_id) = job_id {
        dir.push(job_id);
        create_private(&dir, uid)?;
    }
    Ok(dir)
}

/// The user namespace's uid map, absent outside Linux.
fn read_uid_map() -> Result<Option<String>, CacheError> {
    match fs::read_to_string(UID_MAP) {
        Ok(uid_map) => Ok(Some(uid_map)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(io_error(Path::new(UID_MAP), source)),
    }
}

/// The current user, root, the overflow user when `uid_map` leaves it unmapped, and the
/// owner of `$RUNNER_TEMP` in GitHub Actions.
fn trusted_owners(uid: u32, uid_map: Option<&str>, runner_temp_owner: Option<u32>) -> Vec<u32> {
    let mut owners = vec![uid, ROOT_UID];
    if uid_map.is_some_and(|uid_map| !overflow_uid_is_mapped(uid_map)) {
        owners.push(OVERFLOW_UID);
    }
    owners.extend(runner_temp_owner);
    owners
}

/// A line that does not parse counts as mapping it, so the overflow user stays untrusted.
fn overflow_uid_is_mapped(uid_map: &str) -> bool {
    uid_map.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace().map(str::parse::<u64>);
        let overflow = u64::from(OVERFLOW_UID);
        match (fields.next(), fields.next(), fields.next()) {
            (Some(Ok(inside)), Some(Ok(_)), Some(Ok(count))) => {
                inside <= overflow && overflow < inside.saturating_add(count)
            }
            _ => true,
        }
    })
}

fn check_ancestors(dir: &Path, trusted: &[u32]) -> Result<(), CacheError> {
    for ancestor in dir.ancestors().skip(1) {
        let meta = fs::symlink_metadata(ancestor).map_err(|source| io_error(ancestor, source))?;
        if !trusted.contains(&meta.uid()) {
            let reason = Unsafe::AncestorOwner {
                dir: ancestor.to_owned(),
                owner: meta.uid(),
            };
            return Err(unsafe_dir(dir, reason));
        }
        if meta.mode() & STICKY == 0 && meta.mode() & GROUP_OR_OTHER_WRITABLE != 0 {
            let reason = Unsafe::AncestorWritable {
                dir: ancestor.to_owned(),
                mode: meta.mode() & PERMISSIONS,
            };
            return Err(unsafe_dir(dir, reason));
        }
    }
    Ok(())
}

fn create_private(dir: &Path, uid: u32) -> Result<(), CacheError> {
    if let Err(err) = DirBuilder::new().mode(PRIVATE_DIR_MODE).create(dir)
        && err.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(io_error(dir, err));
    }
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    let reason = if meta.file_type().is_symlink() {
        Unsafe::Symlink
    } else if !meta.is_dir() {
        Unsafe::NotDirectory
    } else if meta.uid() != uid {
        Unsafe::Owner {
            owner: meta.uid(),
            uid,
        }
    } else if meta.mode() & GROUP_OR_OTHER_WRITABLE != 0 {
        Unsafe::Writable {
            mode: meta.mode() & PERMISSIONS,
        }
    } else {
        return Ok(());
    };
    Err(unsafe_dir(dir, reason))
}

#[cfg(test)]
mod tests {
    use super::trusted_owners;

    #[test]
    fn overflow_uid_is_trusted_only_when_the_uid_map_leaves_it_unmapped() {
        let base = [1000, 0];
        let with_overflow = [1000, 0, 65534];
        assert_eq!(trusted_owners(1000, None, None), base);
        assert_eq!(trusted_owners(1000, Some("0 0 4294967295\n"), None), base);
        assert_eq!(trusted_owners(1000, Some("65534 1000 1\n"), None), base);
        assert_eq!(trusted_owners(1000, Some("garbage\n"), None), base);
        assert_eq!(
            trusted_owners(1000, Some("0 1000 1\n"), None),
            with_overflow
        );
        assert_eq!(
            trusted_owners(1000, Some("0 100000 65534\n"), None),
            with_overflow
        );
        assert_eq!(trusted_owners(1000, Some(""), None), with_overflow);
    }

    #[test]
    fn runner_temp_owner_is_trusted() {
        assert_eq!(trusted_owners(0, None, Some(1001)), [0, 0, 1001]);
    }
}
