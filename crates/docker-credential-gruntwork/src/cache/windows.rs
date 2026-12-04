//! The cache directory inherits its parent's ACL.

use std::fs::{self, DirBuilder};
use std::io;
use std::path::{Path, PathBuf};

use super::{CacheError, Location, Unsafe, io_error, unsafe_dir};

/// Creates the cache directory if needed, then checks it is a directory, not a symlink or a
/// junction.
pub(super) fn open_dir(location: &Location) -> Result<PathBuf, CacheError> {
    let (parent, job_id) = match location {
        Location::GitHub { runner_temp } => (runner_temp, None),
        Location::GitLab { base, job_id } => (base, Some(job_id)),
        Location::Local { base } => (base, None),
    };
    let mut dir = parent.join("gruntwork-registry");
    create_dir(&dir)?;
    if let Some(job_id) = job_id {
        dir.push(job_id);
        create_dir(&dir)?;
    }
    Ok(dir)
}

fn create_dir(dir: &Path) -> Result<(), CacheError> {
    if let Err(err) = DirBuilder::new().create(dir)
        && err.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(io_error(dir, err));
    }
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    let reason = if meta.file_type().is_symlink() {
        Unsafe::Symlink
    } else if !meta.is_dir() {
        Unsafe::NotDirectory
    } else {
        return Ok(());
    };
    Err(unsafe_dir(dir, reason))
}
