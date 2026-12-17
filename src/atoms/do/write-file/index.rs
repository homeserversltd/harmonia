pub(crate) mod place;
pub(crate) mod source_shelf;

use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::projectio;
use crate::atoms::r#do::InvocationKey;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ARTIFACT_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A failed restore retains its created inode for separately authorized cleanup.
pub(crate) struct RestoreAtError {
    pub error: String,
    pub created: Option<fs::File>,
}

/// Restore into a vacant leaf. A failure never unlinks the created inode.
pub(crate) fn restore_at_checked(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    directory: &fs::File,
    name: &std::ffi::OsStr,
    path: &Path,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: &[(Vec<u8>, Vec<u8>)],
) -> Result<fs::File, RestoreAtError> {
    let _ = invocation;
    projectio::check_at_parent(directory, name, path)
        .map_err(|e| RestoreAtError { error: e.to_string(), created: None })?;
    let file = projectio::act_at_create_new_without_cleanup(&authorization, directory, name, 0o600, Some(path))
        .map_err(|e| RestoreAtError { error: e.to_string(), created: None })?;
    let result = (|| -> std::io::Result<()> {
        projectio::check_at_identity(directory, name, &file, path)?;
        projectio::act_fd_write(&authorization, &file, bytes, Some(path))?;
        projectio::act_fd_owner(&authorization, &file, uid, gid, Some(path))?;
        projectio::act_fd_xattrs(&authorization, &file, xattrs, Some(path))?;
        projectio::act_fd_mode(&authorization, &file, mode, Some(path))?;
        let mut expected = xattrs.to_vec();
        expected.sort();
        if projectio::list_fd_xattrs(&file)? != expected {
            return Err(std::io::Error::other("restore-xattrs-changed-after-mode"));
        }
        file.sync_all()?;
        projectio::check_at_identity(directory, name, &file, path)?;
        directory.sync_all()?;
        Ok(())
    })();
    match result {
        Ok(()) => Ok(file),
        Err(error) => Err(RestoreAtError { error: error.to_string(), created: Some(file) }),
    }
}

/// Place already-verified artifact bytes using the comparison gate's capabilities.
pub(crate) fn place_verified_artifact(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    destination: &Path,
    bytes: &[u8],
    staging: Option<(&Path, &Path)>,
    scratch_destination: bool,
) -> Result<(), String> {
    let _ = invocation;
    let authorization = &authorization;
    let parent = destination
        .parent()
        .ok_or("fetch-artifact-destination-parent-missing")?;
    let absent = || format!("fetch-artifact-destination-parent-absent {}; birth places the parent", parent.display());
    let within_staging = staging.and_then(|(source, root)| parent.strip_prefix(root).ok().map(|relative| (source, relative)));
    let is_scratch = scratch_destination || within_staging.is_some();
    if let Some((source, relative)) = within_staging {
        // Inspect existing as well as absent components: exists() follows
        // symlinks and must not turn a Release seat into an outside write.
        if relative.components().any(|c| !matches!(c, Component::Normal(_)))
            || !fs::symlink_metadata(source).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            || !fs::canonicalize(source).is_ok_and(|path| path == source) {
            return Err(absent());
        }
        let mut path = source.to_path_buf();
        for component in Path::new("target/harmonia-release").components().chain(relative.components()) {
            path.push(component.as_os_str());
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {},
                Ok(_) => return Err(format!("fetch-artifact-staging-path-invalid {}", path.display())),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    projectio::act_scratch_make_dir(authorization, &path).map_err(|e| format!("fetch-artifact-staging-create-failed {}: {e}", path.display()))?;
                }
                Err(err) => return Err(format!("fetch-artifact-staging-stat-failed {}: {err}", path.display())),
            }
        }
    } else if !parent.exists() {
        return Err(absent());
    }
    if !is_scratch {
        let metadata = match fs::symlink_metadata(destination) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!("fetch-artifact-destination-absent {}; birth places the destination", destination.display()));
            }
            Err(error) => return Err(format!("fetch-artifact-destination-stat-failed {}: {error}", destination.display())),
        };
        return projectio::act_strike(authorization, destination, bytes, 0o755, metadata.uid(), metadata.gid())
            .map(|_| ())
            .map_err(|error| format!("fetch-artifact-rename-failed: {error}"));
    }
    let name = destination
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("fetch-artifact-destination-invalid")?;
    let temporary = parent.join(format!(
        ".{name}.fetch-{}-{}",
        std::process::id(),
        ARTIFACT_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        projectio::act_scratch_write_new(authorization, &temporary, bytes, 0o755)
            .map_err(|e| format!("fetch-artifact-temp-write-failed: {e}"))?;
        projectio::act_rename(authorization, &temporary, destination, true, is_scratch)
            .map_err(|e| format!("fetch-artifact-rename-failed: {e}"))?;
        projectio::act_sync(authorization, parent)
            .map_err(|e| format!("fetch-artifact-parent-sync-failed: {e}"))
    })();
    if result.is_err() {
        let _ = projectio::act_scratch_remove(authorization, &temporary);
    }
    result
}

pub(crate) struct FileWriteOptions<'a> {
    pub write_bytes: bool,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub backup_to: Option<&'a Path>,
}

pub(crate) struct FileWriteResult {
    pub backed_up: Option<PathBuf>,
}

pub(crate) fn file_write(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    path: &Path,
    bytes: &[u8],
    options: FileWriteOptions<'_>,
) -> Result<FileWriteResult, String> {
    let backed_up = if let Some(backup) = options.backup_to {
        if let Some(parent) = backup.parent() {
            projectio::act_make_dir(authorization, parent).map_err(|error| {
                format!("file-write-backup-parent-create-failed {}: {error}", parent.display())
            })?;
        }
        projectio::act_copy(authorization, path, backup, None, None, None).map_err(|error| {
            format!("file-write-backup-failed {} -> {}: {error}", path.display(), backup.display())
        })?;
        Some(backup.to_path_buf())
    } else {
        None
    };
    if options.write_bytes {
        put(authorization, path, bytes, options.mode, options.uid, options.gid)
            .map_err(|error| format!("file-write-promote-failed {}: {error}", path.display()))?;
    } else {
        if let Some(mode) = options.mode {
            projectio::act_mode(authorization, path, mode)
                .map_err(|error| format!("file-write-mode-set-failed {}: {error}", path.display()))?;
        }
        if options.uid.is_some() || options.gid.is_some() {
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|error| format!("file-write-owner-set-failed {}: {error}", path.display()))?;
            if metadata.file_type().is_symlink() {
                return Err(format!("file-write-owner-set-failed {}: symlink target refused", path.display()));
            }
            projectio::act_owner(authorization, path, options.uid.unwrap_or(!0), options.gid.unwrap_or(!0))
                .map_err(|error| format!("file-write-owner-set-failed {}: {error}", path.display()))?;
        }
    }
    let _ = invocation;
    Ok(FileWriteResult { backed_up })
}

// act_put preserves existing metadata when unnamed; an absent file used to be
// created with 0666 under the service's 022 umask.
fn put(
    authorization: &ActionAuthorization,
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
) -> std::io::Result<()> {
    let mode = match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(mode.unwrap_or(0o644)),
        _ => mode,
    };
    projectio::act_put(authorization, path, bytes, mode, uid, gid)
}

/// Stage bytes for a caller-owned scratch name without recording that name.
pub(crate) fn file_write_scratch(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| format!("file-write-parent-missing {}", path.display()))?;
    let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("file");
    let temp = parent.join(format!(".{name}.harmonia-atom-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()));
    let result = (|| {
        projectio::act_scratch_write_new(authorization, &temp, bytes, mode.unwrap_or(0o644))
            .map_err(|error| format!("file-write-temp-write-failed {}: {error}", temp.display()))?;
        projectio::act_rename(authorization, &temp, path, true, true)
            .map_err(|error| format!("file-write-promote-failed {} -> {}: {error}", temp.display(), path.display()))?;
        projectio::act_sync(authorization, parent)
            .map_err(|error| format!("file-write-parent-sync-failed {}: {error}", parent.display()))
    })();
    if result.is_err() {
        let _ = projectio::act_scratch_remove(authorization, &temp);
    }
    let _ = invocation;
    result
}

/// Authorized managed-file transactional writer. The comparison kernel supplies
/// both capabilities; dry-run paths never enter this function.
pub(crate) fn atomic_write_bytes_with_ownership(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    target: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), String> {
    let _ = invocation;
    put(authorization, target, bytes, mode, uid, gid)
        .map_err(|error| format!("files-atomic-promote-failed {}: {error}", target.display()))
}
#[allow(dead_code)]
pub(crate) fn owner_create_new_at(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::projectio::OwnerAcceptance,
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    mode: u32,
    path: Option<&std::path::Path>,
) -> std::io::Result<std::fs::File> {
    let _ = (authorization, invocation);
    crate::atoms::projectio::act_at_create_new(witness, dir, name, mode, path)
}

#[allow(dead_code)]
pub(crate) fn owner_fd_write(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::projectio::OwnerAcceptance,
    fd: &std::fs::File,
    bytes: &[u8],
    path: Option<&std::path::Path>,
) -> std::io::Result<()> {
    let _ = (authorization, invocation);
    crate::atoms::projectio::act_fd_write(witness, fd, bytes, path)
}

#[allow(dead_code)]
pub(crate) fn owner_strike(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    request: crate::atoms::projectio::Request<'_>,
) -> Result<crate::atoms::projectio::Receipt, String> {
    let _ = (authorization, invocation);
    crate::atoms::projectio::strike(request)
}

#[allow(dead_code)]
pub(crate) fn put_with_metadata(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    target: &std::path::Path,
    bytes: &[u8],
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::projectio::act_put(&authorization, target, bytes, mode, uid, gid)
}

#[allow(dead_code)]
pub(crate) fn sync_path(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    path: &std::path::Path,
) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::projectio::act_sync(&authorization, path)
}
