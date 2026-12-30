//! Retirement of binary preimages from the fixed update receipts, not rollback shadows.

use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}};
use std::path::{Path, PathBuf};

use crate::atoms::attest::{
    convergence_receipts::{is_latest_convergence_slot, read_regular_json, HOME_CONSOLE_UPDATE_RECEIPT_LATEST,
        HOME_SERVER_UPDATE_RECEIPT_LATEST, HOMETV_UPDATE_RECEIPT_LATEST, UPDATE_RECEIPT_LATEST},
    engine_at_unlink,
};

pub(super) fn retire_after_close(receipt_dir: &Path, clean_close: Option<&serde_json::Value>) -> Result<(), String> {
    if !is_latest_convergence_slot(receipt_dir)
        || !clean_close.is_some_and(|receipt| {
            crate::receipts::is_current_run_receipt(receipt)
                && receipt["ok"].as_bool() == Some(true)
                && receipt.pointer("/final_receipt/converged").and_then(serde_json::Value::as_bool) == Some(true)
        })
    {
        return Ok(());
    }
    // A shadow close can return without deleting a record when recovery is still owed.
    if crate::ledger::rollback_read()?.is_some() {
        return Ok(());
    }
    if !retire_slot(receipt_dir, true)? || crate::bands::renew_self::self_update_reexec_guard_active() {
        return Ok(());
    }
    // The apply holds the engine lock and the current receipt lock. A sibling
    // may still be in use by a reporting press; never block on its lock or
    // use the current slot's handoff as evidence for it.
    let mut first_error = None;
    for sibling in [UPDATE_RECEIPT_LATEST, HOME_SERVER_UPDATE_RECEIPT_LATEST,
        HOME_CONSOLE_UPDATE_RECEIPT_LATEST, HOMETV_UPDATE_RECEIPT_LATEST].map(Path::new)
    {
        if sibling != receipt_dir {
            if let Err(error) = retire_slot(sibling, false) {
                first_error.get_or_insert(error);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn retire_slot(receipt_dir: &Path, current: bool) -> Result<bool, String> {
    let io_error = |error: io::Error| format!("{}: {error}", receipt_dir.display());
    let canonical = match fs::canonicalize(receipt_dir) {
        Ok(path) => path,
        Err(error) if !current && error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(io_error(error)),
    };
    if canonical != receipt_dir {
        return Err("update receipt directory is not canonical".into());
    }
    let root = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(receipt_dir).map_err(io_error)?;
    if !current && unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == ErrorKind::WouldBlock { Ok(false) } else { Err(io_error(error)) };
    }
    let preflight_path = receipt_dir.join("engine-preflight");
    let preflight = child_dir(&root, OsStr::new("engine-preflight")).map_err(io_error)?;
    if read_regular_json(&preflight_path.join("run.json"))?
        .is_some_and(|receipt| receipt["old_engine_preserved"].as_bool() == Some(false))
        || !crate::bands::renew_self::close_handoff_for_backup_retirement(&preflight_path, !current)?
    {
        return Ok(false);
    }
    if let Some(preflight) = preflight {
        retire_in(&preflight, &preflight_path).map_err(io_error)?;
    }
    if let Some(modules) = child_dir(&root, OsStr::new("modules")).map_err(io_error)? {
        for entry in fs::read_dir(fd_path(&modules)).map_err(io_error)? {
            let entry = entry.map_err(io_error)?;
            if !entry.file_type().map_err(io_error)?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            if let Some(module) = child_dir(&modules, &name).map_err(io_error)? {
                retire_in(&module, &receipt_dir.join("modules").join(&name)).map_err(io_error)?;
            }
        }
    }
    Ok(true)
}

fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn child_dir(parent: &File, name: &OsStr) -> io::Result<Option<File>> {
    let name = CString::new(name.as_bytes()).map_err(|error| io::Error::new(ErrorKind::InvalidInput, error))?;
    let fd = unsafe {
        libc::openat(parent.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    };
    if fd >= 0 {
        return Ok(Some(unsafe { File::from_raw_fd(fd) }));
    }
    let error = io::Error::last_os_error();
    if error.kind() == ErrorKind::NotFound { Ok(None) } else { Err(error) }
}

fn retire_in(parent: &File, path: &Path) -> io::Result<()> {
    let name = OsStr::new("backups");
    let Some(backups) = child_dir(parent, name)? else { return Ok(()); };
    let backup_path = path.join(name);
    let held_path = fd_path(&backups);
    for entry in fs::read_dir(&held_path)? {
        let leaf = entry?.file_name();
        let bytes = leaf.as_bytes();
        let has_suffix = bytes.strip_prefix(b"prior-binary.").is_some_and(|suffix| !suffix.is_empty());
        if bytes != b"prior-binary" && bytes != b"prior-staged-binary" && !has_suffix {
            continue;
        }
        match fs::symlink_metadata(held_path.join(&leaf)) {
            Ok(metadata) if metadata.is_file() => {
                engine_at_unlink(&backups, &leaf, false, Some(&backup_path.join(&leaf)))?;
            }
            Ok(_) => (),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    let held = backups.metadata()?;
    let named = fs::symlink_metadata(fd_path(parent).join(name))?;
    if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        return Err(io::Error::other("backup directory changed during retirement"));
    }
    match engine_at_unlink(parent, name, true, Some(&backup_path)) {
        Err(error) if matches!(error.kind(), ErrorKind::DirectoryNotEmpty | ErrorKind::NotFound) => Ok(()),
        result => result,
    }
}
