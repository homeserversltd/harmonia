//! Recovery copies belong to an engine-locked owner run, never to observation.
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use crate::ledger::{self, CompletionDisposition};

pub(super) fn refuse_household_config(target: &Path, opened: Option<&Metadata>) -> Result<(), String> {
    const HOUSEHOLD: &str = "/etc/appliance/config.json";
    const REFUSED: &str = "interactable-household-config-disk-backup-refused";
    if target == Path::new(HOUSEHOLD) {
        return Err(REFUSED.into());
    }
    let household = match fs::metadata(HOUSEHOLD) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("interactable-household-config-stat-failed: {error}")),
    };
    let target = match opened {
        Some(metadata) => (metadata.dev(), metadata.ino()),
        None => match fs::metadata(target) {
            Ok(metadata) => (metadata.dev(), metadata.ino()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("interactable-backup-target-stat-failed: {error}")),
        },
    };
    if target == (household.dev(), household.ino()) {
        return Err(REFUSED.into());
    }
    Ok(())
}

fn backup_root(state_path: &Path) -> PathBuf {
    state_path.parent().unwrap_or_else(|| Path::new(".")).join("interactables-backups")
}

fn directory(path: &Path) -> io::Result<Option<File>> {
    match OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(dir) => Ok(Some(dir)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn held_directory(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn valid_id(id: &str) -> bool {
    let mut components = Path::new(id).components();
    matches!(components.next(), Some(Component::Normal(part)) if part == id)
        && components.next().is_none()
}

fn retire_directory(root: &File, id: &str) -> io::Result<()> {
    if !valid_id(id) {
        return Err(io::Error::other("invalid backup proposal ID"));
    }
    let path = held_directory(root).join(id);
    let Some(dir) = directory(&path)? else { return Ok(()) };
    let dir_meta = dir.metadata()?;
    let root_meta = root.metadata()?;
    if dir_meta.dev() != root_meta.dev() || dir_meta.uid() != root_meta.uid() {
        return Err(io::Error::other("backup directory outside engine custody"));
    }
    let anchored = held_directory(&dir);
    // Only the flat, stamped recovery files produced by this band are owned
    // here. Never traverse nested directories, links, or mount boundaries.
    let mut files = Vec::new();
    for entry in fs::read_dir(&anchored)? {
        let entry = entry?;
        let name = entry.file_name();
        let stamped = name.as_bytes().splitn(2, |&b| b == b'-').next()
            .is_some_and(|stamp| !stamp.is_empty() && stamp.iter().all(u8::is_ascii_digit));
        let file = entry.metadata()?;
        if !stamped || !name.as_bytes().contains(&b'-') || !file.is_file() || file.dev() != dir_meta.dev() {
            return Err(io::Error::other("unexpected interactable backup entry"));
        }
        files.push(name);
    }
    for name in files {
        fs::remove_file(anchored.join(name))?;
    }
    let named = fs::symlink_metadata(&path)?;
    if (named.dev(), named.ino()) != (dir_meta.dev(), dir_meta.ino()) {
        return Err(io::Error::other("backup directory identity changed"));
    }
    fs::remove_dir(&path)?;
    root.sync_all()
}

/// Call only after verified readback, continuation and durable Yes settlement,
/// while still holding engine-run.lock.
pub(super) fn retire_completed(state_path: &Path, id: &str) -> Result<(), String> {
    let action = || -> io::Result<()> {
        if let Some(root) = directory(&backup_root(state_path))? {
            retire_directory(&root, id)?;
        }
        Ok(())
    };
    action().map_err(|error| format!("interactable-backup-retirement-failed: {error}"))
}

/// A completed application proves settlement; absence from the feed alone,
/// a superseded offer, and an already-true response do not. A pending row
/// also rules out deletion if the ID has since been reminted.
pub(super) fn sweep_settled(state_path: &Path, connection: &rusqlite::Connection) -> Result<(), String> {
    let diagnostic = |error: io::Error| format!("interactable-backup-sweep-failed: {error}");
    let Some(root) = directory(&backup_root(state_path)).map_err(diagnostic)? else { return Ok(()) };
    for entry in fs::read_dir(held_directory(&root)).map_err(diagnostic)? {
        let entry = entry.map_err(diagnostic)?;
        if !entry.file_type().map_err(diagnostic)?.is_dir() { continue; }
        let name = entry.file_name();
        let Some(id) = name.to_str().filter(|id| valid_id(id)) else { continue };
        let settled = ledger::load_completion_deed_on(connection, id)?
            .is_some_and(|deed| matches!(deed.disposition, CompletionDisposition::Applied));
        if settled && ledger::load_proposal_on(connection, id)?.is_none() {
            retire_directory(&root, id).map_err(diagnostic)?;
        }
    }
    Ok(())
}
