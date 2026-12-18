//! One-call receipt custody: redact, serialize locally, then forward the same redacted value.
pub(crate) mod ledger_store;
#[path = "ruyi.rs"]
pub(crate) mod ruyi;

pub(crate) trait EngineDirectorySync {
    fn sync_engine_directory(&self) -> std::io::Result<()>;
}

impl EngineDirectorySync for std::fs::File {
    fn sync_engine_directory(&self) -> std::io::Result<()> { self.sync_all() }
}
impl EngineDirectorySync for std::path::Path {
    fn sync_engine_directory(&self) -> std::io::Result<()> { sync_engine_path(self) }
}
impl EngineDirectorySync for std::path::PathBuf {
    fn sync_engine_directory(&self) -> std::io::Result<()> { sync_engine_path(self.as_path()) }
}

pub(crate) fn sync_engine_dir<T: EngineDirectorySync + ?Sized>(directory: &T) -> std::io::Result<()> {
    directory.sync_engine_directory()
}

pub(crate) fn sync_engine_file(file: &std::fs::File) -> std::io::Result<()> {
    file.sync_all()
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct StateReceipt {
    pub struck_bytes: Vec<u8>,
    pub struck_sha256: String,
    pub before_sha256: String,
    pub target_sha256: String,
    pub readback_sha256: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Persist engine-private state atomically and receipt its readback.
pub(crate) fn write_state_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<StateReceipt, String> {
    use std::io::Read;

    fn read_state(path: &Path) -> Result<(Vec<u8>, fs::Metadata), String> {
        let mut file = OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path).map_err(|e| format!("state-read {}: {e}", path.display()))?;
        let metadata = file.metadata().map_err(|e| format!("state-stat {}: {e}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!("projectio-target-not-regular-file {}", path.display()));
        }
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).map_err(|e| format!("state-read {}: {e}", path.display()))?;
        Ok((contents, metadata))
    }

    engine_check_path(path, false).map_err(|e| e.to_string())?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    ensure_engine_dir(parent).map_err(|e| format!("state-directory {}: {e}", parent.display()))?;
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            let (contents, opened) = read_state(path)?;
            if file_identity(&metadata) != file_identity(&opened) {
                return Err(format!("state-target-changed {}", path.display()));
            }
            Some((contents, opened))
        }
        Ok(_) => return Err(format!("projectio-target-not-regular-file {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("state-stat {}: {error}", path.display())),
    };
    match &before {
        Some((_, metadata)) => put_engine_file_owned(path, bytes, metadata.mode() & 0o7777, metadata.uid(), metadata.gid()),
        None => put_engine_file(path, bytes, 0o644),
    }.map_err(|e| format!("state-write {}: {e}", path.display()))?;
    engine_check_path(path, false).map_err(|e| e.to_string())?;
    let (readback, metadata) = read_state(path)?;
    if readback != bytes {
        return Err(format!("state-readback-mismatch {}", path.display()));
    }
    if let Some((_, original)) = &before {
        if metadata.mode() & 0o7777 != original.mode() & 0o7777
            || metadata.uid() != original.uid() || metadata.gid() != original.gid() {
            return Err(format!("state-readback-metadata-mismatch {}", path.display()));
        }
    } else if metadata.mode() & 0o7777 != 0o644 {
        return Err(format!("state-readback-metadata-mismatch {}", path.display()));
    }
    let readback_sha256 = super::file_sha256(&readback);
    Ok(StateReceipt {
        struck_bytes: bytes.to_vec(),
        struck_sha256: super::file_sha256(bytes),
        before_sha256: before.as_ref().map(|(contents, _)| super::file_sha256(contents)).unwrap_or_default(),
        target_sha256: readback_sha256.clone(),
        readback_sha256,
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
    })
}

#[path = "change_unit.rs"]
pub(crate) mod change_unit;
#[path = "build_crate.rs"]
pub(crate) mod build_crate;
#[path = "fetch_artifact.rs"]
pub(crate) mod fetch_artifact;
#[path = "build_venv.rs"]
pub(crate) mod build_venv;

#[path = "check_health.rs"]
pub(crate) mod check_health;
#[path = "config_plane.rs"]
pub(crate) mod config_plane;
#[path = "convergence-receipts.rs"]
pub(crate) mod convergence_receipts;
#[path = "pull_repo.rs"]
pub(crate) mod pull_repo;
#[path = "hyalos.rs"]
pub(crate) mod hyalos;
pub(crate) use config_plane::{
    ConfigPlaneCategory, ConfigPlaneDisposition, ConfigPlaneWitness,
};
#[path = "install_package.rs"]
pub(crate) mod install_package;
#[path = "make_link.rs"]
pub(crate) mod make_link;
#[path = "remove_file.rs"]
pub(crate) mod remove_file;
#[path = "build_aur_pinned.rs"]
pub(crate) mod build_aur_pinned;
#[path = "install_aur.rs"]
pub(crate) mod install_aur;
#[path = "install_aur_pinned.rs"]
pub(crate) mod install_aur_pinned;
#[path = "replace_process.rs"]
pub(crate) mod replace_process;
#[path = "set_clock.rs"]
pub(crate) mod set_clock;
#[path = "write_file.rs"]
pub(crate) mod write_file;
use super::Receipt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use sha2::{Digest, Sha256};

// Ephemeral scratch mutations retain their original lexical and readback checks.
use std::os::unix::fs::MetadataExt;
use std::io::Write;

fn scratch_check_path(path: &Path) -> std::io::Result<()> {
    if path.components().any(|part| part == std::path::Component::ParentDir) {
        return Err(std::io::Error::other(format!("projectio-path-dotdot-refused {}", path.display())));
    }
    Ok(())
}

fn scratch_mismatch(act: &str, path: &Path) -> std::io::Error {
    std::io::Error::other(format!("projectio-readback-{act}-mismatch {}", path.display()))
}

fn scratch_component(name: &std::ffi::OsStr) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "projectio-invalid-component"));
    }
    std::ffi::CString::new(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}
#[allow(dead_code)]
pub(crate) fn scratch_symlink(text: &Path, path: &Path) -> std::io::Result<()> {
    scratch_check_path(path)?; std::os::unix::fs::symlink(text, path)?;
    if !fs::read_link(path).is_ok_and(|actual| actual == text) { return Err(scratch_mismatch("scratch-symlink", path)); }
    Ok(())
}
#[allow(dead_code)]
pub(crate) fn scratch_temp_dir(parent: &Path, prefix: &std::ffi::OsStr) -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    scratch_check_path(parent)?; let _ = scratch_component(prefix)?;
    let mut leaf = prefix.as_bytes().to_vec(); leaf.extend_from_slice(b"XXXXXX");
    let template = parent.join(std::ffi::OsString::from_vec(leaf)); scratch_check_path(&template)?;
    let mut bytes = std::ffi::CString::new(template.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?.into_bytes_with_nul();
    if unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) }.is_null() { return Err(std::io::Error::last_os_error()); }
    bytes.pop(); let made = std::path::PathBuf::from(std::ffi::OsString::from_vec(bytes));
    let meta = fs::symlink_metadata(&made)?;
    if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 { return Err(scratch_mismatch("scratch-temp-dir", &made)); }
    Ok(made)
}

// Create each missing rung separately and return the rungs created.
fn scratch_directories(path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    scratch_check_path(path)?;
    if path.as_os_str().is_empty() { return Ok(Vec::new()); }
    let mut missing = Vec::new();
    for p in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match fs::metadata(p) {
            Ok(m) if m.is_dir() => break,
            Ok(_) => return Err(std::io::Error::new(std::io::ErrorKind::NotADirectory, "projectio-parent-not-directory")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing.push(p.to_path_buf()),
            Err(e) => return Err(e),
        }
    }
    let mut made = Vec::new();
    for p in missing.iter().rev() {
        match fs::create_dir(p) {
            Ok(()) => {
                made.push(p.clone());
                if !fs::metadata(p).is_ok_and(|m| m.is_dir()) { return Err(scratch_mismatch("make-dir", p)); }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && fs::metadata(p).is_ok_and(|m| m.is_dir()) => {},
            Err(e) => return Err(e),
        }
    }
    if !fs::metadata(path).is_ok_and(|m| m.is_dir()) { return Err(scratch_mismatch("make-dir", path)); }
    Ok(made)
}

#[allow(dead_code)]
pub(crate) fn scratch_make_dir(path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    scratch_directories(path)
}
pub(crate) fn scratch_make_dir_new(path: &Path) -> std::io::Result<()> {
    scratch_check_path(path)?; fs::create_dir(path)?;
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) { return Err(scratch_mismatch("make-dir", path)); }
    Ok(())
}
fn scratch_set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    scratch_check_path(path)?;
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() { return Err(std::io::Error::other(format!("projectio-mode-symlink-refused {}", path.display()))); }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    if !fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.mode() & 0o7777 == mode & 0o7777) { return Err(scratch_mismatch("mode", path)); }
    Ok(())
}
#[allow(dead_code)]
pub(crate) fn scratch_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    scratch_set_mode(path, mode)
}
pub(crate) fn scratch_chown(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    scratch_check_path(path)?;
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() { return Err(std::io::Error::other(format!("projectio-owner-symlink-refused {}", path.display()))); }
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    if unsafe { libc::lchown(c.as_ptr(), uid, gid) } != 0 { return Err(std::io::Error::last_os_error()); }
    if !fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && (uid == !0 || m.uid() == uid) && (gid == !0 || m.gid() == gid)) { return Err(scratch_mismatch("owner", path)); }
    Ok(())
}
pub(crate) fn scratch_write_new(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    scratch_check_path(path)?;
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?; f.set_permissions(fs::Permissions::from_mode(mode))?; f.sync_all()?;
    if !scratch_file_readback(path, bytes, mode) { return Err(scratch_mismatch("write", path)); }
    Ok(())
}

/// Copy a regular source to a newly published, verified scratch inode.
pub(crate) fn scratch_copy(source: &Path, target: &Path, mode: Option<u32>) -> std::io::Result<()> {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;

    fn read_regular(path: &Path) -> std::io::Result<(Vec<u8>, fs::Metadata)> {
        scratch_check_path(path)?;
        let mut file = OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() { return Err(std::io::Error::other("projectio-source-not-regular")); }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok((bytes, metadata))
    }

    scratch_check_path(source)?;
    scratch_check_path(target)?;
    let (bytes, source_metadata) = read_regular(source)?;
    let mode = mode.unwrap_or(source_metadata.mode() & 0o7777);
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("target");
    let mut temporary = None;
    for sequence in 0..1000u32 {
        let path = parent.join(format!(".projectio-{}-{sequence}-{name}", std::process::id()));
        match OpenOptions::new().write(true).read(true).create_new(true).open(&path) {
            Ok(file) => { temporary = Some((file, path)); break; }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(std::io::Error::other(format!("projectio-temp-create {}: {error}", path.display()))),
        }
    }
    let (mut file, path) = temporary.ok_or_else(|| std::io::Error::other(format!("projectio-temp-create-exhausted {}", parent.display())))?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        let staged = file.metadata()?;
        let from = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let to = std::ffi::CString::new(target.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        #[cfg(target_os = "linux")]
        let rc = unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE) };
        #[cfg(not(target_os = "linux"))]
        let rc = { let _ = (from, to); -1 };
        if rc != 0 { return Err(std::io::Error::last_os_error()); }
        File::open(parent)?.sync_all()?;
        let (actual, metadata) = read_regular(target)?;
        if actual != bytes || (metadata.dev(), metadata.ino()) != (staged.dev(), staged.ino())
            || metadata.mode() & 0o7777 != mode & 0o7777 {
            return Err(scratch_mismatch("put", target));
        }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&path); }
    result
}
fn scratch_file_readback(path: &Path, bytes: &[u8], mode: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o7777 == mode & 0o7777)
        && fs::read(path).is_ok_and(|b| b == bytes)
}
fn scratch_remove_act(path: &Path, kind: u8) -> std::io::Result<()> {
    scratch_check_path(path)?;
    let result = match kind {
        0 => fs::remove_file(path),
        1 => fs::remove_dir(path),
        _ => { let m = fs::symlink_metadata(path)?; if m.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) } },
    };
    result?;
    if !matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) { return Err(scratch_mismatch("remove", path)); }
    Ok(())
}
pub(crate) fn scratch_remove(path: &Path) -> std::io::Result<()> { scratch_remove_act(path, 0) }
pub(crate) fn scratch_remove_dir(path: &Path) -> std::io::Result<()> { scratch_remove_act(path, 1) }
#[allow(dead_code)]
pub(crate) fn scratch_remove_tree(path: &Path) -> std::io::Result<()> { scratch_remove_act(path, 2) }

// Engine-private state is not an appliance projection. Keep its durable writes
// in the attestation engine, without acquiring a Do capability.
fn engine_check_path(path: &Path, allow_leaf_symlink: bool) -> std::io::Result<()> {
    use std::path::{Component, PathBuf};
    let mut current = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            return Err(std::io::Error::other(format!("projectio-path-dotdot-refused {}", path.display())));
        }
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink()
                && !(allow_leaf_symlink && current == path) => {
                return Err(std::io::Error::other(format!("engine-path-symlink-refused {}", current.display())));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn ensure_engine_dir(path: &Path) -> std::io::Result<()> {
    engine_check_path(path, false)?;
    if path.as_os_str().is_empty() { return Ok(()); }
    let mut missing = Vec::new();
    for part in path.ancestors().filter(|part| !part.as_os_str().is_empty()) {
        match fs::symlink_metadata(part) {
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => return Err(std::io::Error::new(std::io::ErrorKind::NotADirectory, "projectio-parent-not-directory")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing.push(part.to_path_buf()),
            Err(error) => return Err(error),
        }
    }
    for part in missing.iter().rev() {
        match fs::create_dir(part) {
            Ok(()) => crate::atoms::touch::record_made_directory(part, "self"),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(part).is_ok_and(|m| m.is_dir()) => {},
            Err(error) => return Err(error),
        }
        if !fs::symlink_metadata(part).is_ok_and(|m| m.is_dir()) {
            return Err(std::io::Error::other(format!("projectio-readback-make-dir-mismatch {}", part.display())));
        }
    }
    Ok(())
}

pub(crate) fn open_engine_lock(path: &Path) -> std::io::Result<File> {
    engine_check_path(path, false)?;
    let (file, created) = match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => (file, true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (
            OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(path)?, false,
        ),
        Err(error) => return Err(error),
    };
    if created { crate::atoms::touch::record_lane(path, "self"); }
    let opened = file.metadata()?;
    if !opened.is_file() || !fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && file_identity(&m) == file_identity(&opened)) {
        return Err(scratch_mismatch("lock", path));
    }
    Ok(file)
}

pub(crate) fn ensure_engine_mode_if_needed(path: &Path, mode: u32) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "harmonia-state-mode-observe-failed")?;
    if metadata.file_type().is_symlink() { return Err("harmonia-state-symlink-refused".into()); }
    if metadata.permissions().mode() & 0o7777 != mode {
        set_engine_mode(path, mode).map_err(|_| "harmonia-state-public-mode-failed")?;
    }
    Ok(())
}

pub(crate) fn parent_is_readonly(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Some(parent) = path.parent() else { return false; };
    let Ok(parent) = std::ffi::CString::new(parent.as_os_str().as_bytes()) else { return false; };
    if unsafe { libc::faccessat(libc::AT_FDCWD, parent.as_ptr(), libc::W_OK, libc::AT_EACCESS) } == 0 {
        return false;
    }
    matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EROFS))
}

pub(crate) fn set_engine_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // Preserve the original leaf-symlink refusal signal.
    engine_check_path(path, true)?;
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() {
        return Err(std::io::Error::other(format!("projectio-mode-symlink-refused {}", path.display())));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    if before.mode() & 0o7777 != mode & 0o7777 {
        crate::atoms::touch::record_lane(path, "self");
    }
    if !fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.mode() & 0o7777 == mode & 0o7777) {
        return Err(std::io::Error::other(format!("projectio-readback-mode-mismatch {}", path.display())));
    }
    Ok(())
}

fn sync_engine_path(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    engine_check_path(path, false)?;
    let directory = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let before = directory.metadata()?;
    directory.sync_all()?;
    if !fs::symlink_metadata(path).is_ok_and(|after| after.is_dir() && after.dev() == before.dev() && after.ino() == before.ino()) {
        return Err(std::io::Error::other(format!("projectio-readback-sync-mismatch {}", path.display())));
    }
    Ok(())
}

pub(crate) fn remove_engine_alias(path: &Path) -> std::io::Result<()> {
    engine_check_path(path, true)?;
    fs::remove_file(path)?;
    crate::atoms::touch::record_lane(path, "self");
    if !matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Err(std::io::Error::other(format!("projectio-readback-remove-mismatch {}", path.display())));
    }
    Ok(())
}

fn engine_temp_owner(name: &str, target: &str) -> Option<u32> {
    if let Some(body) = name.strip_prefix(".projectio-absent-") {
        let (pid, sequence) = body.split_once('-')?;
        return (!sequence.is_empty() && sequence.bytes().all(|b| b.is_ascii_digit()) && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
            .then(|| pid.parse::<u32>().ok().filter(|pid| *pid != 0)).flatten();
    }
    let body = if let Some(body) = name.strip_prefix(".projectio-engine-state-").or_else(|| name.strip_prefix(".projectio-known-good-")) {
        body.strip_suffix(".backup")?
    } else {
        name.strip_prefix(".projectio-")?
    };
    let mut fields = body.splitn(3, '-');
    let pid = fields.next()?;
    let sequence = fields.next()?;
    let filename = fields.next()?;
    if pid.is_empty() || sequence.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit())
        || !sequence.bytes().all(|b| b.is_ascii_digit()) || filename != target { return None; }
    pid.parse::<u32>().ok().filter(|pid| *pid != 0)
}

fn cleanup_engine_temporaries(target: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) else { return Ok(()); };
    let Some(name) = target.file_name().and_then(|name| name.to_str()) else { return Ok(()); };
    let error = |operation: &str, path: &Path, error: std::io::Error| format!("projectio-{operation} {}: {error}", path.display());
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(error("temp-cleanup-read", parent, e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| error("temp-cleanup-entry", parent, e))?;
        let Some(entry_name) = entry.file_name().to_str().map(str::to_owned) else { continue; };
        let Some(pid) = engine_temp_owner(&entry_name, name) else { continue; };
        let path = entry.path();
        let before = match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_file() => m,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(error("temp-cleanup-stat", &path, e)),
        };
        let live = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if live == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) { continue; }
        let after = match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_file() => m,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(error("temp-cleanup-recheck", &path, e)),
        };
        if before.dev() != after.dev() || before.ino() != after.ino() { continue; }
        match fs::remove_file(&path) {
            Ok(()) => {},
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(error("temp-cleanup-remove", &path, e)),
        }
    }
    Ok(())
}

fn engine_write_file(target: &Path, bytes: &[u8], mode: u32, exclusive: bool) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    // An existing leaf, including a symlink, must reach RENAME_NOREPLACE so
    // immutable-rung collisions retain their AlreadyExists result.
    engine_check_path(target, exclusive)?;
    if !exclusive { cleanup_engine_temporaries(target).map_err(std::io::Error::other)?; }
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("target");
    let mut temporary = None;
    for sequence in 0..1000u32 {
        let path = parent.join(format!(".projectio-{}-{sequence}-{name}", std::process::id()));
        match OpenOptions::new().write(true).read(true).create_new(true).open(&path) {
            Ok(file) => { temporary = Some((file, path)); break; }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(std::io::Error::other(format!("projectio-temp-create {}: {error}", path.display()))),
        }
    }
    let (mut file, path) = temporary.ok_or_else(|| std::io::Error::other(format!("projectio-temp-create-exhausted {}", parent.display())))?;
    let result = (|| {
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        if exclusive {
            let from = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let to = std::ffi::CString::new(target.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            if unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        } else {
            fs::rename(&path, target)?;
        }
        crate::atoms::touch::record_lane(target, "self");
        sync_engine_dir(parent)?;
        if !fs::symlink_metadata(target).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o7777 == mode & 0o7777)
            || !fs::read(target).is_ok_and(|actual| actual == bytes) {
            return Err(std::io::Error::other(format!("projectio-readback-write-mismatch {}", target.display())));
        }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&path); }
    result
}

// Engine receipt operations on already-open directory and file descriptors.
use std::os::fd::{AsRawFd, FromRawFd};

fn pen_name(name: &std::ffi::OsStr) -> std::io::Result<std::ffi::CString> {
    scratch_component(name)
}
fn pen_check(record: Option<&Path>) -> std::io::Result<()> {
    if let Some(path) = record { scratch_check_path(path)?; }
    Ok(())
}
fn pen_record(record: Option<&Path>, lane: &'static str) {
    if let Some(path) = record { crate::atoms::touch::record_lane(path, lane); }
}
fn pen_error(act: &str, record: Option<&Path>) -> std::io::Error {
    scratch_mismatch(act, record.unwrap_or_else(|| Path::new("<fd>")))
}
fn file_identity(metadata: &fs::Metadata) -> (u64, u64) { (metadata.dev(), metadata.ino()) }
fn stat_identity(stat: &libc::stat) -> (u64, u64) { (stat.st_dev as u64, stat.st_ino as u64) }
fn stat_at_nofollow(directory: &File, name: &std::ffi::CString) -> Result<libc::stat, std::io::Error> {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat)
}

#[allow(dead_code)]
pub(crate) enum EngineLinkPromotion { Rename, Exchange, NoReplace }

pub(crate) fn engine_fd_owner(file: &File, uid: libc::uid_t, gid: libc::gid_t, record: Option<&Path>) -> std::io::Result<()> {
    pen_check(record)?;
    let lane = "self";
    let before = file.metadata()?;
    let changed = (uid != !0 && before.uid() != uid) || (gid != !0 && before.gid() != gid);
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 { return Err(std::io::Error::last_os_error()); }
    if changed { pen_record(record, lane); }
    let after = file.metadata()?;
    if (uid != !0 && after.uid() != uid) || (gid != !0 && after.gid() != gid) { return Err(pen_error("fd-owner", record)); }
    Ok(())
}
pub(crate) fn engine_fd_mode(file: &File, mode: u32, record: Option<&Path>) -> std::io::Result<()> {
    pen_check(record)?;
    let lane = "self";
    let changed = file.metadata()?.mode() & 0o7777 != mode & 0o7777;
    if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 { return Err(std::io::Error::last_os_error()); }
    if changed { pen_record(record, lane); }
    if file.metadata()?.mode() & 0o7777 != mode & 0o7777 { return Err(pen_error("fd-mode", record)); }
    Ok(())
}
pub(crate) fn engine_fd_write(file: &File, bytes: &[u8], record: Option<&Path>) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    pen_check(record)?;
    let lane = "self";
    let length = libc::off_t::try_from(bytes.len()).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "projectio-write-length-overflow"))?;
    // Linux pwrite appends on an O_APPEND descriptor, ignoring its offset.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 { return Err(std::io::Error::last_os_error()); }
    if flags & libc::O_APPEND != 0 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "projectio-fd-write-append-refused")); }
    let mut offset = 0;
    while offset < bytes.len() {
        match file.write_at(&bytes[offset..], offset as u64) {
            Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "projectio-fd-write-zero")),
            Ok(n) => offset += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if unsafe { libc::ftruncate(file.as_raw_fd(), length) } != 0 { return Err(std::io::Error::last_os_error()); }
    file.sync_all()?;
    pen_record(record, lane);
    if !file.metadata().is_ok_and(|m| m.is_file() && m.len() == bytes.len() as u64) { return Err(pen_error("fd-write", record)); }
    let mut buffer = [0u8; 8192];
    let mut offset = 0;
    loop {
        let want = (bytes.len() - offset).min(buffer.len()).max(1);
        match file.read_at(&mut buffer[..want], offset as u64) {
            Ok(0) if offset == bytes.len() => break,
            Ok(0) => return Err(pen_error("fd-write", record)),
            Ok(n) if offset + n <= bytes.len() && buffer[..n] == bytes[offset..offset + n] => offset += n,
            Ok(_) => return Err(pen_error("fd-write", record)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(pen_error("fd-write", record)),
        }
    }
    Ok(())
}

pub(crate) fn engine_at_open_write(dir: &File, name: &std::ffi::OsStr) -> std::io::Result<File> {
    let name = pen_name(name)?;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 { return Err(std::io::Error::last_os_error()); }
    let file = unsafe { File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() { return Err(pen_error("open-write-at", None)); }
    Ok(file)
}

fn cleanup_created_at(dir: &File, name: &std::ffi::CString, file: &File, directory: bool) {
    if let (Ok(opened), Ok(named)) = (file.metadata(), stat_at_nofollow(dir, name)) {
        if file_identity(&opened) == stat_identity(&named) {
            let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), if directory { libc::AT_REMOVEDIR } else { 0 }) };
        }
    }
}

pub(crate) fn engine_at_make_dir(dir: &File, name: &std::ffi::OsStr, mode: u32, record: Option<&Path>) -> std::io::Result<File> {
    pen_check(record)?; let name = pen_name(name)?; let lane = "self";
    // Keep the new directory openable before applying a possibly restrictive final mode.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 { return Err(std::io::Error::last_os_error()); }
    if let Some(path) = record { crate::atoms::touch::record_made_directory(path, lane); }
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 { return Err(std::io::Error::last_os_error()); }
    let file = unsafe { File::from_raw_fd(fd) };
    let result = (|| {
        if file.metadata()?.uid() != unsafe { libc::geteuid() } {
            return Err(std::io::Error::other(format!("projectio-made-directory-substituted {}", record.unwrap_or_else(|| Path::new("<fd>")).display())));
        }
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 { return Err(std::io::Error::last_os_error()); }
        let actual = file.metadata()?;
        let named = stat_at_nofollow(dir, &name)?;
        if !actual.is_dir() || actual.mode() & 0o7777 != mode & 0o7777 || file_identity(&actual) != stat_identity(&named) { return Err(pen_error("make-dir-at", record)); }
        Ok(())
    })();
    if let Err(error) = result {
        cleanup_created_at(dir, &name, &file, true);
        return Err(error);
    }
    Ok(file)
}
pub(crate) fn engine_at_create_new(dir: &File, name: &std::ffi::OsStr, mode: u32, record: Option<&Path>) -> std::io::Result<File> {
    pen_check(record)?; let name = pen_name(name)?; let lane = "self";
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode as libc::mode_t) };
    if fd < 0 { return Err(std::io::Error::last_os_error()); }
    let file = unsafe { File::from_raw_fd(fd) };
    pen_record(record, lane);
    let result = (|| {
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 { return Err(std::io::Error::last_os_error()); }
        let actual = file.metadata()?; let named = stat_at_nofollow(dir, &name)?;
        if !actual.is_file() || actual.mode() & 0o7777 != mode & 0o7777 || file_identity(&actual) != stat_identity(&named) { return Err(pen_error("create-at", record)); }
        Ok(())
    })();
    if let Err(error) = result {
        cleanup_created_at(dir, &name, &file, false);
        return Err(error);
    }
    Ok(file)
}
#[allow(dead_code)]
pub(crate) fn engine_at_unlink(dir: &File, name: &std::ffi::OsStr, directory: bool, record: Option<&Path>) -> std::io::Result<()> {
    pen_check(record)?; let name = pen_name(name)?; let lane = "self";
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), if directory { libc::AT_REMOVEDIR } else { 0 }) } != 0 { return Err(std::io::Error::last_os_error()); }
    pen_record(record, lane);
    if !matches!(stat_at_nofollow(dir, &name), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) { return Err(pen_error("unlink-at", record)); }
    Ok(())
}
#[allow(dead_code)]
pub(crate) fn engine_at_rename(from_dir: &File, from_name: &std::ffi::OsStr, to_dir: &File, to_name: &std::ffi::OsStr, how: EngineLinkPromotion, record_to: Option<&Path>, record_from: Option<&Path>) -> std::io::Result<()> {
    pen_check(record_to)?; pen_check(record_from)?; let from_name = pen_name(from_name)?; let to_name = pen_name(to_name)?; let lane = "self";
    let before = stat_at_nofollow(from_dir, &from_name)?;
    let other = if matches!(how, EngineLinkPromotion::Exchange) { Some(stat_at_nofollow(to_dir, &to_name)?) } else { None };
    // POSIX rename of two names for the same inode succeeds without a mutation.
    if matches!(how, EngineLinkPromotion::Rename)
        && stat_at_nofollow(to_dir, &to_name).is_ok_and(|s| stat_identity(&s) == stat_identity(&before)) {
        return Ok(());
    }
    let flags = match how { EngineLinkPromotion::Rename => 0, EngineLinkPromotion::Exchange => libc::RENAME_EXCHANGE, EngineLinkPromotion::NoReplace => libc::RENAME_NOREPLACE };
    if unsafe { libc::renameat2(from_dir.as_raw_fd(), from_name.as_ptr(), to_dir.as_raw_fd(), to_name.as_ptr(), flags) } != 0 { return Err(std::io::Error::last_os_error()); }
    pen_record(record_to, lane); pen_record(record_from, lane);
    let to_ok = stat_at_nofollow(to_dir, &to_name).is_ok_and(|s| stat_identity(&s) == stat_identity(&before));
    let from_ok = match other { Some(s) => stat_at_nofollow(from_dir, &from_name).is_ok_and(|a| stat_identity(&a) == stat_identity(&s)), None => matches!(stat_at_nofollow(from_dir, &from_name), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) };
    if !to_ok || !from_ok { return Err(pen_error("rename-at", record_to)); }
    Ok(())
}

pub(crate) fn put_engine_file_owned(target: &Path, bytes: &[u8], mode: u32, uid: u32, gid: u32) -> std::io::Result<()> {
    engine_put_file_owned(target, bytes, mode, uid, gid, false)
}

pub(crate) fn replace_engine_file_owned(target: &Path, bytes: &[u8], mode: u32, uid: u32, gid: u32) -> std::io::Result<()> {
    engine_put_file_owned(target, bytes, mode, uid, gid, true)
}

fn engine_put_file_owned(target: &Path, bytes: &[u8], mode: u32, uid: u32, gid: u32, allow_leaf_symlink: bool) -> std::io::Result<()> {
    use std::io::Read;
    engine_check_path(target, allow_leaf_symlink)?;
    cleanup_engine_temporaries(target).map_err(std::io::Error::other)?;
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("target");
    let mut temporary = None;
    for sequence in 0..1000u32 {
        let path = parent.join(format!(".projectio-{}-{sequence}-{name}", std::process::id()));
        match OpenOptions::new().write(true).read(true).create_new(true).open(&path) {
            Ok(file) => { temporary = Some((file, path)); break; }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(std::io::Error::other(format!("projectio-temp-create {}: {error}", path.display()))),
        }
    }
    let (mut file, path) = temporary.ok_or_else(|| std::io::Error::other(format!("projectio-temp-create-exhausted {}", parent.display())))?;
    let result = (|| {
        file.write_all(bytes)?;
        if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 { return Err(std::io::Error::last_os_error()); }
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        let staged = file.metadata()?;
        fs::rename(&path, target)?;
        crate::atoms::touch::record_lane(target, "self");
        File::open(parent)?.sync_all()?;
        let mut actual_file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(target)?;
        let metadata = actual_file.metadata()?;
        if !metadata.is_file() { return Err(std::io::Error::other("projectio-source-not-regular")); }
        let mut actual = Vec::new();
        actual_file.read_to_end(&mut actual)?;
        if actual != bytes || file_identity(&metadata) != file_identity(&staged)
            || metadata.mode() & 0o7777 != mode & 0o7777 || metadata.uid() != uid || metadata.gid() != gid {
            return Err(scratch_mismatch("put", target));
        }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&path); }
    result
}

#[allow(dead_code)]
pub(crate) fn engine_rename(from: &Path, to: &Path, scratch_from: bool, scratch_to: bool) -> std::io::Result<()> {
    if scratch_from { scratch_check_path(from)?; } else { engine_check_path(from, true)?; }
    if scratch_to { scratch_check_path(to)?; } else { engine_check_path(to, true)?; }
    let before = fs::symlink_metadata(from)?;
    if fs::symlink_metadata(to).is_ok_and(|m| file_identity(&m) == file_identity(&before)) { return Ok(()); }
    fs::rename(from, to)?;
    if !scratch_to { crate::atoms::touch::record_lane(to, "self"); }
    if !scratch_from { crate::atoms::touch::record_lane(from, "self"); }
    if !fs::symlink_metadata(to).is_ok_and(|m| file_identity(&m) == file_identity(&before))
        || !matches!(fs::symlink_metadata(from), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Err(scratch_mismatch("rename", to));
    }
    Ok(())
}

pub(crate) fn put_engine_file(target: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    engine_write_file(target, bytes, mode, false)
}

pub(crate) fn create_engine_file_exclusive(target: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    engine_write_file(target, bytes, mode, true)
}

/// Claim the engine-state name before verifying or removing its inode.
pub(crate) fn remove_engine_file_if_matches(path: &Path, expected: &[u8]) -> std::io::Result<()> {
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
        let from = std::ffi::CString::new(from.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let to = std::ffi::CString::new(to.as_os_str().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        #[cfg(target_os = "linux")]
        let rc = unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE) };
        #[cfg(not(target_os = "linux"))]
        let rc = { let _ = (from, to); -1 };
        if rc != 0 { return Err(std::io::Error::last_os_error()); }
        Ok(())
    }
    fn same_metadata(current: &fs::Metadata, expected: &fs::Metadata) -> bool {
        current.file_type().is_file() && (current.dev(), current.ino()) == (expected.dev(), expected.ino())
            && current.len() == expected.len() && current.mode() == expected.mode()
            && current.uid() == expected.uid() && current.gid() == expected.gid()
            && current.mtime() == expected.mtime() && current.mtime_nsec() == expected.mtime_nsec()
            && current.ctime() == expected.ctime() && current.ctime_nsec() == expected.ctime_nsec()
    }
    let io_error = |operation: &str, target: &Path, error: std::io::Error| {
        std::io::Error::other(format!("projectio-{operation} {}: {error}", target.display()))
    };
    if path.components().any(|part| part == std::path::Component::ParentDir) {
        return Err(std::io::Error::other(format!("projectio-path-dotdot-refused {}", path.display())));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "projectio-remove-if-invalid-name"))?;
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let claim = loop {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let claim = parent.join(format!(".projectio-{}-{sequence}-{name}", std::process::id()));
        match rename_noreplace(path, &claim) {
            Ok(()) => break claim,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let checked = (|| -> std::io::Result<(u64, u64)> {
        let metadata = fs::symlink_metadata(&claim)?;
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::other(format!("projectio-remove-if-not-regular {}", path.display())));
        }
        let observed = fs::symlink_metadata(&claim).map_err(|e| io_error("state-verify-stat", &claim, e))?;
        if !observed.file_type().is_file() {
            return Err(std::io::Error::other(format!("projectio-state-verify-target-not-regular {}", claim.display())));
        }
        let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&claim).map_err(|e| io_error("state-verify-open", &claim, e))?;
        let opened = file.metadata().map_err(|e| io_error("state-verify-fstat", &claim, e))?;
        if !opened.file_type().is_file() || (opened.dev(), opened.ino()) != (observed.dev(), observed.ino()) {
            return Err(std::io::Error::other(format!("projectio-state-verify-target-changed {}", claim.display())));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|e| io_error("state-verify-read", &claim, e))?;
        if bytes != expected {
            return Err(std::io::Error::other(format!("projectio-remove-if-refused {}", path.display())));
        }
        let stale = || std::io::Error::other(format!("projectio-target-preimage-changed {}", claim.display()));
        let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&claim).map_err(|e| io_error("preimage-open", &claim, e))?;
        let before = file.metadata().map_err(|e| io_error("preimage-stat", &claim, e))?;
        if !same_metadata(&before, &metadata) { return Err(stale()); }
        let mut bytes = Vec::new();
        (&mut file).take((expected.len() as u64).saturating_add(1)).read_to_end(&mut bytes)
            .map_err(|e| io_error("preimage-read", &claim, e))?;
        let after = file.metadata().map_err(|e| io_error("preimage-recheck", &claim, e))?;
        let named = fs::symlink_metadata(&claim).map_err(|e| io_error("preimage-path-recheck", &claim, e))?;
        if bytes != expected || !same_metadata(&after, &metadata) || !same_metadata(&named, &metadata) { return Err(stale()); }
        Ok((metadata.dev(), metadata.ino()))
    })();
    let identity = match checked {
        Ok(identity) => identity,
        Err(error) => {
            if let Err(restore) = rename_noreplace(&claim, path) {
                return Err(std::io::Error::other(format!("{error}; projectio-remove-if-put-back {} -> {}: {restore}; claim retained", claim.display(), path.display())));
            }
            return Err(error);
        }
    };
    fs::remove_file(&claim).map_err(|e| std::io::Error::new(e.kind(), format!("projectio-remove-if-claim-remove {} (target {}): {e}", claim.display(), path.display())))?;
    crate::atoms::touch::record_lane(path, "self");
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if (metadata.dev(), metadata.ino()) != identity => Ok(()),
        Ok(_) => Err(std::io::Error::other(format!("projectio-readback-remove-if-mismatch {}", path.display()))),
        Err(e) => Err(e),
    }
}

/// Attestation-owned no-follow read handle for source observation.
#[cfg(unix)]
pub(crate) fn open_nofollow_read(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())
}



#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyzygyMint {
    pub(crate) caduceus_sha: String,
    pub(crate) partner_sha: String,
    pub(crate) keyman_sha: Option<String>,
    pub(crate) gui_sha: Option<String>,
    pub(crate) syzygy_sha: Option<String>,
    pub(crate) env_sha: String,
    pub(crate) signal: String,
}

impl SyzygyMint {
    fn failed(signal: String) -> Self {
        Self {
            caduceus_sha: String::new(),
            partner_sha: String::new(),
            keyman_sha: None,
            gui_sha: None,
            syzygy_sha: None,
            env_sha: String::new(),
            signal,
        }
    }
}

fn valid_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Raw member observations accompany the typed mint without becoming its identity.
#[derive(Debug, Clone)]
pub(crate) struct SyzygyEvidence {
    pub(crate) mint: SyzygyMint,
    pub(crate) member_flags: serde_json::Value,
    pub(crate) observations: serde_json::Value,
    pub(crate) stamp_verdict: Option<String>,
    pub(crate) stamp_sha: Option<String>,
    pub(crate) stamp_signal: String,
}

impl SyzygyEvidence {
    pub(crate) fn matched_stamp_sha(&self) -> Option<&str> {
        if self.stamp_verdict.as_deref() == Some("VALID") && self.stamp_signal == "none" {
            self.stamp_sha
                .as_deref()
                .filter(|sha| valid_lower_hex(sha, 64))
        } else {
            None
        }
    }
}

impl std::ops::Deref for SyzygyEvidence {
    type Target = SyzygyMint;
    fn deref(&self) -> &Self::Target { &self.mint }
}

fn committed_beam(dir: &Path) -> Result<serde_json::Value, String> {
    let path = dir.join("beam.json");
    let value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Beam, &path) {
        Some(value) => value,
        None => {
            let bytes = fs::read(path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    "syzygy-beam-receipt-absent".to_string()
                } else {
                    "syzygy-beam-receipt-malformed".to_string()
                }
            })?;
            serde_json::from_slice(&bytes).map_err(|_| "syzygy-beam-receipt-malformed".to_string())?
        }
    };
    if value.get("schema").and_then(serde_json::Value::as_str) != Some("harmonia.beam-compare.v1") {
        return Err("syzygy-beam-receipt-malformed".into());
    }
    Ok(value)
}

fn committed_routine_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    member: &str,
    tools: &[&str],
    output_name: &str,
) -> Option<String> {
    let modules = receipt.member_modules.get(member)?;
    let mut observed = BTreeSet::new();
    for module in modules {
        let mut components = Path::new(module).components();
        if !matches!(components.next(), Some(std::path::Component::Normal(_)))
            || components.next().is_some()
        {
            return None;
        }
        let module_dir = dir.join("modules").join(module);
        let routines = fs::read_dir(&module_dir).ok()?;
        for routine in routines {
            let routine = routine.ok()?;
            if !routine.file_type().ok()?.is_dir() {
                continue;
            }
            let children = fs::read_dir(routine.path()).ok()?;
            for child in children {
                let child = child.ok()?;
                if !child.file_type().ok()?.is_dir() {
                    continue;
                }
                let path = child.path().join("routine-child.json");
                let bytes = match fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return None,
                };
                let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
                if value.get("schema").and_then(serde_json::Value::as_str)
                    != Some("harmonia.routine.child-receipt.v1")
                    || value.get("state").and_then(serde_json::Value::as_str) != Some("completed")
                    || value.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
                    || !value
                        .get("tool")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|tool| tools.contains(&tool))
                {
                    continue;
                }
                if let Some(source_sha) = value
                    .pointer(&format!("/outputs/{output_name}"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|sha| valid_lower_hex(sha, 40))
                {
                    observed.insert(source_sha.to_owned());
                }
            }
        }
    }
    if observed.len() == 1 {
        observed.into_iter().next()
    } else {
        None
    }
}

/// Read the documentation member's worn identity from this committed run's
/// direct git-artifact sync receipt, never from the newest desired release flag.
fn committed_documentation_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
) -> Option<String> {
    let modules = receipt.member_modules.get("documentation")?;
    if modules.len() != 1 || modules[0] != "documentation" {
        return None;
    }
    let module_dir = dir.join("modules").join("documentation");
    let source: serde_json::Value =
        serde_json::from_slice(&fs::read(module_dir.join("documentation-source-sync.json")).ok()?)
            .ok()?;
    let command: serde_json::Value = serde_json::from_slice(
        &fs::read(module_dir.join("documentation-source-sync.command.json")).ok()?,
    )
    .ok()?;
    if command.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        || command.get("code").and_then(serde_json::Value::as_i64) != Some(0)
    {
        return None;
    }
    source
        .get("resolved_commit")
        .and_then(serde_json::Value::as_str)
        .filter(|sha| valid_lower_hex(sha, 40))
        .map(str::to_owned)
}

/// None means no flat step was committed; Some(None) means it was refused.
fn committed_sbin_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
) -> Option<Option<String>> {
    let read = || -> Result<Option<String>, std::io::Error> {
        let modules = match receipt.member_modules.get("sbin") {
            Some(modules) if modules.len() == 1 && modules[0] == "sbin" => modules,
            _ => return Ok(None),
        };
        let module_dir = dir.join("modules").join(&modules[0]);
        let bytes = fs::read(module_dir.join("sbin-source-sync.json"))?;
        let source: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let command: serde_json::Value = match fs::read(module_dir.join("sbin-source-sync.command.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        {
            Some(value) => value,
            None => return Ok(None),
        };
        if command.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
            || command.get("code").and_then(serde_json::Value::as_i64) != Some(0)
        {
            return Ok(None);
        }
        Ok(source.get("resolved_commit")
            .and_then(serde_json::Value::as_str)
            .filter(|sha| valid_lower_hex(sha, 40))
            .map(str::to_owned))
    };
    match read() {
        Ok(sha) => Some(sha),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(None),
    }
}

/// Read Keyman's worn source from this run's committed step receipt.
fn committed_keyman_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
) -> Option<String> {
    let modules = receipt.member_modules.get("keyman")?;
    if modules.len() != 1 {
        return None;
    }
    let module_dir = dir.join("modules").join(&modules[0]);
    // A reused latest receipt directory may still contain prior runs' files.
    let run_id = crate::receipts::active_run_id()?;
    let mut observed = BTreeSet::new();
    for step in ["keyman-source", "keyman-source-repository"] {
        let bytes = match fs::read(module_dir.join(format!("{step}.json"))) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let source: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if source.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str()) {
            continue;
        }
        let command: serde_json::Value = serde_json::from_slice(
            &fs::read(module_dir.join(format!("{step}.command.json"))).ok()?,
        )
        .ok()?;
        if command.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
            || command.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
            || command.get("code").and_then(serde_json::Value::as_i64) != Some(0)
        {
            return None;
        }
        let sha = source
            .get("resolved_commit")
            .and_then(serde_json::Value::as_str)
            .filter(|sha| valid_lower_hex(sha, 40))?;
        observed.insert(sha.to_owned());
    }
    if !observed.is_empty() {
        return (observed.len() == 1).then(|| observed.into_iter().next()).flatten();
    }
    let binary: serde_json::Value = serde_json::from_slice(
        &fs::read(module_dir.join("keyman-rust-release.json")).ok()?,
    ).ok()?;
    if binary.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
        || binary.get("tool").and_then(serde_json::Value::as_str) != Some("release-binary")
        || binary.get("component").and_then(serde_json::Value::as_str) != Some("keyman")
        || binary.get("committed").and_then(serde_json::Value::as_bool) != Some(true)
        || binary.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        || !(binary.get("skipped").and_then(serde_json::Value::as_bool) == Some(false)
            || binary.get("verified_current").and_then(serde_json::Value::as_bool) == Some(true))
    {
        return None;
    }
    let sha = binary.get("source_sha").and_then(serde_json::Value::as_str)
        .filter(|sha| valid_lower_hex(sha, 40))?;
    if binary.get("selected_tag").and_then(serde_json::Value::as_str)
        != Some(format!("sha-{sha}").as_str())
    {
        return None;
    }
    Some(sha.to_owned())
}

pub(crate) fn committed_syzygy_mint_with_sudoers(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    declared_fragments: &BTreeMap<String, Vec<String>>,
    committed_targets: &[crate::atoms::r#do::transaction::Target],
) -> SyzygyEvidence {
    use serde_json::{json, Value};
    let mut evidence = SyzygyEvidence {
        mint: SyzygyMint::failed("none".into()),
        member_flags: json!({}),
        observations: json!({}),
        stamp_verdict: None,
        stamp_sha: None,
        stamp_signal: "wukong-staff-stamp-not-observed".into(),
    };
    for child in &receipt.children {
        evidence.member_flags[&child.member] = json!(format!("syzygy-flag-absent {}", child.member));
    }
    if receipt.state != crate::atoms::r#do::transaction::TransactionState::Committed {
        evidence.mint.signal = "syzygy-transaction-not-committed".into();
        return evidence;
    }
    let seats = crate::atoms::ask::mint_seats::at_start();
    evidence.observations["schema_seats"] = json!({
        "estate.release-flag.v1": seats.release_flag.as_ref().err().map(String::as_str).unwrap_or("loaded"),
        "harmonia.update-set.v1": seats.update_set.as_ref().err().map(String::as_str).unwrap_or("loaded")
    });
    let mut signals = Vec::<String>::new();
    if let Some(signal) = seats.signal() { signals.push(signal.to_owned()); }
    let members = receipt.children.iter().map(|child| child.member.as_str()).collect::<BTreeSet<_>>();
    evidence.member_flags["harmonia"] = json!({"source_sha": receipt.source_head});
    match committed_beam(dir) {
        Ok(beam) => {
            evidence.observations["caduceus"] = beam.clone();
            for (name, length) in [("caduceus_sha", 40), ("env_sha", 64)] {
                match beam.get("lock").and_then(|lock| lock.get(name)) {
                    None | Some(Value::Null) => signals.push(format!("syzygy-beam-{name}-absent")),
                    Some(value) => match value.as_str() {
                        Some(sha) if valid_lower_hex(sha, length) => {
                            if name == "caduceus_sha" { evidence.mint.caduceus_sha = sha.to_owned(); }
                            else { evidence.mint.env_sha = sha.to_owned(); }
                        }
                        _ => signals.push(format!("syzygy-beam-{name}-invalid")),
                    }
                }
            }
            if !evidence.mint.caduceus_sha.is_empty() {
                evidence.member_flags["caduceus"] = json!({
                    "source_sha": evidence.mint.caduceus_sha,
                    "flagged_at": beam.pointer("/resolved_from/flagged_at"),
                    "malformed_flags": beam.get("malformed_flags").and_then(Value::as_u64).unwrap_or(0)
                });
            } else {
                evidence.member_flags["caduceus"] = json!(signals.last());
            }
            // Preserve the selected public release flag independently of the
            // beam-worn SHA so consumers can use its rustc_version watermark.
            if members.contains("caduceus") {
                if let Ok(seat) = &seats.release_flag {
                    let observed = crate::atoms::ask::member_flag::resolve_component("caduceus", seat);
                    evidence.observations["caduceus_release_flag"] = observed.evidence();
                    if observed.signal == "none" {
                        if let Some(flag) = observed.selected {
                            if !evidence.member_flags["caduceus"].is_object() {
                                evidence.member_flags["caduceus"] = json!({
                                    "source_sha": if evidence.mint.caduceus_sha.is_empty() { Value::Null } else { json!(evidence.mint.caduceus_sha) },
                                    "flagged_at": Value::Null,
                                    "malformed_flags": observed.malformed_flags
                                });
                            }
                            evidence.member_flags["caduceus"]["release_flag"] = flag;
                        }
                    }
                }
            }
        }
        Err(signal) => {
            evidence.member_flags["caduceus"] = json!(signal);
            signals.push(signal);
        }
    }
    if !members.contains("caduceus") { signals.push("syzygy-caduceus-member-missing".into()); }
    if members.contains("sbin") {
        match &seats.release_flag {
            Ok(seat) => {
                let observed = crate::atoms::ask::member_flag::resolve_sbin(seat);
                evidence.observations["sbin"] = observed.evidence();
                if observed.signal == "none" {
                    if let Some(flag) = &observed.selected {
                        evidence.mint.partner_sha = flag.get("source_sha").and_then(Value::as_str).unwrap_or_default().to_owned();
                        evidence.member_flags["sbin"] = json!({
                            "source_sha": evidence.mint.partner_sha,
                            "flagged_at": flag.get("flagged_at"),
                            "malformed_flags": observed.malformed_flags,
                            "release_flag": flag
                        });
                    }
                } else {
                    evidence.member_flags["sbin"] = json!(observed.signal);
                    signals.push(observed.signal);
                }
            }
            Err(signal) => {
                evidence.member_flags["sbin"] = json!(signal);
            }
        }
    } else {
        signals.push("syzygy-required-partner-missing".into());
    }
    // Sway and Hyprland are packages, not repository vertices. Every other
    // declared GUI member resolves its own repository flag on the known-good axis.
    if !matches!(receipt.gui.as_deref(), Some("Hyprland" | "Sway")) {
        let gui_member = receipt.gui_member.as_deref().or(match receipt.gui.as_deref() {
            Some("Arcadia") => Some("arcadia"),
            Some("Coronatio") => Some("coronatio"),
            Some("Noesis") => Some("noesis"),
            _ => None,
        });
        if let Some(member) = gui_member {
            let component = if member.eq_ignore_ascii_case("arcadia") {
                "arcadia"
            } else if member.eq_ignore_ascii_case("coronatio") {
                "coronatio"
            } else if member.eq_ignore_ascii_case("noesis") {
                "noesis"
            } else {
                member
            };
            match &seats.release_flag {
                Ok(seat) => {
                    let observed =
                        crate::atoms::ask::member_flag::resolve_component(component, seat);
                    evidence.observations[member] = observed.evidence();
                    if observed.signal == "none" {
                        if let Some(flag) = &observed.selected {
                            evidence.mint.gui_sha = Some(
                                flag.get("source_sha")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                            );
                            evidence.member_flags[member] = json!({
                                "source_sha": evidence.mint.gui_sha,
                                "flagged_at": flag.get("flagged_at"),
                                "malformed_flags": observed.malformed_flags,
                                "release_flag": flag
                            });
                        }
                    } else {
                        evidence.member_flags[member] = json!(observed.signal);
                        signals.push(observed.signal);
                    }
                }
                Err(signal) => {
                    evidence.member_flags[member] = json!(signal);
                }
            }
        }
    }
    if members.contains("keyman") {
        match &seats.release_flag {
            Ok(seat) => {
                let observed = crate::atoms::ask::member_flag::resolve_component("keyman", seat);
                evidence.observations["keyman"] = observed.evidence();
                if observed.signal == "none" {
                    if let Some(flag) = &observed.selected {
                        evidence.mint.keyman_sha = Some(
                            flag.get("source_sha")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                        );
                        evidence.member_flags["keyman"] = json!({
                            "source_sha": evidence.mint.keyman_sha,
                            "flagged_at": flag.get("flagged_at"),
                            "malformed_flags": observed.malformed_flags,
                            "release_flag": flag
                        });
                    } else {
                        let signal = "syzygy-flag-absent keyman";
                        evidence.member_flags["keyman"] = json!(signal);
                        signals.push(signal.into());
                    }
                } else {
                    evidence.member_flags["keyman"] = json!(observed.signal);
                    signals.push(observed.signal);
                }
            }
            Err(seat_signal) => {
                let signal = format!("syzygy-flag-unresolvable keyman ({seat_signal})");
                evidence.member_flags["keyman"] = json!(signal);
                signals.push(signal);
            }
        }
    }
    if members.contains("documentation") {
        match &seats.release_flag {
            Ok(seat) => {
                let observed =
                    crate::atoms::ask::member_flag::resolve_component("documentation", seat);
                evidence.observations["documentation"] = observed.evidence();
                if observed.signal == "none" {
                    if let Some(flag) = &observed.selected {
                        evidence.member_flags["documentation"] = json!({
                            "source_sha": flag.get("source_sha"),
                            "flagged_at": flag.get("flagged_at"),
                            "malformed_flags": observed.malformed_flags,
                            "release_flag": flag
                        });
                    }
                } else {
                    evidence.member_flags["documentation"] = json!(observed.signal);
                    signals.push(observed.signal);
                }
            }
            Err(signal) => {
                evidence.member_flags["documentation"] = json!(signal);
            }
        }
    }
    if members.contains("sudoers") {
        let mut fragments = declared_fragments
            .values()
            .flat_map(|names| names.iter().cloned())
            .collect::<Vec<_>>();
        fragments.sort();
        fragments.dedup();
        if !receipt.member_modules.contains_key("sudoers") {
            let signal = "sudoers-module-absent";
            evidence.member_flags["sudoers"] = json!(signal);
        } else if fragments.is_empty() {
            let signal = "sudoers-fragments-absent";
            evidence.member_flags["sudoers"] = json!(signal);
        } else {
            let mut digest = Sha256::new();
            let mut failure = None;
            for name in &fragments {
                let target = committed_targets.iter().find(|target| {
                    target.member == "sudoers"
                        && target.path.parent() == Some(Path::new("/etc/sudoers.d"))
                        && target.path.file_name().and_then(|value| value.to_str())
                            == Some(name.as_str())
                });
                let Some(target) = target else {
                    failure = Some(format!("sudoers-fragment-target-absent {name}"));
                    break;
                };
                let bytes = match fs::read(&target.path) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        failure = Some(format!("sudoers-fragment-target-unreadable {name}"));
                        break;
                    }
                };
                digest.update(name.as_bytes());
                digest.update([0]);
                digest.update(&bytes);
                digest.update([0]);
            }
            if let Some(signal) = failure {
                evidence.member_flags["sudoers"] = json!(signal);
            } else {
                evidence.member_flags["sudoers"] = json!({
                    "source_sha": receipt.source_head,
                    "pinned_by": receipt.source_head,
                    "fragments": fragments,
                    "fragments_sha256": format!("{:x}", digest.finalize())
                });
            }
        }
    }
    if signals.is_empty() {
        match crate::atoms::r#do::transaction::compute_syzygy_sha(
            &evidence.mint.caduceus_sha,
            &evidence.mint.partner_sha,
            evidence.mint.gui_sha.as_deref(),
            evidence.mint.keyman_sha.as_deref(),
        ) {
            Ok(sha) => evidence.mint.syzygy_sha = Some(sha),
            Err(signal) => signals.push(signal),
        }
    }
    evidence.mint.signal = signals.first().cloned().unwrap_or_else(|| "none".into());
    evidence.observations["signals"] = json!(signals);
    let stamp = crate::atoms::ask::collective_stamp::current_with_fire_seal();
    evidence.stamp_verdict = stamp.verdict.clone();
    evidence.stamp_sha = if stamp.verdict.as_deref() == Some("VALID") {
        stamp
            .stamp_sha
            .as_deref()
            .filter(|sha| valid_lower_hex(sha, 64))
            .map(str::to_owned)
    } else {
        None
    };
    evidence.stamp_signal = stamp.signal.clone();
    evidence.observations["wukong_staff_stamp"] = stamp.as_json();
    let mut fire_seal_members_match = false;
    if let Some(fire_seal) = stamp.fire_seal.as_ref() {
        evidence.observations["wukong_fire_seal"] =
            crate::atoms::ask::collective_stamp::FireSealObservation::as_json(fire_seal);
        fire_seal_members_match = stamp.list_unreadable().is_none()
            && stamp.has_safe_member()
            && stamp.verdict.as_deref() == Some("VALID")
            && fire_seal.status == "VALID";
    }
    if stamp.verdict.as_deref() == Some("VALID") {
        let mut actual_sources = serde_json::Map::new();
        let mut first_stamp_signal = None;
        for member in &stamp.declared_members {
            let mode = stamp.member_mode(member);
            let (actual_sha, provenance) = match member.as_str() {
                // The committed beam is the worn Caduceus proof; the resolver's
                // selected release flag is only the desired source watermark.
                "caduceus" => (
                    (!evidence.mint.caduceus_sha.is_empty())
                        .then(|| evidence.mint.caduceus_sha.clone()),
                    "beam.lock.caduceus_sha",
                ),
                "harmonia" => (
                    valid_lower_hex(&receipt.source_head, 40)
                        .then(|| receipt.source_head.clone()),
                    "transaction.source_head",
                ),
                "sbin" => match committed_sbin_source_sha(dir, receipt) {
                    Some(sha) => (sha, "modules.sbin.sbin-source-sync.json+command.json"),
                    None => (
                        committed_routine_source_sha(
                            dir,
                            receipt,
                            member,
                            &["pull-repo"],
                            "resolved_commit",
                        ),
                        "routine-child.outputs.resolved_commit",
                    ),
                },
                "coronatio" | "arcadia" | "noesis" => (
                    committed_routine_source_sha(
                        dir,
                        receipt,
                        member,
                        &["fetch-artifact", "build-crate", "build"],
                        "source_build_sha",
                    ),
                    "routine-child.outputs.source_build_sha",
                ),
                "documentation" => (
                    committed_documentation_source_sha(dir, receipt),
                    "modules.documentation.documentation-source-sync.json+command.json",
                ),
                "keyman" => (
                    committed_keyman_source_sha(dir, receipt),
                    "keyman committed git-artifact or release-binary receipt",
                ),
                _ => (None, "unsupported-member"),
            };
            let expected_sha = stamp.stamp_target(member);
            let matches = actual_sha
                .as_deref()
                .zip(expected_sha)
                .map(|(actual, expected)| actual == expected);
            if fire_seal_members_match && mode == "safe" {
                fire_seal_members_match = actual_sha
                    .as_deref()
                    .zip(stamp.seal_target(member))
                    .is_some_and(|(actual, expected)| actual == expected);
            }
            actual_sources.insert(
                member.clone(),
                json!({
                    "source_sha": actual_sha,
                    "stamp_sha": expected_sha,
                    "effective_target": stamp.target(member),
                    "matches": matches,
                    "provenance": provenance,
                    "mode": mode,
                    "followed": if stamp.seal_target(member).is_some() {
                        "seal"
                    } else if expected_sha.is_some() {
                        "stamp"
                    } else {
                        "newest"
                    },
                }),
            );
            match (actual_sha.as_deref(), expected_sha) {
                (Some(actual), Some(expected)) if actual == expected => {}
                (Some(_), _) if mode == "safe" => {
                    first_stamp_signal
                        .get_or_insert_with(|| format!("wukong-staff-unstamped {member}"));
                }
                (Some(_), _) => {}
                (None, _) => {
                    first_stamp_signal.get_or_insert_with(|| {
                        format!("wukong-staff-committed-source-unavailable {member}")
                    });
                }
            }
        }
        evidence.observations["wukong_staff_member_sources"] = Value::Object(actual_sources);
        evidence.stamp_signal = first_stamp_signal.unwrap_or_else(|| {
            if !stamp.declared_members.is_empty()
                && !stamp.declared_members.iter().any(|member| stamp.member_mode(member) == "safe")
            {
                "wukong-staff-not-followed".into()
            } else {
                "none".into()
            }
        });
    }
    if let Some(fire_seal) = stamp.fire_seal.as_ref() {
        evidence.observations["wukong_fire_seal_members_match"] = json!(fire_seal_members_match);
        let signal = if let Some(cause) = stamp.list_unreadable() {
            format!("wukong-safe-modules-list-unreadable {cause}")
        } else if stamp.has_safe_member() && !fire_seal_members_match {
            format!("wukong-fire-unsealed {}", fire_seal.profile)
        } else {
            "none".into()
        };
        evidence.observations["wukong_fire_seal_close_signal"] = json!(signal);
        if evidence.mint.signal == "none" && signal != "none" {
            evidence.mint.signal = signal.clone();
            signals.push(signal);
            evidence.observations["signals"] = json!(signals);
        }
    }
    // Validate before any consumer can persist the mint. A desync refuses the
    // digest, never the already committed module transaction or its receipt.
    let value = transaction_value(receipt, &evidence, None);
    if let Ok(seat) = &seats.update_set {
        if let Err(signal) = seat.validate(&value) {
            evidence.mint.syzygy_sha = None;
            evidence.mint.signal = signal.clone();
            evidence.observations["update_set_seat"] = json!(signal);
        }
    }
    evidence
}

fn transaction_value(
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    evidence: &SyzygyEvidence,
    failed_step: Option<&str>,
) -> serde_json::Value {
    use serde_json::{json, Value};
    let mut enriched = receipt.clone();
    enriched.syzygy_sha = evidence.mint.syzygy_sha.clone();
    enriched.syzygy_signal = evidence.mint.signal.clone();
    let mut value = crate::atoms::r#do::transaction::project_update_set_v1(&enriched);
    value["event"] = json!("new-artifact");
    value["held_back_by"] = json!([]);
    value["member_flags"] = evidence.member_flags.clone();
    value["member_flag_observations"] = evidence.observations.clone();
    value["stamp_verdict"] = evidence
        .stamp_verdict
        .clone()
        .map(Value::String)
        .unwrap_or(Value::Null);
    value["stamp_sha"] = evidence
        .stamp_sha
        .clone()
        .map(Value::String)
        .unwrap_or(Value::Null);
    value["stamp_signal"] = json!(evidence.stamp_signal);
    value["wukong_staff_stamp"] = evidence
        .observations
        .get("wukong_staff_stamp")
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(fire_seal) = evidence.observations.get("wukong_fire_seal") {
        value["wukong_fire_seal"] = fire_seal.clone();
    }
    value["wukong_staff_member_sources"] = evidence
        .observations
        .get("wukong_staff_member_sources")
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(members) = value.get_mut("members").and_then(Value::as_array_mut) {
        for member in members {
            let source = member.get("member").and_then(Value::as_str)
                .and_then(|name| {
                    evidence.member_flags.get(name).and_then(|flag| flag.get("source_sha"))
                        .or_else(|| evidence.observations.get(name)
                            .and_then(|observed| observed.pointer("/selected/source_sha")))
                }).cloned().unwrap_or(Value::Null);
            member["source_sha"] = source;
        }
    }
    if let Some(step) = failed_step { value["failed_step"] = json!(step); }
    value
}

pub(crate) fn augment_run_json_with_stamp(
    dir: &Path,
    evidence: &SyzygyEvidence,
) -> Result<(), String> {
    let path = dir.join("run.json");
    let bytes = fs::read(&path).map_err(|error| {
        format!(
            "transaction-run-json-read-failed {}: {error}",
            path.display()
        )
    })?;
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "transaction-run-json-parse-failed {}: {error}",
            path.display()
        )
    })?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| format!("transaction-run-json-not-object {}", path.display()))?;
    object.insert(
        "stamp_verdict".into(),
        evidence
            .stamp_verdict
            .clone()
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "stamp_sha".into(),
        evidence
            .stamp_sha
            .clone()
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "stamp_signal".into(),
        serde_json::Value::String(evidence.stamp_signal.clone()),
    );
    object.insert(
        "wukong_staff_stamp".into(),
        evidence
            .observations
            .get("wukong_staff_stamp")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    );
    if let Some(fire_seal) = evidence.observations.get("wukong_fire_seal") {
        object.insert("wukong_fire_seal".into(), fire_seal.clone());
    } else {
        object.remove("wukong_fire_seal");
    }
    object.insert(
        "wukong_staff_member_sources".into(),
        evidence
            .observations
            .get("wukong_staff_member_sources")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "syzygy_sha".into(),
        evidence
            .mint
            .syzygy_sha
            .clone()
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "syzygy_signal".into(),
        serde_json::Value::String(evidence.mint.signal.clone()),
    );
    write_json_atomic(&path, &value)
}

pub(crate) fn write_transaction_receipt(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    evidence: &SyzygyEvidence,
    failed_step: Option<&str>,
) -> Result<(), String> {
    let value = transaction_value(receipt, evidence, failed_step);
    crate::receipts::write_sibling_receipt(&dir.join("update-set.json"), &value, crate::receipts::SiblingReceipt::UpdateSet)
}

pub(crate) fn write_transaction_rollback_receipt(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    evidence: &SyzygyEvidence,
    failed_step: Option<&str>,
    restored_paths: &[String],
    pointer_restores: &[crate::known_good_ledger::KnownGoodPointerRestore],
    rollback_errors: &[String],
) -> Result<(), String> {
    let mut value = transaction_value(receipt, evidence, failed_step);
    value["transaction_state"] = serde_json::to_value(&receipt.state)
        .map_err(|error| format!("transaction-state-serialize-failed: {error}"))?;
    value["restored_paths"] = serde_json::json!(restored_paths);
    value["known_good_pointer_restores"] = serde_json::json!(pointer_restores);
    value["rollback_errors"] = serde_json::json!(rollback_errors);
    crate::receipts::write_sibling_receipt(&dir.join("update-set.json"), &value, crate::receipts::SiblingReceipt::UpdateSet)
}

#[cfg(test)]
mod syzygy_mint_tests {
    use super::*;
    use std::{collections::BTreeMap, fs, path::Path};

    fn transaction(state: crate::atoms::r#do::transaction::TransactionState) -> crate::atoms::r#do::transaction::TransactionReceipt {
        crate::atoms::r#do::transaction::TransactionReceipt {
            schema: "harmonia.transaction.v1",
            state,
            profile_id: "test".into(),
            profile_identity: "test".into(),
            source_head: "test".into(),
            gui: None,
            gui_member: None,
            syzygy_sha: None,
            syzygy_signal: "none".into(),
            member_modules: BTreeMap::new(),
            held_root_members: Default::default(),
            rollback_ran: false,
            children: Vec::new(),
            target_count: 0,
            service_count: 0,
            caduceus_count: 0,
        }
    }

    #[test]
    fn non_committed_transaction_preserves_failure_signal() {
        let receipt = transaction(crate::atoms::r#do::transaction::TransactionState::Open);
        let mint = committed_syzygy_mint_with_sudoers(Path::new("/does/not/exist"), &receipt, &BTreeMap::new(), &[]);
        assert_eq!(mint.caduceus_sha, "");
        assert_eq!(mint.partner_sha, "");
        assert_eq!(mint.gui_sha, None);
        assert_eq!(mint.syzygy_sha, None);
        assert_eq!(mint.env_sha, "");
        assert_eq!(mint.signal, "syzygy-transaction-not-committed");
    }

    #[test]
    fn committed_mint_carries_env_sha_from_current_beam_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let env_sha = "b".repeat(64);
        fs::write(
            dir.path().join("beam.json"),
            serde_json::json!({
                "schema": "harmonia.beam-compare.v1",
                "state": "aligned",
                "converged": true,
                "lock": {"caduceus_sha": "a".repeat(40), "env_sha": env_sha},
                "lock_source": "literal",
                "door": null,
                "first_divergent_member": null,
                "first_missing_signal": "none",
                "authorization": "none"
            })
            .to_string(),
        )
        .unwrap();
        let mut receipt = transaction(crate::atoms::r#do::transaction::TransactionState::Committed);
        // No sbin child: this beam-provenance test must not query the forge.
        receipt.member_modules = BTreeMap::from([
            ("caduceus".into(), vec!["module-caduceus".into()]),
        ]);
        receipt.children = vec![
            crate::atoms::r#do::transaction::ProjectionChild {
                ordinal: 0,
                member: "caduceus".into(),
                target_indices: Vec::new(),
                service_indices: Vec::new(),
                source_sha: None,
            },
        ];

        let mint = committed_syzygy_mint_with_sudoers(dir.path(), &receipt, &BTreeMap::new(), &[]);
        assert_eq!(mint.env_sha, "b".repeat(64));
        assert_eq!(mint.caduceus_sha, "a".repeat(40));
        assert_eq!(mint.member_flags["caduceus"]["source_sha"], "a".repeat(40));
        assert_eq!(mint.syzygy_sha, None);
        let seats = crate::atoms::ask::mint_seats::at_start();
        assert_eq!(mint.signal, seats.signal().unwrap_or("syzygy-required-partner-missing"));
        let mut signals = seats.signal().into_iter().collect::<Vec<_>>();
        signals.push("syzygy-required-partner-missing");
        assert_eq!(mint.observations["signals"], serde_json::json!(signals));
    }

    #[test]
    fn missing_or_malformed_beam_evidence_fails_the_mint() {
        let dir = tempfile::tempdir().unwrap();
        let receipt = transaction(crate::atoms::r#do::transaction::TransactionState::Committed);
        let seats = crate::atoms::ask::mint_seats::at_start();
        let assert_failed = |mint: &SyzygyEvidence, beam_signal: &str| {
            assert_eq!(mint.signal, seats.signal().unwrap_or(beam_signal));
            assert_eq!(mint.syzygy_sha, None);
            let mut signals = seats.signal().into_iter().collect::<Vec<_>>();
            signals.extend([
                beam_signal,
                "syzygy-caduceus-member-missing",
                "syzygy-required-partner-missing",
            ]);
            assert_eq!(mint.observations["signals"], serde_json::json!(signals));
        };
        let mint = committed_syzygy_mint_with_sudoers(dir.path(), &receipt, &BTreeMap::new(), &[]);
        assert_failed(&mint, "syzygy-beam-receipt-absent");
        assert_eq!(mint.member_flags["caduceus"], "syzygy-beam-receipt-absent");
        assert_eq!(mint.env_sha, "");

        fs::write(dir.path().join("beam.json"), "{}").unwrap();
        let mint = committed_syzygy_mint_with_sudoers(dir.path(), &receipt, &BTreeMap::new(), &[]);
        assert_failed(&mint, "syzygy-beam-receipt-malformed");
        assert_eq!(mint.member_flags["caduceus"], "syzygy-beam-receipt-malformed");
        assert_eq!(mint.env_sha, "");

        fs::write(
            dir.path().join("beam.json"),
            serde_json::json!({
                "schema": "harmonia.beam-compare.v1",
                "lock": {"caduceus_sha": "a".repeat(40), "env_sha": "A".repeat(64)}
            })
            .to_string(),
        )
        .unwrap();
        let mint = committed_syzygy_mint_with_sudoers(dir.path(), &receipt, &BTreeMap::new(), &[]);
        assert_failed(&mint, "syzygy-beam-env_sha-invalid");
        assert_eq!(mint.caduceus_sha, "a".repeat(40));
        assert_eq!(mint.env_sha, "");
    }
}

/// Persist a JSON receipt through the attest durability membrane.
fn is_backup_path(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "backups")
}

fn make_receipt_tree_readable(path: &Path) -> Result<(), String> {
    let root = Path::new("/var/lib/harmonia/receipts");
    let Ok(relative) = path.strip_prefix(root) else {
        return Ok(());
    };
    if is_backup_path(relative) {
        return Ok(());
    }
    let mut current = root.to_path_buf();
    #[cfg(unix)]
    {
        set_engine_mode(&current, 0o755)
            .map_err(|e| format!("receipt-directory-mode-failed {}: {e}", current.display()))?;
        for component in relative.components() {
            current.push(component);
            set_engine_mode(&current, 0o755)
                .map_err(|e| format!("receipt-directory-mode-failed {}: {e}", current.display()))?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ProposalOwnerPolicy {
    CurrentProcess,
}

#[cfg(unix)]
fn proposal_owner(policy: ProposalOwnerPolicy) -> (u32, u32) {
    match policy {
        ProposalOwnerPolicy::CurrentProcess => {
            (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
        }
    }
}

#[cfg(not(unix))]
fn proposal_owner(_policy: ProposalOwnerPolicy) -> (u32, u32) {
    (0, 0)
}

/// Atomically converge a receipt file to exact bytes, without touching an equal file.
pub(crate) fn write_receipt_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<bool, String> {
    if let Some(parent) = path.parent() {
        convergence_receipts::migrate_latest_receipt_ancestor(parent)?;
    }
    let target = match fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!(
                "receipt-observe-failed {}: {error}",
                path.display()
            ))
        }
    };
    let strict_receipt = !is_backup_path(path);
    if let Some(metadata) = &target {
        if !metadata.file_type().is_file() {
            return Err(format!("receipt-collision {}", path.display()));
        }
        if strict_receipt {
            verify_receipt_owner(path)?;
            #[cfg(unix)]
            if metadata.permissions().mode() & 0o7777 != 0o644 {
                return Err(format!("receipt-mode-mismatch {}", path.display()));
            }
        }
        if fs::read(path)
            .map_err(|error| format!("receipt-read-failed {}: {error}", path.display()))?
            == bytes
        {
            return Ok(false);
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("receipt-parent-missing {}", path.display()))?;
    path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("receipt-name-invalid {}", path.display()))?;
    prepare_receipt_parent(parent)?;
    let (uid, gid) = proposal_owner(ProposalOwnerPolicy::CurrentProcess);
    put_engine_file_owned(path, bytes, 0o644, uid, gid)
        .map_err(|error| format!("receipt-atomic-promote-failed: {error}"))?;
    Ok(true)
}

pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_receipt_bytes_atomic(path, bytes).map(|_| ())
}

pub(crate) fn write_json_atomic(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    write_json_atomic_stamped(path, value).map(|_| ())
}

pub(crate) fn write_json_atomic_stamped(path: &Path, value: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut stamped = value.clone();
    if let Some(run_id) = crate::receipts::receipt_run_id(path) {
        if let Some(object) = stamped.as_object_mut() {
            object.insert("run_id".into(), serde_json::json!(run_id));
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&stamped)
        .map_err(|error| format!("receipt-serialize-failed {}: {error}", path.display()))?;
    bytes.push(b'\n');
    write_receipt_bytes_atomic(path, &bytes)?;
    Ok(stamped)
}

fn verify_receipt_owner(path: &Path) -> Result<(), String> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("receipt-owner-observe-failed {}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected = proposal_owner(ProposalOwnerPolicy::CurrentProcess);
        if (metadata.uid(), metadata.gid()) != expected {
            return Err(format!("receipt-owner-mismatch {} expected_uid={} expected_gid={} actual_uid={} actual_gid={}", path.display(), expected.0, expected.1, metadata.uid(), metadata.gid()));
        }
    }
    Ok(())
}

pub(crate) fn prepare_receipt_parent(parent: &Path) -> Result<(), String> {
    convergence_receipts::migrate_latest_receipt_ancestor(parent)?;
    ensure_engine_dir(parent)
        .map_err(|error| format!("receipt-parent-create-failed {}: {error}", parent.display()))?;
    make_receipt_tree_readable(parent)
}


pub(crate) fn redact_secrets(value: &str, secrets: &[String]) -> String {
    secrets.iter().fold(value.to_owned(), |out, secret| {
        if secret.is_empty() {
            out
        } else {
            out.replace(secret, "[REDACTED]")
        }
    })
}
fn redact_receipt(receipt: &Receipt, secrets: &[String]) -> Receipt {
    let mut redacted = receipt.clone();
    let redact = |value: &str| redact_secrets(value, secrets);
    redacted.atom = redact(&redacted.atom);
    redacted.message = redact(&redacted.message);
    redacted.drift = match redacted.drift {
        super::Drift::Current => super::Drift::Current,
        super::Drift::File {
            expected_sha256,
            actual_sha256,
        } => super::Drift::File {
            expected_sha256: redact(&expected_sha256),
            actual_sha256: actual_sha256.as_deref().map(redact),
        },
        super::Drift::Command {
            expected_code,
            actual_code,
        } => super::Drift::Command {
            expected_code,
            actual_code,
        },
        super::Drift::Unit { expected, actual } => super::Drift::Unit {
            expected: redact(&expected),
            actual: redact(&actual),
        },
        super::Drift::Http {
            expected_status,
            actual_status,
        } => super::Drift::Http {
            expected_status,
            actual_status,
        },
    };
    redacted
}
fn failure_signal(receipt: &Receipt) -> Option<String> {
    if receipt.ok { return None; }
    Some(match &receipt.drift {
        super::Drift::Command { actual_code: Some(code), .. } => format!("command-exit-code-{code}"),
        super::Drift::Http { actual_status: Some(status), .. } => format!("http-status-{status}"),
        super::Drift::Unit { .. } => "unit-not-converged".into(),
        super::Drift::File { .. } => "file-not-converged".into(),
        _ => format!("{}-failed", receipt.atom),
    })
}

pub(crate) fn attest(
    _log: &Path, receipt: &Receipt, declared_secrets: &[String], changed: bool,
) -> Result<(), String> {
    if !crate::deeds::should_record(receipt.ok, changed) { return Ok(()); }
    let redacted = redact_receipt(receipt, declared_secrets);
    let signal = failure_signal(&redacted);
    crate::deeds::record(&redacted.atom,"harmonia",redacted.ok,changed,None,None,None,
        signal.as_deref(),None)?;
    Ok(())
}

/// Attest a managed ConfigPlane file with typed, structural category and
/// disposition fields. The shared four-field Receipt remains unchanged.
pub(crate) fn attest_config_plane(
    _log: &Path,
    receipt: &Receipt,
    declared_secrets: &[String],
    witness: &ConfigPlaneWitness,
    changed: bool,
) -> Result<(), String> {
    let redacted = redact_receipt(receipt, declared_secrets);
    let mut redacted_witness = witness.clone();
    redacted_witness.path = redact_secrets(&redacted_witness.path, declared_secrets);
    redacted_witness.module_id = redact_secrets(&redacted_witness.module_id, declared_secrets);

    crate::receipts::retain_config_witness(&redacted_witness)?;
    if !crate::deeds::should_record(redacted.ok, changed) {return Ok(());}
    let signal = failure_signal(&redacted);
    crate::deeds::record(&redacted.atom,&redacted_witness.path,redacted.ok,changed,None,None,
        Some(&redacted_witness.module_id),signal.as_deref(),None)?;
    Ok(())
}
