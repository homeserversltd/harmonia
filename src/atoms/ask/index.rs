//! Typed, bounded, non-blocking observation atoms.
pub(crate) mod device_config;
pub(crate) mod device_profile;
pub(crate) mod package_updates;
pub(crate) mod kernel_purge;
#[path = "change_unit.rs"]
pub(crate) mod change_unit;
#[path = "pull_repo.rs"]
pub(crate) mod pull_repo;
#[path = "backfill_file.rs"]
pub(crate) mod backfill_file;
#[path = "build_crate.rs"]
pub(crate) mod build_crate;
#[path = "fetch_artifact.rs"]
pub(crate) mod fetch_artifact;
pub(crate) mod http;
#[path = "build_venv.rs"]
pub(crate) mod build_venv;

#[path = "change_mode.rs"]
pub(crate) mod change_mode;
#[path = "change_owner.rs"]
pub(crate) mod change_owner;
#[path = "check_health.rs"]
pub(crate) mod check_health;
#[path = "beam.rs"]
pub(crate) mod beam;
#[path = "member_flag.rs"]
pub(crate) mod member_flag;
#[path = "collective_stamp.rs"]
pub(crate) mod collective_stamp;
pub(crate) mod rfc3339;
#[path = "caduceus_door.rs"]
pub(crate) mod caduceus_door;
pub(crate) mod caduceus_http;
pub(crate) mod xenia_seat;
#[path = "mint_seats.rs"]
pub(crate) mod mint_seats;
#[path = "ruyi.rs"]
pub(crate) mod ruyi;
#[path = "copy_file.rs"]
pub(crate) mod copy_file;
#[path = "install_package.rs"]
pub(crate) mod install_package;
#[path = "package_ceiling.rs"]
pub(crate) mod package_ceiling;
#[path = "make_link.rs"]
pub(crate) mod make_link;
#[path = "remove_dir.rs"]
pub(crate) mod remove_dir;
#[path = "remove_file.rs"]
pub(crate) mod remove_file;
#[path = "build_aur_pinned.rs"]
pub(crate) mod build_aur_pinned;
#[path = "install_aur_pinned.rs"]
pub(crate) mod install_aur_pinned;
#[path = "replace_process.rs"]
pub(crate) mod replace_process;
#[path = "set_clock.rs"]
pub(crate) mod set_clock;
#[path = "write_file.rs"]
pub(crate) mod write_file;
use super::{ask_file, CommandObservation, FileObservation};
use super::r#do::run_command::{capture_command, CaptureBound, CaptureError};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

pub(crate) fn list_fd_xattrs(file: &File) -> std::io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    use std::os::fd::AsRawFd;
    let fd = file.as_raw_fd();
    let size = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0) };
    if size < 0 { return Err(std::io::Error::last_os_error()); }
    let mut names = vec![0u8; size as usize];
    if size > 0 {
        let got = unsafe { libc::flistxattr(fd, names.as_mut_ptr().cast(), names.len()) };
        if got < 0 { return Err(std::io::Error::last_os_error()); }
        names.truncate(got as usize);
        if names.last() != Some(&0) { return Err(std::io::Error::other("projectio-xattr-list-invalid")); }
    }
    let mut result = Vec::new();
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let c = std::ffi::CString::new(name).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let size = unsafe { libc::fgetxattr(fd, c.as_ptr(), std::ptr::null_mut(), 0) };
        if size < 0 { return Err(std::io::Error::last_os_error()); }
        let mut value = vec![0u8; size as usize];
        if size > 0 {
            let got = unsafe { libc::fgetxattr(fd, c.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
            if got < 0 { return Err(std::io::Error::last_os_error()); }
            value.truncate(got as usize);
        }
        result.push((name.to_vec(), value));
    }
    result.sort();
    Ok(result)
}

pub(crate) fn check_at_identity(dir: &File, name: &std::ffi::OsStr, file: &File, path: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    if path.components().any(|part| part == std::path::Component::ParentDir) {
        return Err(std::io::Error::other(format!("projectio-path-dotdot-refused {}", path.display())));
    }
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "projectio-invalid-component"));
    }
    let name_c = std::ffi::CString::new(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mismatch = |act| std::io::Error::other(format!("projectio-readback-{act}-mismatch {}", path.display()));
    if path.file_name() != Some(name) { return Err(mismatch("parent-at")); }
    let parent = path.parent().ok_or_else(|| mismatch("parent-at"))?;
    let held_parent = dir.metadata()?;
    let named_parent = std::fs::symlink_metadata(parent)?;
    if !held_parent.is_dir() || !named_parent.is_dir() || (held_parent.dev(), held_parent.ino()) != (named_parent.dev(), named_parent.ino()) {
        return Err(mismatch("parent-at"));
    }
    let held = file.metadata()?;
    let mut named = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstatat(dir.as_raw_fd(), name_c.as_ptr(), &mut named, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if !held.is_file() || named.st_mode & libc::S_IFMT != libc::S_IFREG || (held.dev(), held.ino()) != (named.st_dev as u64, named.st_ino as u64) {
        return Err(mismatch("identity-at"));
    }
    Ok(())
}

const OUTPUT_LIMIT: usize = 16 * 1024;
/// Bounds a door's honest reply.
pub(crate) const DOOR_REPLY_LIMIT: usize = 4 * 1024 * 1024;

/// The unlock failure is distinguishable from a failure to acquire the probe.
#[derive(Debug)]
pub(crate) struct FlockProbeReleaseError(std::io::Error);
impl std::fmt::Display for FlockProbeReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { self.0.fmt(f) }
}
impl std::error::Error for FlockProbeReleaseError {}

pub(crate) fn probe_exclusive_flock_free(file: &File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock { return Ok(false); }
        return Err(error);
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } != 0 {
        let error = std::io::Error::last_os_error();
        return Err(std::io::Error::new(error.kind(), FlockProbeReleaseError(error)));
    }
    Ok(true)
}

const HISTORY_TIMEOUT: Duration = Duration::from_secs(30);
const HISTORY_OUTPUT_LIMIT: usize = 64 * 1024 * 1024;
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) fn local_datetime_for_unix_seconds(seconds: u64) -> Result<String, String> {
    let instant = format!("@{seconds}");
    let mut command = Command::new("/usr/bin/date");
    command.env_clear().env("TZ", ":/etc/localtime").env("LC_ALL", "C").env("LANG", "C")
        .args(["--date", &instant, "+%F %T"]);
    let output = capture_command(&mut command, None, Duration::from_secs(10), CaptureBound::Strict(256), CaptureBound::Prefix(0));
    let status = output.status.map_err(|error| format!("hermes-maintenance-daily-window-clock-unavailable: {error}"))?;
    if !status.success() {
        return Err(format!("hermes-maintenance-daily-window-clock-unavailable: exit_code={:?}", status.code()));
    }
    Ok(std::str::from_utf8(&output.stdout)
        .map_err(|_| "hermes-maintenance-daily-window-clock-invalid")?
        .trim_end_matches('\n').to_owned())
}

pub(crate) fn git_head_sha(root: &Path) -> Option<String> {
    let mut command = Command::new("git");
    command.args(["rev-parse", "HEAD"]).current_dir(root);
    let out = capture_command(&mut command, None, HISTORY_TIMEOUT, CaptureBound::Strict(256), CaptureBound::Prefix(0));
    if !out.status.ok()?.success() { return None; }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sha.len() != 40 || !sha.chars().all(|ch| ch.is_ascii_hexdigit()) { return None; }
    Some(sha)
}

fn history_command(root: &Path) -> std::process::Command {
    let mut command = std::process::Command::new("git");
    command.arg("--no-optional-locks").arg("-c").arg(format!("safe.directory={}", root.display())).arg("-C").arg(root)
        .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0").env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env_remove("GIT_DIR").env_remove("GIT_WORK_TREE").env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY").env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    command
}

pub(crate) fn history_changed_at(root: &Path, relative: &Path) -> Option<String> {
    let mut command = history_command(root);
    command.args(["log", "-1", "--format=%cI", "--"]).arg(relative);
    let output = capture_command(&mut command, None, HISTORY_TIMEOUT, CaptureBound::Strict(256), CaptureBound::Prefix(0));
    if !output.status.ok()?.success() { return None; }
    let mut lines = std::str::from_utf8(&output.stdout).ok()?.lines();
    let date = lines.next()?.trim();
    (!date.is_empty() && !date.contains('\r') && lines.next().is_none()).then(|| date.to_owned())
}

pub(crate) fn history_git(root: &Path, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>, String> {
    history_git_until(root, args, input, Instant::now() + HISTORY_TIMEOUT, "git")
}

fn history_git_until(root: &Path, args: &[&str], input: Option<&[u8]>, deadline: Instant, stage: &str) -> Result<Vec<u8>, String> {
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() { return Err(format!("config-history-{stage}-timed-out")); }
    let mut command = history_command(root);
    command.args(args);
    let output = capture_command(&mut command, input, timeout, CaptureBound::Strict(HISTORY_OUTPUT_LIMIT), CaptureBound::Prefix(0));
    let status = output.status.map_err(|error| match error {
        CaptureError::Spawn(error) => format!("config-history-{stage}-start: {error}"),
        CaptureError::Input(error) => format!("config-history-stdin: {error}"),
        CaptureError::Timeout => format!("config-history-{stage}-timed-out"),
        error => format!("config-history-{stage}-wait: {error}"),
    })?;
    if !status.success() { return Err(format!("config-history-{stage}-failed")); }
    Ok(output.stdout)
}

pub(crate) fn git_oid(bytes: &[u8]) -> Option<String> {
    let oid = std::str::from_utf8(bytes).ok()?.trim();
    if matches!(oid.len(), 40 | 64) && oid.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        Some(oid.to_owned())
    } else { None }
}

pub(crate) fn history_blob_at(root: &Path, commit: &str, path: &Path) -> Option<(String, Vec<u8>)> {
    history_blob_at_until(root, commit, path, Instant::now() + HISTORY_TIMEOUT)
}

fn history_blob_at_until(root: &Path, commit: &str, path: &Path, deadline: Instant) -> Option<(String, Vec<u8>)> {
    if git_oid(commit.as_bytes()).is_none() { return None; }
    let spec = format!("{}:{}", commit, path.to_str()?);
    let oid = git_oid(&history_git_until(root, &["rev-parse", "--verify", &spec], None, deadline, "git").ok()?)?;
    let bytes = history_git_until(root, &["cat-file", "blob", &oid], None, deadline, "git").ok()?;
    Some((oid, bytes))
}

pub(crate) fn history_find_blob(root: &Path, path: &Path, live_oid: &str, live: &[u8]) -> Result<Option<(String, Vec<u8>)>, String> {
    let deadline = Instant::now() + HISTORY_TIMEOUT;
    let find = format!("--find-object={live_oid}");
    let path_text = path.to_str().ok_or("config-history-path-not-utf8")?;
    let log = history_git_until(root, &["log", "--format=%H", &find, "--", path_text], None, deadline, "log")?;
    let log = std::str::from_utf8(&log).map_err(|error| format!("config-history-log-read: {error}"))?;
    for line in log.lines() {
        if Instant::now() >= deadline { return Err("config-history-log-timed-out".into()); }
        if let Some((oid, bytes)) = history_blob_at_until(root, line, path, deadline) {
            if oid == live_oid && bytes == live { return Ok(Some((oid, bytes))); }
        }
    }
    if Instant::now() >= deadline { return Err("config-history-log-timed-out".into()); }
    Ok(None)
}

/// Read only recent revisions of this declared path. The window excludes the
/// current blob, is unique by object identity, and shares one time/byte budget.
pub(crate) fn history_known_good_blobs(
    root: &Path, path: &Path, current_oid: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    const MAX_BLOBS: usize = 16;
    const MAX_BYTES: usize = 8 * 1024 * 1024;
    let path_text = path.to_str().ok_or("config-history-path-not-utf8")?;
    let deadline = Instant::now() + HISTORY_TIMEOUT;
    let log = history_git_until(root, &["log", "--max-count=32", "--format=%H", "--", path_text], None, deadline, "log")?;
    let log = std::str::from_utf8(&log).map_err(|error| format!("config-history-log-read: {error}"))?;
    let mut seen = std::collections::BTreeSet::from([current_oid.to_owned()]);
    let mut blobs = Vec::new();
    let mut remaining = MAX_BYTES;
    for commit in log.lines() {
        if blobs.len() == MAX_BLOBS || remaining == 0 { break; }
        if Instant::now() >= deadline { return Err("config-history-window-timed-out".into()); }
        let spec = format!("{commit}:{path_text}");
        let Ok(raw) = history_git_until(root, &["rev-parse", "--verify", &spec], None, deadline, "resolve") else { continue; };
        let Some(oid) = git_oid(&raw) else { continue; };
        if !seen.insert(oid.clone()) { continue; }
        let Ok(raw_size) = history_git_until(root, &["cat-file", "-s", &oid], None, deadline, "size") else { continue; };
        let Some(size) = std::str::from_utf8(&raw_size).ok().and_then(|size| size.trim().parse::<usize>().ok()) else { continue; };
        if size > remaining { continue; }
        let Ok(bytes) = history_git_until(root, &["cat-file", "blob", &oid], None, deadline, "blob") else { continue; };
        if bytes.len() != size { continue; }
        remaining -= size;
        blobs.push((oid, bytes));
    }
    Ok(blobs)
}

pub(crate) fn is_hex_sha(s: &str) -> bool {
    s.len() >= 7 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn file(path: &Path) -> Result<FileObservation, String> {
    ask_file(path)
}

pub(crate) fn read_dir(path: &Path) -> std::io::Result<std::fs::ReadDir> {
    std::fs::read_dir(path)
}

pub(crate) fn metadata(path: &Path) -> std::io::Result<std::fs::Metadata> {
    std::fs::metadata(path)
}

pub(crate) fn read_link(path: &Path) -> std::io::Result<std::path::PathBuf> {
    std::fs::read_link(path)
}

pub(crate) fn open_read_only(path: &Path) -> std::io::Result<std::fs::File> {
    File::open(path)
}

#[cfg(unix)]
pub(crate) fn open_read_only_with_flags(path: &Path, custom_flags: i32) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true).custom_flags(custom_flags).open(path)
}

pub(crate) fn bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

pub(crate) fn nofollow_metadata(path: &Path) -> std::io::Result<std::fs::Metadata> {
    std::fs::symlink_metadata(path)
}

pub(crate) fn raw_text(path: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

pub(crate) fn is_dir(path: &Path) -> bool {
    path.is_dir()
}

pub(crate) fn canonicalize_path(path: &Path) -> std::io::Result<std::path::PathBuf> {
    std::fs::canonicalize(path)
}

pub(crate) fn sha256_regular_file(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let metadata = std::fs::metadata(path).map_err(|e| format!("installed-state-read-failed: {e}"))?;
    if !metadata.is_file() { return Err("installed-state-not-regular-file".into()); }
    let mut file = File::open(path).map_err(|e| format!("installed-state-read-failed: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let read = file.read(&mut buffer).map_err(|e| format!("installed-state-read-failed: {e}"))?;
        if read == 0 { break; }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn directory_entries_if_present(path: &Path) -> std::io::Result<Option<std::fs::ReadDir>> {
    match std::fs::read_dir(path) {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => return Err(error),
    }
}

pub(crate) fn read_regular_nofollow_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = match options.open(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(error) => return Err(format!("legacy-feed-open-failed: {error}")),
        Ok(file) => file,
    };
    if !file.metadata().map_err(|error| format!("legacy-feed-metadata-failed: {error}"))?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| format!("legacy-feed-read-failed: {error}"))?;
    Ok(Some(bytes))
}

pub(crate) fn text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("ask-text-read {}: {error}", path.display()))
}

pub(crate) fn optional_text(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("ask-text-read {}: {error}", path.display())),
    }
}

pub(crate) fn exists(path: &Path) -> bool {
    std::fs::metadata(path).is_ok()
}

pub(crate) fn directory_entries(path: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut entries = std::fs::read_dir(path)
        .map_err(|e| format!("ask-directory-open: {e}"))?
        .map(|entry| {
            entry
                .map(|e| e.path())
                .map_err(|e| format!("ask-directory-entry: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    Ok(entries)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathKind {
    RegularFile,
    Symlink,
    Other,
}

pub(crate) fn path_kind(path: &Path) -> Result<Option<PathKind>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(Some(PathKind::RegularFile)),
        Ok(metadata) if metadata.file_type().is_symlink() => Ok(Some(PathKind::Symlink)),
        Ok(_) => Ok(Some(PathKind::Other)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

pub(crate) fn link_target(path: &Path) -> Result<std::path::PathBuf, String> {
    std::fs::read_link(path).map_err(|error| error.to_string())
}

#[cfg(unix)]
pub(crate) fn file_mode(path: &Path) -> Result<u32, String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|metadata| metadata.permissions().mode() & 0o7777)
        .map_err(|error| error.to_string())
}

#[cfg(not(unix))]
pub(crate) fn file_mode(_path: &Path) -> Result<u32, String> {
    Ok(0)
}

pub(crate) fn file_if_present(path: &Path) -> Result<Option<FileObservation>, String> {
    match File::open(path) {
        Ok(_) => ask_file(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("ask-file-open: {error}")),
    }
}

#[derive(Debug)]
pub(crate) enum BoundedBytesError {
    Spawn(std::io::Error),
    OutputTooLargeOrUnreadable,
    Wait(std::io::Error),
    TimedOut,
    NonZeroExit,
}

/// Capture an archive observation, stopping extraction at the byte or time bound.
pub(crate) fn capture_bounded_bytes(
    program: &str, args: &[&str], env_remove: &[&str], limit: u64,
) -> Result<Vec<u8>, BoundedBytesError> {
    let mut command = Command::new(program);
    command.args(args);
    for name in env_remove { command.env_remove(name); }
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let output = capture_command(&mut command, None, ARCHIVE_TIMEOUT, CaptureBound::Strict(limit), CaptureBound::Prefix(0));
    let status = output.status.map_err(|error| match error {
        CaptureError::Spawn(error) => BoundedBytesError::Spawn(error),
        CaptureError::Wait(error) => BoundedBytesError::Wait(error),
        CaptureError::Timeout => BoundedBytesError::TimedOut,
        _ => BoundedBytesError::OutputTooLargeOrUnreadable,
    })?;
    if !status.success() { return Err(BoundedBytesError::NonZeroExit); }
    Ok(output.stdout)
}

pub(crate) fn read_only_command_with_timeout(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> CommandObservation {
    read_only_command_with_timeout_and_limit(program, args, timeout, OUTPUT_LIMIT)
}

/// The same bounded capture with a caller-owned stdout bound, for the few
/// observations whose honest reply is larger than a command's ordinary output
/// (a LAN roster with perspectives). stderr keeps the ordinary bound.
pub(crate) fn read_only_command_with_timeout_and_limit(
    program: &str,
    args: &[String],
    timeout: Duration,
    stdout_limit: usize,
) -> CommandObservation {
    read_only_command_with_env_timeout_and_limit(program, args, &[], timeout, stdout_limit)
}

pub(crate) fn read_only_command_with_env_and_timeout(
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> CommandObservation {
    read_only_command_with_env_timeout_and_limit(program, args, envs, timeout, OUTPUT_LIMIT)
}

fn read_only_command_with_env_timeout_and_limit(
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    timeout: Duration,
    stdout_limit: usize,
) -> CommandObservation {
    let mut command = Command::new(program);
    command.args(args).envs(envs.iter().copied());
    let output = capture_command(&mut command, None, timeout, CaptureBound::Prefix(stdout_limit), CaptureBound::Prefix(OUTPUT_LIMIT));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    match &output.status {
        Err(CaptureError::Timeout) => stderr = format!("command timed out after {}s; {stderr}", timeout.as_secs()),
        Err(error) if stderr.is_empty() => stderr = error.to_string(),
        _ => (),
    }
    CommandObservation {
        program: program.into(),
        args: args.to_vec(),
        ok: output.status.as_ref().is_ok_and(std::process::ExitStatus::success),
        code: output.status.ok().and_then(|status| status.code()),
        stdout,
        stderr,
    }
}


fn systemctl_program() -> String {
    "/usr/bin/systemctl".into()
}

// Connect only to an existing account manager. Never log in to create one.
pub(crate) fn account_manager_ids(user: &str) -> Result<(u32, u32), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;
    let valid = user.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        && user.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'));
    if !valid { return Err("release-binary-service-user-invalid".into()); }
    let name = std::ffi::CString::new(user).map_err(|_| "release-binary-service-user-invalid")?;
    let account = crate::atoms::os::account(&name).ok_or("release-binary-user-manager-absent")?;
    let (uid, gid) = (account.uid, account.gid);
    let socket = format!("/run/user/{uid}/systemd/private");
    let metadata = std::fs::symlink_metadata(&socket).map_err(|_| "release-binary-user-manager-absent")?;
    if !metadata.file_type().is_socket() || metadata.uid() != uid || UnixStream::connect(&socket).is_err() {
        return Err("release-binary-user-manager-absent".into());
    }
    Ok((uid, gid))
}

pub(crate) fn account_systemctl_args(user: &str, arguments: &[String]) -> Result<Vec<String>, String> {
    let (uid, gid) = account_manager_ids(user)?;
    // Drop privileges directly, without PAM session creation or its read logs.
    let mut args = vec![format!("--reuid={uid}"), format!("--regid={gid}"), "--clear-groups".into(), "--".into(), "/usr/bin/env".into(),
        format!("XDG_RUNTIME_DIR=/run/user/{uid}"), format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"),
        systemctl_program(), "--user".into()];
    args.extend_from_slice(arguments);
    Ok(args)
}

pub(crate) fn account_systemd_state_query(kind: &str, unit: &str, user: &str, timeout_secs: u64) -> CommandObservation {
    let args = match kind {
        "is-enabled" | "is-active" => vec![kind.into(), unit.into()],
        "load-state" | "unit-file-state" | "needs-reload" | "main-pid" => {
            let property = match kind { "load-state" => "LoadState", "unit-file-state" => "UnitFileState", "main-pid" => "MainPID", _ => "NeedDaemonReload" };
            vec!["show".into(), format!("--property={property}"), "--value".into(), unit.into()]
        }
        _ => return CommandObservation { program: "/usr/bin/setpriv".into(), args: vec![], ok: false, code: None, stdout: String::new(), stderr: format!("unsupported systemd state kind {kind}") },
    };
    match account_systemctl_args(user, &args) {
        Ok(args) => read_only_command_with_timeout("/usr/bin/setpriv", &args, Duration::from_secs(timeout_secs)),
        Err(error) => CommandObservation { program: "/usr/bin/setpriv".into(), args: vec![], ok: false, code: None, stdout: String::new(), stderr: error },
    }
}

fn systemctl_scope_args(user: bool, target_user: Option<&str>) -> Vec<String> {
    if !user {
        return Vec::new();
    }
    let mut args = vec!["--user".to_string()];
    if let Some(target_user) = target_user.filter(|value| !value.trim().is_empty()) {
        args.push(format!("--machine={target_user}@.host"));
    }
    args
}

fn systemctl_read_command(
    user: bool,
    target_user: Option<&str>,
    arguments: Vec<String>,
) -> (String, Vec<String>) {
    // Only bypass the login path when an existing account manager can answer.
    if user && crate::atoms::os::effective_uid() == 0 {
        if let Some(args) = target_user
            .filter(|target| !target.trim().is_empty())
            .and_then(|target| account_systemctl_args(target, &arguments).ok())
        {
            return ("/usr/bin/setpriv".into(), args);
        }
    }

    let mut args = systemctl_scope_args(user, target_user);
    args.extend(arguments);
    (systemctl_program(), args)
}

pub(crate) fn systemd_state_query(
    kind: &str,
    unit: &str,
    user: bool,
    target_user: Option<&str>,
    timeout_secs: u64,
) -> CommandObservation {
    let mut args = Vec::new();
    match kind {
        "is-enabled" | "is-active" => args.extend([kind.into(), unit.into()]),
        "load-state" | "unit-file-state" | "needs-reload" | "main-pid" => {
            let property = match kind {
                "load-state" => "LoadState",
                "unit-file-state" => "UnitFileState",
                "main-pid" => "MainPID",
                _ => "NeedDaemonReload",
            };
            args.extend([
                "show".into(),
                format!("--property={property}"),
                "--value".into(),
                unit.into(),
            ]);
        }
        _ => {
            return CommandObservation {
                program: systemctl_program(),
                args: systemctl_scope_args(user, target_user),
                ok: false,
                code: None,
                stdout: String::new(),
                stderr: format!("unsupported systemd state kind {kind}"),
            }
        }
    }
    let (program, args) = systemctl_read_command(user, target_user, args);
    read_only_command_with_timeout(&program, &args, Duration::from_secs(timeout_secs))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FsKind {
    File,
    Directory,
    Symlink,
    Other,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FsIdentity {
    pub device: u64,
    pub inode: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XattrObservation {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FsPreimage {
    pub path: std::path::PathBuf,
    pub present: bool,
    pub kind: Option<FsKind>,
    pub bytes: Option<Vec<u8>>,
    pub link_target: Option<std::path::PathBuf>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub identity: Option<FsIdentity>,
    pub xattrs: Vec<XattrObservation>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParentIdentity {
    pub path: std::path::PathBuf,
    pub identity: Option<FsIdentity>,
}

/// Capture no-follow extended attributes without treating errors as absence.
pub(crate) fn capture_xattrs_strict(path: &Path) -> Result<Vec<crate::atoms::r#do::remove_dir::Xattr>, String> {
    use crate::atoms::r#do::remove_dir::Xattr;
    let mut attrs = read_xattrs(path, true)?;
    attrs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(attrs.into_iter().map(|attr| Xattr { name: attr.name, value: attr.value }).collect())
}

#[cfg(unix)]
fn observed_xattrs(path: &Path) -> Result<Vec<XattrObservation>, String> {
    read_xattrs(path, false)
}

fn read_xattrs(path: &Path, strict: bool) -> Result<Vec<XattrObservation>, String> {
    use crate::atoms::os::{get_xattr, list_xattr};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let list_error = |error: std::io::Error| {
        if strict { format!("ask-llistxattr: {error}") } else { error.to_string() }
    };
    let get_error = |error: std::io::Error| {
        if strict { format!("ask-lgetxattr: {error}") } else { error.to_string() }
    };
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "ask-path-nul")?;
    let size = match list_xattr(&path, &mut []) {
        Ok(0) => return Ok(Vec::new()),
        Ok(size) => size,
        Err(_) if !strict => return Ok(Vec::new()),
        Err(error) => return Err(list_error(error)),
    };
    let mut names = vec![0u8; size];
    let size = list_xattr(&path, &mut names).map_err(list_error)?;
    let mut out = Vec::new();
    for name in names[..size].split(|byte| *byte == 0).filter(|name| !name.is_empty()) {
        let c_name = CString::new(name).map_err(|_| "ask-xattr-nul")?;
        let size = get_xattr(&path, &c_name, &mut []).map_err(get_error)?;
        let mut value = vec![0u8; if strict { size.max(1) } else { size }];
        if !value.is_empty() {
            let read = get_xattr(&path, &c_name, &mut value).map_err(get_error)?;
            // Preimages keep the exact read length; observations retain their
            // original size-probe length if the value shrinks between calls.
            if strict {
                value.truncate(read);
            }
        }
        out.push(XattrObservation { name: name.to_vec(), value });
    }
    Ok(out)
}

#[cfg(not(unix))]
fn observed_xattrs(_: &Path) -> Result<Vec<XattrObservation>, String> {
    Ok(vec![])
}

pub(crate) fn fs_preimage(path: &Path) -> Result<FsPreimage, String> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FsPreimage {
                path: path.to_path_buf(),
                present: false,
                kind: None,
                bytes: None,
                link_target: None,
                mode: None,
                uid: None,
                gid: None,
                identity: None,
                xattrs: vec![],
            })
        }
        Err(e) => return Err(format!("ask-stat {}: {e}", path.display())),
    };
    let ft = m.file_type();
    #[cfg(unix)]
    let (mode, uid, gid, identity) = (
        Some(m.mode() & 0o7777),
        Some(m.uid()),
        Some(m.gid()),
        Some(FsIdentity {
            device: m.dev(),
            inode: m.ino(),
        }),
    );
    #[cfg(not(unix))]
    let (mode, uid, gid, identity) = (None, None, None, None);
    let kind = if ft.is_file() {
        FsKind::File
    } else if ft.is_dir() {
        FsKind::Directory
    } else if ft.is_symlink() {
        FsKind::Symlink
    } else {
        FsKind::Other
    };
    let bytes = matches!(kind, FsKind::File)
        .then(|| std::fs::read(path))
        .transpose()
        .map_err(|e| e.to_string())?;
    let link_target = matches!(kind, FsKind::Symlink)
        .then(|| std::fs::read_link(path))
        .transpose()
        .map_err(|e| e.to_string())?;
    Ok(FsPreimage {
        path: path.to_path_buf(),
        present: true,
        kind: Some(kind),
        bytes,
        link_target,
        mode,
        uid,
        gid,
        identity,
        xattrs: observed_xattrs(path)?,
    })
}
pub(crate) fn parent_identity(path: &Path) -> Result<ParentIdentity, String> {
    let p = path.parent().ok_or("ask-parent-missing")?;
    Ok(ParentIdentity {
        path: p.to_path_buf(),
        identity: fs_preimage(p)?.identity,
    })
}

pub(crate) fn parse_managed_file_modes(
    args: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<std::collections::BTreeMap<String, u32>, String> {
    let Some(value) = args.get("file_modes") else {
        return Ok(std::collections::BTreeMap::new());
    };
    if value.is_null() {
        return Ok(std::collections::BTreeMap::new());
    }
    let Some(modes) = value.as_object() else {
        return Err("managed-files-file-modes-not-object".into());
    };
    modes
        .iter()
        .map(|(target, value)| {
            if !Path::new(target).is_absolute() {
                return Err(format!(
                    "managed-files-file-mode-target-not-absolute:{target}"
                ));
            }
            let mode = value
                .as_u64()
                .filter(|mode| *mode <= 0o777)
                .ok_or_else(|| format!("managed-files-file-mode-invalid:{target}"))?;
            Ok((target.clone(), mode as u32))
        })
        .collect()
}


/// Return the declared one-level base for an already selected module root.
pub(crate) fn profile_extends(module_root: &Path) -> Result<Option<String>, String> {
    let index = module_root.parent().map(|dir| dir.join("index.json"));
    let Some(index) = index else { return Ok(None) };
    let text = match std::fs::read_to_string(&index) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("profile-index-read-failed {}: {error}", index.display())),
    };
    let raw: serde_json::Value = serde_json::from_str(&text).map_err(|err| format!("profile-index-parse-failed {}: {err}", index.display()))?;
    match raw.get("extends").or_else(|| raw.get("source_extends")) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let id = value.as_str().ok_or_else(|| format!("profile-extends-invalid overlay={} value={value}", raw.get("id").and_then(serde_json::Value::as_str).unwrap_or("<unknown>")))?;
            validate_profile_id(id)?;
            Ok(Some(id.to_owned()))
        }
    }
}

pub(crate) fn validate_profile_id(profile_id: &str) -> Result<(), String> {
    if profile_id.trim().is_empty() || profile_id.contains('/') || profile_id.contains('\\') || profile_id == "." || profile_id == ".." {
        Err(format!("profile-id-invalid id={profile_id}"))
    } else {
        Ok(())
    }
}
