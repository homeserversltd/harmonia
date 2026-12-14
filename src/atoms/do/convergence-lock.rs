use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) const ENGINE_RUN_LOCK_PATH: &str = "/var/lib/harmonia/engine-run.lock";
pub(crate) const HOME_CONSOLE_UPDATE_LOCK_PATH: &str = "/run/harmonia/homeconsole-update.lock";
pub(crate) const HOME_SERVER_UPDATE_LOCK_PATH: &str = "/run/harmonia/homeserver-update.lock";
pub(crate) const HOMETV_UPDATE_LOCK_PATH: &str = "/run/harmonia/hometv-update.lock";

pub(crate) fn engine_run_lock_path() -> PathBuf {
    PathBuf::from(ENGINE_RUN_LOCK_PATH)
}
#[derive(Debug)]
pub(crate) enum EngineRunLockFailure {
    Busy,
    Unavailable(String),
}

pub(crate) struct EngineRunLockGuard {
    // Closing this descriptor releases the lock; the pathname must persist.
    _file: fs::File,
}

#[cfg(unix)]
pub(crate) fn engine_run_lock_pid_is_live(pid: u32) -> Result<bool, String> {
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(true),
        _ => Err(format!(
            "engine-run-lock-pid-probe-failed pid={pid}: {error}"
        )),
    }
}

#[cfg(not(unix))]
pub(crate) fn engine_run_lock_pid_is_live(_pid: u32) -> Result<bool, String> {
    Err("engine-run-lock-pid-probe-unsupported".to_string())
}

#[cfg(unix)]
pub(crate) fn try_acquire_engine_run_lock() -> Result<EngineRunLockGuard, EngineRunLockFailure> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;

    let witness = crate::atoms::projectio::engine_state_witness();
    let path = engine_run_lock_path();
    let parent = path.parent().ok_or_else(|| EngineRunLockFailure::Unavailable(
        format!("engine-run-lock-parent-missing {}", path.display())
    ))?;
    crate::atoms::projectio::engine_make_dir(&witness, parent).map_err(|error| {
        EngineRunLockFailure::Unavailable(format!(
            "engine-run-lock-parent-create-failed {}: {error}", parent.display()
        ))
    })?;
    let failure = |operation: &str, error: io::Error| EngineRunLockFailure::Unavailable(
        format!("engine-run-lock-{operation}-failed {}: {error}", path.display())
    );

    // Projectio creates/checks the persistent inode. Its lock opener is write-only;
    // reopen through the pen for readback by act_fd_write and verify the same inode.
    let created = crate::atoms::projectio::engine_open_lock(&witness, &path)
        .map_err(|error| failure("open", error))?;
    let directory = fs::File::open(parent).map_err(|error| failure("parent-open", error))?;
    let name = path.file_name().ok_or_else(|| EngineRunLockFailure::Unavailable(
        format!("engine-run-lock-name-missing {}", path.display())
    ))?;
    let file = crate::atoms::projectio::act_at_open_write(&witness, &directory, name)
        .map_err(|error| failure("open", error))?;
    let first = created.metadata().map_err(|error| failure("stat", error))?;
    let second = file.metadata().map_err(|error| failure("stat", error))?;
    if (first.dev(), first.ino()) != (second.dev(), second.ino()) {
        return Err(EngineRunLockFailure::Unavailable(format!(
            "engine-run-lock-inode-changed {}", path.display()
        )));
    }
    let fd = file.as_raw_fd();
    // act_at_open_write uses O_CLOEXEC: explicitly refuse a descriptor that would
    // survive renew-self's exec and keep its own successor from acquiring the lock.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(failure("fd-flags", io::Error::last_os_error()));
    }
    if flags & libc::FD_CLOEXEC == 0 {
        return Err(EngineRunLockFailure::Unavailable(format!(
            "engine-run-lock-close-on-exec-missing {}", path.display()
        )));
    }
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Err(EngineRunLockFailure::Busy);
        }
        return Err(failure("flock", error));
    }
    let contents = format!("pid={}\n", std::process::id());
    crate::atoms::projectio::act_fd_write(&witness, &file, contents.as_bytes(), Some(&path))
        .map_err(|error| failure("write", error))?;
    Ok(EngineRunLockGuard { _file: file })
}

#[cfg(not(unix))]
pub(crate) fn try_acquire_engine_run_lock() -> Result<EngineRunLockGuard, EngineRunLockFailure> {
    Err(EngineRunLockFailure::Unavailable("engine-run-lock-unsupported".into()))
}

#[derive(Debug)]
pub(crate) struct ConvergenceLockBusy;

pub(crate) struct ConvergenceLockGuard {
    _file: std::fs::File,
}

#[cfg(unix)]
pub(crate) fn try_acquire_homeconsole_update_lock(
    lock_path: &Path,
) -> Result<ConvergenceLockGuard, ConvergenceLockBusy> {
    use std::os::unix::io::AsRawFd;
    let witness = crate::atoms::projectio::engine_state_witness();

    if let Some(parent) = lock_path.parent() {
        crate::atoms::projectio::engine_make_dir(&witness, parent).map_err(|_| ConvergenceLockBusy)?;
    }
    let file = crate::atoms::projectio::engine_open_lock(&witness, lock_path)
        .map_err(|_| ConvergenceLockBusy)?;
    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc == -1 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(ConvergenceLockBusy);
        }
        return Err(ConvergenceLockBusy);
    }
    Ok(ConvergenceLockGuard { _file: file })
}
pub(crate) fn try_acquire_homeserver_update_lock(
    lock_path: &Path,
) -> Result<ConvergenceLockGuard, ConvergenceLockBusy> {
    try_acquire_homeconsole_update_lock(lock_path)
}
pub(crate) fn homeconsole_update_lock_path() -> PathBuf {
    std::env::var("HARMONIA_HOME_CONSOLE_UPDATE_LOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(HOME_CONSOLE_UPDATE_LOCK_PATH))
}
pub(crate) fn homeserver_update_lock_path() -> PathBuf {
    std::env::var("HARMONIA_HOMESERVER_UPDATE_LOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(HOME_SERVER_UPDATE_LOCK_PATH))
}
pub(crate) fn hometv_update_lock_path() -> PathBuf {
    if let Some(path) = std::env::var_os("HARMONIA_HOMETV_UPDATE_LOCK") {
        return PathBuf::from(path);
    }
    if let Some(path) = std::env::var_os("HARMONIA_TV_UPDATE_LOCK") {
        return PathBuf::from(path);
    }
    let current = PathBuf::from(HOMETV_UPDATE_LOCK_PATH);
    let legacy = PathBuf::from("/run/harmonia/tv-update.lock");
    if !current.exists() && legacy.exists() { legacy } else { current }
}
pub(crate) fn try_acquire_hometv_update_lock(
    lock_path: &Path,
) -> Result<ConvergenceLockGuard, ConvergenceLockBusy> {
    try_acquire_homeconsole_update_lock(lock_path)
}
#[cfg(not(unix))]
pub(crate) fn try_acquire_homeconsole_update_lock(
    _lock_path: &Path,
) -> Result<ConvergenceLockGuard, ConvergenceLockBusy> {
    Err(ConvergenceLockBusy)
}
