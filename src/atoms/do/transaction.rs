//! Sealed projection types, rollback settlement, and convergence locks.

pub(crate) mod convergence_lock {
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use std::cell::Cell;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

const ENGINE_LOCK_FD: &str = "HARMONIA_INHERITED_ENGINE_LOCK_FD";
const PROFILE_LOCK_FD: &str = "HARMONIA_INHERITED_PROFILE_LOCK_FD";
pub(crate) const TOOLCHAIN_HANDOFF: &str = "HARMONIA_TOOLCHAIN_RATCHET_HANDOFF";

thread_local! {
    static ENGINE_LOCK: Cell<Option<RawFd>> = const { Cell::new(None) };
    static PROFILE_LOCK: Cell<Option<RawFd>> = const { Cell::new(None) };
}

struct HeldLock {
    _file: fs::File,
    slot: &'static std::thread::LocalKey<Cell<Option<RawFd>>>,
    _on_press_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl HeldLock {
    fn new(file: fs::File, slot: &'static std::thread::LocalKey<Cell<Option<RawFd>>>) -> Self {
        assert!(slot.replace(Some(file.as_raw_fd())).is_none());
        Self { _file: file, slot, _on_press_thread: std::marker::PhantomData }
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        self.slot.set(None);
        // Close, never LOCK_UN: a fork/exec successor can share this description.
    }
}

pub(crate) fn set_lock_cloexec(fd: RawFd, enabled: bool) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let new = if enabled { flags | libc::FD_CLOEXEC } else { flags & !libc::FD_CLOEXEC };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, new) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn inherited_fd(key: &str) -> Result<Option<RawFd>, String> {
    std::env::var_os(key).map(|value| {
        value.to_str().and_then(|text| text.parse::<RawFd>().ok()).filter(|fd| *fd > 2)
            .ok_or_else(|| format!("inherited-lock-fd-invalid {key}"))
    }).transpose()
}

// Close-on-exec before dispatch, including refusals that never reach adoption.
pub(crate) fn seal_inherited_lock_fds() -> Result<(), String> {
    for key in [ENGINE_LOCK_FD, PROFILE_LOCK_FD] {
        if let Some(fd) = inherited_fd(key)? {
            set_lock_cloexec(fd, true).map_err(|e| format!("inherited-lock-fd-flags-failed {key}: {e}"))?;
        }
    }
    Ok(())
}

fn adopt_lock(key: &str, path: &Path, allowed: bool) -> Result<Option<fs::File>, String> {
    use std::os::unix::fs::MetadataExt;

    let Some(fd) = inherited_fd(key)? else { return Ok(None) };
    std::env::remove_var(key);
    let invalid = || format!("inherited-lock-invalid {key} {}", path.display());
    let other = if key == ENGINE_LOCK_FD { PROFILE_LOCK_FD } else { ENGINE_LOCK_FD };
    if !allowed || inherited_fd(other)? == Some(fd) {
        return Err(invalid());
    }
    set_lock_cloexec(fd, true).map_err(|e| format!("{}: {e}", invalid()))?;
    let mut opened = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, opened.as_mut_ptr()) } != 0 {
        return Err(format!("{}: {}", invalid(), io::Error::last_os_error()));
    }
    let opened = unsafe { opened.assume_init() };
    let named = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", invalid()))?;
    if !named.is_file() || (opened.st_dev, opened.st_ino) != (named.dev(), named.ino()) {
        return Err(invalid());
    }
    // Inode equality alone also accepts an independently opened, unlocked FD.
    // Linux fdinfo shows locks owned by this open file description.
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
        .map_err(|e| format!("{}: {e}", invalid()))?;
    if !info.lines().any(|line| line.strip_prefix("lock:").is_some_and(|lock| {
        lock.split_whitespace().skip(1).take(3).eq(["FLOCK", "ADVISORY", "WRITE"])
    })) {
        return Err(invalid());
    }
    // Only take ownership after checking a live, distinct, exclusive lock FD.
    Ok(Some(unsafe { fs::File::from_raw_fd(fd) }))
}

pub(crate) fn carry_renew_self_locks(command: &mut std::process::Command) -> Result<[Option<RawFd>; 2], String> {
    let engine = ENGINE_LOCK.get().ok_or("engine-reexec-engine-lock-not-held")?;
    let profile = PROFILE_LOCK.get();
    command.env(ENGINE_LOCK_FD, engine.to_string()).env_remove(PROFILE_LOCK_FD);
    if let Some(fd) = profile {
        command.env(PROFILE_LOCK_FD, fd.to_string());
    }
    Ok([Some(engine), profile])
}

pub(crate) fn carry_toolchain_lock(command: &mut std::process::Command) -> Result<(), String> {
    use std::os::unix::process::CommandExt;

    let fd = ENGINE_LOCK.get().ok_or("toolchain-ratchet-engine-lock-not-held")?;
    command.env(ENGINE_LOCK_FD, fd.to_string());
    // Only the forked child clears the flag. The parent keeps both its lock
    // and CLOEXEC through the child's completion and the parent's readback.
    unsafe { command.pre_exec(move || set_lock_cloexec(fd, false)); }
    Ok(())
}

pub(crate) enum ModuleHoldAcquisition {
    Held,
    Acquired(ModuleHoldGuard),
}

pub(crate) struct ModuleHoldGuard {
    _file: fs::File,
}

#[cfg(unix)]
pub(crate) fn try_acquire_module_hold(scope: &str) -> Result<ModuleHoldAcquisition, String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    if !crate::tools::ladder::valid_hold_scope(scope) {
        return Err("module-hold-scope-invalid".into());
    }
    let dir = PathBuf::from("/run/harmonia/holds");
    fs::DirBuilder::new().recursive(true).mode(0o755).create(&dir)
        .map_err(|e| format!("module-hold-dir-create-failed {}: {e}", dir.display()))?;
    let directory = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&dir).map_err(|e| format!("module-hold-dir-open-failed {}: {e}", dir.display()))?;
    let meta = directory.metadata().map_err(|e| format!("module-hold-dir-stat-failed: {e}"))?;
    if !meta.is_dir() || meta.uid() != 0 || meta.gid() != 0 {
        return Err("module-hold-dir-owner-invalid".into());
    }
    if meta.mode() & 0o7777 != 0o755 {
        directory.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("module-hold-dir-mode-failed: {e}"))?;
    }

    let name = std::ffi::CString::new(format!("{scope}.lock")).map_err(|e| e.to_string())?;
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(),
        libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK, 0o644) };
    if fd < 0 {
        return Err(format!("module-hold-file-open-failed: {}", io::Error::last_os_error()));
    }
    use std::os::unix::io::FromRawFd;
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|e| format!("module-hold-file-stat-failed: {e}"))?;
    if !meta.is_file() || meta.uid() != 0 || meta.gid() != 0 || meta.nlink() != 1 {
        return Err("module-hold-file-owner-or-type-invalid".into());
    }
    if meta.mode() & 0o7777 != 0o644 {
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("module-hold-file-mode-failed: {e}"))?;
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(ModuleHoldAcquisition::Held);
        }
        return Err(format!("module-hold-flock-failed: {error}"));
    }
    Ok(ModuleHoldAcquisition::Acquired(ModuleHoldGuard { _file: file }))
}

#[cfg(not(unix))]
pub(crate) fn try_acquire_module_hold(_scope: &str) -> Result<ModuleHoldAcquisition, String> {
    Err("module-hold-unsupported".into())
}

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
    _held: HeldLock,
}

impl EngineRunLockFailure {
    pub(crate) fn signal(self) -> String {
        match self {
            Self::Busy => "run-in-progress".into(),
            Self::Unavailable(reason) => reason,
        }
    }
}

/// How the press reached this process; the caller observes the re-exec protocol.
#[derive(Clone, Copy)]
pub(crate) enum ReexecLockHandoff {
    NotReexec,
    Legacy,
    Required,
}

impl ReexecLockHandoff {
    fn allows_inherited(self) -> bool {
        !matches!(self, Self::NotReexec)
    }

    fn requires_inherited(self) -> bool {
        matches!(self, Self::Required)
    }
}

pub(crate) fn enter_engine_run_lock(
    allow_toolchain: bool,
    reexec: ReexecLockHandoff,
) -> Result<EngineRunLockGuard, EngineRunLockFailure> {
    let self_exec = reexec.allows_inherited();
    let toolchain = allow_toolchain && std::env::var(TOOLCHAIN_HANDOFF).as_deref() == Ok("1");
    if let Some(file) = adopt_lock(ENGINE_LOCK_FD, &engine_run_lock_path(), self_exec || toolchain)
        .map_err(EngineRunLockFailure::Unavailable)?
    {
        return Ok(EngineRunLockGuard { _held: HeldLock::new(file, &ENGINE_LOCK) });
    }
    if reexec.requires_inherited() {
        return Err(EngineRunLockFailure::Unavailable("engine-reexec-engine-lock-not-inherited".into()));
    }
    if toolchain && !self_exec {
        return Err(EngineRunLockFailure::Unavailable("toolchain-ratchet-engine-lock-not-inherited".into()));
    }
    // The first upgrade from a pre-handoff engine carries no lock descriptor.
    try_acquire_engine_run_lock()
}

pub(crate) fn ensure_press_engine_lock(
    apply: bool,
    observe_reexec: impl FnOnce() -> ReexecLockHandoff,
) -> Result<Option<EngineRunLockGuard>, String> {
    if apply && ENGINE_LOCK.get().is_none() {
        enter_engine_run_lock(false, observe_reexec()).map(Some).map_err(EngineRunLockFailure::signal)
    } else {
        Ok(None)
    }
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

    let path = engine_run_lock_path();
    let parent = path.parent().ok_or_else(|| EngineRunLockFailure::Unavailable(
        format!("engine-run-lock-parent-missing {}", path.display())
    ))?;
    crate::atoms::attest::ensure_engine_dir(parent).map_err(|error| {
        EngineRunLockFailure::Unavailable(format!(
            "engine-run-lock-parent-create-failed {}: {error}", parent.display()
        ))
    })?;
    let failure = |operation: &str, error: io::Error| EngineRunLockFailure::Unavailable(
        format!("engine-run-lock-{operation}-failed {}: {error}", path.display())
    );

    // Attest creates/checks the persistent inode. Its lock opener is write-only;
    // reopen through the pen for readback by engine_fd_write and verify the same inode.
    let created = crate::atoms::attest::open_engine_lock(&path)
        .map_err(|error| failure("open", error))?;
    let directory = fs::File::open(parent).map_err(|error| failure("parent-open", error))?;
    let name = path.file_name().ok_or_else(|| EngineRunLockFailure::Unavailable(
        format!("engine-run-lock-name-missing {}", path.display())
    ))?;
    let file = crate::atoms::attest::engine_at_open_write(&directory, name)
        .map_err(|error| failure("open", error))?;
    let first = created.metadata().map_err(|error| failure("stat", error))?;
    let second = file.metadata().map_err(|error| failure("stat", error))?;
    if (first.dev(), first.ino()) != (second.dev(), second.ino()) {
        return Err(EngineRunLockFailure::Unavailable(format!(
            "engine-run-lock-inode-changed {}", path.display()
        )));
    }
    let fd = file.as_raw_fd();
    // Normally CLOEXEC; only the named handoff temporarily clears it.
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
    crate::atoms::attest::engine_fd_write(&file, contents.as_bytes(), Some(&path))
        .map_err(|error| failure("write", error))?;
    Ok(EngineRunLockGuard { _held: HeldLock::new(file, &ENGINE_LOCK) })
}

#[cfg(not(unix))]
pub(crate) fn try_acquire_engine_run_lock() -> Result<EngineRunLockGuard, EngineRunLockFailure> {
    Err(EngineRunLockFailure::Unavailable("engine-run-lock-unsupported".into()))
}

#[derive(Debug)]
pub(crate) enum ConvergenceLockFailure {
    Busy,
    Unavailable(String),
}

pub(crate) struct ConvergenceLockGuard {
    _held: HeldLock,
}

#[cfg(unix)]
pub(crate) fn try_acquire_homeconsole_update_lock(
    lock_path: &Path,
    reexec: ReexecLockHandoff,
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
    if let Some(file) = adopt_lock(PROFILE_LOCK_FD, lock_path, reexec.allows_inherited())
        .map_err(ConvergenceLockFailure::Unavailable)?
    {
        return Ok(ConvergenceLockGuard { _held: HeldLock::new(file, &PROFILE_LOCK) });
    }
    if reexec.requires_inherited() {
        return Err(ConvergenceLockFailure::Unavailable("engine-reexec-profile-lock-not-inherited".into()));
    }
    let failure = |op: &str, error: io::Error| ConvergenceLockFailure::Unavailable(
        format!("profile-update-lock-{op}-failed {}: {error}", lock_path.display())
    );
    let parent = lock_path.parent().ok_or_else(|| ConvergenceLockFailure::Unavailable(
        format!("profile-update-lock-parent-missing {}", lock_path.display())
    ))?;
    crate::atoms::attest::ensure_engine_dir(parent).map_err(|e| failure("parent-create", e))?;
    let file = crate::atoms::attest::open_engine_lock(lock_path).map_err(|e| failure("open", e))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN) {
            return Err(ConvergenceLockFailure::Busy);
        }
        return Err(failure("flock", err));
    }
    Ok(ConvergenceLockGuard { _held: HeldLock::new(file, &PROFILE_LOCK) })
}
pub(crate) fn try_acquire_homeserver_update_lock(
    lock_path: &Path,
    reexec: ReexecLockHandoff,
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
    try_acquire_homeconsole_update_lock(lock_path, reexec)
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
    reexec: ReexecLockHandoff,
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
    try_acquire_homeconsole_update_lock(lock_path, reexec)
}
#[cfg(not(unix))]
pub(crate) fn try_acquire_homeconsole_update_lock(
    _lock_path: &Path,
    _reexec: ReexecLockHandoff,
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
    Err(ConvergenceLockFailure::Unavailable("profile-update-lock-unsupported".into()))
}
}

use std::{collections::{BTreeMap, BTreeSet}, path::{Path, PathBuf}};

#[derive(Clone, Debug, Default)]
pub(crate) struct TransactionCensus {
    pub profile_id: String,
    pub profile_identity: String,
    pub source_head: String,
    pub target_count: usize,
    pub service_count: usize,
    pub caduceus_count: usize,
    pub gui_face: String,
    pub gui_member: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct TransactionCensusSnapshot {
    pub profile_id: String,
    pub profile_identity: String,
    pub source_head: String,
    pub target_count: usize,
    pub service_count: usize,
    pub caduceus_count: usize,
    pub gui_face: String,
    pub gui_member: String,
}

impl From<&TransactionCensus> for TransactionCensusSnapshot {
    fn from(value: &TransactionCensus) -> Self {
        Self {
            profile_id: value.profile_id.clone(),
            profile_identity: value.profile_identity.clone(),
            source_head: value.source_head.clone(),
            target_count: value.target_count,
            service_count: value.service_count,
            caduceus_count: value.caduceus_count,
            gui_face: value.gui_face.clone(),
            gui_member: value.gui_member.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub path: PathBuf,
    pub member: String,
    pub module: String,
}

#[derive(Clone, Debug)]
pub(crate) struct ServiceBinding {
    pub name: String,
    pub user: bool,
    pub target_user: Option<String>,
    pub module: String,
}
#[derive(Clone, Debug)]
pub(crate) struct UpdatePlan {
    pub targets: Vec<Target>,
    pub services: Vec<ServiceBinding>,
    pub gui_face: Option<String>,
    pub gui_member: Option<String>,
    pub beam_convergent_count: usize,
    pub pinned_members: Option<Vec<String>>,
    pub member_modules: BTreeMap<String, Vec<String>>,
}

pub(crate) fn pointer_restore_errors(
    restores: &[crate::known_good_ledger::KnownGoodPointerRestore],
) -> Vec<String> {
    restores
        .iter()
        .filter_map(|restore| {
            restore.blocker.as_ref().map(|blocker| {
                format!(
                    "known-good-pointer-restore-failed surface={} from={} to={}: {blocker}",
                    restore.surface,
                    restore.from.as_deref().unwrap_or("absent-or-unreadable"),
                    restore.to.as_deref().unwrap_or("absent")
                )
            })
        })
        .collect()
}

pub(crate) fn finish_shadow_rollback(rollback_error: &mut Option<String>, pointer_errors: &[String]) {
    // Files and services are not the last rollback obligation. Keep the
    // press held if a pointer could not be restored, so recovery can retry.
    if rollback_error.is_none() && pointer_errors.is_empty() {
        *rollback_error = super::ritual::mark_shadow_closing().err();
    }
}

pub(crate) fn write_transaction_rollback_receipt(
    receipt_dir: &Path,
    txn: &ProjectionTransaction,
    mut receipt: TransactionReceipt,
    failed_step: &str,
    pointer_restores: &[crate::known_good_ledger::KnownGoodPointerRestore],
) -> Result<(), String> {
    let pointer_errors = pointer_restore_errors(pointer_restores);
    let mut rollback_errors = txn.rollback_errors.clone();
    rollback_errors.extend(pointer_errors.iter().cloned());
    if !pointer_errors.is_empty() {
        receipt.state = TransactionState::RollbackIncomplete;
    }
    let mint = crate::atoms::attest::committed_syzygy_mint_with_sudoers(
        receipt_dir,
        &receipt,
        &txn.sealed.sudoers_fragments,
        &txn.sealed.snapshot.roots,
    );
    crate::atoms::attest::write_transaction_rollback_receipt(
        receipt_dir,
        &receipt,
        &mint,
        Some(failed_step),
        &txn.restored_paths,
        pointer_restores,
        &rollback_errors,
    )
}

// The capture, commit, and rollback primitives are implemented in the ritual.
pub(crate) use super::ritual::{
    apply_projection, commit_projection, compute_syzygy_sha, project_update_set_v1,
    rollback_projection, seal_projection, transaction_receipt, validate_member_scoped_target,
    ProjectionTransaction, Snapshot, TransactionReceipt, TransactionState,
};

// Reap only the temporary siblings belonging to the declared targets.
pub(crate) fn cleanup_projection_temporaries(targets: impl IntoIterator<Item = PathBuf>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut warnings = Vec::new();
    for target in targets {
        if seen.insert(target.clone()) {
            if let Err(error) = super::projectio::cleanup_stale_temporaries_for_target(&target) {
                warnings.push(error);
            }
        }
    }
    warnings
}
