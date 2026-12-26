//! Profile/update adapters for the durable ritual owner in ritual.rs.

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
    #[cfg(feature = "test-facade")]
    let override_dir = std::env::var_os("HARMONIA_TEST_HOLD_DIR");
    #[cfg(not(feature = "test-facade"))]
    let override_dir: Option<std::ffi::OsString> = None;
    let expected_uid = if override_dir.is_some() { unsafe { libc::geteuid() } } else { 0 };
    let expected_gid = if override_dir.is_some() { unsafe { libc::getegid() } } else { 0 };
    let dir = override_dir.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/run/harmonia/holds"));
    fs::DirBuilder::new().recursive(true).mode(0o755).create(&dir)
        .map_err(|e| format!("module-hold-dir-create-failed {}: {e}", dir.display()))?;
    let directory = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&dir).map_err(|e| format!("module-hold-dir-open-failed {}: {e}", dir.display()))?;
    let meta = directory.metadata().map_err(|e| format!("module-hold-dir-stat-failed: {e}"))?;
    if !meta.is_dir() || meta.uid() != expected_uid || meta.gid() != expected_gid {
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
    if !meta.is_file() || meta.uid() != expected_uid || meta.gid() != expected_gid || meta.nlink() != 1 {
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

pub(crate) fn enter_engine_run_lock(allow_toolchain: bool) -> Result<EngineRunLockGuard, EngineRunLockFailure> {
    let self_exec = crate::bands::renew_self::self_update_reexec_guard_active();
    let toolchain = allow_toolchain && std::env::var(TOOLCHAIN_HANDOFF).as_deref() == Ok("1");
    if let Some(file) = adopt_lock(ENGINE_LOCK_FD, &engine_run_lock_path(), self_exec || toolchain)
        .map_err(EngineRunLockFailure::Unavailable)?
    {
        return Ok(EngineRunLockGuard { _held: HeldLock::new(file, &ENGINE_LOCK) });
    }
    if crate::bands::renew_self::self_update_carries_locks() {
        return Err(EngineRunLockFailure::Unavailable("engine-reexec-engine-lock-not-inherited".into()));
    }
    if toolchain && !self_exec {
        return Err(EngineRunLockFailure::Unavailable("toolchain-ratchet-engine-lock-not-inherited".into()));
    }
    // The first upgrade from a pre-handoff engine carries no lock descriptor.
    try_acquire_engine_run_lock()
}

pub(crate) fn ensure_press_engine_lock(apply: bool) -> Result<Option<EngineRunLockGuard>, String> {
    if apply && ENGINE_LOCK.get().is_none() {
        enter_engine_run_lock(false).map(Some).map_err(EngineRunLockFailure::signal)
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
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
    if let Some(file) = adopt_lock(PROFILE_LOCK_FD, lock_path, crate::bands::renew_self::self_update_reexec_guard_active())
        .map_err(ConvergenceLockFailure::Unavailable)?
    {
        return Ok(ConvergenceLockGuard { _held: HeldLock::new(file, &PROFILE_LOCK) });
    }
    if crate::bands::renew_self::self_update_carries_locks() {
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
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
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
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
    try_acquire_homeconsole_update_lock(lock_path)
}
#[cfg(not(unix))]
pub(crate) fn try_acquire_homeconsole_update_lock(
    _lock_path: &Path,
) -> Result<ConvergenceLockGuard, ConvergenceLockFailure> {
    Err(ConvergenceLockFailure::Unavailable("profile-update-lock-unsupported".into()))
}
}

use crate::Profile;
use crate::*;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    rc::Rc,
};

#[derive(Clone, Debug, Default)]
pub(crate) struct RefreshedProfileIdentity {
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ModuleRootConsistency {
}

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
#[derive(Clone, Debug, Default)]
pub(crate) struct RunCarrier {
    pub device_module_policy: Option<crate::bands::stage_profile::groups::DeviceModulePolicy>,
    /// This run only: populated by actual pointer movement, never quiet success.
    pub rung_promoted: Vec<String>,
    /// Per-surface pointer preimages and the last rung moved to by this run.
    pub known_good_pointer_moves:
        BTreeMap<String, crate::known_good_ledger::KnownGoodPointerMovement>,
    pub projection: Option<crate::bands::stage_profile::ProfileProjection>,
    pub update_plan: Option<UpdatePlan>,
    pub refreshed_profile: Option<RefreshedProfileIdentity>,
    pub module_root_consistency: Option<ModuleRootConsistency>,
    pub transaction_census: Option<TransactionCensus>,
    pub refreshed_profile_value: Option<crate::Profile>,
    pub sealed_snapshot: Option<Snapshot>,
    pub sealed_services: Option<Vec<crate::atoms::ask::change_unit::ServiceStateSnapshot>>,
    pub sealed_projection: Option<ProjectionTransaction>,
    pub deferred_terminal_summary: Option<crate::bands::report_home::DeferredRunSummary>,
    pub pending_run_receipt: Option<serde_json::Value>,
    pub terminal_deed_emitted: bool,
    pub terminal_failures: Vec<crate::hyalos::RunProfileFailure>,
}

pub(crate) type RunCarrierRef = Rc<RefCell<RunCarrier>>;

#[derive(Debug)]
pub(crate) struct RunContext {
    pub run_id: String,
    pub face: String,
    pub(crate) carrier: RunCarrierRef,
}

fn restore_known_good_pointer_movements(
    carrier: &RunCarrierRef,
    receipt_dir: &Path,
) -> Vec<crate::known_good_ledger::KnownGoodPointerRestore> {
    let movements = carrier
        .borrow()
        .known_good_pointer_moves
        .iter()
        .map(|(surface, movement)| (surface.clone(), movement.clone()))
        .collect::<Vec<_>>();
    let root = crate::known_good_ledger::integration_root(receipt_dir);
    let restores = movements
        .iter()
        .map(|(surface, movement)| {
            super::ritual::restore_journal_pointer(
                &root,
                surface,
                movement.from.as_deref(),
                movement.to.as_deref(),
                movement.pending.as_deref(),
            )
        })
        .collect();
    carrier.borrow_mut().known_good_pointer_moves.clear();
    restores
}

fn pointer_restore_errors(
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

fn finish_shadow_rollback(rollback_error: &mut Option<String>, pointer_errors: &[String]) {
    // Files and services are not the last rollback obligation. Keep the
    // press held if a pointer could not be restored, so recovery can retry.
    if rollback_error.is_none() && pointer_errors.is_empty() {
        *rollback_error = super::ritual::mark_shadow_closing().err();
    }
}

fn attach_pointer_rollback_to_run_receipt(
    carrier: &RunCarrierRef,
    transaction_error: &str,
    restores: &[crate::known_good_ledger::KnownGoodPointerRestore],
    rollback_errors: &[String],
) -> Result<(), String> {
    if restores.is_empty() {
        return Ok(());
    }
    let mut carried = carrier.borrow_mut();
    let run = carried.pending_run_receipt.as_mut()
        .ok_or_else(|| "known-good-pointer-run-receipt-unavailable".to_string())?;
    if run.get("schema").and_then(serde_json::Value::as_str) != Some("harmonia.run_profile.v1") {
        return Err("known-good-pointer-run-receipt-schema-mismatch".into());
    }
    run["error"] = serde_json::json!(transaction_error);
    run["known_good_pointer_restores"] = serde_json::json!(restores);
    run["rollback_errors"] = serde_json::json!(rollback_errors);
    Ok(())
}

// Preserve failure/deed timing while collecting rollback touches in memory.
fn refresh_run_touch_after_rollback(carrier: &RunCarrierRef) -> Result<(), String> {
    let mut carried = carrier.borrow_mut();
    let run = carried.pending_run_receipt.as_mut()
        .ok_or_else(|| "touch-refresh-run-receipt-unavailable".to_string())?;
    let object = run.as_object_mut().ok_or_else(|| "touch-refresh-run-receipt-not-object".to_string())?;
    object.insert("touch".to_string(), crate::atoms::touch::receipt());
    Ok(())
}

fn write_transaction_rollback_receipt(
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
    #[cfg(feature = "test-facade")]
    prepare_rollback_receipt_failure(receipt_dir)?;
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

fn append_errors(target: &mut String, errors: &[String]) {
    for error in errors {
        target.push_str("; ");
        target.push_str(error);
    }
}

// Compatibility/profile entrypoints remain here; the durable transaction owner lives in ritual.rs.
pub(crate) use super::ritual::{
    apply_projection, commit_projection, compute_syzygy_sha, project_update_set_v1,
    rollback_projection, seal_projection, transaction_receipt, validate_member_scoped_target,
    ProjectionTransaction, Snapshot, TransactionReceipt, TransactionState,
};
#[cfg(feature = "test-facade")]
pub(crate) use super::ritual::{validate_exact_root, validate_exact_root_at};

fn content_seat_apply_failure(preflight: &ModuleExecution, apply: bool) -> Option<&str> {
    (apply)
        .then(|| preflight.first_missing_signal.as_deref())
        .flatten()
        .filter(|signal| crate::bands::renew_self::is_content_seat_failure(signal))
}

fn write_run_refusal_receipt(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    reason: &str,
) -> Result<(), String> {
    let mut receipt = serde_json::json!({
        "schema": "harmonia.run_profile.v1",
        "ok": false,
        "changed": false,
        "mutation": apply,
        "mode": "refused",
        "profile_id": profile.id,
        "identity": profile.identity,
        "identity_source": crate::device_profile::run_identity_source(),
        "first_missing_signal": reason,
    });
    crate::receipts::bind_run_intent(&mut receipt);
    crate::atoms::attest::convergence_receipts::write_fixed_refusal_receipt(
        receipt_dir,
        &format!("{}-update", profile.id),
        &receipt,
    )
    .map_err(|error| format!("{reason}; update-refusal-receipt-failed: {error}"))
}

#[cfg(feature = "test-facade")]
fn prepare_rollback_receipt_failure(receipt_dir: &Path) -> Result<(), String> {
    if std::env::var_os("HARMONIA_TEST_ROLLBACK_RECEIPT_UNWRITABLE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return Ok(());
    }
    let path = receipt_dir.join("update-set.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(format!(
                "rollback-test-receipt-collision-create-failed {}: {error}",
                path.display()
            )),
        },
        Err(error) => Err(format!(
            "rollback-test-receipt-collision-observe-failed {}: {error}",
            path.display()
        )),
    }
}

fn valid_run_receipt(receipt_dir: &Path) -> Option<serde_json::Value> {
    let path = receipt_dir.join("run.json");
    if !fs::symlink_metadata(&path).ok()?.file_type().is_file() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let receipt = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    if receipt.get("schema").and_then(serde_json::Value::as_str)
        != Some("harmonia.run_profile.v1")
        || receipt.get("ok").and_then(serde_json::Value::as_bool).is_none()
    {
        return None;
    }
    let mutation = receipt.get("mutation").and_then(serde_json::Value::as_bool)?;
    let mode = receipt.get("mode").and_then(serde_json::Value::as_str)?;
    let expected_mode = if mutation { "apply" } else { "report-only" };
    if mode != expected_mode {
        return None;
    }
    crate::receipts::is_current_run_receipt(&receipt).then_some(receipt)
}

fn run_receipt_matches_invocation(
    receipt: &serde_json::Value,
    profile: &Profile,
    apply: bool,
) -> bool {
    receipt.get("profile_id").and_then(serde_json::Value::as_str)
        == Some(profile.id.as_str())
        && receipt.get("identity").and_then(serde_json::Value::as_str)
            == Some(profile.identity.as_str())
        && receipt.get("mutation").and_then(serde_json::Value::as_bool) == Some(apply)
        && receipt.get("mode").and_then(serde_json::Value::as_str)
            == Some(if apply { "apply" } else { "report-only" })
}

fn write_early_failed_run_receipt(
    receipt_dir: &Path,
    profile: &Profile,
    module_root: &Path,
    apply: bool,
    error: &str,
) -> Result<serde_json::Value, String> {
    let signal = transaction_failure_signal(Some(error), "rolling-run-failed-before-receipt");
    let mut receipt = crate::receipts::build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir,
        profile,
        apply,
        false,
        false,
        profile.modules.len(),
        0,
        &signal,
        module_root,
        false,
        0,
        None,
        None,
        None,
        &[],
        None,
    )?;
    receipt["error"] = serde_json::json!(error);
    crate::receipts::bind_run_intent(&mut receipt);
    Ok(receipt)
}

fn finish_receipt_run_marker(
    latest_path: &Path,
    receipt_dir: &Path,
    run_id: &str,
    profile: &str,
) -> Result<(), String> {
    let _parent_lock = crate::atoms::attest::convergence_receipts::lock_receipt_parent_exclusive(
        latest_path, "receipt-run-marker-finish",
    )?;
    let path = receipt_dir.join(".harmonia-in-flight.json");
    let mut marker = crate::atoms::attest::convergence_receipts::read_regular_json(&path)?
        .ok_or_else(|| format!("receipt-run-marker-missing {}", path.display()))?;
    if marker.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id)
        || marker.get("profile").and_then(serde_json::Value::as_str) != Some(profile)
        || marker.get("pid").and_then(serde_json::Value::as_u64) != Some(u64::from(std::process::id()))
        || marker.get("process_start_ticks").and_then(serde_json::Value::as_u64)
            .is_some_and(|start| crate::atoms::attest::convergence_receipts::current_process_start_ticks() != Some(start))
    {
        return Err(format!("receipt-run-marker-identity-mismatch {}", path.display()));
    }
    marker["in_flight"] = serde_json::json!(false);
    crate::atoms::attest::write_json_atomic(&path, &marker)?;
    let ruyi_path = receipt_dir.join("ruyi.json");
    if let Some(mut ruyi) = crate::atoms::attest::convergence_receipts::read_regular_json(&ruyi_path)? {
        if ruyi.get("run_id").and_then(serde_json::Value::as_str) == Some(run_id)
            && ruyi.get("in_flight").and_then(serde_json::Value::as_bool) == Some(true)
        {
            ruyi["in_flight"] = serde_json::json!(false);
            crate::atoms::attest::write_json_atomic(&ruyi_path, &ruyi)?;
        }
    }
    Ok(())
}

pub(crate) fn rolling_update_run(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: UpdateMode<'_>,
    context: Option<&crate::RunContext>,
    suite_debt: Option<String>,
    lock_path: PathBuf,
    materialize_receipt: fn(&Path, &str) -> Result<PathBuf, String>,
    try_acquire_lock: fn(&Path) -> Result<ConvergenceLockGuard, ConvergenceLockFailure>,
) -> Result<(), String> {
    let _receipt_carrier = crate::receipts::ReceiptCarrierGuard::start();
    let _deed_carrier = crate::deeds::DeedCarrierGuard::press();
    let _shadow_carrier = crate::atoms::r#do::ritual::ShadowGuard::start();
    let run_started = std::time::Instant::now();
    let _mint_seats = crate::atoms::ask::mint_seats::at_start();
    let apply = mode.is_software_apply();
    let _engine_lock = ensure_press_engine_lock(apply)?;
    let _convergence_lock = if apply {
        match try_acquire_lock(&lock_path) {
            Ok(guard) => Some(guard),
            Err(ConvergenceLockFailure::Busy) => {
                crate::atoms::attest::convergence_receipts::emit_convergence_skipped_stdout(
                    receipt_dir,
                    "lock-held",
                    &profile.id,
                );
                return Ok(());
            }
            Err(ConvergenceLockFailure::Unavailable(reason)) => return Err(reason),
        }
    } else {
        None
    };
    let requested_run_id = context
        .map(|context| context.run_id.clone())
        .unwrap_or_else(run_id_from_stamp);
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&requested_run_id);
    let _proposal_observation = crate::receipts::ProposalObservationGuard::enter();
    let policy = match crate::bands::stage_profile::groups::read_device_module_policy() {
        Ok(policy) => policy,
        Err(reason) => {
            write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
            return Err(reason);
        }
    };
    if apply {
        if let Err(reason) = crate::atoms::r#do::ritual::recover_dead_shadow(mode.invocation(), &profile.id) {
            write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
            return Err(reason);
        }
    }
    let mut effective_profile = profile.clone();
    if let Some(declaration) = policy.syzygy_declaration.clone() {
        effective_profile.syzygy_declaration = Some(declaration);
    }
    let profile = &effective_profile;
    let receipt_parent = receipt_dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "receipt-dir-parentless-path".to_string())?;
    crate::atoms::attest::prepare_receipt_parent(receipt_parent)?;
    let _receipt_start_lock = crate::atoms::attest::convergence_receipts::lock_receipt_parent_exclusive(
        receipt_dir,
        "receipt-start",
    )?;
    let effective_receipt_dir = match materialize_receipt(receipt_dir, &requested_run_id) {
        Ok(path) => path,
        Err(reason) => {
            drop(_receipt_start_lock);
            write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
            return Err(reason);
        }
    };
    let run_id = requested_run_id;
    let _receipt_scope = crate::receipts::ReceiptScopeGuard::enter(&effective_receipt_dir);
    drop(_receipt_start_lock);
    let _receipt_run_lock = crate::atoms::attest::convergence_receipts::lock_receipt_directory(&effective_receipt_dir)?;
    let mut receipt_warnings = Vec::new();
    let in_flight_marker = serde_json::json!({
        "run_id": run_id,
        "profile": profile.id,
        "in_flight": true,
        "pid": std::process::id(),
        "process_start_ticks": crate::atoms::attest::convergence_receipts::current_process_start_ticks(),
        "started_at_unix_ns": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or_default(),
    });
    crate::atoms::attest::write_json_atomic(
        &effective_receipt_dir.join("ruyi.json"),
        &in_flight_marker,
    )?;
    crate::atoms::attest::write_json_atomic(
        &effective_receipt_dir.join(".harmonia-in-flight.json"),
        &in_flight_marker,
    )?;
    match crate::bands::stage_profile::projection::load_profile_projection(
        profile,
        module_root,
        &policy.disabled_modules,
    ) {
        Ok(projection) => match projection.derive_standing_update_plan(profile, module_root) {
            Ok(plan) => {
                let mut seen = BTreeSet::new();
                let mut targets = plan
                    .targets
                    .into_iter()
                    .map(|target| target.path)
                    .collect::<Vec<_>>();
                targets.push(crate::atoms::ask::ruyi::ruyi_path());
                for target in targets {
                    if !seen.insert(target.clone()) { continue; }
                    match crate::atoms::r#do::projectio::cleanup_stale_temporaries_for_target(&target) {
                        Ok(_) => {}
                        Err(error) => receipt_warnings.push(error),
                    }
                }
            }
            Err(error) => receipt_warnings.push(format!("projectio-temp-cleanup-plan-failed: {error}")),
        },
        Err(error) => receipt_warnings.push(format!("projectio-temp-cleanup-projection-failed: {error}")),
    }
    let carrier = context
        .map(|value| value.carrier.clone())
        .unwrap_or_else(|| {
            std::rc::Rc::new(std::cell::RefCell::new(
                crate::atoms::r#do::transaction::RunCarrier::default(),
            ))
        });
    carrier.borrow_mut().device_module_policy = Some(policy);
    let notify_outcome = RefCell::new(if apply { serde_json::json!([]) } else { serde_json::json!("report-only") });
    let mut deferred_deed = None;
    // Retain the scope through the lifecycle projection after this closure.
    let mut touch_scope = None;
    let mut run = || {
        carrier.borrow_mut().rung_promoted.clear();
        carrier.borrow_mut().pending_run_receipt = None;
        carrier.borrow_mut().known_good_pointer_moves.clear();
        carrier.borrow_mut().terminal_deed_emitted = false;
        carrier.borrow_mut().terminal_failures.clear();
        let preflight = crate::bands::renew_self::run(
            module_root,
            &effective_receipt_dir,
            apply,
            mode.invocation(),
        )?;
        if !apply {
            crate::bands::stage_profile::reconcile_legacy_module_seats(
                profile,
                module_root,
                &effective_receipt_dir,
                &mode,
            )?;
            let projection = load_profile_projection(profile, module_root, &BTreeSet::new())?;
            let execution_projection = projection.clone();
            touch_scope = Some(crate::atoms::touch::TouchGuard::start());
            return run_profile_engine_with_projection(
                profile,
                module_root,
                &effective_receipt_dir,
                &mode,
                true,
                Some(preflight),
                suite_debt.as_deref(),
                &execution_projection,
                context,
                Some(&carrier),
                Some(receipt_dir),
                false,
            );
        }
        if let Some(signal) = content_seat_apply_failure(&preflight, apply) {
            write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                signal,
                None,
                preflight.changed,
                preflight.operation_count,
                &[],
                &carrier,
                run_started,
            )?;
            return Err(signal.to_string());
        }
        crate::bands::stage_profile::reconcile_legacy_module_seats(
            profile,
            module_root,
            &effective_receipt_dir,
            &mode,
        )?;
        let projection = load_profile_projection(profile, module_root, &BTreeSet::new())?;
        let execution_projection = projection.clone();
        touch_scope = Some(crate::atoms::touch::TouchGuard::start());
        let transaction = run_profile_engine_with_projection(
            profile,
            module_root,
            &effective_receipt_dir,
            &mode,
            true,
            Some(preflight),
            suite_debt.as_deref(),
            &execution_projection,
            context,
            Some(&carrier),
            Some(receipt_dir),
            true,
        );
        let (changed, operation_count, transaction_failures) = carrier
            .borrow()
            .deferred_terminal_summary
            .as_ref()
            .map(|summary| {
                (
                    summary.changed,
                    summary.operation_count,
                    crate::bands::report_home::transaction_failures_from_steps(
                        profile,
                        &summary.module_steps,
                    ),
                )
            })
            .unwrap_or((false, 0, Vec::new()));
        carrier.borrow_mut().terminal_failures = transaction_failures.clone();
        let transaction_guard = carrier.borrow_mut().sealed_projection.take();
        if let Err(error) = transaction {
            let Some(mut txn) = transaction_guard else {
                let failure_receipt = write_transaction_failure_run_receipt(
                    &effective_receipt_dir,
                    profile,
                    module_root,
                    "transaction-engine-failed",
                    Some(&error),
                    changed,
                    operation_count,
                    &transaction_failures,
                    &carrier,
                    run_started,
                );
                let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
                let restore_errors = pointer_restore_errors(&restores);
                let mut return_error = error.clone();
                append_errors(&mut return_error, &restore_errors);
                if let Err(write_error) = attach_pointer_rollback_to_run_receipt(
                    &carrier,
                    &error,
                    &restores,
                    &restore_errors,
                ) {
                    return_error.push_str(&format!("; rollback-incomplete: rollback-receipt-write-failed: {write_error}"));
                }
                if failure_receipt.is_ok() {
                    if let Err(error) = refresh_run_touch_after_rollback(&carrier) {
                        return_error.push_str(&format!("; touch-refresh-failed: {error}"));
                    }
                }
                if let Err(write_error) = failure_receipt {
                    return_error.push_str(&format!("; transaction-failure-receipt-write-failed: {write_error}"));
                }
                return Err(return_error);
            };
            let failure_receipt = write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-engine-failed",
                Some(&error),
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            );
            let mut return_error = error.clone();
            // Only a completely known developer-only red may skip restoration.
            let skip_rollback = {
                let carried = carrier.borrow();
                match (&carried.deferred_terminal_summary, &carried.device_module_policy) {
                    (Some(summary), Some(policy)) if !summary.outside_module_failure => {
                        let mut saw_red = false;
                        let mut known_developer_only = true;
                        for module in &summary.module_steps {
                            match (module.get("module").and_then(|v| v.as_str()), module.pointer("/outcome/ok").and_then(|v| v.as_bool())) {
                                (Some(name), Some(false)) => {
                                    saw_red = true;
                                    if policy.safe_modules.contains(name) { known_developer_only = false; }
                                }
                                (Some(_), Some(true)) => {}
                                _ => known_developer_only = false,
                            }
                        }
                        saw_red && known_developer_only
                    }
                    _ => false,
                }
            };
            let (receipt, mut rollback_error) = if skip_rollback {
                (crate::atoms::r#do::transaction::transaction_receipt(&txn), None)
            } else if let Some(key) = mode.invocation() {
                let rollback = crate::atoms::r#do::transaction::rollback_projection(&mut txn, key);
                match rollback {
                    Ok(receipt) => (receipt, None),
                    Err(rollback_error) => (
                        crate::atoms::r#do::transaction::transaction_receipt(&txn),
                        Some(rollback_error),
                    ),
                }
            } else {
                (
                    crate::atoms::r#do::transaction::transaction_receipt(&txn),
                    Some("rollback-invocation-missing".to_owned()),
                )
            };
            let restores = if skip_rollback {
                // Safe module writes stand, so their known-good pointers stand too.
                Vec::new()
            } else {
                restore_known_good_pointer_movements(&carrier, &effective_receipt_dir)
            };
            let pointer_errors = pointer_restore_errors(&restores);
            finish_shadow_rollback(&mut rollback_error, &pointer_errors);
            if let Some(rollback_error) = rollback_error.as_ref() {
                return_error.push_str(&format!("; {rollback_error}"));
            }
            append_errors(&mut return_error, &pointer_errors);
            let failed_step = std::iter::once(error.as_str())
                .chain(rollback_error.as_deref())
                .chain(pointer_errors.iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join("; ");
            if let Err(write_error) = write_transaction_rollback_receipt(
                &effective_receipt_dir,
                &txn,
                receipt,
                &failed_step,
                &restores,
            ) {
                return_error.push_str(&format!("; rollback-incomplete: rollback-receipt-write-failed: {write_error}"));
            }
            if failure_receipt.is_ok() {
                if let Err(error) = refresh_run_touch_after_rollback(&carrier) {
                    return_error.push_str(&format!("; touch-refresh-failed: {error}"));
                }
            }
            if let Err(write_error) = failure_receipt {
                return_error = format!(
                    "{return_error}; transaction-failure-receipt-write-failed: {write_error}"
                );
            }
            return Err(return_error);
        }
        let Some(mut txn) = transaction_guard else {
            let failure_receipt = write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-missing",
                None,
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            );
            let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
            let restore_errors = pointer_restore_errors(&restores);
            let mut return_error = "stage-profile-transaction-missing".to_string();
            append_errors(&mut return_error, &restore_errors);
            if let Err(write_error) = attach_pointer_rollback_to_run_receipt(
                &carrier,
                &return_error,
                &restores,
                &restore_errors,
            ) {
                return_error.push_str(&format!("; rollback-incomplete: rollback-receipt-write-failed: {write_error}"));
            }
            if failure_receipt.is_ok() {
                if let Err(error) = refresh_run_touch_after_rollback(&carrier) {
                    return_error.push_str(&format!("; touch-refresh-failed: {error}"));
                }
            }
            if let Err(write_error) = failure_receipt {
                return_error.push_str(&format!("; transaction-failure-receipt-write-failed: {write_error}"));
            }
            return Err(return_error);
        };
        if let Some(key) = mode.invocation() {
            for child in 0..txn.sealed.children.len() {
                if let Err(error) =
                    crate::atoms::r#do::transaction::apply_projection(&mut txn, child, key)
                {
                    let failure_receipt = write_transaction_failure_run_receipt(
                        &effective_receipt_dir,
                        profile,
                        module_root,
                        "transaction-apply-failed",
                        Some(&error),
                        changed,
                        operation_count,
                        &transaction_failures,
                        &carrier,
                        run_started,
                    );
                    let rollback =
                        crate::atoms::r#do::transaction::rollback_projection(&mut txn, key);
                    let (receipt, mut rollback_error) = match rollback {
                        Ok(receipt) => (receipt, None),
                        Err(rollback_error) => (
                            crate::atoms::r#do::transaction::transaction_receipt(&txn),
                            Some(rollback_error),
                        ),
                    };
                    let restores =
                        restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
                    let pointer_errors = pointer_restore_errors(&restores);
                    finish_shadow_rollback(&mut rollback_error, &pointer_errors);
                    let mut return_error = error.clone();
                    if let Some(rollback_error) = rollback_error.as_ref() {
                        return_error.push_str(&format!("; {rollback_error}"));
                    }
                    append_errors(&mut return_error, &pointer_errors);
                    let failed_step = std::iter::once(error.as_str())
                        .chain(rollback_error.as_deref())
                        .chain(pointer_errors.iter().map(String::as_str))
                        .collect::<Vec<_>>()
                        .join("; ");
                    if let Err(write_error) = write_transaction_rollback_receipt(
                        &effective_receipt_dir,
                        &txn,
                        receipt,
                        &failed_step,
                        &restores,
                    ) {
                        return_error.push_str(&format!("; rollback-incomplete: rollback-receipt-write-failed: {write_error}"));
                    }
                    if failure_receipt.is_ok() {
                        if let Err(error) = refresh_run_touch_after_rollback(&carrier) {
                            return_error.push_str(&format!("; touch-refresh-failed: {error}"));
                        }
                    }
                    if let Err(write_error) = failure_receipt {
                        return_error = format!(
                            "{return_error}; transaction-failure-receipt-write-failed: {write_error}"
                        );
                    }
                    return Err(return_error);
                }
            }
        } else {
            let failure_receipt = write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-invocation-missing",
                None,
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            );
            let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
            let restore_errors = pointer_restore_errors(&restores);
            let mut return_error = "stage-profile-invocation-missing".to_string();
            append_errors(&mut return_error, &restore_errors);
            let transaction_receipt =
                crate::atoms::r#do::transaction::transaction_receipt(&txn);
            if let Err(write_error) = write_transaction_rollback_receipt(
                &effective_receipt_dir,
                &txn,
                transaction_receipt,
                &return_error,
                &restores,
            ) {
                return_error.push_str(&format!("; rollback-incomplete: rollback-receipt-write-failed: {write_error}"));
            }
            if failure_receipt.is_ok() {
                if let Err(error) = refresh_run_touch_after_rollback(&carrier) {
                    return_error.push_str(&format!("; touch-refresh-failed: {error}"));
                }
            }
            if let Err(write_error) = failure_receipt {
                return_error.push_str(&format!("; transaction-failure-receipt-write-failed: {write_error}"));
            }
            return Err(return_error);
        }
        let receipt = match crate::atoms::r#do::transaction::commit_projection(&mut txn) {
            Ok(receipt) => receipt,
            Err(error) => {
                let failure_receipt = write_transaction_failure_run_receipt(
                    &effective_receipt_dir,
                    profile,
                    module_root,
                    "transaction-commit-failed",
                    Some(&error),
                    changed,
                    operation_count,
                    &transaction_failures,
                    &carrier,
                    run_started,
                );
                let (receipt, mut rollback_error) = if let Some(key) = mode.invocation() {
                    match crate::atoms::r#do::transaction::rollback_projection(&mut txn, key) {
                        Ok(receipt) => (receipt, None),
                        Err(rollback_error) => (
                            crate::atoms::r#do::transaction::transaction_receipt(&txn),
                            Some(rollback_error),
                        ),
                    }
                } else {
                    (
                        crate::atoms::r#do::transaction::transaction_receipt(&txn),
                        Some("rollback-invocation-missing".to_owned()),
                    )
                };
                let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
                let pointer_errors = pointer_restore_errors(&restores);
                finish_shadow_rollback(&mut rollback_error, &pointer_errors);
                let mut return_error = error.clone();
                if let Some(rollback_error) = rollback_error.as_ref() {
                    return_error.push_str(&format!("; {rollback_error}"));
                }
                append_errors(&mut return_error, &pointer_errors);
                let failed_step = std::iter::once(error.as_str())
                    .chain(rollback_error.as_deref())
                    .chain(pointer_errors.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join("; ");
                if let Err(write_error) = write_transaction_rollback_receipt(
                    &effective_receipt_dir,
                    &txn,
                    receipt,
                    &failed_step,
                    &restores,
                ) {
                    return_error.push_str(&format!("; rollback-incomplete: rollback-receipt-write-failed: {write_error}"));
                }
                if failure_receipt.is_ok() {
                    if let Err(error) = refresh_run_touch_after_rollback(&carrier) {
                        return_error.push_str(&format!("; touch-refresh-failed: {error}"));
                    }
                }
                if let Err(write_error) = failure_receipt {
                    return_error.push_str(&format!("; transaction-failure-receipt-write-failed: {write_error}"));
                }
                return Err(return_error);
            }
        };
        let mint = crate::atoms::attest::committed_syzygy_mint_with_sudoers(
            &effective_receipt_dir,
            &receipt,
            &txn.sealed.sudoers_fragments,
            &txn.sealed.snapshot.roots,
        );
        if let Err(error) = crate::atoms::attest::write_transaction_receipt(
            &effective_receipt_dir,
            &receipt,
            &mint,
            None,
        ) {
            write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-receipt-failed",
                Some(&error),
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            )?;
            return Err(error);
        }
        // The marker belongs to this carrier/run, not an older ledger pointer.
        // Commit and its durable transaction receipt must precede any exchange.
        if !carrier.borrow().rung_promoted.is_empty() {
            match crate::atoms::ask::ruyi::local_identity() {
                Ok(identity) => {
                    let registration = (|| {
                        use crate::atoms::attest::ruyi::{self, RuyiPreparation, RuyiPutStage};
                        let key = mode.invocation().copied();
                        match ruyi::prepare_register_promoted(
                            profile, &run_id, &receipt, &mint, &identity, &effective_receipt_dir,
                        )? {
                            RuyiPreparation::Terminal(value) => Ok(value),
                            RuyiPreparation::Prepared(prepared) => {
                                let fetch = prepared.fetch_plan.as_ref().map(|plan| {
                                    crate::tools::staff::fetch_household_trust_enveloped(key, &plan.server, false)
                                });
                                match ruyi::stage_put(prepared, fetch)? {
                                    RuyiPutStage::Terminal(value) => Ok(value),
                                    RuyiPutStage::Pending(pending) => {
                                        let put = crate::tools::staff::put_ruyi_row_enveloped(key, &pending.url, &pending.bytes);
                                        ruyi::finalize(pending, put)
                                    }
                                }
                            }
                        }
                    })();
                    if let Err(error) = registration {
                        crate::atoms::attest::ruyi::save_registration_failure(
                            &effective_receipt_dir,
                            &error,
                        )?;
                    }
                }
                Err(error) => {
                    crate::atoms::attest::ruyi::save_identity_absent(
                        &effective_receipt_dir,
                        "new-artifact",
                        &error,
                    )?;
                }
            }
        }
        let Some(summary) = carrier.borrow_mut().deferred_terminal_summary.take() else {
            write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-terminal-summary-missing",
                None,
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            )?;
            return Err("stage-profile-terminal-summary-missing".to_string());
        };
        // The set can commit while an outside Hermes module remains honestly red.
        let outside_failure = (!summary.ok).then(|| summary.first_missing_signal.clone());
        let (deed, mut run_receipt) = match crate::bands::report_home::finalize_deferred_terminal(
            summary,
            profile,
            module_root,
            &effective_receipt_dir,
            run_started,
        ) {
            Ok(deed) => deed,
            Err(error) => {
                write_transaction_failure_run_receipt(
                    &effective_receipt_dir,
                    profile,
                    module_root,
                    "transaction-terminal-receipt-failed",
                    Some(&error),
                    changed,
                    operation_count,
                    &transaction_failures,
                    &carrier,
                    run_started,
                )?;
                return Err(error);
            }
        };
        run_receipt["stamp_verdict"] = serde_json::json!(mint.stamp_verdict);
        run_receipt["stamp_sha"] = serde_json::json!(mint.stamp_sha);
        run_receipt["stamp_signal"] = serde_json::json!(mint.stamp_signal);
        run_receipt["wukong_staff_stamp"] = mint.observations.get("wukong_staff_stamp").cloned().unwrap_or(serde_json::Value::Null);
        if let Some(seal) = mint.observations.get("wukong_fire_seal") {
            run_receipt["wukong_fire_seal"] = seal.clone();
        }
        run_receipt["wukong_staff_member_sources"] = mint.observations.get("wukong_staff_member_sources").cloned().unwrap_or(serde_json::Value::Null);
        run_receipt["syzygy_sha"] = serde_json::json!(mint.mint.syzygy_sha);
        run_receipt["syzygy_signal"] = serde_json::json!(mint.mint.signal);
        let promoted = carrier.borrow().rung_promoted.clone();
        crate::receipts::project_run_alkahest(&mut run_receipt, Some(true), &promoted, &effective_receipt_dir);
        carrier.borrow_mut().pending_run_receipt = Some(run_receipt);
        deferred_deed = Some(deed);
        carrier.borrow_mut().terminal_deed_emitted = true;
        match outside_failure {
            Some(signal) => Err(signal),
            None => Ok(()),
        }
    };
    let mut run_result = run();
    drop(run);
    if let Err(error) = crate::atoms::r#do::ritual::close_shadow() {
        let close_error = format!("rollback-shadow-close-failed: {error}");
        run_result = Err(match run_result { Ok(()) => close_error, Err(prior) => format!("{prior}; {close_error}") });
    }
    // Only a legacy inner path that bypassed the builder needs disk readback.
    let mut receipt = carrier.borrow_mut().pending_run_receipt.take()
        .or_else(|| valid_run_receipt(&effective_receipt_dir));
    if let Some(run_error) = run_result.as_ref().err().cloned() {
        let failure_receipt_result = if receipt.is_none() {
            match write_early_failed_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                apply,
                &run_error,
            ) {
                Ok(value) => { receipt = Some(value); Ok(()) }
                Err(error) => Err(error),
            }
        } else {
            Ok(())
        };
        let empty_ledger_result = if receipt.as_ref().is_none_or(|r| run_receipt_matches_invocation(r, profile, apply)) {
            crate::receipts::write_profile_ledger_run(
                &effective_receipt_dir,
                Some(receipt_dir),
                profile,
                &run_id,
                &[],
            )
            .map(|ledger_report| {
                if let Some(value) = receipt.as_mut() {
                    crate::receipts::apply_profile_ledger_projection(value, &ledger_report);
                }
            })
        } else {
            Ok(())
        };
        let terminal_deed_emitted = carrier.borrow().terminal_deed_emitted;
        if !terminal_deed_emitted {
            let terminal_failures = carrier.borrow().terminal_failures.clone();
            crate::bands::report_home::emit_transaction_failure(
                profile,
                run_started,
                &terminal_failures,
                run_result.as_ref().err().map(String::as_str),
            );
            carrier.borrow_mut().terminal_deed_emitted = true;
        }
        let mut receipt_errors = Vec::new();
        if let Err(error) = failure_receipt_result {
            receipt_errors.push(format!("failed-run-receipt-write-failed: {error}"));
        }
        if let Err(error) = empty_ledger_result {
            receipt_errors.push(format!("failed-run-ledger-write-failed: {error}"));
        }
        if !receipt_errors.is_empty() {
            run_result = Err(format!("{run_error}; {}", receipt_errors.join("; ")));
        }
    }
    let mut receipt_persisted = false;
    if let Some(mut receipt) = receipt.filter(|r| run_receipt_matches_invocation(r, profile, apply)) {
        let run_path = effective_receipt_dir.join("run.json");
        let projection = (|| -> Result<(), String> {
            if let Err(error) = &run_result {
                receipt["ok"] = serde_json::json!(false);
                receipt["overall_ok"] = serde_json::json!(false);
                receipt["error"] = serde_json::json!(error);
                if receipt.pointer("/final_receipt/converged").and_then(serde_json::Value::as_bool) == Some(true) {
                    if receipt.get("first_missing_signal").and_then(serde_json::Value::as_str) == Some("none") {
                        receipt["first_missing_signal"] = serde_json::json!(error);
                    }
                } else if apply {
                    let promoted = carrier.borrow().rung_promoted.clone();
                    crate::receipts::project_run_alkahest(&mut receipt, Some(false), &promoted, &effective_receipt_dir);
                }
            }
            receipt["notify"] = notify_outcome.borrow().clone();
            receipt["receipt_lifecycle"] = serde_json::json!({
                "directory_mode": "overwrite-in-place", "warnings": receipt_warnings,
            });
            crate::receipts::bind_run_intent(&mut receipt);
            match crate::receipts::persist_engine_run_receipt(&run_path, &receipt)? {
                true => Ok(()),
                false => Err("receipt-lifecycle-run-receipt-write-prohibited".to_string()),
            }
        })();
        if let Err(error) = projection {
            receipt_warnings.push(error.clone());
            run_result = Err(match run_result {
                Ok(()) => format!("receipt-lifecycle-projection-failed: {error}"),
                Err(previous) => format!("{previous}; receipt-lifecycle-projection-failed: {error}"),
            });
        } else {
            receipt_persisted = true;
        }
    } else {
        let error = "receipt-lifecycle-run-receipt-missing";
        receipt_warnings.push(error.to_string());
        if run_result.is_ok() { run_result = Err(error.to_string()); }
    }
    if receipt_persisted {
        if let Err(error) = finish_receipt_run_marker(receipt_dir, &effective_receipt_dir, &run_id, &profile.id) {
            receipt_warnings.push(format!("receipt-run-marker-finish-failed: {error}"));
        }
    }
    if !receipt_warnings.is_empty() {
        eprintln!("receipt-lifecycle-warning: {}", receipt_warnings.join("; "));
    }
    if let Some(mut deed) = deferred_deed {
        if let Err(error) = &run_result {
            crate::bands::report_home::mark_run_profile_deed_failed(&mut deed, error);
        }
        crate::bands::report_home::emit_run_profile_deed(deed);
    }
    drop(touch_scope);
    run_result
}

fn write_transaction_failure_run_receipt(
    receipt_dir: &Path,
    profile: &Profile,
    module_root: &Path,
    fallback_signal: &str,
    error: Option<&str>,
    changed: bool,
    operation_count: usize,
    failures: &[crate::hyalos::RunProfileFailure],
    carrier: &RunCarrierRef,
    run_started: std::time::Instant,
) -> Result<(), String> {
    let (module_steps, stamps) = carrier.borrow().deferred_terminal_summary.as_ref()
        .filter(|summary| summary.run_id == crate::receipts::run_id_from_stamp()
            && summary.profile_id == profile.id)
        .map(|summary| (Some(summary.module_steps.clone()), summary.stamps.clone()))
        .unwrap_or_else(|| {
            let module_steps = carrier.borrow().pending_run_receipt.as_ref()
                .and_then(|run| run.get("steps").and_then(serde_json::Value::as_array).cloned());
            (module_steps, Vec::new())
        });
    let signal = transaction_failure_signal(error, fallback_signal);
    // Record before projecting so even an unavailable deed sink is in run.json.
    let _ = crate::deeds::record("transaction",&profile.id,false,changed,Some(run_started.elapsed().as_millis()),None,None,Some("transaction-failed"),None);
    let engine_debt = crate::bands::engine_artifact_exhaustion_debt(receipt_dir, true, None)
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| format!("transaction-engine-debt-serialize-failed: {error}"))?;
    let module_artifact_debt =
        crate::bands::module_artifact_debt::collect_exhaustion_receipts(receipt_dir)?;
    let mut run = crate::receipts::build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir,
        profile,
        true,
        false,
        changed,
        profile.modules.len(),
        operation_count,
        &signal,
        module_root,
        false,
        0,
        module_steps.as_deref(),
        engine_debt.as_ref(),
        Some(&module_artifact_debt),
        &stamps,
        None,
    )?;
    if let Some(error_text) = error {
        run["error"] = serde_json::Value::String(error_text.to_string());
    }
    crate::receipts::bind_run_intent(&mut run);
    carrier.borrow_mut().pending_run_receipt = Some(run);

    println!("schema=harmonia.run_profile.v1");
    println!("run_id={}", crate::receipts::run_id_from_stamp());
    let degraded = engine_debt.is_some() || !module_artifact_debt.is_empty();
    crate::bands::report_home::emit_transaction_failure(profile, run_started, failures, Some(&signal));
    carrier.borrow_mut().terminal_deed_emitted = true;
    println!("ok=false");
    if degraded {
        println!("degraded=true");
        println!("overall_ok=false");
    }
    if let Some(debt) = engine_debt.as_ref() {
        println!(
            "engine_debt_first_missing_signal={}",
            debt["first_missing_signal"].as_str().unwrap_or("unknown")
        );
    }
    if let Some(debt) = module_artifact_debt.first() {
        if let Some(signal) = debt.get("first_missing_signal").and_then(serde_json::Value::as_str) {
            println!("module_artifact_debt_first_missing_signal={signal}");
        }
    }
    println!("changed={}", changed);
    println!("profile_id={}", profile.id);
    println!("module_count={}", profile.modules.len());
    println!("operation_count={}", operation_count);
    println!("first_missing_signal={}", signal);
    println!("receipt_dir={}", receipt_dir.display());
    Ok(())
}

fn transaction_failure_signal(error: Option<&str>, fallback: &str) -> String {
    let Some(error) = error else {
        return fallback.to_string();
    };
    if let Some(signal) = error
        .split_whitespace()
        .find_map(|part| part.strip_prefix("harmonia_error="))
    {
        if stable_transaction_signal(signal) {
            return signal.to_string();
        }
    }
    if let Some(signal) = error
        .split_whitespace()
        .find_map(|part| part.strip_prefix("defect="))
    {
        if stable_transaction_signal(signal) {
            return signal.to_string();
        }
    }
    if let Some(signal) = error.split_whitespace().next() {
        let signal = signal.strip_suffix(':').unwrap_or(signal);
        if stable_transaction_signal(signal) {
            return signal.to_string();
        }
    }
    fallback.to_string()
}

fn stable_transaction_signal(value: &str) -> bool {
    !value.is_empty()
        && value.contains('-')
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}
