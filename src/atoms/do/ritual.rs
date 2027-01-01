//! One-owner durable transactional ritual: observe, compare, act, attest, seal, recover.
use super::transaction::{Target, UpdatePlan};
use crate::atoms::r#do::InvocationKey;
use crate::atoms::ask::change_unit::ServiceStateSnapshot;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}},
    path::{Path, PathBuf},
    rc::Rc,
};

thread_local! {
    static ACTIVE_SHADOW: RefCell<Option<Rc<RefCell<ShadowCarrier>>>> = const { RefCell::new(None) };
}

pub(crate) struct ShadowCarrier {
    state: ShadowState,
    active_module: Option<String>,
}

fn active_shadow() -> Option<Rc<RefCell<ShadowCarrier>>> {
    ACTIVE_SHADOW.with(|active| active.borrow().clone())
}

/// A press owns its shadow state; disk cleanup remains explicit and fallible.
pub(crate) struct ShadowGuard {
    previous: Option<Rc<RefCell<ShadowCarrier>>>,
}

impl ShadowGuard {
    pub(crate) fn start() -> Self {
        let carrier = Rc::new(RefCell::new(ShadowCarrier {
            state: ShadowState::Idle,
            active_module: None,
        }));
        let previous = ACTIVE_SHADOW.with(|active| active.replace(Some(carrier)));
        Self { previous }
    }
}

impl Drop for ShadowGuard {
    fn drop(&mut self) {
        ACTIVE_SHADOW.with(|active| { active.replace(self.previous.take()); });
    }
}

#[must_use = "the guard keeps the module active until dropped"]
pub(crate) struct ShadowModuleGuard {
    carrier: Option<Rc<RefCell<ShadowCarrier>>>,
    previous: Option<String>,
}

pub(crate) fn scope_shadow_module(module_id: &str) -> ShadowModuleGuard {
    let carrier = active_shadow();
    let previous = carrier.as_ref().and_then(|carrier| {
        carrier.borrow_mut().active_module.replace(module_id.to_owned())
    });
    ShadowModuleGuard { carrier, previous }
}

impl Drop for ShadowModuleGuard {
    fn drop(&mut self) {
        if let Some(carrier) = &self.carrier {
            carrier.borrow_mut().active_module = self.previous.take();
        }
    }
}

struct RestoringGuard {
    carrier: Option<Rc<RefCell<ShadowCarrier>>>,
    prior: Option<ShadowState>,
}

impl RestoringGuard {
    fn start() -> Self {
        let carrier = active_shadow();
        let prior = carrier.as_ref().map(|carrier| {
            std::mem::replace(&mut carrier.borrow_mut().state, ShadowState::Restoring)
        });
        Self { carrier, prior }
    }

    fn shadowed_roots(&self) -> Option<&BTreeSet<PathBuf>> {
        match self.prior.as_ref() {
            Some(ShadowState::Armed(armed) | ShadowState::Refused(_, Some(armed))) => Some(&armed.shadowed_roots),
            _ => None,
        }
    }
}

impl Drop for RestoringGuard {
    fn drop(&mut self) {
        if let (Some(carrier), Some(prior)) = (&self.carrier, self.prior.take()) {
            carrier.borrow_mut().state = prior;
        }
    }
}

enum ShadowState {
    Idle,
    Armed(ArmedShadow),
    Refused(String, Option<ArmedShadow>),
    Restoring,
}

struct ArmedShadow {
    profile_id: String,
    snapshot: Snapshot,
    services: SealedServices,
    shadowed_roots: BTreeSet<PathBuf>,
    press_recorded: bool,
    owed: bool, // until commit, skipped rollback, or clean rollback
    cleanup_pending: bool, // a failed build left names or rows for dead-press recovery
}

impl ShadowState {
    fn into_armed(self) -> Option<ArmedShadow> {
        match self {
            Self::Armed(armed) | Self::Refused(_, Some(armed)) => Some(armed),
            _ => None,
        }
    }

    fn refuse(&mut self, signal: String) {
        let armed = std::mem::replace(self, Self::Idle).into_armed();
        *self = Self::Refused(signal, armed);
    }
}

fn shadow_name(root: &Path, building: bool) -> Result<PathBuf, String> {
    let name = root.file_name().ok_or_else(|| format!("rollback-shadow-invalid {}", root.display()))?;
    let mut sibling = std::ffi::OsString::from(".");
    sibling.push(name);
    sibling.push(if building { ".harmonia-shadow.building" } else { ".harmonia-shadow" });
    Ok(root.parent().ok_or_else(|| format!("rollback-shadow-invalid {}", root.display()))?.join(sibling))
}

pub(crate) fn arm_shadow(snapshot: &Snapshot, services: &SealedServices, profile_id: &str) {
    if !snapshot.roots.is_empty() || !services.states.is_empty() {
        if let Some(carrier) = active_shadow() {
            carrier.borrow_mut().state = ShadowState::Armed(ArmedShadow {
                profile_id: profile_id.to_owned(),
                snapshot: snapshot.clone(),
                services: services.clone(),
                shadowed_roots: BTreeSet::new(),
                press_recorded: false,
                owed: true,
                cleanup_pending: false,
            });
        }
    }
}

pub(crate) fn refuse_shadow(signal: String) {
    if let Some(carrier) = active_shadow() {
        carrier.borrow_mut().state.refuse(signal);
    }
}

fn hard_link_nofollow(root: &Path, source: &Path, destination: &Path) -> Result<(), String> {
    let src_file_name = source.file_name().ok_or_else(|| format!("source name missing: {}", source.display()))?;
    let dst_file_name = destination.file_name().ok_or_else(|| format!("destination name missing: {}", destination.display()))?;
    let src_parent = open_dir_nofollow(root, source.parent().ok_or_else(|| "source parent missing".to_string())?)?;
    let dst_parent = open_dir_nofollow(root, destination.parent().ok_or_else(|| "destination parent missing".to_string())?)?;
    let src_name = std::ffi::CString::new(src_file_name.as_bytes()).map_err(|e| e.to_string())?;

    let st = stat_at(&src_parent, &src_name).map_err(|e| e.to_string())?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG { return Err("source is not a regular file".into()); }
    let witness = super::projectio::shadow_witness();
    let src_file = fs::File::from(src_parent);
    let dst_file = fs::File::from(dst_parent);
    crate::atoms::r#do::projectio::act_at_link(&witness, &src_file, src_file_name, &dst_file, dst_file_name, None).map_err(|e| e.to_string())?;
    Ok(())
}

fn check_shadows(snapshot: &Snapshot, selected: &[&Target], profile_id: &str) -> Result<(), String> {
    for root in &snapshot.roots {
        if snapshot.roots.iter().any(|other| other.path != root.path && root.path.starts_with(&other.path)) {
            return Err(format!("rollback-shadow-nested-root {}", root.path.display()));
        }
    }
    for root in selected {
        for building in [false, true] {
            let path = shadow_name(&root.path, building)?;
            for target in snapshot.roots.iter().map(|r| &r.path).chain(snapshot.nodes.iter().map(|n| &n.path)) {
                if path.starts_with(target) || target.starts_with(&path) {
                    return Err(format!("rollback-shadow-collides-target {} {}", path.display(), target.display()));
                }
            }
        }
    }
    let orphans = standing_shadows(selected.iter().map(|root| root.path.as_path()))?;
    if let Some(path) = orphans.first() {
        // The applying press already holds the engine-run lock.
        let _cleanup = lock_shadow_cleanup(true)?;
        if crate::ledger::rollback_read()?.is_some()
            || crate::atoms::attest::ledger_store::has_active_quarantine_hold()? {
            return Err(format!("rollback-shadow-left-standing {}", path.display()));
        }
        remove_orphan_shadows(orphans, snapshot.roots.iter().map(|root| root.path.as_path()), profile_id)?;
    }
    for node in &snapshot.nodes {
        if selected.iter().any(|root| node.path.starts_with(&root.path)) {
            if let Some(error) = node.shadow_refusal() { return Err(error); }
        }
    }
    Ok(())
}

fn build_shadows(
    snapshot: &Snapshot,
    selected: &[&Target],
    made: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), String> {
    let witness = super::projectio::shadow_witness();
    for root in selected {
        let building = shadow_name(&root.path, true)?;
        let final_path = shadow_name(&root.path, false)?;
        let mut nodes = snapshot.nodes.iter().filter(|n| n.path == root.path || n.path.starts_with(&root.path)).collect::<Vec<_>>();
        nodes.sort_by_key(|n| n.path.components().count());
        let mut directories = Vec::new();
        for node in nodes {
            if matches!(node.kind, Kind::Missing) { continue; }
            let relative = node.path.strip_prefix(&root.path).map_err(|e| e.to_string())?;
            let destination = if relative.as_os_str().is_empty() { building.clone() } else { building.join(relative) };
            match &node.kind {
                Kind::Dir => {
                    crate::atoms::r#do::projectio::act_scratch_make_dir_new_mode(&witness, &destination, 0o700).map_err(|e| format!("rollback-shadow-build-failed {}: {e}", destination.display()))?;
                    if node.path == root.path { made.push((root.path.clone(), building.clone())); }
                    let directory = open_dir_nofollow(&root.path, &destination).map_err(|e| format!("rollback-shadow-build-failed {}: {e}", destination.display()))?;
                    directories.push((directory, node, destination));
                },
                Kind::Symlink(target) => {
                    crate::atoms::r#do::projectio::act_scratch_symlink(&witness, target, &destination).map_err(|e| e.to_string())?;
                    if node.path == root.path { made.push((root.path.clone(), building.clone())); }
                    crate::atoms::r#do::projectio::act_scratch_link_owner(&witness, &destination, node.uid, node.gid).map_err(|e| format!("rollback-shadow-build-failed {}: {e}", destination.display()))?;
                },
                Kind::File(hash) => {
                    hard_link_nofollow(&root.path, &node.path, &destination).map_err(|e| format!("rollback-shadow-link-failed {}: {e}", node.path.display()))?;
                    if node.path == root.path { made.push((root.path.clone(), building.clone())); }
                    if hash_regular_nofollow(&destination).map_err(|e| format!("rollback-shadow-seal-mismatch {}: {e}", node.path.display()))? != *hash {
                        return Err(format!("rollback-shadow-seal-mismatch {}", node.path.display()));
                    }
                },
                Kind::Special | Kind::CrossDevice(_) => {
                    return Err(node.shadow_refusal().expect("unshadowable node"));
                },
                Kind::Missing => {},
            }
        }
        for (directory, node, destination) in directories.into_iter().rev() {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            if unsafe { libc::fstat(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 { return Err(std::io::Error::last_os_error().to_string()); }
            let stat = unsafe { stat.assume_init() };
            let directory = fs::File::from(directory);
            if stat.st_uid != node.uid || stat.st_gid != node.gid {
                crate::atoms::r#do::projectio::act_fd_owner(&witness, &directory, node.uid, node.gid, None).map_err(|e| format!("rollback-shadow-build-failed {}: {e}", destination.display()))?;
            }
            crate::atoms::r#do::projectio::act_fd_mode(&witness, &directory, node.mode & 0o7777, None).map_err(|e| format!("rollback-shadow-build-failed {}: {e}", destination.display()))?;
            directory.sync_all().map_err(|e| format!("rollback-shadow-build-failed {}: {e}", destination.display()))?;
        }
        if made.last().is_some_and(|(_, path)| path == &building) {
            let (_, made_path) = made.last_mut().ok_or_else(|| format!("rollback-shadow-build-failed {}: staging entry missing", building.display()))?;
            if let Err(error) = crate::atoms::r#do::projectio::act_scratch_rename_new(&witness, &building, &final_path) {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(format!("rollback-shadow-left-standing {}", final_path.display()));
                }
                return Err(format!("rollback-shadow-build-failed {}: {error}", final_path.display()));
            }
            *made_path = final_path.clone();
            let parent = final_path.parent().ok_or_else(|| format!("rollback-shadow-build-failed {}: parent missing", final_path.display()))?;
            crate::atoms::r#do::projectio::act_scratch_sync_dir(&witness, parent).map_err(|e| format!("rollback-shadow-build-failed {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn remove_made_shadows(made: &[(PathBuf, PathBuf)], error: &mut String) -> bool {
    let witness = super::projectio::shadow_witness();
    let mut clean = true;
    for (root, path) in made.iter().rev() {
        if let Err(cleanup) = rm(root, path, (&witness).into(), true) {
            clean = false;
            error.push_str(&format!("; rollback-shadow-cleanup-failed {}: {cleanup}", path.display()));
        }
    }
    clean
}

impl ArmedShadow {
    fn authorize(&mut self, active_module: Option<&str>, force_press: bool) -> Result<(), String> {
        let selected: Vec<_> = self.snapshot.roots.iter().filter(|root| {
            !self.shadowed_roots.contains(&root.path)
                && active_module.is_none_or(|module| root.module == module)
        }).collect();
        // An unrelated module's act must not open even a services-only press.
        let acts_for_held_service = !self.services.states.is_empty()
            && active_module.is_none_or(|module| self.services.modules.contains(module));
        if selected.is_empty() && (self.press_recorded || (!acts_for_held_service && !force_press)) {
            return Ok(());
        }

        let run_id = crate::receipts::active_run_id().ok_or_else(|| "rollback-shadow-record-failed: run id absent".to_string())?;
        let append = self.press_recorded;
        if !append && crate::ledger::rollback_read()?.is_some() {
            return Err("rollback-shadow-record-present".into());
        }
        if !selected.is_empty() {
            if let Err(error) = check_shadows(&self.snapshot, &selected, &self.profile_id) {
                if !append && crate::ledger::rollback_read()?.is_some() {
                    return Err("rollback-shadow-record-present".into());
                }
                return Err(error);
            }
        }
        let rows = snapshot_rows(&self.snapshot, &selected)?;
        if append {
            crate::ledger::rollback_append_roots(&run_id, &rows)?;
        } else {
            crate::ledger::rollback_begin(&run_id, &rows, &self.services.states)?;
            self.press_recorded = true;
        }

        let mut made = Vec::new();
        let result = build_shadows(&self.snapshot, &selected, &mut made).and_then(|()| {
            if append {
                crate::ledger::rollback_hold_appended_roots(&run_id, &rows)
            } else {
                crate::ledger::rollback_mark(&run_id, "held")
            }
        });
        if let Err(mut error) = result {
            self.cleanup_pending = true;
            if remove_made_shadows(&made, &mut error) {
                let result = if append {
                    crate::ledger::rollback_abort_appended_roots(&run_id, &rows)
                } else {
                    crate::ledger::rollback_delete(&run_id)
                };
                match result {
                    Ok(()) => {
                        self.cleanup_pending = false;
                        self.press_recorded = append;
                    }
                    Err(cleanup) => error.push_str(&format!("; rollback-shadow-cleanup-failed run_id={run_id}: {cleanup}")),
                }
            }
            return Err(error);
        }

        self.shadowed_roots.extend(selected.into_iter().map(|root| root.path.clone()));
        Ok(())
    }
}

pub(crate) fn authorize_shadow() -> Result<(), String> {
    let Some(carrier) = active_shadow() else { return Ok(()); };
    let mut carrier = carrier.borrow_mut();
    let ShadowCarrier { state, active_module } = &mut *carrier;
    let result = match state {
        ShadowState::Armed(armed) => armed.authorize(active_module.as_deref(), false),
        ShadowState::Refused(signal, _) => return Err(signal.clone()),
        ShadowState::Idle | ShadowState::Restoring => return Ok(()),
    };
    if let Err(error) = &result { state.refuse(error.clone()); }
    result
}

pub(crate) fn begin_shadow_pointer_move(
    integration_root: &Path,
    surface: &str,
    from: Option<&str>,
    to: &str,
) -> Result<bool, String> {
    authorize_shadow()?;
    let Some(carrier) = active_shadow() else { return Ok(false); };
    let mut carrier = carrier.borrow_mut();
    let ShadowCarrier { state, active_module } = &mut *carrier;
    match state {
        ShadowState::Idle | ShadowState::Restoring => return Ok(false),
        ShadowState::Refused(signal, _) => return Err(signal.clone()),
        ShadowState::Armed(armed) => {
            if !armed.press_recorded {
                if let Err(error) = armed.authorize(active_module.as_deref(), true) {
                    state.refuse(error.clone());
                    return Err(error);
                }
            }
            if !armed.press_recorded { return Err("rollback-shadow-record-failed: press not recorded".into()); }
        }
    }
    let run_id = crate::receipts::active_run_id().ok_or("rollback-shadow-record-failed: run id absent")?;
    crate::ledger::rollback_begin_pointer_move(&run_id, integration_root, surface, from, to)
        .map_err(|error| format!("rollback-shadow-pointer-begin-failed surface={surface}: {error}"))?;
    Ok(true)
}

pub(crate) fn commit_shadow_pointer_move(integration_root: &Path, surface: &str, to: &str) -> Result<(), String> {
    let run_id = crate::receipts::active_run_id().ok_or("rollback-shadow-record-failed: run id absent")?;
    crate::ledger::rollback_commit_pointer_move(&run_id, integration_root, surface, to)
        .map_err(|error| format!("rollback-shadow-pointer-commit-failed surface={surface}: {error}"))
}

pub(crate) fn mark_shadow_closing() -> Result<(), String> {
    let Some(carrier) = active_shadow() else { return Ok(()); };
    let mut carrier = carrier.borrow_mut();
    let armed = match &mut carrier.state {
        ShadowState::Armed(armed) | ShadowState::Refused(_, Some(armed)) => armed,
        _ => return Ok(()),
    };
    if armed.cleanup_pending { return Err("rollback-shadow-cleanup-pending".into()); }
    if !armed.press_recorded || !armed.owed { return Ok(()); }
    let run_id = crate::receipts::active_run_id().ok_or("rollback-shadow-record-failed: run id absent")?;
    crate::ledger::rollback_mark(&run_id, "closing")
        .map_err(|error| format!("rollback-shadow-mark-failed: {error}"))?;
    armed.owed = false;
    Ok(())
}

fn sweep_restore_siblings(root: &Path, witness: &super::projectio::ShadowWitness) -> Result<(), String> {
    let parent = root.parent().ok_or("root parent missing")?;
    let name = root.file_name().ok_or("root name missing")?;
    let mut prefix = vec![b'.'];
    prefix.extend_from_slice(name.as_bytes());
    prefix.extend_from_slice(b".harmonia-restore-");
    let dir = open_dir_nofollow(root, parent)?;
    let entries = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if !name.as_bytes().starts_with(&prefix) { continue; }
        let cname = std::ffi::CString::new(name.as_bytes()).map_err(|e| e.to_string())?;
        match stat_at(&dir, &cname) {
            Ok(st) if st.st_mode & libc::S_IFMT == libc::S_IFREG => {},
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        }
        let dirfile = fs::File::from(dir.try_clone().map_err(|e| e.to_string())?);
        match crate::atoms::r#do::projectio::act_at_unlink(witness, &dirfile, &name, false, None) {
            Ok(()) => {},
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

pub(crate) fn remove_shadow_roots(roots: &[PathBuf]) -> Result<(), String> {
    let witness = super::projectio::shadow_witness();
    let mut errors = Vec::new();
    for root in roots {
        if let Err(error) = sweep_restore_siblings(root, &witness) {
            errors.push(format!("rollback-shadow-cleanup-failed {}: {error}", root.display()));
            continue;
        }
        for building in [false, true] {
            match shadow_name(root, building) {
                Ok(path) => if let Err(error) = rm(root, &path, (&witness).into(), true) {
                    errors.push(format!("rollback-shadow-cleanup-failed {}: {error}", path.display()));
                },
                Err(error) => errors.push(format!("rollback-shadow-cleanup-failed {}: {error}", root.display())),
            }
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
}

fn shadow_owner_is_live(press: &crate::ledger::RollbackPress) -> Result<bool, String> {
    use crate::atoms::attest::convergence_receipts::{process_start_ticks, ProcessStartTicks};
    use std::io::ErrorKind;
    let probe_error = |error: std::io::Error| {
        format!("rollback-shadow-cleanup-failed pid={}: {error}", press.pid)
    };
    match super::transaction::convergence_lock::engine_run_lock_pid_is_live(press.pid) {
        Ok(false) => return Ok(false),
        Ok(true) => {},
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
            if press.start_ticks.is_some() { return Ok(false); }
        }
        Err(error) => return Err(probe_error(error)),
    }
    match (press.start_ticks, process_start_ticks(press.pid)) {
        (_, ProcessStartTicks::Dead) => Ok(false),
        (None, _) => Ok(true), // Only legacy rows may rely on the PID alone.
        (Some(expected), ProcessStartTicks::Ticks(actual)) => Ok(expected == actual),
        (Some(_), ProcessStartTicks::Unreadable(ErrorKind::PermissionDenied)) => Ok(false),
        (Some(_), ProcessStartTicks::Unreadable(kind)) => Err(probe_error(kind.into())),
    }
}

fn lock_shadow_cleanup(allow_missing_under_engine_lock: bool) -> Result<Option<fs::File>, String> {
    // The existing ledger inode serializes cleanup. Orphan callers also hold
    // the engine-run lock, excluding new presses even if the ledger is absent.
    let path = crate::ledger::database_path();
    let failure = |error: std::io::Error| {
        format!("rollback-shadow-cleanup-failed {}: {error}", path.display())
    };
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if allow_missing_under_engine_lock && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failure(error)),
    };
    if !file.metadata().map_err(failure)?.is_file() {
        return Err(format!("rollback-shadow-cleanup-failed {}: ledger is not a regular file", path.display()));
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Err("rollback-shadow-record-present".into());
        }
        return Err(failure(error));
    }
    Ok(Some(file))
}

fn standing_shadows<'a>(roots: impl IntoIterator<Item = &'a Path>) -> Result<Vec<PathBuf>, String> {
    let mut paths = BTreeSet::new();
    for root in roots {
        for building in [false, true] {
            let path = shadow_name(root, building)?;
            match fs::symlink_metadata(&path) {
                Ok(_) => { paths.insert(path); }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => return Err(format!("rollback-shadow-left-standing {}: {error}", path.display())),
            }
        }
    }
    Ok(paths.into_iter().collect())
}

pub(crate) fn require_no_standing_shadows(targets: &[Target]) -> Result<(), String> {
    if let Some(path) = standing_shadows(targets.iter().map(|target| target.path.as_path()))?.first() {
        return Err(format!("rollback-shadow-left-standing {}", path.display()));
    }
    Ok(())
}

fn resolve_shadow_parent(path: &Path) -> Result<Option<PathBuf>, String> {
    let parent = path.parent().ok_or_else(|| format!("rollback-shadow-invalid {}", path.display()))?;
    let name = path.file_name().ok_or_else(|| format!("rollback-shadow-invalid {}", path.display()))?;
    match fs::canonicalize(parent) {
        Ok(parent) => Ok(Some(parent.join(name))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("rollback-shadow-cleanup-failed {}: {error}", path.display())),
    }
}

fn remove_orphan_shadows<'a>(
    paths: Vec<PathBuf>, roots: impl IntoIterator<Item = &'a Path>, profile_id: &str,
) -> Result<Vec<PathBuf>, String> {
    if paths.is_empty() { return Ok(paths); }
    let roots = roots.into_iter().map(resolve_shadow_parent).collect::<Result<Vec<_>, _>>()?;
    let mut candidates = Vec::new();
    for path in paths {
        let Some(resolved) = resolve_shadow_parent(&path)? else { continue; };
        for root in roots.iter().flatten() {
            if resolved.starts_with(root) || root.starts_with(&resolved) {
                return Err(format!("rollback-shadow-collides-target {} {}", path.display(), root.display()));
            }
        }
        candidates.push((path, resolved));
    }
    let mut removed = Vec::new();
    let mut errors = Vec::new();
    for (path, resolved) in candidates {
        match remove_orphan_shadow(&resolved) {
            Ok(true) => removed.push(path),
            Ok(false) => {},
            Err(error) => errors.push(format!("rollback-shadow-cleanup-failed {}: {error}", path.display())),
        }
    }
    if !removed.is_empty() {
        let run_id = crate::receipts::active_run_id();
        let _ = crate::deeds::record("transaction", profile_id, true, true, None,
            run_id.as_deref(), None, Some("transaction-orphan-shadow-removed"), Some(removed.len() as u64));
    }
    if errors.is_empty() { Ok(removed) } else { Err(errors.join("; ")) }
}

pub(crate) fn dismiss_orphan_shadows(
    resolve: impl FnOnce() -> Result<(String, Vec<Target>), String>,
) -> Result<Vec<PathBuf>, String> {
    let _engine = crate::try_acquire_engine_run_lock().map_err(|error| match error {
        crate::EngineRunLockFailure::Busy => "rollback-shadow-record-present".to_owned(),
        other => other.signal(),
    })?;
    let _cleanup = lock_shadow_cleanup(true)?;
    if crate::ledger::rollback_read()?.is_some() {
        return Err("rollback-shadow-record-present".into());
    }
    let (profile_id, targets) = resolve()?;
    let roots = || targets.iter().map(|target| target.path.as_path());
    // Refuse before touching preimages if quarantine custody cannot be read.
    let active_hold = crate::atoms::attest::ledger_store::has_active_quarantine_hold()?;
    let removed = remove_orphan_shadows(standing_shadows(roots())?, roots(), &profile_id)?;
    if active_hold {
        require_no_standing_shadows(&targets)?;
        crate::atoms::attest::ledger_store::clear_quarantine_hold()?;
    }
    Ok(removed)
}

fn read_dismiss_press(expected_run_id: &str) -> Result<crate::ledger::RollbackPress, String> {
    let press = crate::ledger::rollback_read()?.ok_or("rollback-dismiss-absent")?;
    if press.run_id != expected_run_id {
        return Err(format!(
            "rollback-dismiss-run-id-mismatch expected={} got={expected_run_id}",
            press.run_id
        ));
    }
    Ok(press)
}

pub(crate) fn dismiss_dead_shadow(expected_run_id: &str, profile_id: &str) -> Result<usize, String> {
    let observed = read_dismiss_press(expected_run_id)?;
    if shadow_owner_is_live(&observed)? {
        return Err("rollback-shadow-record-present".into());
    }

    let cleanup = lock_shadow_cleanup(false)?;
    // The original owner may have closed the press before exiting, or recovery
    // may have taken custody between the liveness probe and the cleanup lock.
    let press = read_dismiss_press(expected_run_id)?;
    if (press.pid, press.start_ticks) != (observed.pid, observed.start_ticks) {
        return Err("rollback-shadow-record-present".into());
    }

    remove_shadow_roots(&press.roots)?;
    crate::ledger::rollback_delete(&press.run_id)?;
    drop(cleanup);
    let count = press.roots.len();
    let _ = crate::deeds::record(
        "transaction",
        profile_id,
        true,
        true,
        None,
        Some(&press.run_id),
        None,
        Some("transaction-rollback-dismissed"),
        Some(count as u64),
    );
    Ok(count)
}

/// Restore only an origin, committed target, or pending target from this press.
pub(crate) fn restore_journal_pointer(
    root: &Path, surface: &str, from: Option<&str>, committed: Option<&str>, pending: Option<&str>,
) -> crate::known_good_ledger::KnownGoodPointerRestore {
    use crate::known_good_ledger::{read_current, restore_run_pointer, KnownGoodPointerRestore};
    match read_current(root, surface) {
        Ok(current) => {
            let observed = current.as_ref().map(|rung| rung.identity.as_str());
            if observed == from {
                return KnownGoodPointerRestore {
                    surface: surface.to_owned(), from: observed.map(str::to_owned), to: from.map(str::to_owned),
                    from_observation: if observed.is_some() { "present" } else { "absent" }.into(),
                    restored: true, blocker: None,
                };
            }
            let expected = if observed.is_some() && observed == pending { pending } else { committed };
            restore_run_pointer(root, surface, expected.unwrap_or(""), from)
        }
        Err(_) => restore_run_pointer(root, surface, committed.or(pending).unwrap_or(""), from),
    }
}

pub(crate) fn recover_dead_shadow(key: Option<&InvocationKey>, profile_id: &str) -> Result<(), String> {
    for _ in 0..8 {
        let Some(press) = crate::ledger::rollback_read()? else { return Ok(()); };
        if shadow_owner_is_live(&press)? { return Err("rollback-shadow-record-present".into()); }
        let _cleanup = lock_shadow_cleanup(false)?;
        return match press.state.as_str() {
            "held" => {
                let owed = || format!("rollback-recovery-owed run_id={}", press.run_id);
                let key = key.ok_or_else(owed)?;
                match crate::ledger::rollback_takeover(&press)? {
                    None => continue,
                    Some(false) => return Err(owed()),
                    Some(true) => {},
                }
                let incomplete = |error: String| format!("rollback-recovery-incomplete run_id={}: {error}", press.run_id);
                // A root could have become held between the original read and the
                // owner's exit. Re-read the root phases only after taking custody.
                let claimed = crate::ledger::rollback_read().map_err(&incomplete)?
                    .filter(|current| current.run_id == press.run_id && current.state == "held" && current.pid == std::process::id())
                    .ok_or_else(|| incomplete("claimed press absent".into()))?;
                let (rows, services, pointers) = crate::ledger::rollback_rows(&claimed.run_id).map_err(&incomplete)?;
                let snapshot = snapshot_from_rows(&claimed, rows).map_err(&incomplete)?;
                let mut restored = Vec::new();
                let mut errors = Vec::new();
                let restoring = RestoringGuard::start();
                if let Err(error) = restore(&snapshot, key, &mut restored, None) { errors.push(error); }
                if let Err(error) = restore_services(&services, key) { errors.push(format!("rollback-service-restore-failed: {error}")); }
                for row in pointers {
                    let restore = restore_journal_pointer(
                        &row.integration_root, &row.surface, row.from_run_id.as_deref(),
                        row.to_run_id.as_deref(), row.pending_to_run_id.as_deref(),
                    );
                    if let Some(blocker) = restore.blocker {
                        errors.push(format!("known-good-pointer-restore-failed {} surface={}: {blocker}",
                            row.integration_root.display(), row.surface));
                    }
                }
                drop(restoring);
                if !errors.is_empty() { return Err(incomplete(errors.join("; "))); }
                remove_shadow_roots(&claimed.roots)?;
                crate::ledger::rollback_delete(&claimed.run_id).map_err(&incomplete)?;
                let _ = crate::deeds::record("transaction", profile_id, false, !restored.is_empty(), None, Some(&claimed.run_id), None, Some("transaction-killed-rolled-back"), Some(restored.len() as u64));
                Ok(())
            },
            "building" | "closing" => {
                crate::ledger::rollback_clear_dead(&press, remove_shadow_roots)
                    .map_err(|error| if error.starts_with("rollback-shadow-cleanup-failed") { error }
                        else { format!("rollback-shadow-cleanup-failed run_id={}: {error}", press.run_id) })
            },
            other => Err(format!("rollback-shadow-cleanup-failed run_id={}: invalid state {other}", press.run_id)),
        };
    }
    Err("rollback-recovery-contended".into())
}

pub(crate) fn guard_unarmed_act(key: Option<&InvocationKey>, profile_id: &str) -> Result<(), String> {
    recover_dead_shadow(key, profile_id)?;
    if crate::ledger::rollback_read()?.is_some() {
        return Err("rollback-shadow-record-present".into());
    }
    Ok(())
}

pub(crate) fn close_shadow() -> Result<(), String> {
    let Some(carrier) = active_shadow() else { return Ok(()); };
    let old = std::mem::replace(&mut carrier.borrow_mut().state, ShadowState::Idle);
    if let Some(armed) = old.into_armed().filter(|armed| armed.press_recorded && !armed.cleanup_pending && !armed.owed) {
        let run_id = crate::receipts::active_run_id().ok_or_else(|| "rollback-shadow-record-failed: run id absent".to_string())?;
        let roots = armed.shadowed_roots.into_iter().collect::<Vec<_>>();
        remove_shadow_roots(&roots)?;
        crate::ledger::rollback_delete(&run_id)?;
    }
    Ok(())
}

// Exact target custody is owned by the admitted atom.
#[derive(Clone, Debug)]
enum Kind {
    Missing,
    File([u8; 32]),
    Special,
    CrossDevice(u64),
    Symlink(PathBuf),
    Dir,
}
#[derive(Clone, Debug)]
struct Node {
    path: PathBuf,
    kind: Kind,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl Node {
    fn shadow_refusal(&self) -> Option<String> {
        let signal = match self.kind {
            Kind::Special => "rollback-shadow-special-file",
            Kind::CrossDevice(_) => "rollback-shadow-cross-device",
            _ => return None,
        };
        Some(format!("{signal} {}", self.path.display()))
    }
}
#[derive(Clone, Debug)]
pub(crate) struct Snapshot {
    pub(crate) roots: Vec<Target>,
    nodes: Vec<Node>,
}
fn snapshot_rows(snapshot: &Snapshot, selected: &[&Target]) -> Result<crate::ledger::RollbackRows, String> {
    let roots = selected.iter().map(|root| (root.path.as_os_str().as_bytes().to_vec(), root.member.clone())).collect();
    let nodes = snapshot.nodes.iter().filter(|node| selected.iter().any(|root| node.path.starts_with(&root.path))).map(|node| {
        let (kind, sha256, link) = match &node.kind {
            Kind::Missing => ("missing", None, None),
            Kind::Dir => ("dir", None, None),
            Kind::File(hash) => ("file", Some(hash.to_vec()), None),
            Kind::Symlink(text) => ("link", None, Some(text.as_os_str().as_bytes().to_vec())),
            Kind::Special | Kind::CrossDevice(_) => {
                return Err(node.shadow_refusal().expect("unshadowable node"));
            },
        };
        Ok(crate::ledger::RollbackNodeRow { path: node.path.as_os_str().as_bytes().to_vec(), kind: kind.into(), mode: node.mode, uid: node.uid, gid: node.gid, sha256, link })
    }).collect::<Result<Vec<_>, String>>()?;
    Ok(crate::ledger::RollbackRows { roots, nodes })
}

fn snapshot_from_rows(press: &crate::ledger::RollbackPress, rows: crate::ledger::RollbackRows) -> Result<Snapshot, String> {
    use std::os::unix::ffi::OsStringExt;
    // Appended roots are not authorized to act until their building bits clear.
    // Their names still belong to the dead press and are removed at its close.
    let roots = rows.roots.into_iter().map(|(path, member)| Target { path: PathBuf::from(std::ffi::OsString::from_vec(path)), member, module: String::new() })
        .filter(|root| !press.building_roots.contains(&root.path)).collect();
    let nodes = rows.nodes.into_iter().filter(|row| {
        let path = Path::new(std::ffi::OsStr::from_bytes(&row.path));
        !press.building_roots.iter().any(|root| path.starts_with(root))
    }).map(|row| {
        let kind = match row.kind.as_str() {
            "missing" => Kind::Missing,
            "dir" => Kind::Dir,
            "file" => Kind::File(row.sha256.ok_or_else(|| "rollback file hash absent".to_string())?.try_into().map_err(|_| "rollback file hash invalid".to_string())?),
            "link" => Kind::Symlink(PathBuf::from(std::ffi::OsString::from_vec(row.link.ok_or_else(|| "rollback link absent".to_string())?))),
            _ => return Err(format!("rollback node kind invalid: {}", row.kind)),
        };
        Ok(Node { path: PathBuf::from(std::ffi::OsString::from_vec(row.path)), kind, mode: row.mode, uid: row.uid, gid: row.gid })
    }).collect::<Result<Vec<_>, String>>()?;
    Ok(Snapshot { roots, nodes })
}

pub(crate) fn validate_member_scoped_target(path: &Path, member: &str) -> Result<(), String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("update-set-target-invalid {}", path.display()));
    }
    if member == "sudoers" {
        let text = path
            .to_str()
            .ok_or_else(|| format!("update-set-target-invalid {}", path.display()))?;
        let segments = text.split('/').collect::<Vec<_>>();
        let valid = segments.len() == 4
            && segments[0].is_empty()
            && segments[1] == "etc"
            && segments[2] == "sudoers.d"
            && !segments[3].is_empty()
            && segments[3] != "."
            && segments[3] != ".."
            && path.file_name().and_then(|name| name.to_str()) == Some(segments[3]);
        if !valid {
            return Err(format!("update-set-sudoers-target-invalid {}", path.display()));
        }
        return crate::atoms::files::ensure_resolved_containment(Path::new("/etc/sudoers.d"), path);
    }
    if member == "sbin" && path == Path::new("/usr/local/sbin") {
        return Ok(());
    }
    for broad in [
        "/",
        "/etc",
        "/home",
        "/home/owner",
        "/usr",
        "/usr/local",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/var",
        "/var/lib",
    ] {
        if path == Path::new(broad) {
            return Err(format!("update-set-target-too-broad {}", path.display()));
        }
    }
    Ok(())
}
// At the root, compare with the parent device where the sibling shadow would
// be built. Below it, stop at the first device boundary without opening it.
fn shadow_device(p: &Path, root_dev: Option<u64>) -> std::io::Result<u64> {
    match root_dev {
        Some(dev) => Ok(dev),
        None => fs::metadata(p.parent().ok_or(std::io::ErrorKind::InvalidInput)?).map(|m| m.dev()),
    }
}

fn capture_tree(p: &Path, root_dev: Option<u64>, n: &mut Vec<Node>) -> Result<(), String> {
    let m = match fs::symlink_metadata(p) {
        Ok(x) => x,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            n.push(Node {
                path: p.into(),
                kind: Kind::Missing,
                mode: 0,
                uid: 0,
                gid: 0,
            });
            return Ok(());
        }
        Err(e) => return Err(e.to_string()),
    };
    let root_dev = shadow_device(p, root_dev).map_err(|e| e.to_string())?;
    let kind = if m.dev() != root_dev {
        Kind::CrossDevice(m.dev())
    } else if m.file_type().is_symlink() {
        Kind::Symlink(fs::read_link(p).map_err(|e| e.to_string())?)
    } else if m.is_dir() {
        Kind::Dir
    } else if m.file_type().is_file() {
        Kind::File(hash_regular_nofollow(p).map_err(|e| format!("rollback-shadow-read-failed {}: {e}", p.display()))?)
    } else {
        Kind::Special
    };
    let dir = matches!(kind, Kind::Dir);
    n.push(Node {
        path: p.into(),
        kind,
        mode: m.mode(),
        uid: m.uid(),
        gid: m.gid(),
    });
    if dir {
        for e in fs::read_dir(p).map_err(|e| e.to_string())? {
            capture_tree(&e.map_err(|e| e.to_string())?.path(), Some(root_dev), n)?;
        }
    }
    Ok(())
}
pub(crate) fn snapshot(ts: &[Target]) -> Result<Snapshot, String> {
    let mut roots = Vec::new();
    for t in ts {
        validate_member_scoped_target(&t.path, &t.member)?;
        if let Some(root) = roots.iter().find(|root: &&Target| root.path == t.path) {
            if root.member != t.member {
                return Err(format!(
                    "update-set-target-member-ambiguous {}",
                    t.path.display()
                ));
            }
        } else {
            roots.push(t.clone());
        }
    }
    let mut nodes = Vec::new();
    for r in &roots {
        capture_tree(&r.path, None, &mut nodes)?;
    }
    Ok(Snapshot {
        roots,
        nodes,
    })
}
pub(crate) struct SudoersSnapshotPreimage {
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

fn snapshot_with_sudoers_preimages(
    targets: &[Target],
    preimages: &[SudoersSnapshotPreimage],
) -> Result<Snapshot, String> {
    let mut snapshot = snapshot(targets)?;
    for preimage in preimages {
        let target = Target {
            path: preimage.path.clone(),
            member: "sudoers".into(),
            module: "sudoers".into(),
        };
        validate_member_scoped_target(&target.path, &target.member)?;
        if snapshot.roots.iter().any(|root| root.path == target.path) {
            return Err(format!(
                "update-set-target-duplicate {}",
                target.path.display()
            ));
        }
        snapshot.roots.push(target.clone());
        snapshot.nodes.push(Node {
            path: target.path,
            kind: Kind::File(Sha256::digest(&preimage.bytes).into()),
            mode: preimage.mode,
            uid: preimage.uid,
            gid: preimage.gid,
        });
    }
    Ok(snapshot)
}
// Resolve the held root's parent by name, then never follow a link below it.
fn open_dir_nofollow(root: &Path, path: &Path) -> Result<OwnedFd, String> {
    let parent = root.parent().ok_or_else(|| "root parent missing".to_string())?;
    let relative = path.strip_prefix(parent).map_err(|e| e.to_string())?;
    let parent = std::ffi::CString::new(parent.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let fd = unsafe { libc::open(parent.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 { return Err(std::io::Error::last_os_error().to_string()); }
    let mut dir = unsafe { OwnedFd::from_raw_fd(fd) };
    for component in relative.components() {
        match component {
            std::path::Component::Normal(name) => {
                let name = std::ffi::CString::new(name.as_bytes()).map_err(|e| e.to_string())?;
                let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
                if fd < 0 { return Err(std::io::Error::last_os_error().to_string()); }
                dir = unsafe { OwnedFd::from_raw_fd(fd) };
            },
            _ => return Err("invalid directory component".into()),
        }
    }
    Ok(dir)
}

fn stat_at(dir: &OwnedFd, name: &std::ffi::CStr) -> Result<libc::stat, std::io::Error> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    let rc = unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 { return Err(std::io::Error::last_os_error()); }
    Ok(unsafe { st.assume_init() })
}

// Walk only through the held, no-follow directories; never re-resolve the root.
fn remove_held_tree(dir: &fs::File, name: &std::ffi::OsStr, path: &Path, witness: crate::atoms::r#do::projectio::PenWitness<'_>, scratch: bool, orphan: bool) -> Result<(), String> {
    let cname = std::ffi::CString::new(name.as_bytes()).map_err(|e| e.to_string())?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = if orphan {
        // Without a press, there is no sealed census for mounted subtrees.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = flags as u64;
        how.resolve = libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS;
        unsafe { libc::syscall(libc::SYS_openat2, dir.as_raw_fd(), cname.as_ptr(), &how, std::mem::size_of_val(&how)) as libc::c_int }
    } else {
        unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) }
    };
    if fd < 0 { return Err(std::io::Error::last_os_error().to_string()); }
    let child = unsafe { fs::File::from_raw_fd(fd) };
    for entry in fs::read_dir(format!("/proc/self/fd/{}", child.as_raw_fd())).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let child_name = entry.file_name();
        let child_path = path.join(&child_name);
        let meta = fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
        if meta.file_type().is_dir() {
            remove_held_tree(&child, &child_name, &child_path, witness, scratch, orphan)?;
        } else {
            crate::atoms::r#do::projectio::act_at_unlink(witness, &child, &child_name, false, if scratch { None } else { Some(&child_path) }).map_err(|e| e.to_string())?;
        }
    }
    crate::atoms::r#do::projectio::act_at_unlink(witness, dir, name, true, if scratch { None } else { Some(path) }).map_err(|e| e.to_string())
}

fn remove_orphan_shadow(path: &Path) -> Result<bool, String> {
    let parent = path.parent().ok_or("parent missing")?;
    let name = path.file_name().ok_or("name missing")?;
    let parent = open_dir_nofollow(path, parent)?;
    let cname = std::ffi::CString::new(name.as_bytes()).map_err(|e| e.to_string())?;
    let kind = match stat_at(&parent, &cname) {
        Ok(stat) => stat.st_mode & libc::S_IFMT,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.to_string()),
    };
    let parent = fs::File::from(parent);
    let witness = super::projectio::shadow_witness();
    match kind {
        libc::S_IFDIR => remove_held_tree(&parent, name, path, (&witness).into(), true, true)?,
        libc::S_IFREG | libc::S_IFLNK => crate::atoms::r#do::projectio::act_at_unlink(
            &witness, &parent, name, false, None,
        ).map_err(|e| e.to_string())?,
        _ => return Err("rollback-shadow-special-file".into()),
    }
    Ok(true)
}

fn rm(root: &Path, p: &Path, witness: crate::atoms::r#do::projectio::PenWitness<'_>, scratch: bool) -> Result<(), String> {
    let parent = p.parent().ok_or_else(|| "parent missing".to_string())?;
    let dir = match open_dir_nofollow(root, parent) {
        Ok(dir) => dir,
        Err(error) => return Err(error),
    };
    let file_name = p.file_name().ok_or_else(|| "name missing".to_string())?;
    let name = std::ffi::CString::new(file_name.as_bytes()).map_err(|e| e.to_string())?;
    let st = match stat_at(&dir, &name) {
        Ok(st) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let dir = fs::File::from(dir);
    if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
        remove_held_tree(&dir, file_name, p, witness, scratch, false)
    } else {
        crate::atoms::r#do::projectio::act_at_unlink(witness, &dir, file_name, false, if scratch { None } else { Some(p) }).map_err(|e| e.to_string())
    }
}
fn root_matches_snapshot(root: &Path, expected: &[Node]) -> Result<bool, String> {
    let mut current = Vec::new();
    let mut capture_errors = Vec::new();
    capture_tree_for_verify(root, None, &mut current, &mut capture_errors);
    if !capture_errors.is_empty() { return Err(capture_errors.join("; ")); }
    let mut wanted = expected
        .iter()
        .filter(|node| node.path == root || node.path.starts_with(root.join("")))
        .cloned()
        .collect::<Vec<_>>();
    current.sort_by(|a, b| a.path.cmp(&b.path));
    wanted.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(current.len() == wanted.len()
        && current.iter().zip(&wanted).all(|(a, b)| {
            a.path == b.path
                && a.mode == b.mode
                && a.uid == b.uid
                && a.gid == b.gid
                && std::mem::discriminant(&a.kind) == std::mem::discriminant(&b.kind)
                && match (&a.kind, &b.kind) {
                    (Kind::File(x), Kind::File(y)) => x == y,
                    (Kind::CrossDevice(x), Kind::CrossDevice(y)) => x == y,
                    (Kind::Symlink(x), Kind::Symlink(y)) => x == y,
                    _ => true,
                }
        }))
}

struct SnapshotVerification {
    errors: Vec<String>,
    verified_roots: BTreeSet<PathBuf>,
}

// O_PATH pins a non-followed inode without opening a device or FIFO for reading.
fn hash_regular_nofollow(path: &Path) -> Result<[u8; 32], String> {
    use std::io::Read;
    let pinned = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path).map_err(|e| e.to_string())?;
    if !pinned.metadata().map_err(|e| e.to_string())?.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    let mut file = fs::File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd())).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if count == 0 { break; }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher.finalize().into())
}

fn capture_tree_for_verify(p: &Path, root_dev: Option<u64>, nodes: &mut Vec<Node>, errors: &mut Vec<String>) {
    let m = match fs::symlink_metadata(p) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            nodes.push(Node {
                path: p.into(),
                kind: Kind::Missing,
                mode: 0,
                uid: 0,
                gid: 0,
            });
            return;
        }
        Err(error) => {
            errors.push(format!(
                "rollback-capture-failed {}: {error}",
                p.display()
            ));
            return;
        }
    };
    let root_dev = match shadow_device(p, root_dev) {
        Ok(dev) => dev,
        Err(error) => {
            errors.push(format!("rollback-capture-failed {}: {error}", p.display()));
            return;
        }
    };
    let kind = if m.dev() != root_dev {
        Kind::CrossDevice(m.dev())
    } else if m.file_type().is_symlink() {
        match fs::read_link(p) {
            Ok(target) => Kind::Symlink(target),
            Err(error) => {
                errors.push(format!(
                    "rollback-capture-failed {}: {error}",
                    p.display()
                ));
                return;
            }
        }
    } else if m.is_dir() {
        Kind::Dir
    } else if m.file_type().is_file() {
        match hash_regular_nofollow(p) {
            Ok(hash) => Kind::File(hash),
            Err(error) => {
                errors.push(format!("rollback-capture-failed {}: {error}", p.display()));
                return;
            }
        }
    } else {
        // The full mode records the special kind without opening it.
        Kind::Special
    };
    let is_dir = matches!(kind, Kind::Dir);
    nodes.push(Node {
        path: p.into(),
        kind,
        mode: m.mode(),
        uid: m.uid(),
        gid: m.gid(),
    });
    if is_dir {
        let entries = match fs::read_dir(p) {
            Ok(entries) => entries,
            Err(error) => {
                errors.push(format!(
                    "rollback-capture-failed {}: {error}",
                    p.display()
                ));
                return;
            }
        };
        for entry in entries {
            match entry {
                Ok(entry) => capture_tree_for_verify(&entry.path(), Some(root_dev), nodes, errors),
                Err(error) => errors.push(format!(
                    "rollback-capture-failed {} (directory entry): {error}",
                    p.display()
                )),
            }
        }
    }
}

fn kind_name(kind: &Kind) -> &'static str {
    match kind {
        Kind::Missing => "missing",
        Kind::File(_) => "file",
        Kind::Special => "special",
        Kind::CrossDevice(_) => "cross-device",
        Kind::Symlink(_) => "symlink",
        Kind::Dir => "directory",
    }
}

fn verify(s: &Snapshot) -> SnapshotVerification {
    let mut actual = Vec::new();
    let mut errors = Vec::new();
    let mut verified_roots = s
        .roots
        .iter()
        .map(|root| root.path.clone())
        .collect::<BTreeSet<_>>();
    for (root_index, root) in s.roots.iter().enumerate() {
        let mut root_nodes = Vec::new();
        let mut capture_errors = Vec::new();
        capture_tree_for_verify(&root.path, None, &mut root_nodes, &mut capture_errors);
        for error in capture_errors {
            errors.push(format!("{error} (root {})", root.path.display()));
            verified_roots.remove(&root.path);
        }
        actual.extend(root_nodes.into_iter().map(|node| (root_index, node)));
    }

    // Preserve flattened snapshot order for overlapping roots and appended sudoers preimages.
    actual.sort_by(|(_, left), (_, right)| left.path.cmp(&right.path));
    let mut expected = s.nodes.clone();
    expected.sort_by(|left, right| left.path.cmp(&right.path));
    if actual.len() != expected.len() {
        errors.push(format!(
            "rollback-snapshot-count-mismatch expected={} actual={}",
            expected.len(),
            actual.len()
        ));
    }

    let roots_for_path = |path: &Path| {
        s.roots
            .iter()
            .filter(|root| path == root.path.as_path() || path.starts_with(root.path.as_path()))
            .collect::<Vec<_>>()
    };
    let (mut expected_index, mut actual_index) = (0, 0);
    while expected_index < expected.len() || actual_index < actual.len() {
        match (expected.get(expected_index), actual.get(actual_index)) {
            (Some(sealed), Some((root_index, observed))) if sealed.path == observed.path => {
                let root = &s.roots[*root_index];
                let mut metadata_differences = Vec::new();
                if observed.mode != sealed.mode {
                    metadata_differences.push(format!(
                        "mode expected={:#o} actual={:#o}",
                        sealed.mode, observed.mode
                    ));
                }
                if observed.uid != sealed.uid {
                    metadata_differences.push(format!(
                        "uid expected={} actual={}",
                        sealed.uid, observed.uid
                    ));
                }
                if observed.gid != sealed.gid {
                    metadata_differences.push(format!(
                        "gid expected={} actual={}",
                        sealed.gid, observed.gid
                    ));
                }
                if !metadata_differences.is_empty() {
                    errors.push(format!(
                        "rollback-metadata-mismatch {} (root {}): {}",
                        observed.path.display(),
                        root.path.display(),
                        metadata_differences.join(", ")
                    ));
                    verified_roots.remove(&root.path);
                }
                match (&observed.kind, &sealed.kind) {
                    (Kind::File(actual_bytes), Kind::File(expected_bytes))
                        if actual_bytes != expected_bytes =>
                    {
                        errors.push(format!(
                            "rollback-bytes-mismatch {} (root {})",
                            observed.path.display(),
                            root.path.display()
                        ));
                        verified_roots.remove(&root.path);
                    }
                    (Kind::Symlink(actual_target), Kind::Symlink(expected_target))
                        if actual_target != expected_target =>
                    {
                        errors.push(format!(
                            "rollback-symlink-target-mismatch {} (root {}): expected {}, actual {}",
                            observed.path.display(),
                            root.path.display(),
                            expected_target.display(),
                            actual_target.display()
                        ));
                        verified_roots.remove(&root.path);
                    }
                    (Kind::CrossDevice(actual), Kind::CrossDevice(expected)) if actual != expected => {
                        errors.push(format!("rollback-device-mismatch {} (root {})", observed.path.display(), root.path.display()));
                        verified_roots.remove(&root.path);
                    }
                    _ if std::mem::discriminant(&observed.kind)
                        != std::mem::discriminant(&sealed.kind) =>
                    {
                        errors.push(format!(
                            "rollback-kind-mismatch {} (root {}): expected {}, actual {}",
                            observed.path.display(),
                            root.path.display(),
                            kind_name(&sealed.kind),
                            kind_name(&observed.kind)
                        ));
                        verified_roots.remove(&root.path);
                    }
                    _ => {}
                }
                expected_index += 1;
                actual_index += 1;
            }
            (Some(sealed), Some((_, observed))) if sealed.path < observed.path => {
                let affected_roots = roots_for_path(&sealed.path);
                if affected_roots.is_empty() {
                    errors.push(format!(
                        "rollback-snapshot-path-unassigned {}",
                        sealed.path.display()
                    ));
                    verified_roots.clear();
                } else {
                    for root in affected_roots {
                        errors.push(format!(
                            "rollback-path-missing {} (root {})",
                            sealed.path.display(),
                            root.path.display()
                        ));
                        verified_roots.remove(&root.path);
                    }
                }
                expected_index += 1;
            }
            (Some(_), Some((root_index, observed))) => {
                let root = &s.roots[*root_index];
                errors.push(format!(
                    "rollback-path-unexpected {} (root {})",
                    observed.path.display(),
                    root.path.display()
                ));
                verified_roots.remove(&root.path);
                actual_index += 1;
            }
            (Some(sealed), None) => {
                let affected_roots = roots_for_path(&sealed.path);
                if affected_roots.is_empty() {
                    errors.push(format!(
                        "rollback-snapshot-path-unassigned {}",
                        sealed.path.display()
                    ));
                    verified_roots.clear();
                } else {
                    for root in affected_roots {
                        errors.push(format!(
                            "rollback-path-missing {} (root {})",
                            sealed.path.display(),
                            root.path.display()
                        ));
                        verified_roots.remove(&root.path);
                    }
                }
                expected_index += 1;
            }
            (None, Some((root_index, observed))) => {
                let root = &s.roots[*root_index];
                errors.push(format!(
                    "rollback-path-unexpected {} (root {})",
                    observed.path.display(),
                    root.path.display()
                ));
                verified_roots.remove(&root.path);
                actual_index += 1;
            }
            (None, None) => break,
        }
    }
    SnapshotVerification {
        errors,
        verified_roots,
    }
}


// Pin one leaf through its no-follow parent. O_PATH avoids opening special files.
fn open_restore_at(dir: &fs::File, name: &std::ffi::OsStr, flags: i32) -> Result<fs::File, String> {
    let name = std::ffi::CString::new(name.as_bytes()).map_err(|e| e.to_string())?;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 { return Err(std::io::Error::last_os_error().to_string()); }
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn hash_pinned_regular(file: &fs::File) -> Result<[u8; 32], String> {
    use std::io::Read;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() { return Err("not a regular file".into()); }
    let mut file = fs::File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn comparison_authorized_write(node: &Node, root: &Path, hash: &[u8; 32], witness: &crate::atoms::r#do::projectio::RollbackWitness, key: &InvocationKey) -> Result<(), String> {
    let shadow_root = shadow_name(root, false)?;
    let relative = node.path.strip_prefix(root).map_err(|e| e.to_string())?;
    let shadow = if relative.as_os_str().is_empty() { shadow_root.clone() } else { shadow_root.join(relative) };
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "ritual-restore-write", serde_json::json!({"path": node.path}), true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "ritual", "ritual-restore-write", ""));
    let result = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(key),
        || {
            let parent = node.path.parent().ok_or("parent missing")?;
            let dir = fs::File::from(open_dir_nofollow(root, parent)?);
            let name = node.path.file_name().ok_or("name missing")?;
            let current = open_restore_at(&dir, name, libc::O_PATH).ok();
            let matches = current.as_ref().and_then(|file| {
                let metadata = file.metadata().ok()?;
                Some(metadata.is_file() && metadata.mode() == node.mode && metadata.uid() == node.uid && metadata.gid() == node.gid
                    && hash_pinned_regular(file).ok().as_ref() == Some(hash))
            }).unwrap_or(false);
            Ok::<_, String>(serde_json::json!(matches))
        },
        |current| Ok(if current.as_bool() == Some(true) { crate::atoms::envelope::CompareOutcome::Current } else { crate::atoms::envelope::CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null),
        |_, _| Ok(None),
        |authorization, _, _, _, _| {
            use std::os::unix::ffi::OsStringExt;
            let shadow_dir = fs::File::from(open_dir_nofollow(&shadow_root, shadow.parent().ok_or("shadow parent missing")?)?);
            let pinned = open_restore_at(&shadow_dir, shadow.file_name().ok_or("shadow name missing")?, libc::O_PATH)
                .map_err(|e| format!("rollback-shadow-missing {}: {e}", node.path.display()))?;
            let shadow_meta = pinned.metadata().map_err(|e| e.to_string())?;
            if hash_pinned_regular(&pinned)? != *hash { return Err(format!("rollback-shadow-altered {}", node.path.display())); }
            let shadow_file = fs::File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd())).map_err(|e| e.to_string())?;
            let parent = node.path.parent().ok_or("parent missing")?;
            let destination = fs::File::from(open_dir_nofollow(root, parent)?);
            let target_name = node.path.file_name().ok_or("name missing")?;
            let current = open_restore_at(&destination, target_name, libc::O_PATH).ok().and_then(|f| f.metadata().ok());
            let same = current.as_ref().is_some_and(|m| m.is_file() && m.dev() == shadow_meta.dev() && m.ino() == shadow_meta.ino());
            if !same {
                if current.as_ref().is_some_and(|m| m.is_dir()) {
                    remove_changed_kind(root, &node.path, witness).map_err(|e| format!("rollback-remove-failed {}: {e}", node.path.display()))?;
                }
                let mut temp = vec![b'.'];
                temp.extend_from_slice(target_name.as_bytes());
                temp.extend_from_slice(format!(".harmonia-restore-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()).as_bytes());
                let temp_name = std::ffi::OsString::from_vec(temp);
                crate::atoms::r#do::projectio::act_fd_link(&authorization, &shadow_file, &destination, &temp_name, None).map_err(|e| e.to_string())?;
                let result = crate::atoms::r#do::projectio::act_at_rename(&authorization, &destination, &temp_name, &destination, target_name, crate::atoms::r#do::projectio::LinkPromotion::Rename, Some(&node.path), None);
                // Rename of two names for one inode is a no-op; remove only our held inode.
                let temp_path = PathBuf::from(format!("/proc/self/fd/{}", destination.as_raw_fd())).join(&temp_name);
                match fs::symlink_metadata(&temp_path) {
                    Ok(m) if m.is_file() && m.dev() == shadow_meta.dev() && m.ino() == shadow_meta.ino() => {
                        if let Err(error) = crate::atoms::r#do::projectio::act_at_unlink(&authorization, &destination, &temp_name, false, None) {
                            if error.kind() != std::io::ErrorKind::NotFound { return Err(format!("rollback-restore-temp-cleanup-failed {}: {error}", node.path.display())); }
                        }
                    },
                    Ok(_) => return Err(format!("rollback-restore-temp-cleanup-failed {}: temp replaced", node.path.display())),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                    Err(e) => return Err(format!("rollback-restore-temp-cleanup-failed {}: {e}", node.path.display())),
                }
                result.map_err(|e| e.to_string())?;
            }
            crate::atoms::r#do::projectio::act_at_owner(&authorization, &destination, target_name, node.uid, node.gid, Some(&node.path)).map_err(|e| e.to_string())?;
            let file = open_restore_at(&destination, target_name, libc::O_RDONLY)?;
            let metadata = file.metadata().map_err(|e| e.to_string())?;
            if !metadata.is_file() || metadata.dev() != shadow_meta.dev() || metadata.ino() != shadow_meta.ino() { return Err("restored file changed".into()); }
            if metadata.mode() & 0o7777 != node.mode & 0o7777 {
                crate::atoms::r#do::projectio::act_fd_mode(&authorization, &file, node.mode & 0o7777, Some(&node.path)).map_err(|e| e.to_string())?;
            }
            Ok(serde_json::Value::Null)
        },
        |_, _, _| Ok(()),
    );
    result.map(|_| ())
}

// Resolve ancestors from the held root's parent without following links.
fn restore_parent_is_safe(root: &Path, path: &Path) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "parent missing".to_string())?;
    open_dir_nofollow(root, parent).map(|_| ())
}

// A missing nested root is already restored if a non-link ancestor is absent.
fn restore_missing(root: &Path, path: &Path, witness: &crate::atoms::r#do::projectio::RollbackWitness) -> Result<(), String> {
    if root != path {
        let parent = path.parent().ok_or_else(|| "parent missing".to_string())?;
        let relative = parent.strip_prefix(root).map_err(|e| e.to_string())?;
        let mut current = root.to_path_buf();
        for part in std::iter::once(None).chain(relative.components().map(Some)) {
            if let Some(part) = part { current.push(part.as_os_str()); }
            match fs::symlink_metadata(&current) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(format!("{}: {e}", current.display())),
                Ok(m) if m.file_type().is_symlink() => return Err(format!("{}: symlink ancestor", current.display())),
                Ok(m) if !m.file_type().is_dir() => return Ok(()),
                Ok(_) => {},
            }
        }
    }
    rm(root, path, witness.into(), false)
}

// Changed-kind removals use the same anchored descriptor path as missing roots.
fn remove_changed_kind(root: &Path, path: &Path, witness: &crate::atoms::r#do::projectio::RollbackWitness) -> Result<(), String> {
    rm(root, path, witness.into(), false)
}

fn restore_link(node: &Node, root: &Path, target: &Path, witness: &crate::atoms::r#do::projectio::RollbackWitness) -> Result<(), String> {
    let parent = node.path.parent().ok_or("parent missing")?;
    let dir = fs::File::from(open_dir_nofollow(root, parent)?);
    let name = node.path.file_name().ok_or("name missing")?;
    // /proc/self/fd names the pinned parent, not the original path.
    let held_path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
    if let Ok(m) = fs::symlink_metadata(&held_path) {
        if m.file_type().is_symlink() && m.uid() == node.uid && m.gid() == node.gid
            && fs::read_link(&held_path).map_err(|e| e.to_string())? == target { return Ok(()); }
    }
    crate::atoms::r#do::projectio::rollback_at_symlink(witness, &dir, name, target, node.uid, node.gid, &node.path).map_err(|e| e.to_string())
}

fn collect_extra_dir(dir: &OwnedFd, path: &Path, named: &BTreeSet<PathBuf>, extras: &mut Vec<PathBuf>, failures: &mut BTreeMap<PathBuf, String>) {
    // The proc fd refers to this pinned directory, not to a re-resolved tree path.
    let entries = match fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) {
        Ok(entries) => entries,
        Err(e) => { failures.insert(path.to_path_buf(), e.to_string()); return; }
    };
    for entry in entries {
        let entry = match entry { Ok(e) => e, Err(e) => { failures.insert(path.to_path_buf(), e.to_string()); continue; } };
        let name_os = entry.file_name();
        let child = path.join(&name_os);
        let name = match std::ffi::CString::new(name_os.as_bytes()) { Ok(n) => n, Err(e) => { failures.insert(child, e.to_string()); continue; } };
        let st = match stat_at(dir, &name) { Ok(st) => st, Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue, Err(e) => { failures.insert(child, e.to_string()); continue; } };
        if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
            let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
            if fd < 0 { failures.insert(child.clone(), std::io::Error::last_os_error().to_string()); }
            else {
                let child_dir = unsafe { OwnedFd::from_raw_fd(fd) };
                collect_extra_dir(&child_dir, &child, named, extras, failures);
            }
        }
        if !named.contains(&child) { extras.push(child); }
    }
}

fn collect_extras(path: &Path, named: &BTreeSet<PathBuf>, extras: &mut Vec<PathBuf>, failures: &mut BTreeMap<PathBuf, String>) {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => match open_dir_nofollow(path, path) {
            Ok(dir) => collect_extra_dir(&dir, path, named, extras, failures),
            Err(e) => { failures.insert(path.to_path_buf(), e); },
        },
        Ok(_) => {},
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => { failures.insert(path.to_path_buf(), e.to_string()); },
    }
}

fn remove_extra(root: &Path, path: &Path, witness: &crate::atoms::r#do::projectio::RollbackWitness) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "parent missing".to_string())?;
    let dir = open_dir_nofollow(root, parent)?;
    let file_name = path.file_name().ok_or_else(|| "name missing".to_string())?;
    let name = std::ffi::CString::new(file_name.as_bytes()).map_err(|e| e.to_string())?;
    let st = match stat_at(&dir, &name) {
        Ok(st) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let directory = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
    let dir = fs::File::from(dir);
    crate::atoms::r#do::projectio::act_at_unlink(witness, &dir, file_name, directory, Some(path)).map_err(|e| e.to_string())
}

pub(crate) fn restore(
    s: &Snapshot,
    key: &InvocationKey,
    restored_paths: &mut Vec<String>,
    shadowed_roots: Option<&BTreeSet<PathBuf>>,
) -> Result<(), String> {
    let witness = crate::atoms::r#do::projectio::rollback_witness(s, key);
    let mut changed = Vec::new();
    let mut errors = Vec::new();
    let mut observations = Vec::new();
    let mut restored_roots = BTreeSet::new();
    for root in &s.roots {
        if let Err(error) = validate_member_scoped_target(&root.path, &root.member) {
            errors.push(format!(
                "rollback-target-invalid {}: {error}",
                root.path.display()
            ));
            continue;
        }
        match root_matches_snapshot(&root.path, &s.nodes) {
            Ok(true) => {}
            _ if shadowed_roots.is_some_and(|roots| !roots.contains(&root.path)) => {
                errors.push(format!("rollback-root-not-shadowed {}", root.path.display()));
            }
            Ok(false) => changed.push(root.path.clone()),
            Err(error) => {
                observations.push((root.path.clone(), format!("rollback-observe-failed {}: {error}", root.path.display())));
                changed.push(root.path.clone());
            },
        }
    }
    let changed_roots = changed.clone();
    changed.retain(|root| {
        !changed_roots
            .iter()
            .any(|parent| parent != root && root.starts_with(parent))
    });
    for root in changed.iter().rev() {
        let mut root_failed = false;
        let mut nodes = s.nodes.iter().filter(|n| n.path == *root || n.path.starts_with(root)).collect::<Vec<_>>();
        nodes.sort_by_key(|n| n.path.components().count());
        let named = nodes.iter().filter(|n| !matches!(n.kind, Kind::Missing)).map(|n| n.path.clone()).collect::<BTreeSet<_>>();
        for n in &nodes {
            let result = (|| -> Result<(), String> {
                if let Some(error) = n.shadow_refusal() { return Err(error); }
                if matches!(n.kind, Kind::Missing) {
                    return restore_missing(root, &n.path, &witness).map_err(|e| format!("rollback-remove-failed {}: {e}", n.path.display()));
                }
                let parent = n.path.parent().ok_or("parent missing")?;
                let dirfd = open_dir_nofollow(root, parent)?;
                let name = n.path.file_name().ok_or("name missing")?;
                let cname = std::ffi::CString::new(name.as_bytes()).map_err(|e| e.to_string())?;
                let existing = match stat_at(&dirfd, &cname) {
                    Ok(_) => Some(open_restore_at(&fs::File::from(dirfd), name, libc::O_PATH)?.metadata().map_err(|e| e.to_string())?),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.to_string()),
                };
                if let Some(m) = &existing {
                    let same = match &n.kind {
                        Kind::Dir => m.file_type().is_dir(),
                        Kind::File(_) => m.file_type().is_file(),
                        Kind::Special | Kind::CrossDevice(_) => false,
                        Kind::Symlink(_) => m.file_type().is_symlink(),
                        Kind::Missing => false,
                    };
                    if !same && !matches!(n.kind, Kind::File(_)) {
                        remove_changed_kind(root, &n.path, &witness).map_err(|e| format!("rollback-remove-failed {}: {e}", n.path.display()))?;
                    }
                }
                match &n.kind {
                    Kind::Missing => {},
                    Kind::Dir => {
                        let parent = n.path.parent().ok_or("parent missing")?;
                        let dir = fs::File::from(open_dir_nofollow(root, parent)?);
                        let name = n.path.file_name().ok_or("name missing")?;
                        if !existing.as_ref().is_some_and(|m| m.is_dir()) { crate::atoms::r#do::projectio::rollback_at_make_dir(&witness, &dir, name, Some(&n.path)).map_err(|e| e.to_string())?; }
                        let file = open_restore_at(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
                        let m = file.metadata().map_err(|e| e.to_string())?;
                        if m.mode() & 0o700 != 0o700 {
                            crate::atoms::r#do::projectio::act_fd_mode(&witness, &file, (m.mode() & 0o7777) | 0o700, Some(&n.path)).map_err(|e| e.to_string())?;
                        }
                    },
                    Kind::File(hash) => comparison_authorized_write(n, root, hash, &witness, key)?,
                    Kind::Special | Kind::CrossDevice(_) => unreachable!("refused before restore"),
                    Kind::Symlink(target) => restore_link(n, root, target, &witness)?,
                }
                Ok(())
            })();
            if let Err(error) = result {
                root_failed = true;
                if error.starts_with("rollback-remove-failed ") { errors.push(error); }
                else { errors.push(format!("rollback-restore-failed {}: {error}", n.path.display())); }
            }
        }
        // Unnamed entries are visited only after every sealed node was attempted.
        for pass in 0..2 {
            let mut extras = Vec::new();
            let mut failures = BTreeMap::new();
            if named.contains(root) { collect_extras(root, &named, &mut extras, &mut failures); }
            extras.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
            for path in extras {
                if let Err(error) = remove_extra(root, &path, &witness) { failures.insert(path, error); }
            }
            if pass == 1 {
                for (path, error) in failures {
                    root_failed = true;
                    errors.push(format!("rollback-extra-remove-failed {}: {error}", path.display()));
                }
            }
        }
        for n in nodes.iter().rev().filter(|n| matches!(n.kind, Kind::Dir)) {
            let result = restore_parent_is_safe(root, &n.path).and_then(|_| {
                let parent = n.path.parent().ok_or("parent missing")?;
                let dir = fs::File::from(open_dir_nofollow(root, parent)?);
                let file = open_restore_at(&dir, n.path.file_name().ok_or("name missing")?, libc::O_RDONLY | libc::O_DIRECTORY)?;
                let m = file.metadata().map_err(|e| e.to_string())?;
                if m.uid() != n.uid || m.gid() != n.gid {
                    crate::atoms::r#do::projectio::act_fd_owner(&witness, &file, n.uid, n.gid, Some(&n.path)).map_err(|e| e.to_string())?;
                }
                let m = file.metadata().map_err(|e| e.to_string())?;
                if m.mode() & 0o7777 != n.mode & 0o7777 {
                    crate::atoms::r#do::projectio::act_fd_mode(&witness, &file, n.mode & 0o7777, Some(&n.path)).map_err(|e| e.to_string())?;
                }
                Ok(())
            });
            if let Err(error) = result {
                root_failed = true;
                errors.push(format!("rollback-restore-failed {}: {error}", n.path.display()));
            }
        }
        if !root_failed { restored_roots.insert(root.clone()); }
    }
    let verification = verify(s);
    for (root, error) in observations {
        if !verification.verified_roots.contains(&root) { errors.push(error); }
    }
    errors.extend(
        verification
            .errors
            .into_iter()
            .map(|error| format!("rollback-final-verify-failed: {error}")),
    );
    restored_paths.retain(|restored_path| {
        verification
            .verified_roots
            .iter()
            .any(|root| root.display().to_string() == *restored_path)
    });
    for root in restored_roots {
        if verification.verified_roots.contains(&root) {
            let restored_path = root.display().to_string();
            if !restored_paths.contains(&restored_path) {
                restored_paths.push(restored_path);
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub(crate) fn snapshot_services(plan: &UpdatePlan) -> Result<Vec<ServiceStateSnapshot>, String> {
    plan.services
        .iter()
        .map(|s| {
            crate::atoms::ask::change_unit::snapshot_service_state(&s.name, s.user, s.target_user.as_deref())
        })
        .collect()
}
pub(crate) fn restore_services(states: &[ServiceStateSnapshot], key: &InvocationKey) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut scopes = BTreeMap::<_, Vec<_>>::new();
    for sealed in states {
        let observed = match crate::atoms::ask::change_unit::snapshot_service_state(
            &sealed.name, sealed.user, sealed.target_user.as_deref(),
        ) {
            Ok(observed) => observed,
            Err(error) => {
                errors.push(format!("{}: {error}", sealed.name));
                continue;
            }
        };
        let restart = sealed.active && (observed.process_changed_from(sealed) || observed.needs_reload);
        if observed.enabled != sealed.enabled || observed.active != sealed.active || restart || observed.needs_reload {
            let target_user = sealed.target_user.as_deref().filter(|name| !name.trim().is_empty());
            let scope = (sealed.user, if sealed.user { target_user } else { None });
            let needs_reload = observed.needs_reload || restart || (sealed.active && !observed.active);
            scopes.entry(scope).or_default().push((sealed, restart, needs_reload));
        }
    }
    for ((user, target_user), services) in scopes {
        // Files have already been restored. Never start/restart from a stale
        // unit cache, and do not repeat the reload for each unit in this scope.
        let reloaded = services.iter().any(|(_, _, needs_reload)| *needs_reload)
            && match crate::atoms::r#do::change_unit::restore_daemon_reload(*key, user, target_user) {
                Ok(()) => true,
                Err(error) => {
                    errors.push(format!("systemd-rollback-scope user={user} target={target_user:?}: {error}"));
                    false
                }
            };
        for (sealed, restart, needs_reload) in services {
            if needs_reload && !reloaded { continue; }
            if let Err(error) = crate::atoms::r#do::change_unit::restore_service_state(*key, sealed, restart, reloaded) {
                errors.push(format!("{}: {error}", sealed.name));
            }
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) enum TransactionState {
    Open,
    Applied,
    Committed,
    RolledBack,
    RollbackIncomplete,
    // Retained because the public update-set schema lists this exact wire value.
    #[allow(dead_code)]
    RefusedForeignPostImage,
}
#[derive(Clone, Debug, Serialize)]
pub(crate) struct ProjectionChild {
    pub ordinal: usize,
    pub member: String,
    pub target_indices: Vec<usize>,
    pub service_indices: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha: Option<String>,
}
#[derive(Clone, Debug)]
pub(crate) struct SealedServices {
    states: Vec<ServiceStateSnapshot>,
    modules: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct SealedProjection {
    pub profile_id: String,
    pub profile_identity: String,
    pub source_head: String,
    pub children: Vec<ProjectionChild>,
    pub snapshot: Snapshot,
    pub services: SealedServices,
    pub gui_face: Option<String>,
    pub gui_member: Option<String>,
    pub caduceus_count: usize,
    pub member_modules: BTreeMap<String, Vec<String>>,
    pub sudoers_fragments: BTreeMap<String, Vec<String>>,
}
#[derive(Clone, Debug)]
pub(crate) struct ProjectionTransaction {
    pub sealed: SealedProjection,
    pub state: TransactionState,
    applied_children: BTreeSet<usize>,
    pub restored_paths: Vec<String>,
    pub rollback_errors: Vec<String>,
}
#[derive(Clone, Debug, Serialize)]
pub(crate) struct TransactionReceipt {
    pub schema: &'static str,
    pub state: TransactionState,
    pub profile_id: String,
    pub profile_identity: String,
    pub source_head: String,
    pub gui: Option<String>,
    #[serde(skip)]
    pub(crate) gui_member: Option<String>,
    #[serde(skip)]
    pub(crate) syzygy_sha: Option<String>,
    #[serde(skip)]
    pub(crate) syzygy_signal: String,
    #[serde(skip)]
    pub(crate) member_modules: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub(crate) held_root_members: BTreeSet<String>,
    #[serde(skip)]
    pub(crate) held_service_members: BTreeSet<String>,
    #[serde(skip)]
    pub(crate) rollback_ran: bool,
    pub children: Vec<ProjectionChild>,
    pub target_count: usize,
    pub service_count: usize,
    pub caduceus_count: usize,
}
pub(crate) fn validate_exact_root(path: &Path, member: &str) -> Result<(), String> {
    validate_exact_root_at(path, member, Path::new("/"))
}
pub(crate) fn validate_exact_root_at(path: &Path, member: &str, root: &Path) -> Result<(), String> {
    validate_member_scoped_target(path, member)?;
    let containment_root = if member == "sudoers" {
        Path::new("/etc/sudoers.d")
    } else {
        root
    };
    crate::atoms::files::ensure_resolved_containment(containment_root, path)
}
pub(crate) fn seal_projection(
    plan: &UpdatePlan,
    profile_id: &str,
    profile_identity: &str,
    source_head: &str,
    safe_modules: &BTreeSet<String>,
    sudoers_preimages: impl FnOnce() -> Result<Vec<SudoersSnapshotPreimage>, String>,
) -> Result<ProjectionTransaction, String> {
    if plan.gui_member.is_none() && plan.gui_face.is_some() {
        return Err("sealed-projection-gui-missing".into());
    }
    for t in &plan.targets {
        validate_exact_root(&t.path, &t.member)?;
    }
    let mut rollback_plan = plan.clone();
    rollback_plan.targets.retain(|target| safe_modules.contains(&target.module));
    rollback_plan.services.retain(|service| safe_modules.contains(&service.module));
    // Capture supplemental roots after target validation and before the
    // planned file and service snapshots, all within the same seal.
    let preimages = sudoers_preimages()?;
    let snapshot = snapshot_with_sudoers_preimages(&rollback_plan.targets, &preimages)?;
    let services = SealedServices {
        states: snapshot_services(&rollback_plan)?,
        modules: rollback_plan.services.iter().map(|service| service.module.clone()).collect(),
    };
    let members = if let Some(members) = &plan.pinned_members {
        members.clone()
    } else {
        let mut members = Vec::new();
        for t in &plan.targets {
            if !members.contains(&t.member) {
                members.push(t.member.clone());
            }
        }
        for m in [
            (plan.beam_convergent_count > 0).then_some("caduceus"),
            Some("sbin"),
            plan.gui_member.as_deref(),
        ] {
            if let Some(m) = m {
                if !members.iter().any(|x| x == m) {
                    members.push(m.to_string());
                }
            }
        }
        members
    };
    let children = members
        .into_iter()
        .enumerate()
        .map(|(ordinal, member)| ProjectionChild {
            ordinal,
            target_indices: plan
                .targets
                .iter()
                .enumerate()
                .filter_map(|(i, t)| (t.member == member).then_some(i))
                .collect(),
            service_indices: plan
                .services
                .iter()
                .enumerate()
                .filter_map(|(i, s)| (s.name == member).then_some(i))
                .collect(),
            source_sha: None,
            member,
        })
        .collect();
    Ok(ProjectionTransaction {
        sealed: SealedProjection {
            profile_id: profile_id.into(),
            profile_identity: profile_identity.into(),
            source_head: source_head.into(),
            children,
            snapshot,
            services,
            gui_face: plan.gui_face.clone(),
            gui_member: plan.gui_member.clone(),
            caduceus_count: plan.beam_convergent_count,
            member_modules: plan.member_modules.clone(),
            sudoers_fragments: BTreeMap::from([(
                "sudoers".to_owned(),
                plan.targets
                    .iter()
                    .filter(|target| target.member == "sudoers")
                    .filter_map(|target| target.path.file_name()?.to_str().map(str::to_owned))
                    .collect(),
            )]),
        },
        state: TransactionState::Open,
        applied_children: BTreeSet::new(),
        restored_paths: Vec::new(),
        rollback_errors: Vec::new(),
    })
}
impl ProjectionTransaction {
    pub(crate) fn authorize_caduceus_source(
        &mut self,
        authorization: &crate::atoms::ask::beam::BeamConvergenceAuthorization,
    ) -> Result<(), String> {
        let mut children = self
            .sealed
            .children
            .iter_mut()
            .filter(|child| child.member == "caduceus")
            .collect::<Vec<_>>();
        if children.len() != 1 {
            return Err(format!(
                "sealed-caduceus-child-cardinality-{}",
                children.len()
            ));
        }
        children[0].source_sha = Some(authorization.caduceus_sha().to_owned());
        Ok(())
    }
}

pub(crate) fn apply_projection(
    txn: &mut ProjectionTransaction,
    child: usize,
    _key: &InvocationKey,
) -> Result<(), String> {
    if !matches!(txn.state, TransactionState::Open | TransactionState::Applied) {
        return Err("transaction-not-open".into());
    }
    if child >= txn.sealed.children.len() {
        return Err("sealed-child-out-of-range".into());
    }
    if !txn.applied_children.insert(child) {
        return Err("sealed-child-already-applied".into());
    }
    txn.state = TransactionState::Applied;
    Ok(())
}
fn receipt_for(t: &ProjectionTransaction) -> TransactionReceipt {
    TransactionReceipt {
        schema: "harmonia.transaction.v1",
        state: t.state.clone(),
        profile_id: t.sealed.profile_id.clone(),
        profile_identity: t.sealed.profile_identity.clone(),
        source_head: t.sealed.source_head.clone(),
        gui: t.sealed.gui_face.clone(),
        gui_member: t.sealed.gui_member.clone(),
        syzygy_sha: None,
        syzygy_signal: "none".into(),
        member_modules: t.sealed.member_modules.clone(),
        held_root_members: t.sealed.snapshot.roots.iter().map(|root| root.member.clone()).collect(),
        held_service_members: t.sealed.member_modules.iter()
            .filter(|(_, modules)| modules.iter().any(|module| t.sealed.services.modules.contains(module)))
            .map(|(member, _)| member.clone())
            .chain(t.sealed.children.iter().filter(|child| t.sealed.services.modules.contains(&child.member)).map(|child| child.member.clone()))
            .collect(),
        rollback_ran: matches!(t.state, TransactionState::RolledBack | TransactionState::RollbackIncomplete),
        children: t.sealed.children.clone(),
        target_count: t.sealed.snapshot.roots.len(),
        service_count: t.sealed.services.states.len(),
        caduceus_count: t.sealed.caduceus_count,
    }
}
pub(crate) fn transaction_receipt(t: &ProjectionTransaction) -> TransactionReceipt {
    receipt_for(t)
}
pub(crate) fn commit_projection(
    t: &mut ProjectionTransaction,
) -> Result<TransactionReceipt, String> {
    if t.state == TransactionState::Committed {
        return Ok(receipt_for(t));
    }
    if t.state != TransactionState::Applied
        || t.applied_children.len() != t.sealed.children.len()
    {
        return Err("transaction-not-applied".into());
    }
    // All applies and preconditions are complete. A dead press beyond this
    // point only owes cleanup, even if no committed receipt has been written.
    mark_shadow_closing()?;
    t.state = TransactionState::Committed;
    Ok(receipt_for(t))
}
pub(crate) fn rollback_projection(
    t: &mut ProjectionTransaction,
    key: &InvocationKey,
) -> Result<TransactionReceipt, String> {
    if t.state == TransactionState::RolledBack {
        return Ok(receipt_for(t));
    }
    if t.state == TransactionState::Committed {
        return Err("committed-transaction-not-rollbackable".into());
    }
    t.restored_paths.clear();
    t.rollback_errors.clear();
    let restoring = RestoringGuard::start();
    if let Err(error) = restore(&t.sealed.snapshot, key, &mut t.restored_paths, restoring.shadowed_roots()) {
        t.rollback_errors.push(error);
    }
    if let Err(error) = restore_services(&t.sealed.services.states, key) {
        t.rollback_errors
            .push(format!("rollback-service-restore-failed: {error}"));
    }
    drop(restoring);
    if t.rollback_errors.is_empty() {
        t.state = TransactionState::RolledBack;
        Ok(receipt_for(t))
    } else {
        t.state = TransactionState::RollbackIncomplete;
        Err(format!(
            "rollback-incomplete: {}",
            t.rollback_errors.join("; ")
        ))
    }
}
pub(crate) fn compute_syzygy_sha(
    caduceus: &str,
    sbin: &str,
    gui: Option<&str>,
    keyman: Option<&str>,
) -> Result<String, String> {
    for (member, sha) in [("caduceus", caduceus), ("sbin", sbin)]
        .into_iter()
        .chain(keyman.into_iter().map(|sha| ("keyman", sha)))
        .chain(gui.into_iter().map(|sha| ("gui", sha)))
    {
        if sha.len() != 40
            || !sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!("syzygy-source-sha-invalid {member}"));
        }
    }
    let mut bytes = String::with_capacity(160);
    if let Some(gui) = gui {
        bytes.push_str(gui);
    }
    bytes.push_str(caduceus);
    bytes.push_str(sbin);
    if let Some(keyman) = keyman {
        bytes.push_str(keyman);
    }
    Ok(format!("{:x}", Sha256::digest(bytes.as_bytes())))
}

pub(crate) fn project_update_set_v1(r: &TransactionReceipt) -> Value {
    let verdict = match r.state {
        TransactionState::Committed => "ok",
        TransactionState::RolledBack if r.target_count > 0 || r.service_count > 0 => "failed-rolled-back",
        TransactionState::RollbackIncomplete => "failed-rollback-incomplete",
        _ => "failed",
    };
    json!({"schema":"harmonia.update-set.v1","set_name":"appliance-syzygy","profile_id":r.profile_id,"profile_identity":r.profile_identity,"source_head":r.source_head,"gui":r.gui,"gui_member":r.gui_member,"syzygy_sha":r.syzygy_sha,"syzygy_signal":r.syzygy_signal,"set_verdict":verdict,"members":r.children.iter().map(|c| {
        let status = if r.state == TransactionState::Committed {
            "standing"
        } else if !(r.held_root_members.contains(&c.member) || r.held_service_members.contains(&c.member)) || !r.rollback_ran {
            "not-restored"
        } else if r.state == TransactionState::RollbackIncomplete {
            "rollback-incomplete"
        } else if r.state == TransactionState::RolledBack {
            "rolled-back"
        } else {
            "not-restored"
        };
        json!({"ordinal":c.ordinal,"member":c.member,"status":status})
    }).collect::<Vec<_>>(),"targets":r.target_count,"services":r.service_count,"caduceus_count":r.caduceus_count})
}
