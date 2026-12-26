pub(crate) use crate::atoms::files::*;

// These internal single-act adapters retain the caller's envelope and authority.
pub(crate) use crate::atoms::comparison::ActionAuthorization;
pub(crate) use crate::atoms::r#do::write_file::{FileWriteOptions, FileWriteResult};
pub(crate) use crate::atoms::r#do::write_file::RestoreAtError;

pub(crate) fn internal_replace_process(p: &crate::atoms::r#do::replace_process::Plan, a: ActionAuthorization, k: InvocationKey) -> Result<(), crate::atoms::r#do::replace_process::ReplaceProcessFailure> {
    crate::atoms::r#do::replace_process::replace(p, a, k)
}

pub(crate) fn internal_validate_successor(p: &crate::atoms::r#do::replace_process::Plan) -> Result<(), String> {
    crate::atoms::r#do::replace_process::validate(p)
}

pub(crate) fn internal_rollback_installed(p: &crate::atoms::r#do::replace_process::Plan, key: Option<&InvocationKey>) -> Result<(), String> {
    let mut envelope = AtomEnvelope::for_active_press("rollback-installed", json!({"successor": p.successor}), true);
    let outcome = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, key,
        || Ok(json!({"promoted_identity": p.promoted_identity})),
        |_| Ok(CompareOutcome::Different),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            crate::atoms::r#do::replace_process::rollback_installed(p, &authorization, *key)?;
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    if outcome == CompareOutcome::Different { Ok(()) } else { Err(format!("replace-process-rollback-incomplete: {outcome:?}")) }
}

pub(crate) fn internal_unlink_at_checked(a: ActionAuthorization, k: InvocationKey, dir: &fs::File, name: &std::ffi::OsStr, opened: &fs::File, path: &Path) -> Result<(), String> {
    crate::atoms::r#do::remove_file::unlink_at_checked(a, k, dir, name, opened, path)
}
pub(crate) fn internal_restore_at_checked(a: ActionAuthorization, k: InvocationKey, dir: &fs::File, name: &std::ffi::OsStr, path: &Path, bytes: &[u8], uid: u32, gid: u32, mode: u32, xattrs: &[(Vec<u8>, Vec<u8>)]) -> Result<fs::File, RestoreAtError> {
    crate::atoms::r#do::write_file::restore_at_checked(a, k, dir, name, path, bytes, uid, gid, mode, xattrs)
}

pub(crate) fn internal_file_write(a: &ActionAuthorization, k: InvocationKey, p: &Path, b: &[u8], o: FileWriteOptions<'_>) -> Result<FileWriteResult, String> {
    crate::atoms::r#do::write_file::file_write(a, k, p, b, o)
}
pub(crate) fn internal_write_scratch(a: &ActionAuthorization, k: InvocationKey, p: &Path, b: &[u8], m: Option<u32>) -> Result<(), String> {
    crate::atoms::r#do::write_file::file_write_scratch(a, k, p, b, m)
}
pub(crate) fn internal_remove_file(a: &ActionAuthorization, k: InvocationKey, p: &Path) -> Result<(), String> {
    crate::atoms::r#do::remove_file::remove_file(a, k, p)
}
pub(crate) fn internal_remove_scratch_file(a: &ActionAuthorization, k: InvocationKey, p: &Path) -> Result<(), String> {
    crate::atoms::r#do::remove_file::remove_scratch_file(a, k, p)
}
pub(crate) fn internal_remove_scratch_link(a: &ActionAuthorization, k: InvocationKey, p: &Path) -> Result<(), String> {
    crate::atoms::r#do::make_link::converge::remove_scratch_file(a, &k, p)
}
pub(crate) fn internal_symlink(a: &ActionAuthorization, k: InvocationKey, t: &Path, p: &Path) -> Result<(), String> {
    crate::atoms::r#do::make_link::symlink(a, k, t, p)
}
pub(crate) fn internal_symlink_scratch(a: &ActionAuthorization, k: InvocationKey, t: &Path, p: &Path) -> Result<(), String> {
    crate::atoms::r#do::make_link::symlink_scratch(a, k, t, p)
}
pub(crate) fn internal_create_dir_all(a: &ActionAuthorization, k: InvocationKey, p: &Path) -> Result<(), String> {
    crate::atoms::r#do::make_dir::create_dir_all(a, k, p)
}
pub(crate) fn internal_rename_from_scratch(a: &ActionAuthorization, k: InvocationKey, f: &Path, t: &Path) -> Result<(), String> {
    crate::atoms::r#do::rename::rename_from_scratch(a, k, f, t)
}
pub(crate) fn internal_run_command(a: &ActionAuthorization, k: InvocationKey, p: &str, args: &[String], timeout: std::time::Duration) -> Result<crate::atoms::CommandObservation, String> {
    crate::atoms::r#do::run_command::command_with_timeout(a, k, p, args, timeout)
}
pub(crate) fn internal_run_command_env(a: &ActionAuthorization, k: InvocationKey, p: &str, args: &[String], envs: &[(&str, &str)], timeout: std::time::Duration) -> Result<crate::atoms::CommandObservation, String> {
    crate::atoms::r#do::run_command::command_with_env_and_timeout(a, k, p, args, envs, timeout)
}
pub(crate) fn internal_run_command_env_with_engine_lock(a: &ActionAuthorization, k: InvocationKey, p: &str, args: &[String], envs: &[(&str, &str)], timeout: std::time::Duration) -> Result<crate::atoms::CommandObservation, String> {
    crate::atoms::r#do::run_command::command_with_env_and_engine_lock(a, k, p, args, envs, timeout)
}
pub(crate) fn internal_make_dir_raw(a: ActionAuthorization, k: InvocationKey, p: &Path) -> std::io::Result<()> {
    crate::atoms::r#do::make_dir::make_dir_raw(a, k, p)
}
pub(crate) fn internal_put_with_metadata(a: ActionAuthorization, k: InvocationKey, p: &Path, b: &[u8], m: Option<u32>, u: Option<u32>, g: Option<u32>) -> std::io::Result<()> {
    crate::atoms::r#do::write_file::put_with_metadata(a, k, p, b, m, u, g)
}
pub(crate) fn internal_make_scratch_dir_new(a: ActionAuthorization, k: InvocationKey, p: &Path) -> std::io::Result<()> {
    crate::atoms::r#do::make_dir::make_scratch_dir_new(a, k, p)
}
pub(crate) fn internal_remove_scratch_tree(a: ActionAuthorization, k: InvocationKey, p: &Path) -> std::io::Result<()> {
    crate::atoms::r#do::remove_dir::remove_scratch_tree(a, k, p)
}
pub(crate) fn internal_scratch_copy(a: ActionAuthorization, k: InvocationKey, s: &Path, t: &Path, m: Option<u32>) -> std::io::Result<()> {
    crate::atoms::r#do::copy_file::scratch_copy(a, k, s, t, m)
}
pub(crate) fn internal_scratch_mode(a: ActionAuthorization, k: InvocationKey, p: &Path, m: u32) -> std::io::Result<()> {
    crate::atoms::r#do::change_mode::scratch_mode(a, k, p, m)
}

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use serde_json::{json, Value};

fn envelope(operation: &str) -> AtomEnvelope {
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"operation": operation}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", operation, "",
    ));
    envelope
}

// The owner has already selected this projection. Each primitive performs its
// own guarded publication and readback; retain its native receipt for the caller.
fn project_once<T>(
    operation: &str,
    path: &Path,
    key: Option<&InvocationKey>,
    act: impl FnOnce(ActionAuthorization, InvocationKey) -> Result<T, String>,
) -> Result<T, String> {
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"path": path}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", operation, "",
    ));
    let mut receipt = None;
    let outcome = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, key,
        || Ok(json!({"owner_selected": true})), |_| Ok(CompareOutcome::Different),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, invocation, _, _, _| {
            receipt = Some(act(authorization, *invocation)?);
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    match outcome {
        CompareOutcome::Different => receipt.ok_or_else(|| format!("{operation}-not-executed")),
        other => Err(format!("{operation}-unexpected-outcome:{other:?}")),
    }
}

// Tool-owned crossing types keep the pen's implementation out of bands.
pub(crate) struct ProjectionOwner(crate::atoms::r#do::projectio::OwnerAcceptance);
pub(crate) fn projection_owner(hand: crate::interactables::OperatorHand) -> ProjectionOwner {
    ProjectionOwner(crate::atoms::r#do::projectio::owner_acceptance(hand))
}
pub(crate) struct ProjectionRequest<'a> {
    pub target: &'a Path,
    pub desired_bytes: &'a [u8],
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub backup_path: &'a Path,
    pub witness: ProjectionOwner,
}
pub(crate) struct AbsentProjectionRequest<'a> {
    pub target: &'a Path,
    pub desired_bytes: &'a [u8],
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub witness: ProjectionOwner,
}
#[derive(Debug, serde::Serialize)]
pub(crate) struct ProjectionReceipt {
    pub struck_bytes: Vec<u8>,
    pub struck_sha256: String,
    pub backup_path: std::path::PathBuf,
    pub before_sha256: String,
    pub target_sha256: String,
    pub readback_sha256: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}
#[derive(Debug, serde::Serialize)]
pub(crate) struct AbsentProjectionReceipt {
    pub struck_sha256: String,
    pub backup_path: Option<std::path::PathBuf>,
    pub before_sha256: Option<String>,
    pub target_sha256: String,
    pub readback_sha256: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}
impl From<crate::atoms::r#do::projectio::Receipt> for ProjectionReceipt {
    fn from(r: crate::atoms::r#do::projectio::Receipt) -> Self {
        Self { struck_bytes: r.struck_bytes, struck_sha256: r.struck_sha256, backup_path: r.backup_path,
            before_sha256: r.before_sha256, target_sha256: r.target_sha256, readback_sha256: r.readback_sha256,
            mode: r.mode, uid: r.uid, gid: r.gid }
    }
}
impl From<crate::atoms::r#do::projectio::AbsentCreationReceipt> for AbsentProjectionReceipt {
    fn from(r: crate::atoms::r#do::projectio::AbsentCreationReceipt) -> Self {
        Self { struck_sha256: r.struck_sha256, backup_path: r.backup_path, before_sha256: r.before_sha256,
            target_sha256: r.target_sha256, readback_sha256: r.readback_sha256, mode: r.mode, uid: r.uid, gid: r.gid }
    }
}
impl<'a> From<ProjectionRequest<'a>> for crate::atoms::r#do::projectio::Request<'a> {
    fn from(r: ProjectionRequest<'a>) -> Self {
        Self { target: r.target, desired_bytes: r.desired_bytes, mode: r.mode, uid: r.uid, gid: r.gid,
            backup_path: r.backup_path, witness: r.witness.0 }
    }
}
impl<'a> From<AbsentProjectionRequest<'a>> for crate::atoms::r#do::projectio::AbsentCreationRequest<'a> {
    fn from(r: AbsentProjectionRequest<'a>) -> Self {
        Self { target: r.target, desired_bytes: r.desired_bytes, mode: r.mode, uid: r.uid, gid: r.gid, witness: r.witness.0 }
    }
}
pub(crate) fn internal_project_absent(
    key: Option<&InvocationKey>, request: AbsentProjectionRequest<'_>,
) -> Result<AbsentProjectionReceipt, String> {
    project_once("internal-project-absent", request.target, key, |authorization, invocation| {
        crate::atoms::r#do::write_file::owner_create_absent(authorization, invocation, request.into()).map(Into::into)
    })
}
pub(crate) fn internal_project_if_current(
    key: Option<&InvocationKey>, request: ProjectionRequest<'_>, bytes: &[u8], metadata: &fs::Metadata,
) -> Result<ProjectionReceipt, String> {
    project_once("internal-project-if-current", request.target, key, |authorization, invocation| {
        crate::atoms::r#do::write_file::owner_strike_if_current(authorization, invocation, request.into(), bytes, metadata).map(Into::into)
    })
}
pub(crate) fn internal_project_strike(
    key: Option<&InvocationKey>, request: ProjectionRequest<'_>,
) -> Result<ProjectionReceipt, String> {
    project_once("internal-project-strike", request.target, key, |authorization, invocation| {
        crate::atoms::r#do::write_file::owner_strike(authorization, invocation, request.into()).map(Into::into)
    })
}

pub(crate) fn remove_tree(key: &InvocationKey, path: &Path) -> Result<bool, String> {
    let compared = Cell::new(false);
    let outcome = crate::atoms::comparison::execute_envelope(
        &mut envelope("molt-shared-module-shadow-prune"), Some(key),
        || {
            if !compared.get() {
                Ok(json!(fs::metadata(path).is_ok()))
            } else {
                match fs::symlink_metadata(path) {
                    Ok(_) => Ok(json!(true)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!(false)),
                    Err(e) => Err(e.to_string()),
                }
            }
        },
        |observed| {
            compared.set(true);
            Ok(if observed.as_bool() == Some(true) { CompareOutcome::Different } else { CompareOutcome::Current })
        },
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let metadata = fs::symlink_metadata(path).map_err(|e| format!("molt-shared-module-shadow-prune-failed {}: {e}", path.display()))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(format!("molt-shared-module-shadow-prune-failed {}: not a directory", path.display()));
            }
            crate::atoms::r#do::remove_dir::remove_tree(authorization, *key, path)
                .map_err(|e| format!("molt-shared-module-shadow-prune-failed {}: {e}", path.display()))?;
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(outcome == CompareOutcome::Different)
}

pub(crate) fn make_dir_new(key: &InvocationKey, path: &Path, on_created: impl FnOnce(u64, u64)) -> Result<(), String> {
    let expected = Cell::new(None::<(u64, u64)>);
    crate::atoms::comparison::execute_envelope(
        &mut envelope("molt-export-directory-create"), Some(key),
        || {
            match (expected.get(), fs::symlink_metadata(path)) {
                (None, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!(false)),
                (Some(identity), Ok(m)) if m.is_dir() && !m.file_type().is_symlink() && (m.dev(), m.ino()) == identity => Ok(json!(true)),
                (None, Ok(_)) => Err(format!("molt-export-directory-create-failed {}: already exists", path.display())),
                (_, Err(e)) => Err(format!("molt-export-directory-postimage-observe-failed {}: {e}", path.display())),
                _ => Err(format!("molt-export-directory-postimage-kind-mismatch {}", path.display())),
            }
        },
        |observed| Ok(if observed.as_bool() == Some(true) { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            crate::atoms::r#do::make_dir::make_dir_new(authorization, *key, path)
                .map_err(|e| format!("molt-export-directory-create-failed {}: {e}", path.display()))?;
            let metadata = fs::symlink_metadata(path).map_err(|e| format!("molt-export-directory-postimage-observe-failed {}: {e}", path.display()))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(format!("molt-export-directory-postimage-kind-mismatch {}", path.display()));
            }
            let identity = (metadata.dev(), metadata.ino());
            on_created(identity.0, identity.1);
            expected.set(Some(identity));
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(())
}

pub(crate) fn rename_lanes(key: &InvocationKey, from: &Path, to: &Path, scratch_from: bool, scratch_to: bool) -> Result<(), String> {
    let expected_inode = RefCell::new(None::<(u64, u64)>);
    crate::atoms::comparison::execute_envelope(
        &mut envelope("rename-lanes"), Some(key),
        || {
            let expected = *expected_inode.borrow();
            match expected {
                None => {
                    let metadata = fs::symlink_metadata(from).map_err(|e| e.to_string())?;
                    *expected_inode.borrow_mut() = Some((metadata.dev(), metadata.ino()));
                    Ok(json!(false))
                }
                Some(expected) => {
                    let destination_matches = fs::symlink_metadata(to)
                        .is_ok_and(|m| (m.dev(), m.ino()) == expected);
                    let source_absent = matches!(fs::symlink_metadata(from), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
                    if destination_matches && source_absent { Ok(json!(true)) }
                    else { Err("rename-lanes-postimage-mismatch".into()) }
                }
            }
        },
        |observed| Ok(if observed.as_bool() == Some(true) { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            crate::atoms::r#do::rename::rename_lanes(authorization, *key, from, to, scratch_from, scratch_to)
                .map_err(|e| e.to_string())?;
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(())
}
