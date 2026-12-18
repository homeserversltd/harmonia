use crate::atoms::r#do::InvocationKey;
use crate::atoms::{Drift, Receipt};
use crate::atoms::comparison::ActionAuthorization;

use std::path::Path;

#[allow(dead_code)]
pub(crate) fn owner_unlink_at(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    path: Option<&Path>,
) -> std::io::Result<()> {
    let _ = (authorization, invocation);
    crate::atoms::r#do::projectio::act_at_unlink(witness, dir, name, false, path)
}

#[allow(dead_code)]
pub(crate) fn remove_scratch_raw(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_scratch_remove(&authorization, path)
}

pub(crate) fn owner_remove_if_current(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    path: &Path,
    expected: &[u8],
    scratch: bool,
) -> Result<(), String> {
    let _ = (authorization, invocation);
    crate::atoms::r#do::projectio::owner_remove_if_current(witness, path, expected, scratch)
        .map_err(|error| error.to_string())
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RemovePolicy {
    pub no_follow: bool,
    pub collision_refuse: bool,
    pub rollback_exact: bool,
}

/// Check identity immediately before unlink. Callers must protect the directory
/// from concurrent writers: the check and unlink are not one atomic syscall.
pub(crate) fn unlink_at_checked(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    directory: &std::fs::File,
    name: &std::ffi::OsStr,
    opened: &std::fs::File,
    path: &Path,
) -> Result<(), String> {
    let _ = invocation;
    crate::atoms::r#do::projectio::check_at_identity(directory, name, opened, path).map_err(|e| e.to_string())?;
    crate::atoms::r#do::projectio::act_at_unlink(&authorization, directory, name, false, Some(path)).map_err(|e| e.to_string())
}

/// Remove the link itself, not its referent. Callers must exclude name swaps.
pub(crate) fn remove_file_or_symlink(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    path: &Path,
) -> Result<(), String> {
    let _ = invocation;
    let metadata = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.file_type().is_file() && !metadata.file_type().is_symlink() {
        return Err("remove-file-collision-refused".into());
    }
    crate::atoms::r#do::projectio::act_remove(&authorization, path, false).map_err(|e| e.to_string())
}

pub(crate) fn remove_file_with_policy(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    path: &Path,
    policy: RemovePolicy,
) -> Result<(), String> {
    if !policy.no_follow || !policy.collision_refuse || !policy.rollback_exact {
        return Err("remove-file-policy-unsupported".into());
    }
    let observation = crate::atoms::ask::remove_file::probe(path)?;
    if observation.preimage.kind != Some(crate::atoms::ask::FsKind::File) {
        return Err("remove-file-collision-refused".into());
    }
    crate::atoms::r#do::projectio::act_remove(authorization, path, false).map_err(|error| error.to_string())?;
    let _ = (authorization, invocation);
    Ok(())
}

pub(crate) fn remove_scratch_file(
    authorization: &ActionAuthorization, invocation: InvocationKey, path: &Path,
) -> Result<(), String> {
    let observation = crate::atoms::ask::remove_file::probe(path)?;
    if observation.preimage.kind != Some(crate::atoms::ask::FsKind::File) {
        return Err("remove-file-collision-refused".into());
    }
    crate::atoms::r#do::projectio::act_remove(authorization, path, true).map_err(|error| error.to_string())?;
    let _ = (authorization, invocation);
    Ok(())
}

pub(crate) fn remove_file(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    path: &Path,
) -> Result<(), String> {
    remove_file_with_policy(
        authorization,
        invocation,
        path,
        RemovePolicy {
            no_follow: true,
            collision_refuse: true,
            rollback_exact: true,
        },
    )
}
