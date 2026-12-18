use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::r#do::InvocationKey;
use std::fs;

use std::path::{Path, PathBuf};

pub(crate) fn make_dir_new(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_make_dir_new(&authorization, path)
}

#[allow(dead_code)]
pub(crate) fn owner_make_dir_at(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    parent: &std::fs::File,
    name: &std::ffi::OsStr,
    mode: u32,
    path: Option<&Path>,
) -> std::io::Result<std::fs::File> {
    let _ = (authorization, invocation);
    crate::atoms::r#do::projectio::act_at_make_dir(witness, parent, name, mode, path)
}

#[allow(dead_code)]
pub(crate) fn make_dir_raw(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_make_dir(&authorization, path)
}

pub(crate) fn make_scratch_dir_new(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_scratch_make_dir_new(&authorization, path)
}

#[allow(dead_code)]
pub(crate) fn make_scratch_dir(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<Vec<PathBuf>> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_scratch_make_dir(&authorization, path)
}

pub(crate) fn create_dir_all(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    path: &Path,
) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut candidate = PathBuf::from(path);
    while !candidate.as_os_str().is_empty() && !candidate.exists() {
        missing.push(candidate.clone());
        if !candidate.pop() {
            break;
        }
    }

    crate::atoms::r#do::projectio::act_make_dir(authorization, path).map_err(|error| error.to_string())?;

    if missing.is_empty() {
        if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Ok(());
        }
        missing.push(path.to_path_buf());
    }
    for directory in missing {
        crate::atoms::r#do::projectio::act_mode(authorization, &directory, 0o755)
            .map_err(|error| error.to_string())?;
    }

    let _ = (authorization, invocation);
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn create_dir_all_reporting_created(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    target: &Path,
) -> Result<Vec<PathBuf>, (Vec<PathBuf>, String)> {
    let (created, creation_error) = match crate::atoms::r#do::projectio::act_make_dir_reporting_created(authorization, target) {
        Ok(created) => (created, None),
        Err((created, error)) => (created, Some(error)),
    };
    for directory in &created {
        if let Err(error) = crate::atoms::r#do::projectio::act_mode(authorization, directory, 0o755) {
            let error = match creation_error {
                Some(creation_error) => format!("{creation_error}; mode: {error}"),
                None => error.to_string(),
            };
            return Err((created, error));
        }
    }
    let _ = invocation;
    match creation_error {
        Some(error) => Err((created, error)),
        None => Ok(created),
    }
}
