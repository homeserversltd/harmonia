use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::r#do::InvocationKey;
use std::fs;

use std::path::{Path, PathBuf};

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

    crate::atoms::projectio::act_make_dir(authorization, path).map_err(|error| error.to_string())?;

    if missing.is_empty() {
        if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Ok(());
        }
        missing.push(path.to_path_buf());
    }
    for directory in missing {
        crate::atoms::projectio::act_mode(authorization, &directory, 0o755)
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
    let created = crate::atoms::projectio::act_make_dir_reporting_created(authorization, target)?;
    for directory in &created {
        if let Err(error) = crate::atoms::projectio::act_mode(authorization, directory, 0o755) {
            return Err((created, error.to_string()));
        }
    }
    let _ = invocation;
    Ok(created)
}
