use crate::atoms::r#do::InvocationKey;
use crate::atoms::comparison::ActionAuthorization;

use std::path::Path;

#[allow(dead_code)]
pub(crate) fn rename_lanes(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    from: &Path,
    to: &Path,
    scratch_from: bool,
    scratch_to: bool,
) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_rename(&authorization, from, to, scratch_from, scratch_to)
}

pub(crate) fn rename(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    from: &Path,
    to: &Path,
) -> Result<(), String> {
    crate::atoms::r#do::projectio::act_rename(authorization, from, to, false, false).map_err(|error| error.to_string())?;
    let _ = (authorization, invocation);
    Ok(())
}

pub(crate) fn rename_from_scratch(
    authorization: &ActionAuthorization, invocation: InvocationKey, from: &Path, to: &Path,
) -> Result<(), String> {
    crate::atoms::r#do::projectio::act_rename(authorization, from, to, true, false).map_err(|error| error.to_string())?;
    let _ = (authorization, invocation);
    Ok(())
}

pub(crate) fn rename_to_scratch(
    authorization: &ActionAuthorization, invocation: InvocationKey, from: &Path, to: &Path,
) -> Result<(), String> {
    crate::atoms::r#do::projectio::act_rename(authorization, from, to, false, true).map_err(|error| error.to_string())?;
    let _ = (authorization, invocation);
    Ok(())
}
