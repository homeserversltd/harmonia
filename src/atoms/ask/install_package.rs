// Owned ask atom for install-package
use crate::CmdResult;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PackageObservation {
    pub(crate) observed_state: String,
    pub(crate) desired_state: String,
    pub(crate) current: Option<CmdResult>,
}

pub(crate) fn install_observation(
    result: CmdResult, packages: &[String],
) -> PackageObservation {
    let observed_state = if result.ok { result.stdout.clone() } else { format!("probe-failed:{}", result.code) };
    PackageObservation { observed_state, desired_state: format!("packages-present:{}", packages.join(",")), current: Some(result) }
}
