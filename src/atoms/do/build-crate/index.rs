use crate::atoms::comparison::{self, ActionAuthorization};
use crate::atoms::r#do::InvocationKey;
use crate::atoms::{CommandObservation, Drift, Receipt};
use std::path::Path;
use std::time::Duration;

pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 3600;

pub(crate) fn cargo_build_args() -> [&'static str; 3] {
    ["build", "--release", "--locked"]
}

pub(crate) fn cargo_build(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    cwd: &Path,
    environment: &[(String, String)],
    bearer: &str,
    timeout: Duration,
) -> Result<CommandObservation, String> {
    let env = environment
        .iter()
        .cloned()
        .collect::<std::collections::BTreeMap<_, _>>();
    let cargo_args = cargo_build_args();
    let result = crate::atoms::command::capture_with_cwd_as_bearer_and_env_and_timeout(
        "cargo",
        &cargo_args,
        cwd.to_str(),
        bearer,
        env,
        timeout.as_secs(),
    );
    let _ = (authorization, invocation);
    Ok(CommandObservation {
        program: "cargo".into(),
        args: cargo_build_args().into_iter().map(str::to_owned).collect(),
        ok: result.ok,
        code: Some(result.code),
        stdout: result.stdout,
        stderr: result.stderr,
    })
}

pub(crate) fn failure(
    log: &Path,
    artifact: &Path,
    source_build_sha: &str,
    before: &crate::atoms::ask::build_crate::Observation,
    after: &crate::atoms::ask::build_crate::Observation,
    movement_ok: bool,
) -> Result<(), String> {
    crate::write_json(
        &log.with_file_name("service-runtime-build-failure.json"),
        &serde_json::json!({"signal":"service-runtime-act-did-not-converge","artifact":artifact,"source_build_sha":source_build_sha,"before":before.artifact_build_sha,"after":after.artifact_build_sha,"movement_ok":movement_ok}),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn cargo_build_is_locked_and_release_only() {
        assert_eq!(super::cargo_build_args(), ["build", "--release", "--locked"]);
    }
}
