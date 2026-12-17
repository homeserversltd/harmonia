use crate::OperationOutcome;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub(crate) fn execute_routine_child(
    tool: &str,
    requested_permutation: Option<&str>,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
    manifest: &crate::tools::ladder::LadderManifest,
    receipt_dir: &std::path::Path,
    apply: bool,
    invocation: Option<&crate::tools::files::InvocationKey>,
) -> Result<
    (crate::OperationOutcome, std::collections::BTreeMap<String, serde_json::Value>),
    String,
> {
    execute_routine_child_with_staging(tool, requested_permutation, args, manifest, receipt_dir, apply, invocation, None)
}

pub(crate) fn execute_routine_child_with_staging(
    tool: &str,
    requested_permutation: Option<&str>,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
    manifest: &crate::tools::ladder::LadderManifest,
    receipt_dir: &std::path::Path,
    apply: bool,
    invocation: Option<&crate::tools::files::InvocationKey>,
    staging: Option<&crate::tools::fetch_artifact::ReleaseStagingRoot>,
) -> Result<
    (
        crate::OperationOutcome,
        std::collections::BTreeMap<String, serde_json::Value>,
    ),
    String,
> {
    let contract =
        crate::tools::get(tool).ok_or_else(|| format!("routine-tool-not-found-{tool}"))?;
    let _permutation = requested_permutation
        .and_then(|name| contract.permutation(name))
        .or_else(|| contract.permutations.first())
        .ok_or_else(|| format!("routine-tool-no-permutation-{tool}"))?;
    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    let _name = tool.to_string();
    match tool {
        "fetch-artifact" => {
            let installed_binary = args
                .get("installed_binary")
                .and_then(Value::as_str)
                .map(Path::new);
            let prior_installed_sha = installed_binary
                .and_then(|path| crate::known_good_ledger::sha256_file(path).ok());
            let execution = crate::bands::service_runtime::fetch_artifact::execute_for_release_staging(
                args,
                receipt_dir,
                apply,
                invocation,
                &manifest.id,
                staging,
                args.get("guest_runtime").and_then(Value::as_bool) == Some(true),
            )?;
            let outcome = execution.outcome;
            let module_release_debt = outcome
                .message
                .starts_with("module-artifact-candidates-exhausted")
                && receipt_dir.join("module-artifact-exhaustion.json").is_file();
            let source_build_sha = execution.source_sha;
            let changed = outcome.changed;
            let artifact = Value::String(execution.artifact_path.to_string_lossy().into_owned());
            let path = artifact.as_str().map(Path::new);
            let sha = path.and_then(|path| crate::known_good_ledger::sha256_file(path).ok());
            if let Some(expected) = args.get("expected_digest").and_then(Value::as_str) {
                if !module_release_debt && sha.as_deref() != Some(expected) {
                    return Err("xenia-digest-drift".into());
                }
            }
            let source_policy = args
                .get("source_policy")
                .and_then(Value::as_str)
                .unwrap_or("artifact");
            let road = if source_policy == "artifact" {
                "artifact"
            } else {
                "clone"
            };
            let digest_supplier =
                if source_policy == "developer" || receipt_dir.join("fallback.json").is_file() {
                    "build"
                } else if source_policy == "source" && !outcome.skipped {
                    "release"
                } else if source_policy == "source" {
                    "marker-fallback"
                } else if source_policy == "artifact"
                    && (receipt_dir.join("module-release-candidates.json").is_file()
                        || args
                            .get("release_repo")
                            .and_then(Value::as_str)
                            .is_some_and(|repo| !repo.trim().is_empty()))
                {
                    "release"
                } else {
                    "artifact"
                };
            Ok((
                outcome,
                [
                    ("artifact".into(), artifact.clone()),
                    ("installed_path".into(), artifact),
                    ("source_build_sha".into(), Value::String(source_build_sha)),
                    ("sha256".into(), serde_json::json!(sha)),
                    ("changed".into(), serde_json::json!(changed)),
                    ("road".into(), serde_json::json!(road)),
                    ("digest_supplier".into(), serde_json::json!(digest_supplier)),
                    (
                        "prior_installed_sha256".into(),
                        serde_json::json!(prior_installed_sha),
                    ),
                    (
                        "new_installed_sha256".into(),
                        serde_json::json!(sha),
                    ),
                ]
                .into_iter()
                .collect(),
            ))
        }
        "build-crate" => {
            let cwd = Path::new(
                args.get("cwd")
                    .and_then(|v| v.as_str())
                    .ok_or("build-crate-cwd-missing")?,
            );
            let source_sha = args
                .get("source_build_sha")
                .and_then(|v| v.as_str())
                .ok_or("build-crate-source-build-sha-missing")?;
            let installed_sha = args.get("installed_build_sha").and_then(|v| v.as_str());
            let binary_path = args
                .get("installed_binary")
                .and_then(|v| v.as_str())
                .ok_or("build-crate-installed-binary-missing")?;
            let binary = Path::new(binary_path);
            let mut artifact_path = args
                .get("artifact")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .or_else(|| {
                    args.get("artifact_name")
                        .and_then(Value::as_str)
                        .map(|name| cwd.join("target/release").join(name))
                })
                .unwrap_or_else(|| binary.to_path_buf());
            let env_value = args.get("environment");
            let env: Vec<(String, String)> = match env_value {
                None => Vec::new(),
                Some(Value::Object(m)) => m
                    .iter()
                    .map(|(k, v)| {
                        v.as_str()
                            .map(|x| (k.clone(), x.to_string()))
                            .ok_or_else(|| format!("build-crate-environment-nonstring-{k}"))
                            .map_err(|e| e)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(_) => return Err("build-crate-environment-not-object".into()),
            };
            let timeout = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(crate::atoms::r#do::build_crate::DEFAULT_TIMEOUT_SECS);
            let bearer = args
                .get("bearer")
                .and_then(Value::as_str)
                .unwrap_or("owner");
            // A current installed image is the truthful artifact for a quiet pass.
            // Reusing it prevents a stale/non-reproducible target image from
            // manufacturing promotion and restart after source convergence.
            let (identity_matches, observed_sha_present, artifact_present, error) =
                match crate::atoms::ask::build_crate::build_identity_with_environment(
                    source_sha,
                    installed_sha,
                    binary,
                    crate::build_crate::IdentityMode::EmbeddedSourceSha,
                    &env,
                ) {
                    Ok(observation) => (
                        observation.identity_matches(),
                        observation.artifact_build_sha.is_some(),
                        observation.artifact_present,
                        None,
                    ),
                    Err(error) => (false, false, binary.is_file(), Some(error)),
                };
            let probe_receipt = serde_json::json!({
                "schema": "harmonia.build-crate.probe.v1",
                "source_build_sha": source_sha,
                "installed_binary": binary,
                "identity_matches": identity_matches,
                "observed_sha_present": observed_sha_present,
                "artifact_present": artifact_present,
                "error": error,
            });
            // Persist the exact probe before any non-matching image can enter
            // the fallback build path (including a fallback error).
            crate::write_json(&receipt_dir.join("build-probe.json"), &probe_receipt)?;
            let installed_current = identity_matches;
            let moved = if installed_current {
                artifact_path = binary.to_path_buf();
                None
            } else {
                crate::build_crate::run_build_with_mode(
                    cwd,
                    source_sha,
                    installed_sha,
                    binary,
                    &artifact_path,
                    apply,
                    &env,
                    timeout,
                    &receipt_dir.join("harmonia-atoms.log"),
                    bearer,
                    invocation,
                    crate::build_crate::IdentityMode::RegularExecutable,
                )?
            };

            let result = OperationOutcome {
                ok: moved.as_ref().map_or(true, |x| x.ok),
                changed: apply && moved.is_some(),
                skipped: !apply,
                message: "build-crate".into(),
                command: None,
            };
            // Promotion is deliberately owned by RatchetBinaries after the
            // same-band install child. A build child only produces a staged
            // artifact; it is never a known-good convergence point.
            let result_changed = result.changed;
            Ok((
                result,
                [
                    ("artifact".into(), serde_json::json!(artifact_path)),
                    ("installed_path".into(), serde_json::json!(binary)),
                    ("source_build_sha".into(), serde_json::json!(source_sha)),
                    (
                        "sha256".into(),
                        serde_json::json!(
                            crate::known_good_ledger::sha256_file(&artifact_path).ok()
                        ),
                    ),
                    ("probe".into(), probe_receipt),
                    ("changed".into(), serde_json::json!(result_changed)),
                ]
                .into_iter()
                .collect(),
            ))
        }
        _ => Err(format!("routine-tool-not-summonable-{tool}")),
    }
}

#[cfg(test)]
pub(crate) fn select_fetch_artifact_output(
    outcome: &crate::OperationOutcome,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Value {
    if !outcome.skipped {
        return args.get("destination").cloned().unwrap_or(Value::Null);
    }
    if outcome.message != "fetch-artifact-current" {
        return args.get("installed_binary").cloned().unwrap_or(Value::Null);
    }
    let destination = args.get("destination").and_then(Value::as_str);
    let source_sha = args.get("source_build_sha").and_then(Value::as_str);
    if let (Some(destination), Some(source_sha)) = (destination, source_sha) {
        let destination = Path::new(destination);
        if destination.exists()
            && crate::atoms::ask::fetch_artifact::destination_identity(destination, source_sha)
        {
            return Value::String(destination.to_string_lossy().into_owned());
        }
    }
    args.get("installed_binary").cloned().unwrap_or(Value::Null)
}
