use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

use crate::atoms::envelope::CompareOutcome;
use crate::tools::fetch_artifact::{
    place_verified_download, stamp_observe_only, FetchArtifactExecution, ReleaseStagingRoot,
    TransientReleaseStage,
};

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn same_source_sha(left: &str, right: &str) -> bool {
    left.strip_prefix("sha-")
        .unwrap_or(left)
        .eq_ignore_ascii_case(right.strip_prefix("sha-").unwrap_or(right))
}

pub(crate) fn execute(
    args: &BTreeMap<String, Value>,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<crate::OperationOutcome, String> {
    execute_with_provenance(args, receipt_dir, apply, invocation).map(|result| result.outcome)
}

pub(crate) fn execute_with_provenance(
    args: &BTreeMap<String, Value>,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<FetchArtifactExecution, String> {
    execute_with_module_provenance(args, receipt_dir, apply, invocation, None, None, false)
}

pub(crate) fn execute_with_provenance_for_module(
    args: &BTreeMap<String, Value>,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    module_id: &str,
) -> Result<FetchArtifactExecution, String> {
    execute_with_module_provenance(args, receipt_dir, apply, invocation, Some(module_id), None, false)
}

pub(crate) fn execute_for_release_staging(
    args: &BTreeMap<String, Value>,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    module_id: &str,
    staging: Option<&ReleaseStagingRoot>,
    guest_artifact: bool,
) -> Result<FetchArtifactExecution, String> {
    execute_with_module_provenance(args, receipt_dir, apply, invocation, Some(module_id), staging, guest_artifact)
}

fn execute_with_module_provenance(
    args: &BTreeMap<String, Value>,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    module_id: Option<&str>,
    release_staging: Option<&ReleaseStagingRoot>,
    guest_artifact: bool,
) -> Result<FetchArtifactExecution, String> {
    let required = |name: &str| {
        args.get(name)
            .and_then(Value::as_str)
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| format!("fetch-artifact-missing-{name}"))
    };
    let component = required("component")?;
    let registry_base = args
        .get("registry_base")
        .and_then(Value::as_str)
        .unwrap_or("");
    let release_repo = args
        .get("release_repo")
        .and_then(Value::as_str)
        .unwrap_or("");
    let identity = args
        .get("identity")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            if release_repo.trim().is_empty() {
                "liveness-marker"
            } else {
                "native-release-auto"
            }
        });
    let source_policy = args
        .get("source_policy")
        .and_then(Value::as_str)
        .unwrap_or("artifact");
    if !matches!(source_policy, "artifact" | "developer" | "source") {
        return Err(format!("fetch-artifact-source-policy-invalid policy={source_policy}"));
    }
    let xenia_artifact = source_policy == "artifact" && guest_artifact;
    let source_sha = args
        .get("source_build_sha")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("");
    if source_policy != "artifact" && source_sha.is_empty() {
        return Err("fetch-artifact-missing-source_build_sha".into());
    }
    let beam_refetch = args
        .get("beam_refetch")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let artifact_name = args
        .get("artifact_name")
        .and_then(Value::as_str)
        .unwrap_or(component);
    let destination = Path::new(required("destination")?);
    let installed_binary = Path::new(required("installed_binary")?);

    if source_policy != "artifact" && !crate::atoms::ask::fetch_artifact::validate_source_sha(source_sha) {
        return Err("fetch-artifact-source-sha-invalid".into());
    }
    let stamped_release_sha = if source_policy == "artifact" && !xenia_artifact {
        crate::atoms::ask::collective_stamp::target_sha(component)
    } else {
        None
    };
    let explicit_pinned_release_sha = if source_policy == "artifact"
        && stamped_release_sha.is_none()
    {
        match args.get("pinned_release_sha") {
            None | Some(Value::Null) => None,
            Some(Value::String(value))
                if crate::atoms::ask::fetch_artifact::validate_source_sha(value) =>
            {
                Some(value.to_ascii_lowercase())
            }
            Some(_) => return Err("fetch-artifact-pinned-release-sha-invalid".into()),
        }
    } else {
        None
    };
    let pinned_release_sha = stamped_release_sha
        .as_deref()
        .or(explicit_pinned_release_sha.as_deref())
        .map(str::to_owned);

    let profile_axis = crate::atoms::ask::fetch_artifact::profile_axis_declared(args)?;
    let profile = if profile_axis {
        let profile_source = args
            .get("profile_source")
            .and_then(Value::as_str)
            .unwrap_or(crate::atoms::ask::fetch_artifact::DEFAULT_PROFILE_SOURCE);
        Some(crate::atoms::ask::fetch_artifact::read_profile_source(
            Path::new(profile_source),
        )?)
    } else {
        None
    };
    let (release_asset_name, release_sidecar_name, resolved_profile_segment) =
        match profile.as_deref() {
            Some(profile) => {
                let resolved_segment =
                    crate::atoms::ask::fetch_artifact::resolved_profile_segment(profile)?;
                let (asset, sidecar) =
                    crate::atoms::ask::fetch_artifact::profile_release_names_for_segment(
                        artifact_name,
                        &resolved_segment,
                        args.get("asset_name").and_then(Value::as_str),
                        args.get("sidecar_name").and_then(Value::as_str),
                    )?;
                (Some(asset), Some(sidecar), Some(resolved_segment))
            }
            None => (
                args.get("asset_name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                args.get("sidecar_name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                None,
            ),
        };
    let profile_receipt_fields = profile
        .as_deref()
        .zip(resolved_profile_segment.as_deref())
        .map(|(declared, resolved)| {
            format!("; declared_profile={declared}; resolved_profile_segment={resolved}")
        })
        .unwrap_or_default();

    let source_dir = args
        .get("source_dir")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(Path::new);
    let native_release = !release_repo.trim().is_empty();
    let xenia_expected_digest = if xenia_artifact {
        match args.get("expected_digest") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) if valid_sha256(value) => Some(value.as_str()),
            Some(_) => return Err("fetch-artifact-expected-digest-invalid".into()),
        }
    } else {
        None
    };
    let pull_repo_source_sha = ["source_build_sha", "resolved_revision", "resolved_commit"]
        .iter()
        .find_map(|name| {
            args.get(*name)
                .and_then(Value::as_str)
                .filter(|value| crate::atoms::ask::fetch_artifact::validate_source_sha(value))
        })
        .map(str::to_owned);
    if xenia_artifact
        && native_release
        && !beam_refetch
        && xenia_expected_digest.is_some()
        && pull_repo_source_sha.as_deref().is_some_and(|source_identity| {
            pinned_release_sha
                .as_deref()
                .is_none_or(|pin| same_source_sha(source_identity, pin))
        })
        && crate::known_good_ledger::sha256_file(installed_binary)
            .is_ok_and(|installed_digest| Some(installed_digest.as_str()) == xenia_expected_digest)
    {
        let source_identity = pull_repo_source_sha.unwrap();
        let installed_digest = xenia_expected_digest.unwrap();
        crate::atoms::attest::fetch_artifact::attest(
            &receipt_dir.join("harmonia-atoms.log"),
            true,
            false,
            &format!(
                "state=Current; care=pull-repo digest and source identity match installed bytes; after=Current; road=artifact; digest_supplier=pull-repo; observed={installed_digest}; desired={installed_digest}; source_sha={source_identity}; diff=empty; movement=none{profile_receipt_fields}"
            ),
        )?;
        stamp_observe_only(component, destination, CompareOutcome::Current)?;
        return Ok(FetchArtifactExecution {
            outcome: crate::OperationOutcome {
                ok: true,
                changed: false,
                skipped: true,
                message: "fetch-artifact-current".into(),
                command: None,
            },
            source_sha: source_identity,
            artifact_path: installed_binary.to_path_buf(),
        });
    }
    if source_policy == "developer" {
        let source_reference = args
            .get("source_reference")
            .and_then(Value::as_str)
            .ok_or("fetch-artifact-developer-source-reference-missing")?;
        if !matches!(source_reference, "main" | "refs/heads/main") {
            return Err("fetch-artifact-developer-source-not-main".into());
        }
    }
    let mut release_fallback: Option<(String, String)> = (source_policy == "developer")
        .then(|| ("developer-main".into(), "source://main".into()));
    let mut credential_state = "absent";
    let mut release_digest = None;
    let mut native_download = None;
    let mut effective_source_sha = source_sha.to_owned();
    let mut module_release_candidates: Option<Vec<Value>> = None;
    if xenia_artifact {
        if !native_release {
            return Err("fetch-artifact-xenia-release-repo-missing".into());
        }
        let selected_source_sha = pinned_release_sha
            .as_deref()
            .or(pull_repo_source_sha.as_deref())
            .ok_or("fetch-artifact-xenia-release-source-sha-missing")?
            .to_ascii_lowercase();
        if pull_repo_source_sha
            .as_deref()
            .is_some_and(|observed| !same_source_sha(observed, &selected_source_sha))
        {
            return Err("fetch-artifact-xenia-release-source-sha-mismatch".into());
        }
        let release_tag = args.get("release_tag").and_then(Value::as_str)
            .ok_or("xenia-release-selection-missing")?;
        let expected_digest = xenia_expected_digest.ok_or("xenia-release-digest-unproven")?;
        let api_root = args.get("api_root").and_then(Value::as_str)
            .unwrap_or("https://git.home.arpa/api/v1");
        let candidate_url = args.get("candidate_url").and_then(Value::as_str);
        let (owner, _) = release_repo.split_once('/').ok_or("fetch-artifact-release-repo-invalid")?;
        let own_forge = candidate_url.is_none() && !owner.eq_ignore_ascii_case("HOMESERVERSLTD");
        credential_state = if candidate_url.is_some() {
            "absent"
        } else {
            crate::atoms::ask::fetch_artifact::credential_state_for_url_with_route(api_root, own_forge)?
        };
        let asset = release_asset_name.clone().unwrap_or_else(|| format!("{artifact_name}-x86_64"));
        let mut download = crate::atoms::ask::fetch_artifact::download_xenia_release(
            component, release_repo, release_tag, api_root, &asset, &selected_source_sha,
            expected_digest, identity, candidate_url,
        )?;
        if !crate::atoms::ask::fetch_artifact::validate_source_sha(&download.manifest.source_sha)
            || !same_source_sha(&download.manifest.source_sha, &selected_source_sha)
        {
            return Err("fetch-artifact-xenia-release-source-sha-mismatch".into());
        }
        if xenia_expected_digest
            .is_some_and(|expected| download.manifest.sha256 != expected)
        {
            return Err("fetch-artifact-xenia-pull-repo-digest-mismatch".into());
        }
        effective_source_sha = download.manifest.source_sha.clone();
        release_digest = Some(download.manifest.sha256.clone());
        download.identity = identity.to_owned();
        native_download = Some(download);
    } else if source_policy == "artifact" {
        let config_path = crate::bands::source_authority::appliance_config_path();
        let certificate_path = crate::device_profile::device_profile_certificate_path();
        let source_receipt = crate::bands::source_authority::resolve_source(
            crate::bands::source_authority::SourceAuthority::ApplianceConfig {
                config_path: &config_path,
                profile_path: &certificate_path,
            },
            component,
            module_id.unwrap_or(component),
            "module-release-artifact",
            None,
            None,
        );
        if !source_receipt.ok {
            return Err(format!(
                "fetch-artifact-source-resolution-refused component={component} blocker={}",
                source_receipt
                    .blocker
                    .as_deref()
                    .unwrap_or("source-resolution-not-ok")
            ));
        }
        let resolution = source_receipt
            .resolution
            .as_ref()
            .ok_or("fetch-artifact-source-resolution-missing")?;
        if resolution.source_policy != "artifact" {
            return Err(format!(
                "fetch-artifact-source-policy-mismatch component={component} configured={}",
                resolution.source_policy
            ));
        }
        if resolution.candidates.is_empty() {
            return Err(format!(
                "fetch-artifact-source-candidates-empty component={component}"
            ));
        }
        let asset_name = release_asset_name
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{artifact_name}-x86_64"));
        let sidecar_name = release_sidecar_name
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{asset_name}.sha256"));
        credential_state = "managed-by-configured-release-provider";
        let installed_digest = if beam_refetch { None } else {
            crate::known_good_ledger::sha256_file(installed_binary).ok()
        };
        let (download, candidate_receipts, current_identity) =
            crate::bands::release_candidates::download_module_release_candidates(
                component,
                resolution,
                &asset_name,
                &sidecar_name,
                resolved_profile_segment.as_deref(),
                pinned_release_sha.as_deref(),
                None,
                installed_digest.as_deref(),
            );
        if let Some((source_sha, desired)) = current_identity {
            let observed = installed_digest.as_deref().expect("current requires installed digest");
            crate::atoms::attest::fetch_artifact::attest(
                &receipt_dir.join("harmonia-atoms.log"), true, false,
                &format!("state=Current; care=bytes-true currentness; after=Current; road=artifact; digest_supplier=release; observed={observed}; desired={desired}; diff=empty; movement=none{profile_receipt_fields}"),
            )?;
            stamp_observe_only(component, destination, CompareOutcome::Current)?;
            return Ok(FetchArtifactExecution {
                outcome: crate::OperationOutcome {
                    ok: true, changed: false, skipped: true,
                    message: "fetch-artifact-current".into(), command: None,
                },
                source_sha,
                artifact_path: installed_binary.to_path_buf(),
            });
        }
        crate::atoms::attest::ensure_engine_dir(receipt_dir)
            .map_err(|error| format!("fetch-artifact-receipt-dir-create: {error}"))?;
        crate::write_json(
            &receipt_dir.join("module-release-candidates.json"),
            &serde_json::json!({
                "schema": "harmonia.module_release_candidates.v1",
                "module_id": module_id.unwrap_or(component),
                "component": component,
                "candidate_count": candidate_receipts.len(),
                "candidates": candidate_receipts,
            }),
        )
        .map_err(|error| format!("fetch-artifact-candidate-receipt-write: {error}"))?;
        module_release_candidates = Some(candidate_receipts);
        if let Some(mut download) = download {
            if !crate::atoms::ask::fetch_artifact::validate_source_sha(
                &download.manifest.source_sha,
            ) {
                return Err("fetch-artifact-release-source-sha-invalid".into());
            }
            if pinned_release_sha
                .as_deref()
                .is_some_and(|pinned| download.manifest.source_sha != pinned)
            {
                return Err("fetch-artifact-pinned-release-mismatch".into());
            }
            effective_source_sha = download.manifest.source_sha.clone();
            release_digest = Some(download.manifest.sha256.clone());
            download.identity = identity.to_owned();
            native_download = Some(download);
        } else {
            let candidate_count = module_release_candidates
                .as_ref()
                .map_or(0, Vec::len);
            let exhaustion_signal = format!(
                "module-artifact-candidates-exhausted module={} component={} candidate_count={candidate_count}",
                module_id.unwrap_or(component),
                component
            );
            if candidate_count == 0 {
                return Err(format!(
                    "module-artifact-release-candidates-absent module={} component={}",
                    module_id.unwrap_or(component),
                    component
                ));
            }
            if !apply {
                return Err(exhaustion_signal);
            }
            let before = read_standing_artifact_snapshot(installed_binary)?;
            let after = read_standing_artifact_snapshot(installed_binary)?;
            if before != after {
                return Err(format!(
                    "fetch-artifact-standing-artifact-changed-during-observation path={}",
                    installed_binary.display()
                ));
            }
            let mut witness = after;
            witness["unchanged"] = Value::Bool(true);
            let routine_id = receipt_dir
                .parent()
                .and_then(Path::file_name)
                .and_then(|value| value.to_str())
                .unwrap_or("unknown-routine");
            let debt = serde_json::json!({
                "schema": "harmonia.module_artifact_exhaustion.v1",
                "ok": false,
                "module_id": module_id.unwrap_or(component),
                "component": component,
                "routine_id": routine_id,
                "step_id": "fetch-artifact",
                "first_missing_signal": exhaustion_signal,
                "candidate_count": candidate_count,
                "candidates": module_release_candidates.as_ref().unwrap(),
                "standing_artifact": witness,
                "changed": false,
                "installed_artifact_preserved": true,
            });
            crate::write_json(
                &receipt_dir.join("module-artifact-exhaustion.json"),
                &debt,
            )
            .map_err(|error| format!("fetch-artifact-exhaustion-receipt-write: {error}"))?;
            crate::atoms::attest::fetch_artifact::attest(
                &receipt_dir.join("harmonia-atoms.log"),
                true,
                false,
                &format!(
                    "state=Drift; care=all configured Release candidates refused; after=Drift; reason={exhaustion_signal}; installed_artifact_preserved=true"
                ),
            )?;
            stamp_observe_only(component, destination, CompareOutcome::Debt)?;
            return Ok(FetchArtifactExecution {
                outcome: crate::OperationOutcome {
                    ok: true,
                    changed: false,
                    skipped: true,
                    message: exhaustion_signal,
                    command: None,
                },
                source_sha: String::new(),
                artifact_path: installed_binary.to_path_buf(),
            });
        }
    } else if source_policy == "source" && native_release {
        let tag = args
            .get("release_tag")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| source_sha.to_owned());
        let api_root = args
            .get("api_root")
            .and_then(Value::as_str)
            .unwrap_or("https://git.home.arpa/api/v1");
        credential_state = crate::atoms::ask::fetch_artifact::credential_state_for_url(api_root)?;
        match crate::atoms::ask::fetch_artifact::probe_release_digest(
            artifact_name,
            release_repo,
            &tag,
            api_root,
            release_asset_name.as_deref(),
            release_sidecar_name.as_deref(),
            source_sha,
        ) {
            Ok(digest) => release_digest = digest,
            Err(error) if crate::atoms::ask::fetch_artifact::is_http_status(&error, "404") => {
                release_fallback = Some((
                    "release-miss".into(),
                    crate::atoms::ask::fetch_artifact::release_metadata_url(
                        api_root,
                        release_repo,
                        &tag,
                    ),
                ));
            }
            Err(error)
                if crate::atoms::ask::fetch_artifact::auth_required_url(
                    &error,
                    &crate::atoms::ask::fetch_artifact::release_metadata_url(
                        api_root,
                        release_repo,
                        &tag,
                    ),
                )
                .is_some() =>
            {
                let url = crate::atoms::ask::fetch_artifact::release_metadata_url(
                    api_root,
                    release_repo,
                    &tag,
                );
                release_fallback = Some((
                    "auth-required".into(),
                    crate::atoms::ask::fetch_artifact::auth_required_url(&error, &url)
                        .unwrap_or(url),
                ));
            }
            Err(error) => return Err(error),
        }
    }
    let release_known = release_digest.is_some();
    let road = if source_policy == "artifact" {
        "artifact"
    } else {
        "clone"
    };
    let current = if let Some(expected_digest) = release_digest.as_deref() {
        crate::known_good_ledger::sha256_file(installed_binary)
            .is_ok_and(|installed_digest| installed_digest == expected_digest)
    } else {
        crate::atoms::ask::fetch_artifact::identity_matches(
            installed_binary,
            &effective_source_sha,
            identity,
            component,
        )
    };
    let observed_identity = if release_digest.is_some() {
        crate::known_good_ledger::sha256_file(installed_binary)
            .ok()
            .unwrap_or_else(|| "unreadable-or-absent".into())
    } else if crate::atoms::ask::fetch_artifact::identity_matches(
        installed_binary,
        &effective_source_sha,
        identity,
        component,
    ) {
        effective_source_sha.clone()
    } else {
        "marker-mismatch-or-absent".into()
    };
    if current && !beam_refetch && source_policy != "developer" {
        let supplier = if release_digest.is_some() {
            "release"
        } else {
            "marker-fallback"
        };
        crate::atoms::attest::fetch_artifact::attest(
            &receipt_dir.join("harmonia-atoms.log"),
            true,
            false,
            &format!(
                "state=Current; care=bytes-true currentness; after=Current; road={road}; digest_supplier={supplier}; observed={}; desired={}; diff=empty; movement=none{profile_receipt_fields}",
                observed_identity,
                release_digest.as_deref().unwrap_or(&effective_source_sha)
            ),
        )?;
        stamp_observe_only(component, destination, CompareOutcome::Current)?;
        return Ok(FetchArtifactExecution {
            outcome: crate::OperationOutcome {
                ok: true,
                changed: false,
                skipped: true,
                message: "fetch-artifact-current".into(),
                command: None,
            },
            source_sha: effective_source_sha,
            artifact_path: installed_binary.to_path_buf(),
        });
    }
    if current && beam_refetch && apply {
        crate::atoms::attest::fetch_artifact::attest(
            &receipt_dir.join("harmonia-atoms.log"),
            true,
            false,
            &format!("state=Drift; care=beam env SHA divergence requires artifact refetch; after=Drift; reason=fetch-artifact-refetch-beam-env-sha; observed={}; desired={}; diff=nonempty; movement=authorized{profile_receipt_fields}", observed_identity, release_digest.as_deref().unwrap_or(&effective_source_sha)),
        )?;
    }
    if !apply {
        let desired_identity = release_digest.as_deref().unwrap_or(&effective_source_sha);
        crate::atoms::attest::fetch_artifact::attest(
            &receipt_dir.join("harmonia-atoms.log"),
            true,
            false,
            &format!("state=Drift; care=release digest/marker comparison only; after=Drift (planned); observed={observed_identity}; desired={desired_identity}; diff=nonempty; movement=none{profile_receipt_fields}"),
        )?;
        stamp_observe_only(component, destination, CompareOutcome::Different)?;
        return Ok(FetchArtifactExecution {
            outcome: crate::OperationOutcome {
                ok: true,
                changed: false,
                skipped: true,
                message: "fetch-artifact-planned".into(),
                command: None,
            },
            source_sha: effective_source_sha,
            artifact_path: installed_binary.to_path_buf(),
        });
    }
    if source_policy == "source" && native_release && release_fallback.is_none() {
        let tag = args.get("release_tag").and_then(Value::as_str).map(str::to_owned).unwrap_or_else(|| source_sha.to_owned());
        let api_root = args.get("api_root").and_then(Value::as_str).unwrap_or("https://git.home.arpa/api/v1");
        native_download = crate::atoms::ask::fetch_artifact::download_release(
            component, artifact_name, source_dir.unwrap_or(Path::new("")), release_repo,
            (!tag.is_empty()).then_some(tag.as_str()), api_root, release_asset_name.as_deref(),
            release_sidecar_name.as_deref(), identity, source_sha,
        )?;
        if let (Some(expected), Some(download)) = (release_digest.as_deref(), native_download.as_ref()) {
            if download.manifest.sha256 != expected {
                return Err("fetch-artifact-release-digest-changed-after-observation".into());
            }
        }
        if native_download.is_none() {
            release_fallback = Some(("release-miss".into(), crate::atoms::ask::fetch_artifact::release_metadata_url(api_root, release_repo, &tag)));
        }
    }
    let registry_download = if native_download.is_none() && release_fallback.is_none() {
        let registry_artifact_name = release_asset_name.as_deref().unwrap_or(artifact_name);
        let manifest_url = crate::atoms::ask::fetch_artifact::artifact_url(
            registry_base,
            component,
            source_sha,
            "manifest.json",
        );
        credential_state = crate::atoms::ask::fetch_artifact::credential_state_for_url(&manifest_url)?;
        match crate::atoms::ask::fetch_artifact::download(
            component,
            registry_base,
            source_sha,
            registry_artifact_name,
        ) {
            Ok(download) => Some(download),
            Err(error) => {
                if let Some(artifact_url) =
                    crate::atoms::ask::fetch_artifact::auth_required_url(&error, &manifest_url)
                {
                    if source_policy == "artifact" {
                        return Err(error);
                    }
                    release_fallback = Some(("auth-required".into(), artifact_url));
                    None
                } else {
                    let _ = crate::atoms::attest::fetch_artifact::attest(
                        &receipt_dir.join("harmonia-atoms.log"),
                        false,
                        false,
                        &format!(
                            "state=Drift; care=artifact acquisition refused; after=Drift; error={error}"
                        ),
                    );
                    return Err(error);
                }
            }
        }
    } else {
        None
    };
    let download = if let Some(download) = native_download {
        download
    } else if let Some((fallback_reason, artifact_url)) = release_fallback {
        let source_dir = source_dir.ok_or("fetch-artifact-source-dir-missing")?;
        let source_dir_text = source_dir.display().to_string();
        let artifact = source_dir.join("target/release").join(artifact_name);
        let (environment, build_environment_sha) = crate::atoms::ask::fetch_artifact::build_environment(
            component,
            &effective_source_sha,
        )?;
        let mut environment = environment;
        if source_policy == "source" {
            environment.push(("CARTRIDGE_SOURCE_SHA".into(), effective_source_sha.clone()));
        }
        let mut fallback_receipt = serde_json::json!({
            "schema": "harmonia.fetch-artifact.fallback.v1",
            "fallback_reason": fallback_reason,
            "artifact_url": artifact_url,
            "credential": credential_state,
            "source_build_sha": effective_source_sha,
            "source_dir": source_dir_text,
            "build_environment_sha": build_environment_sha,
        });
        if let (Some(declared), Some(resolved)) =
            (profile.as_deref(), resolved_profile_segment.as_deref())
        {
            let fields = fallback_receipt
                .as_object_mut()
                .ok_or("fetch-artifact-fallback-receipt-invalid")?;
            fields.insert("declared_profile".into(), Value::String(declared.into()));
            fields.insert(
                "resolved_profile_segment".into(),
                Value::String(resolved.into()),
            );
        }
        crate::write_json(&receipt_dir.join("fallback.json"), &fallback_receipt)?;
        let build = crate::build_crate::run_build_with_mode_for_component(
            source_dir,
            &effective_source_sha,
            None,
            installed_binary,
            &artifact,
            apply,
            &environment,
            args.get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(crate::atoms::r#do::build_crate::DEFAULT_TIMEOUT_SECS),
            &receipt_dir.join("harmonia-atoms.log"),
            args.get("bearer")
                .and_then(Value::as_str)
                .unwrap_or("owner"),
            invocation,
            component,
            crate::build_crate::IdentityMode::EmbeddedSourceSha,
        )?;
        if let Some(build) = build.filter(|build| !build.ok) {
            return Err(format!(
                "fetch-artifact-source-build-failed: {}",
                build.stderr
            ));
        }
        let bytes = crate::atoms::ask::bytes(&artifact)
            .map_err(|error| format!("fetch-artifact-source-build-read-failed: {error}"))?;
        let manifest = crate::atoms::ask::fetch_artifact::Manifest {
            schema: crate::atoms::ask::fetch_artifact::MANIFEST_SCHEMA.into(),
            component: component.into(),
            source_sha: effective_source_sha.clone(),
            target: crate::atoms::ask::fetch_artifact::BUILD_TARGET.into(),
            sha256: crate::atoms::file_sha256(&bytes),
            built_at: "fallback".into(),
            pipeline_url: artifact_url,
            env_sha: Some(build_environment_sha),
            rustc_version: None,
        };
        crate::atoms::ask::fetch_artifact::Download {
            manifest,
            bytes,
            identity: identity.into(),
        }
    } else {
        registry_download.ok_or("fetch-artifact-registry-download-missing")?
    };
    let invocation = invocation.ok_or("fetch-artifact-invocation-key-missing")?;
    let checkout_free = source_policy == "artifact" && !xenia_artifact
        && release_staging.is_some_and(|staging| staging.source_missing());
    if checkout_free && !crate::atoms::ask::nofollow_metadata(installed_binary)
        .is_ok_and(|metadata| metadata.is_file())
    {
        return Err("fetch-artifact-birth-binary-missing".into());
    }
    let mut transient_stage = if xenia_artifact || checkout_free {
        Some(TransientReleaseStage::create(xenia_artifact)?)
    } else { None };
    let staged_artifact = transient_stage.as_ref().map(TransientReleaseStage::artifact);
    let destination = staged_artifact.as_deref().unwrap_or(destination);
    let release_staging = if transient_stage.is_some() { None } else { release_staging };
    let run = place_verified_download(
        component, destination, receipt_dir, &download, &effective_source_sha,
        release_staging, transient_stage.is_some(), invocation,
    )?;
    match run {
        CompareOutcome::Current => {
            crate::atoms::attest::fetch_artifact::attest(
                &receipt_dir.join("harmonia-atoms.log"),
                true,
                false,
                &format!("state=Current; care=verified embedded source SHA; after=Current{profile_receipt_fields}"),
            )?;
            if let Some(stage) = &mut transient_stage { stage.handoff(); }
            Ok(FetchArtifactExecution {
                outcome: crate::OperationOutcome {
                    ok: true,
                    changed: false,
                    skipped: true,
                    message: "fetch-artifact-current".into(),
                    command: None,
                },
                source_sha: effective_source_sha,
                artifact_path: destination.to_path_buf(),
            })
        }
        CompareOutcome::Different => {
            let supplier = if release_known {
                "release"
            } else if matches!(source_policy, "source" | "developer") {
                "build"
            } else {
                "artifact"
            };
            let detail = if beam_refetch {
                format!("state=Drift; care=verified digest and atomic install; after=Current; road={road}; digest_supplier={supplier}; reason=fetch-artifact-refetch-beam-env-sha; observed={}; desired={}; diff=nonempty; movement=completed", observed_identity, download.manifest.sha256)
            } else {
                format!("state=Drift; care=verified digest and atomic install; after=Current; road={road}; digest_supplier={supplier}; observed={}; desired={}; diff=nonempty; movement=completed", observed_identity, download.manifest.sha256)
            };
            let detail = format!("{detail}{profile_receipt_fields}");
            crate::atoms::attest::fetch_artifact::attest(
                &receipt_dir.join("harmonia-atoms.log"),
                true,
                true,
                &detail,
            )?;
            if let Some(stage) = &mut transient_stage { stage.handoff(); }
            Ok(FetchArtifactExecution {
                outcome: crate::OperationOutcome {
                    ok: true,
                    changed: true,
                    skipped: false,
                    message: "fetch-artifact-installed".into(),
                    command: None,
                },
                source_sha: effective_source_sha,
                artifact_path: destination.to_path_buf(),
            })
        }
        other => Err(format!("fetch-artifact-envelope-unexpected-outcome: {other:?}")),
    }
}

fn read_standing_artifact_snapshot(path: &Path) -> Result<Value, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = crate::atoms::ask::nofollow_metadata(path).map_err(|error| {
        format!(
            "fetch-artifact-standing-artifact-unobservable path={} error={error}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "fetch-artifact-standing-artifact-not-regular path={}",
            path.display()
        ));
    }
    let mode = metadata.permissions().mode();
    if mode & 0o111 == 0 {
        return Err(format!(
            "fetch-artifact-standing-artifact-not-executable path={}",
            path.display()
        ));
    }
    if metadata.len() == 0 {
        return Err(format!(
            "fetch-artifact-standing-artifact-empty path={}",
            path.display()
        ));
    }
    let bytes = crate::atoms::ask::bytes(path).map_err(|error| {
        format!(
            "fetch-artifact-standing-artifact-unreadable path={} error={error}",
            path.display()
        )
    })?;
    if bytes.is_empty() || bytes.len() as u64 != metadata.len() {
        return Err(format!(
            "fetch-artifact-standing-artifact-read-mismatch path={}",
            path.display()
        ));
    }
    Ok(serde_json::json!({
        "path": path,
        "observed": true,
        "regular": true,
        "executable": true,
        "readable": true,
        "nonempty": true,
        "size": bytes.len(),
        "sha256": crate::atoms::file_sha256(&bytes),
        "device": metadata.dev(),
        "inode": metadata.ino(),
        "mode": mode,
        "mtime_seconds": metadata.mtime(),
        "mtime_nanoseconds": metadata.mtime_nsec(),
        "ctime_seconds": metadata.ctime(),
        "ctime_nanoseconds": metadata.ctime_nsec(),
    }))
}
