use super::Band;
use crate::tools;
use crate::tools::ladder::{LadderManifest, ProjectedRoutineChild, ValidatedStep};
use crate::CmdResult;
use crate::ModuleExecution;
use crate::OperationOutcome;
use crate::{
    LoadedModule, PackageAuthority, Profile, ProfileProjection, SoftwareApplyAuthorization,
    UpdateMode,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

pub(crate) fn enter(enter: &mut impl FnMut(Band) -> Result<(), String>) -> Result<(), String> {
    enter(Band::PullSource)
}

pub(crate) use crate::bands::source_authority::*;

use serde_json::json;
use std::path::PathBuf;

#[cfg(test)]
mod artifact_head_divergence_canary_tests {
    use super::*;
    use std::process::Command;

    fn fixture(name: &str) -> (tempfile::TempDir, PathBuf) {
        let prefix = format!("harmonia-canary-{name}-");
        let root = tempfile::Builder::new().prefix(&prefix).tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "one",
            ])
            .current_dir(&repo)
            .status()
            .unwrap();
        (root, repo)
    }

    fn head(repo: &Path) -> String {
        String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .into()
    }

    #[test]
    fn divergent_pair_reports_gap_and_persistence() {
        let (root, repo) = fixture("divergent");
        let blessed = head(&repo);
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "two",
            ])
            .current_dir(&repo)
            .status()
            .unwrap();
        let current = head(&repo);
        let first = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        let second = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        assert_eq!(first.commit_gap, Some(1));
        assert_eq!(first.diverged, Some(true));
        assert_eq!(second.first_observed, first.first_observed);
        assert!(second.persistence.is_some());
    }

    #[test]
    fn identical_pair_is_not_diverged() {
        let (root, repo) = fixture("identical");
        let commit = head(&repo);
        let receipt = artifact_head_divergence_canary(
            root.path(),
            "component",
            "artifact",
            true,
            Some(&repo),
            Some(&commit),
            Some(&commit),
            None,
        )
        .unwrap();
        assert_eq!(receipt.diverged, Some(false));
        assert_eq!(receipt.commit_gap, Some(0));
    }

    #[test]
    fn missing_pull_head_is_explicitly_unobservable() {
        let (root, repo) = fixture("unknown-head");
        let commit = head(&repo);
        let receipt = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            false,
            Some(&repo),
            Some(&commit),
            Some(&commit),
            None,
        )
        .unwrap();
        assert_eq!(receipt.head_commit, None);
        assert_eq!(receipt.blessed_commit, Some(commit));
        assert_eq!(receipt.diverged, None);
        assert_eq!(
            receipt.unobservable_reason.as_deref(),
            Some("pull-head-unobservable")
        );
    }

    #[test]
    fn arbitrary_binary_bytes_do_not_supply_blessed_identity() {
        let (root, repo) = fixture("binary-identity");
        let commit = head(&repo);
        let binary = root.path().join("installed");
        std::fs::write(&binary, format!("prefix-{commit}-suffix")).unwrap();
        let receipt = artifact_head_divergence_canary(
            root.path(),
            "component",
            "artifact",
            true,
            Some(&repo),
            Some(&commit),
            None,
            Some(&binary),
        )
        .unwrap();
        assert_eq!(receipt.blessed_commit, None);
        assert_eq!(receipt.diverged, None);
        assert_eq!(
            receipt.unobservable_reason.as_deref(),
            Some("blessed-commit-unobservable")
        );
    }

    #[test]
    fn persistence_is_carried_by_state_file() {
        let (root, repo) = fixture("state-file");
        let blessed = head(&repo);
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "two",
            ])
            .current_dir(&repo)
            .status()
            .unwrap();
        let current = head(&repo);
        let first = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        let second = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        assert_eq!(first.first_observed, second.first_observed);
        assert!(root
            .path()
            .join("state/artifact-head-divergence-canary")
            .join(format!("{}.json", component_state_key("component")))
            .is_file());
    }
}

use crate::bands::service_runtime::source_steps::sbin_prerequisite_refusals;
#[cfg(test)]
use crate::bands::service_runtime::source_steps::expected_commit_for_resolution;

/// Execute the complete PullSource band lifecycle for one projected module.
/// Selection, preconditions, authority gating, failure policy, and accumulation
/// intentionally live here rather than in the ladder compatibility executor.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_manifest_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
    mode_apply: bool,
    routine_states: &mut BTreeMap<String, crate::ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut crate::bands::HaltedSteps,
) -> Result<ModuleExecution, String> {
    crate::atoms::attest::prepare_receipt_parent(module_dir)?;
    let mut result = ModuleExecution {
        ok: true,
        changed: false,
        operation_count: 0,
        first_missing_signal: None,
        placements: Vec::new(),
        stamps: Vec::new(),
    };
    if mode_apply {
        let refusals = sbin_prerequisite_refusals(manifest, projected_steps);
        if !refusals.is_empty() {
            result.ok = false;
            result.operation_count += 1;
            for (step_id, message) in refusals {
                result
                    .first_missing_signal
                    .get_or_insert_with(|| format!("step_id={step_id} defect={message}"));
                result.record_placement(serde_json::json!({
                    "step_id": format!("{step_id}#preflight"),
                    "tool": "sbin-prerequisites",
                    "permutation": "observe",
                    "band": "PullSource",
                    "status": "blocked",
                    "ok": false,
                    "changed": false,
                    "message": message,
                    "module": manifest.id,
                    "precondition_for": step_id
                }));
            }
            for step in projected_steps {
                crate::bands::halt_step(
                    halted_steps,
                    &manifest.id,
                    &step.step_id,
                    crate::bands::Band::PullSource,
                );
            }
        }
    }
    for step in projected_steps {
        if step.tool == "routine" {
            let children = projected_routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            if !children
                .iter()
                .any(|child| child.band == crate::bands::Band::PullSource)
            {
                continue;
            }
        } else if crate::tools::routine::placement_for_step(step)? != crate::bands::Band::PullSource
        {
            continue;
        }
        if crate::bands::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"PullSource","status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
            continue;
        }
        if let Some(precondition) = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        } {
            result.operation_count += 1;
            let probe = crate::bands::compare::execute_command_precondition(
                step,
                &precondition,
                manifest,
                module_dir,
            )?;
            result.record_placement(serde_json::json!({"step_id":format!("{}#precondition", step.step_id),"tool":step.tool,"permutation":step.permutation,"band":"PullSource","status":if probe.ok {"completed"} else {"blocked"},"ok":probe.ok,"changed":probe.changed,"skipped":probe.skipped,"message":probe.message,"command":probe.command,"module":manifest.id,"precondition_for":step.step_id}));
            if !probe.ok {
                result.ok = false;
                let detail = probe
                    .command
                    .as_ref()
                    .map(|r| format!("exit_code={} stderr={}", r.code, r.stderr))
                    .unwrap_or_else(|| probe.message.clone());
                let signal = format!(
                    "step_id={} state=blocked probe_error={detail}",
                    step.step_id
                );
                result.first_missing_signal.get_or_insert(signal);
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::PullSource);
                    continue;
                }
                break;
            }
        }
        result.operation_count += 1;
        let outcome = if step.tool == "routine" {
            crate::bands::routine::execute_routine(
                step,
                manifest,
                module_dir,
                auth,
                pa,
                mode_apply,
                key,
                Some(routine_states),
                crate::bands::Band::PullSource,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            crate::bands::routine::execute_validated_step(
                step, manifest, module_dir, auth, pa, false, key, None,
            )?
        };
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(routine.stamps.iter().filter(|stamp| stamp.band.as_str() == Some("PullSource")).cloned());
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if child.band != crate::bands::Band::PullSource {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|r| r.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.record_placement(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":"PullSource","status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
            }
        } else {
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"PullSource","status":if outcome.ok {"completed"} else {"failed"},"ok":outcome.ok,"changed":outcome.changed,"skipped":outcome.skipped,"message":outcome.message,"command":outcome.command,"module":manifest.id}));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::PullSource);
            }
            if step.on_failure == crate::tools::ladder::OnFailure::Stop
                && manifest.isolation.as_deref() != Some("per-step")
            {
                break;
            }
        }
    }
    Ok(result)
}

pub(crate) fn execute_manifest_modules(
    profile: &Profile,
    receipt_dir: &Path,
    mode: &UpdateMode,
    mode_apply: bool,
    disabled_modules: &BTreeSet<String>,
    projection: &ProfileProjection,
    states: &mut BTreeMap<String, ModuleExecution>,
    routines: &mut BTreeMap<String, BTreeMap<String, crate::ModuleWalkState>>,
    halted: &mut BTreeSet<String>,
    halted_steps: &mut crate::bands::HaltedSteps,
    module_count: &mut usize,
    operation_count: &mut usize,
    changed: &mut bool,
    ok: &mut bool,
    first_missing_signal: &mut String,
) -> Result<(), String> {
    for module_id in &profile.modules {
        if disabled_modules.contains(module_id)
            || halted.contains(module_id)
            || projection.authority_excluded.contains(module_id)
        {
            continue;
        }
        let Some(projected) = projection.modules.get(module_id) else {
            let err = projection
                .errors
                .get(module_id)
                .cloned()
                .unwrap_or_else(|| format!("module-not-in-projection-{module_id}"));
            let state = states.entry(module_id.clone()).or_insert(ModuleExecution {
                ok: true,
                changed: false,
                operation_count: 0,
                first_missing_signal: None,
                placements: Vec::new(),
                stamps: Vec::new(),
            });
            state.ok = false;
            state.first_missing_signal.get_or_insert(err.clone());
            halted.insert(module_id.clone());
            if !projection.outside_set(module_id, mode_apply) { *ok = false; }
            if *first_missing_signal == "none" {
                *first_missing_signal = err.clone();
            }
            continue;
        };
        let per_step_isolation = matches!(
            &projected.loaded,
            LoadedModule::Ladder(manifest) if manifest.isolation.as_deref() == Some("per-step")
        );
        *module_count = profile.modules.len();
        let result = match &projected.loaded {
            LoadedModule::Ladder(manifest) => {
                let _shadow_module = crate::atoms::r#do::ritual::scope_shadow_module(&manifest.id);
                execute_manifest_band(
                    manifest,
                    &receipt_dir.join("modules").join(module_id),
                    mode.software_authorization(),
                    profile.package_authority.as_ref(),
                    mode.invocation(),
                    mode_apply,
                    routines.entry(module_id.clone()).or_default(),
                    &projected.steps,
                    &projected.routines,
                    halted_steps,
                )
            }
        };
        let state = states.entry(module_id.clone()).or_insert(ModuleExecution {
            ok: true,
            changed: false,
            operation_count: 0,
            first_missing_signal: None,
            placements: Vec::new(),
            stamps: Vec::new(),
        });
        match result {
            Ok(part) => {
                state.operation_count += part.operation_count;
                state.changed |= part.changed;
                state.placements.extend(part.placements);
                state.stamps.extend(part.stamps);
                *operation_count += part.operation_count;
                *changed |= part.changed;
                if !part.ok {
                    state.ok = false;
                    state.first_missing_signal = state
                        .first_missing_signal
                        .take()
                        .or(part.first_missing_signal);
                    if !projection.outside_set(module_id, mode_apply) { *ok = false; }
                    if !per_step_isolation {
                        halted.insert(module_id.clone());
                    }
                    if *first_missing_signal == "none" {
                        *first_missing_signal = state
                            .first_missing_signal
                            .clone()
                            .unwrap_or_else(|| format!("module-failed-{module_id}"));
                    }
                }
            }
            Err(err) => {
                state.ok = false;
                state.first_missing_signal.get_or_insert(err.clone());
                if !per_step_isolation {
                    halted.insert(module_id.clone());
                }
                if !projection.outside_set(module_id, mode_apply) { *ok = false; }
                if *first_missing_signal == "none" {
                    *first_missing_signal = err.clone();
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn appliance_config_fixture(
        discriminator: &str,
        component: &str,
        selector: Option<&str>,
    ) -> (tempfile::NamedTempFile, tempfile::NamedTempFile) {
        let config_prefix = format!("harmonia-appliance-config-{discriminator}-");
        let config = tempfile::Builder::new()
            .prefix(&config_prefix)
            .suffix(".json")
            .tempfile()
            .unwrap();
        let profile_prefix = format!("harmonia-device-profile-{discriminator}-");
        let profile = tempfile::Builder::new()
            .prefix(&profile_prefix)
            .suffix(".json")
            .tempfile()
            .unwrap();
        let selector = selector
            .map(|value| format!(",\"credential_selector\":\"{value}\""))
            .unwrap_or_default();
        std::fs::write(
            config.path(),
            format!(
                r#"{{"sources":{{"{component}":{{"ref":"main","candidates":[{{"kind":"git","url":"https://git.home.arpa/HOMESERVERSLTD/{component}.git"{selector}}}]}}}}}}"#
            ),
        )
        .unwrap();
        std::fs::write(
            profile.path(),
            r#"{"schema":"homeserver.device-profile.v1","source_policy":"developer"}"#,
        )
        .unwrap();
        (config, profile)
    }

    #[test]
    fn developer_source_policy_resolves_from_appliance_config_and_device_profile() {
        let (config_path, profile_path) = appliance_config_fixture(
            "developer_source_policy_resolves_from_appliance_config_and_device_profile",
            "harmonia",
            None,
        );
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "harmonia",
            "test",
            "source",
            None,
            None,
        );
        assert!(resolution.ok);
        assert_eq!(resolution.source_policy, "developer");
        assert_eq!(
            resolution.certificate_path,
            profile_path.path().display().to_string()
        );
        assert_eq!(resolution.resolution.unwrap().requested_ref, "main");
    }

    #[test]
    fn undeclared_component_is_hard_blocked() {
        let (config_path, profile_path) =
            appliance_config_fixture("undeclared_component_is_hard_blocked", "harmonia", None);
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "sbin",
            "test",
            "source",
            None,
            None,
        );
        assert_eq!(
            resolution.blocker.as_deref(),
            Some("source-component-undeclared component=sbin")
        );
    }

    #[test]
    fn valid_selector_is_carried_in_receipt_but_stripped_from_git_plan() {
        let (config_path, profile_path) = appliance_config_fixture(
            "valid_selector_is_carried_in_receipt_but_stripped_from_git_plan",
            "harmonia",
            Some("owner-forge-ssh"),
        );
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "harmonia",
            "test",
            "source",
            None,
            None,
        );
        assert_eq!(resolution.credential_selectors, vec!["owner-forge-ssh"]);
        let plan = bridge_acquisition_plan(
            &resolution.resolution.unwrap(),
            PathBuf::from("/var/lib/harmonia/source"),
            None,
        );
        assert_eq!(plan.bearer, "owner");
        assert!(plan
            .candidates
            .iter()
            .all(|candidate| candidate.credential_selector.is_none()));
    }

    #[test]
    fn invalid_selector_is_blocked() {
        let (config_path, profile_path) = appliance_config_fixture(
            "invalid_selector_is_blocked",
            "harmonia",
            Some("../secret"),
        );
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "harmonia",
            "test",
            "source",
            None,
            None,
        );
        assert_eq!(
            resolution.blocker.as_deref(),
            Some("source-credential-selector-invalid component-candidate=1")
        );
    }

    #[test]
    fn expected_commit_accepts_sha_prefixed_and_bare_artifact_refs_only() {
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let resolution = |source_policy: &str, requested_ref: String| SourceResolution {
            schema: SOURCE_RECEIPT_SCHEMA,
            source_policy: source_policy.to_string(),
            component: "harmonia".to_string(),
            requested_ref,
            candidates: vec![],
        };

        assert_eq!(
            expected_commit_for_resolution(&resolution("artifact", format!("sha-{source_sha}"))),
            Some(source_sha.to_string())
        );
        assert_eq!(
            expected_commit_for_resolution(&resolution("artifact", source_sha.to_string())),
            Some(source_sha.to_string())
        );
        assert_eq!(
            expected_commit_for_resolution(&resolution("artifact", "sha-not-a-commit".into())),
            None
        );
        assert_eq!(
            expected_commit_for_resolution(&resolution("developer", format!("sha-{source_sha}"))),
            None
        );
    }
}
