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

fn string_arg<'a>(args: &'a BTreeMap<String, Value>, name: &str) -> &'a str {
    args.get(name).and_then(Value::as_str).unwrap_or("")
}
fn optional_string_arg<'a>(args: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    args.get(name).and_then(Value::as_str)
}

fn is_sbin_source_sync(step: &ValidatedStep, manifest: &LadderManifest) -> bool {
    manifest.id == "sbin"
        && step.step_id == "sbin-source-sync"
        && string_arg(&step.args, "component") == "sbin"
}

fn is_documentation_source_sync(step: &ValidatedStep, manifest: &LadderManifest) -> bool {
    manifest.id == "documentation"
        && step.step_id == "documentation-source-sync"
        && step.tool == "git-artifact"
        && step.permutation == "sync"
        && string_arg(&step.args, "component") == "documentation"
}

fn path_is_git_checkout(destination_path: &Path, bearer: &str) -> bool {
    let Ok(destination) = destination_path.canonicalize() else {
        return false;
    };
    if !destination.is_dir() {
        return false;
    }
    let Some(cwd) = destination_path.to_str() else {
        return false;
    };
    let request = tools::git_artifact::Request::new(
        None,
        destination_path.to_path_buf(),
        String::new(),
        String::new(),
    )
    .with_bearer(bearer.to_string())
    .with_safe_directory(destination_path.to_path_buf());
    let top_level = crate::atoms::ask::pull_repo::git_observe(
        &request,
        &["rev-parse", "--show-toplevel"],
        Some(cwd),
    );
    top_level.ok
        && Path::new(top_level.stdout.trim())
            .canonicalize()
            .is_ok_and(|resolved| resolved == destination)
}

fn destination_is_git_checkout(plan: &tools::git_artifact::SourcePlan) -> bool {
    path_is_git_checkout(&plan.destination, &plan.bearer)
}

fn sbin_prerequisite_refusals(
    manifest: &LadderManifest,
    projected_steps: &[ValidatedStep],
) -> Vec<(String, String)> {
    if manifest.id != "sbin" {
        return Vec::new();
    }
    let source_step = projected_steps
        .iter()
        .find(|step| is_sbin_source_sync(step, manifest));
    let mut refusals = Vec::new();

    if let Some(source_step) = source_step {
        let source_path = optional_string_arg(&source_step.args, "path")
            .or_else(|| optional_string_arg(&source_step.args, "source_dir"))
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from);
        match source_path {
            Some(path) if path_is_git_checkout(&path, "owner") => {}
            Some(path) => refusals.push((
                source_step.step_id.clone(),
                format!("sbin-source-checkout-required {}", path.display()),
            )),
            None => refusals.push((
                source_step.step_id.clone(),
                "sbin-source-checkout-required path-missing".into(),
            )),
        }
    } else {
        refusals.push((
            "sbin-source-sync".into(),
            "sbin-source-checkout-required step-missing".into(),
        ));
    }

    let venv_step = projected_steps
        .iter()
        .find(|step| step.step_id == "caduceus-venv-converge" && step.tool == "venv");
    let venv_path = venv_step
        .and_then(|step| optional_string_arg(&step.args, "venv"))
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    match venv_path {
        Some(path) => {
            if let Err(refusal) = crate::atoms::ask::build_venv::validate_installed_venv(&path) {
                refusals.push(("caduceus-venv-converge".into(), refusal));
            }
        }
        None => refusals.push((
            "caduceus-venv-converge".into(),
            "sbin-venv-absent-or-invalid path-missing".into(),
        )),
    }

    let shelf_step = projected_steps.iter().find(|step| {
        step.step_id == "sbin-source-shelf-sweep"
            && step.tool == "files"
            && step.permutation == "source-shelf-sweep"
    });
    let shelf_path = shelf_step
        .and_then(|step| optional_string_arg(&step.args, "target_shelf"))
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    match shelf_path {
        Some(path) => {
            if let Err(refusal) =
                crate::atoms::r#do::write_file::source_shelf::validate_sbin_installed_target_shelf(&path)
            {
                refusals.push(("sbin-source-shelf-sweep".into(), refusal));
            }
        }
        None => refusals.push((
            "sbin-source-shelf-sweep".into(),
            "sbin-source-shelf-birth-install-required path-missing".into(),
        )),
    }

    refusals
}

pub(crate) fn execute_git_artifact_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let source_plan = routine_source_plan(step, manifest)?;
    let checkout_signal = if is_sbin_source_sync(step, manifest) {
        Some("sbin-source-checkout-required")
    } else if is_documentation_source_sync(step, manifest) {
        Some("documentation-source-checkout-required")
    } else {
        None
    };
    let missing_checkout =
        checkout_signal.filter(|_| !destination_is_git_checkout(&source_plan));
    let outcome = if let Some(signal) = missing_checkout {
        tools::git_artifact::SourceOutcome {
            ok: false,
            changed: false,
            receipt: tools::git_artifact::SourceReceipt {
                attempts: Vec::new(),
                served_index: None,
                resolved_commit: None,
                promotion: signal.to_string(),
            },
        }
    } else if apply {
        crate::pull_repo::acquire_source(&source_plan, invocation)
    } else {
        tools::git_artifact::SourceOutcome {
            ok: true,
            changed: false,
            receipt: tools::git_artifact::SourceReceipt {
                attempts: Vec::new(),
                served_index: None,
                resolved_commit: None,
                promotion: "planned source acquisition".to_string(),
            },
        }
    };
    let command = source_outcome_command(&outcome);
    crate::write_tool_receipt(
        module_dir,
        &step.step_id,
        "git-artifact",
        "sync",
        &OperationOutcome {
            ok: outcome.ok,
            changed: outcome.changed,
            skipped: !apply,
            message: outcome.receipt.promotion.clone(),
            command: Some(command.clone()),
        },
    )?;
    crate::atoms::attest::pull_repo::write_receipts_with_truth(
        module_dir, &step.step_id, &outcome.receipt, &command, outcome.ok, outcome.changed,
    )?;
    Ok(OperationOutcome {
        ok: outcome.ok,
        changed: outcome.changed,
        skipped: !apply,
        message: outcome.receipt.promotion,
        command: Some(command),
    })
}

fn routine_source_plan_with_blessed_ref(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<(tools::git_artifact::SourcePlan, Option<String>), String> {
    let component = string_arg(&step.args, "component");
    if component.trim().is_empty() {
        return Err(format!(
            "source-component-missing module={} step_id={}",
            manifest.id, step.step_id
        ));
    }
    let destination = optional_string_arg(&step.args, "path")
        .or_else(|| optional_string_arg(&step.args, "source_dir"))
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "source-destination-missing module={} step_id={}",
                manifest.id, step.step_id
            )
        })?;
    let certificate = crate::device_profile_certificate_path();
    let config = appliance_config_path();
    let config_resolution = crate::bands::pull_source::resolve_source(
        crate::bands::pull_source::SourceAuthority::ApplianceConfig {
            config_path: &config,
            profile_path: &certificate,
        },
        component,
        &manifest.id,
        &step.step_id,
        None,
        None,
    );
    // Carry the exact validated value from this receipt before resolution is
    // reduced to the acquisition plan. Do not re-read or infer it later.
    let blessed_ref = config_resolution.blessed_ref.clone();
    if let Some(blocker) = config_resolution.blocker {
        return Err(format!(
            "source-resolution-blocked module={} step_id={} component={} blocker={blocker}",
            manifest.id, step.step_id, component
        ));
    }
    let resolution = config_resolution.resolution.ok_or_else(|| {
        format!(
            "source-resolution-blocked module={} step_id={} component={} blocker=source-resolution-plan-missing",
            manifest.id, step.step_id, component
        )
    })?;
    let expected_commit = expected_commit_for_resolution(&resolution);
    let plan = crate::bands::pull_source::bridge_acquisition_plan(
        &resolution,
        PathBuf::from(destination),
        expected_commit,
    );
    Ok((plan, blessed_ref))
}

pub(crate) fn routine_source_plan(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<tools::git_artifact::SourcePlan, String> {
    routine_source_plan_with_blessed_ref(step, manifest).map(|(plan, _)| plan)
}

pub(crate) fn execute_source(
    plan: &tools::git_artifact::SourcePlan,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> tools::git_artifact::SourceOutcome {
    if apply {
        return crate::pull_repo::acquire_source(plan, invocation);
    }
    if let Some(outcome) = crate::pull_repo::observe_source(plan) {
        return outcome;
    }
    let local = crate::atoms::ask::pull_repo::source_head(&plan.destination, &plan.bearer);
    let resolved_commit = local
        .ok
        .then(|| local.stdout.trim().to_string())
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    tools::git_artifact::SourceOutcome {
        ok: true,
        changed: false,
        receipt: tools::git_artifact::SourceReceipt {
            attempts: Vec::new(),
            served_index: None,
            resolved_commit,
            promotion: "planned source acquisition".into(),
        },
    }
}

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

fn expected_commit_for_resolution(resolution: &SourceResolution) -> Option<String> {
    if let Some(source_sha) = crate::atoms::ask::collective_stamp::target_sha(&resolution.component) {
        return Some(source_sha);
    }
    if resolution.source_policy == "developer" {
        return None;
    }
    if resolution.source_policy == "artifact" {
        crate::tools::git_artifact::source_sha_from_release_tag(&resolution.requested_ref)
            .map(str::to_owned)
    } else {
        None
    }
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

fn routine_source_outputs(
    plan: &tools::git_artifact::SourcePlan,
    outcome: &tools::git_artifact::SourceOutcome,
    blessed_ref: Option<&str>,
) -> BTreeMap<String, serde_json::Value> {
    let mut out: BTreeMap<String, serde_json::Value> = [
        ("path".into(), serde_json::json!(plan.destination)),
        ("changed".into(), serde_json::json!(outcome.changed)),
        ("source_reference".into(), serde_json::json!(plan.reference)),
        ("source_remote".into(), serde_json::json!(plan.reference)),
    ]
    .into_iter()
    .collect();
    if plan.source_policy == "developer" {
        out.insert("source_policy".into(), serde_json::json!("developer"));
    }
    // Preserve receipt provenance in the executed child context.
    if let Some(blessed_ref) = blessed_ref {
        out.insert("blessed_ref".into(), serde_json::json!(blessed_ref));
    }
    if let Some(commit) = outcome.receipt.resolved_commit.clone() {
        out.insert("resolved_commit".into(), serde_json::json!(commit));
    }
    out
}

pub(crate) fn source_outcome_command(outcome: &tools::git_artifact::SourceOutcome) -> CmdResult {
    CmdResult {
        ok: outcome.ok,
        code: if outcome.ok { 0 } else { 1 },
        stdout: outcome.receipt.promotion.clone(),
        stderr: if outcome.ok {
            String::new()
        } else {
            outcome.receipt.promotion.clone()
        },
    }
}

pub(crate) fn execute_routine_child(
    tool: &str,
    requested_permutation: Option<&str>,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
    manifest: &crate::tools::ladder::LadderManifest,
    receipt_dir: &std::path::Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<
    (
        crate::OperationOutcome,
        std::collections::BTreeMap<String, serde_json::Value>,
    ),
    String,
> {
    let contract =
        crate::tools::get(tool).ok_or_else(|| format!("routine-tool-not-found-{tool}"))?;
    let permutation = requested_permutation
        .and_then(|name| contract.permutation(name))
        .or_else(|| contract.permutations.first())
        .ok_or_else(|| format!("routine-tool-no-permutation-{tool}"))?;
    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    let name = tool.to_string();
    match tool {
        "pull-repo" => {
            if args.get("authority").and_then(Value::as_str) == Some("xenia-entry") {
                let entry_id = args
                    .get("entry_id")
                    .and_then(Value::as_str)
                    .ok_or("xenia-entry-id-missing")?;
                let entry = args.get("entry").ok_or("xenia-entry-missing")?;
                let artifact_name = args
                    .get("artifact_name")
                    .and_then(Value::as_str)
                    .unwrap_or(entry_id);
                let resolution = resolve_source(
                    SourceAuthority::XeniaEntry { entry_id, entry },
                    entry_id,
                    &manifest.id,
                    &name,
                    args.get("schema_base").and_then(Value::as_str),
                    Some(XeniaReleaseProbe {
                        forge_base: crate::atoms::ask::fetch_artifact::DEFAULT_FORGE_API_ROOT,
                        artifact_name,
                        profile: None,
                    }),
                );
                if let Some(blocker) = resolution.blocker.clone() {
                    return Err(blocker);
                }
                let resolved = resolution
                    .resolved_revision
                    .clone()
                    .ok_or("xenia-resolved-revision-missing")?;
                let digest = resolution.digest.clone().ok_or("xenia-digest-missing")?;
                let mut outputs = BTreeMap::from([
                    (
                        "path".into(),
                        json!(args.get("path").and_then(Value::as_str)),
                    ),
                    (
                        "source_reference".into(),
                        json!(entry.pointer("/source/ref").and_then(Value::as_str)),
                    ),
                    (
                        "source_remote".into(),
                        json!(entry
                            .pointer("/source/release_repo")
                            .and_then(Value::as_str)),
                    ),
                    ("resolved_commit".into(), json!(resolved)),
                    (
                        "resolved_revision".into(),
                        json!(resolution.resolved_revision),
                    ),
                    ("digest".into(), json!(digest)),
                    ("release_tag".into(), json!(resolution.selected_release_tag)),
                    (
                        "version".into(),
                        resolution.version.clone().unwrap_or(Value::Null),
                    ),
                    ("road".into(), json!("artifact")),
                    ("digest_supplier".into(), json!("release")),
                    ("authority".into(), json!("xenia-entry")),
                    ("entry_id".into(), json!(entry_id)),
                    ("entry".into(), entry.clone()),
                    ("source_policy".into(), json!("artifact")),
                    ("changed".into(), json!(false)),
                ]);
                outputs.insert("source".into(), json!(if resolution.selected_candidate_url.is_some() { "candidate" } else { "forge" }));
                outputs.insert("candidate_url".into(), json!(resolution.selected_candidate_url));
                return Ok((
                    OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: false,
                        message: "xenia-source-resolved".into(),
                        command: None,
                    },
                    outputs,
                ));
            }
            let step = crate::tools::ladder::ValidatedStep {
                step_id: name.clone(),
                tool: tool.into(),
                permutation: permutation.name.into(),
                args: args.clone(),
                on_failure: crate::tools::ladder::OnFailure::Stop,
            };
            let (plan, blessed_ref) =
                crate::bands::pull_source::routine_source_plan_with_blessed_ref(&step, manifest)?;
            let o = crate::bands::pull_source::execute_source(&plan, apply, invocation);
            let out = routine_source_outputs(&plan, &o, blessed_ref.as_deref());
            let result = OperationOutcome {
                ok: o.ok,
                changed: o.changed,
                skipped: !apply,
                message: o.receipt.promotion.clone(),
                command: None,
            };
            crate::write_json(
                &receipt_dir.join(format!("{name}.json")),
                &serde_json::json!({"schema":"harmonia.routine_tool.receipt.v1","ok":o.ok,"changed":o.changed,"skipped":!apply,"promotion":o.receipt.promotion}),
            )?;
            crate::pull_repo::attest_source(&receipt_dir.join("pull-repo"), &o)?;
            Ok((result, out))
        }
        _ => Err(format!("routine-tool-not-summonable-{tool}")),
    }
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
