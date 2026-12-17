use super::Band;
use crate::tools::ladder::{LadderManifest, ProjectedRoutineChild, ValidatedStep};
use crate::ModuleExecution;
use crate::{OperationOutcome, PackageAuthority, SoftwareApplyAuthorization};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) fn enter(enter: &mut impl FnMut(Band) -> Result<(), String>) -> Result<(), String> {
    enter(Band::InstallPackages)
}
/// Compatibility dispatch until declared bands replace the legacy walk.
pub(crate) fn execute_step(
    s: &ValidatedStep,
    m: &LadderManifest,
    d: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    match (s.tool.as_str(), s.permutation.as_str()) {
        ("package", _) | ("venv", "converge") =>
            crate::bands::package_set::execute_step(s, m, d, auth, pa, key),
        ("aur", _) => crate::bands::aur_ratchet::execute_step(s, m, d, auth, key),
        _ => Err(format!(
            "install-packages-unsupported-{}-{}",
            s.tool, s.permutation
        )),
    }
}

/// Execute the complete InstallPackages band lifecycle for one projected module.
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
    error_placements: &mut Vec<Value>,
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
    for step in projected_steps {
        if step.tool == "routine" {
            let children = projected_routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            if !children
                .iter()
                .any(|child| child.band == crate::bands::Band::InstallPackages)
            {
                continue;
            }
        } else if crate::tools::routine::placement_for_step(step)?
            != crate::bands::Band::InstallPackages
        {
            continue;
        }
        if crate::bands::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"InstallPackages","status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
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
                result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"InstallPackages","status":"blocked","module":manifest.id}));
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::InstallPackages);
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
                crate::bands::Band::InstallPackages,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            match execute_step(step, manifest, module_dir, auth, pa, key) {
                Ok(outcome) => outcome,
                Err(error) => {
                    // This error is returned only after the upgrade act and its
                    // receipt were written. Other errors do not prove that the
                    // upgrade ran and must never revive an old receipt.
                    if auth.is_some() && step.tool == "package" && step.permutation == "upgrade"
                        && error == "package-act-did-not-converge" {
                        error_placements.push(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"InstallPackages","status":"error","skipped":false,"module":manifest.id}));
                    }
                    return Err(error);
                }
            }
        };
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(routine.stamps.iter().filter(|stamp| stamp.band.as_str() == Some("InstallPackages")).cloned());
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if child.band != crate::bands::Band::InstallPackages {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|r| r.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.record_placement(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":"InstallPackages","status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
            }
        } else {
            let mut placement = serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"InstallPackages","status":if outcome.ok {"completed"} else {"failed"},"module":manifest.id});
            if step.tool == "package" && step.permutation == "upgrade" {
                placement["skipped"] = Value::Bool(outcome.skipped);
                // Keep this press's earlier upgrade records if a later step
                // returns an error and the band result cannot be returned.
                error_placements.push(placement.clone());
            }
            result.record_placement(placement);
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::InstallPackages);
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

use crate::{LoadedModule, Profile, ProfileProjection, UpdateMode};
use std::collections::BTreeSet;
use std::fs::File;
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
        let mut error_placements = Vec::new();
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
                    &mut error_placements,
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
                state.placements.extend(error_placements);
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
