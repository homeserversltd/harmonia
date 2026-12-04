use super::Band;
use crate::tools::ladder::{LadderManifest, ProjectedRoutineChild, ValidatedStep};
use crate::ModuleExecution;
use crate::{OperationOutcome, PackageAuthority, PackageBackend, SoftwareApplyAuthorization};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn enter(enter: &mut impl FnMut(Band) -> Result<(), String>) -> Result<(), String> {
    enter(Band::InstallPackages)
}
fn string_arg<'a>(a: &'a std::collections::BTreeMap<String, Value>, n: &str) -> &'a str {
    a.get(n).and_then(Value::as_str).unwrap_or_default()
}
fn optional_string_arg<'a>(
    a: &'a std::collections::BTreeMap<String, Value>,
    n: &str,
) -> Option<&'a str> {
    a.get(n).and_then(Value::as_str)
}
fn string_array_arg(a: &std::collections::BTreeMap<String, Value>, n: &str) -> Vec<String> {
    a.get(n)
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn integer_arg(a: &std::collections::BTreeMap<String, Value>, n: &str, d: u64) -> u64 {
    a.get(n).and_then(Value::as_u64).unwrap_or(d)
}
fn resolve_path(m: &LadderManifest, p: &str) -> PathBuf {
    let p = PathBuf::from(p);
    if p.is_absolute() {
        p
    } else {
        m.base_dir.join(p)
    }
}

/// Sole chartered owner of package-family selection, authority gating, and policy.
pub(crate) fn execute_step(
    s: &ValidatedStep,
    m: &LadderManifest,
    d: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let apply = auth.is_some()
        && matches!(
            (s.tool.as_str(), s.permutation.as_str()),
            ("package", "upgrade")
                | ("package", "keyring-repair")
                | ("aur", "build-pinned")
                | ("venv", "converge")
        );
    match (s.tool.as_str(), s.permutation.as_str()) {
        ("package", p) => package_step(s, m, d, apply, pa, key, p),
        ("aur", p) => aur_step(s, m, d, apply, key, p),
        ("venv", "converge") => {
            crate::tools::venv::execute_step(&s.args, d, &s.step_id, apply, key)
        }
        _ => Err(format!(
            "install-packages-unsupported-{}-{}",
            s.tool, s.permutation
        )),
    }
}
fn package_step(
    s: &ValidatedStep,
    m: &LadderManifest,
    d: &Path,
    apply: bool,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
    p: &str,
) -> Result<OperationOutcome, String> {
    let backend = pa
        .ok_or_else(|| "profile-package-authority-missing".to_string())?
        .backend()?;
    let packages = string_array_arg(&s.args, "packages");
    let timeout = integer_arg(&s.args, "timeout_secs", 1800);
    match p {
        "check" => crate::tools::package::package_tool_for_backend(
            d, &s.step_id, "check", &packages, apply, backend, key,
        ),
        "upgrade" if !m.package_ceilings.is_empty() => crate::tools::package::package_tool_with_policy_for_backend_and_ceilings(
            d, &s.step_id, "upgrade", &[], apply, None, &[], timeout, backend, key,
            &m.package_pins, &m.package_ceilings,
        ),
        "upgrade" => crate::tools::package::package_tool_with_policy_for_backend_and_pins(
            d,
            &s.step_id,
            "upgrade",
            &[],
            apply,
            None,
            &[],
            timeout,
            backend,
            key,
            &m.package_pins,
        ),
        "keyring-repair" if backend == PackageBackend::Pacman => {
            crate::tools::package::keyring_repair_tool(
                d,
                &s.step_id,
                optional_string_arg(&s.args, "package").unwrap_or("archlinux-keyring"),
                apply,
                timeout,
                &m.package_pins,
                key,
            )
        }
        "keyring-repair" => Err("package-keyring-repair-backend-unsupported".into()),
        other => Err(format!("package-permutation-unsupported-{other}")),
    }
}
fn aur_step(
    s: &ValidatedStep,
    m: &LadderManifest,
    d: &Path,
    apply: bool,
    key: Option<&crate::atoms::r#do::InvocationKey>,
    p: &str,
) -> Result<OperationOutcome, String> {
    let package = string_arg(&s.args, "package");
    match p {
        "check" => {
            let result = crate::tools::aur::check(
                d,
                &s.step_id,
                package,
                &resolve_path(m, string_arg(&s.args, "lock")),
                optional_string_arg(&s.args, "upstream_state"),
            );
            close_aur_attest_error(&result, d, &s.step_id, "check", package)?;
            result
        }
        "build-pinned" => {
            let result = crate::tools::aur::build_pinned(
                d,
                &s.step_id,
                package,
                &resolve_path(m, string_arg(&s.args, "lock")),
                &PathBuf::from(string_arg(&s.args, "build_root")),
                optional_string_arg(&s.args, "source_dir"),
                optional_string_arg(&s.args, "builder_user"),
                integer_arg(&s.args, "timeout_secs", 3600),
                s.args
                    .get("install")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                apply,
                key,
                &m.package_pins,
            );
            close_aur_attest_error(&result, d, &s.step_id, "build-pinned", package)?;
            result
        }
        other => Err(format!("aur-permutation-unsupported-{other}")),
    }
}

fn close_aur_attest_error(
    result: &Result<OperationOutcome, String>,
    receipt_dir: &Path,
    receipt_name: &str,
    operation: &str,
    package: &str,
) -> Result<(), String> {
    if let Err(error) = result {
        crate::atoms::attest::install_aur::report_failure(
            receipt_dir,
            receipt_name,
            operation,
            package,
            error,
        )?;
    }
    Ok(())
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
            result.placements.push(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"InstallPackages","status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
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
                result.placements.push(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"InstallPackages","status":"blocked","module":manifest.id}));
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::InstallPackages);
                    continue;
                }
                break;
            }
        }
        result.operation_count += 1;
        let outcome = if step.tool == "routine" {
            crate::tools::routine::execute_routine(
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
                result.placements.push(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":"InstallPackages","status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
            }
        } else {
            let mut placement = serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"InstallPackages","status":if outcome.ok {"completed"} else {"failed"},"module":manifest.id});
            if step.tool == "package" && step.permutation == "upgrade" {
                placement["skipped"] = Value::Bool(outcome.skipped);
                // Keep this press's earlier upgrade records if a later step
                // returns an error and the band result cannot be returned.
                error_placements.push(placement.clone());
            }
            result.placements.push(placement);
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

use crate::receipts::event;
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
    events: &mut crate::receipts::EventSink,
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
            });
            state.ok = false;
            state.first_missing_signal.get_or_insert(err.clone());
            halted.insert(module_id.clone());
            if !projection.outside_set(module_id, mode_apply) { *ok = false; }
            if *first_missing_signal == "none" {
                *first_missing_signal = err.clone();
            }
            event(events, "module-rejected", false, &err)?;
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
            LoadedModule::Sidecar(_) => Err("module-sidecar-not-band-executable".to_string()),
        };
        let state = states.entry(module_id.clone()).or_insert(ModuleExecution {
            ok: true,
            changed: false,
            operation_count: 0,
            first_missing_signal: None,
            placements: Vec::new(),
        });
        match result {
            Ok(part) => {
                state.operation_count += part.operation_count;
                state.changed |= part.changed;
                state.placements.extend(part.placements);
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
                event(
                    events,
                    "module-band",
                    part.ok,
                    &format!(
                        "{} band=InstallPackages steps={}",
                        module_id, part.operation_count
                    ),
                )?;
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
                event(events, "module-rejected", false, &err)?;
            }
        }
    }
    Ok(())
}
