use super::Band;
use crate::tools::ladder::{LadderManifest, ProjectedRoutineChild, ValidatedStep};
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
use std::path::PathBuf;
pub(crate) fn enter(enter: &mut impl FnMut(Band) -> Result<(), String>) -> Result<(), String> {
    enter(Band::RatchetBinaries)
}

/// Execute the complete RatchetBinaries band lifecycle for one projected module.
/// Selection, preconditions, authority gating, failure policy, and accumulation
/// intentionally live here rather than in the ladder compatibility executor.
#[allow(clippy::too_many_arguments)]
fn band_boundary_ledger_gate_inner(
    manifest_id: &str,
    receipt_dir: &Path,
    routine: &crate::ModuleWalkState,
    projected_children: &[ProjectedRoutineChild],
    carrier: Option<&crate::atoms::r#do::transaction::RunCarrierRef>,
) -> Result<Value, String> {
    let producer = routine.children.iter().find(|r| {
        r.get("ok").and_then(Value::as_bool) == Some(true)
            && matches!(
                r.get("tool").and_then(Value::as_str),
                Some("build-crate" | "fetch-artifact")
            )
    });
    let install = routine.children.iter().find(|r| {
        r.get("ok").and_then(Value::as_bool) == Some(true)
            && r.get("name").and_then(Value::as_str) == Some("binary-install")
    });
    let producer_tool = producer.and_then(|r| r.get("tool")).and_then(Value::as_str);
    let io = install.and_then(|r| r.get("outputs"));
    let po = producer.and_then(|r| r.get("outputs"));
    let projected = projected_children
        .iter()
        .find(|c| c.name == "binary-install");
    let path = io
        .and_then(|v| v.get("installed_path").or_else(|| v.get("path")))
        .and_then(Value::as_str)
        .or_else(|| {
            po.and_then(|v| v.get("installed_path").or_else(|| v.get("path")))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            projected
                .and_then(|c| c.args.get("path"))
                .and_then(Value::as_str)
        });
    let surface =
        path.map(|p| crate::known_good_ledger::installed_surface(manifest_id, Path::new(p)));
    let producer_sha = po
        .and_then(|v| v.get("sha256").or_else(|| v.get("artifact_sha256")))
        .and_then(Value::as_str);
    let install_sha = io.and_then(|v| v.get("sha256")).and_then(Value::as_str);
    let battery = vec![
        producer_tool.unwrap_or("artifact-producer").to_string(),
        "binary-install".to_string(),
        "installed-sha256-readback".to_string(),
    ];
    let ledger_root = crate::known_good_ledger::integration_root(receipt_dir);
    let mut pointer_from = None;
    let mut movement_surface = None;
    let result = match (producer, install, path, producer_sha, install_sha) {
        (Some(_), Some(_), Some(_), Some(producer_sha), Some(install_sha))
            if producer_sha != install_sha =>
        {
            Err("producer-install-digest-mismatch".to_string())
        }
        (Some(_), Some(_), Some(path), Some(expected_sha), Some(_)) => {
            crate::known_good_ledger::prove_installed_state(
                surface.as_deref().unwrap(),
                Path::new(path),
                Some(expected_sha),
                None,
                battery.clone(),
                true,
                receipt_dir,
            )
            .and_then(|p| {
                let ledger_surface = surface.as_deref().unwrap();
                let prepared = crate::known_good_ledger::prepare_pointer_move(&ledger_root, p)?;
                let movement = prepared.movement().map(|(from, to)| (from.map(str::to_owned), to.to_owned()));
                let mut journaled = false;
                if let Some((from, to)) = &movement {
                    journaled = crate::atoms::r#do::ritual::begin_shadow_pointer_move(
                        &ledger_root, ledger_surface, from.as_deref(), to,
                    )?;
                    if let Some(carrier) = carrier {
                        let mut run = carrier.borrow_mut();
                        let entry = run.known_good_pointer_moves.entry(ledger_surface.to_owned())
                            .or_insert_with(|| crate::known_good_ledger::KnownGoodPointerMovement {
                                from: from.clone(), to: from.clone(), pending: None,
                            });
                        entry.pending = Some(to.clone());
                    } else if journaled {
                        return Err("known-good-pointer-rollback-carrier-absent".into());
                    }
                }
                let receipt = prepared.advance(&ledger_root)?;
                if let Some((from, to)) = movement {
                    if receipt.converged {
                        if journaled {
                            crate::atoms::r#do::ritual::commit_shadow_pointer_move(&ledger_root, ledger_surface, &to)?;
                        }
                        if let Some(carrier) = carrier {
                            let mut run = carrier.borrow_mut();
                            run.rung_promoted.push(to.clone());
                            if let Some(entry) = run.known_good_pointer_moves.get_mut(ledger_surface) {
                                entry.to = Some(to.clone());
                                entry.pending = None;
                            }
                        }
                    }
                    pointer_from = Some(from);
                    movement_surface = Some(ledger_surface.to_owned());
                }
                Ok(receipt)
            })
        }
        _ => Err(if producer.is_none() {
            "artifact-producer-missing"
        } else if install.is_none() {
            "binary-install-missing"
        } else if producer_sha.is_none() || install_sha.is_none() {
            "producer-install-digest-unobservable"
        } else {
            "installed-path-unobservable"
        }
        .to_string()),
    };
    match result {
        Ok(r) => {
            let mut value = serde_json::to_value(&r).map_err(|e| e.to_string())?;
            if r.pointer_moved {
                value["surface"] = serde_json::json!(movement_surface
                    .ok_or("known-good-pointer-movement-surface-missing")?);
                value["pointer_from"] = serde_json::to_value(pointer_from.flatten())
                    .map_err(|error| error.to_string())?;
                value["pointer_to"] = serde_json::json!(r
                    .rung_identity
                    .as_deref()
                    .ok_or("known-good-pointer-movement-target-missing")?);
            }
            Ok(value)
        }
        Err(error) => serde_json::to_value(crate::known_good_ledger::refusal_receipt(
            &crate::known_good_ledger::integration_root(receipt_dir),
            surface.as_deref().unwrap_or(manifest_id),
            None,
            None,
            battery,
            &error,
            false,
            &receipt_dir.to_string_lossy(),
        )?)
        .map_err(|e| e.to_string()),
    }
}

#[cfg(test)]
fn band_boundary_ledger_gate(
    manifest_id: &str,
    receipt_dir: &Path,
    routine: &crate::ModuleWalkState,
    projected_children: &[ProjectedRoutineChild],
) -> Result<Value, String> {
    band_boundary_ledger_gate_inner(manifest_id, receipt_dir, routine, projected_children, None)
}

pub(crate) fn execute_manifest_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::tools::files::InvocationKey>,
    mode_apply: bool,
    routine_states: &mut BTreeMap<String, crate::ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut crate::bands::HaltedSteps,
    carrier: Option<&crate::atoms::r#do::transaction::RunCarrierRef>,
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
                .any(|child| child.band == crate::bands::Band::RatchetBinaries)
            {
                continue;
            }
        } else if crate::tools::routine::placement_for_step(step)?
            != crate::bands::Band::RatchetBinaries
        {
            continue;
        }
        if crate::bands::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"RatchetBinaries","status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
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
                result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"RatchetBinaries","status":"blocked","module":manifest.id}));
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::RatchetBinaries);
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
                crate::bands::Band::RatchetBinaries,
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
        let mut module_artifact_debt = false;
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(routine.stamps.iter().filter(|stamp| stamp.band.as_str() == Some("RatchetBinaries")).cloned());
            module_artifact_debt = routine.children.iter().any(|child| {
                child
                    .get("module_artifact_exhaustion_debt")
                    .and_then(Value::as_bool)
                    == Some(true)
            });
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if child.band != crate::bands::Band::RatchetBinaries {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|r| r.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.record_placement(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":"RatchetBinaries","status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
            }
        } else {
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"RatchetBinaries","status":if outcome.ok {"completed"} else {"failed"},"module":manifest.id}));
        }
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
        }
        // Promote only after the successful producer and binary-install receipts.
        if step.tool == "routine" && mode_apply {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            let exhaustion_debt = routine.children.iter().find(|child| {
                child
                    .get("module_artifact_exhaustion_debt")
                    .and_then(Value::as_bool)
                    == Some(true)
            });
            let known_good = if let Some(debt) = exhaustion_debt {
                serde_json::json!({
                    "ok": false,
                    "converged": false,
                    "skipped": true,
                    "reason": "module-artifact-release-exhaustion",
                    "module_artifact_debt": debt.get("debt"),
                })
            } else {
                band_boundary_ledger_gate_inner(
                    &manifest.id,
                    &module_dir.join(&step.step_id),
                    routine,
                    projected_routines
                        .get(&step.step_id)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]),
                    carrier,
                )?
            };
            if known_good.get("converged").and_then(Value::as_bool) != Some(true)
                && exhaustion_debt.is_none()
            {
                result.ok = false;
                result
                    .first_missing_signal
                    .get_or_insert_with(|| "known-good-ledger-refused".to_string());
            }
            result.record_placement(serde_json::json!({"routine":step.step_id,"known_good":known_good,"module":manifest.id}));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::RatchetBinaries);
            }
            if step.on_failure == crate::tools::ladder::OnFailure::Stop
                && manifest.isolation.as_deref() != Some("per-step")
            {
                break;
            }
        }
        if module_artifact_debt {
            break;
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
    carrier: Option<&crate::atoms::r#do::transaction::RunCarrierRef>,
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
                    carrier,
                )
            }
        };
        let module_artifact_debt_signal = routines.get(module_id).and_then(|routine_states| {
            routine_states
                .values()
                .flat_map(|routine| routine.children.iter())
                .find(|child| {
                    child
                        .get("module_artifact_exhaustion_debt")
                        .and_then(Value::as_bool)
                        == Some(true)
                })
                .and_then(|child| {
                    child
                        .pointer("/debt/first_missing_signal")
                        .and_then(Value::as_str)
                })
                .map(str::to_owned)
        });
        if module_artifact_debt_signal.is_some() {
            halted.insert(module_id.clone());
        }
        let state = states.entry(module_id.clone()).or_insert(ModuleExecution {
            ok: true,
            changed: false,
            operation_count: 0,
            first_missing_signal: None,
            placements: Vec::new(),
            stamps: Vec::new(),
        });
        if let Some(signal) = module_artifact_debt_signal {
            state.first_missing_signal.get_or_insert(signal.clone());
            if *first_missing_signal == "none" {
                *first_missing_signal = signal;
            }
        }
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
    let permutation = requested_permutation
        .and_then(|name| contract.permutation(name))
        .or_else(|| contract.permutations.first())
        .ok_or_else(|| format!("routine-tool-no-permutation-{tool}"))?;
    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    let name = tool.to_string();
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

fn select_fetch_artifact_output(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn skipped_fetch_artifact_selects_valid_staged_destination_over_stale_installed_binary() {
        let root = std::env::temp_dir().join(format!(
            "harmonia-fetch-artifact-output-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let destination = root.join("staged");
        let installed = root.join("installed");
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        fs::write(
            &destination,
            format!("caduceus.liveness.v1{source_sha}:image"),
        )
        .unwrap();
        fs::write(&installed, "caduceus.liveness.v1stale-source-sha:image").unwrap();
        let args = BTreeMap::from([
            (
                "destination".into(),
                Value::String(destination.to_string_lossy().into_owned()),
            ),
            (
                "installed_binary".into(),
                Value::String(installed.to_string_lossy().into_owned()),
            ),
            ("source_build_sha".into(), Value::String(source_sha.into())),
        ]);
        let outcome = crate::OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: "fetch-artifact-current".into(),
            command: None,
        };
        assert_eq!(
            select_fetch_artifact_output(&outcome, &args),
            Value::String(destination.to_string_lossy().into_owned())
        );
        let planned = crate::OperationOutcome {
            message: "fetch-artifact-planned".into(),
            ..outcome
        };
        assert_eq!(
            select_fetch_artifact_output(&planned, &args),
            Value::String(installed.to_string_lossy().into_owned())
        );
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn fetched_release_bytes_that_drift_from_bound_digest_refuse() {
        let root = tempfile::tempdir().unwrap();
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let bytes = format!("fixture.liveness.v1{source_sha}-release").into_bytes();
        let actual_digest = crate::atoms::file_sha256(&bytes);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let manifest = serde_json::json!({
            "schema":"estate.artifact.manifest.v1",
            "component":"fixture",
            "source_sha":source_sha,
            "target":"x86_64",
            "sha256":actual_digest,
            "built_at":"now",
            "pipeline_url":"https://ci"
        })
        .to_string()
        .into_bytes();
        let server = thread::spawn(move || {
            for (path, body) in [
                (
                    format!("/fixture/{source_sha}/manifest.json"),
                    manifest,
                ),
                (format!("/fixture/{source_sha}/fixture"), bytes),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap();
                assert!(String::from_utf8_lossy(&request[..n]).starts_with(&format!("GET {path} ")));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let installed = root.path().join("installed");
        let destination = root.path().join("destination");
        let args = BTreeMap::from([
            ("component".into(), Value::String("fixture".into())),
            (
                "registry_base".into(),
                Value::String(format!("http://{address}")),
            ),
            ("source_build_sha".into(), Value::String(source_sha.into())),
            ("artifact_name".into(), Value::String("fixture".into())),
            ("destination".into(), Value::String(destination.to_string_lossy().into())),
            ("installed_binary".into(), Value::String(installed.to_string_lossy().into())),
            ("expected_digest".into(), Value::String("0".repeat(64))),
        ]);
        let manifest: LadderManifest = serde_json::from_str(include_str!(
            "../../../profiles/homeconsole/modules/arcadia-gui-runtime/manifest.json"
        ))
        .unwrap();
        let result = execute_routine_child(
            "fetch-artifact",
            Some("fetch"),
            &args,
            &manifest,
            &root.path().join("receipts"),
            true,
            Some(&crate::atoms::r#do::InvocationKey::for_apply()),
        );
        server.join().unwrap();
        assert_eq!(result.unwrap_err(), "xenia-digest-drift");
        assert!(destination.is_file());
    }

    #[test]
    fn lowered_real_manifest_build_child_resolves_pull_context_and_quiets_install() {
        let root = std::env::temp_dir().join(format!(
            "harmonia-ratchet-lowered-child-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("source");
        let installed = root.join("installed");
        fs::create_dir_all(source.join("target/release")).unwrap();
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let built = root.join("built");
        let image = format!("fixture:{source_sha}:image");
        fs::write(&installed, &image).unwrap();
        fs::write(&built, &image).unwrap();

        // Keep the real module's lowering and child declarations, changing only
        // its filesystem endpoints so the production routine can run in a
        // hermetic fixture.
        let mut manifest: LadderManifest = serde_json::from_str(include_str!(
            "../../../profiles/homeconsole/modules/arcadia-gui-runtime/manifest.json"
        ))
        .expect("real manifest parses");
        let service = manifest
            .ladder
            .iter_mut()
            .find(|step| step.tool == "service-runtime")
            .expect("real service-runtime declaration");
        service.args.insert(
            "source_dir".into(),
            Value::String(source.to_string_lossy().into_owned()),
        );
        service.args.insert(
            "install_bin".into(),
            Value::String(installed.to_string_lossy().into_owned()),
        );
        crate::bands::restart_services::lower_service_runtime_steps(&mut manifest);
        crate::bands::backfill_files::lower_service_runtime_steps(&mut manifest)
            .expect("real manifest lowers");

        let validated =
            crate::tools::ladder::validate_ladder(&manifest).expect("valid lowered manifest");
        let routine_step = validated
            .iter()
            .find(|step| step.tool == "routine" && step.permutation == "execute")
            .expect("lowered routine");
        let projected = crate::tools::routine::project_manifest_routines(&manifest, &validated)
            .expect("production routine projection");
        let children = projected
            .get(&routine_step.step_id)
            .expect("projected children");
        let build = children
            .iter()
            .find(|child| child.name == "build" && child.tool == "build-crate")
            .expect("lowered build child");
        assert_eq!(
            build.args.get("source_build_sha"),
            Some(&serde_json::json!({"from":"pull-repo.resolved_commit"}))
        );
        assert_eq!(
            build.args.get("installed_binary").and_then(Value::as_str),
            Some(installed.to_string_lossy().as_ref())
        );
        let environment = build
            .args
            .get("environment")
            .and_then(Value::as_object)
            .unwrap();
        assert_eq!(
            environment.get("ARCADIA_BUILD_SHA"),
            Some(&serde_json::json!({"from":"pull-repo.resolved_commit"}))
        );

        let routine_dir = root.join("receipts").join(&routine_step.step_id);
        let mut states = std::collections::BTreeMap::new();
        let state = crate::ModuleWalkState {
            context: [
                (
                    "pull-repo.path".into(),
                    Value::String(source.to_string_lossy().into_owned()),
                ),
                (
                    "pull-repo.resolved_commit".into(),
                    Value::String(source_sha.into()),
                ),
            ]
            .into_iter()
            .collect(),
            children: vec![serde_json::json!({
                "name":"pull-repo", "tool":"pull-repo", "state":"completed",
                "ok":true, "changed":false, "outputs":{
                    "path":source, "resolved_commit":source_sha
                }
            })],
            stamps: Vec::new(),
            blocked_by: None,
            ok: true,
            changed: false,
            first_missing_signal: None,
        };
        states.insert(routine_step.step_id.clone(), state);
        let outcome = crate::tools::routine::execute_routine(
            routine_step,
            &manifest,
            &root.join("receipts"),
            None,
            None,
            true,
            None,
            Some(&mut states),
            crate::bands::Band::RatchetBinaries,
            children,
        )
        .expect("production routine execution");
        assert!(outcome.ok);
        assert!(!outcome.changed);

        let routine = states.get(&routine_step.step_id).unwrap();
        let build_receipt = routine
            .children
            .iter()
            .find(|receipt| receipt.get("name").and_then(Value::as_str) == Some("build"))
            .unwrap();
        assert_eq!(build_receipt.get("changed"), Some(&Value::Bool(false)));
        assert!(
            crate::bands::restart_services::binary_content_matches(&built, &installed).unwrap()
        );
        let probe = build_receipt
            .get("outputs")
            .and_then(|v| v.get("probe"))
            .unwrap();
        assert_eq!(
            probe.get("source_build_sha").and_then(Value::as_str),
            Some(source_sha)
        );
        assert_eq!(
            probe.get("installed_binary").and_then(Value::as_str),
            Some(installed.to_string_lossy().as_ref())
        );
        assert_eq!(probe.get("identity_matches"), Some(&Value::Bool(true)));
        assert_eq!(probe.get("observed_sha_present"), Some(&Value::Bool(true)));
        assert_eq!(probe.get("artifact_present"), Some(&Value::Bool(true)));
        assert_eq!(probe.get("error"), Some(&Value::Null));
        assert_eq!(
            serde_json::from_slice::<Value>(
                &fs::read(routine_dir.join("build/build-probe.json")).unwrap()
            )
            .unwrap(),
            *probe
        );

        let aggregate: Value = serde_json::from_slice(
            &fs::read(
                root.join("receipts")
                    .join(format!("{}.routine.json", routine_step.step_id)),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(aggregate.get("ok"), Some(&Value::Bool(true)));
        assert_eq!(aggregate.get("changed"), Some(&Value::Bool(false)));
        let canary = aggregate.get("artifact_head_divergence_canary").unwrap();
        assert_eq!(
            canary.get("schema").and_then(Value::as_str),
            Some("harmonia.artifact_head_divergence_canary.v1")
        );
        assert_eq!(
            canary.get("head_commit").and_then(Value::as_str),
            Some(source_sha)
        );
        assert_eq!(
            canary.get("blessed_commit").and_then(Value::as_str),
            Some(source_sha)
        );
        assert_eq!(canary.get("diverged"), Some(&Value::Bool(false)));
        assert_eq!(
            canary.get("source_policy").and_then(Value::as_str),
            Some("artifact")
        );

        let install = children
            .iter()
            .find(|child| child.name == "binary-install")
            .unwrap();
        assert_eq!(
            install.args.get("source_path"),
            Some(&serde_json::json!({"from":"build.artifact"}))
        );
        let restart = children
            .iter()
            .find(|child| child.name == "service-restart")
            .unwrap();
        assert_eq!(
            restart.args.get("service").and_then(Value::as_str),
            Some("arcadia.service")
        );
        assert_eq!(
            crate::bands::restart_services::service_runtime_material_gates("restart", false, false),
            (false, false)
        );
        assert!(
            !crate::bands::restart_services::service_runtime_material_gates(
                "restart", false, false
            )
            .0
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn lowered_developer_fetch_child_skips_artifact_and_preserves_source_wiring() {
        let root = std::env::temp_dir().join(format!(
            "harmonia-ratchet-developer-fetch-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("source");
        let installed = root.join("installed");
        fs::create_dir_all(&source).unwrap();
        let manifest: LadderManifest = serde_json::from_str(include_str!(
            "../../../profiles/homeserver/modules/caduceus/manifest.json"
        ))
        .unwrap();
        let mut manifest = manifest;
        let service = manifest
            .ladder
            .iter_mut()
            .find(|step| step.tool == "service-runtime")
            .unwrap();
        service.args.insert(
            "source_dir".into(),
            Value::String(source.to_string_lossy().into_owned()),
        );
        service.args.insert(
            "install_bin".into(),
            Value::String(installed.to_string_lossy().into_owned()),
        );
        crate::bands::restart_services::lower_service_runtime_steps(&mut manifest);
        crate::bands::backfill_files::lower_service_runtime_steps(&mut manifest).unwrap();
        let validated = crate::tools::ladder::validate_ladder(&manifest).unwrap();
        let routine_step = validated
            .iter()
            .find(|step| step.tool == "routine" && step.permutation == "execute")
            .unwrap();
        let projected =
            crate::tools::routine::project_manifest_routines(&manifest, &validated).unwrap();
        let all_children = projected.get(&routine_step.step_id).unwrap();
        let build = all_children
            .iter()
            .find(|child| child.name == "build" && child.tool == "fetch-artifact")
            .unwrap();
        assert_eq!(
            build.args.get("source_policy"),
            Some(&serde_json::json!({"from":"pull-repo.source_policy","default":"artifact"}))
        );
        assert_eq!(
            build.args.get("source_build_sha"),
            Some(&serde_json::json!({"from":"pull-repo.resolved_commit"}))
        );
        let children: Vec<_> = all_children
            .iter()
            .filter(|child| child.name == "pull-repo" || child.name == "build")
            .cloned()
            .collect();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let mut states = BTreeMap::new();
        states.insert(routine_step.step_id.clone(), crate::ModuleWalkState {
            context: [
                ("pull-repo.path".into(), Value::String(source.to_string_lossy().into_owned())),
                ("pull-repo.resolved_commit".into(), Value::String(sha.into())),
                ("pull-repo.source_policy".into(), Value::String("developer".into())),
            ]
            .into_iter()
            .collect(),
            children: vec![serde_json::json!({"name":"pull-repo","tool":"pull-repo","state":"completed","ok":true,"changed":false,"outputs":{"path":source,"resolved_commit":sha,"source_policy":"developer"}})],
            stamps: Vec::new(),
            blocked_by: None,
            ok: true,
            changed: false,
            first_missing_signal: None,
        });
        let outcome = crate::tools::routine::execute_routine(
            routine_step,
            &manifest,
            &root.join("receipts"),
            None,
            None,
            true,
            None,
            Some(&mut states),
            crate::bands::Band::RatchetBinaries,
            &children,
        )
        .unwrap();
        assert!(outcome.ok);
        assert!(!outcome.changed);
        let state = states.get(&routine_step.step_id).unwrap();
        let receipt = state
            .children
            .iter()
            .find(|r| r.get("name").and_then(Value::as_str) == Some("build"))
            .unwrap();
        assert_eq!(receipt.get("ok"), Some(&Value::Bool(true)));
        assert_eq!(receipt.get("changed"), Some(&Value::Bool(false)));
        assert_eq!(
            receipt.get("message").and_then(Value::as_str),
            Some("fetch-artifact skipped source_policy=developer")
        );
        assert_eq!(
            receipt.pointer("/outputs/source_policy"),
            Some(&Value::String("developer".into()))
        );
        assert!(!installed.exists());
        assert!(!source.join("target/harmonia-registry/caduceus").exists());
        assert_eq!(
            build.args.get("source_build_sha"),
            Some(&serde_json::json!({"from":"pull-repo.resolved_commit"}))
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn artifact_fetch_child_has_no_developer_policy_output_or_message() {
        let root = std::env::temp_dir().join(format!(
            "harmonia-ratchet-artifact-fetch-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let installed = root.join("installed");
        let sha = "0123456789abcdef0123456789abcdef01234567";
        fs::create_dir_all(&root).unwrap();
        fs::write(&installed, format!("caduceus.liveness.v1{sha}")).unwrap();
        let manifest: LadderManifest = serde_json::from_str(include_str!(
            "../../../profiles/homeserver/modules/caduceus/manifest.json"
        ))
        .unwrap();
        let args = [
            ("component".into(), Value::String("caduceus".into())),
            (
                "registry_base".into(),
                Value::String("https://invalid.test".into()),
            ),
            ("source_build_sha".into(), Value::String(sha.into())),
            ("artifact_name".into(), Value::String("caduceus".into())),
            (
                "destination".into(),
                Value::String(root.join("artifact").to_string_lossy().into_owned()),
            ),
            (
                "installed_binary".into(),
                Value::String(installed.to_string_lossy().into_owned()),
            ),
        ]
        .into_iter()
        .collect();
        let (outcome, outputs) = execute_routine_child(
            "fetch-artifact",
            Some("fetch"),
            &args,
            &manifest,
            &root.join("receipts"),
            false,
            None,
        )
        .unwrap();
        assert!(outcome.ok);
        assert!(!outcome.changed);
        assert_eq!(outcome.message, "fetch-artifact-current");
        assert!(!outcome.message.contains("source_policy"));
        assert!(!outputs.contains_key("source_policy"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_source_sha_writes_probe_before_fallback_error_without_mutation() {
        let root = std::env::temp_dir().join(format!(
            "harmonia-ratchet-invalid-probe-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let cwd = root.join("source");
        fs::create_dir_all(&cwd).unwrap();
        let installed = root.join("installed");
        let artifact = root.join("artifact");
        let receipt_dir = root.join("receipts");
        let source_build_sha = "unresolved-source-sha";
        let args = [
            (
                "cwd".into(),
                Value::String(cwd.to_string_lossy().into_owned()),
            ),
            (
                "source_build_sha".into(),
                Value::String(source_build_sha.into()),
            ),
            (
                "installed_binary".into(),
                Value::String(installed.to_string_lossy().into_owned()),
            ),
            (
                "artifact".into(),
                Value::String(artifact.to_string_lossy().into_owned()),
            ),
            ("environment".into(), Value::Object(serde_json::Map::new())),
        ]
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
        let manifest: LadderManifest = serde_json::from_str(include_str!(
            "../../../profiles/homeconsole/modules/arcadia-gui-runtime/manifest.json"
        ))
        .expect("real manifest parses");

        let result = execute_routine_child(
            "build-crate",
            None,
            &args,
            &manifest,
            &receipt_dir,
            true,
            None,
        );
        assert!(!installed.exists());
        assert!(!artifact.exists());

        let probe: Value =
            serde_json::from_slice(&fs::read(receipt_dir.join("build-probe.json")).unwrap())
                .unwrap();
        assert_eq!(probe.get("identity_matches"), Some(&Value::Bool(false)));
        assert_eq!(probe.get("observed_sha_present"), Some(&Value::Bool(false)));
        assert_eq!(probe.get("artifact_present"), Some(&Value::Bool(false)));
        assert_eq!(
            probe.get("error"),
            Some(&Value::String(
                "build-crate-source-build-sha-invalid".into()
            ))
        );
        assert_eq!(
            result.expect_err("invalid source SHA must stop fallback before mutation"),
            "build-crate-source-build-sha-invalid"
        );
        assert_eq!(
            probe.get("source_build_sha").and_then(Value::as_str),
            Some(source_build_sha)
        );
        assert_eq!(
            probe.get("installed_binary").and_then(Value::as_str),
            Some(installed.to_string_lossy().as_ref())
        );
        let _ = fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod ledger_gate_tests {
    use super::*;
    use std::fs;

    fn state(producer: &str, path: &Path, sha: &str) -> crate::ModuleWalkState {
        crate::ModuleWalkState {
            context: BTreeMap::new(),
            children: vec![
                serde_json::json!({"name":"build","tool":producer,"ok":true,"changed":true,"outputs":{"sha256":sha}}),
                serde_json::json!({"name":"binary-install","tool":"place-file","ok":true,"changed":true,"outputs":{"installed_path":path,"sha256":sha}}),
            ],
            stamps: Vec::new(),
            blocked_by: None,
            ok: true,
            changed: true,
            first_missing_signal: None,
        }
    }

    #[test]
    fn successful_installed_digest_match_promotes_current() {
        let root = tempfile::tempdir().unwrap();
        let installed = root.path().join("bin");
        fs::write(&installed, b"proved").unwrap();
        let sha = crate::known_good_ledger::sha256_file(&installed).unwrap();
        let routine = state("build-crate", &installed, &sha);
        let receipt =
            band_boundary_ledger_gate("engine", &root.path().join("receipts"), &routine, &[])
                .unwrap();
        assert_eq!(
            receipt.get("pointer_state").and_then(Value::as_str),
            Some("moved")
        );
        assert!(receipt.get("converged").and_then(Value::as_bool).unwrap());
        let aggregate_ref = receipt
            .get("aggregate_receipt_ref")
            .and_then(Value::as_str)
            .unwrap();
        let aggregate: Value = serde_json::from_slice(&fs::read(aggregate_ref).unwrap()).unwrap();
        assert_eq!(
            aggregate.get("schema").and_then(Value::as_str),
            Some("harmonia.known_good.aggregate_proof.v1")
        );
        assert_eq!(
            aggregate.get("surface").and_then(Value::as_str),
            Some(crate::known_good_ledger::installed_surface("engine", &installed).as_str())
        );
        assert_eq!(
            aggregate.get("installed_path").and_then(Value::as_str),
            Some(installed.to_string_lossy().as_ref())
        );
        assert_eq!(
            aggregate.get("installed_sha").and_then(Value::as_str),
            Some(sha.as_str())
        );
        assert_eq!(
            aggregate.get("converged").and_then(Value::as_bool),
            Some(true)
        );
        assert!(crate::known_good_ledger::read_current(
            &root.path().join("receipts/known-good"),
            &crate::known_good_ledger::installed_surface("engine", &installed)
        )
        .unwrap()
        .is_some());
    }

    #[test]
    fn installed_digest_mismatch_refuses_and_preserves_prior_current() {
        let root = tempfile::tempdir().unwrap();
        let installed = root.path().join("bin");
        fs::write(&installed, b"prior").unwrap();
        let sha = crate::known_good_ledger::sha256_file(&installed).unwrap();
        let surface = crate::known_good_ledger::installed_surface("engine", &installed);
        let proof = crate::known_good_ledger::prove_installed_state(
            &surface,
            &installed,
            Some(&sha),
            None,
            vec![
                "build-crate".into(),
                "binary-install".into(),
                "installed-sha256-readback".into(),
            ],
            true,
            root.path(),
        )
        .unwrap();
        crate::known_good_ledger::append_and_move(&root.path().join("receipts/known-good"), proof)
            .unwrap();
        let before = crate::known_good_ledger::read_current(
            &root.path().join("receipts/known-good"),
            &surface,
        )
        .unwrap()
        .unwrap();
        let routine = state("fetch-artifact", &installed, "bad-digest");
        let receipt =
            band_boundary_ledger_gate("engine", &root.path().join("receipts"), &routine, &[])
                .unwrap();
        assert_eq!(
            receipt.get("converged").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            receipt.get("pointer_state").and_then(Value::as_str),
            Some("still")
        );
        assert_eq!(
            crate::known_good_ledger::read_current(
                &root.path().join("receipts/known-good"),
                &surface
            )
            .unwrap()
            .unwrap(),
            before
        );
    }
}
