use super::{Band, HaltedSteps, CANONICAL_INTENT_BANDS};
use crate::bands::report_home::RunState;
use crate::bands::stage_profile::ProfileProjection;
use crate::module_dispatch::{ModuleExecution, ModuleWalkState};
use crate::tools::ladder::{LadderManifest, ProjectedRoutineChild, ValidatedStep};
use crate::{LoadedModule, OperationOutcome, Profile, UpdateMode};
use crate::bands::config_propose::ConfigActiveLaneGuard;
use crate::bands::band_for_step as placement_for_step;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

fn empty_execution() -> ModuleExecution {
    ModuleExecution {
        ok: true,
        changed: false,
        operation_count: 0,
        first_missing_signal: None,
        failure_summary: None,
        failure_detail: None,
        placements: Vec::new(),
        stamps: Vec::new(),
    }
}

// Single-module callers retain their bounded operations when formerly distinct
// placements share an archetype.
fn selected_single_tool(tool: &str, permutation: &str, managed_actions: bool) -> bool {
    matches!((tool, permutation),
        ("ask", "path-exists") | ("artifact-lock", "verify") | ("health", "probe")
        | ("staff", "ask" | "propose") | ("command", "capture" | "propose" | "act")
        | ("files", "json-key-proposal") | ("grub", "apply-theme")
        | ("hermes-appearance", "offer"))
        || (managed_actions && matches!((tool, permutation),
            ("place-file", "place") | ("backfill-file", "backfill")
            | ("files", "rename-lanes" | "managed-files" | "metadata" | "converge"
                | "compile-fragments" | "hotfix-file-backfill" | "remove" | "directory-sync"
                | "validated-sudoers-converge" | "source-shelf-sweep" | "executable-present"
                | "symlink-converge" | "validated-symlink" | "validated-file-symlink")))
}

/// Return declared intent placements in manifest order. Repeated placements
/// are meaningful: a routine can leave and revisit a band.
pub(crate) fn declared_bands_for_intent(
    steps: &[ValidatedStep],
    routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
) -> Result<Vec<Band>, String> {
    let mut declared = Vec::new();
    for step in steps {
        if step.tool == "routine" {
            let children = routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            for child in children {
                let band = child.band;
                if CANONICAL_INTENT_BANDS.contains(&band) {
                    declared.push(band);
                }
            }
        } else {
            let band = placement_for_step(step)?;
            if CANONICAL_INTENT_BANDS.contains(&band) {
                declared.push(band);
            }
        }
    }
    Ok(declared)
}

#[allow(clippy::too_many_arguments)]
pub(crate) struct IntentWalk<'a, 'mode> {
    pub(crate) profile: &'a Profile,
    pub(crate) module_root: &'a Path,
    pub(crate) receipt_dir: &'a Path,
    pub(crate) mode: &'a UpdateMode<'mode>,
    pub(crate) projection: &'a ProfileProjection,
    pub(crate) disabled_modules: &'a BTreeSet<String>,
    pub(crate) context: Option<&'a crate::bands::transaction::RunContext>,
    pub(crate) active_lane: Option<&'a str>,
    pub(crate) stop_on_stage_error: bool,
    pub(crate) carrier: Option<&'a crate::bands::transaction::RunCarrierRef>,
    pub(crate) state: &'a mut RunState,
    pub(crate) halted_modules: &'a mut BTreeSet<String>,
    pub(crate) halted_steps: &'a mut HaltedSteps,
    pub(crate) halt_origins: &'a mut BTreeMap<String, String>,
    pub(crate) routine_states: &'a mut BTreeMap<String, BTreeMap<String, ModuleWalkState>>,
}

impl<'a, 'mode> IntentWalk<'a, 'mode> {
    /// Walk selected intent placements without changing declaration order.
    pub(crate) fn execute_intent(&mut self, stage_filter: Option<&[Band]>, managed_actions: bool) -> Result<(), String> {
        let module_ids = self.profile.modules.clone();
        let observe_full_profile = stage_filter.is_none() && !self.mode.is_software_apply();
        let selected = |band: Band| {
            CANONICAL_INTENT_BANDS.contains(&band)
                && stage_filter.is_none_or(|filter| filter.contains(&band))
                // The full observe walk never mints or retires proposals.
                && (!observe_full_profile || band != Band::ConfigPropose)
        };
        let first_selected = CANONICAL_INTENT_BANDS
            .iter()
            .copied()
            .find(|band| selected(*band));
        self.state.module_count = self.profile.modules.len();
        let Some(first_selected) = first_selected else {
            return Ok(());
        };

        let mut declared_by_module = BTreeMap::<String, Vec<Band>>::new();
        let mut declaration_errors = BTreeMap::<String, String>::new();
        let mut projection_errors = BTreeMap::<String, String>::new();
        for module_id in &module_ids {
            if let Some(projected) = self.projection.modules.get(module_id) {
                match declared_bands_for_intent(&projected.steps, &projected.routines) {
                    Ok(bands) => { declared_by_module.insert(module_id.clone(), bands); }
                    Err(error) => { declaration_errors.insert(module_id.clone(), error); }
                }
            } else {
                let error = self.projection.errors.get(module_id).cloned()
                    .unwrap_or_else(|| format!("module-not-in-projection-{module_id}"));
                projection_errors.insert(module_id.clone(), error);
            }
        }

        let mut first_error = None;
        for module_id in &module_ids {
            if self.disabled_modules.contains(module_id)
                || self.projection.authority_excluded.contains(module_id) { continue; }
            let error = declaration_errors.get(module_id).or_else(|| projection_errors.get(module_id));
            let Some(error) = error else { continue };
            let declaration_failed = declaration_errors.contains_key(module_id);
            let execution = self.state.module_states.entry(module_id.clone()).or_insert_with(empty_execution);
            execution.ok = false;
            execution.first_missing_signal.get_or_insert_with(|| error.clone());
            execution.record_failure(
                ModuleExecution::failure_summary_for_signal(error),
                format!("signal={error}"),
            );
            execution.record_placement(serde_json::json!({
                "module": module_id, "band": format!("{first_selected:?}"),
                "status": "failed", "ok": false, "changed": false, "failure": error,
            }));
            self.halted_modules.insert(module_id.clone());
            self.halt_origins.entry(module_id.clone()).or_insert_with(|| format!("{first_selected:?}"));
            if declaration_failed || !self.projection.outside_set(module_id, self.mode.is_software_apply()) {
                self.state.ok = false;
            }
            self.state.outside_module_failure |= declaration_failed;
            if self.state.first_missing_signal == "none" { self.state.first_missing_signal = error.clone(); }
            self.state.band_failures.push(serde_json::json!({
                "band": format!("{first_selected:?}"), "status": "failed", "failure": error, "module": module_id,
            }));
            if declaration_failed { first_error.get_or_insert_with(|| error.clone()); }
        }

        let mut held_modules = BTreeSet::new();
        let mut hold_failed_modules = BTreeSet::new();
        let mut _hold_guards = Vec::new();
        if self.mode.is_software_apply() && !self.stop_on_stage_error {
            for module_id in &module_ids {
                if self.halted_modules.contains(module_id) { continue; }
                let Some(projected) = self.projection.modules.get(module_id) else { continue };
                let LoadedModule::Ladder(manifest) = &projected.loaded;
                let Some(scope) = manifest.hold_scope.as_deref() else { continue };
                match crate::atoms::r#do::transaction::convergence_lock::try_acquire_module_hold(scope) {
                    Ok(crate::atoms::r#do::transaction::convergence_lock::ModuleHoldAcquisition::Held) => {
                        self.state.module_states.insert(module_id.clone(), ModuleExecution::held(module_id, scope));
                        self.state.operation_count += 1;
                        held_modules.insert(module_id.clone());
                    }
                    Ok(crate::atoms::r#do::transaction::convergence_lock::ModuleHoldAcquisition::Acquired(guard)) => _hold_guards.push(guard),
                    Err(error) => {
                        let mut execution = empty_execution();
                        execution.ok = false;
                        execution.first_missing_signal = Some(error.clone());
                        execution.record_failure(
                            ModuleExecution::failure_summary_for_signal(&error),
                            format!("signal={error}"),
                        );
                        self.state.module_states.insert(module_id.clone(), execution);
                        self.state.ok = false;
                        if self.state.first_missing_signal == "none" { self.state.first_missing_signal = error; }
                        hold_failed_modules.insert(module_id.clone());
                    }
                }
            }
        }

        // The full profile walk checks declared birth prerequisites. The
        // single-module entry points did not run that profile prelude.
        let mut birth_refusals_by_module = BTreeMap::<String, Vec<(String, String)>>::new();
        if self.mode.is_software_apply() && !self.stop_on_stage_error {
            for module_id in &module_ids {
                if self.disabled_modules.contains(module_id)
                    || self.halted_modules.contains(module_id)
                    || held_modules.contains(module_id) || hold_failed_modules.contains(module_id)
                    || self.projection.authority_excluded.contains(module_id) { continue; }
                let Some(projected) = self.projection.modules.get(module_id) else { continue };
                if !crate::bands::service_runtime::source_steps::has_birth_prerequisites(&projected.steps) { continue; }
                let refusals = crate::bands::service_runtime::source_steps::birth_prerequisite_refusals(&projected.steps);
                if !refusals.is_empty() { birth_refusals_by_module.insert(module_id.clone(), refusals); }
            }
        }
        for module_id in &module_ids {
            let Some(refusals) = birth_refusals_by_module.get(module_id) else { continue };
            let module_dir = self.receipt_dir.join("modules").join(module_id);
            if let Err(error) = crate::atoms::attest::prepare_receipt_parent(&module_dir) {
                self.record_dispatch_error(module_id, first_selected, &error, &mut first_error);
                self.halted_modules.insert(module_id.clone());
                self.halt_origins.entry(module_id.clone()).or_insert_with(|| format!("{first_selected:?}"));
                if self.stop_on_stage_error { return Err(error); }
                continue;
            }
            let Some(projected) = self.projection.modules.get(module_id) else { continue };
            let mut execution = self.state.module_states.remove(module_id).unwrap_or_else(empty_execution);
            execution.ok = false;
            execution.operation_count += 1;
            let mut first_refusal_band = None;
            for (step_id, message) in refusals {
                let band = projected.steps.iter().find(|step| step.step_id == *step_id)
                    .and_then(|step| placement_for_step(step).ok())
                    .filter(|band| CANONICAL_INTENT_BANDS.contains(band))
                    .unwrap_or(first_selected);
                first_refusal_band.get_or_insert(band);
                let signal = format!("step_id={step_id} defect={message}");
                execution.first_missing_signal.get_or_insert_with(|| signal.clone());
                execution.record_failure(
                    format!("Birth prerequisite for step '{step_id}' was not met."),
                    format!("signal={signal}; message={message}"),
                );
                execution.record_placement(serde_json::json!({
                    "step_id": format!("{step_id}#birth-prerequisite"), "tool": "birth-prerequisite",
                    "permutation": "observe", "band": format!("{band:?}"), "status": "blocked",
                    "ok": false, "changed": false, "message": message, "module": module_id,
                    "precondition_for": step_id,
                }));
                if self.state.first_missing_signal == "none" { self.state.first_missing_signal = signal; }
            }
            let origin_band = first_refusal_band.unwrap_or(first_selected);
            self.halt_origins.entry(module_id.clone()).or_insert_with(|| format!("{origin_band:?}"));
            for step in &projected.steps {
                super::halt_step(self.halted_steps, module_id, &step.step_id, origin_band);
            }
            let LoadedModule::Ladder(manifest) = &projected.loaded;
            if manifest.isolation.as_deref() != Some("per-step") {
                self.halted_modules.insert(module_id.clone());
            }
            self.state.operation_count += 1;
            if !self.projection.outside_set(module_id, true) { self.state.ok = false; }
            self.state.module_states.insert(module_id.clone(), execution);
        }

        // Validate managed-file targets before a module's first selected act.
        let mut managed_file_errors = BTreeMap::<String, String>::new();
        for module_id in &module_ids {
            if self.disabled_modules.contains(module_id) || held_modules.contains(module_id)
                || hold_failed_modules.contains(module_id) || self.halted_modules.contains(module_id)
                || !declared_by_module.get(module_id).is_some_and(|bands| bands.contains(&Band::ManagedFiles))
                || !selected(Band::ManagedFiles) { continue; }
            let Some(projected) = self.projection.modules.get(module_id).cloned() else { continue };
            let LoadedModule::Ladder(manifest) = &projected.loaded;
            let steps = projected.steps.iter().filter(|step| step.tool == "routine"
                || stage_filter.is_none() || selected_single_tool(&step.tool, &step.permutation, managed_actions))
                .cloned().collect::<Vec<_>>();
            let routines = projected.routines.iter().map(|(id, children)| (id.clone(),
                children.iter().filter(|child| stage_filter.is_none()
                    || selected_single_tool(&child.tool, &child.permutation, managed_actions))
                    .cloned().collect::<Vec<_>>())).collect::<BTreeMap<_, _>>();
            if let Err(error) = crate::bands::managed_files::preflight_file_targets(
                manifest, &steps, &routines, Some(Band::ManagedFiles),
            ) {
                managed_file_errors.insert(module_id.clone(), error.clone());
                self.record_dispatch_error(module_id, Band::ManagedFiles, &error, &mut first_error);
                if manifest.isolation.as_deref() != Some("per-step") {
                    self.halted_modules.insert(module_id.clone());
                    self.halt_origins.entry(module_id.clone()).or_insert_with(|| format!("{:?}", Band::ManagedFiles));
                }
            }
        }

        for module_id in &module_ids {
            if self.disabled_modules.contains(module_id) || held_modules.contains(module_id)
                || hold_failed_modules.contains(module_id) || self.projection.authority_excluded.contains(module_id) { continue; }
            let Some(projected) = self.projection.modules.get(module_id).cloned() else { continue };
            if declaration_errors.contains_key(module_id) || projection_errors.contains_key(module_id) { continue; }
            let LoadedModule::Ladder(manifest) = &projected.loaded;
            let module_dir = self.receipt_dir.join("modules").join(module_id);
            let per_step_isolation = manifest.isolation.as_deref() == Some("per-step");
            let mut execution = self.state.module_states.remove(module_id).unwrap_or_else(empty_execution);
            let mut blocked_bands = Vec::<Band>::new();
            let mut blocked_step_receipts = Vec::<(String, Band)>::new();
            let mut module_changed_before_walk = execution.changed;
            if managed_file_errors.contains_key(module_id) && !per_step_isolation {
                self.state.module_states.insert(module_id.clone(), execution);
                continue;
            }
            let _shadow_module = (!self.stop_on_stage_error)
                .then(|| crate::atoms::r#do::ritual::scope_shadow_module(&manifest.id));
            // Reinsert the module state before propagating any fallible operation.
            let mut current_band = first_selected;
            let walk_result = (|| -> Result<(), String> {
            let mut stopped = false;
            let mut receipt_parent_ready = false;
            let mut pending_band_failure: Option<Band> = None;
            for step in &projected.steps {
                if stopped { break; }
                if step.tool == "routine" {
                    let children = projected.routines.get(&step.step_id).ok_or_else(|| "routine-step-missing".to_string())?;
                    let mut cursor = 0;
                    while cursor < children.len() {
                        let band = children[cursor].band;
                        if !selected(band) { cursor += 1; continue; }
                        let begin = cursor;
                        cursor += 1;
                        while cursor < children.len() && children[cursor].band == band { cursor += 1; }
                        let segment = children[begin..cursor].iter().filter(|child| stage_filter.is_none()
                            || selected_single_tool(&child.tool, &child.permutation, managed_actions))
                            .cloned().collect::<Vec<_>>();
                        if segment.is_empty() { continue; }
                        current_band = band;
                        if pending_band_failure.is_some_and(|failed_band| failed_band != band) {
                            self.halted_modules.insert(module_id.clone());
                            self.halt_origins.entry(module_id.clone()).or_insert_with(||
                                format!("{:?}", pending_band_failure.unwrap_or(band)));
                        }
                        if self.halted_modules.contains(module_id) {
                            self.record_module_blocked(&mut execution, module_id, band, &mut blocked_bands);
                            if let Some(origin) = self.halted_steps.get(&(module_id.clone(), step.step_id.clone())) {
                                let key = (step.step_id.clone(), band);
                                if !blocked_step_receipts.contains(&key) {
                                    self.record_step_blocked(&mut execution, module_id, step, band, origin);
                                    blocked_step_receipts.push(key);
                                }
                            }
                            continue;
                        }
                        if let Some(origin) = self.halted_steps.get(&(module_id.clone(), step.step_id.clone())) {
                            let key = (step.step_id.clone(), band);
                            if !blocked_step_receipts.contains(&key) {
                                self.record_step_blocked(&mut execution, module_id, step, band, origin);
                                blocked_step_receipts.push(key);
                            }
                            continue;
                        }
                        if band == Band::ManagedFiles && managed_file_errors.contains_key(module_id) { continue; }
                        if !receipt_parent_ready {
                            crate::atoms::attest::prepare_receipt_parent(&module_dir)?;
                            receipt_parent_ready = true;
                        }
                        let prefix = children[..cursor].iter().filter(|child| stage_filter.is_none()
                            || selected_single_tool(&child.tool, &child.permutation, managed_actions))
                            .cloned().collect::<Vec<_>>();
                        let result = self.execute_routine_segment(
                            module_id, manifest, step, &prefix, &segment, band, &module_dir, &mut execution,
                        );
                        let routine_execution = match result {
                            Ok(routine_execution) => routine_execution,
                            Err(error) => {
                                if self.stop_on_stage_error {
                                    return Err(error);
                                }
                                self.record_execution_failure(module_id, &mut execution, band, &error, per_step_isolation, false, true, &mut first_error);
                                if per_step_isolation {
                                    super::halt_step(self.halted_steps, module_id, &step.step_id, band);
                                } else {
                                    stopped = true;
                                }
                                continue;
                            }
                        };
                        let exhaustion_debt = routine_execution.module_artifact_exhaustion;
                        let outcome = routine_execution.outcome;
                        if let Some(debt) = exhaustion_debt.as_ref() {
                            let signal = debt
                                .receipt
                                .get("first_missing_signal")
                                .and_then(Value::as_str)
                                .unwrap_or("module-artifact-candidates-exhausted")
                                .to_owned();
                            execution.ok = false;
                            execution.first_missing_signal.get_or_insert_with(|| signal.clone());
                            execution.record_failure(
                                ModuleExecution::failure_summary_for_signal(&signal),
                                format!("signal={signal}"),
                            );
                            self.halted_modules.insert(module_id.clone());
                            self.halt_origins.entry(module_id.clone()).or_insert_with(|| format!("{band:?}"));
                            if self.state.first_missing_signal == "none" { self.state.first_missing_signal = signal; }
                        } else if !outcome.ok {
                            let defer_module_halt = !per_step_isolation
                                && step.on_failure == crate::tools::ladder::OnFailure::ContinueOptional;
                            let signal = format!("step_id={} defect={}", step.step_id, outcome.message);
                            self.record_execution_failure(
                                module_id,
                                &mut execution,
                                band,
                                &signal,
                                per_step_isolation || defer_module_halt,
                                false,
                                false,
                                &mut first_error,
                            );
                            if defer_module_halt {
                                pending_band_failure = Some(band);
                            } else if per_step_isolation {
                                super::halt_step(self.halted_steps, module_id, &step.step_id, band);
                            }
                        }
                        if self.mode.is_software_apply() {
                            let routine = self.routine_states.get(module_id).and_then(|states| states.get(&step.step_id))
                                .ok_or_else(|| "routine-state-missing".to_string())?;
                            let binary_install_in_segment = segment.iter().any(|child| child.name == "binary-install");
                            let known_good = if let Some(debt) = exhaustion_debt.as_ref() {
                                Some(serde_json::json!({"ok":false,"converged":false,"skipped":true,
                                    "reason":"module-artifact-release-exhaustion","module_artifact_debt":debt.receipt.clone()}))
                            } else if binary_install_in_segment {
                                Some(band_boundary_ledger_gate_inner(
                                    &manifest.id, &module_dir.join(&step.step_id), routine, children,
                                    self.carrier.or_else(|| self.context.map(|context| &context.carrier)),
                                )?)
                            } else {
                                None
                            };
                            if let Some(known_good) = known_good {
                                if known_good.get("converged").and_then(Value::as_bool) != Some(true)
                                    && exhaustion_debt.is_none()
                                {
                                    self.record_execution_failure(module_id, &mut execution, band, "known-good-ledger-refused",
                                        per_step_isolation, true, false, &mut first_error);
                                }
                                execution.record_placement(serde_json::json!({
                                    "routine":step.step_id,"known_good":known_good,"module":manifest.id,
                                }));
                            }
                        }
                        // Do not finalize Beam at the preceding SystemdUnits segment
                        // when this routine owes a staff-socket identity readback.
                        let staff_socket_proof = children.iter().any(|child| {
                            child.name == "health-proof" && child.tool == "check-health"
                                && child.args.get("staff_socket").and_then(Value::as_bool) == Some(true)
                        });
                        let beam_proof_boundary = if staff_socket_proof {
                            segment.iter().any(|child| child.name == "health-proof" && child.tool == "check-health")
                                && self.routine_states.get(module_id).and_then(|states| states.get(&step.step_id))
                                    .is_some_and(|state| state.context.get("service-restart.changed").and_then(Value::as_bool) == Some(true))
                        } else {
                            segment.iter().any(|child| child.name == "service-restart" && child.tool == "systemd")
                        };
                        if manifest.beam_convergence && outcome.ok && beam_proof_boundary {
                            if let Some(pending) = self.projection.beam_finalization.as_ref() {
                                if let Err(error) = crate::bands::service_runtime::finalize_installed_state_proof(pending) {
                                    if self.stop_on_stage_error {
                                        return Err(error);
                                    }
                                    self.record_execution_failure(module_id, &mut execution, band, &error,
                                        per_step_isolation, false, true, &mut first_error);
                                    if per_step_isolation {
                                        super::halt_step(self.halted_steps, module_id, &step.step_id, band);
                                    } else {
                                        stopped = true;
                                    }
                                }
                            }
                        }
                        module_changed_before_walk |= execution.changed;
                        if !per_step_isolation && self.halted_modules.contains(module_id) { stopped = true; }
                    }
                    continue;
                }

                let band = placement_for_step(step)?;
                if !selected(band) { continue; }
                if stage_filter.is_some() && !selected_single_tool(&step.tool, &step.permutation, managed_actions) { continue; }
                current_band = band;
                if pending_band_failure.is_some_and(|failed_band| failed_band != band) {
                    self.halted_modules.insert(module_id.clone());
                    self.halt_origins.entry(module_id.clone()).or_insert_with(||
                        format!("{:?}", pending_band_failure.unwrap_or(band)));
                }
                if self.halted_modules.contains(module_id) {
                    self.record_module_blocked(&mut execution, module_id, band, &mut blocked_bands);
                    if let Some(origin) = self.halted_steps.get(&(module_id.clone(), step.step_id.clone())) {
                        let key = (step.step_id.clone(), band);
                        if !blocked_step_receipts.contains(&key) {
                            self.record_step_blocked(&mut execution, module_id, step, band, origin);
                            blocked_step_receipts.push(key);
                        }
                    }
                    continue;
                }
                if let Some(origin) = self.halted_steps.get(&(module_id.clone(), step.step_id.clone())) {
                    let key = (step.step_id.clone(), band);
                    if !blocked_step_receipts.contains(&key) {
                        self.record_step_blocked(&mut execution, module_id, step, band, origin);
                        blocked_step_receipts.push(key);
                    }
                    continue;
                }
                if band == Band::ManagedFiles && managed_file_errors.contains_key(module_id) { continue; }
                if !receipt_parent_ready {
                    crate::atoms::attest::prepare_receipt_parent(&module_dir)?;
                    receipt_parent_ready = true;
                }
                if step.tool == "staff" && self.caduceus_restart_proof_failed() {
                    let signal = "staff-blocked-by-caduceus-restart-proof";
                    self.record_step_blocked(&mut execution, module_id, step, band, signal);
                    self.record_execution_failure(module_id, &mut execution, band, signal,
                        per_step_isolation, false, false, &mut first_error);
                    if per_step_isolation { super::halt_step(self.halted_steps, module_id, &step.step_id, band); }
                    else { stopped = true; }
                    continue;
                }
                let precondition = crate::tools::routine::command_precondition(&step.args)?;
                if let Some(precondition) = precondition {
                    execution.operation_count += 1;
                    self.state.operation_count += 1;
                    let probe = crate::bands::routine::execute_command_precondition(step, &precondition, manifest, &module_dir)?;
                    execution.record_placement(serde_json::json!({
                        "step_id":format!("{}#precondition",step.step_id),"tool":step.tool,"permutation":step.permutation,
                        "band":format!("{band:?}"),"status":if probe.ok {"completed"} else {"blocked"},
                        "ok":probe.ok,"changed":probe.changed,"skipped":probe.skipped,"message":probe.message,
                        "command":probe.command,"module":manifest.id,"precondition_for":step.step_id,
                    }));
                    if !probe.ok {
                        let detail = probe.command.as_ref().map(|command| format!("exit_code={}", command.code))
                            .unwrap_or_else(|| probe.message.clone());
                        let signal = format!("step_id={} state=blocked probe_error={detail}", step.step_id);
                        execution.record_outcome_failure(
                            format!("Command precondition for step '{}' failed.", step.step_id),
                            &probe,
                        );
                        self.record_execution_failure(module_id, &mut execution, band, &signal,
                            per_step_isolation, false, false, &mut first_error);
                        if per_step_isolation { super::halt_step(self.halted_steps, module_id, &step.step_id, band); }
                        else { stopped = true; }
                        continue;
                    }
                }
                let prior_placements = execution.placements.clone();
                let upgraded = if step.tool == "systemd" && step.permutation == "restart" {
                    crate::atoms::systemd::matching_upgrades(step, &module_dir, &prior_placements)
                } else { None };
                let material = upgraded
                    .as_ref()
                    .map_or(module_changed_before_walk || execution.changed, |items| !items.is_empty());
                let source_module_dir = crate::bands::stage_profile::resolve_module_dir(self.module_root, module_id)?;
                let _config_lane = (band == Band::ConfigPropose).then(|| ConfigActiveLaneGuard::enter(
                    self.active_lane.or_else(|| self.context.map(|context| context.face.as_str())),
                ));
                execution.operation_count += 1;
                self.state.operation_count += 1;
                let result = crate::bands::routine::execute_validated_step_with_source(
                    step, manifest, &module_dir, &source_module_dir, self.mode.software_authorization(),
                    self.profile.package_authority.as_ref(), material, self.mode.invocation(),
                    self.active_lane.or_else(|| self.context.map(|context| context.face.as_str())),
                );
                let outcome = match result {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        if self.mode.software_authorization().is_some() && step.tool == "package"
                            && step.permutation == "upgrade" && error == "package-act-did-not-converge" {
                            execution.record_placement(serde_json::json!({
                                "step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,
                                "band":format!("{band:?}"),"status":"error","skipped":false,"module":manifest.id,
                            }));
                        }
                        if self.stop_on_stage_error {
                            return Err(error);
                        }
                        self.record_execution_failure(module_id, &mut execution, band, &error,
                            per_step_isolation, false, true, &mut first_error);
                        if per_step_isolation { super::halt_step(self.halted_steps, module_id, &step.step_id, band); }
                        else { stopped = true; }
                        continue;
                    }
                };
                if let Some(items) = upgraded {
                    crate::atoms::attest::change_unit::augment_comparison_receipt(
                        &module_dir,
                        &step.step_id,
                        serde_json::json!({
                            "upgrade_step": step.args.get("upgrade_step"),
                            "matching_upgraded_packages": items,
                        }),
                    )?;
                }
                let condition_skip = outcome.ok && !outcome.changed && outcome.skipped
                    && outcome.message == "systemd-unit-condition-unmet";
                let own_service_skip = step.tool == "xenia-runtime" && step.permutation == "skip" && outcome.ok && outcome.skipped;
                let household_plan = step.tool == "household-time" && outcome.ok && outcome.skipped;
                let mut placement = serde_json::json!({
                    "step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":format!("{band:?}"),
                    "status":if household_plan {"planned"} else if condition_skip || own_service_skip
                        || (band == Band::ConfigPropose && outcome.skipped) {"skipped"}
                        else if outcome.ok {"completed"} else {"failed"},
                    "ok":outcome.ok,"changed":outcome.changed,"skipped":outcome.skipped,"message":outcome.message,
                    "command":outcome.command,"module":manifest.id,
                });
                if household_plan {
                    placement["skipped"] = Value::Bool(true);
                    placement["message"] = serde_json::json!(
                        outcome.command.as_ref().map(|command| command.stdout.as_str()).unwrap_or(&outcome.message)
                    );
                }
                if own_service_skip { placement["reason"] = serde_json::json!("own-service"); }
                if step.tool == "xenia-runtime" && step.permutation == "refusal" {
                    placement["reason"] = step.args.get("reason").cloned().unwrap_or(Value::Null);
                    placement["ok"] = Value::Bool(false);
                    placement["changed"] = Value::Bool(false);
                }
                if condition_skip {
                    placement["reason"] = serde_json::json!("systemd-unit-condition-unmet");
                    placement["evidence"] = crate::bands::service_runtime::service_steps::condition_skip_placement_evidence(&module_dir, &step.step_id)?;
                }
                execution.record_placement(placement);
                execution.changed |= outcome.changed;
                if !outcome.ok {
                    let defer_module_halt = !per_step_isolation
                        && step.on_failure == crate::tools::ladder::OnFailure::ContinueOptional;
                    let signal = format!("step_id={} defect={}", step.step_id, outcome.message);
                    execution.record_outcome_failure(
                        format!("Step '{}' ({} {}) failed.", step.step_id, step.tool, step.permutation),
                        &outcome,
                    );
                    self.record_execution_failure(
                        module_id,
                        &mut execution,
                        band,
                        &signal,
                        per_step_isolation || defer_module_halt,
                        false,
                        false,
                        &mut first_error,
                    );
                    if defer_module_halt {
                        pending_band_failure = Some(band);
                    } else if per_step_isolation {
                        super::halt_step(self.halted_steps, module_id, &step.step_id, band);
                    }
                }
                module_changed_before_walk |= execution.changed;
            }
            Ok(())
            })();
            if let Err(error) = &walk_result {
                self.record_execution_failure(module_id, &mut execution, current_band, error,
                    per_step_isolation, false, true, &mut first_error);
            }
            self.state.changed |= execution.changed;
            if !execution.ok && !self.projection.outside_set(module_id, self.mode.is_software_apply()) { self.state.ok = false; }
            if self.state.first_missing_signal == "none" {
                if let Some(signal) = execution.first_missing_signal.as_deref() { self.state.first_missing_signal = signal.to_owned(); }
            }
            self.state.module_states.insert(module_id.clone(), execution);
            if self.stop_on_stage_error { walk_result?; }
        }
        self.state.module_count = self.profile.modules.len();
        first_error.map_or(Ok(()), Err)
    }

    fn record_dispatch_error(&mut self, module_id: &str, band: Band, error: &str, first_error: &mut Option<String>) {
        let execution = self.state.module_states.entry(module_id.to_owned()).or_insert_with(empty_execution);
        execution.ok = false;
        execution.first_missing_signal.get_or_insert_with(|| error.to_owned());
        execution.record_failure(
            ModuleExecution::failure_summary_for_signal(error),
            format!("band={band:?}; signal={error}"),
        );
        self.state.band_failures.push(serde_json::json!({"band":format!("{band:?}"),"status":"failed","failure":error,"module":module_id}));
        if !self.projection.outside_set(module_id, self.mode.is_software_apply()) {
            self.state.ok = false;
            first_error.get_or_insert_with(|| error.to_owned());
        }
        if self.state.first_missing_signal == "none" { self.state.first_missing_signal = format!("band={band:?} failure={error}"); }
    }

    fn record_execution_failure(
        &mut self, module_id: &str, execution: &mut ModuleExecution, band: Band, error: &str,
        per_step_isolation: bool,
        unconditional_halt: bool,
        hard_error: bool,
        first_error: &mut Option<String>,
    ) {
        execution.ok = false;
        execution.first_missing_signal.get_or_insert_with(|| error.to_owned());
        execution.record_failure(
            ModuleExecution::failure_summary_for_signal(error),
            format!("band={band:?}; signal={error}"),
        );
        if hard_error {
            self.state.band_failures.push(serde_json::json!({
                "band": format!("{band:?}"), "status": "failed", "failure": error, "module": module_id,
            }));
        }
        if !self.projection.outside_set(module_id, self.mode.is_software_apply()) {
            self.state.ok = false;
            if hard_error {
                self.state.outside_module_failure = true;
                first_error.get_or_insert_with(|| error.to_owned());
            }
        }
        if self.state.first_missing_signal == "none" {
            self.state.first_missing_signal = if hard_error { format!("band={band:?} failure={error}") } else { error.to_owned() };
        }
        if unconditional_halt || !per_step_isolation {
            self.halted_modules.insert(module_id.to_owned());
            self.halt_origins.entry(module_id.to_owned()).or_insert_with(|| format!("{band:?}"));
        }
    }

    fn record_module_blocked(&self, execution: &mut ModuleExecution, module_id: &str, band: Band, recorded: &mut Vec<Band>) {
        if recorded.contains(&band) { return; }
        recorded.push(band);
        let blocked_by = self.halt_origins.get(module_id).cloned().unwrap_or_else(|| "prior-band-failure".to_string());
        execution.record_placement(serde_json::json!({
            "module":module_id,"band":format!("{band:?}"),"status":"blocked","ok":false,"changed":false,"blocked_by":blocked_by,
        }));
    }

    fn record_step_blocked(&self, execution: &mut ModuleExecution, module_id: &str, step: &ValidatedStep, band: Band, origin: &str) {
        execution.record_placement(serde_json::json!({
            "step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":format!("{band:?}"),
            "status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin},"module":module_id,
        }));
    }

    fn caduceus_restart_proof_failed(&self) -> bool {
        self.routine_states.get("caduceus").and_then(|states| states.get("caduceus-service-runtime"))
            .is_some_and(|state| {
                let restart_failed = state.children.iter().any(|row| {
                    row.get("name").and_then(Value::as_str) == Some("service-restart")
                        && row.get("ok").and_then(Value::as_bool) == Some(false)
                });
                let restarted = state.context.get("service-restart.changed").and_then(Value::as_bool) == Some(true);
                let health_proven = state.children.iter().any(|row| {
                    row.get("name").and_then(Value::as_str) == Some("health-proof")
                        && row.get("ok").and_then(Value::as_bool) == Some(true)
                        && row.get("skipped").and_then(Value::as_bool) == Some(false)
                });
                restart_failed || (restarted && !health_proven)
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_routine_segment(
        &mut self, module_id: &str, manifest: &LadderManifest, step: &ValidatedStep,
        prefix: &[ProjectedRoutineChild], segment: &[ProjectedRoutineChild], band: Band,
        module_dir: &Path, execution: &mut ModuleExecution,
    ) -> Result<crate::bands::routine::RoutineExecution, String> {
        let state_map = self.routine_states.entry(module_id.to_owned()).or_default();
        let prior_stamps = state_map.get(&step.step_id).map_or(0, |routine| routine.stamps.len());
        execution.operation_count += 1;
        self.state.operation_count += 1;
        let _config_lane = (band == Band::ConfigPropose).then(|| ConfigActiveLaneGuard::enter(
            self.active_lane.or_else(|| self.context.map(|context| context.face.as_str())),
        ));
        let routine_execution = crate::bands::routine::execute_routine(
            step, manifest, module_dir, self.mode.software_authorization(), self.profile.package_authority.as_ref(),
            self.mode.is_software_apply(), self.mode.invocation(), Some(state_map), band, prefix,
        )?;
        let outcome = &routine_execution.outcome;
        let routine = self.routine_states.get(module_id).and_then(|states| states.get(&step.step_id))
            .ok_or_else(|| "routine-state-missing".to_string())?;
        execution.stamps.extend(routine.stamps.iter().skip(prior_stamps).cloned());
        if !outcome.ok && routine_execution.module_artifact_exhaustion.is_none() && execution.failure_summary.is_none() {
            let failed = routine.children.iter().find(|receipt| {
                receipt.get("ok").and_then(Value::as_bool) == Some(false)
                    && receipt.get("state").and_then(Value::as_str) != Some("blocked")
            });
            if let Some(receipt) = failed {
                let child_name = receipt.get("name").and_then(Value::as_str).unwrap_or(&step.step_id);
                let child_tool = receipt.get("tool").and_then(Value::as_str).unwrap_or("routine child");
                let child_permutation = segment.iter().find(|child| child.name == child_name)
                    .map(|child| child.permutation.as_str()).unwrap_or("");
                let message = receipt.get("message").and_then(Value::as_str).unwrap_or(&outcome.message);
                let detail = receipt.get("command_failure_detail").and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| ModuleExecution::format_failure_detail(message, None, None));
                execution.record_failure(
                    format!("Routine child '{child_name}' ({child_tool} {child_permutation}) failed."),
                    format!("signal={}; {detail}", outcome.message),
                );
            } else {
                execution.record_failure(
                    ModuleExecution::failure_summary_for_signal(&outcome.message),
                    format!("signal={}", outcome.message),
                );
            }
        }
        for child in segment {
            let receipt = routine.children.iter().find(|receipt|
                receipt.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
                .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
            let mut placement = serde_json::json!({
                "step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":format!("{band:?}"),
                "status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),
                "ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),
                "changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),
                "module":manifest.id,"routine":step.step_id,
            });
            if receipt.get("state").and_then(Value::as_str) == Some("skipped")
                && receipt.get("reason").and_then(Value::as_str) == Some("systemd-unit-condition-unmet") {
                placement["reason"] = receipt["reason"].clone();
                placement["evidence"] = receipt["evidence"].clone();
                placement["skipped"] = Value::Bool(true);
            }
            execution.record_placement(placement);
        }
        execution.changed |= outcome.changed;
        Ok(routine_execution)
    }
}

fn band_boundary_ledger_gate_inner(
    manifest_id: &str,
    receipt_dir: &Path,
    routine: &crate::ModuleWalkState,
    projected_children: &[ProjectedRoutineChild],
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
) -> Result<Value, String> {
    let producer = routine.children.iter().find(|r| r.get("ok").and_then(Value::as_bool) == Some(true)
        && matches!(r.get("tool").and_then(Value::as_str), Some("build-crate" | "fetch-artifact")));
    let install = routine.children.iter().find(|r| r.get("ok").and_then(Value::as_bool) == Some(true)
        && r.get("name").and_then(Value::as_str) == Some("binary-install"));
    let producer_tool = producer.and_then(|r| r.get("tool")).and_then(Value::as_str);
    let io = install.and_then(|r| r.get("outputs"));
    let po = producer.and_then(|r| r.get("outputs"));
    let projected = projected_children.iter().find(|c| c.name == "binary-install");
    let path = io.and_then(|v| v.get("installed_path").or_else(|| v.get("path"))).and_then(Value::as_str)
        .or_else(|| po.and_then(|v| v.get("installed_path").or_else(|| v.get("path"))).and_then(Value::as_str))
        .or_else(|| projected.and_then(|c| c.args.get("path")).and_then(Value::as_str));
    let surface = path.map(|p| crate::known_good_ledger::installed_surface(manifest_id, Path::new(p)));
    let producer_sha = po.and_then(|v| v.get("sha256").or_else(|| v.get("artifact_sha256"))).and_then(Value::as_str);
    let install_sha = io.and_then(|v| v.get("sha256")).and_then(Value::as_str);
    let battery = vec![producer_tool.unwrap_or("artifact-producer").to_string(), "binary-install".to_string(), "installed-sha256-readback".to_string()];
    let ledger_root = crate::known_good_ledger::integration_root(receipt_dir);
    let mut pointer_from = None;
    let mut movement_surface = None;
    let result = match (producer, install, path, producer_sha, install_sha) {
        (Some(_), Some(_), Some(_), Some(producer_sha), Some(install_sha)) if producer_sha != install_sha => Err("producer-install-digest-mismatch".to_string()),
        (Some(_), Some(_), Some(path), Some(expected_sha), Some(_)) => {
            crate::known_good_ledger::prove_installed_state(surface.as_deref().unwrap(), Path::new(path), Some(expected_sha), None, battery.clone(), true, receipt_dir)
                .and_then(|p| {
                    let ledger_surface = surface.as_deref().unwrap();
                    let prepared = crate::known_good_ledger::prepare_pointer_move(&ledger_root, p)?;
                    let movement = prepared.movement().map(|(from, to)| (from.map(str::to_owned), to.to_owned()));
                    let mut journaled = false;
                    if let Some((from, to)) = &movement {
                        journaled = crate::atoms::r#do::ritual::begin_shadow_pointer_move(&ledger_root, ledger_surface, from.as_deref(), to)?;
                        if let Some(carrier) = carrier {
                            let mut run = carrier.borrow_mut();
                            let entry = run.known_good_pointer_moves.entry(ledger_surface.to_owned()).or_insert_with(||
                                crate::known_good_ledger::KnownGoodPointerMovement { from: from.clone(), to: from.clone(), pending: None });
                            entry.pending = Some(to.clone());
                        } else if journaled { return Err("known-good-pointer-rollback-carrier-absent".into()); }
                    }
                    let receipt = prepared.advance(&ledger_root)?;
                    if let Some((from, to)) = movement {
                        if receipt.converged {
                            if journaled { crate::atoms::r#do::ritual::commit_shadow_pointer_move(&ledger_root, ledger_surface, &to)?; }
                            if let Some(carrier) = carrier {
                                let mut run = carrier.borrow_mut();
                                run.rung_promoted.push(to.clone());
                                if let Some(entry) = run.known_good_pointer_moves.get_mut(ledger_surface) {
                                    entry.to = Some(to.clone()); entry.pending = None;
                                }
                            }
                        }
                        pointer_from = Some(from);
                        movement_surface = Some(ledger_surface.to_owned());
                    }
                    Ok(receipt)
                })
        }
        _ => Err(if producer.is_none() { "artifact-producer-missing" } else if install.is_none() { "binary-install-missing" }
            else if producer_sha.is_none() || install_sha.is_none() { "producer-install-digest-unobservable" } else { "installed-path-unobservable" }.to_string()),
    };
    match result {
        Ok(r) => {
            let mut value = serde_json::to_value(&r).map_err(|e| e.to_string())?;
            if r.pointer_moved {
                value["surface"] = serde_json::json!(movement_surface.ok_or("known-good-pointer-movement-surface-missing")?);
                value["pointer_from"] = serde_json::to_value(pointer_from.flatten()).map_err(|error| error.to_string())?;
                value["pointer_to"] = serde_json::json!(r.rung_identity.as_deref().ok_or("known-good-pointer-movement-target-missing")?);
            }
            Ok(value)
        }
        Err(error) => serde_json::to_value(crate::known_good_ledger::refusal_receipt(
            &crate::known_good_ledger::integration_root(receipt_dir), surface.as_deref().unwrap_or(manifest_id),
            None, None, battery, &error, false, &receipt_dir.to_string_lossy(),
        )?).map_err(|e| e.to_string()),
    }
}

fn aggregate_execution(profile: &Profile, states: &BTreeMap<String, ModuleExecution>) -> ModuleExecution {
    let mut aggregate = empty_execution();
    for module_id in &profile.modules {
        let Some(state) = states.get(module_id) else { continue };
        aggregate.ok &= state.ok;
        aggregate.changed |= state.changed;
        aggregate.operation_count += state.operation_count;
        if aggregate.first_missing_signal.is_none() { aggregate.first_missing_signal = state.first_missing_signal.clone(); }
        if aggregate.failure_summary.is_none() {
            aggregate.failure_summary = state.failure_summary.clone();
            aggregate.failure_detail = state.failure_detail.clone();
        }
        aggregate.placements.extend(state.placements.iter().cloned());
        aggregate.stamps.extend(state.stamps.iter().cloned());
    }
    aggregate
}

/// Run a single intent and return its aggregate; the caller owns renewal,
/// staging, and terminal reporting.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_single_intent_breath(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: &UpdateMode<'_>,
    projection: &ProfileProjection,
    disabled_modules: &BTreeSet<String>,
    context: Option<&crate::bands::transaction::RunContext>,
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
    active_lane: Option<&str>,
    stages: &[Band],
    managed_actions: bool,
) -> Result<ModuleExecution, String> {
    if profile.modules.len() != 1 { return Err("single-intent-breath-requires-one-module".to_string()); }
    let mut state = RunState {
        run_id: "single-intent-breath".into(), apply: mode.is_software_apply(), ok: true,
        outside_module_failure: false, suite_ok: true, changed: false, first_missing_signal: "none".into(),
        engine_debt: None, engine_failure: None, hotfix_outcomes: Vec::new(),
        module_count: profile.modules.len(), operation_count: 0, module_states: BTreeMap::new(),
        engine_stamps: Vec::new(), visited_bands: Vec::new(), band_failures: Vec::new(), run_started: Instant::now(),
        transaction_state: Value::Null, settlement: None, defer_terminal: false, requested_latest_alias: None,
    };
    let mut halted_modules = BTreeSet::new();
    let mut halted_steps = HaltedSteps::new();
    let mut halt_origins = BTreeMap::new();
    let mut routine_states = BTreeMap::new();
    let mut intent = IntentWalk {
        profile, module_root, receipt_dir, mode, projection, disabled_modules, context, active_lane,
        stop_on_stage_error: true, carrier, state: &mut state, halted_modules: &mut halted_modules,
        halted_steps: &mut halted_steps, halt_origins: &mut halt_origins, routine_states: &mut routine_states,
    };
    intent.execute_intent(Some(stages), managed_actions)?;
    let mut report = aggregate_execution(profile, &state.module_states);
    if state.first_missing_signal != "none" {
        report.ok &= state.ok;
        report.first_missing_signal.get_or_insert(state.first_missing_signal);
    }
    Ok(report)
}
