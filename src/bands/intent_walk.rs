use super::{Band, HaltedSteps};
use crate::bands::report_home::RunState;
use crate::bands::stage_profile::ProfileProjection;
use crate::module_dispatch::{ModuleExecution, ModuleWalkState};
use crate::tools::ladder::{LadderManifest, OnFailure, ProjectedRoutineChild, ValidatedStep};
use crate::{OperationOutcome, PackageAuthority, SoftwareApplyAuthorization};
use crate::bands::config_propose::ConfigActiveLaneGuard;
use crate::bands::band_for_step as placement_for_step;
use crate::{LoadedModule, Profile, UpdateMode};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

const INTENT_BANDS: [Band; 7] = [
    Band::PullSource,
    Band::Compare,
    Band::InstallPackages,
    Band::RatchetBinaries,
    Band::BackfillFiles,
    Band::RestartServices,
    Band::ProposeEdits,
];

fn empty_execution() -> ModuleExecution {
    ModuleExecution {
        ok: true,
        changed: false,
        operation_count: 0,
        first_missing_signal: None,
        placements: Vec::new(),
        stamps: Vec::new(),
    }
}

/// Return the intent stages present in a projected module, in canonical order.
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
                if INTENT_BANDS.contains(&crate::bands::Band::from_placement(child.band)) && !declared.contains(&crate::bands::Band::from_placement(child.band)) {
                    declared.push(crate::bands::Band::from_placement(child.band));
                }
            }
        } else {
            let band = placement_for_step(step)?;
            if INTENT_BANDS.contains(&band) && !declared.contains(&band) {
                declared.push(band);
            }
        }
    }
    Ok(INTENT_BANDS
        .iter()
        .copied()
        .filter(|band| declared.contains(band))
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub(crate) struct IntentWalk<'a, 'mode> {
    pub(crate) profile: &'a Profile,
    pub(crate) module_root: &'a Path,
    pub(crate) receipt_dir: &'a Path,
    pub(crate) mode: &'a UpdateMode<'mode>,
    pub(crate) projection: &'a ProfileProjection,
    pub(crate) disabled_modules: &'a BTreeSet<String>,
    pub(crate) context: Option<&'a crate::RunContext>,
    pub(crate) active_lane: Option<&'a str>,
    pub(crate) stop_on_stage_error: bool,
    pub(crate) carrier: Option<&'a crate::atoms::r#do::transaction::RunCarrierRef>,
    pub(crate) state: &'a mut RunState,
    pub(crate) halted_modules: &'a mut BTreeSet<String>,
    pub(crate) halted_steps: &'a mut HaltedSteps,
    pub(crate) halt_origins: &'a mut BTreeMap<String, String>,
    pub(crate) routine_states: &'a mut BTreeMap<String, BTreeMap<String, ModuleWalkState>>,
    pub(crate) pending_error_placements: BTreeMap<String, Vec<Value>>,
}

impl<'a, 'mode> IntentWalk<'a, 'mode> {
    /// Walk only declared intent stages; `None` means the complete intent ladder.
    pub(crate) fn execute_intent(
        &mut self,
        stage_filter: Option<&[Band]>,
        run_sbin_preflight: bool,
    ) -> Result<(), String> {
        let mut first_error: Option<String> = None;
        let module_ids = self.profile.modules.clone();
        let mut held_modules = BTreeSet::new();
        let mut hold_failed_modules = BTreeSet::new();
        let mut _hold_guards = Vec::new();

        // Keep the module hold across its entire declared-band walk.
        if self.mode.is_software_apply() && !self.stop_on_stage_error {
            for module_id in &module_ids {
                if self.halted_modules.contains(module_id) {
                    continue;
                }
                let Some(projected) = self.projection.modules.get(module_id) else {
                    continue;
                };
                let LoadedModule::Ladder(manifest) = &projected.loaded;
                let Some(scope) = manifest.hold_scope.as_deref() else {
                    continue;
                };
                match crate::atoms::r#do::transaction::convergence_lock::try_acquire_module_hold(scope) {
                    Ok(crate::atoms::r#do::transaction::convergence_lock::ModuleHoldAcquisition::Held) => {
                        self.state
                            .module_states
                            .insert(module_id.clone(), ModuleExecution::held(module_id, scope));
                        self.state.operation_count += 1;
                        held_modules.insert(module_id.clone());
                    }
                    Ok(crate::atoms::r#do::transaction::convergence_lock::ModuleHoldAcquisition::Acquired(guard)) => {
                        _hold_guards.push(guard);
                    }
                    Err(error) => {
                        let mut execution = empty_execution();
                        execution.ok = false;
                        execution.first_missing_signal = Some(error.clone());
                        self.state.module_states.insert(module_id.clone(), execution);
                        self.state.ok = false;
                        if self.state.first_missing_signal == "none" {
                            self.state.first_missing_signal = error;
                        }
                        hold_failed_modules.insert(module_id.clone());
                    }
                }
            }
        }

        // The sbin gate is an intent prelude, not a PullSource-step selector:
        // it still runs when sbin has no PullSource declaration in this view.
        if run_sbin_preflight && self.mode.is_software_apply() {
            held_modules.extend(hold_failed_modules.iter().cloned());
            self.run_sbin_preflight(&mut first_error, &held_modules);
        }

        // Stage selection occurs only after the sbin prerequisite prelude.
        let selected_bands = INTENT_BANDS
            .iter()
            .copied()
            .filter(|band| stage_filter.is_none_or(|filter| filter.contains(band)))
            .collect::<Vec<_>>();
        let mut declared_by_module = BTreeMap::<String, Vec<Band>>::new();
        let mut declaration_errors = BTreeMap::<String, String>::new();
        let mut projection_errors = BTreeMap::<String, String>::new();
        for module_id in &module_ids {
            if let Some(projected) = self.projection.modules.get(module_id) {
                match declared_bands_for_intent(&projected.steps, &projected.routines) {
                    Ok(bands) => {
                        declared_by_module.insert(module_id.clone(), bands);
                    }
                    Err(error) => {
                        declaration_errors.insert(module_id.clone(), error);
                    }
                }
            } else {
                let error = self
                    .projection
                    .errors
                    .get(module_id)
                    .cloned()
                    .unwrap_or_else(|| format!("module-not-in-projection-{module_id}"));
                projection_errors.insert(module_id.clone(), error);
            }
        }

        // A failed projection cannot declare a band. Still preserve its failure
        // once this invocation actually selects an intent stage, without
        // synthesizing downstream-blocked placements for unwalked stages.
        if let Some(first_selected) = selected_bands.first().copied() {
            for module_id in &module_ids {
                if self.disabled_modules.contains(module_id)
                    || self.projection.authority_excluded.contains(module_id)
                {
                    continue;
                }
                let error = declaration_errors
                    .get(module_id)
                    .or_else(|| projection_errors.get(module_id));
                if let Some(error) = error {
                    let declaration_failed = declaration_errors.contains_key(module_id);
                    self.state.module_count = self.profile.modules.len();
                    let state = self
                        .state
                        .module_states
                        .entry(module_id.clone())
                        .or_insert_with(empty_execution);
                    state.ok = false;
                    state
                        .first_missing_signal
                        .get_or_insert_with(|| error.clone());
                    self.halted_modules.insert(module_id.clone());
                    if declaration_failed
                        || !self.projection.outside_set(module_id, self.mode.is_software_apply())
                    {
                        self.state.ok = false;
                    }
                    if declaration_failed {
                        self.state.outside_module_failure = true;
                        first_error.get_or_insert_with(|| error.clone());
                    }
                    if self.state.first_missing_signal == "none" {
                        self.state.first_missing_signal = error.clone();
                    }
                    self.state.band_failures.push(serde_json::json!({
                        "band": format!("{first_selected:?}"),
                        "status": "failed",
                        "failure": error,
                        "module": module_id,
                    }));
                    super::remember_halt_origins(
                        self.halted_modules,
                        self.halt_origins,
                        first_selected,
                    );
                }
            }
        }

        for band in selected_bands {
            for module_id in &module_ids {
                if !self.stop_on_stage_error && !declared_by_module
                    .get(module_id)
                    .is_some_and(|bands| bands.contains(&band))
                {
                    continue;
                }

                if held_modules.contains(module_id) || hold_failed_modules.contains(module_id) {
                    continue;
                }

                let Some(projected) = self.projection.modules.get(module_id).cloned() else {
                    continue;
                };
                // This ledger describes only later stages that this module
                // actually declared and this filtered walk actually reaches.
                if !self.stop_on_stage_error {
                    super::record_downstream_blocked_for_module(
                        self.state,
                        module_id,
                        self.halted_modules,
                        self.halt_origins,
                        self.halted_steps,
                        band,
                        &projected.steps,
                        &projected.routines,
                    );
                }

                if self.disabled_modules.contains(module_id)
                    || self.halted_modules.contains(module_id)
                    || self.projection.authority_excluded.contains(module_id)
                {
                    continue;
                }
                let LoadedModule::Ladder(manifest) = &projected.loaded;
                self.state.module_count = self.profile.modules.len();
                let module_dir = self.receipt_dir.join("modules").join(module_id);
                let module_changed_before_band = self
                    .state
                    .module_states
                    .get(module_id)
                    .is_some_and(|state| state.changed);
                let prior_placements = self
                    .state
                    .module_states
                    .get(module_id)
                    .map(|state| state.placements.clone())
                    .unwrap_or_default();

                let band_result = {
                    let _shadow_module = (!self.stop_on_stage_error)
                        .then(|| crate::atoms::r#do::ritual::scope_shadow_module(&manifest.id));
                    self.execute_module_band(
                        band,
                        module_id,
                        manifest,
                        &projected,
                        &module_dir,
                        module_changed_before_band,
                        &prior_placements,
                    )
                };

                if band == Band::RatchetBinaries {
                    if let Some(signal) = self.module_artifact_debt_signal(module_id) {
                        self.halted_modules.insert(module_id.clone());
                        let module_state = self
                            .state
                            .module_states
                            .entry(module_id.clone())
                            .or_insert_with(empty_execution);
                        module_state
                            .first_missing_signal
                            .get_or_insert_with(|| signal.clone());
                        if self.state.first_missing_signal == "none" {
                            self.state.first_missing_signal = signal;
                        }
                    }
                }

                let error_placements = if band == Band::InstallPackages && band_result.is_err() {
                    // Package upgrades that completed before a later act
                    // refusal remain visible in the module projection.
                    self.take_error_placements(module_id)
                } else {
                    Vec::new()
                };
                if let Err(error) = &band_result {
                    if !self.projection.outside_set(module_id, self.mode.is_software_apply()) {
                        let named = format!("band={band:?} failure={error}");
                        self.state.ok = false;
                        self.state.outside_module_failure = true;
                        if self.state.first_missing_signal == "none" {
                            self.state.first_missing_signal = named;
                        }
                        first_error.get_or_insert_with(|| error.clone());
                    }
                    self.state.band_failures.push(serde_json::json!({
                        "band": format!("{band:?}"),
                        "status": "failed",
                        "failure": error,
                        "module": module_id,
                    }));
                }
                let immediate_error = if self.stop_on_stage_error {
                    band_result.as_ref().err().cloned()
                } else {
                    None
                };
                self.merge_module_result(
                    module_id,
                    manifest.isolation.as_deref() == Some("per-step"),
                    band_result,
                    error_placements,
                );
                if let Some(error) = immediate_error {
                    return Err(error);
                }
            }
            super::remember_halt_origins(self.halted_modules, self.halt_origins, band);
        }

        self.state.module_count = self.profile.modules.len();
        first_error.map_or(Ok(()), Err)
    }

    fn run_sbin_preflight(
        &mut self,
        first_error: &mut Option<String>,
        held_modules: &BTreeSet<String>,
    ) {
        let module_ids = self.profile.modules.clone();
        for module_id in &module_ids {
            if self.disabled_modules.contains(module_id)
                || self.halted_modules.contains(module_id)
                || held_modules.contains(module_id)
                || self.projection.authority_excluded.contains(module_id)
            {
                continue;
            }
            let Some(projected) = self.projection.modules.get(module_id).cloned() else {
                continue;
            };
            let LoadedModule::Ladder(manifest) = &projected.loaded;
            if !crate::bands::service_runtime::source_steps::has_birth_prerequisites(&projected.steps)
            {
                continue;
            }
            let module_dir = self.receipt_dir.join("modules").join(module_id);
            self.state.module_count = self.profile.modules.len();
            let preflight = (|| -> Result<ModuleExecution, String> {
                crate::atoms::attest::prepare_receipt_parent(&module_dir)?;
                let refusals = crate::bands::service_runtime::source_steps::sbin_prerequisite_refusals(
                    &projected.steps,
                );
                let mut result = empty_execution();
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
                            "precondition_for": step_id,
                        }));
                    }
                    for step in &projected.steps {
                        super::halt_step(
                            self.halted_steps,
                            &manifest.id,
                            &step.step_id,
                            Band::PullSource,
                        );
                    }
                }
                Ok(result)
            })();
            if let Err(error) = &preflight {
                let named = format!("band=PullSource failure={error}");
                self.state.ok = false;
                self.state.outside_module_failure = true;
                if self.state.first_missing_signal == "none" {
                    self.state.first_missing_signal = named;
                }
                self.state.band_failures.push(serde_json::json!({
                    "band": "PullSource",
                    "status": "failed",
                    "failure": error,
                    "module": module_id,
                }));
                first_error.get_or_insert_with(|| error.clone());
            }
            self.merge_module_result(
                module_id,
                manifest.isolation.as_deref() == Some("per-step"),
                preflight,
                Vec::new(),
            );
            super::remember_halt_origins(
                self.halted_modules,
                self.halt_origins,
                Band::PullSource,
            );
        }
    }

    fn module_artifact_debt_signal(&self, module_id: &str) -> Option<String> {
        self.routine_states.get(module_id).and_then(|routines| {
            routines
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
        })
    }

    fn merge_module_result(
        &mut self,
        module_id: &str,
        per_step_isolation: bool,
        result: Result<ModuleExecution, String>,
        error_placements: Vec<Value>,
    ) {
        let mut state = self
            .state
            .module_states
            .remove(module_id)
            .unwrap_or_else(empty_execution);
        match result {
            Ok(part) => {
                self.state.operation_count += part.operation_count;
                self.state.changed |= part.changed;
                state.operation_count += part.operation_count;
                state.changed |= part.changed;
                state.placements.extend(part.placements);
                state.stamps.extend(part.stamps);
                if !part.ok {
                    state.ok = false;
                    if state.first_missing_signal.is_none() {
                        state.first_missing_signal = part.first_missing_signal;
                    }
                    if !self
                        .projection
                        .outside_set(module_id, self.mode.is_software_apply())
                    {
                        self.state.ok = false;
                    }
                    if !per_step_isolation {
                        self.halted_modules.insert(module_id.to_owned());
                    }
                    if self.state.first_missing_signal == "none" {
                        self.state.first_missing_signal = state
                            .first_missing_signal
                            .clone()
                            .unwrap_or_else(|| format!("module-failed-{module_id}"));
                    }
                }
            }
            Err(error) => {
                state.placements.extend(error_placements);
                state.ok = false;
                state
                    .first_missing_signal
                    .get_or_insert_with(|| error.clone());
                if !per_step_isolation {
                    self.halted_modules.insert(module_id.to_owned());
                }
                if !self
                    .projection
                    .outside_set(module_id, self.mode.is_software_apply())
                {
                    self.state.ok = false;
                }
                if self.state.first_missing_signal == "none" {
                    self.state.first_missing_signal = error;
                }
            }
        }
        self.state
            .module_states
            .insert(module_id.to_owned(), state);
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_module_band(
        &mut self,
        band: Band,
        module_id: &str,
        manifest: &LadderManifest,
        projected: &crate::bands::stage_profile::projection::ProjectedModule,
        module_dir: &Path,
        module_changed_before_band: bool,
        prior_placements: &[Value],
    ) -> Result<ModuleExecution, String> {
        let authorization = self.mode.software_authorization();
        let package_authority = self.profile.package_authority.as_ref();
        let invocation = self.mode.invocation();
        let apply = self.mode.is_software_apply();
        let routine_states = self.routine_states.entry(module_id.to_owned()).or_default();
        match band {
            Band::PullSource => execute_pull_source_band(
                manifest,
                module_dir,
                authorization,
                package_authority,
                invocation,
                apply,
                routine_states,
                &projected.steps,
                &projected.routines,
                self.halted_steps,
            ),
            Band::Compare => execute_compare_band(
                manifest,
                module_dir,
                authorization,
                package_authority,
                invocation,
                apply,
                routine_states,
                &projected.steps,
                &projected.routines,
                self.halted_steps,
            ),
            Band::InstallPackages => {
                let mut error_placements = Vec::new();
                let result = execute_install_packages_band(
                    manifest,
                    module_dir,
                    authorization,
                    package_authority,
                    invocation,
                    apply,
                    routine_states,
                    &projected.steps,
                    &projected.routines,
                    self.halted_steps,
                    &mut error_placements,
                );
                if result.is_err() {
                    self.pending_error_placements
                        .insert(module_id.to_owned(), error_placements);
                }
                result
            }
            Band::RatchetBinaries => execute_ratchet_binaries_band(
                manifest,
                module_dir,
                authorization,
                package_authority,
                invocation,
                apply,
                routine_states,
                &projected.steps,
                &projected.routines,
                self.halted_steps,
                self.carrier.or_else(|| self.context.map(|context| &context.carrier)),
            ),
            Band::BackfillFiles => execute_backfill_files_band(
                manifest,
                module_dir,
                authorization,
                package_authority,
                invocation,
                apply,
                module_changed_before_band,
                routine_states,
                &projected.steps,
                &projected.routines,
                self.halted_steps,
            ),
            Band::RestartServices => execute_restart_services_band(
                manifest,
                module_dir,
                authorization,
                package_authority,
                invocation,
                apply,
                self.projection.beam_finalization.as_ref(),
                module_changed_before_band,
                routine_states,
                &projected.steps,
                &projected.routines,
                self.halted_steps,
                prior_placements,
            ),
            Band::ProposeEdits => {
                let source_module_dir =
                    crate::bands::stage_profile::resolve_module_dir(self.module_root, module_id)?;
                execute_propose_edits_band(
                    manifest,
                    module_dir,
                    &source_module_dir,
                    authorization,
                    package_authority,
                    invocation,
                    apply,
                    routine_states,
                    &projected.steps,
                    &projected.routines,
                    self.halted_steps,
                    self.active_lane.or_else(|| self.context.map(|context| context.face.as_str())),
                    module_changed_before_band,
                )
            }
            _ => Err(format!("non-intent-band-dispatched-{band:?}")),
        }
    }
}

impl<'a, 'mode> IntentWalk<'a, 'mode> {
    // Error placements are an install-packages-only receipt carried across the
    // legacy per-band executor's Err return. They are consumed immediately by
    // the current module merge and never escape this intent walk.
    fn take_error_placements(&mut self, module_id: &str) -> Vec<Value> {
        self.pending_error_placements
            .remove(module_id)
            .unwrap_or_default()
    }
}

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

#[allow(clippy::too_many_arguments)]
fn execute_ratchet_binaries_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    package_authority: Option<&crate::PackageAuthority>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mode_apply: bool,
    routine_states: &mut BTreeMap<String, ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut HaltedSteps,
    carrier: Option<&crate::atoms::r#do::transaction::RunCarrierRef>,
) -> Result<ModuleExecution, String> {
    crate::atoms::attest::prepare_receipt_parent(module_dir)?;
    let mut result = empty_execution();
    for step in projected_steps {
        if step.tool == "routine" {
            let children = projected_routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            if !children.iter().any(|child| crate::bands::Band::from_placement(child.band) == Band::RatchetBinaries) {
                continue;
            }
        } else if placement_for_step(step)? != Band::RatchetBinaries {
            continue;
        }
        if super::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({
                "step_id": step.step_id,
                "tool": step.tool,
                "permutation": step.permutation,
                "band": "RatchetBinaries",
                "status": "blocked",
                "blocked_by": {"step_id": step.step_id, "origin_band": origin_band},
                "module": manifest.id,
            }));
            continue;
        }
        if let Some(precondition) = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        } {
            result.operation_count += 1;
            let probe = crate::bands::routine::execute_command_precondition(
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
                    .map(|command| format!("exit_code={} stderr={}", command.code, command.stderr))
                    .unwrap_or_else(|| probe.message.clone());
                result.first_missing_signal.get_or_insert_with(|| {
                    format!("step_id={} state=blocked probe_error={detail}", step.step_id)
                });
                result.record_placement(serde_json::json!({
                    "step_id": step.step_id,
                    "tool": step.tool,
                    "permutation": step.permutation,
                    "band": "RatchetBinaries",
                    "status": "blocked",
                    "module": manifest.id,
                }));
                if manifest.isolation.as_deref() == Some("per-step") {
                    super::halt_step(halted_steps, &manifest.id, &step.step_id, Band::RatchetBinaries);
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
                authorization,
                package_authority,
                mode_apply,
                invocation,
                Some(routine_states),
                Band::RatchetBinaries,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            crate::bands::routine::execute_validated_step(
                step,
                manifest,
                module_dir,
                authorization,
                package_authority,
                false,
                invocation,
                None,
            )?
        };
        let mut module_artifact_debt = false;
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(
                routine
                    .stamps
                    .iter()
                    .filter(|stamp| stamp.band.as_str() == Some("RatchetBinaries"))
                    .cloned(),
            );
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
                if crate::bands::Band::from_placement(child.band) != Band::RatchetBinaries {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|receipt| {
                        receipt.get("name").and_then(Value::as_str) == Some(child.name.as_str())
                    })
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.record_placement(serde_json::json!({
                    "step_id": child.name,
                    "tool": child.tool,
                    "permutation": child.permutation,
                    "band": "RatchetBinaries",
                    "status": receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),
                    "ok": receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),
                    "changed": receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),
                    "module": manifest.id,
                    "routine": step.step_id,
                }));
            }
        } else {
            result.record_placement(serde_json::json!({
                "step_id": step.step_id,
                "tool": step.tool,
                "permutation": step.permutation,
                "band": "RatchetBinaries",
                "status": if outcome.ok { "completed" } else { "failed" },
                "module": manifest.id,
            }));
        }
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
        }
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
            result.record_placement(serde_json::json!({
                "routine": step.step_id,
                "known_good": known_good,
                "module": manifest.id,
            }));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                super::halt_step(halted_steps, &manifest.id, &step.step_id, Band::RatchetBinaries);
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

fn execute_pull_source_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    package_authority: Option<&crate::PackageAuthority>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mode_apply: bool,
    routine_states: &mut BTreeMap<String, ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut HaltedSteps,
) -> Result<ModuleExecution, String> {
    crate::atoms::attest::prepare_receipt_parent(module_dir)?;
    let mut result = empty_execution();
    for step in projected_steps {
        if step.tool == "routine" {
            let children = projected_routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            if !children.iter().any(|child| crate::bands::Band::from_placement(child.band) == Band::PullSource) {
                continue;
            }
        } else if placement_for_step(step)? != Band::PullSource {
            continue;
        }
        if super::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({
                "step_id": step.step_id,
                "tool": step.tool,
                "permutation": step.permutation,
                "band": "PullSource",
                "status": "blocked",
                "blocked_by": {"step_id": step.step_id, "origin_band": origin_band},
                "module": manifest.id,
            }));
            continue;
        }
        if let Some(precondition) = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        } {
            result.operation_count += 1;
            let probe = crate::bands::routine::execute_command_precondition(
                step,
                &precondition,
                manifest,
                module_dir,
            )?;
            result.record_placement(serde_json::json!({
                "step_id": format!("{}#precondition", step.step_id),
                "tool": step.tool,
                "permutation": step.permutation,
                "band": "PullSource",
                "status": if probe.ok { "completed" } else { "blocked" },
                "ok": probe.ok,
                "changed": probe.changed,
                "skipped": probe.skipped,
                "message": probe.message,
                "command": probe.command,
                "module": manifest.id,
                "precondition_for": step.step_id,
            }));
            if !probe.ok {
                result.ok = false;
                let detail = probe
                    .command
                    .as_ref()
                    .map(|command| format!("exit_code={} stderr={}", command.code, command.stderr))
                    .unwrap_or_else(|| probe.message.clone());
                result.first_missing_signal.get_or_insert_with(|| {
                    format!("step_id={} state=blocked probe_error={detail}", step.step_id)
                });
                if manifest.isolation.as_deref() == Some("per-step") {
                    super::halt_step(halted_steps, &manifest.id, &step.step_id, Band::PullSource);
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
                authorization,
                package_authority,
                mode_apply,
                invocation,
                Some(routine_states),
                Band::PullSource,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            crate::bands::routine::execute_validated_step(
                step,
                manifest,
                module_dir,
                authorization,
                package_authority,
                false,
                invocation,
                None,
            )?
        };
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(
                routine
                    .stamps
                    .iter()
                    .filter(|stamp| stamp.band.as_str() == Some("PullSource"))
                    .cloned(),
            );
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if crate::bands::Band::from_placement(child.band) != Band::PullSource {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|receipt| {
                        receipt.get("name").and_then(Value::as_str) == Some(child.name.as_str())
                    })
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.record_placement(serde_json::json!({
                    "step_id": child.name,
                    "tool": child.tool,
                    "permutation": child.permutation,
                    "band": "PullSource",
                    "status": receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),
                    "ok": receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),
                    "changed": receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),
                    "module": manifest.id,
                    "routine": step.step_id,
                }));
            }
        } else {
            result.record_placement(serde_json::json!({
                "step_id": step.step_id,
                "tool": step.tool,
                "permutation": step.permutation,
                "band": "PullSource",
                "status": if outcome.ok { "completed" } else { "failed" },
                "ok": outcome.ok,
                "changed": outcome.changed,
                "skipped": outcome.skipped,
                "message": outcome.message,
                "command": outcome.command,
                "module": manifest.id,
            }));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                super::halt_step(halted_steps, &manifest.id, &step.step_id, Band::PullSource);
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

#[allow(clippy::too_many_arguments)]
fn execute_restart_services_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    package_authority: Option<&crate::PackageAuthority>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mode_apply: bool,
    beam_finalization: Option<&crate::atoms::ask::beam::PendingBeamFinalization>,
    module_changed_before_band: bool,
    routine_states: &mut BTreeMap<String, ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut HaltedSteps,
    prior: &[Value],
) -> Result<ModuleExecution, String> {
    use crate::bands::service_runtime::service_steps::condition_skip_placement_evidence;

    crate::atoms::attest::prepare_receipt_parent(module_dir)?;
    let mut result = empty_execution();
    for step in projected_steps {
        if step.tool == "routine" {
            let children = projected_routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            if !children
                .iter()
                .any(|child| crate::bands::Band::from_placement(child.band) == Band::RestartServices)
            {
                continue;
            }
        } else if placement_for_step(step)? != Band::RestartServices {
            continue;
        }
        if super::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({
                "step_id": step.step_id,
                "tool": step.tool,
                "permutation": step.permutation,
                "band": "RestartServices",
                "status": "blocked",
                "blocked_by": {"step_id": step.step_id, "origin_band": origin_band},
                "module": manifest.id,
            }));
            continue;
        }
        if let Some(precondition) = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        } {
            result.operation_count += 1;
            let probe = crate::bands::routine::execute_command_precondition(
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
                    .map(|command| format!("exit_code={} stderr={}", command.code, command.stderr))
                    .unwrap_or_else(|| probe.message.clone());
                result.first_missing_signal.get_or_insert_with(|| {
                    format!("step_id={} state=blocked probe_error={detail}", step.step_id)
                });
                result.record_placement(serde_json::json!({
                    "step_id": step.step_id,
                    "tool": step.tool,
                    "permutation": step.permutation,
                    "band": "RestartServices",
                    "status": "blocked",
                    "module": manifest.id,
                }));
                if manifest.isolation.as_deref() == Some("per-step") {
                    super::halt_step(halted_steps, &manifest.id, &step.step_id, Band::RestartServices);
                    continue;
                }
                break;
            }
        }
        result.operation_count += 1;
        let upgraded = if step.tool == "systemd" && step.permutation == "restart" {
            crate::atoms::systemd::matching_upgrades(step, module_dir, prior)
        } else {
            None
        };
        let material = upgraded
            .as_ref()
            .map_or(module_changed_before_band, |items| !items.is_empty());
        let outcome = if step.tool == "routine" {
            crate::bands::routine::execute_routine(
                step,
                manifest,
                module_dir,
                authorization,
                package_authority,
                mode_apply,
                invocation,
                Some(routine_states),
                Band::RestartServices,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            crate::bands::routine::execute_validated_step_with_source(
                step,
                manifest,
                module_dir,
                &manifest.base_dir,
                authorization,
                package_authority,
                material,
                invocation,
                None,
            )?
        };
        if let Some(items) = upgraded {
            crate::atoms::attest::change_unit::augment_comparison_receipt(
                module_dir,
                &step.step_id,
                serde_json::json!({
                    "upgrade_step": step.args.get("upgrade_step"),
                    "matching_upgraded_packages": items,
                }),
            )?;
        }
        if manifest.beam_convergence
            && step.tool == "routine"
            && outcome.ok
            && projected_routines
                .get(&step.step_id)
                .is_some_and(|children| {
                    children.iter().any(|child| {
                        child.name == "service-restart" && child.tool == "systemd"
                    })
                })
        {
            if let Some(pending) = beam_finalization {
                crate::bands::service_runtime::finalize_installed_state_proof(pending)?;
            }
        }
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(
                routine
                    .stamps
                    .iter()
                    .filter(|stamp| stamp.band.as_str() == Some("RestartServices"))
                    .cloned(),
            );
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if crate::bands::Band::from_placement(child.band) != Band::RestartServices {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|receipt| {
                        receipt.get("name").and_then(Value::as_str) == Some(child.name.as_str())
                    })
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                let mut placement = serde_json::json!({
                    "step_id": child.name,
                    "tool": child.tool,
                    "permutation": child.permutation,
                    "band": "RestartServices",
                    "status": receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),
                    "ok": receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),
                    "changed": receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),
                    "module": manifest.id,
                    "routine": step.step_id,
                });
                if receipt.get("state").and_then(Value::as_str) == Some("skipped")
                    && receipt.get("reason").and_then(Value::as_str)
                        == Some("systemd-unit-condition-unmet")
                {
                    placement["reason"] = receipt["reason"].clone();
                    placement["evidence"] = receipt["evidence"].clone();
                    placement["skipped"] = Value::Bool(true);
                }
                result.record_placement(placement);
            }
        } else {
            let condition_skip = outcome.ok
                && !outcome.changed
                && outcome.skipped
                && outcome.message == "systemd-unit-condition-unmet";
            let own_service_skip = step.tool == "xenia-runtime"
                && step.permutation == "skip"
                && outcome.ok
                && outcome.skipped;
            let household_plan = step.tool == "household-time" && outcome.ok && outcome.skipped;
            let mut placement = serde_json::json!({
                "step_id": step.step_id,
                "tool": step.tool,
                "permutation": step.permutation,
                "band": "RestartServices",
                "status": if household_plan { "planned" } else if condition_skip || own_service_skip { "skipped" } else if outcome.ok { "completed" } else { "failed" },
                "module": manifest.id,
            });
            if household_plan {
                placement["skipped"] = Value::Bool(true);
                placement["message"] = serde_json::json!(
                    outcome
                        .command
                        .as_ref()
                        .map(|command| command.stdout.as_str())
                        .unwrap_or(&outcome.message)
                );
            }
            if step.tool == "xenia-runtime"
                && step.permutation == "refusal"
            {
                placement["ok"] = Value::Bool(false);
                placement["changed"] = Value::Bool(false);
                placement["reason"] = step.args.get("reason").cloned().unwrap_or(Value::Null);
            }
            if own_service_skip {
                placement["ok"] = Value::Bool(true);
                placement["changed"] = Value::Bool(false);
                placement["skipped"] = Value::Bool(true);
                placement["reason"] = serde_json::json!("own-service");
            }
            if condition_skip {
                placement["ok"] = Value::Bool(true);
                placement["changed"] = Value::Bool(false);
                placement["skipped"] = Value::Bool(true);
                placement["reason"] = serde_json::json!("systemd-unit-condition-unmet");
                placement["evidence"] = condition_skip_placement_evidence(module_dir, &step.step_id)?;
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
                super::halt_step(halted_steps, &manifest.id, &step.step_id, Band::RestartServices);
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

fn aggregate_execution(profile: &Profile, states: &BTreeMap<String, ModuleExecution>) -> ModuleExecution {
    let mut aggregate = empty_execution();
    for module_id in &profile.modules {
        let Some(state) = states.get(module_id) else {
            continue;
        };
        aggregate.ok &= state.ok;
        aggregate.changed |= state.changed;
        aggregate.operation_count += state.operation_count;
        if aggregate.first_missing_signal.is_none() {
            aggregate.first_missing_signal = state.first_missing_signal.clone();
        }
        aggregate.placements.extend(state.placements.iter().cloned());
        aggregate.stamps.extend(state.stamps.iter().cloned());
    }
    aggregate
}

/// Run only intent stages inside the engine-breath skeleton, with staging and
/// renewal intentionally left to the caller. ReportHome returns the accumulated
/// module execution rather than writing a profile receipt.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_single_intent_breath(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: &UpdateMode<'_>,
    projection: &ProfileProjection,
    disabled_modules: &BTreeSet<String>,
    context: Option<&crate::RunContext>,
    carrier: Option<&crate::atoms::r#do::transaction::RunCarrierRef>,
    active_lane: Option<&str>,
    stages: &[Band],
) -> Result<ModuleExecution, String> {
    if profile.modules.len() != 1 {
        return Err("single-intent-breath-requires-one-module".to_string());
    }
    let mut state = RunState {
        run_id: "single-intent-breath".into(),
        apply: mode.is_software_apply(),
        ok: true,
        outside_module_failure: false,
        suite_ok: true,
        changed: false,
        first_missing_signal: "none".into(),
        engine_debt: None,
        module_count: profile.modules.len(),
        operation_count: 0,
        module_states: BTreeMap::new(),
        engine_stamps: Vec::new(),
        visited_bands: Vec::new(),
        band_failures: Vec::new(),
        run_started: Instant::now(),
        transaction_state: Value::Null,
        settlement: None,
        defer_terminal: false,
        requested_latest_alias: None,
    };
    let mut halted_modules = BTreeSet::new();
    let mut halted_steps = HaltedSteps::new();
    let mut halt_origins = BTreeMap::new();
    let mut routine_states = BTreeMap::new();
    let mut report = None;
    let mut intent_error = None;

    let _ = super::walk_breath(|breath| match breath {
        super::EngineBreath::RenewSelf | super::EngineBreath::StageProfile => Ok(()),
        super::EngineBreath::WalkIntents => {
            let mut intent = IntentWalk {
                profile,
                module_root,
                receipt_dir,
                mode,
                projection,
                disabled_modules,
                context,
                active_lane,
                stop_on_stage_error: true,
                carrier,
                state: &mut state,
                halted_modules: &mut halted_modules,
                halted_steps: &mut halted_steps,
                halt_origins: &mut halt_origins,
                routine_states: &mut routine_states,
                pending_error_placements: BTreeMap::new(),
            };
            if let Err(error) = intent.execute_intent(Some(stages), false) {
                intent_error = Some(error);
            }
            Ok(())
        }
        super::EngineBreath::ReportHome => {
            report = Some(aggregate_execution(profile, &state.module_states));
            Ok(())
        }
    });

    let mut report = report.ok_or_else(|| "band-walk-report-home-missing".to_string())?;
    if let Some(error) = intent_error { return Err(error); }
    if state.first_missing_signal != "none" {
        report.ok &= state.ok;
        report
            .first_missing_signal
            .get_or_insert(state.first_missing_signal);
    }
    Ok(report)
}

fn execute_install_step(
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


fn execute_compare_band(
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
                .any(|child| crate::bands::Band::from_placement(child.band) == crate::bands::Band::Compare)
            {
                continue;
            }
        } else if crate::bands::band_for_step(step)? != crate::bands::Band::Compare {
            continue;
        }
        if crate::bands::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"Compare","status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
            continue;
        }
        if let Some(precondition) = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        } {
            result.operation_count += 1;
            let probe = crate::bands::routine::execute_command_precondition(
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
                result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"Compare","status":"blocked","module":manifest.id}));
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::Compare);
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
                crate::bands::Band::Compare,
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
            result.stamps.extend(routine.stamps.iter().filter(|stamp| stamp.band.as_str() == Some("Compare")).cloned());
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if crate::bands::Band::from_placement(child.band) != crate::bands::Band::Compare {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|r| r.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.record_placement(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":"Compare","status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
            }
        } else {
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"Compare","status":if outcome.ok {"completed"} else {"failed"},"module":manifest.id}));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::Compare);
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


fn execute_install_packages_band(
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
                .any(|child| crate::bands::Band::from_placement(child.band) == crate::bands::Band::InstallPackages)
            {
                continue;
            }
        } else if crate::bands::band_for_step(step)?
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
            let probe = crate::bands::routine::execute_command_precondition(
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
            match execute_install_step(step, manifest, module_dir, auth, pa, key) {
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
                if crate::bands::Band::from_placement(child.band) != crate::bands::Band::InstallPackages {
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


fn execute_backfill_files_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    package_authority: Option<&crate::PackageAuthority>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mode_apply: bool,
    module_changed_before_step: bool,
    routine_states: &mut BTreeMap<String, crate::ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut crate::bands::HaltedSteps,
) -> Result<ModuleExecution, String> {
    let band = crate::bands::Band::BackfillFiles;
    let steps = projected_steps.to_vec();
    crate::bands::managed_files::preflight_file_targets(manifest, &steps, projected_routines, Some(band))?;
    crate::atoms::attest::prepare_receipt_parent(module_dir)?;
    let mut result = ModuleExecution {
        ok: true,
        changed: false,
        operation_count: 0,
        first_missing_signal: None,
        placements: Vec::new(),
        stamps: Vec::new(),
    };
    for step in steps {
        if step.tool == "routine" {
            let children = projected_routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            if !children.iter().any(|child| crate::bands::Band::from_placement(child.band) == band) {
                continue;
            }
        } else if crate::bands::band_for_step(&step)? != band {
            continue;
        }
        if crate::bands::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":format!("{:?}",band),"status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
            continue;
        }
        let precondition = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        };
        if let Some(precondition) = precondition {
            result.operation_count += 1;
            let probe = crate::bands::routine::execute_command_precondition(
                &step,
                &precondition,
                manifest,
                module_dir,
            )?;
            if !probe.ok {
                result.ok = false;
                let probe_error = probe
                    .command
                    .as_ref()
                    .map(|r| format!("exit_code={} stderr={}", r.code, r.stderr))
                    .unwrap_or_else(|| probe.message.clone());
                let signal = format!(
                    "step_id={} state=blocked probe_error={probe_error}",
                    step.step_id
                );
                result.first_missing_signal.get_or_insert(signal.clone());
                result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":format!("{:?}", band),"status":"blocked","module":manifest.id}));
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, band);
                    continue;
                }
                break;
            }
        }
        result.operation_count += 1;
        let outcome = if step.tool == "routine" {
            crate::bands::routine::execute_routine(
                &step,
                manifest,
                module_dir,
                software_authorization,
                package_authority,
                mode_apply,
                invocation,
                Some(routine_states),
                band,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            crate::bands::routine::execute_validated_step(
                &step,
                manifest,
                module_dir,
                software_authorization,
                package_authority,
                module_changed_before_step || result.changed,
                invocation,
                None,
            )?
        };
        if step.tool == "routine" {
            let routine = routine_states
                .get(step.step_id.as_str())
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(routine.stamps.iter().filter(|stamp| stamp.band.as_str() == Some("BackfillFiles")).cloned());
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if crate::bands::Band::from_placement(child.band) == band {
                    let receipt = routine
                        .children
                        .iter()
                        .find(|r| {
                            r.get("name").and_then(Value::as_str) == Some(child.name.as_str())
                        })
                        .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                    let status = receipt
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("failed");
                    result.record_placement(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":format!("{:?}",band),"status":status,"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
                }
            }
        } else {
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":format!("{:?}", band),"status":if outcome.ok {"completed"} else {"failed"},"module":manifest.id}));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            if result.first_missing_signal.is_none() {
                result.first_missing_signal = Some(format!(
                    "step_id={} defect={}",
                    step.step_id, outcome.message
                ));
            }
            if manifest.isolation.as_deref() == Some("per-step") {
                crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, band);
            }
            if step.on_failure == OnFailure::Stop
                && manifest.isolation.as_deref() != Some("per-step")
            {
                break;
            }
        }
    }
    Ok(result)
}


fn execute_propose_edits_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    source_module_dir: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
    mode_apply: bool,
    routine_states: &mut BTreeMap<String, crate::ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut crate::bands::HaltedSteps,
    active_lane: Option<&str>,
    module_changed_before_band: bool,
) -> Result<ModuleExecution, String> {
    let _config_lane = ConfigActiveLaneGuard::enter(active_lane);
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
                .any(|child| crate::bands::Band::from_placement(child.band) == crate::bands::Band::ProposeEdits)
            {
                continue;
            }
        } else if crate::bands::band_for_step(step)?
            != crate::bands::Band::ProposeEdits
        {
            continue;
        }
        if crate::bands::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"ProposeEdits","status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
            continue;
        }
        if let Some(precondition) = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        } {
            result.operation_count += 1;
            let probe = crate::bands::routine::execute_command_precondition(
                step,
                &precondition,
                manifest,
                module_dir,
            )?;
            result.record_placement(serde_json::json!({"step_id":format!("{}#precondition", step.step_id),"tool":step.tool,"permutation":step.permutation,"band":"ProposeEdits","status":if probe.ok {"completed"} else {"blocked"},"ok":probe.ok,"changed":probe.changed,"skipped":probe.skipped,"message":probe.message,"command":probe.command,"module":manifest.id,"precondition_for":step.step_id}));
            if !probe.ok {
                result.ok = false;
                // Output is untrusted, potentially multiline and credential-bearing.
                // The module crossing needs the coded outcome, not a transcript.
                let detail = probe
                    .command
                    .as_ref()
                    .map(|r| format!("exit_code={}", r.code))
                    .unwrap_or_else(|| "command-precondition-failed".to_string());
                let signal = format!(
                    "step_id={} state=blocked probe_error={detail}",
                    step.step_id
                );
                result.first_missing_signal.get_or_insert(signal);
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(
                        halted_steps,
                        &manifest.id,
                        &step.step_id,
                        crate::bands::Band::ProposeEdits,
                    );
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
                crate::bands::Band::ProposeEdits,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            crate::bands::routine::execute_validated_step_with_source(
                step,
                manifest,
                module_dir,
                source_module_dir,
                auth,
                pa,
                module_changed_before_band || result.changed,
                key,
                active_lane,
            )?
        };
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            result.stamps.extend(routine.stamps.iter().filter(|stamp| stamp.band.as_str() == Some("ProposeEdits")).cloned());
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if crate::bands::Band::from_placement(child.band) != crate::bands::Band::ProposeEdits {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|r| r.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.record_placement(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":"ProposeEdits","status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
            }
        } else {
            result.record_placement(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"ProposeEdits","status":if outcome.skipped {"skipped"} else if outcome.ok {"completed"} else {"failed"},"ok":outcome.ok,"changed":outcome.changed,"skipped":outcome.skipped,"message":outcome.message,"command":outcome.command,"module":manifest.id}));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                crate::bands::halt_step(
                    halted_steps,
                    &manifest.id,
                    &step.step_id,
                    crate::bands::Band::ProposeEdits,
                );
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
