#[path = "managed-files/index.rs"]
pub(crate) mod managed_files;
pub(crate) mod beam;
#[path = "config-propose/index.rs"]
pub(crate) mod config_propose;
#[path = "aur-ratchet/index.rs"]
pub(crate) mod aur_ratchet;
#[path = "package-set/index.rs"]
pub(crate) mod package_set;
#[path = "renew-self/index.rs"]
pub(crate) mod renew_self;
#[path = "migrations/index.rs"]
pub(crate) mod migrations;
pub(crate) mod module_artifact_debt;
pub(crate) mod routine;
pub(crate) mod update_dispatch;
pub(crate) mod source_authority;
pub(crate) mod intent_walk;
pub(crate) use intent_walk::run_single_intent_breath;
#[path = "report-home/index.rs"]
pub(crate) mod report_home;
#[path = "service-runtime/index.rs"]
pub(crate) mod service_runtime;
#[path = "stage-profile/index.rs"]
pub(crate) mod stage_profile;
#[path = "hermes-maintenance/index.rs"]
pub(crate) mod hermes_maintenance;
#[path = "systemd-units/index.rs"]
pub(crate) mod systemd_units;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Band {
    RenewSelf,
    Migrations,
    StageProfile,
    ManagedFiles,
    ServiceRuntime,
    PackageSet,
    AurRatchet,
    DotFiles,
    ConfigPropose,
    SystemdUnits,
    HermesMaintenance,
    ReportHome,
}

/// The intent vocabulary, not an execution schedule: module declarations
/// supply the order in which these bands are visited.
pub(crate) const CANONICAL_INTENT_BANDS: [Band; 8] = [
    Band::ManagedFiles,
    Band::ServiceRuntime,
    Band::PackageSet,
    Band::AurRatchet,
    Band::DotFiles,
    Band::ConfigPropose,
    Band::SystemdUnits,
    Band::HermesMaintenance,
];

impl Band {
    pub(crate) const fn from_placement(placement: crate::tools::Placement) -> Band {
        match placement {
            crate::tools::Placement::RenewSelf => Band::RenewSelf,
            crate::tools::Placement::Migrations => Band::Migrations,
            crate::tools::Placement::StageProfile => Band::StageProfile,
            crate::tools::Placement::ManagedFiles => Band::ManagedFiles,
            crate::tools::Placement::ServiceRuntime => Band::ServiceRuntime,
            crate::tools::Placement::PackageSet => Band::PackageSet,
            crate::tools::Placement::AurRatchet => Band::AurRatchet,
            crate::tools::Placement::DotFiles => Band::DotFiles,
            crate::tools::Placement::ConfigPropose => Band::ConfigPropose,
            crate::tools::Placement::SystemdUnits => Band::SystemdUnits,
            crate::tools::Placement::HermesMaintenance => Band::HermesMaintenance,
            crate::tools::Placement::ReportHome => Band::ReportHome,
        }
    }
}

pub(crate) fn band_for_step(step: &crate::tools::routine::ValidatedStep) -> Result<Band, String> {
    crate::tools::routine::placement_for_step(step).map(Band::from_placement)
}

pub(crate) type HaltedSteps = BTreeMap<(String, String), String>;

pub(crate) fn engine_artifact_exhaustion_debt(
    receipt_dir: &Path,
    apply: bool,
    preflight: Option<&crate::module_dispatch::ModuleExecution>,
) -> Option<crate::bands::report_home::EngineArtifactExhaustionDebt> {
    if !apply {
        return None;
    }
    let preflight_path = receipt_dir.join("engine-preflight/run.json");
    let receipt = crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &preflight_path)
        .or_else(|| serde_json::from_str::<serde_json::Value>(&crate::atoms::ask::raw_text(&preflight_path).ok()?).ok())?;
    let signal = receipt
        .get("first_missing_signal")
        .and_then(serde_json::Value::as_str)?;
    if let Some(preflight) = preflight {
        if preflight.ok
            || preflight.changed
            || preflight.first_missing_signal.as_deref() != Some(signal)
        {
            return None;
        }
    }
    let count_text = signal.strip_prefix("engine-artifact-candidates-exhausted count=")?;
    let candidate_count = count_text.parse::<usize>().ok()?;
    if candidate_count == 0 || candidate_count.to_string() != count_text {
        return None;
    }
    if receipt.get("schema").and_then(serde_json::Value::as_str)
        != Some(crate::bands::renew_self::PREFLIGHT_SCHEMA)
        || receipt.get("ok").and_then(serde_json::Value::as_bool) != Some(false)
        || receipt.get("apply").and_then(serde_json::Value::as_bool) != Some(true)
        || receipt.get("engine_lane").and_then(serde_json::Value::as_str) != Some("artifact")
        || receipt.get("blocked_target").and_then(serde_json::Value::as_str)
            != Some("configured-source@ordered-engine-release-candidates")
        || receipt.get("changed").and_then(serde_json::Value::as_bool) != Some(false)
        || receipt.get("old_engine_preserved").and_then(serde_json::Value::as_bool)
            != Some(true)
        || !receipt
            .get("installed_sha256")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|digest| !digest.is_empty())
        || receipt.get("staged_sha256").is_none_or(|digest| !digest.is_null())
        || receipt.get("reexec").is_none_or(|reexec| !reexec.is_null())
        || receipt
            .get("successor_promoted_only_after")
            .and_then(serde_json::Value::as_str)
            != Some("not-proven")
    {
        return None;
    }
    let candidates = receipt
        .get("engine_release_candidates")
        .and_then(serde_json::Value::as_array)?;
    if candidates.len() != candidate_count
        || candidates.iter().enumerate().any(|(index, candidate)| {
            candidate
                .get("candidate_index")
                .and_then(serde_json::Value::as_u64)
                != Some((index + 1) as u64)
                || candidate
                    .get("observed")
                    .and_then(|observed| observed.get("configured"))
                    .and_then(serde_json::Value::as_bool)
                    != Some(true)
                || candidate
                    .get("final-state")
                    .and_then(|final_state| final_state.get("selected"))
                    .and_then(serde_json::Value::as_bool)
                    != Some(false)
                || !candidate
                    .get("final-state")
                    .and_then(|final_state| final_state.get("blocker"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|blocker| !blocker.is_empty())
        })
    {
        return None;
    }
    Some(crate::bands::report_home::EngineArtifactExhaustionDebt {
        ok: false,
        first_missing_signal: signal.to_owned(),
        candidate_count,
        candidates: candidates.clone(),
        preflight_receipt: "engine-preflight/run.json".to_owned(),
    })
}

fn engine_content_seat_absent(path: &Path) -> Result<bool, String> {
    match crate::atoms::ask::nofollow_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(format!(
            "engine-content-seat-observation-failed {}: {error}",
            path.display()
        )),
    }
}

pub(crate) fn halt_step(
    halted_steps: &mut HaltedSteps,
    module_id: &str,
    step_id: &str,
    band: Band,
) {
    halted_steps
        .entry((module_id.to_string(), step_id.to_string()))
        .or_insert_with(|| format!("{band:?}"));
}

pub(crate) fn step_halted(
    halted_steps: &HaltedSteps,
    module_id: &str,
    step_id: &str,
) -> bool {
    halted_steps.contains_key(&(module_id.to_string(), step_id.to_string()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EngineBreath {
    RenewSelf,
    StageProfile,
    WalkIntents,
    ReportHome,
}

pub(crate) fn walk_breath(mut enter: impl FnMut(EngineBreath) -> Result<(), String>) -> Result<(), String> {
    let mut first_error = None;
    for stage in [EngineBreath::RenewSelf, EngineBreath::StageProfile, EngineBreath::WalkIntents, EngineBreath::ReportHome] {
        let result = match stage {
            EngineBreath::RenewSelf => renew_self::enter(&mut |_| enter(stage)),
            EngineBreath::StageProfile => stage_profile::enter(&mut |_| enter(stage)),
            EngineBreath::WalkIntents => enter(stage),
            EngineBreath::ReportHome => report_home::enter(&mut |_| enter(stage)),
        };
        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn record_downstream_blocked_for_module(
    state: &mut crate::bands::report_home::RunState,
    current_module: &str,
    halted_modules: &BTreeSet<String>,
    halt_origins: &BTreeMap<String, String>,
    halted_steps: &HaltedSteps,
    band: Band,
    steps: &[crate::tools::ladder::ValidatedStep],
    routines: &BTreeMap<String, Vec<crate::tools::ladder::ProjectedRoutineChild>>,
) {
    for module_id in halted_modules.iter().filter(|id| id.as_str() == current_module) {
        let Some(blocked_by) = halt_origins.get(module_id) else {
            continue;
        };
        state
            .module_states
            .entry(module_id.clone())
            .or_insert_with(|| crate::module_dispatch::ModuleExecution {
                ok: false,
                changed: false,
                operation_count: 0,
                first_missing_signal: Some(blocked_by.clone()),
                failure_summary: Some("Module execution was blocked by an earlier failure.".to_string()),
                failure_detail: Some(format!("blocked_by={blocked_by}")),
                placements: Vec::new(),
                stamps: Vec::new(),
            })
            .placements
            .push(serde_json::json!({
                "module": module_id,
                "band": format!("{band:?}"),
                "status": "blocked",
                "ok": false,
                "changed": false,
                "blocked_by": blocked_by,
            }));
    }
    for ((module_id, step_id), origin_band) in halted_steps.iter().filter(|((id, _), _)| id == current_module) {
        let declared = steps.iter().find(|step| &step.step_id == step_id).is_some_and(|step| {
            if step.tool == "routine" {
                routines.get(step_id).is_some_and(|children| children.iter().any(|child| crate::bands::Band::from_placement(child.band) == band))
            } else {
                crate::bands::band_for_step(step).is_ok_and(|placement| placement == band)
            }
        });
        if !declared { continue; }
        state
            .module_states
            .entry(module_id.clone())
            .or_insert_with(|| crate::module_dispatch::ModuleExecution {
                ok: false,
                changed: false,
                operation_count: 0,
                first_missing_signal: Some(format!("step-halted-{step_id}")),
                failure_summary: Some("The module step was halted after an earlier failure.".to_string()),
                failure_detail: Some(format!("blocked_by_step={step_id}; originating_band={origin_band}")),
                placements: Vec::new(),
                stamps: Vec::new(),
            })
            .placements
            .push(serde_json::json!({
                "module": module_id,
                "routine": step_id,
                "band": format!("{band:?}"),
                "originating_band": origin_band,
                "status": "blocked",
                "ok": false,
                "changed": false,
                "blocked_by": step_id,
            }));
    }
}

fn remember_halt_origins(
    halted_modules: &BTreeSet<String>,
    halt_origins: &mut BTreeMap<String, String>,
    band: Band,
) {
    let origin = format!("{band:?}");
    for module_id in halted_modules {
        halt_origins.entry(module_id.clone()).or_insert_with(|| origin.clone());
    }
}

use crate::bands::stage_profile::groups::read_device_module_policy;
use crate::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

pub(crate) fn run_profile_engine(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: UpdateMode,
) -> Result<(), String> {
    let _engine_lock = ensure_press_engine_lock(mode.is_software_apply())?;
    read_device_module_policy()?;
    if mode.is_software_apply() {
        crate::atoms::r#do::ritual::guard_unarmed_act(mode.invocation(), &profile.id)?;
    }
    // Reconciliation can write proposal rows, so it follows the generic apply guard.
    crate::interactables::reconcile_for_profile_run(profile);
    let run_id = run_id_from_stamp();
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&run_id);
    let receipt_dir = if receipt_dir.is_absolute() { receipt_dir.to_path_buf() }
        else { std::env::current_dir().map_err(|error| error.to_string())?.join(receipt_dir) };
    let parent = receipt_dir.parent().ok_or("receipt-dir-parentless-path")?;
    crate::atoms::attest::prepare_receipt_parent(parent)?;
    let parent_lock = crate::atoms::attest::convergence_receipts::lock_receipt_parent_exclusive(&receipt_dir, "receipt-start")?;
    let effective = crate::atoms::attest::convergence_receipts::materialize_latest_receipt_dir(&receipt_dir, &run_id, "run-profile", "receipt-start")?;
    drop(parent_lock);
    let _receipt_run_lock = crate::atoms::attest::convergence_receipts::lock_receipt_directory(&effective)?;
    let _receipt_scope = crate::receipts::ReceiptScopeGuard::enter(&effective);
    run_profile_engine_with_preflight(
        profile,
        module_root,
        &effective,
        mode,
        None,
        false,
        None,
        None,
    )
}

pub(crate) fn run_profile_engine_with_preflight(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: UpdateMode<'_>,
    requested_latest_alias: Option<&Path>,
    skip_preflight: bool,
    completed_preflight: Option<ModuleExecution>,
    suite_debt: Option<&str>,
) -> Result<(), String> {
    let policy = read_device_module_policy()?;
    crate::bands::stage_profile::reconcile_legacy_module_seats(profile, module_root, receipt_dir, &mode)?;
    let projection = load_profile_projection(profile, module_root, &policy.disabled_modules)?;
    run_profile_engine_with_projection(
        profile,
        module_root,
        receipt_dir,
        &mode,
        skip_preflight,
        completed_preflight,
        suite_debt,
        &projection,
        None,
        None,
        requested_latest_alias,
        false,
    )
}

pub(crate) fn run_profile_engine_with_projection(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: &UpdateMode<'_>,
    skip_preflight: bool,
    mut completed_preflight: Option<ModuleExecution>,
    suite_debt: Option<&str>,
    projection: &ProfileProjection,
    context: Option<&crate::RunContext>,
    carrier: Option<&crate::atoms::r#do::transaction::RunCarrierRef>,
    requested_latest_alias: Option<&Path>,
    materialize_on_stage: bool,
) -> Result<(), String> {
    // Rolling transactions own the surrounding scope through rollback.
    let _receipt_carrier = carrier.is_none().then(crate::receipts::ReceiptCarrierGuard::start);
    let _deed_carrier = carrier.is_none().then(crate::deeds::DeedCarrierGuard::press);
    let _touch = if carrier.is_none() {
        Some(crate::atoms::touch::TouchGuard::start())
    } else {
        None
    };
    let _observation_guard = crate::deeds::ObservationGuard::enter(!mode.is_software_apply());
    let _config_lane = config_propose::ConfigActiveLaneGuard::enter(
        context.map(|value| value.face.as_str()),
    );
    crate::receipts::clear_config_state_receipts(receipt_dir)?;
    let mut active_profile = profile.clone();
    let mut active_projection = projection.clone();
    let mut standing_profile_debt_validated = false;
    let mut rerun_preflight_after_stage = false;
    let mut touch_root = crate::bands::renew_self::engine_source_root();
    let apply = mode.is_software_apply();
    let invocation = mode.invocation();
    let run_started = Instant::now();

    let run_id = context.map(|context| context.run_id.clone()).unwrap_or_else(run_id_from_stamp);
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&run_id);
    let _receipt_scope = crate::receipts::ReceiptScopeGuard::enter(receipt_dir);
    let _deed_context = crate::deeds::ContextGuard::enter(Some(&run_id), None, "run-elapsed");
    let mut state = crate::bands::report_home::RunState {
        run_id: run_id.clone(),
        apply,
        ok: true,
        outside_module_failure: false,
        suite_ok: true,
        changed: false,
        first_missing_signal: "none".to_string(),
        engine_debt: None,
        engine_failure: None,
        module_count: active_profile.modules.len(),
        operation_count: 0,
        module_states: BTreeMap::new(),
        engine_stamps: Vec::new(),
        visited_bands: Vec::new(),
        band_failures: Vec::new(),
        run_started,
        transaction_state: serde_json::Value::Null,
        settlement: None,
        defer_terminal: materialize_on_stage,
        requested_latest_alias: requested_latest_alias.map(Path::to_path_buf),
    };
    let mut halted_modules: BTreeSet<String> = BTreeSet::new();
    let mut halted_steps: HaltedSteps = BTreeMap::new();
    let mut halt_origins: BTreeMap<String, String> = BTreeMap::new();
    let mut routine_states: BTreeMap<String, BTreeMap<String, crate::ModuleWalkState>> =
        BTreeMap::new();
    let mut final_result: Option<Result<(), String>> = None;
    let mut managed_files_gate_error: Option<String> = None;
    let carried_policy = carrier.or_else(|| context.map(|value| &value.carrier))
        .and_then(|value| value.borrow().device_module_policy.clone());
    let device_module_policy = match carried_policy {
        Some(policy) => policy,
        None => read_device_module_policy()?,
    };
    let _walk_result = walk_breath(|stage| {
        state.visited_bands.push(format!("{stage:?}"));
        let stage_result = (|| -> Result<(), String> {
            match stage {
            EngineBreath::RenewSelf => {
                if let Some(suite_debt) = suite_debt {
                    state.ok = false;
                    state.outside_module_failure = true;
                    state.suite_ok = false;
                    state.first_missing_signal = suite_debt.to_string();
                }

                if skip_preflight {
                    if let Some(preflight) = completed_preflight.take() {
                        state.engine_stamps.extend(preflight.stamps.iter().cloned());
                        state.operation_count += preflight.operation_count;
                        if preflight.changed {
                            state.changed = true;
                        }
                        if !preflight.ok {
                            let preflight_signal = preflight
                                .first_missing_signal
                                .clone()
                                .unwrap_or_else(|| "harmonia-engine-preflight-failed".to_string());
                            if apply
                                && materialize_on_stage
                                && crate::bands::renew_self::is_stale_staged_validation_failure(
                                    &preflight,
                                )
                            {
                                rerun_preflight_after_stage = true;
                            } else if let Some(debt) =
                                crate::bands::engine_artifact_exhaustion_debt(
                                    receipt_dir,
                                    apply,
                                    Some(&preflight),
                                )
                            {
                                state.engine_debt = Some(debt);
                                standing_profile_debt_validated = apply && materialize_on_stage;
                            } else {
                                state.ok = false;
                                state.engine_failure = Some(crate::bands::report_home::engine_failure(&preflight));
                                if state.first_missing_signal == "none" {
                                    state.first_missing_signal = preflight_signal;
                                }
                                state.outside_module_failure = true;
                            }
                        }
                    }
                } else {
                    // Engine-plane self-update is automatic in every profile run. It has its
                    // own receipt and never derives from, nor widens, module hard consent.
                    let preflight =
                        crate::bands::renew_self::run(module_root, receipt_dir, apply, invocation)?;
                    state.engine_stamps.extend(preflight.stamps.iter().cloned());
                    state.operation_count += preflight.operation_count;
                    if preflight.changed {
                        state.changed = true;
                    }
                    if !preflight.ok {
                        let preflight_signal = preflight
                            .first_missing_signal
                            .clone()
                            .unwrap_or_else(|| "harmonia-engine-preflight-failed".to_string());
                        if let Some(debt) = crate::bands::engine_artifact_exhaustion_debt(
                            receipt_dir,
                            apply,
                            Some(&preflight),
                        ) {
                            state.engine_debt = Some(debt);
                            standing_profile_debt_validated = apply && materialize_on_stage;
                        } else {
                            // An observation failure is a named blocker in both
                            // report-only and apply modes; never report convergence
                            // from an unavailable probe.
                            state.ok = false;
                            state.engine_failure = Some(crate::bands::report_home::engine_failure(&preflight));
                            state.first_missing_signal = preflight_signal;
                            state.outside_module_failure = true;
                        }
                    }
                }

                if active_profile.modules.is_empty() {
                    state.ok = false;
                    state.outside_module_failure = true;
                    state.first_missing_signal = "profile-modules-empty".to_string();
                }
            }
            EngineBreath::StageProfile => {
                migrations::enter(&mut |_| {
                    migrations::run_profile_hotfixes(profile, receipt_dir, invocation);
                    Ok(())
                })?;
                // A failed stage still reaches the global ManagedFiles prelude, as it
                // did when the prelude ran later in the band walk.
                let stage_result = (|| -> Result<(), String> {
                if apply && materialize_on_stage {
                    let engine_source_root = crate::bands::renew_self::engine_source_root();
                    let standing_profile_root = module_root
                        .parent()
                        .ok_or_else(|| {
                            "stage-profile-installed-module-root-parent-missing".to_string()
                        })?;
                    let use_standing_profile = standing_profile_debt_validated
                        && engine_content_seat_absent(&engine_source_root)?;
                    if use_standing_profile {
                        if let Some(source_root) = standing_profile_root.parent().and_then(Path::parent) {
                            touch_root = source_root.to_path_buf();
                        }
                    }
                    let refreshed = if use_standing_profile {
                        crate::bands::stage_profile::materialize_standing_profile(
                            &standing_profile_root,
                            &active_profile.id,
                            module_root,
                            receipt_dir,
                            invocation.ok_or_else(|| {
                                "stage-profile-invocation-key-missing".to_string()
                            })?,
                            context,
                            carrier,
                            active_profile.syzygy_declaration.clone(),
                        )?
                    } else {
                        crate::bands::stage_profile::materialize(
                            &engine_source_root,
                            &active_profile.id,
                            module_root,
                            receipt_dir,
                            "owner",
                            invocation.ok_or_else(|| {
                                "stage-profile-invocation-key-missing".to_string()
                            })?,
                            context,
                            carrier,
                            active_profile.syzygy_declaration.clone(),
                        )?
                    };
                    active_profile = refreshed;
                    let target_carrier = carrier.or_else(|| context.map(|value| &value.carrier));
                    let Some(target_carrier) = target_carrier else {
                        return Err("stage-profile-transaction-carrier-missing".to_string());
                    };
                    let value = target_carrier.borrow();
                    active_profile = value
                        .refreshed_profile_value
                        .clone()
                        .unwrap_or(active_profile.clone());
                    active_projection = value
                        .projection
                        .clone()
                        .ok_or_else(|| "stage-profile-projection-not-sealed".to_string())?;
                    // The initial preflight may have observed the old installed module
                    // root. Once molt has installed the fresh profile, proof that same
                    // fresh root before any later band can consume the deferred result.
                    if rerun_preflight_after_stage {
                        rerun_preflight_after_stage = false;
                        let fresh = crate::bands::renew_self::run(
                            module_root,
                            receipt_dir,
                            apply,
                            invocation,
                        )?;
                        state.engine_stamps.extend(fresh.stamps.iter().cloned());
                        state.operation_count += fresh.operation_count;
                        state.changed |= fresh.changed;
                        if !fresh.ok {
                            let signal = fresh
                                .first_missing_signal
                                .clone()
                                .unwrap_or_else(|| "harmonia-engine-preflight-failed".into());
                            if let Some(debt) = crate::bands::engine_artifact_exhaustion_debt(
                                receipt_dir,
                                apply,
                                Some(&fresh),
                            ) {
                                state.engine_debt = Some(debt);
                            } else {
                                state.ok = false;
                                state.engine_failure = Some(crate::bands::report_home::engine_failure(&fresh));
                                if state.first_missing_signal == "none" {
                                    state.first_missing_signal = signal.clone();
                                }
                                state.outside_module_failure = true;
                            }
                        }
                    }
                    if let Some(transaction) = value.sealed_projection.as_ref() {
                        crate::atoms::r#do::ritual::arm_shadow(&transaction.sealed.snapshot, &transaction.sealed.services);
                    }
                }
                Ok(())
                })();
                // The walk used to record a stage failure before ManagedFiles ran.
                if let Err(error) = &stage_result {
                    if !device_module_policy.safe_modules.is_empty() {
                        crate::atoms::r#do::ritual::refuse_shadow(error.clone());
                    }
                    state.ok = false;
                    state.outside_module_failure = true;
                    if state.first_missing_signal == "none" {
                        state.first_missing_signal = format!("band={stage:?} failure={error}");
                    }
                }
                if let Some(target_carrier) =
                    carrier.or_else(|| context.map(|value| &value.carrier))
                {
                    let value = target_carrier.borrow();
                    if let Some(refreshed) = value.refreshed_profile_value.as_ref() {
                        active_profile = refreshed.clone();
                    }
                    if let Some(refreshed) = value.projection.as_ref() {
                        active_projection = refreshed.clone();
                    }
                }
                // A renew-self re-exec starts a new press; earlier writes are not
                // present in this process's collector. Load only after staging.
                crate::atoms::touch::attach(crate::atoms::touch::load(&touch_root, &active_profile.id));
                let beam_result = crate::bands::beam::evaluate_global_beam_gate(
                    &active_profile,
                    receipt_dir,
                    apply,
                    &mut active_projection,
                    carrier.or_else(|| context.map(|value| &value.carrier)),
                    &mut state.module_states,
                    &mut halted_modules,
                    &mut state.ok,
                    &mut state.outside_module_failure,
                    &mut state.first_missing_signal,
                );
                // The gate used to belong to ManagedFiles; retain that origin for
                // malformed-beam blocked placements, even though it runs earlier.
                remember_halt_origins(&halted_modules, &mut halt_origins, crate::bands::Band::ManagedFiles);
                // Report a gate error at its former ManagedFiles boundary. A stage
                // error retains precedence and its own shadow refusal path.
                managed_files_gate_error = beam_result.err();
                stage_result?;
            }
            EngineBreath::WalkIntents => {
                if let Some(error) = managed_files_gate_error.take() {
                    let named = format!("band=ManagedFiles failure={error}");
                    state.ok = false;
                    state.outside_module_failure = true;
                    if state.first_missing_signal == "none" {
                        state.first_missing_signal = named;
                    }
                    state.band_failures.push(serde_json::json!({"band":"ManagedFiles", "status":"failed", "failure":error}));
                    let _ = config_propose::run_stale_interactables_epilogue(
                        &active_profile,
                        &active_projection,
                        &device_module_policy.disabled_modules,
                        &mut state.module_states,
                        &halted_modules,
                        &halted_steps,
                        Err(error),
                    );
                    state.module_count = active_profile.modules.len();
                } else {
                    let mut walk_propose_result = Ok(());
                    for module_id in &active_profile.modules {
                        let mut intent_profile = active_profile.clone();
                        intent_profile.modules = vec![module_id.clone()];
                        let mut intent_walk = crate::bands::intent_walk::IntentWalk {
                            profile: &intent_profile,
                            module_root,
                            receipt_dir,
                            mode,
                            projection: &active_projection,
                            disabled_modules: &device_module_policy.disabled_modules,
                            context,
                            active_lane: None,
                            stop_on_stage_error: false,
                            carrier,
                            state: &mut state,
                            halted_modules: &mut halted_modules,
                            halted_steps: &mut halted_steps,
                            halt_origins: &mut halt_origins,
                            routine_states: &mut routine_states,
                        };
                        if let Err(error) = intent_walk.execute_intent(None, false) {
                            if walk_propose_result.is_ok() {
                                walk_propose_result = Err(error);
                            }
                        }
                    }
                    state.module_count = active_profile.modules.len();
                    let walk_failed = walk_propose_result.is_err();
                    let epilogue_result = config_propose::run_stale_interactables_epilogue(
                        &active_profile, &active_projection, &device_module_policy.disabled_modules,
                        &mut state.module_states, &halted_modules, &halted_steps, walk_propose_result,
                    );
                    if !walk_failed {
                        epilogue_result?;
                    }
                }
            }
            EngineBreath::ReportHome => {
                let target_carrier = carrier.or_else(|| context.map(|value| &value.carrier));
                state.transaction_state =
                    crate::bands::report_home::serialize_transaction_state(target_carrier)?;
                state.settlement = Some(if state.ok {
                    crate::bands::report_home::SettlementOutcome::Success
                } else if !state.apply {
                    crate::bands::report_home::SettlementOutcome::ReportOnlyFailure
                } else {
                    crate::bands::report_home::SettlementOutcome::ApplyFailure(
                        state.first_missing_signal.clone(),
                    )
                });
                let report_state = std::mem::replace(
                    &mut state,
                    crate::bands::report_home::RunState {
                        run_id: String::new(),
                        apply: false,
                        ok: false,
                        outside_module_failure: true,
                        suite_ok: false,
                        changed: false,
                        first_missing_signal: String::new(),
                        engine_debt: None,
                        engine_failure: None,
                        module_count: 0,
                        operation_count: 0,
                        module_states: BTreeMap::new(),
                        engine_stamps: Vec::new(),
                        visited_bands: Vec::new(),
                        band_failures: Vec::new(),
                        run_started: Instant::now(),
                        transaction_state: serde_json::Value::Null,
                        settlement: None,
                        defer_terminal: false,
                        requested_latest_alias: None,
                    },
                );
                final_result = Some(crate::bands::report_home::settle(
                    report_state,
                    &active_profile,
                    &active_projection,
                    module_root,
                    receipt_dir,
                    target_carrier,
                ));
            }
            }
            Ok(())
        })();
        if let Err(error) = stage_result {
            let named = format!("band={stage:?} failure={error}");
            state.ok = false;
            state.outside_module_failure = true;
            if state.first_missing_signal == "none" {
                state.first_missing_signal = named;
            }
            state.band_failures.push(serde_json::json!({"band":format!("{stage:?}"), "status":"failed", "failure":error}));
        }
        Ok(())
    });
    match final_result {
        Some(result) => result,
        None => Err("band-walk-report-home-missing".to_string()),
    }
}
