//! Coordinates the profile breath and settles its sealed projection.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    rc::Rc,
};

use crate::atoms::r#do::ritual;
use crate::atoms::r#do::transaction::convergence_lock::{
    self, ConvergenceLockFailure, ConvergenceLockGuard, EngineRunLockGuard, ReexecLockHandoff,
};
use crate::atoms::r#do::transaction::{
    self, cleanup_projection_temporaries, finish_shadow_rollback, pointer_restore_errors,
    ProjectionTransaction, Snapshot, TransactionCensus, TransactionReceipt, TransactionState, UpdatePlan,
};
use crate::bands::{renew_self, run_profile_engine_with_projection, stage_profile::load_profile_projection};
use crate::module_dispatch::ModuleExecution;
use crate::receipts::run_id_from_stamp;
use crate::{Profile, UpdateMode};

#[path = "update_backups.rs"]
mod update_backups;

fn write_transaction_rollback_receipt(
    receipt_dir: &Path,
    txn: &ProjectionTransaction,
    mut receipt: TransactionReceipt,
    failed_step: &str,
    pointer_restores: &[crate::known_good_ledger::KnownGoodPointerRestore],
) -> Result<(), String> {
    let pointer_errors = pointer_restore_errors(pointer_restores);
    let mut rollback_errors = txn.rollback_errors.clone();
    rollback_errors.extend(pointer_errors.iter().cloned());
    if !pointer_errors.is_empty() {
        receipt.state = TransactionState::RollbackIncomplete;
    }
    let mint = super::syzygy_mint::committed_syzygy_mint_with_sudoers(
        receipt_dir,
        &receipt,
        &txn.sealed.sudoers_fragments,
        &txn.sealed.snapshot.roots,
    );
    crate::atoms::attest::write_transaction_rollback_receipt(
        receipt_dir,
        &receipt,
        &mint,
        Some(failed_step),
        &txn.restored_paths,
        pointer_restores,
        &rollback_errors,
    )
}

pub(crate) fn ensure_press_engine_lock(apply: bool) -> Result<Option<EngineRunLockGuard>, String> {
    convergence_lock::ensure_press_engine_lock(apply, renew_self::reexec_lock_handoff)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RefreshedProfileIdentity {
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ModuleRootConsistency {
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RunCarrier {
    pub device_module_policy: Option<crate::bands::stage_profile::groups::DeviceModulePolicy>,
    /// This run only: populated by actual pointer movement, never quiet success.
    pub rung_promoted: Vec<String>,
    /// Per-surface pointer preimages and the last rung moved to by this run.
    pub known_good_pointer_moves:
        BTreeMap<String, crate::known_good_ledger::KnownGoodPointerMovement>,
    pub projection: Option<crate::bands::stage_profile::ProfileProjection>,
    pub update_plan: Option<UpdatePlan>,
    pub refreshed_profile: Option<RefreshedProfileIdentity>,
    pub module_root_consistency: Option<ModuleRootConsistency>,
    pub transaction_census: Option<TransactionCensus>,
    pub refreshed_profile_value: Option<crate::Profile>,
    pub sealed_snapshot: Option<Snapshot>,
    pub sealed_services: Option<Vec<crate::atoms::ask::change_unit::ServiceStateSnapshot>>,
    pub sealed_projection: Option<ProjectionTransaction>,
    pub deferred_terminal_summary: Option<crate::bands::report_home::DeferredRunSummary>,
    pub pending_run_receipt: Option<serde_json::Value>,
    pub terminal_deed_emitted: bool,
    pub terminal_failures: Vec<crate::hyalos::RunProfileFailure>,
}

pub(crate) type RunCarrierRef = Rc<RefCell<RunCarrier>>;

#[derive(Debug)]
pub(crate) struct RunContext {
    pub run_id: String,
    pub face: String,
    pub(crate) carrier: RunCarrierRef,
}

fn restore_known_good_pointer_movements(
    carrier: &RunCarrierRef,
    receipt_dir: &Path,
) -> Vec<crate::known_good_ledger::KnownGoodPointerRestore> {
    let movements = carrier
        .borrow()
        .known_good_pointer_moves
        .iter()
        .map(|(surface, movement)| (surface.clone(), movement.clone()))
        .collect::<Vec<_>>();
    let root = crate::known_good_ledger::integration_root(receipt_dir);
    let restores = movements
        .iter()
        .map(|(surface, movement)| {
            ritual::restore_journal_pointer(
                &root,
                surface,
                movement.from.as_deref(),
                movement.to.as_deref(),
                movement.pending.as_deref(),
            )
        })
        .collect();
    carrier.borrow_mut().known_good_pointer_moves.clear();
    restores
}

fn attach_pointer_rollback_to_run_receipt(
    carrier: &RunCarrierRef,
    transaction_error: &str,
    restores: &[crate::known_good_ledger::KnownGoodPointerRestore],
    rollback_errors: &[String],
) -> Result<(), String> {
    if restores.is_empty() {
        return Ok(());
    }
    let mut carried = carrier.borrow_mut();
    let run = carried.pending_run_receipt.as_mut()
        .ok_or_else(|| "known-good-pointer-run-receipt-unavailable".to_string())?;
    if run.get("schema").and_then(serde_json::Value::as_str) != Some("harmonia.run_profile.v1") {
        return Err("known-good-pointer-run-receipt-schema-mismatch".into());
    }
    run["error"] = serde_json::json!(transaction_error);
    run["known_good_pointer_restores"] = serde_json::json!(restores);
    run["rollback_errors"] = serde_json::json!(rollback_errors);
    Ok(())
}

// Preserve failure/deed timing while collecting rollback touches in memory.
fn refresh_run_touch_after_rollback(carrier: &RunCarrierRef) -> Result<(), String> {
    let mut carried = carrier.borrow_mut();
    let run = carried.pending_run_receipt.as_mut()
        .ok_or_else(|| "touch-refresh-run-receipt-unavailable".to_string())?;
    let object = run.as_object_mut().ok_or_else(|| "touch-refresh-run-receipt-not-object".to_string())?;
    object.insert("touch".to_string(), crate::atoms::touch::receipt());
    Ok(())
}

#[derive(Default)]
struct TransactionFailureReport {
    primary: String,
    rollback_error: Option<String>,
    pointer_errors: Vec<String>,
    rollback_receipt_error: Option<String>,
    touch_refresh_error: Option<String>,
    failure_receipt_error: Option<String>,
}

impl TransactionFailureReport {
    fn new(primary: String, rollback_error: Option<String>, pointer_errors: Vec<String>) -> Self {
        Self { primary, rollback_error, pointer_errors, ..Self::default() }
    }

    fn finish_receipts(
        mut self,
        carrier: &RunCarrierRef,
        rollback_receipt: Result<(), String>,
        failure_receipt: Result<(), String>,
    ) -> Self {
        self.rollback_receipt_error = rollback_receipt.err();
        if failure_receipt.is_ok() {
            self.touch_refresh_error = refresh_run_touch_after_rollback(carrier).err();
        }
        self.failure_receipt_error = failure_receipt.err();
        self
    }
}

impl std::fmt::Display for TransactionFailureReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.primary)?;
        if let Some(error) = &self.rollback_error {
            write!(f, "; {error}")?;
        }
        for error in &self.pointer_errors {
            write!(f, "; {error}")?;
        }
        if let Some(error) = &self.rollback_receipt_error {
            write!(f, "; rollback-incomplete: rollback-receipt-write-failed: {error}")?;
        }
        if let Some(error) = &self.touch_refresh_error {
            write!(f, "; touch-refresh-failed: {error}")?;
        }
        if let Some(error) = &self.failure_receipt_error {
            write!(f, "; transaction-failure-receipt-write-failed: {error}")?;
        }
        Ok(())
    }
}

fn content_seat_apply_failure(preflight: &ModuleExecution, apply: bool) -> Option<&str> {
    (apply)
        .then(|| preflight.first_missing_signal.as_deref())
        .flatten()
        .filter(|signal| crate::bands::renew_self::is_content_seat_failure(signal))
}

fn write_run_refusal_receipt(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    reason: &str,
) -> Result<(), String> {
    let mut receipt = serde_json::json!({
        "schema": "harmonia.run_profile.v1",
        "ok": false,
        "changed": false,
        "mutation": apply,
        "mode": "refused",
        "profile_id": profile.id,
        "identity": profile.identity,
        "identity_source": crate::device_profile::run_identity_source(),
        "first_missing_signal": reason,
    });
    crate::receipts::bind_run_intent(&mut receipt);
    crate::atoms::attest::convergence_receipts::write_fixed_refusal_receipt(
        receipt_dir,
        &format!("{}-update", profile.id),
        &receipt,
    )
    .map_err(|error| format!("{reason}; update-refusal-receipt-failed: {error}"))
}


fn valid_run_receipt(receipt_dir: &Path) -> Option<serde_json::Value> {
    let path = receipt_dir.join("run.json");
    if !fs::symlink_metadata(&path).ok()?.file_type().is_file() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let receipt = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    if receipt.get("schema").and_then(serde_json::Value::as_str)
        != Some("harmonia.run_profile.v1")
        || receipt.get("ok").and_then(serde_json::Value::as_bool).is_none()
    {
        return None;
    }
    let mutation = receipt.get("mutation").and_then(serde_json::Value::as_bool)?;
    let mode = receipt.get("mode").and_then(serde_json::Value::as_str)?;
    let expected_mode = if mutation { "apply" } else { "report-only" };
    if mode != expected_mode {
        return None;
    }
    crate::receipts::is_current_run_receipt(&receipt).then_some(receipt)
}

fn run_receipt_matches_invocation(
    receipt: &serde_json::Value,
    profile: &Profile,
    apply: bool,
) -> bool {
    receipt.get("profile_id").and_then(serde_json::Value::as_str)
        == Some(profile.id.as_str())
        && receipt.get("identity").and_then(serde_json::Value::as_str)
            == Some(profile.identity.as_str())
        && receipt.get("mutation").and_then(serde_json::Value::as_bool) == Some(apply)
        && receipt.get("mode").and_then(serde_json::Value::as_str)
            == Some(if apply { "apply" } else { "report-only" })
}

fn write_early_failed_run_receipt(
    receipt_dir: &Path,
    profile: &Profile,
    module_root: &Path,
    apply: bool,
    error: &str,
) -> Result<serde_json::Value, String> {
    let signal = transaction_failure_signal(Some(error), "rolling-run-failed-before-receipt");
    let mut receipt = crate::receipts::build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir,
        profile,
        apply,
        false,
        false,
        profile.modules.len(),
        0,
        &signal,
        module_root,
        false,
        0,
        None,
        None,
        None,
        &[],
        None,
    )?;
    receipt["error"] = serde_json::json!(error);
    crate::receipts::bind_run_intent(&mut receipt);
    Ok(receipt)
}

fn finish_receipt_run_marker(
    latest_path: &Path,
    receipt_dir: &Path,
    run_id: &str,
    profile: &str,
) -> Result<(), String> {
    let _parent_lock = crate::atoms::attest::convergence_receipts::lock_receipt_parent_exclusive(
        latest_path, "receipt-run-marker-finish",
    )?;
    let path = receipt_dir.join(".harmonia-in-flight.json");
    let mut marker = crate::atoms::attest::convergence_receipts::read_regular_json(&path)?
        .ok_or_else(|| format!("receipt-run-marker-missing {}", path.display()))?;
    if marker.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id)
        || marker.get("profile").and_then(serde_json::Value::as_str) != Some(profile)
        || marker.get("pid").and_then(serde_json::Value::as_u64) != Some(u64::from(std::process::id()))
        || marker.get("process_start_ticks").and_then(serde_json::Value::as_u64)
            .is_some_and(|start| crate::atoms::attest::convergence_receipts::current_process_start_ticks() != Some(start))
    {
        return Err(format!("receipt-run-marker-identity-mismatch {}", path.display()));
    }
    marker["in_flight"] = serde_json::json!(false);
    crate::atoms::attest::write_json_atomic(&path, &marker)?;
    let ruyi_path = receipt_dir.join("ruyi.json");
    if let Some(mut ruyi) = crate::atoms::attest::convergence_receipts::read_regular_json(&ruyi_path)? {
        if ruyi.get("run_id").and_then(serde_json::Value::as_str) == Some(run_id)
            && ruyi.get("in_flight").and_then(serde_json::Value::as_bool) == Some(true)
        {
            ruyi["in_flight"] = serde_json::json!(false);
            crate::atoms::attest::write_json_atomic(&ruyi_path, &ruyi)?;
        }
    }
    Ok(())
}

pub(super) fn rolling_update_run(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: UpdateMode<'_>,
    context: Option<&RunContext>,
    suite_debt: Option<String>,
    lock_path: PathBuf,
    materialize_receipt: fn(&Path, &str) -> Result<PathBuf, String>,
    try_acquire_lock: fn(&Path, ReexecLockHandoff) -> Result<ConvergenceLockGuard, ConvergenceLockFailure>,
    deferred: Option<super::update_dispatch::DeferredUpdatePreflight<'_>>,
) -> Result<(), String> {
    let _receipt_carrier = crate::receipts::ReceiptCarrierGuard::start();
    let _deed_carrier = crate::deeds::DeedCarrierGuard::press();
    let _shadow_carrier = crate::atoms::r#do::ritual::ShadowGuard::start();
    let run_started = std::time::Instant::now();
    let _mint_seats = crate::atoms::ask::mint_seats::at_start();
    let apply = mode.is_software_apply();
    let _engine_lock = ensure_press_engine_lock(apply)?;
    let _convergence_lock = if apply {
        match try_acquire_lock(&lock_path, renew_self::reexec_lock_handoff()) {
            Ok(guard) => Some(guard),
            Err(ConvergenceLockFailure::Busy) => {
                crate::atoms::attest::convergence_receipts::forward_convergence_skipped("lock-held", &profile.id);
                return Ok(());
            }
            Err(ConvergenceLockFailure::Unavailable(reason)) => return Err(reason),
        }
    } else {
        None
    };
    let requested_run_id = context
        .map(|context| context.run_id.clone())
        .unwrap_or_else(run_id_from_stamp);
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&requested_run_id);
    let policy = match crate::bands::stage_profile::groups::read_device_module_policy() {
        Ok(policy) => policy,
        Err(reason) => {
            write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
            return Err(reason);
        }
    };
    if apply {
        let started = std::time::Instant::now();
        match crate::atoms::attest::ledger_store::quarantine_corrupt_state_if_needed() {
            Ok(Some(_)) => {
                let _ = crate::deeds::record("state-db-quarantined", &profile.id, true, true,
                    Some(started.elapsed().as_millis()), Some(&requested_run_id), None,
                    Some("harmonia-state-db-quarantined"), None);
            }
            Ok(None) => {}
            Err(reason) => {
                write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
                return Err(reason);
            }
        }
    }
    let recover_shadow = || {
        if let Err(reason) = crate::atoms::r#do::ritual::recover_dead_shadow(mode.invocation(), &profile.id) {
            write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
            return Err(reason);
        }
        Ok(())
    };
    if apply && deferred.is_none() {
        recover_shadow()?;
    }
    let mut effective_profile = profile.clone();
    if let Some(declaration) = policy.syzygy_declaration.clone() {
        effective_profile.syzygy_declaration = Some(declaration);
    }
    let profile = &effective_profile;
    let receipt_parent = receipt_dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "receipt-dir-parentless-path".to_string())?;
    crate::atoms::attest::prepare_receipt_parent(receipt_parent)?;
    let _receipt_start_lock = crate::atoms::attest::convergence_receipts::lock_receipt_parent_exclusive(
        receipt_dir,
        "receipt-start",
    )?;
    let effective_receipt_dir = match materialize_receipt(receipt_dir, &requested_run_id) {
        Ok(path) => path,
        Err(reason) => {
            drop(_receipt_start_lock);
            write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
            return Err(reason);
        }
    };
    let run_id = requested_run_id.clone();
    let _receipt_scope = crate::receipts::ReceiptScopeGuard::enter(&effective_receipt_dir);
    drop(_receipt_start_lock);
    let _receipt_run_lock = crate::atoms::attest::convergence_receipts::lock_receipt_directory(&effective_receipt_dir)?;
    let renew = || renew_self::run(Some(module_root), &effective_receipt_dir, apply, mode.invocation());
    let (early_preflight, suite_debt) = if let Some(deferred) = deferred {
        // A successful exec never returns to these old-engine refusals. If renew
        // returns (even with an error), the first deferred gate still closes red.
        let preflight = renew();
        if let Some(reason) = deferred.timer_error {
            write_run_refusal_receipt(receipt_dir, profile, apply, &reason)?;
            return Err(reason);
        }
        if let Some(reason) = deferred.source_error {
            super::update_dispatch::write_source_validation_refusal(receipt_dir, profile, mode, &reason)?;
            return Err(reason);
        }
        recover_shadow()?;
        deferred.passed.set(true);
        (deferred.before)(profile);
        (Some(preflight), crate::bands::stage_profile::enforce_update_suite(profile, module_root)?)
    } else {
        (None, suite_debt)
    };
    // Cache the proposal observation only after repair. A reader refusal
    // from the quarantined inode must not poison the replacement's receipt.
    let _proposal_observation = crate::receipts::ProposalObservationGuard::enter();
    let mut receipt_warnings = Vec::new();
    let in_flight_marker = serde_json::json!({
        "run_id": run_id,
        "profile": profile.id,
        "in_flight": true,
        "pid": std::process::id(),
        "process_start_ticks": crate::atoms::attest::convergence_receipts::current_process_start_ticks(),
        "started_at_unix_ns": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or_default(),
    });
    crate::atoms::attest::write_json_atomic(
        &effective_receipt_dir.join("ruyi.json"),
        &in_flight_marker,
    )?;
    crate::atoms::attest::write_json_atomic(
        &effective_receipt_dir.join(".harmonia-in-flight.json"),
        &in_flight_marker,
    )?;
    match crate::bands::stage_profile::projection::load_profile_projection(
        profile,
        module_root,
        &policy.disabled_modules,
    ) {
        Ok(projection) => match projection.derive_update_plan(profile, module_root) {
            Ok(plan) => {
                let targets = plan.targets.into_iter().map(|target| target.path)
                    .chain(std::iter::once(crate::atoms::ask::ruyi::ruyi_path()));
                receipt_warnings.extend(cleanup_projection_temporaries(targets));
            }
            Err(error) => receipt_warnings.push(format!("projectio-temp-cleanup-plan-failed: {error}")),
        },
        Err(error) => receipt_warnings.push(format!("projectio-temp-cleanup-projection-failed: {error}")),
    }
    let carrier = context
        .map(|value| value.carrier.clone())
        .unwrap_or_else(|| {
            std::rc::Rc::new(std::cell::RefCell::new(
                RunCarrier::default(),
            ))
        });
    carrier.borrow_mut().device_module_policy = Some(policy);
    let notify_outcome = RefCell::new(if apply { serde_json::json!([]) } else { serde_json::json!("report-only") });
    let mut deferred_deed = None;
    let mut quarantine_close_targets = None;
    // Retain the scope through the lifecycle projection after this closure.
    let mut touch_scope = None;
    let mut early_preflight = early_preflight;
    let mut run = || {
        carrier.borrow_mut().rung_promoted.clear();
        carrier.borrow_mut().pending_run_receipt = None;
        carrier.borrow_mut().known_good_pointer_moves.clear();
        carrier.borrow_mut().terminal_deed_emitted = false;
        carrier.borrow_mut().terminal_failures.clear();
        let preflight = match early_preflight.take() {
            Some(preflight) => preflight?,
            None => renew()?,
        };
        if !apply {
            let projection = load_profile_projection(profile, module_root, &BTreeSet::new())?;
            let execution_projection = projection.clone();
            touch_scope = Some(crate::atoms::touch::TouchGuard::start());
            return run_profile_engine_with_projection(
                profile,
                module_root,
                &effective_receipt_dir,
                &mode,
                true,
                Some(preflight),
                suite_debt.as_deref(),
                &execution_projection,
                context,
                Some(&carrier),
                Some(receipt_dir),
                false,
            );
        }
        if let Some(signal) = content_seat_apply_failure(&preflight, apply) {
            write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                signal,
                None,
                preflight.changed,
                preflight.operation_count,
                &[],
                &carrier,
                run_started,
            )?;
            return Err(signal.to_string());
        }
        let projection = load_profile_projection(profile, module_root, &BTreeSet::new())?;
        if crate::atoms::attest::ledger_store::has_active_quarantine_hold()? {
            // Use the unfiltered active profile, just like explicit orphan
            // dismissal: a formerly safe or now disabled module can still
            // have preimages. An unresolved module cannot prove their absence.
            if projection.errors.is_empty() {
                quarantine_close_targets = Some(projection.derive_update_plan(profile, module_root)?.targets);
            }
        }
        let execution_projection = projection.clone();
        touch_scope = Some(crate::atoms::touch::TouchGuard::start());
        let transaction = run_profile_engine_with_projection(
            profile,
            module_root,
            &effective_receipt_dir,
            &mode,
            true,
            Some(preflight),
            suite_debt.as_deref(),
            &execution_projection,
            context,
            Some(&carrier),
            Some(receipt_dir),
            true,
        );
        let (changed, operation_count, transaction_failures) = carrier
            .borrow()
            .deferred_terminal_summary
            .as_ref()
            .map(|summary| {
                (
                    summary.changed,
                    summary.operation_count,
                    crate::bands::report_home::transaction_failures_from_steps(
                        profile,
                        &summary.module_steps,
                    ),
                )
            })
            .unwrap_or((false, 0, Vec::new()));
        carrier.borrow_mut().terminal_failures = transaction_failures.clone();
        let transaction_guard = carrier.borrow_mut().sealed_projection.take();
        if let Err(error) = transaction {
            let Some(mut txn) = transaction_guard else {
                let failure_receipt = write_transaction_failure_run_receipt(
                    &effective_receipt_dir,
                    profile,
                    module_root,
                    "transaction-engine-failed",
                    Some(&error),
                    changed,
                    operation_count,
                    &transaction_failures,
                    &carrier,
                    run_started,
                );
                let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
                let restore_errors = pointer_restore_errors(&restores);
                let report = TransactionFailureReport::new(error, None, restore_errors);
                let rollback_receipt = attach_pointer_rollback_to_run_receipt(
                    &carrier,
                    &report.primary,
                    &restores,
                    &report.pointer_errors,
                );
                return Err(report.finish_receipts(&carrier, rollback_receipt, failure_receipt).to_string());
            };
            let failure_receipt = write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-engine-failed",
                Some(&error),
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            );
            // Only a completely known developer-only red may skip restoration.
            let skip_rollback = {
                let carried = carrier.borrow();
                match (&carried.deferred_terminal_summary, &carried.device_module_policy) {
                    (Some(summary), Some(policy)) if !summary.outside_module_failure => {
                        let mut saw_red = false;
                        let mut known_developer_only = true;
                        for module in &summary.module_steps {
                            match (module.get("module").and_then(|v| v.as_str()), module.pointer("/outcome/ok").and_then(|v| v.as_bool())) {
                                (Some(name), Some(false)) => {
                                    saw_red = true;
                                    if policy.safe_modules.contains(name) { known_developer_only = false; }
                                }
                                (Some(_), Some(true)) => {}
                                _ => known_developer_only = false,
                            }
                        }
                        saw_red && known_developer_only
                    }
                    _ => false,
                }
            };
            let (receipt, mut rollback_error) = if skip_rollback {
                (transaction::transaction_receipt(&txn), None)
            } else if let Some(key) = mode.invocation() {
                let rollback = transaction::rollback_projection(&mut txn, key);
                match rollback {
                    Ok(receipt) => (receipt, None),
                    Err(rollback_error) => (
                        transaction::transaction_receipt(&txn),
                        Some(rollback_error),
                    ),
                }
            } else {
                (
                    transaction::transaction_receipt(&txn),
                    Some("rollback-invocation-missing".to_owned()),
                )
            };
            let restores = if skip_rollback {
                // Safe module writes stand, so their known-good pointers stand too.
                Vec::new()
            } else {
                restore_known_good_pointer_movements(&carrier, &effective_receipt_dir)
            };
            let pointer_errors = pointer_restore_errors(&restores);
            finish_shadow_rollback(&mut rollback_error, &pointer_errors);
            let report = TransactionFailureReport::new(error, rollback_error, pointer_errors);
            let rollback_receipt = write_transaction_rollback_receipt(
                &effective_receipt_dir,
                &txn,
                receipt,
                &report.to_string(),
                &restores,
            );
            return Err(report.finish_receipts(&carrier, rollback_receipt, failure_receipt).to_string());
        }
        let Some(mut txn) = transaction_guard else {
            let failure_receipt = write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-missing",
                None,
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            );
            let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
            let restore_errors = pointer_restore_errors(&restores);
            let report = TransactionFailureReport::new("stage-profile-transaction-missing".into(), None, restore_errors);
            let rollback_receipt = attach_pointer_rollback_to_run_receipt(
                &carrier,
                &report.to_string(),
                &restores,
                &report.pointer_errors,
            );
            return Err(report.finish_receipts(&carrier, rollback_receipt, failure_receipt).to_string());
        };
        if let Some(targets) = quarantine_close_targets.as_mut() {
            targets.extend(txn.sealed.snapshot.roots.iter().cloned());
        }
        if let Some(key) = mode.invocation() {
            for child in 0..txn.sealed.children.len() {
                if let Err(error) =
                    transaction::apply_projection(&mut txn, child, key)
                {
                    let failure_receipt = write_transaction_failure_run_receipt(
                        &effective_receipt_dir,
                        profile,
                        module_root,
                        "transaction-apply-failed",
                        Some(&error),
                        changed,
                        operation_count,
                        &transaction_failures,
                        &carrier,
                        run_started,
                    );
                    let rollback =
                        transaction::rollback_projection(&mut txn, key);
                    let (receipt, mut rollback_error) = match rollback {
                        Ok(receipt) => (receipt, None),
                        Err(rollback_error) => (
                            transaction::transaction_receipt(&txn),
                            Some(rollback_error),
                        ),
                    };
                    let restores =
                        restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
                    let pointer_errors = pointer_restore_errors(&restores);
                    finish_shadow_rollback(&mut rollback_error, &pointer_errors);
                    let report = TransactionFailureReport::new(error, rollback_error, pointer_errors);
                    let rollback_receipt = write_transaction_rollback_receipt(
                        &effective_receipt_dir,
                        &txn,
                        receipt,
                        &report.to_string(),
                        &restores,
                    );
                    return Err(report.finish_receipts(&carrier, rollback_receipt, failure_receipt).to_string());
                }
            }
        } else {
            let failure_receipt = write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-invocation-missing",
                None,
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            );
            let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
            let restore_errors = pointer_restore_errors(&restores);
            let report = TransactionFailureReport::new("stage-profile-invocation-missing".into(), None, restore_errors);
            let transaction_receipt = transaction::transaction_receipt(&txn);
            let rollback_receipt = write_transaction_rollback_receipt(
                &effective_receipt_dir,
                &txn,
                transaction_receipt,
                &report.to_string(),
                &restores,
            );
            return Err(report.finish_receipts(&carrier, rollback_receipt, failure_receipt).to_string());
        }
        let receipt = match transaction::commit_projection(&mut txn) {
            Ok(receipt) => receipt,
            Err(error) => {
                let failure_receipt = write_transaction_failure_run_receipt(
                    &effective_receipt_dir,
                    profile,
                    module_root,
                    "transaction-commit-failed",
                    Some(&error),
                    changed,
                    operation_count,
                    &transaction_failures,
                    &carrier,
                    run_started,
                );
                let (receipt, mut rollback_error) = if let Some(key) = mode.invocation() {
                    match transaction::rollback_projection(&mut txn, key) {
                        Ok(receipt) => (receipt, None),
                        Err(rollback_error) => (
                            transaction::transaction_receipt(&txn),
                            Some(rollback_error),
                        ),
                    }
                } else {
                    (
                        transaction::transaction_receipt(&txn),
                        Some("rollback-invocation-missing".to_owned()),
                    )
                };
                let restores = restore_known_good_pointer_movements(&carrier, &effective_receipt_dir);
                let pointer_errors = pointer_restore_errors(&restores);
                finish_shadow_rollback(&mut rollback_error, &pointer_errors);
                let report = TransactionFailureReport::new(error, rollback_error, pointer_errors);
                let rollback_receipt = write_transaction_rollback_receipt(
                    &effective_receipt_dir,
                    &txn,
                    receipt,
                    &report.to_string(),
                    &restores,
                );
                return Err(report.finish_receipts(&carrier, rollback_receipt, failure_receipt).to_string());
            }
        };
        let mint = super::syzygy_mint::committed_syzygy_mint_with_sudoers(
            &effective_receipt_dir,
            &receipt,
            &txn.sealed.sudoers_fragments,
            &txn.sealed.snapshot.roots,
        );
        if let Err(error) = crate::atoms::attest::write_transaction_receipt(
            &effective_receipt_dir,
            &receipt,
            &mint,
            None,
        ) {
            write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-receipt-failed",
                Some(&error),
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            )?;
            return Err(error);
        }
        // The marker belongs to this carrier/run, not an older ledger pointer.
        // Commit and its durable transaction receipt must precede any exchange.
        if !carrier.borrow().rung_promoted.is_empty() {
            match crate::atoms::ask::ruyi::local_identity() {
                Ok(identity) => {
                    let registration = (|| {
                        use crate::atoms::attest::ruyi::{self, RuyiPreparation, RuyiPutStage};
                        let key = mode.invocation().copied();
                        match ruyi::prepare_register_promoted(
                            profile, &run_id, &receipt, &mint, &identity, &effective_receipt_dir,
                        )? {
                            RuyiPreparation::Terminal(value) => Ok(value),
                            RuyiPreparation::Prepared(prepared) => {
                                let fetch = prepared.fetch_plan.as_ref().map(|plan| {
                                    crate::tools::staff::fetch_household_trust_enveloped(key, &plan.server, false)
                                });
                                match ruyi::stage_put(
                                    prepared, fetch,
                                    crate::interactables::reconcile_ruyi_with_household_trust,
                                    crate::interactables::ruyi_born_proposals,
                                )? {
                                    RuyiPutStage::Terminal(value) => Ok(value),
                                    RuyiPutStage::Pending(pending) => {
                                        let put = crate::tools::staff::put_ruyi_row_enveloped(key, &pending.target, &pending.bytes);
                                        ruyi::finalize(pending, put)
                                    }
                                }
                            }
                        }
                    })();
                    if let Err(error) = registration {
                        crate::atoms::attest::ruyi::save_registration_failure(
                            &effective_receipt_dir,
                            &error,
                        )?;
                    }
                }
                Err(error) => {
                    crate::atoms::attest::ruyi::save_identity_absent(
                        &effective_receipt_dir,
                        "new-artifact",
                        &error,
                    )?;
                }
            }
        }
        let Some(summary) = carrier.borrow_mut().deferred_terminal_summary.take() else {
            write_transaction_failure_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                "transaction-terminal-summary-missing",
                None,
                changed,
                operation_count,
                &transaction_failures,
                &carrier,
                run_started,
            )?;
            return Err("stage-profile-terminal-summary-missing".to_string());
        };
        // The set can commit while an outside Hermes module remains honestly red.
        let outside_failure = (!summary.ok).then(|| summary.first_missing_signal.clone());
        let (deed, mut run_receipt) = match crate::bands::report_home::finalize_deferred_terminal(
            summary,
            profile,
            module_root,
            &effective_receipt_dir,
            run_started,
        ) {
            Ok(deed) => deed,
            Err(error) => {
                write_transaction_failure_run_receipt(
                    &effective_receipt_dir,
                    profile,
                    module_root,
                    "transaction-terminal-receipt-failed",
                    Some(&error),
                    changed,
                    operation_count,
                    &transaction_failures,
                    &carrier,
                    run_started,
                )?;
                return Err(error);
            }
        };
        run_receipt["stamp_verdict"] = serde_json::json!(mint.stamp_verdict);
        run_receipt["stamp_sha"] = serde_json::json!(mint.stamp_sha);
        run_receipt["stamp_signal"] = serde_json::json!(mint.stamp_signal);
        run_receipt["wukong_staff_stamp"] = mint.observations.get("wukong_staff_stamp").cloned().unwrap_or(serde_json::Value::Null);
        if let Some(seal) = mint.observations.get("wukong_fire_seal") {
            run_receipt["wukong_fire_seal"] = seal.clone();
        }
        run_receipt["wukong_staff_member_sources"] = mint.observations.get("wukong_staff_member_sources").cloned().unwrap_or(serde_json::Value::Null);
        run_receipt["syzygy_sha"] = serde_json::json!(mint.mint.syzygy_sha);
        run_receipt["syzygy_signal"] = serde_json::json!(mint.mint.signal);
        let promoted = carrier.borrow().rung_promoted.clone();
        crate::receipts::project_run_alkahest(&mut run_receipt, Some(true), &promoted, &effective_receipt_dir);
        carrier.borrow_mut().pending_run_receipt = Some(run_receipt);
        deferred_deed = Some(deed);
        carrier.borrow_mut().terminal_deed_emitted = true;
        match outside_failure {
            Some(signal) => Err(signal),
            None => Ok(()),
        }
    };
    let mut run_result = run();
    drop(run);
    if let Err(error) = crate::atoms::r#do::ritual::close_shadow() {
        let close_error = format!("rollback-shadow-close-failed: {error}");
        run_result = Err(match run_result { Ok(()) => close_error, Err(prior) => format!("{prior}; {close_error}") });
    }
    if run_result.is_ok() {
        if let Some(targets) = quarantine_close_targets.as_ref() {
            // A quiet press may never reach first-act authorization. A
            // standing preimage must still prevent a clean close.
            run_result = crate::atoms::r#do::ritual::require_no_standing_shadows(targets);
        }
    }
    // Only a legacy inner path that bypassed the builder needs disk readback.
    let mut receipt = carrier.borrow_mut().pending_run_receipt.take()
        .or_else(|| valid_run_receipt(&effective_receipt_dir));
    if let Some(run_error) = run_result.as_ref().err().cloned() {
        let failure_receipt_result = if receipt.is_none() {
            match write_early_failed_run_receipt(
                &effective_receipt_dir,
                profile,
                module_root,
                apply,
                &run_error,
            ) {
                Ok(value) => { receipt = Some(value); Ok(()) }
                Err(error) => Err(error),
            }
        } else {
            Ok(())
        };
        let empty_ledger_result = if receipt.as_ref().is_none_or(|r| run_receipt_matches_invocation(r, profile, apply)) {
            crate::receipts::write_profile_ledger_run(
                &effective_receipt_dir,
                Some(receipt_dir),
                profile,
                &run_id,
                &[],
            )
            .map(|ledger_report| {
                if let Some(value) = receipt.as_mut() {
                    crate::receipts::apply_profile_ledger_projection(value, &ledger_report);
                }
            })
        } else {
            Ok(())
        };
        let terminal_deed_emitted = carrier.borrow().terminal_deed_emitted;
        if !terminal_deed_emitted {
            let terminal_failures = carrier.borrow().terminal_failures.clone();
            crate::bands::report_home::emit_transaction_failure(
                profile,
                run_started,
                &terminal_failures,
                run_result.as_ref().err().map(String::as_str),
            );
            carrier.borrow_mut().terminal_deed_emitted = true;
        }
        let mut receipt_errors = Vec::new();
        if let Err(error) = failure_receipt_result {
            receipt_errors.push(format!("failed-run-receipt-write-failed: {error}"));
        }
        if let Err(error) = empty_ledger_result {
            receipt_errors.push(format!("failed-run-ledger-write-failed: {error}"));
        }
        if !receipt_errors.is_empty() {
            run_result = Err(format!("{run_error}; {}", receipt_errors.join("; ")));
        }
    }
    let mut receipt_persisted = false;
    let mut clean_close = None;
    if let Some(mut receipt) = receipt.filter(|r| run_receipt_matches_invocation(r, profile, apply)) {
        let run_path = effective_receipt_dir.join("run.json");
        let projection = (|| -> Result<(), String> {
            if let Err(error) = &run_result {
                receipt["ok"] = serde_json::json!(false);
                receipt["overall_ok"] = serde_json::json!(false);
                receipt["error"] = serde_json::json!(error);
                if receipt.pointer("/final_receipt/converged").and_then(serde_json::Value::as_bool) == Some(true) {
                    if receipt.get("first_missing_signal").and_then(serde_json::Value::as_str) == Some("none") {
                        receipt["first_missing_signal"] = serde_json::json!(error);
                    }
                } else if apply {
                    let promoted = carrier.borrow().rung_promoted.clone();
                    crate::receipts::project_run_alkahest(&mut receipt, Some(false), &promoted, &effective_receipt_dir);
                }
            }
            receipt["notify"] = notify_outcome.borrow().clone();
            receipt["receipt_lifecycle"] = serde_json::json!({
                "directory_mode": "overwrite-in-place", "warnings": receipt_warnings,
            });
            crate::receipts::bind_run_intent(&mut receipt);
            match crate::receipts::persist_engine_run_receipt(&run_path, &receipt)? {
                true => Ok(()),
                false => Err("receipt-lifecycle-run-receipt-write-prohibited".to_string()),
            }
        })();
        if let Err(error) = projection {
            receipt_warnings.push(error.clone());
            run_result = Err(match run_result {
                Ok(()) => format!("receipt-lifecycle-projection-failed: {error}"),
                Err(previous) => format!("{previous}; receipt-lifecycle-projection-failed: {error}"),
            });
        } else {
            receipt_persisted = true;
            clean_close = (apply && run_result.is_ok()).then_some(receipt);
        }
    } else {
        let error = "receipt-lifecycle-run-receipt-missing";
        receipt_warnings.push(error.to_string());
        if run_result.is_ok() { run_result = Err(error.to_string()); }
    }
    if receipt_persisted {
        if let Err(error) = finish_receipt_run_marker(receipt_dir, &effective_receipt_dir, &run_id, &profile.id) {
            receipt_warnings.push(format!("receipt-run-marker-finish-failed: {error}"));
        } else {
            if let Err(error) = update_backups::retire_after_close(&effective_receipt_dir, clean_close.as_ref()) {
                receipt_warnings.push(format!("update-backup-retirement-deferred: {error}"));
            }
            if let Some(targets) = quarantine_close_targets.filter(|_| clean_close.as_ref().is_some_and(|receipt| {
                receipt["ok"].as_bool() == Some(true)
                    && receipt.pointer("/final_receipt/converged").and_then(serde_json::Value::as_bool) == Some(true)
            })) {
                let clear = (|| {
                    if crate::ledger::rollback_read()?.is_none() {
                        crate::atoms::r#do::ritual::require_no_standing_shadows(&targets)?;
                        crate::atoms::attest::ledger_store::clear_quarantine_hold()?;
                    }
                    Ok::<(), String>(())
                })();
                if let Err(error) = clear {
                    receipt_warnings.push(format!("harmonia-state-quarantine-clear-deferred: {error}"));
                }
            }
        }
    }
    if !receipt_warnings.is_empty() {
        eprintln!("receipt-lifecycle-warning: {}", receipt_warnings.join("; "));
    }
    if let Some(mut deed) = deferred_deed {
        if let Err(error) = &run_result {
            crate::bands::report_home::mark_run_profile_deed_failed(&mut deed, error);
        }
        crate::bands::report_home::emit_run_profile_deed(deed);
    }
    drop(touch_scope);
    run_result
}

fn write_transaction_failure_run_receipt(
    receipt_dir: &Path,
    profile: &Profile,
    module_root: &Path,
    fallback_signal: &str,
    error: Option<&str>,
    changed: bool,
    operation_count: usize,
    failures: &[crate::hyalos::RunProfileFailure],
    carrier: &RunCarrierRef,
    run_started: std::time::Instant,
) -> Result<(), String> {
    let (module_steps, stamps) = carrier.borrow().deferred_terminal_summary.as_ref()
        .filter(|summary| summary.run_id == crate::receipts::run_id_from_stamp()
            && summary.profile_id == profile.id)
        .map(|summary| (Some(summary.module_steps.clone()), summary.stamps.clone()))
        .unwrap_or_else(|| {
            let module_steps = carrier.borrow().pending_run_receipt.as_ref()
                .and_then(|run| run.get("steps").and_then(serde_json::Value::as_array).cloned());
            (module_steps, Vec::new())
        });
    let signal = transaction_failure_signal(error, fallback_signal);
    // Record before projecting so even an unavailable deed sink is in run.json.
    let _ = crate::deeds::record("transaction",&profile.id,false,changed,Some(run_started.elapsed().as_millis()),None,None,Some("transaction-failed"),None);
    let engine_debt = crate::bands::engine_artifact_exhaustion_debt(receipt_dir, true, None)
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| format!("transaction-engine-debt-serialize-failed: {error}"))?;
    let module_artifact_debt =
        crate::bands::module_artifact_debt::collect_exhaustion_receipts(receipt_dir)?;
    let mut run = crate::receipts::build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir,
        profile,
        true,
        false,
        changed,
        profile.modules.len(),
        operation_count,
        &signal,
        module_root,
        false,
        0,
        module_steps.as_deref(),
        engine_debt.as_ref(),
        Some(&module_artifact_debt),
        &stamps,
        None,
    )?;
    if let Some(error_text) = error {
        run["error"] = serde_json::Value::String(error_text.to_string());
    }
    crate::receipts::bind_run_intent(&mut run);
    carrier.borrow_mut().pending_run_receipt = Some(run);

    crate::bands::report_home::emit_transaction_failure(profile, run_started, failures, Some(&signal));
    carrier.borrow_mut().terminal_deed_emitted = true;
    Ok(())
}

fn transaction_failure_signal(error: Option<&str>, fallback: &str) -> String {
    let Some(error) = error else {
        return fallback.to_string();
    };
    if let Some(signal) = error
        .split_whitespace()
        .find_map(|part| part.strip_prefix("harmonia_error="))
    {
        if stable_transaction_signal(signal) {
            return signal.to_string();
        }
    }
    if let Some(signal) = error
        .split_whitespace()
        .find_map(|part| part.strip_prefix("defect="))
    {
        if stable_transaction_signal(signal) {
            return signal.to_string();
        }
    }
    if let Some(signal) = error.split_whitespace().next() {
        let signal = signal.strip_suffix(':').unwrap_or(signal);
        if stable_transaction_signal(signal) {
            return signal.to_string();
        }
    }
    fallback.to_string()
}

fn stable_transaction_signal(value: &str) -> bool {
    !value.is_empty()
        && value.contains('-')
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}
