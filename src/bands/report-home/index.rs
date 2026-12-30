pub(crate) mod diagnostics;
pub(crate) mod plan_receipts;
pub(crate) mod refusal;

use crate::bands::stage_profile::ProfileProjection;
use crate::module_dispatch::ModuleExecution;
use crate::receipts::{
    build_engine_run_receipt_with_stamps_and_ledger, write_json,
    write_profile_ledger_run, ProfileLedgerEntry,
};
use crate::Profile;
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct TransactionReportingSnapshot {
    pub transaction_census: Option<crate::atoms::r#do::transaction::TransactionCensusSnapshot>,
    pub has_projection: bool,
    pub has_update_plan: bool,
    pub has_refreshed_profile: bool,
    pub has_module_root_consistency: bool,
    pub has_refreshed_profile_value: bool,
    pub has_sealed_snapshot: bool,
    pub sealed_services_count: Option<usize>,
}

pub(crate) fn serialize_transaction_state(
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
) -> Result<serde_json::Value, String> {
    let value = carrier.map(|carrier| carrier.borrow());
    serde_json::to_value(TransactionReportingSnapshot {
        transaction_census: value
            .as_ref()
            .and_then(|v| v.transaction_census.as_ref().map(Into::into)),
        has_projection: value.as_ref().is_some_and(|v| v.projection.is_some()),
        has_update_plan: value.as_ref().is_some_and(|v| v.update_plan.is_some()),
        has_refreshed_profile: value
            .as_ref()
            .is_some_and(|v| v.refreshed_profile.is_some()),
        has_module_root_consistency: value
            .as_ref()
            .is_some_and(|v| v.module_root_consistency.is_some()),
        has_refreshed_profile_value: value
            .as_ref()
            .is_some_and(|v| v.refreshed_profile_value.is_some()),
        has_sealed_snapshot: value.as_ref().is_some_and(|v| v.sealed_snapshot.is_some()),
        sealed_services_count: value
            .as_ref()
            .and_then(|v| v.sealed_services.as_ref().map(Vec::len)),
    })
    .map_err(|e| format!("report-transaction-state-serialize-failed: {e}"))
}

#[derive(Clone, Debug)]
pub(crate) enum SettlementOutcome {
    Success,
    ReportOnlyFailure,
    ApplyFailure(String),
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct EngineArtifactExhaustionDebt {
    pub ok: bool,
    pub first_missing_signal: String,
    pub candidate_count: usize,
    pub candidates: Vec<serde_json::Value>,
    pub preflight_receipt: String,
}

#[derive(Clone, Debug)]
pub(crate) struct DeferredRunSummary {
    pub run_id: String,
    pub profile_id: String,
    pub apply: bool,
    pub ok: bool,
    pub suite_ok: bool,
    pub changed: bool,
    pub first_missing_signal: String,
    pub engine_debt: Option<EngineArtifactExhaustionDebt>,
    pub module_artifact_debt: Vec<serde_json::Value>,
    pub engine_failure: Option<crate::hyalos::RunProfileFailure>,
    pub hotfix_outcomes: Vec<crate::bands::migrations::HotfixOutcome>,
    pub module_count: usize,
    pub operation_count: usize,
    pub duration_ms: u128,
    pub module_steps: Vec<serde_json::Value>,
    pub stamps: Vec<crate::atoms::envelope::AtomStamp>,
    pub outside_module_failure: bool,
    pub ledger_unparsable_lines: usize,
    pub ledger_read_warnings: Vec<String>,
}

pub(crate) struct RunState {
    pub run_id: String,
    pub apply: bool,
    pub ok: bool,
    pub outside_module_failure: bool,
    pub suite_ok: bool,
    pub changed: bool,
    pub first_missing_signal: String,
    pub engine_debt: Option<EngineArtifactExhaustionDebt>,
    pub module_count: usize,
    pub engine_failure: Option<crate::hyalos::RunProfileFailure>,
    pub hotfix_outcomes: Vec<crate::bands::migrations::HotfixOutcome>,
    pub operation_count: usize,
    pub module_states: BTreeMap<String, ModuleExecution>,
    pub engine_stamps: Vec<crate::atoms::envelope::AtomStamp>,
    pub visited_bands: Vec<String>,
    pub band_failures: Vec<serde_json::Value>,
    pub run_started: Instant,
    pub transaction_state: serde_json::Value,
    pub settlement: Option<SettlementOutcome>,
    pub defer_terminal: bool,
    pub requested_latest_alias: Option<PathBuf>,
}

pub(crate) fn collect_package_pin_witnesses(
    receipt_dir: &Path,
) -> (Vec<serde_json::Value>, BTreeSet<String>) {
    let mut paths = Vec::new();
    let mut pending = vec![receipt_dir.join("modules")];
    while let Some(path) = pending.pop() {
        let Ok(entries) = crate::atoms::ask::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|v| v.ends_with(".pin-witness.json"))
            {
                paths.push(path);
            }
        }
    }
    paths.sort();
    let mut witnesses = Vec::new();
    let mut exclusions = BTreeSet::new();
    for path in paths {
        let Ok(bytes) = crate::atoms::ask::bytes(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        if !crate::receipts::is_current_run_receipt(&value) { continue; }
        if let Some(items) = value.get("exclusion_set").and_then(|v| v.as_array()) {
            for item in items {
                if let Some(name) = item.as_str() {
                    exclusions.insert(name.to_string());
                }
            }
        }
        witnesses.push(value);
    }
    (witnesses, exclusions)
}

fn closing_module_steps(state: &RunState, receipt_dir: &Path) -> Vec<serde_json::Value> {
    state.module_states.iter()
        .map(|(module_id, step)| closing_module_step(module_id, step, receipt_dir, &state.run_id))
        .collect()
}

pub(crate) fn closing_module_step(
    module_id: &str,
    step: &ModuleExecution,
    receipt_dir: &Path,
    run_id: &str,
) -> serde_json::Value {
    let attempt = step
        .placements
        .iter()
        .map(|placement| {
            let mut value = placement.clone();
            if let Some(object) = value.as_object_mut() {
                object.insert("run_id".into(), json!(run_id));
                let step_id = object
                    .get("step_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string);
                let result = step_id.as_deref().and_then(|id| {
                    let path = receipt_dir.join("modules").join(module_id).join(format!("{id}.json"));
                    crate::atoms::ask::bytes(&path)
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                        .filter(|receipt| crate::receipts::is_current_run_receipt(receipt))
                });
                if let Some(result) = result {
                    if let Some(result_object) = result.as_object() {
                        for field in ["ok", "changed", "status", "first_missing_signal"] {
                            if !object.contains_key(field) {
                                if let Some(value) = result_object.get(field) {
                                    object.insert(field.to_string(), value.clone());
                                }
                            }
                        }
                    }
                    object.insert("result".into(), result);
                }
                let ok = object.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(step.ok);
                let changed = object.get("changed").and_then(serde_json::Value::as_bool).unwrap_or(step.changed);
                let status = object.get("status").cloned().unwrap_or_else(|| json!("unknown"));
                object.entry("outcome").or_insert_with(|| json!({"ok": ok, "changed": changed, "status": status}));
                let outcome_fields = object
                    .get("outcome")
                    .and_then(serde_json::Value::as_object)
                    .map(|outcome| {
                        ["ok", "changed", "status", "first_missing_signal"]
                            .into_iter()
                            .filter_map(|field| outcome.get(field).map(|value| (field, value.clone())))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                for (field, value) in outcome_fields {
                    if !object.contains_key(field) {
                        object.insert(field.to_string(), value);
                    }
                }
            }
            value
        })
        .collect::<Vec<_>>();
    let mut observed = json!({
        "ok": step.ok,
        "changed": step.changed,
        "first_missing_signal": step.first_missing_signal.as_deref().map(|signal| crate::hyalos::bounded_diagnostic(signal, 1024)),
    });
    if let Some(summary) = step.failure_summary.as_deref() {
        observed["failure_summary"] = json!(crate::hyalos::bounded_diagnostic(summary, 240));
    }
    if let Some(detail) = step.failure_detail.as_deref() {
        observed["failure_detail"] = json!(crate::hyalos::bounded_diagnostic(detail, 1024));
    }
    let mut outcome = json!({
        "ok": step.ok,
        "changed": step.changed,
        "first_missing_signal": step.first_missing_signal.as_deref().map(|signal| crate::hyalos::bounded_diagnostic(signal, 1024)),
    });
    if let Some(summary) = step.failure_summary.as_deref() {
        outcome["failure_summary"] = json!(crate::hyalos::bounded_diagnostic(summary, 240));
    }
    if let Some(detail) = step.failure_detail.as_deref() {
        outcome["failure_detail"] = json!(crate::hyalos::bounded_diagnostic(detail, 1024));
    }
    json!({
        "run_id": run_id,
        "module": module_id,
        "observed": observed,
        "could_change_to": serde_json::Value::Null,
        "attempt": attempt,
        "outcome": outcome,
    })
}

fn forward_module_outcome(
    profile_id: &str,
    module_id: &str,
    ok: Option<bool>,
    changed: bool,
    operation_count: Option<usize>,
    first_missing_signal: Option<&str>,
    run_id: Option<&str>,
) {
    if ok == Some(true) && !changed {
        return;
    }
    let profile_id = crate::hyalos::bounded_json_string(profile_id, 96);
    let module_id = crate::hyalos::bounded_json_string(module_id, 96);
    let outcome = match ok {
        Some(false) => "failed",
        Some(true) if changed => "changed",
        Some(true) => "unchanged",
        None => "not-run",
    };
    let mut metadata = json!({
        "profile_id": profile_id,
        "module": module_id,
        "state": outcome,
        "changed": changed,
    });
    if let Some(ok) = ok {
        metadata["ok"] = json!(ok);
    }
    if let Some(operation_count) = operation_count {
        metadata["operation_count"] = json!(operation_count);
    }
    if ok == Some(false) {
        let signal = first_missing_signal
            .filter(|signal| *signal != "none")
            .unwrap_or("module-failed");
        metadata["first_missing_signal"] =
            json!(crate::hyalos::bounded_json_string(signal, 320));
    }
    let message = format!(
        "profile={profile_id} module={module_id} outcome={outcome}"
    );
    let correlation_id = run_id.map(|id| crate::hyalos::bounded_json_string(id, 96));
    crate::hyalos::forward_bounded_receipt(
        "harmonia.module.outcome",
        &message,
        Some(metadata),
        ok,
        correlation_id.as_deref(),
    );
}

fn forward_module_outcomes_from_states(
    profile: &Profile,
    module_states: &BTreeMap<String, ModuleExecution>,
    run_id: Option<&str>,
) {
    for module_id in &profile.modules {
        let state = module_states.get(module_id);
        forward_module_outcome(
            &profile.id,
            module_id,
            state.map(|state| state.ok),
            state.is_some_and(|state| state.changed),
            state.map(|state| state.operation_count),
            state.and_then(|state| state.first_missing_signal.as_deref()),
            run_id,
        );
    }
}

fn forward_module_outcomes_from_steps(
    profile: &Profile,
    module_steps: &[serde_json::Value],
    run_id: Option<&str>,
) {
    for module_id in &profile.modules {
        let step = module_steps.iter().find(|step| {
            step.get("module").and_then(serde_json::Value::as_str)
                == Some(module_id.as_str())
        });
        let observed = step.and_then(|step| step.get("observed"));
        forward_module_outcome(
            &profile.id,
            module_id,
            observed.and_then(|value| value.get("ok")).and_then(serde_json::Value::as_bool),
            observed
                .and_then(|value| value.get("changed"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            None,
            observed
                .and_then(|value| value.get("first_missing_signal"))
                .and_then(serde_json::Value::as_str),
            run_id,
        );
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RunProfileDeed {
    run_id: String,
    profile: String,
    ok: bool,
    module_count: usize,
    updated_count: usize,
    updated: Vec<String>,
    duration_ms: u128,
    failures: Vec<crate::hyalos::RunProfileFailure>,
    run_signal: Option<String>,
}

pub(crate) fn mark_run_profile_deed_failed(deed: &mut RunProfileDeed, signal: &str) {
    deed.ok = false;
    deed.run_signal = Some(signal.to_string());
}

fn fallback_failure_summary(signal: Option<&str>) -> String {
    match signal {
        Some("command-timeout") => "A command timed out.".to_string(),
        Some("command-precondition-blocked") => {
            "A command precondition was blocked.".to_string()
        }
        Some("routine-child-failed") => "A routine child failed.".to_string(),
        Some("pacman-package-file-conflict") => {
            "The package update encountered conflicting files.".to_string()
        }
        Some("beam-door-unreachable") => "The beam door is unreachable.".to_string(),
        _ => "The module update failed.".to_string(),
    }
}

fn failure_with_evidence(
    module: &str,
    signal: Option<&str>,
    summary: Option<&str>,
    detail: Option<&str>,
    default_signal: bool,
) -> crate::hyalos::RunProfileFailure {
    let signal = signal
        .filter(|signal| *signal != "none")
        .map(str::to_string)
        .or_else(|| Some(if default_signal { "module-failed" } else { "failure-signal-not-provided" }.to_string()));
    let summary = summary
        .filter(|summary| !summary.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| fallback_failure_summary(signal.as_deref()));
    crate::hyalos::RunProfileFailure {
        module: module.to_string(),
        signal,
        summary: Some(summary),
        detail: detail
            .filter(|detail| !detail.trim().is_empty())
            .map(str::to_string),
    }
}

fn module_failure(module: &str, signal: Option<&str>) -> crate::hyalos::RunProfileFailure {
    failure_with_evidence(module, signal, None, signal, true)
}

pub(crate) fn engine_failure(execution: &ModuleExecution) -> crate::hyalos::RunProfileFailure {
    failure_with_evidence(
        "update-engine", execution.first_missing_signal.as_deref(),
        execution.failure_summary.as_deref(), execution.failure_detail.as_deref(), true,
    )
}

fn candidate_failure_detail(candidates: &[serde_json::Value]) -> Option<String> {
    let detail = candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            let number = candidate
                .get("candidate_index")
                .and_then(serde_json::Value::as_u64)
                .map(|value| value.to_string())
                .unwrap_or_else(|| (index + 1).to_string());
            let locator = candidate
                .get("candidate_locator")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let blocker = candidate
                .pointer("/final-state/blocker")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            format!("#{number} {locator}: {blocker}")
        })
        .collect::<Vec<_>>()
        .join("; ");
    (!detail.is_empty()).then_some(detail)
}

fn engine_debt_failure(
    debt: &EngineArtifactExhaustionDebt,
) -> crate::hyalos::RunProfileFailure {
    let summary = format!(
        "Engine update failed after {} release candidates.",
        debt.candidate_count
    );
    let detail = candidate_failure_detail(&debt.candidates);
    failure_with_evidence(
        "update-engine",
        Some(&debt.first_missing_signal),
        Some(&summary),
        detail.as_deref(),
        true,
    )
}

fn module_artifact_debt_failure(
    debt: &serde_json::Value,
) -> crate::hyalos::RunProfileFailure {
    let module = debt
        .get("module_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("module-artifact");
    let component = debt
        .get("component")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown component");
    let candidates = debt
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let candidate_count = debt
        .get("candidate_count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .unwrap_or(candidates.len());
    let summary = format!(
        "Module artifact update for component {component} failed after {candidate_count} candidates."
    );
    let signal = debt
        .get("first_missing_signal")
        .and_then(serde_json::Value::as_str);
    let detail = candidate_failure_detail(candidates);
    failure_with_evidence(module, signal, Some(&summary), detail.as_deref(), true)
}

fn append_module_artifact_debt_failures(
    failures: &mut Vec<crate::hyalos::RunProfileFailure>,
    module_id: &str,
    debts: &[serde_json::Value],
    consumed: &mut [bool],
) {
    for (index, debt) in debts.iter().enumerate() {
        if debt.get("module_id").and_then(serde_json::Value::as_str) == Some(module_id) {
            failures.push(module_artifact_debt_failure(debt));
            consumed[index] = true;
        }
    }
}

fn append_remaining_module_artifact_debt_failures(
    failures: &mut Vec<crate::hyalos::RunProfileFailure>,
    debts: &[serde_json::Value],
    consumed: &[bool],
) {
    for (index, debt) in debts.iter().enumerate() {
        if !consumed[index] {
            failures.push(module_artifact_debt_failure(debt));
        }
    }
}

fn deed_from_states(
    profile: &Profile,
    run_id: &str,
    ok: bool,
    module_count: usize,
    duration_ms: u128,
    module_states: &BTreeMap<String, ModuleExecution>,
    engine_debt: Option<&EngineArtifactExhaustionDebt>,
    engine_failure: Option<&crate::hyalos::RunProfileFailure>,
    module_artifact_debt: &[serde_json::Value],
    run_signal: &str,
) -> RunProfileDeed {
    let mut updated_count = 0;
    let mut updated = Vec::new();
    let mut failures = Vec::new();
    if let Some(debt) = engine_debt {
        failures.push(engine_debt_failure(debt));
    }
    if let Some(failure) = engine_failure {
        failures.push(failure.clone());
    }
    let mut consumed_artifact_debts = vec![false; module_artifact_debt.len()];
    for module_id in &profile.modules {
        if let Some(state) = module_states.get(module_id) {
            if state.ok && state.changed {
                updated_count += 1;
                updated.push(module_id.clone());
            }
            if !state.ok {
                failures.push(failure_with_evidence(
                    module_id,
                    state.first_missing_signal.as_deref(),
                    state.failure_summary.as_deref(),
                    state.failure_detail.as_deref(),
                    true,
                ));
            }
        }
        append_module_artifact_debt_failures(
            &mut failures,
            module_id,
            module_artifact_debt,
            &mut consumed_artifact_debts,
        );
    }
    append_remaining_module_artifact_debt_failures(
        &mut failures,
        module_artifact_debt,
        &consumed_artifact_debts,
    );
    RunProfileDeed {
        run_id: run_id.to_string(),
        profile: profile.id.clone(),
        ok,
        module_count,
        updated_count,
        updated,
        duration_ms,
        failures,
        run_signal: Some(run_signal.to_string()),
    }
}

fn deed_from_steps(
    profile: &Profile,
    run_id: &str,
    ok: bool,
    module_count: usize,
    duration_ms: u128,
    module_steps: &[serde_json::Value],
    engine_debt: Option<&EngineArtifactExhaustionDebt>,
    engine_failure: Option<&crate::hyalos::RunProfileFailure>,
    module_artifact_debt: &[serde_json::Value],
    run_signal: &str,
) -> RunProfileDeed {
    let mut updated_count = 0;
    let mut updated = Vec::new();
    let mut failures = Vec::new();
    if let Some(debt) = engine_debt {
        failures.push(engine_debt_failure(debt));
    }
    if let Some(failure) = engine_failure {
        failures.push(failure.clone());
    }
    let mut consumed_artifact_debts = vec![false; module_artifact_debt.len()];
    for module_id in &profile.modules {
        let step = module_steps.iter().find(|step| {
            step.get("module").and_then(serde_json::Value::as_str)
                == Some(module_id.as_str())
        });
        let observed = step.and_then(|step| step.get("observed"));
        if observed
            .and_then(|value| value.get("ok"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
            && observed
                .and_then(|value| value.get("changed"))
                .and_then(serde_json::Value::as_bool)
                == Some(true)
        {
            updated_count += 1;
            updated.push(module_id.clone());
        }
        if observed
            .and_then(|value| value.get("ok"))
            .and_then(serde_json::Value::as_bool)
            == Some(false)
        {
            failures.push(failure_with_evidence(
                module_id,
                observed
                    .and_then(|value| value.get("first_missing_signal"))
                    .and_then(serde_json::Value::as_str),
                observed
                    .and_then(|value| value.get("failure_summary"))
                    .and_then(serde_json::Value::as_str),
                observed
                    .and_then(|value| value.get("failure_detail"))
                    .and_then(serde_json::Value::as_str),
                true,
            ));
        }
        append_module_artifact_debt_failures(
            &mut failures,
            module_id,
            module_artifact_debt,
            &mut consumed_artifact_debts,
        );
    }
    append_remaining_module_artifact_debt_failures(
        &mut failures,
        module_artifact_debt,
        &consumed_artifact_debts,
    );
    RunProfileDeed {
        run_id: run_id.to_string(),
        profile: profile.id.clone(),
        ok,
        module_count,
        updated_count,
        updated,
        duration_ms,
        failures,
        run_signal: Some(run_signal.to_string()),
    }
}

pub(crate) fn emit_run_profile_deed(mut deed: RunProfileDeed) {
    let outcome = if deed.ok { "ok" } else { "failed" };
    if !deed.ok && deed.failures.is_empty() {
        // A run that failed outside any module still names its signal.
        deed.failures.push(module_failure("update-engine", deed.run_signal.as_deref()));
    }
    crate::hyalos::forward_run_profile_deed(
        &deed.run_id,
        &deed.profile,
        outcome,
        &crate::bands::config_propose::iso8601_now(),
        deed.duration_ms,
        deed.module_count,
        deed.updated_count,
        &deed.failures,
        &deed.updated,
    );
}

pub(crate) fn transaction_failures_from_steps(
    profile: &Profile,
    module_steps: &[serde_json::Value],
) -> Vec<crate::hyalos::RunProfileFailure> {
    profile
        .modules
        .iter()
        .filter_map(|module_id| {
            let step = module_steps.iter().find(|step| {
                step.get("module").and_then(serde_json::Value::as_str)
                    == Some(module_id.as_str())
            });
            let observed = step.and_then(|step| step.get("observed"));
            if observed
                .and_then(|value| value.get("ok"))
                .and_then(serde_json::Value::as_bool)
                != Some(false)
            {
                return None;
            }
            Some(failure_with_evidence(
                module_id,
                observed
                    .and_then(|value| value.get("first_missing_signal"))
                    .and_then(serde_json::Value::as_str),
                observed
                    .and_then(|value| value.get("failure_summary"))
                    .and_then(serde_json::Value::as_str),
                observed
                    .and_then(|value| value.get("failure_detail"))
                    .and_then(serde_json::Value::as_str),
                false,
            ))
        })
        .collect()
}

pub(crate) fn emit_transaction_failure(
    profile: &Profile,
    started: Instant,
    failures: &[crate::hyalos::RunProfileFailure],
    run_signal: Option<&str>,
) {
    emit_run_profile_deed(RunProfileDeed {
        run_id: crate::receipts::run_id_from_stamp(),
        profile: profile.id.clone(),
        ok: false,
        module_count: profile.modules.len(),
        // A failed appliance transaction commits no module updates.
        updated_count: 0,
        updated: Vec::new(),
        duration_ms: started.elapsed().as_millis(),
        failures: failures.to_vec(),
        run_signal: run_signal.map(str::to_string),
    });
}

pub(crate) fn legacy_stdout(args: std::fmt::Arguments<'_>) {
    if !crate::receipts::json_run_stdout() {
        std::println!("{args}");
    }
}

fn read_current_cli_receipt(path: &Path) -> Option<serde_json::Value> {
    crate::atoms::attest::convergence_receipts::read_regular_json(path)
        .ok()
        .flatten()
        .filter(|receipt| {
            receipt["schema"].as_str() == Some("harmonia.run_profile.v1")
                && receipt["ok"].is_boolean()
                && crate::receipts::is_current_run_receipt(receipt)
        })
}

fn bind_cli_run_receipt(
    receipt_dir: &Path,
    result: Result<(), String>,
) -> (Option<serde_json::Value>, Result<(), String>) {
    let path = receipt_dir.join("run.json");
    let mut receipt = read_current_cli_receipt(&path);
    // Some early transaction refusals bypass report-home and its intent stamp.
    // Bind only this press's receipt, holding the run and fixed-writer locks.
    let bind_result = (|| -> Result<(), String> {
        let Some(intent_id) = crate::receipts::active_intent_id() else {
            return Ok(());
        };
        if receipt.as_ref().is_none_or(|value| value["intent_id"].as_str() == Some(intent_id.as_str())) {
            return Ok(());
        }
        let absolute_dir = if receipt_dir.is_absolute() {
            receipt_dir.to_path_buf()
        } else {
            std::env::current_dir().map_err(|error| error.to_string())?.join(receipt_dir)
        };
        let _run_lock = crate::lock_receipt_directory(&absolute_dir)?;
        let _parent_lock = crate::lock_receipt_parent_exclusive(&absolute_dir, "run-intent")?;
        receipt = read_current_cli_receipt(&path);
        if let Some(value) = receipt.as_mut() {
            if value["intent_id"].as_str() != Some(intent_id.as_str()) {
                crate::receipts::bind_run_intent(value);
                write_json(&path, value)?;
            }
        }
        Ok(())
    })();
    let result = match (result, bind_result) {
        (result, Ok(())) => result,
        (Ok(()), Err(error)) => {
            receipt = None;
            Err(error)
        }
        (Err(prior), Err(error)) => {
            receipt = None;
            Err(format!("{prior}; {error}"))
        }
    };
    (receipt, result)
}

fn resolve_cli_run_receipt(
    receipt: Option<serde_json::Value>,
    apply: bool,
    result: Result<(), String>,
) -> (serde_json::Value, Result<(), String>) {
    // Failures before a writer ran must not return another press's run.json.
    match receipt {
        Some(receipt) => (receipt, result),
        None => {
            let reason = result.err().unwrap_or_else(|| "run-receipt-unavailable".into());
            let mut receipt = json!({
                "schema": "harmonia.run_profile.v1", "run_id": crate::receipts::run_id_from_stamp(),
                "ok": false, "mutation": apply, "mode": "refused", "first_missing_signal": reason,
            });
            crate::receipts::bind_run_intent(&mut receipt);
            (receipt, Err(reason))
        }
    }
}

pub(crate) fn finish_cli_run_receipt_value(
    receipt_dir: &Path,
    apply: bool,
    result: Result<(), String>,
) -> (serde_json::Value, Result<(), String>) {
    let (receipt, result) = bind_cli_run_receipt(receipt_dir, result);
    resolve_cli_run_receipt(receipt, apply, result)
}

pub(crate) fn finish_cli_run_receipt(
    receipt_dir: &Path,
    apply: bool,
    result: Result<(), String>,
) -> Result<(), String> {
    let (receipt, result) = bind_cli_run_receipt(receipt_dir, result);
    if !crate::receipts::json_run_stdout() {
        return result;
    }
    let (receipt, result) = resolve_cli_run_receipt(receipt, apply, result);
    std::println!("{receipt}");
    result
}

pub(crate) fn settle(
    state: RunState,
    profile: &Profile,
    projection: &ProfileProjection,
    module_root: &Path,
    receipt_dir: &Path,
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
) -> Result<(), String> {
    let _serialized_transaction_state = state
        .transaction_state
        .as_object()
        .ok_or_else(|| "report-transaction-state-missing".to_string())?;
    let module_artifact_debt =
        crate::bands::module_artifact_debt::collect_exhaustion_receipts(receipt_dir)?;
    let first_missing_signal = if state.first_missing_signal == "none" {
        module_artifact_debt
            .first()
            .and_then(|debt| debt.get("first_missing_signal"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| state.first_missing_signal.clone())
    } else {
        state.first_missing_signal.clone()
    };
    let mut ledger_entries = Vec::new();
    for module_id in profile.modules.iter().filter(|_| state.apply) {
        if let Some(step) = state.module_states.get(module_id) {
            let loaded = projection.modules.get(module_id).map(|module| &module.loaded);
            ledger_entries.push(ProfileLedgerEntry {
                module_id,
                ok: step.ok,
                changed: step.changed,
                operation_count: step.operation_count,
                first_missing_signal: step.first_missing_signal.as_deref().unwrap_or("none"),
                receipt_dir,
                module_version: loaded.and_then(|module| module.version()),
                step: if step.ok { None } else {
                    step.placements.iter()
                        .find(|placement| placement.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
                            || placement.pointer("/outcome/ok").and_then(serde_json::Value::as_bool) == Some(false))
                        .and_then(|placement| placement.get("step_id").and_then(serde_json::Value::as_str))
                        .or_else(|| step.first_missing_signal.as_deref().and_then(|signal| {
                            signal.split_whitespace().find_map(|word| word.strip_prefix("step_id="))
                        }))
                },
                error: if step.ok { None } else { step.first_missing_signal.as_deref() },
            });
        }
    }
    let ledger_report = write_profile_ledger_run(
        receipt_dir,
        state.requested_latest_alias.as_deref(),
        profile,
        &state.run_id,
        &ledger_entries,
    )?;
    let (package_pin_witnesses, package_pin_exclusion_set) =
        collect_package_pin_witnesses(receipt_dir);
    write_json(
        &receipt_dir.join("band-walk.receipt.json"),
        &json!({"schema":"harmonia.band-walk.receipt.v1","bands":state.visited_bands,"band_failures":state.band_failures,"hotfix_outcomes":state.hotfix_outcomes,"module_steps":state.module_states.iter().map(|(id,s)| json!({"module_id":id,"operation_count":s.operation_count,"ok":s.ok,"changed":s.changed,"first_missing_signal":s.first_missing_signal,"steps":s.placements,"stamps":s.stamps})).collect::<Vec<_>>(),"engine_stamps":state.engine_stamps,"package_pin_exclusion_set":package_pin_exclusion_set,"package_pin_witnesses":package_pin_witnesses,"pin_scope_limitation":crate::atoms::package::PACKAGE_PIN_SCOPE_LIMITATION}),
    )?;
    let settlement = state
        .settlement
        .clone()
        .expect("settlement must be computed before report-home");
    let engine_debt = state
        .engine_debt
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| format!("report-engine-debt-serialize-failed: {error}"))?;
    let stamps: Vec<_> = state.engine_stamps.iter().cloned()
        .chain(state.module_states.values().flat_map(|s| s.stamps.iter().cloned()))
        .chain(crate::receipts::take_atom_stamps())
        .collect();
    if state.defer_terminal {
        let Some(carrier) = carrier else {
            return Err("report-transaction-carrier-missing".to_string());
        };
        let module_steps = closing_module_steps(&state, receipt_dir);
        carrier.borrow_mut().deferred_terminal_summary = Some(DeferredRunSummary {
            run_id: state.run_id.clone(),
            profile_id: profile.id.clone(),
            apply: state.apply,
            ok: state.ok && state.module_states.values().all(|step| step.ok),
            suite_ok: state.suite_ok,
            changed: state.changed,
            first_missing_signal: first_missing_signal.clone(),
            engine_debt: state.engine_debt.clone(),
            engine_failure: state.engine_failure.clone(),
            hotfix_outcomes: state.hotfix_outcomes.clone(),
            module_artifact_debt: module_artifact_debt.clone(),
            module_count: state.module_count,
            operation_count: state.operation_count,
            duration_ms: state.run_started.elapsed().as_millis(),
            module_steps,
            stamps,
            outside_module_failure: state.outside_module_failure,
            ledger_unparsable_lines: ledger_report.unparsable_lines,
            ledger_read_warnings: ledger_report.read_warnings,
        });
        return match settlement {
            SettlementOutcome::Success | SettlementOutcome::ReportOnlyFailure => Ok(()),
            SettlementOutcome::ApplyFailure(signal) => Err(signal),
        };
    }
    let module_steps = closing_module_steps(&state, receipt_dir);
    let mut receipt = build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir,
        profile,
        state.apply,
        state.ok && state.module_states.values().all(|step| step.ok),
        state.changed,
        state.module_count,
        state.operation_count,
        &first_missing_signal,
        module_root,
        state.suite_ok,
        state.run_started.elapsed().as_millis(),
        Some(&module_steps),
        engine_debt.as_ref(),
        Some(&module_artifact_debt),
        &stamps,
        state.apply.then_some(&ledger_report),
    )?;
    receipt["hotfix_outcomes"] = json!(state.hotfix_outcomes);
    if let Some(carrier) = carrier {
        carrier.borrow_mut().pending_run_receipt = Some(receipt);
    } else {
        crate::receipts::persist_engine_run_receipt(&receipt_dir.join("run.json"), &receipt)?;
    }
    println!("schema=harmonia.run_profile.v1");
    println!("run_id={}", state.run_id);
    let run_ok = state.ok && state.module_states.values().all(|step| step.ok);
    let degraded = engine_debt.is_some() || !module_artifact_debt.is_empty();
    let overall_ok = run_ok && !degraded;
    forward_module_outcomes_from_states(profile, &state.module_states, Some(&state.run_id));
    let deed = deed_from_states(
        profile,
        &state.run_id,
        overall_ok,
        state.module_count,
        state.run_started.elapsed().as_millis(),
        &state.module_states,
        state.engine_debt.as_ref(),
        state.engine_failure.as_ref(),
        &module_artifact_debt,
        state
            .engine_debt
            .as_ref()
            .map(|debt| debt.first_missing_signal.as_str())
            .filter(|_| first_missing_signal == "none")
            .unwrap_or(&first_missing_signal),
    );
    emit_run_profile_deed(deed);
    if let Some(carrier) = carrier {
        carrier.borrow_mut().terminal_deed_emitted = true;
    }
    println!("ok={run_ok}");
    if degraded {
        println!("degraded=true");
        println!("overall_ok={overall_ok}");
    }
    if let Some(debt) = state.engine_debt.as_ref() {
        println!(
            "engine_debt_first_missing_signal={}",
            debt.first_missing_signal
        );
    }
    if let Some(debt) = module_artifact_debt.first() {
        if let Some(signal) = debt
            .get("first_missing_signal")
            .and_then(serde_json::Value::as_str)
        {
            println!("module_artifact_debt_first_missing_signal={signal}");
        }
    }
    println!("changed={}", state.changed);
    println!("profile_id={}", profile.id);
    println!("module_count={}", state.module_count);
    println!("operation_count={}", state.operation_count);
    println!("first_missing_signal={first_missing_signal}");
    println!("receipt_dir={}", receipt_dir.display());
    if state.apply && !run_ok {
        return Err(first_missing_signal);
    }
    match settlement {
        SettlementOutcome::Success | SettlementOutcome::ReportOnlyFailure => Ok(()),
        SettlementOutcome::ApplyFailure(signal) => Err(signal),
    }
}

pub(crate) fn finalize_deferred_terminal(
    summary: DeferredRunSummary,
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    run_started: Instant,
) -> Result<(RunProfileDeed, serde_json::Value), String> {
    let engine_debt = summary
        .engine_debt
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| format!("report-engine-debt-serialize-failed: {error}"))?;
    let mut receipt = build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir,
        profile,
        summary.apply,
        summary.ok,
        summary.changed,
        summary.module_count,
        summary.operation_count,
        &summary.first_missing_signal,
        module_root,
        summary.suite_ok,
        summary.duration_ms,
        Some(&summary.module_steps),
        engine_debt.as_ref(),
        Some(&summary.module_artifact_debt),
        &summary.stamps,
        Some(&crate::receipts::ProfileLedgerWriteReport {
            unparsable_lines: summary.ledger_unparsable_lines,
            read_warnings: summary.ledger_read_warnings.clone(),
        }),
    )?;
    println!("schema=harmonia.run_profile.v1");
    println!("run_id={}", summary.run_id);
    receipt["hotfix_outcomes"] = json!(summary.hotfix_outcomes);
    let degraded = engine_debt.is_some() || !summary.module_artifact_debt.is_empty();
    let overall_ok = summary.ok && !degraded;
    forward_module_outcomes_from_steps(profile, &summary.module_steps, Some(&summary.run_id));
    let deed = deed_from_steps(
        profile,
        &summary.run_id,
        overall_ok,
        summary.module_count,
        run_started.elapsed().as_millis(),
        &summary.module_steps,
        summary.engine_debt.as_ref(),
        summary.engine_failure.as_ref(),
        &summary.module_artifact_debt,
        summary
            .engine_debt
            .as_ref()
            .map(|debt| debt.first_missing_signal.as_str())
            .filter(|_| summary.first_missing_signal == "none")
            .unwrap_or(&summary.first_missing_signal),
    );
    println!("ok={}", summary.ok);
    if degraded {
        println!("degraded=true");
        println!("overall_ok={overall_ok}");
    }
    if let Some(debt) = summary.engine_debt.as_ref() {
        println!(
            "engine_debt_first_missing_signal={}",
            debt.first_missing_signal
        );
    }
    if let Some(debt) = summary.module_artifact_debt.first() {
        if let Some(signal) = debt
            .get("first_missing_signal")
            .and_then(serde_json::Value::as_str)
        {
            println!("module_artifact_debt_first_missing_signal={signal}");
        }
    }
    println!("changed={}", summary.changed);
    println!("profile_id={}", summary.profile_id);
    println!("module_count={}", summary.module_count);
    println!("operation_count={}", summary.operation_count);
    println!("first_missing_signal={}", summary.first_missing_signal);
    println!("receipt_dir={}", receipt_dir.display());
    Ok((deed, receipt))
}

pub(crate) fn report_single_module_sync(profile: &Profile, module: &crate::ModuleManifest, execution: &ModuleExecution, module_root: &Path, receipt_dir: &Path, mode: &crate::UpdateMode<'_>, duration: u128, schema: &str) -> Result<(), String> {
    let module_steps = [closing_module_step(&module.id, execution, receipt_dir, &crate::receipts::run_id_from_stamp())];
    crate::receipts::write_engine_run_receipt_with_duration_and_steps(receipt_dir, profile, mode.is_software_apply(), execution.ok, execution.changed, 1, execution.operation_count, execution.first_missing_signal.as_deref().unwrap_or("none"), module_root, execution.ok, duration, Some(&module_steps))?;
    crate::hyalos::forward_receipt(&format!("schema={schema}"), &format!("schema={schema} ok={}", execution.ok), Some(json!({"schema":schema, "ok":execution.ok})), Some(execution.ok), None);
    Ok(())
}

pub(crate) fn report_excluded_module(profile: &Profile, module_id: &str, receipt_dir: &Path, profile_receipt: bool) -> Result<(), String> {
    if profile_receipt {
        let mut receipt = json!({"schema":"harmonia.run_profile.v1", "run_id":crate::run_id_from_stamp(), "ok":true, "changed":false, "module_id":module_id, "profile_id":profile.id, "identity":profile.identity, "mutation":false, "mode":"skipped", "status":"authority-excluded", "first_missing_signal":"none"});
        crate::bind_run_intent(&mut receipt);
        write_json(&receipt_dir.join("run.json"), &receipt)?;
    }
    println!("ok=true"); println!("module_id={module_id}"); println!("status=authority-excluded");
    Ok(())
}

pub(crate) fn report_updated_module(profile: &Profile, module_id: &str, execution: &ModuleExecution, receipt_dir: &Path, mode: &crate::UpdateMode<'_>, profile_receipt: bool, envelope_update: bool) -> Result<(), String> {
    use crate::*;
    let first_missing_signal = execution.first_missing_signal.as_deref().unwrap_or("none");
    let mut receipt = json!({
        "schema": "harmonia.update_module.v1",
        "module_id": module_id,
        "profile_id": profile.id,
        "identity": profile.identity,
        "ok": execution.ok,
        "changed": execution.changed,
        "operation_count": execution.operation_count,
        "first_missing_signal": first_missing_signal,
    });
    if profile_receipt {
        receipt["schema"] = json!("harmonia.run_profile.v1");
        receipt["run_id"] = json!(run_id_from_stamp());
        receipt["identity_source"] = json!(device_profile::run_identity_source());
        receipt["mutation"] = json!(mode.is_software_apply());
        receipt["mode"] = json!(if mode.is_software_apply() {
            "apply"
        } else {
            "report-only"
        });
        receipt["module_count"] = json!(1);
        bind_run_intent(&mut receipt);
    }
    if envelope_update {
        let mut stamps = serde_json::to_value(&execution.stamps)
            .map_err(|error| format!("update-module-stamps-serialize-failed: {error}"))?
            .as_array().cloned().unwrap_or_default();
        stamps.push(json!({"by":"harmonia", "at":crate::bands::config_propose::iso8601_now()}));
        receipt["final_receipt"] = json!({
            "ok": execution.ok, "converged": null, "stamps": stamps,
        });
    }
    write_json(&receipt_dir.join("run.json"), &receipt)?;
    println!("schema=harmonia.update_module.v1");
    hyalos::forward_receipt(
        "schema=harmonia.update_module.v1",
        &format!("schema=harmonia.update_module.v1 ok={}", execution.ok),
        Some(serde_json::json!({
            "schema": "harmonia.update_module.v1",
            "ok": execution.ok
        })),
        Some(execution.ok),
        None,
    );
    println!("module_id={}", module_id);
    println!("profile_id={}", profile.id);
    println!("identity={}", profile.identity);
    println!("ok={}", execution.ok);
    println!("changed={}", execution.changed);
    println!("operation_count={}", execution.operation_count);
    println!("first_missing_signal={}", first_missing_signal);
    println!("receipt_dir={}", receipt_dir.display());
    if execution.ok {
        Ok(())
    } else {
        Err(first_missing_signal.to_string())
    }
}
