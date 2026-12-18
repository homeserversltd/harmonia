use crate::bands::stage_profile::run_identity_source;
use crate::Profile;
use serde_json::json;
use std::path::Path;

fn emit_fixed_refusal_stdout(receipt: &serde_json::Value, run_id: &str) {
    let schema = receipt
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("harmonia.run_profile.v1");
    let ok = receipt.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let reason = receipt
        .get("first_missing_signal")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("refused");
    println!("schema={schema}");
    println!("run_id={run_id}");
    let bounded_schema = crate::hyalos::bounded_json_string(schema, 96);
    let bounded_reason = crate::hyalos::bounded_json_string(reason, 320);
    let mut metadata = json!({
        "schema": bounded_schema,
        "outcome": "refused",
        "ok": ok,
        "first_missing_signal": bounded_reason,
    });
    for field in ["changed", "mutation"] {
        if let Some(value) = receipt.get(field).and_then(serde_json::Value::as_bool) {
            metadata[field] = json!(value);
        }
    }
    for field in ["mode", "profile_id", "identity_source"] {
        if let Some(value) = receipt.get(field).and_then(serde_json::Value::as_str) {
            metadata[field] = json!(crate::hyalos::bounded_json_string(value, 96));
        }
    }
    crate::hyalos::forward_bounded_receipt(
        &bounded_schema,
        &format!("schema={bounded_schema} outcome=refused"),
        Some(metadata),
        Some(ok),
        None,
    );
    println!("ok={ok}");
    if let Some(changed) = receipt.get("changed").and_then(serde_json::Value::as_bool) {
        println!("changed={changed}");
    }
    for field in ["profile_id", "identity", "identity_source"] {
        if let Some(value) = receipt.get(field).and_then(serde_json::Value::as_str) {
            println!("{field}={value}");
        }
    }
    println!("first_missing_signal={reason}");
}

pub(crate) fn persist_fixed_refusal(
    receipt_dir: &Path,
    fallback_stem: &str,
    receipt: &serde_json::Value,
    reason: &str,
    failure_label: &str,
) -> Result<(), String> {
    let run_id = crate::receipts::run_id_from_stamp();
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&run_id);
    let mut receipt = receipt.clone();
    crate::receipts::bind_run_intent(&mut receipt);
    let write_result = crate::atoms::attest::convergence_receipts::write_fixed_refusal_receipt(
        receipt_dir,
        fallback_stem,
        &receipt,
    );
    emit_fixed_refusal_stdout(&receipt, &run_id);
    match write_result {
        Ok(()) => Ok(()),
        Err(error) => {
            eprintln!("{failure_label}: {error}");
            Err(format!("{reason}; {failure_label}: {error}"))
        }
    }
}

pub(crate) fn write_profile_update_refusal(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    reason: &str,
) -> Result<(), String> {
    let receipt = json!({
        "schema": "harmonia.run_profile.v1", "ok": false, "changed": false,
        "mutation": apply, "mode": "refused", "profile_id": profile.id,
        "identity": profile.identity, "identity_source": run_identity_source(),
        "first_missing_signal": reason,
    });
    persist_fixed_refusal(
        receipt_dir,
        &format!("{}-update", profile.id),
        &receipt,
        reason,
        "update-refusal-receipt-failed",
    )
}

pub(crate) fn write_cli_run_refusal(
    receipt_dir: &Path,
    fallback_stem: &str,
    apply: bool,
    profile_id: Option<&str>,
    reason: &str,
) -> Result<(), String> {
    let receipt = json!({
        "schema": "harmonia.run_profile.v1", "ok": false, "changed": false,
        "mutation": apply, "mode": "refused", "profile_id": profile_id,
        "identity": serde_json::Value::Null,
        "identity_source": run_identity_source(),
        "first_missing_signal": reason,
    });
    persist_fixed_refusal(
        receipt_dir,
        fallback_stem,
        &receipt,
        reason,
        "run-refusal-receipt-failed",
    )
}
