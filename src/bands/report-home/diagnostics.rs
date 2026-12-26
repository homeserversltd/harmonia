use crate::{bands, hyalos, load_ladder_manifest_with_context, validate_ladder, COMPILED_COMPONENT};
use serde_json::json;
use std::path::Path;

pub(crate) fn diagnostic_value(lines: Vec<String>) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for line in &lines {
        if let Some((key, value)) = line.split_once('=') {
            let value = match key {
                "ok" | "mutation" => value.parse::<bool>().map(|v| json!(v)).unwrap_or_else(|_| json!(value)),
                "module_count" | "union_module_count" | "step_count" => value.parse::<u64>().map(|v| json!(v)).unwrap_or_else(|_| json!(value)),
                _ => json!(value),
            };
            object.insert(key.to_owned(), value);
        }
    }
    object.insert("legacy_lines".into(), json!(lines));
    serde_json::Value::Object(object)
}

pub(crate) fn validate_ladder_value(path: &str, require_categories: bool, profile_index: Option<&Path>) -> Result<serde_json::Value, (String, Option<serde_json::Value>)> {
    let manifest = load_ladder_manifest_with_context(Path::new(path), require_categories, profile_index)
        .map_err(|error| (error, None))?;
    let mut lines = vec!["schema=harmonia.ladder.validate.v1".to_owned()];
    match validate_ladder(&manifest) {
        Ok(steps) => {
            lines.extend(["ok=true".into(), format!("module_id={}", manifest.id),
                format!("version={}", manifest.version), format!("step_count={}", steps.len()),
                "first_missing_signal=none".into()]);
            Ok(diagnostic_value(lines))
        }
        Err(err) => {
            let signal = err.first_missing_signal();
            lines.extend(["ok=false".into(), format!("module_id={}", manifest.id),
                format!("version={}", manifest.version), format!("first_missing_signal={signal}")]);
            Err((format!("module-invalid {signal}"), Some(diagnostic_value(lines))))
        }
    }
}

pub(crate) fn rollback_dismiss_payload(run_id: &str, count: usize) -> serde_json::Value {
    json!({
        "ok": true,
        "run_id": run_id,
        "dismissed": true,
        "removed_shadows": count,
        "firstMissingSignal": "none",
    })
}

pub(crate) fn version_payload() -> serde_json::Value {
    let marker = std::hint::black_box(env!("HARMONIA_LIVENESS_MARKER"));
    let sha = marker.strip_prefix("harmonia.liveness.v1").unwrap_or("unknown");
    json!({"binary": "harmonia", "component": COMPILED_COMPONENT, "source_sha": sha})
}

pub(crate) fn ruyi_show_value() -> Result<serde_json::Value, String> {
    crate::atoms::ask::ruyi::read_perspective()
}

pub(crate) fn ruyi_announce_value(invocation: Option<&crate::Invocation>) -> Result<serde_json::Value, String> {
    use crate::atoms::attest::ruyi::{self, RuyiPreparation, RuyiPutStage};
    let key = invocation.and_then(crate::Invocation::key).copied();
    let row = match ruyi::prepare_announce(crate::bands::stage_profile::resolve_certificate_profile)? {
        RuyiPreparation::Terminal(value) => value,
        RuyiPreparation::Prepared(prepared) => {
            let fetch = prepared.fetch_plan.as_ref().map(|plan| {
                crate::tools::staff::fetch_household_trust_enveloped(key, &plan.server, false)
            });
            match ruyi::stage_put(
                prepared, fetch,
                crate::interactables::reconcile_ruyi_with_household_trust,
                crate::interactables::ruyi_born_proposals,
            )? {
                RuyiPutStage::Terminal(value) => value,
                RuyiPutStage::Pending(pending) => {
                    let put = crate::tools::staff::put_ruyi_row_enveloped(key, &pending.url, &pending.bytes);
                    ruyi::finalize(pending, put)?
                }
            }
        }
    };
    let mut deed = serde_json::Map::new();
    // Encoded string budgets leave room for keys, a u64 wait, and the newline.
    for (key, budget) in [("event", 64), ("state", 64), ("first_missing_signal", 256), ("detail", 512)] {
        if let Some(text) = row.get(key).and_then(serde_json::Value::as_str) {
            deed.insert(key.into(), json!(hyalos::bounded_json_string(text, budget)));
        }
    }
    if let Some(wait_ms) = row["staff_start_wait_ms"].as_u64() {
        deed.insert("staff_start_wait_ms".into(), json!(wait_ms));
    }
    Ok(serde_json::Value::Object(deed))
}

pub(crate) fn beam_value(lock_path: Option<&Path>, door_url: Option<&str>) -> Result<(bands::beam::BeamCompareReceipt, Result<(), String>), String> {
    let door_url = door_url.map(str::to_owned).or_else(|| crate::atoms::ask::beam::door_url().ok());
    let receipt = match door_url.as_deref() {
        Some(url) => bands::beam::beam_receipt(lock_path, url)?,
        None => bands::beam::beam_bind_undeclared_receipt(),
    };
    let result = match receipt.first_missing_signal {
        "beam-door-unreachable" | "beam-lock-absent" => Ok(()),
        "beam-lock-malformed" | "beam-door-malformed" => Err(receipt.first_missing_signal.to_string()),
        _ if receipt.first_divergent_member.is_some() => Err(receipt.first_divergent_member.unwrap_or("beam-divergent").to_string()),
        _ => Ok(()),
    };
    Ok((receipt, result))
}
