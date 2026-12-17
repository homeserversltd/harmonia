use crate::OperationOutcome;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use super::{service_runtime_material_gates, xenia_source_sha_changed};

pub(crate) fn condition_skip_placement_evidence(module_dir: &Path, step_id: &str) -> Result<Value, String> {
    let path = module_dir.join(format!("{step_id}.json"));
    let receipt: Value = serde_json::from_slice(
        &std::fs::read(&path)
            .map_err(|error| format!("condition-skip-receipt-read-failed: {error}"))?,
    )
    .map_err(|error| format!("condition-skip-receipt-parse-failed: {error}"))?;
    if receipt.get("reason").and_then(Value::as_str) != Some("systemd-unit-condition-unmet")
        || receipt.get("ok").and_then(Value::as_bool) != Some(true)
        || receipt.get("skipped").and_then(Value::as_bool) != Some(true)
    {
        return Err("condition-skip-receipt-invalid".into());
    }
    Ok(serde_json::json!({
        "condition_result": receipt.get("condition_result"),
        "failed_conditions": receipt.get("failed_conditions"),
        "condition_evidence": receipt.get("condition_evidence"),
        "raw_is_active_probe": receipt.get("raw_is_active_probe"),
        "raw_systemd_evidence": receipt.get("raw_systemd_evidence"),
    }))
}

pub(crate) fn health_probe_request<'a>(
    url: &'a str,
    args: &'a std::collections::BTreeMap<String, serde_json::Value>,
) -> crate::check_health::ProbeRequest<'a> {
    crate::check_health::ProbeRequest {
        url,
        retries: args
            .get("retries")
            .and_then(Value::as_u64)
            .unwrap_or(crate::atoms::health::DEFAULT_PROBE_RETRIES as u64)
            as usize,
        timeout_secs: args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(3),
        expected_contains: args.get("expected_contains").and_then(Value::as_str),
    }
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
        "check-health" if manifest.id == "xenia" && args.get("xenia_health_read").and_then(Value::as_bool) == Some(true) => {
            crate::tools::xenia::execute_health_read(args)
        }
        "check-health" if permutation.name == "status-door" => {
            crate::tools::xenia::execute_status_door(args)
        }
        "check-health" => {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or("check-health-url-missing")?;
            let request = health_probe_request(url, args);
            let result = crate::check_health::curl_probe(&request);

            crate::write_json(
                &receipt_dir.join(format!("{name}.json")),
                &serde_json::json!({"schema":"harmonia.routine_tool.receipt.v1","ok":result.ok,"changed":false,"skipped":!apply,"stdout":result.stdout,"stderr":result.stderr}),
            )?;
            Ok((
                OperationOutcome {
                    ok: result.ok,
                    changed: false,
                    skipped: !apply,
                    message: "check-health".into(),
                    command: Some(result),
                },
                [("url".into(), serde_json::json!(url))]
                    .into_iter()
                    .collect(),
            ))
        }
        "systemd" if permutation.name == "model-slots" => {
            let outcome = crate::bands::systemd_units::template_instances::execute(
                &manifest.base_dir, args, invocation.filter(|_| apply),
            )?;
            Ok((outcome, BTreeMap::new()))
        }
        "systemd" if permutation.name == "show-assert" => {
            let service = args
                .get("service")
                .and_then(Value::as_str)
                .ok_or("systemd-show-assert-service-missing")?;
            let expected = args
                .get("expected")
                .and_then(Value::as_object)
                .ok_or("systemd-show-assert-expected-missing")?;
            let expected = expected
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            let outcome =
                crate::tools::systemd::show_assert(receipt_dir, &name, service, &expected)?;
            Ok((
                outcome,
                [("service".into(), serde_json::json!(service))]
                    .into_iter()
                    .collect(),
            ))
        }
        "systemd" => {
            let service = args.get("service").and_then(Value::as_str);
            let user = args.get("user").and_then(Value::as_bool).unwrap_or(false);
            let target = args.get("target_user").and_then(Value::as_str);
            let timeout = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(30);
            let binary_changed = args
                .get("binary_changed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let xenia_running_sha_changed = permutation.name == "restart"
                && xenia_source_sha_changed(args);
            if manifest.id == "xenia" && permutation.name == "restart" && !binary_changed && !xenia_running_sha_changed {
                return Ok((OperationOutcome {
                    ok: true, changed: false, skipped: true,
                    message: "xenia-binary-current".into(), command: None,
                }, BTreeMap::from([("changed".into(), Value::Bool(false))])));
            }
            let managed_files_changed = args
                .get("managed_files_changed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (restart_changed, reload_changed) = service_runtime_material_gates(
                permutation.name,
                binary_changed,
                managed_files_changed,
            );
            let material_changed = if permutation.name == "daemon-reload" {
                reload_changed
            } else {
                restart_changed || xenia_running_sha_changed
            };
            let effective = if user {
                format!("user-{}", permutation.name)
            } else {
                permutation.name.to_string()
            };
            let observation_only = matches!(permutation.name, "is-active-probe");
            let o = crate::tools::systemd::run_permutation_with_material_gate(
                receipt_dir,
                &name,
                &effective,
                service,
                &[],
                target,
                timeout,
                if observation_only { false } else { apply },
                material_changed,
                invocation,
            )?;

            if manifest.id == "xenia" && permutation.name == "restart" && apply
                && (binary_changed || xenia_running_sha_changed) && (!o.ok || !o.changed) {
                return Err("xenia-restart-not-performed".into());
            }

            let mut outputs = BTreeMap::from([("service".into(), serde_json::json!(service.unwrap_or("")))]);
            if manifest.id == "xenia" && permutation.name == "restart" {
                outputs.insert("changed".into(), Value::Bool(o.changed));
            }
            Ok((o, outputs))
        }
        _ => Err(format!("routine-tool-not-summonable-{tool}")),
    }
}
