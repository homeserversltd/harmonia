use crate::bands::managed_files::structural_file_blocker;
use crate::tools::ladder::{LadderManifest, OnFailure};
use crate::tools::routine::{ProjectedRoutineChild, ValidatedStep};
use crate::{tools, ModuleExecution, OperationOutcome};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(crate) fn execute_command_precondition(step: &ValidatedStep, precondition: &crate::tools::ladder::CommandPrecondition, manifest: &LadderManifest, module_dir: &Path) -> Result<OperationOutcome, String> {
    let argv: Vec<&str> = precondition.args.iter().map(String::as_str).collect();
    let result = crate::tools::command::capture_with_options(&precondition.program, &argv, crate::tools::command::CaptureOptions::new().cwd(precondition.cwd.as_deref()).timeout_secs(precondition.timeout_secs.unwrap_or(crate::tools::command::DEFAULT_TIMEOUT_SECS)));
    crate::write_json(&module_dir.join(format!("{}-precondition.json", step.step_id)), &serde_json::json!({"schema":"harmonia.command_precondition.v1","module":manifest.id,"step_id":step.step_id,"state":if result.ok {"satisfied"} else {"blocked"},"program":precondition.program,"args":precondition.args,"cwd":precondition.cwd,"timeout_secs":precondition.timeout_secs.unwrap_or(crate::tools::command::DEFAULT_TIMEOUT_SECS),"raw_command_ran":false,"probe":result,"probe_error":if result.ok {"none".to_string()} else {format!("exit_code={} stderr={}",result.code,result.stderr)},"first_missing_signal":if result.ok {"none"} else {"command-precondition-blocked"}}))?;
    Ok(OperationOutcome { ok:result.ok, changed:false, skipped:false, message:format!("command precondition {}",precondition.program), command:Some(result) })
}

fn execute_routine_tool(
    step_id: &str,
    tool: &str,
    requested_permutation: Option<&str>,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
    manifest: &crate::tools::ladder::LadderManifest,
    receipt_dir: &Path,
    apply: bool,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    routine_id: Option<&str>,
    release_staging: Option<&crate::tools::fetch_artifact::ReleaseStagingRoot>,
) -> Result<
    (
        OperationOutcome,
        std::collections::BTreeMap<String, serde_json::Value>,
    ),
    String,
> {
    if tool == "files" && requested_permutation == Some("managed-files") {
        let step = ValidatedStep {
            step_id: "managed-files".into(),
            tool: "files".into(),
            permutation: "managed-files".into(),
            args: args.clone(),
            on_failure: OnFailure::Stop,
        };
        // The declared category selects whether this routine child may apply.
        let execution = match crate::bands::managed_files::managed_files_step_with_authorization(
            &step,
            manifest,
            receipt_dir,
            software_authorization,
            invocation,
        ) {
            Ok(execution) => execution,
            Err(error) if error == "files-act-did-not-converge" => {
                return Ok((
                    crate::OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: true,
                        message: "files-proposal-observed".to_string(),
                        command: None,
                    },
                    BTreeMap::from([("truthful_changed".to_string(), Value::Bool(false))]),
                ));
            }
            Err(error) => return Err(error),
        };
        let mut outcome = execution.outcome;
        outcome.changed = execution.truthful_changed;
        let outputs = BTreeMap::from([(
            "truthful_changed".to_string(),
            Value::Bool(execution.truthful_changed),
        )]);
        return Ok((outcome, outputs));
    }
    if tool == "files" && requested_permutation == Some("compile-fragments") {
        let step = ValidatedStep {
            step_id: "compile-fragments".into(),
            tool: "files".into(),
            permutation: "compile-fragments".into(),
            args: args.clone(),
            on_failure: OnFailure::Stop,
        };
        let outcome =
            crate::bands::managed_files::compile_fragments_step(&step, manifest, receipt_dir, apply, invocation)?;
        return Ok((outcome, BTreeMap::new()));
    }
    match tool {
        "hermes-maintenance" if requested_permutation == Some("converge") => {
            let authorized_apply = apply && software_authorization.is_some();
            let step = ValidatedStep {
                step_id: step_id.to_owned(),
                tool: "hermes-maintenance".into(),
                permutation: "converge".into(),
                args: args.clone(),
                on_failure: OnFailure::Stop,
            };
            let (outcome, outputs) = crate::bands::hermes_maintenance::execute_step_with_outputs(
                &step,
                receipt_dir,
                software_authorization.filter(|_| authorized_apply),
                invocation.filter(|_| authorized_apply),
            )?;
            Ok((outcome, outputs))
        }

        "pull-repo" => crate::bands::service_runtime::source_steps::execute_routine_child(
            "pull-repo",
            requested_permutation,
            args,
            manifest,
            receipt_dir,
            apply,
            invocation,
            release_staging,
        ),
        "fetch-artifact" => crate::bands::service_runtime::ratchet_steps::execute_routine_child_with_staging(
            "fetch-artifact",
            requested_permutation,
            args,
            manifest,
            receipt_dir,
            apply,
            invocation,
            release_staging,
        ),
        "release-binary" => {
            let authorized_apply = apply && software_authorization.is_some();
            crate::bands::service_runtime::execute_release_binary_with_outputs(
                args,
                receipt_dir,
                authorized_apply,
                invocation.filter(|_| authorized_apply),
                &manifest.id,
                routine_id,
                step_id,
            )
        }
        "build-crate" => crate::bands::service_runtime::ratchet_steps::execute_routine_child(
            "build-crate",
            requested_permutation,
            args,
            manifest,
            receipt_dir,
            apply,
            invocation,
        ),
        "place-file" | "backfill-file" => crate::bands::managed_files::routine_child::execute_routine_child(
            step_id,
            tool,
            requested_permutation,
            args,
            manifest,
            receipt_dir,
            apply,
            invocation.filter(|_| apply),
            release_staging.is_some(),
        ),
        "check-health" | "systemd" => {
            let mut dispatch_args = args.clone();
            if tool == "systemd" && requested_permutation.is_some_and(|name| name.starts_with("user-")) {
                if let Some(user) = args.get("user").and_then(Value::as_str) {
                    dispatch_args.insert("target_user".into(), Value::String(user.into()));
                }
            }
            crate::bands::service_runtime::service_steps::execute_routine_child(
                tool,
                requested_permutation,
                &dispatch_args,
                manifest,
                receipt_dir,
                apply,
                invocation,
            )
        }
        "xenia-runtime" => crate::bands::service_runtime::xenia::execute_routine_child(
            requested_permutation.unwrap_or(""),
            args,
            apply,
            invocation,
        ),
        "service-runtime" => Err("service-runtime-execution-removed".into()),
        _ => Err(format!("routine-tool-not-summonable-{tool}")),
    }
}

pub(crate) fn execute_validated_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    package_authority: Option<&crate::PackageAuthority>,
    module_changed_before_step: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    active_lane: Option<&str>,
) -> Result<OperationOutcome, String> {
    execute_validated_step_with_source(
        step, manifest, module_dir, module_dir, software_authorization,
        package_authority, module_changed_before_step, invocation, active_lane,
    )
}

pub(crate) fn execute_validated_step_with_source(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    source_module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    package_authority: Option<&crate::PackageAuthority>,
    module_changed_before_step: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    active_lane: Option<&str>,
) -> Result<OperationOutcome, String> {
    if let Some(blocker) = structural_file_blocker(step, manifest) {
        return Err(blocker);
    }
    let _deed_context = crate::deeds::ContextGuard::enter_step(&manifest.id, &step.step_id);
    // Apply is a SoftwarePlane capability. Configuration and identity steps
    // remain report-only; only these explicit software permutations receive it.
    let software_apply = software_authorization.is_some()
        && matches!(
            (step.tool.as_str(), step.permutation.as_str()),
            ("package", "upgrade")
                | ("package", "keyring-repair")
                | ("git-artifact", "sync")
                | ("files", "source-shelf-sweep")
                | ("files", "validated-sudoers-converge")
                | ("files", "converge")
                | ("files", "directory-sync")
                | ("files", "compile-fragments")
                | ("files", "metadata")
                | ("venv", "converge")
                | ("aur", "build-pinned")
                | ("command", "capture")
                | ("command", "act")
                | ("staff", "ask")
                | ("release-binary", "install")
                | ("hermes-maintenance", "converge")
                | ("household-time", "resolve")
                | ("household-time", "set-timezone")
                | ("household-time", "watch-and-set")

                | ("xenia-runtime", "refusal")
        );
    match (step.tool.as_str(), step.permutation.as_str()) {
        ("routine", "execute") => Err("routine-dispatch-internal".into()),
        ("xenia-runtime", "skip") => Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: format!("xenia-own-service-skipped id={}", step.args.get("id").and_then(Value::as_str).unwrap_or("")),
            command: None,
        }),
        ("xenia-runtime", "refusal") => {
            crate::bands::service_runtime::xenia::execute_refusal(&step.args, software_apply)
        }

        ("package", _) | ("venv", "converge") => crate::bands::package_set::execute_step(
            step, manifest, module_dir, software_authorization, package_authority, invocation,
        ),
        ("aur", _) => crate::bands::aur_ratchet::execute_step(
            step, manifest, module_dir, software_authorization, invocation,
        ),
        ("ask", "path-exists") => tools::ask::execute_validated_step(step, module_dir),
        ("staff", "ask") => tools::staff::execute_validated_step(step, software_apply, active_lane, invocation),
        ("staff", "propose") => crate::bands::config_propose::staff::observe_step(manifest, step),
        ("command", "capture") | ("command", "act") | ("command", "propose") => {
            tools::command::execute_validated_step(
                step,
                module_dir,
                source_module_dir,
                software_apply,
                active_lane,
                module_changed_before_step,
                invocation,
            )
        }
        ("artifact-lock", "verify") => {
            crate::ratchet_aur_package::verify_artifact_lock(
                std::path::Path::new(step.args.get("lock").and_then(serde_json::Value::as_str).unwrap_or("")),
                step.args.get("profile").and_then(serde_json::Value::as_str),
                module_dir,
            )
        }
        ("health", "probe") => crate::check_health::execute_validated_step(step, module_dir, false),
        ("grub", "apply-theme") => crate::bands::managed_files::grub_theme::execute_validated_step(
            step,
            manifest,
            module_dir,
            software_authorization.is_some(),
            invocation,
        ),
        ("household-time", _) => tools::household_time::execute_validated_step(
            step,
            module_dir,
            software_apply,
            invocation,
        ),
        ("files", _) => crate::bands::managed_files::execute_validated_step(
            step,
            manifest,
            module_dir,
            software_authorization,
            invocation,
        ),
        ("systemd", "model-slots") => crate::bands::systemd_units::template_instances::execute(
            source_module_dir, &step.args,
            invocation.filter(|_| software_authorization.is_some()),
        ),
        ("systemd", _) => tools::systemd::execute_validated_step(
            step,
            module_dir,
            software_authorization.is_some(),
            module_changed_before_step,
            invocation,
        ),
        ("git-artifact", "sync") => crate::bands::service_runtime::source_steps::execute_git_artifact_step(
            step,
            manifest,
            module_dir,
            software_apply,
            invocation,
        ),
        ("release-binary", "install") => crate::bands::service_runtime::execute_release_binary(
            &step.args,
            module_dir,
            software_apply,
            invocation.filter(|_| software_apply),
            &manifest.id,
            None,
            &step.step_id,
        ),
        ("hermes-maintenance", "converge") => crate::bands::hermes_maintenance::execute_step(
            step,
            module_dir,
            software_authorization.filter(|_| software_apply),
            invocation.filter(|_| software_apply),
        ),
        ("hermes-appearance", "offer") => {
            crate::bands::config_propose::hermes_appearance::execute_validated_step(step, manifest, module_dir, source_module_dir)
        }

        _ => Err(format!(
            "ladder-executor-missing tool={} permutation={}",
            step.tool, step.permutation
        )),
    }
}
fn resolve_routine_value(
    value: &Value,
    context: &BTreeMap<String, Value>,
) -> Result<Value, String> {
    match value {
        Value::Object(map) if is_optional_routine_reference(map) => {
            let reference = map
                .get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| "invalid-routine-reference".to_string())?;
            context
                .get(reference)
                .cloned()
                .or_else(|| map.get("default").cloned())
                .ok_or_else(|| reference.to_string())
        }
        Value::Object(map) => map
            .iter()
            .map(|(key, value)| {
                resolve_routine_value(value, context).map(|resolved| (key.clone(), resolved))
            })
            .collect::<Result<Map<_, _>, _>>()
            .map(Value::Object),
        Value::Array(items) => items
            .iter()
            .map(|item| resolve_routine_value(item, context))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        _ => Ok(value.clone()),
    }
}

fn is_optional_routine_reference(map: &Map<String, Value>) -> bool {
    map.get("from").and_then(Value::as_str).is_some()
        && map.keys().all(|key| key == "from" || key == "default")
}

fn collect_routine_receipts(child_dir: &Path) -> Result<Vec<Value>, String> {
    let mut paths = crate::atoms::ask::read_dir(child_dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|v| v.to_str()) == Some("json"))
        .filter(|p| p.file_name().and_then(|v| v.to_str()) != Some("routine-child.json"))
        .filter(|p| {
            !p.file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b".projectio-"))
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            serde_json::from_slice(&crate::atoms::ask::bytes(&p).map_err(|e| e.to_string())?)
                .map_err(|e| format!("routine-receipt-parse-{}: {e}", p.display()))
        })
        .collect()
}

fn is_managed_child_name(name: &str) -> bool {
    name == "managed-files"
        || name.starts_with("managed-file-")
        || name.starts_with("managed-place-")
        || name.starts_with("managed-backfill-")
        || name.starts_with("managed-remove-")
        || name.starts_with("managed-symlink-")
}

fn routine_hyalos_intent(
    args: &BTreeMap<String, Value>,
    context: &BTreeMap<String, Value>,
) -> Option<(String, String, bool)> {
    let kind = args
        .get("hyalos_kind")
        .and_then(|value| resolve_routine_value(value, context).ok())
        .and_then(|value| value.as_str().map(str::to_owned))?;
    let correlation_id = args
        .get("hyalos_correlation_id")
        .and_then(|value| resolve_routine_value(value, context).ok())
        .and_then(|value| value.as_str().map(str::to_owned))?;
    let suppress_blocked = args
        .get("hyalos_suppress_blocked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some((kind, correlation_id, suppress_blocked))
}

fn routine_child_failure_signal(detail: &Value, routine_signal: Option<&str>) -> String {
    if let Some(signal) = detail
        .get("first_missing_signal")
        .and_then(Value::as_str)
        .filter(|signal| *signal != "none")
    {
        return crate::hyalos::bounded_json_string(signal, 320);
    }
    if let Some(signal) = routine_signal.filter(|signal| *signal != "none") {
        return crate::hyalos::bounded_json_string(signal, 320);
    }
    if let Some(message) = detail.get("message").and_then(Value::as_str) {
        return crate::hyalos::bounded_json_string(message, 320);
    }
    let Some(blocked_by) = detail.get("blocked_by") else {
        return "routine-child-failed".into();
    };
    if let Some(blocked_by) = blocked_by.as_str() {
        return format!(
            "blocked-by-{}",
            crate::hyalos::bounded_json_string(blocked_by, 256)
        );
    }
    let Some(fields) = blocked_by.as_object() else {
        return "routine-child-failed".into();
    };
    let step_id = fields
        .get("step_id")
        .and_then(Value::as_str)
        .map(|value| crate::hyalos::bounded_json_string(value, 128));
    let origin_band = fields
        .get("origin_band")
        .and_then(Value::as_str)
        .map(|value| crate::hyalos::bounded_json_string(value, 96));
    match (step_id, origin_band) {
        (Some(step_id), Some(origin_band)) => {
            format!("blocked-by-step={step_id}-band={origin_band}")
        }
        (Some(step_id), None) => format!("blocked-by-step={step_id}"),
        (None, Some(origin_band)) => format!("blocked-by-band={origin_band}"),
        (None, None) => "routine-child-failed".into(),
    }
}

fn emit_routine_child_outcome(
    intent: Option<&(String, String, bool)>,
    child: &ProjectedRoutineChild,
    status: &str,
    ok: bool,
    changed: bool,
    detail: &Value,
    routine_signal: Option<&str>,
    apply: bool,
) {
    let Some((kind, correlation_id, suppress_blocked)) = intent else {
        return;
    };
    if !apply {
        return;
    }
    if *suppress_blocked && status == "blocked" {
        return;
    }
    if ok && !changed {
        return;
    }
    let bounded_child = crate::hyalos::bounded_json_string(&child.name, 128);
    let bounded_tool = crate::hyalos::bounded_json_string(&child.tool, 96);
    let bounded_permutation = crate::hyalos::bounded_json_string(&child.permutation, 96);
    let bounded_status = crate::hyalos::bounded_json_string(status, 48);
    let bounded_kind = crate::hyalos::bounded_json_string(kind, 96);
    let bounded_correlation = crate::hyalos::bounded_json_string(correlation_id, 96);
    let mut metadata = json!({
        "child": bounded_child,
        "tool": bounded_tool,
        "permutation": bounded_permutation,
        "state": bounded_status,
        "changed": changed,
    });
    if !ok {
        let signal = routine_child_failure_signal(detail, routine_signal);
        metadata["first_missing_signal"] = json!(
            crate::hyalos::bounded_json_string(&signal, 320)
        );
    }
    let message = format!(
        "routine child={} outcome={}",
        crate::hyalos::bounded_json_string(&child.name, 128),
        crate::hyalos::bounded_json_string(status, 48)
    );
    crate::hyalos::forward_bounded_receipt(
        &bounded_kind,
        &message,
        Some(metadata),
        Some(ok),
        Some(&bounded_correlation),
    );
}

fn routine_failure_signal(
    manifest: &LadderManifest,
    source: &crate::tools::ladder::LadderStep,
    child: &ProjectedRoutineChild,
    defect: impl std::fmt::Display,
) -> String {
    if manifest.isolation.as_deref() == Some("per-step") {
        format!("xenos={} step_id={} defect={defect}", source.step_id, child.name)
    } else {
        format!("step_id={} defect={defect}", child.name)
    }
}

fn condition_skip_receipt_evidence(child_dir: &Path) -> Result<Value, String> {
    let path = child_dir.join("systemd.json");
    let receipt: Value = serde_json::from_slice(
        &crate::atoms::ask::bytes(&path).map_err(|error| format!("condition-skip-receipt-read-failed: {error}"))?,
    )
    .map_err(|error| format!("condition-skip-receipt-parse-failed: {error}"))?;
    if receipt.get("reason").and_then(Value::as_str) != Some("systemd-unit-condition-unmet")
        || receipt.get("ok").and_then(Value::as_bool) != Some(true)
        || receipt.get("skipped").and_then(Value::as_bool) != Some(true)
    {
        return Err("condition-skip-receipt-invalid".into());
    }
    Ok(json!({
        "condition_result": receipt.get("condition_result"),
        "failed_conditions": receipt.get("failed_conditions"),
        "condition_evidence": receipt.get("condition_evidence"),
        "raw_is_active_probe": receipt.get("raw_is_active_probe"),
        "raw_systemd_evidence": receipt.get("raw_systemd_evidence"),
    }))
}

pub(crate) fn execute_routine(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    _package_authority: Option<&crate::PackageAuthority>,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mut states: Option<&mut BTreeMap<String, crate::ModuleWalkState>>,
    band: crate::bands::Band,
    projected_children: &[ProjectedRoutineChild],
) -> Result<OperationOutcome, String> {
    let source = manifest
        .ladder
        .iter()
        .find(|s| s.step_id == step.step_id)
        .ok_or_else(|| format!("routine-step-missing-{}", step.step_id))?;
    let _config_source_step =
        crate::bands::config_propose::ConfigSourceStepGuard::enter(&source.step_id);
    let mut projected = BTreeMap::new();
    projected.insert(step.step_id.clone(), projected_children.to_vec());
    crate::bands::managed_files::preflight_file_targets(
        manifest,
        std::slice::from_ref(step),
        &projected,
        Some(band),
    )?;
    let routine_dir = module_dir.join(&source.step_id);
    crate::atoms::attest::prepare_receipt_parent(&routine_dir)?;
    let local = states.is_none();
    let mut owned;
    let state = if let Some(map) = states.as_deref_mut() {
        map.entry(source.step_id.clone())
            .or_insert_with(|| crate::ModuleWalkState {
                context: BTreeMap::new(),
                children: Vec::new(),
                stamps: Vec::new(),
                blocked_by: None,
                ok: true,
                changed: false,
                first_missing_signal: None,
            })
    } else {
        owned = crate::ModuleWalkState {
            context: BTreeMap::new(),
            children: Vec::new(),
            stamps: Vec::new(),
            blocked_by: None,
            ok: true,
            changed: false,
            first_missing_signal: None,
        };
        &mut owned
    };
    let managed_child_will_execute = projected_children
        .iter()
        .any(|child| (local || crate::bands::Band::from_placement(child.band) == band) && is_managed_child_name(&child.name));
    if !managed_child_will_execute {
        state
            .context
            .entry("managed-files.changed".into())
            .or_insert(Value::Bool(false));
        state
            .context
            .entry("managed-files.truthful_changed".into())
            .or_insert(Value::Bool(false));
    }
    for child in projected_children {
        if !local && crate::bands::Band::from_placement(child.band) != band {
            continue;
        }
        if state
            .children
            .iter()
            .any(|r| r.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
        {
            continue;
        }
        let child_dir = routine_dir.join(&child.name);
        crate::atoms::attest::prepare_receipt_parent(&child_dir)?;
        if child.name == "managed-files" {
            state
                .context
                .entry("managed-files.truthful_changed".into())
                .or_insert(Value::Bool(false));
        }
        let blocked_hyalos_intent = routine_hyalos_intent(&child.args, &state.context);
        if let Some(parent) = state.blocked_by.clone() {
            let detail = json!({"blocked_by": parent});
            let mut receipt = json!({"schema":"harmonia.routine.child-receipt.v1","name":child.name,"tool":child.tool,"state":"blocked","ok":false,"changed":false,"outputs":{},"blocked_by":detail["blocked_by"].clone()});
            if child.name == "managed-files" {
                receipt
                    .as_object_mut()
                    .expect("routine child receipt object")
                    .insert("truthful_changed".into(), Value::Bool(false));
            }
            emit_routine_child_outcome(
                blocked_hyalos_intent.as_ref(),
                child,
                "blocked",
                false,
                false,
                &detail,
                state.first_missing_signal.as_deref(),
                apply,
            );
            crate::write_json(&child_dir.join("routine-child.json"), &receipt)?;
            let mut stamp = crate::module_dispatch::execution_stamp(&format!("{:?}", crate::bands::Band::from_placement(child.band)), &manifest.id, &child.name, &child.tool, "", "blocked");
            stamp.extra.insert("routine".into(), json!(source.step_id));
            state.stamps.push(stamp);
            state.children.push(receipt);
            continue;
        }
        let mut args = child.args.clone();
        let mut missing = None;
        for value in args.values_mut() {
            match resolve_routine_value(value, &state.context) {
                Ok(resolved) => *value = resolved,
                Err(reference) => {
                    missing = Some(reference);
                    break;
                }
            }
        }
        let hyalos_intent = if missing.is_none() {
            routine_hyalos_intent(&args, &BTreeMap::new())
        } else {
            blocked_hyalos_intent.clone()
        };
        let (status, child_ok, child_changed, outputs, extra) = if let Some(reference) = missing {
            let signal = routine_failure_signal(
                manifest,
                source,
                child,
                format!("missing-stamp-{reference}"),
            );
            state.ok = false;
            state.first_missing_signal.get_or_insert(signal.clone());
            state.blocked_by = Some(child.name.clone());
            (
                "missing",
                false,
                false,
                BTreeMap::new(),
                json!({"first_missing_signal":signal}),
            )
        } else {
            args.remove("hyalos_kind");
            args.remove("hyalos_correlation_id");
            args.remove("hyalos_suppress_blocked");
            let child_step = ValidatedStep {
                step_id: child.name.clone(),
                tool: child.tool.clone(),
                permutation: child.permutation.clone(),
                args: args.clone(),
                on_failure: child.on_failure,
            };
            // Independently declared routine file children must cross the
            // canonical final-target membrane immediately before actuation.
            let target_gate = match child.tool.as_str() {
                "place-file" | "backfill-file" => args.get("path").and_then(Value::as_str).map(PathBuf::from)
                    .ok_or_else(|| format!("{}-path-missing", child.tool))
                    .and_then(|path| {
                        let path = path.as_path();
                        let managed_place_config = child.name.starts_with("managed-place-")
                            && child.tool == "place-file"
                            && child.permutation == "place";
                        match crate::tools::files::classify_target(path) {
                            crate::tools::files::TargetClass::Refused(reason) => Err(reason),
                            crate::tools::files::TargetClass::Config
                                if managed_place_config =>
                            {
                                Ok(())
                            }
                            _ => crate::tools::files::authorize_routine_target(path, apply)
                                .map(|_| ()),
                        }
                    }),
                _ => Ok(()),
            };
            match target_gate.and_then(|_| {
                crate::bands::managed_files::structural_file_blocker(&child_step, manifest).map_or_else(
                    || {
                        execute_routine_tool(
                            &child.name,
                            &child.tool,
                            Some(child.permutation.as_str()),
                            &args,
                            manifest,
                            &child_dir,
                            apply,
                            software_authorization,
                            invocation,
                            Some(&source.step_id),
                            if matches!(
                                (child.name.as_str(), child.tool.as_str()),
                                ("pull-repo", "pull-repo") | ("build", "fetch-artifact")
                                    | ("binary-install", "place-file")
                            ) {
                                manifest.release_staging_roots.get(&source.step_id)
                            } else {
                                None
                            },
                        )
                    },
                    |error| Err(error),
                )
            }) {
                Ok((outcome, outputs)) => {
                    let advertised_exhaustion = matches!(child.tool.as_str(), "fetch-artifact" | "release-binary")
                        && outcome
                            .message
                            .starts_with("module-artifact-candidates-exhausted");
                    let exhaustion = if advertised_exhaustion {
                        crate::bands::module_artifact_debt::read_exhaustion_receipt(&child_dir).ok()
                    } else {
                        None
                    };
                    if advertised_exhaustion && exhaustion.is_none() {
                        let signal = routine_failure_signal(
                            manifest,
                            source,
                            child,
                            "module-artifact-exhaustion-receipt-invalid",
                        );
                        state.ok = false;
                        state.first_missing_signal.get_or_insert(signal.clone());
                        state.blocked_by = Some(child.name.clone());
                        (
                            "failed",
                            false,
                            false,
                            BTreeMap::new(),
                            json!({"message":signal}),
                        )
                    } else if let Some(debt) = exhaustion {
                        let signal = debt
                            .get("first_missing_signal")
                            .and_then(Value::as_str)
                            .unwrap_or("module-artifact-candidates-exhausted")
                            .to_owned();
                        state.blocked_by = Some(child.name.clone());
                        state.first_missing_signal.get_or_insert(signal.clone());
                        state.changed |= outcome.changed;
                        (
                            "debt",
                            false,
                            false,
                            outputs,
                            json!({
                                "skipped": outcome.skipped,
                                "message": outcome.message,
                                "module_artifact_exhaustion_debt": true,
                                "first_missing_signal": signal,
                                "debt": debt,
                            }),
                        )
                    } else if child.tool == "hermes-maintenance"
                        && outcome.ok
                        && !outcome.changed
                        && outcome.skipped
                        && outcome
                            .message
                            .starts_with("hermes-maintenance-daily-window-deferred")
                    {
                        (
                            "skipped",
                            true,
                            false,
                            outputs,
                            json!({
                                "skipped": true,
                                "message": outcome.message,
                                "reason": "daily-window-deferred",
                            }),
                        )
                    } else if outcome.ok
                        && !outcome.changed
                        && outcome.skipped
                        && outcome.message == "systemd-unit-condition-unmet"
                    {
                        let evidence = condition_skip_receipt_evidence(&child_dir)?;
                        (
                            "skipped",
                            true,
                            false,
                            outputs,
                            json!({
                                "skipped": true,
                                "message": outcome.message,
                                "reason": "systemd-unit-condition-unmet",
                                "evidence": evidence,
                            }),
                        )
                    } else {
                        if !outcome.ok {
                            state.ok = false;
                            state.first_missing_signal.get_or_insert_with(|| {
                                routine_failure_signal(manifest, source, child, &outcome.message)
                            });
                            state.blocked_by = Some(child.name.clone());
                        }
                        state.changed |= outcome.changed;
                        let mut extra = json!({"skipped":outcome.skipped,"message":outcome.message.clone()});
                        if !outcome.ok {
                            if let Some(command) = outcome.command.as_ref() {
                                extra["command_failure_detail"] = json!(crate::hyalos::bounded_diagnostic(&ModuleExecution::format_failure_detail(
                                    &outcome.message,
                                    Some(i64::from(command.code)),
                                    Some(command.stderr.as_str()),
                                ), 1024));
                            }
                        }
                        (
                            if outcome.ok { "completed" } else { "failed" },
                            outcome.ok,
                            outcome.changed,
                            outputs,
                            extra,
                        )
                    }
                }
                Err(error) => {
                    let signal = routine_failure_signal(manifest, source, child, &error);
                    state.ok = false;
                    state.first_missing_signal.get_or_insert(signal);
                    state.blocked_by = Some(child.name.clone());
                    (
                        "failed",
                        false,
                        false,
                        BTreeMap::new(),
                        json!({"message":error}),
                    )
                }
            }
        };
        let atom = if child.tool == "ask" && child.permutation == "path-exists" { "crate::atoms::ask::exists" } else { "" };
        let mut stamp = crate::module_dispatch::execution_stamp(&format!("{:?}", crate::bands::Band::from_placement(child.band)), &manifest.id, &child.name, &child.tool, atom, status);
        stamp.extra.insert("routine".into(), json!(source.step_id));
        state.stamps.push(stamp);
        if child_ok {
            for (key, value) in &outputs {
                state
                    .context
                    .entry(format!("{}.{}", child.name, key))
                    .or_insert(value.clone());
            }
            if child.name == "managed-files" {
                state.context.insert(
                    "managed-files.truthful_changed".into(),
                    outputs
                        .get("truthful_changed")
                        .and_then(Value::as_bool)
                        .map(|changed| Value::Bool(changed))
                        .unwrap_or(Value::Bool(false)),
                );
            }
            if is_managed_child_name(&child.name) {
                let aggregate_changed = state.children.iter().any(|receipt| {
                    receipt
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(is_managed_child_name)
                        && receipt
                            .get("changed")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                }) || child_changed;
                state.context.insert(
                    "managed-files.changed".into(),
                    Value::Bool(aggregate_changed),
                );
                let aggregate_truthful_changed = state.children.iter().any(|receipt| {
                    let Some(name) = receipt.get("name").and_then(Value::as_str) else {
                        return false;
                    };
                    if !is_managed_child_name(name) {
                        return false;
                    }
                    let truthful_changed = receipt
                        .get("outputs")
                        .and_then(Value::as_object)
                        .and_then(|outputs| outputs.get("truthful_changed"))
                        .and_then(Value::as_bool)
                        .or_else(|| receipt.get("truthful_changed").and_then(Value::as_bool));
                    match truthful_changed {
                        Some(changed) => changed,
                        None if name == "managed-files" => false,
                        None => receipt
                            .get("changed")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    }
                }) || outputs
                    .get("truthful_changed")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| {
                        if child.name == "managed-files" {
                            false
                        } else {
                            child_changed
                        }
                    });
                state.context.insert(
                    "managed-files.truthful_changed".into(),
                    Value::Bool(aggregate_truthful_changed),
                );
            }
        }
        let receipts = collect_routine_receipts(&child_dir)?;
        let mut receipt = json!({"schema":"harmonia.routine.child-receipt.v1","name":child.name,"tool":child.tool,"state":status,"ok":child_ok,"changed":child_changed,"outputs":outputs,"receipts":receipts});
        if child.name == "managed-files" {
            receipt
                .as_object_mut()
                .expect("routine child receipt object")
                .insert(
                    "truthful_changed".into(),
                    outputs
                        .get("truthful_changed")
                        .cloned()
                        .unwrap_or(Value::Bool(false)),
                );
        }
        if let (Some(obj), Some(extra_obj)) = (receipt.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        emit_routine_child_outcome(
            hyalos_intent.as_ref(),
            child,
            status,
            child_ok,
            child_changed,
            &extra,
            state.first_missing_signal.as_deref(),
            apply,
        );
        crate::write_json(&child_dir.join("routine-child.json"), &receipt)?;
        state.children.push(receipt);
    }
    let canary_receipt = if let Some(pull_child) = projected_children
        .iter()
        .find(|child| child.tool == "pull-repo")
    {
        let pull_receipt = state.children.iter().find(|receipt| {
            receipt.get("name").and_then(Value::as_str) == Some(pull_child.name.as_str())
        });
        // A successful executed child is an observation even when changed=false.
        let pull_happened = pull_receipt.is_some_and(|receipt| {
            receipt.get("state").and_then(Value::as_str) == Some("completed")
                && receipt.get("ok").and_then(Value::as_bool) == Some(true)
        });
        let source_dir = state
            .context
            .get("pull-repo.path")
            .and_then(Value::as_str)
            .map(Path::new);
        let resolved_head = state
            .context
            .get("pull-repo.resolved_commit")
            .and_then(Value::as_str);
        let source_policy = state
            .context
            .get("pull-repo.source_policy")
            .and_then(Value::as_str)
            .unwrap_or("artifact");
        // Build's exact identity probe is the artifact observation. Its
        // expected SHA is usable only when the probe observed that identity.
        let observed_fallback_blessed = state
            .children
            .iter()
            .find(|receipt| receipt.get("name").and_then(Value::as_str) == Some("build"))
            .and_then(|receipt| receipt.pointer("/outputs/probe"))
            .filter(|probe| {
                probe.get("identity_matches").and_then(Value::as_bool) == Some(true)
                    && probe.get("observed_sha_present").and_then(Value::as_bool) == Some(true)
            })
            .and_then(|probe| probe.get("source_build_sha").and_then(Value::as_str));
        // Declared provenance always wins. The build probe is only a fallback
        // when it observed an embedded SHA in the pre-act installed binary.
        let blessed_ref = state
            .context
            .get("pull-repo.blessed_ref")
            .and_then(Value::as_str);
        let selected_blessed_ref =
            crate::bands::source_authority::select_blessed_ref(blessed_ref, observed_fallback_blessed);
        let bearer = pull_child
            .args
            .get("bearer")
            .and_then(Value::as_str)
            .unwrap_or(crate::tools::service_runtime::DEFAULT_BEARER);
        match crate::bands::source_authority::artifact_head_divergence_canary_with_bearer(
            &routine_dir,
            pull_child
                .args
                .get("component")
                .and_then(Value::as_str)
                .unwrap_or(&manifest.id),
            source_policy,
            pull_happened,
            source_dir,
            resolved_head,
            selected_blessed_ref.as_deref(),
            None,
            bearer,
        ) {
            Ok(receipt) => Some(
                serde_json::to_value(receipt)
                    .map_err(|e| format!("canary-receipt-serialize: {e}"))?,
            ),
            Err(error) => Some(
                json!({"schema":"harmonia.artifact_head_divergence_canary.v1","component":manifest.id,"ok":false,"unobservable_reason":format!("canary-receipt-emission-failed: {error}")}),
            ),
        }
    } else {
        None
    };
    let aggregate = json!({"schema":"harmonia.routine.receipt.v1","routine_id":source.step_id,"ok":state.ok,"changed":state.changed,"skipped":!apply,"first_missing_signal":state.first_missing_signal,"context":state.context,"children":state.children,"artifact_head_divergence_canary":canary_receipt});
    crate::write_json(
        &module_dir.join(format!("{}.routine.json", source.step_id)),
        &aggregate,
    )?;
    Ok(OperationOutcome {
        ok: state.ok,
        changed: state.changed,
        skipped: !apply,
        message: state
            .first_missing_signal
            .clone()
            .unwrap_or_else(|| "routine-complete".into()),
        command: None,
    })
}
