use crate::bands::source_authority::{appliance_config_path, bridge_acquisition_plan, resolve_source, SourceAuthority, SourceResolution, XeniaReleaseProbe};
use crate::tools;
use crate::tools::ladder::{LadderManifest, ValidatedStep};
use crate::{CmdResult, OperationOutcome};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn string_arg<'a>(args: &'a BTreeMap<String, Value>, name: &str) -> &'a str {
    args.get(name).and_then(Value::as_str).unwrap_or("")
}
fn optional_string_arg<'a>(args: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    args.get(name).and_then(Value::as_str)
}

fn is_sbin_source_sync(step: &ValidatedStep, manifest: &LadderManifest) -> bool {
    manifest.id == "sbin"
        && step.step_id == "sbin-source-sync"
        && string_arg(&step.args, "component") == "sbin"
}

fn is_documentation_source_sync(step: &ValidatedStep, manifest: &LadderManifest) -> bool {
    manifest.id == "documentation"
        && step.step_id == "documentation-source-sync"
        && step.tool == "git-artifact"
        && step.permutation == "sync"
        && string_arg(&step.args, "component") == "documentation"
}

fn path_is_git_checkout(destination_path: &Path, bearer: &str) -> bool {
    let Ok(destination) = destination_path.canonicalize() else {
        return false;
    };
    if !destination.is_dir() {
        return false;
    }
    let Some(cwd) = destination_path.to_str() else {
        return false;
    };
    let request = tools::git_artifact::Request::new(
        None,
        destination_path.to_path_buf(),
        String::new(),
        String::new(),
    )
    .with_bearer(bearer.to_string())
    .with_safe_directory(destination_path.to_path_buf());
    let top_level = crate::atoms::ask::pull_repo::git_observe(
        &request,
        &["rev-parse", "--show-toplevel"],
        Some(cwd),
    );
    top_level.ok
        && Path::new(top_level.stdout.trim())
            .canonicalize()
            .is_ok_and(|resolved| resolved == destination)
}

fn destination_is_git_checkout(plan: &tools::git_artifact::SourcePlan) -> bool {
    path_is_git_checkout(&plan.destination, &plan.bearer)
}

pub(crate) fn sbin_prerequisite_refusals(
    manifest: &LadderManifest,
    projected_steps: &[ValidatedStep],
) -> Vec<(String, String)> {
    if manifest.id != "sbin" {
        return Vec::new();
    }
    let source_step = projected_steps
        .iter()
        .find(|step| is_sbin_source_sync(step, manifest));
    let mut refusals = Vec::new();

    if let Some(source_step) = source_step {
        let source_path = optional_string_arg(&source_step.args, "path")
            .or_else(|| optional_string_arg(&source_step.args, "source_dir"))
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from);
        match source_path {
            Some(path) if path_is_git_checkout(&path, "owner") => {}
            Some(path) => refusals.push((
                source_step.step_id.clone(),
                format!("sbin-source-checkout-required {}", path.display()),
            )),
            None => refusals.push((
                source_step.step_id.clone(),
                "sbin-source-checkout-required path-missing".into(),
            )),
        }
    } else {
        refusals.push((
            "sbin-source-sync".into(),
            "sbin-source-checkout-required step-missing".into(),
        ));
    }

    let venv_step = projected_steps
        .iter()
        .find(|step| step.step_id == "caduceus-venv-converge" && step.tool == "venv");
    let venv_path = venv_step
        .and_then(|step| optional_string_arg(&step.args, "venv"))
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    match venv_path {
        Some(path) => {
            if let Err(refusal) = crate::atoms::ask::build_venv::validate_installed_venv(&path) {
                refusals.push(("caduceus-venv-converge".into(), refusal));
            }
        }
        None => refusals.push((
            "caduceus-venv-converge".into(),
            "sbin-venv-absent-or-invalid path-missing".into(),
        )),
    }

    let shelf_step = projected_steps.iter().find(|step| {
        step.step_id == "sbin-source-shelf-sweep"
            && step.tool == "files"
            && step.permutation == "source-shelf-sweep"
    });
    let shelf_path = shelf_step
        .and_then(|step| optional_string_arg(&step.args, "target_shelf"))
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    match shelf_path {
        Some(path) => {
            if let Err(refusal) =
                crate::atoms::r#do::write_file::source_shelf::validate_sbin_installed_target_shelf(&path)
            {
                refusals.push(("sbin-source-shelf-sweep".into(), refusal));
            }
        }
        None => refusals.push((
            "sbin-source-shelf-sweep".into(),
            "sbin-source-shelf-birth-install-required path-missing".into(),
        )),
    }

    refusals
}

pub(crate) fn execute_git_artifact_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let source_plan = routine_source_plan(step, manifest)?;
    let checkout_signal = if is_sbin_source_sync(step, manifest) {
        Some("sbin-source-checkout-required")
    } else if is_documentation_source_sync(step, manifest) {
        Some("documentation-source-checkout-required")
    } else {
        None
    };
    let missing_checkout =
        checkout_signal.filter(|_| !destination_is_git_checkout(&source_plan));
    let outcome = if let Some(signal) = missing_checkout {
        tools::git_artifact::SourceOutcome {
            ok: false,
            changed: false,
            receipt: tools::git_artifact::SourceReceipt {
                attempts: Vec::new(),
                served_index: None,
                resolved_commit: None,
                promotion: signal.to_string(),
            },
        }
    } else if apply {
        crate::pull_repo::acquire_source(&source_plan, invocation)
    } else {
        tools::git_artifact::SourceOutcome {
            ok: true,
            changed: false,
            receipt: tools::git_artifact::SourceReceipt {
                attempts: Vec::new(),
                served_index: None,
                resolved_commit: None,
                promotion: "planned source acquisition".to_string(),
            },
        }
    };
    let command = source_outcome_command(&outcome);
    crate::write_tool_receipt(
        module_dir,
        &step.step_id,
        "git-artifact",
        "sync",
        &OperationOutcome {
            ok: outcome.ok,
            changed: outcome.changed,
            skipped: !apply,
            message: outcome.receipt.promotion.clone(),
            command: Some(command.clone()),
        },
    )?;
    crate::atoms::attest::pull_repo::write_receipts_with_truth(
        module_dir, &step.step_id, &outcome.receipt, &command, outcome.ok, outcome.changed,
    )?;
    Ok(OperationOutcome {
        ok: outcome.ok,
        changed: outcome.changed,
        skipped: !apply,
        message: outcome.receipt.promotion,
        command: Some(command),
    })
}

fn routine_source_plan_with_blessed_ref(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<(tools::git_artifact::SourcePlan, Option<String>), String> {
    let component = string_arg(&step.args, "component");
    if component.trim().is_empty() {
        return Err(format!(
            "source-component-missing module={} step_id={}",
            manifest.id, step.step_id
        ));
    }
    let destination = optional_string_arg(&step.args, "path")
        .or_else(|| optional_string_arg(&step.args, "source_dir"))
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "source-destination-missing module={} step_id={}",
                manifest.id, step.step_id
            )
        })?;
    let certificate = crate::device_profile_certificate_path();
    let config = appliance_config_path();
    let config_resolution = resolve_source(
        SourceAuthority::ApplianceConfig {
            config_path: &config,
            profile_path: &certificate,
        },
        component,
        &manifest.id,
        &step.step_id,
        None,
        None,
    );
    // Carry the exact validated value from this receipt before resolution is
    // reduced to the acquisition plan. Do not re-read or infer it later.
    let blessed_ref = config_resolution.blessed_ref.clone();
    if let Some(blocker) = config_resolution.blocker {
        return Err(format!(
            "source-resolution-blocked module={} step_id={} component={} blocker={blocker}",
            manifest.id, step.step_id, component
        ));
    }
    let resolution = config_resolution.resolution.ok_or_else(|| {
        format!(
            "source-resolution-blocked module={} step_id={} component={} blocker=source-resolution-plan-missing",
            manifest.id, step.step_id, component
        )
    })?;
    let expected_commit = expected_commit_for_resolution(&resolution);
    let plan = bridge_acquisition_plan(
        &resolution,
        PathBuf::from(destination),
        expected_commit,
    );
    Ok((plan, blessed_ref))
}

pub(crate) fn routine_source_plan(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<tools::git_artifact::SourcePlan, String> {
    routine_source_plan_with_blessed_ref(step, manifest).map(|(plan, _)| plan)
}

pub(crate) fn execute_source(
    plan: &tools::git_artifact::SourcePlan,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> tools::git_artifact::SourceOutcome {
    if apply {
        return crate::pull_repo::acquire_source(plan, invocation);
    }
    if let Some(outcome) = crate::pull_repo::observe_source(plan) {
        return outcome;
    }
    let local = crate::atoms::ask::pull_repo::source_head(&plan.destination, &plan.bearer);
    let resolved_commit = local
        .ok
        .then(|| local.stdout.trim().to_string())
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    tools::git_artifact::SourceOutcome {
        ok: true,
        changed: false,
        receipt: tools::git_artifact::SourceReceipt {
            attempts: Vec::new(),
            served_index: None,
            resolved_commit,
            promotion: "planned source acquisition".into(),
        },
    }
}

pub(crate) fn expected_commit_for_resolution(resolution: &SourceResolution) -> Option<String> {
    if let Some(source_sha) = crate::atoms::ask::collective_stamp::target_sha(&resolution.component) {
        return Some(source_sha);
    }
    if resolution.source_policy == "developer" {
        return None;
    }
    if resolution.source_policy == "artifact" {
        crate::tools::git_artifact::source_sha_from_release_tag(&resolution.requested_ref)
            .map(str::to_owned)
    } else {
        None
    }
}

fn routine_source_outputs(
    plan: &tools::git_artifact::SourcePlan,
    outcome: &tools::git_artifact::SourceOutcome,
    blessed_ref: Option<&str>,
) -> BTreeMap<String, serde_json::Value> {
    let mut out: BTreeMap<String, serde_json::Value> = [
        ("path".into(), serde_json::json!(plan.destination)),
        ("changed".into(), serde_json::json!(outcome.changed)),
        ("source_reference".into(), serde_json::json!(plan.reference)),
        ("source_remote".into(), serde_json::json!(plan.reference)),
    ]
    .into_iter()
    .collect();
    if plan.source_policy == "developer" {
        out.insert("source_policy".into(), serde_json::json!("developer"));
    }
    // Preserve receipt provenance in the executed child context.
    if let Some(blessed_ref) = blessed_ref {
        out.insert("blessed_ref".into(), serde_json::json!(blessed_ref));
    }
    if let Some(commit) = outcome.receipt.resolved_commit.clone() {
        out.insert("resolved_commit".into(), serde_json::json!(commit));
    }
    out
}

pub(crate) fn source_outcome_command(outcome: &tools::git_artifact::SourceOutcome) -> CmdResult {
    CmdResult {
        ok: outcome.ok,
        code: if outcome.ok { 0 } else { 1 },
        stdout: outcome.receipt.promotion.clone(),
        stderr: if outcome.ok {
            String::new()
        } else {
            outcome.receipt.promotion.clone()
        },
    }
}

pub(crate) fn execute_routine_child(
    tool: &str,
    requested_permutation: Option<&str>,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
    manifest: &crate::tools::ladder::LadderManifest,
    receipt_dir: &std::path::Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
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
        "pull-repo" => {
            if args.get("authority").and_then(Value::as_str) == Some("xenia-entry") {
                let entry_id = args
                    .get("entry_id")
                    .and_then(Value::as_str)
                    .ok_or("xenia-entry-id-missing")?;
                let entry = args.get("entry").ok_or("xenia-entry-missing")?;
                let artifact_name = args
                    .get("artifact_name")
                    .and_then(Value::as_str)
                    .unwrap_or(entry_id);
                let resolution = resolve_source(
                    SourceAuthority::XeniaEntry { entry_id, entry },
                    entry_id,
                    &manifest.id,
                    &name,
                    args.get("schema_base").and_then(Value::as_str),
                    Some(XeniaReleaseProbe {
                        forge_base: crate::atoms::ask::fetch_artifact::DEFAULT_FORGE_API_ROOT,
                        artifact_name,
                        profile: None,
                    }),
                );
                if let Some(blocker) = resolution.blocker.clone() {
                    return Err(blocker);
                }
                let resolved = resolution
                    .resolved_revision
                    .clone()
                    .ok_or("xenia-resolved-revision-missing")?;
                let digest = resolution.digest.clone().ok_or("xenia-digest-missing")?;
                let mut outputs = BTreeMap::from([
                    (
                        "path".into(),
                        json!(args.get("path").and_then(Value::as_str)),
                    ),
                    (
                        "source_reference".into(),
                        json!(entry.pointer("/source/ref").and_then(Value::as_str)),
                    ),
                    (
                        "source_remote".into(),
                        json!(entry
                            .pointer("/source/release_repo")
                            .and_then(Value::as_str)),
                    ),
                    ("resolved_commit".into(), json!(resolved)),
                    (
                        "resolved_revision".into(),
                        json!(resolution.resolved_revision),
                    ),
                    ("digest".into(), json!(digest)),
                    ("release_tag".into(), json!(resolution.selected_release_tag)),
                    (
                        "version".into(),
                        resolution.version.clone().unwrap_or(Value::Null),
                    ),
                    ("road".into(), json!("artifact")),
                    ("digest_supplier".into(), json!("release")),
                    ("authority".into(), json!("xenia-entry")),
                    ("entry_id".into(), json!(entry_id)),
                    ("entry".into(), entry.clone()),
                    ("source_policy".into(), json!("artifact")),
                    ("changed".into(), json!(false)),
                ]);
                outputs.insert("source".into(), json!(if resolution.selected_candidate_url.is_some() { "candidate" } else { "forge" }));
                outputs.insert("candidate_url".into(), json!(resolution.selected_candidate_url));
                return Ok((
                    OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: false,
                        message: "xenia-source-resolved".into(),
                        command: None,
                    },
                    outputs,
                ));
            }
            let step = crate::tools::ladder::ValidatedStep {
                step_id: name.clone(),
                tool: tool.into(),
                permutation: permutation.name.into(),
                args: args.clone(),
                on_failure: crate::tools::ladder::OnFailure::Stop,
            };
            let (plan, blessed_ref) =
                routine_source_plan_with_blessed_ref(&step, manifest)?;
            let o = execute_source(&plan, apply, invocation);
            let out = routine_source_outputs(&plan, &o, blessed_ref.as_deref());
            let result = OperationOutcome {
                ok: o.ok,
                changed: o.changed,
                skipped: !apply,
                message: o.receipt.promotion.clone(),
                command: None,
            };
            crate::write_json(
                &receipt_dir.join(format!("{name}.json")),
                &serde_json::json!({"schema":"harmonia.routine_tool.receipt.v1","ok":o.ok,"changed":o.changed,"skipped":!apply,"promotion":o.receipt.promotion}),
            )?;
            crate::pull_repo::attest_source(&receipt_dir.join("pull-repo"), &o)?;
            Ok((result, out))
        }
        _ => Err(format!("routine-tool-not-summonable-{tool}")),
    }
}
