//! Typed no-follow mode actuator.
use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::r#do::InvocationKey;
use crate::atoms::{Drift, Receipt};
use serde::Deserialize;
use serde_json::{json, Value};

use std::path::{Path, PathBuf};

#[allow(dead_code)]
pub(crate) fn owner_fd_chmod(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    fd: &std::fs::File,
    mode: u32,
    path: Option<&Path>,
) -> std::io::Result<()> {
    let _ = (authorization, invocation);
    crate::atoms::r#do::projectio::act_fd_mode(witness, fd, mode, path)
}

#[allow(dead_code)]
pub(crate) fn scratch_mode(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path, mode: u32) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_scratch_mode(&authorization, path, mode)
}
#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub path: PathBuf,
    pub mode: Option<u32>,
    pub no_follow: bool,
}
pub(crate) fn change(a: &ActionAuthorization, i: InvocationKey, p: &Plan) -> Result<(), String> {
    let mode = p.mode.ok_or("change-mode-mode-missing")?;
    if !p.no_follow {
        return Err("change-mode-no-follow-required".into());
    };
    let observation = crate::atoms::ask::change_mode::probe(&p.path, mode)?;
    if !observation.preimage.present {
        return Err("change-mode-path-absent".into());
    }
    if observation.preimage.kind == Some(crate::atoms::ask::FsKind::Symlink) {
        return Err("change-mode-symlink-refused".into());
    };
    crate::atoms::r#do::projectio::act_mode(a, &p.path, mode)
        .map_err(|e| format!("change-mode-failed: {e}"))?;
    let _ = (a, i);
    Ok(())
}

/// One declared metadata target in the public files manifest grammar.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub(crate) struct MetadataFileSpec {
    pub path: String,
    pub owner: String,
    pub group: String,
    pub mode: u32,
}

fn valid_metadata_preimage(preimage: &crate::atoms::ask::FsPreimage) -> Result<(), String> {
    if !preimage.present {
        return Err(format!("files-metadata-target-absent {}", preimage.path.display()));
    }
    match preimage.kind {
        Some(crate::atoms::ask::FsKind::File | crate::atoms::ask::FsKind::Directory) => Ok(()),
        Some(crate::atoms::ask::FsKind::Symlink) => {
            Err(format!("files-metadata-symlink-refused {}", preimage.path.display()))
        }
        _ => Err(format!("files-metadata-target-kind-refused {}", preimage.path.display())),
    }
}

fn metadata_state(observation: &crate::atoms::ask::change_mode::Observation) -> Value {
    let identity = observation
        .path_inode
        .map(|identity| json!({"device":identity.device,"inode":identity.inode}));
    json!({
        "path":observation.path,
        "exists":observation.preimage.present,
        "kind":format!("{:?}", observation.preimage.kind),
        "mode":observation.prior_mode,
        "identity":identity,
    })
}

fn metadata_owner_state(observation: &crate::atoms::ask::change_mode::Observation) -> Value {
    let identity = observation
        .path_inode
        .map(|identity| json!({"device":identity.device,"inode":identity.inode}));
    json!({
        "path":observation.path,
        "exists":observation.preimage.present,
        "kind":format!("{:?}", observation.preimage.kind),
        "uid":observation.preimage.uid,
        "gid":observation.preimage.gid,
        "identity":identity,
    })
}

/// Typed metadata action for one target. Comparison alone controls whether the
/// ActionAuthorization reaches the existing change-mode actuator.
pub(crate) fn reconcile(
    plan: &Plan,
    apply: bool,
    invocation: Option<InvocationKey>,
    receipt_log: &Path,
) -> Result<Value, String> {
    let desired_mode = plan.mode;
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use std::cell::{Cell, RefCell};
    let first = RefCell::new(None);
    let compared = Cell::new(None);
    let attempted = Cell::new(false);
    let mut envelope = AtomEnvelope::for_active_press("change-mode", json!({"path":plan.path}), apply);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", "change-mode", ""));
    let result = crate::atoms::comparison::execute_envelope(
        &mut envelope, invocation.as_ref(),
        || {
            let observation = crate::atoms::ask::change_mode::probe(&plan.path, desired_mode.unwrap_or_default())?;
            if first.borrow().is_none() { *first.borrow_mut() = Some(observation.clone()); }
            valid_metadata_preimage(&observation.preimage)?;
            Ok(metadata_state(&observation))
        },
        |observed| {
            let first = first.borrow();
            let original = first.as_ref().ok_or("change-mode-observation-missing")?;
            if observed["identity"] != metadata_state(original)["identity"] { return Err("change-mode-identity-changed".into()); }
            let different = observed.get("mode") != Some(&json!(desired_mode));
            if compared.get().is_none() { compared.set(Some(different)); }
            Ok(if different { CompareOutcome::Different } else { CompareOutcome::Current })
        },
        |_| Ok(Value::Null),
        |observed, _| Ok(Some(observed.clone())),
        |authorization, key, _, _, _| {
            attempted.set(true);
            change(&authorization, *key, plan)?;
            Ok(json!(true))
        },
        |authorization, _key, before| {
            let now = crate::atoms::ask::change_mode::probe(&plan.path, desired_mode.unwrap_or_default())?;
            valid_metadata_preimage(&now.preimage)?;
            if metadata_state(&now)["identity"] != before["identity"] { return Err("change-mode-rollback-identity-changed".into()); }
            let mode = before["mode"].as_u64().ok_or("change-mode-rollback-mode-missing")? as u32;
            crate::atoms::r#do::projectio::act_mode(authorization, &plan.path, mode).map_err(|e| format!("change-mode-rollback-failed: {e}"))?;
            let restored = crate::atoms::ask::change_mode::probe(&plan.path, mode)?;
            if metadata_state(&restored)["identity"] != before["identity"] || restored.prior_mode != Some(mode) { return Err("change-mode-rollback-readback-failed".into()); }
            Ok(())
        },
    );
    let observed_before = first.into_inner();
    let compared_different = compared.get();
    let movement_attempted = attempted.get();
    let run = match result {
        Ok(outcome) => {
            let observation = observed_before.clone().ok_or("change-mode-observation-missing")?;
            let decision = if compared_different == Some(true) { crate::atoms::comparison::DiffDecision::Different } else { crate::atoms::comparison::DiffDecision::Empty };
            if outcome == CompareOutcome::Current { Ok(crate::atoms::comparison::ComparisonRun::Current { observation, decision }) }
            else { Ok(crate::atoms::comparison::ComparisonRun::Moved { observation, decision, movement: movement_attempted }) }
        }
        Err(error) if error == "envelope-apply-requires-invocation-key" => Err("change-mode-invocation-key-missing".to_string()),
        Err(error) => Err(error),
    };
    let (observation, decision, attempted) = match run {
        Ok(crate::atoms::comparison::ComparisonRun::Current {
            observation,
            decision,
        }) => (observation, decision, false),
        Ok(crate::atoms::comparison::ComparisonRun::Moved {
            observation,
            decision,
            movement,
        }) => (observation, decision, movement),
        Err(error) => {
            let (after, readback_blocker) = if movement_attempted {
                match crate::atoms::ask::change_mode::probe(
                    &plan.path,
                    desired_mode.unwrap_or_default(),
                ) {
                    Ok(after) => {
                        let blocker = valid_metadata_preimage(&after.preimage).err();
                        (Some(after), blocker)
                    }
                    Err(error) => (None, Some(error)),
                }
            } else {
                (None, None)
            };
            let observed_state = observed_before.as_ref().map(metadata_state);
            let final_state = after.as_ref().map(metadata_state);
            let changed = match (observed_before.as_ref(), after.as_ref()) {
                (Some(before), Some(after)) => Some(before.prior_mode != after.prior_mode),
                (_, _) if !movement_attempted => Some(false),
                _ => None,
            };
            let changed_value = changed.map_or(Value::Null, |changed| json!(changed));
            let diff_decision = match compared_different {
                Some(true) => "Different",
                Some(false) => "Empty",
                None => "blocked",
            };
            let movement = if movement_attempted {
                "attempted"
            } else {
                "none"
            };
            let proof = if compared_different.is_some() {
                "metadata-action-failed"
            } else {
                "metadata-observation-blocked"
            };
            let desired_state = json!({"mode":desired_mode});
            let evidence = json!({
                "observed_state":observed_state.clone(),
                "desired_state":desired_state.clone(),
                "diff_decision":diff_decision,
                "movement":movement,
                "changed":changed_value.clone(),
                "final_state":final_state.clone(),
                "blocker":error.clone(),
                "readback_blocker":readback_blocker.clone(),
            });
            let receipt = Receipt {
                atom: "change-mode".into(),
                ok: false,
                drift: Drift::Current,
                message: format!("path={} metadata-failure={evidence}", plan.path.display()),
            };
            crate::atoms::attest::attest(receipt_log, &receipt, &[], changed_value.as_bool().unwrap_or(false))?;
            return Ok(json!({
                "atom":"change-mode", "ok":false,
                "observed_state":observed_state,
                "desired_state":desired_state,
                "diff_decision":diff_decision, "movement":movement,
                "final_state":final_state, "proof":proof, "blocker":error,
                "readback_blocker":readback_blocker,
                "changed":changed_value,
            }));
        }
    };
    let after = crate::atoms::ask::change_mode::probe(&plan.path, desired_mode.unwrap_or_default());
    let (after_observation, after_error) = match after {
        Ok(after) => {
            let error = valid_metadata_preimage(&after.preimage).err();
            (Some(after), error)
        }
        Err(error) => (None, Some(error)),
    };
    let final_mode = after_observation
        .as_ref()
        .and_then(|after| after.prior_mode);
    let before_mode = observation.prior_mode;
    let changed = after_observation
        .as_ref()
        .map(|after| before_mode != after.prior_mode);
    let different = decision == crate::atoms::comparison::DiffDecision::Different;
    let mut blocker = after_error.unwrap_or_else(|| "none".into());
    if apply && different && blocker == "none" && final_mode != desired_mode {
        blocker = "change-mode-act-did-not-converge".into();
    }
    let ok = blocker == "none";
    let movement = if !different {
        "none"
    } else if attempted {
        "attempted"
    } else {
        "report-only"
    };
    let diff_decision = if different { "Different" } else { "Empty" };
    let proof = if !ok && attempted {
        "metadata-action-failed"
    } else if !ok {
        "metadata-observation-blocked"
    } else if different && !apply {
        "report-only"
    } else if different {
        "metadata-readback"
    } else {
        "current"
    };
    let observed_state = metadata_state(&observation);
    let final_state = after_observation.as_ref().map(metadata_state);
    let receipt = Receipt {
        atom: "change-mode".into(),
        ok,
        drift: Drift::Current,
        message: format!(
            "path={} observed_mode={:?} desired_mode={:?} diff={} movement={} changed={:?} final_mode={:?} blocker={}",
            plan.path.display(), before_mode, desired_mode, diff_decision, movement, changed, final_mode, blocker
        ),
    };
    crate::atoms::attest::attest(receipt_log, &receipt, &[], changed.unwrap_or(false))?;
    Ok(json!({
        "atom":"change-mode", "ok":ok, "changed":changed,
        "observed_state":observed_state,
        "desired_state":{"mode":desired_mode},
        "diff_decision":diff_decision, "movement":movement,
        "final_state":final_state, "proof":proof, "blocker":blocker,
    }))
}

/// Dispatch the public metadata step through the two typed filesystem atoms.
/// Compatibility JSON is a projection of their centrally attested receipts.
pub(crate) fn converge_metadata(
    specs: &[MetadataFileSpec],
    receipt_dir: &Path,
    receipt_name: &str,
    apply: bool,
    invocation: Option<InvocationKey>,
) -> Result<crate::OperationOutcome, String> {
    if specs.is_empty() {
        return Err("files-metadata-files-empty".into());
    }
    let receipt_log = receipt_dir.join("harmonia");
    let mut preflight = Vec::with_capacity(specs.len());
    let mut preflight_blockers = Vec::new();
    let mut invalid_paths = Vec::new();
    for spec in specs {
        let path = PathBuf::from(&spec.path);
        let mut target_blockers = Vec::new();
        if !path.is_absolute() {
            invalid_paths.push(format!(
                "files-metadata-path-must-be-absolute {}",
                path.display()
            ));
        }
        let observation = match crate::atoms::ask::change_mode::probe(&path, spec.mode) {
            Ok(observation) => {
                if let Err(blocker) = valid_metadata_preimage(&observation.preimage) {
                    target_blockers.push(blocker);
                }
                Some(observation)
            }
            Err(error) => {
                target_blockers.push(format!(
                    "files-metadata-observation-blocked {}: {error}",
                    path.display()
                ));
                None
            }
        };
        preflight_blockers.extend(target_blockers);
        preflight.push(observation);
    }
    if !preflight_blockers.is_empty() {
        let blocker = format!(
            "files-metadata-preflight-blocked: {}",
            preflight_blockers.join("; ")
        );
        let observed_state = specs
            .iter()
            .zip(&preflight)
            .map(|(spec, observation)| {
                json!({
                    "path":spec.path,
                    "owner":observation.as_ref().map(metadata_owner_state),
                    "mode":observation.as_ref().map(metadata_state),
                })
            })
            .collect::<Vec<_>>();
        let diff = preflight
            .iter()
            .map(|_| json!({"owner":null,"mode":null}))
            .collect::<Vec<_>>();
        let final_state = preflight
            .iter()
            .map(|_| json!({"owner":null,"mode":null}))
            .collect::<Vec<_>>();
        let projection = json!({
            "schema":"harmonia.files.metadata.v1", "ok":false, "changed":false,
            "observed_state":observed_state,
            "desired_state":specs,
            "diff_decision":"blocked", "diff":diff,
            "movement":"none", "final_state":final_state,
            "proof":"metadata-observation-blocked", "blocker":blocker,
        });
        let receipt = Receipt {
            atom: format!("files-metadata-preflight:{receipt_name}"),
            ok: false,
            drift: Drift::Current,
            message: format!(
                "step={receipt_name} diff=blocked movement=none changed=false blocker={blocker}"
            ),
        };
        crate::atoms::attest::attest(&receipt_log, &receipt, &[], false)?;
        crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
        let file_name = if receipt_name.ends_with(".json") {
            receipt_name.to_string()
        } else {
            format!("{receipt_name}.json")
        };
        crate::atoms::attest::write_json_atomic(&receipt_dir.join(file_name), &projection)?;
        return Ok(crate::OperationOutcome {
            ok: false,
            changed: false,
            skipped: !apply,
            message: format!("files metadata preflight blocked: {blocker}"),
            command: None,
        });
    }
    if let Some(blocker) = invalid_paths.first() {
        return Err(blocker.clone());
    }
    let mut observed = Vec::new();
    let mut changed = false;
    let mut changed_unknown = false;
    let mut ok = true;
    let mut any_different = false;
    let mut comparison_blocked = false;
    let mut movement_attempted = false;
    let mut action_failed = false;
    let mut first_blocker = "none".to_string();
    for spec in specs {
        let path = PathBuf::from(&spec.path);
        if !path.is_absolute() {
            return Err(format!("files-metadata-path-must-be-absolute {}", path.display()));
        }
        let uid = crate::atoms::files::resolve_uid(&spec.owner)?;
        let gid = crate::atoms::files::resolve_gid(&spec.group)?;
        let owner = crate::atoms::r#do::change_owner::reconcile(
            &crate::atoms::r#do::change_owner::Plan {
                path: path.clone(), uid: Some(uid), gid: Some(gid), no_follow: true,
            },
            apply, invocation, &receipt_log,
        )?;
        let mode = reconcile(
            &Plan { path: path.clone(), mode: Some(spec.mode), no_follow: true },
            apply, invocation, &receipt_log,
        )?;
        for item in [&owner, &mode] {
            ok &= item.get("ok").and_then(Value::as_bool).unwrap_or(false);
            match item.get("changed") {
                Some(Value::Bool(true)) => changed = true,
                Some(Value::Bool(false)) => {}
                _ => changed_unknown = true,
            }
            any_different |= item.get("diff_decision").and_then(Value::as_str) == Some("Different");
            comparison_blocked |=
                item.get("diff_decision").and_then(Value::as_str) == Some("blocked");
            movement_attempted |= item.get("movement").and_then(Value::as_str) == Some("attempted");
            action_failed |=
                item.get("proof").and_then(Value::as_str) == Some("metadata-action-failed");
            if first_blocker == "none" {
                if let Some(blocker) = item.get("blocker").and_then(Value::as_str).filter(|blocker| *blocker != "none") {
                    first_blocker = blocker.to_string();
                }
            }
        }
        observed.push(json!({
            "path":spec.path,
            "owner":owner.get("observed_state"),
            "mode":mode.get("observed_state"),
            "desired":{"owner":spec.owner,"group":spec.group,"uid":uid,"gid":gid,"mode":spec.mode},
            "diff":{"owner":owner.get("diff_decision"),"mode":mode.get("diff_decision")},
            "movement":{"owner":owner.get("movement"),"mode":mode.get("movement")},
            "final_state":{"owner":owner.get("final_state"),"mode":mode.get("final_state")},
            "receipts":[owner,mode],
        }));
    }
    let movement = if movement_attempted {
        "attempted"
    } else {
        "none"
    };
    let diff_decision = if any_different {
        "Different"
    } else if comparison_blocked {
        "blocked"
    } else {
        "Empty"
    };
    let proof = if !ok && action_failed {
        "metadata-action-failed"
    } else if !ok {
        "metadata-observation-blocked"
    } else if any_different && !apply {
        "report-only"
    } else if any_different {
        "metadata-readback"
    } else {
        "current"
    };
    let changed_projection = if changed {
        json!(true)
    } else if changed_unknown {
        Value::Null
    } else {
        json!(false)
    };
    let projection = json!({
        "schema":"harmonia.files.metadata.v1", "ok":ok, "changed":changed_projection,
        "observed_state":observed.iter().map(|entry| json!({"path":entry["path"],"owner":entry["owner"],"mode":entry["mode"]})).collect::<Vec<_>>(),
        "desired_state":specs,
        "diff_decision":diff_decision,
        "diff":observed.iter().map(|entry| entry["diff"].clone()).collect::<Vec<_>>(),
        "movement":movement,
        "final_state":observed.iter().map(|entry| entry["final_state"].clone()).collect::<Vec<_>>(),
        "proof":proof, "blocker":first_blocker,
    });
    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    let file_name = if receipt_name.ends_with(".json") { receipt_name.to_string() } else { format!("{receipt_name}.json") };
    crate::atoms::attest::write_json_atomic(&receipt_dir.join(file_name), &projection)?;
    Ok(crate::OperationOutcome {
        ok, changed, skipped:!apply || !any_different,
        message:format!("files metadata diff={diff_decision} movement={movement}"), command:None,
    })
}
