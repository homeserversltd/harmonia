use super::*;
use super::carrier::{active_receipt, observe_pending_proposals};

pub(crate) fn persist_engine_run_receipt(path: &Path, receipt: &serde_json::Value) -> Result<bool, String> {
    // A read-only no-op must not attempt a replacement. Normal writable plan
    // receipts remain available to the CLI and other readers.
    if receipt["mutation"].as_bool() == Some(false)
        && receipt["changed"].as_bool() == Some(false)
        && receipt["ok"].as_bool() == Some(true)
        && receipt["overall_ok"].as_bool() == Some(true)
        && crate::atoms::attest::parent_is_readonly(path)
    {
        return Ok(false);
    }
    write_json(path, receipt).map(|()| true)
}
pub(crate) struct ProfileLedgerEntry<'a> {
    pub module_id: &'a str,
    pub ok: bool,
    pub changed: bool,
    pub operation_count: usize,
    pub first_missing_signal: &'a str,
    pub receipt_dir: &'a Path,
    pub module_version: Option<&'a str>,
    pub step: Option<&'a str>,
    pub error: Option<&'a str>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ProfileLedgerWriteReport {
    pub(crate) unparsable_lines: usize,
    pub(crate) read_warnings: Vec<String>,
}

pub(crate) fn write_profile_ledger_run(
    _receipt_dir: &Path, _latest_path: Option<&Path>, profile: &Profile,
    run_id: &str, entries: &[ProfileLedgerEntry<'_>],
) -> Result<ProfileLedgerWriteReport, String> {
    match crate::ledger::record(profile, run_id, entries) {
        Ok(()) => Ok(ProfileLedgerWriteReport::default()),
        Err(error) => {
            let signal = crate::deeds::coded_signal(&error);
            crate::deeds::reporting_failure("profile_ledger", &signal);
            let _ = crate::deeds::record("profile-ledger", crate::ledger::DATABASE, false, false,
                None, Some(run_id), None, Some(&signal), None);
            Ok(ProfileLedgerWriteReport { unparsable_lines: 0, read_warnings: vec![signal] })
        }
    }
}
pub(crate) fn apply_profile_ledger_projection(
    receipt: &mut serde_json::Value,
    report: &ProfileLedgerWriteReport,
) {
    receipt["profile_ledger"] = json!({
        "ok": true,
        "signal": null,
        "unparsable_lines": report.unparsable_lines,
        "read_warnings": report.read_warnings,
    });
    crate::deeds::annotate_reporting(receipt);
}
#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct ConfigSurfaceReceipt { config_state: String, score: f64, reference_id: String, id: String, target: String }
fn collect_config_surfaces(_receipt_dir: &Path) -> Vec<serde_json::Value> {
    let state_path = crate::ledger::database_path();
    let mut legacy = crate::bands::config_propose::take_config_state_recognitions()
        .into_iter()
        .filter_map(|(id, current)| {
            // Look up only this invocation's recognized keys. A refusal or a
            // reporting-store failure has reply-local evidence but no live row.
            let value = crate::ledger::config_state(&state_path, &id).ok().flatten()
                .filter(is_current_run_receipt).unwrap_or(current);
            if value.get("schema").and_then(serde_json::Value::as_str)
                != Some("harmonia.config_state.v1")
            {
                return None;
            }
            if !is_current_run_receipt(&value) { return None; }
            let record = serde_json::from_value::<ConfigSurfaceReceipt>(value.clone()).ok()?;
            // Keep the existing config-surface shape and additive fields verbatim.
            Some((record.id, record.target, value))
        })
        .collect::<Vec<_>>();
    legacy.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.to_string().cmp(&b.2.to_string()))
    });

    let typed = active_receipt().map(|carrier| std::mem::take(&mut carrier.borrow_mut().config_witnesses)).unwrap_or_default()
        .into_iter().map(|((module,path,category,disposition),value)|(module,path,category,disposition,value))
        .collect::<Vec<_>>();

    let typed_targets = typed
        .iter()
        .map(|(_, path, _, _, _)| path.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let mut sidecars_by_target =
        std::collections::BTreeMap::<String, Vec<serde_json::Value>>::new();
    let mut standalone_legacy = Vec::new();
    for (_, target, value) in legacy {
        if typed_targets.contains(&target) {
            sidecars_by_target.entry(target).or_default().push(value);
        } else {
            standalone_legacy.push(value);
        }
    }

    let mut attached_targets = std::collections::BTreeSet::new();
    let typed_records = typed.into_iter().map(|(_, path, _, _, mut value)| {
        if attached_targets.insert(path.clone()) {
            if let Some(sidecars) = sidecars_by_target.remove(&path) {
                if let Some(object) = value.as_object_mut() {
                    object.insert(
                        "legacy_config_state_evidence".to_string(),
                        serde_json::Value::Array(sidecars),
                    );
                }
            }
        }
        value
    });

    standalone_legacy.into_iter().chain(typed_records).collect()
}

pub(crate) fn write_engine_run_receipt_with_duration_and_steps(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
) -> Result<(), String> {
    write_engine_run_receipt_with_duration_and_steps_and_debt(
        receipt_dir,
        profile,
        apply,
        ok,
        changed,
        module_count,
        operation_count,
        first_missing_signal,
        module_root,
        suite_ok,
        run_duration_ms,
        module_steps,
        None,
        None,
    )
}

fn valid_member_sha(value: Option<&serde_json::Value>) -> Option<&str> {
    value
        .and_then(serde_json::Value::as_str)
        .filter(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn face_member(update_set: &serde_json::Value) -> Option<&str> {
    let is_face = |name: &str| !name.is_empty() && !matches!(name, "caduceus" | "sbin" | "harmonia");
    if let Some(member) = update_set["gui_member"].as_str() {
        return is_face(member).then_some(member);
    }
    // Without the explicit GUI identity, don't guess between distinct members.
    let mut names = update_set["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["member"].as_str())
        .chain(
            update_set["wukong_staff_member_sources"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, _)| name.as_str()),
        )
        .filter(|name| is_face(name));
    let face = names.next()?;
    names.all(|name| name == face).then_some(face)
}

fn member_commits<'a>(
    update_set: &'a serde_json::Value,
    name: &str,
) -> (Option<&'a str>, Option<&'a str>) {
    let members = update_set["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["member"].as_str() == Some(name));
    let staff = update_set["wukong_staff_member_sources"].get(name);
    let member_source = members.clone().find_map(|row| valid_member_sha(row.get("source_sha")));
    let release_source = valid_member_sha(update_set["member_flags"][name].get("source_sha"))
        .or_else(|| valid_member_sha(update_set["member_flag_observations"][name]["selected"].get("source_sha")));
    // The transaction writer also puts its selected Release SHA in members[].
    // Do not report that echo as an observation of the member's actual commit.
    let observed = match staff.and_then(|row| row.get("source_sha")) {
        Some(source) => valid_member_sha(Some(source)),
        None => member_source.filter(|sha| !release_source.is_some_and(|flag| flag.eq_ignore_ascii_case(sha))),
    };
    let candidate = ["effective_target", "stamp_sha"]
        .into_iter()
        .find_map(|field| {
            valid_member_sha(staff.and_then(|row| row.get(field)))
                .or_else(|| members.clone().find_map(|row| valid_member_sha(row.get(field))))
        })
        .or(release_source);
    (observed, candidate)
}

/// Add run-level evidence without replacing any existing receipt fields.
/// `committed` is unknown until the rolling transaction reaches its commit.
pub(crate) fn project_run_alkahest(
    receipt: &mut serde_json::Value,
    committed: Option<bool>,
    promoted: &[String],
    receipt_dir: &Path,
) {
    project_run_alkahest_with_stamps(receipt, committed, promoted, receipt_dir, &[]);
}

fn project_run_alkahest_with_stamps(
    receipt: &mut serde_json::Value,
    committed: Option<bool>,
    promoted: &[String],
    receipt_dir: &Path,
    execution_stamps: &[crate::atoms::envelope::AtomStamp],
) {
    use sha2::{Digest, Sha256};
    let steps = receipt.get("steps").and_then(serde_json::Value::as_array)
        .cloned().unwrap_or_default();
    let attempts: Vec<serde_json::Value> = steps.iter().map(|module| {
        let outcome = &module["outcome"];
        let module_ok = outcome.get("ok").and_then(serde_json::Value::as_bool);
        let failed = module.get("attempt").and_then(serde_json::Value::as_array)
            .and_then(|items| items.iter().find(|item| {
                item.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
                    || item.pointer("/outcome/ok").and_then(serde_json::Value::as_bool) == Some(false)
            }));
        let signal = outcome.get("first_missing_signal").and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && *s != "none");
        let step = if module_ok == Some(false) {
            failed.and_then(|value| value.get("step_id")).and_then(serde_json::Value::as_str)
                .or_else(|| signal.and_then(|s| s.split_whitespace().find_map(|w| w.strip_prefix("step_id="))))
        } else { None };
        json!({"module":module.get("module"), "step":step, "ok":module_ok,
            "changed":outcome.get("changed"), "signal":signal})
    }).collect();
    let pending = active_receipt().and_then(|carrier| carrier.borrow().proposal_observation)
        .unwrap_or_else(observe_pending_proposals);
    let ok = receipt.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let steps_ok = steps.iter().all(|module| {
        module.pointer("/outcome/ok").and_then(serde_json::Value::as_bool) == Some(true)
            && module.get("attempt").and_then(serde_json::Value::as_array)
                .is_none_or(|items| items.iter().all(|item| {
                    item.get("ok").or_else(|| item.pointer("/outcome/ok"))
                        .and_then(serde_json::Value::as_bool) == Some(true)
                }))
    });
    let converged = if !steps_ok { Some(false) } else { committed };
    let mut promoted = promoted.to_vec();
    promoted.sort();
    let digest = if promoted.is_empty() { None } else {
        let hex = format!("{:x}", Sha256::digest(promoted.join("\n").as_bytes()));
        Some(hex[..12].to_string())
    };
    if converged == Some(false) || pending.is_none() {
        receipt["ok"] = json!(false);
        if receipt.get("overall_ok").is_some() { receipt["overall_ok"] = json!(false); }
        if pending.is_none() && receipt.get("first_missing_signal").and_then(serde_json::Value::as_str) == Some("none") {
            receipt["first_missing_signal"] = json!("proposal-observation-failed");
        }
    }
    let beam_path = receipt_dir.join("beam.json");
    let beam_value = match sibling_receipt(SiblingReceipt::Beam, &beam_path) {
        Some(value) => Ok(value),
        None => match crate::atoms::ask::bytes(&beam_path) {
            Err(_) => Err("beam-receipt-unavailable"),
            Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(|_| "beam-receipt-malformed"),
        },
    };
    let (beam, beam_error) = match beam_value {
        Err(error) => (None, Some(error)),
        Ok(value) if value.get("schema").and_then(serde_json::Value::as_str) != Some("harmonia.beam-compare.v1") =>
            (None, Some("beam-receipt-schema-mismatch")),
        Ok(value) if !is_current_run_receipt(&value) => (None, Some("beam-receipt-stale")),
        Ok(value) => (Some(value), None),
    };
    // The comparison's door projection exists only after BeamDoor validation;
    // it does not carry the original door's `ok` field.
    let observed_caduceus = beam.as_ref().and_then(|beam| valid_member_sha(beam.pointer("/door/caduceus_sha")));
    let candidate_caduceus = beam.as_ref().and_then(|beam| valid_member_sha(beam.pointer("/lock/caduceus_sha")));
    let missing_beam_signal = beam_error.or_else(|| beam.as_ref()
        .and_then(|value| value.get("first_missing_signal"))
        .and_then(serde_json::Value::as_str).filter(|signal| *signal != "none"));
    let observed_signal = if observed_caduceus.is_some() { None } else {
        Some(missing_beam_signal.unwrap_or("beam-door-unobserved"))
    };
    let candidate_signal = if candidate_caduceus.is_some() { None } else {
        Some(missing_beam_signal.unwrap_or("beam-lock-unobserved"))
    };
    let update_set_path = receipt_dir.join("update-set.json");
    let update_set = sibling_receipt(SiblingReceipt::UpdateSet, &update_set_path)
    .or_else(|| crate::atoms::attest::convergence_receipts::read_regular_json(&update_set_path).ok().flatten())
    .filter(|value| {
        value["schema"].as_str() == Some("harmonia.update-set.v1") && is_current_run_receipt(value)
    });
    let (observed_sbin, candidate_sbin) = update_set
        .as_ref()
        .map(|set| member_commits(set, "sbin"))
        .unwrap_or_default();
    let (observed_face, candidate_face) = update_set
        .as_ref()
        .and_then(|set| face_member(set).map(|member| member_commits(set, member)))
        .unwrap_or_default();
    fn diff(observed: Option<&str>, candidate: Option<&str>) -> Option<bool> {
        observed.zip(candidate).map(|(a, b)| !a.eq_ignore_ascii_case(b))
    }
    bind_run_intent(receipt);
    receipt["observed"] = json!({"set":{"caduceus":observed_caduceus,"sbin":observed_sbin,"face":observed_face},
        "set_signal":{"caduceus":observed_signal,"sbin":observed_sbin.is_none().then_some("member-not-observed"),
            "face":observed_face.is_none().then_some("member-not-observed")},
        "timer":null,"proposals_pending":pending,
        "proposal_signal":if pending.is_none() { Some("proposal-observation-failed") } else { None }});
    receipt["could_change_to"] = json!({"set":{"caduceus":candidate_caduceus,"sbin":candidate_sbin,"face":candidate_face},
        "set_signal":{"caduceus":candidate_signal,"sbin":candidate_sbin.is_none().then_some("candidate-not-observed"),
            "face":candidate_face.is_none().then_some("candidate-not-observed")},
        "diff":{"caduceus":diff(observed_caduceus,candidate_caduceus),"sbin":diff(observed_sbin,candidate_sbin),
            "face":diff(observed_face,candidate_face)}});
    receipt["attempt"] = json!(attempts);
    receipt["touch"] = crate::atoms::touch::receipt();
    // A transaction can reproject its closure after settlement. Keep its
    // execution stamps and closing press intact rather than replacing them.
    let stamps = receipt.pointer("/final_receipt/stamps")
        .and_then(serde_json::Value::as_array).cloned()
        .unwrap_or_else(|| {
            let mut stamps = json!(execution_stamps).as_array().cloned().unwrap_or_default();
            stamps.push(json!({"by":"harmonia","at":crate::bands::config_propose::iso8601_now()}));
            stamps
        });
    receipt["final_receipt"] = json!({"ok":ok && converged != Some(false) && pending.is_some(),
        "converged":converged,"promoted":promoted,"set_digest":digest,
        "stamps":stamps});
}

pub(crate) fn write_engine_run_receipt_with_duration_and_steps_and_debt(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
    engine_debt: Option<&serde_json::Value>,
    module_artifact_debt: Option<&[serde_json::Value]>,
) -> Result<(), String> {
    write_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir, profile, apply, ok, changed, module_count, operation_count,
        first_missing_signal, module_root, suite_ok, run_duration_ms, module_steps,
        engine_debt, module_artifact_debt, &[], None,
    )
}

pub(crate) fn write_engine_run_receipt_with_stamps_and_ledger(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
    engine_debt: Option<&serde_json::Value>,
    module_artifact_debt: Option<&[serde_json::Value]>,
    stamps: &[crate::atoms::envelope::AtomStamp],
    ledger_report: Option<&ProfileLedgerWriteReport>,
) -> Result<(), String> {
    let receipt = build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir, profile, apply, ok, changed, module_count, operation_count,
        first_missing_signal, module_root, suite_ok, run_duration_ms, module_steps,
        engine_debt, module_artifact_debt, stamps, ledger_report,
    )?;
    persist_engine_run_receipt(&receipt_dir.join("run.json"), &receipt).map(|_| ())
}

pub(crate) fn build_engine_run_receipt_with_stamps_and_ledger(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
    engine_debt: Option<&serde_json::Value>,
    module_artifact_debt: Option<&[serde_json::Value]>,
    stamps: &[crate::atoms::envelope::AtomStamp],
    ledger_report: Option<&ProfileLedgerWriteReport>,
) -> Result<serde_json::Value, String> {
    let mut receipt = json!({
            "schema": "harmonia.run_profile.v1",
            "run_id": run_id_from_stamp(),
            "ok": ok,
            "changed": changed,
            "mutation": apply,
            "mode": if apply { "apply" } else { "report-only" },
            "profile_id": profile.id,
            "identity": profile.identity,
            "identity_source": run_identity_source(),
            "module_count": module_count,
            "operation_count": operation_count,
            "config_proposal_count": crate::pending_config_proposal_count(),
            "run_duration_ms": run_duration_ms,
            "first_missing_signal": first_missing_signal,
            "module_spine_entered": module_root,
            "selected_profile": profile.id,
            "suite_ok": suite_ok,
            // Additive closing surface: older readers may ignore this field.
            "steps": module_steps.map_or_else(|| json!([]), |steps| json!(steps)),
            "module_artifact_debt": module_artifact_debt.unwrap_or(&[]),
        });
    if let Some(engine_debt) = engine_debt {
        receipt["engine_debt"] = engine_debt.clone();
    }
    let degraded = engine_debt.is_some()
        || module_artifact_debt.is_some_and(|debts| !debts.is_empty());
    receipt["overall_ok"] = json!(ok && !degraded);
    if degraded {
        receipt["degraded"] = json!(true);
    }
    receipt["config_surfaces"] = json!(collect_config_surfaces(receipt_dir));
    if let Some(base_id) = crate::bands::stage_profile::profile_extends(module_root)? {
        receipt["extends"] = json!(base_id);
        receipt["base_profile_id"] = json!(base_id);
        receipt["union_module_count"] = json!(profile.modules.len());
    }
    if let Some(excluded_module_ids) = crate::bands::stage_profile::profile_excludes(module_root)? {
        receipt["excluded_module_ids"] = json!(excluded_module_ids);
    }
    crate::deeds::annotate_reporting(&mut receipt);
    project_run_alkahest_with_stamps(&mut receipt, None, &[], receipt_dir, stamps);
    if let Some(report) = ledger_report {
        apply_profile_ledger_projection(&mut receipt, report);
    }
    Ok(receipt)
}
