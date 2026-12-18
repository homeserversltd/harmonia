use super::*;

pub(super) const SELF_UPDATE_REEXEC_ENV: &str = "HARMONIA_SELF_UPDATE_REEXEC";
pub(super) const SELF_UPDATE_REEXEC_RECORD_ENV: &str = "HARMONIA_SELF_UPDATE_REEXEC_RECORD";
pub(super) const SELF_UPDATE_REEXEC_GENERATION: u64 = 1;
pub(super) const SELF_UPDATE_REEXEC_RUNNING_FINGERPRINT_MISSING: &str =
    "harmonia-self-update-reexec-running-fingerprint-missing";
pub(crate) fn self_update_reexec_guard_active() -> bool {
    env::var(SELF_UPDATE_REEXEC_ENV).as_deref() == Ok("1")
}

pub(crate) fn should_self_update_reexec_for_guard(
    promotion_changed: bool,
    running_sha: Option<&str>,
    installed_sha: Option<&str>,
    guard_active: bool,
) -> bool {
    promotion_changed
        && !guard_active
        && running_sha.is_some()
        && installed_sha.is_some()
        && running_sha != installed_sha
}

pub(crate) fn should_self_update_reexec(
    promotion_changed: bool,
    running_sha: Option<String>,
    installed_sha: Option<String>,
) -> bool {
    should_self_update_reexec_for_guard(
        promotion_changed,
        running_sha.as_deref(),
        installed_sha.as_deref(),
        self_update_reexec_guard_active(),
    )
}

pub(super) fn promotion_changed(
    apply: bool,
    promote_ok: bool,
    install_before: Option<&str>,
    installed_after: Option<&str>,
) -> bool {
    apply && promote_ok && installed_after.is_some() && install_before != installed_after
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct SelfUpdateReexec {
    pub(super) from_sha: String,
    pub(super) to_sha: String,
    pub(super) generation: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct SelfUpdateReexecHandoff {
    pub(super) schema: String,
    pub(super) generation: u64,
    pub(super) from_sha: String,
    pub(super) to_sha: String,
    #[serde(default)]
    pub(super) prior_head: Option<String>,
    pub(super) proof_battery_passed: bool,
    pub(super) promotion_changed: bool,
    pub(super) old_engine_preserved: bool,
    pub(super) bootstrap_order: String,
    pub(super) pre_sync_source_build: String,
    pub(super) backup: SelfUpdateBackupEvidence,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct SelfUpdateBackupEvidence {
    pub(super) backed_up: bool,
    pub(super) path: String,
    pub(super) promotion_stdout: String,
}

pub(super) fn write_self_update_reexec_handoff(
    preflight_dir: &Path,
    from_sha: &str,
    to_sha: &str,
    proof_battery_passed: bool,
    promote: &CmdResult,
) -> Result<PathBuf, String> {
    let run_path = preflight_dir.join("run.json");
    let run: Value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &run_path) {
        Some(receipt) => receipt,
        None => serde_json::from_str(&crate::atoms::ask::raw_text(&run_path)
            .map_err(|error| format!("engine-reexec-handoff-run-read-failed: {error}"))?)
            .map_err(|error| format!("engine-reexec-handoff-run-parse-failed: {error}"))?,
    };
    let old_engine_preserved = run
        .get("old_engine_preserved")
        .and_then(Value::as_bool)
        .ok_or_else(|| "engine-reexec-handoff-old-engine-preserved-unobserved".to_string())?;
    let bootstrap_order = run
        .get("bootstrap_order")
        .and_then(Value::as_str)
        .ok_or_else(|| "engine-reexec-handoff-bootstrap-order-unobserved".to_string())?;
    let pre_sync_source_build = run
        .get("pre_sync_source_build")
        .and_then(Value::as_str)
        .ok_or_else(|| "engine-reexec-handoff-pre-sync-source-build-unobserved".to_string())?;
    let promotion_stdout = promote.stdout.clone();
    let backup_path = preflight_dir.join("backups/prior-binary");
    let backed_up = promotion_stdout.contains("backed_up=true");
    let handoff = SelfUpdateReexecHandoff {
        schema: "harmonia.engine.self_update_reexec_handoff.v1".into(),
        generation: SELF_UPDATE_REEXEC_GENERATION,
        from_sha: from_sha.to_owned(),
        to_sha: to_sha.to_owned(),
        prior_head: content_prior_head(),
        proof_battery_passed,
        promotion_changed: promotion_stdout.contains("changed=true"),
        old_engine_preserved,
        bootstrap_order: bootstrap_order.to_owned(),
        pre_sync_source_build: pre_sync_source_build.to_owned(),
        backup: SelfUpdateBackupEvidence {
            backed_up,
            path: backup_path.display().to_string(),
            promotion_stdout,
        },
    };
    let record_path = preflight_dir.join("self-update-reexec.generation-1.json");
    let record = serde_json::to_value(handoff)
        .map_err(|error| format!("engine-reexec-handoff-serialize-failed: {error}"))?;
    crate::atoms::attest::write_json_atomic(&record_path, &record)
        .map_err(|error| format!("engine-reexec-handoff-write-failed: {error}"))?;

    let mut proof_paths = Vec::new();
    for entry in crate::atoms::ask::read_dir(preflight_dir)
        .map_err(|error| format!("engine-reexec-proof-list-failed: {error}"))?
    {
        let entry = entry.map_err(|error| format!("engine-reexec-proof-list-entry-failed: {error}"))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let proof_name = name.strip_suffix(".json").unwrap_or_default();
        if proof_name == "proof-explain"
            || proof_name == "proof-validate-ladder"
            || proof_name.strip_prefix("proof-validate-ladder-")
                .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
            || proof_name == "proof-plan-run"
        {
            proof_paths.push(path);
        }
    }
    proof_paths.sort();
    let expected_proofs = ["proof-explain.json", "proof-validate-ladder.json", "proof-plan-run.json"];
    if expected_proofs.iter().any(|name| !proof_paths.iter().any(|path| path.file_name().and_then(|name| name.to_str()) == Some(name))) {
        return Err("engine-reexec-proof-receipts-absent-or-incomplete".into());
    }
    for source in proof_paths {
        let name = source
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "engine-reexec-proof-receipt-name-invalid".to_string())?;
        let proof: Value = serde_json::from_slice(
            &crate::atoms::ask::bytes(&source).map_err(|error| format!("engine-reexec-proof-receipt-read-failed: {error}"))?,
        ).map_err(|error| format!("engine-reexec-proof-receipt-parse-failed: {error}"))?;
        if proof.get("schema").and_then(Value::as_str) != Some("harmonia.command_receipt.v1")
            || proof.get("name").and_then(Value::as_str) != Some(name.trim_end_matches(".json"))
            || proof.get("ok").and_then(Value::as_bool) != Some(true)
            || proof.get("exit_code").and_then(Value::as_i64) != Some(0)
        {
            return Err(format!("engine-reexec-proof-receipt-unproven: {name}"));
        }
        let target = preflight_dir.join(format!("{name}.generation-1"));
        let bytes = crate::atoms::ask::bytes(&source)
            .map_err(|error| format!("engine-reexec-proof-receipt-read-failed: {error}"))?;
        crate::atoms::attest::write_receipt_bytes_atomic(&target, &bytes)
            .map_err(|error| format!("engine-reexec-proof-receipt-preserve-failed: {error}"))?;
    }
    let promotion_source = preflight_dir.join("promote-successor.json");
    let promotion: Value = serde_json::from_slice(
        &crate::atoms::ask::bytes(&promotion_source).map_err(|error| format!("engine-reexec-promotion-receipt-read-failed: {error}"))?,
    ).map_err(|error| format!("engine-reexec-promotion-receipt-parse-failed: {error}"))?;
    if promotion.get("ok").and_then(Value::as_bool) != Some(true)
        || !promotion.get("stdout").and_then(Value::as_str).is_some_and(|stdout| stdout.contains("changed=true") && stdout.contains("atomic placement"))
    {
        return Err("engine-reexec-promotion-receipt-unproven".into());
    }
    let promotion_bytes = crate::atoms::ask::bytes(&promotion_source)
        .map_err(|error| format!("engine-reexec-promotion-receipt-read-failed: {error}"))?;
    crate::atoms::attest::write_receipt_bytes_atomic(
        &preflight_dir.join("promote-successor.generation-1.json"),
        &promotion_bytes,
    )
    .map_err(|error| format!("engine-reexec-promotion-receipt-preserve-failed: {error}"))?;
    crate::atoms::ask::canonicalize_path(&record_path)
        .map_err(|error| format!("engine-reexec-handoff-path-absolute-failed: {error}"))
}

pub(super) fn read_self_update_reexec_handoff(
    preflight_dir: &Path,
) -> Result<Option<SelfUpdateReexecHandoff>, String> {
    if !self_update_reexec_guard_active() {
        return Ok(None);
    }
    let Some(raw_path) = env::var_os(SELF_UPDATE_REEXEC_RECORD_ENV) else {
        return Ok(None);
    };
    let record_path = PathBuf::from(raw_path);
    if !record_path.is_absolute()
        || record_path.file_name().and_then(|name| name.to_str())
            != Some("self-update-reexec.generation-1.json")
    {
        return Err("engine-reexec-handoff-path-foreign".into());
    }
    let canonical_record = crate::atoms::ask::canonicalize_path(&record_path)
        .map_err(|_| "engine-reexec-handoff-path-foreign".to_string())?;
    let first_preflight_dir = canonical_record
        .parent()
        .ok_or_else(|| "engine-reexec-handoff-path-foreign".to_string())?;
    if canonical_record.file_name().and_then(|name| name.to_str())
        != Some("self-update-reexec.generation-1.json")
    {
        return Err("engine-reexec-handoff-path-foreign".into());
    }
    let current_preflight_dir = crate::atoms::ask::canonicalize_path(preflight_dir)
        .map_err(|error| format!("engine-reexec-current-receipt-path-canonicalize-failed: {error}"))?;
    let same_directory = first_preflight_dir == current_preflight_dir;
    let first_run_dir = first_preflight_dir.parent();
    let current_run_dir = current_preflight_dir.parent();
    let rolling_layout_compatible = first_preflight_dir.file_name().and_then(|name| name.to_str())
        == Some("engine-preflight")
        && current_preflight_dir.file_name().and_then(|name| name.to_str()) == Some("engine-preflight")
        && first_run_dir.is_some()
        && current_run_dir.is_some()
        && first_run_dir != current_run_dir
        && first_preflight_dir.parent().and_then(Path::parent)
            == current_preflight_dir.parent().and_then(Path::parent);
    if !same_directory && !rolling_layout_compatible {
        return Err("engine-reexec-handoff-path-foreign".into());
    }
    let preflight_dir = first_preflight_dir;
    let handoff: SelfUpdateReexecHandoff = serde_json::from_slice(
        &crate::atoms::ask::bytes(&record_path)
            .map_err(|error| format!("engine-reexec-handoff-read-failed: {error}"))?,
    )
    .map_err(|error| format!("engine-reexec-handoff-parse-failed: {error}"))?;
    if handoff.schema != "harmonia.engine.self_update_reexec_handoff.v1"
        || handoff.generation != SELF_UPDATE_REEXEC_GENERATION
        || !is_lower_hex_sha256(&handoff.from_sha)
        || !is_lower_hex_sha256(&handoff.to_sha)
        || handoff.prior_head.as_deref().is_some_and(|head| !crate::atoms::git_artifact::is_lower_hex_sha(head))
        || handoff.from_sha == handoff.to_sha
        || !handoff.proof_battery_passed
        || !handoff.promotion_changed
        || (handoff.backup.backed_up && !handoff.old_engine_preserved)
        || handoff.bootstrap_order.is_empty()
        || handoff.pre_sync_source_build.is_empty()
        || handoff.backup.path != preflight_dir.join("backups/prior-binary").display().to_string()
        || !handoff.backup.promotion_stdout.contains("changed=true")
        || handoff.backup.promotion_stdout.contains("backed_up=true") != handoff.backup.backed_up
    {
        return Err("engine-reexec-handoff-fields-invalid".into());
    }
    let promotion_path = preflight_dir.join("promote-successor.generation-1.json");
    let promotion: Value = serde_json::from_slice(
        &crate::atoms::ask::bytes(&promotion_path)
            .map_err(|error| format!("engine-reexec-first-promotion-read-failed: {error}"))?,
    )
    .map_err(|error| format!("engine-reexec-first-promotion-parse-failed: {error}"))?;
    let promotion_stdout = promotion.get("stdout").and_then(Value::as_str).unwrap_or("");
    if promotion.get("schema").and_then(Value::as_str) != Some("harmonia.command_receipt.v1")
        || promotion.get("name").and_then(Value::as_str) != Some("promote-successor")
        || promotion.get("ok").and_then(Value::as_bool) != Some(true)
        || !promotion_stdout.contains("changed=true")
        || !promotion_stdout.contains("atomic placement")
    {
        return Err("engine-reexec-first-promotion-unproven".into());
    }
    let replace_path = preflight_dir.join("replace-process.json");
    let replace: Value = serde_json::from_slice(
        &crate::atoms::ask::bytes(&replace_path)
            .map_err(|error| format!("engine-reexec-replace-receipt-read-failed: {error}"))?,
    )
    .map_err(|error| format!("engine-reexec-replace-receipt-parse-failed: {error}"))?;
    let replace_path_abs = crate::atoms::ask::canonicalize_path(&replace_path)
        .map_err(|error| format!("engine-reexec-replace-path-canonicalize-failed: {error}"))?;
    if replace.get("schema").and_then(Value::as_str) != Some("harmonia.replace-process.v1")
        || replace.get("guard_name").and_then(Value::as_str) != Some(SELF_UPDATE_REEXEC_ENV)
        || replace.get("guard_value").and_then(Value::as_str) != Some("1")
        || replace.get("receipt_path").and_then(Value::as_str)
            != Some(replace_path_abs.to_string_lossy().as_ref())
        || replace.get("synced").and_then(Value::as_bool) != Some(true)
        || replace.get("proof").and_then(Value::as_bool) != Some(false)
        || replace.get("successor_canonical").and_then(Value::as_str)
            != Some(crate::atoms::ask::canonicalize_path(&engine_install_bin())
                .map_err(|error| format!("engine-reexec-installed-path-canonicalize-failed: {error}"))?
                .to_string_lossy().as_ref())
    {
        return Err("engine-reexec-replace-receipt-unproven".into());
    }
    let installed = install_bin_fingerprint(&engine_install_bin());
    let running = running_binary_fingerprint();
    if installed.as_deref() != Some(handoff.to_sha.as_str())
        || running.as_deref() != Some(handoff.to_sha.as_str())
    {
        return Err("engine-reexec-handoff-current-binary-mismatch".into());
    }
    Ok(Some(handoff))
}

pub(super) fn self_update_reexec_receipt(
    promotion_changed: bool,
    running_sha: Option<String>,
    installed_sha: Option<String>,
) -> Option<SelfUpdateReexec> {
    should_self_update_reexec(
        promotion_changed,
        running_sha.clone(),
        installed_sha.clone(),
    )
    .then(|| SelfUpdateReexec {
        from_sha: running_sha.unwrap_or_default(),
        to_sha: installed_sha.unwrap_or_default(),
        generation: SELF_UPDATE_REEXEC_GENERATION,
    })
}

pub(super) fn mark_reexec_failure(preflight_dir: &Path, signal: &str) -> Result<(), String> {
    let path = preflight_dir.join("run.json");
    let mut receipt: Value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &path) {
        Some(receipt) => receipt,
        None => serde_json::from_str(&crate::atoms::ask::raw_text(&path)
            .map_err(|error| format!("engine-reexec-receipt-read-failed: {error}"))?)
            .map_err(|error| format!("engine-reexec-receipt-parse-failed: {error}"))?,
    };
    receipt["ok"] = json!(false);
    receipt["changed"] = json!(false);
    receipt["installed_sha256"] = json!(install_bin_fingerprint(&engine_install_bin()));
    receipt["stage"] = json!(signal);
    receipt["first_missing_signal"] = json!(signal);
    if signal.contains("replace-process-rollback-failed") {
        receipt["old_engine_preserved"] = json!(false);
    }
    crate::receipts::write_sibling_receipt(&path, &receipt, crate::receipts::SiblingReceipt::Preflight)
}

pub(super) fn compose_self_update_reexec_receipt(
    preflight_dir: &Path,
    handoff: &SelfUpdateReexecHandoff,
) -> Result<(), String> {
    let path = preflight_dir.join("run.json");
    let mut receipt: Value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &path) {
        Some(receipt) => receipt,
        None => serde_json::from_str(&crate::atoms::ask::raw_text(&path)
            .map_err(|error| format!("engine-reexec-composed-receipt-read-failed: {error}"))?)
            .map_err(|error| format!("engine-reexec-composed-receipt-parse-failed: {error}"))?,
    };
    receipt["changed"] = json!(true);
    receipt["reexec"] = json!({
        "from_sha": handoff.from_sha,
        "to_sha": handoff.to_sha,
        "generation": SELF_UPDATE_REEXEC_GENERATION
    });
    receipt["successor_promoted_only_after"] = json!("explain+validate-ladder+plan-run");
    receipt["presses_per_engine_change"] = json!(1);
    receipt["old_engine_preserved"] = json!(handoff.old_engine_preserved);
    receipt["failure_mode"] = json!(if handoff.old_engine_preserved {
        "honest-staleness"
    } else {
        "old-engine-not-preserved"
    });
    receipt["bootstrap_order"] = json!(handoff.bootstrap_order);
    receipt["pre_sync_source_build"] = json!(handoff.pre_sync_source_build);
    crate::receipts::write_sibling_receipt(&path, &receipt, crate::receipts::SiblingReceipt::Preflight)
}

pub(super) fn rollback_process_plan(
    installed: &Path,
    receipt_path: &Path,
    bytes: Option<Vec<u8>>,
    mode: Option<u32>,
) -> crate::atoms::r#do::replace_process::Plan {
    crate::atoms::r#do::replace_process::Plan {
        successor: installed.to_path_buf(),
        argv: Vec::new(),
        guard_name: SELF_UPDATE_REEXEC_ENV.into(),
        guard_value: "1".into(),
        receipt_path: receipt_path.to_path_buf(),
        rollback_bytes: bytes,
        rollback_mode: mode,
        promoted_identity: None,
    }
}
pub(super) fn rollback_after_install(
    plan: &crate::atoms::r#do::replace_process::Plan,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    preflight_dir: &Path,
    signal: &str,
) -> String {
    let rollback = crate::tools::files::internal_rollback_installed(plan, invocation);
    let preserved = rollback.is_ok();
    let mut reported = match rollback {
        Ok(()) => signal.to_string(),
        Err(error) => format!("{signal}; engine-rollback-failed: {error}"),
    };
    if let Err(error) = mark_reexec_failure(preflight_dir, &reported) {
        reported = format!("{reported}; engine-red-receipt-failed: {error}");
    }
    if !preserved {
        let path = preflight_dir.join("run.json");
        if let Some(mut receipt) = crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &path)
            .or_else(|| crate::atoms::ask::raw_text(&path).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok())) {
            receipt["old_engine_preserved"] = json!(false);
            if let Err(error) = crate::receipts::write_sibling_receipt(&path, &receipt, crate::receipts::SiblingReceipt::Preflight) {
                reported = format!("{reported}; engine-rollback-red-receipt-failed: {error}");
            }
        }
    }
    reported
}
