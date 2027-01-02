use super::*;

pub(super) const SELF_UPDATE_REEXEC_ENV: &str = "HARMONIA_SELF_UPDATE_REEXEC";
pub(super) const SELF_UPDATE_REEXEC_RECORD_ENV: &str = "HARMONIA_SELF_UPDATE_REEXEC_RECORD";
pub(super) const SELF_UPDATE_ROLLBACK_ENV: &str = "HARMONIA_SELF_UPDATE_REEXEC_ROLLBACK";
pub(super) const SELF_UPDATE_REEXEC_GENERATION: u64 = 1;
const HANDOFF_RECORD: &str = "self-update-reexec.generation-1.json";
const HANDOFF_V1: &str = "harmonia.engine.self_update_reexec_handoff.v1";
const PRIOR_BINARY: &str = "prior-binary";
pub(super) const PRESS_CONTINUATION_ENV: &str = "HARMONIA_SELF_UPDATE_PRESS_CONTINUATION";
const PRESS_CONTINUATION_FILE: &str = "self-update-press.json";
pub(super) const PINNED_STAMP_ENGINE_UNSUPPORTED: &str = "pinned-stamp-engine-unsupported";

/// Probe the staged, authenticated successor before installing it. Running the
/// option's help does not receive the stamp, acquire the press lock, or apply.
pub(super) fn staged_engine_accepts_ring_pin(staged: &Path) -> bool {
    let Some(program) = staged.to_str() else { return false; };
    let help = crate::atoms::ask::read_only_command_with_timeout_and_limit(
        program, &["update".into(), "--help".into()], std::time::Duration::from_secs(5), 8192,
    );
    help.ok && help.stdout.lines().any(|line| {
        line.strip_prefix("Options: ").is_some_and(|options| {
            options.split_ascii_whitespace().any(|option| option == "--pin-stamp")
        })
    })
}

fn press_continuation_active() -> bool {
    self_update_reexec_guard_active() && env::var(PRESS_CONTINUATION_ENV).as_deref() == Ok("1")
}

pub(super) fn prepare_reexec_plan(
    rollback_plan: &crate::atoms::r#do::replace_process::Plan,
    handoff_path: &Path,
) -> Result<crate::atoms::r#do::replace_process::Plan, String> {
    let digest = crate::command_envelope::with_press_continuation(|press| {
        crate::atoms::attest::write_press_continuation(&handoff_path.with_file_name(PRESS_CONTINUATION_FILE), press)
    })?;
    let mut plan = rollback_plan.clone();
    plan.receipt_path = handoff_path.with_file_name("replace-process.json");
    plan.argv = crate::command_envelope::REEXEC_ARGV.map(str::to_owned).to_vec();
    plan.handoff_env.push((PRESS_CONTINUATION_ENV, "1".into()));
    plan.handoff_env.push((SELF_UPDATE_ROLLBACK_ENV, rollback_witness(rollback_plan, handoff_path, digest).to_string().into()));
    plan.handoff_env.push((SELF_UPDATE_REEXEC_RECORD_ENV, handoff_path.as_os_str().to_owned()));
    Ok(plan)
}

pub(crate) fn read_press_continuation(args: &[String]) -> Result<crate::command_envelope::PressContinuation, String> {
    use std::os::unix::fs::MetadataExt;
    if args != crate::command_envelope::REEXEC_ARGV || !press_continuation_active() {
        return Err("engine-reexec-continuation-argv-invalid".into());
    }
    let record = PathBuf::from(env::var_os(SELF_UPDATE_REEXEC_RECORD_ENV)
        .ok_or("engine-reexec-handoff-record-missing")?);
    let parent = record.parent().ok_or("engine-reexec-handoff-path-foreign")?;
    // Before using the continuation to select a dispatch, bind it to this
    // process and the already-held press. RenewSelf checks locality against
    // the effective receipt root under the inherited locks.
    let witness: RollbackWitness = serde_json::from_str(&env::var(SELF_UPDATE_ROLLBACK_ENV)
        .map_err(|_| "engine-reexec-rollback-witness-missing")?)
        .map_err(|_| "engine-reexec-rollback-witness-invalid")?;
    if witness.pid != std::process::id() || witness.preflight_dir != parent
        || parent.file_name() != Some(std::ffi::OsStr::new("engine-preflight"))
        || handoff_preflight_dir(parent, &record)? != parent
    {
        return Err("engine-reexec-continuation-path-foreign".into());
    }
    read_self_update_reexec_handoff(parent)?.ok_or("engine-reexec-handoff-required")?;
    let installed = engine_install_bin();
    if witness.installed != installed || !crate::atoms::ask::nofollow_metadata(&installed)
        .is_ok_and(|meta| Some((meta.dev(), meta.ino())) == witness.promoted_identity)
    {
        return Err("engine-reexec-continuation-witness-mismatch".into());
    }
    let path = parent.join(PRESS_CONTINUATION_FILE);
    let file = crate::atoms::ask::open_read_only_with_flags(&path, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .map_err(|error| format!("engine-reexec-continuation-open: {error}"))?;
    let metadata = file.metadata().map_err(|error| format!("engine-reexec-continuation-stat: {error}"))?;
    if !metadata.is_file() || metadata.mode() & 0o7777 != 0o600
        || metadata.uid() != crate::atoms::os::effective_uid()
    {
        return Err("engine-reexec-continuation-custody-invalid".into());
    }
    // The same generation-zero witness carries both the canonical preflight
    // directory and the exact cooked press, including its root and scope.
    let mut bytes = Vec::new();
    file.take(metadata.len().saturating_add(1)).read_to_end(&mut bytes)
        .map_err(|error| format!("engine-reexec-continuation-read: {error}"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if witness.continuation_sha256.as_deref() != Some(digest.as_str()) {
        return Err("engine-reexec-continuation-digest-mismatch".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "engine-reexec-continuation-invalid".into())
}
pub(super) const SELF_UPDATE_REEXEC_RUNNING_FINGERPRINT_MISSING: &str =
    "harmonia-self-update-reexec-running-fingerprint-missing";
pub(crate) fn self_update_reexec_guard_active() -> bool {
    env::var(SELF_UPDATE_REEXEC_ENV).as_deref() == Ok("1")
}

pub(crate) fn reexec_lock_handoff() -> crate::ReexecLockHandoff {
    use crate::ReexecLockHandoff;

    if self_update_reexec_guard_active() {
        ReexecLockHandoff::Required
    } else {
        ReexecLockHandoff::NotReexec
    }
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

#[derive(Debug, Clone, Serialize)]
pub(super) struct SelfUpdateReexec {
    pub(super) from_sha: String,
    pub(super) to_sha: String,
    pub(super) generation: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct SelfUpdateReexecHandoff {
    pub(super) schema: String,
    pub(super) to_sha: String,
    #[serde(default)]
    pub(super) generation: u64,
    #[serde(default)]
    pub(super) from_sha: String,
    #[serde(default)]
    pub(super) prior_head: Option<String>,
    #[serde(default)]
    pub(super) proof_battery_passed: bool,
    #[serde(default)]
    pub(super) promotion_changed: bool,
    #[serde(default)]
    pub(super) old_engine_preserved: bool,
    #[serde(default)]
    pub(super) bootstrap_order: String,
    #[serde(default)]
    pub(super) pre_sync_source_build: String,
    #[serde(default)]
    pub(super) backup: SelfUpdateBackupEvidence,
    #[serde(skip)]
    closure_proven: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct SelfUpdateBackupEvidence {
    pub(super) backed_up: bool,
    pub(super) path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    prior_sha256: Option<String>,
    pub(super) promotion_stdout: String,
}

fn backup_path_matches(preflight_dir: &Path, path: &Path, prior_sha256: Option<&str>) -> bool {
    let backups = preflight_dir.join("backups");
    path.as_os_str() == backups.join(PRIOR_BINARY).as_os_str() || prior_sha256
        .filter(|sha| is_lower_hex_sha256(sha))
        .is_some_and(|sha| path.as_os_str() == backups.join(format!("prior-binary.{}", &sha[..12])).as_os_str())
}

fn backup_name_matches(name: &str, prior_sha256: &str) -> bool {
    name == PRIOR_BINARY || (is_lower_hex_sha256(prior_sha256)
        && name.strip_prefix("prior-binary.") == Some(&prior_sha256[..12]))
}

#[derive(Deserialize)]
struct HandoffIdentity {
    schema: String,
    to_sha: String,
}

pub(super) fn write_self_update_reexec_handoff(
    preflight_dir: &Path,
    from_sha: &str,
    to_sha: &str,
    proof_battery_passed: bool,
    promote: &CmdResult,
    placement: Option<PromotionPlacement>,
    prior: Option<&crate::place_file::BinaryPreimage>,
) -> Result<PathBuf, String> {
    let placement = placement.ok_or("engine-reexec-promotion-receipt-unproven")?;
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
    let backup_path = prior.map_or_else(|| preflight_dir.join("backups/prior-binary"), |prior| prior.path.clone());
    let prior_sha256 = prior.map(|prior| prior.sha256.clone());
    if placement.backed_up != prior.is_some()
        || !backup_path_matches(preflight_dir, &backup_path, prior_sha256.as_deref())
    {
        return Err("engine-reexec-promotion-backup-unproven".into());
    }
    let handoff = SelfUpdateReexecHandoff {
        schema: HANDOFF_V1.into(),
        closure_proven: false,
        generation: SELF_UPDATE_REEXEC_GENERATION,
        from_sha: from_sha.to_owned(),
        to_sha: to_sha.to_owned(),
        prior_head: content_prior_head(),
        proof_battery_passed,
        promotion_changed: placement.changed,
        old_engine_preserved,
        bootstrap_order: bootstrap_order.to_owned(),
        pre_sync_source_build: pre_sync_source_build.to_owned(),
        backup: SelfUpdateBackupEvidence {
            backed_up: placement.backed_up,
            path: backup_path.display().to_string(),
            prior_sha256,
            promotion_stdout,
        },
    };
    let record_path = preflight_dir.join(HANDOFF_RECORD);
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
    let promotion_bytes = crate::atoms::ask::bytes(&promotion_source)
        .map_err(|error| format!("engine-reexec-promotion-receipt-read-failed: {error}"))?;
    let promotion: Value = serde_json::from_slice(&promotion_bytes)
        .map_err(|error| format!("engine-reexec-promotion-receipt-parse-failed: {error}"))?;
    if !placement.changed || !promotion_command_succeeded(&promotion)
        || promotion.get("promotion").and_then(decode_placement) != Some(placement)
    {
        return Err("engine-reexec-promotion-receipt-unproven".into());
    }
    crate::atoms::attest::write_receipt_bytes_atomic(
        &preflight_dir.join("promote-successor.generation-1.json"),
        &promotion_bytes,
    )
    .map_err(|error| format!("engine-reexec-promotion-receipt-preserve-failed: {error}"))?;
    crate::atoms::ask::canonicalize_path(&record_path)
        .map_err(|error| format!("engine-reexec-handoff-path-absolute-failed: {error}"))
}

fn promotion_command_succeeded(promotion: &Value) -> bool {
    promotion.get("schema").and_then(Value::as_str) == Some("harmonia.command_receipt.v1")
        && promotion.get("name").and_then(Value::as_str) == Some("promote-successor")
        && promotion.get("ok").and_then(Value::as_bool) == Some(true)
}

fn decode_placement(value: &Value) -> Option<PromotionPlacement> {
    serde_json::from_value(value.clone()).ok()
}

fn handoff_preflight_dir(preflight_dir: &Path, record_path: &Path) -> Result<PathBuf, String> {
    if !record_path.is_absolute()
        || record_path.file_name().and_then(|name| name.to_str())
            != Some(HANDOFF_RECORD)
    {
        return Err("engine-reexec-handoff-path-foreign".into());
    }
    let first = record_path.parent().ok_or("engine-reexec-handoff-path-foreign")?;
    if !crate::atoms::ask::canonicalize_path(first).is_ok_and(|path| path == first) {
        return Err("engine-reexec-handoff-path-foreign".into());
    }
    // The new preflight directory itself might not be writable. Its parent
    // still binds this invocation to the original run's receipt family.
    let parent = preflight_dir.parent().ok_or("engine-reexec-current-receipt-parent-missing")?;
    let parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    let current = crate::atoms::ask::canonicalize_path(parent)
        .map_err(|error| format!("engine-reexec-current-receipt-path-canonicalize-failed: {error}"))?
        .join(preflight_dir.file_name().ok_or("engine-reexec-current-receipt-name-missing")?);
    let rolling = first.file_name() == Some(std::ffi::OsStr::new("engine-preflight"))
        && first.file_name() == current.file_name()
        && first.parent().and_then(Path::parent).is_some()
        && first.parent().and_then(Path::parent) == current.parent().and_then(Path::parent);
    if first != current && !rolling {
        return Err("engine-reexec-handoff-path-foreign".into());
    }
    Ok(first.to_path_buf())
}

pub(super) fn read_self_update_reexec_handoff(
    preflight_dir: &Path,
) -> Result<Option<SelfUpdateReexecHandoff>, String> {
    if !self_update_reexec_guard_active() {
        return Ok(None);
    }
    let record_path = PathBuf::from(env::var_os(SELF_UPDATE_REEXEC_RECORD_ENV)
        .ok_or("engine-reexec-handoff-record-missing")?);
    let preflight_dir = handoff_preflight_dir(preflight_dir, &record_path)?;
    if !crate::atoms::ask::nofollow_metadata(&record_path).is_ok_and(|m| m.is_file()) {
        return Err("engine-reexec-handoff-record-not-regular".into());
    }
    let record = crate::atoms::attest::convergence_receipts::read_regular_json(&record_path)?
        .ok_or("engine-reexec-handoff-record-missing")?;
    let identity: HandoffIdentity = serde_json::from_value(record.clone())
        .map_err(|_| "engine-reexec-handoff-identity-invalid")?;
    if !is_lower_hex_sha256(&identity.to_sha) {
        return Err("engine-reexec-handoff-identity-invalid".into());
    }
    if install_bin_fingerprint(&engine_install_bin()).as_deref() != Some(identity.to_sha.as_str())
        || running_binary_fingerprint().as_deref() != Some(identity.to_sha.as_str())
    {
        return Err("engine-reexec-handoff-current-binary-mismatch".into());
    }
    let known_schema = identity.schema == HANDOFF_V1;
    let mut handoff = if known_schema {
        serde_json::from_value::<SelfUpdateReexecHandoff>(record.clone())
            .map_err(|_| "engine-reexec-handoff-evidence-invalid")?
    } else {
        // The wire layout outside the stable identity kernel is not ours to
        // interpret for unknown revisions. Never use it for rollback custody.
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| eprintln!("engine-reexec-warning: unrecognized handoff schema; running identity verified, backup retained"));
        serde_json::from_value(json!({"schema": identity.schema, "to_sha": identity.to_sha}))
            .map_err(|_| "engine-reexec-handoff-identity-invalid")?
    };
    if handoff.prior_head.as_deref().is_some_and(|head| !crate::atoms::git_artifact::is_lower_hex_sha(head)) {
        handoff.prior_head = None;
    }
    if !known_schema || ["generation", "from_sha", "proof_battery_passed", "promotion_changed",
        "old_engine_preserved", "bootstrap_order", "pre_sync_source_build", "backup"]
        .iter().any(|key| record.get(key).is_none())
        || ["backed_up", "path", "promotion_stdout"].iter().any(|key| record["backup"].get(key).is_none())
    {
        return Ok(Some(handoff));
    }
    if handoff.generation != SELF_UPDATE_REEXEC_GENERATION
        || !is_lower_hex_sha256(&handoff.from_sha)
        || handoff.from_sha == handoff.to_sha
        || !handoff.proof_battery_passed
        || !handoff.promotion_changed
        || (handoff.backup.backed_up && !handoff.old_engine_preserved)
        || handoff.bootstrap_order.is_empty()
        || handoff.pre_sync_source_build.is_empty()
        || !backup_path_matches(&preflight_dir, Path::new(&handoff.backup.path), handoff.backup.prior_sha256.as_deref())
    {
        return Err("engine-reexec-handoff-fields-invalid".into());
    }
    let promotion_path = preflight_dir.join("promote-successor.generation-1.json");
    let promotion: Value = serde_json::from_slice(
        &crate::atoms::ask::bytes(&promotion_path)
            .map_err(|error| format!("engine-reexec-first-promotion-read-failed: {error}"))?,
    )
    .map_err(|error| format!("engine-reexec-first-promotion-parse-failed: {error}"))?;
    if !promotion_command_succeeded(&promotion) {
        return Err("engine-reexec-first-promotion-unproven".into());
    }
    match promotion.get("promotion") {
        Some(value) => {
            // A present null or malformed field is not a legacy receipt.
            let expected = PromotionPlacement {
                changed: handoff.promotion_changed,
                backed_up: handoff.backup.backed_up,
            };
            if decode_placement(value) != Some(expected) {
                return Err("engine-reexec-first-promotion-unproven".into());
            }
        }
        None => {
            // Compatibility only: the predecessor can exec this binary using a
            // generation-one receipt from before structured placement existed.
            if !handoff.backup.promotion_stdout.contains("changed=true")
                || handoff.backup.promotion_stdout.contains("backed_up=true") != handoff.backup.backed_up
            {
                return Err("engine-reexec-handoff-fields-invalid".into());
            }
            let stdout = promotion.get("stdout").and_then(Value::as_str).unwrap_or("");
            if !stdout.contains("changed=true") || !stdout.contains("atomic placement") {
                return Err("engine-reexec-first-promotion-unproven".into());
            }
        }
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
    handoff.closure_proven = true;
    Ok(Some(handoff))
}

/// Called after the rolling press and its receipt marker close, under the press locks.
/// A later clean press can close an interrupted handoff only when the running
/// and installed binaries independently identify its promoted successor.
pub(crate) fn close_handoff_for_backup_retirement(preflight_dir: &Path, needs_handoff: bool) -> Result<bool, String> {
    use crate::atoms::attest::convergence_receipts::read_regular_json;

    let path = preflight_dir.join(HANDOFF_RECORD);
    let record = read_regular_json(&path)?;
    if !self_update_reexec_guard_active() {
        if env::var_os(SELF_UPDATE_REEXEC_ENV).is_some()
            || env::var_os(SELF_UPDATE_REEXEC_RECORD_ENV).is_some()
            || env::var_os(SELF_UPDATE_ROLLBACK_ENV).is_some()
            || env::var_os(PRESS_CONTINUATION_ENV).is_some()
        {
            return Ok(false);
        }
        let Some(mut record) = record else {
            // A sibling did not take part in this press; it needs its own evidence.
            return Ok(!needs_handoff && read_regular_json(&preflight_dir.join("replace-process.json"))?.is_none());
        };
        let to_sha = record["to_sha"].as_str().filter(|sha| is_lower_hex_sha256(sha));
        if record["schema"].as_str() != Some(HANDOFF_V1)
            || record["generation"].as_u64() != Some(SELF_UPDATE_REEXEC_GENERATION)
            || to_sha.is_none()
            || install_bin_fingerprint(&engine_install_bin()).as_deref() != to_sha
            || running_binary_fingerprint().as_deref() != to_sha
        {
            return Ok(false);
        }
        // The caller proved convergence and holds the press locks.
        // Do not treat identity as authority for a foreign
        // preimage, or write a closure marker while recovery is outstanding.
        if record["whole_press_closed"].as_bool() != Some(true) {
            if !record["backup"]["path"].as_str().is_some_and(|backup| {
                backup_path_matches(preflight_dir, Path::new(backup), record["backup"]["prior_sha256"].as_str())
            }) || crate::ledger::rollback_read()?.is_some() {
                return Ok(false);
            }
            record["whole_press_closed"] = json!(true);
            crate::atoms::attest::write_json_atomic(&path, &record)?;
        }
        return Ok(true);
    }

    let Some(mut record) = record else { return Ok(false); };
    let absolute = crate::atoms::ask::canonicalize_path(preflight_dir)
        .map_err(|error| error.to_string())?.join(HANDOFF_RECORD);
    if env::var_os(SELF_UPDATE_REEXEC_RECORD_ENV).as_deref() != Some(absolute.as_os_str()) {
        return Ok(false);
    }
    let Some(handoff) = read_self_update_reexec_handoff(preflight_dir)? else { return Ok(false); };
    if !handoff.closure_proven { return Ok(false); }
    let preflight = crate::receipts::sibling_receipt(
        crate::receipts::SiblingReceipt::Preflight, &preflight_dir.join("run.json"),
    );
    if !preflight.is_some_and(|receipt| {
        crate::receipts::is_current_run_receipt(&receipt)
            && receipt["ok"].as_bool() == Some(true)
            && receipt["old_engine_preserved"].as_bool() == Some(true)
            && receipt["reexec"]["generation"].as_u64() == Some(handoff.generation)
            && receipt["reexec"]["from_sha"].as_str() == Some(handoff.from_sha.as_str())
            && receipt["reexec"]["to_sha"].as_str() == Some(handoff.to_sha.as_str())
    }) {
        return Ok(false);
    }
    record["whole_press_closed"] = json!(true);
    crate::atoms::attest::write_json_atomic(&path, &record)?;
    Ok(true)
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

pub(super) fn mark_reexec_failure(
    preflight_dir: &Path,
    signal: &str,
    replace_rollback_failed: bool,
) -> Result<(), String> {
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
    if let Some(receipt) = receipt.as_object_mut() {
        receipt.remove("artifact_failure");
    }
    if replace_rollback_failed {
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
        "from_sha": is_lower_hex_sha256(&handoff.from_sha).then_some(&handoff.from_sha),
        "to_sha": handoff.to_sha,
        "generation": SELF_UPDATE_REEXEC_GENERATION
    });
    if !handoff.closure_proven {
        receipt["reexec"]["handoff_evidence"] = json!("identity-only");
        return crate::receipts::write_sibling_receipt(&path, &receipt, crate::receipts::SiblingReceipt::Preflight);
    }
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
    rollback: Option<crate::place_file::BinaryPreimage>,
) -> crate::atoms::r#do::replace_process::Plan {
    crate::atoms::r#do::replace_process::Plan {
        successor: installed.to_path_buf(),
        argv: Vec::new(),
        guard_name: SELF_UPDATE_REEXEC_ENV.into(),
        guard_value: "1".into(),
        receipt_path: receipt_path.to_path_buf(),
        rollback,
        promoted_identity: None,
        handoff_env: Vec::new(),
    }
}
#[derive(Serialize, Deserialize)]
struct RollbackWitness {
    pid: u32,
    preflight_dir: PathBuf,
    installed: PathBuf,
    promoted_identity: Option<(u64, u64)>,
    prior_sha256: Option<String>,
    prior_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_backup_name: Option<String>,
    // The previous reader used the full path; keep it during binary handoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_path: Option<PathBuf>,
    #[serde(default)]
    continuation_sha256: Option<String>,
}

// Bound to the generation-zero preimage, not to the running digest (which
// can differ from what was installed) or a receipt that generation one rejects.
fn rollback_witness(plan: &crate::atoms::r#do::replace_process::Plan, handoff_path: &Path, digest: String) -> Value {
    json!(RollbackWitness {
        pid: std::process::id(),
        preflight_dir: handoff_path.parent().unwrap_or(Path::new("")).to_path_buf(),
        installed: plan.successor.clone(),
        promoted_identity: plan.promoted_identity,
        prior_sha256: plan.rollback.as_ref().map(|prior| prior.sha256.clone()),
        prior_mode: plan.rollback.as_ref().map(|prior| prior.mode),
        prior_backup_name: plan.rollback.as_ref().and_then(|prior| prior.path.file_name()?.to_str()).map(str::to_owned),
        prior_path: plan.rollback.as_ref().map(|prior| prior.path.clone()),
        continuation_sha256: Some(digest),
    })
}

// A generation-zero engine built before lock carriage can still enter this
// binary. Its existing record carries the running SHA (not the installed
// preimage SHA), so recovery is safe only if the backup actually matches it.
fn legacy_rollback_witness(preflight_dir: &Path, installed: &Path) -> Result<RollbackWitness, String> {
    let record = PathBuf::from(env::var_os(SELF_UPDATE_REEXEC_RECORD_ENV)
        .ok_or("engine-reexec-rollback-witness-missing")?);
    let first = handoff_preflight_dir(preflight_dir, &record)?;
    let handoff: SelfUpdateReexecHandoff = serde_json::from_value(
        crate::atoms::attest::convergence_receipts::read_regular_json(&record)?
            .ok_or("engine-reexec-rollback-witness-missing")?,
    ).map_err(|error| format!("engine-reexec-rollback-witness-invalid: {error}"))?;
    let replace: crate::atoms::r#do::replace_process::Receipt = serde_json::from_value(
        crate::atoms::attest::convergence_receipts::read_regular_json(&first.join("replace-process.json"))?
            .ok_or("engine-reexec-rollback-replace-witness-missing")?,
    ).map_err(|error| format!("engine-reexec-rollback-replace-witness-invalid: {error}"))?;
    if handoff.schema != "harmonia.engine.self_update_reexec_handoff.v1"
        || handoff.generation != SELF_UPDATE_REEXEC_GENERATION
        || !handoff.backup.backed_up || handoff.from_sha == handoff.to_sha
        || replace.schema != "harmonia.replace-process.v1"
        || replace.guard_name != SELF_UPDATE_REEXEC_ENV || replace.guard_value != "1"
        || !replace.synced || replace.proof || Path::new(&replace.successor) != installed
    {
        return Err("engine-reexec-rollback-witness-foreign".into());
    }
    let prior_sha256 = handoff.backup.prior_sha256.unwrap_or(handoff.from_sha);
    let prior_path = if handoff.backup.path.is_empty() {
        first.join("backups/prior-binary")
    } else {
        PathBuf::from(handoff.backup.path)
    };
    if !backup_path_matches(&first, &prior_path, Some(&prior_sha256)) {
        return Err("engine-reexec-rollback-witness-foreign".into());
    }
    Ok(RollbackWitness {
        pid: std::process::id(), preflight_dir: first, installed: installed.to_owned(),
        promoted_identity: Some((replace.successor_dev, replace.successor_ino)),
        prior_sha256: Some(prior_sha256), prior_mode: None, prior_backup_name: None,
        prior_path: Some(prior_path), continuation_sha256: None,
    })
}

fn restore_generation_one(
    preflight_dir: &Path,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;

    let installed = engine_install_bin();
    let witness = match env::var(SELF_UPDATE_ROLLBACK_ENV) {
        Ok(raw) => serde_json::from_str::<RollbackWitness>(&raw)
            .map_err(|error| format!("engine-reexec-rollback-witness-invalid: {error}"))?,
        Err(env::VarError::NotPresent) => legacy_rollback_witness(preflight_dir, &installed)?,
        Err(error) => return Err(format!("engine-reexec-rollback-witness-invalid: {error}")),
    };
    if witness.pid != std::process::id() || witness.installed != installed {
        return Err("engine-reexec-rollback-witness-foreign".into());
    }
    let first = handoff_preflight_dir(preflight_dir, &witness.preflight_dir.join("self-update-reexec.generation-1.json"))?;
    let prior_sha = witness.prior_sha256.as_deref().filter(|sha| is_lower_hex_sha256(sha))
        .ok_or("engine-reexec-prior-binary-preimage-unavailable")?;
    let backups = first.join("backups");
    if !crate::atoms::ask::nofollow_metadata(&backups).is_ok_and(|metadata| metadata.is_dir()) {
        return Err("engine-reexec-prior-binary-backups-directory-invalid".into());
    }
    let foreign = "engine-reexec-rollback-witness-foreign";
    let backup = match (witness.prior_backup_name.as_deref(), witness.prior_path) {
        (Some(name), legacy_path) if backup_name_matches(name, prior_sha) => {
            let backup = backups.join(name);
            if legacy_path.is_some_and(|path| path.as_os_str() != backup.as_os_str()) {
                return Err(foreign.into());
            }
            backup
        }
        (None, Some(path)) if backup_path_matches(&first, &path, Some(prior_sha)) => path,
        (None, None) => backups.join(PRIOR_BINARY),
        _ => return Err(foreign.into()),
    };
    let metadata = crate::atoms::ask::nofollow_metadata(&backup)
        .map_err(|error| format!("engine-reexec-prior-binary-stat-failed: {error}"))?;
    if !metadata.is_file() {
        return Err("engine-reexec-prior-binary-not-regular".into());
    }
    let mode = witness.prior_mode.unwrap_or_else(|| metadata.mode()) & 0o7777;
    let mut plan = rollback_process_plan(&installed, &first.join("replace-process.json"), Some(crate::place_file::BinaryPreimage {
        path: backup, sha256: prior_sha.to_owned(), mode,
    }));
    plan.promoted_identity = witness.promoted_identity;
    crate::tools::files::internal_rollback_installed(&plan, invocation)?;
    if install_bin_fingerprint(&installed).as_deref() != Some(prior_sha)
        || !crate::atoms::ask::nofollow_metadata(&installed).is_ok_and(|m| m.is_file() && m.mode() & 0o7777 == mode)
    {
        return Err("engine-reexec-rollback-readback-mismatch".into());
    }
    Ok(first)
}

pub(super) fn refuse_generation_one(
    preflight_dir: &Path,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    signal: &str,
) -> String {
    match restore_generation_one(preflight_dir, invocation) {
        Ok(first) => {
            let signal = format!("{signal}; engine-prior-binary-restored");
            match mark_reexec_failure(&first, &signal, false) {
                Ok(()) => signal,
                Err(error) => format!("{signal}; engine-red-receipt-failed: {error}"),
            }
        }
        Err(error) => format!("{signal}; engine-rollback-failed: {error}"),
    }
}

pub(super) struct InstallRollbackReport {
    pub(super) signal: String,
    pub(super) failed: bool,
}

impl From<crate::atoms::r#do::replace_process::ReplaceProcessFailure> for InstallRollbackReport {
    fn from(error: crate::atoms::r#do::replace_process::ReplaceProcessFailure) -> Self {
        Self { signal: error.to_string(), failed: error.rollback_failed() }
    }
}

pub(super) fn rollback_after_install(
    plan: &crate::atoms::r#do::replace_process::Plan,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    preflight_dir: &Path,
    signal: &str,
) -> InstallRollbackReport {
    let rollback = if plan.promoted_identity.is_some() {
        crate::tools::files::internal_rollback_installed(plan, invocation)
    } else {
        Ok(()) // No replacement was committed; there is nothing to restore.
    };
    let preserved = rollback.is_ok();
    let mut reported = match rollback {
        Ok(()) => signal.to_string(),
        Err(error) => format!("{signal}; engine-rollback-failed: {error}"),
    };
    if let Err(error) = mark_reexec_failure(preflight_dir, &reported, false) {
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
    InstallRollbackReport { signal: reported, failed: !preserved }
}
