use super::*;
use crate::atoms::r#do::replace_process::ReplaceProcessFailure;
use std::os::unix::fs::MetadataExt;

pub(super) fn read_install_preimage(path: &Path) -> Result<(Option<Vec<u8>>, Option<u32>), String> {
    let metadata = match crate::atoms::ask::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((None, None)),
        Err(error) => return Err(format!("engine-install-preimage-metadata-failed: {error}")),
    };
    let bytes =
        crate::atoms::ask::bytes(path).map_err(|error| format!("engine-install-preimage-read-failed: {error}"))?;
    Ok((Some(bytes), Some(metadata.permissions().mode())))
}

pub(super) fn stage_signal(stage: &str) -> String {
    format!("engine-{stage}-failed")
}

pub(super) fn profile_index_from(module_root: Option<&Path>) -> PathBuf {
    module_root
        .and_then(Path::parent)
        .map(|profile_root| profile_root.join("index.json"))
        .unwrap_or_else(|| PathBuf::from("profiles/homeconsole/index.json"))
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct PromotionPlacement {
    pub(super) changed: bool,
    pub(super) backed_up: bool,
}

struct PromotionResult {
    command: CmdResult,
    placement: Option<PromotionPlacement>,
}

impl PromotionResult {
    fn unobserved(command: CmdResult) -> Self {
        Self { command, placement: None }
    }

    fn observed(&self) -> Option<PromotionPlacement> {
        self.placement.filter(|_| self.command.ok)
    }

    fn write_receipt(&self, preflight_dir: &Path) -> Result<(), String> {
        let name = "promote-successor";
        let mut receipt = crate::receipts::command_receipt(name, &self.command);
        receipt["promotion"] = json!(self.placement);
        write_json(&preflight_dir.join(format!("{name}.json")), &receipt)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum EngineArtifactFailure {
    CandidatesExhausted { candidate_count: usize },
}

impl EngineArtifactFailure {
    pub(crate) fn signal(self) -> String {
        match self {
            Self::CandidatesExhausted { candidate_count } => {
                format!("engine-artifact-candidates-exhausted count={candidate_count}")
            }
        }
    }
}

#[derive(Default)]
pub(super) struct PreflightEvidence<'a> {
    proof_battery_observed: bool,
    promotion: Option<PromotionPlacement>,
    reexec: Option<&'a SelfUpdateReexec>,
    artifact_failure: Option<EngineArtifactFailure>,
    rollback_failed: bool,
}

pub(crate) fn promote_staged_binary(
    staged: &Path,
    install_bin: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    receipt_dir: &Path,
) -> Result<CmdResult, String> {
    promote_staged_binary_with_identity(staged, install_bin, apply, invocation, receipt_dir, &mut None)
        .map(|result| result.command)
}

fn promote_staged_binary_with_identity(
    staged: &Path,
    install_bin: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    receipt_dir: &Path,
    promoted_identity: &mut Option<(u64, u64)>,
) -> Result<PromotionResult, String> {
    if !crate::atoms::ask::exists(staged) {
        return Ok(PromotionResult::unobserved(CmdResult {
            ok: false,
            code: -1,
            stdout: String::new(),
            stderr: format!("staged-binary-missing {}", staged.display()),
        }));
    }
    if !apply {
        return Ok(PromotionResult::unobserved(CmdResult {
            ok: true,
            code: 0,
            stdout: format!(
                "planned atomic placement {} -> {}",
                staged.display(),
                install_bin.display()
            ),
            stderr: String::new(),
        }));
    }
    let bytes = crate::atoms::ask::bytes(staged)
        .map_err(|e| format!("staged-binary-read-failed {}: {e}", staged.display()))?;
    let prior_identity = crate::atoms::ask::nofollow_metadata(install_bin).ok().map(|m| (m.dev(), m.ino()));
    let placed = crate::place_file::execute(crate::place_file::PlaceFileRequest {
        path: install_bin,
        declared_bytes: &bytes,
        mode: Some(0o755),
        ownership: crate::place_file::DeclaredOwnership {
            uid: None,
            gid: None,
        },
        backup: crate::place_file::BackupPolicy::To(&receipt_dir.join("backups/prior-binary")),
        invocation,
        pre_write_validator: None,
    })?;
    if placed.receipt.ok && placed.movement.changed() {
        *promoted_identity = crate::atoms::ask::nofollow_metadata(install_bin).ok()
            .filter(|m| m.is_file() && !m.file_type().is_symlink())
            .map(|m| (m.dev(), m.ino()))
            .filter(|identity| Some(*identity) != prior_identity);
    }
    if !placed.receipt.ok || placed.movement.changed() {
        crate::atoms::attest::attest(&receipt_dir.join("harmonia"), &placed.receipt, &[], placed.movement.changed())?;
    }
    let placement = PromotionPlacement {
        changed: placed.movement.changed(),
        backed_up: placed.movement.backed_up.is_some(),
    };
    Ok(PromotionResult {
        command: CmdResult {
            ok: placed.receipt.ok,
            code: if placed.receipt.ok { 0 } else { -1 },
            stdout: format!(
                "atomic placement {} -> {} changed={} backed_up={}",
                staged.display(),
                install_bin.display(),
                placement.changed,
                placement.backed_up,
            ),
            stderr: String::new(),
        },
        placement: Some(placement),
    })
}

pub(super) fn observe_engine_interactable() -> &'static str {
    match crate::ledger::has_proposal_kind("engine-replacement") {
        Ok(true) => "present",
        Ok(false) => "absent",
        Err(_) => "not-observed",
    }
}

pub(super) fn observe_profile_runtime_module(module_root: Option<&Path>) -> &'static str {
    match crate::bands::stage_profile::load_profile(&profile_index_from(module_root)) {
        Ok(profile) if profile.modules.iter().any(|module| module == "harmonia-runtime") => {
            "present"
        }
        Ok(_) => "absent",
        Err(_) => "not-observed",
    }
}

pub(super) fn emit_preflight_receipt(
    module_root: Option<&Path>,
    preflight_dir: &Path,
    component: &str,
    engine_component_ignored: Option<&str>,
    source_head: Option<&str>,
    staged_sha: Option<&str>,
    installed_sha: Option<&str>,
    ok: bool,
    apply: bool,
    changed: bool,
    first_missing_signal: &str,
    operation_count: usize,
    staged_build_identity: Option<&BuildEnvironmentIdentity>,
    evidence: PreflightEvidence<'_>,
) -> Result<(), String> {
    let PreflightEvidence { proof_battery_observed, promotion, reexec, artifact_failure, rollback_failed } = evidence;
    let content_path = preflight_dir.join("content-seat.json");
    let content_seat = crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::ContentSeat, &content_path)
        .or_else(|| crate::atoms::ask::raw_text(&content_path).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()));
    let run_path = preflight_dir.join("run.json");
    let previous_preservation = crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &run_path)
        .or_else(|| crate::atoms::ask::raw_text(&run_path).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()))
        .and_then(|receipt| receipt.get("old_engine_preserved").and_then(Value::as_bool))
        .unwrap_or(true);
    let old_engine_preserved = previous_preservation && installed_sha.is_some() && !rollback_failed;
    let content_seat_is_fresh = source_head.is_some()
        && content_seat.as_ref().is_some_and(|seat| {
            seat.get("observed").and_then(Value::as_bool) == Some(true)
                && seat.get("expected_head").and_then(Value::as_str) == source_head
        });
    let fresh_content_signal = content_seat.as_ref().and_then(|seat| {
        if !content_seat_is_fresh {
            return None;
        }
        seat.get("first_missing_signal")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                (seat.get("matches").and_then(Value::as_bool) == Some(true)
                    && seat.get("observed_head").and_then(Value::as_str) == source_head)
                    .then(|| "paired".to_string())
            })
    });
    let promotion_changed = promotion.map(|placement| placement.changed);
    let reexec_observed = reexec.is_some_and(|receipt| {
        !receipt.from_sha.is_empty()
            && !receipt.to_sha.is_empty()
            && receipt.from_sha != receipt.to_sha
            && receipt.generation == SELF_UPDATE_REEXEC_GENERATION
    });
    let proven_engine_change = ok
        && apply
        && proof_battery_observed
        && promotion_changed == Some(true)
        && staged_sha.is_some()
        && staged_sha == installed_sha
        && reexec_observed;
    let proven_no_engine_change = ok
        && apply
        && proof_battery_observed
        && promotion_changed == Some(false)
        && staged_sha.is_some()
        && staged_sha == installed_sha;
    let successor_promotion = if proven_engine_change {
        "explain+validate-ladder+plan-run"
    } else if proven_no_engine_change {
        "no-engine-change"
    } else {
        "not-proven"
    };
    let content_head = match fresh_content_signal.as_deref() {
        Some("paired") => "paired",
        Some(signal) => signal,
        None => "unobserved",
    };
    let presses_per_engine_change = if proven_engine_change {
        json!(1)
    } else if proven_no_engine_change {
        json!(0)
    } else {
        Value::Null
    };
    let profile_runtime_module = observe_profile_runtime_module(module_root);
    let engine_interactable = observe_engine_interactable();
    let pre_sync_source_build = if staged_build_identity.is_some() && apply {
        "present"
    } else if staged_sha.is_some() && staged_build_identity.is_none() {
        "absent"
    } else {
        "not-observed"
    };
    let mut receipt = json!({
            "schema": PREFLIGHT_SCHEMA,
            "ok": ok,
            "apply": apply,
            "changed": changed,
            "stage": if ok && apply {
                "complete"
            } else if ok {
                "planned"
            } else {
                first_missing_signal
            },
            "first_missing_signal": first_missing_signal,
            "operation_count": operation_count,
            "source_authority": "appliance-config-sources",
            "compiled_component": component,
            "engine_component_ignored": engine_component_ignored,
            "build_root": engine_source_root().display().to_string(),
            "install_bin": engine_install_bin().display().to_string(),
            "source_head": source_head.unwrap_or("unknown"),
            "content_head_observed": if content_seat_is_fresh {
                content_seat
                    .as_ref()
                    .and_then(|seat| seat.get("observed_head"))
                    .cloned()
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            },
            "content_head_matches": if content_seat_is_fresh {
                content_seat
                    .as_ref()
                    .and_then(|seat| seat.get("matches"))
                    .cloned()
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            },
            "content_seat_failure": if content_seat_is_fresh {
                content_seat
                    .as_ref()
                    .and_then(|seat| seat.get("first_missing_signal"))
                    .cloned()
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            },
            "staged_sha256": staged_sha,
            "installed_sha256": installed_sha,
            "staged_build_identity": staged_build_identity.and_then(|identity| identity.env_sha.as_deref().zip(source_head).map(|(env_sha, source_sha)| json!({"source_sha": source_sha, "env_sha": env_sha}))),
            "reexec": reexec,
            "git_bearer": "owner",
            "failure_mode": if old_engine_preserved {
                "honest-staleness"
            } else {
                "old-engine-not-preserved"
            },
            "artifact_ratchet": "version+sha-lock",
            "engine_lane": null,
            "resolved_tag": null,
            "blocked_target": null,
            "engine_release_candidates": [],
            "nudge": if operation_count > 0 { "evidence" } else { "not-observed" },
            "bless": if apply { "the-apply-press" } else { "not-pressed" },
            "bootstrap_order": if ok && apply { "unproven" } else { "incomplete" },
            "pre_sync_source_build": pre_sync_source_build,
            "successor_promoted_only_after": successor_promotion,
            "engine_interactable": engine_interactable,
            "presses_per_engine_change": presses_per_engine_change,
            "engine_content_head": content_head,
            // Public 95d60bc removed the sidecar gate structurally; no gate remains to observe.
            "retired_sidecar_gate": "absent",
            "profile_runtime_module": profile_runtime_module,
            "old_engine_preserved": old_engine_preserved,
        });
    if let Some(failure) = artifact_failure {
        receipt["artifact_failure"] = json!(failure);
    }
    crate::receipts::write_sibling_receipt(
        &preflight_dir.join("run.json"),
        &receipt,
        crate::receipts::SiblingReceipt::Preflight,
    )
}

pub(super) fn update_engine_preflight_contract(
    preflight_dir: &Path,
    lane: Option<&str>,
    resolved_tag: Option<&str>,
    blocked_target: Option<&str>,
) -> Result<(), String> {
    let path = preflight_dir.join("run.json");
    let mut receipt: Value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &path) {
        Some(receipt) => receipt,
        None => serde_json::from_str(&crate::atoms::ask::raw_text(&path)
            .map_err(|error| format!("engine-preflight-receipt-read-failed: {error}"))?)
            .map_err(|error| format!("engine-preflight-receipt-parse-failed: {error}"))?,
    };
    receipt["engine_lane"] = lane.map_or(Value::Null, |value| json!(value));
    receipt["resolved_tag"] = resolved_tag.map_or(Value::Null, |value| json!(value));
    if lane == Some("source") {
        let component = receipt["compiled_component"].as_str().unwrap_or(crate::COMPILED_COMPONENT);
        let observation = crate::atoms::ask::collective_stamp::current_with_fire_seal();
        let selection = if observation.seal_target(component).is_some() {
            "safe-seal"
        } else if observation.fire_seal.is_none() && observation.stamp_target(component).is_some() {
            "safe-stamp"
        } else if observation.member_mode(component) == "safe" {
            "safe-blocked"
        } else {
            "developer-main"
        };
        receipt["source_selection_policy"] = json!(selection);
    }
    receipt["blocked_target"] = blocked_target.map_or(Value::Null, |value| json!(value));
    crate::receipts::write_sibling_receipt(&path, &receipt, crate::receipts::SiblingReceipt::Preflight)
}

pub(super) fn update_engine_release_candidate_receipts(
    preflight_dir: &Path,
    candidates: &[Value],
) -> Result<(), String> {
    let path = preflight_dir.join("run.json");
    let mut receipt: Value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &path) {
        Some(receipt) => receipt,
        None => serde_json::from_str(&crate::atoms::ask::raw_text(&path)
            .map_err(|error| format!("engine-preflight-receipt-read-failed: {error}"))?)
            .map_err(|error| format!("engine-preflight-receipt-parse-failed: {error}"))?,
    };
    receipt["engine_release_candidates"] = json!(candidates);
    crate::receipts::write_sibling_receipt(&path, &receipt, crate::receipts::SiblingReceipt::Preflight)
}

pub(super) fn failed_execution(signal: &str) -> ModuleExecution {
    ModuleExecution::failed(signal)
}

pub(super) fn forward_preflight_receipt(
    ok: bool,
    apply: bool,
    changed: bool,
    first_missing_signal: &str,
    component: &str,
    engine_component_ignored: Option<&str>,
) {
    if ok && !changed {
        return;
    }
    let outcome = if ok { "changed" } else { "failed" };
    let mode = if apply { "apply" } else { "plan" };
    let mutation = if changed { "changed" } else { "none" };
    let ignored_component_line =
        match ignored_engine_component_receipt_line(engine_component_ignored) {
            line if line.is_empty() => line,
            line => format!(" {line}"),
        };
    crate::hyalos::forward_bounded_receipt(
        "harmonia.renew_self.preflight",
        &format!(
            "child=engine-preflight outcome={outcome} mode={mode} changed={changed} first_missing_signal={first_missing_signal}{ignored_component_line}"
        ),
        Some(json!({
            "schema": PREFLIGHT_SCHEMA,
            "child": "engine-preflight",
            "outcome": outcome,
            "mode": mode,
            "mutation": mutation,
            "ok": ok,
            "apply": apply,
            "changed": changed,
            "first_missing_signal": first_missing_signal,
            "compiled_component": component,
            "engine_component_ignored": engine_component_ignored,
        })),
        Some(ok),
        None,
    );
}

pub(super) fn post_stage_preflight(
    module_root: Option<&Path>,
    preflight_dir: &Path,
    install_bin: &Path,
    staged: &Path,
    install_before: Option<String>,
    component: String,
    engine_component_ignored: Option<String>,
    source_head: Option<String>,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    lane: Option<String>,
    resolved_sha: Option<&str>,
    blocked_target: Option<String>,
    mut operation_count: usize,
    mut changed: bool,
    first_missing_signal: String,
    mut artifact_failure: Option<EngineArtifactFailure>,
    mut staged_sha: Option<String>,
    staged_build_identity: Option<BuildEnvironmentIdentity>,
    stage_command: Option<&CmdResult>,
    possession_command: Option<&CmdResult>,
    mut exec: impl FnMut(
        &crate::atoms::r#do::replace_process::Plan,
        crate::atoms::comparison::ActionAuthorization,
        crate::atoms::r#do::InvocationKey,
    ) -> Result<(), ReplaceProcessFailure>,
) -> Result<ModuleExecution, String> {
    let mut first_missing_signal = first_missing_signal;
    let handoff = if self_update_reexec_guard_active() {
        match read_self_update_reexec_handoff(preflight_dir) {
            Ok(handoff) => handoff,
            Err(error) => {
                first_missing_signal = error;
                artifact_failure = None;
                None
            }
        }
    } else {
        None
    };
    let mut promote = PromotionResult::unobserved(CmdResult {
        ok: true,
        code: 0,
        stdout: "promotion skipped before successful proof".into(),
        stderr: String::new(),
    });
    let mut reexec = None;
    let mut proof_battery_observed = false;
    let mut rollback_failed = false;
    if first_missing_signal == "none" && apply {
        let staged_digest = match staged_sha.as_deref() {
            Some(digest) => Some(digest.to_string()),
            None => match sha256_file(&staged) {
                Ok(digest) => {
                    staged_sha = Some(digest.clone());
                    Some(digest)
                }
                Err(error) => {
                    first_missing_signal = format!("engine-staged-digest-failed: {error}");
                    None
                }
            },
        };
        if let Some(staged_digest) = staged_digest {
            let proof =
                crate::check_health::proof_battery(&crate::check_health::ProofBatteryRequest {
                    receipt_dir: &preflight_dir,
                    staged: &staged,
                    module_root,
                    profile_index: &profile_index_from(module_root),
                    apply,
                })?;
            operation_count += proof.2;
            if !proof.0 {
                first_missing_signal = proof
                    .1
                    .unwrap_or_else(|| "engine-proof-battery-failed".to_string());
            } else {
                let (rollback_bytes, rollback_mode) = match read_install_preimage(&install_bin) {
                    Ok(preimage) => preimage,
                    Err(error) => {
                        first_missing_signal = error;
                        (None, None)
                    }
                };
                if first_missing_signal == "none"
                    && self_update_reexec_guard_active()
                    && install_before.as_deref() != Some(staged_digest.as_str())
                {
                    first_missing_signal = "engine-reexec-guard-installed-digest-mismatch".into();
                }
                if first_missing_signal == "none" {
                    let mut rollback_plan = rollback_process_plan(
                        &install_bin,
                        &preflight_dir.join("replace-process.json"),
                        rollback_bytes.clone(),
                        rollback_mode,
                    );
                    let mut rollback_done = false;
                    promote = match promote_staged_binary_with_identity(
                        &staged,
                        &install_bin,
                        true,
                        invocation,
                        &preflight_dir,
                        &mut rollback_plan.promoted_identity,
                    ) {
                        Ok(result) => result,
                        Err(error) => {
                            rollback_done = true;
                            InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                &rollback_plan,
                                invocation,
                                &preflight_dir,
                                &format!("engine-promotion-failed: {error}"),
                            );
                            PromotionResult::unobserved(CmdResult {
                                ok: false,
                                code: -1,
                                stdout: String::new(),
                                stderr: error,
                            })
                        }
                    };
                    operation_count += 1;
                    if !promote.command.ok {
                        if !rollback_done {
                            InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                &rollback_plan,
                                invocation,
                                &preflight_dir,
                                &format!("engine-promotion-failed: {}", promote.command.stderr),
                            );
                        }
                        changed = false;
                    } else {
                        let promoted = crate::atoms::ask::nofollow_metadata(install_bin).ok()
                            .filter(|m| m.is_file() && !m.file_type().is_symlink())
                            .map(|m| (m.dev(), m.ino()));
                        let installed_digest = install_bin_fingerprint(&install_bin);
                        if promote.observed().is_some_and(|placement| placement.changed) && promoted.is_none() {
                            InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                &rollback_plan, invocation, &preflight_dir,
                                "engine-promoted-identity-unavailable",
                            );
                            changed = false;
                        } else if installed_digest.as_deref() != Some(staged_digest.as_str()) {
                            InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                &rollback_plan,
                                invocation,
                                &preflight_dir,
                                "engine-installed-digest-mismatch",
                            );
                            changed = false;
                        } else {
                            proof_battery_observed = true;
                            let changed_now =
                                install_before.as_deref() != installed_digest.as_deref();
                            changed |= changed_now;
                            let running_digest = running_binary_fingerprint();
                            let guard_active = self_update_reexec_guard_active();
                            if guard_active
                                && running_digest.as_deref() != installed_digest.as_deref()
                            {
                                // A generation-one refusal uses the original
                                // press's backup, not this pass's local preimage.
                                first_missing_signal = "engine-reexec-guard-running-digest-mismatch".into();
                            } else if running_digest.is_none() {
                                InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                    &rollback_plan,
                                invocation,
                                    &preflight_dir,
                                    SELF_UPDATE_REEXEC_RUNNING_FINGERPRINT_MISSING,
                                );
                            } else if should_self_update_reexec(
                                changed_now
                                    || running_digest.as_deref() != installed_digest.as_deref(),
                                running_digest.clone(),
                                installed_digest.clone(),
                            ) {
                                let from_sha = running_digest.unwrap_or_default();
                                let to_sha = installed_digest.clone().unwrap_or_default();
                                let proof = self_update_reexec_receipt(
                                    true,
                                    Some(from_sha.clone()),
                                    Some(to_sha.clone()),
                                );
                                reexec = proof;
                                if let Err(error) = promote.write_receipt(preflight_dir) {
                                    InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                        &rollback_plan,
                                        invocation,
                                        &preflight_dir,
                                        &format!("engine-promote-receipt-failed: {error}"),
                                    );
                                    reexec = None;
                                } else if let Err(error) = emit_preflight_receipt(
                                    module_root,
                                    &preflight_dir,
                                    &component,
                                    engine_component_ignored.as_deref(),
                                    source_head.as_deref(),
                                    Some(&staged_digest),
                                    Some(&to_sha),
                                    true,
                                    apply,
                                    true,
                                    "none",
                                    operation_count,
                                    staged_build_identity.as_ref(),
                                    PreflightEvidence {
                                        proof_battery_observed,
                                        promotion: promote.observed(),
                                        reexec: reexec.as_ref(),
                                        artifact_failure: None,
                                        rollback_failed: false,
                                    },
                                ) {
                                    InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                        &rollback_plan,
                                        invocation,
                                        &preflight_dir,
                                        &format!("engine-preflight-receipt-failed: {error}"),
                                    );
                                    reexec = None;
                                } else if let Err(error) = update_engine_preflight_contract(
                                    &preflight_dir,
                                    lane.as_deref(),
                                    resolved_sha,
                                    blocked_target.as_deref(),
                                ) {
                                    InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                        &rollback_plan,
                                        invocation,
                                        &preflight_dir,
                                        &format!("engine-preflight-contract-failed: {error}"),
                                    );
                                    reexec = None;
                                } else if let Some(invocation) = invocation {
                                    let handoff_path = match write_self_update_reexec_handoff(
                                        &preflight_dir,
                                        &from_sha,
                                        &to_sha,
                                        proof_battery_observed,
                                        &promote.command,
                                        promote.observed(),
                                    ) {
                                        Ok(path) => path,
                                        Err(error) => {
                                            InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                                &rollback_plan,
                                                Some(invocation),
                                                &preflight_dir,
                                                &format!("engine-reexec-handoff-failed: {error}"),
                                            );
                                            changed = false;
                                            reexec = None;
                                            PathBuf::new()
                                        }
                                    };
                                    if first_missing_signal == "none" {
                                        let mut plan = rollback_plan.clone();
                                        plan.receipt_path = handoff_path.with_file_name("replace-process.json");
                                        plan.argv = env::args().skip(1).collect();
                                        crate::command_envelope::materialize_stdin_envelope(&mut plan.argv);
                                        plan.handoff_env.push((SELF_UPDATE_ROLLBACK_ENV,
                                            rollback_witness(&rollback_plan, &handoff_path).to_string().into()));
                                        plan.handoff_env.push((SELF_UPDATE_REEXEC_RECORD_ENV, handoff_path.into_os_string()));
                                        let replacement = crate::tools::files::internal_validate_successor(&plan).map_err(|error| {
                                            InstallRollbackReport::from(ReplaceProcessFailure::after_rollback(
                                                error,
                                                crate::tools::files::internal_rollback_installed(&plan, Some(invocation)),
                                            ))
                                        }).and_then(|()| {
                                            let action_started = std::cell::Cell::new(false);
                                            let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
                                                "replace-process",
                                                json!({"successor": plan.successor}),
                                                apply,
                                            );
                                            let replacement = crate::atoms::comparison::execute_envelope_once_typed::<ReplaceProcessFailure>(
                                                &mut envelope,
                                                Some(invocation),
                                                || {
                                                    let observation = crate::atoms::ask::replace_process::observe(&plan.successor)?;
                                                    serde_json::to_value(observation).map_err(|error| error.to_string())
                                                },
                                                |observed| {
                                                    let successor_sha = observed["sha256"].as_str().ok_or("replace-process-successor-digest-missing")?;
                                                    if successor_sha != to_sha {
                                                        return Err("replace-process-successor-digest-mismatch".into());
                                                    }
                                                    if successor_sha == from_sha {
                                                        return Err("replace-process-successor-already-running".into());
                                                    }
                                                    Ok(crate::atoms::envelope::CompareOutcome::Different)
                                                },
                                                |_| Ok(Value::Null),
                                                |_, _| Ok(None),
                                                |authorization, key, _, _, _| {
                                                    action_started.set(true);
                                                    exec(&plan, authorization, *key)?;
                                                    Ok(Value::Null)
                                                },
                                                |_, _, _| Ok(()),
                                            );
                                            let replacement = replacement.and_then(|outcome| {
                                                if outcome == crate::atoms::envelope::CompareOutcome::Different {
                                                    Ok(())
                                                } else {
                                                    Err(format!("replace-process-unexpected-outcome: {outcome:?}").into())
                                                }
                                            });
                                            match replacement {
                                                Err(error) if !action_started.get() => {
                                                    Err(ReplaceProcessFailure::after_rollback(
                                                        error.to_string(),
                                                        crate::tools::files::internal_rollback_installed(&plan, Some(invocation)),
                                                    ).into())
                                                }
                                                Err(error) => Err(InstallRollbackReport {
                                                    signal: error.to_string(),
                                                    failed: error.failure.rollback_failed() || error.rollback_failed(),
                                                }),
                                                Ok(()) => Ok(()),
                                            }
                                        });
                                        match replacement {
                                            Ok(()) => {
                                                // A returning success means the successor owns the next
                                                // run receipt; never finalize this pre-exec snapshot.
                                                return Ok(ModuleExecution {
                                                    ok: true,
                                                    changed: true,
                                                    operation_count,
                                                    first_missing_signal: None,
                                                    failure_summary: None,
                                                    failure_detail: None,
                                                    placements: Vec::new(),
                                                    stamps: Vec::new(),
                                                });
                                            }
                                            Err(report) => {
                                                changed = false;
                                                rollback_failed = report.failed;
                                                first_missing_signal =
                                                    format!("engine-reexec-failed: {}", report.signal);
                                                if let Err(receipt_error) = mark_reexec_failure(
                                                    &preflight_dir,
                                                    &first_missing_signal,
                                                    rollback_failed,
                                                ) {
                                                    first_missing_signal = format!(
                                                        "{first_missing_signal}; engine-reexec-red-receipt-failed: {receipt_error}"
                                                    );
                                                }
                                                reexec = None;
                                            }
                                        }
                                    }
                                } else {
                                    InstallRollbackReport { signal: first_missing_signal, failed: rollback_failed } = rollback_after_install(
                                        &rollback_plan,
                                        invocation,
                                        &preflight_dir,
                                        "engine-reexec-invocation-missing",
                                    );
                                    reexec = None;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    promote.write_receipt(preflight_dir)?;
    let installed_after = install_bin_fingerprint(&install_bin);
    if self_update_reexec_guard_active()
        && handoff.is_none()
        && promote.observed().is_some_and(|placement| placement.changed)
        && first_missing_signal == "none"
    {
        first_missing_signal = "engine-reexec-handoff-required-for-change".into();
    }
    let ok = first_missing_signal == "none";
    let whole_press_reexec = handoff.as_ref().filter(|record| {
        apply
            && installed_after.as_deref() == Some(record.to_sha.as_str())
            && record.from_sha != record.to_sha
    });
    emit_preflight_receipt(
        module_root,
        &preflight_dir,
        &component,
        engine_component_ignored.as_deref(),
        source_head.as_deref(),
        staged_sha.as_deref(),
        installed_after.as_deref(),
        ok,
        apply,
        changed,
        &first_missing_signal,
        operation_count,
        staged_build_identity.as_ref(),
        PreflightEvidence {
            proof_battery_observed,
            promotion: promote.observed(),
            reexec: reexec.as_ref(),
            artifact_failure,
            rollback_failed,
        },
    )?;
    let whole_press_changed = whole_press_reexec.is_some();
    if let Some(record) = whole_press_reexec {
        compose_self_update_reexec_receipt(&preflight_dir, record)?;
    }
    update_engine_preflight_contract(
        &preflight_dir,
        lane.as_deref(),
        resolved_sha,
        blocked_target.as_deref(),
    )?;
    forward_preflight_receipt(
        ok,
        apply,
        changed || whole_press_changed,
        &first_missing_signal,
        &component,
        engine_component_ignored.as_deref(),
    );
    let failure_summary = (!ok).then(|| ModuleExecution::failure_summary_for_signal(&first_missing_signal));
    let failure_detail = (!ok).then(|| {
        let failed_command = if !promote.command.ok
            && (first_missing_signal.contains("promotion")
                || first_missing_signal.contains("promote")
                || first_missing_signal.contains("rollback")
                || first_missing_signal.contains("reexec"))
        {
            Some(&promote.command)
        } else if first_missing_signal.contains("possession") || first_missing_signal.contains("content-seat") {
            possession_command.filter(|command| !command.ok)
        } else if first_missing_signal.contains("stage") || first_missing_signal.contains("build") {
            stage_command.filter(|command| !command.ok)
        } else {
            None
        };
        if let Some(command) = failed_command {
            ModuleExecution::format_failure_detail(
                &first_missing_signal,
                Some(i64::from(command.code)),
                Some(command.stderr.as_str()),
            )
        } else {
            format!("signal={first_missing_signal}")
        }
    });
    Ok(ModuleExecution {
        ok,
        changed: changed || whole_press_changed,
        operation_count,
        first_missing_signal: (!ok).then_some(first_missing_signal),
        failure_summary,
        failure_detail,
        placements: Vec::new(),
        stamps: Vec::new(),
    })
}
