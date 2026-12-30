use crate::ledger::CompletionDisposition;
use crate::interactables::{ActionOutcome, Interactable, InteractablesFeed, parse_toolchain_version, rust_package_manager_lane};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

pub(crate) struct ToolchainRatchetPolicy<'a> {
    pub(crate) rustup_bin: &'a str,
    pub(crate) rustup_probe_bin: &'a str,
    pub(crate) rustc_bin: &'a str,
    pub(crate) comparator_bin: &'a str,
    pub(crate) rustup_home: &'a str,
    pub(crate) cargo_home: &'a str,
    pub(crate) rustup_home_key: &'a str,
    pub(crate) cargo_home_key: &'a str,
    pub(crate) shim_dir: &'a Path,
    pub(crate) shim_names: &'a [&'a str],
    pub(crate) handoff_env_key: &'a str,
    pub(crate) apply_receipt_dir: &'a Path,
    pub(crate) module_id: &'a str,
    pub(crate) manifest_name: &'a str,
    pub(crate) run_receipt_name: &'a str,
}

fn rustup_list_flags(line: &str) -> Option<(&str, Vec<&str>)> {
    let (toolchain, flags) = line.trim().split_once('(')?;
    let flags = flags.strip_suffix(')')?;
    let toolchain = toolchain.trim();
    if toolchain.is_empty() {
        return None;
    }
    Some((
        toolchain,
        flags
            .split(',')
            .map(str::trim)
            .filter(|flag| !flag.is_empty())
            .collect(),
    ))
}

fn rustup_toolchain_matches_watermark(toolchain: &str, watermark: &str) -> bool {
    toolchain == watermark
        || toolchain
            .strip_prefix(watermark)
            .is_some_and(|suffix| suffix.starts_with('-'))
}

fn persist_toolchain_preflight_refusal(
    path: &Path,
    item: &Interactable,
    reason: String,
    observed: Value,
) -> Result<ActionOutcome, String> {
    let receipt_observed = observed.clone();
    let before = item.evidence.get("installed").cloned().unwrap_or(Value::Null);
    let readback = observed.pointer("/readback").cloned().unwrap_or(Value::Null);
    let observed_release = observed.pointer("/readback/release").cloned().unwrap_or(Value::Null);
    let receipt = serde_json::json!({
        "schema": "harmonia.config_state.receipt.v1",
        "config_state": "interactable",
        "id": item.id,
        "target": null,
        "reference_id": null,
        "score": null,
        "kind": "toolchain-ratchet",
        "before": before,
        "after": observed_release,
        "watermark": item.evidence.get("watermark").cloned().unwrap_or(Value::Null),
        "witness": item.evidence.get("witness").cloned().unwrap_or(Value::Null),
        "lane": item.evidence.get("lane").cloned().unwrap_or(Value::Null),
        "readback": readback,
        "observed": receipt_observed,
        "actuator": {
            "has_run": true,
            "changed": false,
            "kind": "toolchain-ratchet",
            "observed": observed,
            "could-change": "install the declared Rust release with the rustup-owned module shims",
            "attempt": [],
            "final-state": {"release": observed_release, "converged": false}
        },
        "commands": [],
        "apply": Value::Null,
        "ok": false,
        "first_missing_signal": reason
    });
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()]),
    )
    .map_err(|error| format!("toolchain-ratchet-refusal-receipt-persistence-failed: {error}"))?;
    let signal = receipt["first_missing_signal"].as_str().unwrap_or("toolchain-ratchet-preflight-refused").to_string();
    ActionOutcome::receipt(receipt, true, Some(format!("{signal}; item-retained")))
}

fn comparator_readback(program: &str) -> Result<Value, String> {
    use crate::atoms::command::{capture_with_options, CaptureOptions};

    // Keep the engine's fixed system PATH. Rustup proxies can otherwise
    // auto-install a missing override, so disable that for observation.
    let result = capture_with_options(program, &["-Vv"], CaptureOptions::new()
        .env([(String::from("RUSTUP_AUTO_INSTALL"), String::from("0"))].into())
        .timeout_secs(10));
    if !result.ok {
        return Err("toolchain-ratchet-installed-comparator-failed".into());
    }
    let release = result.stdout.lines().find_map(|line| line.strip_prefix("release:").map(str::trim))
        .ok_or("toolchain-ratchet-installed-readback-absent")?;
    Ok(serde_json::json!({"path":program, "release":release, "verbose":result.stdout}))
}

fn readback_version(readback: &Value) -> Result<(&str, [u64; 3]), String> {
    let release = readback["release"].as_str().ok_or("toolchain-ratchet-installed-readback-absent")?;
    let version = parse_toolchain_version(release).ok_or("toolchain-ratchet-installed-version-invalid")?;
    Ok((release, version))
}

fn disposition(before: &str, now: &str, installed: [u64; 3], watermark: [u64; 3]) -> Option<CompletionDisposition> {
    if installed >= watermark {
        Some(CompletionDisposition::AlreadyTrue)
    } else if now != before {
        Some(CompletionDisposition::Superseded)
    } else {
        None
    }
}

pub(super) fn is_currently_listable(item: &Interactable) -> bool {
    let evidence = &item.evidence;
    let Some(before) = evidence["installed"].as_str() else { return false; };
    let Some(watermark) = evidence["watermark"].as_str().and_then(parse_toolchain_version) else { return false; };
    comparator_readback("rustc").is_ok_and(|readback| readback_version(&readback)
        .is_ok_and(|(now, installed)| disposition(before, now, installed, watermark).is_none()))
}

fn verify_pending(item: &Interactable) -> Result<(), String> {
    // Refresh timestamps and triage metadata are not execution inputs.
    if crate::ledger::load_proposal(&item.id)?.is_some_and(|pending|
        pending.kind == item.kind && pending.module_id == item.module_id && pending.evidence == item.evidence)
    {
        Ok(())
    } else {
        Err("toolchain-ratchet-pending-offer-changed-retry".into())
    }
}

fn lock_activation(item: &Interactable, key: &crate::atoms::r#do::InvocationKey) -> Result<crate::EngineRunLockGuard, String> {
    let guard = super::catalog::wait_for_engine_run_lock().map_err(crate::EngineRunLockFailure::signal)?;
    verify_pending(item)?;
    let profile_id = crate::resolve_certificate_profile()
        .map_or_else(|_| "interactable".to_owned(), |(profile, _)| profile.id);
    crate::atoms::r#do::ritual::guard_unarmed_act(Some(key), &profile_id)?;
    Ok(guard)
}

fn profile_lane(policy: &ToolchainRatchetPolicy<'_>, profile: &crate::Profile) -> &'static str {
    if let Some(lane) = rust_package_manager_lane(profile) {
        lane
    } else if profile.modules.iter().any(|module| module == policy.module_id)
        && crate::atoms::ask::is_dir(Path::new(policy.rustup_home))
    {
        "rustup"
    } else {
        "none"
    }
}

fn verify_shim_module(policy: &ToolchainRatchetPolicy<'_>, profile_path: &Path) -> Result<(), String> {
    let module_id = policy.module_id;
    let module_root = crate::default_module_root(profile_path);
    let module_dir = crate::bands::stage_profile::resolve_module_dir(&module_root, module_id)?;
    let manifest = crate::load_ladder_manifest(&module_dir.join(policy.manifest_name))?;
    if manifest.id != module_id {
        return Err(format!("toolchain-ratchet-module-id-mismatch {module_id} {}", manifest.id));
    }
    Ok(())
}

fn retire_offer(
    path: &Path, item: &Interactable, disposition: CompletionDisposition, readback: &Value,
    commands: Vec<Value>,
) -> Result<ActionOutcome, String> {
    let evidence = &item.evidence;
    let installed_before = &evidence["installed"];
    let installed_now = &readback["release"];
    let watermark = &evidence["watermark"];
    let current_readback = readback;
    let superseded = matches!(disposition, CompletionDisposition::Superseded);
    let receipt = serde_json::json!({
        "schema": "harmonia.config_state.receipt.v1",
        "config_state": "interactable",
        "id": item.id,
        "target": null,
        "reference_id": null,
        "score": null,
        "kind": "toolchain-ratchet",
        "before": installed_before,
        "after": installed_now,
        "watermark": watermark,
        "witness": evidence.get("witness").cloned().unwrap_or(Value::Null),
        "lane": evidence.get("lane").cloned().unwrap_or(Value::Null),
        "commands": commands,
        "readback": current_readback,
        "apply": Value::Null,
        "actuator": {
            "has_run": true,
            "changed": false,
            "kind": "toolchain-ratchet",
            "observed": {"installed": installed_now, "watermark": watermark},
            "could-change": "install the declared Rust release with the rustup-owned module shims",
            "attempt": [],
            "final-state": {"release": installed_now, "converged": !superseded}
        },
        "changed": false,
        "disposition": disposition.as_str(),
        "superseded": superseded,
        "ok": true,
        "first_missing_signal": "none"
    });
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
            id: item.id.clone(),
            kind: "toolchain-ratchet".into(),
            disposition,
            changed: false,
            receipts: vec![receipt.clone()],
        },
    )?;
    ActionOutcome::receipt(receipt, true, None)
}

pub(crate) fn run_toolchain_ratchet(
    policy: &ToolchainRatchetPolicy<'_>,
    path: &Path,
    _feed: &mut InteractablesFeed,
    _position: usize,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let mut observed = serde_json::json!({});
    let key = match invocation.and_then(crate::Invocation::key) {
        Some(key) => key,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-invocation-key-missing".into(), observed),
    };
    // Lock order is ratchet first, then engine only at activation/settlement.
    let _download_lock = crate::atoms::r#do::transaction::convergence_lock::try_acquire_toolchain_ratchet_lock()?;
    verify_pending(item)?;
    let evidence = &item.evidence;
    observed["evidence"] = evidence.clone();
    let installed_before = match evidence.get("installed").and_then(Value::as_str) {
        Some(version) => version,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-installed-version-absent".into(), observed),
    };
    observed["installed"] = serde_json::json!(installed_before);
    let current_readback = match comparator_readback(policy.comparator_bin) {
        Ok(readback) => readback,
        Err(reason) => return persist_toolchain_preflight_refusal(path, item, reason, observed),
    };
    observed["readback"] = current_readback.clone();
    let (installed_now, installed_parsed) = match readback_version(&current_readback) {
        Ok(state) => state,
        Err(reason) => return persist_toolchain_preflight_refusal(path, item, reason, observed),
    };
    let watermark = match evidence.get("watermark").and_then(Value::as_str) {
        Some(version) => version,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-watermark-absent".into(), observed),
    };
    observed["watermark"] = serde_json::json!(watermark);
    let watermark_parsed = match parse_toolchain_version(watermark) {
        Some(version) => version,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-watermark-invalid".into(), observed),
    };
    if disposition(installed_before, &installed_now, installed_parsed, watermark_parsed).is_some() {
        let _engine_lock = lock_activation(item, key)?;
        let current = comparator_readback(policy.comparator_bin)?;
        let (release, version) = readback_version(&current)?;
        let settled = disposition(installed_before, release, version, watermark_parsed)
            .ok_or("toolchain-ratchet-preflight-changed-retry")?;
        return retire_offer(path, item, settled, &current, Vec::new());
    }
    if evidence.pointer("/witness/component").and_then(Value::as_str).is_none()
        || evidence.pointer("/witness/source_sha").and_then(Value::as_str).is_none()
    {
        return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-witness-provenance-absent".into(), observed);
    }
    let lane = match evidence.get("lane").and_then(Value::as_str) {
        Some(lane) => lane,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-lane-absent".into(), observed),
    };
    let witness = evidence.get("witness").cloned().unwrap_or(Value::Null);
    observed["witness"] = witness.clone();
    observed["lane"] = serde_json::json!(lane);
    let (profile, profile_path) = match crate::resolve_certificate_profile() {
        Ok(profile) => profile,
        Err(reason) => return persist_toolchain_preflight_refusal(path, item, reason, observed),
    };
    let actual_lane = profile_lane(policy, &profile);
    if actual_lane != lane {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-lane-stale expected={actual_lane} actual={lane}"), observed);
    }
    if matches!(lane, "pacman" | "apt") {
        let package_manager = lane;
        let could_change = if package_manager == "pacman" {
            "pacman package authority is outside this interactable's mutation lane"
        } else {
            "apt package authority is outside this interactable's mutation lane"
        };
        let first_missing_signal = if package_manager == "pacman" {
            "pacman-toolchain-not-applied"
        } else {
            "apt-toolchain-not-applied"
        };
        let receipt = serde_json::json!({
            "schema": "harmonia.config_state.receipt.v1",
            "config_state": "interactable",
            "id": item.id,
            "target": null,
            "reference_id": null,
            "score": null,
            "actuator": {
                "has_run": true,
                "changed": false,
                "kind": "toolchain-ratchet",
                "observed": {"installed": installed_now, "watermark": watermark},
                "could-change": could_change,
                "attempt": [],
                "final-state": {"release": installed_now, "converged": false}
            },
            "kind": "toolchain-ratchet",
            "before": installed_now,
            "after": installed_now,
            "watermark": watermark,
            "witness": witness,
            "lane": lane,
            "distro_evidence": format!("installed rustc release {installed_now}; watermark {watermark}"),
            "commands": [],
            "readback": current_readback,
            "apply": Value::Null,
            "ok": false,
            "first_missing_signal": first_missing_signal
        });
        crate::bands::config_propose::persist_feed_with_intent(
            path,
            crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()]),
        )?;
        return ActionOutcome::receipt(
            receipt,
            true,
            Some(format!("{package_manager}-toolchain-evidence-recorded-item-retained")),
        );
    }
    let module_id = match lane {
        "rustup" => policy.module_id,
        _ => return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-lane-invalid {lane}"), observed),
    };
    if !profile.modules.iter().any(|module| module == module_id) {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-module-not-declared {module_id}"), observed);
    }
    if let Err(reason) = verify_shim_module(policy, &profile_path) {
        return persist_toolchain_preflight_refusal(path, item, reason, observed);
    }
    let mut receipt = serde_json::json!({
        "schema": "harmonia.config_state.receipt.v1", "config_state": "interactable",
        "id": item.id, "target": null, "reference_id": null, "score": null,
        "actuator": {
            "has_run": true, "changed": false, "kind": "toolchain-ratchet",
            "observed": {"installed": installed_before, "watermark": watermark},
            "could-change": "install the declared release watermark with the rustup-owned module shims",
            "attempt": [], "final-state": {"release": installed_before, "converged": false}
        },
        "before": installed_before, "after": Value::Null, "watermark": watermark, "witness": witness, "lane": lane,
        "commands": [], "readback": Value::Null, "apply": Value::Null,
        "ok": false, "first_missing_signal": "toolchain-ratchet-not-completed"
    });
    let missing = missing_shims(policy);
    receipt["shim_convergence"] = serde_json::json!({"ok": missing.is_empty(), "missing": missing, "mode": "read-only-precondition"});
    if !missing.is_empty() {
        receipt["shim_convergence"]["first_missing_signal"] = serde_json::json!("missing-target-file");
        receipt["first_missing_signal"] = serde_json::json!("missing-target-file");
        crate::bands::config_propose::persist_feed_with_intent(
            path, crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()]),
        )?;
        return ActionOutcome::receipt(receipt, true, Some("missing-target-file; item-retained".into()));
    }
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "toolchain-ratchet",
        serde_json::json!({"id": item.id, "lane": lane}),
        true,
    );
    let commands = std::cell::RefCell::new(Vec::<Value>::new());
    let receipt_state = std::cell::RefCell::new(receipt);
    let apply_failed = std::cell::Cell::new(false);
    let mutation_started = std::cell::Cell::new(false);
    let action_failure = std::cell::RefCell::new(None::<String>);
    let rollback_failure = std::cell::RefCell::new(None::<String>);
    let observe_count = std::cell::Cell::new(0usize);
    let executor_invoked = std::cell::Cell::new(false);
    let engine_lock = std::cell::OnceCell::new();
    let retired = std::cell::RefCell::new(None);

    // Keep the existing root/apply refusal ahead of the rustup preimage read.
    let envelope_result: Result<(), String> = (|| {
        if lane != "rustup" || module_id != policy.module_id {
            return Err("toolchain-ratchet-lane-module-mismatch".into());
        }
        if crate::atoms::os::effective_uid() != 0 {
            return Err("toolchain-ratchet-requires-root".into());
        }
        let (_mode, invocation_key) =
            match crate::UpdateMode::from_apply_flag_with_invocation(true, Some(key)) {
                crate::UpdateMode::ApplySoftware(auth, key) => (auth, key),
                crate::UpdateMode::Observe => {
                    return Err("toolchain-ratchet-apply-authorization-missing".into())
                }
            };
        let invocation_key = invocation_key
            .ok_or("toolchain-ratchet-apply-authorization-missing")?;
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
            "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""),
            "interactables", "toolchain-ratchet", "",
        ));
        executor_invoked.set(true);
        let outcome = crate::atoms::comparison::execute_envelope(
            &mut envelope,
            Some(invocation_key),
            || {
                if observe_count.replace(1) == 0 {
                    return Ok(current_readback.clone());
                }
                // The child apply can itself affect the installed toolchain.
                // Verify after it exits, before declaring success or removing the item.
                let readback = run_rustc_readback(policy, &mut *commands.borrow_mut())?;
                let mut receipt = receipt_state.borrow_mut();
                receipt["readback"] = readback.clone();
                receipt["after"] = readback.get("release").cloned().unwrap_or(Value::Null);
                Ok(readback)
            },
            |state| {
                let release = state
                    .get("release")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "toolchain-ratchet-readback-release-absent".to_string())?;
                Ok(if release == watermark {
                    crate::atoms::envelope::CompareOutcome::Current
                } else {
                    crate::atoms::envelope::CompareOutcome::Different
                })
            },
            |_| {
                let (toolchains, prior_toolchain) = rustup_preimage(policy, &mut commands.borrow_mut())?;
                let existed = toolchains.lines().any(|line| {
                    line.split_whitespace().next().is_some_and(|toolchain| {
                        rustup_toolchain_matches_watermark(toolchain, watermark)
                    })
                });
                Ok(serde_json::json!({
                    "prior_toolchain": prior_toolchain,
                    "existed": existed,
                }))
            },
            |state, acquired| {
                let release = state
                    .get("release")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "toolchain-ratchet-preimage-release-absent".to_string())?;
                if release != installed_before {
                    return Err(format!(
                        "toolchain-ratchet-feed-stale expected={installed_before} actual={release}"
                    ));
                }
                let prior_toolchain = acquired
                    .get("prior_toolchain")
                    .and_then(Value::as_str)
                    .filter(|toolchain| !toolchain.is_empty())
                    .ok_or_else(|| "rustup-default-toolchain-unreadable".to_string())?;
                let existed = acquired
                    .get("existed")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| "rustup-toolchain-existence-unreadable".to_string())?;
                Ok(Some(serde_json::json!({
                    "installed_before": installed_before,
                    "prior_toolchain": prior_toolchain,
                    "watermark": watermark,
                    "existed": existed,
                })))
            },
            |authorization, action_key, _observed, acquired, _preimage| {
                let mut command_rows = commands.borrow_mut();
                let mut receipt = receipt_state.borrow_mut();
                // Do not start even a cache download while rollback recovery is owed.
                if crate::ledger::rollback_read()?.is_some() {
                    return Err("rollback-shadow-record-present".into());
                }
                if let Err(error) = run_logged_env(policy, &authorization, action_key, policy.rustup_bin,
                    &["toolchain", "install", watermark, "--profile", "minimal"], &mut command_rows)
                {
                    receipt["first_missing_signal"] = original_tool_sentence(&command_rows, &error);
                    return Err(error);
                }

                // Keep this guard through child handoff, post-apply observation,
                // any armed rollback, and ledger settlement.
                let _ = engine_lock.set(lock_activation(item, key)?);
                let current = comparator_readback(policy.comparator_bin)?;
                let (release, version) = readback_version(&current)?;
                if let Some(settled) = disposition(installed_before, release, version, watermark_parsed) {
                    *retired.borrow_mut() = Some((settled, current));
                    return Err("toolchain-ratchet-retired-before-activation".into());
                }
                let (current_profile, current_profile_path) = crate::resolve_certificate_profile()?;
                if current_profile.id != profile.id || current_profile_path != profile_path
                    || profile_lane(policy, &current_profile) != lane
                    || !current_profile.modules.iter().any(|module| module == module_id)
                {
                    return Err("toolchain-ratchet-profile-changed-retry".into());
                }
                verify_shim_module(policy, &current_profile_path)?;
                let (_, current_default) = rustup_preimage(policy, &mut command_rows)?;
                if acquired["prior_toolchain"].as_str() != Some(current_default.as_str()) {
                    return Err("toolchain-ratchet-rustup-default-changed-retry".into());
                }
                let result = run_toolchain_ratchet_action(
                    policy,
                    watermark,
                    &authorization,
                    action_key,
                    &mut *command_rows,
                    &mut *receipt,
                    &apply_failed,
                    &mutation_started,
                );
                if let Err(error) = &result {
                    *action_failure.borrow_mut() = Some(error.clone());
                }
                result
            },
            |authorization, action_key, image| {
                if !mutation_started.get() { return Ok(()); }
                let rollback = (|| {
                    let prior_toolchain = image
                        .get("prior_toolchain")
                        .and_then(Value::as_str)
                        .filter(|toolchain| !toolchain.is_empty())
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-default-absent".to_string())?;
                    let installed_before = image
                        .get("installed_before")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-release-absent".to_string())?;
                    let watermark = image
                        .get("watermark")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-watermark-absent".to_string())?;
                    let existed = image
                        .get("existed")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-existence-absent".to_string())?;
                    restore_rustup_default(
                        policy, authorization, action_key,
                        prior_toolchain,
                        installed_before,
                        watermark,
                        existed,
                        &mut *commands.borrow_mut(),
                        &mut *receipt_state.borrow_mut(),
                    )
                })();
                if let Err(error) = &rollback {
                    receipt_state.borrow_mut()["rollback_failure"] = serde_json::json!(error);
                    *rollback_failure.borrow_mut() = Some(error.clone());
                }
                rollback
            },
        );
        match outcome {
            Ok(crate::atoms::envelope::CompareOutcome::Different) => Ok(()),
            Ok(other) => Err(format!("toolchain-ratchet-envelope-outcome-unexpected {other:?}")),
            Err(error) => Err(error),
        }
    })();

    if let Some((settled, readback)) = retired.into_inner() {
        return retire_offer(path, item, settled, &readback, commands.into_inner());
    }

    let result: Result<(), String> = match envelope_result {
        Ok(()) => {
            let mut receipt = receipt_state.borrow_mut();
            receipt["ok"] = Value::Bool(true);
            receipt["first_missing_signal"] = serde_json::json!("none");
            Ok(())
        },
        Err(error) => {
            let original = action_failure.borrow().clone();
            if apply_failed.get() {
                if let Some(failure) = rollback_failure.borrow().clone() {
                    receipt_state.borrow_mut()["first_missing_signal"] =
                        serde_json::json!(failure);
                    Err(format!("toolchain-ratchet-rollback-failed: {failure}"))
                } else {
                    Err(original.unwrap_or(error))
                }
            } else {
                Err(original.unwrap_or(error))
            }
        }
    };
    if let Err(reason) = &result {
        let needs_signal = {
            let receipt = receipt_state.borrow();
            receipt["first_missing_signal"] == "toolchain-ratchet-not-completed"
                || receipt["first_missing_signal"] == "none"
        };
        if needs_signal {
            receipt_state.borrow_mut()["first_missing_signal"] = serde_json::json!(reason);
        }
    }
    let commands = commands.into_inner();
    let mut receipt = receipt_state.into_inner();
    let remove_item = result.is_ok();
    if !executor_invoked.get() {
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
            "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""),
            "interactables", "toolchain-ratchet", "",
        ));
        // Re-enter at observation with the original refusal; no acquisition or act can run.
        let refusal = result.as_ref().err().cloned().unwrap_or_else(|| "toolchain-ratchet-pre-executor-refusal".into());
        let _ = crate::atoms::comparison::execute_envelope(
            &mut envelope, None,
            || Err(refusal.clone()),
            |_| Ok(crate::atoms::envelope::CompareOutcome::Blocked),
            |_| Ok(Value::Null), |_, _| Ok(None),
            |_, _, _, _, _| Ok(Value::Null), |_, _, _| Ok(()),
        );
    }
    receipt["commands"] = Value::Array(commands.clone());
    let after = receipt.get("after").cloned().unwrap_or(Value::Null);
    let changed = after.as_str().is_some_and(|release| release != installed_before);
    receipt["actuator"] = serde_json::json!({
        "has_run": true,
        "changed": changed,
        "kind": "toolchain-ratchet",
        "observed": {
            "installed_before": installed_before,
            "watermark": watermark,
            "readback": receipt.get("readback").cloned().unwrap_or(Value::Null),
        },
        "could-change": "install and select the declared Rust release, then converge software",
        "attempt": commands,
        "final-state": {"release": after, "converged": receipt["ok"] == Value::Bool(true)},
    });
    let intent = if remove_item {
        crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
            id: item.id.clone(),
            kind: "toolchain-ratchet".into(),
            disposition: crate::ledger::CompletionDisposition::Applied,
            changed,
            receipts: vec![receipt.clone()],
        }
    } else {
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()])
    };
    crate::bands::config_propose::persist_feed_with_intent(path, intent)?;
    ActionOutcome::receipt(receipt, true, result.err())
}

fn command_env<'a>(policy: &'a ToolchainRatchetPolicy<'_>) -> [(&'a str, &'a str); 2] {
    [(policy.rustup_home_key, policy.rustup_home), (policy.cargo_home_key, policy.cargo_home)]
}

fn observation_row(output: &crate::atoms::CommandObservation) -> Value {
    serde_json::json!({"program": output.program, "args": output.args,
        "exit_code": output.code, "stdout": output.stdout, "stderr": output.stderr})
}

fn run_logged(policy: &ToolchainRatchetPolicy<'_>, program: &str, args: &[&str], commands: &mut Vec<Value>) -> Result<Value, String> {
    let args = args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let output = crate::atoms::ask::read_only_command_with_env_and_timeout(program, &args, &command_env(policy), Duration::from_secs(60));
    let row = observation_row(&output);
    commands.push(row.clone());
    if output.ok { Ok(row) } else { Err(format!("{program}-failed exit={:?}: {}", output.code, output.stderr.trim())) }
}

fn run_logged_env(policy: &ToolchainRatchetPolicy<'_>, authorization: &crate::atoms::comparison::ActionAuthorization, key: &crate::atoms::r#do::InvocationKey, program: &str, args: &[&str], commands: &mut Vec<Value>) -> Result<Value, String> {
    let args = args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let output = crate::tools::files::internal_run_command_env(authorization, *key, program, &args, &command_env(policy), Duration::from_secs(7200))?;
    let row = observation_row(&output);
    commands.push(row.clone());
    if output.ok { Ok(row) } else { Err(format!("{program}-failed exit={:?}: {}", output.code, output.stderr.trim())) }
}

fn rustup_preimage(policy: &ToolchainRatchetPolicy<'_>, commands: &mut Vec<Value>) -> Result<(String, String), String> {
    let row = run_logged(
        policy, policy.rustup_probe_bin,
        &["toolchain", "list"],
        commands,
    )?;
    let toolchains = row
        .get("stdout")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if toolchains.len() >= 16 * 1024 {
        return Err("rustup-toolchain-list-output-limit-reached".into());
    }
    let prior_toolchain = toolchains
        .lines()
        .find_map(|line| {
            let (toolchain, flags) = rustup_list_flags(line)?;
            flags
                .iter()
                .any(|flag| *flag == "default")
                .then(|| toolchain.to_owned())
        })
        .ok_or_else(|| "rustup-default-toolchain-unreadable".to_string())?;
    Ok((toolchains, prior_toolchain))
}

fn run_rustc_readback(policy: &ToolchainRatchetPolicy<'_>, commands: &mut Vec<Value>) -> Result<Value, String> {
    let row = run_logged(policy, policy.rustc_bin, &["-Vv"], commands)?;
    let stdout = row["stdout"].as_str().unwrap_or("");
    let release = stdout.lines().find_map(|line| line.strip_prefix("release:").map(str::trim))
        .filter(|release| !release.is_empty()).ok_or("rustc-readback-release-absent")?;
    Ok(serde_json::json!({"path":policy.rustc_bin, "release":release, "verbose":stdout}))
}

fn original_tool_sentence(commands: &[Value], error: &str) -> Value {
    commands.last().and_then(|row| (row.get("exit_code").and_then(Value::as_i64) != Some(0)).then(|| row.get("stderr")).flatten())
        .and_then(Value::as_str).filter(|stderr| !stderr.is_empty())
        .map(|stderr| serde_json::json!(stderr)).unwrap_or_else(|| serde_json::json!(error))
}

pub(crate) const SHIM_DIR: &str = "/usr/local/bin";
pub(crate) const SHIM_NAMES: &[&str] = &["rustc", "cargo", "rustup"];

pub(crate) fn shims_ready() -> bool {
    missing_shims_at(Path::new(SHIM_DIR), SHIM_NAMES).is_empty()
}

fn missing_shims(policy: &ToolchainRatchetPolicy<'_>) -> Vec<String> {
    missing_shims_at(policy.shim_dir, policy.shim_names)
}

fn missing_shims_at(shim_dir: &Path, shim_names: &[&str]) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    shim_names.iter().filter_map(|name| {
        let path = shim_dir.join(name);
        match crate::atoms::ask::nofollow_metadata(&path) {
            Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 => None,
            _ => Some(path.display().to_string()),
        }
    }).collect()
}

fn run_toolchain_ratchet_action(
    policy: &ToolchainRatchetPolicy<'_>, watermark: &str,
    authorization: &crate::atoms::comparison::ActionAuthorization,
    key: &crate::atoms::r#do::InvocationKey, commands: &mut Vec<Value>, receipt: &mut Value,
    apply_failed: &std::cell::Cell<bool>, mutation_started: &std::cell::Cell<bool>,
) -> Result<Value, String> {
    let missing = missing_shims(policy);
    receipt["shim_convergence"] = serde_json::json!({"ok": missing.is_empty(), "missing": missing, "mode": "read-only-precondition"});
    if !missing.is_empty() {
        receipt["shim_convergence"]["first_missing_signal"] = serde_json::json!("missing-target-file");
        receipt["first_missing_signal"] = serde_json::json!("missing-target-file");
        return Err("missing-target-file".into());
    }
    crate::atoms::attest::ensure_engine_dir(policy.apply_receipt_dir)
        .map_err(|error| format!("toolchain-ratchet-receipt-dir-failed: {error}"))?;
    let run_dir = crate::atoms::attest::scratch_temp_dir(policy.apply_receipt_dir, std::ffi::OsStr::new("run-"))
        .map_err(|error| format!("toolchain-ratchet-fresh-receipt-dir-failed: {error}"))?;
    crate::atoms::touch::record_made_directory(&run_dir, "self");
    let executable = std::env::current_exe().map_err(|error| format!("toolchain-ratchet-current-exe-failed: {error}"))?;
    let executable = executable.to_str().ok_or("toolchain-ratchet-current-exe-not-utf8")?;
    let receipt_dir = run_dir.to_str().ok_or("toolchain-ratchet-receipt-dir-not-utf8")?;
    mutation_started.set(true);
    if let Err(error) = run_logged_env(policy, authorization, key, policy.rustup_bin, &["default", watermark], commands) {
        receipt["first_missing_signal"] = original_tool_sentence(commands, &error);
        return Err(error);
    }
    let readback = run_rustc_readback(policy, commands)?;
    receipt["readback"] = readback.clone();
    receipt["after"] = readback.get("release").cloned().unwrap_or(Value::Null);
    let actual = readback.get("release").and_then(Value::as_str).unwrap_or("");
    if actual != watermark {
        let error = format!("toolchain-ratchet-readback-mismatch expected={watermark} actual={actual}");
        receipt["first_missing_signal"] = serde_json::json!(error);
        return Err(error);
    }
    let mut args = vec!["update".into(), "--apply".into(), "--receipt-dir".into(), receipt_dir.into()];
    if crate::hyalos::debug_enabled() { args.push(crate::DEBUG_FLAG.into()); }
    let envs = [(policy.rustup_home_key, policy.rustup_home), (policy.cargo_home_key, policy.cargo_home), (policy.handoff_env_key, "1")];
    let output = match crate::tools::files::internal_run_command_env_with_engine_lock(authorization, *key, executable, &args, &envs, Duration::from_secs(7200)) {
        Ok(output) => output,
        Err(error) => { apply_failed.set(true); return Err(error); }
    };
    commands.push(observation_row(&output));
    // Only this invocation was given the newly allocated directory; bounded
    // stdout is diagnostic and is not part of the run identity proof.
    let run_path = run_dir.join(policy.run_receipt_name);
    let run: Value = crate::atoms::ask::read_regular_nofollow_optional(&run_path).ok().flatten()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or(Value::Null);
    let current_run = run.get("run_id").and_then(Value::as_str).is_some_and(|id| !id.trim().is_empty());
    receipt["apply"] = serde_json::json!({"command":"harmonia update --apply", "exit_code":output.code,
        "stdout":output.stdout, "stderr":output.stderr, "run_id":run.get("run_id"), "ok":run.get("ok"),
        "current_run":current_run, "first_missing_signal":run.get("first_missing_signal"), "receipt_path":run_path});
    if !output.ok || !current_run || run.get("ok").and_then(Value::as_bool) != Some(true) {
        receipt["first_missing_signal"] = if !current_run { serde_json::json!("toolchain-ratchet-apply-receipt-not-current") }
            else { run.get("first_missing_signal").cloned().filter(|v| !v.is_null()).or_else(|| (!output.stderr.trim().is_empty()).then(|| serde_json::json!(output.stderr.trim()))).unwrap_or_else(|| serde_json::json!("toolchain-ratchet-apply-failed")) };
        apply_failed.set(true);
        return Err("toolchain-ratchet-apply-failed".into());
    }
    Ok(serde_json::json!({"completed":true}))
}

fn restore_rustup_default(policy: &ToolchainRatchetPolicy<'_>, authorization: &crate::atoms::comparison::ActionAuthorization,
    key: &crate::atoms::r#do::InvocationKey, prior: &str, installed_before: &str, watermark: &str,
    existed: bool, commands: &mut Vec<Value>, receipt: &mut Value) -> Result<(), String> {
    let mut failures = Vec::new();
    let default_result = run_logged_env(policy, authorization, key, policy.rustup_bin, &["default", prior], commands);
    if let Err(error) = &default_result { failures.push(format!("rollback-default-failed: {error}")); }
    let uninstall_result = if existed { None } else {
        let result = run_logged_env(policy, authorization, key, policy.rustup_bin, &["toolchain", "uninstall", watermark], commands);
        if let Err(error) = &result { failures.push(format!("rollback-uninstall-failed: {error}")); }
        Some(result)
    };
    let readback_result = run_rustc_readback(policy, commands);
    match &readback_result {
        Ok(readback) => {
            let actual = readback.get("release").and_then(Value::as_str).unwrap_or("");
            if actual != installed_before { failures.push(format!("rollback-readback-mismatch expected={installed_before} actual={actual}")); }
            receipt["readback"] = readback.clone();
            receipt["after"] = readback.get("release").cloned().unwrap_or(Value::Null);
        }
        Err(error) => {
            receipt["readback"] = serde_json::json!({"path":policy.rustc_bin, "error":error});
            receipt["after"] = Value::Null;
            failures.push(format!("rollback-readback-failed: {error}"));
        }
    }
    receipt["rollback"] = serde_json::json!({"default":default_result.is_ok(), "uninstall":uninstall_result.as_ref().map(Result::is_ok), "readback":readback_result.as_ref().ok(), "errors":failures});
    if failures.is_empty() { Ok(()) } else { Err(failures.join("; ")) }
}
