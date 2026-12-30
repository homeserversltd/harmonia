use crate::interactables::{ActionOutcome, DriftSummary, Interactable, load_feed, make_feed, operator_hand};
use crate::bands::config_propose::json_key;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn project_command_proposal(
    observation: crate::atoms::command::ProposalObservation<'_>,
) -> Result<(), String> {
    let crate::atoms::command::ProposalObservation {
        source_module_dir, module_id, step, probe, expected_stdout, observation_ok,
    } = observation;
    if !observation_ok {
        retire_command_proposal(
            module_id,
            &step.step_id,
        )?;
    } else {
        refresh_command_proposal(
            &crate::ledger::database_path(),
            &source_module_dir.join("manifest.json"),
            module_id,
            &step.step_id,
            &step.args,
            probe.code,
            &probe.stdout,
            expected_stdout,
        )?;
    }
    Ok(())
}

fn retire_command_proposal(module_id: &str, step_id: &str) -> Result<(), String> {
    let path = crate::ledger::database_path();
    let feed = load_feed(&path)?;
    let remove_ids = feed
        .interactables
        .iter()
        .filter(|item| item.module_id == module_id)
        .filter(|item| {
            item.extra
                .get("command_proposal")
                .and_then(|value| value.get("step_id"))
                .and_then(Value::as_str)
                == Some(step_id)
        })
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    if remove_ids.is_empty() {
        return Ok(());
    }
    crate::bands::config_propose::persist_feed_with_intent(
        &path,
        crate::bands::config_propose::FeedPersistenceIntent::Upsert {
            entries: Vec::new(),
            remove_ids,
            sort_by_id: true,
        },
    )?;
    Ok(())
}

fn refresh_command_proposal(
    path: &Path,
    manifest_path: &Path,
    module_id: &str,
    step_id: &str,
    arguments: &BTreeMap<String, Value>,
    observed_exit_code: i32,
    observed_stdout: &str,
    desired_stdout: &str,
) -> Result<Option<String>, String> {
    let manifest_metadata = crate::atoms::ask::metadata(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-stat-failed {}: {error}", manifest_path.display())
    })?;
    if manifest_metadata.len() > 256 * 1024 {
        return Err("command-proposal-manifest-too-large".to_string());
    }
    let manifest_bytes = crate::atoms::ask::bytes(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-read-failed {}: {error}", manifest_path.display())
    })?;
    let manifest_sha = format!("{:x}", Sha256::digest(&manifest_bytes));
    let observed_sha = format!("{:x}", Sha256::digest(observed_stdout.as_bytes()));
    let desired_sha = format!("{:x}", Sha256::digest(desired_stdout.as_bytes()));
    let id_material = format!("{module_id}\0{step_id}\0{}", manifest_path.display());
    let id = format!("config-proposal-{:x}", Sha256::digest(id_material.as_bytes()));
    let mut feed = load_feed(path)?;
    let matching_ids = feed
        .interactables
        .iter()
        .filter(|item| item.module_id == module_id)
        .filter(|item| {
            item.extra
                .get("command_proposal")
                .and_then(|value| value.get("step_id"))
                .and_then(Value::as_str)
                == Some(step_id)
        })
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    let drift = observed_exit_code != 0 || observed_stdout != desired_stdout;
    if !drift {
        if matching_ids.is_empty() {
            return Ok(None);
        }
        crate::bands::config_propose::persist_feed_with_intent(
            path,
            crate::bands::config_propose::FeedPersistenceIntent::Upsert {
                entries: Vec::new(),
                remove_ids: matching_ids,
                sort_by_id: true,
            },
        )?;
        return Ok(None);
    }
    let payload = serde_json::json!({
        "step_id": step_id,
        "manifest_sha256": manifest_sha,
        "arguments": arguments,
        "preimage": {
            "exit_code": observed_exit_code,
            "stdout_sha256": observed_sha
        },
        "desired": {
            "exit_code": 0,
            "stdout_sha256": desired_sha
        }
    });
    let prior = feed.interactables.iter().find(|item| item.id == id).cloned();
    if prior.as_ref().is_some_and(|item| {
        item.reference_sha.as_deref() == Some(manifest_sha.as_str())
            && item.extra.get("command_proposal") == Some(&payload)
    }) {
        return Ok(Some(id));
    }
    let now = crate::bands::config_propose::iso8601_now();
    let mut extra = prior
        .as_ref()
        .map(|item| item.extra.clone())
        .unwrap_or_default();
    extra.insert("command_proposal".to_string(), payload);
    let item = Interactable {
        id: id.clone(),
        module_id: module_id.to_string(),
        name: format!("{module_id}: {step_id}"),
        description: "An observed command differs from its declared desired state; accept explicitly to act.".to_string(),
        kind: "hard-stamp".to_string(),
        target_path: None,
        reference_source_path: Some(manifest_path.to_path_buf()),
        drift: DriftSummary {
            content: true,
            mode: false,
            ownership: false,
        },
        created_at: prior.as_ref().map(|item| item.created_at.clone()).unwrap_or_else(|| now.clone()),
        refreshed_at: now.clone(),
        available_at: prior.as_ref().and_then(|item| item.available_at.clone()).or_else(|| Some(now.clone())),
        silenced: prior.as_ref().is_some_and(|item| item.silenced),
        silenced_at: prior.as_ref().and_then(|item| item.silenced_at.clone()),
        has_run: false,
        mode: None,
        owner: None,
        group: None,
        source_sha: None,
        target_sha: None,
        commits_behind: None,
        live_sha: Some(observed_sha),
        reference_sha: Some(manifest_sha),
        recognition_score: None,
        diff: None,
        script: format!("harmonia interactable run {id}"),
        show_only_if: "command_state=drift".to_string(),
        completion_check: format!("sha256:{desired_sha}"),
        evidence: Value::Null,
        extra,
    };
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::Upsert {
            entries: vec![item],
            remove_ids: matching_ids
                .into_iter()
                .filter(|candidate| candidate != &id)
                .collect(),
            sort_by_id: true,
        },
    )?;
    Ok(Some(id))
}

/// Accept exactly the selected bound link. Never recurse into a module/update
/// press or into the file-stamping continuation that can act on later steps.
pub(crate) fn run_validated_symlink_proposal(
    path: &Path,
    proposal_id: &str,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let key = invocation.and_then(crate::Invocation::key)
        .ok_or("validated-symlink-owner-invocation-absent")?;
    let mut receipt = None;
    let result = crate::ledger::with_proposal_transaction(|connection| {
        let mut item = crate::ledger::load_proposal_on(connection, proposal_id)?
            .ok_or_else(|| format!("interactable-unknown-id {proposal_id}"))?;
        if item.kind != "hard-stamp" {
            return Err("validated-symlink-proposal-kind-stale".into());
        }
        let state = crate::ledger::config_state(path, proposal_id)?;
        let offered = state.as_ref().and_then(|state| state.get("validated_symlink"))
            .filter(|value| !value.is_null())
            .or_else(|| item.extra.get("validated_symlink").filter(|value| !value.is_null()))
            .cloned().ok_or("validated-symlink-proposal-kind-stale")?;
        if let Some(binding) = state.as_ref().and_then(|state| state.get("config_act_binding"))
            .filter(|value| !value.is_null())
        {
            item.extra.insert("config_act_binding".into(), binding.clone());
        }
        let bound = prepare_config_act_continuation(&item)?
            .ok_or("validated-symlink-manifest-binding-stale")?;
        let binding = item.extra.get("config_act_binding")
            .ok_or("validated-symlink-manifest-binding-stale")?;
        let target_step = binding.get("target_step_id").and_then(Value::as_str)
            .ok_or("validated-symlink-step-binding-stale")?;
        let steps = crate::tools::ladder::validate_ladder(&bound.manifest)
            .map_err(|error| format!("validated-symlink-manifest-invalid {}", error.first_missing_signal()))?;
        let step = steps.iter().find(|step| step.step_id == target_step)
            .filter(|step| step.tool == "files" && step.permutation == "validated-symlink")
            .ok_or("validated-symlink-step-binding-stale")?;
        if !crate::bands::managed_files::validated_symlink_requires_owner(step, &bound.manifest)? {
            return Err("validated-symlink-owner-disposition-stale".into());
        }
        let observed = crate::bands::config_propose::validated_symlink_observation(step)?;
        if ["source", "target", "source_sha256", "link_target"].iter()
            .any(|field| offered.get(*field) != observed.get(*field))
        {
            return Err("validated-symlink-proposal-preimage-stale".into());
        }
        let target = observed["target"].as_str().ok_or("validated-symlink-target-unresolved")?;
        let source = observed["source"].as_str().ok_or("validated-symlink-source-unresolved")?;
        if item.target_path.as_deref() != Some(Path::new(target))
            || item.reference_source_path.as_deref() != Some(Path::new(source))
            || crate::bands::config_propose::validated_symlink_proposal_id(
                &item.module_id, binding, &observed,
            )? != item.id
        {
            return Err("validated-symlink-proposal-binding-stale".into());
        }
        if observed["link_target"] != observed["source"] {
            preflight_symlink_validator(step)?;
        }
        let returned = std::cell::RefCell::new(None);
        let execution = crate::bands::managed_files::validated_symlink_step_with_receipt(
            step, Path::new("."), true, Some(key), Some(&returned),
        );
        receipt = returned.into_inner().map(|mut native| {
            native["owner_proposal"] = serde_json::json!({
                "id": item.id, "module_id": item.module_id, "step_id": step.step_id,
                "target": target, "source": source,
            });
            native
        });
        let outcome = execution?;
        if !outcome.ok {
            return Err(format!("validated-symlink-owner-act-failed {}", outcome.message));
        }
        let disposition = if outcome.changed { crate::ledger::CompletionDisposition::Applied }
            else { crate::ledger::CompletionDisposition::AlreadyTrue };
        if !crate::bands::config_propose::resolve_config_proposal_locked(
            connection, proposal_id, &item.kind, disposition, outcome.changed, &[],
        )? {
            return Err("interactable-acceptance-proposal-no-longer-pending".into());
        }
        Ok(())
    });
    if let Some(mut native) = receipt {
        native["owner_proposal"]["resolved"] = Value::Bool(result.is_ok());
        ActionOutcome::receipt(native, true, result.err())
    } else {
        result.map(|()| ActionOutcome::no_output())
    }
}

pub(super) struct ConfigActContinuation {
    manifest: crate::tools::ladder::LadderManifest,
    steps: Vec<crate::tools::ladder::ValidatedStep>,
    active_lane: Option<String>,
}

pub(super) fn preflight_symlink_validator(step: &crate::tools::ladder::ValidatedStep) -> Result<(), String> {
    let Some(program) = step.args.get("validator_program").and_then(Value::as_str) else {
        return Ok(());
    };
    // Match Command's path lookup without executing the validator during an offer.
    let executable = |path: &Path| std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0);
    let available = if program.contains('/') {
        executable(Path::new(program))
    } else {
        !program.is_empty() && std::env::var_os("PATH").is_some_and(|path|
            std::env::split_paths(&path).any(|dir| executable(&dir.join(program))))
    };
    if !available {
        return Err("validated-symlink-validator-not-executable".into());
    }
    Ok(())
}

pub(super) fn resolve_config_ownership(item: &Interactable) -> Result<(Option<u32>, Option<u32>), String> {
    let uid = item.owner.as_deref().map(crate::atoms::files::resolve_uid).transpose()?;
    let gid = item.group.as_deref().map(crate::atoms::files::resolve_gid).transpose()?;
    Ok((uid, gid))
}

pub(super) struct ConfigFileRollback {
    postimage_sha256: String,
    backup: Option<(PathBuf, String, std::fs::Metadata)>,
}

impl ConfigFileRollback {
    pub(super) fn from_projection(projection: crate::tools::files::ProjectionReceipt, before: std::fs::Metadata) -> Self {
        Self {
            postimage_sha256: projection.target_sha256,
            backup: Some((projection.backup_path, projection.before_sha256, before)),
        }
    }

    fn read_regular(path: &Path) -> Result<(Vec<u8>, std::fs::Metadata), String> {
        let read = || -> std::io::Result<_> {
            let mut file = crate::atoms::ask::open_read_only_with_flags(path, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(std::io::Error::other("not a regular file"));
            }
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok((bytes, metadata))
        };
        read().map_err(|error| format!("config-rollback-read-failed {}: {error}", path.display()))
    }

    pub(super) fn restore(&self, target: &Path, key: Option<&crate::atoms::r#do::InvocationKey>) -> Result<(), String> {
        use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
        let mut envelope = AtomEnvelope::for_active_press(
            "config-acceptance-restore", serde_json::json!({"target": target}), true,
        );
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
            "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", "config-acceptance-restore", "",
        ));
        let verified = std::cell::Cell::new(false);
        let outcome = crate::atoms::comparison::execute_envelope_once(
            &mut envelope, key,
            || Ok(serde_json::json!({"restored": verified.get()})),
            |observed| Ok(if observed["restored"].as_bool() == Some(true) { CompareOutcome::Current } else { CompareOutcome::Different }),
            |_| Ok(Value::Null), |_, _| Ok(None),
            |authorization, invocation, _, _, _| {
                // Backups contain bytes, not the original ownership and mode.
                let preimage = self.backup.as_ref().map(|(backup_path, before_sha, metadata)| {
                    let (bytes, _) = Self::read_regular(backup_path)?;
                    if format!("{:x}", Sha256::digest(&bytes)) != *before_sha {
                        return Err(format!("config-rollback-backup-changed {}", backup_path.display()));
                    }
                    Ok((bytes, metadata))
                }).transpose()?;
                let (current, _) = Self::read_regular(target)?;
                if format!("{:x}", Sha256::digest(&current)) != self.postimage_sha256 {
                    return Err(format!("config-rollback-target-changed {}", target.display()));
                }
                if let Some((bytes, metadata)) = preimage {
                    let mode = metadata.mode() & 0o7777;
                    crate::tools::files::internal_file_write(&authorization, *invocation, target, &bytes,
                        crate::tools::files::FileWriteOptions { write_bytes: true, mode: Some(mode),
                            uid: Some(metadata.uid()), gid: Some(metadata.gid()), backup_to: None })?;
                    let (after, restored) = Self::read_regular(target)?;
                    if after != bytes || restored.mode() & 0o7777 != mode
                        || restored.uid() != metadata.uid() || restored.gid() != metadata.gid()
                    {
                        return Err(format!("config-rollback-readback-mismatch {}", target.display()));
                    }
                } else {
                    // Compiled-absent proposals have no backup; restore absence.
                    crate::tools::files::internal_remove_file(&authorization, *invocation, target)?;
                    match crate::atoms::ask::nofollow_metadata(target) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                        _ => return Err(format!("config-rollback-absence-not-verified {}", target.display())),
                    }
                }
                crate::atoms::touch::record_lane(target, "interactable");
                verified.set(true);
                Ok(serde_json::json!({"restored": true}))
            },
            |_, _, _| Ok(()),
        )?;
        if outcome != CompareOutcome::Different {
            return Err(format!("config-rollback-not-executed: {outcome:?}"));
        }
        Ok(())
    }
}

pub(crate) fn run_file_config_proposal(
    path: &Path,
    proposal_id: &str,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    // The catalog already holds engine-run.lock. Load a coherent, read-only
    // snapshot of the pending item and its backing row before touching files.
    let (item, backing) = {
        let connection = crate::ledger::reader()?.ok_or("config-acceptance-ledger-absent")?;
        let snapshot = connection.unchecked_transaction().map_err(|error| error.to_string())?;
        let Some(item) = crate::ledger::load_proposal_on(&snapshot, proposal_id)? else {
            let deed = crate::ledger::load_completion_deed_on(&snapshot, proposal_id)?;
            drop(snapshot);
            if let Some(deed) = deed { return super::catalog::replay_completion(deed); }
            let feed = make_feed(Vec::new());
            if crate::bands::config_propose::hermes_appearance::has_current_successful_completion(&feed, proposal_id)? {
                return Ok(ActionOutcome::no_output());
            }
            return Err(format!("interactable-unknown-id {proposal_id}"));
        };
        if item.kind != "hard-stamp" || item.extra.contains_key("command_proposal")
            || item.extra.contains_key("staff_proposal") {
            return Err("config-file-proposal-kind-stale".into());
        }
        if item.extra.contains_key("json_key_proposal")
            && invocation.and_then(crate::Invocation::key).is_none()
        {
            return Err("json-key-owner-acceptance-required".into());
        }
        let backing = crate::ledger::proposal_backing_on(&snapshot, path, &item.id)?;
        (item, backing)
    };
    let key = invocation.and_then(crate::Invocation::key);
    let continuation = prepare_config_act_continuation(&item)?
        .filter(|continuation| !continuation.steps.is_empty());
    if continuation.is_some() && key.is_none() {
        return Err("config-acceptance-owner-invocation-required".into());
    }
    let (mut receipt, rollback) = accept_config_file_locked(path, &item, backing.as_ref(), key)?;
    let (acts, failed_step) = continuation.as_ref()
        .map(|continuation| run_config_act_continuation(continuation, key)).unwrap_or_default();
    if continuation.is_some() {
        receipt["module_acts"] = Value::Array(acts.clone());
    }
    let settlement = if let Some(step_id) = failed_step {
        Err(format!("config-acceptance-module-act-failed step_id={step_id}"))
    } else {
        crate::ledger::with_proposal_transaction(|connection| {
            let mut pending = crate::ledger::load_proposal_on(connection, proposal_id)?
                .ok_or("interactable-acceptance-proposal-no-longer-pending")?;
            // Catalog triage can change while the continuation is running.
            // Keep every other proposal field in the settlement comparison.
            let mut expected = item.clone();
            pending.silenced = false;
            pending.silenced_at = None;
            expected.silenced = false;
            expected.silenced_at = None;
            if serde_json::to_value(&pending).map_err(|error| error.to_string())?
                != serde_json::to_value(&expected).map_err(|error| error.to_string())?
                || crate::ledger::proposal_backing_on(connection, path, proposal_id)? != backing
            {
                return Err("interactable-acceptance-proposal-changed".into());
            }
            let receipts = if item.extra.contains_key("json_key_proposal")
                || item.extra.get("compiled_target_absent").and_then(Value::as_bool) == Some(true)
            {
                Vec::new()
            } else {
                vec![serde_json::json!({
                    "schema": "harmonia.config_state.receipt.v1", "config_state": "interactable",
                    "id": item.id, "target": item.target_path, "reference_id": item.reference_source_path,
                    "score": item.recognition_score, "actuator": receipt.clone(),
                })]
            };
            let changed = receipt["changed"].as_bool() == Some(true)
                || acts.iter().any(|act| act["changed"].as_bool() == Some(true));
            let disposition = if changed { crate::ledger::CompletionDisposition::Applied }
                else { crate::ledger::CompletionDisposition::AlreadyTrue };
            if !crate::bands::config_propose::resolve_config_proposal_locked(
                connection, proposal_id, &item.kind, disposition, changed, &receipts,
            )? {
                return Err("interactable-acceptance-proposal-no-longer-pending".into());
            }
            Ok(())
        })
    };
    if let Err(mut error) = settlement {
        receipt["ok"] = Value::Bool(false);
        receipt["has_run"] = Value::Bool(false);
        if let Some(rollback) = rollback {
            let restored = item.target_path.as_deref().ok_or("interactable-target-path-absent".to_string())
                .and_then(|target| rollback.restore(target, key));
            match restored {
                Ok(()) => {
                    receipt["rollback"] = serde_json::json!({"ok": true, "file_restored": true});
                    if let Some(continuation) = &continuation {
                        let recovery = restore_config_systemd(continuation, &acts, key);
                        if recovery.iter().any(|act| act["ok"].as_bool() == Some(false)) {
                            error.push_str("; rollback-systemd-failed");
                            receipt["rollback"]["ok"] = Value::Bool(false);
                        }
                        receipt["rollback"]["systemd"] = Value::Array(recovery);
                    }
                }
                Err(restore_error) => {
                    receipt["rollback"] = serde_json::json!({"ok": false, "error": restore_error});
                    error.push_str(&format!("; rollback-failed: {restore_error}"));
                }
            }
        }
        receipt["first_missing_signal"] = serde_json::json!(error);
        return ActionOutcome::receipt(receipt, true, Some(error));
    }
    ActionOutcome::receipt(receipt, true, None)
}

fn restore_config_systemd(
    continuation: &ConfigActContinuation,
    acts: &[Value],
    key: Option<&crate::atoms::r#do::InvocationKey>,
) -> Vec<Value> {
    // Reapply only systemd steps that could have loaded the rejected bytes.
    // In particular, do not replay generic command or staff acts as rollback.
    continuation.steps.iter().zip(acts)
        .filter(|(step, act)| step.tool == "systemd" && act["executed"].as_bool() != Some(false))
        .map(|(step, _)| match crate::atoms::systemd::execute_after_config_acceptance(step, key) {
            Ok(outcome) => serde_json::json!({"step_id": step.step_id, "ok": outcome.ok, "message": outcome.message}),
            Err(error) => serde_json::json!({"step_id": step.step_id, "ok": false, "error": error}),
        }).collect()
}

pub(super) fn prepare_config_act_continuation(
    item: &Interactable,
) -> Result<Option<ConfigActContinuation>, String> {
    let binding = item
        .extra
        .get("config_act_binding")
        .filter(|binding| !binding.is_null())
        .cloned();
    let binding = match binding {
        Some(binding) => binding,
        None => recover_config_act_binding(item)?,
    };
    let binding = binding
        .as_object()
        .ok_or("config-act-manifest-binding-invalid")?;
    let manifest_path = binding
        .get("manifest_path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or("config-act-manifest-binding-invalid")?;
    let manifest_sha = binding
        .get("manifest_sha256")
        .and_then(Value::as_str)
        .filter(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .ok_or("config-act-manifest-binding-invalid")?;
    let target_step_id = binding
        .get("target_step_id")
        .and_then(Value::as_str)
        .filter(|step_id| !step_id.is_empty())
        .ok_or("config-act-manifest-binding-invalid")?;
    if !manifest_path.is_absolute()
        || manifest_path.file_name().and_then(|name| name.to_str()) != Some("manifest.json")
        || manifest_path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            != Some(item.module_id.as_str())
    {
        return Err("config-act-manifest-binding-invalid".into());
    }
    let manifest_bytes = read_config_act_manifest(&manifest_path)?;
    let observed_sha = format!("{:x}", Sha256::digest(&manifest_bytes));
    if observed_sha != manifest_sha {
        return Err("config-act-manifest-binding-stale".into());
    }
    let profile_index = binding.get("selected_profile_index")
        .and_then(Value::as_str).map(PathBuf::from);
    let manifest = crate::tools::ladder::load_ladder_manifest_with_context(
        &manifest_path, false, profile_index.as_deref(),
    )?;
    if manifest.id != item.module_id {
        return Err("config-act-module-binding-stale".into());
    }
    let steps = crate::tools::ladder::validate_ladder(&manifest)
        .map_err(|error| format!("config-act-manifest-invalid {}", error.first_missing_signal()))?;
    let final_manifest_bytes = read_config_act_manifest(&manifest_path)?;
    if format!("{:x}", Sha256::digest(&final_manifest_bytes)) != manifest_sha {
        return Err("config-act-manifest-binding-stale".into());
    }
    let target_index = steps
        .iter()
        .position(|step| step.step_id == target_step_id)
        .ok_or("config-act-target-step-binding-stale")?;
    let routines = crate::tools::routine::project_manifest_routines(&manifest, &steps)?;
    let mut after_target = Vec::new();
    for (index, step) in steps.into_iter().enumerate().skip(target_index) {
        if let Some(projected_children) = routines.get(&step.step_id) {
            let children: Vec<_> = projected_children.iter().map(|child| crate::tools::ladder::ValidatedStep {
                step_id: child.name.clone(), tool: child.tool.clone(),
                permutation: child.permutation.clone(), args: child.args.clone(),
                on_failure: child.on_failure,
            }).collect();
            let (start, owner_names) = if index == target_index {
                let target = item.target_path.as_deref().ok_or("hard-stamp-target-missing")?;
                let mut owners = Vec::new();
                for (child_index, child) in children.iter().enumerate() {
                    if config_step_owns_target(child, &manifest, target)? {
                        owners.push(child_index);
                    }
                }
                if owners.len() != 1 { return Err("config-act-target-owner-unresolved".into()); }
                let owner_index = owners[0];
                let owner = &projected_children[owner_index];
                // Service-runtime splits known-good placements into numbered children,
                // while its systemd epilogue still names the managed-files producer.
                let managed_place = owner.tool == "place-file" && owner.permutation == "place"
                    && owner.name.starts_with("managed-place-");
                (owner_index + 1, [Some(owner.name.as_str()), managed_place.then_some("managed-files")])
            } else { (0, [None, None]) };
            // Child names are local to their routine, not to the manifest.
            after_target.extend(children.into_iter().skip(start).map(|step| (step, owner_names)));
        } else if index > target_index {
            after_target.push((step, [None, None]));
        }
    }
    let mut continuation_steps = Vec::new();
    for (mut step, owner_names) in after_target.into_iter().filter(|(step, _)| {
        (step.tool == "systemd" && matches!(step.permutation.as_str(),
            "daemon-reload" | "restart" | "reload" | "user-daemon-reload" | "user-restart" | "user-try-restart"))
        || (step.tool == "command"
            && step.permutation == "act"
            && step.args.get("observation").and_then(Value::as_object)
                .and_then(|observation| observation.get("kind"))
                .and_then(Value::as_str) == Some("module_changed_before_step"))
        || (step.tool == "staff" && step.permutation == "ask")
    }) {
        resolve_post_accept_routine_args(&mut step, &owner_names);
        if step.args.values().any(config_act_has_routine_reference) {
            return Err("config-act-routine-context-unavailable".into());
        }
        continuation_steps.push(step);
    }
    Ok(Some(ConfigActContinuation {
        manifest,
        steps: continuation_steps,
        active_lane: binding.get("active_lane").and_then(Value::as_str).map(str::to_owned),
    }))
}

fn resolve_post_accept_routine_args(
    step: &mut crate::tools::ladder::ValidatedStep,
    owner_names: &[Option<&str>],
) {
    if step.tool == "systemd" {
        step.args.retain(|key, value| {
            !matches!(key.as_str(), "source_dir" | "source_sha" | "source_reference" | "source_remote")
                || config_act_routine_reference(value).is_none()
        });
    }
    for value in step.args.values_mut() {
        resolve_post_accept_routine_value(value, owner_names);
    }
}

fn resolve_post_accept_routine_value(value: &mut Value, owner_names: &[Option<&str>]) {
    if let Some((from, default)) = config_act_routine_reference(value) {
        // An accepted file is the only material change witnessed by this continuation.
        *value = match from.rsplit_once('.') {
            Some((owner, "truthful_changed" | "changed")) if owner_names.contains(&Some(owner)) => {
                Value::Bool(true)
            }
            Some(("pull-repo" | "build" | "binary-install", "changed")) => Value::Bool(false),
            _ => match default {
                Some(default) => default.clone(),
                None => return,
            },
        };
        return;
    }
    match value {
        Value::Object(map) => map.values_mut().for_each(|item| resolve_post_accept_routine_value(item, owner_names)),
        Value::Array(items) => items.iter_mut().for_each(|item| resolve_post_accept_routine_value(item, owner_names)),
        _ => {}
    }
}

fn config_act_routine_reference(value: &Value) -> Option<(&str, Option<&Value>)> {
    let map = value.as_object()?;
    if !map.keys().all(|key| key == "from" || key == "default") {
        return None;
    }
    Some((map.get("from")?.as_str()?, map.get("default")))
}

fn config_act_has_routine_reference(value: &Value) -> bool {
    match value {
        Value::Object(map) => config_act_routine_reference(value).is_some()
            || map.values().any(config_act_has_routine_reference),
        Value::Array(items) => items.iter().any(config_act_has_routine_reference),
        _ => false,
    }
}

/// Resolve old rows from current source rather than silently accepting an
/// unloaded file when their optional binding is absent or null.
fn recover_config_act_binding(item: &Interactable) -> Result<Value, String> {
    if item.module_id.is_empty() || item.module_id.contains('/')
        || item.module_id.contains('\\') || item.module_id == "." || item.module_id == ".."
    {
        return Err("config-act-module-identity-invalid".into());
    }
    let (profile, profile_index) = crate::device_profile::resolve_certificate_profile()?;
    if !profile.modules.contains(&item.module_id) {
        return Err("config-act-module-not-in-worn-profile".into());
    }
    let module_root = crate::default_module_root(&profile_index);
    let loaded = crate::bands::stage_profile::groups::load_profile_module_for_authority(
        &module_root, &item.module_id, profile.package_authority.as_ref(),
    )?;
    let crate::LoadedModule::Ladder(manifest) = loaded;
    let manifest_path = manifest.base_dir.join("manifest.json");
    let bytes = read_config_act_manifest(&manifest_path)?;
    let steps = crate::tools::ladder::validate_ladder(&manifest)
        .map_err(|error| format!("config-act-manifest-invalid {}", error.first_missing_signal()))?;
    let routines = crate::tools::routine::project_manifest_routines(&manifest, &steps)?;
    let target = item.target_path.as_deref().ok_or("hard-stamp-target-missing")?;
    let mut owners = Vec::new();
    for step in &steps {
        let mut owns = config_step_owns_target(step, &manifest, target)?;
        if let Some(children) = routines.get(&step.step_id) {
            for child in children {
                let child = crate::tools::ladder::ValidatedStep {
                    step_id: child.name.clone(), tool: child.tool.clone(),
                    permutation: child.permutation.clone(), args: child.args.clone(),
                    on_failure: child.on_failure,
                };
                owns |= config_step_owns_target(&child, &manifest, target)?;
            }
        }
        if owns { owners.push(step.step_id.clone()); }
    }
    if owners.len() != 1 {
        return Err("config-act-target-owner-unresolved".into());
    }
    if read_config_act_manifest(&manifest_path)? != bytes {
        return Err("config-act-manifest-binding-stale".into());
    }
    Ok(serde_json::json!({
        "manifest_path": manifest_path,
        "manifest_sha256": format!("{:x}", Sha256::digest(&bytes)),
        "target_step_id": owners[0], "selected_profile_index": profile_index,
    }))
}

fn config_step_owns_target(
    step: &crate::tools::ladder::ValidatedStep,
    manifest: &crate::tools::ladder::LadderManifest,
    target: &Path,
) -> Result<bool, String> {
    if step.tool == "place-file" && step.permutation == "place" {
        return Ok(step.args.get("path").and_then(Value::as_str).map(Path::new) == Some(target));
    }
    if step.tool != "files" { return Ok(false); }
    match step.permutation.as_str() {
        "json-key-proposal" => Ok(step.args.get("target").and_then(Value::as_str)
            .map(Path::new) == Some(target)),
        "managed-files" => Ok(crate::bands::managed_files::materialize_managed_files(step, manifest)?
            .iter().any(|file| Path::new(&file.path) == target)),
        "compile-fragments" => Ok(step.args.get("target_path").or_else(|| step.args.get("output_path"))
            .and_then(Value::as_str).map(Path::new) == Some(target)),
        "converge" | "directory-sync" => {
            let Some(root) = step.args.get("target_root").and_then(Value::as_str) else { return Ok(false); };
            if let Some(files) = step.args.get("files").and_then(Value::as_array) {
                return Ok(files.iter().filter_map(Value::as_str)
                    .any(|relative| Path::new(root).join(relative) == target));
            }
            if step.permutation != "directory-sync" { return Ok(false); }
            let Ok(relative) = target.strip_prefix(root) else { return Ok(false); };
            crate::atoms::files::validate_relative_path(relative)?;
            let Some(source) = step.args.get("source_root").and_then(Value::as_str) else { return Ok(false); };
            Ok(crate::bands::managed_files::resolve_ladder_path(manifest, source).join(relative).is_file())
        }
        _ => Ok(false),
    }
}

pub(super) fn read_config_act_manifest(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = crate::atoms::ask::open_read_only_with_flags(path, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).map_err(|error| {
        format!("config-act-manifest-read-failed {}: {error}", path.display())
    })?;
    let metadata = file.metadata().map_err(|error| {
        format!("config-act-manifest-stat-failed {}: {error}", path.display())
    })?;
    if !metadata.is_file() || metadata.len() > 256 * 1024 {
        return Err("config-act-manifest-not-regular-or-too-large".into());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| {
        format!("config-act-manifest-read-failed {}: {error}", path.display())
    })?;
    Ok(bytes)
}

fn run_config_act_continuation(
    continuation: &ConfigActContinuation,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> (Vec<Value>, Option<String>) {
    let mut receipts = Vec::new();
    let mut failed_step = None;
    for step in &continuation.steps {
        let precondition = match if step.tool == "command" {
            crate::tools::routine::command_precondition(&step.args)
        } else {
            Ok(None)
        } {
            Ok(precondition) => precondition,
            Err(error) => {
                receipts.push(serde_json::json!({"step_id":step.step_id,"ok":false,"error":error}));
                failed_step.get_or_insert_with(|| step.step_id.clone());
                break;
            }
        };
        if let Some(precondition) = precondition {
            let argv = precondition.args.iter().map(String::as_str).collect::<Vec<_>>();
            let probe = crate::tools::command::capture_with_options(
                &precondition.program,
                &argv,
                crate::tools::command::CaptureOptions::new()
                    .cwd(precondition.cwd.as_deref())
                    .timeout_secs(
                        precondition
                            .timeout_secs
                            .unwrap_or(crate::tools::command::DEFAULT_TIMEOUT_SECS),
                    ),
            );
            if !probe.ok {
                let signal: String = probe.stderr.lines().next().unwrap_or("").chars().take(512).collect();
                receipts.push(serde_json::json!({"step_id":step.step_id,"ok":false,
                    "executed":false,"precondition_exit_code":probe.code,
                    "first_missing_signal": if signal.is_empty() { "command-precondition-failed" } else { &signal }}));
                failed_step.get_or_insert_with(|| step.step_id.clone());
                if continuation.manifest.isolation.as_deref() == Some("per-step") {
                    continue;
                }
                break;
            }
        }
        let result = if step.tool == "systemd" {
            crate::atoms::systemd::execute_after_config_acceptance(step, invocation)
                .map(|outcome| {
                    let mut receipt = serde_json::json!({
                        "step_id": step.step_id, "tool": step.tool,
                        "permutation": step.permutation, "ok": outcome.ok,
                        "changed": outcome.changed, "skipped": outcome.skipped,
                        "executed": !outcome.skipped && outcome.command.is_some(), "message": outcome.message,
                    });
                    if !outcome.ok {
                        if let Some(command) = &outcome.command {
                            receipt["exit_code"] = serde_json::json!(command.code);
                            let signal: String = command.stderr.lines().next().unwrap_or("").chars().take(512).collect();
                            receipt["first_missing_signal"] = serde_json::json!(
                                if signal.is_empty() { "systemd-action-failed" } else { &signal }
                            );
                        }
                    }
                    (outcome, receipt)
                })
        } else if step.tool == "staff" && step.permutation == "ask" {
            crate::tools::staff::execute_validated_step(
                step, true, continuation.active_lane.as_deref(), invocation,
            ).map(|outcome| {
                let mut receipt = serde_json::json!({
                    "step_id": step.step_id, "tool": step.tool,
                    "permutation": step.permutation, "ok": outcome.ok,
                    "changed": outcome.changed, "skipped": outcome.skipped,
                    "executed": !outcome.skipped && outcome.command.is_some(), "message": outcome.message,
                });
                if !outcome.ok {
                    if let Some(command) = &outcome.command {
                        receipt["exit_code"] = serde_json::json!(command.code);
                        let signal: String = command.stderr.lines().next().unwrap_or("").chars().take(512).collect();
                        receipt["first_missing_signal"] = serde_json::json!(
                            if signal.is_empty() { "staff-ask-failed" } else { &signal }
                        );
                    }
                }
                (outcome, receipt)
            })
        } else {
            crate::atoms::command::execute_validated_step_after_config_acceptance(
                step, &continuation.manifest.base_dir,
                continuation.active_lane.as_deref(), invocation,
            )
        };
        let (outcome, mut receipt) = match result {
            Ok(result) => result,
            Err(error) => {
                receipts.push(serde_json::json!({"step_id":step.step_id,"ok":false,"error":error}));
                failed_step.get_or_insert_with(|| step.step_id.clone());
                break;
            }
        };
        if !outcome.ok && receipt.get("first_missing_signal").is_none() {
            let signal: String = outcome.command.as_ref()
                .and_then(|command| command.stderr.lines().next())
                .unwrap_or("").chars().take(512).collect();
            receipt["first_missing_signal"] = serde_json::json!(
                if signal.is_empty() { "command-act-failed" } else { &signal }
            );
        }
        receipt["module_id"] = serde_json::json!(continuation.manifest.id);
        receipts.push(receipt);
        if !outcome.ok {
            failed_step.get_or_insert_with(|| step.step_id.clone());
            if step.on_failure == crate::tools::ladder::OnFailure::Stop
                && continuation.manifest.isolation.as_deref() != Some("per-step")
            {
                break;
            }
        }
    }
    (receipts, failed_step)
}

fn accept_config_file_locked(
    path: &Path,
    item: &Interactable,
    backing: Option<&(String, Vec<u8>)>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<(Value, Option<ConfigFileRollback>), String> {
    if item.extra.contains_key("json_key_proposal") {
        let state = backing.map(|(state, _)| state.as_str())
            .ok_or("json-key-proposal-preimage-absent")?;
        return json_key::accept_locked(path, item, state, invocation);
    }
    let path = path.to_path_buf();
    let backup_root = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("interactables-backups");
    let target_path = item
        .target_path
        .as_deref()
        .ok_or_else(|| "interactable-target-path-absent".to_string())?;
    let reference_source_path = item
        .reference_source_path
        .as_deref()
        .ok_or_else(|| "interactable-reference-source-absent".to_string())?;
    crate::atoms::files::validate_interactable_target(target_path)?;
    let compiled_target_absent = item
        .extra
        .get("compiled_target_absent")
        .and_then(Value::as_bool)
        == Some(true);
    // Snapshot bytes are state in the keyed source row, never a side file.
    let desired_bytes = backing.map(|(_, source)| source.as_slice())
        .ok_or_else(|| format!("interactable-reference-source-row-absent {}", item.id))?;
    let reference_mode = 0o644;
    let reference_sha256 = format!("{:x}", Sha256::digest(desired_bytes));
    let (mut receipt, rollback) = if compiled_target_absent {
        if item.live_sha.is_some()
            || item
                .reference_sha
                .as_deref()
                .is_some_and(|reference_sha| reference_sha != reference_sha256.as_str())
        {
            return Err("compiled-absent-interactable-preimage-invalid".to_string());
        }
        let expected_id = crate::bands::config_propose::compiled_absent_proposal_id(
            target_path,
            &reference_sha256,
        );
        if item.id != expected_id {
            return Err("compiled-absent-interactable-id-binding-invalid".to_string());
        }
        if reference_source_path.file_name().and_then(|name| name.to_str())
            != Some(format!("{}.source", item.id).as_str())
            || reference_source_path
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                != Some("proposal-sources")
        {
            return Err("compiled-absent-reference-snapshot-binding-invalid".to_string());
        }
        match crate::atoms::ask::nofollow_metadata(target_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(format!("compiled-absent-target-appeared {}", target_path.display())),
            Err(error) => {
                return Err(format!(
                    "compiled-absent-target-observe-failed {}: {error}",
                    target_path.display()
                ))
            }
        }
        let parent = target_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_metadata = crate::atoms::ask::nofollow_metadata(parent).map_err(|error| {
            format!(
                "compiled-absent-target-parent-observe-failed {}: {error}",
                parent.display()
            )
        })?;
        if parent_metadata.file_type().is_symlink() || !parent_metadata.file_type().is_dir() {
            return Err(format!(
                "compiled-absent-target-parent-not-directory {}",
                parent.display()
            ));
        }
        let mut default_uid = parent_metadata.uid();
        let mut default_gid = parent_metadata.gid();
        if let Some(owner) = item
            .owner
            .as_deref()
            .filter(|owner| item.group.is_none() && owner.parse::<u32>().is_err())
        {
            let (owner_uid, owner_gid) =
                crate::bands::managed_files::compile_fragments_owner_primary_ids(owner)?;
            default_uid = owner_uid;
            default_gid = owner_gid;
        }
        let desired_uid = item
            .owner
            .as_deref()
            .map(crate::atoms::files::resolve_uid)
            .transpose()?
            .unwrap_or(default_uid);
        let desired_gid = item
            .group
            .as_deref()
            .map(crate::atoms::files::resolve_gid)
            .transpose()?
            .unwrap_or(default_gid);
        let desired_mode = item.mode.unwrap_or(reference_mode);
        let projectio_receipt = crate::tools::files::internal_project_absent(
            invocation,
            crate::tools::files::AbsentProjectionRequest {
                target: target_path,
                desired_bytes,
                mode: desired_mode,
                uid: desired_uid,
                gid: desired_gid,
                witness: crate::tools::files::projection_owner(operator_hand()),
            },
        )?;
        let receipt = serde_json::json!({
            "schema": "harmonia.interactables.hard_stamp.receipt.v1",
            "ok": true,
            "id": item.id.clone(),
            "kind": "hard-stamp",
            "backup_path": projectio_receipt.backup_path.clone(),
            "backed_up_to": projectio_receipt.backup_path,
            "before_sha256": projectio_receipt.before_sha256,
            "reference_sha256": projectio_receipt.struck_sha256,
            "target_sha256": projectio_receipt.target_sha256,
            "target": item.target_path.clone(),
            "reference_source": item.reference_source_path.clone(),
            "compiled_target_absent": true,
            "changed": true,
        });
        (receipt, ConfigFileRollback { postimage_sha256: projectio_receipt.target_sha256, backup: None })
    } else {
        let target_metadata = crate::atoms::ask::nofollow_metadata(target_path).map_err(|error| {
            format!(
                "interactable-target-stat-failed {}: {error}",
                target_path.display()
            )
        })?;
        if !target_metadata.file_type().is_file() {
            return Err(format!(
                "interactable-target-not-regular-file {}",
                target_path.display()
            ));
        }
        let (owner, group) = resolve_config_ownership(item)?;
        let desired_uid = owner.unwrap_or_else(|| target_metadata.uid());
        let desired_gid = group.unwrap_or_else(|| target_metadata.gid());
        let desired_mode = item.mode.unwrap_or_else(|| target_metadata.mode() & 0o7777);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos().to_string())
            .unwrap_or_else(|_| "0".to_string());
        let backup = backup_root.join(&item.id).join(format!(
            "{}-{}",
            stamp,
            target_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("target")
        ));
        // Bind acceptance to the owner's bytes the proposal was calculated from.
        // Projectio rechecks this same preimage after preparing the backup.
        let mut target_file = crate::atoms::ask::open_read_only_with_flags(target_path, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .map_err(|error| format!("interactable-target-open-failed {}: {error}", target_path.display()))?;
        let preimage_metadata = target_file.metadata().map_err(|error| error.to_string())?;
        let mut preimage = Vec::new();
        target_file.read_to_end(&mut preimage).map_err(|error| error.to_string())?;
        if item.live_sha.as_deref().is_some_and(|expected| expected != format!("{:x}", Sha256::digest(&preimage))) {
            return Err("interactable-live-preimage-changed".to_string());
        }
        let projectio_receipt = crate::tools::files::internal_project_if_current(invocation, crate::tools::files::ProjectionRequest {
            target: target_path,
            desired_bytes,
            mode: desired_mode,
            uid: desired_uid,
            gid: desired_gid,
            backup_path: &backup,
            witness: crate::tools::files::projection_owner(operator_hand()),
        }, &preimage, &preimage_metadata)?;
        let receipt = serde_json::json!({
            "schema": "harmonia.interactables.hard_stamp.receipt.v1",
            "ok": true,
            "id": item.id.clone(),
            "kind": "hard-stamp",
            "backup_path": projectio_receipt.backup_path.clone(),
            "backed_up_to": projectio_receipt.backup_path.clone(),
            "before_sha256": projectio_receipt.before_sha256.clone(),
            "reference_sha256": projectio_receipt.struck_sha256.clone(),
            "target_sha256": projectio_receipt.target_sha256.clone(),
            "target": item.target_path.clone(),
            "reference_source": item.reference_source_path.clone(),
            "changed": true,
        });
        (receipt, ConfigFileRollback::from_projection(projectio_receipt, preimage_metadata))
    };
    receipt["has_run"] = serde_json::Value::Bool(true);
    receipt["config_state"] = serde_json::Value::String("interactable".into());
    Ok((receipt, Some(rollback)))
}


pub(crate) fn run_command_proposal(
    path: &Path,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let payload = item
        .extra
        .get("command_proposal")
        .and_then(Value::as_object)
        .ok_or("command-proposal-payload-missing")?;
    let step_id = payload
        .get("step_id")
        .and_then(Value::as_str)
        .ok_or("command-proposal-step-binding-missing")?;
    let manifest_path = item
        .reference_source_path
        .as_deref()
        .ok_or("command-proposal-manifest-binding-missing")?;
    if !manifest_path.is_absolute()
        || manifest_path.file_name().and_then(|name| name.to_str()) != Some("manifest.json")
        || manifest_path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            != Some(item.module_id.as_str())
    {
        return Err("command-proposal-manifest-binding-invalid".to_string());
    }
    let metadata = crate::atoms::ask::nofollow_metadata(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-stat-failed {}: {error}", manifest_path.display())
    })?;
    if !metadata.file_type().is_file() || metadata.len() > 256 * 1024 {
        return Err("command-proposal-manifest-not-regular-or-too-large".to_string());
    }
    let manifest_bytes = crate::atoms::ask::bytes(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-read-failed {}: {error}", manifest_path.display())
    })?;
    let manifest_sha = format!("{:x}", Sha256::digest(&manifest_bytes));
    if payload.get("manifest_sha256").and_then(Value::as_str) != Some(manifest_sha.as_str())
        || item.reference_sha.as_deref() != Some(manifest_sha.as_str())
    {
        return Err("command-proposal-manifest-digest-stale".to_string());
    }
    let id_material = format!("{}\0{step_id}\0{}", item.module_id, manifest_path.display());
    let expected_id = format!("config-proposal-{:x}", Sha256::digest(id_material.as_bytes()));
    if item.id != expected_id {
        return Err("command-proposal-id-binding-invalid".to_string());
    }
    let manifest = crate::tools::ladder::load_ladder_manifest(manifest_path)?;
    if manifest.id != item.module_id {
        return Err("command-proposal-module-binding-stale".to_string());
    }
    let step = manifest
        .ladder
        .iter()
        .find(|step| step.step_id == step_id)
        .ok_or("command-proposal-step-binding-stale")?;
    if step.tool != "command" || step.permutation != "propose" {
        return Err("command-proposal-step-permutation-stale".to_string());
    }
    let resolved_args = crate::tools::routine::resolve_args(&step.args, &manifest.constants)?;
    let stored_args = payload
        .get("arguments")
        .ok_or("command-proposal-arguments-missing")?;
    if serde_json::to_value(&resolved_args).map_err(|error| error.to_string())? != *stored_args {
        return Err("command-proposal-arguments-stale".to_string());
    }
    let contract = crate::tools::get("command").ok_or("command-proposal-command-tool-unavailable")?;
    let propose = contract
        .permutation("propose")
        .ok_or("command-proposal-permutation-unavailable")?;
    crate::tools::routine::validate_args(step_id, propose, &resolved_args)
        .map_err(|error| format!("command-proposal-manifest-invalid {}", error.defect))?;
    crate::tools::routine::validate_command_precondition(step_id, "command", "propose", &resolved_args)
        .map_err(|error| format!("command-proposal-manifest-invalid {}", error.defect))?;
    let observation = resolved_args
        .get("observation")
        .and_then(Value::as_object)
        .ok_or("command-proposal-observation-binding-missing")?;
    let expected_stdout = observation
        .get("expected_stdout")
        .and_then(Value::as_str)
        .ok_or("command-proposal-desired-state-missing")?;
    if observation.get("expected_exit_code").and_then(Value::as_i64) != Some(0) {
        return Err("command-proposal-desired-exit-code-invalid".to_string());
    }
    let desired_sha = format!("{:x}", Sha256::digest(expected_stdout.as_bytes()));
    let desired = payload
        .get("desired")
        .ok_or("command-proposal-desired-binding-missing")?;
    if desired.get("exit_code").and_then(Value::as_i64) != Some(0)
        || desired.get("stdout_sha256").and_then(Value::as_str) != Some(desired_sha.as_str())
    {
        return Err("command-proposal-desired-binding-stale".to_string());
    }
    let preimage = payload
        .get("preimage")
        .and_then(Value::as_object)
        .ok_or("command-proposal-preimage-missing")?;
    let preimage_exit = preimage
        .get("exit_code")
        .and_then(Value::as_i64)
        .ok_or("command-proposal-preimage-exit-code-missing")?;
    let preimage_sha = preimage
        .get("stdout_sha256")
        .and_then(Value::as_str)
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or("command-proposal-preimage-digest-invalid")?;
    if item.live_sha.as_deref() != Some(preimage_sha) {
        return Err("command-proposal-preimage-binding-stale".to_string());
    }
    let mut args = resolved_args;
    let mut observation = args
        .get("observation")
        .cloned()
        .and_then(|value| value.as_object().cloned())
        .ok_or("command-proposal-observation-binding-missing")?;
    observation.insert("preimage".to_string(), Value::Object(preimage.clone()));
    args.insert("observation".to_string(), Value::Object(observation));
    let act = contract
        .permutation("act")
        .ok_or("command-proposal-act-permutation-unavailable")?;
    crate::tools::routine::validate_args(step_id, act, &args)
        .map_err(|error| format!("command-proposal-act-invalid {}", error.defect))?;
    crate::tools::routine::validate_command_precondition(step_id, "command", "act", &args)
        .map_err(|error| format!("command-proposal-act-invalid {}", error.defect))?;
    let current_bytes = crate::atoms::ask::bytes(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-reread-failed {}: {error}", manifest_path.display())
    })?;
    if format!("{:x}", Sha256::digest(&current_bytes)) != manifest_sha {
        return Err("command-proposal-manifest-changed-before-act".to_string());
    }
    let invocation_key = invocation
        .and_then(crate::Invocation::key)
        .ok_or("command-proposal-owner-acceptance-required")?;
    let validated = crate::tools::routine::ValidatedStep {
        step_id: step.step_id.clone(),
        tool: "command".to_string(),
        permutation: "act".to_string(),
        args,
        on_failure: step.on_failure.clone(),
    };
    let outcome = crate::atoms::command::execute_validated_step_without_receipt_files(
        &validated,
        &manifest.base_dir,
        Some(invocation_key),
    )?;
    if !outcome.ok {
        let signal = outcome
            .command
            .as_ref()
            .map(|result| result.stderr.as_str())
            .filter(|signal| !signal.is_empty())
            .unwrap_or(outcome.message.as_str());
        return Err(format!("command-proposal-act-refused: {signal}"));
    }
    let receipt = serde_json::json!({
        "schema": "harmonia.interactables.hard_stamp.receipt.v1",
        "ok": true,
        "id": item.id,
        "kind": "hard-stamp",
        "command_proposal": {
            "step_id": step_id,
            "manifest_sha256": manifest_sha,
            "accepted": true,
            "changed": outcome.changed,
            "converged": true,
            "preimage_exit_code": preimage_exit,
            "preimage_stdout_sha256": preimage_sha,
            "desired_stdout_sha256": desired_sha,
            "command_exit_code": outcome.command.as_ref().map(|result| result.code)
        }
    });
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
            id: item.id.clone(), kind: item.kind.clone(),
            disposition: crate::ledger::CompletionDisposition::Applied, changed: outcome.changed,
            receipts: Vec::new(),
        },
    )?;
    ActionOutcome::receipt(receipt, true, None)
}
