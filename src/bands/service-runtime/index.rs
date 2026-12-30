pub(crate) mod fetch_artifact;
pub(crate) mod lowering;
pub(crate) mod source_steps;
pub(crate) mod ratchet_steps;
pub(crate) mod service_steps;
pub(crate) mod xenia;

pub(crate) use lowering::{
    binary_content_matches, finalize_installed_state_proof,
    service_runtime_material_gates, xenia_source_sha_changed,
};

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use crate::tools::release_binary::{capture_receipt, release_envelope, required_string, safe_asset, stable_installed_observation, valid_sha256, InstalledObservation, PreparedTarget};

/// Resolve a third-party archive only from the component's appliance source
/// declaration. This lane does not change the Git or internal flag resolvers.
fn external_archive(component: &str, asset: &str) -> Result<(String, String, Vec<u8>), String> {
    let config_path = crate::bands::source_authority::appliance_config_path();
    let config: Value = serde_json::from_slice(&fs::read(&config_path)
        .map_err(|_| "external-release-sources-unreadable".to_string())?)
        .map_err(|_| "external-release-sources-invalid".to_string())?;
    let source = config.get("sources").and_then(|sources| sources.get(component))
        .ok_or_else(|| format!("external-release-source-missing component={component}"))?;
    if source.get("ref").and_then(Value::as_str) != Some("latest") {
        return Err("external-release-ref-must-be-latest".into());
    }
    if source.get("asset").and_then(Value::as_str) != Some(asset) {
        return Err("external-release-declared-asset-mismatch".into());
    }
    let candidates = source.get("candidates").and_then(Value::as_array)
        .filter(|candidates| !candidates.is_empty())
        .ok_or("external-release-candidates-missing")?;
    let mut refusals = Vec::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let kind = candidate.get("kind").and_then(Value::as_str).unwrap_or("");
        let locator = candidate.get("url").and_then(Value::as_str).unwrap_or("");
        match crate::atoms::ask::fetch_artifact::fetch_external_archive(kind, locator, asset) {
            Ok((tag, bytes)) => return Ok((kind.to_owned(), tag, bytes)),
            Err(reason) if reason == "external-release-digest-mismatch"
                || reason == "external-release-sidecar-invalid"
                || reason == "external-release-sidecar-name-mismatch" => return Err(reason),
            Err(reason) => refusals.push(format!("candidate={} kind={} signal={}", index + 1, kind, reason)),
        }
    }
    Err(format!("external-release-candidates-exhausted component={component} {}", refusals.join("; ")))
}

struct PinnedArchive<'a> {
    tag: &'a str,
    archive_sha256: &'a str,
    binary_sha256: &'a str,
}

fn pinned_external_archive(component: &str, asset: &str, tag: &str, digest: &str) -> Result<(String, Vec<u8>), String> {
    let config_path = crate::bands::source_authority::appliance_config_path();
    let config: Value = serde_json::from_slice(&fs::read(&config_path)
        .map_err(|_| "external-release-sources-unreadable".to_string())?)
        .map_err(|_| "external-release-sources-invalid".to_string())?;
    let source = config.get("sources").and_then(|s| s.get(component))
        .ok_or_else(|| format!("external-release-source-missing component={component}"))?;
    if source.get("asset").and_then(Value::as_str) != Some(asset) {
        return Err("external-release-declared-asset-mismatch".into());
    }
    let candidates = source.get("candidates").and_then(Value::as_array)
        .filter(|c| !c.is_empty()).ok_or("external-release-candidates-missing")?;
    let mut refusals = Vec::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let kind = candidate.get("kind").and_then(Value::as_str).unwrap_or("");
        let locator = candidate.get("url").and_then(Value::as_str).unwrap_or("");
        match crate::atoms::ask::fetch_artifact::fetch_pinned_external_archive(kind, locator, asset, tag) {
            Ok(bytes) => {
                if !crate::atoms::file_sha256(&bytes).eq_ignore_ascii_case(digest) {
                    return Err("pinned-release-archive-digest-mismatch".into());
                }
                return Ok((kind.to_owned(), bytes));
            }
            Err(reason) => refusals.push(format!("candidate={} kind={} signal={}", index + 1, kind, reason)),
        }
    }
    Err(format!("pinned-release-candidates-exhausted component={component} {}", refusals.join("; ")))
}

// Refuse a missing manager before any resolution or promotion.
fn require_user_manager(user: &str) -> Result<(), String> {
    crate::atoms::ask::account_manager_ids(user).map(|_| ())
}

fn running_service_sha(service: &str, service_user: Option<&str>) -> Result<String, String> {
    let observe = || match service_user {
        Some(user) => crate::atoms::ask::account_systemd_state_query("main-pid", service, user, 30),
        None => crate::atoms::ask::systemd_state_query("main-pid", service, false, None, 30),
    };
    let first = observe();
    if !first.ok {
        if let Some(user) = service_user {
            if first.stderr == "release-binary-user-manager-absent" { return Err(first.stderr); }
            require_user_manager(user)?;
        }
    }
    let pid = first.stdout.trim().parse::<u32>().ok().filter(|pid| *pid > 0)
        .filter(|_| first.ok).ok_or("external-release-service-main-pid-unavailable")?;
    let bytes = fs::read(format!("/proc/{pid}/exe"))
        .map_err(|_| "external-release-service-process-image-unreadable")?;
    let second = observe();
    if !second.ok {
        if let Some(user) = service_user {
            if second.stderr == "release-binary-user-manager-absent" { return Err(second.stderr); }
            require_user_manager(user)?;
        }
    }
    if !second.ok || second.stdout.trim().parse::<u32>().ok() != Some(pid) {
        return Err("external-release-service-main-pid-changed".into());
    }
    Ok(crate::atoms::file_sha256(&bytes))
}

fn restart_release_service(
    receipt_dir: &Path, name: &str, service: &str, service_user: Option<&str>,
    invocation: &crate::atoms::r#do::InvocationKey,
) -> Result<crate::OperationOutcome, String> {
    match service_user {
        Some(user) => crate::tools::systemd::run_release_account_restart(receipt_dir, name, service, user, invocation),
        None => crate::tools::systemd::run_action(receipt_dir, name, "restart", Some(service), false, None, 30, true, true, Some(invocation)),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_external_archive(
    component: &str, asset: &str, member: &str, service: &str, path: &Path, mode: u32,
    receipt_dir: &Path, apply: bool, invocation: Option<&crate::atoms::r#do::InvocationKey>,
    observed: &InstalledObservation, pinned: Option<PinnedArchive<'_>>, service_user: Option<&str>,
    receipt: &mut Option<Value>,
) -> Result<crate::OperationOutcome, String> {
    if let Some(user) = service_user { require_user_manager(user)?; }
    if !safe_asset(service) || !service.ends_with(".service") {
        return Err("external-release-service-invalid".into());
    }
    let old_sha = observed.sha256.as_deref().ok_or("external-release-birth-binary-missing")?;
    let (provider, tag, binary) = if let Some(pin) = pinned {
        if !crate::atoms::ask::fetch_artifact::safe_nested_member(member) { return Err("pinned-release-member-invalid".into()); }
        if !asset.ends_with(".tar.gz") { return Err("pinned-release-archive-kind-unsupported".into()); }
        if !valid_sha256(pin.archive_sha256) { return Err("pinned-release-archive-digest-invalid".into()); }
        if !valid_sha256(pin.binary_sha256) { return Err("pinned-release-binary-digest-invalid".into()); }
        let current = old_sha.eq_ignore_ascii_case(pin.binary_sha256);
        if current || !apply {
            if stable_installed_observation(path)? != *observed {
                return Err("external-release-standing-target-changed-during-resolution".into());
            }
            release_envelope(component, path, apply, invocation, observed, pin.binary_sha256, true, false,
                "external-release-invocation-key-missing", |_| Err("external-release-unexpected-placement".into()))?;
            return Ok(crate::OperationOutcome { ok: true, changed: false, skipped: true,
                message: format!("{} tag={}", if current {"external-release-current"} else {"external-release-planned"}, pin.tag), command: None });
        }
        let (provider, archive) = pinned_external_archive(component, asset, pin.tag, pin.archive_sha256)?;
        let binary = crate::atoms::ask::fetch_artifact::extract_pinned_tar(&archive, member)?;
        if !crate::atoms::file_sha256(&binary).eq_ignore_ascii_case(pin.binary_sha256) {
            return Err("pinned-release-binary-digest-mismatch".into());
        }
        (provider, pin.tag.to_owned(), binary)
    } else {
        let (provider, tag, archive) = external_archive(component, asset)?;
        let binary = crate::atoms::ask::fetch_artifact::extract_archive_member(&archive, member)?;
        (provider, tag, binary)
    };
    let desired_sha = crate::atoms::file_sha256(&binary);
    if stable_installed_observation(path)? != *observed {
        return Err("external-release-standing-target-changed-during-resolution".into());
    }
    if old_sha == desired_sha || !apply {
        let current = old_sha == desired_sha;
        release_envelope(component, path, apply, invocation, observed, &desired_sha, false, false,
            "external-release-invocation-key-missing", |_| Err("external-release-unexpected-placement".into()))?;
        return Ok(crate::OperationOutcome { ok: true, changed: false, skipped: true,
            message: format!("{} provider={provider} tag={tag}", if current {"external-release-current"} else {"external-release-planned"}), command: None });
    }
    let invocation = invocation.ok_or("external-release-invocation-key-missing")?;
    if running_service_sha(service, service_user)? != old_sha {
        return Err("external-release-standing-process-identity-mismatch".into());
    }
    let old_bytes = fs::read(path).map_err(|_| "external-release-standing-binary-unreadable")?;
    if crate::atoms::file_sha256(&old_bytes) != old_sha || stable_installed_observation(path)? != *observed {
        return Err("external-release-standing-target-changed-before-placement".into());
    }
    let ownership = crate::place_file::DeclaredOwnership { uid: observed.uid, gid: observed.gid };
    let (_, placed) = release_envelope(component, path, apply, Some(invocation), observed, &desired_sha, false, false,
        "external-release-invocation-key-missing", |invocation| {
    match crate::place_file::execute(crate::place_file::PlaceFileRequest {
        path, declared_bytes: &binary, mode: Some(mode), ownership,
        backup: crate::place_file::BackupPolicy::None, invocation: Some(invocation), pre_write_validator: None,
    }) {
        Ok(placed) => Ok(placed),
        Err(signal) => {
            let current = stable_installed_observation(path);
            let restored = match current {
                Ok(ref now) if now.sha256.as_deref() == Some(old_sha) => running_service_sha(service, service_user).is_ok_and(|sha| sha == old_sha),
                Ok(ref now) if now.sha256.as_deref() == Some(desired_sha.as_str()) => {
                    crate::place_file::execute(crate::place_file::PlaceFileRequest {
                        path, declared_bytes: &old_bytes, mode: observed.mode,
                        ownership: crate::place_file::DeclaredOwnership { uid: observed.uid, gid: observed.gid },
                        backup: crate::place_file::BackupPolicy::None, invocation: Some(invocation), pre_write_validator: None,
                    }).is_ok() && running_service_sha(service, service_user).is_ok_and(|sha| sha == old_sha)
                }
                _ => false,
            };
            return Err(format!("external-release-placement-failed: {signal} rollback_process_verified={restored}"));
        }
    }
    })?;
    let placed = placed.ok_or("external-release-placement-missing")?;
    let restarted = restart_release_service(
        receipt_dir, "external-release-restart", service, service_user, invocation
    );
    let result = match restarted {
        Ok(outcome) if outcome.ok && outcome.changed => running_service_sha(service, service_user).and_then(|sha| {
            if sha != desired_sha { return Err("external-release-running-identity-mismatch".into()); }
            if stable_installed_observation(path)?.sha256.as_deref() != Some(desired_sha.as_str()) {
                return Err("external-release-installed-readback-mismatch".into());
            }
            Ok(())
        }),
        Ok(_) => Err("external-release-restart-failed-or-skipped".into()),
        Err(error) => Err(format!("external-release-restart-failed: {error}")),
    };
    if let Err(signal) = result {
        // Preserve a manager-loss refusal even when the systemd observation
        // became unknown after placement; still attempt the existing rollback.
        let signal = match service_user {
            Some(user) if require_user_manager(user).is_err() => "release-binary-user-manager-absent".to_string(),
            _ => signal,
        };
        let restore = if stable_installed_observation(path).is_ok_and(|now| now.sha256.as_deref() == Some(desired_sha.as_str())) {
            crate::place_file::execute(crate::place_file::PlaceFileRequest {
                path, declared_bytes: &old_bytes, mode: observed.mode,
                ownership: crate::place_file::DeclaredOwnership { uid: observed.uid, gid: observed.gid },
                backup: crate::place_file::BackupPolicy::None, invocation: Some(invocation), pre_write_validator: None,
            })
        } else { Err("external-release-rollback-target-changed".into()) };
        let restored = match restore {
            Ok(_) => restart_release_service(receipt_dir, "external-release-restore-restart", service, service_user, invocation)
                .and_then(|outcome| if outcome.ok { running_service_sha(service, service_user) } else { Err("restore-restart-failed".into()) })
                .is_ok_and(|sha| sha == old_sha),
            Err(_) => false,
        };
        return Err(format!("{signal} rollback_process_verified={restored}"));
    }
    crate::atoms::attest::attest(&receipt_dir.join("harmonia"), &placed.receipt, &[], placed.movement.changed())?;
    capture_receipt(receipt_dir, receipt, &json!({
        "component": component, "asset": asset, "path": path, "selected_tag": tag, "provider": provider,
        "installed_sha256": desired_sha, "observed": observed.receipt_value(),
        "attempt": "place-and-restart", "state": "installed-and-running",
        "service": service, "running_sha256": desired_sha, "changed": true, "skipped": false
    }))?;
    Ok(crate::OperationOutcome { ok: true, changed: true, skipped: false,
        message: "external-release-installed-and-running".into(), command: None })
}

fn is_external_archive(args: &BTreeMap<String, Value>) -> bool {
    ["release_tag", "archive_sha256", "binary_sha256"].iter().any(|key| args.contains_key(*key))
        || args.get("archive_member").and_then(Value::as_str).is_some()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_release_binary(
    args: &BTreeMap<String, Value>, receipt_dir: &Path, apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>, module_id: &str,
    routine_id: Option<&str>, step_id: &str,
) -> Result<crate::OperationOutcome, String> {
    if !is_external_archive(args) {
        return crate::tools::release_binary::execute(
            args, receipt_dir, apply, invocation, module_id, routine_id, step_id,
            super::member_flag::resolve_binary_component,
        );
    }
    let crate::bands::routine::RoutineChildExecution { outcome, outputs, .. } = execute_release_binary_with_outputs(args, receipt_dir, apply, invocation, module_id, routine_id, step_id)?;
    let verified_current = outputs.get("verified_current").and_then(Value::as_bool) == Some(true);
    let committed = apply && outcome.ok && (!outcome.skipped || verified_current);
    let value = json!({
        "tool": "release-binary", "component": args.get("component"), "step_id": step_id,
        "ok": outcome.ok, "skipped": outcome.skipped, "verified_current": verified_current,
        "changed": outcome.changed, "committed": committed,
        "source_sha": if committed { outputs.get("source_sha").cloned() } else { None },
        "selected_tag": if committed { outputs.get("selected_tag").cloned() } else { None },
    });
    crate::write_json(&receipt_dir.join(format!("{step_id}.json")), &value)?;
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_release_binary_with_outputs(
    args: &BTreeMap<String, Value>, receipt_dir: &Path, apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>, module_id: &str,
    routine_id: Option<&str>, step_id: &str,
) -> Result<crate::bands::routine::RoutineChildExecution, String> {
    if !is_external_archive(args) {
        return crate::tools::release_binary::execute_with_outputs(
            args, receipt_dir, apply, invocation, module_id, routine_id, step_id,
            super::member_flag::resolve_binary_component,
        );
    }
    let mut receipt = None;
    let outcome = match crate::tools::release_binary::prepare_target(args, receipt_dir, module_id, routine_id, step_id, &mut receipt)? {
        PreparedTarget::Skipped(outcome) => outcome,
        PreparedTarget::Ready { component, asset, path, mode, observed } => {
            let service_user = match args.get("service_user") {
                None | Some(Value::Null) => None,
                Some(Value::String(user)) if !user.is_empty() => Some(user.as_str()),
                Some(_) => return Err("release-binary-service-user-invalid".into()),
            };
            if ["release_tag", "archive_sha256", "binary_sha256"].iter().any(|key| args.contains_key(*key)) {
                let pin = PinnedArchive {
                    tag: required_string(args, "release_tag")?,
                    archive_sha256: required_string(args, "archive_sha256")?,
                    binary_sha256: required_string(args, "binary_sha256")?,
                };
                let member = required_string(args, "archive_member")?;
                let service = required_string(args, "service")?;
                execute_external_archive(component, asset, member, service, path, mode, receipt_dir, apply, invocation, &observed, Some(pin), service_user, &mut receipt)?
            } else {
                if service_user.is_some() { return Err("release-binary-service-user-requires-pinned-release".into()); }
                let member = args.get("archive_member").and_then(Value::as_str).expect("external dispatch selected archive member");
                let service = required_string(args, "service")?;
                execute_external_archive(component, asset, member, service, path, mode, receipt_dir, apply, invocation, &observed, None, None, &mut receipt)?
            }
        }
    };
    let (outcome, outputs) = crate::tools::release_binary::project_outputs(args, outcome, receipt)?;
    Ok(crate::bands::routine::RoutineChildExecution { outcome, outputs, module_artifact_exhaustion: None })
}
