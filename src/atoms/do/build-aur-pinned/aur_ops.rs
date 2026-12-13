pub(crate) use crate::atoms::ask::build_aur_pinned::{
    ArtifactLockObservation, Observation, Verdict,
};
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use crate::{OperationOutcome, Profile};
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) struct BuildRun {
    pub observation: Observation,
    pub outcome: CompareOutcome,
    pub movement: Option<OperationOutcome>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_pinned(
    receipt_dir: &Path,
    receipt_name: &str,
    package: &str,
    lock_path: &Path,
    build_root: &Path,
    source_dir: Option<&str>,
    builder_user: Option<&str>,
    timeout_secs: u64,
    install: bool,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    pins: &BTreeMap<String, String>,
) -> Result<BuildRun, String> {
    let declaration = crate::atoms::declaration::get("ratchet-aur-package")?
        .ok_or("unknown-declaration-ratchet-aur-package")?;
    let mut envelope = AtomEnvelope::for_active_press("ratchet-aur-package", serde_json::json!({"package": package}), apply);
    let observation = std::cell::RefCell::new(None::<Observation>);
    let movement = std::cell::RefCell::new(None::<OperationOutcome>);
    let stamp = crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "ratchet-aur-package", "build-aur-pinned", "");
    let outcome = declaration.execute_envelope_once(
        &mut envelope, stamp, invocation,
        || {
            let value = crate::atoms::ask::build_aur_pinned::probe::ratchet(package, lock_path, None, install)?;
            let projected = serde_json::json!({"verdict": value.verdict.as_str(), "installed_version": value.installed_version,
                "pinned_version": value.lock.pinned_version, "pinned_pkgbuild_sha": value.lock.pkgbuild_sha});
            *observation.borrow_mut() = Some(value);
            Ok(projected)
        },
        |_| Ok(match observation.borrow().as_ref().ok_or("aur-observation-missing")?.verdict {
            Verdict::Current => CompareOutcome::Current,
            Verdict::BehindPin => CompareOutcome::Different,
            Verdict::UpstreamMovedPastPin => CompareOutcome::Blocked,
        }),
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let observed = observation.borrow();
            let result = mutation::build_pinned(&authorization, key, receipt_dir, receipt_name, package,
                lock_path, build_root, source_dir, builder_user, timeout_secs, install, apply,
                observed.as_ref().ok_or("aur-observation-missing")?, pins)?;
            let value = serde_json::json!({"ok": result.ok, "changed": result.changed, "skipped": result.skipped, "message": result.message});
            *movement.borrow_mut() = Some(result);
            Ok(value)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(BuildRun { observation: observation.into_inner().ok_or("aur-observation-missing")?, outcome, movement: movement.into_inner() })
}

pub(crate) fn report(
    log: &Path,
    verdict: Verdict,
    outcome: &OperationOutcome,
) -> Result<(), String> {
    let name = log
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "aur-attest-log-name-invalid".to_string())?;
    let receipt_name = name
        .strip_suffix("")
        .ok_or_else(|| "aur-attest-log-suffix-invalid".to_string())?;
    let receipt_path = log.with_file_name(format!("{receipt_name}.json"));
    crate::atoms::attest::build_aur_pinned::report(
        log,
        &receipt_path,
        verdict.as_str(),
        outcome.ok,
        outcome.message.clone(),
    )
}

pub(crate) fn verify_artifact_lock(
    lock_path: &Path,
    profile: Option<&str>,
    receipt_dir: &Path,
) -> Result<OperationOutcome, String> {
    let observation = crate::atoms::ask::install_aur_pinned::artifact_lock(
        lock_path,
        profile,
        receipt_dir,
        false,
    )?;
    crate::atoms::attest::build_aur_pinned::write_pinned_artifacts_receipt(
        &receipt_dir.join("run.json"),
        &observation.receipt,
    )?;
    let outcome = OperationOutcome {
        ok: observation.ok,
        changed: false,
        skipped: false,
        message: format!("{} artifacts verified", observation.artifact_count),
        command: None,
    };
    crate::atoms::attest::attest(
        &receipt_dir.join("artifact-lock"),
        &crate::atoms::Receipt {
            atom: "ratchet-aur-package-observe".into(),
            ok: observation.ok,
            drift: crate::atoms::Drift::Current,
            message: format!(
                "artifact-lock count={}; first_missing_signal={}",
                observation.artifact_count, observation.first_missing_signal
            ),
        },
        &[], false)?;
    Ok(outcome)
}

pub(crate) fn pinned_artifacts_command(
    action: &str,
    profile: &Profile,
    lock_path: &Path,
    receipt_dir: &Path,
    args: &[String],
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<(), String> {
    if action != "bless" {
        let witness = crate::atoms::projectio::engine_state_witness();
        crate::atoms::projectio::engine_make_dir(&witness, receipt_dir).map_err(|e| e.to_string())?;
    }
    match action {
        "check" => {
            let observation =
                crate::atoms::ask::install_aur_pinned::pinned_artifacts_check(profile, lock_path)?;
            crate::atoms::attest::build_aur_pinned::write_pinned_artifacts_receipt(
                &receipt_dir.join("run.json"),
                &observation.receipt,
            )?;
            println!("schema=harmonia.pinned_artifacts.check.v1");
            crate::hyalos::forward_receipt(
                "schema=harmonia.pinned_artifacts.check.v1",
                &format!(
                    "schema=harmonia.pinned_artifacts.check.v1 ok={}",
                    observation.ok
                ),
                Some(
                    serde_json::json!({"schema": "harmonia.pinned_artifacts.check.v1", "ok": observation.ok}),
                ),
                Some(observation.ok),
                    None,
);
            println!("ok={}", observation.ok);
            println!("profile_id={}", profile.id);
            println!("artifact_count={}", observation.artifact_count);
            println!("first_missing_signal={}", observation.first_missing_signal);
            println!("receipt_dir={}", receipt_dir.display());
            if observation.ok {
                Ok(())
            } else {
                Err(observation.first_missing_signal)
            }
        }
        "nudge" => mutation::pinned_artifacts_nudge(profile, lock_path, receipt_dir, args),
        "bless" => mutation::pinned_artifacts_bless(profile, lock_path, receipt_dir, args, invocation),
        other => Err(format!("unsupported pinned-artifacts action {other}")),
    }
}

mod mutation {
    use super::{Observation, Verdict};
    use crate::atoms;
    use crate::atoms::ask::build_aur_pinned::probe::load_pinned_lock;
    use crate::atoms::comparison::ActionAuthorization;
    use crate::OperationOutcome;
    use crate::{
        hyalos, value_arg, value_arg_string, PinnedArtifact, PinnedArtifactsLock,
        Profile,
    };
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use crate::atoms::{comparison, projectio};

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_pinned(
        authorization: &ActionAuthorization,
        invocation: &atoms::r#do::InvocationKey,
        receipt_dir: &Path,
        receipt_name: &str,
        package: &str,
        lock_path: &Path,
        build_root: &Path,
        source_dir: Option<&str>,
        builder_user: Option<&str>,
        timeout_secs: u64,
        install: bool,
        apply: bool,
        observation: &Observation,
        pins: &BTreeMap<String, String>,
    ) -> Result<OperationOutcome, String> {
        if observation.verdict != Verdict::BehindPin {
            return Err("ratchet-aur-package-act-without-behind-pin".into());
        }
        let built =
            atoms::r#do::build_aur_pinned::aur_build_pinned(authorization, invocation, || {
                atoms::r#do::build_aur_pinned::aur_build_pinned_action(
                    authorization,
                    receipt_dir,
                    receipt_name,
                    package,
                    lock_path,
                    build_root,
                    source_dir,
                    builder_user,
                    timeout_secs,
                    false,
                    apply,
                )
            })?;
        if !install || !built.ok {
            return Ok(built);
        }
        let lock = crate::atoms::aur::read_lock(lock_path, package)?;
        atoms::r#do::install_aur_pinned::aur_install_pinned(authorization, invocation, || {
            atoms::r#do::install_aur_pinned::run(
                &atoms::r#do::install_aur_pinned::Plan {
                    receipt_dir: receipt_dir.to_path_buf(),
                    receipt_name: format!("{receipt_name}.install"),
                    build_receipt: receipt_dir.join(format!("{receipt_name}.json")),
                    package: package.to_string(),
                    expected_version: lock.pinned_version,
                    timeout_secs,
                    ignored: pins
                        .keys()
                        .filter(|name| name.as_str() != package)
                        .cloned()
                        .collect(),
                    target_pinned: pins.contains_key(package),
                },
                apply,
                Some(invocation),
            )
        })
    }


    pub(super) fn write_pinned_lock(
        lock_path: &Path,
        lock: &PinnedArtifactsLock,
    ) -> Result<(), String> {
        let witness = projectio::engine_state_witness();
        if let Some(parent) = lock_path.parent() {
            projectio::engine_make_dir(&witness, parent).map_err(|e| e.to_string())?;
        }
        let value = serde_json::to_value(lock).map_err(|e| e.to_string())?;
        let mut bytes = serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        projectio::engine_put(&witness, lock_path, &bytes, 0o644).map_err(|e| e.to_string())
    }

    pub(super) fn pinned_artifacts_nudge(
        profile: &Profile,
        lock_path: &Path,
        receipt_dir: &Path,
        args: &[String],
    ) -> Result<(), String> {
        let lock = load_pinned_lock(lock_path)?;
        let name = required_value_string(args, "--artifact")?;
        let candidate = required_value(args, "--candidate")?;
        let version = required_value_string(args, "--version")?;
        let expected_sha = required_value_string(args, "--sha256")?;
        let actual_sha = crate::atoms::ask::install_aur_pinned::sha256_file(&candidate)?;
        let ok = actual_sha.eq_ignore_ascii_case(&expected_sha);
        let staged_path = receipt_dir
            .join("candidates")
            .join(&name)
            .join(candidate.file_name().unwrap_or_default());
        if ok {
            let witness = projectio::engine_state_witness();
            if let Some(parent) = staged_path.parent() {
                projectio::act_scratch_make_dir(&witness, parent).map_err(|e| e.to_string())?;
            }
            if staged_path.exists() { projectio::act_scratch_remove(&witness, &staged_path).map_err(|e| e.to_string())?; }
            projectio::act_scratch_copy(&witness, &candidate, &staged_path, None)
                .map_err(|e| format!("candidate-stage-failed {}: {e}", staged_path.display()))?;
            let mode = fs::metadata(&candidate)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            projectio::act_scratch_mode(&witness, &staged_path, mode)
                .map_err(|e| e.to_string())?;
        }
        let first_missing_signal = if ok {
            "none"
        } else {
            "candidate-sha256-mismatch"
        };
        crate::atoms::attest::build_aur_pinned::write_pinned_artifacts_receipt(
            &receipt_dir.join("run.json"),
            &json!({
                "schema": "harmonia.pinned_artifacts.nudge.v1",
                "ok": ok,
                "mutation": false,
                "profile_id": profile.id,
                "lock_path": lock_path,
                "artifact": name,
                "candidate": candidate,
                "candidate_version": version,
                "expected_sha256": expected_sha,
                "actual_sha256": actual_sha,
                "staged_path": if ok { Some(staged_path) } else { None },
                "current_lock": lock.artifacts.get(&name),
                "first_missing_signal": first_missing_signal,
                "meaning": "candidate staged for manual proof; blessed known-good lock not advanced",
            }),
        )?;
        println!("schema=harmonia.pinned_artifacts.nudge.v1");
        hyalos::forward_receipt(
            "schema=harmonia.pinned_artifacts.nudge.v1",
            &format!("schema=harmonia.pinned_artifacts.nudge.v1 ok={}", ok),
            Some(serde_json::json!({"schema": "harmonia.pinned_artifacts.nudge.v1", "ok": ok})),
            Some(ok),
                None,
);
        println!("ok={}", ok);
        println!("artifact={}", name);
        println!("candidate_version={}", version);
        println!("first_missing_signal={}", first_missing_signal);
        println!("receipt_dir={}", receipt_dir.display());
        if ok {
            Ok(())
        } else {
            Err(first_missing_signal.to_string())
        }
    }

    pub(super) fn pinned_artifacts_bless(
        profile: &Profile,
        lock_path: &Path,
        receipt_dir: &Path,
        args: &[String],
        invocation: Option<&atoms::r#do::InvocationKey>,
    ) -> Result<(), String> {
        let mut lock = load_pinned_lock(lock_path)?;
        if lock.profile != profile.id {
            return Err("pinned-lock-profile-mismatch".to_string());
        }
        let name = required_value_string(args, "--artifact")?;
        let candidate = required_value(args, "--candidate")?;
        let version = required_value_string(args, "--version")?;
        let expected_sha = required_value_string(args, "--sha256")?;
        let actual_sha = crate::atoms::ask::install_aur_pinned::sha256_file(&candidate)?;
        if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
            return Err("candidate-sha256-mismatch".to_string());
        }
        let apply = args.iter().any(|arg| arg == "--apply");
        let old = lock.artifacts.get(&name).cloned();
        let install_path = value_arg(args, "--install-path")
            .or_else(|| old.as_ref().map(|artifact| PathBuf::from(&artifact.path)))
            .ok_or("bless requires --install-path for new artifact")?;
        match fs::symlink_metadata(&install_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("aur-bless-install-absent-refused".into()),
            Err(e) => return Err(format!("aur-bless-install-read-failed: {e}")),
            Ok(metadata) if !metadata.is_file() => return Err("aur-bless-install-not-regular".into()),
            Ok(_) => (),
        }
        let bytes = fs::read(&candidate).map_err(|e| format!("candidate-read-failed: {e}"))?;
            if !atoms::file_sha256(&bytes).eq_ignore_ascii_case(&expected_sha) {
                return Err("candidate-sha256-mismatch".into());
            }
            let new_pin = PinnedArtifact {
                version: version.clone(), path: install_path.display().to_string(),
                sha256: expected_sha.clone(), policy: "known-good".to_string(),
                source: value_arg_string(args, "--source"),
            };
            let pin_matches = |pin: &Option<PinnedArtifact>| pin.as_ref().is_some_and(|pin| {
                pin.version == new_pin.version && pin.path == new_pin.path
                    && pin.sha256 == new_pin.sha256 && pin.policy == new_pin.policy
                    && pin.source == new_pin.source
            });
            let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
                "aur-bless", json!({"artifact": name, "install_path": install_path}), apply);
            let run = comparison::execute_envelope_once(
                &mut envelope, invocation,
                || {
                    let metadata = fs::symlink_metadata(&install_path).map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { "aur-bless-install-absent-refused".to_string() } else { format!("aur-bless-install-read-failed: {e}") })?;
                    if !metadata.is_file() { return Err("aur-bless-install-not-regular".to_string()); }
                    let installed = fs::read(&install_path).map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { "aur-bless-install-absent-refused".to_string() } else { format!("aur-bless-install-read-failed: {e}") })?;
                    Ok(json!({"bytes_differ": installed != bytes, "mode": metadata.permissions().mode() & 0o7777, "pin_matches": pin_matches(&old)}))
                },
                |observed| Ok(if observed["bytes_differ"] == true || observed["mode"] != 0o755 || observed["pin_matches"] == false {
                    crate::atoms::envelope::CompareOutcome::Different
                } else { crate::atoms::envelope::CompareOutcome::Current }),
                |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
                |authorization, _, observed, _, _| {
                    if observed["bytes_differ"] == true {
                        let backup_path = install_path.with_extension("harmonia-prev");
                        if backup_path.exists() { projectio::act_scratch_remove(&authorization, &backup_path).map_err(|e| format!("backup-failed {}: {e}", backup_path.display()))?; }
                        projectio::act_scratch_copy(&authorization, &install_path, &backup_path, None)
                            .map_err(|e| format!("backup-failed {}: {e}", backup_path.display()))?;
                        projectio::act_put(&authorization, &install_path, &bytes, Some(0o755), None, None)
                            .map_err(|e| format!("install-failed {}: {e}", install_path.display()))?;
                    } else if observed["mode"] != 0o755 {
                        projectio::act_mode(&authorization, &install_path, 0o755)
                            .map_err(|e| format!("install-mode-failed {}: {e}", install_path.display()))?;
                    }
                    if observed["pin_matches"] == false {
                        lock.artifacts.insert(name.clone(), new_pin.clone());
                        write_pinned_lock(lock_path, &lock)?;
                    }
                    Ok(serde_json::Value::Null)
                },
                |_, _, _| Ok(()),
            );
        let disposition = run.as_ref().map(|outcome| format!("{outcome:?}")).unwrap_or_else(|_| "Blocked".into());
        let stamp = crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""), "ratchet-aur-package", "aur-bless", &disposition);
        envelope.record_stamp(stamp.clone());
        crate::receipts::record_atom_stamp(stamp);
        let run = run?;
        let changed = run == crate::atoms::envelope::CompareOutcome::Different;
        let witness = projectio::engine_state_witness();
        projectio::engine_make_dir(&witness, receipt_dir).map_err(|e| e.to_string())?;
        crate::atoms::attest::build_aur_pinned::write_pinned_artifacts_receipt(
            &receipt_dir.join("run.json"),
            &json!({
                "schema": "harmonia.pinned_artifacts.bless.v1",
                "ok": true,
                "mutation": changed,
                "profile_id": profile.id,
                "lock_path": lock_path,
                "artifact": name,
                "old_lock": old,
                "new_lock": lock.artifacts.get(&name),
                "candidate": candidate,
                "candidate_version": version,
                "sha256": expected_sha,
                "install_path": install_path,
                "first_missing_signal": "none",
                "meaning": if changed { "known-good lock advanced and artifact relocked" } else if run == crate::atoms::envelope::CompareOutcome::Current { "artifact already current" } else { "bless planned; rerun with --apply to advance lock" },
            }),
        )?;
        println!("schema=harmonia.pinned_artifacts.bless.v1");
        hyalos::forward_receipt(
            "schema=harmonia.pinned_artifacts.bless.v1",
            &format!("schema=harmonia.pinned_artifacts.bless.v1 ok={}", true),
            Some(serde_json::json!({"schema": "harmonia.pinned_artifacts.bless.v1", "ok": true})),
            Some(true),
                None,
);
        println!("ok=true");
        println!("mutation={}", changed);
        println!("artifact={}", name);
        println!("candidate_version={}", version);
        println!("first_missing_signal=none");
        println!("receipt_dir={}", receipt_dir.display());
        Ok(())
    }

    pub(super) fn required_value(args: &[String], name: &str) -> Result<PathBuf, String> {
        value_arg(args, name).ok_or_else(|| format!("missing required {name} <path>"))
    }

    pub(super) fn required_value_string(args: &[String], name: &str) -> Result<String, String> {
        value_arg_string(args, name).ok_or_else(|| format!("missing required {name} <value>"))
    }
}
