//! Pinned AUR install atom. Installation is gated by a successful pinned-build proof.
use crate::atoms::aur::first_blocker;
use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::r#do::install_aur::{installed_version_command, installed_version_from_result};
use crate::atoms::r#do::InvocationKey;
use crate::atoms::attest::install_aur_pinned::write as write_install_pinned_receipt;
use crate::OperationOutcome;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub receipt_dir: PathBuf,
    pub receipt_name: String,
    pub build_receipt: PathBuf,
    pub package: String,
    pub expected_version: String,
    pub timeout_secs: u64,
    pub ignored: Vec<String>,
    pub target_pinned: bool,
}

pub(crate) fn run(p: &Plan, apply: bool, invocation: Option<&InvocationKey>) -> Result<OperationOutcome, String> {
    let mut receipt = serde_json::json!({
        "schema": "harmonia.aur.install_pinned.v1", "package": p.package,
        "expected_version": p.expected_version, "ok": false, "changed": false,
        "first_blocker": null, "build_proof": p.build_receipt,
    });
    let proof: Value = match std::fs::read(&p.build_receipt) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(proof) => proof,
            Err(error) => {
                receipt["first_blocker"] =
                    Value::String(format!("pinned-build-proof-invalid: {error}"));
                write_install_pinned_receipt(
                    &p.receipt_dir.join(format!("{}.json", p.receipt_name)),
                    &receipt,
                )?;
                return Ok(OperationOutcome {
                    ok: false,
                    changed: false,
                    skipped: false,
                    message: "aur install-pinned refused before successful build proof".into(),
                    command: None,
                });
            }
        },
        Err(error) => {
            receipt["first_blocker"] =
                Value::String(format!("pinned-build-proof-missing: {error}"));
            write_install_pinned_receipt(
                &p.receipt_dir.join(format!("{}.json", p.receipt_name)),
                &receipt,
            )?;
            return Ok(OperationOutcome {
                ok: false,
                changed: false,
                skipped: false,
                message: "aur install-pinned refused before successful build proof".into(),
                command: None,
            });
        }
    };
    let proof_ok = proof.get("ok").and_then(Value::as_bool) == Some(true)
        && proof.get("schema").and_then(Value::as_str) == Some("harmonia.aur.build_pinned.v1")
        && proof
            .get("produced_package_path")
            .and_then(Value::as_str)
            .is_some()
        && proof
            .get("artifact_sha256")
            .and_then(Value::as_str)
            .is_some();
    if !proof_ok {
        receipt["first_blocker"] = Value::String("pinned-build-proof-not-successful".into());
        write_install_pinned_receipt(
            &p.receipt_dir.join(format!("{}.json", p.receipt_name)),
            &receipt,
        )?;
        return Ok(OperationOutcome {
            ok: false,
            changed: false,
            skipped: false,
            message: "aur install-pinned refused before successful build proof".into(),
            command: None,
        });
    }
    let package_path = Path::new(proof["produced_package_path"].as_str().unwrap());
    let artifact_bytes =
        std::fs::read(package_path).map_err(|e| format!("pinned-build-artifact-missing: {e}"))?;
    let artifact_sha256 = crate::atoms::file_sha256(&artifact_bytes);
    if proof["artifact_sha256"].as_str() != Some(artifact_sha256.as_str()) {
        receipt["first_blocker"] = Value::String("pinned-build-artifact-hash-mismatch".into());
        write_install_pinned_receipt(
            &p.receipt_dir.join(format!("{}.json", p.receipt_name)),
            &receipt,
        )?;
        return Ok(OperationOutcome {
            ok: false,
            changed: false,
            skipped: false,
            message: "aur install-pinned refused artifact hash mismatch".into(),
            command: None,
        });
    }
    receipt["artifact_sha256"] = Value::String(artifact_sha256);
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use crate::atoms::ask::build_aur_pinned::probe::{observe_installed_package, InstalledPackageObservation};
    let mut envelope = AtomEnvelope::for_active_press("install-aur-pinned", serde_json::json!({"package": p.package}), apply);
    let movement = std::cell::RefCell::new(None);
    let result = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, invocation,
        || match observe_installed_package(&p.package) {
            InstalledPackageObservation::Installed(version) => Ok(serde_json::json!({"version": version})),
            InstalledPackageObservation::Absent => Ok(serde_json::json!({"version": Value::Null})),
            InstalledPackageObservation::ProbeFailed(error) => Err(error),
        },
        |observed| Ok(if p.target_pinned { CompareOutcome::Held }
            else if observed["version"].as_str() == Some(p.expected_version.as_str()) { CompareOutcome::Current }
            else { CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |auth, invocation, _, _, _| {
            let install = crate::atoms::r#do::install_aur::install_built_package_with_ignores(auth, *invocation, package_path, p.timeout_secs, &p.ignored);
            let verify = installed_version_command(&p.package);
            let version = installed_version_from_result(&verify);
            let ok = install.ok && version.as_deref() == Some(p.expected_version.as_str());
            let blocker = if ok { None } else { Some(first_blocker(if !install.ok { &install } else { &verify })) };
            let changed = install.ok;
            *movement.borrow_mut() = Some((install, ok, blocker));
            Ok(serde_json::json!({"ok": ok, "changed": changed}))
        },
        |_, _, _| Ok(()),
    );
    let disposition = result.as_ref().map(|x| format!("{x:?}")).unwrap_or_else(|_| "Blocked".into());
    let stamp = crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "ratchet-aur-package", "install-aur-pinned", &disposition);
    envelope.record_stamp(stamp.clone());
    crate::receipts::record_atom_stamp(stamp);
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(error) => {
            receipt["first_blocker"] = Value::String(error.clone());
            if let Some((install, _, _)) = movement.borrow().as_ref() {
                receipt["changed"] = Value::Bool(install.ok);
                receipt["install_command"] = serde_json::to_value(install).map_err(|e| e.to_string())?;
            }
            write_install_pinned_receipt(&p.receipt_dir.join(format!("{}.json", p.receipt_name)), &receipt)?;
            return Err(error);
        }
    };
    let (ok, changed, skipped, message, command) = match (outcome, movement.into_inner()) {
        (CompareOutcome::Different, Some((install, ok, blocker))) => {
            if let Some(blocker) = blocker { receipt["first_blocker"] = Value::String(blocker); }
            (ok, install.ok, false, "aur install-pinned", Some(install))
        }
        (CompareOutcome::Current, _) => (true, false, false, "aur install-pinned current", None),
        (CompareOutcome::Planned, _) => { receipt["first_blocker"] = Value::String("planned-only".into()); (true, false, true, "aur install-pinned planned", None) },
        (CompareOutcome::Held, _) if p.target_pinned => { receipt["first_blocker"] = Value::String("profile-pinned-target-witness-only".into()); (true, false, true, "aur install-pinned target witnessed", None) },
        (other, _) => return Err(format!("aur-install-pinned-unexpected-outcome-{other:?}")),
    };
    receipt["ok"] = Value::Bool(ok);
    receipt["changed"] = Value::Bool(changed);
    write_install_pinned_receipt(
        &p.receipt_dir.join(format!("{}.json", p.receipt_name)),
        &receipt,
    )?;
    Ok(OperationOutcome {
        ok,
        changed,
        skipped,
        message: message.into(),
        command,
    })
}

pub(crate) fn aur_install_pinned(
    _authorization: &ActionAuthorization,
    _invocation: &InvocationKey,
    callback: impl FnOnce() -> Result<crate::OperationOutcome, String>,
) -> Result<crate::OperationOutcome, String> {
    callback()
}
