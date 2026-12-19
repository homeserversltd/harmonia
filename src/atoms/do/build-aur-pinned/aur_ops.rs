pub(crate) use crate::atoms::ask::build_aur_pinned::{
    ArtifactLockObservation, Observation, Verdict,
};
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use crate::OperationOutcome;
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
    invocation: Option<crate::atoms::r#do::InvocationKey>,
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
        &mut envelope, stamp, invocation.as_ref(),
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
            let result = mutation::build_pinned(&authorization, *key, receipt_dir, receipt_name, package,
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

mod mutation {
    use super::{Observation, Verdict};
    use crate::atoms;
    use crate::atoms::comparison::ActionAuthorization;
    use crate::OperationOutcome;
    use std::collections::BTreeMap;
    use std::path::Path;

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_pinned(
        authorization: &ActionAuthorization,
        invocation: atoms::r#do::InvocationKey,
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
                    invocation,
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
}
