use crate::*;
use serde_json::json;
use std::path::{Path, PathBuf};

pub(crate) use crate::atoms::ask::device_profile::{
    certificate_product, certificate_profile, device_profile_certificate_path,
    legacy_engine_component_at, normalize_profile_id, own_sold_profile,
};
pub(crate) use crate::bands::report_home::refusal::{persist_fixed_refusal, write_profile_update_refusal};
pub(crate) use crate::bands::stage_profile::{
    enforce_update_suite, lawful_module_manifest_exists, resolve_certificate_profile,
    run_identity_source, verify_asserted_profile,
};
#[cfg(test)]
use crate::atoms::ask::device_profile::{load_certificate_at, DeviceProfileCertificate, DEVICE_PROFILE_SCHEMA};

pub(crate) fn validate_update_dispatch(
    args: &[String],
    key: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<(), String> {
    let requested_receipt_dir = receipt_dir_arg(args)
        .unwrap_or_else(|| PathBuf::from("/var/lib/harmonia/receipts/update-latest"));
    if let Err(reason) = parse_update_mode(args, key) {
        let receipt = json!({
            "schema": "harmonia.run_profile.v1", "ok": false, "changed": false,
            "mutation": update_apply_requested(args, key), "mode": "refused",
            "profile_id": serde_json::Value::Null, "identity": serde_json::Value::Null,
            "identity_source": "certificate", "first_missing_signal": reason,
        });
        persist_fixed_refusal(
            &requested_receipt_dir,
            "update",
            &receipt,
            &reason,
            "update-refusal-receipt-failed",
        )?;
        return Err(reason);
    }
    Ok(())
}

fn update_apply_requested(args: &[String], key: Option<&crate::atoms::r#do::InvocationKey>) -> bool {
    args.iter().any(|arg| arg == "--apply") || key.is_some()
}

#[cfg(test)]
mod tests {
    use super::{
        is_tv_update_profile, load_certificate_at, DeviceProfileCertificate, Profile,
        DEVICE_PROFILE_SCHEMA,
    };
    use std::fs;

    #[test]
    fn device_profile_tv_dispatches_tv_update() {
        let profile = Profile {
            id: "tv".to_string(),
            identity: "tv".to_string(),
            package_authority: None,
            modules: Vec::new(),
            hotfixes: Vec::new(),
            syzygy_declaration: None,
        };

        assert!(is_tv_update_profile(&profile));
    }

    #[test]
    fn certificate_ignores_foreign_syzygy_field() {
        let file = tempfile::NamedTempFile::new().expect("certificate file");
        fs::write(
            file.path(),
            r#"{
                "schema": "homeserver.device-profile.v1",
                "kernel": {
                    "profile": "homeserver",
                    "engine_component": "harmonia"
                },
                "syzygy": {
                    "schema": "foreign.invalid.syzygy.v99",
                    "gui_face": "not-a-real-face",
                    "credential_path": "/foreign/credential"
                }
            }"#,
        )
        .expect("certificate contents");
        let certificate: DeviceProfileCertificate =
            load_certificate_at(file.path()).expect("foreign syzygy is ignored");

        assert_eq!(certificate.schema, DEVICE_PROFILE_SCHEMA);
        assert_eq!(certificate.kernel.profile, "homeserver");
        assert_eq!(
            certificate.kernel.engine_component.as_deref(),
            Some("harmonia")
        );
    }
}

/// Capability for the software plane only. Its field remains private so only
/// update argument parsing can mint it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SoftwareApplyAuthorization(());

#[derive(Debug)]
pub(crate) enum UpdateMode<'a> {
    Observe,
    ApplySoftware(
        SoftwareApplyAuthorization,
        Option<&'a crate::atoms::r#do::InvocationKey>,
    ),
}

impl<'a> UpdateMode<'a> {
    pub(crate) fn from_apply_flag_with_invocation(
        apply: bool,
        invocation: Option<&'a crate::atoms::r#do::InvocationKey>,
    ) -> Self {
        if apply {
            Self::ApplySoftware(SoftwareApplyAuthorization(()), invocation)
        } else {
            Self::Observe
        }
    }

    pub(crate) fn software_authorization(&self) -> Option<&SoftwareApplyAuthorization> {
        match self {
            Self::Observe => None,
            Self::ApplySoftware(authorization, _) => Some(authorization),
        }
    }

    pub(crate) fn invocation(&self) -> Option<&crate::atoms::r#do::InvocationKey> {
        match self {
            Self::Observe => None,
            Self::ApplySoftware(_, key) => *key,
        }
    }

    pub(crate) fn is_software_apply(&self) -> bool {
        self.software_authorization().is_some()
    }
}

pub(crate) fn parse_update_mode<'a>(
    args: &[String],
    invocation: Option<&'a crate::atoms::r#do::InvocationKey>,
) -> Result<UpdateMode<'a>, String> {
    let mut apply = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--apply" if !apply => {
                apply = true;
                index += 1;
            }
            "--receipt-dir" if index + 1 < args.len() => index += 2,
            "--json" => index += 1,
            "--intent-id" => {
                args.get(index + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or("--intent-id requires <id>")?;
                index += 2;
            }
            _ => return Err("update accepts [--apply] and --receipt-dir only".to_string()),
        }
    }
    Ok(UpdateMode::from_apply_flag_with_invocation(
        apply, invocation,
    ))
}

pub(crate) fn update_from_certificate(
    args: &[String],
    invocation: crate::Invocation,
) -> Result<(), String> {
    update_from_certificate_inner(Some(args), false, None, invocation)
}

pub(crate) fn update_from_certificate_typed(
    apply: bool,
    receipt_dir: &Path,
    invocation: crate::Invocation,
) -> Result<(), String> {
    update_from_certificate_inner(None, apply, Some(receipt_dir), invocation)
}

fn update_from_certificate_inner(
    args: Option<&[String]>, apply: bool, receipt_dir: Option<&Path>,
    invocation: crate::Invocation,
) -> Result<(), String> {
    let context = invocation.context();
    let refused_run_id = context
        .map(|context| context.run_id.clone())
        .unwrap_or_else(crate::receipts::run_id_from_stamp);
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&refused_run_id);
    let requested_receipt_dir = receipt_dir.map(Path::to_path_buf)
        .or_else(|| args.and_then(receipt_dir_arg))
        .unwrap_or_else(|| PathBuf::from("/var/lib/harmonia/receipts/update-latest"));
    let write_early_refusal = |receipt: serde_json::Value,
                               reason: &str,
                               failure_label: &str,
                               _promote_latest: bool|
     -> Result<(), String> {
        persist_fixed_refusal(
            &requested_receipt_dir,
            "update",
            &receipt,
            reason,
            failure_label,
        )
    };
    let mode = match args.map(|args| parse_update_mode(args, invocation.key()))
        .unwrap_or_else(|| Ok(UpdateMode::from_apply_flag_with_invocation(apply, invocation.key()))) {
        Ok(mode) => mode,
        Err(reason) => {
            write_early_refusal(
                json!({
                    "schema": "harmonia.run_profile.v1",
                    "ok": false,
                    "mutation": false,
                    "mode": "refused",
                    "profile_id": serde_json::Value::Null,
                    "identity": serde_json::Value::Null,
                    "identity_source": "certificate",
                    "first_missing_signal": reason,
                }),
                &reason,
                "update-refusal-receipt-failed",
                true,
            )?;
            return Err(reason);
        }
    };
    let _run_lock = match try_acquire_engine_run_lock() {
        Ok(guard) => guard,
        Err(EngineRunLockFailure::Busy) => {
            let reason = "run-in-progress";
            write_early_refusal(
                json!({
                    "schema": "harmonia.run_profile.v1",
                    "ok": false,
                    "mutation": mode.is_software_apply(),
                    "mode": "refused",
                    "profile_id": serde_json::Value::Null,
                    "identity": serde_json::Value::Null,
                    "identity_source": "certificate",
                    "lock_path": engine_run_lock_path(),
                    "first_missing_signal": reason,
                }),
                reason,
                "update-refusal-receipt-failed",
                false,
            )?;
            return Err(reason.to_string());
        }
        Err(EngineRunLockFailure::Unavailable(reason)) => {
            write_early_refusal(
                json!({
                    "schema": "harmonia.run_profile.v1",
                    "ok": false,
                    "mutation": mode.is_software_apply(),
                    "mode": if mode.is_software_apply() { "apply" } else { "report-only" },
                    "profile_id": serde_json::Value::Null,
                    "identity": serde_json::Value::Null,
                    "identity_source": "certificate",
                    "lock_path": engine_run_lock_path(),
                    "first_missing_signal": reason,
                }),
                &reason,
                "update-lock-receipt-failed",
                true,
            )?;
            return Err(reason);
        }
    };
    let certificate_path = device_profile_certificate_path();
    let (profile, profile_path) = match resolve_certificate_profile() {
        Ok(resolved) => resolved,
        Err(reason) => {
            crate::interactables::household_zone::reconcile_unavailable_profile();
            write_early_refusal(
                json!({
                    "schema": "harmonia.run_profile.v1",
                    "ok": false,
                    "mutation": mode.is_software_apply(),
                    "mode": if mode.is_software_apply() { "apply" } else { "report-only" },
                    "profile_id": serde_json::Value::Null,
                    "identity": serde_json::Value::Null,
                    "identity_source": "certificate",
                    "first_missing_signal": reason,
                }),
                &reason,
                "device-profile-refusal-receipt-failed",
                true,
            )?;
            return Err(reason);
        }
    };
    crate::interactables::homeserver_clock_utc::reconcile_for_update(&profile);
    crate::interactables::household_zone::reconcile_for_update(&profile);
    if let Err(reason) = crate::bands::source_authority::validate_declared_sources(&certificate_path) {
        write_early_refusal(
            json!({
                "schema": "harmonia.run_profile.v1",
                "ok": false,
                "mutation": mode.is_software_apply(),
                "mode": if mode.is_software_apply() { "apply" } else { "report-only" },
                "profile_id": profile.id,
                "identity": profile.identity,
                "identity_source": "certificate",
                "source_validation": "blocked-before-module-mutation",
                "first_missing_signal": reason,
            }),
            &reason,
            "source-validation-refusal-receipt-failed",
            true,
        )?;
        return Err(reason);
    }
    let receipt_dir = requested_receipt_dir;
    let module_root = default_module_root(&profile_path);
    let result = crate::atoms::r#do::transaction::rolling_update_from_certificate_with_context(
        &profile,
        &module_root,
        &receipt_dir,
        mode,
        context,
    );
    crate::interactables::household_zone::reconcile_for_update(&profile);
    result
}

pub(crate) fn homeconsole_update(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: UpdateMode<'_>,
) -> Result<(), String> {
    if profile.id != "homeconsole" || profile.identity != "homeconsole" {
        let reason = format!(
            "homeconsole-update requires homeconsole/homeconsole profile, got {}/{}",
            profile.id, profile.identity
        );
        write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?;
        return Err(reason);
    }
    let suite_debt = match enforce_update_suite(profile, module_root) {
        Ok(debt) => debt,
        Err(reason) => {
            write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?;
            return Err(reason);
        }
    };
    crate::atoms::r#do::transaction::rolling_update_run(
        profile,
        module_root,
        receipt_dir,
        mode,
        None,
        suite_debt,
        homeconsole_update_lock_path(),
        materialize_homeconsole_receipt_dir,
        try_acquire_homeconsole_update_lock,
    )
}

pub(crate) fn homeserver_update(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: UpdateMode<'_>,
) -> Result<(), String> {
    if profile.id != "homeserver" || profile.identity != "homeserver" {
        let reason = format!(
            "homeserver-update requires homeserver/homeserver profile, got {}/{}",
            profile.id, profile.identity
        );
        write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?;
        return Err(reason);
    }
    let suite_debt = match enforce_update_suite(profile, module_root) {
        Ok(debt) => debt,
        Err(reason) => {
            write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?;
            return Err(reason);
        }
    };
    crate::atoms::r#do::transaction::rolling_update_run(
        profile,
        module_root,
        receipt_dir,
        mode,
        None,
        suite_debt,
        homeserver_update_lock_path(),
        materialize_homeserver_receipt_dir,
        try_acquire_homeserver_update_lock,
    )
}

pub(crate) fn is_hometv_update_profile(profile: &Profile) -> bool {
    normalize_profile_id(&profile.id) == "hometv" && normalize_profile_id(&profile.identity) == "hometv"
}

#[cfg(test)]
pub(crate) use is_hometv_update_profile as is_tv_update_profile;

pub(crate) fn hometv_update(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: UpdateMode<'_>,
) -> Result<(), String> {
    if !is_hometv_update_profile(profile) {
        let reason = format!(
            "hometv-update requires hometv/hometv profile, got {}/{}",
            profile.id, profile.identity
        );
        write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?;
        return Err(reason);
    }
    let suite_debt = match enforce_update_suite(profile, module_root) {
        Ok(debt) => debt,
        Err(reason) => {
            write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?;
            return Err(reason);
        }
    };
    crate::atoms::r#do::transaction::rolling_update_run(
        profile,
        module_root,
        receipt_dir,
        mode,
        None,
        suite_debt,
        hometv_update_lock_path(),
        materialize_hometv_receipt_dir,
        try_acquire_hometv_update_lock,
    )
}
