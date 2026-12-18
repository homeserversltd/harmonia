use crate::*;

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

pub(crate) fn is_hometv_update_profile(profile: &Profile) -> bool {
    normalize_profile_id(&profile.id) == "hometv" && normalize_profile_id(&profile.identity) == "hometv"
}

#[cfg(test)]
pub(crate) use is_hometv_update_profile as is_tv_update_profile;
