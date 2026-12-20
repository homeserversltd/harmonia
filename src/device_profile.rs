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

pub(crate) fn is_hometv_update_profile(profile: &Profile) -> bool {
    normalize_profile_id(&profile.id) == "hometv" && normalize_profile_id(&profile.identity) == "hometv"
}
