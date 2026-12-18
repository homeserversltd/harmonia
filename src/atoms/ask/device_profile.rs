use crate::bands::stage_profile::groups::load_profile;
use crate::Profile;
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

const DEVICE_PROFILE_CERTIFICATE: &str = "/etc/appliance/profile.json";
pub(crate) const DEVICE_PROFILE_SCHEMA: &str = "homeserver.device-profile.v1";
const HARMONIA_MODULE_ROOT: &str = "/etc/harmonia";
const SOLD_PROFILES: [&str; 3] = ["homeserver", "homesi", "hometv"];

/// The sole compatibility seat for a profile identifier read from older media.
pub(crate) fn normalize_profile_id(id: &str) -> &str {
    if id.eq_ignore_ascii_case("tv") { "hometv" } else { id }
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceProfileCertificate {
    pub(crate) schema: String,
    pub(crate) kernel: DeviceProfileKernel,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceProfileKernel {
    pub(crate) profile: String,
    #[serde(default)]
    pub(crate) engine_component: Option<String>,
}

pub(crate) fn device_profile_certificate_path() -> PathBuf {
    #[cfg(any(test, feature = "test-facade"))]
    if let Some(path) = std::env::var_os("HARMONIA_DEVICE_PROFILE_PATH") {
        return PathBuf::from(path);
    }
    PathBuf::from(DEVICE_PROFILE_CERTIFICATE)
}

pub(crate) fn load_certificate_at(path: &Path) -> Result<DeviceProfileCertificate, String> {
    if !path.exists() {
        return Err("device-profile-certificate-missing".to_string());
    }
    let text = fs::read_to_string(path).map_err(|err| {
        format!(
            "device-profile-certificate-read-failed {}: {err}",
            path.display()
        )
    })?;
    let certificate: DeviceProfileCertificate = serde_json::from_str(&text).map_err(|err| {
        format!(
            "device-profile-certificate-parse-failed {}: {err}",
            path.display()
        )
    })?;
    if certificate.schema != DEVICE_PROFILE_SCHEMA {
        return Err(format!(
            "device-profile-certificate-schema-foreign expected={} got={}",
            DEVICE_PROFILE_SCHEMA, certificate.schema
        ));
    }
    Ok(certificate)
}

fn load_certificate() -> Result<DeviceProfileCertificate, String> {
    load_certificate_at(&device_profile_certificate_path())
}

/// Preserve the legacy certificate field as optional compatibility metadata.
/// It is never used to select or gate an engine source.
pub(crate) fn legacy_engine_component_at(path: &Path) -> Result<Option<String>, String> {
    let certificate = load_certificate_at(path)?;
    Ok(certificate.kernel.engine_component)
}

pub(crate) fn certificate_profile() -> Result<String, String> {
    let certificate = load_certificate()?;
    let profile = certificate.kernel.profile.trim();
    if profile.is_empty() {
        return Err("device-profile-certificate-profile-empty".to_string());
    }
    if profile.contains('/') || profile.contains('\\') || profile == "." || profile == ".." {
        return Err(format!(
            "device-profile-certificate-profile-invalid profile={profile}"
        ));
    }
    Ok(normalize_profile_id(profile).to_string())
}

/// Read the product independently from the kernel's active profile selector.
pub(crate) fn certificate_product() -> Result<String, String> {
    let path = device_profile_certificate_path();
    let text = fs::read_to_string(&path)
        .map_err(|err| format!("device-profile-certificate-product-read-failed: {err}"))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| format!("device-profile-certificate-product-parse-failed: {err}"))?;
    let certificate: DeviceProfileCertificate = serde_json::from_value(value.clone())
        .map_err(|err| format!("device-profile-certificate-product-invalid: {err}"))?;
    if certificate.schema != DEVICE_PROFILE_SCHEMA {
        return Err("device-profile-certificate-product-schema-foreign".to_string());
    }
    let product = value.get("profile").and_then(serde_json::Value::as_str)
        .map(str::trim).filter(|product| !product.is_empty())
        .ok_or("device-profile-certificate-product-missing")?;
    Ok(normalize_profile_id(product).to_string())
}

/// Resolve the sold profile whose seal this process wears. This is optional
/// evidence: a certificate/profile read failure never gates an update press.
pub(crate) fn own_sold_profile() -> Option<String> {
    const MAX_PROFILE_LINEAGE: usize = 16;

    let certificate = load_certificate().ok()?;
    let selected_id = normalize_profile_id(certificate.kernel.profile.trim());
    if selected_id.is_empty()
        || selected_id.contains('/')
        || selected_id.contains('\\')
        || selected_id == "."
        || selected_id == ".."
    {
        return None;
    }
    if SOLD_PROFILES.contains(&selected_id) {
        return Some(selected_id.to_owned());
    }

    #[cfg(any(test, feature = "test-facade"))]
    let module_root = std::env::var_os("HARMONIA_MODULE_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(HARMONIA_MODULE_ROOT));
    #[cfg(not(any(test, feature = "test-facade")))]
    let module_root = PathBuf::from(HARMONIA_MODULE_ROOT);
    let profiles_root = module_root.join("profiles");
    let mut profile_id = selected_id.to_owned();
    let mut visited = std::collections::BTreeSet::new();

    for _ in 0..MAX_PROFILE_LINEAGE {
        if !visited.insert(profile_id.clone()) {
            return None;
        }
        if SOLD_PROFILES.contains(&profile_id.as_str()) {
            return Some(profile_id);
        }
        if profile_id.is_empty()
            || profile_id.contains('/')
            || profile_id.contains('\\')
            || profile_id == "."
            || profile_id == ".."
        {
            return None;
        }
        let profile_path = profiles_root.join(&profile_id).join("index.json");
        let bytes = fs::read(profile_path).ok()?;
        let selected: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if selected.get("id").and_then(serde_json::Value::as_str).map(normalize_profile_id) != Some(profile_id.as_str()) {
            return None;
        }
        let base = selected
            .get("extends")
            .and_then(serde_json::Value::as_str)
            .or_else(|| selected.get("source_extends").and_then(serde_json::Value::as_str))?;
        profile_id = normalize_profile_id(base).to_owned();
    }
    None
}

pub(crate) fn observe_asserted_profile(asserted_profile: &str) -> Result<(), String> {
    let certificate_profile = certificate_profile()?;
    if certificate_profile != asserted_profile {
        return Err(format!(
            "device-profile-certificate-profile-mismatch certificate={} asserted={}",
            certificate_profile, asserted_profile
        ));
    }
    Ok(())
}

pub(crate) fn observe_certificate_profile() -> Result<(Profile, PathBuf), String> {
    let certificate = load_certificate()?;
    let profile_id = normalize_profile_id(certificate.kernel.profile.trim()).to_string();
    if profile_id.is_empty()
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id == "."
        || profile_id == ".."
    {
        return Err(format!(
            "device-profile-certificate-profile-invalid profile={profile_id}"
        ));
    }
    #[cfg(any(test, feature = "test-facade"))]
    let module_root = std::env::var_os("HARMONIA_MODULE_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(HARMONIA_MODULE_ROOT));
    #[cfg(not(any(test, feature = "test-facade")))]
    let module_root = PathBuf::from(HARMONIA_MODULE_ROOT);
    let profile_dir = module_root
        .join("profiles")
        .join(&profile_id);
    if !profile_dir.is_dir() {
        return Err(format!(
            "device-profile-profile-directory-absent profile={} path={}",
            profile_id,
            profile_dir.display()
        ));
    }
    let profile_path = profile_dir.join("index.json");
    let profile = load_profile(&profile_path).map_err(|err| {
        format!(
            "device-profile-profile-read-failed {}: {err}",
            profile_path.display()
        )
    })?;
    if profile.id != profile_id {
        return Err(format!(
            "device-profile-certificate-profile-id-mismatch certificate={} profile_file={}",
            profile_id, profile.id
        ));
    }
    Ok((profile, profile_path))
}
