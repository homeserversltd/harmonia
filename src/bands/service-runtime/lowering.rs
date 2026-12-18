use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// Compare a built binary with its installed counterpart by content digest.
/// Missing or unreadable files are different so promotion remains authoritative.
pub(crate) fn service_runtime_material_gates(
    permutation: &str,
    binary_changed: bool,
    managed_files_changed: bool,
) -> (bool, bool) {
    match permutation {
        "daemon-reload" => (false, managed_files_changed),
        "restart" => (binary_changed || managed_files_changed, false),
        _ => (false, false),
    }
}

pub(crate) fn binary_content_matches(built: &Path, installed: &Path) -> Result<bool, String> {
    let built_bytes = crate::atoms::ask::bytes(built).map_err(|error| {
        format!(
            "binary-promotion-built-read-failed {}: {error}",
            built.display()
        )
    })?;
    let installed_bytes = match crate::atoms::ask::bytes(installed) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "binary-promotion-installed-read-failed {}: {error}",
                installed.display()
            ))
        }
    };
    Ok(crate::atoms::file_sha256(&built_bytes) == crate::atoms::file_sha256(&installed_bytes))
}

pub(crate) fn finalize_installed_state_proof(
    pending: &crate::atoms::ask::beam::PendingBeamFinalization,
) -> Result<(), String> {
    crate::bands::beam::finalize_beam_after_health(
        Some(&pending.authorization),
        &pending.receipt_dir,
        &pending.door_url,
    )
}

pub(crate) fn xenia_source_sha_changed(args: &BTreeMap<String, Value>) -> bool {
    args.contains_key("xenia_id") && args.get("running_source_sha") != args.get("source_sha")
}
