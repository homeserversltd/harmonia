//! Forward-only process replacement. This is the sole raw CommandExt::exec owner.
use crate::atoms::r#do::InvocationKey;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::Command;
#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub successor: PathBuf,
    pub argv: Vec<String>,
    pub guard_name: String,
    pub guard_value: String,
    pub receipt_path: PathBuf,
    pub rollback_bytes: Option<Vec<u8>>,
    pub rollback_mode: Option<u32>,
    pub promoted_identity: Option<(u64, u64)>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Receipt {
    pub schema: String,
    pub successor: String,
    pub successor_canonical: String,
    pub successor_dev: u64,
    pub successor_ino: u64,
    pub argv: Vec<String>,
    pub guard_name: String,
    pub guard_value: String,
    pub receipt_path: String,
    pub synced: bool,
    pub proof: bool,
}
pub(crate) fn validate(p: &Plan) -> Result<(), String> {
    if p.successor.as_os_str().is_empty() {
        return Err("replace-process-successor-missing".into());
    };
    if p.argv.is_empty() {
        return Err("replace-process-argv-missing".into());
    };
    if p.guard_name.is_empty() || p.guard_value.is_empty() {
        return Err("replace-process-guard-missing".into());
    };
    if p.receipt_path.as_os_str().is_empty() {
        return Err("replace-process-receipt-missing".into());
    };
    if std::env::var_os(&p.guard_name).is_some() {
        return Err("replace-process-reentry-refused".into());
    };
    Ok(())
}
fn write_receipt(p: &Plan, proof: bool) -> Result<Receipt, String> {
    let successor_preimage = crate::atoms::ask::replace_process::observe(&p.successor)?;
    let canonical = successor_preimage.canonical.clone();
    let parent = p
        .receipt_path
        .parent()
        .ok_or("replace-process-receipt-parent")?;
    let receipt = Receipt {
        schema: "harmonia.replace-process.v1".into(),
        successor: p.successor.display().to_string(),
        successor_canonical: canonical.display().to_string(),
        successor_dev: successor_preimage.dev,
        successor_ino: successor_preimage.ino,
        argv: p.argv.clone(),
        guard_name: p.guard_name.clone(),
        guard_value: p.guard_value.clone(),
        receipt_path: p.receipt_path.display().to_string(),
        synced: true,
        proof,
    };
    let persisted = crate::atoms::attest::replace_process::attest(
        &p.receipt_path,
        &parent.join("harmonia-atoms.log"),
        &receipt,
    )?;
    serde_json::from_slice(&persisted)
        .map_err(|e| format!("replace-process-receipt-parse: {e}"))
}

pub(crate) fn proof(p: &Plan, _i: InvocationKey) -> Result<Receipt, String> {
    validate(p)?;
    write_receipt(p, true)
}
pub(crate) fn replace(
    p: &Plan,
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: InvocationKey,
) -> Result<(), String> {
    replace_with_exec(p, authorization, invocation, || {
        let mut command = Command::new(&p.successor);
        command.args(&p.argv);
        let error = std::os::unix::process::CommandExt::exec(&mut command);
        Err(format!("replace-process-exec-failed: {error}"))
    })
}

pub(crate) fn replace_with_exec(
    p: &Plan,
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: InvocationKey,
    exec: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if let Err(error) = validate(p) {
        return match rollback_installed(p, &authorization, invocation) {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(format!("{error}; replace-process-rollback-failed: {rollback_error}")),
        };
    }
    if let Err(error) = write_receipt(p, false) {
        return match rollback_installed(p, &authorization, invocation) {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(format!(
                "{error}; replace-process-rollback-failed: {rollback_error}"
            )),
        };
    }
    std::env::set_var(&p.guard_name, &p.guard_value);
    let result = exec();
    std::env::remove_var(&p.guard_name);
    if let Err(error) = result {
        if let Err(rollback_error) = rollback_installed(p, &authorization, invocation) {
            return Err(format!(
                "{error}; replace-process-rollback-failed: {rollback_error}"
            ));
        }
        return Err(error);
    }
    std::env::remove_var(&p.guard_name);
    Ok(())
}

pub(crate) fn rollback_installed(p: &Plan, authorization: &crate::atoms::comparison::ActionAuthorization, invocation: InvocationKey) -> Result<(), String> {
    // The convergence flock excludes cooperating Harmonia writers during this check and act.
    let expected = p.promoted_identity.ok_or("replace-process-rollback-incomplete: promotion not recorded")?;
    let metadata = fs::symlink_metadata(&p.successor)
        .map_err(|e| format!("replace-process-rollback-incomplete: foreign-image observation failed: {e}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || (metadata.dev(), metadata.ino()) != expected {
        return Err("replace-process-rollback-incomplete: foreign-image refused".into());
    }
    if let Some(bytes) = &p.rollback_bytes {
        p.successor.parent().ok_or("replace-process-rollback-parent")?;
        crate::atoms::r#do::write_file::atomic_write_bytes_with_ownership(
            authorization, invocation, &p.successor, bytes, Some(p.rollback_mode.unwrap_or(0o644)),
            Some(metadata.uid()), Some(metadata.gid()),
        )
    } else {
        crate::atoms::r#do::remove_file::remove_file(authorization, invocation, &p.successor)
            .map_err(|error| format!("replace-process-rollback-remove-failed: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{replace, Plan};
    use std::fs;

    #[test]
    fn failed_exec_restores_old_bytes_and_clears_reexec_guard() {
        let root = tempfile::tempdir().unwrap();
        let installed = root.path().join("harmonia");
        let receipts = root.path().join("receipts/replace.json");
        let old = b"old installed engine".to_vec();
        fs::write(&installed, b"not an executable").unwrap();
        let guard = format!("HARMONIA_TEST_REPLACE_GUARD_{}", std::process::id());
        std::env::remove_var(&guard);
        let plan = Plan {
            successor: installed.clone(),
            argv: vec!["test".into()],
            guard_name: guard.clone(),
            guard_value: "1".into(),
            receipt_path: receipts,
            rollback_bytes: Some(old.clone()),
            rollback_mode: Some(0o755),
        };
        let error = replace(&plan, &crate::atoms::r#do::InvocationKey::for_apply()).unwrap_err();
        assert!(error.contains("replace-process-exec-failed"));
        assert_eq!(fs::read(installed).unwrap(), old);
        assert!(std::env::var_os(guard).is_none());
    }
}
