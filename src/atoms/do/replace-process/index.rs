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
    pub handoff_env: Vec<(&'static str, std::ffi::OsString)>,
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

pub(crate) struct ReplaceProcessFailure {
    cause: String,
    rollback_error: Option<String>,
}

impl ReplaceProcessFailure {
    pub(crate) fn after_rollback(cause: String, rollback: Result<(), String>) -> Self {
        Self { cause, rollback_error: rollback.err() }
    }

    pub(crate) fn rollback_failed(&self) -> bool {
        self.rollback_error.is_some()
    }
}

impl From<String> for ReplaceProcessFailure {
    fn from(cause: String) -> Self {
        Self { cause, rollback_error: None }
    }
}

impl std::fmt::Display for ReplaceProcessFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.cause)?;
        if let Some(error) = &self.rollback_error {
            write!(f, "; replace-process-rollback-failed: {error}")?;
        }
        Ok(())
    }
}

pub(crate) fn replace(
    p: &Plan,
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: InvocationKey,
) -> Result<(), ReplaceProcessFailure> {
    replace_with_exec(p, authorization, invocation, || {
        let mut command = Command::new(&p.successor);
        command.args(&p.argv).env(&p.guard_name, &p.guard_value)
            .envs(p.handoff_env.iter().map(|(key, value)| (*key, value)));
        let locks = crate::carry_renew_self_locks(&mut command)?;
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(move || {
                for fd in locks.into_iter().flatten() {
                    crate::set_lock_cloexec(fd, false)?;
                }
                Ok(())
            });
        }
        let error = command.exec();
        // This is the same process on exec failure, including pre_exec failure.
        // Re-arm both flags before any rollback work can invoke another child.
        let mut signal = format!("replace-process-exec-failed: {error}");
        for fd in locks.into_iter().flatten() {
            if let Err(error) = crate::set_lock_cloexec(fd, true) {
                signal.push_str(&format!("; replace-process-lock-cloexec-restore-failed: {error}"));
            }
        }
        Err(signal)
    })
}

pub(crate) fn replace_with_exec(
    p: &Plan,
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: InvocationKey,
    exec: impl FnOnce() -> Result<(), String>,
) -> Result<(), ReplaceProcessFailure> {
    validate(p)
        .and_then(|()| write_receipt(p, false).map(|_| ()))
        .and_then(|()| exec())
        .map_err(|cause| ReplaceProcessFailure::after_rollback(
            cause,
            rollback_installed(p, &authorization, invocation),
        ))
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
