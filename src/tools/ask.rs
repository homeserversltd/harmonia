use crate::tools::ladder::ValidatedStep;
use crate::OperationOutcome;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

const RUNNING_KERNEL_MARKER: &str = "<running-kernel>";

fn validate_clean_absolute_path(path: &str) -> Result<(), String> {
    let candidate = Path::new(path);
    if path.is_empty()
        || !candidate.is_absolute()
        || path.contains('\\')
        || candidate
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(format!("ask-path-rejected {path:?}"));
    }
    Ok(())
}

fn resolve_path(
    requested_path: &str,
    resolve_running_kernel: bool,
) -> Result<(PathBuf, Option<String>), String> {
    let marker_count = requested_path.matches(RUNNING_KERNEL_MARKER).count();
    if resolve_running_kernel {
        if marker_count != 1 {
            return Err(format!(
                "ask-running-kernel-marker-count-expected-one actual={marker_count}"
            ));
        }
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|error| format!("ask-running-kernel-release-read-failed: {error}"))?
            .trim()
            .to_string();
        if release.is_empty() || release.contains('/') || release.contains('\\') {
            return Err("ask-running-kernel-release-invalid".into());
        }
        let release_path = Path::new(&release);
        if release_path.components().count() != 1
            || release_path
                .components()
                .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        {
            return Err("ask-running-kernel-release-invalid".into());
        }
        let observed = requested_path.replace(RUNNING_KERNEL_MARKER, &release);
        validate_clean_absolute_path(&observed)?;
        Ok((PathBuf::from(observed), Some(release)))
    } else {
        if marker_count != 0 {
            return Err("ask-running-kernel-marker-unresolved".into());
        }
        validate_clean_absolute_path(requested_path)?;
        Ok((PathBuf::from(requested_path), None))
    }
}

pub(crate) fn validate_ladder_args(args: &BTreeMap<String, Value>) -> Result<(), String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "ask-path-required".to_string())?;
    let resolve = args
        .get("resolve_running_kernel")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let marker_count = path.matches(RUNNING_KERNEL_MARKER).count();
    if resolve && marker_count != 1 {
        return Err(format!(
            "ask-running-kernel-marker-count-expected-one actual={marker_count}"
        ));
    }
    if !resolve && marker_count != 0 {
        return Err("ask-running-kernel-marker-unresolved".into());
    }
    validate_clean_absolute_path(path)
}

pub(crate) fn execute_validated_step(
    step: &ValidatedStep,
    module_dir: &Path,
) -> Result<OperationOutcome, String> {
    let requested_path = step
        .args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "ask-path-required".to_string())?;
    let resolve_running_kernel = step
        .args
        .get("resolve_running_kernel")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (observed_path, running_kernel_release) =
        resolve_path(requested_path, resolve_running_kernel)?;
    let exists = crate::atoms::ask::exists(&observed_path);
    let mut receipt = json!({"schema":"harmonia.ask.path_exists.v1","ok":exists,"changed":false,"evidence_only":true,"ask":"path-exists","requested_path":requested_path,"observed_path":observed_path,"resolve_running_kernel":resolve_running_kernel,"exists":exists,"drift":!exists,"first_missing_signal":if exists {"none"} else {"path-absent"}});
    if let Some(release) = running_kernel_release {
        receipt["running_kernel_release"] = json!(release);
    }
    crate::atoms::attest::write_json_atomic(
        &module_dir.join(format!("{}.json", step.step_id)),
        &receipt,
    )?;
    Ok(OperationOutcome {
        ok: exists,
        changed: false,
        skipped: false,
        message: if exists {
            "path-exists".into()
        } else {
            "path-absent".into()
        },
        command: None,
    })
}
