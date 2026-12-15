//! One declared-absent file removal tool.

use crate::atoms::{self, Drift, Receipt};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemovalObservation {
    RegularFile,
    Absent,
}

impl RemovalObservation {
    fn as_str(self) -> &'static str {
        match self {
            Self::RegularFile => "regular-file",
            Self::Absent => "absent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileRemovalEntry {
    pub relative_path: String,
    pub target: PathBuf,
    pub found_before: String,
    pub exists_after: bool,
    pub result: String,
    pub changed: bool,
    pub observed_state: serde_json::Value,
    pub desired_state: serde_json::Value,
    pub diff_decision: String,
    pub movement: String,
    pub truthful_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileRemovalOutcome {
    pub ok: bool,
    pub changed: bool,
    pub checked: usize,
    pub removed: usize,
    pub entries: Vec<FileRemovalEntry>,
    pub message: String,
}

pub(crate) fn execute(
    target_root: &Path,
    paths: &[String],
    receipt_dir: &Path,
    receipt_name: &str,
    apply: bool,
    invocation: Option<&atoms::r#do::InvocationKey>,
    no_follow: bool,
    collision_policy: &str,
    rollback_policy: &str,
) -> Result<FileRemovalOutcome, String> {
    validate_request(paths, receipt_name)?;
    if !no_follow || collision_policy != "refuse" || rollback_policy != "exact" {
        return Err("remove-file-policy-unsupported".into());
    }
    let mut entries = Vec::new();
    let mut removed = 0usize;
    let mut changed = false;
    let mut failure = None;
    for relative_path in paths {
        let target = target_root.join(relative_path);
        use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
        use std::cell::RefCell;
        let first = RefCell::new(None);
        let captured_xattrs = RefCell::new(None);
        let mut envelope = AtomEnvelope::for_active_press("remove-file", json!({"path":target}), apply);
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", "remove-file", ""));
        let result = crate::atoms::comparison::execute_envelope_owned_rollback(
            &mut envelope, invocation,
            || {
                let observation = atoms::ask::remove_file::probe(&target)
                    .map_err(|error| format!("files-remove-metadata-failed {}: {error}", target.display()))?;
                let state = if !observation.preimage.present { RemovalObservation::Absent }
                    else if observation.preimage.kind == Some(atoms::ask::FsKind::File) { RemovalObservation::RegularFile }
                    else { return Err(format!("files-remove-target-not-regular-file {}", target.display())); };
                if first.borrow().is_none() { *first.borrow_mut() = Some(observation); }
                Ok(json!({"state":state.as_str()}))
            },
            |observed| Ok(if observed["state"] == "absent" { CompareOutcome::Current } else { CompareOutcome::Different }),
            |_| Ok(serde_json::Value::Null),
            |_, _| {
                let first = first.borrow();
                let old = &first.as_ref().ok_or("remove-file-preimage-missing")?.preimage;
                let attrs = atoms::ask::capture_xattrs_strict(&target)
                    .map_err(|error| format!("remove-file-preimage-xattrs-failed: {error}"))?;
                let attrs = attrs.into_iter().map(|x| (x.name, x.value)).collect::<Vec<_>>();
                let mut observed = old.xattrs.iter().map(|x| (x.name.clone(), x.value.clone())).collect::<Vec<_>>();
                observed.sort();
                if attrs != observed { return Err("remove-file-preimage-xattrs-changed".into()); }
                let image = json!({"bytes":old.bytes, "mode":old.mode, "uid":old.uid, "gid":old.gid,
                    "xattrs":attrs.iter().map(|(name, value)| json!({"name":name,"value":value})).collect::<Vec<_>>()});
                *captured_xattrs.borrow_mut() = Some(attrs);
                Ok(Some(image))
            },
            |authorization, key, _, _, _| {
                let first = first.borrow();
                let old = first.as_ref().ok_or("remove-file-preimage-missing")?;
                let now = atoms::ask::remove_file::probe(&target)?;
                if now != *old { return Err("remove-file-preimage-changed".into()); }
                let attrs = atoms::ask::capture_xattrs_strict(&target)?
                    .into_iter().map(|x| (x.name, x.value)).collect::<Vec<_>>();
                if captured_xattrs.borrow().as_ref() != Some(&attrs) { return Err("remove-file-preimage-xattrs-changed".into()); }
                mutation::remove(&authorization, key, &target, atoms::r#do::remove_file::RemovePolicy {
                    no_follow, collision_refuse: collision_policy == "refuse", rollback_exact: rollback_policy == "exact",
                })?;
                Ok(json!(true))
            },
            |rollback_auth, key, _before| {
                use std::os::unix::fs::MetadataExt;
                let first = first.borrow();
                let old = first.as_ref().ok_or("remove-file-preimage-missing")?;
                let now = atoms::ask::remove_file::probe(&target)?;
                if now.parent != old.parent { return Err("remove-file-rollback-parent-changed".into()); }
                if now.preimage.present {
                    if now.preimage == old.preimage { return Ok(()); }
                    return Err("remove-file-rollback-foreign-image".into());
                }
                let image = &old.preimage;
                let parent = target.parent().ok_or("remove-file-rollback-parent-missing")?;
                let name = target.file_name().ok_or("remove-file-rollback-name-missing")?;
                let directory = fs::File::open(parent).map_err(|error| format!("remove-file-rollback-parent-open-failed: {error}"))?;
                let metadata = directory.metadata().map_err(|error| format!("remove-file-rollback-parent-stat-failed: {error}"))?;
                let identity = old.parent.identity.ok_or("remove-file-rollback-parent-identity-missing")?;
                if metadata.dev() != identity.device || metadata.ino() != identity.inode {
                    return Err("remove-file-rollback-parent-changed".into());
                }
                let attrs = captured_xattrs.borrow();
                let attrs = attrs.as_ref().ok_or("remove-file-preimage-xattrs-missing")?;
                atoms::r#do::write_file::restore_at_checked(
                    rollback_auth.authorize(), *key, &directory, name, &target,
                    image.bytes.as_deref().ok_or("remove-file-preimage-bytes-missing")?,
                    image.uid.ok_or("remove-file-preimage-uid-missing")?,
                    image.gid.ok_or("remove-file-preimage-gid-missing")?,
                    image.mode.ok_or("remove-file-preimage-mode-missing")?, attrs,
                ).map_err(|error| format!("remove-file-rollback-restore-failed: {}", error.error))?;
                let restored = atoms::ask::remove_file::probe(&target)?;
                let actual = &restored.preimage;
                if restored.parent != old.parent || actual.kind != image.kind || actual.bytes != image.bytes || actual.mode != image.mode || actual.uid != image.uid || actual.gid != image.gid || actual.xattrs != image.xattrs { return Err("remove-file-rollback-readback-failed".into()); }
                Ok(())
            },
        );
        let run = match result {
            Ok(outcome) => {
                let state = if envelope.observed["state"] == "absent" { RemovalObservation::Absent } else { RemovalObservation::RegularFile };
                if outcome == CompareOutcome::Current {
                    crate::atoms::comparison::ComparisonRun::Current { observation: state, decision: crate::atoms::comparison::DiffDecision::Empty }
                } else {
                    crate::atoms::comparison::ComparisonRun::Moved { observation: state, decision: crate::atoms::comparison::DiffDecision::Different, movement: outcome == CompareOutcome::Different }
                }
            }
            Err(error) => {
                failure = Some(error);
                break;
            }
        };
        let state = *run.observation();
        let diff_decision = match run.decision() {
            crate::atoms::comparison::DiffDecision::Empty => "empty",
            crate::atoms::comparison::DiffDecision::Different => "different",
        };
        let (movement, truthful_changed) = match &run {
            crate::atoms::comparison::ComparisonRun::Current { .. } => ("none", false),
            crate::atoms::comparison::ComparisonRun::Moved { movement, .. } if *movement => {
                ("remove-file", true)
            }
            crate::atoms::comparison::ComparisonRun::Moved { .. } => ("report-only", false),
        };
        if truthful_changed {
            // execute_envelope has already observed absence and verified Current.
            removed += 1;
            changed = true;
        }
        let state = state.as_str();
        entries.push(FileRemovalEntry {
            relative_path: relative_path.clone(),
            target: target.clone(),
            found_before: state.into(),
            exists_after: !truthful_changed && state == "regular-file",
            result: if state == "absent" {
                "absent"
            } else if truthful_changed {
                "removed"
            } else {
                "planned-removal"
            }
            .into(),
            changed: truthful_changed,
            observed_state: json!({"state": state}),
            desired_state: json!({"state": "absent"}),
            diff_decision: diff_decision.into(),
            movement: movement.into(),
            truthful_changed,
        });
    }
    let ok = failure.is_none();
    let outcome = FileRemovalOutcome {
        ok,
        changed,
        checked: paths.len(),
        removed,
        entries,
        message: failure
            .unwrap_or_else(|| format!("{} declared files removed or absent", paths.len())),
    };
    receipt::report(target_root, receipt_dir, receipt_name, apply, &outcome)?;
    Ok(outcome)
}

fn validate_request(paths: &[String], receipt_name: &str) -> Result<(), String> {
    if paths.is_empty() {
        return Err("files-remove-empty-request".to_string());
    }
    validate_receipt_name(receipt_name)?;
    let mut seen = BTreeSet::new();
    for raw in paths {
        let path = Path::new(raw);
        if path.as_os_str().is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(format!("files-relative-path-rejected {}", path.display()));
        }
        if !seen.insert(path.to_path_buf()) {
            return Err(format!(
                "files-duplicate-relative-path-rejected {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn validate_receipt_name(receipt_name: &str) -> Result<(), String> {
    if receipt_name.is_empty() {
        return Ok(());
    }
    let path = Path::new(receipt_name);
    if path.is_absolute() || path.components().count() != 1 {
        return Err(format!("files-receipt-name-rejected {receipt_name}"));
    }
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(format!("files-receipt-name-rejected {receipt_name}"));
    };
    if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return Err(format!("files-receipt-name-rejected {receipt_name}"));
    }
    Ok(())
}

pub fn remove_declared_files(
    target_root: &Path,
    paths: &[String],
    receipt_dir: &Path,
    receipt_name: &str,
    apply: bool,
    invocation: Option<&atoms::r#do::InvocationKey>,
) -> Result<FileRemovalOutcome, String> {
    execute(
        target_root,
        paths,
        receipt_dir,
        receipt_name,
        apply,
        invocation,
        true,
        "refuse",
        "exact",
    )
}


mod mutation {
    use super::*;
    use crate::atoms::comparison::ActionAuthorization;

    pub(super) fn remove(
        authorization: &ActionAuthorization,
        invocation: &atoms::r#do::InvocationKey,
        target: &Path,
        policy: atoms::r#do::remove_file::RemovePolicy,
    ) -> Result<bool, String> {
        atoms::r#do::remove_file::remove_file_with_policy(
            authorization,
            *invocation,
            target,
            policy,
        )
        .map_err(|error| format!("files-remove-failed {}: {error}", target.display()))?;
        Ok(true)
    }
}

mod receipt {
    use super::*;

    pub(super) fn report(
        target_root: &Path,
        receipt_dir: &Path,
        receipt_name: &str,
        apply: bool,
        outcome: &FileRemovalOutcome,
    ) -> Result<(), String> {
        let receipt = receipt_dir.join(if receipt_name.ends_with(".json") {
            receipt_name.to_string()
        } else {
            format!("{receipt_name}.json")
        });
        let value = json!({
            "schema": "harmonia.files.remove.v1", "ok": outcome.ok, "apply": apply,
            "target_root": target_root, "checked": outcome.checked, "removed": outcome.removed,
            "changed": outcome.changed, "entries": outcome.entries,
            "first_missing_signal": if outcome.ok { "none" } else { outcome.message.as_str() },
        });
        atoms::attest::remove_file::write_existing(
            &receipt,
            &value,
            &receipt_dir.join("harmonia-atoms.log"),
            Receipt {
                atom: "remove-file".into(),
                ok: outcome.ok,
                drift: Drift::Current,
                message: outcome.message.clone(),
            },
        )
    }
}