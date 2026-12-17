pub(crate) use crate::atoms::files::*;

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use serde_json::{json, Value};

fn envelope(operation: &str) -> AtomEnvelope {
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"operation": operation}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", operation, "",
    ));
    envelope
}

pub(crate) fn remove_tree(key: &InvocationKey, path: &Path) -> Result<bool, String> {
    let compared = Cell::new(false);
    let outcome = crate::atoms::comparison::execute_envelope(
        &mut envelope("molt-shared-module-shadow-prune"), Some(key),
        || {
            if !compared.get() {
                Ok(json!(fs::metadata(path).is_ok()))
            } else {
                match fs::symlink_metadata(path) {
                    Ok(_) => Ok(json!(true)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!(false)),
                    Err(e) => Err(e.to_string()),
                }
            }
        },
        |observed| {
            compared.set(true);
            Ok(if observed.as_bool() == Some(true) { CompareOutcome::Different } else { CompareOutcome::Current })
        },
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let metadata = fs::symlink_metadata(path).map_err(|e| format!("molt-shared-module-shadow-prune-failed {}: {e}", path.display()))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(format!("molt-shared-module-shadow-prune-failed {}: not a directory", path.display()));
            }
            crate::atoms::r#do::remove_dir::remove_tree(authorization, *key, path)
                .map_err(|e| format!("molt-shared-module-shadow-prune-failed {}: {e}", path.display()))?;
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(outcome == CompareOutcome::Different)
}

pub(crate) fn make_dir_new(key: &InvocationKey, path: &Path, on_created: impl FnOnce(u64, u64)) -> Result<(), String> {
    let expected = Cell::new(None::<(u64, u64)>);
    crate::atoms::comparison::execute_envelope(
        &mut envelope("molt-export-directory-create"), Some(key),
        || {
            match (expected.get(), fs::symlink_metadata(path)) {
                (None, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!(false)),
                (Some(identity), Ok(m)) if m.is_dir() && !m.file_type().is_symlink() && (m.dev(), m.ino()) == identity => Ok(json!(true)),
                (None, Ok(_)) => Err(format!("molt-export-directory-create-failed {}: already exists", path.display())),
                (_, Err(e)) => Err(format!("molt-export-directory-postimage-observe-failed {}: {e}", path.display())),
                _ => Err(format!("molt-export-directory-postimage-kind-mismatch {}", path.display())),
            }
        },
        |observed| Ok(if observed.as_bool() == Some(true) { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            crate::atoms::r#do::make_dir::make_dir_new(authorization, *key, path)
                .map_err(|e| format!("molt-export-directory-create-failed {}: {e}", path.display()))?;
            let metadata = fs::symlink_metadata(path).map_err(|e| format!("molt-export-directory-postimage-observe-failed {}: {e}", path.display()))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(format!("molt-export-directory-postimage-kind-mismatch {}", path.display()));
            }
            let identity = (metadata.dev(), metadata.ino());
            on_created(identity.0, identity.1);
            expected.set(Some(identity));
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(())
}

pub(crate) fn rename_lanes(key: &InvocationKey, from: &Path, to: &Path, scratch_from: bool, scratch_to: bool) -> Result<(), String> {
    let expected_inode = RefCell::new(None::<(u64, u64)>);
    crate::atoms::comparison::execute_envelope(
        &mut envelope("rename-lanes"), Some(key),
        || {
            let expected = *expected_inode.borrow();
            match expected {
                None => {
                    let metadata = fs::symlink_metadata(from).map_err(|e| e.to_string())?;
                    *expected_inode.borrow_mut() = Some((metadata.dev(), metadata.ino()));
                    Ok(json!(false))
                }
                Some(expected) => {
                    let destination_matches = fs::symlink_metadata(to)
                        .is_ok_and(|m| (m.dev(), m.ino()) == expected);
                    let source_absent = matches!(fs::symlink_metadata(from), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
                    if destination_matches && source_absent { Ok(json!(true)) }
                    else { Err("rename-lanes-postimage-mismatch".into()) }
                }
            }
        },
        |observed| Ok(if observed.as_bool() == Some(true) { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            crate::atoms::r#do::rename::rename_lanes(authorization, *key, from, to, scratch_from, scratch_to)
                .map_err(|e| e.to_string())?;
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(())
}
