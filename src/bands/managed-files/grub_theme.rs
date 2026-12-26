use crate::tools::ladder::{LadderManifest, ValidatedStep};
use crate::tools::grub::{valid_theme_name, normalize_target_root, validate_theme_source, rewrite_defaults, tree_matches, ensure_safe_root, walk};
use crate::{CmdResult, OperationOutcome};
use serde_json::{json, Value};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const RECEIPT_SCHEMA: &str = "harmonia.grub-theme.receipt.v1";
static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
type Key = crate::atoms::r#do::InvocationKey;

pub(crate) fn execute_validated_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let source = manifest.base_dir.join(string_arg(step, "theme_source_dir"));
    let name = optional_string_arg(step, "theme_name").unwrap_or("");
    let root = normalize_target_root(optional_string_arg(step, "target_root").unwrap_or("/"))?;
    let mut receipt = json!({
        "schema": RECEIPT_SCHEMA,
        "step_id": step.step_id,
        "action": "apply-theme",
        "ok": false,
        "changed": false,
        "skipped": false,
        "observed": {},
        "could_change": {
            "theme_directory": root.join("boot/grub/themes").join(name),
            "grub_defaults": root.join("etc/default/grub"),
            "grub_cfg": root.join("boot/grub/grub.cfg")
        },
        "attempt": "not-started",
        "final_state": "not-run",
        "first_missing_signal": "grub-theme-not-run"
    });

    let result = apply_theme(&source, name, &root, apply, invocation, &mut receipt);
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(signal) => {
            receipt["ok"] = Value::Bool(false);
            receipt["first_missing_signal"] = json!(signal);
            receipt["final_state"] = json!("blocked");
            OperationOutcome {
                ok: false,
                changed: receipt["changed"].as_bool().unwrap_or(false),
                skipped: false,
                message: signal,
                command: None,
            }
        }
    };
    crate::write_json(
        &module_dir.join(format!("{}.grub.json", step.step_id)),
        &receipt,
    )?;
    Ok(outcome)
}

fn apply_theme(
    source: &Path,
    name: &str,
    root: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    receipt: &mut Value,
) -> Result<OperationOutcome, String> {
    if name.is_empty() {
        return Err("grub-theme-name-missing".into());
    }
    if !valid_theme_name(name) {
        return Err("grub-theme-name-invalid".into());
    }
    let fake_root = root != Path::new("/");
    ensure_safe_root(root)?;
    let defaults = root.join("etc/default/grub");
    let theme_dir = root.join("boot/grub/themes").join(name);
    crate::atoms::files::ensure_resolved_containment(root, &defaults)?;
    crate::atoms::files::ensure_resolved_containment(root, &theme_dir)?;
    let update_grub = root.join("usr/bin/update-grub");
    let update_grub_sbin = root.join("usr/sbin/update-grub");
    let mkconfig = root.join("usr/sbin/grub-mkconfig");
    let mkconfig_bin = root.join("usr/bin/grub-mkconfig");
    let grub_installed = defaults.is_file()
        || update_grub.is_file()
        || update_grub_sbin.is_file()
        || mkconfig.is_file()
        || mkconfig_bin.is_file();
    receipt["observed"] = json!({
        "target_root": root,
        "fake_root": fake_root,
        "grub_defaults_present": defaults.is_file(),
        "grub_install_present": update_grub.is_file() || update_grub_sbin.is_file() || mkconfig.is_file() || mkconfig_bin.is_file()
    });
    if !grub_installed {
        receipt["ok"] = json!(true);
        receipt["skipped"] = json!(true);
        receipt["attempt"] = json!("observed-only");
        receipt["final_state"] = json!("skipped-no-grub-install");
        receipt["first_missing_signal"] = json!("none");
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: "grub theme skipped: GRUB configuration and installation are absent".into(),
            command: None,
        });
    }

    let theme_file = source.join("theme.txt");
    let source_files = validate_theme_source(source, &theme_file)?;
    receipt["observed"]["theme_source_valid"] = json!(true);
    receipt["observed"]["theme_txt"] = json!(theme_file);
    receipt["observed"]["source_files"] = json!(source_files
        .iter()
        .map(|p| p
            .strip_prefix(source)
            .unwrap()
            .to_string_lossy()
            .to_string())
        .collect::<Vec<_>>());
    let theme_path = PathBuf::from("/boot/grub/themes")
        .join(name)
        .join("theme.txt");
    let defaults_before = if defaults.is_file() {
        crate::atoms::ask::raw_text(&defaults).map_err(|e| format!("grub-defaults-read-failed:{e}"))?
    } else {
        String::new()
    };
    let defaults_after = rewrite_defaults(&defaults_before, &theme_path.to_string_lossy());
    let defaults_changed = defaults_before.as_bytes() != defaults_after.as_bytes();
    let theme_changed = !tree_matches(source, &theme_dir)?;
    let changed = defaults_changed || theme_changed;
    receipt["observed"]["defaults_before"] = json!(defaults_before);
    receipt["observed"]["theme_material_current"] = json!(!theme_changed);
    receipt["observed"]["defaults_current"] = json!(!defaults_changed);
    receipt["could_change"]["theme_directory"] = json!(theme_dir);
    receipt["could_change"]["grub_defaults"] = json!(defaults);
    receipt["could_change"]["grub_cfg"] = json!(root.join("boot/grub/grub.cfg"));
    receipt["changed"] = json!(changed);
    if apply && changed {
        receipt["attempt"] = json!("apply-material-change");
        crate::atoms::files::ensure_resolved_containment(root, &theme_dir)?;
        crate::atoms::files::ensure_resolved_containment(root, &defaults)?;
        if theme_changed {
            atomic_copy_tree(source, &theme_dir, name, invocation)?;
            receipt["changed"] = json!(true);
        }
        if defaults_changed {
            atomic_write(&defaults, defaults_after.as_bytes(), invocation)?;
            receipt["changed"] = json!(true);
        }
    }
    if !apply {
        let changed = defaults_changed || theme_changed;
        receipt["ok"] = json!(true);
        receipt["skipped"] = json!(true);
        receipt["attempt"] = json!("observe-only");
        receipt["final_state"] = json!(if changed { "drift-observed" } else { "current" });
        receipt["first_missing_signal"] = json!("none");
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: if changed { "GRUB theme drift observed" } else { "GRUB theme current" }.into(),
            command: None,
        });
    }
    if !changed {
        receipt["ok"] = json!(true);
        receipt["attempt"] = json!("no-op");
        receipt["final_state"] = json!("current");
        receipt["first_missing_signal"] = json!("none");
        receipt["mkconfig"] = json!({"attempted": false, "reason": "no-material-change"});
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: false,
            message: "GRUB theme already current".into(),
            command: None,
        });
    }

    let theme_readback = tree_matches(source, &theme_dir)?;
    let defaults_readback = crate::atoms::ask::bytes(&defaults)
        .map_err(|e| format!("grub-defaults-readback-failed:{e}"))?
        == defaults_after.as_bytes();
    receipt["observed"]["theme_readback_matches"] = json!(theme_readback);
    receipt["observed"]["defaults_readback_matches"] = json!(defaults_readback);
    if !theme_readback || !defaults_readback {
        receipt["changed"] = json!(true);
        return Err("grub-theme-readback-mismatch".into());
    }

    let command_result = if fake_root {
        receipt["mkconfig"] =
            json!({"attempted": false, "skipped": true, "reason": "fake-root", "argv": []});
        None
    } else {
        let command = if update_grub.is_file() {
            ("/usr/bin/update-grub", vec![])
        } else if update_grub_sbin.is_file() {
            ("/usr/sbin/update-grub", vec![])
        } else if mkconfig.is_file() {
            ("/usr/sbin/grub-mkconfig", vec!["-o", "/boot/grub/grub.cfg"])
        } else if mkconfig_bin.is_file() {
            ("/usr/bin/grub-mkconfig", vec!["-o", "/boot/grub/grub.cfg"])
        } else {
            receipt["changed"] = json!(true);
            return Err("grub-mkconfig-not-installed".into());
        };
        let argv: Vec<String> = command.1.iter().map(|arg| (*arg).to_string()).collect();
        let result = crate::tools::grub::run_mkconfig(command.0, &argv, invocation)?;
        receipt["mkconfig"] = json!({"attempted": true, "skipped": false, "argv": std::iter::once(command.0.to_string()).chain(argv.iter().cloned()).collect::<Vec<_>>(), "exit_code": result.code.unwrap_or(-1), "stdout": result.stdout, "stderr": result.stderr});
        if !result.ok {
            receipt["changed"] = json!(true);
            return Err(if result.stderr.is_empty() { "grub-mkconfig-failed".into() } else { format!("grub-mkconfig-failed:{}", result.stderr) });
        }
        Some(result)
    };
    receipt["ok"] = json!(true);
    receipt["final_state"] = json!("converged");
    receipt["first_missing_signal"] = json!("none");
    receipt["changed"] = json!(true);
    let command = command_result.map(|result| CmdResult {
        ok: result.ok,
        code: result.code.unwrap_or(-1),
        stdout: result.stdout,
        stderr: result.stderr,
    });
    Ok(OperationOutcome {
        ok: true,
        changed: true,
        skipped: false,
        message: "GRUB theme converged and read back".into(),
        command,
    })
}

// Each call delegates one primitive to its own stamped envelope.
fn primitive(
    verb: &str, target: Value, invocation: Option<&Key>,
    mut current: impl FnMut() -> Result<bool, String>,
    action: impl FnOnce(crate::atoms::comparison::ActionAuthorization, Key) -> Result<(), String>,
) -> Result<(), String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press(verb, target, true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "grub", verb, "",
    ));
    crate::atoms::comparison::execute_envelope_once(
        &mut envelope, invocation,
        || Ok(json!({"current": current()?})),
        |v| Ok(if v["current"] == true { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| { action(authorization, *key)?; Ok(Value::Null) },
        |_, _, _| Ok(()),
    )?;
    if !current()? { return Err(format!("grub-{verb}-readback-mismatch")); }
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], invocation: Option<&Key>) -> Result<(), String> {
    let parent = path.parent().ok_or("grub-target-parent-missing")?;
    primitive("make-dir", json!({"path":parent}), invocation,
        || Ok(parent.is_dir()),
        |a, k| crate::tools::files::internal_make_dir_raw(a, k, parent).map_err(|e| format!("grub-target-parent-create-failed:{e}")))?;
    let (mode, uid, gid) = if path.exists() { (None, None, None) } else { (Some(0o644), Some(0), Some(0)) };
    primitive("write-file", json!({"path":path}), invocation,
        || Ok(crate::atoms::ask::bytes(path).is_ok_and(|actual| actual == bytes)),
        |a, k| crate::tools::files::internal_put_with_metadata(a, k, path, bytes, mode, uid, gid).map_err(|e| format!("grub-defaults-atomic-write-failed:{e}")))
}

fn scratch_dir(path: &Path, invocation: Option<&Key>) -> Result<(), String> {
    // A freshly named scratch path must never be treated as a reusable directory.
    if crate::atoms::ask::nofollow_metadata(path).is_ok() { return Err("grub-theme-staging-create-failed:path-exists".into()); }
    let made = std::cell::Cell::new(false);
    primitive("make-dir", json!({"path":path}), invocation,
        || Ok(made.get() && crate::atoms::ask::nofollow_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())),
        |a, k| {
            crate::tools::files::internal_make_scratch_dir_new(a, k, path).map_err(|e| format!("grub-theme-staging-create-failed:{e}"))?;
            made.set(true);
            Ok(())
        })
}

fn rename(from: &Path, to: &Path, sf: bool, st: bool, invocation: Option<&Key>) -> Result<(), String> {
    let key = invocation.ok_or("grub-rename-invocation-missing")?;
    crate::tools::files::rename_lanes(key, from, to, sf, st)
}

fn remove_scratch(path: &Path, invocation: Option<&Key>) -> Result<(), String> {
    primitive("remove-dir", json!({"path":path}), invocation,
        || Ok(!path.exists()),
        |a, k| crate::tools::files::internal_remove_scratch_tree(a, k, path).map_err(|e| e.to_string()))
}

fn atomic_copy_tree(source: &Path, target: &Path, name: &str, invocation: Option<&Key>) -> Result<(), String> {
    let parent = target.parent().ok_or("grub-theme-target-parent-missing")?;
    primitive("make-dir", json!({"path":parent}), invocation,
        || Ok(parent.is_dir()),
        |a, k| crate::tools::files::internal_make_dir_raw(a, k, parent).map_err(|e| format!("grub-theme-target-parent-create-failed:{e}")))?;
    let staging = temp_path(parent, name);
    scratch_dir(&staging, invocation)?;
    let staged_tree = staging.join(name);
    let result = (|| {
        scratch_dir(&staged_tree, invocation)?;
        let entries = walk(source)?;
        let mut directories = vec![(source.to_path_buf(), staged_tree.clone())];
        for entry in entries {
            let metadata = crate::atoms::ask::nofollow_metadata(&entry).map_err(|e| format!("grub-theme-source-stat-failed:{e}"))?;
            if metadata.file_type().is_symlink() { return Err("grub-theme-source-symlink-forbidden".into()); }
            let relative = entry.strip_prefix(source).map_err(|e| e.to_string())?;
            let dest = staged_tree.join(relative);
            if metadata.is_dir() {
                scratch_dir(&dest, invocation)?;
                directories.push((entry, dest));
            } else if metadata.is_file() {
                primitive("copy-file", json!({"source":entry,"path":dest}), invocation,
                    || Ok(crate::atoms::ask::nofollow_metadata(&dest).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())),
                    |a, k| crate::tools::files::internal_scratch_copy(a, k, &entry, &dest, None).map_err(|e| format!("grub-theme-copy-failed:{e}")))?;
            } else { return Err("grub-theme-source-special-file-forbidden".into()); }
        }
        // Restore source directory modes bottom-up after children have been created.
        for (src, dst) in directories.into_iter().rev() {
            let mode = crate::atoms::ask::nofollow_metadata(&src).map_err(|e| e.to_string())?.mode() & 0o7777;
            primitive("change-mode", json!({"path":dst,"mode":mode}), invocation,
                || Ok(crate::atoms::ask::nofollow_metadata(&dst).is_ok_and(|m| !m.file_type().is_symlink() && m.mode() & 0o7777 == mode)),
                |a, k| crate::tools::files::internal_scratch_mode(a, k, &dst, mode).map_err(|e| format!("grub-theme-copy-failed:{e}")))?;
        }
        for entry in walk(&staged_tree)? {
            let metadata = crate::atoms::ask::nofollow_metadata(&entry).map_err(|e| e.to_string())?;
            if metadata.file_type().is_symlink() { return Err("grub-theme-source-symlink-forbidden".into()); }
            if !metadata.is_dir() && !metadata.is_file() { return Err("grub-theme-source-special-file-forbidden".into()); }
        }
        let backup = temp_path(parent, &format!("{name}.old"));
        let had_prior = target.exists();
        if had_prior {
            if !target.is_dir() || target.is_symlink() { return Err("grub-theme-target-not-directory".into()); }
            rename(target, &backup, false, true, invocation).map_err(|e| format!("grub-theme-backup-failed:{e}"))?;
        }
        if let Err(error) = rename(&staged_tree, target, true, false, invocation) {
            let mut error = format!("grub-theme-promote-failed:{error}");
            if had_prior {
                if let Err(rollback) = rename(&backup, target, true, false, invocation) {
                    error.push_str(&format!("; rollback-failed:{rollback}"));
                }
            }
            return Err(error);
        }
        if had_prior { remove_scratch(&backup, invocation).map_err(|e| format!("grub-theme-prior-remove-failed:{e}"))?; }
        Ok(())
    })();
    let _ = remove_scratch(&staging, invocation);
    result
}

fn temp_path(parent: &Path, stem: &str) -> PathBuf {
    let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{stem}.{}.{}.tmp", std::process::id(), serial))
}
fn string_arg<'a>(step: &'a ValidatedStep, key: &str) -> &'a str {
    step.args.get(key).and_then(Value::as_str).unwrap_or("")
}
fn optional_string_arg<'a>(step: &'a ValidatedStep, key: &str) -> Option<&'a str> {
    step.args.get(key).and_then(Value::as_str)
}
