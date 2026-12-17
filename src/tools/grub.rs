use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn run_mkconfig(
    command: &str,
    argv: &[String],
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<crate::atoms::CommandObservation, String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press("grub-mkconfig", json!({"command": command, "args": argv}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "grub", "run-command", "",
    ));
    let mut observation = None;
    let run = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, invocation,
        || Ok(Value::Null), |_| Ok(CompareOutcome::Different),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let result = crate::atoms::command::authorized_capture(
                &authorization, key, command, argv, None,
                std::time::Duration::from_secs(300), None, None,
            )?;
            let ok = result.ok;
            observation = Some(result);
            if ok { Ok(Value::Null) } else { Err("grub-mkconfig-failed".into()) }
        },
        |_, _, _| Ok(()),
    );
    if observation.is_none() { run?; }
    observation.ok_or_else(|| "grub-mkconfig-not-run".into())
}

pub(crate) fn valid_theme_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && value.as_bytes()[0].is_ascii_alphanumeric()
}

pub(crate) fn normalize_target_root(value: &str) -> Result<PathBuf, String> {
    let root = Path::new(value);
    if !root.is_absolute()
        || root
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err("grub-target-root-invalid".into());
    }
    let mut normalized = PathBuf::new();
    for component in root.components() {
        match component {
            std::path::Component::RootDir => normalized.push("/"),
            std::path::Component::Normal(value) => normalized.push(value),
            std::path::Component::CurDir => {}
            _ => return Err("grub-target-root-invalid".into()),
        }
    }
    Ok(normalized)
}

pub(crate) fn validate_theme_source(source: &Path, theme_file: &Path) -> Result<Vec<PathBuf>, String> {
    let metadata = fs::symlink_metadata(source).map_err(|_| "grub-theme-source-missing")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("grub-theme-source-not-directory".into());
    }
    let theme_meta =
        fs::symlink_metadata(theme_file).map_err(|_| "grub-theme-theme-txt-missing")?;
    if !theme_meta.is_file() || theme_meta.file_type().is_symlink() {
        return Err("grub-theme-theme-txt-invalid".into());
    }
    let theme_text = fs::read_to_string(theme_file).map_err(|_| "grub-theme-theme-txt-invalid")?;
    if !theme_text.trim().is_empty() {
        let reference = theme_text
            .lines()
            .filter_map(|line| line.split_once('=').or_else(|| line.split_once(':')))
            .find_map(|(key, value)| {
                (key.trim() == "desktop-image")
                    .then(|| value.trim().trim_matches('"').trim_matches('\''))
            })
            .ok_or_else(|| "grub-theme-background-reference-missing".to_string())?;
        let relative = Path::new(reference);
        if relative.is_absolute()
            || relative
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err("grub-theme-background-reference-invalid".into());
        }
        let background = source.join(relative);
        let meta =
            fs::symlink_metadata(&background).map_err(|_| "grub-theme-background-image-missing")?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("grub-theme-background-image-invalid".into());
        }
        let ext = background
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let bytes = fs::read(background)
            .map_err(|e| format!("grub-theme-background-image-read-failed:{e}"))?;
        if !valid_image(&ext, &bytes) {
            return Err("grub-theme-background-image-invalid".into());
        }
    } else {
        return Err("grub-theme-theme-txt-empty".into());
    }
    let mut entries = Vec::new();
    let mut has_background = false;
    for entry in walk(source)? {
        let meta = fs::symlink_metadata(&entry)
            .map_err(|e| format!("grub-theme-source-stat-failed:{e}"))?;
        if meta.file_type().is_symlink() {
            return Err("grub-theme-source-symlink-forbidden".into());
        }
        if meta.is_dir() {
            continue;
        }
        if !meta.is_file() {
            return Err("grub-theme-source-special-file-forbidden".into());
        }
        let ext = entry
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "webp" | "bmp" | "tga"
        ) {
            let bytes =
                fs::read(&entry).map_err(|e| format!("grub-theme-image-read-failed:{e}"))?;
            if valid_image(&ext, &bytes) {
                has_background = true;
            } else {
                return Err(format!(
                    "grub-theme-background-image-invalid:{}",
                    entry.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
        entries.push(entry);
    }
    if !has_background {
        return Err("grub-theme-background-image-missing".into());
    }
    Ok(entries)
}

fn valid_image(ext: &str, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    match ext {
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        "webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        "bmp" => bytes.starts_with(b"BM"),
        "tga" => bytes.len() >= 18,
        _ => false,
    }
}

pub(crate) fn walk(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| format!("grub-theme-source-read-failed:{e}"))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let metadata = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                pending.push(path.clone());
            }
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

pub(crate) fn rewrite_defaults(existing: &str, theme_path: &str) -> String {
    let desired = [
        ("GRUB_THEME", format!("GRUB_THEME=\"{theme_path}\"")),
        ("GRUB_GFXMODE", "GRUB_GFXMODE=auto".into()),
    ];
    let mut pending = vec![true, true];
    let mut out = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim_start();
        let assignment = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        let matched = desired
            .iter()
            .enumerate()
            .find(|(_, (key, _))| assignment.starts_with(&format!("{key}=")));
        if let Some((index, (_, replacement))) = matched {
            if pending[index] {
                out.push(replacement.clone());
                pending[index] = false;
            }
        } else {
            out.push(line.to_string());
        }
    }
    for (index, (_, value)) in desired.iter().enumerate() {
        if pending[index] {
            out.push(value.clone());
        }
    }
    format!("{}\n", out.join("\n"))
}

pub(crate) fn tree_matches(source: &Path, target: &Path) -> Result<bool, String> {
    let target_meta = match fs::symlink_metadata(target) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("grub-theme-target-stat-failed:{error}")),
    };
    if !target_meta.is_dir() || target_meta.file_type().is_symlink() {
        return Ok(false);
    }
    let sources = walk(source)?;
    let targets = walk(target)?;
    if sources.len() != targets.len() {
        return Ok(false);
    }
    for (src, dst) in sources.iter().zip(targets.iter()) {
        let source_rel = src.strip_prefix(source).map_err(|e| e.to_string())?;
        let target_rel = dst.strip_prefix(target).map_err(|e| e.to_string())?;
        if source_rel != target_rel {
            return Ok(false);
        }
        let sm = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
        let dm = fs::symlink_metadata(dst).map_err(|e| e.to_string())?;
        if sm.is_dir() != dm.is_dir() || dm.file_type().is_symlink() {
            return Ok(false);
        }
        if sm.is_file()
            && fs::read(src).map_err(|e| e.to_string())?
                != fs::read(dst).map_err(|e| e.to_string())?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn ensure_safe_root(root: &Path) -> Result<(), String> {
    let mut current = PathBuf::from("/");
    for component in root.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            std::path::Component::Normal(value) => current.push(value),
            _ => return Err("grub-target-root-invalid".into()),
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("grub-target-root-symlink-forbidden".into())
            }
            Ok(meta) if !meta.is_dir() => return Err("grub-target-root-not-directory".into()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(format!("grub-target-root-stat-failed:{error}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod containment_tests {
    use super::apply_theme;
    use serde_json::json;
    use std::{fs, os::unix::fs::symlink};

    fn fixture() -> (tempfile::TempDir, tempfile::TempDir, std::path::PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path()).unwrap();
        fs::write(
            source.path().join("theme.txt"),
            "desktop-image=background.png\n",
        )
        .unwrap();
        fs::write(
            source.path().join("background.png"),
            b"\x89PNG\r\n\x1a\nfixture",
        )
        .unwrap();
        fs::create_dir_all(root.path().join("etc/default")).unwrap();
        fs::write(root.path().join("etc/default/grub"), "GRUB_TIMEOUT=5\n").unwrap();
        fs::create_dir_all(root.path().join("usr/bin")).unwrap();
        fs::create_dir_all(root.path().join("usr/share")).unwrap();
        fs::create_dir_all(root.path().join("bin")).unwrap();
        fs::write(root.path().join("usr/bin/update-grub"), b"probe only\n").unwrap();
        symlink("bin", root.path().join("usr/sbin")).unwrap();
        let root_path = root.path().to_path_buf();
        (root, source, root_path)
    }

    #[test]
    fn fake_root_usrmerge_probes_do_not_block_managed_convergence() {
        let (_temp, source, root) = fixture();
        let mut receipt = json!({});
        let result = apply_theme(source.path(), "homeserver", &root, true, &mut receipt).unwrap();
        assert!(result.ok && result.changed);
        assert_eq!(receipt["observed"]["grub_install_present"], true);
        assert_eq!(
            fs::read(root.join("usr/bin/update-grub")).unwrap(),
            b"probe only\n"
        );
        assert_eq!(fs::read(root.join("etc/default/grub")).unwrap(), b"GRUB_TIMEOUT=5\nGRUB_THEME=\"/boot/grub/themes/homeserver/theme.txt\"\nGRUB_GFXMODE=auto\n");
        assert!(root.join("boot/grub/themes/homeserver/theme.txt").is_file());
    }

    #[test]
    fn fake_root_managed_symlink_escape_is_refused_before_write() {
        let (_temp, source, root) = fixture();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.join("boot/grub")).unwrap();
        symlink(outside.path(), root.join("boot/grub/themes")).unwrap();
        let mut receipt = json!({});
        let error =
            apply_theme(source.path(), "homeserver", &root, true, &mut receipt).unwrap_err();
        assert!(error.contains("managed-target-root-escape"));
        assert!(!outside.path().join("homeserver").exists());
        assert_eq!(
            fs::read(root.join("etc/default/grub")).unwrap(),
            b"GRUB_TIMEOUT=5\n"
        );
    }
}
