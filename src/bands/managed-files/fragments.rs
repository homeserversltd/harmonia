use super::*;

fn validate_fragment_path_component(component: &str, kind: &str) -> Result<(), String> {
    if component.is_empty()
        || component.contains('/')
        || component.contains('\\')
        || matches!(component, "." | "..")
    {
        return Err(format!("compile-fragments-{kind}-invalid"));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct SudoersFragment {
    pub(crate) name: String,
    pub(crate) source_path: PathBuf,
}

/// Select `all/` plus exactly one appliance pool for sudoers. Both the
/// actuator and member projection use this compiler.
pub(crate) fn compile_sudoers_fragments(
    source_root: &Path,
    appliance: &str,
) -> Result<Vec<SudoersFragment>, String> {
    validate_fragment_path_component(appliance, "sudoers-appliance")?;
    let mut selected = BTreeMap::<String, PathBuf>::new();
    for pool in ["all", appliance] {
        let directory = source_root.join(pool);
        let metadata = match fs::symlink_metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "validated-sudoers-pool-read-failed {}: {error}",
                    directory.display()
                ));
            }
        };
        if !metadata.file_type().is_dir() {
            return Err(format!(
                "validated-sudoers-declared-path-refused {}",
                directory.display()
            ));
        }
        let mut entries = fs::read_dir(&directory)
            .map_err(|error| {
                format!(
                    "validated-sudoers-pool-read-failed {}: {error}",
                    directory.display()
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                format!(
                    "validated-sudoers-pool-read-failed {}: {error}",
                    directory.display()
                )
            })?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().into_string().map_err(|_| {
                format!(
                    "validated-sudoers-declared-path-refused {}",
                    path.display()
                )
            })?;
            let relative = Path::new(&name);
            let metadata = fs::symlink_metadata(&path).map_err(|error| {
                format!(
                    "validated-sudoers-declared-path-refused {}: {error}",
                    path.display()
                )
            })?;
            if relative.components().count() != 1
                || !name.starts_with("caduceus-")
                || !metadata.file_type().is_file()
            {
                return Err(format!(
                    "validated-sudoers-declared-path-refused {}",
                    path.display()
                ));
            }
            if selected.insert(name.clone(), path).is_some() {
                return Err(format!("validated-sudoers-pool-collision {name}"));
            }
        }
    }
    if selected.is_empty() {
        return Err("validated-sudoers-files-empty".into());
    }
    Ok(selected
        .into_iter()
        .map(|(name, source_path)| SudoersFragment { name, source_path })
        .collect())
}

fn profile_fragment_selectors<'a>(
    profile: &'a Value,
    profile_index: &Path,
) -> Result<(&'a str, &'a str, &'a str), String> {
    let profile_id = profile
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            format!(
                "compile-fragments-profile-id-missing {}",
                profile_index.display()
            )
        })?;
    let platform = profile
        .get("package_authority")
        .and_then(|authority| authority.get("os_family"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "compile-fragments-profile-platform-missing {}",
                profile_index.display()
            )
        })?;
    let behavioral_pool = match profile.get("dotfile_pool") {
        Some(value) if !value.is_null() => value.as_str().ok_or_else(|| {
            format!(
                "compile-fragments-profile-dotfile-pool-invalid {}",
                profile_index.display()
            )
        })?,
        _ => profile_id,
    };
    Ok((profile_id, platform, behavioral_pool))
}

fn profile_fragment_selectors_for_body(
    profile: &Value,
    profile_index: &Path,
) -> Result<(String, String, String, Vec<String>), String> {
    let mut resolved = profile.clone();
    let needs_package_authority = profile
        .get("package_authorities")
        .is_some_and(|value| !value.is_null());
    let inherits_dotfile_pool = profile
        .get("extends")
        .is_some_and(|value| !value.is_null())
        && profile.get("dotfile_pool").is_none_or(Value::is_null);
    let inherits_overlay_pools = profile
        .get("extends")
        .is_some_and(|value| !value.is_null())
        && profile.get("dotfile_overlay_pools").is_none_or(Value::is_null);
    if needs_package_authority || inherits_dotfile_pool || inherits_overlay_pools {
        let loaded = crate::bands::stage_profile::load_profile(profile_index).map_err(|error| {
            let signal = if needs_package_authority {
                "compile-fragments-profile-authority-read-failed"
            } else {
                "compile-fragments-profile-read-failed"
            };
            format!("{signal} {}: {error}", profile_index.display())
        })?;
        if needs_package_authority {
            let authority = loaded.package_authority.as_ref().ok_or_else(|| {
                format!(
                    "compile-fragments-profile-authority-missing {}",
                    profile_index.display()
                )
            })?;
            resolved["package_authority"] = serde_json::to_value(authority)
                .map_err(|error| format!("compile-fragments-profile-authority-serialize-failed: {error}"))?;
        }
        if inherits_dotfile_pool {
            if let Some(pool) = loaded.dotfile_pool.as_ref() {
                resolved["dotfile_pool"] = serde_json::json!(pool);
            }
        }
        if inherits_overlay_pools {
            if let Some(pools) = loaded.dotfile_overlay_pools.as_ref() {
                resolved["dotfile_overlay_pools"] = serde_json::json!(pools);
            }
        }
    }
    let (appliance, platform, behavioral_pool) =
        profile_fragment_selectors(&resolved, profile_index)?;
    let overlay_pools = match resolved.get("dotfile_overlay_pools") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => serde_json::from_value::<Vec<String>>(value.clone())
            .map_err(|error| format!("compile-fragments-profile-overlay-pool-invalid {}: {error}", profile_index.display()))?,
    };
    Ok((
        appliance.to_owned(),
        platform.to_owned(),
        behavioral_pool.to_owned(),
        overlay_pools,
    ))
}

fn fragment_files(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "compile-fragments-read-dir-{}: {error}",
                directory.display()
            ));
        }
    };
    let mut paths = entries
        .map(|entry| entry.map(|entry| entry.path()).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    paths.retain(|path| path.is_file());
    paths.sort_by(|left, right| left.file_name().cmp(&right.file_name()));
    Ok(paths)
}

/// Concatenate static fragments in deterministic order without injecting bytes.
pub(crate) fn compile_fragments(
    source_root: &Path,
    platform: &str,
    behavioral_pool: &str,
) -> Result<Vec<u8>, String> {
    compile_fragments_with_overlays(source_root, platform, behavioral_pool, &[])
}

fn compile_fragments_with_overlays(
    source_root: &Path,
    platform: &str,
    behavioral_pool: &str,
    overlay_pools: &[String],
) -> Result<Vec<u8>, String> {
    validate_fragment_path_component(platform, "platform")?;
    validate_fragment_path_component(behavioral_pool, "behavioral-pool")?;
    let mut seen = std::collections::BTreeSet::new();
    for pool in overlay_pools {
        if validate_fragment_path_component(pool, "overlay-pool").is_err()
            || pool == behavioral_pool || pool == "all" || pool == "platform"
            || !seen.insert(pool)
        {
            return Err(format!("compile-fragments-profile-overlay-pool-invalid {pool}"));
        }
    }
    let mut bytes = Vec::new();
    let directory = source_root.join("all");
    for path in fragment_files(&directory)? {
        bytes.extend(
            fs::read(&path)
                .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
        );
    }
    if platform == "ubuntu" {
        let mut selected = BTreeMap::<std::ffi::OsString, PathBuf>::new();
        for family in ["debian", "ubuntu"] {
            let directory = source_root.join("platform").join(family);
            for path in fragment_files(&directory)? {
                if let Some(name) = path.file_name() {
                    selected.insert(name.to_os_string(), path);
                }
            }
        }
        for path in selected.into_values() {
            bytes.extend(
                fs::read(&path)
                    .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
            );
        }
    } else {
        let directory = source_root.join("platform").join(platform);
        for path in fragment_files(&directory)? {
            bytes.extend(
                fs::read(&path)
                    .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
            );
        }
    }
    let directory = source_root.join(behavioral_pool);
    for path in fragment_files(&directory)? {
        bytes.extend(
            fs::read(&path)
                .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
        );
    }
    for pool in overlay_pools {
        for path in fragment_files(&source_root.join(pool))? {
            bytes.extend(
                fs::read(&path)
                    .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
            );
        }
    }
    Ok(bytes)
}

fn compile_fragments_target_exists(target: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(format!("compile-fragments-target-nonregular-refused {}", target.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("compile-fragments-target-observe-failed {}: {error}", target.display())),
    }
}

pub(crate) fn compile_fragments_owner_primary_ids(owner: &str) -> Result<(u32, u32), String> {
    let name = std::ffi::CString::new(owner)
        .map_err(|error| format!("compile-fragments-owner-invalid {owner:?}: {error}"))?;
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        return Err(format!("compile-fragments-owner-account-unknown {owner}"));
    }
    let entry = unsafe { &*entry };
    Ok((entry.pw_uid, entry.pw_gid))
}

fn compile_fragments_declared_owner_group(
    step: &ValidatedStep,
    target: &Path,
    parent_metadata: &fs::Metadata,
) -> Result<(String, String), String> {
    let owner = match step.args.get("owner") {
        Some(Value::String(owner)) => Some(owner.as_str()),
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(format!(
                "compile-fragments-absent-target-owner-invalid {}",
                target.display()
            ))
        }
    };
    let group = match step.args.get("group") {
        Some(Value::String(group)) => Some(group.as_str()),
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(format!(
                "compile-fragments-absent-target-group-invalid {}",
                target.display()
            ))
        }
    };
    let uid_value = step.args.get("uid").filter(|value| !value.is_null());
    let gid_value = step.args.get("gid").filter(|value| !value.is_null());
    if uid_value.is_some() || gid_value.is_some() {
        if owner.is_some() || group.is_some() {
            return Err(format!(
                "compile-fragments-absent-target-ownership-ambiguous {}",
                target.display()
            ));
        }
        let uid = uid_value
            .map(|value| {
                value.as_u64().ok_or_else(|| {
                    format!("compile-fragments-absent-target-uid-invalid {}", target.display())
                })
            })
            .transpose()?
            .unwrap_or_else(|| u64::from(parent_metadata.uid()));
        let gid = gid_value
            .map(|value| {
                value.as_u64().ok_or_else(|| {
                    format!("compile-fragments-absent-target-gid-invalid {}", target.display())
                })
            })
            .transpose()?
            .unwrap_or_else(|| u64::from(parent_metadata.gid()));
        return Ok((uid.to_string(), gid.to_string()));
    }
    match (owner, group) {
        (Some(owner), Some(group)) => Ok((owner.to_string(), group.to_string())),
        (Some(owner), None) => {
            if owner.parse::<u32>().is_ok() {
                Ok((owner.to_string(), parent_metadata.gid().to_string()))
            } else {
                let (_, primary_gid) = compile_fragments_owner_primary_ids(owner)?;
                Ok((owner.to_string(), primary_gid.to_string()))
            }
        }
        (None, Some(group)) => Ok((parent_metadata.uid().to_string(), group.to_string())),
        (None, None) => Ok((
            parent_metadata.uid().to_string(),
            parent_metadata.gid().to_string(),
        )),
    }
}

pub(super) fn absent_config_offer_persisted(
    target: &Path,
    recognition: &crate::bands::propose_edits::ConfigRecognition,
) -> Result<bool, String> {
    if recognition.config_state != "interactable"
        || !recognition.target_absent
        || recognition.live_sha.is_some()
    {
        return Ok(false);
    }
    let Some(id) = recognition.interactable_id.as_deref() else {
        return Ok(false);
    };
    let feed = crate::interactables::load_feed(
        &crate::ledger::database_path(),
    )?;
    let matching = feed
        .interactables
        .iter()
        .filter(|item| item.target_path.as_deref() == Some(target))
        .collect::<Vec<_>>();
    if matching.len() != 1 {
        return Ok(false);
    }
    let item = matching[0];
    Ok(item.id == id
        && item.kind == "hard-stamp"
        && item.live_sha.is_none()
        && item
            .reference_sha
            .as_deref()
            .map_or(true, |reference_sha| reference_sha == recognition.reference_sha.as_str())
        && item.extra.get("compiled_target_absent").and_then(Value::as_bool) == Some(true)
        && crate::bands::propose_edits::compiled_absent_proposal_id(
            target,
            &recognition.reference_sha,
        ) == item.id)
}

pub(crate) fn compile_fragments_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let source_root = step
        .args
        .get("source_root")
        .and_then(Value::as_str)
        .map(|path| resolve_ladder_path(manifest, path))
        .ok_or("compile-fragments-source-root-missing")?;
    let profile_index = match manifest.selected_profile_index.as_ref() {
        Some(profile_index) => profile_index.clone(),
        None => manifest
            .base_dir
            .parent()
            .and_then(Path::parent)
            .ok_or("compile-fragments-profile-root-missing")?
            .join("index.json"),
    };
    let profile: serde_json::Value =
        serde_json::from_slice(&fs::read(&profile_index).map_err(|error| {
            format!(
                "compile-fragments-profile-index-read-failed {}: {error}",
                profile_index.display()
            )
        })?)
        .map_err(|error| {
            format!(
                "compile-fragments-profile-index-parse-failed {}: {error}",
                profile_index.display()
            )
        })?;
    let (appliance, platform, behavioral_pool, overlay_pools) =
        profile_fragment_selectors_for_body(&profile, &profile_index)?;
    let target = step
        .args
        .get("target_path")
        .or_else(|| step.args.get("output_path"))
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or("compile-fragments-target-path-missing")?;
    if step.args.get("backup_existing").and_then(Value::as_bool) != Some(true) {
        return Err("compile-fragments-backup-existing-required".into());
    }
    let target_class = crate::atoms::files::classify_target(&target);
    if let crate::atoms::files::TargetClass::Refused(reason) = &target_class {
        return Err(reason.clone());
    }
    let config_target = matches!(&target_class, crate::atoms::files::TargetClass::Config);
    let target_exists_before = if config_target {
        Some(compile_fragments_target_exists(&target)?)
    } else {
        None
    };
    let bytes = compile_fragments_with_overlays(&source_root, &platform, &behavioral_pool, &overlay_pools)?;
    if bytes.is_empty() {
        crate::place_file::write_compile_fragments_no_claim_projection(
            module_dir,
            &target,
            &appliance,
        )?;
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: "compile-fragments-no-claim".into(),
            command: None,
        });
    }
    if config_target {
        let target_exists_before = target_exists_before
            .ok_or("compile-fragments-config-target-observation-missing")?;
        let (owner, group) = if target_exists_before {
            (None, None)
        } else {
            let parent = target
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .ok_or("compile-fragments-target-parent-missing")?;
            match fs::symlink_metadata(parent) {
                Ok(parent_metadata) => {
                    if parent_metadata.file_type().is_symlink() || !parent_metadata.file_type().is_dir() {
                        return Err(format!("compile-fragments-target-parent-not-directory {}", parent.display()));
                    }
                    let (owner, group) =
                        compile_fragments_declared_owner_group(step, &target, &parent_metadata)?;
                    (Some(owner), Some(group))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, None),
                Err(error) => return Err(format!("compile-fragments-target-parent-observe-failed {}: {error}", parent.display())),
            }
        };
        let artifact_root = module_dir.join("compiled-fragments");
        crate::atoms::attest::prepare_receipt_parent(&artifact_root)?;
        let artifact_name = target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("compile-fragments-target-name-missing")?
            .to_string();
        let artifact = artifact_root.join(&artifact_name);
        crate::atoms::attest::write_bytes_atomic(&artifact, &bytes)?;
        let request = crate::atoms::files::FileConvergenceRequest {
            #[cfg(not(test))]
            prior_head: crate::bands::renew_self::content_prior_head(),
            source_root: artifact_root,
            target_root: target
                .parent()
                .ok_or("compile-fragments-target-parent-missing")?
                .to_path_buf(),
            files: vec![crate::atoms::files::FileSpec {
                mode: step
                    .args
                    .get("mode")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
                relative_path: PathBuf::from(artifact_name),
            }],
            backup_existing: true,
            receipt_name: step.step_id.clone(),
            owner,
            group,
        };
        let outcome = crate::atoms::files::converge_files_authorized_with_interactable_policy(
            &request,
            module_dir,
            None,
            None,
            interactable_policy(manifest),
        )?;
        let recognitions =
            crate::bands::propose_edits::refresh_interactables_for_compiled_convergence_at_step(
                manifest, &request, &outcome, &step.step_id,
            )?;
        let target_exists_after = compile_fragments_target_exists(&target)?;
        let absent_offer_persisted = if !target_exists_before && !target_exists_after {
            recognitions
                .iter()
                .filter(|recognition| recognition.target.as_path() == target.as_path())
                .try_fold(false, |already, recognition| {
                    if already {
                        return Ok(false);
                    }
                    absent_config_offer_persisted(&target, recognition)
                })?
        } else {
            false
        };
        let config_state = if outcome.config_state
            == Some(crate::atoms::files::ConfigConvergenceState::InteractableExempt)
        {
            "interactable-exempt"
        } else if !target_exists_before {
            if absent_offer_persisted { "interactable" } else { "refused-unrecognized" }
        } else if !target_exists_after
            || recognitions
                .iter()
                .any(|recognition| recognition.config_state == "refused-unrecognized")
        {
            "refused-unrecognized"
        } else if recognitions
            .iter()
            .any(|recognition| recognition.config_state == "interactable")
        {
            "interactable"
        } else if recognitions
            .iter()
            .any(|recognition| recognition.config_state == "owner-kept")
        {
            "owner-kept"
        } else {
            "converged"
        };
        let skipped = !target_exists_before || config_state != "interactable";
        let operation_ok = outcome.ok || absent_offer_persisted;
        let message = format!("compile-fragments-config-{config_state}");
        crate::place_file::write_compile_fragments_config_projection(
            module_dir,
            &target,
            &appliance,
            bytes.len(),
            &outcome,
            config_state,
            skipped,
            absent_offer_persisted,
        )?;
        return Ok(OperationOutcome {
            ok: operation_ok,
            changed: crate::atoms::files::convergence_truthful_changed(
                &outcome.entries, false, outcome.config_state,
            ),
            skipped,
            message,
            command: None,
        });
    }
    let backup_path = module_dir.join("backups/compile-fragments");
    let request = crate::place_file::PlaceFileRequest {
        path: &target,
        declared_bytes: &bytes,
        mode: step
            .args
            .get("mode")
            .and_then(Value::as_u64)
            .map(|v| v as u32),
        ownership: crate::place_file::DeclaredOwnership {
            uid: step
                .args
                .get("uid")
                .and_then(Value::as_u64)
                .map(|v| v as u32),
            gid: step
                .args
                .get("gid")
                .and_then(Value::as_u64)
                .map(|v| v as u32),
        },
        backup: crate::place_file::BackupPolicy::To(&backup_path),
        invocation,
        pre_write_validator: None,
    };
    let placed = crate::place_file::execute(request)?;
    let changed = placed.movement.changed();
    let ok = placed.receipt.ok;
    let skipped = !apply;
    let message = placed.receipt.message.clone();
    crate::place_file::write_compile_fragments_place_file_projection(
        module_dir,
        &target,
        &appliance,
        bytes.len(),
        &placed,
        skipped,
    )?;
    Ok(OperationOutcome {
        ok,
        changed,
        skipped,
        message,
        command: None,
    })
}

#[cfg(test)]
mod compile_fragments_tests {
    use super::{compile_fragments, compile_fragments_step, profile_fragment_selectors};
    use crate::tools::ladder::{LadderManifest, OnFailure};
    use crate::tools::routine::ValidatedStep;
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "harmonia-compile-fragments-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn compile_step(source_root: &Path, target: &Path) -> ValidatedStep {
        ValidatedStep {
            step_id: "compile-fragments-test".into(),
            tool: "files".into(),
            permutation: "compile-fragments".into(),
            args: BTreeMap::from([
                (
                    "source_root".into(),
                    Value::String(source_root.display().to_string()),
                ),
                (
                    "target_path".into(),
                    Value::String(target.display().to_string()),
                ),
                ("backup_existing".into(), Value::Bool(true)),
            ]),
            on_failure: OnFailure::Stop,
        }
    }

    fn test_manifest(module_dir: &Path) -> LadderManifest {
        LadderManifest {
            schema: "test".into(),
            id: "test".into(),
            version: "1".into(),
            description: String::new(),
            role: None,
            optional: false,
            optional_warning: None,
            category: None,
            group: None,
            constants: BTreeMap::new(),
            package_pins: BTreeMap::new(),
            package_ceilings: BTreeMap::new(),
            caduceus_commands: Vec::new(),
            files_root: None,
            config_deploy: None,
            suppress_interactable: false,
            isolation: None,
            module_observation: None,
            plan_refusals: Vec::new(),
            ladder: Vec::new(),
            base_dir: module_dir.to_path_buf(),
        }
    }
    #[test]
    fn compiles_sorted_all_then_platform_then_pool_without_separator() {
        let root = fixture("normal");
        fs::create_dir_all(root.join("all")).unwrap();
        fs::create_dir_all(root.join("platform/arch")).unwrap();
        fs::create_dir_all(root.join("tv")).unwrap();
        fs::write(root.join("all/z"), b"z").unwrap();
        fs::write(root.join("all/a"), b"a").unwrap();
        fs::write(root.join("platform/arch/2"), b"2").unwrap();
        fs::write(root.join("platform/arch/1"), b"1").unwrap();
        fs::write(root.join("tv/2"), b"4").unwrap();
        fs::write(root.join("tv/1"), b"3").unwrap();
        assert_eq!(compile_fragments(&root, "arch", "tv").unwrap(), b"az1234");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn missing_pools_are_empty() {
        let root = fixture("missing-all");
        fs::create_dir_all(root.join("tv")).unwrap();
        fs::write(root.join("tv/only"), b"only").unwrap();
        assert_eq!(compile_fragments(&root, "arch", "tv").unwrap(), b"only");
        fs::remove_dir_all(&root).unwrap();

        let root = fixture("missing-platform");
        fs::create_dir_all(root.join("all")).unwrap();
        fs::write(root.join("all/only"), b"only").unwrap();
        assert_eq!(compile_fragments(&root, "arch", "tv").unwrap(), b"only");
        fs::remove_dir_all(&root).unwrap();

        let root = fixture("missing-pool");
        fs::create_dir_all(root.join("all")).unwrap();
        fs::create_dir_all(root.join("platform/arch")).unwrap();
        fs::write(root.join("all/10"), b"all").unwrap();
        fs::write(root.join("platform/arch/20"), b"platform").unwrap();
        assert_eq!(
            compile_fragments(&root, "arch", "tv").unwrap(),
            b"allplatform"
        );
        fs::remove_dir_all(&root).unwrap();

        let root = fixture("missing-both");
        assert!(compile_fragments(&root, "arch", "tv").unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn profile_id_fallback_selects_generated_profile_pool() {
        let root = fixture("profile-id-fallback");
        let profile_root = root.join("profile");
        let module_dir = profile_root.join("modules/dot-files");
        let source_root = root.join("source");
        let target = root.join("target.conf");
        let profile_id = ["laptop", "02"].join("-");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(source_root.join("all")).unwrap();
        fs::create_dir_all(source_root.join("platform/arch")).unwrap();
        fs::create_dir_all(source_root.join(&profile_id)).unwrap();
        let profile = serde_json::json!({
            "id": profile_id.clone(),
            "package_authority": {"os_family": "arch"}
        });
        fs::write(
            profile_root.join("index.json"),
            serde_json::to_vec(&profile).unwrap(),
        )
        .unwrap();
        fs::write(source_root.join("all/20"), b"all").unwrap();
        fs::write(source_root.join("platform/arch/10"), b"platform").unwrap();
        fs::write(source_root.join(&profile_id).join("30"), b"pool").unwrap();

        let step = compile_step(&source_root, &target);
        let manifest = test_manifest(&module_dir);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome =
            compile_fragments_step(&step, &manifest, &module_dir, true, Some(&invocation)).unwrap();

        assert!(outcome.ok);
        assert_eq!(fs::read(&target).unwrap(), b"allplatformpool");
        let receipt: Value =
            serde_json::from_slice(&fs::read(module_dir.join("compile-fragments.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["selected_appliance"], profile_id);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn profile_dotfile_pool_selects_declared_pool() {
        let root = fixture("declared-dotfile-pool");
        let profile_root = root.join("profile");
        let module_dir = profile_root.join("modules/dot-files");
        let source_root = root.join("source");
        let target = root.join("target.conf");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(source_root.join("all")).unwrap();
        fs::create_dir_all(source_root.join("platform/arch")).unwrap();
        fs::create_dir_all(source_root.join("tv")).unwrap();
        fs::write(
            profile_root.join("index.json"),
            br#"{"id":"fixture-profile","package_authority":{"os_family":"arch"},"dotfile_pool":"tv"}"#,
        )
        .unwrap();
        fs::write(source_root.join("all/10"), b"all").unwrap();
        fs::write(source_root.join("platform/arch/20"), b"platform").unwrap();
        fs::write(source_root.join("tv/30"), b"tv").unwrap();

        let step = compile_step(&source_root, &target);
        let manifest = test_manifest(&module_dir);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome =
            compile_fragments_step(&step, &manifest, &module_dir, true, Some(&invocation)).unwrap();

        assert!(outcome.ok);
        assert_eq!(fs::read(&target).unwrap(), b"allplatformtv");
        let receipt: Value =
            serde_json::from_slice(&fs::read(module_dir.join("compile-fragments.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["selected_appliance"], "fixture-profile");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_compilation_is_a_skipped_no_claim_without_touching_target() {
        let root = fixture("step-empty");
        let profile_root = root.join("profile");
        let module_dir = profile_root.join("modules/dot-files");
        let source_root = root.join("source");
        let target = root.join("target.conf");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(&source_root).unwrap();
        fs::write(
            profile_root.join("index.json"),
            br#"{"id":"homeconsole","package_authority":{"os_family":"arch"}}"#,
        )
        .unwrap();
        fs::write(&target, b"pre-existing").unwrap();

        let mut args = BTreeMap::new();
        args.insert(
            "source_root".into(),
            Value::String(source_root.display().to_string()),
        );
        args.insert(
            "target_path".into(),
            Value::String(target.display().to_string()),
        );
        args.insert("backup_existing".into(), Value::Bool(true));
        let step = ValidatedStep {
            step_id: "compile-fragments".into(),
            tool: "files".into(),
            permutation: "compile-fragments".into(),
            args,
            on_failure: OnFailure::Stop,
        };
        let manifest = LadderManifest {
            schema: "test".into(),
            id: "test".into(),
            version: "1".into(),
            description: String::new(),
            role: None,
            optional: false,
            optional_warning: None,
            category: None,
            group: None,
            constants: BTreeMap::new(),
            package_pins: BTreeMap::new(),
            package_ceilings: BTreeMap::new(),
            caduceus_commands: Vec::new(),
            files_root: None,
            config_deploy: None,
            suppress_interactable: false,
            isolation: None,
            module_observation: None,
            plan_refusals: Vec::new(),
            ladder: Vec::new(),
            base_dir: module_dir.clone(),
        };

        let outcome = compile_fragments_step(&step, &manifest, &module_dir, true, None).unwrap();
        assert!(outcome.ok);
        assert!(!outcome.changed);
        assert!(outcome.skipped);
        assert_eq!(outcome.message, "compile-fragments-no-claim");
        assert_eq!(fs::read(&target).unwrap(), b"pre-existing");
        let receipt: Value =
            serde_json::from_slice(&fs::read(module_dir.join("compile-fragments.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["artifact"], "no-claim");
        assert_eq!(receipt["skipped"], true);
        assert_eq!(receipt["bytes"], 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn zshrc_compiles_from_explicit_platform_and_pool() {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("shared/modules/dot-files/files_root/zshrc");
        let compiled = compile_fragments(&source, "arch", "tv").unwrap();
        assert!(!compiled.is_empty());
    }

    #[test]
    fn tv_and_homeserver_profiles_preserve_previous_compiled_bytes() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let source_root = repo_root.join("shared/modules/dot-files/files_root");
        let mut artifact_roots = fs::read_dir(&source_root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_dir())
            .collect::<Vec<_>>();
        artifact_roots.sort();

        for (profile_id, previous_platform, previous_pool) in
            [("tv", "arch", "tv"), ("homeserver", "debian", "homeserver")]
        {
            let profile_index = repo_root
                .join("profiles")
                .join(profile_id)
                .join("index.json");
            let profile: Value =
                serde_json::from_slice(&fs::read(&profile_index).unwrap()).unwrap();
            let (selected_profile, platform, behavioral_pool) =
                profile_fragment_selectors(&profile, &profile_index).unwrap();
            assert_eq!(selected_profile, profile_id);
            assert_eq!(platform, previous_platform);
            assert_eq!(behavioral_pool, previous_pool);

            for artifact_root in &artifact_roots {
                let previous =
                    compile_fragments(artifact_root, previous_platform, previous_pool).unwrap();
                let declared = compile_fragments(artifact_root, platform, behavioral_pool).unwrap();
                assert!(!previous.is_empty(), "{}", artifact_root.display());
                assert_eq!(
                    declared,
                    previous,
                    "profile {profile_id} changed compiled bytes for {}",
                    artifact_root.display()
                );
            }
        }
    }

    #[test]
    fn config_compile_is_an_interactable_without_failing_backfill_or_run() {
        const CHILD_SENTINEL: &str = "HARMONIA_CONFIG_COMPILE_TEST_CHILD";
        if std::env::var_os(CHILD_SENTINEL).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("tools::files::managed_files_lane::compile_fragments_tests::config_compile_is_an_interactable_without_failing_backfill_or_run")
                .arg("--exact")
                .arg("--nocapture")
                .env(CHILD_SENTINEL, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let root = fixture("config-interactable");
        let profile_root = root.join("profile");
        let module_dir = profile_root.join("modules/dot-files");
        let source_root = root.join("source");
        let target = root.join("config_deploy:interactable").join("target.conf");
        let feed = root.join("interactables.json");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(source_root.join("all")).unwrap();
        fs::create_dir_all(source_root.join("tv")).unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(
            profile_root.join("index.json"),
            br#"{"id":"tv","package_authority":{"os_family":"arch"}}"#,
        )
        .unwrap();
        fs::write(source_root.join("all/00"), b"all\n").unwrap();
        fs::write(source_root.join("tv/20"), b"tv\n").unwrap();
        fs::write(&target, b"divergent\n").unwrap();

        let args = BTreeMap::from([
            (
                "source_root".into(),
                Value::String(source_root.display().to_string()),
            ),
            (
                "target_path".into(),
                Value::String(target.display().to_string()),
            ),
            ("backup_existing".into(), Value::Bool(true)),
        ]);
        let step = ValidatedStep {
            step_id: "compile-fragments".into(),
            tool: "files".into(),
            permutation: "compile-fragments".into(),
            args,
            on_failure: OnFailure::Stop,
        };
        let manifest = LadderManifest {
            schema: "test".into(),
            id: "test".into(),
            version: "1".into(),
            description: String::new(),
            role: None,
            optional: false,
            optional_warning: None,
            category: None,
            group: None,
            constants: BTreeMap::new(),
            package_pins: BTreeMap::new(),
            package_ceilings: BTreeMap::new(),
            caduceus_commands: Vec::new(),
            files_root: None,
            config_deploy: Some("interactable".into()),
            suppress_interactable: false,
            isolation: None,
            module_observation: None,
            plan_refusals: Vec::new(),
            ladder: Vec::new(),
            base_dir: module_dir.clone(),
        };
        std::env::set_var("HARMONIA_INTERACTABLES_PATH", &feed);
        let mut routine_states = BTreeMap::new();
        let execution = crate::bands::backfill_files::execute_files(
            &manifest,
            &module_dir,
            None,
            None,
            None,
            true,
            false,
            &mut routine_states,
            &[step],
            &BTreeMap::new(),
            &mut BTreeMap::new(),
        )
        .unwrap();
        assert!(execution.ok);
        assert!(execution.first_missing_signal.is_none());
        assert_eq!(execution.placements.len(), 1);
        assert_eq!(execution.placements[0]["status"], "completed");
        assert_eq!(fs::read(&target).unwrap(), b"divergent\n");
        let feed: Value = serde_json::from_slice(&fs::read(&feed).unwrap()).unwrap();
        assert_eq!(feed["interactables"].as_array().unwrap().len(), 1);
        assert_eq!(
            feed["interactables"][0]["target_path"],
            target.display().to_string()
        );
        let receipt: Value =
            serde_json::from_slice(&fs::read(module_dir.join("compile-fragments.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["ok"], true);
        assert_eq!(receipt["config_state"], "interactable");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_compile_without_config_deploy_mints_interactable() {
        const CHILD_SENTINEL: &str = "HARMONIA_CONFIG_COMPILE_DEFAULT_NATIVE_TEST_CHILD";
        if std::env::var_os(CHILD_SENTINEL).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("tools::files::managed_files_lane::compile_fragments_tests::config_compile_without_config_deploy_mints_interactable")
                .arg("--exact")
                .arg("--nocapture")
                .env(CHILD_SENTINEL, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let root = fixture("config-default-native");
        let profile_root = root.join("profile");
        let module_dir = profile_root.join("modules/dot-files");
        let source_root = root.join("source");
        let target = root.join("config_deploy:interactable").join("target.conf");
        let feed_path = root.join("interactables.json");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(source_root.join("all")).unwrap();
        fs::create_dir_all(source_root.join("tv")).unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(
            profile_root.join("index.json"),
            br#"{"id":"tv","package_authority":{"os_family":"arch"}}"#,
        )
        .unwrap();
        fs::write(source_root.join("all/00"), b"all\n").unwrap();
        fs::write(source_root.join("tv/20"), b"tv\n").unwrap();
        fs::write(&target, b"genuinely drifting\n").unwrap();

        let step = ValidatedStep {
            step_id: "compile-fragments-default-native".into(),
            tool: "files".into(),
            permutation: "compile-fragments".into(),
            args: BTreeMap::from([
                (
                    "source_root".into(),
                    Value::String(source_root.display().to_string()),
                ),
                (
                    "target_path".into(),
                    Value::String(target.display().to_string()),
                ),
                ("backup_existing".into(), Value::Bool(true)),
            ]),
            on_failure: OnFailure::Stop,
        };
        let manifest = LadderManifest {
            schema: "test".into(),
            id: "test".into(),
            version: "1".into(),
            description: String::new(),
            role: None,
            optional: false,
            optional_warning: None,
            category: None,
            group: None,
            constants: BTreeMap::new(),
            package_pins: BTreeMap::new(),
            package_ceilings: BTreeMap::new(),
            caduceus_commands: Vec::new(),
            files_root: None,
            config_deploy: None,
            suppress_interactable: false,
            isolation: None,
            module_observation: None,
            plan_refusals: Vec::new(),
            ladder: Vec::new(),
            base_dir: module_dir.clone(),
        };
        std::env::set_var("HARMONIA_INTERACTABLES_PATH", &feed_path);

        let outcome = compile_fragments_step(&step, &manifest, &module_dir, false, None).unwrap();

        assert!(outcome.ok);
        assert!(outcome.changed);
        assert!(!outcome.skipped);
        assert_eq!(outcome.message, "compile-fragments-config-interactable");
        assert_eq!(fs::read(&target).unwrap(), b"genuinely drifting\n");
        let feed = crate::interactables::load_feed(&feed_path).unwrap();
        assert_eq!(feed.interactables.len(), 1);
        assert_eq!(
            feed.interactables[0].target_path.as_deref(),
            Some(target.as_path())
        );
        let receipt: Value =
            serde_json::from_slice(&fs::read(module_dir.join("compile-fragments.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["ok"], true);
        assert_eq!(receipt["changed"], true);
        assert_eq!(receipt["config_state"], "interactable");
        std::env::remove_var("HARMONIA_INTERACTABLES_PATH");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_compile_with_suppression_is_exempt_without_proposal() {
        const CHILD_SENTINEL: &str = "HARMONIA_CONFIG_COMPILE_EXEMPT_TEST_CHILD";
        if std::env::var_os(CHILD_SENTINEL).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("tools::files::managed_files_lane::compile_fragments_tests::config_compile_with_suppression_is_exempt_without_proposal")
                .arg("--exact")
                .arg("--nocapture")
                .env(CHILD_SENTINEL, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let root = fixture("config-interactable-exempt");
        let profile_root = root.join("profile");
        let module_dir = profile_root.join("modules/dot-files");
        let source_root = root.join("source");
        let target = root.join("config_deploy:interactable").join("target.conf");
        let feed_path = root.join("interactables.json");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(source_root.join("all")).unwrap();
        fs::create_dir_all(source_root.join("tv")).unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(
            profile_root.join("index.json"),
            br#"{"id":"tv","package_authority":{"os_family":"arch"}}"#,
        )
        .unwrap();
        fs::write(source_root.join("all/00"), b"all\n").unwrap();
        fs::write(source_root.join("tv/20"), b"tv\n").unwrap();
        fs::write(&target, b"genuinely drifting\n").unwrap();

        let step = ValidatedStep {
            step_id: "compile-fragments-interactable-exempt".into(),
            tool: "files".into(),
            permutation: "compile-fragments".into(),
            args: BTreeMap::from([
                (
                    "source_root".into(),
                    Value::String(source_root.display().to_string()),
                ),
                (
                    "target_path".into(),
                    Value::String(target.display().to_string()),
                ),
                ("backup_existing".into(), Value::Bool(true)),
            ]),
            on_failure: OnFailure::Stop,
        };
        let manifest = LadderManifest {
            schema: "test".into(),
            id: "test".into(),
            version: "1".into(),
            description: String::new(),
            role: None,
            optional: false,
            optional_warning: None,
            category: None,
            group: None,
            constants: BTreeMap::new(),
            package_pins: BTreeMap::new(),
            package_ceilings: BTreeMap::new(),
            caduceus_commands: Vec::new(),
            files_root: None,
            config_deploy: None,
            suppress_interactable: true,
            isolation: None,
            module_observation: None,
            plan_refusals: Vec::new(),
            ladder: Vec::new(),
            base_dir: module_dir.clone(),
        };
        std::env::set_var("HARMONIA_INTERACTABLES_PATH", &feed_path);

        let outcome = compile_fragments_step(&step, &manifest, &module_dir, false, None).unwrap();

        assert!(outcome.ok);
        assert!(outcome.changed);
        assert!(outcome.skipped);
        assert_eq!(
            outcome.message,
            "compile-fragments-config-interactable-exempt"
        );
        assert_eq!(fs::read(&target).unwrap(), b"genuinely drifting\n");
        let feed = crate::interactables::load_feed(&feed_path).unwrap();
        assert!(feed.interactables.is_empty());
        let receipt: Value =
            serde_json::from_slice(&fs::read(module_dir.join("compile-fragments.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["ok"], true);
        assert_eq!(receipt["changed"], true);
        assert_eq!(receipt["config_state"], "interactable-exempt");
        std::env::remove_var("HARMONIA_INTERACTABLES_PATH");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registry_exposes_compile_fragments_in_backfill_files() {
        let permutation = crate::tools::get("files")
            .unwrap()
            .permutation("compile-fragments")
            .unwrap();
        assert_eq!(
            permutation.placement,
            Some(crate::tools::Placement::BackfillFiles)
        );
    }
}
