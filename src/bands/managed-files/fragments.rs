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
        let metadata = match crate::atoms::ask::nofollow_metadata(&directory) {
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
        let mut entries = crate::atoms::ask::read_dir(&directory)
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
            let metadata = crate::atoms::ask::nofollow_metadata(&path).map_err(|error| {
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
    let entries = match crate::atoms::ask::read_dir(directory) {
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
            crate::atoms::ask::bytes(&path)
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
                crate::atoms::ask::bytes(&path)
                    .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
            );
        }
    } else {
        let directory = source_root.join("platform").join(platform);
        for path in fragment_files(&directory)? {
            bytes.extend(
                crate::atoms::ask::bytes(&path)
                    .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
            );
        }
    }
    let directory = source_root.join(behavioral_pool);
    for path in fragment_files(&directory)? {
        bytes.extend(
            crate::atoms::ask::bytes(&path)
                .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
        );
    }
    for pool in overlay_pools {
        for path in fragment_files(&source_root.join(pool))? {
            bytes.extend(
                crate::atoms::ask::bytes(&path)
                    .map_err(|error| format!("compile-fragments-read-{}: {error}", path.display()))?,
            );
        }
    }
    Ok(bytes)
}

fn compile_fragments_target_exists(target: &Path) -> Result<bool, String> {
    match crate::atoms::ask::nofollow_metadata(target) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(format!("compile-fragments-target-nonregular-refused {}", target.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("compile-fragments-target-observe-failed {}: {error}", target.display())),
    }
}

pub(crate) fn compile_fragments_owner_primary_ids(owner: &str) -> Result<(u32, u32), String> {
    let name = std::ffi::CString::new(owner)
        .map_err(|error| format!("compile-fragments-owner-invalid {owner:?}: {error}"))?;
    crate::atoms::os::account(&name)
        .map(|entry| (entry.uid, entry.gid))
        .ok_or_else(|| format!("compile-fragments-owner-account-unknown {owner}"))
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
    recognition: &crate::bands::config_propose::ConfigRecognition,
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
        && crate::bands::config_propose::compiled_absent_proposal_id(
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
        serde_json::from_slice(&crate::atoms::ask::bytes(&profile_index).map_err(|error| {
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
        let (owner, group) = if target_exists_before || manifest.optional {
            (None, None)
        } else {
            let parent = target
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .ok_or("compile-fragments-target-parent-missing")?;
            match crate::atoms::ask::nofollow_metadata(parent) {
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
            Some(manifest.optional),
        )?;
        let recognitions =
            crate::bands::config_propose::refresh_interactables_for_compiled_convergence_at_step(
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
        let config_state = if manifest.optional && !target_exists_before && !target_exists_after && outcome.ok {
            "optional-target-absent"
        } else if outcome.config_state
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
