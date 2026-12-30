use super::*;

pub(crate) fn execute_validated_step(
    step: &crate::tools::ladder::ValidatedStep,
    manifest: &crate::tools::ladder::LadderManifest,
    module_dir: &std::path::Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<crate::OperationOutcome, String> {
    let apply = software_authorization.is_some();
    match step.permutation.as_str() {
        // This permutation receives no apply or actuator capability. It only
        // records an owner-disposed ConfigPlane proposal, including on --apply.
        "json-key-proposal" => {
            crate::interactables::json_key::propose(step, manifest, module_dir)
        }
        "managed-files" => managed_files_step_with_authorization(
            step,
            manifest,
            module_dir,
            software_authorization,
            invocation,
        )
        .map(|mut execution| {
            execution.outcome.changed = execution.truthful_changed;
            execution.outcome
        }),
        "metadata" => files_metadata_step(step, module_dir, software_authorization, invocation),
        "validated-symlink" if validated_symlink_requires_owner(step, manifest)? => {
            let offered = crate::bands::config_propose::refresh_validated_symlink(step, manifest)?;
            Ok(crate::OperationOutcome {
                ok: true,
                changed: false,
                skipped: true,
                message: if offered {
                    "validated-symlink-proposal-offered"
                } else {
                    "validated-symlink-current"
                }.into(),
                command: None,
            })
        }
        "validated-symlink" => validated_symlink_step(step, module_dir, apply, invocation),
        "symlink-converge" => symlink_converge_step(step, module_dir, apply, invocation),
        "validated-file-symlink" => {
            validated_file_symlink_step(step, manifest, module_dir, false, invocation)
        }
        "remove" => files_remove_step(step, module_dir, apply, invocation),
        "executable-present" => files_executable_present_step(step, module_dir),
        "source-shelf-sweep" => {
            files_source_shelf_sweep_step(step, manifest, module_dir, apply, invocation)
        }
        "validated-sudoers-converge" => files_validated_sudoers_converge_step(
            step,
            manifest,
            module_dir,
            software_authorization,
            invocation,
        ),
        "compile-fragments" => {
            compile_fragments_step(step, manifest, module_dir, apply, invocation)
        }
        "hotfix-file-backfill" => {
            hotfix_file_backfill_step(step, module_dir, software_authorization, invocation)
        }
        "converge" | "directory-sync" => files_converge_step(
            step,
            manifest,
            module_dir,
            software_authorization,
            invocation,
        ),
        _ => Err(format!(
            "ladder-executor-missing tool=files permutation={}",
            step.permutation
        )),
    }
}

pub(crate) fn validated_symlink_requires_owner(
    step: &crate::tools::ladder::ValidatedStep,
    manifest: &crate::tools::ladder::LadderManifest,
) -> Result<bool, String> {
    let target = step.args.get("target").and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("validated-symlink-target-unresolved-{}", step.step_id))?;
    let target = std::path::Path::new(target);
    if !target.is_absolute() {
        return Err(format!("validated-symlink-target-not-absolute {}", target.display()));
    }
    match crate::atoms::files::classify_target(target) {
        crate::atoms::files::TargetClass::Refused(reason) => {
            Err(format!("validated-symlink-target-refused-{reason}"))
        }
        class => Ok(manifest.category.as_deref() == Some("interactable")
            || matches!(class, crate::atoms::files::TargetClass::Config)),
    }
}

pub(crate) fn interactable_policy(
    manifest: &crate::tools::ladder::LadderManifest,
) -> crate::atoms::files::InteractablePolicy {
    if manifest.suppress_interactable {
        crate::atoms::files::InteractablePolicy::SuppressInteractable
    } else {
        crate::atoms::files::InteractablePolicy::Default
    }
}

pub(super) fn refuse_birth_only_seed(
    manifest: &LadderManifest,
    target: &Path,
    relative: Option<&Path>,
) -> Result<(), String> {
    if manifest.birth_only_seeds.iter().any(|seed| {
        let seed = Path::new(seed);
        target == seed || target == Path::new("/").join(seed) || Some(seed) == relative
    }) {
        return Err(format!("birth-only-seed-write-refused {}", target.display()));
    }
    Ok(())
}

pub(crate) fn structural_file_blocker(
    step: &crate::tools::routine::ValidatedStep,
    manifest: &crate::tools::ladder::LadderManifest,
) -> Option<String> {
    if step.tool != "files" {
        return None;
    }
    let mut targets = Vec::new();
    let target_root = if matches!(step.permutation.as_str(), "converge" | "directory-sync") {
        step.args.get("target_root").and_then(serde_json::Value::as_str).map(Path::new)
    } else {
        None
    };
    for key in [
        "target_root",
        "target",
        "target_path",
        "target_shelf",
        "launcher_target_root",
    ] {
        if let Some(value) = step.args.get(key).and_then(serde_json::Value::as_str) {
            targets.push(PathBuf::from(value));
        }
    }
    if let Some(value) = step.args.get("files").and_then(serde_json::Value::as_array) {
        for item in value {
            if let Some(path) = item.as_str() {
                let path = Path::new(path);
                let target = target_root.map_or_else(|| path.to_path_buf(), |root| root.join(path));
                if let Err(reason) = refuse_birth_only_seed(manifest, &target, Some(path)) {
                    return Some(reason);
                }
                targets.push(target);
            }
            if let Some(path) = item.get("path").and_then(serde_json::Value::as_str) {
                targets.push(PathBuf::from(path));
            }
        }
    }
    if let Some(value) = step
        .args
        .get("directories")
        .and_then(serde_json::Value::as_array)
    {
        for item in value {
            if let Some(path) = item.get("path").and_then(serde_json::Value::as_str) {
                targets.push(PathBuf::from(path));
            }
        }
    }
    for target in targets {
        if let Err(reason) = refuse_birth_only_seed(manifest, &target, None) {
            return Some(reason);
        }
        match crate::atoms::files::classify_target(&target) {
            crate::atoms::files::TargetClass::Config
                if !matches!(
                        step.permutation.as_str(),
                        "json-key-proposal"
                            | "managed-files"
                            | "converge"
                            | "directory-sync"
                            | "validated-sudoers-converge"
                            | "validated-symlink"
                            | "compile-fragments"
                    ) =>
            {
                return Some(format!(
                    "configuration-actuator-authority-refused {}",
                    target.display()
                ))
            }
            crate::atoms::files::TargetClass::Config => {}
            crate::atoms::files::TargetClass::Refused(reason) => return Some(reason),
            crate::atoms::files::TargetClass::Software => {}
        }
    }
    None
}

pub(crate) fn validated_symlink_step(
    step: &ValidatedStep,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    validated_symlink_step_with_receipt(step, module_dir, apply, invocation, None)
}

pub(crate) fn validated_symlink_step_with_receipt(
    step: &ValidatedStep,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    returned_receipt: Option<&std::cell::RefCell<Option<serde_json::Value>>>,
) -> Result<OperationOutcome, String> {
    let source = PathBuf::from(string_arg(&step.args, "source"));
    let target = PathBuf::from(string_arg(&step.args, "target"));
    super::make_symlink::execute(
        super::make_symlink::ValidatedFileSymlinkRequest {
            receipt_dir: module_dir,
            name: &step.step_id,
            desired_source: &source,
            source: &source,
            target: &target,
            validator_program: string_arg(&step.args, "validator_program"),
            validator_args: &string_array_arg(&step.args, "validator_args"),
            reload_program: optional_string_arg(&step.args, "reload_program"),
            reload_args: &string_array_arg(&step.args, "reload_args"),
            timeout_secs: integer_arg(&step.args, "timeout_secs", 30),
            apply,
            returned_receipt,
        },
        invocation,
    )
}
pub(crate) fn symlink_converge_step(
    step: &ValidatedStep,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let required_source_kind = match string_arg(&step.args, "required_source_kind") {
        "regular-executable" => crate::atoms::files::SymlinkSourceKind::RegularExecutable,
        other => return Err(format!("symlink-converge-source-kind-unsupported {other}")),
    };
    let conflict_policy = match optional_string_arg(&step.args, "conflict_policy")
        .unwrap_or("refuse-non-symlink")
    {
        "refuse-non-symlink" => crate::atoms::files::SymlinkConflictPolicy::RefuseNonSymlink,
        "replace-regular-file" => crate::atoms::files::SymlinkConflictPolicy::ReplaceRegularFile,
        "replace-empty-directory" => {
            crate::atoms::files::SymlinkConflictPolicy::ReplaceEmptyDirectory
        }
        other => {
            return Err(format!(
                "symlink-converge-conflict-policy-unsupported {other}"
            ))
        }
    };
    crate::atoms::r#do::make_link::converge::symlink_converge(
        &crate::atoms::files::SymlinkConvergeRequest {
            source: PathBuf::from(string_arg(&step.args, "source")),
            target: PathBuf::from(string_arg(&step.args, "target")),
            required_source_kind,
            conflict_policy,
            owner: optional_string_arg(&step.args, "owner").map(ToString::to_string),
            group: optional_string_arg(&step.args, "group").map(ToString::to_string),
            receipt_name: step.step_id.clone(),
        },
        module_dir,
        apply,
        invocation,
    )
}
pub(crate) fn validated_file_symlink_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let desired_source = resolve_ladder_path(manifest, string_arg(&step.args, "desired_source"));
    let source = PathBuf::from(string_arg(&step.args, "source"));
    let target = PathBuf::from(string_arg(&step.args, "target"));
    let validator_args = string_array_arg(&step.args, "validator_args");
    let reload_args = string_array_arg(&step.args, "reload_args");
    super::make_symlink::execute(
        super::make_symlink::ValidatedFileSymlinkRequest {
            receipt_dir: module_dir,
            name: &step.step_id,
            desired_source: &desired_source,
            source: &source,
            target: &target,
            validator_program: string_arg(&step.args, "validator_program"),
            validator_args: &validator_args,
            reload_program: optional_string_arg(&step.args, "reload_program"),
            reload_args: &reload_args,
            timeout_secs: integer_arg(&step.args, "timeout_secs", 30),
            apply,
            returned_receipt: None,
        },
        invocation,
    )
}
pub(crate) fn files_remove_step(
    step: &ValidatedStep,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let outcome = crate::remove_file::remove_declared_files(
        &PathBuf::from(string_arg(&step.args, "target_root")),
        &string_array_arg(&step.args, "paths"),
        module_dir,
        &step.step_id,
        apply,
        invocation,
    )?;
    Ok(OperationOutcome {
        ok: outcome.ok,
        changed: outcome.changed,
        skipped: !apply,
        message: outcome.message,
        command: None,
    })
}
pub(crate) fn files_executable_present_step(
    step: &ValidatedStep,
    module_dir: &Path,
) -> Result<OperationOutcome, String> {
    let search_scope = crate::atoms::files::ExecutableSearchScope::parse(optional_string_arg(
        &step.args,
        "search_scope",
    ))?;
    let outcome = crate::atoms::files::executable_present(
        &crate::atoms::files::ExecutablePresentRequest {
            executable: string_arg(&step.args, "executable").to_string(),
            search_scope,
            receipt_name: step.step_id.clone(),
            receipt_label: optional_string_arg(&step.args, "receipt_label")
                .map(ToString::to_string),
        },
        module_dir,
    )?;
    Ok(OperationOutcome {
        ok: outcome.ok,
        changed: false,
        skipped: false,
        message: outcome.message,
        command: None,
    })
}
pub(crate) fn files_source_shelf_sweep_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let source_root = resolve_ladder_path(manifest, string_arg(&step.args, "source_root"));
    let target_shelf = PathBuf::from(string_arg(&step.args, "target_shelf"));
    let launcher_source_root = optional_string_arg(&step.args, "launcher_source_root")
        .map(|path| resolve_ladder_path(manifest, path))
        .unwrap_or_else(|| source_root.clone());
    let launcher_target_root = optional_string_arg(&step.args, "launcher_target_root")
        .map(PathBuf::from)
        .or_else(|| target_shelf.parent().map(Path::to_path_buf))
        .ok_or_else(|| "source-shelf-sweep-target-shelf-parent-missing".to_string())?;
    let shelf_file_mode = integer_arg(&step.args, "shelf_file_mode", 0) as u32;
    let request = crate::atoms::r#do::write_file::source_shelf::SourceShelfSweepRequest {
        source_root,
        shelf_source: PathBuf::from(string_arg(&step.args, "shelf_source")),
        target_shelf,
        launcher_source_root,
        launcher_target_root,
        launcher_pattern: optional_string_arg(&step.args, "launcher_pattern")
            .unwrap_or(".harmonia-no-flat-launchers")
            .to_string(),
        shelf_owner: string_arg(&step.args, "shelf_owner").to_string(),
        shelf_group: string_arg(&step.args, "shelf_group").to_string(),
        shelf_directory_mode: integer_arg(&step.args, "shelf_directory_mode", 0) as u32,
        shelf_file_mode,
        launcher_mode: integer_arg(&step.args, "launcher_mode", shelf_file_mode as u64) as u32,
        prune: step
            .args
            .get("prune")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        launcher_exclude: string_array_arg(&step.args, "launcher_exclude"),
        provenance_state: optional_string_arg(&step.args, "provenance_state").map(PathBuf::from),
        owned_recursive: step
            .args
            .get("owned_recursive")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        receipt_name: step.step_id.clone(),
    };
    let outcome = crate::atoms::r#do::write_file::source_shelf::source_shelf_sweep(
        &request, module_dir, apply, invocation,
    )?;
    Ok(OperationOutcome {
        ok: outcome.ok,
        changed: outcome.changed,
        skipped: !apply,
        message: outcome.message,
        command: None,
    })
}

pub(crate) fn files_converge_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let source_root = resolve_ladder_path(manifest, string_arg(&step.args, "source_root"));
    let target_root = PathBuf::from(string_arg(&step.args, "target_root"));
    let apply = software_authorization.is_some();
    let mode = step
        .args
        .get("mode")
        .map(|value| {
            value
                .as_u64()
                .and_then(|mode| u32::try_from(mode).ok())
                .ok_or_else(|| "files-mode-invalid".to_string())
        })
        .transpose()?;
    let same_root_allowed = step.permutation == "directory-sync"
        && !step.args.contains_key("owner")
        && !step.args.contains_key("group")
        && step
            .args
            .get("allow_same_root")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let rels = if step.permutation == "directory-sync" && !step.args.contains_key("files") {
        files_under_root(&source_root)?
    } else {
        string_array_arg(&step.args, "files")
    };
    for relative in &rels {
        let relative = Path::new(relative);
        let target = target_root.join(relative);
        refuse_birth_only_seed(manifest, &target, Some(relative))?;
        crate::atoms::files::validate_interactable_target(&target)?;
    }
    if let Some(outcome) = crate::atoms::r#do::write_file::place::same_root_directory_sync(
        &source_root,
        &target_root,
        module_dir,
        &step.step_id,
        apply,
        same_root_allowed,
    )? {
        return Ok(outcome);
    }
    let files = rels
        .into_iter()
        .map(|rel| crate::atoms::files::FileSpec {
            mode,
            relative_path: PathBuf::from(rel),
        })
        .collect();
    let request = crate::atoms::files::FileConvergenceRequest {
            prior_head: crate::bands::renew_self::content_prior_head(),
        source_root,
        target_root,
        files,
        backup_existing: step
            .args
            .get("backup_existing")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        receipt_name: optional_string_arg(&step.args, "receipt_name")
            .unwrap_or(&step.step_id)
            .to_string(),
        owner: optional_string_arg(&step.args, "owner").map(ToString::to_string),
        group: optional_string_arg(&step.args, "group").map(ToString::to_string),
    };
    let classes = request
        .files
        .iter()
        .map(|file| {
            crate::atoms::files::classify_target(&request.target_root.join(&file.relative_path))
        })
        .collect::<Vec<_>>();
    if let Some(reason) = classes.iter().find_map(|class| match class {
        crate::atoms::files::TargetClass::Refused(reason) => Some(reason.clone()),
        _ => None,
    }) {
        return Err(reason);
    }
    let (software_files, config_files): (Vec<_>, Vec<_>) = request
        .files
        .iter()
        .cloned()
        .zip(classes.iter())
        .partition(|(_, class)| matches!(class, crate::atoms::files::TargetClass::Software));
    let software_files = software_files
        .into_iter()
        .map(|(file, _)| file)
        .collect::<Vec<_>>();
    let config_files = config_files
        .into_iter()
        .map(|(file, _)| file)
        .collect::<Vec<_>>();
    let receipt_name = request.receipt_name.clone();
    let software_request = (!software_files.is_empty()).then(|| {
        let mut request = request.clone();
        request.files = software_files;
        request.receipt_name = receipt_name.clone();
        request
    });
    let config_request = (!config_files.is_empty()).then(|| {
        let mut request = request.clone();
        request.files = config_files;
        request.receipt_name = format!("{receipt_name}-config");
        request
    });
    let software_outcome = software_request
        .as_ref()
        .map(|request| {
            crate::atoms::files::converge_files_authorized_with_interactable_policy(
                request,
                module_dir,
                software_authorization,
                invocation,
                interactable_policy(manifest),
                None,
            )
        })
        .transpose()?
        .unwrap_or_else(|| crate::atoms::files::FileConvergenceOutcome {
            ok: true,
            changed: false,
            ownership_changed: false,
            config_state: None,
            checked: 0,
            written: 0,
            backed_up: 0,
            missing: Vec::new(),
            entries: Vec::new(),
            message: "software files absent".to_string(),
        });
    let mut config_recognitions = Vec::new();
    let config_outcome = config_request
        .as_ref()
        .map(|request| {
            // Configuration is observed through the recognition wall. A
            // recognized divergence is parked as an interactable; it never
            // enters the software transaction or its rollback path.
            crate::atoms::files::converge_files_authorized_with_interactable_policy(
                request,
                module_dir,
                None,
                None,
                interactable_policy(manifest),
                Some(manifest.optional),
            )
        })
        .transpose()?;
    if let (Some(request), Some(outcome)) = (config_request.as_ref(), config_outcome.as_ref()) {
        config_recognitions = crate::bands::config_propose::refresh_interactables_for_convergence_at_step(
            manifest, request, outcome, &step.step_id,
        )?;
    }
    let config_outcome =
        config_outcome.unwrap_or_else(|| crate::atoms::files::FileConvergenceOutcome {
            ok: true,
            changed: false,
            ownership_changed: false,
            config_state: None,
            checked: 0,
            written: 0,
            backed_up: 0,
            missing: Vec::new(),
            entries: Vec::new(),
            message: "config files absent".to_string(),
        });
    let effective_apply = apply && software_request.is_some();
    let outcome_ok = software_outcome.ok && config_outcome.ok;
    let outcome_changed = software_outcome.changed || config_outcome.changed;
    let outcome_ownership_changed =
        software_outcome.ownership_changed || config_outcome.ownership_changed;
    let outcome_checked = software_outcome.checked + config_outcome.checked;
    let outcome_written = software_outcome.written + config_outcome.written;
    let outcome_backed_up = software_outcome.backed_up + config_outcome.backed_up;
    let outcome_missing = software_outcome
        .missing
        .iter()
        .chain(config_outcome.missing.iter())
        .cloned()
        .collect::<Vec<_>>();
    let outcome_message = format!(
        "software: {}; config: {}",
        software_outcome.message, config_outcome.message
    );
    if let Some(summary) = step.args.get("summary_receipt").and_then(Value::as_object) {
        let name = summary
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("files-summary");
        let schema = summary
            .get("schema")
            .and_then(Value::as_str)
            .unwrap_or("harmonia.files.summary.v1");
        let aggregate_state = if config_outcome.config_state
            == Some(crate::atoms::files::ConfigConvergenceState::InteractableExempt)
        {
            "interactable-exempt"
        } else if config_recognitions
            .iter()
            .any(|r| r.config_state == "refused-unrecognized")
        {
            "refused-unrecognized"
        } else if config_recognitions.iter().any(|r| r.config_state == "interactable") {
            "interactable"
        } else if config_recognitions.iter().any(|r| r.config_state == "ancestor-unnamed") {
            "ancestor-unnamed"
        } else if config_recognitions.iter().any(|r| r.config_state == "owner-kept") {
            "owner-kept"
        } else {
            "converged"
        };
        let (score, reference_id) = if config_recognitions.len() == 1 {
            config_recognitions.first().map_or((None, None), |record| {
                (
                    Some(serde_json::json!(record.score)),
                    Some(serde_json::json!(record.reference_id)),
                )
            })
        } else {
            (None, None)
        };
        crate::place_file::write_files_summary_compatibility_projection(
            module_dir,
            crate::place_file::FilesSummaryProjection {
                name: name.to_string(),
                schema: schema.to_string(),
                ok: outcome_ok,
                apply: effective_apply,
                config_state: aggregate_state.to_string(),
                config_surfaces: serde_json::json!(config_recognitions.clone()),
                module: manifest.id.clone(),
                source_dir: request.source_root.clone(),
                target_dir: request.target_root.clone(),
                checked_file_count: outcome_checked,
                written_file_count: outcome_written,
                backed_up_file_count: outcome_backed_up,
                changed: outcome_changed,
                ownership_changed: outcome_ownership_changed,
                missing: outcome_missing,
                authority: summary
                    .get("authority")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                waybar_contract: summary
                    .get("waybar_contract")
                    .cloned()
                    .unwrap_or(Value::Null),
                first_missing_signal: if outcome_ok {
                    "none".to_string()
                } else {
                    summary
                        .get("first_missing_signal")
                        .and_then(Value::as_str)
                        .unwrap_or("files-convergence-incomplete")
                        .to_string()
                },
                score,
                reference_id,
            },
        )?;
    }
    Ok(OperationOutcome {
        ok: outcome_ok,
        changed: software_outcome.changed
            || (config_outcome.config_state
                == Some(crate::atoms::files::ConfigConvergenceState::InteractableExempt)
                && config_outcome.changed),
        skipped: !effective_apply,
        message: outcome_message,
        command: None,
    })
}

fn hotfix_file_backfill_step(
    step: &ValidatedStep,
    module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let declared_bytes = step
        .args
        .get("file_bytes")
        .and_then(Value::as_array)
        .ok_or("hotfix-payload-file-bytes-missing")?
        .iter()
        .map(|value| {
            value
                .as_u64()
                .filter(|byte| *byte <= u8::MAX as u64)
                .map(|byte| byte as u8)
                .ok_or_else(|| "hotfix-payload-file-bytes-invalid".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let target = step
        .args
        .get("target_path")
        .and_then(Value::as_str)
        .filter(|path| !path.trim().is_empty())
        .map(PathBuf::from)
        .ok_or("hotfix-payload-target-path-missing")?;
    let mode = step
        .args
        .get("mode")
        .map(|value| {
            value
                .as_u64()
                .filter(|mode| *mode <= 0o777)
                .map(|mode| mode as u32)
                .ok_or_else(|| "hotfix-payload-mode-invalid".to_string())
        })
        .transpose()?;
    let owner = step
        .args
        .get("owner")
        .map(|value| {
            value
                .as_str()
                .filter(|owner| !owner.trim().is_empty())
                .map(ToString::to_string)
                .ok_or_else(|| "hotfix-payload-owner-invalid".to_string())
        })
        .transpose()?;
    let uid = owner
        .as_deref()
        .map(crate::atoms::files::resolve_uid)
        .transpose()?;
    crate::atoms::r#do::write_file::place::hotfix_file_backfill(
        &target,
        &declared_bytes,
        mode,
        crate::place_file::DeclaredOwnership { uid, gid: None },
        owner.as_deref(),
        software_authorization.is_some(),
        invocation,
        module_dir,
        &step.step_id,
    )
}

fn files_under_root(root: &Path) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    fn walk(root: &Path, path: &Path, out: &mut Vec<String>) -> Result<(), String> {
        for entry in crate::atoms::ask::read_dir(path)
            .map_err(|e| format!("directory-sync-read-failed {}: {e}", path.display()))?
        {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                walk(root, &p, out)?;
            } else {
                out.push(
                    p.strip_prefix(root)
                        .map_err(|e| e.to_string())?
                        .to_string_lossy()
                        .to_string(),
                );
            }
        }
        Ok(())
    }
    walk(root, root, &mut out)?;
    out.sort();
    Ok(out)
}
pub(crate) fn resolve_ladder_path(manifest: &LadderManifest, path: &str) -> PathBuf {
    let p = PathBuf::from(path);
    if p.is_absolute() {
        p
    } else {
        manifest.base_dir.join(p)
    }
}

fn files_metadata_step(
    step: &ValidatedStep,
    module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let specs = step
        .args
        .get("files")
        .and_then(Value::as_array)
        .ok_or("files-metadata-files-missing")?
        .iter()
        .cloned()
        .map(serde_json::from_value::<crate::atoms::r#do::change_mode::MetadataFileSpec>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("files-metadata-spec-invalid: {error}"))?;
    crate::atoms::r#do::change_mode::converge_metadata(
        &specs,
        module_dir,
        &step.step_id,
        software_authorization.is_some(),
        invocation.copied(),
    )
}

pub(super) fn string_arg<'a>(
    a: &'a std::collections::BTreeMap<String, serde_json::Value>,
    n: &str,
) -> &'a str {
    a.get(n).and_then(serde_json::Value::as_str).unwrap_or("")
}
pub(super) fn optional_string_arg<'a>(
    a: &'a std::collections::BTreeMap<String, serde_json::Value>,
    n: &str,
) -> Option<&'a str> {
    a.get(n).and_then(serde_json::Value::as_str)
}
pub(super) fn string_array_arg(
    a: &std::collections::BTreeMap<String, serde_json::Value>,
    n: &str,
) -> Vec<String> {
    a.get(n)
        .and_then(serde_json::Value::as_array)
        .map(|xs| {
            xs.iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn integer_arg(a: &std::collections::BTreeMap<String, serde_json::Value>, n: &str, d: u64) -> u64 {
    a.get(n).and_then(serde_json::Value::as_u64).unwrap_or(d)
}
