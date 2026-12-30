use super::*;

pub(crate) fn preflight_file_targets(
    manifest: &LadderManifest,
    steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    band: Option<crate::bands::Band>,
) -> Result<(), String> {
    for step in steps {
        if step.tool != "routine" {
            if band.is_none() || crate::bands::band_for_step(step)? == band.unwrap() {
                if let Some(blocker) = structural_file_blocker(step, manifest) {
                    return Err(blocker);
                }
                if step.tool == "files" && step.permutation == "managed-files" {
                    validate_managed_file_mode_targets(step, manifest)?;
                }
            }
            continue;
        }
        for child in projected_routines
            .get(&step.step_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            if band.is_none() || child.band == band.unwrap() {
                let child_step = ValidatedStep {
                    step_id: child.name.clone(),
                    tool: child.tool.clone(),
                    permutation: child.permutation.clone(),
                    args: child.args.clone(),
                    on_failure: child.on_failure,
                };
                if let Some(blocker) = structural_file_blocker(&child_step, manifest) {
                    return Err(blocker);
                }
                if child_step.tool == "files" && child_step.permutation == "managed-files" {
                    validate_managed_file_mode_targets(&child_step, manifest)?;
                }
            }
        }
    }
    Ok(())
}
struct ManagedFileDisposition {
    known_good: Vec<crate::ManagedFileManifest>,
    proposals: Vec<crate::ManagedFileManifest>,
    ignored: Vec<crate::ManagedFileManifest>,
}

fn partition_managed_files(
    files: Vec<crate::ManagedFileManifest>,
) -> Result<ManagedFileDisposition, String> {
    let mut disposition = ManagedFileDisposition {
        known_good: Vec::new(),
        proposals: Vec::new(),
        ignored: Vec::new(),
    };
    for file in files {
        // Validation treats an omitted category as known-good; keep this
        // execution seam aligned for directly-resolved managed-file entries.
        match file.category.as_deref().unwrap_or("known-good") {
            "interactable" => {
                let path = Path::new(&file.path);
                if !matches!(
                    crate::atoms::files::classify_target(path),
                    crate::atoms::files::TargetClass::Config
                ) {
                    return Err(format!(
                        "managed-file-interactable-off-config-plane:{}",
                        file.path
                    ));
                }
                disposition.proposals.push(file);
            }
            "known-good" => {
                let path = Path::new(&file.path);
                if matches!(
                    crate::atoms::files::classify_target(path),
                    crate::atoms::files::TargetClass::Config
                )
                {
                    disposition.proposals.push(file);
                } else {
                    disposition.known_good.push(file);
                }
            }
            _ => disposition.ignored.push(file),
        }
    }
    Ok(disposition)
}

fn config_plane_witness(
    file: &crate::ManagedFileManifest,
    module_id: &str,
    observed: &crate::atoms::files::FileConvergenceOutcome,
    recognitions: &[crate::bands::config_propose::ConfigRecognition],
    interactable_exempt: bool,
) -> Result<Option<crate::atoms::attest::ConfigPlaneWitness>, String> {
    let target = Path::new(&file.path);
    if !matches!(
        crate::atoms::files::classify_target(target),
        crate::atoms::files::TargetClass::Config
    ) {
        return Ok(None);
    }
    let category = match file.category.as_deref().unwrap_or("known-good") {
        "known-good" => crate::atoms::attest::ConfigPlaneCategory::KnownGood,
        "interactable" => crate::atoms::attest::ConfigPlaneCategory::Interactable,
        _ => return Ok(None),
    };
    let entry = observed
        .entries
        .iter()
        .find(|entry| entry.target.as_path() == target)
        .ok_or_else(|| "config-plane-target-observation-missing".to_string())?;
    if !entry.target_exists_after {
        return Ok(None);
    }
    let recognition = recognitions
        .iter()
        .find(|record| record.target.as_path() == target);
    let disposition = if interactable_exempt {
        crate::atoms::attest::ConfigPlaneDisposition::InteractableExempt
    } else if recognition.is_some_and(|record| record.config_state == "refused-unrecognized") {
        crate::atoms::attest::ConfigPlaneDisposition::RefusedUnrecognized
    } else if recognition.is_some_and(|record| record.config_state == "ancestor-unnamed") {
        crate::atoms::attest::ConfigPlaneDisposition::AncestorUnnamed
    } else if recognition.is_some_and(|record| record.config_state == "interactable") {
        crate::atoms::attest::ConfigPlaneDisposition::InteractableOffered
    } else if recognition.is_some_and(|record| record.config_state == "owner-kept") {
        crate::atoms::attest::ConfigPlaneDisposition::OwnerKept
    } else {
        let converged = entry.source_exists
            && entry.content_equal_after
            && entry.mode_equal_after
            && !entry.ownership_changed;
        if converged {
            match category {
                crate::atoms::attest::ConfigPlaneCategory::KnownGood => {
                    crate::atoms::attest::ConfigPlaneDisposition::Converged
                }
                crate::atoms::attest::ConfigPlaneCategory::Interactable => {
                    crate::atoms::attest::ConfigPlaneDisposition::InteractableConverged
                }
            }
        } else {
            // Recognition refusal is reserved for an explicit low-score
            // receipt. Any other unclassified drift has no truthful disposition.
            return Err("config-plane-disposition-unresolved".into());
        }
    };
    Ok(Some(crate::atoms::attest::ConfigPlaneWitness::new(
        target.to_string_lossy().into_owned(),
        module_id.to_string(),
        category,
        disposition,
    )))
}

pub(crate) fn managed_files_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    _apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    managed_files_step_with_authorization(step, manifest, module_dir, None, invocation)
        .map(|execution| execution.outcome)
}


pub(crate) use crate::atoms::ask::parse_managed_file_modes;
fn apply_managed_file_modes(
    files: &mut [crate::ManagedFileManifest],
    modes: &BTreeMap<String, u32>,
) -> Result<(), String> {
    for (target, mode) in modes {
        let matches = files
            .iter()
            .enumerate()
            .filter_map(|(index, file)| (file.path.as_str() == target.as_str()).then_some(index))
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [] => return Err(format!("managed-files-file-mode-target-unmatched:{target}")),
            [index] => files[*index].mode = Some(*mode),
            _ => return Err(format!("managed-files-file-mode-target-ambiguous:{target}")),
        }
    }
    Ok(())
}

pub(crate) fn validate_inline_managed_target(path: &Path) -> Result<(), String> {
    if matches!(crate::atoms::files::classify_target(path), crate::atoms::files::TargetClass::Config) {
        return Err(format!("managed-files-inline-config-refused {}", path.display()));
    }
    Ok(())
}

fn inline_managed_files(args: &BTreeMap<String, Value>) -> Result<Option<Vec<crate::ManagedFileManifest>>, String> {
    let Some(value) = args.get("files") else { return Ok(None); };
    let files: Vec<crate::ManagedFileManifest> = serde_json::from_value(value.clone())
        .map_err(|error| format!("managed-files-args-invalid: {error}"))?;
    for file in &files {
        validate_inline_managed_target(Path::new(&file.path))?;
    }
    if args.contains_key("source_root") { return Err("managed-files-mixed-sources-refused".into()); }
    Ok(Some(files))
}

fn explicit_managed_root(args: &BTreeMap<String, Value>) -> Result<Option<&Path>, String> {
    args.get("source_root").map(|value| {
        let root = Path::new(value.as_str().ok_or("managed-files-source-root-invalid")?);
        crate::atoms::files::validate_relative_path(root)?;
        Ok(root)
    }).transpose()
}

pub(crate) fn validate_managed_file_args(args: &BTreeMap<String, Value>) -> Result<(), String> {
    inline_managed_files(args)?;
    explicit_managed_root(args)?;
    parse_managed_file_modes(args)?;
    Ok(())
}

pub(crate) fn materialize_managed_files(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<Vec<crate::ManagedFileManifest>, String> {
    let files = if let Some(files) = inline_managed_files(&step.args)? {
        files
    } else if let Some(source_root) = explicit_managed_root(&step.args)? {
        let root = manifest.base_dir.join(source_root);
        crate::atoms::files::ensure_resolved_containment(&manifest.base_dir, &root)?;
        if !manifest.birth_only_seeds.is_empty() {
            if let Some(files_root) = &manifest.files_root {
                let files_root = manifest.base_dir.join(files_root).canonicalize().map_err(|error| error.to_string())?;
                let selected = root.canonicalize().map_err(|error| error.to_string())?;
                if selected.starts_with(&files_root) || files_root.starts_with(&selected) {
                    return Err("managed-files-source-root-overlaps-birth-only-root".into());
                }
            }
        }
        managed_files_from_files_root(&root, manifest.category.as_deref())?
    } else if let Some(files_root) = &manifest.files_root {
        managed_files_from_files_root(
            &manifest.base_dir.join(files_root),
            manifest.category.as_deref(),
        )?
    } else {
        Vec::new()
    };
    for file in &files {
        let target = Path::new(&file.path);
        refuse_birth_only_seed(manifest, target, None)?;
        crate::atoms::files::validate_interactable_target(target)?;
    }
    Ok(files)
}

fn validate_managed_file_mode_targets(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<(), String> {
    let modes = parse_managed_file_modes(&step.args)?;
    if modes.is_empty() && !step.args.contains_key("source_root") {
        return Ok(());
    }
    let mut files = materialize_managed_files(step, manifest)?;
    apply_managed_file_modes(&mut files, &modes)
}

pub(crate) struct ManagedFilesExecution {
    pub(crate) outcome: OperationOutcome,
    pub(crate) truthful_changed: bool,
}

pub(crate) fn managed_files_step_with_authorization(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    software_authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<ManagedFilesExecution, String> {
    let file_modes = parse_managed_file_modes(&step.args)?;
    let apply = software_authorization.is_some();
    let mut files = materialize_managed_files(step, manifest)?;
    apply_managed_file_modes(&mut files, &file_modes)?;
    let disposition = partition_managed_files(files)?;
    let hold = disposition.known_good;
    let proposals = disposition.proposals;
    let mut truthful_changed = false;
    let mut first_missing_signal: Option<String> = None;
    let mut result = crate::OperationOutcome {
        ok: true,
        changed: false,
        skipped: !apply,
        message: "managed-files".into(),
        command: None,
    };
    let attest_log = module_dir.join("managed-files");
    for file in hold {
        let path = Path::new(&file.path);
        crate::atoms::ask::backfill_file::validate_backfill_target(path)?;
        let target = crate::atoms::files::read_target_optional(path)?;
        let target_exists = target.is_some();
        let actual = target.as_deref().map(crate::atoms::file_sha256);
        let expected = crate::atoms::file_sha256(file.content.as_bytes());
        let missing_signal = format!("managed-file-target-absent:{}", path.display());
        result.ok &= target_exists;
        if !target_exists {
            first_missing_signal.get_or_insert(missing_signal.clone());
        }
        if !target_exists {
            atoms::attest::attest(
                &attest_log,
                &crate::atoms::Receipt {
                    atom: "managed-files".into(),
                    ok: false,
                    drift: crate::atoms::Drift::File {
                        expected_sha256: expected,
                        actual_sha256: actual,
                    },
                    message: format!(
                        "state=known-good path={} target_exists=false first_missing_signal={missing_signal}{}",
                        path.display(),
                        file.legacy_transition_note
                            .as_deref()
                            .map(|note| format!(" {note}"))
                            .unwrap_or_default()
                    ),
                },
                &[], false)?;
        }
    }
    for file in proposals {
        let target = PathBuf::from(&file.path);
        let relative = target
            .strip_prefix("/")
            .map_err(|_| "managed-file-propose-target-invalid")?;
        let source_root = module_dir.join("proposals").join("sources");
        let source = source_root.join(relative);
        if let Some(parent) = source.parent() {
            atoms::attest::prepare_receipt_parent(parent)?;
        }
        atoms::attest::write_bytes_atomic(&source, file.content.as_bytes())?;
        let request = crate::atoms::files::FileConvergenceRequest {
            prior_head: crate::bands::renew_self::content_prior_head(),
            source_root,
            target_root: PathBuf::from("/"),
            files: vec![crate::atoms::files::FileSpec {
                mode: file.mode,
                relative_path: relative.to_path_buf(),
            }],
            backup_existing: false,
            receipt_name: format!(
                "{}-interactable-{}",
                step.step_id,
                target
                    .file_name()
                    .and_then(|v| v.to_str())
                    .unwrap_or("managed")
            ),
            owner: step
                .args
                .get("owner")
                .and_then(Value::as_str)
                .map(str::to_owned),
            group: step
                .args
                .get("group")
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        let observed = crate::atoms::files::converge_files_authorized_with_interactable_policy(
            &request,
            module_dir,
            None,
            invocation,
            interactable_policy(manifest),
            Some(manifest.optional),
        )?;
        let target_exists_before = observed.entries.iter().any(|entry| entry.target_exists_before);
        let missing_signal = format!("managed-file-target-absent:{}", target.display());
        let recognitions = crate::bands::config_propose::refresh_interactables_for_convergence_at_step(
            manifest, &request, &observed, &step.step_id,
        )?;
        let target_exists_after = crate::atoms::files::target_metadata(&target)?.is_some();
        let optional_absent = manifest.optional && !target_exists_before && !target_exists_after;
        let file_ok = observed.ok && (target_exists_after || optional_absent);
        result.ok &= file_ok;
        if !file_ok {
            first_missing_signal.get_or_insert(missing_signal.clone());
        }
        let interactable_exempt = observed.config_state
            == Some(crate::atoms::files::ConfigConvergenceState::InteractableExempt);
        let file_changed = crate::atoms::files::convergence_truthful_changed(
            &observed.entries,
            false,
            observed.config_state,
        );
        result.changed |= file_changed;
        truthful_changed |= file_changed;
        if interactable_exempt {
            result.message = "managed-files-interactable-exempt".into();
        }
        let witness = config_plane_witness(
            &file,
            &manifest.id,
            &observed,
            &recognitions,
            interactable_exempt,
        )?;
        let attestation_message = if let Some(witness) = witness.as_ref() {
            let serialized = serde_json::to_value(witness)
                .map_err(|error| format!("config-plane-witness-serialization-failed: {error}"))?;
            let disposition = serialized
                .get("disposition")
                .and_then(Value::as_str)
                .ok_or_else(|| "config-plane-witness-disposition-missing".to_string())?;
            let category = serialized
                .get("category")
                .and_then(Value::as_str)
                .ok_or_else(|| "config-plane-witness-category-missing".to_string())?;
            format!(
                "state={} category={} path={} proposal_count={} target_write=false changed={} ownership_changed={}",
                disposition,
                category,
                witness.path,
                recognitions
                    .iter()
                    .filter(|recognition| recognition.config_state == "interactable")
                    .count(),
                file_changed,
                observed.ownership_changed,
            )
        } else if optional_absent && file_ok {
            "managed-file-optional-target-absent".into()
        } else if !target_exists_after {
            missing_signal.clone()
        } else {
            return Err(format!("config-plane-witness-missing:{}", target.display()));
        };
        let receipt = crate::atoms::Receipt {
            atom: "managed-files".into(),
            ok: file_ok,
            drift: crate::atoms::Drift::Current,
            message: attestation_message,
        };
        if let Some(witness) = witness {
            // The reply retains its typed observation; only verified movement
            // (not a proposed difference) may create an appliance deed.
            atoms::attest::attest_config_plane(&attest_log, &receipt, &[], &witness, file_changed)?;
        } else {
            atoms::attest::attest(&attest_log, &receipt, &[], file_changed)?;
        }
    }
    if let Some(signal) = first_missing_signal {
        result.message = signal;
    }
    Ok(ManagedFilesExecution {
        outcome: result,
        truthful_changed,
    })
}

fn managed_files_from_files_root(
    root: &Path,
    module_category: Option<&str>,
) -> Result<Vec<crate::ManagedFileManifest>, String> {
    let mut files = Vec::new();
    if !root.exists() {
        return Err(format!("managed-files-root-missing {}", root.display()));
    }
    fn walk(
        root: &Path,
        path: &Path,
        out: &mut Vec<crate::ManagedFileManifest>,
        module_category: Option<&str>,
    ) -> Result<(), String> {
        for entry in crate::atoms::ask::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                walk(root, &p, out, module_category)?;
            } else {
                let rel = p.strip_prefix(root).map_err(|e| e.to_string())?;
                let content = crate::atoms::ask::raw_text(&p)
                    .map_err(|e| format!("managed-files-root-read-failed {}: {e}", p.display()))?;
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    Some(
                        crate::atoms::ask::metadata(&p)
                            .map_err(|e| e.to_string())?
                            .permissions()
                            .mode()
                            & 0o7777,
                    )
                };
                #[cfg(not(unix))]
                let mode = Some(0o644);
                let target_path = PathBuf::from(format!("/{}", rel.to_string_lossy()));
                let category = match crate::atoms::files::classify_target(&target_path) {
                    crate::atoms::files::TargetClass::Config => {
                        crate::tools::ladder::managed_file_category(module_category)?
                            .ok_or_else(|| "managed-file-category-missing".to_string())?
                    }
                    crate::atoms::files::TargetClass::Software => "known-good",
                    crate::atoms::files::TargetClass::Refused(reason) => return Err(reason),
                };
                out.push(crate::ManagedFileManifest {
                    path: format!("/{}", rel.to_string_lossy()),
                    content,
                    mode,
                    category: Some(category.into()),
                    legacy_transition_note: None,
                });
            }
        }
        Ok(())
    }
    walk(root, root, &mut files, module_category)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}
