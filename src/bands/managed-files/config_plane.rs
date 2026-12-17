use super::*;

pub(crate) fn preflight_file_targets(
    manifest: &LadderManifest,
    steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    band: Option<crate::bands::Band>,
) -> Result<(), String> {
    for step in steps {
        if step.tool != "routine" {
            if band.is_none() || crate::tools::routine::placement_for_step(step)? == band.unwrap() {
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
    absent_offer_persisted: bool,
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
    if !entry.target_exists_after && !absent_offer_persisted {
        // An absent Config target is complete only while its exact creation
        // proposal remains present in the interactables feed.
        return Ok(None);
    }
    let recognition = recognitions
        .iter()
        .find(|record| record.target.as_path() == target);
    let disposition = if interactable_exempt {
        crate::atoms::attest::ConfigPlaneDisposition::InteractableExempt
    } else if recognition.is_some_and(|record| record.config_state == "refused-unrecognized") {
        crate::atoms::attest::ConfigPlaneDisposition::RefusedUnrecognized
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


pub(crate) fn parse_managed_file_modes(
    args: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, u32>, String> {
    let Some(value) = args.get("file_modes") else {
        return Ok(BTreeMap::new());
    };
    if value.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(modes) = value.as_object() else {
        return Err("managed-files-file-modes-not-object".into());
    };
    modes
        .iter()
        .map(|(target, value)| {
            if !Path::new(target).is_absolute() {
                return Err(format!(
                    "managed-files-file-mode-target-not-absolute:{target}"
                ));
            }
            let mode = value
                .as_u64()
                .filter(|mode| *mode <= 0o777)
                .ok_or_else(|| format!("managed-files-file-mode-invalid:{target}"))?;
            Ok((target.clone(), mode as u32))
        })
        .collect()
}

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

pub(crate) fn materialize_managed_files(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<Vec<crate::ManagedFileManifest>, String> {
    let files: Vec<crate::ManagedFileManifest> = if let Some(files_value) = step.args.get("files") {
        serde_json::from_value(files_value.clone())
            .map_err(|e| format!("managed-files-args-invalid: {e}"))?
    } else if let Some(files_root) = &manifest.files_root {
        managed_files_from_files_root(
            &manifest.base_dir.join(files_root),
            manifest.category.as_deref(),
        )?
    } else {
        Vec::new()
    };
    Ok(files)
}

fn validate_managed_file_mode_targets(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<(), String> {
    let modes = parse_managed_file_modes(&step.args)?;
    if modes.is_empty() {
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
        crate::atoms::ask::backfill_file::validate_target(path)?;
        let target_exists = path.exists();
        let actual = fs::read(path)
            .ok()
            .map(|bytes| crate::atoms::file_sha256(&bytes));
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
            #[cfg(not(test))]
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
        )?;
        let target_exists_before = target.exists();
        let missing_signal = format!("managed-file-target-absent:{}", target.display());
        let recognitions = crate::bands::config_propose::refresh_interactables_for_convergence_at_step(
            manifest, &request, &observed, &step.step_id,
        )?;
        let target_exists_after = target.exists();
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
        let file_ok = observed.ok && (target_exists_after || absent_offer_persisted);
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
            absent_offer_persisted,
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
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                walk(root, &p, out, module_category)?;
            } else {
                let rel = p.strip_prefix(root).map_err(|e| e.to_string())?;
                let content = fs::read_to_string(&p)
                    .map_err(|e| format!("managed-files-root-read-failed {}: {e}", p.display()))?;
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    Some(
                        fs::metadata(&p)
                            .map_err(|e| e.to_string())?
                            .permissions()
                            .mode()
                            & 0o777,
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

#[cfg(test)]
mod managed_file_disposition_tests {
    use super::{managed_files_from_files_root, partition_managed_files};
    use std::fs;

    #[test]
    fn files_root_inherits_interactable_module_category_as_proposal() {
        let module_dir = std::env::temp_dir().join(format!(
            "harmonia-managed-files-root-category-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&module_dir);
        let files_root = module_dir.join("files");
        fs::create_dir_all(&files_root).unwrap();
        fs::write(files_root.join("settings.conf"), "setting=true\n").unwrap();
        let manifest_path = module_dir.join("manifest.json");
        fs::write(
            &manifest_path,
            r#"{
                "schema": "harmonia.module.ladder.v1",
                "id": "category-regression",
                "version": "1",
                "category": "interactable",
                "files_root": "files",
                "ladder": [
                    {
                        "step_id": "routine",
                        "tool": "routine",
                        "permutation": "execute",
                        "steps": [
                            {
                                "name": "files",
                                "tool": "files",
                                "permutation": "managed-files",
                                "args": {}
                            }
                        ]
                    }
                ]
            }"#,
        )
        .unwrap();

        let manifest = crate::tools::ladder::load_ladder_manifest(&manifest_path).unwrap();
        assert_eq!(manifest.category.as_deref(), Some("interactable"));
        assert_eq!(manifest.files_root.as_deref(), Some("files"));
        assert_eq!(manifest.ladder[0].steps[0].tool, "files");
        assert_eq!(
            manifest.ladder[0].steps[0].permutation.as_deref(),
            Some("managed-files")
        );
        let files = managed_files_from_files_root(
            &manifest
                .base_dir
                .join(manifest.files_root.as_deref().unwrap()),
            manifest.category.as_deref(),
        )
        .unwrap();
        let disposition = partition_managed_files(files).expect("managed-file partition succeeds");
        assert!(disposition.known_good.is_empty());
        assert_eq!(disposition.proposals.len(), 1);
        assert_eq!(disposition.proposals[0].path, "/settings.conf");
        assert_eq!(
            disposition.proposals[0].category.as_deref(),
            Some("interactable")
        );
        fs::remove_dir_all(module_dir).unwrap();
    }

    #[test]
    fn interactable_divergence_is_proposal_only() {
        let files = vec![
            crate::ManagedFileManifest {
                path: "/usr/local/bin/good".into(),
                content: "g".into(),
                mode: None,
                category: Some("known-good".into()),
                legacy_transition_note: None,
            },
            crate::ManagedFileManifest {
                path: "/etc/proposal".into(),
                content: "p".into(),
                mode: None,
                category: Some("interactable".into()),
                legacy_transition_note: None,
            },
            crate::ManagedFileManifest {
                path: "/etc/ignored".into(),
                content: "i".into(),
                mode: None,
                category: Some("unsupported".into()),
                legacy_transition_note: None,
            },
        ];
        let disposition = partition_managed_files(files).expect("managed-file partition succeeds");
        assert_eq!(
            disposition
                .known_good
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            ["/usr/local/bin/good"]
        );
        assert_eq!(
            disposition
                .proposals
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            ["/etc/proposal"]
        );
        assert!(disposition
            .ignored
            .iter()
            .all(|f| f.path != "/etc/proposal"));
    }
}
