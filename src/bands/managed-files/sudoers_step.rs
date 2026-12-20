use super::*;

pub(crate) fn files_validated_sudoers_converge_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    files_validated_sudoers_converge_step_at(
        step,
        manifest,
        module_dir,
        authorization,
        invocation,
        Path::new("/etc/sudoers.d"),
        command::capture_with_timeout,
    )
}

fn files_validated_sudoers_converge_step_at<F>(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    declared_target_root: &Path,
    mut validator: F,
) -> Result<OperationOutcome, String>
where
    F: FnMut(&str, &[&str], u64) -> crate::CmdResult,
{
    let source_root = resolve_ladder_path(manifest, string_arg(&step.args, "source_root"));
    let target_root = PathBuf::from(string_arg(&step.args, "target_root"));
    let owned_prefix = string_arg(&step.args, "owned_prefix");
    let validator_program = string_arg(&step.args, "validator_program");
    let validator_args = string_array_arg(&step.args, "validator_args");
    let appliance = string_arg(&step.args, "appliance");
    let selected_fragments = string_array_arg(&step.args, "selected_fragments");

    if target_root != declared_target_root {
        return Err("validated-sudoers-target-root-refused".into());
    }
    if owned_prefix != "caduceus-"
        || !matches!(validator_program, "/usr/bin/visudo" | "/usr/sbin/visudo")
        || validator_args.len() != 1
        || validator_args[0] != "-cf"
        || string_arg(&step.args, "owner") != "root"
        || string_arg(&step.args, "group") != "root"
    {
        return Err("validated-sudoers-contract-refused".into());
    }
    if step.args.contains_key("files") {
        return Err("validated-sudoers-contract-refused".into());
    }
    let source_metadata = crate::atoms::ask::nofollow_metadata(&source_root).map_err(|error| {
        format!(
            "validated-sudoers-pool-read-failed {}: {error}",
            source_root.display()
        )
    })?;
    if !source_metadata.file_type().is_dir() {
        return Err(format!(
            "validated-sudoers-declared-path-refused {}",
            source_root.display()
        ));
    }
    let expected = compile_sudoers_fragments(&source_root, appliance)?;
    let files = expected
        .iter()
        .map(|fragment| fragment.name.clone())
        .collect::<Vec<_>>();
    if selected_fragments != files {
        return Err("validated-sudoers-pool-selection-drift".into());
    }
    let mut unique = BTreeSet::new();
    for fragment in &expected {
        let name = &fragment.name;
        let relative = Path::new(name.as_str());
        if relative.components().count() != 1
            || !name.starts_with(owned_prefix)
            || !unique.insert(name)
        {
            return Err(format!("validated-sudoers-declared-path-refused {name}"));
        }
        let metadata = crate::atoms::ask::nofollow_metadata(&fragment.source_path).map_err(|error| {
            format!(
                "validated-sudoers-declared-path-refused {}: {error}",
                fragment.source_path.display()
            )
        })?;
        if !metadata.file_type().is_file() {
            return Err(format!(
                "validated-sudoers-declared-path-refused {}",
                fragment.source_path.display()
            ));
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("validated-sudoers-staging-clock-failed: {error}"))?
        .as_nanos();
    let staged_root = module_dir.join(format!(".sudoers-staging-{}-{nonce}", std::process::id()));
    crate::atoms::attest::scratch_make_dir_new(&staged_root).map_err(|error| {
        format!(
            "validated-sudoers-staging-create-failed {}: {error}",
            staged_root.display()
        )
    })?;
    struct StagedSudoersSource(PathBuf);
    impl Drop for StagedSudoersSource {
        fn drop(&mut self) {
            let _ = crate::atoms::attest::scratch_remove_tree(&self.0);
        }
    }
    let _staged_source = StagedSudoersSource(staged_root.clone());
    for fragment in &expected {
        let bytes = crate::atoms::ask::bytes(&fragment.source_path).map_err(|error| {
            format!(
                "validated-sudoers-source-read-failed {}: {error}",
                fragment.source_path.display()
            )
        })?;
        crate::atoms::attest::scratch_write_new(&staged_root.join(&fragment.name), &bytes, 0o644).map_err(|error| {
            format!(
                "validated-sudoers-staging-write-failed {}: {error}",
                fragment.name
            )
        })?;
    }

    let request = crate::atoms::files::FileConvergenceRequest {
            prior_head: crate::bands::renew_self::content_prior_head(),
        source_root: staged_root.clone(),
        target_root,
        files: expected
            .iter()
            .map(|fragment| crate::atoms::files::FileSpec {
                relative_path: PathBuf::from(&fragment.name),
                mode: Some(0o440),
            })
            .collect(),
        backup_existing: false,
        receipt_name: optional_string_arg(&step.args, "receipt_name")
            .unwrap_or(&step.step_id)
            .to_string(),
        owner: Some("root".to_string()),
        group: Some("root".to_string()),
    };
    let mut validate_bytes = |target: &Path, bytes: &[u8]| -> Result<(), String> {
        let name = target.file_name().and_then(|name| name.to_str())
            .ok_or_else(|| "validated-sudoers-fragment-name-invalid".to_string())?;
        let candidate = staged_root.join(format!(".validation-{name}"));
        crate::atoms::attest::scratch_write_new(&candidate, bytes, 0o644).map_err(|error| {
            format!("validated-sudoers-validation-stage-failed {name}: {error}")
        })?;
        let candidate_text = candidate.to_string_lossy();
        let refs = ["-cf", candidate_text.as_ref()];
        let result = validator(validator_program, &refs, 30);
        crate::write_command_receipt(
            module_dir,
            &format!("{}-{}-validation", step.step_id, name),
            &result,
        )?;
        if !result.ok {
            return Err(format!("validated-sudoers-visudo-rejected {name}"));
        }
        Ok(())
    };
    let outcome =
        crate::atoms::r#do::write_file::place::converge_declared_sudoers_fragments_authorized_at_with_validator(
            &request,
            module_dir,
            authorization,
            invocation,
            declared_target_root,
            Some(&mut validate_bytes),
        )?;
    let mut outcome = OperationOutcome {
        ok: outcome.ok,
        changed: outcome.changed,
        skipped: authorization.is_none(),
        message: format!(
            "validated-sudoers-fragments={} {}",
            files.join(","),
            outcome.message
        ),
        command: None,
    };
    let selected_message = outcome.message.clone();
    if authorization.is_some() && !outcome.ok {
        outcome.message = format!(
            "{}; prune=not-attempted-selected-fragments-not-converged",
            selected_message
        );
        return Ok(outcome);
    }
    match super::batch_prune::prune_unselected_sudoers(
        &request.target_root,
        &files,
        module_dir,
        &step.step_id,
        validator_program,
        authorization.is_some(),
        invocation,
        &mut validator,
    ) {
        Ok(prune) => {
            outcome.ok &= prune.ok;
            outcome.changed |= prune.changed;
            outcome.message = format!("{}; {}", selected_message, prune.message);
        }
        Err(error) => {
            outcome.ok = false;
            outcome.message = format!("{}; prune-refused={error}", selected_message);
        }
    }
    Ok(outcome)
}
