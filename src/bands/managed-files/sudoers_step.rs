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
    let source_metadata = fs::symlink_metadata(&source_root).map_err(|error| {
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
        let metadata = fs::symlink_metadata(&fragment.source_path).map_err(|error| {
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
    let scratch_witness = crate::atoms::projectio::engine_state_witness();
    crate::atoms::projectio::act_scratch_make_dir_new(&scratch_witness, &staged_root).map_err(|error| {
        format!(
            "validated-sudoers-staging-create-failed {}: {error}",
            staged_root.display()
        )
    })?;
    struct StagedSudoersSource(PathBuf);
    impl Drop for StagedSudoersSource {
        fn drop(&mut self) {
            let witness = crate::atoms::projectio::engine_state_witness();
            let _ = crate::atoms::projectio::act_scratch_remove_tree(&witness, &self.0);
        }
    }
    let _staged_source = StagedSudoersSource(staged_root.clone());
    for fragment in &expected {
        let bytes = fs::read(&fragment.source_path).map_err(|error| {
            format!(
                "validated-sudoers-source-read-failed {}: {error}",
                fragment.source_path.display()
            )
        })?;
        crate::atoms::projectio::act_scratch_write_new(&scratch_witness, &staged_root.join(&fragment.name), &bytes, 0o644).map_err(|error| {
            format!(
                "validated-sudoers-staging-write-failed {}: {error}",
                fragment.name
            )
        })?;
    }

    let request = crate::atoms::files::FileConvergenceRequest {
            #[cfg(not(test))]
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
        crate::atoms::projectio::act_scratch_write_new(&scratch_witness, &candidate, bytes, 0o644).map_err(|error| {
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
        crate::atoms::r#do::place_file::converge_declared_sudoers_fragments_authorized_at_with_validator(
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
    match crate::atoms::r#do::batch_prune::prune_unselected_sudoers(
        &request.target_root,
        &files,
        module_dir,
        &step.step_id,
        validator_program,
        authorization.is_some(),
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

#[cfg(test)]
mod validated_sudoers_convergence_tests {
    use super::files_validated_sudoers_converge_step_at;
    use crate::tools::ladder::{LadderManifest, OnFailure};
    use crate::tools::routine::ValidatedStep;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    const FRAGMENT: &str = "90-harmonia-fixture";

    fn run_in_isolated_child(sentinel: &str, test_name: &str) -> bool {
        if std::env::var_os(sentinel).is_some() {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(test_name)
            .arg("--exact")
            .arg("--nocapture")
            .env(sentinel, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child test failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    fn manifest(module_dir: &Path) -> LadderManifest {
        LadderManifest {
            schema: "test".into(),
            id: "sudoers-fixture".into(),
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

    fn step(source_root: &Path, target_root: &Path) -> ValidatedStep {
        ValidatedStep {
            step_id: "validated-sudoers".into(),
            tool: "files".into(),
            permutation: "validated-sudoers-converge".into(),
            args: BTreeMap::from([
                ("source_root".into(), json!(source_root)),
                ("target_root".into(), json!(target_root)),
                ("owned_prefix".into(), json!("90-harmonia-")),
                ("validator_program".into(), json!("/usr/bin/visudo")),
                ("validator_args".into(), json!(["-cf"])),
                ("files".into(), json!([FRAGMENT])),
                ("backup_existing".into(), json!(false)),
                ("owner".into(), json!("root")),
                ("group".into(), json!("root")),
            ]),
            on_failure: OnFailure::Stop,
        }
    }

    fn validator_result(ok: bool) -> crate::CmdResult {
        crate::CmdResult {
            ok,
            code: if ok { 0 } else { 1 },
            stdout: String::new(),
            stderr: if ok {
                String::new()
            } else {
                "fixture syntax rejected".into()
            },
        }
    }

    #[test]
    fn validated_sudoers_apply_replaces_drift_after_validator_without_interactable_when_root() {
        const SENTINEL: &str = "HARMONIA_VALIDATED_SUDOERS_APPLY_TEST_CHILD";
        if run_in_isolated_child(
            SENTINEL,
            "tools::files::managed_files_lane::validated_sudoers_convergence_tests::validated_sudoers_apply_replaces_drift_after_validator_without_interactable_when_root",
        ) {
            return;
        }
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let module_dir = root.path().join("module");
        let source_root = root.path().join("source");
        let target_root = root.path().join("sudoers.d");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&target_root).unwrap();
        fs::write(source_root.join(FRAGMENT), b"declared\n").unwrap();
        fs::write(target_root.join(FRAGMENT), b"drifted\n").unwrap();
        let interactables = root.path().join("interactables.json");
        std::env::set_var("HARMONIA_INTERACTABLES_PATH", &interactables);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let mode = crate::UpdateMode::from_apply_flag_with_invocation(true, Some(&invocation));

        let outcome = files_validated_sudoers_converge_step_at(
            &step(&source_root, &target_root),
            &manifest(&module_dir),
            &module_dir,
            mode.software_authorization(),
            Some(&invocation),
            &target_root,
            |program, args, timeout| {
                assert_eq!(program, "/usr/bin/visudo");
                assert_eq!(args[0], "-cf");
                assert_eq!(args[1], source_root.join(FRAGMENT).to_string_lossy());
                assert_eq!(timeout, 30);
                validator_result(true)
            },
        )
        .unwrap();

        let target = target_root.join(FRAGMENT);
        let metadata = fs::metadata(&target).unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        assert!(!outcome.skipped);
        assert_eq!(fs::read(&target).unwrap(), b"declared\n");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o440);
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.gid(), 0);
        assert!(!interactables.exists());
        assert!(module_dir
            .join(format!("validated-sudoers-{FRAGMENT}-validation.json"))
            .is_file());
        assert!(module_dir.join("validated-sudoers.json").is_file());
    }

    #[test]
    fn validated_sudoers_validator_failure_preserves_prior_bytes_without_interactable() {
        const SENTINEL: &str = "HARMONIA_VALIDATED_SUDOERS_REJECTION_TEST_CHILD";
        if run_in_isolated_child(
            SENTINEL,
            "tools::files::managed_files_lane::validated_sudoers_convergence_tests::validated_sudoers_validator_failure_preserves_prior_bytes_without_interactable",
        ) {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let module_dir = root.path().join("module");
        let source_root = root.path().join("source");
        let target_root = root.path().join("sudoers.d");
        fs::create_dir_all(&module_dir).unwrap();
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&target_root).unwrap();
        fs::write(source_root.join(FRAGMENT), b"invalid candidate\n").unwrap();
        fs::write(target_root.join(FRAGMENT), b"prior live bytes\n").unwrap();
        let interactables = root.path().join("interactables.json");
        std::env::set_var("HARMONIA_INTERACTABLES_PATH", &interactables);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let mode = crate::UpdateMode::from_apply_flag_with_invocation(true, Some(&invocation));

        let error = files_validated_sudoers_converge_step_at(
            &step(&source_root, &target_root),
            &manifest(&module_dir),
            &module_dir,
            mode.software_authorization(),
            Some(&invocation),
            &target_root,
            |_, _, _| validator_result(false),
        )
        .unwrap_err();

        assert_eq!(
            error,
            format!("validated-sudoers-visudo-rejected {FRAGMENT}")
        );
        assert_eq!(
            fs::read(target_root.join(FRAGMENT)).unwrap(),
            b"prior live bytes\n"
        );
        assert!(!interactables.exists());
        assert!(module_dir
            .join(format!("validated-sudoers-{FRAGMENT}-validation.json"))
            .is_file());
        assert!(!module_dir.join("validated-sudoers.json").exists());
    }
}
