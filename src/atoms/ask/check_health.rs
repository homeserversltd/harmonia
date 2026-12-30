//! Observation-only health organ: there is intentionally no act module.
use crate::CmdResult;
use std::fs;
use std::path::{Path, PathBuf};

/// Explicit engine proof request.  The health organ owns the proof battery;
/// renew-self only decides whether this request is required.
pub(crate) struct ProofBatteryRequest<'a> {
    pub receipt_dir: &'a Path,
    pub staged: &'a Path,
    pub module_root: Option<&'a Path>,
    pub profile_index: &'a Path,
    pub apply: bool,
}

fn sorted_ladder_manifests(module_root: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let mut manifests = Vec::new();
    if let Some(module_root) = module_root.filter(|path| path.is_dir()) {
        for entry in fs::read_dir(module_root).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let manifest = entry.path().join("manifest.json");
            if manifest.exists() {
                manifests.push(manifest);
            }
        }
    }
    manifests.sort();
    Ok(manifests)
}

fn run_proof_command(program: &Path, args: &[String], apply: bool) -> CmdResult {
    if !apply {
        return CmdResult {
            ok: true,
            code: 0,
            stdout: format!("planned: {} {}", program.display(), args.join(" ")),
            stderr: String::new(),
        };
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    crate::atoms::command::capture_with_cwd(&program.to_string_lossy(), &refs, None)
}

pub(crate) fn proof_battery(
    request: &ProofBatteryRequest<'_>,
) -> Result<(bool, Option<String>, usize), String> {
    let mut operations = 0usize;
    let staged = request.staged;
    let mut explain = run_proof_command(staged, &["explain".into()], request.apply);
    // An older successor would interpret the frozen argv as a fresh default
    // press and ignore the inherited scope. Prove it understands continuation
    // before making its binary visible at the install name.
    if request.apply && explain.ok && !serde_json::from_str::<serde_json::Value>(&explain.stdout)
        .is_ok_and(|answer| answer.pointer("/payload/self_update_press_continuation").and_then(serde_json::Value::as_u64) == Some(1))
    {
        explain.ok = false;
        explain.stderr.push_str("engine-explain-press-continuation-unsupported");
    }
    crate::atoms::attest::check_health::write_proof_receipt(
        request.receipt_dir,
        "proof-explain",
        &explain,
    )?;
    operations += 1;
    if !explain.ok {
        return Ok((
            false,
            Some("engine-proof-explain-failed".into()),
            operations,
        ));
    }

    let manifests = sorted_ladder_manifests(request.module_root)?;
    if manifests.is_empty() {
        let missing = CmdResult {
            ok: false,
            code: -1,
            stdout: String::new(),
            stderr: match request.module_root {
                Some(root) => format!("deployed-spine-ladder-manifest-missing {}", root.display()),
                None => "deployed-spine-ladder-manifest-missing".into(),
            },
        };
        crate::atoms::attest::check_health::write_proof_receipt(
            request.receipt_dir,
            "proof-validate-ladder",
            &missing,
        )?;
        operations += 1;
        return Ok((
            false,
            Some("engine-proof-validate-ladder-failed".into()),
            operations,
        ));
    }
    for (index, manifest) in manifests.iter().enumerate() {
        let name = if index == 0 {
            "proof-validate-ladder".to_string()
        } else {
            format!("proof-validate-ladder-{index}")
        };
        let validate = run_proof_command(
            staged,
            &[
                "validate-ladder".into(),
                manifest.to_string_lossy().into_owned(),
            ],
            request.apply,
        );
        crate::atoms::attest::check_health::write_proof_receipt(
            request.receipt_dir,
            &name,
            &validate,
        )?;
        operations += 1;
        if !validate.ok {
            // A Hermes-local ladder refusal is reported by the module walk;
            // it is not an engine failure in developer mode. Only waive a
            // matching typed step defect, never a failed command or global
            // declaration/manifest failure whose provenance is not known.
            let outside_hermes_step = manifest.parent()
                .and_then(std::path::Path::file_name)
                .and_then(|name| name.to_str()) == Some("hermes-agent")
                && crate::tools::ladder::load_ladder_manifest(manifest)
                    .ok()
                    .filter(|m| m.id == "hermes-agent"
                        && m.mode.as_ref().and_then(serde_json::Value::as_str) != Some("safe"))
                    .and_then(|m| crate::tools::ladder::validate_ladder(&m).err())
                    .is_some_and(|error| error.step_id != "manifest"
                        && error.step_id != "declaration-validation"
                        && validate.stdout.lines().any(|line| line == format!("first_missing_signal={}", error.first_missing_signal())));
            if outside_hermes_step {
                continue;
            }
            return Ok((
                false,
                Some("engine-proof-validate-ladder-failed".into()),
                operations,
            ));
        }
    }

    let plan_receipts = request.receipt_dir.join("proof-plan-run-receipts");
    let plan = run_proof_command(
        staged,
        &[
            "plan-run".into(),
            request.profile_index.to_string_lossy().into_owned(),
            "--receipt-dir".into(),
            plan_receipts.to_string_lossy().into_owned(),
        ],
        request.apply,
    );
    crate::atoms::attest::check_health::write_proof_receipt(
        request.receipt_dir,
        "proof-plan-run",
        &plan,
    )?;
    operations += 1;
    if !plan.ok {
        return Ok((
            false,
            Some("engine-proof-plan-run-failed".into()),
            operations,
        ));
    }
    Ok((true, None, operations))
}
