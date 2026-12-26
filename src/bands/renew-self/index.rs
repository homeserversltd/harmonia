use super::Band;
use std::path::Path;

use crate::module_dispatch::ModuleExecution;

#[path = "schedule.rs"]
pub(crate) mod schedule;

pub(crate) fn enter(enter: &mut impl FnMut(Band) -> Result<(), String>) -> Result<(), String> {
    enter(Band::RenewSelf)
}

/// Renew-self band entry point for the existing engine-preflight implementation.
pub(crate) fn run(
    module_root: &Path,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<ModuleExecution, String> {
    let _engine_lock = crate::ensure_press_engine_lock(apply)?;
    let generation_one = apply && self_update_reexec_guard_active();
    let preflight_dir = receipt_dir.join("engine-preflight");
    if generation_one {
        // Validate before any acquisition, build, proof child or promotion.
        let check = crate::atoms::attest::prepare_receipt_parent(&preflight_dir)
            .and_then(|()| read_self_update_reexec_handoff(&preflight_dir));
        if let Err(signal) = check {
            return Err(refuse_generation_one(&preflight_dir, invocation, &signal));
        }
    }
    let _content_prior_head_guard = crate::receipts::ContentPriorHeadGuard::enter();
    clear_content_prior_head();
    #[cfg(feature = "test-facade")]
    let outcome = if env::var(RENEW_SELF_FIXTURE_ENV).as_deref() == Ok("ground-two-pass-v1") {
        run_ground_fixture_preflight(module_root, receipt_dir, apply, invocation)
    } else {
        run_engine_preflight(module_root, receipt_dir, apply, invocation)
    };
    #[cfg(not(feature = "test-facade"))]
    let outcome = run_engine_preflight(module_root, receipt_dir, apply, invocation);
    let mut execution = match outcome {
        Ok(execution) => execution,
        Err(signal) if generation_one && is_handoff_failure(&signal) => {
            return Err(refuse_generation_one(&preflight_dir, invocation, &signal));
        }
        Err(signal) => return Err(signal),
    };
    if generation_one {
        if let Some(signal) = execution.first_missing_signal.as_deref().filter(|signal| is_handoff_failure(signal)) {
            return Err(refuse_generation_one(&preflight_dir, invocation, signal));
        }
    }
    let disposition = if execution.ok { "completed" } else { "failed" };
    execution.record_stamp("RenewSelf", "harmonia", "preflight", "renew-self", "", disposition);
    Ok(execution)
}

fn is_handoff_failure(signal: &str) -> bool {
    signal.contains("engine-reexec-") || signal.contains(SELF_UPDATE_REEXEC_RUNNING_FINGERPRINT_MISSING)
}

#[cfg(feature = "test-facade")]
fn canonical_path_with_missing_tail(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("renew-self-fixture-path-not-absolute".into());
    }
    let mut existing = path;
    let mut tail = Vec::new();
    while !crate::atoms::ask::exists(existing) {
        let name = existing
            .file_name()
            .ok_or_else(|| "renew-self-fixture-path-no-existing-ancestor".to_string())?;
        tail.push(name.to_os_string());
        existing = existing
            .parent()
            .ok_or_else(|| "renew-self-fixture-path-no-existing-ancestor".to_string())?;
    }
    let mut canonical = crate::atoms::ask::canonicalize_path(existing)
        .map_err(|error| format!("renew-self-fixture-path-canonicalize-failed: {error}"))?;
    for part in tail.iter().rev() {
        canonical.push(part);
    }
    Ok(canonical)
}

#[cfg(feature = "test-facade")]
fn run_ground_fixture_preflight(
    module_root: &Path,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<ModuleExecution, String> {
    if !apply || invocation.is_none() {
        return Err("renew-self-fixture-requires-apply-invocation".into());
    }
    let receipt = canonical_path_with_missing_tail(receipt_dir)?;
    let fixture_root = receipt
        .ancestors()
        .find(|path| path.file_name().and_then(|name| name.to_str()) == Some("fixture-receipts"))
        .ok_or_else(|| "renew-self-fixture-receipts-root-absent".to_string())?;
    let fixture_root = crate::atoms::ask::canonicalize_path(fixture_root)
        .map_err(|error| format!("renew-self-fixture-root-canonicalize-failed: {error}"))?;
    let ground = std::env::current_dir()
        .and_then(|path| crate::atoms::ask::canonicalize_path(&path))
        .map_err(|error| format!("renew-self-fixture-ground-canonicalize-failed: {error}"))?;
    if fixture_root != ground.join("fixture-receipts") {
        return Err("renew-self-fixture-root-not-current-ground".into());
    }
    let module = canonical_path_with_missing_tail(module_root)?;
    let install_bin = canonical_path_with_missing_tail(&engine_install_bin())?;
    let staged = canonical_path_with_missing_tail(&staged_bin())?;
    let source_root = canonical_path_with_missing_tail(&engine_source_root())?;
    for (label, path) in [
        ("receipt", &receipt),
        ("module", &module),
        ("installed", &install_bin),
        ("staged", &staged),
        ("source", &source_root),
    ] {
        if !path.starts_with(&fixture_root) {
            return Err(format!("renew-self-fixture-{label}-path-outside-ground"));
        }
    }
    crate::atoms::attest::prepare_receipt_parent(&receipt)?;
    let staged_sha = sha256_file(&staged)
        .map_err(|error| format!("renew-self-fixture-staged-digest-failed: {error}"))?;
    let install_before = install_bin_fingerprint(&install_bin);
    let preflight_dir = receipt.join("engine-preflight");
    crate::atoms::attest::prepare_receipt_parent(&preflight_dir)?;
    if !self_update_reexec_guard_active()
        && env::var("HARMONIA_RENEW_SELF_FIXTURE_HANDOFF_COLLISION").as_deref() == Ok("1")
    {
        fs::create_dir(preflight_dir.join("self-update-reexec.generation-1.json"))
            .map_err(|error| format!("renew-self-fixture-handoff-collision-create-failed: {error}"))?;
    }
    post_stage_preflight(
        module_root,
        &preflight_dir,
        &install_bin,
        &staged,
        install_before,
        crate::COMPILED_COMPONENT.to_string(),
        None,
        None,
        true,
        invocation,
        Some("ground-fixture".into()),
        None,
        None,
        1,
        false,
        "none".into(),
        Some(staged_sha),
        None,
        None,
        None,
        |plan, authorization, invocation| crate::tools::files::internal_replace_process(plan, authorization, invocation),
    )
}

/// Only this proof result is safe to defer until StageProfile has molted the
/// installed module root. All other preflight failures retain normal semantics.
pub(crate) fn is_stale_staged_validation_failure(execution: &ModuleExecution) -> bool {
    matches!(
        execution.first_missing_signal.as_deref(),
        Some("engine-proof-validate-ladder-failed") | Some("engine-proof-plan-run-failed")
    )
}

mod acquire;
mod build_identity;
mod promote;
mod reexec_handoff;
mod release_candidates;

pub(crate) use acquire::*;
pub(crate) use build_identity::*;
pub(crate) use promote::*;
pub(crate) use reexec_handoff::*;
pub(crate) use release_candidates::*;

use crate::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;

pub(crate) const PREFLIGHT_SCHEMA: &str = "harmonia.engine.preflight.v1";
#[cfg(feature = "test-facade")]
const RENEW_SELF_FIXTURE_ENV: &str = "HARMONIA_RENEW_SELF_FIXTURE";
