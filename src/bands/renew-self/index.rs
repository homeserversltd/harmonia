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
