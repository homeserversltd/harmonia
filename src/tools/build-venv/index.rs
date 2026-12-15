//! Python virtual-environment convergence organ.
use crate::atoms;

use crate::OperationOutcome;
use std::path::{Path, PathBuf};

pub(crate) struct Request<'a> {
    pub venv: &'a Path,
    pub source_root: &'a Path,
    pub source_patterns: &'a [String],
    pub editable: bool,
    pub receipt_dir: &'a Path,
    pub receipt_name: &'a str,
    pub timeout_secs: u64,
}
pub(crate) fn run(
    request: &Request<'_>,
    apply: bool,
    invocation: Option<&atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let declaration = crate::tools::declaration::get("build-venv")?.ok_or("unknown-declaration-build-venv")?;
    let mut envelope = AtomEnvelope::for_active_press("build-venv", serde_json::json!({"venv":request.venv}), apply);
    let stamp = crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "build-venv", "build-venv", "",
    );
    let decode = |v: &serde_json::Value| -> Result<crate::atoms::ask::build_venv::Observation, String> {
        Ok(crate::atoms::ask::build_venv::Observation {
            dependency_files: serde_json::from_value(v["dependency_files"].clone()).map_err(|e| e.to_string())?,
            dependency_sha256: serde_json::from_value(v["dependency_sha256"].clone()).map_err(|e| e.to_string())?,
            previous_dependency_sha256: serde_json::from_value(v["previous_dependency_sha256"].clone()).map_err(|e| e.to_string())?,
        })
    };
    let run = declaration.execute_envelope(
        &mut envelope, stamp, invocation,
        || {
            let o = crate::atoms::ask::build_venv::venv(request)?;
            Ok(serde_json::json!({"dependency_files": o.dependency_files, "dependency_sha256": o.dependency_sha256,
                "previous_dependency_sha256": o.previous_dependency_sha256}))
        },
        |o| Ok(if decode(o)?.different() { CompareOutcome::Different } else { CompareOutcome::Current }),
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |authorization, key, observed, _, _| {
            let movement = atoms::r#do::build_venv::converge(&authorization, *key, request, &decode(observed)?)?;
            Ok(serde_json::json!(movement))
        }, |_, _, _| Ok(()),
    );
    let run = match run {
        Err(error) if error == "envelope-apply-requires-invocation-key" => return Err("build-venv-invocation-key-missing".into()),
        Err(error) if envelope.movement.get("verification") == Some(&serde_json::json!(CompareOutcome::Different))
            && error == "envelope-act-did-not-converge: Different" => return Err("build-venv-act-did-not-converge".into()),
        Err(error) => return Err(error),
        Ok(outcome) => outcome,
    };
    let observation = decode(envelope.movement.get("observed_after").unwrap_or(&envelope.observed))?;
    let movement = if run == CompareOutcome::Different {
        envelope.movement.get("action").and_then(serde_json::Value::as_str).ok_or("build-venv-movement-missing")?
    } else { "none" };
    let changed = apply && movement != "none";
    crate::atoms::attest::build_venv::receipt(request, &observation, apply, changed, movement)?;
    Ok(OperationOutcome {
        ok: true,
        changed,
        skipped: !apply,
        message: format!("venv converge {movement}"),
        command: None,
    })
}
pub(super) fn state_path(venv: &Path) -> PathBuf {
    venv.join(".harmonia-sbin-dependency-sha256")
}
