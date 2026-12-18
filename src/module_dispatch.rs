use crate::tools::routine::project_manifest_routines;
use crate::*;
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) struct ModuleWalkState {
    pub(crate) context: BTreeMap<String, serde_json::Value>,
    pub(crate) children: Vec<serde_json::Value>,
    pub(crate) blocked_by: Option<String>,
    pub(crate) ok: bool,
    pub(crate) changed: bool,
    pub(crate) first_missing_signal: Option<String>,
    pub(crate) stamps: Vec<crate::atoms::envelope::AtomStamp>,
}

pub(crate) struct ModuleExecution {
    pub(crate) ok: bool,
    pub(crate) changed: bool,
    pub(crate) operation_count: usize,
    pub(crate) first_missing_signal: Option<String>,
    pub(crate) placements: Vec<serde_json::Value>,
    pub(crate) stamps: Vec<crate::atoms::envelope::AtomStamp>,
}

pub(crate) fn execution_stamp(
    band: &str, module: &str, step: &str, tool: &str, atom: &str, disposition: &str,
) -> crate::atoms::envelope::AtomStamp {
    let at = (|| {
        let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        let seconds = libc::time_t::try_from(seconds).ok()?;
        let mut utc: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { libc::gmtime_r(&seconds, &mut utc) }.is_null() { return None; }
        Some(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", utc.tm_year + 1900,
            utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec))
    })();
    let value = |s: &str| if s.is_empty() { serde_json::Value::Null } else { serde_json::json!(s) };
    crate::atoms::envelope::AtomStamp {
        by: serde_json::json!("harmonia"), at: serde_json::json!(at),
        band: value(band), module: value(module), step: value(step), tool: value(tool),
        atom: value(atom), disposition: value(disposition), ..Default::default()
    }
}

impl ModuleExecution {
    pub(crate) fn held(module: &str, scope: &str) -> Self {
        let mut result = Self {
            ok: true, changed: false, operation_count: 1, first_missing_signal: None,
            placements: Vec::new(), stamps: Vec::new(),
        };
        result.record_placement(serde_json::json!({
            "module": module, "step_id": "hold-scope-check", "tool": "hold-seat",
            "band": "StageProfile", "status": "held", "disposition": "held",
            "hold_scope": scope, "ok": true, "changed": false
        }));
        result
    }

    pub(crate) fn record_stamp(&mut self, band: &str, module: &str, step: &str, tool: &str, atom: &str, disposition: &str) {
        self.stamps.push(execution_stamp(band, module, step, tool, atom, disposition));
    }

    pub(crate) fn record_placement(&mut self, placement: serde_json::Value) {
        // Routine children are stamped by execute_routine at the actual child outcome.
        if placement.get("status").is_some() && (placement.get("routine").is_none() || placement.get("step_id").is_none()) {
            let field = |key| placement.get(key).and_then(serde_json::Value::as_str).unwrap_or("");
            let atom = if field("status") != "blocked" && placement.get("precondition_for").is_none() && field("tool") == "ask" && field("permutation") == "path-exists" { "crate::atoms::ask::exists" } else { "" };
            self.record_stamp(field("band"), field("module"), field("step_id"), field("tool"), atom, field("status"));
        }
        self.placements.push(placement);
    }
    pub(crate) fn from_operations(
        outcomes: Vec<(&'static str, OperationOutcome)>,
        module_id: &str,
    ) -> Self {
        let mut ok = true;
        let mut changed = false;
        let mut first_missing_signal = None;
        for (operation_id, outcome) in &outcomes {
            if outcome.changed {
                changed = true;
            }
            if !outcome.ok {
                ok = false;
                if first_missing_signal.is_none() {
                    first_missing_signal = Some(format!("{}-{}-failed", module_id, operation_id));
                }
            }
        }
        Self {
            ok,
            changed,
            operation_count: outcomes.len(),
            first_missing_signal,
            placements: Vec::new(),
            stamps: Vec::new(),
        }
    }
}

pub(crate) fn execute_profile_module(
    module: &ModuleManifest,
    module_root: &Path,
    receipt_dir: &Path,
    software_authorization: Option<&SoftwareApplyAuthorization>,
    _harmonia_root: &Path,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    active_lane: Option<&str>,
) -> Result<ModuleExecution, String> {
    let module_dir = receipt_dir.join("modules").join(&module.id);
    crate::atoms::attest::prepare_receipt_parent(&module_dir)?;
    let source_module_dir = crate::bands::stage_profile::resolve_module_dir(module_root, &module.id)?;
    let manifest_path = source_module_dir.join("manifest.json");
    if crate::atoms::ask::exists(&manifest_path) && is_ladder_manifest(&manifest_path) {
        let manifest = load_ladder_manifest(&manifest_path)?;
        let plan = plan_ladder_module(&module.id, &manifest)?;
        let _hold_guard = if software_authorization.is_some() {
            if let Some(scope) = manifest.hold_scope.as_deref() {
                match crate::atoms::r#do::transaction::convergence_lock::try_acquire_module_hold(scope)? {
                    crate::atoms::r#do::transaction::convergence_lock::ModuleHoldAcquisition::Held => {
                        return Ok(ModuleExecution::held(&module.id, scope));
                    }
                    crate::atoms::r#do::transaction::convergence_lock::ModuleHoldAcquisition::Acquired(guard) => Some(guard),
                }
            } else { None }
        } else { None };
        let profile = Profile {
            id: String::new(),
            identity: String::new(),
            dotfile_pool: None,
            dotfile_overlay_pools: None,
            package_authority: None,
            modules: vec![module.id.clone()],
            hotfixes: Vec::new(),
            syzygy_declaration: None,
        };
        let projection = ProfileProjection {
            modules: BTreeMap::from([(
                module.id.clone(),
                crate::bands::stage_profile::projection::ProjectedModule {
                    loaded: LoadedModule::Ladder(manifest),
                    steps: plan.steps,
                    routines: plan.projected,
                },
            )]),
            errors: BTreeMap::new(),
            outside_set_modules: Default::default(),
            authority_excluded: Default::default(),
            beam_finalization: None,
        };
        let mode = match software_authorization {
            Some(authorization) => UpdateMode::ApplySoftware(*authorization, invocation),
            None => UpdateMode::Observe,
        };
        crate::bands::run_single_intent_breath(
            &profile,
            module_root,
            receipt_dir,
            &mode,
            &projection,
            &Default::default(),
            None,
            None,
            active_lane,
            &[
                crate::bands::Band::ManagedFiles,
                crate::bands::Band::ConfigPropose,
                crate::bands::Band::ServiceRuntime,
                crate::bands::Band::AurRatchet,
            ],
            false,
        )
    } else {
        Err(format!("module-unregistered-{}", module.id))
    }
}

struct LadderModulePlan {
    steps: Vec<crate::tools::routine::ValidatedStep>,
    projected: BTreeMap<String, Vec<crate::tools::routine::ProjectedRoutineChild>>,
}

fn plan_ladder_module(
    module_id: &str,
    manifest: &LadderManifest,
) -> Result<LadderModulePlan, String> {
    if manifest.require_mode
        && !matches!(manifest.mode.as_ref().and_then(serde_json::Value::as_str), Some("developer" | "safe"))
    {
        return Err(format!("{module_id}-mode-missing-or-invalid"));
    }
    crate::tools::ladder::validate_package_pin_module(
        module_id,
        &manifest.id,
        &manifest.package_pins,
    )?;
    crate::tools::ladder::validate_package_ceiling_module(
        module_id, &manifest.id, &manifest.package_ceilings,
    )?;
    if manifest.id != module_id {
        return Err(format!(
            "module-invalid step_id=manifest defect=id-mismatch-{}",
            manifest.id
        ));
    }
    let steps = validate_ladder(manifest)
        .map_err(|error| format!("module-invalid {}", error.first_missing_signal()))?;
    let projected = project_manifest_routines(manifest, &steps)?;
    Ok(LadderModulePlan { steps, projected })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_manifest_walk_accumulates_operations_and_first_failure() {
        let execution = ModuleExecution::from_operations(
            vec![
                (
                    "first",
                    OperationOutcome {
                        ok: true,
                        changed: true,
                        skipped: false,
                        message: "ok".into(),
                        command: None,
                    },
                ),
                (
                    "second",
                    OperationOutcome {
                        ok: false,
                        changed: false,
                        skipped: false,
                        message: "blocked".into(),
                        command: None,
                    },
                ),
                (
                    "third",
                    OperationOutcome {
                        ok: false,
                        changed: true,
                        skipped: false,
                        message: "not-reached".into(),
                        command: None,
                    },
                ),
            ],
            "synthetic-module",
        );
        assert!(!execution.ok);
        assert!(execution.changed);
        assert_eq!(execution.operation_count, 3);
        assert_eq!(
            execution.first_missing_signal.as_deref(),
            Some("synthetic-module-second-failed")
        );
    }

    #[test]
    fn fully_converged_module_has_empty_plan() {
        let execution = ModuleExecution::from_operations(Vec::new(), "quiet-module");
        assert!(execution.ok);
        assert!(!execution.changed);
        assert_eq!(execution.operation_count, 0);
        assert!(execution.first_missing_signal.is_none());
    }
}
