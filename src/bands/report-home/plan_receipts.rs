use crate::*;
use serde_json::json;
use std::io;
use std::path::Path;

pub(crate) fn write_plan_receipts(
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
) -> io::Result<()> {
    let extension = crate::bands::stage_profile::profile_extends(module_root)
        .map_err(io::Error::other)?;
    let projection = crate::bands::stage_profile::load_profile_projection(
        profile,
        module_root,
        &std::collections::BTreeSet::new(),
    )
    .map_err(io::Error::other)?;
    let mut ok = true;
    let mut first_missing_signal = "none".to_string();

    let mut model_slots_plan = None;

    if profile.modules.is_empty() {
        ok = false;
        first_missing_signal = "profile-modules-empty".to_string();
    }
    for module in &profile.modules {
        if projection.authority_excluded.contains(module) {
            continue;
        }
        if let Some(error) = projection.errors.get(module) {
            ok = false;
            if first_missing_signal == "none" {
                first_missing_signal = error.clone();
            }
            continue;
        }
        let module_dir = crate::bands::stage_profile::resolve_module_dir(module_root, module)
            .map_err(io::Error::other)?;
        let manifest_path = module_dir.join("manifest.json");
        let planned = if crate::atoms::ask::exists(&manifest_path)
            && is_ladder_manifest(&manifest_path)
        {
            let projected_manifest = projection
                .modules.get(module)
                .and_then(|projected| match &projected.loaded {
                    crate::bands::stage_profile::LoadedModule::Ladder(manifest) => {
                        Some(manifest.clone())
                    }
                });
            let selected_profile_index = module_root
                .parent()
                .map(|profile_root| profile_root.join("index.json"))
                .filter(|path| {
                    use crate::atoms::ask::{canonicalize_path, path_kind, PathKind};
                    match path_kind(path) {
                        Ok(Some(PathKind::RegularFile)) => true,
                        Ok(Some(PathKind::Symlink)) => canonicalize_path(path).ok().is_some_and(|target| matches!(path_kind(&target), Ok(Some(PathKind::RegularFile)))),
                        _ => false,
                    }
                });
            let loaded = if let Some(manifest) = projected_manifest {
                Ok(manifest)
            } else {
                crate::tools::ladder::load_ladder_manifest_with_context(
                    &manifest_path,
                    false,
                    selected_profile_index.as_deref(),
                )
            };
            loaded.and_then(|manifest| {
                if manifest.id != *module {
                    return Err(format!(
                        "module-id-mismatch expected={module} got={}",
                        manifest.id
                    ));
                }
                // Projection replaces package pins on every module after its
                // initial validation. Revalidate that effective declaration for
                // plan-run instead of reusing the pre-projection step cache.
                let steps = validate_ladder(&manifest).map_err(|err| err.first_missing_signal())?;
                crate::tools::routine::project_manifest_routines(&manifest, &steps)?;
                for step in steps {
                    if step.tool == "systemd" && step.permutation == "model-slots" {
                        model_slots_plan = Some(serde_json::to_value(
                            crate::bands::systemd_units::template_instances::plan(&module_dir, &step.args).map_err(|error| {
                                if first_missing_signal == "none" {
                                    first_missing_signal = error.clone();
                                }
                                error
                            })?,
                        ).map_err(|error| error.to_string())?);
                    }
                    if step.tool == "command" && step.permutation == "act" {
                        crate::tools::routine::command_skip_if_absent(&step.args)?;
                    }
                }
                Ok(())
            })
        } else {
            Err(format!("module-ladder-manifest-missing-or-invalid {}", manifest_path.display()))
        };
        match planned {
            Ok(_) => {}
            Err(_err) => {
                ok = false;
                if first_missing_signal == "none" {
                    first_missing_signal = format!("module-missing-{module}");
                }
            }
        }
    }

    let mut run = json!({
            "schema": "harmonia.run.v1",
            "ok": ok,
            "mutation": false,
            "profile_id": profile.id,
            "identity": profile.identity,
            "identity_source": run_identity_source(),
            "module_count": profile.modules.len(),
            "authority_excluded_module_ids": projection.authority_excluded,
            "module_ids": profile.modules,
            "first_missing_signal": first_missing_signal,
        });
    if let Some(plan) = model_slots_plan {
        run["model_slots"] = plan;
    }
    if let Some(base_id) = extension {
        run["extends"] = json!(base_id);
        run["base_profile_id"] = json!(base_id);
        run["union_module_count"] = json!(profile.modules.len());
    }
    if let Some(excluded_module_ids) =
        crate::bands::stage_profile::profile_excludes(module_root).map_err(io::Error::other)?
    {
        run["excluded_module_ids"] = json!(excluded_module_ids);
    }
    crate::atoms::attest::write_json_atomic(&receipt_dir.join("run.json"), &run)
        .map_err(io::Error::other)?;
    Ok(())
}
