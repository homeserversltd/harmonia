//! Update observer: only OS package indexes may be refreshed.
use super::stage_profile::{
    groups::read_device_module_policy,
    projection::{load_profile_projection, LoadedModule},
    resolve_certificate_profile,
};
use crate::atoms::ask::package_updates::{
    AptScratch, PacmanScratch, apt_candidate_within_ceiling, ensure_cached_indexes,
    observe_installed_package, query_apt, query_kernel_purge, query_pacman, query_pacman_ignored,
    refresh_indexes,
};

use crate::tools::ladder::{LadderManifest, ValidatedStep};
use crate::PackageBackend;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::path::{Component, Path, PathBuf};

#[path = "update_check_releases.rs"]
mod releases;

#[derive(Default)]
struct ModuleObservation {
    steps: BTreeSet<String>,
    pending: bool,
    config: bool,
    signal: Option<&'static str>,
}

fn fail_step(modules: &mut std::collections::BTreeMap<String, ModuleObservation>, errors: &mut Vec<Value>, module: &str, step: &str, signal: &'static str) {
    let entry = modules.entry(module.to_owned()).or_default();
    if !step.is_empty() { entry.steps.insert(step.to_owned()); }
    entry.signal.get_or_insert(signal);
    errors.push(json!({"module":module,"step":step,"signal":signal}));
}

fn checked_at() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

const LATEST_RECEIPTS: &str = "/var/lib/harmonia/receipts/update-latest";

struct LedgerObservation {
    summary: Value,
    active_config_count: usize,
    active_config_targets: BTreeSet<PathBuf>,
}

fn interactables() -> Result<Option<LedgerObservation>, String> {
    let Some(connection) = crate::ledger::reader()? else { return Ok(None); };
    let feed = crate::ledger::load_proposals_on(&connection)?;
    let active_config = feed.interactables.iter()
        .filter(|item| !item.silenced && item.id.starts_with("config-proposal-"));
    let active_config_count = active_config.clone().count();
    let active_config_targets = active_config.filter_map(|item| item.target_path.clone()).collect();
    let items: Vec<_> = feed.interactables.into_iter().filter(|item| item.kind != "engine-replacement").collect();
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for item in &items { *kinds.entry(item.kind.clone()).or_default() += 1; }
    Ok(Some(LedgerObservation {
        summary: json!({"total":items.len(),"silenced":items.iter().filter(|item| item.silenced).count(),"by_kind":kinds}),
        active_config_count,
        active_config_targets,
    }))
}

fn converge_failures(module_id: &str) -> usize {
    let dir = Path::new(LATEST_RECEIPTS).join("modules").join(module_id);
    std::fs::read_dir(dir).into_iter().flatten().filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .filter_map(|path| crate::atoms::ask::read_regular_nofollow_optional(&path).ok().flatten())
        .filter_map(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(|receipt| receipt["schema"] == "harmonia.files.converge.v1" && receipt["ok"].as_bool() == Some(false))
        .count()
}

fn last_run() -> Option<Value> {
    let bytes = std::fs::read(Path::new(LATEST_RECEIPTS).join("run.json")).ok()?;
    let run: Value = serde_json::from_slice(&bytes).ok()?;
    let finished_at = run.pointer("/final_receipt/stamps")
        .and_then(Value::as_array)
        .and_then(|stamps| stamps.last())
        .and_then(|stamp| stamp.get("at"));
    Some(json!({"run_id":run.get("run_id"),
        "finished_at":finished_at,
        "converged":run.pointer("/final_receipt/converged"),
        "promoted":run.pointer("/final_receipt/promoted")}))
}

/// Returns the update observation without projecting it to legacy CLI output.
pub(crate) fn observe_value() -> Result<Value, String> {
    let (mut profile, profile_path) = resolve_certificate_profile()?;
    let policy = read_device_module_policy()?;
    profile.syzygy_declaration = policy.syzygy_declaration.clone();
    let module_root = crate::default_module_root(&profile_path);
    let projection = load_profile_projection(&profile, &module_root, &policy.disabled_modules)?;
    let mut modules = std::collections::BTreeMap::<String, ModuleObservation>::new();
    let mut errors = Vec::new();
    let mut pending_steps = BTreeSet::new();
    let mut config_proposals = BTreeSet::new();
    let mut non_optional_converge_failures = 0;
    let mut package_updates = Vec::new();
    let mut releases_newer = Vec::new();
    let mut cached_roots = Vec::new();
    let mut kernel_plan = Vec::new();
    let mut packages = BTreeSet::new();
    let mut package_observers = BTreeSet::new();
    let mut index_refresh = "never";
    let mut freshness = "not-checked";
    for module in projection.errors.keys() {
        fail_step(&mut modules, &mut errors, module, "", "update-check-module-projection-failed");
    }
    for (module_id, projected) in &projection.modules {
        modules.entry(module_id.clone()).or_default();
        let LoadedModule::Ladder(manifest) = &projected.loaded;
        if !manifest.optional {
            non_optional_converge_failures += converge_failures(module_id);
        }
        for step in &projected.steps {
            modules.get_mut(module_id).unwrap().steps.insert(step.step_id.clone());
            let mut step_proposals = BTreeSet::new();
            if step.tool == "routine" {
                if let Some(children) = projected.routines.get(&step.step_id) {
                    for child in children {
                        let child_step = ValidatedStep { step_id: format!("{}:{}", step.step_id, child.name), tool: child.tool.clone(), permutation: child.permutation.clone(), args: child.args.clone(), on_failure: child.on_failure };
                        modules.get_mut(module_id).unwrap().steps.insert(child_step.step_id.clone());
                        if matches!(child_step.tool.as_str(), "package" | "packages") {
                            package_observers.insert((module_id.clone(), child_step.step_id.clone()));
                        }
                        if observe_step(&child_step, manifest, module_id, &profile, &mut pending_steps, &mut step_proposals, &mut package_updates, &mut releases_newer).is_err() {
                            fail_step(&mut modules, &mut errors, module_id, &child_step.step_id, "update-check-step-unobserved");
                        }
                    }
                } else {
                    fail_step(&mut modules, &mut errors, module_id, &step.step_id, "update-check-routine-unobserved");
                }
            } else {
                if matches!(step.tool.as_str(), "package" | "packages") {
                    package_observers.insert((module_id.clone(), step.step_id.clone()));
                }
                if observe_step(step, manifest, module_id, &profile, &mut pending_steps, &mut step_proposals, &mut package_updates, &mut releases_newer).is_err() {
                    fail_step(&mut modules, &mut errors, module_id, &step.step_id, "update-check-step-unobserved");
                }
            }
            if !step_proposals.is_empty() { modules.get_mut(module_id).unwrap().config = true; }
            config_proposals.extend(step_proposals);
        }
    }
    if !package_updates.is_empty() {
        let common = (|| -> Result<_, String> {
            let backend = profile.package_authority.as_ref().ok_or("update-check-package-authority-missing")?.backend()?;
            index_refresh = "failed";
            freshness = "refresh-failed";
            let mut pacman_scratch = match backend {
                PackageBackend::Pacman => Some(PacmanScratch::create()?),
                PackageBackend::Apt => None,
            };
            let mut apt_scratch = match backend {
                PackageBackend::Apt => Some(AptScratch::create()?),
                PackageBackend::Pacman => None,
            };
            let scratch = match backend {
                PackageBackend::Pacman => &pacman_scratch.as_ref().unwrap().0,
                PackageBackend::Apt => &apt_scratch.as_ref().unwrap().0,
            };
            let result = (|| {
                refresh_indexes(backend, Some(scratch))?;
                index_refresh = match backend { PackageBackend::Apt => "apt-lists", PackageBackend::Pacman => "pacman-scratch-db" };
                freshness = "refreshed-before-check";
                cached_roots = ensure_cached_indexes(backend, Some(scratch))?;
                let (entries, ignored) = match backend {
                    PackageBackend::Pacman => (query_pacman(scratch)?, query_pacman_ignored(scratch)?),
                    PackageBackend::Apt => (query_apt(scratch)?, BTreeSet::new()),
                };
                if backend == PackageBackend::Apt && package_updates.iter().any(|u| u.kernel_purge) { kernel_plan = query_kernel_purge(scratch)?; }
                Ok((backend, entries, ignored))
            })();
            let cleanup = match backend {
                PackageBackend::Pacman => pacman_scratch.as_mut().unwrap().remove(),
                PackageBackend::Apt => apt_scratch.as_mut().unwrap().remove(),
            };
            if cleanup.is_err() {
                index_refresh = "failed";
                freshness = "refresh-failed";
                return Err("update-check-index-refresh-failed".into());
            }
            result
        })();
        if index_refresh == "failed" {
            for (module, step) in &package_observers {
                errors.retain(|row| row["module"].as_str() != Some(module.as_str()) || row["step"].as_str() != Some(step.as_str()));
                fail_step(&mut modules, &mut errors, module, step, "update-check-index-refresh-failed");
                modules.get_mut(module).unwrap().signal = Some("update-check-index-refresh-failed");
            }
        }
        for update in package_updates {
            if index_refresh == "failed" { continue; }
            let (module, step) = update.label.split_once(':').unwrap_or((&update.label, ""));
            let result = (|| -> Result<bool, String> {
                let (backend, entries, ignored) = common.as_ref().map_err(|e| e.clone())?;
                if *backend == PackageBackend::Apt && !update.pins.is_empty() { return Err("update-check-apt-package-pins-simulation-unsupported".into()); }
                if *backend == PackageBackend::Pacman && !update.ceilings.is_empty() { return Err("update-check-package-ceiling-backend-unsupported-pacman".into()); }
                let mut found = update.kernel_purge && !kernel_plan.is_empty();
                let mut names = BTreeSet::new();
                for (name, current, candidate) in entries {
                    let base = name.split_once(':').map_or(name.as_str(), |(base, _)| base);
                    if (!update.scope.is_empty() && !update.scope.contains(name) && !update.scope.contains(base)) || update.pins.contains(name) || update.pins.contains(base) || ignored.contains(name) || ignored.contains(base) || current.is_empty() || candidate == "<removed>" || current == candidate { continue; }
                    if let Some(ceiling) = update.ceilings.get(name).or_else(|| update.ceilings.get(base)) {
                        if !apt_candidate_within_ceiling(candidate, ceiling)? { return Err("update-check-package-ceiling-exceeded".into()); }
                    }
                    found = true;
                    names.insert(name.clone());
                }
                packages.extend(names);
                Ok(found)
            })();
            match result {
                Ok(true) => { pending_steps.insert(update.label.clone()); }
                Ok(false) => {}
                Err(_) => fail_step(&mut modules, &mut errors, module, step, if index_refresh == "failed" { "update-check-index-refresh-failed" } else { "update-check-package-unobserved" }),
            }
        }
    }
    for label in &pending_steps {
        if let Some((module, _)) = label.split_once(':') {
            if let Some(observation) = modules.get_mut(module) { observation.pending = true; }
        }
    }
    let list: Vec<Value> = modules.iter().map(|(id, item)| {
        let state = if item.pending { "pending" } else if item.signal.is_some() { "unobserved" } else if item.config { "config" } else { "current" };
        json!({"id":id,"state":state,"steps":item.steps,"signal":item.signal})
    }).collect();
    let count = |state: &str| list.iter().filter(|row| row["state"] == state).count();
    let (interactables, persisted_config_proposals, ledger_signal) = match interactables() {
        Ok(Some(ledger)) => {
            // Count persisted rows by ID and do not count the same target again
            // as fresh drift. Keep observed targets not yet in the active ledger.
            config_proposals.retain(|path| !ledger.active_config_targets.contains(path));
            (Some(ledger.summary), ledger.active_config_count, None)
        }
        Ok(None) => (None, 0, Some("update-check-ledger-unavailable")),
        Err(_) => (None, 0, Some("update-check-ledger-unobserved")),
    };
    let signal = errors.first().and_then(|e| e["signal"].as_str()).or(ledger_signal).unwrap_or("none");
    let pending = !pending_steps.is_empty() || persisted_config_proposals > 0 || non_optional_converge_failures > 0;
    Ok(json!({"schema":"harmonia.update.check.v1","ok":true,"pending":pending,"first_missing_signal":signal,"checked_at":checked_at(),
        "wearing":{"profile":profile.id,"harmonia_sha":option_env!("HARMONIA_BUILD_SHA"),"caduceus_sha":null,"set_digest":null},
        "modules":{"total":list.len(),"current":count("current"),"pending":count("pending"),"config":count("config"),"unobserved":count("unobserved"),"list":list},
        "software":{"pending_steps":pending_steps.len(),"packages_upgradable":packages.len(),"releases_newer":releases_newer,"kernel_purge_plan":kernel_plan},
        "config":{"proposals":config_proposals.len() + persisted_config_proposals,"converge_failures":non_optional_converge_failures},"interactables":interactables,"interactables_signal":ledger_signal,"last_run":last_run(),"unobserved_steps":errors,
        "index_refresh":index_refresh,"freshness":freshness,"cached_index_roots_consulted":cached_roots,
        "coverage":"readable file steps observed; package lists refreshed first; our releases and source checkouts compared against the house; unsupported or unreadable steps marked unobserved"}))
}

struct PackageUpdateScope {
    label: String,
    kernel_purge: bool,
    scope: BTreeSet<String>,
    pins: BTreeSet<String>,
    ceilings: std::collections::BTreeMap<String, String>,
}

fn observe_package_check(step: &ValidatedStep, profile: &crate::Profile) -> Result<(), String> {
    let mut packages = Vec::new();
    if let Some(raw_values) = step.args.get("packages") {
        let values = raw_values.as_array().ok_or_else(|| {
            format!(
                "update-check-package-check-scope-malformed-{}",
                step.step_id
            )
        })?;
        for value in values {
            let name = value.as_str().ok_or_else(|| {
                format!(
                    "update-check-package-check-scope-malformed-{}",
                    step.step_id
                )
            })?;
            if name.is_empty() {
                return Err(format!(
                    "update-check-package-check-scope-malformed-{}",
                    step.step_id
                ));
            }
            packages.push(name.to_owned());
        }
    }
    if let Some(name) = step.args.get("package").and_then(Value::as_str) {
        packages.push(name.to_owned());
    }
    packages.sort();
    packages.dedup();
    if packages.is_empty() {
        return Ok(());
    }
    let backend = profile
        .package_authority
        .as_ref()
        .ok_or_else(|| "update-check-package-authority-missing".to_string())?
        .backend()
        .map_err(|e| format!("update-check-{e}"))?;
    for name in packages {
        observe_installed_package(backend, &step.step_id, &name)?;
    }
    Ok(())
}

fn collect_package_scope(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_id: &str,
) -> Result<PackageUpdateScope, String> {
    let mut scope = BTreeSet::new();
    if let Some(packages) = step.args.get("packages").and_then(Value::as_array) {
        for item in packages {
            let name = item
                .as_str()
                .ok_or_else(|| format!("update-check-package-scope-malformed-{}", step.step_id))?;
            let name = name.split_once('=').map_or(name, |(package, _)| package);
            if name.is_empty() {
                return Err(format!(
                    "update-check-package-scope-malformed-{}",
                    step.step_id
                ));
            }
            scope.insert(name.to_string());
        }
    }
    Ok(PackageUpdateScope {
        label: format!("{module_id}:{}", step.step_id),
        kernel_purge: step.permutation == "upgrade",
        scope,
        pins: manifest.package_pins.keys().cloned().collect(),
        ceilings: manifest.package_ceilings.clone(),
    })
}

fn observe_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_id: &str,
    profile: &crate::Profile,
    pending_steps: &mut BTreeSet<String>,
    config_proposals: &mut BTreeSet<PathBuf>,
    package_updates: &mut Vec<PackageUpdateScope>,
    releases_newer: &mut Vec<Value>,
) -> Result<(), String> {
    match step.tool.as_str() {
        "files" => match step.permutation.as_str() {
            "converge" | "directory-sync" => {
                let (software, config) = observe_converge(step, manifest)?;
                if software {
                    pending_steps.insert(format!("{module_id}:{}", step.step_id));
                }
                config_proposals.extend(config);
            }
            "managed-files" => {
                let (software, config) = observe_managed_files(step, manifest)?;
                if software {
                    pending_steps.insert(format!("{module_id}:{}", step.step_id));
                }
                config_proposals.extend(config);
            }
            "metadata" => {
                let (software, config) = observe_metadata(step)?;
                if software {
                    pending_steps.insert(format!("{module_id}:{}", step.step_id));
                }
                config_proposals.extend(config);
            }
            "validated-symlink" | "symlink-converge" | "validated-file-symlink" => {
                let (software, config) = observe_symlink(step, manifest)?;
                if software {
                    pending_steps.insert(format!("{module_id}:{}", step.step_id));
                }
                config_proposals.extend(config);
            }
            "remove" | "source-shelf-sweep" => {
                let (software, config) = observe_remove(step)?;
                if software {
                    pending_steps.insert(format!("{module_id}:{}", step.step_id));
                }
                config_proposals.extend(config);
            }
            "executable-present" | "probe" | "health" => {}
            other => {
                return Err(format!(
                    "update-check-files-permutation-unsupported-{module_id}-{}-{other}",
                    step.step_id
                ))
            }
        },
        "package" | "packages" if step.permutation == "check" => {
            observe_package_check(step, profile)?
        }
        "package" | "packages" if matches!(step.permutation.as_str(), "list" | "show") => {
            return Err(format!(
                "update-check-package-observer-unsupported-{module_id}-{}-{}",
                step.step_id, step.permutation
            ));
        }
        "package" | "packages" if matches!(step.permutation.as_str(), "update" | "upgrade") => {
            package_updates.push(collect_package_scope(step, manifest, module_id)?);
        }
        "check-health" | "health" | "probe" | "executable-present" => {}
        "pull-repo" | "pull_repo" | "git-artifact" => {
            let label = format!("{module_id}:{}", step.step_id);
            if releases::source(step, manifest, &label, releases_newer)? {
                pending_steps.insert(label);
            }
        }
        "fetch-artifact" | "artifact" | "source" | "release-binary" => {
            let label = format!("{module_id}:{}", step.step_id);
            if releases::binary(step, &label, releases_newer)? {
                pending_steps.insert(label);
            }
        }
        other => {
            return Err(format!(
                "update-check-step-observer-unsupported-{module_id}-{}-{other}-{}",
                step.step_id, step.permutation
            ))
        }
    }
    Ok(())
}

fn observe_symlink(step: &ValidatedStep, manifest: &LadderManifest) -> Result<(bool, BTreeSet<PathBuf>), String> {
    // The declared files form is source -> target; legacy aliases use target
    // as the destination of the link, so do not mix the two interpretations.
    let declared_form = step.args.get("source").and_then(Value::as_str).is_some()
        && step.args.get("target").and_then(Value::as_str).is_some();
    let path_keys: &[&str] = if declared_form { &["target"] }
        else { &["path", "link", "destination", "target_path"] };
    let desired_keys: &[&str] = if declared_form { &["source"] }
        else { &["link_target", "target", "source"] };
    let path = path_keys
        .iter()
        .find_map(|key| step.args.get(*key).and_then(Value::as_str))
        .ok_or_else(|| format!("update-check-symlink-path-missing-{}", step.step_id))?;
    let desired = desired_keys
        .iter()
        .find_map(|key| step.args.get(*key).and_then(Value::as_str))
        .ok_or_else(|| format!("update-check-symlink-target-missing-{}", step.step_id))?;
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err(format!(
            "update-check-symlink-path-not-absolute-{}",
            path.display()
        ));
    }
    let class = crate::atoms::files::classify_target(&path);
    if let crate::atoms::files::TargetClass::Refused(reason) = class {
        return Err(format!("update-check-symlink-target-refused-{reason}"));
    }
    let equal = match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::read_link(&path)
                .map_err(|e| format!("update-check-symlink-read-failed-{}:{e}", path.display()))?
                == PathBuf::from(desired)
        }
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(format!(
                "update-check-symlink-observe-failed-{}:{error}",
                path.display()
            ))
        }
    };
    let owner_only = matches!(class, crate::atoms::files::TargetClass::Config)
        || (step.permutation == "validated-symlink"
            && crate::bands::managed_files::validated_symlink_requires_owner(step, manifest)?);
    let mut config = BTreeSet::new();
    if owner_only && !equal {
        config.insert(path);
    }
    Ok((
        !owner_only && !equal,
        config,
    ))
}

fn observe_remove(step: &ValidatedStep) -> Result<(bool, BTreeSet<PathBuf>), String> {
    let mut paths = Vec::<String>::new();
    for key in ["paths", "files", "targets"] {
        if let Some(values) = step.args.get(key).and_then(Value::as_array) {
            for value in values {
                if let Some(path) = value
                    .as_str()
                    .or_else(|| value.get("path").and_then(Value::as_str))
                {
                    paths.push(path.to_string());
                } else {
                    return Err(format!(
                        "update-check-remove-path-malformed-{}",
                        step.step_id
                    ));
                }
            }
        }
    }
    if paths.is_empty() {
        if let Some(path) = step.args.get("path").and_then(Value::as_str) {
            paths.push(path.to_string());
        }
    }
    if paths.is_empty() {
        return Err(format!(
            "update-check-remove-paths-missing-{}",
            step.step_id
        ));
    }
    let mut software = false;
    let mut config = BTreeSet::new();
    for raw in paths {
        let path = PathBuf::from(&raw);
        if !path.is_absolute() {
            return Err(format!("update-check-remove-path-not-absolute-{raw}"));
        }
        let class = crate::atoms::files::classify_target(&path);
        if let crate::atoms::files::TargetClass::Refused(reason) = class {
            return Err(format!("update-check-remove-target-refused-{reason}"));
        }
        let exists = match std::fs::symlink_metadata(&path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(format!(
                    "update-check-remove-observe-failed-{}:{error}",
                    path.display()
                ))
            }
        };
        if exists && matches!(class, crate::atoms::files::TargetClass::Software) {
            software = true;
        }
        if exists && matches!(class, crate::atoms::files::TargetClass::Config) {
            config.insert(path);
        }
    }
    Ok((software, config))
}

fn observe_converge(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<(bool, BTreeSet<PathBuf>), String> {
    let source_root = step
        .args
        .get("source_root")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("update-check-files-source-root-missing-{}", step.step_id))?;
    let target_root = step
        .args
        .get("target_root")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("update-check-files-target-root-missing-{}", step.step_id))?;
    let sources = step
        .args
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("update-check-files-list-missing-{}", step.step_id))?;
    let source_root = resolve_manifest_path(manifest, source_root);
    let target_root = PathBuf::from(target_root);
    let declared_mode = step
        .args
        .get("mode")
        .and_then(Value::as_u64)
        .map(|v| v as u32);
    let mut software_diff = false;
    let mut config_diff = BTreeSet::new();
    for value in sources {
        let relative = value
            .as_str()
            .ok_or_else(|| format!("update-check-files-entry-unsupported-{}", step.step_id))?;
        let rel = safe_relative(relative)?;
        let mut file_ownership = resolve_ownership(step)?;
        let source = source_root.join(&rel);
        verify_source_path(&source)?;
        let meta = std::fs::symlink_metadata(&source).map_err(|e| {
            format!(
                "update-check-source-observe-failed-{}:{e}",
                source.display()
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "update-check-source-not-regular-file-{}",
                source.display()
            ));
        }
        #[cfg(unix)]
        let mode = declared_mode.or_else(|| {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o7777)
        });
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            file_ownership.uid = file_ownership.uid.or(Some(meta.uid()));
            file_ownership.gid = file_ownership.gid.or(Some(meta.gid()));
        }
        #[cfg(not(unix))]
        let mode = declared_mode;
        let bytes = std::fs::read(&source)
            .map_err(|e| format!("update-check-source-read-failed-{}:{e}", source.display()))?;
        let target = target_root.join(&rel);
        match crate::atoms::files::classify_target(&target) {
            crate::atoms::files::TargetClass::Refused(reason) => {
                return Err(format!("update-check-target-refused-{reason}"))
            }
            class => {
                let target_exists = match std::fs::symlink_metadata(&target) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        return Err(format!(
                            "update-check-target-symlink-no-follow-refused-{}",
                            target.display()
                        ));
                    }
                    Ok(metadata) if !metadata.file_type().is_file() => {
                        return Err(format!(
                            "update-check-target-not-regular-file-{}",
                            target.display()
                        ));
                    }
                    Ok(_) => true,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(error) => {
                        return Err(format!(
                            "update-check-target-kind-observe-failed-{}:{error}",
                            target.display()
                        ))
                    }
                };
                let observation = crate::atoms::ask::backfill_file::probe::file(
                    &target,
                    &bytes,
                    mode,
                    file_ownership,
                    None,
                )
                .map_err(|e| {
                    format!("update-check-target-probe-failed-{}:{e}", target.display())
                })?;
                let equal = observation.current();
                match class {
                    crate::atoms::files::TargetClass::Config if !equal && target_exists => {
                        if crate::bands::config_propose::config_offer_eligible(
                            manifest, &source, &target,
                        )? {
                            config_diff.insert(target.clone());
                        }
                    }
                    crate::atoms::files::TargetClass::Software if !equal => software_diff = true,
                    _ => {}
                }
            }
        }
    }
    Ok((software_diff, config_diff))
}

fn observe_managed_files(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<(bool, BTreeSet<PathBuf>), String> {
    let files = crate::bands::managed_files::materialize_managed_files(step, manifest)
        .map_err(|e| format!("update-check-managed-files-materialize-failed:{e}"))?;
    let modes = crate::atoms::ask::parse_managed_file_modes(&step.args)
        .map_err(|e| format!("update-check-managed-files-mode-failed:{e}"))?;
    let software_diff = false;
    let mut config_diff = BTreeSet::new();
    for file in files {
        let target = PathBuf::from(&file.path);
        let class = crate::atoms::files::classify_target(&target);
        if let crate::atoms::files::TargetClass::Refused(reason) = class {
            return Err(format!("update-check-managed-target-refused-{reason}"));
        }
        if matches!(class, crate::atoms::files::TargetClass::Software) {
            // Managed known-good software files are attestations/presence
            // checks, not convergence targets. An absent target is a blocker.
            if !target.exists() {
                return Err(format!(
                    "update-check-managed-known-good-target-absent-{}",
                    target.display()
                ));
            }
            continue;
        }
        let mode = modes.get(&file.path).copied().or(file.mode);
        let obs = crate::atoms::ask::backfill_file::probe::file(
            &target,
            file.content.as_bytes(),
            mode,
            resolve_ownership(step)?,
            None,
        )
        .map_err(|e| {
            format!(
                "update-check-managed-target-probe-failed-{}:{e}",
                target.display()
            )
        })?;
        if !obs.current() && target.is_file() {
            // Managed-file content may be materialized from files_root or generated
            // inline. The proposer resolves lineage from the actual bytes.
            let source = manifest.files_root.as_ref()
                .and_then(|root| target.strip_prefix("/").ok().map(|relative| manifest.base_dir.join(root).join(relative)))
                .filter(|path| std::fs::read(path).ok().as_deref() == Some(file.content.as_bytes()))
                .unwrap_or_default();
            if crate::bands::config_propose::config_offer_eligible_bytes(
                manifest, &source, &target, file.content.as_bytes(),
            )? {
                config_diff.insert(target.clone());
            }
        }
    }
    Ok((software_diff, config_diff))
}

fn observe_metadata(step: &ValidatedStep) -> Result<(bool, BTreeSet<PathBuf>), String> {
    let files = step
        .args
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("update-check-metadata-files-missing-{}", step.step_id))?;
    if files.is_empty() {
        return Err("update-check-metadata-files-empty".into());
    }
    let mut software_diff = false;
    let config_diff = BTreeSet::new();
    for value in files {
        let spec: crate::atoms::r#do::change_mode::MetadataFileSpec =
            serde_json::from_value(value.clone())
                .map_err(|e| format!("update-check-metadata-spec-invalid:{e}"))?;
        let path = PathBuf::from(&spec.path);
        if !path.is_absolute() {
            return Err(format!(
                "update-check-metadata-path-not-absolute-{}",
                path.display()
            ));
        }
        let class = crate::atoms::files::classify_target(&path);
        if let crate::atoms::files::TargetClass::Refused(reason) = class {
            return Err(format!("update-check-metadata-target-refused-{reason}"));
        }
        let mode = crate::atoms::ask::change_mode::probe(&path, spec.mode).map_err(|e| {
            format!(
                "update-check-metadata-mode-probe-failed-{}:{e}",
                path.display()
            )
        })?;
        if !matches!(
            mode.preimage.kind,
            Some(crate::atoms::ask::FsKind::File | crate::atoms::ask::FsKind::Directory)
        ) {
            return Err(format!(
                "update-check-metadata-target-kind-refused-{}",
                path.display()
            ));
        }
        let ownership = resolve_owner_group_names(Some(&spec.owner), Some(&spec.group))?;
        let owner = crate::atoms::ask::change_owner::probe(&path, ownership.uid, ownership.gid)
            .map_err(|e| {
                format!(
                    "update-check-metadata-owner-probe-failed-{}:{e}",
                    path.display()
                )
            })?;
        let different = mode.prior_mode != Some(spec.mode)
            || owner.prior_uid != ownership.uid
            || owner.prior_gid != ownership.gid;
        match class {
            crate::atoms::files::TargetClass::Software if different => software_diff = true,
            _ => {}
        }
    }
    Ok((software_diff, config_diff))
}

fn resolve_manifest_path(manifest: &LadderManifest, path: &str) -> PathBuf {
    let p = PathBuf::from(path);
    if p.is_absolute() {
        p
    } else {
        manifest.base_dir.join(p)
    }
}

fn verify_source_path(path: &Path) -> Result<(), String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("update-check-source-cwd-unavailable:{e}"))?
            .join(path)
    };
    let components = absolute.components().collect::<Vec<_>>();
    let mut current = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::RootDir => current.push("/"),
            Component::Normal(part) => current.push(part),
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(format!(
                    "update-check-source-path-parent-refused-{}",
                    path.display()
                ))
            }
            Component::Prefix(_) => {
                return Err(format!(
                    "update-check-source-path-prefix-refused-{}",
                    path.display()
                ))
            }
        }
        let metadata = std::fs::symlink_metadata(&current).map_err(|e| {
            format!(
                "update-check-source-observe-failed-{}:{e}",
                current.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "update-check-source-symlink-refused-{}",
                current.display()
            ));
        }
        if index + 1 < components.len() && !metadata.is_dir() {
            return Err(format!(
                "update-check-source-parent-not-directory-{}",
                current.display()
            ));
        }
    }
    Ok(())
}

fn safe_relative(path: &str) -> Result<PathBuf, String> {
    let p = Path::new(path);
    if p.is_absolute() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!("update-check-relative-path-refused-{path}"));
    }
    Ok(p.to_path_buf())
}

fn resolve_ownership(
    step: &ValidatedStep,
) -> Result<crate::atoms::ask::backfill_file::DeclaredOwnership, String> {
    let owner = step.args.get("owner").and_then(Value::as_str);
    let group = step.args.get("group").and_then(Value::as_str);
    resolve_owner_group_names(owner, group)
}

fn resolve_owner_group_names(
    owner: Option<&str>,
    group: Option<&str>,
) -> Result<crate::atoms::ask::backfill_file::DeclaredOwnership, String> {
    let uid = owner.map(|name| lookup_id(name, true)).transpose()?;
    let gid = group.map(|name| lookup_id(name, false)).transpose()?;
    Ok(crate::atoms::ask::backfill_file::DeclaredOwnership { uid, gid })
}

fn lookup_id(name: &str, user: bool) -> Result<u32, String> {
    if let Ok(id) = name.parse::<u32>() {
        return Ok(id);
    }
    let c = CString::new(name).map_err(|_| format!("update-check-owner-name-invalid-{name}"))?;
    if user {
        return crate::atoms::os::account(&c)
            .map(|entry| entry.uid)
            .ok_or_else(|| format!("update-check-owner-account-unavailable-{name}"));
    }
    crate::atoms::files::resolve_gid(name)
        .map_err(|_| format!("update-check-group-account-unavailable-{name}"))
}
