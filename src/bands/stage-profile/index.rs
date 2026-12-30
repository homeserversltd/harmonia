pub(crate) mod subscription;

use crate::bands::transaction::RunContext;
use crate::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

#[path = "capsule/index.rs"]
pub(crate) mod capsule;
#[path = "molt/index.rs"]
pub(crate) mod molt;

pub(crate) use capsule::*;
pub(crate) use molt::*;

#[path = "groups.rs"]
pub(crate) mod groups;
#[path = "projection.rs"]
pub(crate) mod projection;
pub(crate) use groups::*;
pub(crate) use projection::*;

use std::cell::Cell;

thread_local! {
    static RUN_IDENTITY_SOURCE: Cell<&'static str> = const { Cell::new("asserted-verb") };
}

pub(crate) fn run_identity_source() -> &'static str {
    RUN_IDENTITY_SOURCE.with(Cell::get)
}

fn set_run_identity_source(source: &'static str) {
    RUN_IDENTITY_SOURCE.with(|current| current.set(source));
}

pub(crate) fn verify_asserted_profile(asserted_profile: &str) -> Result<(), String> {
    crate::atoms::ask::device_profile::observe_asserted_profile(asserted_profile)?;
    set_run_identity_source("certificate");
    Ok(())
}

pub(crate) fn resolve_certificate_profile() -> Result<(Profile, std::path::PathBuf), String> {
    let (profile_id, profile_path) = crate::atoms::ask::device_profile::observe_certificate_profile_path()?;
    let mut profile = groups::load_profile(&profile_path).map_err(|err| {
        format!(
            "device-profile-profile-read-failed {}: {err}",
            profile_path.display()
        )
    })?;
    if profile.id != profile_id {
        return Err(format!(
            "device-profile-certificate-profile-id-mismatch certificate={} profile_file={}",
            profile_id, profile.id
        ));
    }
    profile.syzygy_declaration = groups::read_device_syzygy_declaration()?;
    set_run_identity_source("certificate");
    Ok((profile, profile_path))
}

/// Flatten the staged union; retain the source lineage as inert metadata.
fn materialize_union_index(
    index_path: &Path,
    profile: &Profile,
    base_id: &str,
    excluded_module_ids: Option<&[String]>,
    inherit_dotfile_pool: bool,
) -> Result<serde_json::Value, String> {
    let mut materialized: serde_json::Value = serde_json::from_slice(
        &crate::atoms::ask::bytes(index_path).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    materialized["modules"] = serde_json::json!(profile.modules);
    if inherit_dotfile_pool && materialized.get("dotfile_pool").is_none_or(serde_json::Value::is_null) {
        if let Some(pool) = profile.dotfile_pool.as_ref() {
            materialized["dotfile_pool"] = serde_json::json!(pool);
        }
    }
    if materialized.get("dotfile_overlay_pools").is_none_or(serde_json::Value::is_null) {
        if let Some(pools) = profile.dotfile_overlay_pools.as_ref() {
            materialized["dotfile_overlay_pools"] = serde_json::json!(pools);
        }
    }
    if let Some(object) = materialized.as_object_mut() {
        object.remove("extends");
        object.remove("excludes");
        object.insert("source_extends".to_owned(), serde_json::json!(base_id));
        if let Some(module_ids) = excluded_module_ids {
            object.insert("source_excludes".to_owned(), serde_json::json!(module_ids));
        }
    }
    Ok(materialized)
}

pub(crate) fn lawful_module_manifest_exists(module_dir: &Path) -> bool {
    crate::atoms::ask::exists(&module_dir.join("manifest.json"))
}

pub(crate) fn enforce_update_suite(
    profile: &Profile,
    module_root: &Path,
) -> Result<Option<String>, String> {
    for module_id in &profile.modules {
        let module_dir = crate::bands::stage_profile::resolve_module_dir(module_root, module_id)?;
        if !lawful_module_manifest_exists(&module_dir) {
            return Ok(Some(format!(
                "profile-module-manifest-missing module_root={} module_id={module_id}",
                module_root.display(),
            )));
        }
    }
    Ok(None)
}

pub(crate) fn shared_module_root(module_root: &Path) -> Option<std::path::PathBuf> {
    let profile_dir = module_root.parent()?;
    let profiles_dir = profile_dir.parent()?;
    if profiles_dir.file_name().and_then(|name| name.to_str()) != Some("profiles") {
        return None;
    }
    profiles_dir
        .parent()
        .map(|root| root.join("shared").join("modules"))
}

fn legacy_module_root(module_root: &Path) -> Option<std::path::PathBuf> {
    let profile_dir = module_root.parent()?;
    let profiles_dir = profile_dir.parent()?;
    if profiles_dir.file_name().and_then(|name| name.to_str()) != Some("profiles") {
        return None;
    }
    profiles_dir.parent().map(|root| root.join("modules"))
}

fn legacy_profile_shared_module_root(module_root: &Path) -> Option<std::path::PathBuf> {
    let profile_dir = module_root.parent()?;
    let profiles_dir = profile_dir.parent()?;
    if profiles_dir.file_name().and_then(|name| name.to_str()) != Some("profiles") {
        return None;
    }
    Some(profiles_dir.join("shared").join("modules"))
}

pub(crate) fn resolve_module_dir(
    module_root: &Path,
    module_id: &str,
) -> Result<std::path::PathBuf, String> {
    // Installed and capsule trees flatten the selected union into this root;
    // prefer that staged seat before consulting source-profile ownership.
    if lawful_module_manifest_exists(&module_root.join(module_id)) {
        return resolve_module_dir_in_root(module_root, module_id);
    }
    // Materialized staged indexes usually have a complete local union. Older
    // source_extends-only indexes may omit an included base module; recover only
    // declared, non-excluded IDs from that base's module seat.
    if let Some(index) = module_root.parent().map(|directory| directory.join("index.json")) {
        let text = crate::atoms::ask::raw_text(&index)
            .map_err(|error| format!("profile-index-read-failed {}: {error}", index.display()))?;
        let raw: serde_json::Value = serde_json::from_str(&text)
            .map_err(|error| format!("profile-index-parse-failed {}: {error}", index.display()))?;
        let has_active_extends = raw
            .get("extends")
            .is_some_and(|value| !value.is_null());
        if raw.get("source_extends").is_some() && !has_active_extends {
            let excluded = raw
                .get("source_excludes")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|modules| {
                    modules
                        .iter()
                        .any(|id| id.as_str() == Some(module_id))
                });
            if excluded {
                return Err(format!("profile-source-excluded-module id={module_id}"));
            }
            let included = raw
                .get("modules")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|modules| {
                    modules
                        .iter()
                        .any(|id| id.as_str() == Some(module_id))
                });
            if included {
                if let Some(base_id) = profile_extends(module_root)? {
                    let overlay_dir = module_root
                        .parent()
                        .ok_or("profile-overlay-directory-missing")?;
                    let profiles_root = overlay_dir
                        .parent()
                        .ok_or("profile-extends-root-missing")?;
                    let base_module_root = profiles_root.join(base_id).join("modules");
                    return resolve_module_dir_in_root(&base_module_root, module_id);
                }
            }
            return resolve_module_dir_in_root(module_root, module_id);
        }
    }
    let mut owner_root = None;
    if let Some(base_id) = profile_extends(module_root)? {
        let overlay_index = module_root
            .parent()
            .map(|directory| directory.join("index.json"))
            .ok_or("profile-overlay-directory-missing")?;
        let overlay_text = crate::atoms::ask::raw_text(&overlay_index)
            .map_err(|error| format!("profile-index-read-failed {}: {error}", overlay_index.display()))?;
        let overlay: serde_json::Value = serde_json::from_str(&overlay_text)
            .map_err(|error| format!("profile-index-parse-failed {}: {error}", overlay_index.display()))?;
        let overlay_modules = overlay
            .get("modules")
            .and_then(serde_json::Value::as_array);
        // Every id in the resolved union that is not declared by the selected
        // index belongs to its one-level base. This also works in a staged
        // installation where the base index itself is intentionally not copied.
        if !overlay_modules.is_some_and(|modules| {
            modules.iter().any(|id| id.as_str() == Some(module_id))
        }) {
            let overlay_dir = module_root.parent().ok_or("profile-overlay-directory-missing")?;
            let profiles_root = overlay_dir.parent().ok_or("profile-extends-root-missing")?;
            owner_root = Some(profiles_root.join(base_id).join("modules"));
        }
    }
    let selected_root = owner_root.as_deref().unwrap_or(module_root);
    resolve_module_dir_in_root(selected_root, module_id)
}

fn resolve_module_dir_in_root(
    module_root: &Path,
    module_id: &str,
) -> Result<std::path::PathBuf, String> {
    let local = module_root.join(module_id);
    if lawful_module_manifest_exists(&local) {
        return Ok(local);
    }
    let shared = shared_module_root(module_root).map(|root| root.join(module_id));
    if let Some(path) = shared.filter(|path| lawful_module_manifest_exists(path)) {
        return Ok(path);
    }
    let legacy = legacy_module_root(module_root).map(|root| root.join(module_id));
    let old_shared =
        legacy_profile_shared_module_root(module_root).map(|root| root.join(module_id));
    if let Some(path) = [legacy, old_shared]
        .into_iter()
        .flatten()
        .find(|path| lawful_module_manifest_exists(path))
    {
        return Err(format!(
            "legacy-module-seat-unowned id={module_id} seat={}",
            path.display()
        ));
    }
    Ok(shared_module_root(module_root)
        .map(|root| root.join(module_id))
        .unwrap_or(local))
}

/// Reconcile the complete legacy module root before projection resolution.
///
/// The inventory is deliberately whole-root and deterministic: a single
/// unshadowed unregistered lawful entry refuses the run before any filesystem
/// mutation. Root shared directories are excluded from retirement; when
/// they coexist with retireable entries, apply retires those entries
/// individually. Apply uses the comparison/Do rename membrane, while
/// report-only records pending evidence and leaves the root untouched.
pub(crate) fn reconcile_legacy_module_seats(
    _profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
    mode: &crate::UpdateMode<'_>,
) -> Result<(), String> {
    let Some(legacy_root) = legacy_module_root(module_root) else {
        return Ok(());
    };
    let mut ids = Vec::new();
    if crate::atoms::ask::is_dir(&legacy_root) {
        for entry in crate::atoms::ask::read_dir(&legacy_root)
            .map_err(|e| format!("legacy-module-root-inventory-failed: {e}"))?
        {
            let entry = entry.map_err(|e| format!("legacy-module-root-inventory-failed: {e}"))?;
            let path = entry.path();
            if crate::atoms::ask::is_dir(&path) {
                let Some(_) = path.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if lawful_module_manifest_exists(&path) {
                    ids.push(path);
                }
            }
        }
    }
    ids.sort();
    if ids.is_empty() {
        return Ok(());
    }
    let module_ids: Vec<String> = ids
        .iter()
        .filter_map(|path| path.file_name()?.to_str().map(str::to_owned))
        .collect();
    let mut retireable = Vec::new();
    let mut unshadowed = Vec::new();
    for id in &module_ids {
        let local = module_root.join(id);
        let profile_shared = shared_module_root(module_root).map(|root| root.join(id));
        let shadowed = lawful_module_manifest_exists(&local)
            || profile_shared
                .as_ref()
                .is_some_and(|path| lawful_module_manifest_exists(path));
        if shadowed {
            retireable.push(id.clone());
        } else {
            unshadowed.push(id.clone());
        }
    }
    let legacy_paths: Vec<String> = ids.iter().map(|path| path.display().to_string()).collect();
    let selected_paths: Vec<String> = module_ids
        .iter()
        .map(|id| {
            let local = module_root.join(id);
            if lawful_module_manifest_exists(&local) {
                local
            } else {
                shared_module_root(module_root)
                    .map(|root| root.join(id))
                    .unwrap_or_else(|| module_root.join(id))
            }
        })
        .map(|path| path.display().to_string())
        .collect();
    let mut receipt = serde_json::json!({
        "schema": "harmonia.module-seat-shed.v1",
        "legacy_root": legacy_root,
        "module_ids": module_ids,
        "legacy_paths": legacy_paths,
        "selected_paths": selected_paths,
        "observed": true,
        "could_change": true,
        "attempt": {"mutation": false, "action": "retire-legacy-module-root"},
        "final": {"retired_root": serde_json::Value::Null, "ok": false},
        "ok": false,
        "first_missing_signal": "none"
    });
    if !unshadowed.is_empty() {
        receipt["first_missing_signal"] = serde_json::json!(format!(
            "legacy-module-seat-unowned ids={}",
            unshadowed.join(",")
        ));
        crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
        crate::atoms::attest::write_json_atomic(
            &receipt_dir.join("module-seat-shed.json"),
            &receipt,
        )?;
        return Err(receipt["first_missing_signal"].as_str().unwrap().to_owned());
    }
    if !mode.is_software_apply() {
        receipt["first_missing_signal"] = serde_json::json!("module-seat-shed-pending");
        crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
        crate::atoms::attest::write_json_atomic(
            &receipt_dir.join("module-seat-shed.json"),
            &receipt,
        )?;
        return Ok(());
    }
    let key = mode
        .invocation()
        .ok_or_else(|| "legacy-module-seat-retire-invocation-missing".to_string())?;
    let date = utc_date_stamp();
    let whole_root = retireable.len() == module_ids.len();
    let mut retired_root = legacy_root.with_file_name(format!("modules.retired-{date}"));
    if whole_root {
        let mut ordinal = 2;
        while crate::atoms::ask::exists(&retired_root) {
            retired_root = legacy_root.with_file_name(format!("modules.retired-{date}-{ordinal}"));
            ordinal += 1;
        }
    }
    receipt["attempt"] = serde_json::json!({
        "mutation": true,
        "action": if whole_root { "retire-legacy-module-root" } else { "retire-legacy-module-seats" }
    });
    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    crate::atoms::attest::write_json_atomic(&receipt_dir.join("module-seat-shed.json"), &receipt)?;
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "retire-legacy-module-seats", serde_json::json!({"root": legacy_root}), true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "StageProfile", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "", "rename", "",
    ));
    let result = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(key),
        || Ok(serde_json::json!(crate::atoms::ask::exists(&legacy_root))),
        |exists| Ok(if exists.as_bool() == Some(true) {
            crate::atoms::envelope::CompareOutcome::Different
        } else {
            crate::atoms::envelope::CompareOutcome::Current
        }),
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |_, _, _, _, _| {
            if whole_root {
                crate::tools::files::rename_lanes(key, &legacy_root, &retired_root, false, false)?;
            } else {
                for id in &retireable {
                    let source = legacy_root.join(id);
                    let mut target =
                        legacy_root.with_file_name(format!("modules.{id}.retired-{date}"));
                    let mut ordinal = 2;
                    while crate::atoms::ask::exists(&target) {
                        target = legacy_root
                            .with_file_name(format!("modules.{id}.retired-{date}-{ordinal}"));
                        ordinal += 1;
                    }
                    crate::tools::files::rename_lanes(key, &source, &target, false, false)?;
                }
            }
            Ok(serde_json::Value::Null)
        },
        |_, _, _| Ok(()),
    );
    if let Err(error) = result {
        receipt["first_missing_signal"] = serde_json::json!("legacy-module-seat-retire-failed");
        receipt["error"] = serde_json::json!(error);
        receipt["final"] =
            serde_json::json!({"retired_root": serde_json::Value::Null, "ok": false});
        receipt["ok"] = serde_json::Value::Bool(false);
        crate::atoms::attest::write_json_atomic(
            &receipt_dir.join("module-seat-shed.json"),
            &receipt,
        )?;
        return Err(error);
    }
    receipt["final"] = if whole_root {
        serde_json::json!({"retired_root": retired_root, "ok": true})
    } else {
        serde_json::json!({"retired_root": serde_json::Value::Null, "retired_ids": retireable, "ok": true})
    };
    receipt["ok"] = serde_json::Value::Bool(true);
    crate::atoms::attest::write_json_atomic(&receipt_dir.join("module-seat-shed.json"), &receipt)?;
    Ok(())
}

fn utc_date_stamp() -> String {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() / 86_400)
        .unwrap_or(0) as i64;
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month_part = (5 * doy + 2) / 153;
    let day = doy - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    let year = year + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

pub(crate) fn module_uses_shared_seat(module_root: &Path, module_dir: &Path) -> bool {
    shared_module_root(module_root)
        .as_ref()
        .is_some_and(|root| module_dir.parent() == Some(root.as_path()))
}

pub(crate) fn source_module_path(
    harmonia_root: &Path,
    profile_id: &str,
    module_id: &str,
) -> Result<std::path::PathBuf, String> {
    let module_root = harmonia_root
        .join("profiles")
        .join(profile_id)
        .join("modules");
    resolve_module_dir(&module_root, module_id)
}

#[derive(Clone, Copy)]
enum MaterializationSource {
    EngineSource,
    StandingProfile,
}

impl MaterializationSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::EngineSource => "engine-source",
            Self::StandingProfile => "standing-profile",
        }
    }
}

pub(crate) fn materialize(
    source_root: &Path,
    profile_id: &str,
    installed_module_root: &Path,
    receipt_dir: &Path,
    git_bearer: &str,
    key: &crate::atoms::r#do::InvocationKey,
    context: Option<&RunContext>,
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
    syzygy_declaration: Option<crate::SyzygyDeclaration>,
) -> Result<Profile, String> {
    materialize_from_source(
        source_root,
        profile_id,
        installed_module_root,
        receipt_dir,
        Some(git_bearer),
        key,
        context,
        carrier,
        syzygy_declaration,
        MaterializationSource::EngineSource,
    )
}

pub(crate) fn materialize_standing_profile(
    standing_profile_path: &Path,
    profile_id: &str,
    installed_module_root: &Path,
    receipt_dir: &Path,
    key: &crate::atoms::r#do::InvocationKey,
    context: Option<&RunContext>,
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
    syzygy_declaration: Option<crate::SyzygyDeclaration>,
) -> Result<Profile, String> {
    if standing_profile_path
        .file_name()
        .and_then(|name| name.to_str())
        != Some(profile_id)
        || standing_profile_path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            != Some("profiles")
    {
        return Err(format!(
            "standing-profile-path-invalid profile={profile_id} path={}",
            standing_profile_path.display()
        ));
    }
    let source_root = standing_profile_path
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| format!("{profile_id}-standing-profile-root-missing"))?;
    materialize_from_source(
        source_root,
        profile_id,
        installed_module_root,
        receipt_dir,
        None,
        key,
        context,
        carrier,
        syzygy_declaration,
        MaterializationSource::StandingProfile,
    )
}

pub(crate) const ARTIFACT_CONTENT_HEAD: &str = ".harmonia-content-sha";

pub(crate) fn read_artifact_content_head(root: &Path) -> Result<Option<String>, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let path = root.join(ARTIFACT_CONTENT_HEAD);
    let file = match std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("engine-content-marker-read-failed: {error}")),
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err("engine-content-marker-not-regular".into());
    }
    let mut text = String::new();
    file.take(42).read_to_string(&mut text)
        .map_err(|error| format!("engine-content-marker-read-failed: {error}"))?;
    let head = text.strip_suffix('\n').unwrap_or(&text);
    if !crate::atoms::git_artifact::is_lower_hex_sha(head) {
        return Err("engine-content-marker-invalid".into());
    }
    Ok(Some(head.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn materialize_from_source(
    source_root: &Path,
    profile_id: &str,
    installed_module_root: &Path,
    receipt_dir: &Path,
    git_bearer: Option<&str>,
    key: &crate::atoms::r#do::InvocationKey,
    context: Option<&RunContext>,
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
    syzygy_declaration: Option<crate::SyzygyDeclaration>,
    source_kind: MaterializationSource,
) -> Result<Profile, String> {
    let installed_root = installed_module_root
        .parent()
        .ok_or_else(|| format!("{profile_id}-config-root-missing"))?;
    let source_profile_path = source_root.join(format!("profiles/{profile_id}/index.json"));
    let mut refreshed = load_profile(&source_profile_path)
        .map_err(|e| format!("{profile_id}-profile-source-read-failed: {e}"))?;
    refreshed.syzygy_declaration = syzygy_declaration;
    let source_modules_root = source_root.join(format!("profiles/{}/modules", refreshed.id));
    let source_head = match source_kind {
        MaterializationSource::EngineSource => if let Some(head) = read_artifact_content_head(source_root)? {
            head
        } else {
            let git_bearer =
                git_bearer.ok_or_else(|| format!("{profile_id}-source-git-bearer-missing"))?;
            let head = tools::command::capture_with_cwd_as_bearer(
                "git",
                &["rev-parse", "HEAD"],
                source_root.to_str(),
                git_bearer,
            );
            if !head.ok {
                return Err(format!("{profile_id}-source-head-failed {}", head.stderr));
            }
            let source_head = head.stdout.trim().to_string();
            if source_head.is_empty() {
                return Err(format!("{profile_id}-source-head-empty"));
            }
            source_head
        },
        // Standing profiles have no Git identity. Keep the sealed transaction's
        // source_head empty and receipt the source kind/path separately.
        MaterializationSource::StandingProfile => String::new(),
    };
    match source_kind {
        MaterializationSource::EngineSource => molt(
            source_root,
            profile_id,
            installed_root,
            receipt_dir,
            MoltMode::Copy,
        )?,
        MaterializationSource::StandingProfile => molt::molt_standing_profile_at_subscription_path(
            source_root,
            profile_id,
            installed_root,
            receipt_dir,
            &subscription_path(),
            MoltMode::Copy,
        )?,
    }
    // Compare only modules declared by this profile. Undeclared directories and
    // staging debris are outside this spine's content contract. A stale installed
    // module is a lawful molt concern: refresh through molt once more, then retain
    // the post-act hash proof and fail closed if it still does not converge.
    let mut divergent_modules: Vec<String> = Vec::new();
    for id in &refreshed.modules {
        let source_hash = crate::bands::stage_profile::molt::staging_tree_sha256(
            &source_module_path(source_root, &refreshed.id, id)?,
        )?;
        let installed_hash =
            crate::bands::stage_profile::molt::staging_tree_sha256(&installed_module_root.join(id))?;
        if source_hash != installed_hash {
            divergent_modules.push(id.clone());
        }
    }
    if !divergent_modules.is_empty() {
        let forced_modules = divergent_modules.iter().cloned().collect();
        match source_kind {
            MaterializationSource::EngineSource => molt_at_subscription_path_for_modules(
                source_root,
                profile_id,
                installed_root,
                receipt_dir,
                &subscription_path(),
                MoltMode::Copy,
                &forced_modules,
            )?,
            MaterializationSource::StandingProfile => {
                molt::molt_standing_profile_at_subscription_path_for_modules(
                    source_root,
                    profile_id,
                    installed_root,
                    receipt_dir,
                    &subscription_path(),
                    MoltMode::Copy,
                    &forced_modules,
                )?
            }
        }
    }
    let mut source_module_hashes = BTreeMap::new();
    let mut installed_module_hashes = BTreeMap::new();
    for id in &refreshed.modules {
        let source_hash = crate::bands::stage_profile::molt::staging_tree_sha256(
            &source_module_path(source_root, &refreshed.id, id)?,
        )?;
        let installed_hash =
            crate::bands::stage_profile::molt::staging_tree_sha256(&installed_module_root.join(id))?;
        if source_hash != installed_hash {
            return Err(format!(
                "{profile_id}-module-root-inconsistent module={id} source={} installed={}",
                source_hash, installed_hash
            ));
        }
        source_module_hashes.insert(id.clone(), source_hash);
        installed_module_hashes.insert(id.clone(), installed_hash);
    }
    // Project and seal only after the staged module trees have converged.
    let projection = crate::bands::stage_profile::projection::load_profile_projection(
        &refreshed,
        installed_module_root,
        &std::collections::BTreeSet::new(),
    )?;
    let update_plan = projection.derive_update_plan(&refreshed, installed_module_root)?;
    let safe_modules = carrier.or_else(|| context.map(|value| &value.carrier))
        .and_then(|value| value.borrow().device_module_policy.as_ref().map(|policy| policy.safe_modules.clone()))
        .unwrap_or_default();
    let sealed_projection = crate::atoms::r#do::transaction::seal_projection(
        &update_plan,
        &refreshed.id,
        &refreshed.identity,
        &source_head,
        &safe_modules,
        || crate::bands::managed_files::projection_sudoers_preimages(&update_plan, &safe_modules),
    )?;
    let refreshed_identity = crate::bands::transaction::RefreshedProfileIdentity {};
    let transaction_census = crate::atoms::r#do::transaction::TransactionCensus {
        profile_id: refreshed.id.clone(),
        profile_identity: refreshed.identity.clone(),
        source_head: source_head.clone(),
        target_count: update_plan.targets.len(),
        service_count: update_plan.services.len(),
        caduceus_count: update_plan.beam_convergent_count,
        gui_face: update_plan.gui_face.clone().unwrap_or_default(),
        gui_member: update_plan.gui_member.clone().unwrap_or_default(),
    };
    if let Some(target_carrier) = carrier.or_else(|| context.map(|value| &value.carrier)) {
        let mut value = target_carrier.borrow_mut();
        value.refreshed_profile_value = Some(refreshed.clone());
        value.projection = Some(projection.clone());
        value.update_plan = Some(update_plan.clone());
        value.sealed_projection = Some(sealed_projection);
        value.refreshed_profile = Some(refreshed_identity);
        value.transaction_census = Some(transaction_census);
    }
    let declared_hash = |hashes: &BTreeMap<String, String>| {
        let mut digest = Sha256::new();
        for (id, hash) in hashes {
            digest.update(id.as_bytes());
            digest.update([0]);
            digest.update(hash.as_bytes());
            digest.update([0]);
        }
        format!("{:x}", digest.finalize())
    };
    let source_tree_sha256 = declared_hash(&source_module_hashes);
    let installed_tree_sha256 = declared_hash(&installed_module_hashes);
    let modules = refreshed
        .modules
        .iter()
        .map(|id| {
            let module_dir = source_module_path(source_root, &refreshed.id, id)?;
            Ok(SubscriptionModuleUpdate {
                id: id.clone(),
                version: installed_module_version(&module_dir)
                    .unwrap_or_else(|| "unknown".to_string()),
                tree_sha256: crate::bands::stage_profile::molt::staging_tree_sha256(&module_dir)?,
                received_at_run_id: run_id_from_stamp(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    update_subscription_record_with_invocation(
        &subscription_path(),
        SubscriptionUpdate {
            lane: preserve_existing_lane_or_default(&subscription_path()),
            source: format!("harmonia:profile:{}", refreshed.id),
            ref_name: match source_kind {
                MaterializationSource::EngineSource => source_head,
                MaterializationSource::StandingProfile => source_kind.as_str().to_string(),
            },
            selected_profile: refreshed.id.clone(),
            engine_version_received: VERSION.to_string(),
            modules,
        },
        key,
    )?;
    if let Some(target_carrier) = carrier.or_else(|| context.map(|value| &value.carrier)) {
        let mut value = target_carrier.borrow_mut();
        value.module_root_consistency = Some({
            // The carrier records presence; retain the already computed proof inputs.
            let _ = (&source_modules_root, &source_tree_sha256, &installed_tree_sha256);
            crate::bands::transaction::ModuleRootConsistency {}
        });
    }
    Ok(refreshed)
}
