use crate::atoms::attest;
use crate::hyalos;
use crate::tools::comparison::{self, DiffDecision};
use crate::tools::files::InvocationKey;
use crate::{
    diff_subscription_modules, is_ladder_manifest, load_ladder_manifest, load_profile,
    preserve_existing_lane_or_default, run_id_from_stamp, subscription_path,
    update_subscription_record_with_invocation, SubscriptionModuleStatus, SubscriptionModuleUpdate,
    SubscriptionUpdate, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use crate::atoms::ask::git_head_sha;

const CAPSULE_SCHEMA: &str = "harmonia.capsule.v1";

// Project only the facts needed by the envelope; never render captured file
// bytes or xattrs into the transient JSON observation.
pub(super) trait StageObservation {
    fn stage_observation(&self) -> Value;
}
impl StageObservation for bool {
    fn stage_observation(&self) -> Value { serde_json::json!(*self) }
}
impl StageObservation for (bool, bool) {
    fn stage_observation(&self) -> Value { serde_json::json!([self.0, self.1]) }
}
impl StageObservation for (bool, Option<bool>) {
    fn stage_observation(&self) -> Value {
        serde_json::json!({"present": self.0, "matches_intended": self.1})
    }
}
impl StageObservation for Option<crate::tools::files::RemoveDirImage> {
    fn stage_observation(&self) -> Value { serde_json::json!({"present": self.is_some()}) }
}

// Preserve the typed comparison result used by the stage while the lifecycle,
// including its terminal stamp, is owned by the atom envelope.
pub(super) fn envelope_run<O: StageObservation, M>(
    operation: &str,
    key: &InvocationKey,
    once: bool,
    mut observe: impl FnMut() -> Result<O, String>,
    mut compare: impl FnMut(&O) -> DiffDecision,
    act: impl FnOnce(comparison::ActionAuthorization, &O) -> Result<M, String>,
) -> Result<comparison::ComparisonRun<O, M>, String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use std::cell::RefCell;

    let mut envelope = AtomEnvelope::for_active_press(operation, serde_json::json!({"operation": operation}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "stage-profile", operation, "",
    ));
    let observations = RefCell::new(Vec::<O>::new());
    let movement = RefCell::new(None::<M>);
    let observe_envelope = || {
        let value = observe()?;
        let projection = value.stage_observation();
        observations.borrow_mut().push(value);
        Ok(projection)
    };
    let compare_envelope = |_: &Value| {
        let observations = observations.borrow();
        let value = observations.last().ok_or_else(|| format!("{operation}-observation-missing"))?;
        let decision = compare(value);
        if once && observations.len() > 1 && decision == DiffDecision::Different {
            return Err(format!("{operation}-act-did-not-converge"));
        }
        Ok(if decision == DiffDecision::Empty { CompareOutcome::Current } else { CompareOutcome::Different })
    };
    let act_envelope = |authorization, _: &InvocationKey, _: &Value, _: &Value, _: Option<&Value>| {
        let observations = observations.borrow();
        let value = observations.last().ok_or_else(|| format!("{operation}-observation-missing"))?;
        *movement.borrow_mut() = Some(act(authorization, value)?);
        Ok(Value::Null)
    };
    let result = if once {
        comparison::execute_envelope_once(&mut envelope, Some(key), observe_envelope, compare_envelope,
            |_| Ok(Value::Null), |_, _| Ok(None), act_envelope, |_, _, _| Ok(()))
    } else {
        comparison::execute_envelope(&mut envelope, Some(key), observe_envelope, compare_envelope,
            |_| Ok(Value::Null), |_, _| Ok(None), act_envelope, |_, _, _| Ok(()))
    };
    match result {
        Ok(CompareOutcome::Current) => Ok(comparison::ComparisonRun::Current {
            observation: observations.into_inner().pop().ok_or_else(|| format!("{operation}-observation-missing"))?,
            decision: DiffDecision::Empty,
        }),
        Ok(CompareOutcome::Different) => {
            let mut observations = observations.into_inner();
            let observation = if once { observations.remove(0) } else { observations.pop().ok_or_else(|| format!("{operation}-observation-missing"))? };
            Ok(comparison::ComparisonRun::Moved {
                observation, decision: DiffDecision::Different,
                movement: movement.into_inner().ok_or_else(|| format!("{operation}-movement-missing"))?,
            })
        }
        Ok(other) => Err(format!("{operation}-unexpected-outcome-{other:?}")),
        Err(error) if envelope.movement.get("verification_error").and_then(Value::as_str) == Some(error.as_str())
            && envelope.movement.get("verification").and_then(Value::as_str)
                .is_some_and(|outcome| error == format!("envelope-act-did-not-converge: {outcome}")) => {
            Err(format!("{operation}-act-did-not-converge"))
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CapsuleManifest {
    pub schema: String,
    pub profile_id: String,
    pub identity: String,
    pub engine_version: String,
    pub modules: Vec<CapsuleModuleEntry>,
    #[serde(default)]
    pub locks: Vec<CapsuleLockEntry>,
    #[serde(default)]
    pub lock_tree_sha256: Option<String>,
    #[serde(default)]
    pub profile_index_sha256: Option<String>,
    pub created_from: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CapsuleModuleEntry {
    pub id: String,
    pub version: String,
    pub tree_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CapsuleLockEntry {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
struct VerifyModuleReceipt {
    id: String,
    version: String,
    expected_tree_sha256: String,
    actual_tree_sha256: Option<String>,
    ok: bool,
    first_missing_signal: String,
}

#[derive(Debug, Clone, Serialize)]
struct CapsulePackReceipt {
    schema: &'static str,
    ok: bool,
    profile_id: String,
    identity: String,
    engine_version: String,
    capsule_dir: String,
    created_from: String,
    module_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    union_module_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    excluded_module_ids: Option<Vec<String>>,
    lock_count: usize,
    first_missing_signal: String,
}

#[derive(Debug, Clone, Serialize)]
struct CapsuleVerifyReceipt {
    schema: &'static str,
    ok: bool,
    profile_id: String,
    identity: String,
    capsule_dir: String,
    modules: Vec<VerifyModuleReceipt>,
    lock_count: usize,
    first_missing_signal: String,
}

#[derive(Debug, Clone, Serialize)]
struct CapsuleInstallReceipt {
    schema: &'static str,
    ok: bool,
    apply: bool,
    profile_id: String,
    identity: String,
    capsule_dir: String,
    target_config_dir: String,
    lane: &'static str,
    changes: Vec<InstallChange>,
    prunes: Vec<InstallChange>,
    untouched_modules: Vec<String>,
    subscription_path: String,
    subscription_modules: Vec<SubscriptionModuleStatus>,
    subscription_updated: bool,
    first_missing_signal: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InstallChange {
    kind: String,
    path: String,
    module_id: Option<String>,
}

struct CapsuleStageGuard<'a> {
    path: PathBuf,
    key: &'a InvocationKey,
    active: bool,
}
impl<'a> Drop for CapsuleStageGuard<'a> {
    fn drop(&mut self) {
        if self.active {
            let _ = envelope_run(
                "capsule-stage-cleanup", self.key, false,
                || Ok(crate::atoms::ask::nofollow_metadata(&self.path).is_ok()),
                |present| {
                    if *present {
                        DiffDecision::Different
                    } else {
                        DiffDecision::Empty
                    }
                },
                |authorization, _| {
                    crate::tools::files::remove_dir_authorized(
                        &authorization,
                        *self.key,
                        &self.path,
                    )
                },
            );
        }
    }
}

pub(crate) fn capsule_pack_with_invocation(
    profile_id: &str,
    output_dir: &Path,
    harmonia_root: &Path,
    key: &InvocationKey,
) -> Result<(), String> {
    let receipt = capsule_pack_inner(profile_id, output_dir, harmonia_root, key)?;
    print_pack_receipt(&receipt);
    Ok(())
}

pub(crate) fn capsule_pack_value(
    profile_id: &str,
    output_dir: &Path,
    harmonia_root: &Path,
    key: &InvocationKey,
) -> Result<Value, String> {
    let receipt = capsule_pack_inner(profile_id, output_dir, harmonia_root, key)?;
    serde_json::to_value(receipt).map_err(|error| error.to_string())
}

fn capsule_pack_inner(
    profile_id: &str,
    output_dir: &Path,
    harmonia_root: &Path,
    key: &InvocationKey,
) -> Result<CapsulePackReceipt, String> {
    validate_harmonia_root(harmonia_root)?;
    // Build in a fresh sibling. The prior destination is untouched until the
    // complete staged tree and its manifest/receipt have been produced.
    let destination_dir = output_dir.to_path_buf();
    let stage_dir = output_dir.with_file_name(format!(
        ".{}-harmonia-stage",
        output_dir
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("capsule")
    ));
    if crate::atoms::ask::nofollow_metadata(&stage_dir).is_ok() {
        return Err(format!(
            "capsule-stage-already-exists {}",
            stage_dir.display()
        ));
    }
    let mut stage_guard = CapsuleStageGuard {
        path: stage_dir.clone(),
        key,
        active: false,
    };
    let stage_create_compared = std::cell::Cell::new(false);
    envelope_run(
        "capsule-stage-create", key, true,
        || {
            if !stage_create_compared.get() {
                return Ok(crate::atoms::ask::nofollow_metadata(&stage_dir).is_ok());
            }
            match crate::atoms::ask::nofollow_metadata(&stage_dir) {
                Ok(metadata) => Ok(metadata.is_dir() && !metadata.file_type().is_symlink()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error.to_string()),
            }
        },
        |present| {
            if stage_create_compared.replace(true) && *present {
                DiffDecision::Empty
            } else {
                DiffDecision::Different
            }
        },
        |authorization, _| {
            let result = crate::tools::files::make_dir(&authorization, *key, &stage_dir);
            if result.is_ok() {
                stage_guard.active = true;
            }
            result
        },
    )?;
    let output_dir = stage_dir.as_path();
    let profile_src = harmonia_root
        .join("profiles")
        .join(profile_id)
        .join("index.json");
    let profile = load_profile(&profile_src).map_err(|e| e.to_string())?;
    if profile.id != profile_id {
        return Err(format!(
            "capsule-profile-id-mismatch expected={profile_id} got={}",
            profile.id
        ));
    }
    let profile_dst = output_dir
        .join("profiles")
        .join(profile_id)
        .join("index.json");
    copy_node_artifact(&profile_src, &profile_dst, key)?;
    let module_root = harmonia_root
        .join("profiles")
        .join(profile_id)
        .join("modules");
    let extension = crate::bands::stage_profile::profile_extends(&module_root)?;
    let excluded_module_ids = crate::bands::stage_profile::profile_excludes(&module_root)?;
    if let Some(base_id) = extension {
        let mut materialized: serde_json::Value = serde_json::from_slice(
            &crate::atoms::ask::bytes(&profile_dst).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        materialized["modules"] = serde_json::json!(profile.modules);
        let has_own_dotfile_pool = materialized
            .get("dotfile_pool")
            .is_some_and(|value| !value.is_null());
        if !has_own_dotfile_pool {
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
            if let Some(module_ids) = excluded_module_ids.as_ref() {
                object.insert("source_excludes".to_owned(), serde_json::json!(module_ids));
            }
        }
        write_manifest_json_atomic(&profile_dst, &materialized, key)?;
    }
    let mut modules = Vec::new();
    for module_id in &profile.modules {
        let source_modules_root = harmonia_root
            .join("profiles")
            .join(profile_id)
            .join("modules");
        let src = crate::bands::stage_profile::resolve_module_dir(&source_modules_root, module_id)?;
        let dst = output_dir
            .join("profiles")
            .join(profile_id)
            .join("modules")
            .join(module_id);
        let manifest_src = src.join("manifest.json");
        if !crate::atoms::ask::exists(&manifest_src) || !is_ladder_manifest(&manifest_src) {
            return Err(format!(
                "capsule-module-manifest-missing module={module_id} path={}",
                manifest_src.display()
            ));
        }
        let manifest = load_ladder_manifest(&manifest_src)?;
        copy_tree_artifact(&src, &dst, key)?;
        let tree_sha256 = crate::atoms::tree_hash::full_tree_sha256(&dst)?;
        modules.push(CapsuleModuleEntry {
            id: module_id.clone(),
            version: manifest.version,
            tree_sha256,
        });
    }
    let mut locks = Vec::new();
    let mut lock_tree_sha256 = None;
    let locks_src = harmonia_root.join("locks").join(profile_id);
    if crate::atoms::ask::is_dir(&locks_src) {
        let locks_dst = output_dir.join("locks").join(profile_id);
        copy_tree_artifact(&locks_src, &locks_dst, key)?;
        lock_tree_sha256 = Some(crate::atoms::tree_hash::full_tree_sha256(&locks_dst)?);
        for rel in sorted_file_paths(&locks_src)? {
            let src = locks_src.join(&rel);
            locks.push(CapsuleLockEntry {
                path: rel_slash(Path::new("locks").join(profile_id).join(&rel).as_path()),
                sha256: file_sha256(&src)?,
            });
        }
    }
    if modules.len() != profile.modules.len()
        || modules
            .iter()
            .map(|module| module.id.as_str())
            .ne(profile.modules.iter().map(String::as_str))
    {
        return Err(format!(
            "capsule-module-set-mismatch declared_count={} packed_count={}",
            profile.modules.len(),
            modules.len()
        ));
    }
    let created_from = git_head_sha(harmonia_root).ok_or_else(|| {
        format!(
            "capsule-created-from-unavailable root={}",
            harmonia_root.display()
        )
    })?;
    let manifest = CapsuleManifest {
        schema: CAPSULE_SCHEMA.to_string(),
        profile_id: profile.id.clone(),
        identity: profile.identity.clone(),
        engine_version: VERSION.to_string(),
        modules,
        locks,
        lock_tree_sha256,
        profile_index_sha256: Some(crate::atoms::tree_hash::full_tree_sha256(&profile_dst)?),
        created_from,
    };
    write_manifest_json_atomic(&output_dir.join("capsule.json"), &manifest, key)?;
    let receipt = CapsulePackReceipt {
        schema: "harmonia.capsule.pack.v1",
        ok: true,
        profile_id: profile.id,
        identity: profile.identity,
        engine_version: VERSION.to_string(),
        capsule_dir: output_dir.display().to_string(),
        created_from: manifest.created_from,
        module_count: manifest.modules.len(),
        union_module_count: excluded_module_ids.as_ref().map(|_| manifest.modules.len()),
        excluded_module_ids: excluded_module_ids.clone(),
        lock_count: manifest.locks.len(),
        first_missing_signal: "none".into(),
    };
    write_receipt_json_atomic(&output_dir.join("pack-receipt.json"), &receipt)?;
    let staged = crate::tools::files::remove_dir_capture(output_dir)?;
    let promote_compared = std::cell::Cell::new(false);
    envelope_run(
        "capsule-output-promote", key, true,
        || {
            let present = if promote_compared.get() {
                match crate::atoms::ask::nofollow_metadata(&destination_dir) {
                    Ok(_) => true,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(error) => return Err(error.to_string()),
                }
            } else {
                crate::atoms::ask::nofollow_metadata(&destination_dir).is_ok()
            };
            let matches = if promote_compared.get() {
                Some(if present {
                    let actual = crate::tools::files::remove_dir_capture(&destination_dir)?;
                    crate::tools::files::remove_dir_exact(&actual, &staged)
                } else { false })
            } else { None };
            Ok((present, matches))
        },
        |(_, matches)| {
            if promote_compared.replace(true) && *matches == Some(true) {
                DiffDecision::Empty
            } else {
                DiffDecision::Different
            }
        },
        |authorization, _| {
            crate::tools::files::remove_dir_replace(&authorization, *key, &destination_dir, &staged)
        },
    )?;
    envelope_run(
        "capsule-stage-cleanup", key, false,
        || Ok(crate::atoms::ask::nofollow_metadata(&stage_dir).is_ok()),
        |present| {
            if *present {
                DiffDecision::Different
            } else {
                DiffDecision::Empty
            }
        },
        |authorization, _| {
            crate::tools::files::remove_dir_authorized(&authorization, *key, &stage_dir)
        },
    )?;
    stage_guard.active = false;
    Ok(receipt)
}

fn print_pack_receipt(receipt: &CapsulePackReceipt) {
    println!("schema=harmonia.capsule.pack.v1");
    hyalos::forward_receipt(
        "schema=harmonia.capsule.pack.v1",
        &format!("schema=harmonia.capsule.pack.v1 ok={}", true),
        Some(serde_json::json!({"schema": "harmonia.capsule.pack.v1", "ok": true})),
        Some(true),
            None,
);
    println!("ok=true");
    println!("profile_id={}", receipt.profile_id);
    println!("identity={}", receipt.identity);
    println!("module_count={}", receipt.module_count);
    if let Some(union_module_count) = receipt.union_module_count {
        println!("union_module_count={union_module_count}");
    }
    if let Some(module_ids) = receipt.excluded_module_ids.as_ref() {
        println!("excluded_module_ids={}", module_ids.join(","));
    }
    println!("lock_count={}", receipt.lock_count);
    println!("capsule_dir={}", receipt.capsule_dir);
    println!("created_from={}", receipt.created_from);
    println!("first_missing_signal=none");
}

pub(crate) fn capsule_verify(capsule_dir: &Path) -> Result<(), String> {
    let receipt = capsule_verify_inner(capsule_dir)?;
    print_verify_receipt(&receipt);
    if receipt.ok { Ok(()) } else { Err(receipt.first_missing_signal) }
}

pub(crate) fn capsule_verify_value(capsule_dir: &Path) -> Result<Value, (String, Option<Value>)> {
    let receipt = capsule_verify_inner(capsule_dir).map_err(|error| (error, None))?;
    let ok = receipt.ok;
    let signal = receipt.first_missing_signal.clone();
    let value = serde_json::to_value(receipt).map_err(|error| (error.to_string(), None))?;
    if ok { Ok(value) } else { Err((signal, Some(value))) }
}

fn capsule_verify_inner(capsule_dir: &Path) -> Result<CapsuleVerifyReceipt, String> {
    let manifest = load_capsule_manifest(capsule_dir)?;
    verify_capsule_structure(capsule_dir, &manifest)?;
    let mut ok = true;
    let mut first = "none".to_string();
    let mut modules = Vec::new();
    for module in &manifest.modules {
        let module_dir = capsule_dir
            .join("profiles")
            .join(&manifest.profile_id)
            .join("modules")
            .join(&module.id);
        let mut signal = "none".to_string();
        let actual = match first_missing_module_path(&module_dir) {
            Some(path) => {
                signal = format!(
                    "module={} path={} signal=missing",
                    module.id,
                    rel_slash(&path)
                );
                None
            }
            None => match crate::atoms::tree_hash::full_tree_sha256(&module_dir) {
                Ok(digest) => Some(digest),
                Err(err) => {
                    signal = format!(
                        "module={} path={} signal={err}",
                        module.id,
                        rel_slash(&module_dir)
                    );
                    None
                }
            },
        };
        let module_ok = actual.as_deref() == Some(module.tree_sha256.as_str()) && signal == "none";
        if !module_ok {
            ok = false;
            if signal == "none" {
                let path = first_different_module_path(&module_dir, &module.tree_sha256)
                    .unwrap_or_else(|| PathBuf::from("manifest.json"));
                signal = format!(
                    "module={} path={} signal=digest-mismatch",
                    module.id,
                    rel_slash(&path)
                );
            }
            if first == "none" {
                first = signal.clone();
            }
        }
        modules.push(VerifyModuleReceipt {
            id: module.id.clone(),
            version: module.version.clone(),
            expected_tree_sha256: module.tree_sha256.clone(),
            actual_tree_sha256: actual,
            ok: module_ok,
            first_missing_signal: signal,
        });
    }
    for lock in &manifest.locks {
        let lock_path = capsule_dir.join(&lock.path);
        let lock_ok = crate::atoms::ask::nofollow_metadata(&lock_path).is_ok()
            && file_sha256(&lock_path).ok().as_deref() == Some(lock.sha256.as_str());
        if !lock_ok {
            ok = false;
            if first == "none" {
                first = format!("lock={} signal=digest-mismatch-or-missing", lock.path);
            }
        }
    }
    if let Some(expected) = &manifest.lock_tree_sha256 {
        let lock_tree = capsule_dir.join("locks").join(&manifest.profile_id);
        let actual = crate::atoms::ask::nofollow_metadata(&lock_tree)
            .ok()
            .and_then(|_| crate::atoms::tree_hash::full_tree_sha256(&lock_tree).ok());
        if actual.as_deref() != Some(expected.as_str()) {
            ok = false;
            if first == "none" {
                first = format!(
                    "lock-tree={} signal=digest-mismatch-or-missing",
                    lock_tree.display()
                );
            }
        }
    }
    if let Some(expected) = &manifest.profile_index_sha256 {
        let profile_index = capsule_dir
            .join("profiles")
            .join(&manifest.profile_id)
            .join("index.json");
        let actual = crate::atoms::ask::nofollow_metadata(&profile_index)
            .ok()
            .and_then(|_| crate::atoms::tree_hash::full_tree_sha256(&profile_index).ok());
        if actual.as_deref() != Some(expected.as_str()) {
            ok = false;
            if first == "none" {
                first = format!(
                    "profile-index={} signal=digest-mismatch-or-missing",
                    profile_index.display()
                );
            }
        }
    }
    let receipt = CapsuleVerifyReceipt {
        schema: "harmonia.capsule.verify.v1",
        ok,
        profile_id: manifest.profile_id,
        identity: manifest.identity,
        capsule_dir: capsule_dir.display().to_string(),
        modules,
        lock_count: manifest.locks.len(),
        first_missing_signal: first.clone(),
    };
    write_receipt_json_atomic(&capsule_dir.join("verify-receipt.json"), &receipt)?;
    Ok(receipt)
}

fn print_verify_receipt(receipt: &CapsuleVerifyReceipt) {
    print_verify_summary(receipt.ok, &receipt.profile_id, receipt.modules.len(), &receipt.first_missing_signal);
}

fn print_verify_summary(ok: bool, profile_id: &str, module_count: usize, first: &str) {
    println!("schema=harmonia.capsule.verify.v1");
    hyalos::forward_receipt(
        "schema=harmonia.capsule.verify.v1",
        &format!("schema=harmonia.capsule.verify.v1 ok={}", ok),
        Some(serde_json::json!({"schema": "harmonia.capsule.verify.v1", "ok": ok})),
        Some(ok),
            None,
);
    println!("ok={}", ok);
    println!("profile_id={}", profile_id);
    println!("module_count={}", module_count);
    println!("first_missing_signal={}", first);
}

pub(crate) fn capsule_install_with_invocation(
    capsule_dir: &Path,
    config_dir: &Path,
    apply: bool,
    invocation: Option<&InvocationKey>,
) -> Result<(), String> {
    if apply && invocation.is_none() {
        return Err("capsule-install-invocation-missing".to_string());
    }
    capsule_verify(capsule_dir)?;
    let (receipt, receipt_path) = capsule_install_after_verify(capsule_dir, config_dir, apply, invocation)?;
    print_install_receipt(&receipt, &receipt_path);
    Ok(())
}

pub(crate) fn capsule_install_value(
    capsule_dir: &Path,
    config_dir: &Path,
    apply: bool,
    invocation: Option<&InvocationKey>,
) -> Result<Value, (String, Option<Value>)> {
    if apply && invocation.is_none() {
        return Err(("capsule-install-invocation-missing".to_string(), None));
    }
    capsule_verify_value(capsule_dir)?;
    let (receipt, _) = capsule_install_after_verify(capsule_dir, config_dir, apply, invocation)
        .map_err(|error| (error, None))?;
    serde_json::to_value(receipt).map_err(|error| (error.to_string(), None))
}

fn capsule_install_after_verify(
    capsule_dir: &Path,
    config_dir: &Path,
    apply: bool,
    invocation: Option<&InvocationKey>,
) -> Result<(CapsuleInstallReceipt, PathBuf), String> {
    let manifest = load_capsule_manifest(capsule_dir)?;
    validate_install_target_ancestors(config_dir, &manifest, apply)?;
    let run_id = run_id_from_stamp();
    let subscription_path = subscription_path();
    let subscription_modules: Vec<SubscriptionModuleUpdate> = manifest
        .modules
        .iter()
        .map(|module| {
            Ok(SubscriptionModuleUpdate {
                id: module.id.clone(),
                version: module.version.clone(),
                tree_sha256: crate::atoms::tree_hash::content_tree_sha256(
                    &capsule_dir
                        .join("profiles")
                        .join(&manifest.profile_id)
                        .join("modules")
                        .join(&module.id),
                )?,
                received_at_run_id: run_id.clone(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let subscription_statuses =
        diff_subscription_modules(&subscription_path, &subscription_modules)?;
    let target_profiles = config_dir.join("profiles");
    let target_profile_dir = target_profiles.join(&manifest.profile_id);
    let source_profile_dir = capsule_dir.join("profiles").join(&manifest.profile_id);
    let mut changes = Vec::new();
    let mut prunes = Vec::new();
    let mut untouched_modules = Vec::new();

    converge_exact_node(
        &source_profile_dir.join("index.json"),
        &target_profile_dir.join("index.json"),
        apply,
        &mut changes,
        None,
        invocation,
    )?;
    let wanted: BTreeSet<String> = manifest.modules.iter().map(|m| m.id.clone()).collect();
    let target_modules = target_profile_dir.join("modules");
    let target_modules_meta = crate::atoms::ask::nofollow_metadata(&target_modules).ok();
    let target_modules_wrong_kind = target_modules_meta
        .as_ref()
        .is_some_and(|meta| !meta.is_dir() || meta.file_type().is_symlink());
    if target_modules_wrong_kind {
        for module in &manifest.modules {
            changes.push(InstallChange {
                kind: "replace-module-container".into(),
                path: target_modules.display().to_string(),
                module_id: Some(module.id.clone()),
            });
        }
        let source_modules = source_profile_dir.join("modules");
        copy_tree_exact(
            &source_modules,
            &target_modules,
            apply,
            &mut changes,
            None,
            invocation,
        )?;
    } else if target_modules_meta.is_some_and(|meta| meta.is_dir()) {
        for entry in crate::atoms::ask::read_dir(&target_modules).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if crate::atoms::ask::nofollow_metadata(&entry.path()).is_ok() {
                let id = entry.file_name().to_string_lossy().to_string();
                if !wanted.contains(&id) {
                    prunes.push(InstallChange {
                        kind: "prune-module".into(),
                        path: entry.path().display().to_string(),
                        module_id: Some(id),
                    });
                    if apply {
                        let key = invocation
                            .ok_or_else(|| "capsule-install-invocation-missing".to_string())?;
                        let path = entry.path();
                        envelope_run(
                            "capsule-install-stale-module", key, false,
                            || Ok(crate::atoms::ask::nofollow_metadata(&path).is_ok()),
                            |present| {
                                if *present {
                                    DiffDecision::Different
                                } else {
                                    DiffDecision::Empty
                                }
                            },
                            |authorization, _| {
                                crate::tools::files::remove_dir_authorized(
                                    &authorization,
                                    *key,
                                    &path,
                                )
                                .map(|_| ())
                            },
                        )?;
                    }
                }
            }
        }
    }
    for module in &manifest.modules {
        let src = source_profile_dir.join("modules").join(&module.id);
        let dst = target_profile_dir.join("modules").join(&module.id);
        let installed_clean = crate::atoms::ask::is_dir(&dst)
            && crate::atoms::tree_hash::content_tree_sha256(&src).ok()
                == crate::atoms::tree_hash::content_tree_sha256(&dst).ok();
        if installed_clean {
            untouched_modules.push(module.id.clone());
            continue;
        }
        copy_tree_exact(
            &src,
            &dst,
            apply,
            &mut changes,
            Some(module.id.as_str()),
            invocation,
        )?;
    }
    let locks_src = capsule_dir.join("locks").join(&manifest.profile_id);
    let locks_dst = config_dir.join("locks").join(&manifest.profile_id);
    if crate::atoms::ask::is_dir(&locks_src) {
        copy_tree_exact(&locks_src, &locks_dst, apply, &mut prunes, None, invocation)?;
    } else if crate::atoms::ask::nofollow_metadata(&locks_dst).is_ok() {
        prunes.push(InstallChange {
            kind: "prune-lock-tree".into(),
            path: locks_dst.display().to_string(),
            module_id: None,
        });
        if apply {
            let key = invocation.ok_or_else(|| "capsule-install-invocation-missing".to_string())?;
            envelope_run(
                "capsule-install-lock-tree-remove", key, false,
                || Ok(crate::atoms::ask::nofollow_metadata(&locks_dst).is_ok()),
                |present| {
                    if *present {
                        DiffDecision::Different
                    } else {
                        DiffDecision::Empty
                    }
                },
                |authorization, _| {
                    crate::tools::files::remove_dir_authorized(&authorization, *key, &locks_dst)
                        .map(|_| ())
                },
            )?;
        }
    }
    let subscription_updated = apply
        && subscription_statuses
            .iter()
            .any(|status| status.status != "current");
    if subscription_updated {
        let lane = preserve_existing_lane_or_default(&subscription_path);
        update_subscription_record_with_invocation(
            &subscription_path,
            SubscriptionUpdate {
                lane,
                source: format!("harmonia:profile:{}", manifest.profile_id),
                ref_name: manifest.created_from.clone(),
                selected_profile: manifest.profile_id.clone(),
                engine_version_received: manifest.engine_version.clone(),
                modules: subscription_modules,
            },
            invocation.ok_or_else(|| "capsule-install-invocation-missing".to_string())?,
        )?;
    }
    let receipt = CapsuleInstallReceipt {
        schema: "harmonia.capsule.install.v1",
        ok: true,
        apply,
        profile_id: manifest.profile_id.clone(),
        identity: manifest.identity.clone(),
        capsule_dir: capsule_dir.display().to_string(),
        target_config_dir: config_dir.display().to_string(),
        lane: "capsule",
        changes,
        prunes,
        untouched_modules,
        subscription_path: subscription_path.display().to_string(),
        subscription_modules: subscription_statuses,
        subscription_updated,
        first_missing_signal: "none".into(),
    };
    let receipt_dir = config_dir.join("receipts").join("capsule-install-latest");
    let receipt_path = if apply {
        receipt_dir.join("install-receipt.json")
    } else {
        capsule_dir.join("install-plan-receipt.json")
    };
    write_receipt_json_atomic(&receipt_path, &receipt)?;
    Ok((receipt, receipt_path))
}

fn print_install_receipt(receipt: &CapsuleInstallReceipt, receipt_path: &Path) {
    println!("schema=harmonia.capsule.install.v1");
    hyalos::forward_receipt(
        "schema=harmonia.capsule.install.v1",
        &format!("schema=harmonia.capsule.install.v1 ok={}", true),
        Some(serde_json::json!({"schema": "harmonia.capsule.install.v1", "ok": true})),
        Some(true),
            None,
);
    println!("ok=true");
    println!("apply={}", receipt.apply);
    println!("profile_id={}", receipt.profile_id);
    println!("lane=capsule");
    println!("change_count={}", receipt.changes.len());
    println!("prune_count={}", receipt.prunes.len());
    println!("untouched_modules={}", receipt.untouched_modules.join(","));
    for status in &receipt.subscription_modules {
        println!(
            "subscription_module={} status={} record_version={} capsule_version={}",
            status.id,
            status.status,
            status.record_version.as_deref().unwrap_or("absent"),
            status.capsule_version
        );
    }
    println!("subscription_path={}", receipt.subscription_path);
    println!("subscription_updated={}", receipt.subscription_updated);
    println!("receipt={}", receipt_path.display());
    println!("first_missing_signal=none");
}

fn validate_existing_target_ancestors(config_dir: &Path, relative: &Path) -> Result<(), String> {
    let mut current = config_dir.to_path_buf();
    let mut components = relative.components();
    loop {
        match crate::atoms::ask::nofollow_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "capsule-install-target-ancestor-symlink {}",
                    current.display()
                ));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(format!(
                    "capsule-install-target-ancestor-not-directory {}",
                    current.display()
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "capsule-install-target-ancestor-stat-failed {}: {error}",
                    current.display()
                ));
            }
        }
        let Some(component) = components.next() else {
            return Ok(());
        };
        let Component::Normal(name) = component else {
            return Err(format!(
                "capsule-install-target-path-unsafe {}",
                relative.display()
            ));
        };
        current.push(name);
    }
}

fn validate_install_target_ancestors(
    config_dir: &Path,
    manifest: &CapsuleManifest,
    apply: bool,
) -> Result<(), String> {
    let mut target_parents = vec![
        PathBuf::from("profiles").join(&manifest.profile_id),
        PathBuf::from("profiles")
            .join(&manifest.profile_id)
            .join("modules"),
        PathBuf::from("locks").join(&manifest.profile_id),
    ];
    if apply {
        target_parents.push(PathBuf::from("receipts").join("capsule-install-latest"));
    }
    for relative in target_parents {
        validate_existing_target_ancestors(config_dir, &relative)?;
    }
    Ok(())
}

pub(crate) fn load_capsule_manifest(capsule_dir: &Path) -> Result<CapsuleManifest, String> {
    let path = capsule_dir.join("capsule.json");
    let text = crate::atoms::ask::raw_text(&path)
        .map_err(|e| format!("capsule-manifest-read-failed {}: {e}", path.display()))?;
    let manifest: CapsuleManifest = serde_json::from_str(&text)
        .map_err(|e| format!("capsule-manifest-parse-failed {}: {e}", path.display()))?;
    if manifest.schema != CAPSULE_SCHEMA {
        return Err(format!("capsule-schema-unsupported {}", manifest.schema));
    }
    Ok(manifest)
}

fn is_safe_component(value: &str) -> bool {
    !value.is_empty()
        && Path::new(value)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        && Path::new(value).components().count() == 1
}

fn verify_capsule_structure(capsule_dir: &Path, manifest: &CapsuleManifest) -> Result<(), String> {
    if !is_safe_component(&manifest.profile_id)
        || manifest
            .modules
            .iter()
            .any(|module| !is_safe_component(&module.id))
    {
        return Err("capsule-unsafe-profile-or-module-id".to_string());
    }
    let root = crate::atoms::ask::nofollow_metadata(capsule_dir)
        .map_err(|e| format!("capsule-root-missing {}: {e}", capsule_dir.display()))?;
    if !root.is_dir() || root.file_type().is_symlink() {
        return Err(format!("capsule-root-wrong-kind {}", capsule_dir.display()));
    }
    let allowed_root = [
        "capsule.json",
        "pack-receipt.json",
        "verify-receipt.json",
        "install-plan-receipt.json",
        "profiles",
        "locks",
    ];
    for entry in crate::atoms::ask::read_dir(capsule_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !allowed_root.contains(&name.as_str()) {
            return Err(format!(
                "capsule-undeclared-root-node path={}",
                entry.path().display()
            ));
        }
        let meta = crate::atoms::ask::nofollow_metadata(&entry.path()).map_err(|e| e.to_string())?;
        let valid = match name.as_str() {
            "profiles" | "locks" => meta.is_dir() && !meta.file_type().is_symlink(),
            _ => meta.is_file() && !meta.file_type().is_symlink(),
        };
        if !valid {
            return Err(format!(
                "capsule-root-wrong-kind path={}",
                entry.path().display()
            ));
        }
    }
    let profiles = capsule_dir.join("profiles");
    let profile_meta = crate::atoms::ask::nofollow_metadata(&profiles).map_err(|e| e.to_string())?;
    if !profile_meta.is_dir() || profile_meta.file_type().is_symlink() {
        return Err(format!(
            "capsule-profiles-wrong-kind path={}",
            profiles.display()
        ));
    }
    let profile_entries = crate::atoms::ask::read_dir(&profiles)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    if profile_entries.len() != 1
        || profile_entries[0].file_name().to_string_lossy() != manifest.profile_id
    {
        return Err(format!(
            "capsule-undeclared-profile expected={} path={}",
            manifest.profile_id,
            profiles.display()
        ));
    }
    let profile_dir = profiles.join(&manifest.profile_id);
    let profile_meta = crate::atoms::ask::nofollow_metadata(&profile_dir).map_err(|e| e.to_string())?;
    if !profile_meta.is_dir() || profile_meta.file_type().is_symlink() {
        return Err(format!(
            "capsule-profile-wrong-kind path={}",
            profile_dir.display()
        ));
    }
    let profile_entries = crate::atoms::ask::read_dir(&profile_dir)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let allowed_profile = ["index.json", "modules"];
    for entry in &profile_entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if !allowed_profile.contains(&name.as_str()) {
            return Err(format!(
                "capsule-undeclared-profile-node path={}",
                entry.path().display()
            ));
        }
        let meta = crate::atoms::ask::nofollow_metadata(&entry.path()).map_err(|e| e.to_string())?;
        let valid = match name.as_str() {
            "index.json" => meta.is_file() && !meta.file_type().is_symlink(),
            "modules" => meta.is_dir() && !meta.file_type().is_symlink(),
            _ => false,
        };
        if !valid {
            return Err(format!(
                "capsule-profile-node-wrong-kind path={}",
                entry.path().display()
            ));
        }
    }
    if profile_entries.len() != 2 {
        return Err(format!(
            "capsule-profile-node-missing path={}",
            profile_dir.display()
        ));
    }
    let modules_dir = profile_dir.join("modules");
    let declared: BTreeSet<&str> = manifest.modules.iter().map(|m| m.id.as_str()).collect();
    if declared.len() != manifest.modules.len() {
        return Err("capsule-duplicate-module-declaration".to_string());
    }
    let module_entries = crate::atoms::ask::read_dir(&modules_dir)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    for entry in &module_entries {
        let id = entry.file_name().to_string_lossy().to_string();
        let meta = crate::atoms::ask::nofollow_metadata(&entry.path()).map_err(|e| e.to_string())?;
        if !meta.is_dir() || meta.file_type().is_symlink() || !declared.contains(id.as_str()) {
            return Err(format!(
                "capsule-undeclared-module path={}",
                entry.path().display()
            ));
        }
    }
    if module_entries.len() != declared.len() {
        return Err(format!(
            "capsule-module-node-count-mismatch path={}",
            modules_dir.display()
        ));
    }
    let lock_root = Path::new("locks").join(&manifest.profile_id);
    for lock in &manifest.locks {
        let lock_path = Path::new(&lock.path);
        let Ok(relative) = lock_path.strip_prefix(&lock_root) else {
            return Err(format!("capsule-lock-path-outside-tree path={}", lock.path));
        };
        if relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(format!("capsule-lock-path-unsafe path={}", lock.path));
        }
        let path = capsule_dir.join(lock_path);
        let meta = crate::atoms::ask::nofollow_metadata(&path).map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(format!(
                "capsule-lock-file-wrong-kind path={}",
                path.display()
            ));
        }
    }
    match (&manifest.lock_tree_sha256, manifest.locks.is_empty()) {
        (Some(_), _) => {
            let locks = capsule_dir.join("locks");
            let locks_meta = crate::atoms::ask::nofollow_metadata(&locks).map_err(|e| e.to_string())?;
            if !locks_meta.is_dir() || locks_meta.file_type().is_symlink() {
                return Err(format!("capsule-locks-wrong-kind path={}", locks.display()));
            }
            let lock_profile = locks.join(&manifest.profile_id);
            let lock_profile_meta =
                crate::atoms::ask::nofollow_metadata(&lock_profile).map_err(|e| e.to_string())?;
            if !lock_profile_meta.is_dir() || lock_profile_meta.file_type().is_symlink() {
                return Err(format!(
                    "capsule-lock-tree-wrong-kind path={}",
                    lock_profile.display()
                ));
            }
        }
        (None, true) => {
            if crate::atoms::ask::nofollow_metadata(&capsule_dir.join("locks")).is_ok() {
                return Err("capsule-extra-lock-tree".to_string());
            }
        }
        (None, false) => return Err("capsule-locks-without-lock-tree".to_string()),
    }
    Ok(())
}

fn validate_harmonia_root(root: &Path) -> Result<(), String> {
    if !crate::atoms::ask::exists(&root.join("Cargo.toml")) || !crate::atoms::ask::is_dir(&root.join("profiles")) {
        return Err(format!("capsule-harmonia-root-rejected {}", root.display()));
    }
    Ok(())
}

pub(crate) fn installed_module_version(module_dir: &Path) -> Option<String> {
    let manifest_path = module_dir.join("manifest.json");
    let text = crate::atoms::ask::raw_text(&manifest_path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    value.get("version")?.as_str().map(ToOwned::to_owned)
}

fn first_missing_module_path(module_dir: &Path) -> Option<PathBuf> {
    if !crate::atoms::ask::exists(&module_dir.join("manifest.json")) {
        return Some(PathBuf::from("manifest.json"));
    }
    None
}

fn first_different_module_path(_module_dir: &Path, _expected: &str) -> Option<PathBuf> {
    Some(PathBuf::from("manifest.json"))
}

fn sorted_file_paths(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    if !crate::atoms::ask::exists(root) {
        return Ok(out);
    }
    collect_files(root, root, &mut out)?;
    out.sort_by(|a, b| rel_slash(a).cmp(&rel_slash(b)));
    Ok(out)
}

fn collect_files(root: &Path, current: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in
        crate::atoms::ask::read_dir(current).map_err(|e| format!("read-dir-failed {}: {e}", current.display()))?
    {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_dir() {
            collect_files(root, &path, out)?;
        } else if ft.is_file() {
            out.push(
                path.strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_path_buf(),
            );
        }
    }
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String, String> {
    let bytes = crate::atoms::ask::bytes(path).map_err(|e| format!("file-read-failed {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

fn copy_node_artifact(src: &Path, dst: &Path, key: &InvocationKey) -> Result<(), String> {
    let image = crate::tools::files::remove_dir_capture(src)?;
    if let Some(parent) = dst.parent() {
        envelope_run(
            "capsule-artifact-parent", key, false,
            || Ok(crate::atoms::ask::nofollow_metadata(parent).is_ok()),
            |present| {
                if *present {
                    DiffDecision::Empty
                } else {
                    DiffDecision::Different
                }
            },
            |authorization, _| crate::tools::files::make_dir(&authorization, *key, parent),
        )?;
    }
    let replace_compared = std::cell::Cell::new(false);
    envelope_run(
        "capsule-artifact-replace", key, true,
        || {
            let present = if replace_compared.get() {
                match crate::atoms::ask::nofollow_metadata(dst) {
                    Ok(_) => true,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(error) => return Err(error.to_string()),
                }
            } else {
                crate::atoms::ask::nofollow_metadata(dst).is_ok()
            };
            let matches = if replace_compared.get() {
                Some(if present {
                    let actual = crate::tools::files::remove_dir_capture(dst)?;
                    crate::tools::files::remove_dir_exact(&actual, &image)
                } else { false })
            } else { None };
            Ok((present, matches))
        },
        |(_, matches)| {
            if replace_compared.replace(true) && *matches == Some(true) {
                DiffDecision::Empty
            } else {
                DiffDecision::Different
            }
        },
        |authorization, _| {
            crate::tools::files::remove_dir_replace(&authorization, *key, dst, &image)
        },
    )?;
    Ok(())
}

fn copy_tree_artifact(src: &Path, dst: &Path, key: &InvocationKey) -> Result<(), String> {
    let metadata = crate::atoms::ask::nofollow_metadata(src)
        .map_err(|e| format!("capsule-artifact-source-stat-failed {}: {e}", src.display()))?;
    let source = if metadata.file_type().is_symlink() {
        crate::atoms::ask::canonicalize_path(src).map_err(|e| {
            format!(
                "capsule-artifact-source-resolve-failed {}: {e}",
                src.display()
            )
        })?
    } else {
        src.to_path_buf()
    };
    copy_node_artifact(&source, dst, key)
}

fn copy_tree_exact(
    src: &Path,
    dst: &Path,
    apply: bool,
    changes: &mut Vec<InstallChange>,
    module_id: Option<&str>,
    invocation: Option<&InvocationKey>,
) -> Result<(), String> {
    if !crate::atoms::ask::is_dir(src) {
        return Err(format!("copy-tree-source-missing {}", src.display()));
    }
    let source_image = crate::tools::files::remove_dir_capture(src)?;
    let source_paths = sorted_tree_paths(src)?;
    let target_image = if crate::atoms::ask::nofollow_metadata(dst).is_ok() {
        Some(crate::tools::files::remove_dir_capture(dst)?)
    } else {
        None
    };
    if target_image
        .as_ref()
        .is_some_and(|image| crate::tools::files::remove_dir_exact(image, &source_image))
    {
        return Ok(());
    }
    let target_paths = if target_image.as_ref().is_some_and(|image| {
        matches!(
            image.root.kind,
            crate::tools::files::RemoveDirKind::Directory
        )
    }) {
        sorted_tree_paths(dst)?
    } else if target_image.is_some() {
        vec![PathBuf::from(".")]
    } else {
        Vec::new()
    };
    let source_set: BTreeSet<String> = source_paths.iter().map(|p| rel_slash(p)).collect();
    for rel in target_paths
        .into_iter()
        .filter(|rel| !source_set.contains(&rel_slash(rel)))
    {
        changes.push(InstallChange {
            kind: "prune-tree-entry".into(),
            path: dst.join(&rel).display().to_string(),
            module_id: module_id.map(ToOwned::to_owned),
        });
    }
    for rel in source_paths {
        changes.push(InstallChange {
            kind: if crate::atoms::ask::nofollow_metadata(&dst.join(&rel)).is_ok() {
                "replace-tree-entry"
            } else {
                "create-tree-entry"
            }
            .into(),
            path: dst.join(&rel).display().to_string(),
            module_id: module_id.map(ToOwned::to_owned),
        });
    }
    if apply {
        let key = invocation.ok_or_else(|| "capsule-install-invocation-missing".to_string())?;
        envelope_run(
            "capsule-install-tree", key, false,
            || {
                if crate::atoms::ask::nofollow_metadata(dst).is_ok() {
                    Ok(Some(crate::tools::files::remove_dir_capture(dst)?))
                } else {
                    Ok(None)
                }
            },
            |current| {
                if current.as_ref().is_some_and(|image| {
                    crate::tools::files::remove_dir_exact(image, &source_image)
                }) {
                    DiffDecision::Empty
                } else {
                    DiffDecision::Different
                }
            },
            |authorization, _| {
                if target_image.is_none() {
                    crate::tools::files::make_dir(&authorization, *key, dst)?;
                }
                crate::tools::files::remove_dir_replace(&authorization, *key, dst, &source_image)
                    .map(|_| ())
            },
        )?;
    }
    Ok(())
}

fn sorted_tree_paths(root: &Path) -> Result<Vec<PathBuf>, String> {
    fn walk(root: &Path, current: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        for entry in crate::atoms::ask::read_dir(current).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            out.push(
                path.strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_path_buf(),
            );
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                walk(root, &path, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    out.sort_by(|a, b| rel_slash(a).cmp(&rel_slash(b)));
    Ok(out)
}

fn converge_exact_node(
    src: &Path,
    dst: &Path,
    apply: bool,
    changes: &mut Vec<InstallChange>,
    module_id: Option<&str>,
    invocation: Option<&InvocationKey>,
) -> Result<(), String> {
    let source_image = crate::tools::files::remove_dir_capture(src)?;
    let target_image = crate::atoms::ask::nofollow_metadata(dst)
        .ok()
        .map(|_| crate::tools::files::remove_dir_capture(dst))
        .transpose()?;
    if target_image
        .as_ref()
        .is_some_and(|image| crate::tools::files::remove_dir_exact(image, &source_image))
    {
        return Ok(());
    }
    changes.push(InstallChange {
        kind: if target_image.is_some() {
            "replace-exact-node"
        } else {
            "create-exact-node"
        }
        .into(),
        path: dst.display().to_string(),
        module_id: module_id.map(ToOwned::to_owned),
    });
    if apply {
        let key = invocation.ok_or_else(|| "capsule-install-invocation-missing".to_string())?;
        envelope_run(
            "capsule-install-exact-node", key, false,
            || {
                Ok(crate::atoms::ask::nofollow_metadata(dst)
                    .ok()
                    .map(|_| crate::tools::files::remove_dir_capture(dst))
                    .transpose()?)
            },
            |current| {
                if current.as_ref().is_some_and(|image| {
                    crate::tools::files::remove_dir_exact(image, &source_image)
                }) {
                    DiffDecision::Empty
                } else {
                    DiffDecision::Different
                }
            },
            |authorization, _| {
                if crate::atoms::ask::nofollow_metadata(dst).is_err() {
                    if let Some(parent) = dst.parent() {
                        crate::tools::files::make_dir(&authorization, *key, parent)?;
                    }
                    crate::tools::files::make_dir(&authorization, *key, dst)?;
                }
                crate::tools::files::remove_dir_replace(&authorization, *key, dst, &source_image)
                    .map(|_| ())
            },
        )?;
    }
    Ok(())
}

fn write_json_atomic<T: Serialize>(
    path: &Path,
    value: &T,
    key: &InvocationKey,
) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())? + "\n";
    write_bytes_atomic(path, text.as_bytes(), key)
}
fn write_manifest_json_atomic<T: Serialize>(
    path: &Path,
    value: &T,
    key: &InvocationKey,
) -> Result<(), String> {
    write_json_atomic(path, value, key)
}
fn write_receipt_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let value = serde_json::to_value(value).map_err(|e| e.to_string())?;
    attest::write_json_atomic(path, &value)
}

fn write_bytes_atomic(path: &Path, bytes: &[u8], key: &InvocationKey) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        envelope_run(
            "capsule-payload-parent", key, false,
            || Ok(crate::atoms::ask::nofollow_metadata(parent).is_ok()),
            |present| {
                if *present {
                    DiffDecision::Empty
                } else {
                    DiffDecision::Different
                }
            },
            |authorization, _| crate::tools::files::make_dir(&authorization, *key, parent),
        )?;
    }
    envelope_run(
        "capsule-payload-write", key, false,
        || Ok(crate::atoms::ask::bytes(path).ok().as_deref() == Some(bytes)),
        |same| {
            if *same {
                DiffDecision::Empty
            } else {
                DiffDecision::Different
            }
        },
        |authorization, _| {
            crate::tools::files::file_write(
                &authorization,
                *key,
                path,
                bytes,
                crate::tools::files::FileWriteOptions {
                    write_bytes: true,
                    mode: None,
                    uid: None,
                    gid: None,
                    backup_to: None,
                },
            )
            .map(|_| ())
        },
    )?;
    Ok(())
}

fn rel_slash(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}
