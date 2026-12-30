use crate::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MoltMode {
    Copy,
    Symlink,
}

impl MoltMode {
    pub(crate) fn parse(value: Option<String>) -> Result<Self, String> {
        match value.as_deref().unwrap_or("copy") {
            "copy" => Ok(Self::Copy),
            "symlink" | "link" => Ok(Self::Symlink),
            other => Err(format!("molt-mode-unsupported-{other}")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Symlink => "symlink",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum MoltSourceKind {
    EngineSource,
    StandingProfile,
}

impl MoltSourceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::EngineSource => "engine-source",
            Self::StandingProfile => "standing-profile",
        }
    }

    fn ref_name(self) -> &'static str {
        match self {
            Self::EngineSource => "molt",
            Self::StandingProfile => "standing-profile",
        }
    }
}

#[derive(Debug, Serialize)]
struct MoltArtifact {
    kind: &'static str,
    source: String,
    output: String,
    mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_text: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replaced_kind: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct MoltReceipt {
    schema: &'static str,
    ok: bool,
    profile_id: String,
    identity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    extends: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    union_module_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    excluded_module_ids: Option<Vec<String>>,
    harmonia_root: String,
    source_kind: &'static str,
    source_profile_path: String,
    output_dir: String,
    mode: &'static str,
    artifacts: Vec<MoltArtifact>,
    refreshed_modules: Vec<String>,
    untouched_modules: Vec<String>,
    pruned_modules: Vec<String>,
    pruned_paths: Vec<String>,
    subscription_path: String,
    subscription_modules: Vec<SubscriptionModuleStatus>,
    subscription_updated: bool,
    first_missing_signal: &'static str,
}

pub(crate) fn molt(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    mode: MoltMode,
) -> Result<(), String> {
    molt_at_subscription_path(
        harmonia_root,
        profile_id,
        output_dir,
        receipt_dir,
        &subscription_path(),
        mode,
    )
}

pub(crate) fn molt_at_subscription_path(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    subscription_path: &Path,
    mode: MoltMode,
) -> Result<(), String> {
    molt_at_subscription_path_for_modules(
        harmonia_root,
        profile_id,
        output_dir,
        receipt_dir,
        subscription_path,
        mode,
        &BTreeSet::new(),
    )
}

pub(crate) fn molt_at_subscription_path_for_modules(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    subscription_path: &Path,
    mode: MoltMode,
    forced_modules: &BTreeSet<String>,
) -> Result<(), String> {
    molt_from_source_kind(
        harmonia_root,
        profile_id,
        output_dir,
        receipt_dir,
        subscription_path,
        mode,
        forced_modules,
        MoltSourceKind::EngineSource,
    ).map(|receipt| print_molt_receipt(&receipt, receipt_dir))
}

pub(crate) fn molt_value(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    mode: MoltMode,
) -> Result<serde_json::Value, String> {
    let receipt = molt_from_source_kind(
        harmonia_root, profile_id, output_dir, receipt_dir, &subscription_path(), mode,
        &BTreeSet::new(), MoltSourceKind::EngineSource,
    )?;
    serde_json::to_value(receipt).map_err(|error| error.to_string())
}

pub(crate) fn molt_standing_profile_at_subscription_path(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    subscription_path: &Path,
    mode: MoltMode,
) -> Result<(), String> {
    molt_standing_profile_at_subscription_path_for_modules(
        harmonia_root,
        profile_id,
        output_dir,
        receipt_dir,
        subscription_path,
        mode,
        &BTreeSet::new(),
    )
}

pub(crate) fn molt_standing_profile_at_subscription_path_for_modules(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    subscription_path: &Path,
    mode: MoltMode,
    forced_modules: &BTreeSet<String>,
) -> Result<(), String> {
    molt_from_source_kind(
        harmonia_root,
        profile_id,
        output_dir,
        receipt_dir,
        subscription_path,
        mode,
        forced_modules,
        MoltSourceKind::StandingProfile,
    ).map(|receipt| print_molt_receipt(&receipt, receipt_dir))
}

fn molt_from_source_kind(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    subscription_path: &Path,
    mode: MoltMode,
    forced_modules: &BTreeSet<String>,
    source_kind: MoltSourceKind,
) -> Result<MoltReceipt, String> {
    let key = crate::invocation_face::mint(&["molt".into(), "--apply".into()])
        .0
        .ok_or_else(|| "molt-invocation-key-missing".to_string())?;
    let mut link_rollback_journal = Vec::new();
    let result = molt_from_source_kind_inner(
        harmonia_root,
        profile_id,
        output_dir,
        receipt_dir,
        subscription_path,
        mode,
        forced_modules,
        source_kind,
        &key,
        &mut link_rollback_journal,
    );
    match result {
        Ok(receipt) => Ok(receipt),
        Err(error) => match rollback_link_exports(&key, &link_rollback_journal) {
            Ok(()) => Err(error),
            Err(rollback) => Err(format!("{error}; link-rollback-failed {rollback}")),
        },
    }
}

fn molt_from_source_kind_inner(
    harmonia_root: &Path,
    profile_id: &str,
    output_dir: &Path,
    receipt_dir: &Path,
    subscription_path: &Path,
    mode: MoltMode,
    forced_modules: &BTreeSet<String>,
    source_kind: MoltSourceKind,
    key: &crate::tools::files::InvocationKey,
    link_rollback_journal: &mut Vec<LinkExportRollback>,
) -> Result<MoltReceipt, String> {
    let artifact_head = match source_kind {
        MoltSourceKind::EngineSource => {
            let head = super::read_artifact_content_head(harmonia_root)?;
            if head.is_some() {
                for directory in ["profiles", "shared"] {
                    if !crate::atoms::ask::nofollow_metadata(&harmonia_root.join(directory))
                        .is_ok_and(|metadata| metadata.is_dir()) {
                        return Err(format!("molt-content-root-rejected missing={directory} root={}", harmonia_root.display()));
                    }
                }
            } else {
                validate_harmonia_config_root(harmonia_root)?;
            }
            head
        }
        MoltSourceKind::StandingProfile => {
            validate_standing_profile_root(harmonia_root, profile_id)?;
            None
        }
    };
    let profile_path = harmonia_root
        .join("profiles")
        .join(profile_id)
        .join("index.json");
    let profile = load_profile(&profile_path)
        .map_err(|e| format!("molt-profile-read-failed {}: {e}", profile_path.display()))?;
    if profile.id != profile_id {
        return Err(format!(
            "molt-profile-id-mismatch expected={} got={}",
            profile_id, profile.id
        ));
    }
    let module_root = harmonia_root
        .join("profiles")
        .join(&profile.id)
        .join("modules");
    let extension = super::profile_extends(&module_root)?;
    let excluded_module_ids = super::profile_excludes(&module_root)?;

    let subscription_modules = profile
        .modules
        .iter()
        .map(|id| {
            let module_root = harmonia_root
                .join("profiles")
                .join(&profile.id)
                .join("modules");
            let module_dir = super::resolve_module_dir(&module_root, id)?;
            Ok(SubscriptionModuleUpdate {
                id: id.clone(),
                version: installed_module_version(&module_dir)
                    .unwrap_or_else(|| "unknown".to_string()),
                tree_sha256: staging_tree_sha256(&module_dir)?,
                received_at_run_id: run_id_from_stamp(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let subscription_statuses =
        diff_subscription_modules(&subscription_path, &subscription_modules)?
            .into_iter()
            .map(|mut status| {
                // Ordinary molt is version-pinned. A same-version capsule is current
                // for subscription purposes; the installed tree is compared separately
                // by StageProfile and may trigger a targeted lawful refresh.
                if status.record_version.as_deref() == Some(status.capsule_version.as_str()) {
                    status.status = "current".to_string();
                }
                status
            })
            .collect::<Vec<_>>();
    let mut artifacts = Vec::new();
    let mut refreshed_modules = Vec::new();
    let mut pruned_paths = Vec::new();
    let mut untouched_modules = Vec::new();
    let same_standing_profile = matches!(source_kind, MoltSourceKind::StandingProfile)
        && profile_path == output_dir.join("index.json");
    if !same_standing_profile {
        export_one(
            key,
            &profile_path,
            &output_dir.join("index.json"),
            "profile-index",
            mode,
            &mut artifacts,
            link_rollback_journal,
        )?;
    }
    if let Some(base_id) = extension.as_deref().filter(|_| mode == MoltMode::Copy && !same_standing_profile) {
        let index_path = output_dir.join("index.json");
        let materialized = super::materialize_union_index(
            &index_path, &profile, base_id, excluded_module_ids.as_deref(),
            matches!(source_kind, MoltSourceKind::EngineSource),
        )?;
        let bytes = serde_json::to_vec_pretty(&materialized).map_err(|error| error.to_string())?;
        super::capsule::envelope_run(
            "molt-materialize-profile-union-index", key, false,
            || Ok(crate::atoms::ask::bytes(&index_path).ok().as_deref() == Some(bytes.as_slice())),
            |same| {
                if *same {
                    crate::tools::comparison::DiffDecision::Empty
                } else {
                    crate::tools::comparison::DiffDecision::Different
                }
            },
            |authorization, _| {
                crate::tools::files::file_write(
                    &authorization,
                    *key,
                    &index_path,
                    &bytes,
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
    }

    for module in &profile.modules {
        let module_root = harmonia_root
            .join("profiles")
            .join(&profile.id)
            .join("modules");
        let module_dir = super::resolve_module_dir(&module_root, module)?;
        let shared = super::module_uses_shared_seat(&module_root, &module_dir);
        let shadow = output_dir
            .join("profiles")
            .join(&profile.id)
            .join("modules")
            .join(module);
        if shared {
            if crate::tools::files::remove_tree(key, &shadow)? {
                pruned_paths.push(shadow.display().to_string());
            }
        }
        let manifest = module_dir.join("manifest.json");
        let module_output_dir = output_dir.join("modules").join(module);
        let output_is_replaceable = match crate::atoms::ask::nofollow_metadata(&module_output_dir) {
            Ok(metadata) if metadata.file_type().is_symlink() || metadata.is_file() => true,
            Ok(metadata) if metadata.is_dir() => false,
            Ok(_) => {
                return Err(format!(
                    "molt-output-kind-collision {}",
                    module_output_dir.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.to_string()),
        };
        let source_tree_sha256 = staging_tree_sha256(&module_dir)?;
        let installed_clean = !forced_modules.contains(module)
            && !output_is_replaceable
            && crate::atoms::ask::is_dir(&module_output_dir)
            && {
                let installed_tree_sha256 =
                    if mode == MoltMode::Symlink && !source_tree_has_symlink(&module_dir)? {
                        crate::atoms::tree_hash::content_tree_sha256(&module_output_dir)?
                    } else {
                        staging_tree_sha256(&module_output_dir)?
                    };
                installed_tree_sha256 == source_tree_sha256
            };
        if installed_clean {
            untouched_modules.push(module.clone());
            continue;
        }
        refreshed_modules.push(module.clone());
        if output_is_replaceable {
            replace_export_directory_entry(
                key,
                &module_dir,
                &module_output_dir,
                mode,
                &mut artifacts,
                link_rollback_journal,
            )?;
        }
        if mode == MoltMode::Copy && forced_modules.contains(module) {
            // A replaced file/link root already has a journaled directory postimage.
            super::capsule::envelope_run(
                "molt-forced-module-root-replace", key, false,
                || Ok(crate::atoms::ask::nofollow_metadata(&module_output_dir).is_ok()),
                |present| {
                    if *present && !output_is_replaceable {
                        crate::tools::comparison::DiffDecision::Different
                    } else {
                        crate::tools::comparison::DiffDecision::Empty
                    }
                },
                |authorization, _| {
                    crate::tools::files::remove_dir_authorized(
                        &authorization,
                        *key,
                        &module_output_dir,
                    )
                    .and_then(|_| verify_absent(&module_output_dir))
                },
            )?;
            export_tree(
                key,
                &module_dir,
                &module_output_dir,
                "module-forced-root",
                None,
                mode,
                &mut artifacts,
                &mut pruned_paths,
                link_rollback_journal,
            )?;
            continue;
        }
        if !output_is_replaceable && ensure_dir(key, &module_dir, &module_output_dir)? {
            artifacts.push(MoltArtifact {
                kind: "export-directory",
                source: module_dir.display().to_string(),
                output: module_output_dir.display().to_string(),
                mode: mode.as_str(),
                link_text: None,
                replaced_kind: None,
            });
        }
        if crate::atoms::ask::exists(&manifest) && is_ladder_manifest(&manifest) {
            let ladder = load_ladder_manifest(&manifest)?;
            export_one(
                key,
                &manifest,
                &module_output_dir.join("manifest.json"),
                "module-ladder-manifest",
                mode,
                &mut artifacts,
                link_rollback_journal,
            )?;
            let files_source = ladder.files_root.as_deref().map(|root| module_dir.join(root));
            for root in declared_source_roots(&ladder)? {
                // A nested root needs its enclosing directories, not their other
                // contents. Require each path component to be a real directory.
                let mut prefix = PathBuf::new();
                for component in root.components() {
                    prefix.push(component.as_os_str());
                    let source = module_dir.join(&prefix);
                    let metadata = crate::atoms::ask::nofollow_metadata(&source)
                        .map_err(|error| format!("molt-source-root {}: {error}", source.display()))?;
                    if !metadata.is_dir() {
                        return Err(format!("molt-source-root-not-directory {}", source.display()));
                    }
                    if prefix != root {
                        ensure_dir(key, &source, &module_output_dir.join(&prefix))?;
                    }
                }
                export_tree(
                    key,
                    &module_dir.join(&root),
                    &module_output_dir.join(&root),
                    "module-ladder-source-root",
                    files_source.as_deref(),
                    mode,
                    &mut artifacts,
                    &mut pruned_paths,
                    link_rollback_journal,
                )?;
            }
            if let (Some(files_root), Some(files_source)) =
                (ladder.files_root.as_deref(), files_source.as_deref())
            {
                export_tree(
                    key,
                    files_source,
                    &module_output_dir.join(files_root),
                    "module-ladder-files-root",
                    None,
                    mode,
                    &mut artifacts,
                    &mut pruned_paths,
                    link_rollback_journal,
                )?;
            }
            export_module_sibling_files(
                key,
                &module_dir,
                &module_output_dir,
                ladder.files_root.as_deref(),
                mode,
                "manifest.json",
                true,
                &mut artifacts,
                link_rollback_journal,
            )?;
        } else {
            return Err(format!(
                "molt-module-manifest-missing {}",
                module_dir.display()
            ));
        }
    }

    let lock_path = harmonia_root
        .join("locks")
        .join(&profile.id)
        .join("pinned-artifacts.json");
    if crate::atoms::ask::exists(&lock_path) {
        export_one(
            key,
            &lock_path,
            &output_dir.join("locks").join("pinned-artifacts.json"),
            "profile-lock",
            mode,
            &mut artifacts,
            link_rollback_journal,
        )?;
    }

    let output_module_root = output_dir.join("modules");
    let pruned_modules = prune_retired_module_dirs(key, &output_module_root, &profile.modules)?;

    let lane = preserve_existing_lane_or_default(&subscription_path);
    let ref_name = match source_kind {
        MoltSourceKind::EngineSource => if let Some(head) = artifact_head {
            head
        } else {
            let head = crate::atoms::ask::pull_repo::source_head(harmonia_root, "owner");
            if !head.ok {
                return Err(format!("molt-source-head-failed {}", head.stderr));
            }
            let head = head.stdout.trim().to_string();
            if head.is_empty() {
                return Err("molt-source-head-empty".to_string());
            }
            head
        },
        MoltSourceKind::StandingProfile => source_kind.ref_name().to_string(),
    };
    update_subscription_record_with_invocation(
        &subscription_path,
        SubscriptionUpdate {
            lane,
            source: format!("harmonia:profile:{}", profile.id),
            ref_name,
            selected_profile: profile.id.clone(),
            engine_version_received: VERSION.to_string(),
            modules: subscription_modules,
        },
        key,
    )?;

    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    let receipt = MoltReceipt {
        schema: "harmonia.molt.v1",
        ok: true,
        profile_id: profile.id.clone(),
        identity: profile.identity.clone(),
        extends: extension.clone(),
        base_profile_id: extension.clone(),
        union_module_count: extension.as_ref().map(|_| profile.modules.len()),
        excluded_module_ids: excluded_module_ids.clone(),
        harmonia_root: harmonia_root.display().to_string(),
        source_kind: source_kind.as_str(),
        source_profile_path: profile_path
            .parent()
            .ok_or_else(|| "molt-profile-parent-missing".to_string())?
            .display()
            .to_string(),
        output_dir: output_dir.display().to_string(),
        mode: mode.as_str(),
        artifacts,
        refreshed_modules,
        untouched_modules,
        pruned_modules,
        pruned_paths,
        subscription_path: subscription_path.display().to_string(),
        subscription_modules: subscription_statuses,
        subscription_updated: true,
        first_missing_signal: "molt-none",
    };
    let receipt_text = serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?;
    crate::atoms::attest::write_json_atomic(
        &receipt_dir.join("molt.json"),
        &serde_json::from_str(&receipt_text).map_err(|e| e.to_string())?,
    )?;
    Ok(receipt)
}

fn print_molt_receipt(receipt: &MoltReceipt, receipt_dir: &Path) {
    println!("schema=harmonia.molt.v1");
    hyalos::forward_receipt(
        "schema=harmonia.molt.v1",
        &format!("schema=harmonia.molt.v1 ok={}", true),
        Some(serde_json::json!({"schema": "harmonia.molt.v1", "ok": true})),
        Some(true),
            None,
);
    println!("ok=true");
    println!("profile_id={}", receipt.profile_id);
    println!("identity={}", receipt.identity);
    if let Some(base_id) = receipt.extends.as_deref() {
        println!("extends={base_id}");
        println!("base_profile_id={base_id}");
        println!("union_module_count={}", receipt.union_module_count.expect("extended profile count"));
    }
    if let Some(module_ids) = receipt.excluded_module_ids.as_ref() {
        println!("excluded_module_ids={}", module_ids.join(","));
    }
    println!("artifact_count={}", receipt.artifacts.len());
    println!("refreshed_modules={}", receipt.refreshed_modules.join(","));
    println!("untouched_modules={}", receipt.untouched_modules.join(","));
    println!("pruned_count={}", receipt.pruned_paths.len());
    println!("pruned_module_count={}", receipt.pruned_modules.len());
    println!("pruned_modules={}", receipt.pruned_modules.join(","));
    println!("output_dir={}", receipt.output_dir);
    println!("receipt_dir={}", receipt_dir.display());
    println!("subscription_path={}", receipt.subscription_path);
    println!("subscription_updated={}", receipt.subscription_updated);
    println!("first_missing_signal=molt-none");
}


/// Hash staged nodes without resolving symlinks. Regular nodes retain the
/// shared content/mode identity; links contribute their kind and raw text.
pub(crate) fn staging_tree_sha256(path: &Path) -> Result<String, String> {
    let image = crate::tools::files::remove_dir_capture(path)?;
    fn hash_node(chain: &mut Sha256, node: &crate::atoms::r#do::remove_dir::Node) {
        use crate::atoms::r#do::remove_dir::Kind;
        hash_staging_bytes(chain, &node.relative);
        chain.update([match &node.kind {
            Kind::Directory => 0,
            Kind::File => 1,
            Kind::Symlink => 2,
        }]);
        hash_staging_bytes(chain, &node.bytes);
        hash_staging_bytes(chain, &node.link);
        chain.update(node.mode.to_le_bytes());
        chain.update((node.children.len() as u64).to_le_bytes());
        for child in &node.children {
            hash_node(chain, child);
        }
    }
    let mut chain = Sha256::new();
    hash_node(&mut chain, &image.root);
    Ok(format!("{:x}", chain.finalize()))
}

fn hash_staging_bytes(chain: &mut Sha256, bytes: &[u8]) {
    chain.update((bytes.len() as u64).to_le_bytes());
    chain.update(bytes);
}

fn prune_retired_module_dirs(
    key: &crate::tools::files::InvocationKey,
    output_module_root: &Path,
    declared_modules: &[String],
) -> Result<Vec<String>, String> {
    let root_metadata = match crate::atoms::ask::nofollow_metadata(output_module_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
    };
    if !root_metadata.is_dir() || root_metadata.file_type().is_symlink() {
        return Ok(Vec::new());
    }

    let declared_modules: BTreeSet<&str> = declared_modules.iter().map(String::as_str).collect();
    let mut pruned_modules = Vec::new();
    for entry in crate::atoms::ask::read_dir(output_module_root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let file_type = entry.file_type().map_err(|e| e.to_string())?;
        let module_name = entry.file_name().to_string_lossy().into_owned();
        let module_path = entry.path();
        if !file_type.is_dir()
            || file_type.is_symlink()
            || declared_modules.contains(module_name.as_str())
            || !is_staged_module_dir(&module_path)?
        {
            continue;
        }
        let _restoration_testimony = crate::tools::files::remove_dir_capture(&module_path)?;
        super::capsule::envelope_run(
            "molt-retired-tree-remove", key, false,
            || Ok(crate::atoms::ask::nofollow_metadata(&module_path).is_ok()),
            |present| {
                if *present {
                    crate::tools::comparison::DiffDecision::Different
                } else {
                    crate::tools::comparison::DiffDecision::Empty
                }
            },
            |authorization, _| crate::tools::files::remove_dir(&authorization, *key, &module_path),
        )?;
        pruned_modules.push(module_name);
    }
    Ok(pruned_modules)
}

fn is_staged_module_dir(path: &Path) -> Result<bool, String> {
    for metadata_path in [path.join("manifest.json")] {
        match crate::atoms::ask::nofollow_metadata(&metadata_path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                return Ok(true)
            }
            Ok(_) | Err(_) => {}
        }
    }
    Ok(false)
}

fn validate_harmonia_config_root(harmonia_root: &Path) -> Result<(), String> {
    if !crate::atoms::ask::exists(&harmonia_root.join("Cargo.toml")) {
        return Err(format!(
            "molt-harmonia-root-rejected missing=Cargo.toml root={}",
            harmonia_root.display()
        ));
    }
    if !crate::atoms::ask::is_dir(&harmonia_root.join("src/tools")) {
        return Err(format!(
            "molt-harmonia-root-rejected missing=src/tools root={}",
            harmonia_root.display()
        ));
    }
    if !crate::atoms::ask::is_dir(&harmonia_root.join("profiles")) {
        return Err(format!(
            "molt-harmonia-root-rejected missing=profiles root={}",
            harmonia_root.display()
        ));
    }
    Ok(())
}

fn validate_standing_profile_root(harmonia_root: &Path, profile_id: &str) -> Result<(), String> {
    let profile_dir = harmonia_root.join("profiles").join(profile_id);
    let profile_index = profile_dir.join("index.json");
    if !crate::atoms::ask::is_dir(&profile_dir) {
        return Err(format!(
            "molt-standing-profile-root-rejected missing=profile-directory path={}",
            profile_dir.display()
        ));
    }
    if !crate::atoms::ask::metadata(&profile_index).is_ok_and(|metadata| metadata.is_file()) {
        return Err(format!(
            "molt-standing-profile-root-rejected missing=profile-index path={}",
            profile_index.display()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MetadataTail {
    mode: u32,
    uid: u32,
    gid: u32,
    no_follow: bool,
}

impl super::capsule::StageObservation for Option<(bool, MetadataTail)> {
    fn stage_observation(&self) -> serde_json::Value {
        match self {
            Some((is_dir, tail)) => serde_json::json!({"directory": is_dir, "mode": tail.mode,
                "uid": tail.uid, "gid": tail.gid, "no_follow": tail.no_follow}),
            None => serde_json::Value::Null,
        }
    }
}

const DECLARED_NO_FOLLOW: bool = true;

fn metadata_tail(path: &Path) -> Result<MetadataTail, String> {
    let m = crate::atoms::ask::nofollow_metadata(path)
        .map_err(|e| format!("molt-metadata-tail-missing {}: {e}", path.display()))?;
    let no_follow = DECLARED_NO_FOLLOW;
    Ok(MetadataTail {
        mode: m.mode() & 0o7777,
        uid: m.uid(),
        gid: m.gid(),
        no_follow,
    })
}

#[derive(Debug, Clone)]
struct ExportPreimage {
    image: crate::tools::files::RemoveDirImage,
}

/// `Pending` is journaled before removal; `Absent` is owned only once the
/// comparison-authorized replacement act has begun.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExportPostimage {
    Pending,
    Absent,
    Symlink { link_text: PathBuf },
    Directory { dev: u64, ino: u64 },
}

#[derive(Debug, Clone)]
struct LinkExportRollback {
    output: PathBuf,
    postimage: ExportPostimage,
    preimage: Option<ExportPreimage>,
}

fn capture_export_preimage(
    output: &Path,
    metadata: Option<&fs::Metadata>,
) -> Result<Option<ExportPreimage>, String> {
    if metadata.is_none() {
        return Ok(None);
    }
    Ok(Some(ExportPreimage {
        image: crate::tools::files::remove_dir_capture(output)?,
    }))
}

fn export_preimage_is_current(path: &Path, preimage: Option<&ExportPreimage>) -> Result<bool, String> {
    match (crate::atoms::ask::nofollow_metadata(path), preimage) {
        (Err(error), None) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        (Err(error), Some(_)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        (Err(error), _) => Err(error.to_string()),
        (Ok(_), None) => Ok(false),
        (Ok(_), Some(preimage)) => {
            let current = crate::tools::files::remove_dir_capture(path)?;
            Ok(crate::tools::files::remove_dir_exact(&current, &preimage.image))
        }
    }
}

fn restore_export_preimage(
    authorization: &crate::tools::files::ActionAuthorization,
    key: &crate::tools::files::InvocationKey,
    output: &Path,
    preimage: Option<&ExportPreimage>,
) -> Result<(), String> {
    if export_preimage_is_current(output, preimage)? {
        return Ok(());
    }
    if let Some(preimage) = preimage {
        crate::tools::files::remove_dir_replace(authorization, *key, output, &preimage.image)?;
    } else {
        match crate::atoms::ask::nofollow_metadata(output) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.to_string()),
            Ok(metadata) if metadata.file_type().is_symlink() => {
                crate::tools::files::remove_dir_authorized(authorization, *key, output)?;
            }
            Ok(metadata) if metadata.is_file() => {
                crate::tools::files::remove_file(authorization, *key, output)?;
            }
            Ok(metadata) if metadata.is_dir() => {
                crate::tools::files::remove_dir_authorized(authorization, *key, output)?;
            }
            Ok(_) => return Err(format!("molt-export-unexpected-postimage-kind {}", output.display())),
        }
    }
    if export_preimage_is_current(output, preimage)? {
        Ok(())
    } else {
        Err("molt-export-preimage-mismatch".into())
    }
}

fn restore_export_preimage_guarded(
    authorization: &crate::tools::files::ActionAuthorization,
    key: &crate::tools::files::InvocationKey,
    output: &Path,
    postimage: &ExportPostimage,
    preimage: Option<&ExportPreimage>,
) -> Result<(), String> {
    if export_preimage_is_current(output, preimage)? {
        return Ok(());
    }
    if !export_postimage_is_current(output, postimage)? {
        return Err(format!(
            "molt-export-postimage-changed {}",
            output.display()
        ));
    }
    restore_export_preimage(authorization, key, output, preimage)
}

fn rollback_link_exports(
    key: &crate::tools::files::InvocationKey,
    journal: &[LinkExportRollback],
) -> Result<(), String> {
    let mut failures = Vec::new();
    for entry in journal.iter().rev() {
        let output = entry.output.clone();
        let postimage = entry.postimage.clone();
        let preimage = entry.preimage.clone();
        let operation = match &postimage {
            ExportPostimage::Directory { .. } => "molt-export-directory-rollback",
            ExportPostimage::Pending
            | ExportPostimage::Absent
            | ExportPostimage::Symlink { .. } => "molt-export-symlink-rollback",
        };
        let result = super::capsule::envelope_run(
            operation, key, false,
            || {
                Ok((
                    export_preimage_is_current(&output, preimage.as_ref())?,
                    export_postimage_is_current(&output, &postimage)?,
                ))
            },
            |(is_preimage, is_postimage)| {
                if !*is_preimage && *is_postimage {
                    crate::tools::comparison::DiffDecision::Different
                } else {
                    crate::tools::comparison::DiffDecision::Empty
                }
            },
            |authorization, _| {
                restore_export_preimage_guarded(
                    &authorization,
                    key,
                    &output,
                    &postimage,
                    preimage.as_ref(),
                )
            },
        );
        match result {
            Err(error) => failures.push(format!("{}: {error}", entry.output.display())),
            Ok(_) => match export_preimage_is_current(&entry.output, entry.preimage.as_ref()) {
                Ok(true) => {}
                Ok(false) => failures.push(format!(
                    "{}: molt-export-preimage-mismatch",
                    entry.output.display()
                )),
                Err(error) => failures.push(format!("{}: {error}", entry.output.display())),
            },
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn ensure_tail_can_converge(desired: &MetadataTail, path: &Path) -> Result<(), String> {
    if crate::atoms::os::effective_uid() != 0
        && (desired.uid != crate::atoms::os::effective_uid() || desired.gid != crate::atoms::os::effective_gid())
    {
        return Err(format!("molt-owner-cannot-converge {}", path.display()));
    }
    Ok(())
}

fn converge_file_tail(
    authorization: &crate::tools::files::ActionAuthorization,
    key: &crate::tools::files::InvocationKey,
    path: &Path,
    desired: MetadataTail,
) -> Result<(), String> {
    crate::tools::files::change_mode(
        authorization,
        *key,
        &crate::tools::files::ChangeModePlan {
            path: path.to_path_buf(),
            mode: Some(desired.mode),
            no_follow: desired.no_follow,
        },
    )?;
    crate::tools::files::change_owner(
        authorization,
        *key,
        &crate::tools::files::ChangeOwnerPlan {
            path: path.to_path_buf(),
            uid: Some(desired.uid),
            gid: Some(desired.gid),
            no_follow: desired.no_follow,
        },
    )
}

fn verify_absent(path: &Path) -> Result<(), String> {
    match crate::atoms::ask::nofollow_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
        Ok(_) => Err("target-remains".into()),
    }
}

fn transactional_export_failure(
    authorization: &crate::tools::files::ActionAuthorization,
    key: &crate::tools::files::InvocationKey,
    output: &Path,
    preimage: Option<&ExportPreimage>,
    error: String,
) -> String {
    match restore_export_preimage(authorization, key, output, preimage) {
        Ok(()) => error,
        Err(restoration) => format!("{error}; restoration-failed {restoration}"),
    }
}

fn converge_link_tail(
    authorization: &crate::tools::files::ActionAuthorization,
    key: &crate::tools::files::InvocationKey,
    path: &Path,
    desired: MetadataTail,
) -> Result<(), String> {
    if desired.uid != crate::atoms::os::effective_uid() || desired.gid != crate::atoms::os::effective_gid() {
        return Err(format!(
            "molt-export-link-tail-cannot-converge {}",
            path.display()
        ));
    }
    crate::tools::files::change_owner(
        authorization,
        *key,
        &crate::tools::files::ChangeOwnerPlan {
            path: path.to_path_buf(),
            uid: Some(desired.uid),
            gid: Some(desired.gid),
            no_follow: true,
        },
    )
}

fn transactional_link_failure(
    authorization: &crate::tools::files::ActionAuthorization,
    key: &crate::tools::files::InvocationKey,
    output: &Path,
    preimage: Option<&ExportPreimage>,
    error: String,
) -> String {
    match restore_export_preimage(authorization, key, output, preimage) {
        Ok(()) => error,
        Err(restoration) => format!("{error}; restoration-failed {restoration}"),
    }
}

fn export_link_text_is_current(output: &Path, link_text: &Path) -> Result<bool, String> {
    match crate::atoms::ask::nofollow_metadata(output) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let current = crate::atoms::ask::read_link(output).map_err(|error| error.to_string())?;
            Ok(current.as_os_str().as_bytes() == link_text.as_os_str().as_bytes())
        }
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

fn export_postimage_is_current(
    output: &Path,
    postimage: &ExportPostimage,
) -> Result<bool, String> {
    match postimage {
        ExportPostimage::Pending => Ok(false),
        ExportPostimage::Absent => match crate::atoms::ask::nofollow_metadata(output) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error.to_string()),
            Ok(_) => Ok(false),
        },
        ExportPostimage::Symlink { link_text } => {
            export_link_text_is_current(output, link_text)
        }
        ExportPostimage::Directory { dev, ino } => match crate::atoms::ask::nofollow_metadata(output) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.dev() == *dev
                    && metadata.ino() == *ino =>
            {
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.to_string()),
        },
    }
}

fn export_link_image(link_text: &Path) -> crate::tools::files::RemoveDirImage {
    use crate::atoms::r#do::remove_dir::{Image, Kind, Node, Xattrs};

    Image {
        root: Node {
            relative: Vec::new(),
            kind: Kind::Symlink,
            bytes: Vec::new(),
            link: link_text
                .to_path_buf()
                .into_os_string()
                .into_encoded_bytes(),
            mode: 0o777,
            uid: crate::atoms::os::effective_uid(),
            gid: crate::atoms::os::effective_gid(),
            xattrs: Xattrs {
                supported: false,
                values: Vec::new(),
            },
            children: Vec::new(),
        },
    }
}

fn rollback_one_link_export(
    key: &crate::tools::files::InvocationKey,
    output: &Path,
    link_text: &Path,
    preimage: Option<ExportPreimage>,
    error: String,
) -> String {
    let entry = LinkExportRollback {
        output: output.to_path_buf(),
        postimage: ExportPostimage::Symlink {
            link_text: link_text.to_path_buf(),
        },
        preimage,
    };
    match rollback_link_exports(key, &[entry]) {
        Ok(()) => error,
        Err(rollback) => format!("{error}; restoration-failed {rollback}"),
    }
}

fn export_source_symlink(
    key: &crate::tools::files::InvocationKey,
    source: &Path,
    output: &Path,
    mode: MoltMode,
    artifacts: &mut Vec<MoltArtifact>,
    link_rollback_journal: &mut Vec<LinkExportRollback>,
) -> Result<(), String> {
    let link_text = crate::atoms::ask::read_link(source).map_err(|error| error.to_string())?;
    let source_observed = source.to_path_buf();
    let output_observed = output.to_path_buf();
    let link_observed = link_text.clone();
    let mut replacement: Option<(Option<ExportPreimage>, &'static str)> = None;
    let comparison = super::capsule::envelope_run(
        "molt-export-symlink", key, false,
        || export_is_current(&source_observed, &output_observed, mode),
        |same| {
            if *same {
                crate::tools::comparison::DiffDecision::Empty
            } else {
                crate::tools::comparison::DiffDecision::Different
            }
        },
        |authorization, _| {
            let output_meta = match crate::atoms::ask::nofollow_metadata(&output_observed) {
                Ok(metadata) => Some(metadata),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.to_string()),
            };
            let replaced_kind = match output_meta.as_ref() {
                None => "absent",
                Some(metadata) if metadata.file_type().is_symlink() => "symlink",
                Some(metadata) if metadata.is_file() => "file",
                Some(metadata) if metadata.is_dir() => "directory",
                Some(_) => {
                    return Err(format!(
                        "molt-output-kind-collision {}",
                        output_observed.display()
                    ));
                }
            };
            let preimage = capture_export_preimage(&output_observed, output_meta.as_ref())?;
            let parent = output_observed.parent().ok_or_else(|| {
                format!("molt-output-parent-missing {}", output_observed.display())
            })?;
            let source_parent = source_observed.parent().ok_or_else(|| {
                format!("molt-source-parent-missing {}", source_observed.display())
            })?;
            if ensure_dir(key, source_parent, parent)? {
                artifacts.push(MoltArtifact {
                    kind: "export-directory",
                    source: source_parent.display().to_string(),
                    output: parent.display().to_string(),
                    mode: mode.as_str(),
                    link_text: None,
                    replaced_kind: None,
                });
            }
            let replacement_image = export_link_image(&link_observed);
            let result = crate::tools::files::remove_dir_replace(
                &authorization,
                *key,
                &output_observed,
                &replacement_image,
            )
            .and_then(|_| {
                if export_link_text_is_current(&output_observed, &link_observed)? {
                    Ok(())
                } else {
                    Err(format!(
                        "molt-export-postimage-mismatch {}",
                        output_observed.display()
                    ))
                }
            });
            if let Err(error) = result {
                return Err(transactional_link_failure(
                    &authorization,
                    key,
                    &output_observed,
                    preimage.as_ref(),
                    error,
                ));
            }
            replacement.replace((preimage, replaced_kind));
            Ok(())
        },
    );
    let comparison = match comparison {
        Ok(comparison) => comparison,
        Err(error) => {
            if let Some((preimage, _)) = replacement.take() {
                return Err(rollback_one_link_export(
                    key,
                    &output_observed,
                    &link_observed,
                    preimage,
                    error,
                ));
            }
            return Err(error);
        }
    };
    if !matches!(
        comparison,
        crate::tools::comparison::ComparisonRun::Moved { .. }
    ) {
        return Ok(());
    }
    let (preimage, replaced_kind) = replacement
        .take()
        .ok_or_else(|| "molt-export-symlink-preimage-missing".to_string())?;
    link_rollback_journal.push(LinkExportRollback {
        output: output_observed.clone(),
        postimage: ExportPostimage::Symlink {
            link_text: link_observed.clone(),
        },
        preimage,
    });
    artifacts.push(MoltArtifact {
        kind: "export-symlink",
        source: source.display().to_string(),
        output: output.display().to_string(),
        mode: mode.as_str(),
        link_text: Some(link_text),
        replaced_kind: Some(replaced_kind),
    });
    Ok(())
}

fn export_one(
    key: &crate::tools::files::InvocationKey,
    source: &Path,
    output: &Path,
    kind: &'static str,
    mode: MoltMode,
    artifacts: &mut Vec<MoltArtifact>,
    link_rollback_journal: &mut Vec<LinkExportRollback>,
) -> Result<(), String> {
    let source_metadata = crate::atoms::ask::nofollow_metadata(source).map_err(|error| error.to_string())?;
    if source_metadata.file_type().is_symlink() {
        return export_source_symlink(key, source, output, mode, artifacts, link_rollback_journal);
    }

    let source_observed = source.to_path_buf();
    let output_observed = output.to_path_buf();
    let mut replaced_link_preimage: Option<Option<ExportPreimage>> = None;
    let comparison = super::capsule::envelope_run(
        "molt-export", key, false,
        || export_is_current(&source_observed, &output_observed, mode),
        |same| {
            if *same {
                crate::tools::comparison::DiffDecision::Empty
            } else {
                crate::tools::comparison::DiffDecision::Different
            }
        },
        |authorization, _| {
            let source_tail = metadata_tail(source)?;
            let output_meta = crate::atoms::ask::nofollow_metadata(output).ok();
            if let Some(meta) = &output_meta {
                let permitted = match mode {
                    MoltMode::Copy => meta.is_file() && !meta.file_type().is_symlink(),
                    MoltMode::Symlink => meta.file_type().is_symlink(),
                };
                if !permitted {
                    return Err(format!("molt-output-kind-collision {}", output.display()));
                }
            }
            ensure_tail_can_converge(&source_tail, output)?;
            if mode == MoltMode::Symlink
                && (source_tail.uid != crate::atoms::os::effective_uid()
                    || source_tail.gid != crate::atoms::os::effective_gid())
            {
                return Err(format!(
                    "molt-export-link-tail-cannot-converge {}",
                    output.display()
                ));
            }
            let preimage = capture_export_preimage(output, output_meta.as_ref())?;
            let parent = output
                .parent()
                .ok_or_else(|| format!("molt-output-parent-missing {}", output.display()))?;
            let source_parent = source
                .parent()
                .ok_or_else(|| format!("molt-source-parent-missing {}", source.display()))?;
            if ensure_dir(key, source_parent, parent)? {
                artifacts.push(MoltArtifact {
                    kind: "export-directory",
                    source: source_parent.display().to_string(),
                    output: parent.display().to_string(),
                    mode: mode.as_str(),
                    link_text: None,
                    replaced_kind: None,
                });
            }
            let source_path = source.to_path_buf();
            let output_path = output.to_path_buf();
            let result = match mode {
                MoltMode::Copy => {
                    let result = crate::tools::files::copy_file(
                        &authorization,
                        *key,
                        &crate::tools::files::CopyFilePlan {
                            source: source_path.clone(),
                            target: output_path.clone(),
                            mode: None,
                            uid: None,
                            gid: None,
                            no_follow: source_tail.no_follow,
                        },
                    )
                    .and_then(|_| converge_file_tail(&authorization, key, output, source_tail))
                    .and_then(|_| {
                        if export_is_current(&source_path, &output_path, MoltMode::Copy)? {
                            Ok(())
                        } else {
                            Err(format!(
                                "molt-export-postimage-mismatch {}",
                                output_path.display()
                            ))
                        }
                    });
                    result.map_err(|error| {
                        transactional_export_failure(
                            &authorization,
                            key,
                            output,
                            preimage.as_ref(),
                            error,
                        )
                    })
                }
                MoltMode::Symlink => {
                    let result = (|| {
                        if crate::atoms::ask::nofollow_metadata(&output_path).is_ok() {
                            crate::tools::files::remove_file(
                                &authorization,
                                *key,
                                &output_path,
                            )?;
                        }
                        crate::tools::files::make_link(
                            &authorization,
                            key,
                            &source_path,
                            &output_path,
                        )?;
                        converge_link_tail(&authorization, key, &output_path, source_tail)?;
                        if export_is_current(&source_path, &output_path, MoltMode::Symlink)? {
                            Ok(())
                        } else {
                            Err(format!(
                                "molt-export-postimage-mismatch {}",
                                output_path.display()
                            ))
                        }
                    })();
                    result.map_err(|error| {
                        transactional_link_failure(
                            &authorization,
                            key,
                            output,
                            preimage.as_ref(),
                            error,
                        )
                    })
                }
            };
            result?;
            if mode == MoltMode::Symlink {
                replaced_link_preimage.replace(preimage);
            }
            Ok(())
        },
    );
    let comparison = match comparison {
        Ok(comparison) => comparison,
        Err(error) => {
            if let Some(preimage) = replaced_link_preimage.take() {
                return Err(rollback_one_link_export(
                    key,
                    &output_observed,
                    &source_observed,
                    preimage,
                    error,
                ));
            }
            return Err(error);
        }
    };
    if !matches!(
        comparison,
        crate::tools::comparison::ComparisonRun::Moved { .. }
    ) {
        return Ok(());
    }
    if mode == MoltMode::Symlink {
        let preimage = replaced_link_preimage
            .take()
            .ok_or_else(|| "molt-export-symlink-preimage-missing".to_string())?;
        link_rollback_journal.push(LinkExportRollback {
            output: output_observed.clone(),
            postimage: ExportPostimage::Symlink {
                link_text: source_observed.clone(),
            },
            preimage,
        });
    }
    artifacts.push(MoltArtifact {
        kind,
        source: source.display().to_string(),
        output: output.display().to_string(),
        mode: mode.as_str(),
        link_text: None,
        replaced_kind: None,
    });
    Ok(())
}

fn ensure_dir(
    key: &crate::tools::files::InvocationKey,
    source: &Path,
    path: &Path,
) -> Result<bool, String> {
    let desired = metadata_tail(source)?;
    let path = path.to_path_buf();
    let run = super::capsule::envelope_run(
        "molt-ensure-dir", key, false,
        || {
            Ok(match crate::atoms::ask::nofollow_metadata(&path) {
                Ok(metadata) => Some((
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    metadata_tail(&path)?,
                )),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.to_string()),
            })
        },
        |observed| {
            if observed
                .as_ref()
                .is_some_and(|(is_dir, tail)| *is_dir && *tail == desired)
            {
                crate::tools::comparison::DiffDecision::Empty
            } else {
                crate::tools::comparison::DiffDecision::Different
            }
        },
        |authorization, observed| {
            if let Some((is_dir, before)) = observed {
                if !is_dir {
                    return Err(format!("molt-output-kind-collision {}", path.display()));
                }
                ensure_tail_can_converge(&desired, &path)?;
                let result = apply_dir_tail(&authorization, key, &path, desired)
                    .and_then(|_| verify_dir_tail(&path, desired));
                return result.map_err(|error| {
                    let rollback = apply_dir_tail(&authorization, key, &path, *before)
                        .and_then(|_| verify_dir_tail(&path, *before));
                    match rollback {
                        Ok(()) => error,
                        Err(rollback) => format!("{error}; restoration-failed {rollback}"),
                    }
                });
            }
            ensure_tail_can_converge(&desired, &path)?;
            let result = crate::tools::files::make_dir(&authorization, *key, &path)
                .and_then(|_| apply_dir_tail(&authorization, key, &path, desired))
                .and_then(|_| verify_dir_tail(&path, desired));
            result.map_err(|error| {
                let rollback = crate::tools::files::remove_dir(&authorization, *key, &path)
                    .and_then(|_| verify_absent(&path));
                match rollback {
                    Ok(()) => error,
                    Err(rollback) => format!("{error}; restoration-failed {rollback}"),
                }
            })
        },
    )?;
    Ok(matches!(
        run,
        crate::tools::comparison::ComparisonRun::Moved { .. }
    ))
}

fn verify_dir_tail(path: &Path, desired: MetadataTail) -> Result<(), String> {
    let metadata = crate::atoms::ask::nofollow_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("directory-postimage-kind-mismatch".into());
    }
    if metadata_tail(path)? != desired {
        return Err("directory-postimage-metadata-mismatch".into());
    }
    Ok(())
}

fn apply_dir_tail(
    authorization: &crate::tools::files::ActionAuthorization,
    key: &crate::tools::files::InvocationKey,
    path: &Path,
    desired: MetadataTail,
) -> Result<(), String> {
    crate::tools::files::change_mode(
        authorization,
        *key,
        &crate::tools::files::ChangeModePlan {
            path: path.to_path_buf(),
            mode: Some(desired.mode),
            no_follow: true,
        },
    )?;
    crate::tools::files::change_owner(
        authorization,
        *key,
        &crate::tools::files::ChangeOwnerPlan {
            path: path.to_path_buf(),
            uid: Some(desired.uid),
            gid: Some(desired.gid),
            no_follow: true,
        },
    )
}

fn replace_export_directory_entry(
    key: &crate::tools::files::InvocationKey,
    source_root: &Path,
    output_root: &Path,
    mode: MoltMode,
    artifacts: &mut Vec<MoltArtifact>,
    link_rollback_journal: &mut Vec<LinkExportRollback>,
) -> Result<(), String> {
    let desired = metadata_tail(source_root)?;
    ensure_tail_can_converge(&desired, output_root)?;
    let output_metadata = crate::atoms::ask::nofollow_metadata(output_root).map_err(|error| {
        format!(
            "molt-export-output-observe-failed {}: {error}",
            output_root.display()
        )
    })?;
    let replaced_kind = if output_metadata.file_type().is_symlink() {
        "symlink"
    } else if output_metadata.is_file() {
        "file"
    } else {
        return Err(format!(
            "molt-output-kind-collision {}",
            output_root.display()
        ));
    };
    let preimage = capture_export_preimage(output_root, Some(&output_metadata))?
        .ok_or_else(|| "molt-export-preimage-missing".to_string())?;
    use crate::atoms::r#do::remove_dir::Kind;
    let captured_kind_matches = matches!(
        (&preimage.image.root.kind, replaced_kind),
        (Kind::Symlink, "symlink") | (Kind::File, "file")
    );
    if !captured_kind_matches {
        return Err(format!(
            "molt-export-preimage-changed {}",
            output_root.display()
        ));
    }
    let output_observed = output_root.to_path_buf();
    let source_observed = source_root.to_path_buf();
    let journal_index = link_rollback_journal.len();
    link_rollback_journal.push(LinkExportRollback {
        output: output_observed.clone(),
        postimage: ExportPostimage::Pending,
        preimage: Some(preimage.clone()),
    });

    let comparison = super::capsule::envelope_run(
        "molt-export-directory-replace", key, false,
        || export_preimage_is_current(&output_observed, Some(&preimage)),
        |is_preimage| {
            if *is_preimage {
                crate::tools::comparison::DiffDecision::Different
            } else {
                crate::tools::comparison::DiffDecision::Empty
            }
        },
        |authorization, _| {
            if !export_preimage_is_current(&output_observed, Some(&preimage))? {
                return Err(format!(
                    "molt-export-preimage-changed {}",
                    output_observed.display()
                ));
            }
            link_rollback_journal[journal_index].postimage = ExportPostimage::Absent;
            let act = (|| {
                crate::tools::files::remove_dir_authorized(
                    &authorization,
                    *key,
                    &output_observed,
                )?;
                verify_absent(&output_observed)?;
                crate::tools::files::make_dir_new(key, &output_observed, |dev, ino| {
                    link_rollback_journal[journal_index].postimage = ExportPostimage::Directory { dev, ino };
                })?;
                apply_dir_tail(&authorization, key, &output_observed, desired)?;
                verify_dir_tail(&output_observed, desired)
            })();
            if let Err(error) = act {
                let postimage = link_rollback_journal[journal_index].postimage.clone();
                return match restore_export_preimage_guarded(
                    &authorization,
                    key,
                    &output_observed,
                    &postimage,
                    Some(&preimage),
                ) {
                    Ok(()) => Err(error),
                    Err(restoration) => Err(format!(
                        "{error}; restoration-failed {restoration}"
                    )),
                };
            }
            Ok(())
        },
    )?;
    if !matches!(
        comparison,
        crate::tools::comparison::ComparisonRun::Moved { .. }
    ) {
        return Err(format!(
            "molt-export-directory-preimage-changed {}",
            output_observed.display()
        ));
    }
    let postimage = &link_rollback_journal[journal_index].postimage;
    if !matches!(postimage, ExportPostimage::Directory { .. })
        || !export_postimage_is_current(&output_observed, postimage)?
    {
        return Err(format!(
            "molt-export-directory-postimage-mismatch {}",
            output_observed.display()
        ));
    }
    artifacts.push(MoltArtifact {
        kind: "export-directory",
        source: source_observed.display().to_string(),
        output: output_observed.display().to_string(),
        mode: mode.as_str(),
        link_text: None,
        replaced_kind: Some(replaced_kind),
    });
    Ok(())
}

fn export_is_current(source: &Path, output: &Path, mode: MoltMode) -> Result<bool, String> {
    let output_metadata = match crate::atoms::ask::nofollow_metadata(output) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.to_string()),
    };
    let source_metadata = crate::atoms::ask::nofollow_metadata(source).map_err(|e| e.to_string())?;
    if source_metadata.file_type().is_symlink() {
        let link_text = crate::atoms::ask::read_link(source).map_err(|e| e.to_string())?;
        return export_link_text_is_current(output, &link_text);
    }
    match mode {
        MoltMode::Copy => {
            if !output_metadata.is_file() || output_metadata.file_type().is_symlink() {
                return Ok(false);
            }
            if file_mode(&source_metadata) != file_mode(&output_metadata)
                || source_metadata.uid() != output_metadata.uid()
                || source_metadata.gid() != output_metadata.gid()
            {
                return Ok(false);
            }
            Ok(crate::atoms::ask::bytes(source).map_err(|e| e.to_string())?
                == crate::atoms::ask::bytes(output).map_err(|e| e.to_string())?)
        }
        MoltMode::Symlink => {
            if !output_metadata.file_type().is_symlink()
                || crate::atoms::ask::read_link(output).map_err(|e| e.to_string())? != source
            {
                return Ok(false);
            }
            let tail = metadata_tail(output)?;
            Ok(tail.mode == 0o777
                && tail.uid == crate::atoms::os::effective_uid()
                && tail.gid == crate::atoms::os::effective_gid())
        }
    }
}

#[cfg(unix)]
fn file_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn file_mode(_metadata: &fs::Metadata) -> u32 {
    0
}

fn export_module_sibling_files(
    key: &crate::tools::files::InvocationKey,
    module_dir: &Path,
    module_output_dir: &Path,
    files_root: Option<&str>,
    mode: MoltMode,
    primary_metadata: &str,
    export_regular_files: bool,
    artifacts: &mut Vec<MoltArtifact>,
    link_rollback_journal: &mut Vec<LinkExportRollback>,
) -> Result<(), String> {
    for entry in crate::atoms::ask::read_dir(module_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name_text = name.to_string_lossy();
        if name_text == primary_metadata || files_root == Some(name_text.as_ref()) {
            continue;
        }
        let source = entry.path();
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if name_text == "sidecar.json" && kind.is_file() {
            continue;
        }
        if kind.is_symlink() || (export_regular_files && kind.is_file()) {
            export_one(
                key,
                &source,
                &module_output_dir.join(&name),
                "module-ladder-sibling-file",
                mode,
                artifacts,
                link_rollback_journal,
            )?;
        }
    }
    Ok(())
}

fn declared_source_roots(
    ladder: &crate::tools::ladder::LadderManifest,
) -> Result<Vec<PathBuf>, String> {
    let mut roots = BTreeSet::new();
    for step in &ladder.ladder {
        let Some(source_root) = step.args.get("source_root") else {
            continue;
        };
        let args = BTreeMap::from([("source_root".to_owned(), source_root.clone())]);
        let resolved = crate::tools::routine::resolve_args(&args, &ladder.constants)?;
        let root = resolved["source_root"]
            .as_str()
            .ok_or_else(|| format!("molt-source-root-not-string {}", step.step_id))?;
        let path = Path::new(root);
        if path.is_absolute() {
            continue;
        }
        if root.contains('\0') || path.components().any(|part| part == Component::ParentDir) {
            return Err(format!("molt-source-root-invalid {}", step.step_id));
        }
        let path: PathBuf = path
            .components()
            .filter_map(|part| match part {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect();
        if path.as_os_str().is_empty() {
            return Err(format!("molt-source-root-invalid {}", step.step_id));
        }
        if !ladder.files_root.as_deref().is_some_and(|files_root| path.starts_with(files_root)) {
            roots.insert(path);
        }
    }
    Ok(roots
        .iter()
        .filter(|root| !root.ancestors().skip(1).any(|parent| roots.contains(parent)))
        .cloned()
        .collect())
}

fn export_tree(
    key: &crate::tools::files::InvocationKey,
    source_root: &Path,
    output_root: &Path,
    kind: &'static str,
    excluded_source: Option<&Path>,
    mode: MoltMode,
    artifacts: &mut Vec<MoltArtifact>,
    pruned_paths: &mut Vec<String>,
    link_rollback_journal: &mut Vec<LinkExportRollback>,
) -> Result<(), String> {
    let source_metadata = match crate::atoms::ask::nofollow_metadata(source_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("molt-files-root-missing {}", source_root.display()));
        }
        Err(error) => return Err(error.to_string()),
    };
    if source_metadata.file_type().is_symlink() {
        return export_one(
            key,
            source_root,
            output_root,
            kind,
            mode,
            artifacts,
            link_rollback_journal,
        );
    }
    if !source_metadata.is_dir() {
        return Err(format!("molt-files-root-missing {}", source_root.display()));
    }
    let output_is_replaceable = match crate::atoms::ask::nofollow_metadata(output_root) {
        Ok(metadata) => metadata.file_type().is_symlink() || metadata.is_file(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    if output_is_replaceable {
        replace_export_directory_entry(
            key,
            source_root,
            output_root,
            mode,
            artifacts,
            link_rollback_journal,
        )?;
    } else if ensure_dir(key, source_root, output_root)? {
        artifacts.push(MoltArtifact {
            kind: "export-directory",
            source: source_root.display().to_string(),
            output: output_root.display().to_string(),
            mode: mode.as_str(),
            link_text: None,
            replaced_kind: None,
        });
    }
    prune_deleted_tree_paths(key, source_root, output_root, mode, pruned_paths)?;
    for entry in crate::atoms::ask::read_dir(source_root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let source = entry.path();
        // A declared ancestor can carry other content, but files_root has its
        // own export and must not be visited by this walk.
        if excluded_source == Some(source.as_path()) {
            continue;
        }
        let output = output_root.join(entry.file_name());
        let metadata = crate::atoms::ask::nofollow_metadata(&source).map_err(|error| error.to_string())?;
        if metadata.file_type().is_symlink() {
            export_one(
                key,
                &source,
                &output,
                kind,
                mode,
                artifacts,
                link_rollback_journal,
            )?;
        } else if metadata.is_dir() {
            export_tree(
                key,
                &source,
                &output,
                kind,
                excluded_source,
                mode,
                artifacts,
                pruned_paths,
                link_rollback_journal,
            )?;
        } else {
            export_one(
                key,
                &source,
                &output,
                kind,
                mode,
                artifacts,
                link_rollback_journal,
            )?;
        }
    }
    Ok(())
}

fn source_tree_has_symlink(root: &Path) -> Result<bool, String> {
    fn node_has_symlink(node: &crate::atoms::r#do::remove_dir::Node) -> bool {
        use crate::atoms::r#do::remove_dir::Kind;
        matches!(&node.kind, &Kind::Symlink) || node.children.iter().any(node_has_symlink)
    }

    let image = crate::tools::files::remove_dir_capture(root)?;
    Ok(node_has_symlink(&image.root))
}

fn prune_deleted_tree_paths(
    key: &crate::tools::files::InvocationKey,
    source_root: &Path,
    output_root: &Path,
    mode: MoltMode,
    pruned_paths: &mut Vec<String>,
) -> Result<(), String> {
    let output_metadata = match crate::atoms::ask::nofollow_metadata(output_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    if !output_metadata.is_dir() || output_metadata.file_type().is_symlink() {
        return Ok(());
    }

    let source_files = relative_files(source_root)?;
    let mut source_symlinks = BTreeSet::new();
    let mut source_regular_files = BTreeSet::new();
    for rel in &source_files {
        let metadata =
            crate::atoms::ask::nofollow_metadata(&source_root.join(rel)).map_err(|e| e.to_string())?;
        if metadata.file_type().is_symlink() {
            source_symlinks.insert(rel.clone());
        } else if metadata.is_file() {
            source_regular_files.insert(rel.clone());
        }
    }
    let output_files = relative_files(output_root)?;
    let mut stale_paths: BTreeSet<PathBuf> =
        output_files.difference(&source_files).cloned().collect();
    if mode == MoltMode::Copy {
        for rel in output_files.intersection(&source_regular_files) {
            let output_metadata =
                crate::atoms::ask::nofollow_metadata(&output_root.join(rel)).map_err(|e| e.to_string())?;
            if output_metadata.file_type().is_symlink() {
                stale_paths.insert(rel.clone());
            }
        }
    }
    for rel in &stale_paths {
        if rel
            .ancestors()
            .any(|parent| source_symlinks.contains(parent))
        {
            continue;
        }
        let path = output_root.join(rel);
        super::capsule::envelope_run(
            "molt-stale-file-remove", key, false,
            || match crate::atoms::ask::nofollow_metadata(&path) {
                Ok(_) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error.to_string()),
            },
            |present| {
                if *present {
                    crate::tools::comparison::DiffDecision::Different
                } else {
                    crate::tools::comparison::DiffDecision::Empty
                }
            },
            |authorization, _| {
                let metadata = crate::atoms::ask::nofollow_metadata(&path).map_err(|error| error.to_string())?;
                if metadata.file_type().is_symlink() {
                    let restoration_testimony = crate::tools::files::remove_dir_capture(&path)?;
                    crate::tools::files::remove_dir_authorized(&authorization, *key, &path)?;
                    let _restoration_testimony_root = restoration_testimony.root.relative.len();
                    Ok(())
                } else {
                    crate::tools::files::remove_file(&authorization, *key, &path)
                }
            },
        )?;
        verify_absent(&path)?;
        pruned_paths.push(path.display().to_string());
    }
    prune_empty_dirs(key, output_root, &source_symlinks)?;
    Ok(())
}

fn relative_files(root: &Path) -> Result<BTreeSet<PathBuf>, String> {
    fn collect(root: &Path, current: &Path, files: &mut BTreeSet<PathBuf>) -> Result<(), String> {
        for entry in crate::atoms::ask::read_dir(current).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| e.to_string())?;
            if file_type.is_symlink() {
                files.insert(
                    path.strip_prefix(root)
                        .map_err(|e| e.to_string())?
                        .to_path_buf(),
                );
            } else if file_type.is_dir() {
                collect(root, &path, files)?;
            } else {
                files.insert(
                    path.strip_prefix(root)
                        .map_err(|e| e.to_string())?
                        .to_path_buf(),
                );
            }
        }
        Ok(())
    }

    let mut files = BTreeSet::new();
    collect(root, root, &mut files)?;
    Ok(files)
}

fn prune_empty_dirs(
    key: &crate::tools::files::InvocationKey,
    root: &Path,
    protected_leaves: &BTreeSet<PathBuf>,
) -> Result<bool, String> {
    fn visit(
        key: &crate::tools::files::InvocationKey,
        root: &Path,
        current: &Path,
        protected_leaves: &BTreeSet<PathBuf>,
    ) -> Result<bool, String> {
        let mut empty = true;
        for entry in crate::atoms::ask::read_dir(current).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| e.to_string())?;
            if file_type.is_symlink() {
                empty = false;
                continue;
            }
            if file_type.is_dir() {
                let relative = path.strip_prefix(root).map_err(|e| e.to_string())?;
                if protected_leaves.contains(relative) {
                    empty = false;
                    continue;
                }
                if visit(key, root, &path, protected_leaves)? {
                    let restoration_testimony = crate::tools::files::remove_dir_capture(&path)?;
                    super::capsule::envelope_run(
                        "molt-empty-dir-remove", key, false,
                        || Ok(crate::atoms::ask::nofollow_metadata(&path).is_ok()),
                        |present| {
                            if *present {
                                crate::tools::comparison::DiffDecision::Different
                            } else {
                                crate::tools::comparison::DiffDecision::Empty
                            }
                        },
                        |authorization, _| {
                            crate::tools::files::remove_dir(&authorization, *key, &path)
                        },
                    )?;
                    let _restoration_testimony_root = restoration_testimony.root.relative.len();
                    if crate::atoms::ask::nofollow_metadata(&path).is_ok() {
                        return Err(format!(
                            "molt-empty-dir-postimage-present {}",
                            path.display()
                        ));
                    }
                } else {
                    empty = false;
                }
            } else {
                empty = false;
            }
        }
        Ok(empty)
    }

    visit(key, root, root, protected_leaves)
}
