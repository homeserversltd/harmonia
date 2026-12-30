use super::catalog::{config_score, substantive_line_count, RECOGNITION_FLOOR};
use crate::interactables::{self, DriftSummary, Interactable};
use crate::tools::files::{FileConvergenceOutcome, FileConvergenceRequest};
use crate::tools::ladder::{LadderManifest, ValidatedStep};
use crate::bands::HaltedSteps;
use crate::module_dispatch::ModuleExecution;
use crate::{LoadedModule, Profile, ProfileProjection};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn run_stale_interactables_epilogue(
    profile: &Profile,
    projection: &ProfileProjection,
    disabled_modules: &BTreeSet<String>,
    states: &mut BTreeMap<String, ModuleExecution>,
    halted_modules: &BTreeSet<String>,
    halted_steps: &HaltedSteps,
    propose_result: Result<(), String>,
) -> Result<(), String> {
    let is_held = |result: &ModuleExecution| result.placements.iter().any(|p| p.get("tool").and_then(serde_json::Value::as_str) == Some("hold-seat") && p.get("status").and_then(serde_json::Value::as_str) == Some("held"));
    let observed_modules = states.iter()
        .filter(|(id, result)| result.ok && !is_held(result) && !halted_modules.contains(*id))
        .map(|(id, _)| id.clone()).collect();
    let eligible_modules = states.iter()
        .filter(|(id, result)| propose_result.is_ok() && result.ok && !is_held(result) && result.operation_count > 0
            && !halted_modules.contains(*id)
            && !disabled_modules.contains(*id)
            && !projection.authority_excluded.contains(*id)
            && projection.modules.contains_key(*id)
            && !halted_steps.keys().any(|(module, _)| module == *id))
        .map(|(id, _)| id.clone()).collect();
    let prune_result = crate::bands::config_propose::prune_stale_interactables(
        profile, &observed_modules, &eligible_modules, projection,
    );
    propose_result?;
    for (module, id) in prune_result? {
        if let Some(result) = states.get_mut(&module) {
            result.placements.push(serde_json::json!({
                "step_id":"prune-stale-interactables", "tool":"interactables",
                "band":"ConfigPropose", "module":module, "id":id,
                "status":"retired", "reason":"target-undeclared", "ok":true, "changed":true
            }));
        }
    }
    Ok(())
}

pub(crate) struct ConfigActiveLaneGuard { _guard: crate::receipts::ConfigActiveLaneGuard }

impl ConfigActiveLaneGuard {
    pub(crate) fn enter(lane: Option<&str>) -> Self {
        Self { _guard: crate::receipts::ConfigActiveLaneGuard::enter(lane) }
    }
}

/// A lowered file child belongs to its source ladder step, not to its generated name.
/// Keep that identity only for this routine call and restore it on every return.
pub(crate) struct ConfigSourceStepGuard { _guard: crate::receipts::ConfigSourceStepGuard }

impl ConfigSourceStepGuard {
    pub(crate) fn enter(step_id: &str) -> Self {
        Self { _guard: crate::receipts::ConfigSourceStepGuard::enter(step_id) }
    }
}

pub(crate) fn reset_config_state_recognitions() {
    crate::receipts::reset_config_state_recognitions();
}

pub(crate) fn take_config_state_recognitions() -> BTreeMap<String, Value> {
    crate::receipts::take_config_state_recognitions()
}

/// A key-level offer was observed by this invocation. Keep its identity for
/// pruning, never its private preimage in the public config-surface reply.
pub(crate) fn remember_config_proposal(id: &str) {
    crate::receipts::with_config_state_recognitions(|state| {
        state.entry(id.to_owned()).or_insert(Value::Null);
    });
}

fn stamp() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".into())
}
pub(crate) use crate::atoms::os::iso8601_now;
enum ConfigAncestor {
    Generated,
    Unnamed,
    Named { oid: String, bytes: Vec<u8> },
}

fn config_history_module(manifest: &LadderManifest) -> Option<(PathBuf, PathBuf)> {
    let profile_index = manifest.selected_profile_index.as_ref()?;
    let profile = profile_index.parent()?.file_name()?.to_str()?;
    let root = crate::bands::renew_self::engine_source_root().canonicalize().ok()?;
    let module = crate::bands::stage_profile::source_module_path(&root, profile, &manifest.id).ok()?.canonicalize().ok()?;
    if !module.starts_with(&root) { return None; }
    Some((root, module))
}

fn config_history_path(manifest: &LadderManifest, source: &Path, target: &Path, reference: &[u8]) -> Option<(PathBuf, PathBuf)> {
    let (root, module) = config_history_module(manifest)?;
    let path = if let Ok(relative) = source.strip_prefix(&manifest.base_dir) {
        crate::atoms::files::validate_relative_path(relative).ok()?;
        module.join(relative)
    } else {
        let files_root = manifest.files_root.as_ref()?;
        let relative = target.strip_prefix("/").ok()?;
        crate::atoms::files::validate_relative_path(relative).ok()?;
        module.join(files_root).join(relative)
    };
    if crate::atoms::ask::bytes(&path).ok()?.as_slice() != reference { return None; }
    let relative = path.strip_prefix(&root).ok()?.to_path_buf();
    crate::atoms::files::validate_relative_path(&relative).ok()?;
    Some((root, relative))
}

use crate::atoms::ask::{git_oid, history_blob_at, history_git};

fn config_reference_changed_at(
    manifest: &LadderManifest,
    source: &Path,
    target: &Path,
    reference: &[u8],
) -> Option<String> {
    let (root, relative) = config_history_path(manifest, source, target, reference).or_else(|| {
        let (root, module) = config_history_module(manifest)?;
        if !module.is_dir() { return None; }
        let relative = module.strip_prefix(&root).ok()?.to_path_buf();
        crate::atoms::files::validate_relative_path(&relative).ok()?;
        Some((root, relative))
    })?;
    crate::atoms::ask::history_changed_at(&root, &relative)
}

struct ConfigAssessment {
    score: f64,
    nearest_reference: String,
    nearest_ref_sha: String,
    upstream_oid: Option<String>,
    ancestor: ConfigAncestor,
}

fn assess_config(
    manifest: &LadderManifest, source: &Path, target: &Path,
    live: &[u8], reference: &[u8], prior_head: Option<&str>, compiled: bool,
) -> Result<ConfigAssessment, String> {
    let reference_sha = format!("{:x}", Sha256::digest(reference));
    let source_is_tracked_candidate = source.starts_with(&manifest.base_dir)
        || manifest.files_root.as_ref().and_then(|root| target.strip_prefix("/").ok()
            .map(|relative| manifest.base_dir.join(root).join(relative)))
            .and_then(|path| crate::atoms::ask::bytes(&path).ok()).is_some_and(|bytes| bytes == reference);
    let mut decision = ConfigAssessment {
        score: config_score(target, live, reference),
        nearest_reference: format!("sha256:{reference_sha}"),
        nearest_ref_sha: reference_sha,
        upstream_oid: None,
        ancestor: if compiled || !source_is_tracked_candidate { ConfigAncestor::Generated } else { ConfigAncestor::Unnamed },
    };
    let history = config_history_path(manifest, source, target, reference).and_then(|(root, path)| {
        // A source directory sitting inside some other repository is not a
        // published Git history for this path.
        if !root.join(".git").exists() { return None; }
        let head = git_oid(&history_git(&root, &["rev-parse", "--verify", "HEAD"], None).ok()?)?;
        let (oid, bytes) = history_blob_at(&root, &head, &path)?;
        (bytes == reference).then_some((root, path, oid))
    });
    let Some((root, path, upstream_oid)) = history else { return Ok(decision); };
    decision.upstream_oid = Some(upstream_oid.clone());
    if live == reference { return Ok(decision); }
    if !compiled { decision.ancestor = ConfigAncestor::Unnamed; }
    let skip_stubs = substantive_line_count(reference) >= 10;
    let comparable = |bytes: &[u8]| !skip_stubs || substantive_line_count(bytes) >= 3;
    let floor = RECOGNITION_FLOOR;
    let mut historical = crate::atoms::ask::history_known_good_blobs(&root, &path, &upstream_oid)?;
    let recorded = crate::ledger::config_ancestor(target, &manifest.id)?
        .and_then(|oid| git_oid(oid.as_bytes()));
    // A recorded upstream remains usable when it has fallen out of the walk,
    // or when a shallow body retained its Git object but lost the old commits.
    if let Some(oid) = &recorded {
        if !historical.iter().any(|(candidate, _)| candidate == oid) {
            if let Ok(bytes) = history_git(&root, &["cat-file", "blob", oid], None) {
                historical.push((oid.clone(), bytes));
            }
        }
    }
    if let Some((oid, bytes)) = prior_head.and_then(|head| history_blob_at(&root, head, &path)) {
        if oid != upstream_oid && !historical.iter().any(|(candidate, _)| candidate == &oid) {
            historical.push((oid, bytes));
        }
    }
    historical.retain(|(_, bytes)| comparable(bytes));
    let candidates: Vec<_> = historical.iter().map(|(oid, bytes)| interactables::RecognitionCandidate {
        reference_id: oid, bytes,
    }).collect();
    let nearest = interactables::recognize_against_known_goods(target, live, &candidates);
    if decision.score < floor {
        if let Some(nearest) = nearest.as_ref().filter(|best| best.score > decision.score) {
            if let Some((oid, bytes)) = historical.iter().find(|(oid, _)| oid == &nearest.reference_id) {
                decision.score = nearest.score;
                decision.nearest_reference = format!("git:{oid}");
                decision.nearest_ref_sha = format!("{:x}", Sha256::digest(bytes));
            }
        }
    }
    if decision.score < floor || compiled { return Ok(decision); }

    let live_oid = git_oid(&history_git(&root, &["hash-object", "--stdin"], Some(live))?)
        .ok_or("config-history-live-id-invalid")?;
    if comparable(live) {
        if let Some((oid, bytes)) = crate::atoms::ask::history_find_blob(&root, &path, &live_oid, live)? {
            decision.ancestor = ConfigAncestor::Named { oid, bytes };
            return Ok(decision);
        }
    }
    if let Some(nearest) = nearest.filter(|best| best.score >= floor) {
        // Equal evidence must not move an already named base to another blob.
        let selected = historical.iter().find(|(oid, bytes)| recorded.as_ref() == Some(oid)
            && config_score(target, live, bytes) == nearest.score)
            .map(|(oid, _)| oid.as_str()).unwrap_or(&nearest.reference_id);
        if let Some((oid, bytes)) = historical.iter().find(|(oid, _)| oid == selected) {
            decision.ancestor = ConfigAncestor::Named { oid: oid.clone(), bytes: bytes.clone() };
        }
    }
    Ok(decision)
}

pub(crate) fn config_offer_eligible(manifest: &LadderManifest, source: &Path, target: &Path) -> Result<bool, String> {
    let reference = read_regular_file_no_follow(source, "config-check-source")?;
    config_offer_eligible_bytes(manifest, source, target, &reference)
}

pub(crate) fn config_offer_eligible_bytes(manifest: &LadderManifest, source: &Path, target: &Path, reference: &[u8]) -> Result<bool, String> {
    let live = read_regular_file_no_follow(target, "config-check-target")?;
    if live == reference { return Ok(false); }
    let prior_head = crate::bands::renew_self::content_prior_head();
    let decision = assess_config(manifest, source, target, &live, reference, prior_head.as_deref(), false)?;
    if decision.score < RECOGNITION_FLOOR { return Ok(false); }
    match decision.ancestor {
        ConfigAncestor::Generated => Ok(true),
        ConfigAncestor::Unnamed => Ok(false),
        ConfigAncestor::Named { bytes, .. } => {
            if bytes == reference { return Ok(false); }
            let (merged, _) = land_config_slice(&bytes, &live, reference)?;
            Ok(merged != live)
        }
    }
}

fn land_config_slice(ancestor: &[u8], live: &[u8], reference: &[u8]) -> Result<(Vec<u8>, &'static str), String> {
    let ancestor = std::str::from_utf8(ancestor).map_err(|_| "config-slice-ancestor-not-utf8")?;
    let live = std::str::from_utf8(live).map_err(|_| "config-slice-live-not-utf8")?;
    let reference = std::str::from_utf8(reference).map_err(|_| "config-slice-reference-not-utf8")?;
    let options = threeway_merge::MergeOptions::default();
    let observed = threeway_merge::merge_strings(ancestor, live, reference, &options)
        .map_err(|error| format!("config-slice-merge-failed: {error}"))?;
    let conflict = observed.has_conflicts();
    let bytes = if conflict {
        let favor = threeway_merge::MergeOptions {
            favor: Some(threeway_merge::MergeFavor::Theirs),
            ..options
        };
        threeway_merge::merge_strings(ancestor, live, reference, &favor)
            .map_err(|error| format!("config-slice-merge-failed: {error}"))?.content
    } else {
        observed.content
    };
    let case = if conflict { "conflict" } else if ancestor == live { "default-moved" } else { "default-rolled" };
    Ok((bytes.into_bytes(), case))
}

fn proposal_diff(target: &Path, live: &[u8], proposed: &[u8]) -> Option<String> {
    const LIMIT: usize = 256 * 1024;
    if live == proposed || live.len() > LIMIT || proposed.len() > LIMIT {
        return None;
    }
    let live = std::str::from_utf8(live).ok()?;
    let proposed = std::str::from_utf8(proposed).ok()?;
    Some(similar::TextDiff::from_lines(live, proposed)
        .unified_diff()
        .context_radius(3)
        .header(&format!("{} (yours)", target.display()), &format!("{} (after Yes)", target.display()))
        .to_string())
}

fn stable_id(surface: &Path, live_sha: &str, reference_sha: &str, execution_sha: Option<&str>) -> String {
    let identity = match execution_sha {
        Some(execution_sha) => format!("{}:{live_sha}:{reference_sha}:{execution_sha}", surface.display()),
        None => format!("{}:{live_sha}:{reference_sha}", surface.display()),
    };
    let digest = Sha256::digest(identity.as_bytes());
    format!("config-proposal-{}", &format!("{digest:x}")[..16])
}

fn semantic_step(step: &ValidatedStep) -> Result<Value, String> {
    Ok(serde_json::json!({
        "step_id": step.step_id,
        "tool": step.tool,
        "permutation": step.permutation,
        "args": step.args,
        "on_failure": serde_json::to_value(step.on_failure).map_err(|error| error.to_string())?,
    }))
}

/// Hash only execution-bearing declaration. Descriptions, version labels and
/// unrelated manifest fields do not change an offer's identity.
pub(crate) fn canonical_offer_digest(
    module_id: &str,
    profile_index: Option<&Path>,
    execution_steps: &[ValidatedStep],
    continuation_steps: &[ValidatedStep],
    semantics: &Value,
) -> Result<String, String> {
    let execution = execution_steps.iter().map(semantic_step).collect::<Result<Vec<_>, _>>()?;
    let continuation = continuation_steps.iter().map(semantic_step).collect::<Result<Vec<_>, _>>()?;
    let identity = serde_json::json!({
        "schema": "harmonia.canonical_offer_binding.v1",
        "module_id": module_id,
        "profile_index": profile_index.map(|path| path.to_string_lossy().into_owned()),
        "execution": execution,
        "continuation": continuation,
        "semantics": semantics,
    });
    let bytes = serde_json::to_vec(&identity).map_err(|error| error.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn is_config_proposal_id(id: &str) -> bool {
    id.strip_prefix("config-proposal-")
        .is_some_and(|key| key.len() == 16 && key.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

// Validated-symlink proposals carry a full SHA-256, as do command
// proposals. Only the symlink marker makes a full digest a file row.
fn is_prunable_config_proposal_id(entry: &interactables::Interactable) -> bool {
    if is_config_proposal_id(&entry.id) { return true; }
    entry.extra.get("validated_symlink").is_some_and(|marker| !marker.is_null())
        && entry.id.strip_prefix("config-proposal-")
        .is_some_and(|key| key.len() == 64
            && key.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

fn read_regular_file_no_follow(path: &Path, context: &str) -> Result<Vec<u8>, String> {
    let mut file = crate::atoms::ask::open_read_only_with_flags(path, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .map_err(|error| format!("{context}-read-failed {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("{context}-observe-failed {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{context}-not-regular {}", path.display()));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| format!("{context}-read-failed {}: {error}", path.display()))?;
    Ok(bytes)
}

fn proposal_reference(id: &str) -> Result<PathBuf, String> {
    if !is_config_proposal_id(id) {
        return Err("config-proposal-source-id-invalid".to_string());
    }
    // This is a product reference, not a caller's staging location. The source
    // bytes live in keyed SQLite state; no snapshot file is created here.
    Ok(Path::new("/var/lib/harmonia/proposal-sources").join(format!("{id}.source")))
}

pub(crate) enum FeedPersistenceIntent {
    Upsert {
        entries: Vec<Interactable>,
        remove_ids: BTreeSet<String>,
        sort_by_id: bool,
    },
    ConfigUpsert {
        entries: Vec<Interactable>,
        remove_ids: BTreeSet<String>,
        observed: Vec<Interactable>,
        checks: Vec<(PathBuf, Option<String>)>,
        custody: Vec<crate::ledger::ConfigCustodyUpdate>,
    },
    ReconcileRuyi {
        entries: Vec<Interactable>,
        remove_ids: BTreeSet<String>,
        observed: Vec<Interactable>,
    },
    Remove {
        ids: BTreeSet<String>,
        receipts: Vec<Value>,
    },
    CompleteYes {
        id: String,
        kind: String,
        disposition: crate::ledger::CompletionDisposition,
        changed: bool,
        receipts: Vec<Value>,
    },

    AppendReceipts(Vec<Value>),
    HermesAppearanceOffer {
        module_id: String,
        entry: Option<Interactable>,
    },
    CompleteHermesAppearance {
        module_id: String,
        item_id: String,
        receipt: Value,
        disposition: Option<crate::ledger::CompletionDisposition>,
        changed: bool,
    },
}

fn compose_feed(
    connection: &rusqlite::Connection,
    mut feed: interactables::InteractablesFeed,
    intent: &FeedPersistenceIntent,
) -> Result<interactables::InteractablesFeed, String> {
    Ok(match intent {
        FeedPersistenceIntent::Upsert {
            entries,
            remove_ids,
            sort_by_id,
        } => {
            feed.interactables
                .retain(|item| !remove_ids.contains(&item.id));
            for entry in entries {
                if let Some(current) = feed
                    .interactables
                    .iter_mut()
                    .find(|current| current.id == entry.id)
                {
                    let mut replacement = entry.clone();
                    replacement.silenced = current.silenced;
                    replacement.silenced_at = current.silenced_at.clone();
                    replacement.has_run = current.has_run;
                    for (key, value) in &current.extra {
                        replacement
                            .extra
                            .entry(key.clone())
                            .or_insert(value.clone());
                    }
                    let mut stable = replacement.clone();
                    stable.created_at = current.created_at.clone();
                    stable.refreshed_at = current.refreshed_at.clone();
                    stable.available_at = current.available_at.clone();
                    if serde_json::to_value(&stable).is_ok_and(|candidate| {
                        serde_json::to_value(&*current).is_ok_and(|prior| candidate == prior)
                    }) {
                        replacement = stable;
                    }
                    *current = replacement;
                } else {
                    feed.interactables.push(entry.clone());
                }
            }
            if *sort_by_id {
                feed.interactables.sort_by(|a, b| a.id.cmp(&b.id));
            }
            feed
        }
        FeedPersistenceIntent::ConfigUpsert { entries, remove_ids, observed, checks, .. } => {
            let mut targets = checks.iter().map(|(target, _)| target.clone()).collect::<BTreeSet<_>>();
            targets.extend(observed.iter().filter(|item| remove_ids.contains(&item.id)).filter_map(|item| item.target_path.clone()));
            let projection = |items: &[Interactable]| -> Result<BTreeMap<String, Value>, String> {
                items.iter().filter(|item| item.target_path.as_ref().is_some_and(|path| targets.contains(path)))
                    .map(|item| Ok((item.id.clone(), serde_json::to_value(item).map_err(|error| error.to_string())?)))
                    .collect()
            };
            if projection(observed)? != projection(&feed.interactables)? {
                return Err("config-proposal-observation-stale".into());
            }
            for (target, expected) in checks {
                if let Some(expected) = expected {
                    let current = read_regular_file_no_follow(target, "config-interactable-target")?;
                    if format!("{:x}", Sha256::digest(&current)) != *expected {
                        return Err("config-proposal-target-changed-since-observation".into());
                    }
                } else {
                    match crate::atoms::ask::nofollow_metadata(target) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                        Ok(_) => return Err("config-proposal-target-changed-since-observation".into()),
                        Err(error) => return Err(format!("config-proposal-target-observe-failed: {error}")),
                    }
                }
            }
            return compose_feed(connection, feed, &FeedPersistenceIntent::Upsert {
                entries: entries.clone(), remove_ids: remove_ids.clone(), sort_by_id: true,
            });
        }
        FeedPersistenceIntent::ReconcileRuyi { entries, remove_ids, observed } => {
            let projection = |items: &[Interactable]| -> Result<BTreeMap<String, Value>, String> {
                items.iter().filter(|item| interactables::is_ruyi_born_kind(&item.kind))
                    .map(|item| Ok((item.id.clone(), serde_json::to_value(item).map_err(|error| error.to_string())?)))
                    .collect()
            };
            if projection(observed)? != projection(&feed.interactables)? {
                return Err("ruyi-proposal-observation-stale".into());
            }
            return compose_feed(connection, feed, &FeedPersistenceIntent::Upsert {
                entries: entries.clone(), remove_ids: remove_ids.clone(), sort_by_id: true,
            });
        }
        FeedPersistenceIntent::Remove { ids, receipts } => {
            feed.interactables.retain(|item| !ids.contains(&item.id));
            feed.receipts.extend(receipts.iter().cloned());
            feed
        }

        FeedPersistenceIntent::AppendReceipts(receipts) => {
            feed.receipts.extend(receipts.iter().cloned());
            feed
        }
        FeedPersistenceIntent::HermesAppearanceOffer { module_id, entry } => {
            let adopted = crate::ledger::adopted_homes_on(connection, module_id)?;
            let entry = entry.clone().and_then(|entry| {
                crate::bands::config_propose::hermes_appearance::constrain_offer_to_unadopted(entry, &adopted)
            });
            let keep_index = entry.as_ref().and_then(|candidate| {
                feed.interactables.iter().position(|current| {
                    current.kind == "hermes-appearance"
                        && current.module_id == *module_id
                        && current.evidence == candidate.evidence
                        && current.reference_source_path == candidate.reference_source_path
                })
            });
            let extra_capacity = if entry.is_some() { 1 } else { 0 };
            let mut retained = Vec::with_capacity(feed.interactables.len() + extra_capacity);
            for (index, current) in feed.interactables.drain(..).enumerate() {
                if current.kind == "hermes-appearance" && current.module_id == *module_id {
                    if Some(index) == keep_index {
                        retained.push(current);
                    }
                } else {
                    retained.push(current);
                }
            }
            if keep_index.is_none() {
                if let Some(entry) = entry {
                    retained.push(entry);
                }
            }
            feed.interactables = retained;
            feed
        }
        FeedPersistenceIntent::CompleteHermesAppearance {
            module_id,
            item_id,
            receipt,
            ..
        } => {
            feed.receipts.push(receipt.clone());
            feed.interactables.retain(|current| {
                !(current.kind == "hermes-appearance"
                    && current.module_id == *module_id
                    && current.id == *item_id)
            });
            feed
        }
        FeedPersistenceIntent::CompleteYes { .. } => return Err("completion-needs-keyed-settlement".into()),
    })
}

pub(crate) fn persist_feed_with_intent(
    path: &Path,
    intent: FeedPersistenceIntent,
) -> Result<usize, String> {
    persist_feed_with_config(path, intent, &[]).map(|writes| writes.unwrap_or(0))
}

pub(crate) fn persist_feed_with_config(
    _path: &Path,
    intent: FeedPersistenceIntent,
    config: &[crate::ledger::ConfigProposal],
) -> Result<Option<usize>, String> {
    crate::ledger::with_proposal_transaction(|connection| {
        let before = connection.total_changes();
        match &intent {
            FeedPersistenceIntent::CompleteYes { id, kind, disposition, changed, receipts } => {
                if !resolve_config_proposal_locked(connection, id, kind, *disposition, *changed, receipts)? {
                    return Err("interactable-completion-proposal-no-longer-pending".into());
                }
                return Ok(Some((connection.total_changes() - before) as usize));
            }
            FeedPersistenceIntent::CompleteHermesAppearance { module_id, item_id, receipt, disposition: Some(disposition), changed } => {
                let item = crate::ledger::load_proposal_on(connection, item_id)?
                    .filter(|item| item.module_id == *module_id && item.kind == "hermes-appearance")
                    .ok_or("hermes-appearance-completion-proposal-no-longer-pending")?;
                if !resolve_config_proposal_locked(connection, item_id, &item.kind, *disposition, *changed, std::slice::from_ref(receipt))? {
                    return Err("hermes-appearance-completion-proposal-no-longer-pending".into());
                }
                return Ok(Some((connection.total_changes() - before) as usize));
            }
            _ => {}
        }
        if let FeedPersistenceIntent::AppendReceipts(receipts) = &intent {
            for receipt in receipts { crate::ledger::record_appearance_facts(connection, receipt)?; }
            crate::ledger::validate_proposals_on(connection)?;
            return Ok(Some((connection.total_changes() - before) as usize));
        }
        if let FeedPersistenceIntent::Remove { ids, receipts } = &intent {
            for id in ids { crate::ledger::remove_proposal_on(connection, id)?; }
            for receipt in receipts { crate::ledger::record_appearance_facts(connection, receipt)?; }
            crate::ledger::validate_proposals_on(connection)?;
            return Ok(Some((connection.total_changes() - before) as usize));
        }
        let current = crate::ledger::load_proposals_on(connection)?;
        let feed = compose_feed(connection, current, &intent)?;
        crate::ledger::save_proposals_on(connection, &feed, config)?;
        if let FeedPersistenceIntent::ConfigUpsert { custody, .. } = &intent {
            for update in custody { crate::ledger::update_config_custody_on(connection, update)?; }
        }
        if matches!(&intent, FeedPersistenceIntent::ReconcileRuyi { .. }) {
            crate::ledger::retire_unmatched_ruyi_on(connection)?;
        }

        Ok(Some((connection.total_changes() - before) as usize))
    })
}

pub(crate) fn resolve_config_proposal_locked(
    connection: &rusqlite::Connection,
    id: &str,
    kind: &str,
    disposition: crate::ledger::CompletionDisposition,
    changed: bool,
    receipts: &[Value],
) -> Result<bool, String> {
    let accepted_upstream = if kind == "hard-stamp" && !matches!(disposition, crate::ledger::CompletionDisposition::Superseded) {
        crate::ledger::load_proposal_on(connection, id)?.and_then(|item| {
            let oid = git_oid(item.extra.get("upstream_oid")?.as_str()?.as_bytes())?;
            Some((item.target_path?, item.module_id, oid))
        })
    } else { None };
    if !crate::ledger::complete_proposal_on(connection, id, kind, disposition, changed)? {
        return Ok(false);
    }
    if let Some((target, module, oid)) = accepted_upstream {
        crate::ledger::put_config_ancestor_on(connection, &target, &module, &oid)?;
    }
    for receipt in receipts { crate::ledger::record_appearance_facts(connection, receipt)?; }
    crate::ledger::validate_proposals_on(connection)?;
    Ok(true)
}

// A negative declaration judgment is safe only when every target-bearing
// argument can be resolved from the projected declaration. Runtime `from`
// values and unreadable file roots are unknown, never evidence of absence.
fn has_runtime_reference(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.contains_key("from") || map.values().any(has_runtime_reference),
        Value::Array(items) => items.iter().any(has_runtime_reference),
        _ => false,
    }
}

fn declaration_owns_target(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    target: &Path,
) -> Option<bool> {
    let keys: &[&str] = match (step.tool.as_str(), step.permutation.as_str()) {
        ("place-file", "place") => &["path"],
        ("files", "managed-files") => &[],
        ("files", "compile-fragments") => &["target_path", "output_path"],
        ("files", "json-key-proposal") => &["target"],
        ("files", "validated-symlink" | "symlink-converge" | "validated-file-symlink") => &[],
        ("files", "converge" | "directory-sync") => {
            if step.args.contains_key("files") { &["target_root", "files"] }
            else if step.permutation == "directory-sync" { &["target_root", "source_root"] }
            else { &["target_root"] }
        },
        _ => return Some(false),
    };
    if keys.iter().filter_map(|key| step.args.get(*key)).any(has_runtime_reference) {
        return None;
    }
    match (step.tool.as_str(), step.permutation.as_str()) {
        ("place-file", "place") => Some(step.args.get("path")?.as_str().map(Path::new)? == target),
        ("files", "managed-files") => {
            if let Some(files) = step.args.get("files") {
                let mut found = false;
                for file in files.as_array()? {
                    found |= Path::new(file.get("path")?.as_str()?) == target;
                }
                Some(found)
            } else {
                Some(crate::bands::managed_files::materialize_managed_files(step, manifest)
                    .ok()?.iter().any(|file| Path::new(&file.path) == target))
            }
        }
        ("files", "compile-fragments") => Some(step.args.get("target_path")
            .or_else(|| step.args.get("output_path"))?.as_str().map(Path::new)? == target),
        ("files", "json-key-proposal") => Some(step.args.get("target")?.as_str().map(Path::new)? == target),
        ("files", "validated-symlink" | "symlink-converge" | "validated-file-symlink") => {
            let declared_form = step.args.contains_key("source") && step.args.contains_key("target");
            let keys: &[&str] = if declared_form { &["target"] }
                else { &["path", "link", "destination", "target_path"] };
            if keys.iter().filter_map(|key| step.args.get(*key)).any(has_runtime_reference) {
                return None;
            }
            Some(keys.iter().find_map(|key| step.args.get(*key).and_then(Value::as_str))
                .map(Path::new)? == target)
        }
        ("files", "converge" | "directory-sync") => {
            let root = Path::new(step.args.get("target_root")?.as_str()?);
            if let Some(files) = step.args.get("files") {
                let mut found = false;
                for file in files.as_array()? {
                    found |= root.join(file.as_str()?) == target;
                }
                return Some(found);
            }
            if step.permutation != "directory-sync" { return Some(false); }
            let Ok(relative) = target.strip_prefix(root) else { return Some(false); };
            crate::atoms::files::validate_relative_path(relative).ok()?;
            let source = step.args.get("source_root")?.as_str()?;
            let source_root = crate::bands::managed_files::resolve_ladder_path(manifest, source);
            if !crate::atoms::ask::metadata(&source_root).ok()?.is_dir() { return None; }
            match crate::atoms::ask::nofollow_metadata(&source_root.join(relative)) {
                Ok(metadata) => Some(!metadata.file_type().is_dir()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
                Err(_) => None,
            }
        }
        _ => Some(false),
    }
}

fn module_declares_target(
    projection: &ProfileProjection,
    module: &str,
    target: &Path,
) -> Option<bool> {
    let projected = projection.modules.get(module)?;
    let LoadedModule::Ladder(manifest) = &projected.loaded;
    let mut unknown = false;
    for step in &projected.steps {
        match declaration_owns_target(step, manifest, target) {
            Some(true) => return Some(true),
            None => unknown = true,
            _ => {}
        }
        if let Some(children) = projected.routines.get(&step.step_id) {
            for child in children {
                let child = ValidatedStep {
                    step_id: child.name.clone(), tool: child.tool.clone(),
                    permutation: child.permutation.clone(), args: child.args.clone(),
                    on_failure: child.on_failure,
                };
                match declaration_owns_target(&child, manifest, target) {
                    Some(true) => return Some(true),
                    None => unknown = true,
                    _ => {}
                }
            }
        }
    }
    if unknown { None } else { Some(false) }
}

fn proposal_step_is_declared(
    projection: &ProfileProjection,
    module: &str,
    marker: &str,
    step_id: &str,
) -> Option<bool> {
    let projected = projection.modules.get(module)?;
    let LoadedModule::Ladder(_) = &projected.loaded;
    let expected = match marker {
        "staff_proposal" => ("staff", "propose"),
        "command_proposal" => ("command", "propose"),
        _ => return None,
    };
    let top_level = projected.steps.iter().any(|step| {
        step.step_id == step_id && step.tool == expected.0 && step.permutation == expected.1
    });
    Some(top_level)
}

pub(crate) fn prune_stale_interactables(
    profile: &Profile,
    observed_modules: &BTreeSet<String>,
    eligible_modules: &BTreeSet<String>,
    projection: &ProfileProjection,
) -> Result<Vec<(String, String)>, String> {
    let path = crate::ledger::database_path();
    prune_stale_interactables_with_observations(&path, profile, observed_modules, eligible_modules, Some(projection))
}

pub(crate) fn prune_stale_interactables_at_path(
    path: &Path,
    profile: &Profile,
) -> Result<(), String> {
    prune_stale_interactables_with_observations(path, profile, &BTreeSet::new(), &BTreeSet::new(), None).map(|_| ())
}

fn prune_stale_interactables_with_observations(
    path: &Path,
    profile: &Profile,
    observed_modules: &BTreeSet<String>,
    eligible_modules: &BTreeSet<String>,
    projection: Option<&ProfileProjection>,
) -> Result<Vec<(String, String)>, String> {
    let active = profile.modules.iter().cloned().collect::<BTreeSet<_>>();
    let recognized: BTreeSet<String> = crate::receipts::with_config_state_recognitions(|state| state.keys().cloned().collect());
    // Import before taking the preimage, not inside the later prune transaction.
    drop(crate::ledger::writer()?);
    let snapshot = interactables::load_feed_raw(path)?.interactables.into_iter()
        .map(|item| Ok((item.id.clone(), serde_json::to_value(item).map_err(|error| error.to_string())?)))
        .collect::<Result<std::collections::BTreeMap<_,_>,String>>()?;
    // Classify against the same write-locked snapshot that is persisted: a
    // producer may have refreshed the row after an earlier observation.
    let retired = crate::ledger::with_proposal_transaction(|connection| {
        if projection.is_some() {
            super::backups::sweep_settled(path, connection)?;
        }
        let mut feed = crate::ledger::load_proposals_on(connection)?;
        let mut retained = Vec::with_capacity(feed.interactables.len());
        let mut undeclared = Vec::new();
        for entry in feed.interactables.drain(..) {
            let unchanged = snapshot.get(&entry.id).is_some_and(|prior| {
                serde_json::to_value(&entry).is_ok_and(|current| current == *prior)
            });
            if !unchanged {
                retained.push(entry);
                continue;
            }
            let target_undeclared = entry.kind == "hard-stamp"
                && is_prunable_config_proposal_id(&entry)
                && active.contains(&entry.module_id)
                && eligible_modules.contains(&entry.module_id)
                && !recognized.contains(&entry.id)
                && entry.target_path.as_deref().is_some_and(|target| {
                    projection.and_then(|view| module_declares_target(view, &entry.module_id, target))
                        == Some(false)
                });
            if target_undeclared {
                undeclared.push((entry.module_id.clone(), entry.id.clone()));
                continue;
            }
            let step_marker = ["staff_proposal", "command_proposal"].iter()
                .find(|marker| entry.extra.contains_key(**marker));
            if let Some(marker) = step_marker {
                let step_id = entry.extra.get(*marker)
                    .and_then(|payload| payload.get("step_id"))
                    .and_then(Value::as_str);
                // Keep these rows unless this module was observed and its
                // successfully validated ladder proves the exact step absent.
                let removed = step_id.is_some_and(|step_id| observed_modules.contains(&entry.module_id)
                    && projection.and_then(|view| proposal_step_is_declared(
                        view, &entry.module_id, marker, step_id,
                    )) == Some(false));
                if removed {
                    eprintln!("harmonia verb=retire-step-proposal module={} id={} outcome=success reason=step-undeclared",
                        entry.module_id, entry.id);
                } else {
                    retained.push(entry);
                }
                continue;
            }
            let row_backed = crate::ledger::has_proposal_source_on(connection, &entry.id)?;
            let remove = if entry.kind == "engine-replacement" {
                true
            } else if !active.contains(&entry.module_id) {
                true
            } else if interactables::homeserver_clock_utc::is_generated_proposal(&entry) {
                !interactables::homeserver_clock_utc::proposal_eligible_for_profile(profile)
            } else if interactables::household_zone::is_generated_proposal(&entry) {
                !interactables::household_zone::proposal_eligible_for_certificate()
            } else if interactables::household_zone::is_generated_set_proposal(&entry) {
                !interactables::household_zone::set_proposal_eligible_for_certificate()
            } else if row_backed && observed_modules.contains(&entry.module_id) && !recognized.contains(&entry.id) {
                true
            } else {
                !interactables::is_ruyi_born_kind(&entry.kind) && !row_backed
                    && !entry.reference_source_path.as_deref().is_some_and(Path::is_file)
            };
            if !remove { retained.push(entry); }
        }
        feed.interactables = retained;
        crate::ledger::save_proposals_on(connection, &feed, &[])?;
        crate::ledger::retire_unseen_documents_on(connection, &active, observed_modules, &recognized)?;
        for (target, module) in crate::ledger::config_custody_surfaces_on(connection)? {
            let left_profile = !active.contains(&module)
                || (eligible_modules.contains(&module)
                    && projection.and_then(|view| module_declares_target(view, &module, &target)) == Some(false));
            let absent = matches!(crate::atoms::ask::nofollow_metadata(&target), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
            if left_profile || absent { crate::ledger::clear_config_custody_on(connection, &target, &module)?; }
        }
        Ok(undeclared)
    })?;
    for (module, id) in &retired {
        eprintln!("harmonia verb=retire-config-proposal module={module} id={id} outcome=success reason=target-undeclared");
    }
    Ok(retired)
}

pub(crate) fn refresh_interactables_for_convergence(
    manifest: &LadderManifest,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
) -> Result<Vec<ConfigRecognition>, String> {
    let path = crate::ledger::database_path();
    refresh_interactables_at_path_with_policy(&path, manifest, request, outcome, false)
}

pub(crate) fn refresh_interactables_for_compiled_convergence(
    manifest: &LadderManifest,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
) -> Result<Vec<ConfigRecognition>, String> {
    let path = crate::ledger::database_path();
    refresh_interactables_at_path_with_policy(&path, manifest, request, outcome, true)
}

pub(crate) fn refresh_interactables_for_convergence_at_step(
    manifest: &LadderManifest,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
    step_id: &str,
) -> Result<Vec<ConfigRecognition>, String> {
    let path = crate::ledger::database_path();
    refresh_interactables_at_path_with_policy_and_step(
        &path, manifest, request, outcome, false, Some(step_id),
    )
}

pub(crate) fn refresh_interactables_for_compiled_convergence_at_step(
    manifest: &LadderManifest,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
    step_id: &str,
) -> Result<Vec<ConfigRecognition>, String> {
    let path = crate::ledger::database_path();
    refresh_interactables_at_path_with_policy_and_step(
        &path, manifest, request, outcome, true, Some(step_id),
    )
}

pub(crate) fn refresh_interactables_at_path(
    path: &Path,
    manifest: &LadderManifest,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
) -> Result<Vec<ConfigRecognition>, String> {
    refresh_interactables_at_path_with_policy(path, manifest, request, outcome, false)
}

fn refresh_interactables_at_path_with_policy(
    path: &Path,
    manifest: &LadderManifest,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
    compiled_artifact_authoritative: bool,
) -> Result<Vec<ConfigRecognition>, String> {
    refresh_interactables_at_path_with_policy_and_step(
        path, manifest, request, outcome, compiled_artifact_authoritative, None,
    )
}

fn refresh_interactables_at_path_with_policy_and_step(
    path: &Path,
    manifest: &LadderManifest,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
    compiled_artifact_authoritative: bool,
    step_id: Option<&str>,
) -> Result<Vec<ConfigRecognition>, String> {
    if outcome.config_state == Some(crate::atoms::files::ConfigConvergenceState::InteractableExempt)
    {
        return Ok(Vec::new());
    }
    // Import the legacy projection before taking the optimistic preimage.
    drop(crate::ledger::writer()?);
    let mut feed = interactables::load_feed(path)?;
    let observed = feed.interactables.clone();
    let mut recognitions = Vec::new();
    let mut config = Vec::new();
    let mut remove_ids = BTreeSet::new();
    let mut upsert_ids = BTreeSet::new();
    let mut checks = Vec::new();
    let mut custody = Vec::new();
    let now = stamp();
    let available_at = iso8601_now();
    for entry in &outcome.entries {
        if !entry.source_exists {
            continue;
        }
        let is_own_config = |item: &Interactable| {
            is_config_proposal_id(&item.id)
                && item.kind == "hard-stamp"
                && item.module_id == manifest.id
                && item.target_path.as_deref() == Some(entry.target.as_path())
        };
        let mut update = crate::ledger::ConfigCustodyUpdate {
            module_id: manifest.id.clone(), target_path: entry.target.clone(),
            ancestor_oid: None, notice: None, absent: !entry.target_exists_before,
        };
        if update.absent {
            checks.push((entry.target.clone(), None));
            custody.push(update);
            remove_ids.extend(feed.interactables.iter().filter(|item| is_own_config(item)).map(|item| item.id.clone()));
            feed.interactables.retain(|item| !is_own_config(item));
            continue;
        }
        let mut drift = DriftSummary {
            content: !entry.content_equal_before,
            mode: entry.final_mode.is_some() && !entry.mode_equal_before,
            ownership: entry.ownership_changed,
        };
        let pinned_metadata_differs = drift.mode || drift.ownership;
        if drift.content || drift.mode || drift.ownership {
            crate::tools::files::validate_interactable_target(&entry.target)?;
        }
        let metadata = crate::atoms::ask::nofollow_metadata(&entry.target).map_err(|error| {
            format!("config-interactable-target-observe-failed {}: {error}", entry.target.display())
        })?;
        if !metadata.file_type().is_file() {
            return Err(format!("config-interactable-target-not-regular {}", entry.target.display()));
        }
        let reference_metadata = crate::atoms::ask::nofollow_metadata(&entry.source).map_err(|error| {
            format!("config-interactable-reference-observe-failed {}: {error}", entry.source.display())
        })?;
        if !reference_metadata.file_type().is_file() {
            return Err(format!("config-interactable-reference-not-regular {}", entry.source.display()));
        }
        let live_bytes = read_regular_file_no_follow(&entry.target, "config-interactable-target")?;
        let reference_bytes =
            read_regular_file_no_follow(&entry.source, "config-interactable-reference")?;
        let current_metadata = crate::atoms::ask::nofollow_metadata(&entry.target).map_err(|error|
            format!("config-interactable-target-observe-failed {}: {error}", entry.target.display()))?;
        let current_equal = live_bytes == reference_bytes;
        let mode_equal = entry.final_mode.map_or(true, |wanted| (current_metadata.mode() & 0o7777) == wanted);
        let current_diff = if current_equal { None } else {
            crate::atoms::files::unified_file_diff(&entry.source, &entry.target)?.text
        };
        if current_equal != entry.content_equal_before || mode_equal != entry.mode_equal_before
            || Some(current_metadata.uid()) != entry.observed_uid_before
            || Some(current_metadata.gid()) != entry.observed_gid_before
            || current_diff != entry.diff {
            return Err(format!("config-proposal-observation-stale {}", entry.target.display()));
        }
        let live_sha = format!("{:x}", Sha256::digest(&live_bytes));
        let reference_sha = format!("{:x}", Sha256::digest(&reference_bytes));
        checks.push((entry.target.clone(), Some(live_sha.clone())));
        let decision = assess_config(manifest, &entry.source, &entry.target, &live_bytes, &reference_bytes,
            request.prior_head(), compiled_artifact_authoritative)?;
        if current_equal && !pinned_metadata_differs {
            update.ancestor_oid = decision.upstream_oid;
            custody.push(update);
            remove_ids.extend(feed.interactables.iter().filter(|item| is_own_config(item)).map(|item| item.id.clone()));
            feed.interactables.retain(|item| !is_own_config(item));
            continue;
        }
        let semantic_binding = match step_id {
            Some(step_id) => match config_act_offer_binding(manifest, step_id, &entry.target) {
                Ok(binding) => Some(binding),
                Err(reason) => {
                    eprintln!("actor=harmonia verb=offer target={} outcome=refused signal={reason:?}", entry.target.display());
                    remove_ids.extend(feed.interactables.iter().filter(|item| is_own_config(item)).map(|item| item.id.clone()));
                    feed.interactables.retain(|item| !is_own_config(item));
                    continue;
                }
            },
            None => None,
        };
        let execution_sha = semantic_binding.as_ref()
            .and_then(|binding| binding.get("execution_sha256").and_then(Value::as_str));
        let id = stable_id(&entry.target, &live_sha, &reference_sha, execution_sha);
        let reference_source = proposal_reference(&id)?;
        let prior_same_id = feed.interactables.iter().find(|item| item.id == id).cloned();
        let prior_silence = prior_same_id.as_ref()
            .map(|item| (item.silenced, item.silenced_at.clone()))
            .unwrap_or((false, None));
        if prior_same_id.as_ref().is_some_and(|item| !is_own_config(item)) {
            // A feed key cannot replace another owner's row.
            continue;
        }
        let created_at = prior_same_id
            .as_ref()
            .map(|item| item.created_at.clone())
            .unwrap_or_else(|| now.clone());
        let ConfigAssessment { score, nearest_reference: reference_id, nearest_ref_sha, upstream_oid, ancestor: resolved } = decision;
        let threshold = RECOGNITION_FLOOR;
        let state = if score < threshold {
            "refused-unrecognized"
        } else if !current_equal && matches!(resolved, ConfigAncestor::Unnamed) {
            "ancestor-unnamed"
        } else {
            "interactable"
        };
        let config_state = serde_json::json!({
            "schema": "harmonia.config_state.v1", "config_state": state, "id": id,
            "target": entry.target, "reference": reference_source, "score": score,
            "live_sha": live_sha,
            "reference_sha": reference_sha, "threshold": threshold, "reference_id": reference_id,
            "nearest_reference": reference_id, "nearest_ref_sha": nearest_ref_sha,
        });
        let recognition = |state: &str, interactable_id| ConfigRecognition {
            config_state: state.to_string(), score,
            reference_id: Some(reference_id.clone()), nearest_reference: Some(reference_id.clone()),
            target: entry.target.clone(), live_sha: Some(live_sha.clone()), target_absent: false,
            reference_sha: reference_sha.clone(), interactable_id,
        };
        if state != "interactable" {
            update.notice = Some(crate::ledger::ConfigNotice {
                target_path: entry.target.clone(), live_sha: live_sha.clone(),
                nearest_ref_sha, nearest_reference: reference_id.clone(), score, threshold,
                reason: state.into(),
            });
            custody.push(update);
            crate::receipts::with_config_state_recognitions(|rows| rows.insert(id.clone(), config_state));
            remove_ids.extend(feed.interactables.iter().filter(|item| is_own_config(item)).map(|item| item.id.clone()));
            feed.interactables.retain(|item| !is_own_config(item));
            recognitions.push(recognition(state, None));
            continue;
        }
        if let ConfigAncestor::Named { oid, .. } = &resolved { update.ancestor_oid = Some(oid.clone()); }
        if current_equal { update.ancestor_oid = upstream_oid.clone(); }
        custody.push(update);
        if let ConfigAncestor::Named { bytes, .. } = &resolved {
            if bytes == &reference_bytes && !pinned_metadata_differs {
                remove_ids.extend(feed.interactables.iter().filter(|item| is_own_config(item)).map(|item| item.id.clone()));
                feed.interactables.retain(|item| !is_own_config(item));
                recognitions.push(recognition("owner-kept", None));
                continue;
            }
        }
        let generated_config = matches!(resolved, ConfigAncestor::Generated);
        let keeps_live_content = current_equal || matches!(&resolved,
            ConfigAncestor::Named { bytes, .. } if bytes == &reference_bytes);
        let (proposal_bytes, slice) = if keeps_live_content {
            (live_bytes.clone(), None)
        } else {
            match resolved {
                ConfigAncestor::Named { oid, bytes } => {
                    let (merged, case) = land_config_slice(&bytes, &live_bytes, &reference_bytes)?;
                    let sentence = match case {
                        "default-moved" => "HomeServer updated this file's default.",
                        "default-rolled" => "HomeServer updated this file's default. Your own changes stay as they are.",
                        _ => "HomeServer updated a line you also changed. Yes keeps HomeServer's line there; your other changes stay.",
                    };
                    (merged, Some((oid, serde_json::json!({"case": case, "sentence": sentence}))))
                }
                _ => (reference_bytes.clone(), None),
            }
        };
        drift.content = proposal_bytes != live_bytes;
        if !drift.content && !pinned_metadata_differs {
            remove_ids.extend(feed.interactables.iter().filter(|item| is_own_config(item)).map(|item| item.id.clone()));
            feed.interactables.retain(|item| !is_own_config(item));
            recognitions.push(recognition("owner-kept", None));
            continue;
        }
        let proposal_diff_text = if drift.content {
            proposal_diff(&entry.target, &live_bytes, &proposal_bytes)
        } else {
            let mut summary = String::from("File contents are unchanged.\n");
            if let Some(mode) = entry.final_mode.filter(|_| drift.mode) {
                summary.push_str(&format!("Mode: {:04o} → {mode:04o}\n", current_metadata.mode() & 0o7777));
            }
            if drift.ownership {
                if let Some(owner) = &request.owner {
                    summary.push_str(&format!("Owner: UID {} → {owner}\n", current_metadata.uid()));
                }
                if let Some(group) = &request.group {
                    summary.push_str(&format!("Group: GID {} → {group}\n", current_metadata.gid()));
                }
            }
            Some(summary)
        };
        let interactable_id = id.clone();
        let mut refreshed = Interactable {
            id: id.clone(),
            module_id: manifest.id.clone(),
            name: format!("{}: {}", manifest.id, entry.relative_path),
            description: manifest.description.clone(),
            kind: "hard-stamp".into(),
            target_path: Some(entry.target.clone()),
            reference_source_path: Some(reference_source.clone()),
            drift,
            created_at,
            refreshed_at: now.clone(),
            available_at: Some(available_at.clone()),
            silenced: prior_silence.0,
            silenced_at: prior_silence.1,
            has_run: false,
            mode: entry.final_mode,
            owner: request.owner.clone(),
            group: request.group.clone(),
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: Some(live_sha.clone()),
            reference_sha: Some(reference_sha.clone()),
            recognition_score: Some(score),
            diff: proposal_diff_text,
            script: format!("harmonia interactable run {interactable_id}"),
            show_only_if: "config_state=interactable".into(),
            completion_check: format!("sha256:{reference_sha}"),
            evidence: serde_json::Value::Null,
            extra: serde_json::Map::new(),
        };
        if let Some(prior) = &prior_same_id {
            refreshed.created_at = prior.created_at.clone();
            refreshed.refreshed_at = prior.refreshed_at.clone();
            refreshed.available_at = prior.available_at.clone();
            refreshed.silenced = prior.silenced;
            refreshed.silenced_at = prior.silenced_at.clone();
            refreshed.has_run = prior.has_run;
            refreshed.evidence = prior.evidence.clone();
            refreshed.extra = prior.extra.clone();
        } else if let Some(date) =
            config_reference_changed_at(manifest, &entry.source, &entry.target, &reference_bytes)
        {
            refreshed.extra.insert("reference_changed_at".into(), Value::String(date));
        }
        refreshed.extra.remove("ancestor_sha");
        refreshed.extra.insert("upstream_oid".into(), upstream_oid.map_or(Value::Null, Value::String));
        refreshed.extra.remove("slice");
        refreshed.extra.remove("generated_config");
        if generated_config {
            refreshed.extra.insert("generated_config".into(), Value::Bool(true));
        }
        if let Some((oid, details)) = slice {
            refreshed.extra.insert("ancestor_sha".into(), Value::String(oid));
            refreshed.extra.insert("slice".into(), details);
        }
        refreshed.extra.remove("config_act_binding");
        if let Some(binding) = &semantic_binding {
            refreshed.extra.insert("config_act_binding".into(), binding.clone());
        }
        let preflight = (|| -> Result<(), String> {
            super::accept::resolve_config_ownership(&refreshed)?;
            super::accept::prepare_config_act_continuation(&refreshed)?;
            Ok(())
        })();
        if let Err(reason) = preflight {
            eprintln!("actor=harmonia verb=offer id={id} outcome=refused signal={reason:?}");
            remove_ids.extend(feed.interactables.iter().filter(|item| is_own_config(item)).map(|item| item.id.clone()));
            feed.interactables.retain(|item| !is_own_config(item));
            continue;
        }
        crate::receipts::with_config_state_recognitions(|state| {
            state.insert(id.clone(), config_state.clone());
        });
        config.push(crate::ledger::ConfigProposal {
            id: id.clone(), state: config_state, source: proposal_bytes,
        });
        let unchanged = prior_same_id.as_ref().is_some_and(|prior| {
            serde_json::to_value(prior).ok() == serde_json::to_value(&refreshed).ok()
        });
        if !unchanged {
            // A changed offer supersedes the applicable prior rows for this surface.
            remove_ids.extend(
                feed.interactables
                    .iter()
                    .filter(|item| is_own_config(item))
                    .map(|item| item.id.clone()),
            );
            feed.interactables.retain(|item| !is_own_config(item));
            if let Some(prior) = &prior_same_id {
                refreshed.available_at = prior.available_at.clone();
            }
            refreshed.refreshed_at = now.clone();
            feed.interactables.push(refreshed);
            upsert_ids.insert(interactable_id.clone());
        }
        recognitions.push(recognition(state, Some(interactable_id)));
    }
    feed.interactables.sort_by(|a, b| a.id.cmp(&b.id));
    let published = persist_feed_with_config(
        &path,
        FeedPersistenceIntent::ConfigUpsert {
            entries: feed
                .interactables
                .iter()
                .filter(|item| upsert_ids.contains(&item.id))
                .cloned()
                .collect(),
            remove_ids,
            observed,
            checks,
            custody,
        },
        &config,
    )?.is_some();
    if !published {
        for recognition in &mut recognitions { recognition.interactable_id = None; }
    }
    Ok(recognitions)
}

/// Observe the declared link without following its leaf. A file collision is
/// not permission to replace it, even when the owner accepts a link proposal.
pub(crate) fn validated_symlink_observation(step: &ValidatedStep) -> Result<Value, String> {
    let path_arg = |key: &str| -> Result<PathBuf, String> {
        let value = step.args.get(key).and_then(Value::as_str)
            .ok_or_else(|| format!("validated-symlink-{key}-unresolved-{}", step.step_id))?;
        Ok(PathBuf::from(value))
    };
    validated_symlink_path_observation(&path_arg("source")?, &path_arg("target")?)
}

pub(crate) fn validated_symlink_path_observation(source: &Path, target: &Path) -> Result<Value, String> {
    for (key, path) in [("source", source), ("target", target)] {
        if !path.is_absolute() {
            return Err(format!("validated-symlink-{key}-not-absolute {}", path.display()));
        }
        if let crate::atoms::files::TargetClass::Refused(reason) =
            crate::atoms::files::classify_target(path)
        {
            return Err(format!("validated-symlink-{key}-refused-{reason}"));
        }
    }
    let source_bytes = read_regular_file_no_follow(source, "validated-symlink-source")?;
    let link_target = match crate::atoms::ask::nofollow_metadata(target) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let link = crate::atoms::ask::read_link(target)
                .map_err(|error| format!("validated-symlink-link-read-failed: {error}"))?;
            Some(link.to_str().ok_or("validated-symlink-link-target-not-utf8")?.to_owned())
        }
        Ok(_) => return Err(format!("validated-symlink-link-not-link {}", target.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("validated-symlink-link-observe-failed: {error}")),
    };
    Ok(serde_json::json!({
        "source": source, "target": target, "link_target": link_target,
        "source_sha256": format!("{:x}", Sha256::digest(&source_bytes)),
    }))
}

pub(crate) fn validated_symlink_proposal_id(
    module_id: &str,
    binding: &Value,
    observed: &Value,
) -> Result<String, String> {
    let identity = serde_json::json!({
        "module_id": module_id,
        "manifest_path": binding.get("manifest_path"),
        "execution_sha256": binding.get("execution_sha256").or_else(|| binding.get("manifest_sha256")),
        "target_step_id": binding.get("target_step_id"),
        "source": observed.get("source"), "target": observed.get("target"),
        "link_target": observed.get("link_target"),
        "source_sha256": observed.get("source_sha256"),
    });
    let bytes = serde_json::to_vec(&identity).map_err(|error| error.to_string())?;
    Ok(format!("config-proposal-{:x}", Sha256::digest(&bytes)))
}

/// Automatic presses project a pending configuration act, never the link.
/// Keep observation and publication under the same lock as owner acceptance.
pub(crate) fn refresh_validated_symlink(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<bool, String> {
    let path = crate::ledger::database_path();
    crate::ledger::with_proposal_transaction(|connection| {
        let observed = validated_symlink_observation(step)?;
        let feed = crate::ledger::load_proposals_on(connection)?;
        let target = PathBuf::from(observed["target"].as_str()
            .ok_or("validated-symlink-target-unresolved")?);
        let matching_ids = feed.interactables.iter()
            .filter(|item| item.module_id == manifest.id
                && item.target_path.as_ref() == Some(&target)
                && item.extra.get("validated_symlink").is_some_and(|value| !value.is_null()))
            .map(|item| item.id.clone()).collect::<BTreeSet<_>>();
        let retire = |feed, matching_ids: BTreeSet<String>| -> Result<bool, String> {
            if !matching_ids.is_empty() {
                let feed = compose_feed(connection, feed, &FeedPersistenceIntent::Upsert {
                    entries: Vec::new(), remove_ids: matching_ids, sort_by_id: true,
                })?;
                crate::ledger::save_proposals_on(connection, &feed, &[])?;
            }
            Ok(false)
        };
        if observed["link_target"] == observed["source"] {
            return retire(feed, matching_ids);
        }
        let binding = match config_act_offer_binding(manifest, &step.step_id, &target) {
            Ok(binding) => binding,
            Err(reason) => {
                eprintln!("actor=harmonia verb=offer kind=validated-symlink outcome=refused signal={reason:?}");
                return retire(feed, matching_ids);
            }
        };
        let id = validated_symlink_proposal_id(&manifest.id, &binding, &observed)?;
        let source_text = observed["source"].as_str()
            .ok_or("validated-symlink-source-unresolved")?;
        // Escape control characters and backslashes so even unusual valid
        // link names remain unambiguous single-line diff text and headers.
        let display_target = PathBuf::from(target.to_string_lossy().escape_debug().to_string());
        let before = observed["link_target"].as_str()
            .map(|current| format!("link → {}\n", current.escape_debug()))
            .unwrap_or_default();
        let after = format!("link → {}\n", source_text.escape_debug());
        let diff = proposal_diff(&display_target, before.as_bytes(), after.as_bytes());
        // The final proposal prune retires row-backed offers not produced by
        // this successful module observation. Link offers participate in that
        // same per-run lifecycle; neither a new nor a quiet offer is stale.
        let recognition = serde_json::json!({
            "module_id": manifest.id,
            "step_id": step.step_id,
            "config_state": "interactable",
            "target": observed["target"],
            "target_absent": observed["link_target"].is_null(),
            "reference_sha": observed["source_sha256"],
            "interactable_id": id,
            "validated_symlink": observed,
        });
        let prior = feed.interactables.iter().find(|item| item.id == id);
        let prior_state = crate::ledger::config_state(&path, &id)?;
        let unchanged = prior.is_some_and(|item| {
            item.extra.get("validated_symlink") == Some(&observed)
                && item.extra.get("config_act_binding") == Some(&binding)
                && item.diff == diff
        }) && prior_state.as_ref().is_some_and(|state| {
            state.get("validated_symlink") == Some(&observed)
                && state.get("config_act_binding") == Some(&binding)
        });
        let now = iso8601_now();
        let mut extra = prior.map(|item| item.extra.clone()).unwrap_or_default();
        extra.insert("validated_symlink".into(), observed.clone());
        extra.insert("config_act_binding".into(), binding.clone());
        let source = PathBuf::from(observed["source"].as_str()
            .ok_or("validated-symlink-source-unresolved")?);
        let item = Interactable {
            id: id.clone(), module_id: manifest.id.clone(),
            name: format!("{}: {}", manifest.id, step.step_id),
            description: format!("Enable {} after validating its configuration.", target.display()),
            kind: "hard-stamp".into(), target_path: Some(target.clone()),
            reference_source_path: Some(source.clone()),
            drift: DriftSummary { content: true, mode: false, ownership: false },
            created_at: prior.map(|item| item.created_at.clone()).unwrap_or_else(|| now.clone()),
            refreshed_at: now.clone(),
            available_at: prior.map(|item| item.available_at.clone()).unwrap_or_else(|| Some(now.clone())),
            silenced: prior.is_some_and(|item| item.silenced),
            silenced_at: prior.and_then(|item| item.silenced_at.clone()),
            has_run: false, mode: None, owner: None, group: None,
            source_sha: None, target_sha: None, commits_behind: None,
            live_sha: observed["link_target"].as_str()
                .map(|value| format!("{:x}", Sha256::digest(value.as_bytes()))),
            reference_sha: observed["source_sha256"].as_str().map(str::to_owned),
            recognition_score: None,
            diff,
            script: format!("harmonia interactable run {id}"),
            show_only_if: "link_state=drift".into(),
            completion_check: format!("symlink:{}", source.display()),
            evidence: Value::Null, extra,
        };
        let preflight = super::accept::prepare_config_act_continuation(&item)
            .and_then(|bound| bound.ok_or_else(|| "validated-symlink-manifest-binding-stale".into()))
            .and_then(|_| super::accept::preflight_symlink_validator(step));
        if let Err(reason) = preflight {
            eprintln!("actor=harmonia verb=offer id={id} outcome=refused signal={reason:?}");
            return retire(feed, matching_ids);
        }
        if unchanged {
            crate::receipts::with_config_state_recognitions(|state| {
                state.insert(id, recognition);
            });
            return Ok(true);
        }
        let mut state = prior_state.unwrap_or_else(|| serde_json::json!({}));
        let object = state.as_object_mut().ok_or("validated-symlink-state-not-object")?;
        object.insert("validated_symlink".into(), observed);
        object.insert("config_act_binding".into(), binding);
        object.insert("updated_at".into(), Value::String(now));
        let config = [crate::ledger::ConfigProposal {
            id: id.clone(), state,
            // A link acts on its declared source, not on a copied file snapshot.
            source: Vec::new(),
        }];
        let feed = compose_feed(connection, feed, &FeedPersistenceIntent::Upsert {
            entries: vec![item],
            remove_ids: matching_ids.into_iter().filter(|candidate| candidate != &id).collect(),
            sort_by_id: true,
        })?;
        crate::ledger::save_proposals_on(connection, &feed, &config)?;
        crate::receipts::with_config_state_recognitions(|state| {
            state.insert(id, recognition);
        });
        Ok(true)
    })
}

pub(crate) fn config_act_binding(
    manifest: &LadderManifest,
    step_id: &str,
) -> Result<Value, String> {
    let manifest_path = if manifest.base_dir.is_absolute() { manifest.base_dir.join("manifest.json") }
        else { std::env::current_dir().map_err(|error| format!("config-act-manifest-cwd-failed: {error}"))?.join(&manifest.base_dir).join("manifest.json") };
    if manifest_path.file_name().and_then(|name| name.to_str()) != Some("manifest.json")
        || manifest_path.parent().and_then(Path::file_name).and_then(|name| name.to_str()) != Some(manifest.id.as_str())
    {
        return Err("config-act-manifest-binding-invalid".into());
    }
    let metadata = crate::atoms::ask::nofollow_metadata(&manifest_path).map_err(|error| {
        format!("config-act-manifest-stat-failed {}: {error}", manifest_path.display())
    })?;
    if !metadata.file_type().is_file() || metadata.len() > 256 * 1024 {
        return Err("config-act-manifest-not-regular-or-too-large".into());
    }
    let bytes = read_regular_file_no_follow(&manifest_path, "config-act-manifest")?;
    let source_step_id = crate::receipts::config_source_step().unwrap_or_else(|| step_id.to_owned());
    if !manifest.ladder.iter().any(|step| step.step_id == source_step_id) {
        return Err("config-act-source-step-binding-invalid".into());
    }
    let selected_profile_index = manifest.selected_profile_index.as_ref().map(|path| {
        if path.is_absolute() { Ok(path.clone()) } else {
            std::env::current_dir().map(|cwd| cwd.join(path))
                .map_err(|error| format!("config-act-profile-cwd-failed: {error}"))
        }
    }).transpose()?;
    Ok(serde_json::json!({
        "manifest_path": manifest_path,
        "manifest_sha256": format!("{:x}", Sha256::digest(&bytes)),
        "target_step_id": source_step_id,
        "active_lane": crate::receipts::config_active_lane(),
        "selected_profile_index": selected_profile_index,
    }))
}

pub(crate) fn config_act_offer_binding(
    manifest: &LadderManifest,
    step_id: &str,
    target: &Path,
) -> Result<Value, String> {
    let manifest_path = manifest.base_dir.join("manifest.json");
    let manifest_path = if manifest_path.is_absolute() {
        manifest_path
    } else {
        std::env::current_dir()
            .map_err(|error| format!("config-act-manifest-cwd-failed: {error}"))?
            .join(manifest_path)
    };
    if manifest_path.file_name().and_then(|name| name.to_str()) != Some("manifest.json")
        || manifest_path.parent().and_then(Path::file_name).and_then(|name| name.to_str())
            != Some(manifest.id.as_str())
    {
        return Err("config-act-manifest-binding-invalid".into());
    }
    let metadata = crate::atoms::ask::nofollow_metadata(&manifest_path).map_err(|error| {
        format!("config-act-manifest-stat-failed {}: {error}", manifest_path.display())
    })?;
    if !metadata.file_type().is_file() || metadata.len() > 256 * 1024 {
        return Err("config-act-manifest-not-regular-or-too-large".into());
    }
    let bytes = read_regular_file_no_follow(&manifest_path, "config-act-manifest")?;
    let selected_profile_index = manifest.selected_profile_index.as_ref().map(|path| {
        if path.is_absolute() { Ok(path.clone()) } else {
            std::env::current_dir().map(|cwd| cwd.join(path))
                .map_err(|error| format!("config-act-profile-cwd-failed: {error}"))
        }
    }).transpose()?;
    let current = crate::tools::ladder::load_ladder_manifest_with_context(
        &manifest_path, false, selected_profile_index.as_deref(),
    )?;
    if current.id != manifest.id {
        return Err("config-act-module-binding-stale".into());
    }
    let source_step_id = crate::receipts::config_source_step().unwrap_or_else(|| step_id.to_owned());
    let active_lane = crate::receipts::config_active_lane();
    let execution_sha = super::accept::config_act_execution_digest(
        &current, &source_step_id, target, active_lane.as_deref(),
    )?;
    if read_regular_file_no_follow(&manifest_path, "config-act-manifest")? != bytes {
        return Err("config-act-manifest-changed-during-binding".into());
    }
    Ok(serde_json::json!({
        "manifest_path": manifest_path,
        "manifest_sha256": format!("{:x}", Sha256::digest(&bytes)),
        "execution_sha256": execution_sha,
        "target_step_id": source_step_id,
        "active_lane": active_lane,
        "selected_profile_index": selected_profile_index,
    }))
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct ConfigRecognition {
    pub(crate) config_state: String,
    pub(crate) score: f64,
    pub(crate) reference_id: Option<String>,
    pub(crate) nearest_reference: Option<String>,
    pub(crate) target: PathBuf,
    pub(crate) live_sha: Option<String>,
    pub(crate) target_absent: bool,
    pub(crate) reference_sha: String,
    pub(crate) interactable_id: Option<String>,
}
