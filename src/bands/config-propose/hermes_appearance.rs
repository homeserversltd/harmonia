use crate::bands::config_propose::{persist_feed_with_intent, FeedPersistenceIntent};
use crate::interactables::{DriftSummary, Interactable, InteractablesFeed};
use crate::tools::ladder::{LadderManifest, ValidatedStep};
use crate::tools::hermes_appearance::*;
use crate::OperationOutcome;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MODULE_ID: &str = "hermes-appearance";
const KIND: &str = "hermes-appearance";
const RECEIPT_SCHEMA: &str = "harmonia.interactables.hermes_appearance.receipt.v1";
#[derive(Debug, Deserialize)]
struct Evidence {
    skin_name: String,
    skin_sha256: String,
    homes: Vec<HomeEvidence>,
}
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
struct HomeEvidence {
    home: String,
    selected_skin: Option<String>,
    skin_sha256: Option<String>,
}
#[derive(Debug)]
struct HomePlan {
    home: Home,
    before: Observation,
    config_backup: Option<PathBuf>,
    skin_backup: Option<PathBuf>,
    skin_changed: bool,
    config_attempted: bool,
    created_skins_dir: bool,
}
#[derive(Debug)]
enum AssetChange {
    Created { home: Home },
    Replaced {
        home: Home,
        prior_bytes: Vec<u8>,
        mode: u32,
        backup: PathBuf,
    },
}

fn receipt_seat() -> Result<&'static crate::atoms::ask::mint_seats::Seat, String> {
    crate::atoms::ask::mint_seats::interactables_at_start()
        .hermes_appearance_receipt
        .as_ref()
        .map_err(|_| "hermes-appearance-receipt-seat-unavailable".to_string())
}

fn preflight_home_backup(home: &Home, selected_skin: Option<&str>) -> Result<(), &'static str> {
    if selected_skin != Some(SKIN_NAME) {
        preflight_config_backup(home).map_err(|_| "hermes-appearance-config-backup-path-unsafe")?;
    }
    Ok(())
}

pub(crate) fn execute_validated_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    source_module_dir: &Path,
) -> Result<OperationOutcome, String> {
    if manifest.id != MODULE_ID || step.tool != MODULE_ID || step.permutation != "offer" {
        return Err("hermes-appearance-module-route-invalid".into());
    }
    if !step.args.is_empty() {
        return Err("hermes-appearance-offer-arguments-unsupported".into());
    }
    let asset = source_module_dir.join("files_root/skins/homeserver-llc.yaml");
    let asset_bytes = read_source_asset(&asset)?;
    let Some(runtime) = discover_runtime()? else {
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: "hermes-appearance-no-existing-hermes-home".into(),
            command: None,
        });
    };
    let state_path = crate::ledger::database_path();
    let feed = crate::interactables::load_feed(&state_path)?;
    let adopted = adopted_homes(&feed, MODULE_ID)?;
    let mut blocker = receipt_seat().err();
    let homes = if blocker.is_none() { enumerate_homes(&runtime, true)? } else { Vec::new() };
    let mut snapshots = Vec::new();
    for home in homes {
        if adopted.contains(home.path.to_string_lossy().as_ref()) {
            continue;
        }
        let before = observe_home(&runtime, &home)?;
        if let Err(reason) = preflight_home_backup(&home, before.selected_skin.as_deref()) {
            blocker = Some(reason.to_owned());
            break;
        }
        snapshots.push(HomeEvidence {
            home: home.path.to_string_lossy().into_owned(),
            selected_skin: before.selected_skin,
            skin_sha256: before.skin_sha256,
        });
    }
    let entry = if snapshots.is_empty() || blocker.is_some() {
        None
    } else {
        Some(make_offer(&asset, &snapshots)?)
    };
    let requested_offer = entry.is_some();
    let writes = persist_feed_with_intent(
        &state_path,
        FeedPersistenceIntent::HermesAppearanceOffer {
            module_id: MODULE_ID.into(),
            entry,
        },
    )?;
    let message = if let Some(reason) = blocker.as_deref() {
        reason
    } else if snapshots.is_empty() {
        "hermes-appearance-no-unadopted-homes"
    } else if writes == 0 {
        "hermes-appearance-offer-current"
    } else {
        "hermes-appearance-owner-offer-recorded"
    };
    let _ = (module_dir, asset_bytes);
    Ok(OperationOutcome {
        ok: true,
        changed: writes > 0,
        skipped: !requested_offer || writes == 0,
        message: message.into(),
        command: None,
    })
}

pub(crate) fn run_interactable_value(
    state_path: &Path,
    item: &Interactable,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> crate::interactables::ActionOutcome {
    match run_interactable_value_inner(state_path, item, invocation) {
        Ok(outcome) => outcome,
        Err(reason) => crate::interactables::ActionOutcome::failure(reason),
    }
}

/// This projection reads the exact offered paths, without running Hermes's
/// Python imports, consulting account services, or opening a ledger writer.
pub(super) fn is_currently_listable(item: &Interactable) -> bool {
    let check = || -> Option<bool> {
        let evidence: Evidence = serde_json::from_value(item.evidence.clone()).ok()?;
        if item.module_id != MODULE_ID || evidence.skin_name != SKIN_NAME
            || evidence.skin_sha256 != SKIN_SHA256 || evidence.homes.is_empty()
            || item.id != offer_id(&evidence.homes).ok()?
        {
            return Some(false);
        }
        let mut seen = BTreeSet::new();
        let mut needs_change = false;
        for snapshot in &evidence.homes {
            let path = PathBuf::from(&snapshot.home);
            if !path.is_absolute() || !seen.insert(snapshot.home.as_str()) {
                return Some(false);
            }
            let metadata = crate::atoms::ask::nofollow_metadata(&path).ok()?;
            if metadata.uid() == 0 { return Some(false); }
            let home = Home {
                name: String::new(),
                config: path.join("config.yaml"),
                skins: path.join("skins"),
                asset: path.join("skins").join(format!("{SKIN_NAME}.yaml")),
                path, uid: metadata.uid(), gid: metadata.gid(),
            };
            preflight_home(&home).ok()?;
            let bytes = crate::atoms::ask::read_regular_nofollow_optional(&home.config).ok()??;
            let text = std::str::from_utf8(&bytes).ok()?;
            let config: Option<Value> = serde_saphyr::from_str(text).ok()?;
            let config = config.unwrap_or_else(|| json!({}));
            let selected = match config.as_object()?.get("display") {
                None => None,
                Some(section) => match section.as_object()?.get("skin") {
                    None | Some(Value::Null) => None,
                    Some(value) => Some(value.as_str()?),
                },
            };
            let asset = crate::atoms::ask::read_regular_nofollow_optional(&home.asset).ok()?
                .map(|bytes| format!("{:x}", Sha256::digest(bytes)));
            if selected != snapshot.selected_skin.as_deref() || asset != snapshot.skin_sha256 {
                return Some(false);
            }
            needs_change |= selected != Some(SKIN_NAME) || asset.as_deref() != Some(SKIN_SHA256);
        }
        Some(needs_change)
    };
    check().unwrap_or(false)
}

fn run_interactable_value_inner(
    state_path: &Path,
    item: &Interactable,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<crate::interactables::ActionOutcome, String> {
    if invocation.is_none() { return Err("hermes-appearance-invocation-key-missing".into()); }
    let witness = internal_owner_acceptance();
    if item.kind != KIND || item.module_id != MODULE_ID {
        return Err("hermes-appearance-interactable-identity-invalid".into());
    }
    let evidence: Evidence = serde_json::from_value(item.evidence.clone())
        .map_err(|_| "hermes-appearance-evidence-invalid".to_string())?;
    if evidence.skin_name != SKIN_NAME || evidence.skin_sha256 != SKIN_SHA256 || evidence.homes.is_empty()
        || item.id != offer_id(&evidence.homes)? {
        return Err("hermes-appearance-evidence-identity-invalid".into());
    }
    let seat = receipt_seat()?;
    let source = item.reference_source_path.as_deref()
        .ok_or_else(|| "hermes-appearance-source-absent".to_string())?;
    let asset_bytes = read_source_asset(source)?;
    let Some(runtime) = discover_runtime()? else {
        return record_preflight_failure(state_path, item, &evidence, seat, "hermes-appearance-no-existing-hermes-home", None);
    };
    let current_homes = match enumerate_homes(&runtime, false) {
        Ok(homes) => homes,
        Err(_) => return record_preflight_failure(state_path, item, &evidence, seat, "hermes-appearance-home-discovery-failed", None),
    };
    let by_path = current_homes.iter().map(|home| (home.path.to_string_lossy().into_owned(), home.clone())).collect::<BTreeMap<_, _>>();
    let mut observed = BTreeMap::<String, Observation>::new();
    let mut snapshot_states = Vec::<Result<(Home, Observation), &'static str>>::with_capacity(evidence.homes.len());
    let mut seen = BTreeSet::new();
    for snapshot in &evidence.homes {
        if !Path::new(&snapshot.home).is_absolute() || !seen.insert(snapshot.home.clone()) {
            snapshot_states.push(Err("hermes-appearance-snapshot-invalid"));
            continue;
        }
        let Some(mut home) = by_path.get(&snapshot.home).cloned() else {
            snapshot_states.push(Err("hermes-appearance-snapshot-home-no-longer-declared"));
            continue;
        };
        if ensure_no_symlink_components(&home.path).is_err() {
            snapshot_states.push(Err("hermes-appearance-unsafe-home-target"));
            continue;
        }
        let home_meta = match crate::atoms::ask::nofollow_metadata(&home.path) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() && meta.uid() == runtime.uid => meta,
            _ => {
                snapshot_states.push(Err("hermes-appearance-unsafe-home-target"));
                continue;
            }
        };
        home.uid = home_meta.uid();
        home.gid = home_meta.gid();
        if preflight_home(&home).is_err() {
            snapshot_states.push(Err("hermes-appearance-unsafe-home-target"));
            continue;
        }
        let current = match observe_home(&runtime, &home) {
            Ok(current) => current,
            Err(_) => {
                snapshot_states.push(Err("hermes-appearance-config-unreadable"));
                continue;
            }
        };
        observed.insert(snapshot.home.clone(), current.clone());
        snapshot_states.push(Ok((home, current)));
    }
    let all_snapshots_observed = snapshot_states.len() == evidence.homes.len()
        && snapshot_states.iter().all(|state| state.is_ok());
    let snapshot_drifted = all_snapshots_observed
        && snapshot_states.iter().zip(&evidence.homes).any(|(state, snapshot)| match state {
            Ok((_, current)) => current.selected_skin.as_ref() != snapshot.selected_skin.as_ref()
                || current.skin_sha256.as_ref() != snapshot.skin_sha256.as_ref(),
            Err(_) => false,
        });
    if snapshot_drifted {
        let homes = evidence.homes.iter().map(|snapshot| {
            let current = observed.get(&snapshot.home)
                .ok_or_else(|| "hermes-appearance-snapshot-readback-absent".to_string())?;
            Ok(json!({
                "home": snapshot.home,
                "ok": true,
                "changed": false,
                "before_skin": snapshot.selected_skin,
                "after_skin": current.selected_skin,
                "skin_sha256_before": snapshot.skin_sha256,
                "skin_sha256_after": current.skin_sha256,
                "config_backup_path": Value::Null,
                "asset_backup_path": Value::Null,
            }))
        }).collect::<Result<Vec<_>, String>>()?;
        let receipt = json!({
            "schema": RECEIPT_SCHEMA, "ok": true, "id": item.id, "kind": KIND,
            "changed": false, "superseded": true, "skin_name": evidence.skin_name,
            "skin_sha256": evidence.skin_sha256, "module_id": MODULE_ID, "homes": homes,
            "first_missing_signal": "hermes-appearance-snapshot-superseded",
        });
        seat.validate(&receipt).map_err(|_| "hermes-appearance-receipt-seat-desync".to_string())?;
        persist_feed_with_intent(state_path, FeedPersistenceIntent::CompleteHermesAppearance {
            module_id: MODULE_ID.into(),
            item_id: item.id.clone(),
            disposition: Some(crate::ledger::CompletionDisposition::Superseded),
            changed: false,
            receipt: receipt.clone(),
        })?;
        return crate::interactables::ActionOutcome::receipt(receipt, true, None);
    }
    let already_true = snapshot_states.len() == evidence.homes.len()
        && snapshot_states.iter().all(|state| match state {
            Ok((_, current)) => current.selected_skin.as_deref() == Some(SKIN_NAME)
                && current.skin_sha256.as_deref() == Some(SKIN_SHA256),
            Err(_) => false,
        });
    if already_true {
        let plans = snapshot_states.iter().filter_map(|state| {
            state.as_ref().ok().map(|(home, current)| HomePlan {
                home: home.clone(),
                before: current.clone(),
                config_backup: None,
                skin_backup: None,
                skin_changed: false,
                config_attempted: false,
                created_skins_dir: false,
            })
        }).collect::<Vec<_>>();
        let mut receipt = build_receipt(item, true, false, &evidence, &plans, None);
        apply_actual_rows(&mut receipt, &plans, &observed, true);
        receipt["changed"] = json!(false);
        seat.validate(&receipt).map_err(|_| "hermes-appearance-receipt-seat-desync".to_string())?;
        persist_feed_with_intent(state_path, FeedPersistenceIntent::CompleteHermesAppearance {
            module_id: MODULE_ID.into(),
            item_id: item.id.clone(),
            disposition: Some(crate::ledger::CompletionDisposition::AlreadyTrue),
            changed: false,
            receipt: receipt.clone(),
        })?;
        return crate::interactables::ActionOutcome::receipt(receipt, true, None);
    }
    let mut plans = Vec::new();
    let mut first_missing = None;
    for (snapshot, state) in evidence.homes.iter().zip(snapshot_states) {
        let (home, current) = match state {
            Ok(observation) => observation,
            Err(signal) => {
                first_missing.get_or_insert(signal);
                continue;
            }
        };
        if current.selected_skin != snapshot.selected_skin {
            first_missing.get_or_insert("hermes-appearance-stale-selected-skin");
            continue;
        }
        if current.skin_sha256 != snapshot.skin_sha256 {
            first_missing.get_or_insert("hermes-appearance-stale-skin-asset");
            continue;
        }
        if let Err(reason) = preflight_home_backup(&home, current.selected_skin.as_deref()) {
            first_missing.get_or_insert(reason);
            continue;
        }
        plans.push(HomePlan {
            home,
            before: current,
            config_backup: None,
            skin_backup: None,
            skin_changed: false,
            config_attempted: false,
            created_skins_dir: false,
        });
    }
    if seen.len() != evidence.homes.len() {
        first_missing.get_or_insert("hermes-appearance-snapshot-invalid");
    }
    if plans.len() != evidence.homes.len() || first_missing.is_some() {
        return persist_preflight_failure(state_path, item, &evidence, seat, first_missing.unwrap_or("hermes-appearance-preflight-failed"), &observed);
    }
    let mut shell = build_receipt(item, false, false, &evidence, &plans, None);
    seat.validate(&shell).map_err(|_| "hermes-appearance-receipt-seat-desync".to_string())?;

    // Preserve each changed user config with Hermes's bounded native backup primitive before
    // touching any appearance target. A missing/empty config has no prior user bytes to back up.
    for plan in &mut plans {
        if plan.before.selected_skin != Some(SKIN_NAME.to_string()) {
            match mutating_adapter(&runtime, "backup", &plan.home, None, invocation) {
                Ok(reply) if reply.ok => plan.config_backup = reply.backup_path,
                _ => return persist_preflight_failure(state_path, item, &evidence, seat, "hermes-appearance-config-backup-failed", &observed),
            }
        }
    }
    let mut asset_changes = Vec::new();
    let mut failure = None;
    for plan in &mut plans {
        if plan.before.skin_sha256.as_deref() == Some(SKIN_SHA256) {
            continue;
        }
        if !plan.home.skins.exists() {
            match create_skins_dir(&witness, &plan.home, invocation) {
                Ok(created) => plan.created_skins_dir = created,
                Err(_) => {
                    failure = Some("hermes-appearance-skins-directory-create-failed");
                    break;
                }
            }
        }
        match install_asset(&witness, &plan.home, &asset_bytes, item, state_path, invocation) {
            Ok(change) => {
                plan.skin_changed = true;
                if let Some(change) = change {
                    match &change {
                        AssetChange::Replaced { backup, .. } => plan.skin_backup = Some(backup.clone()),
                        AssetChange::Created { .. } => {}
                    }
                    asset_changes.push(change);
                }
            }
            Err(_) => {
                failure = Some("hermes-appearance-skin-asset-write-failed");
                break;
            }
        }
    }
    if failure.is_none() {
        for plan in &mut plans {
            if plan.before.selected_skin == Some(SKIN_NAME.to_string()) {
                continue;
            }
            plan.config_attempted = true;
            match mutating_adapter(&runtime, "set", &plan.home, None, invocation) {
                Ok(reply) if reply.ok => {}
                _ => {
                    failure = Some("hermes-appearance-native-config-write-failed");
                    break;
                }
            }
        }
    }
    if failure.is_none() {
        for plan in &plans {
            let observed_now = observe_home(&runtime, &plan.home);
            let loaded = adapter(&runtime, "load", &plan.home, None);
            let good_loader = loaded.as_ref().is_ok_and(|reply| {
                reply.ok
                    && reply.loader_name.as_deref() == Some(SKIN_NAME)
                    && reply.background.as_deref() == Some("#000000")
                    && reply.banner_logo.as_deref().is_some_and(|logo| !logo.trim().is_empty())
            });
            let good_config = observed_now.as_ref().is_ok_and(|value| value.selected_skin.as_deref() == Some(SKIN_NAME));
            let good_asset = observed_now.as_ref().is_ok_and(|value| value.skin_sha256.as_deref() == Some(SKIN_SHA256));
            if !good_loader || !good_config || !good_asset {
                failure = Some("hermes-appearance-post-write-verification-failed");
                break;
            }
        }
    }
    if let Some(signal) = failure {
        let rollback_signal = rollback(&witness, &runtime, &mut plans, &mut asset_changes, &asset_bytes, item, state_path, invocation);
        let actual = observe_final_homes(&runtime, &plans);
        let mut receipt = build_receipt(item, false, false, &evidence, &plans, Some(signal));
        apply_actual_rows(&mut receipt, &plans, &actual, false);
        if let Some(rollback_signal) = rollback_signal {
            receipt["rollback_signal"] = json!(rollback_signal);
        }
        seat.validate(&receipt).map_err(|_| "hermes-appearance-receipt-seat-desync".to_string())?;
        persist_feed_with_intent(state_path, FeedPersistenceIntent::CompleteHermesAppearance {
            module_id: MODULE_ID.into(),
            item_id: item.id.clone(),
            disposition: None,
            changed: receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),
            receipt: receipt.clone(),
        })?;
        return crate::interactables::ActionOutcome::receipt(receipt, true, Some(signal.into()));
    }

    let actual = observe_final_homes(&runtime, &plans);
    let mut receipt = build_receipt(item, true, false, &evidence, &plans, None);
    apply_actual_rows(&mut receipt, &plans, &actual, true);
    let changed = receipt.get("homes").and_then(Value::as_array).is_some_and(|rows| rows.iter().any(|row| row.get("changed").and_then(Value::as_bool) == Some(true)));
    receipt["changed"] = json!(changed);
    if receipt.get("ok").and_then(Value::as_bool) != Some(true) {
        let signal = "hermes-appearance-final-readback-failed";
        let rollback_signal = rollback(&witness, &runtime, &mut plans, &mut asset_changes, &asset_bytes, item, state_path, invocation);
        let actual = observe_final_homes(&runtime, &plans);
        let mut failed = build_receipt(item, false, false, &evidence, &plans, Some(signal));
        apply_actual_rows(&mut failed, &plans, &actual, false);
        if let Some(rollback_signal) = rollback_signal { failed["rollback_signal"] = json!(rollback_signal); }
        seat.validate(&failed).map_err(|_| "hermes-appearance-receipt-seat-desync".to_string())?;
        persist_feed_with_intent(state_path, FeedPersistenceIntent::CompleteHermesAppearance {
            module_id: MODULE_ID.into(),
            item_id: item.id.clone(),
            disposition: None,
            changed: failed.get("changed").and_then(Value::as_bool).unwrap_or(false),
            receipt: failed.clone(),
        })?;
        return crate::interactables::ActionOutcome::receipt(failed, true, Some(signal.into()));
    }
    let disposition = Some(crate::ledger::CompletionDisposition::Applied);
    seat.validate(&receipt).map_err(|_| "hermes-appearance-receipt-seat-desync".to_string())?;
    if let Err(error) = persist_feed_with_intent(state_path, FeedPersistenceIntent::CompleteHermesAppearance {
        module_id: MODULE_ID.into(),
        item_id: item.id.clone(),
        disposition,
        changed,
        receipt: receipt.clone(),
    }) {
        let rollback_signal = rollback(&witness, &runtime, &mut plans, &mut asset_changes, &asset_bytes, item, state_path, invocation);
        let actual = observe_final_homes(&runtime, &plans);
        let mut failed = build_receipt(item, false, false, &evidence, &plans, Some("hermes-appearance-completion-persist-failed"));
        apply_actual_rows(&mut failed, &plans, &actual, false);
        if let Some(signal) = rollback_signal { failed["rollback_signal"] = json!(signal); }
        let _ = persist_feed_with_intent(state_path, FeedPersistenceIntent::CompleteHermesAppearance {
            module_id: MODULE_ID.into(),
            item_id: item.id.clone(),
            disposition: None,
            changed: failed.get("changed").and_then(Value::as_bool).unwrap_or(false),
            receipt: failed,
        });
        return Err(format!("hermes-appearance-completion-persist-failed: {error}"));
    }
    if changed {
        super::backups::retire_completed(state_path, &item.id)?;
    }
    crate::interactables::ActionOutcome::receipt(receipt, true, None)
}

pub(crate) fn has_current_successful_completion(_feed: &InteractablesFeed, item_id: &str) -> Result<bool, String> {
    crate::ledger::appearance_completed(MODULE_ID, item_id)
}

fn make_offer(source: &Path, homes: &[HomeEvidence]) -> Result<Interactable, String> {
    let evidence = json!({"skin_name": SKIN_NAME, "skin_sha256": SKIN_SHA256, "homes": homes});
    let id = offer_id(homes)?;
    let now = now();
    let diff = offer_diff(homes);
    Ok(Interactable {
        id: id.clone(), module_id: MODULE_ID.into(), name: "Adopt HOMESERVER LLC Hermes appearance".into(),
        description: "Seed the existing homeserver-llc skin in the named existing Hermes homes; later owner choices remain untouched.".into(),
        kind: KIND.into(), target_path: None, reference_source_path: Some(source.to_path_buf()),
        drift: DriftSummary { content: false, mode: false, ownership: false },
        created_at: now.clone(), refreshed_at: now.clone(), available_at: Some(now),
        silenced: false, silenced_at: None, has_run: false, mode: None, owner: None, group: None,
        source_sha: None, target_sha: None, commits_behind: None, live_sha: None, reference_sha: Some(SKIN_SHA256.into()),
        recognition_score: None, diff: Some(diff), script: format!("harmonia interactable run {id}"),
        show_only_if: "hermes-appearance-offer-present".into(), completion_check: format!("skin-sha256:{SKIN_SHA256}"),
        evidence, extra: serde_json::Map::new(),
    })
}
fn offer_diff(homes: &[HomeEvidence]) -> String {
    let mut diff = format!("Hermes appearance adoption\nSkin: {SKIN_NAME}\nAsset SHA256: {SKIN_SHA256}\nNamed existing homes:\n");
    for home in homes {
        diff.push_str(&format!("- {} selected_skin={} skin_sha256={}\n", home.home, json_string(&home.selected_skin), json_string(&home.skin_sha256)));
    }
    diff.push_str("\nOne owner tap copies the exact skin and selects it in only these homes. Later manual skin choices are not reconverged.\n");
    diff
}

pub(crate) fn constrain_offer_to_unadopted(
    mut entry: Interactable,
    adopted: &BTreeSet<String>,
) -> Option<Interactable> {
    if adopted.is_empty() {
        return Some(entry);
    }
    let mut evidence: Evidence = serde_json::from_value(entry.evidence.clone()).ok()?;
    evidence.homes.retain(|home| !adopted.contains(&home.home));
    if evidence.homes.is_empty() {
        return None;
    }
    let id = offer_id(&evidence.homes).ok()?;
    entry.evidence = json!({
        "skin_name": evidence.skin_name,
        "skin_sha256": evidence.skin_sha256,
        "homes": &evidence.homes,
    });
    entry.id = id.clone();
    entry.script = format!("harmonia interactable run {id}");
    entry.diff = Some(offer_diff(&evidence.homes));
    Some(entry)
}

fn offer_id(homes: &[HomeEvidence]) -> Result<String, String> {
    let evidence = json!({"skin_name": SKIN_NAME, "skin_sha256": SKIN_SHA256, "homes": homes});
    let bytes = serde_json::to_vec(&evidence).map_err(|_| "hermes-appearance-evidence-serialize-failed")?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    Ok(format!("hermes-appearance-{}", &digest[..24]))
}
fn json_string<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".into())
}
fn adopted_homes(_feed: &InteractablesFeed, module_id: &str) -> Result<BTreeSet<String>, String> {
    crate::ledger::adopted_homes(module_id)
}

fn read_source_asset(path: &Path) -> Result<Vec<u8>, String> {
    let meta = crate::atoms::ask::nofollow_metadata(path).map_err(|_| "hermes-appearance-source-asset-missing")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() != 1867 {
        return Err("hermes-appearance-source-asset-identity-invalid".into());
    }
    let bytes = crate::atoms::ask::bytes(path).map_err(|_| "hermes-appearance-source-asset-unreadable")?;
    if format!("{:x}", Sha256::digest(&bytes)) != SKIN_SHA256 {
        return Err("hermes-appearance-source-asset-digest-mismatch".into());
    }
    Ok(bytes)
}
fn open_directory(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)
}

fn remove_skins_dir(witness: &OwnerAcceptance, home: &Home, invocation: Option<&crate::atoms::r#do::InvocationKey>) -> Result<(), String> {
    let parent = open_directory(&home.path).map_err(|error| error.to_string())?;
    one_shot_atom("remove-dir", &home.skins, invocation, |authorization, key| {
        crate::tools::hermes_appearance::internal_owner_remove_empty_at(
            authorization, *key, witness, &parent, OsStr::new("skins"), &home.skins,
        )
    })
}

// Each call is already gated by its caller's comparison or rollback decision.
// The one-shot observation carries that decision, while the closed verb retains
// its own native readback and error semantics.
fn one_shot_atom<T>(
    operation: &str, target: &Path, invocation: Option<&crate::atoms::r#do::InvocationKey>,
    act: impl FnOnce(crate::atoms::comparison::ActionAuthorization, &crate::atoms::r#do::InvocationKey) -> Result<T, String>,
) -> Result<T, String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"path": target}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "hermes-appearance", operation, "",
    ));
    let mut result = None;
    let outcome = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, invocation, || Ok(json!(true)), |_| Ok(CompareOutcome::Different),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| { result = Some(act(authorization, key)?); Ok(Value::Null) },
        |_, _, _| Ok(()),
    )?;
    match outcome {
        CompareOutcome::Different => result.ok_or_else(|| format!("{operation}-not-executed")),
        other => Err(format!("{operation}-unexpected-outcome:{other:?}")),
    }
}

// Preserve native IO error kinds for create-new races while letting the
// envelope record failed primitives as failures, not successful actions.
fn one_shot_io<T>(
    operation: &str, target: &Path, invocation: Option<&crate::atoms::r#do::InvocationKey>,
    act: impl FnOnce(crate::atoms::comparison::ActionAuthorization, &crate::atoms::r#do::InvocationKey) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut native_error = None;
    let result = one_shot_atom(operation, target, invocation, |authorization, key| {
        act(authorization, key).map_err(|error| {
            let message = error.to_string();
            native_error = Some(error);
            message
        })
    });
    result.map_err(|error| native_error.unwrap_or_else(|| std::io::Error::other(error)))
}

// The caller has already compared the exact target and owns the enclosing
// multi-home rollback. Keep OwnerAcceptance at the actual projectio crossing.
fn owner_atom<T>(operation: &str, target: &Path, invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mut observe: impl FnMut() -> Result<Value, String>,
    compare: impl FnMut(&Value) -> Result<crate::atoms::envelope::CompareOutcome, String>,
    act: impl FnOnce(crate::atoms::comparison::ActionAuthorization, &crate::atoms::r#do::InvocationKey) -> Result<(T, Value), String>) -> Result<Option<T>, String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"path": target}), true);
    let result_value = std::cell::RefCell::new(None);
    // The native action already performed its own readback. Reuse that
    // witness so a second observation cannot lose an already-made change.
    let observed_after = std::cell::RefCell::new(None::<Value>);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "hermes-appearance", operation, ""));
    let result = crate::atoms::comparison::execute_envelope_once(&mut envelope, invocation,
        || match observed_after.borrow().as_ref() { Some(value) => Ok(value.clone()), None => observe() }, compare,
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| { let (value, after) = act(authorization, key)?; *observed_after.borrow_mut() = Some(after); *result_value.borrow_mut() = Some(value); Ok(Value::Null) },
        |_, _, _| Ok(()));
    match result? {
        CompareOutcome::Current => Ok(None),
        CompareOutcome::Different => result_value.into_inner().map(Some).ok_or_else(|| format!("{operation}-not-executed")),
        outcome => Err(format!("{operation}-unexpected-outcome:{outcome:?}")),
    }
}

fn create_skins_dir(witness: &OwnerAcceptance, home: &Home, invocation: Option<&crate::atoms::r#do::InvocationKey>) -> Result<bool, String> {
    match crate::atoms::ask::nofollow_metadata(&home.skins) {
        Ok(_) => { preflight_home(home)?; Ok(false) },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_skins_dir_inner(witness, home, invocation),
        Err(_) => Err("hermes-skins-directory-stat-failed".into()),
    }
}

fn create_skins_dir_inner(witness: &OwnerAcceptance, home: &Home, invocation: Option<&crate::atoms::r#do::InvocationKey>) -> Result<bool, String> {
    let parent = open_directory(&home.path).map_err(|_| "hermes-skins-directory-create-failed")?;
    let dir = match one_shot_io("make-dir", &home.skins, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_make_dir_at(a, *k, witness, &parent, OsStr::new("skins"), 0o700, Some(&home.skins))) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return preflight_home(home).map(|()| false),
        Err(_) => return Err("hermes-skins-directory-create-failed".into()),
    };
    let result = (|| {
        if crate::atoms::os::effective_uid() == 0 {
            one_shot_atom("change-owner", &home.skins, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_fd_chown(a, *k, witness, &dir, home.uid, home.gid, Some(&home.skins)).map_err(|e| e.to_string()))
                .map_err(|_| "hermes-skins-directory-owner-set-failed")?;
        }
        preflight_home(home)
    })();
    if result.is_err() {
        let _ = one_shot_atom("remove-dir", &home.skins, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_remove_empty_at(a, *k, witness, &parent, OsStr::new("skins"), &home.skins));
    }
    result.map(|()| true)
}

fn install_asset(witness: &OwnerAcceptance, home: &Home, bytes: &[u8], item: &Interactable, state_path: &Path, invocation: Option<&crate::atoms::r#do::InvocationKey>) -> Result<Option<AssetChange>, String> {
    match crate::atoms::ask::nofollow_metadata(&home.asset) {
        Ok(meta) => {
            if !meta.is_file() || meta.file_type().is_symlink() || meta.uid() != home.uid || meta.gid() != home.gid {
                return Err("hermes-skin-asset-unsafe".into());
            }
            let prior_bytes = crate::atoms::ask::bytes(&home.asset).map_err(|_| "hermes-skin-asset-backup-read-failed")?;
            if prior_bytes.len() as u64 > MAX_SKIN_BYTES { return Err("hermes-skin-asset-too-large".into()); }
            if format!("{:x}", Sha256::digest(&prior_bytes)) == SKIN_SHA256 { return Ok(None); }
            let backup = create_asset_backup_path(state_path, &item.id, home);
            let backup_root = backup.parent().and_then(Path::parent).ok_or("hermes-appearance-backup-path-invalid")?;
            ensure_no_symlink_components(backup_root)?;
            let prior_hash = format!("{:x}", Sha256::digest(&prior_bytes));
            let receipt = owner_atom("replace-skin-asset", &home.asset, invocation,
                || Ok(json!(hash_file(&home.asset)?)),
                |value| match value.as_str() {
                    Some(hash) if hash == SKIN_SHA256 => Ok(crate::atoms::envelope::CompareOutcome::Current),
                    Some(hash) if hash == prior_hash => Ok(crate::atoms::envelope::CompareOutcome::Different),
                    _ => Err("hermes-skin-asset-stale".into()),
                }, |a, k| crate::tools::hermes_appearance::internal_owner_strike(a, *k,
                    internal_owner_request(&home.asset, bytes, meta.mode() as u32 & 0o7777, meta.uid(), meta.gid(), &backup))
                    .map(|receipt| { let after = json!(receipt.readback_sha256); (receipt, after) }))?;
            Ok(receipt.map(|receipt| AssetChange::Replaced { home: home.clone(), prior_bytes, mode: meta.mode() as u32 & 0o7777, backup: receipt.backup_path }))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match crate::atoms::ask::nofollow_metadata(&home.asset) {
                Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() && meta.uid() == home.uid && meta.gid() == home.gid => {
                    if hash_file(&home.asset)? == SKIN_SHA256 { Ok(None) }
                    else { Err("hermes-skin-asset-stale".into()) }
                }
                Ok(_) => Err("hermes-skin-asset-unsafe".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    create_asset_new(witness, home, bytes, invocation)?;
                    Ok(Some(AssetChange::Created { home: home.clone() }))
                }
                Err(_) => Err("hermes-skin-asset-stat-failed".into()),
            }
        }
        Err(_) => Err("hermes-skin-asset-stat-failed".into()),
    }
}

fn create_asset_new(witness: &OwnerAcceptance, home: &Home, bytes: &[u8], invocation: Option<&crate::atoms::r#do::InvocationKey>) -> Result<(), String> {
    let dir = open_directory(&home.skins).map_err(|_| "hermes-skins-directory-open-failed")?;
    let mode = 0o644;
    let mut temp_path = None;
    let mut file = None;
    for index in 0..100u32 {
        let candidate = home.skins.join(format!(".hermes-appearance-{}-{index}.tmp", std::process::id()));
        let name = candidate.file_name().ok_or("hermes-skin-temp-create-failed")?;
        match one_shot_io("write-file", &candidate, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_create_new_at(a, *k, witness, &dir, name, 0o600, None)) {
            Ok(opened) => { temp_path = Some(candidate); file = Some(opened); break; }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("hermes-skin-temp-create-failed".into()),
        }
    }
    let temp_path = temp_path.ok_or("hermes-skin-temp-exhausted")?;
    let file = file.ok_or("hermes-skin-temp-create-failed")?;
    let mut linked_identity = None;
    let result: Result<(), String> = (|| {
        one_shot_atom("write-file", &temp_path, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_fd_write(a, *k, witness, &file, bytes, None).map_err(|e| e.to_string())).map_err(|_| "hermes-skin-temp-write-failed")?;
        if crate::atoms::os::effective_uid() == 0 {
            one_shot_atom("change-owner", &home.asset, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_fd_chown(a, *k, witness, &file, home.uid, home.gid, Some(&home.asset)).map_err(|e| e.to_string()))
                .map_err(|_| "hermes-skin-owner-set-failed")?;
        }
        one_shot_atom("change-mode", &home.asset, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_fd_chmod(a, *k, witness, &file, mode, Some(&home.asset)).map_err(|e| e.to_string())).map_err(|_| "hermes-skin-mode-set-failed")?;
        file.sync_all().map_err(|_| "hermes-skin-temp-sync-failed")?;
        let temp_meta = file.metadata().map_err(|_| "hermes-skin-temp-stat-failed")?;
        // The link may succeed before the pen's readback reports an error.
        linked_identity = Some((temp_meta.dev(), temp_meta.ino()));
        one_shot_atom("make-link", &home.asset, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_fd_link_at(a, *k, witness, &file, &dir, home.asset.file_name().ok_or("hermes-skin-target-create-raced-or-failed")?, Some(&home.asset)).map_err(|e| e.to_string())).map_err(|_| "hermes-skin-target-create-raced-or-failed")?;
        one_shot_atom("remove-file", &temp_path, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_unlink_at(a, *k, witness, &dir, temp_path.file_name().ok_or("hermes-skin-temp-cleanup-failed")?, None).map_err(|e| e.to_string())).map_err(|_| "hermes-skin-temp-cleanup-failed")?;
        dir.sync_all().map_err(|_| "hermes-skins-directory-sync-failed")?;
        let meta = crate::atoms::ask::nofollow_metadata(&home.asset).map_err(|_| "hermes-skin-target-readback-failed")?;
        if !meta.is_file() || meta.uid() != home.uid || meta.gid() != home.gid || hash_file(&home.asset)? != SKIN_SHA256 {
            return Err("hermes-skin-target-readback-mismatch".into());
        }
        Ok(())
    })();
    if result.is_err() {
        if let Some(name) = temp_path.file_name() { let _ = one_shot_atom("remove-file", &temp_path, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_unlink_at(a, *k, witness, &dir, name, None).map_err(|e| e.to_string())); }
        if let (Some((dev, ino)), Ok(meta)) = (linked_identity, crate::atoms::ask::nofollow_metadata(&home.asset)) {
            if meta.dev() == dev && meta.ino() == ino { let _ = one_shot_atom("remove-file", &home.asset, invocation, |a, k| crate::tools::hermes_appearance::internal_owner_remove_if_current(a, *k, witness, &home.asset, bytes, false)); }
        }
    }
    result
}

fn rollback(witness: &OwnerAcceptance, runtime: &Runtime, plans: &mut [HomePlan], assets: &mut Vec<AssetChange>, source: &[u8], item: &Interactable, state_path: &Path, invocation: Option<&crate::atoms::r#do::InvocationKey>) -> Option<&'static str> {
    let mut failed = false;
    for plan in plans.iter_mut().rev() {
        if plan.config_attempted {
            let current = observe_home(runtime, &plan.home).ok().and_then(|v| v.selected_skin);
            if current != plan.before.selected_skin {
                let restored = mutating_adapter(runtime, "restore", &plan.home, Some(&plan.before.selected_skin), invocation).is_ok_and(|reply| reply.ok);
                let readback = observe_home(runtime, &plan.home).ok().and_then(|v| v.selected_skin);
                if !restored || readback != plan.before.selected_skin { failed = true; }
            }
        }
    }
    for change in assets.drain(..).rev() {
        match change {
            AssetChange::Created { home } => {
                let current = hash_file(&home.asset).ok();
                let meta = crate::atoms::ask::nofollow_metadata(&home.asset).ok();
                if current.as_deref() == Some(SKIN_SHA256) && meta.as_ref().is_some_and(|m| m.uid() == home.uid && m.gid() == home.gid) {
                    if one_shot_atom("remove-file", &home.asset, invocation, |authorization, key| {
                        crate::tools::hermes_appearance::internal_owner_remove_if_current(authorization, *key, witness, &home.asset, source, false)
                    }).is_err() { failed = true; }
                } else { failed = true; }
            }
            AssetChange::Replaced { home, prior_bytes, mode, .. } => {
                if hash_file(&home.asset).ok().as_deref() != Some(SKIN_SHA256) {
                    failed = true;
                    continue;
                }
                let current_meta = match crate::atoms::ask::nofollow_metadata(&home.asset) { Ok(meta) => meta, Err(_) => { failed = true; continue; } };
                let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
                let rollback_path = state_path.parent().unwrap_or_else(|| Path::new(".")).join("interactables-backups").join(&item.id).join(format!("{stamp}-rollback-{}.yaml", home.name));
                let prior_hash = format!("{:x}", Sha256::digest(&prior_bytes));
                if owner_atom("restore-skin-asset", &home.asset, invocation,
                    || Ok(json!(hash_file(&home.asset)?)),
                    |value| match value.as_str() {
                        Some(hash) if hash == prior_hash => Ok(crate::atoms::envelope::CompareOutcome::Current),
                        Some(hash) if hash == SKIN_SHA256 => Ok(crate::atoms::envelope::CompareOutcome::Different),
                        _ => Err("hermes-skin-asset-stale".into()),
                    }, |a, k| crate::tools::hermes_appearance::internal_owner_strike(a, *k,
                        internal_owner_request(&home.asset, &prior_bytes, mode, current_meta.uid(), current_meta.gid(), &rollback_path))
                        .map(|receipt| { let after = json!(receipt.readback_sha256); (receipt, after) })).is_err() { failed = true; }
            }
        }
    }
    // A directory can have been created even when asset creation failed before
    // an AssetChange was recorded. Remove only directories this pass made.
    for plan in plans.iter().rev().filter(|plan| plan.created_skins_dir) {
        if remove_skins_dir(witness, &plan.home, invocation).is_err() { failed = true; }
    }
    if source.is_empty() { failed = true; }
    failed.then_some("hermes-appearance-rollback-incomplete")
}

fn record_preflight_failure(
    state_path: &Path,
    item: &Interactable,
    evidence: &Evidence,
    seat: &crate::atoms::ask::mint_seats::Seat,
    signal: &str,
    observed: Option<&BTreeMap<String, Observation>>,
) -> Result<crate::interactables::ActionOutcome, String> {
    let observed = observed.cloned().unwrap_or_default();
    persist_preflight_failure(state_path, item, evidence, seat, signal, &observed)
}
fn persist_preflight_failure(
    state_path: &Path,
    item: &Interactable,
    evidence: &Evidence,
    seat: &crate::atoms::ask::mint_seats::Seat,
    signal: &str,
    observed: &BTreeMap<String, Observation>,
) -> Result<crate::interactables::ActionOutcome, String> {
    let homes = evidence.homes.iter().map(|snapshot| {
        let current = observed.get(&snapshot.home);
        json!({
            "home": snapshot.home,
            "ok": false,
            "changed": false,
            "before_skin": current.and_then(|value| value.selected_skin.clone()),
            "after_skin": current.and_then(|value| value.selected_skin.clone()),
            "skin_sha256_before": current.and_then(|value| value.skin_sha256.clone()),
            "skin_sha256_after": current.and_then(|value| value.skin_sha256.clone()),
            "selected_skin_snapshot": snapshot.selected_skin,
            "skin_sha256_snapshot": snapshot.skin_sha256,
        })
    }).collect::<Vec<_>>();
    let receipt = json!({
        "schema": RECEIPT_SCHEMA, "ok": false, "id": item.id, "kind": KIND,
        "changed": false, "skin_name": SKIN_NAME, "skin_sha256": SKIN_SHA256,
        "module_id": MODULE_ID, "homes": homes, "first_missing_signal": signal,
    });
    seat.validate(&receipt).map_err(|_| "hermes-appearance-receipt-seat-desync".to_string())?;
    persist_feed_with_intent(state_path, FeedPersistenceIntent::CompleteHermesAppearance {
        module_id: MODULE_ID.into(),
        item_id: item.id.clone(),
        disposition: None,
        changed: false,
        receipt: receipt.clone(),
    })?;
    crate::interactables::ActionOutcome::receipt(receipt, true, Some(signal.to_string()))
}

fn build_receipt(item: &Interactable, ok: bool, changed: bool, evidence: &Evidence, plans: &[HomePlan], signal: Option<&str>) -> Value {
    let rows = plans.iter().map(|plan| json!({
        "home": plan.home.path,
        "ok": ok,
        "changed": false,
        "before_skin": plan.before.selected_skin,
        "after_skin": plan.before.selected_skin,
        "skin_sha256_before": plan.before.skin_sha256,
        "skin_sha256_after": plan.before.skin_sha256,
        "config_backup_path": plan.config_backup,
        "asset_backup_path": plan.skin_backup,
    })).collect::<Vec<_>>();
    let mut receipt = json!({
        "schema": RECEIPT_SCHEMA, "ok": ok, "id": item.id, "kind": KIND,
        "changed": changed, "skin_name": evidence.skin_name,
        "skin_sha256": evidence.skin_sha256, "module_id": MODULE_ID, "homes": rows,
    });
    if let Some(signal) = signal { receipt["first_missing_signal"] = json!(signal); }
    receipt
}
fn apply_actual_rows(receipt: &mut Value, plans: &[HomePlan], actual: &BTreeMap<String, Observation>, success: bool) {
    if let Some(rows) = receipt.get_mut("homes").and_then(Value::as_array_mut) {
        for (row, plan) in rows.iter_mut().zip(plans) {
            let key = plan.home.path.to_string_lossy().into_owned();
            let after = actual.get(&key);
            let after_skin = after.and_then(|value| value.selected_skin.clone());
            let after_sha = after.and_then(|value| value.skin_sha256.clone());
            let changed = after_skin != plan.before.selected_skin || after_sha != plan.before.skin_sha256;
            row["after_skin"] = json!(after_skin);
            row["skin_sha256_after"] = json!(after_sha);
            row["changed"] = json!(changed);
            row["ok"] = json!(success && after_skin.as_deref() == Some(SKIN_NAME) && after_sha.as_deref() == Some(SKIN_SHA256));
        }
    }
    receipt["changed"] = json!(receipt.get("homes").and_then(Value::as_array).is_some_and(|rows| rows.iter().any(|row| row.get("changed").and_then(Value::as_bool) == Some(true))));
    receipt["ok"] = json!(success && receipt.get("homes").and_then(Value::as_array).is_some_and(|rows| rows.iter().all(|row| row.get("ok").and_then(Value::as_bool) == Some(true))));
}
fn observe_final_homes(runtime: &Runtime, plans: &[HomePlan]) -> BTreeMap<String, Observation> {
    plans.iter().filter_map(|plan| observe_home(runtime, &plan.home).ok().map(|observation| (plan.home.path.to_string_lossy().into_owned(), observation))).collect()
}

fn create_asset_backup_path(state_path: &Path, item_id: &str, home: &Home) -> PathBuf {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    state_path.parent().unwrap_or_else(|| Path::new(".")).join("interactables-backups").join(item_id).join(format!("{stamp}-{}.yaml", home.name))
}
fn ensure_no_symlink_components(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match crate::atoms::ask::nofollow_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Err("hermes-appearance-backup-path-symlink".into()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err("hermes-appearance-backup-path-unreadable".into()),
        }
    }
    Ok(())
}
fn now() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{seconds}")
}
