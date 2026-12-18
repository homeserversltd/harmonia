use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const FEED_SCHEMA: &str = "harmonia.config_proposals.feed.v1";
pub(crate) const LEGACY_FEED_SCHEMA: &str = "harmonia.interactables.feed.v1";
const HOUSEHOLD_TRUST_RENEW_RECEIPT: &str =
    "harmonia.interactables.household_trust_renew.receipt.v1";

pub(crate) mod homeserver_clock_utc {
    use super::{ActionOutcome, Interactable};
    use crate::bands::config_propose::clock_policy::ClockPolicy;
    use std::path::Path;

    pub(crate) const INTERACTABLE_ID: &str = "homeserver-clock-utc";
    const POLICY: ClockPolicy = ClockPolicy {
        interactable_id: INTERACTABLE_ID,
        marker_field: "homeserver_clock_utc",
        module_id: "household-time",
        profile_id: "homeserver",
        desired_timezone: "UTC",
        accepted_timezones: &["UTC", "Etc/UTC"],
        command_path: "/usr/bin/timedatectl",
        command_env: "HARMONIA_CLOCK_TIMEDATECTL",
        command_label: "timedatectl",
        already_current_label: "already-utc",
        readback_not_desired_signal: "timedatectl-readback-not-utc",
        observation_limit: 512,
        timeout_secs: 15,
        kind: "hard-stamp",
        signal_prefix: "homeserver-clock-utc-",
        module_authority_error: "homeserver-clock-utc-module-authority-absent household-time",
        refused_signal: "homeserver-clock-utc-refused",
        args_error: "interactable reconcile accepts no profile or other arguments",
        reconcile_could_change: "offer or remove the HomeServer UTC timezone interactable",
        run_could_change: "set this body's timezone to UTC using timedatectl",
        name: |observed| format!("Set this HomeServer timezone from {observed} to UTC"),
        description: |observed| format!("This HomeServer reports timezone {observed}. Press to set this body to UTC."),
        show_only_if: "profile=homeserver;timezone!=UTC;timezone!=Etc/UTC",
        completion_check: "timezone=UTC-or-Etc/UTC",
    };
    pub(crate) fn proposal_eligible_for_profile(profile: &crate::Profile) -> bool { POLICY.proposal_eligible_for_profile(profile) }
    pub(crate) fn is_generated_proposal(item: &Interactable) -> bool { POLICY.is_generated_proposal(item) }
    pub(crate) fn reconcile_for_update(profile: &crate::Profile) { POLICY.reconcile_for_update(profile) }
    #[allow(dead_code)]
    pub(crate) fn reconcile_from_certificate(args: &[String]) -> Result<(), String> { POLICY.reconcile_from_certificate(args) }
    pub(crate) fn reconcile_from_certificate_value(args: &[String]) -> ActionOutcome { POLICY.reconcile_from_certificate_value(args) }
    #[allow(dead_code)]
    pub(crate) fn run(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> Result<(), String> { POLICY.run(path, item, invocation) }
    pub(crate) fn run_value(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> ActionOutcome { POLICY.run_value(path, item, invocation) }
}
pub(crate) mod household_zone {
    use super::{ActionOutcome, Interactable};
    use crate::bands::config_propose::zone_policy::{self, ZonePolicy};
    use std::path::Path;

    pub(crate) const INTERACTABLE_ID: &str = "household-zone-resolve";
    pub(crate) const SET_INTERACTABLE_ID: &str = "household-zone-set";
    const POLICY: ZonePolicy = ZonePolicy {
        resolve_id: INTERACTABLE_ID,
        set_id: SET_INTERACTABLE_ID,
        module_id: "household-time",
        tool_id: "household-time",
        marker: "household_zone_role",
        evidence_zone_key: "household_zone",
        resolve_product: "homeserver",
        resolve_authority_error: "household-zone-homeserver-authority-required",
        follower_authority_error: "household-zone-face-authority-required",
        follower_products: &["hometv", "homesi", "homeconsole"],
        kind: "household-zone",
        mode_path: "/etc/appliance/config.json",
        target_path: "/etc/localtime",
        zoneinfo_path: "/usr/share/zoneinfo",
        command_env: "HARMONIA_CLOCK_CADUCEUS",
        command_path: "/usr/local/bin/caduceus",
        observe_args: &["time", "state"],
        mode_section: "time",
        mode_key: "zone_mode",
        follow_value: "follow",
        signal_prefix: "household-zone-",
        parse_utc: crate::tools::household_time::parse_utc,
        validate_timezone: crate::tools::household_time::validate_timezone,
        fresh_timezone: crate::tools::household_time::fresh_timezone,
        resolve_name: "Refresh the household timezone",
        resolve_description: "The household timezone observation is absent or stale. Press to refresh it.",
        resolve_diff: "household timezone fact: stale -> refreshed",
        resolve_condition: "profile=homeserver;household-zone=stale",
        resolve_completion: "household-zone=fresh",
        set_name: "Use the household timezone",
        set_description: "Set this device's timezone from the HomeServer.",
        set_condition: "household-zone=follow-and-different",
        set_completion: "household-zone=equal",
        backend: "caduceus",
        watch_operation: "watch-and-set",
        set_operation: "set-timezone",
        resolve_operation: "resolve",
    };

    pub(crate) fn proposal_eligible_for_certificate() -> bool {
        zone_policy::proposal_eligible_for_certificate(&POLICY)
    }
    pub(crate) fn set_proposal_eligible_for_certificate() -> bool {
        zone_policy::set_proposal_eligible_for_certificate(&POLICY)
    }
    pub(crate) fn is_generated_proposal(item: &Interactable) -> bool {
        zone_policy::is_generated_proposal(&POLICY, item)
    }
    pub(crate) fn is_generated_set_proposal(item: &Interactable) -> bool {
        zone_policy::is_generated_set_proposal(&POLICY, item)
    }
    pub(crate) fn reconcile_for_update(profile: &crate::Profile) {
        zone_policy::reconcile_for_update(&POLICY, profile)
    }
    pub(crate) fn reconcile_unavailable_profile() {
        zone_policy::reconcile_unavailable_profile(&POLICY)
    }
    pub(crate) fn require_follow_mode() -> Result<(), String> {
        zone_policy::require_follow_mode(&POLICY)
    }
    pub(crate) fn run_value(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> ActionOutcome {
        zone_policy::run_value(&POLICY, path, item, invocation)
    }
    pub(crate) fn run_set_value(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> ActionOutcome {
        zone_policy::run_set_value(&POLICY, path, item, invocation)
    }
}
pub(crate) mod json_key;

pub(crate) fn is_ruyi_born_kind(kind: &str) -> bool {
    matches!(
        kind,
        "ruyi-bump" | "dns-record" | "toolchain-ratchet" | "household-trust-renew"
    )
}

pub(crate) struct OperatorHand(());

pub(crate) fn operator_hand() -> OperatorHand {
    OperatorHand(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InteractablesFeed {
    pub(crate) schema: String,
    #[serde(default)]
    pub(crate) interactables: Vec<Interactable>,
    #[serde(default)]
    pub(crate) receipts: Vec<serde_json::Value>,
    #[serde(flatten)]
    pub(crate) extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Interactable {
    pub(crate) id: String,
    pub(crate) module_id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) description: String,
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reference_source_path: Option<PathBuf>,
    pub(crate) drift: DriftSummary,
    pub(crate) created_at: String,
    pub(crate) refreshed_at: String,
    /// UTC time when this item became available, or was last re-reported.
    /// Legacy rows omit this field and deserialize as null.
    #[serde(default)]
    pub(crate) available_at: Option<String>,
    #[serde(default)]
    pub(crate) silenced: bool,
    #[serde(default)]
    pub(crate) silenced_at: Option<String>,
    pub(crate) has_run: bool,
    #[serde(default)]
    pub(crate) mode: Option<u32>,
    #[serde(default)]
    pub(crate) owner: Option<String>,
    #[serde(default)]
    pub(crate) group: Option<String>,
    /// Local source commit compared with `target_sha` for source-shaped items.
    /// File convergence proposals have no source-commit authority, so this
    /// remains null without changing their existing shape.
    #[serde(default)]
    pub(crate) source_sha: Option<String>,
    /// Observed target commit for source-shaped items, when the possession lane
    /// can observe it without a separate source acquisition.
    #[serde(default)]
    pub(crate) target_sha: Option<String>,
    /// Number of commits from `source_sha` to `target_sha`; null means the
    /// source lane did not establish a comparable Git pair.
    #[serde(default)]
    pub(crate) commits_behind: Option<u64>,
    /// Recognition-wall evidence. These fields are additive so old feeds remain readable.
    #[serde(default)]
    pub(crate) live_sha: Option<String>,
    #[serde(default)]
    pub(crate) reference_sha: Option<String>,
    #[serde(default)]
    pub(crate) recognition_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) diff: Option<String>,
    #[serde(default)]
    pub(crate) script: String,
    #[serde(default)]
    pub(crate) show_only_if: String,
    #[serde(default)]
    pub(crate) completion_check: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub(crate) evidence: serde_json::Value,
    #[serde(flatten)]
    pub(crate) extra: serde_json::Map<String, serde_json::Value>,
}

/// Compare configuration by meaningful lines, not formatting noise. The score is
/// the shared normalized-line set divided by the known-good/reference set.
pub(crate) fn normalized_line_score(live: &str, reference: &str) -> f64 {
    use std::collections::BTreeSet;
    let lines = |text: &str| -> BTreeSet<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    let live = lines(live);
    let reference = lines(reference);
    let denominator = reference.len();
    if denominator == 0 {
        0.0
    } else {
        live.intersection(&reference).count() as f64 / denominator as f64
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RecognitionCandidate<'a> {
    pub(crate) reference_id: &'a str,
    pub(crate) bytes: &'a [u8],
}
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RecognitionResult {
    pub(crate) score: f64,
    pub(crate) reference_id: String,
}
pub(crate) fn recognize_against_known_goods(
    live: &[u8],
    candidates: &[RecognitionCandidate<'_>],
) -> Option<RecognitionResult> {
    candidates
        .iter()
        .map(|c| RecognitionResult {
            score: normalized_line_score(
                &String::from_utf8_lossy(live),
                &String::from_utf8_lossy(c.bytes),
            ),
            reference_id: c.reference_id.to_string(),
        })
        .max_by(|a, b| {
            a.score
                .total_cmp(&b.score)
                .then_with(|| b.reference_id.cmp(&a.reference_id))
        })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DriftSummary {
    pub(crate) content: bool,
    pub(crate) mode: bool,
    pub(crate) ownership: bool,
}

/// A value produced by an interactable action. The legacy adapter alone emits
/// `legacy_stdout`; envelope callers consume `value` and `error` without I/O.
#[derive(Debug, Clone)]
pub(crate) struct ActionOutcome {
    pub(crate) value: Option<Value>,
    pub(crate) error: Option<String>,
    legacy_stdout: Option<String>,
}

impl ActionOutcome {
    pub(crate) fn no_output() -> Self {
        Self { value: None, error: None, legacy_stdout: None }
    }

    pub(crate) fn failure(error: impl Into<String>) -> Self {
        Self { value: None, error: Some(error.into()), legacy_stdout: None }
    }

    pub(crate) fn value_failure(value: Value, error: impl Into<String>) -> Self {
        Self { value: Some(value), error: Some(error.into()), legacy_stdout: None }
    }

    pub(crate) fn receipt(value: Value, pretty: bool, error: Option<String>) -> Result<Self, String> {
        let mut stdout = if pretty {
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        } else {
            serde_json::to_string(&value).map_err(|e| e.to_string())?
        };
        stdout.push('\n');
        Ok(Self { value: Some(value), error, legacy_stdout: Some(stdout) })
    }

    pub(crate) fn print_legacy(self) -> Result<(), String> {
        if let Some(stdout) = self.legacy_stdout {
            print!("{stdout}");
        }
        match self.error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

pub(crate) fn retire_command_proposal(module_id: &str, step_id: &str) -> Result<(), String> {
    let path = crate::ledger::database_path();
    let feed = load_feed(&path)?;
    let remove_ids = feed
        .interactables
        .iter()
        .filter(|item| item.module_id == module_id)
        .filter(|item| {
            item.extra
                .get("command_proposal")
                .and_then(|value| value.get("step_id"))
                .and_then(Value::as_str)
                == Some(step_id)
        })
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    if remove_ids.is_empty() {
        return Ok(());
    }
    crate::bands::config_propose::persist_feed_with_intent(
        &path,
        crate::bands::config_propose::FeedPersistenceIntent::Upsert {
            entries: Vec::new(),
            remove_ids,
            sort_by_id: true,
        },
    )?;
    Ok(())
}

pub(crate) fn refresh_command_proposal(
    path: &Path,
    manifest_path: &Path,
    module_id: &str,
    step_id: &str,
    arguments: &BTreeMap<String, Value>,
    observed_exit_code: i32,
    observed_stdout: &str,
    desired_stdout: &str,
) -> Result<Option<String>, String> {
    let manifest_metadata = fs::metadata(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-stat-failed {}: {error}", manifest_path.display())
    })?;
    if manifest_metadata.len() > 256 * 1024 {
        return Err("command-proposal-manifest-too-large".to_string());
    }
    let manifest_bytes = fs::read(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-read-failed {}: {error}", manifest_path.display())
    })?;
    let manifest_sha = format!("{:x}", Sha256::digest(&manifest_bytes));
    let observed_sha = format!("{:x}", Sha256::digest(observed_stdout.as_bytes()));
    let desired_sha = format!("{:x}", Sha256::digest(desired_stdout.as_bytes()));
    let id_material = format!("{module_id}\0{step_id}\0{}", manifest_path.display());
    let id = format!("config-proposal-{:x}", Sha256::digest(id_material.as_bytes()));
    let mut feed = load_feed(path)?;
    let matching_ids = feed
        .interactables
        .iter()
        .filter(|item| item.module_id == module_id)
        .filter(|item| {
            item.extra
                .get("command_proposal")
                .and_then(|value| value.get("step_id"))
                .and_then(Value::as_str)
                == Some(step_id)
        })
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    let drift = observed_exit_code != 0 || observed_stdout != desired_stdout;
    if !drift {
        if matching_ids.is_empty() {
            return Ok(None);
        }
        crate::bands::config_propose::persist_feed_with_intent(
            path,
            crate::bands::config_propose::FeedPersistenceIntent::Upsert {
                entries: Vec::new(),
                remove_ids: matching_ids,
                sort_by_id: true,
            },
        )?;
        return Ok(None);
    }
    let payload = serde_json::json!({
        "step_id": step_id,
        "manifest_sha256": manifest_sha,
        "arguments": arguments,
        "preimage": {
            "exit_code": observed_exit_code,
            "stdout_sha256": observed_sha
        },
        "desired": {
            "exit_code": 0,
            "stdout_sha256": desired_sha
        }
    });
    let prior = feed.interactables.iter().find(|item| item.id == id).cloned();
    if prior.as_ref().is_some_and(|item| {
        item.reference_sha.as_deref() == Some(manifest_sha.as_str())
            && item.extra.get("command_proposal") == Some(&payload)
    }) {
        return Ok(Some(id));
    }
    let now = crate::bands::config_propose::iso8601_now();
    let mut extra = prior
        .as_ref()
        .map(|item| item.extra.clone())
        .unwrap_or_default();
    extra.insert("command_proposal".to_string(), payload);
    let item = Interactable {
        id: id.clone(),
        module_id: module_id.to_string(),
        name: format!("{module_id}: {step_id}"),
        description: "An observed command differs from its declared desired state; accept explicitly to act.".to_string(),
        kind: "hard-stamp".to_string(),
        target_path: None,
        reference_source_path: Some(manifest_path.to_path_buf()),
        drift: DriftSummary {
            content: true,
            mode: false,
            ownership: false,
        },
        created_at: prior.as_ref().map(|item| item.created_at.clone()).unwrap_or_else(|| now.clone()),
        refreshed_at: now.clone(),
        available_at: prior.as_ref().and_then(|item| item.available_at.clone()).or_else(|| Some(now.clone())),
        silenced: prior.as_ref().is_some_and(|item| item.silenced),
        silenced_at: prior.as_ref().and_then(|item| item.silenced_at.clone()),
        has_run: false,
        mode: None,
        owner: None,
        group: None,
        source_sha: None,
        target_sha: None,
        commits_behind: None,
        live_sha: Some(observed_sha),
        reference_sha: Some(manifest_sha),
        recognition_score: None,
        diff: None,
        script: format!("harmonia interactable accept {id}"),
        show_only_if: "command_state=drift".to_string(),
        completion_check: format!("sha256:{desired_sha}"),
        evidence: Value::Null,
        extra,
    };
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::Upsert {
            entries: vec![item],
            remove_ids: matching_ids
                .into_iter()
                .filter(|candidate| candidate != &id)
                .collect(),
            sort_by_id: true,
        },
    )?;
    Ok(Some(id))
}

pub(crate) fn make_feed(interactables: Vec<Interactable>) -> InteractablesFeed {
    InteractablesFeed {
        schema: FEED_SCHEMA.to_string(),
        interactables,
        receipts: Vec::new(),
        extra: serde_json::Map::new(),
    }
}

pub(crate) fn load_feed(path: &Path) -> Result<InteractablesFeed, String> {
    let mut feed = load_feed_raw(path)?;
    feed.interactables
        .retain(|item| item.kind != "engine-replacement");
    Ok(feed)
}

pub(crate) fn ruyi_born_proposals() -> Result<Vec<Value>, String> {
    let feed = load_feed(&crate::ledger::database_path())?;
    Ok(feed
        .interactables
        .iter()
        .filter(|item| is_ruyi_born_kind(&item.kind))
        .map(|item| {
            serde_json::json!({
                "id": item.id.clone(),
                "kind": item.kind.clone(),
                "name": item.name.clone(),
                "description": item.description.clone(),
                "evidence": item.evidence.clone(),
                "refreshed_at": item.refreshed_at.clone(),
                "silenced": item.silenced
            })
        })
        .collect())
}

pub(crate) fn load_feed_raw(_path: &Path) -> Result<InteractablesFeed, String> {
    crate::ledger::load_proposals()
}

pub(crate) fn pending_config_proposal_count() -> usize {
    load_feed(&crate::ledger::database_path())
        .map(|feed| {
            feed.interactables
                .iter()
                .filter(|item| !json_key::is_satisfied(item))
                .count()
        })
        .unwrap_or(0)
}

pub(crate) fn reconcile_for_profile_run(profile: &crate::Profile) {
    homeserver_clock_utc::reconcile_for_update(profile);
    household_zone::reconcile_for_update(profile);
}

pub(crate) fn reconcile_value(args: &[String]) -> ActionOutcome {
    let clock = homeserver_clock_utc::reconcile_from_certificate_value(args);
    if args.is_empty() {
        match crate::device_profile::resolve_certificate_profile() {
            Ok((profile, _)) => household_zone::reconcile_for_update(&profile),
            Err(_) => household_zone::reconcile_unavailable_profile(),
        }
    }
    clock
}

pub(crate) fn interactable_command(
    args: &[String],
    invocation: Option<&crate::Invocation>,
) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => interactable_list(&args[1..]),
        Some("inspect") => interactable_inspect(&args[1..]),
        Some("reconcile") => reconcile_value(&args[1..]).print_legacy(),
        Some("silence") => interactable_set_silenced(&args[1..], true),
        Some("unsilence") => interactable_set_silenced(&args[1..], false),
        Some("run") | Some("accept") | Some("swap") => interactable_run(&args[1..], invocation),
        _ => Err(
            "interactable requires list [--json] [--silenced], inspect <id> [--json], reconcile, run <id>, silence <id>, or unsilence <id>".to_string(),
        ),
    }
}

/// Return proposals without writing or printing. `None` includes both states;
/// `Some(true)` selects silenced rows and `Some(false)` selects active rows.
pub(crate) fn list_value(silenced: Option<bool>) -> Result<InteractablesFeed, String> {
    let mut feed = load_feed(&crate::ledger::database_path())?;
    feed.interactables.retain(|item| {
        silenced.map_or(true, |wanted| item.silenced == wanted) && !json_key::is_satisfied(item)
    });
    Ok(feed)
}

fn interactable_list(args: &[String]) -> Result<(), String> {
    if args.iter().any(|arg| arg != "--json" && arg != "--silenced") {
        return Err("config-proposal list accepts only --json and --silenced".to_string());
    }
    let silenced = args.iter().any(|arg| arg == "--silenced");
    let json = args.iter().any(|arg| arg == "--json");
    // Legacy `--json` includes both active and silenced rows; the human view
    // selects active rows unless `--silenced` was explicitly requested.
    let filter = if silenced { Some(true) } else if json { None } else { Some(false) };
    let filtered_feed = list_value(filter)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&filtered_feed).map_err(|error| error.to_string())?
        );
    } else {
        println!("schema={FEED_SCHEMA}");
        println!("proposal_count={}", filtered_feed.interactables.len());
        for item in filtered_feed.interactables {
            println!(
                "id={} module_id={} kind={} target={} name={} evidence={}",
                item.id,
                item.module_id,
                item.kind,
                item.target_path
                    .as_deref()
                    .map(Path::display)
                    .map(|path| path.to_string())
                    .unwrap_or_default(),
                item.name,
                serde_json::to_string(&item.evidence).map_err(|error| error.to_string())?
            );
        }
    }
    Ok(())
}

pub(crate) fn silence_value(id: &str, silenced: bool) -> Result<Value, String> {
    let item = crate::ledger::with_proposal_transaction(|connection| {
        let mut item = crate::ledger::load_proposal_on(connection, id)?
            .ok_or_else(|| format!("interactable-unknown-id {id}"))?;
        item.silenced = silenced;
        item.silenced_at = if silenced {
            Some(crate::bands::config_propose::iso8601_now())
        } else {
            None
        };
        crate::ledger::set_proposal_silence_on(connection, &item)?;
        Ok(item)
    })?;
    Ok(serde_json::json!({
        "schema": "harmonia.interactables.silence.receipt.v1",
        "ok": true,
        "converged": true,
        "id": item.id,
        "silenced": item.silenced,
        "silenced_at": item.silenced_at,
        "stamps": [{"by": "harmonia", "at": crate::bands::config_propose::iso8601_now()}],
    }))
}

fn interactable_set_silenced(args: &[String], silenced: bool) -> Result<(), String> {
    if args.len() != 1 {
        return Err(format!(
            "interactable {} requires exactly one <id>",
            if silenced { "silence" } else { "unsilence" }
        ));
    }
    let receipt = silence_value(&args[0], silenced)?;
    println!("{}", receipt);
    Ok(())
}

pub(crate) fn inspect_value(id: &str) -> Result<Interactable, String> {
    let item = crate::ledger::load_proposal(id)?
        .ok_or_else(|| format!("interactable-unknown-id {id}"))?;
    item.diff.as_deref()
        .ok_or_else(|| format!("interactable-diff-absent {id}"))?;
    Ok(item)
}

fn interactable_inspect(args: &[String]) -> Result<(), String> {
    let (id, json) = match args {
        [id] => (id, false),
        [id, flag] if flag == "--json" => (id, true),
        _ => {
            return Err(
                "interactable inspect requires exactly <id> followed optionally by --json"
                    .to_string(),
            )
        }
    };
    let item = inspect_value(id)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&item).map_err(|error| error.to_string())?
        );
    } else {
        print!("{}", item.diff.as_deref().expect("validated interactable diff"));
    }
    Ok(())
}

fn interactable_run(
    args: &[String],
    invocation: Option<&crate::Invocation>,
) -> Result<(), String> {
    match args {
        [id] => run_value(id, invocation).print_legacy(),
        _ => interactable_run_args_value(args, invocation).print_legacy(),
    }
}

/// Execute one interactable and return its receipt without writing to stdout.
pub(crate) fn run_value(id: &str, invocation: Option<&crate::Invocation>) -> ActionOutcome {
    interactable_run_args_value(&[id.to_owned()], invocation)
}

fn interactable_run_args_value(
    args: &[String],
    invocation: Option<&crate::Invocation>,
) -> ActionOutcome {
    let _touch = crate::atoms::touch::TouchGuard::start();
    let (profile_id, profile_error) = match crate::device_profile::resolve_certificate_profile() {
        Ok((profile, _)) => {
            crate::atoms::touch::attach(crate::atoms::touch::load(
                &crate::bands::renew_self::engine_source_root(), &profile.id,
            ));
            (profile.id, None)
        }
        Err(error) => ("interactable".to_owned(), Some(error)),
    };
    let proposal_id = match args {
        [id] => match crate::atoms::r#do::ritual::guard_unarmed_act(
            invocation.and_then(crate::Invocation::key),
            &profile_id,
        ) {
            Ok(()) => Ok(id),
            Err(error) => return ActionOutcome::failure(error),
        },
        _ => Err("config-proposal accept requires exactly one <id>".to_string()),
    };
    let mut pressed_kind = None;
    let result: Result<ActionOutcome, String> = (|| {
        let id = proposal_id?;
        // Run is a mutation: import a pre-molt feed before the first keyed lookup.
        drop(crate::ledger::writer()?);
        let path = crate::ledger::database_path();
        let Some(item) = crate::ledger::load_proposal(id)? else {
            let feed = make_feed(Vec::new());
            if crate::bands::config_propose::hermes_appearance::has_current_successful_completion(&feed, id)? {
                return Ok(ActionOutcome::no_output());
            }
            return Err(format!("interactable-unknown-id {id}"));
        };
        pressed_kind = Some(item.kind.clone());
        if let Some(target) = item.target_path.as_deref() {
            crate::atoms::touch::declare_press_target(target, "interactable");
        }
        let mut feed = make_feed(vec![item.clone()]);
        let position = 0;
        if item.id == homeserver_clock_utc::INTERACTABLE_ID {
            return Ok(homeserver_clock_utc::run_value(&path, &item, invocation));
        }
        if item.id == household_zone::INTERACTABLE_ID {
            return Ok(household_zone::run_value(&path, &item, invocation));
        }
        if item.id == household_zone::SET_INTERACTABLE_ID {
            return Ok(household_zone::run_set_value(&path, &item, invocation));
        }
        match item.kind.as_str() {
            "ruyi-bump" => return run_ruyi_bump(&path, &mut feed, position, &item),
            "household-trust-renew" => return run_household_trust_renew(&path, &item),
            "hermes-appearance" => return Ok(crate::bands::config_propose::hermes_appearance::run_interactable_value(&path, &item, invocation.and_then(crate::Invocation::key))),
            "toolchain-ratchet" => {
                return run_toolchain_ratchet(&path, &mut feed, position, &item, invocation)
            }
            "dns-record" => {
                return run_dns_record(
                    &path,
                    &mut feed,
                    position,
                    &item,
                    invocation.and_then(crate::Invocation::key),
                )
            }
            "hard-stamp" => {}
            _ => return Err(format!("interactable-kind-unsupported {}", item.kind)),
        }
        if item.extra.get("validated_symlink").is_some_and(|value| !value.is_null())
            || crate::ledger::config_state(&path, &item.id)?.as_ref()
                .and_then(|state| state.get("validated_symlink"))
                .is_some_and(|value| !value.is_null())
        {
            return run_validated_symlink_proposal(&path, &item.id, invocation);
        }
        if item.extra.contains_key("command_proposal") {
            return run_command_proposal(&path, &item, invocation);
        }
        run_file_config_proposal(&path, &item.id, invocation)
    })();
    let mut receipt = crate::atoms::touch::receipt();
    if let Some(object) = receipt.as_object_mut() {
        object.insert("id".into(), serde_json::json!(args.first()));
        object.insert("kind".into(), serde_json::json!(pressed_kind));
        if let Some(error) = profile_error {
            object.insert("profile_error".into(), serde_json::json!(error));
        }
    }
    let directory = Path::new("/var/lib/harmonia/receipts/interactable-latest");
    if crate::atoms::attest::ensure_engine_dir(directory).is_ok() {
        if let Ok(bytes) = serde_json::to_vec_pretty(&receipt) {
            let target = directory.join("touch.json");
            let _ = match fs::symlink_metadata(&target) {
                Ok(metadata) if metadata.file_type().is_file() =>
                    crate::atoms::attest::put_engine_file_owned(&target, &bytes, metadata.mode() & 0o7777, metadata.uid(), metadata.gid()),
                Ok(_) => Err(std::io::Error::other(format!("touch-receipt-target-not-regular {}", target.display()))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound =>
                    crate::atoms::attest::put_engine_file(&target, &bytes, 0o644),
                Err(error) => Err(error),
            };
        }
    }
    result.unwrap_or_else(ActionOutcome::failure)
}

/// Accept exactly the selected bound link. Never recurse into a module/update
/// press or into the file-stamping continuation that can act on later steps.
fn run_validated_symlink_proposal(
    path: &Path,
    proposal_id: &str,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let key = invocation.and_then(crate::Invocation::key)
        .ok_or("validated-symlink-owner-invocation-absent")?;
    let mut receipt = None;
    let result = crate::ledger::with_proposal_transaction(|connection| {
        let mut item = crate::ledger::load_proposal_on(connection, proposal_id)?
            .ok_or_else(|| format!("interactable-unknown-id {proposal_id}"))?;
        if item.kind != "hard-stamp" {
            return Err("validated-symlink-proposal-kind-stale".into());
        }
        let state = crate::ledger::config_state(path, proposal_id)?;
        let offered = state.as_ref().and_then(|state| state.get("validated_symlink"))
            .filter(|value| !value.is_null())
            .or_else(|| item.extra.get("validated_symlink").filter(|value| !value.is_null()))
            .cloned().ok_or("validated-symlink-proposal-kind-stale")?;
        if let Some(binding) = state.as_ref().and_then(|state| state.get("config_act_binding"))
            .filter(|value| !value.is_null())
        {
            item.extra.insert("config_act_binding".into(), binding.clone());
        }
        let bound = prepare_config_act_continuation(&item)?
            .ok_or("validated-symlink-manifest-binding-stale")?;
        let binding = item.extra.get("config_act_binding")
            .ok_or("validated-symlink-manifest-binding-stale")?;
        let target_step = binding.get("target_step_id").and_then(Value::as_str)
            .ok_or("validated-symlink-step-binding-stale")?;
        let steps = crate::tools::ladder::validate_ladder(&bound.manifest)
            .map_err(|error| format!("validated-symlink-manifest-invalid {}", error.first_missing_signal()))?;
        let step = steps.iter().find(|step| step.step_id == target_step)
            .filter(|step| step.tool == "files" && step.permutation == "validated-symlink")
            .ok_or("validated-symlink-step-binding-stale")?;
        if !crate::bands::managed_files::validated_symlink_requires_owner(step, &bound.manifest)? {
            return Err("validated-symlink-owner-disposition-stale".into());
        }
        let observed = crate::bands::config_propose::validated_symlink_observation(step)?;
        if ["source", "target", "source_sha256", "link_target"].iter()
            .any(|field| offered.get(*field) != observed.get(*field))
        {
            return Err("validated-symlink-proposal-preimage-stale".into());
        }
        let target = observed["target"].as_str().ok_or("validated-symlink-target-unresolved")?;
        let source = observed["source"].as_str().ok_or("validated-symlink-source-unresolved")?;
        if item.target_path.as_deref() != Some(Path::new(target))
            || item.reference_source_path.as_deref() != Some(Path::new(source))
            || crate::bands::config_propose::validated_symlink_proposal_id(
                &item.module_id, binding, &observed,
            )? != item.id
        {
            return Err("validated-symlink-proposal-binding-stale".into());
        }
        let returned = std::cell::RefCell::new(None);
        let execution = crate::bands::managed_files::validated_symlink_step_with_receipt(
            step, Path::new("."), true, Some(key), Some(&returned),
        );
        receipt = returned.into_inner().map(|mut native| {
            native["owner_proposal"] = serde_json::json!({
                "id": item.id, "module_id": item.module_id, "step_id": step.step_id,
                "target": target, "source": source,
            });
            native
        });
        let outcome = execution?;
        if !outcome.ok {
            return Err(format!("validated-symlink-owner-act-failed {}", outcome.message));
        }
        crate::bands::config_propose::resolve_config_proposal_locked(connection, proposal_id, Vec::new())?;
        Ok(())
    });
    if let Some(mut native) = receipt {
        native["owner_proposal"]["resolved"] = Value::Bool(result.is_ok());
        ActionOutcome::receipt(native, true, result.err())
    } else {
        result.map(|()| ActionOutcome::no_output())
    }
}

struct ConfigActContinuation {
    manifest: crate::tools::ladder::LadderManifest,
    steps: Vec<crate::tools::ladder::ValidatedStep>,
    active_lane: Option<String>,
}

fn run_file_config_proposal(
    path: &Path,
    proposal_id: &str,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let accepted = crate::ledger::with_proposal_transaction(|connection| {
        let Some(item) = crate::ledger::load_proposal_on(connection, proposal_id)? else {
            let feed = make_feed(Vec::new());
            if crate::bands::config_propose::hermes_appearance::has_current_successful_completion(
                &feed,
                proposal_id,
            )? {
                return Ok(None);
            }
            return Err(format!("interactable-unknown-id {proposal_id}"));
        };
        if item.kind != "hard-stamp" || item.extra.contains_key("command_proposal") {
            return Err("config-file-proposal-kind-stale".into());
        }
        if item.extra.contains_key("json_key_proposal")
            && invocation.and_then(crate::Invocation::key).is_none()
        {
            return Err("json-key-owner-acceptance-required".into());
        }
        let continuation = prepare_config_act_continuation(&item)?;
        if continuation
            .as_ref()
            .is_some_and(|continuation| !continuation.steps.is_empty())
            && invocation.and_then(crate::Invocation::key).is_none()
        {
            return Err("config-acceptance-owner-invocation-required".into());
        }
        let receipt = accept_config_file_locked(connection, path, &item)?;
        Ok(Some((receipt, continuation)))
    })?;
    let Some((mut receipt, continuation)) = accepted else {
        return Ok(ActionOutcome::no_output());
    };
    let mut failed_step = None;
    if let Some(continuation) =
        continuation.filter(|continuation| !continuation.steps.is_empty())
    {
        let (acts, failure) = run_config_act_continuation(
            &continuation,
            invocation.and_then(crate::Invocation::key),
        );
        receipt["module_acts"] = Value::Array(acts);
        failed_step = failure;
        if failed_step.is_some() { receipt["ok"] = Value::Bool(false); }
    }
    let error = failed_step.map(|step_id| format!("config-acceptance-module-act-failed step_id={step_id}"));
    ActionOutcome::receipt(receipt, true, error)
}

fn prepare_config_act_continuation(
    item: &Interactable,
) -> Result<Option<ConfigActContinuation>, String> {
    let binding = item
        .extra
        .get("config_act_binding")
        .filter(|binding| !binding.is_null())
        .cloned();
    let binding = match binding {
        Some(binding) => binding,
        None => recover_config_act_binding(item)?,
    };
    let binding = binding
        .as_object()
        .ok_or("config-act-manifest-binding-invalid")?;
    let manifest_path = binding
        .get("manifest_path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or("config-act-manifest-binding-invalid")?;
    let manifest_sha = binding
        .get("manifest_sha256")
        .and_then(Value::as_str)
        .filter(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .ok_or("config-act-manifest-binding-invalid")?;
    let target_step_id = binding
        .get("target_step_id")
        .and_then(Value::as_str)
        .filter(|step_id| !step_id.is_empty())
        .ok_or("config-act-manifest-binding-invalid")?;
    if !manifest_path.is_absolute()
        || manifest_path.file_name().and_then(|name| name.to_str()) != Some("manifest.json")
        || manifest_path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            != Some(item.module_id.as_str())
    {
        return Err("config-act-manifest-binding-invalid".into());
    }
    let manifest_bytes = read_config_act_manifest(&manifest_path)?;
    let observed_sha = format!("{:x}", Sha256::digest(&manifest_bytes));
    if observed_sha != manifest_sha {
        return Err("config-act-manifest-binding-stale".into());
    }
    let profile_index = binding.get("selected_profile_index")
        .and_then(Value::as_str).map(PathBuf::from);
    let manifest = crate::tools::ladder::load_ladder_manifest_with_context(
        &manifest_path, false, profile_index.as_deref(),
    )?;
    if manifest.id != item.module_id {
        return Err("config-act-module-binding-stale".into());
    }
    let steps = crate::tools::ladder::validate_ladder(&manifest)
        .map_err(|error| format!("config-act-manifest-invalid {}", error.first_missing_signal()))?;
    let final_manifest_bytes = read_config_act_manifest(&manifest_path)?;
    if format!("{:x}", Sha256::digest(&final_manifest_bytes)) != manifest_sha {
        return Err("config-act-manifest-binding-stale".into());
    }
    let target_index = steps
        .iter()
        .position(|step| step.step_id == target_step_id)
        .ok_or("config-act-target-step-binding-stale")?;
    let routines = crate::tools::routine::project_manifest_routines(&manifest, &steps)?;
    let mut after_target = Vec::new();
    for (index, step) in steps.into_iter().enumerate().skip(target_index) {
        if let Some(children) = routines.get(&step.step_id) {
            let children: Vec<_> = children.iter().map(|child| crate::tools::ladder::ValidatedStep {
                step_id: child.name.clone(), tool: child.tool.clone(),
                permutation: child.permutation.clone(), args: child.args.clone(),
                on_failure: child.on_failure,
            }).collect();
            let start = if index == target_index {
                let target = item.target_path.as_deref().ok_or("hard-stamp-target-missing")?;
                let mut owners = Vec::new();
                for (child_index, child) in children.iter().enumerate() {
                    if config_step_owns_target(child, &manifest, target)? {
                        owners.push(child_index);
                    }
                }
                if owners.len() != 1 { return Err("config-act-target-owner-unresolved".into()); }
                owners[0] + 1
            } else { 0 };
            after_target.extend(children.into_iter().skip(start));
        } else if index > target_index {
            after_target.push(step);
        }
    }
    let continuation_steps: Vec<_> = after_target.into_iter().filter(|step| {
        (step.tool == "systemd" && matches!(step.permutation.as_str(),
            "daemon-reload" | "restart" | "reload" | "user-daemon-reload" | "user-restart" | "user-try-restart"))
        || (step.tool == "command"
            && step.permutation == "act"
            && step.args.get("observation").and_then(Value::as_object)
                .and_then(|observation| observation.get("kind"))
                .and_then(Value::as_str) == Some("module_changed_before_step"))
        || (step.tool == "staff" && step.permutation == "ask")
    }).collect();
    if continuation_steps.iter().any(|step| step.args.values().any(config_act_has_routine_reference)) {
        return Err("config-act-routine-context-unavailable".into());
    }
    Ok(Some(ConfigActContinuation {
        manifest,
        steps: continuation_steps,
        active_lane: binding.get("active_lane").and_then(Value::as_str).map(str::to_owned),
    }))
}

fn config_act_has_routine_reference(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            (map.get("from").and_then(Value::as_str).is_some()
                && map.keys().all(|key| key == "from" || key == "default"))
                || map.values().any(config_act_has_routine_reference)
        }
        Value::Array(items) => items.iter().any(config_act_has_routine_reference),
        _ => false,
    }
}

/// Resolve old rows from current source rather than silently accepting an
/// unloaded file when their optional binding is absent or null.
fn recover_config_act_binding(item: &Interactable) -> Result<Value, String> {
    if item.module_id.is_empty() || item.module_id.contains('/')
        || item.module_id.contains('\\') || item.module_id == "." || item.module_id == ".."
    {
        return Err("config-act-module-identity-invalid".into());
    }
    let (profile, profile_index) = crate::device_profile::resolve_certificate_profile()?;
    if !profile.modules.contains(&item.module_id) {
        return Err("config-act-module-not-in-worn-profile".into());
    }
    let module_root = crate::default_module_root(&profile_index);
    let loaded = crate::bands::stage_profile::groups::load_profile_module_for_authority(
        &module_root, &item.module_id, profile.package_authority.as_ref(),
    )?;
    let crate::LoadedModule::Ladder(manifest) = loaded;
    let manifest_path = manifest.base_dir.join("manifest.json");
    let bytes = read_config_act_manifest(&manifest_path)?;
    let steps = crate::tools::ladder::validate_ladder(&manifest)
        .map_err(|error| format!("config-act-manifest-invalid {}", error.first_missing_signal()))?;
    let routines = crate::tools::routine::project_manifest_routines(&manifest, &steps)?;
    let target = item.target_path.as_deref().ok_or("hard-stamp-target-missing")?;
    let mut owners = Vec::new();
    for step in &steps {
        let mut owns = config_step_owns_target(step, &manifest, target)?;
        if let Some(children) = routines.get(&step.step_id) {
            for child in children {
                let child = crate::tools::ladder::ValidatedStep {
                    step_id: child.name.clone(), tool: child.tool.clone(),
                    permutation: child.permutation.clone(), args: child.args.clone(),
                    on_failure: child.on_failure,
                };
                owns |= config_step_owns_target(&child, &manifest, target)?;
            }
        }
        if owns { owners.push(step.step_id.clone()); }
    }
    if owners.len() != 1 {
        return Err("config-act-target-owner-unresolved".into());
    }
    if read_config_act_manifest(&manifest_path)? != bytes {
        return Err("config-act-manifest-binding-stale".into());
    }
    Ok(serde_json::json!({
        "manifest_path": manifest_path,
        "manifest_sha256": format!("{:x}", Sha256::digest(&bytes)),
        "target_step_id": owners[0], "selected_profile_index": profile_index,
    }))
}

fn config_step_owns_target(
    step: &crate::tools::ladder::ValidatedStep,
    manifest: &crate::tools::ladder::LadderManifest,
    target: &Path,
) -> Result<bool, String> {
    if step.tool == "place-file" && step.permutation == "place" {
        return Ok(step.args.get("path").and_then(Value::as_str).map(Path::new) == Some(target));
    }
    if step.tool != "files" { return Ok(false); }
    match step.permutation.as_str() {
        "json-key-proposal" => Ok(step.args.get("target").and_then(Value::as_str)
            .map(Path::new) == Some(target)),
        "managed-files" => Ok(crate::bands::managed_files::materialize_managed_files(step, manifest)?
            .iter().any(|file| Path::new(&file.path) == target)),
        "compile-fragments" => Ok(step.args.get("target_path").or_else(|| step.args.get("output_path"))
            .and_then(Value::as_str).map(Path::new) == Some(target)),
        "converge" | "directory-sync" => {
            let Some(root) = step.args.get("target_root").and_then(Value::as_str) else { return Ok(false); };
            if let Some(files) = step.args.get("files").and_then(Value::as_array) {
                return Ok(files.iter().filter_map(Value::as_str)
                    .any(|relative| Path::new(root).join(relative) == target));
            }
            if step.permutation != "directory-sync" { return Ok(false); }
            let Ok(relative) = target.strip_prefix(root) else { return Ok(false); };
            crate::atoms::files::validate_relative_path(relative)?;
            let Some(source) = step.args.get("source_root").and_then(Value::as_str) else { return Ok(false); };
            Ok(crate::bands::managed_files::resolve_ladder_path(manifest, source).join(relative).is_file())
        }
        _ => Ok(false),
    }
}

fn read_config_act_manifest(path: &Path) -> Result<Vec<u8>, String> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = options.open(path).map_err(|error| {
        format!("config-act-manifest-read-failed {}: {error}", path.display())
    })?;
    let metadata = file.metadata().map_err(|error| {
        format!("config-act-manifest-stat-failed {}: {error}", path.display())
    })?;
    if !metadata.is_file() || metadata.len() > 256 * 1024 {
        return Err("config-act-manifest-not-regular-or-too-large".into());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| {
        format!("config-act-manifest-read-failed {}: {error}", path.display())
    })?;
    Ok(bytes)
}

fn run_config_act_continuation(
    continuation: &ConfigActContinuation,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> (Vec<Value>, Option<String>) {
    let mut receipts = Vec::new();
    let mut failed_step = None;
    for step in &continuation.steps {
        let precondition = match if step.tool == "command" {
            crate::tools::routine::command_precondition(&step.args)
        } else {
            Ok(None)
        } {
            Ok(precondition) => precondition,
            Err(error) => {
                receipts.push(serde_json::json!({"step_id":step.step_id,"ok":false,"error":error}));
                failed_step.get_or_insert_with(|| step.step_id.clone());
                break;
            }
        };
        if let Some(precondition) = precondition {
            let argv = precondition.args.iter().map(String::as_str).collect::<Vec<_>>();
            let probe = crate::tools::command::capture_with_options(
                &precondition.program,
                &argv,
                crate::tools::command::CaptureOptions::new()
                    .cwd(precondition.cwd.as_deref())
                    .timeout_secs(
                        precondition
                            .timeout_secs
                            .unwrap_or(crate::tools::command::DEFAULT_TIMEOUT_SECS),
                    ),
            );
            if !probe.ok {
                let signal: String = probe.stderr.lines().next().unwrap_or("").chars().take(512).collect();
                receipts.push(serde_json::json!({"step_id":step.step_id,"ok":false,
                    "executed":false,"precondition_exit_code":probe.code,
                    "first_missing_signal": if signal.is_empty() { "command-precondition-failed" } else { &signal }}));
                failed_step.get_or_insert_with(|| step.step_id.clone());
                if continuation.manifest.isolation.as_deref() == Some("per-step") {
                    continue;
                }
                break;
            }
        }
        let result = if step.tool == "systemd" {
            crate::atoms::systemd::execute_after_config_acceptance(step, invocation)
                .map(|outcome| {
                    let mut receipt = serde_json::json!({
                        "step_id": step.step_id, "tool": step.tool,
                        "permutation": step.permutation, "ok": outcome.ok,
                        "changed": outcome.changed, "skipped": outcome.skipped,
                        "executed": !outcome.skipped && outcome.command.is_some(), "message": outcome.message,
                    });
                    if !outcome.ok {
                        if let Some(command) = &outcome.command {
                            receipt["exit_code"] = serde_json::json!(command.code);
                            let signal: String = command.stderr.lines().next().unwrap_or("").chars().take(512).collect();
                            receipt["first_missing_signal"] = serde_json::json!(
                                if signal.is_empty() { "systemd-action-failed" } else { &signal }
                            );
                        }
                    }
                    (outcome, receipt)
                })
        } else if step.tool == "staff" && step.permutation == "ask" {
            crate::tools::staff::execute_validated_step(
                step, true, continuation.active_lane.as_deref(), invocation,
            ).map(|outcome| {
                let mut receipt = serde_json::json!({
                    "step_id": step.step_id, "tool": step.tool,
                    "permutation": step.permutation, "ok": outcome.ok,
                    "changed": outcome.changed, "skipped": outcome.skipped,
                    "executed": !outcome.skipped && outcome.command.is_some(), "message": outcome.message,
                });
                if !outcome.ok {
                    if let Some(command) = &outcome.command {
                        receipt["exit_code"] = serde_json::json!(command.code);
                        let signal: String = command.stderr.lines().next().unwrap_or("").chars().take(512).collect();
                        receipt["first_missing_signal"] = serde_json::json!(
                            if signal.is_empty() { "staff-ask-failed" } else { &signal }
                        );
                    }
                }
                (outcome, receipt)
            })
        } else {
            crate::atoms::command::execute_validated_step_after_config_acceptance(
                step, &continuation.manifest.base_dir,
                continuation.active_lane.as_deref(), invocation,
            )
        };
        let (outcome, mut receipt) = match result {
            Ok(result) => result,
            Err(error) => {
                receipts.push(serde_json::json!({"step_id":step.step_id,"ok":false,"error":error}));
                failed_step.get_or_insert_with(|| step.step_id.clone());
                break;
            }
        };
        if !outcome.ok && receipt.get("first_missing_signal").is_none() {
            let signal: String = outcome.command.as_ref()
                .and_then(|command| command.stderr.lines().next())
                .unwrap_or("").chars().take(512).collect();
            receipt["first_missing_signal"] = serde_json::json!(
                if signal.is_empty() { "command-act-failed" } else { &signal }
            );
        }
        receipt["module_id"] = serde_json::json!(continuation.manifest.id);
        receipts.push(receipt);
        if !outcome.ok {
            failed_step.get_or_insert_with(|| step.step_id.clone());
            if step.on_failure == crate::tools::ladder::OnFailure::Stop
                && continuation.manifest.isolation.as_deref() != Some("per-step")
            {
                break;
            }
        }
    }
    (receipts, failed_step)
}

fn accept_config_file_locked(
    connection: &rusqlite::Connection,
    path: &Path,
    item: &Interactable,
) -> Result<Value, String> {
    if item.extra.contains_key("json_key_proposal") {
        return json_key::accept_locked(connection, path, item);
    }
    let path = path.to_path_buf();
    let backup_root = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("interactables-backups");
    let target_path = item
        .target_path
        .as_deref()
        .ok_or_else(|| "interactable-target-path-absent".to_string())?;
    let reference_source_path = item
        .reference_source_path
        .as_deref()
        .ok_or_else(|| "interactable-reference-source-absent".to_string())?;
    crate::atoms::files::validate_interactable_target(target_path)?;
    let compiled_target_absent = item
        .extra
        .get("compiled_target_absent")
        .and_then(Value::as_bool)
        == Some(true);
    // Snapshot bytes are state in the keyed source row, never a side file.
    let desired_bytes = crate::ledger::proposal_source(&path, &item.id)?
        .ok_or_else(|| format!("interactable-reference-source-row-absent {}", item.id))?;
    let reference_mode = 0o644;
    let reference_sha256 = format!("{:x}", Sha256::digest(&desired_bytes));
    let mut receipt = if compiled_target_absent {
        if item.live_sha.is_some()
            || item
                .reference_sha
                .as_deref()
                .is_some_and(|reference_sha| reference_sha != reference_sha256.as_str())
        {
            return Err("compiled-absent-interactable-preimage-invalid".to_string());
        }
        let expected_id = crate::bands::config_propose::compiled_absent_proposal_id(
            target_path,
            &reference_sha256,
        );
        if item.id != expected_id {
            return Err("compiled-absent-interactable-id-binding-invalid".to_string());
        }
        if reference_source_path.file_name().and_then(|name| name.to_str())
            != Some(format!("{}.source", item.id).as_str())
            || reference_source_path
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                != Some("proposal-sources")
        {
            return Err("compiled-absent-reference-snapshot-binding-invalid".to_string());
        }
        match fs::symlink_metadata(target_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(format!("compiled-absent-target-appeared {}", target_path.display())),
            Err(error) => {
                return Err(format!(
                    "compiled-absent-target-observe-failed {}: {error}",
                    target_path.display()
                ))
            }
        }
        let parent = target_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_metadata = fs::symlink_metadata(parent).map_err(|error| {
            format!(
                "compiled-absent-target-parent-observe-failed {}: {error}",
                parent.display()
            )
        })?;
        if parent_metadata.file_type().is_symlink() || !parent_metadata.file_type().is_dir() {
            return Err(format!(
                "compiled-absent-target-parent-not-directory {}",
                parent.display()
            ));
        }
        let mut default_uid = parent_metadata.uid();
        let mut default_gid = parent_metadata.gid();
        if let Some(owner) = item
            .owner
            .as_deref()
            .filter(|owner| item.group.is_none() && owner.parse::<u32>().is_err())
        {
            let (owner_uid, owner_gid) =
                crate::bands::managed_files::compile_fragments_owner_primary_ids(owner)?;
            default_uid = owner_uid;
            default_gid = owner_gid;
        }
        let desired_uid = item
            .owner
            .as_deref()
            .map(crate::atoms::files::resolve_uid)
            .transpose()?
            .unwrap_or(default_uid);
        let desired_gid = item
            .group
            .as_deref()
            .map(crate::atoms::files::resolve_gid)
            .transpose()?
            .unwrap_or(default_gid);
        let desired_mode = item.mode.unwrap_or(reference_mode);
        let projectio_receipt = crate::atoms::projectio::create_absent(
            crate::atoms::projectio::AbsentCreationRequest {
                target: target_path,
                desired_bytes: &desired_bytes,
                mode: desired_mode,
                uid: desired_uid,
                gid: desired_gid,
                witness: crate::atoms::projectio::owner_acceptance(operator_hand()),
            },
        )?;
        serde_json::json!({
            "schema": "harmonia.interactables.hard_stamp.receipt.v1",
            "ok": true,
            "id": item.id.clone(),
            "kind": "hard-stamp",
            "backup_path": projectio_receipt.backup_path.clone(),
            "backed_up_to": projectio_receipt.backup_path,
            "before_sha256": projectio_receipt.before_sha256,
            "reference_sha256": projectio_receipt.struck_sha256,
            "target_sha256": projectio_receipt.target_sha256,
            "target": item.target_path.clone(),
            "reference_source": item.reference_source_path.clone(),
            "compiled_target_absent": true,
            "changed": true,
        })
    } else {
        let target_metadata = fs::symlink_metadata(target_path).map_err(|error| {
            format!(
                "interactable-target-stat-failed {}: {error}",
                target_path.display()
            )
        })?;
        if !target_metadata.file_type().is_file() {
            return Err(format!(
                "interactable-target-not-regular-file {}",
                target_path.display()
            ));
        }
        let desired_uid = item
            .owner
            .as_deref()
            .map(crate::atoms::files::resolve_uid)
            .transpose()?
            .unwrap_or_else(|| target_metadata.uid());
        let desired_gid = item
            .group
            .as_deref()
            .map(crate::atoms::files::resolve_gid)
            .transpose()?
            .unwrap_or_else(|| target_metadata.gid());
        let desired_mode = item
            .mode
            .unwrap_or(reference_mode);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos().to_string())
            .unwrap_or_else(|_| "0".to_string());
        let backup = backup_root.join(&item.id).join(format!(
            "{}-{}",
            stamp,
            target_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("target")
        ));
        // Bind acceptance to the owner's bytes the proposal was calculated from.
        // Projectio rechecks this same preimage after preparing the backup.
        let mut target_file = fs::OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(target_path)
            .map_err(|error| format!("interactable-target-open-failed {}: {error}", target_path.display()))?;
        let preimage_metadata = target_file.metadata().map_err(|error| error.to_string())?;
        let mut preimage = Vec::new();
        target_file.read_to_end(&mut preimage).map_err(|error| error.to_string())?;
        if item.live_sha.as_deref().is_some_and(|expected| expected != format!("{:x}", Sha256::digest(&preimage))) {
            return Err("interactable-live-preimage-changed".to_string());
        }
        let projectio_receipt = crate::atoms::projectio::strike_if_current(crate::atoms::projectio::Request {
            target: target_path,
            desired_bytes: &desired_bytes,
            mode: desired_mode,
            uid: desired_uid,
            gid: desired_gid,
            backup_path: &backup,
            witness: crate::atoms::projectio::owner_acceptance(operator_hand()),
        }, &preimage, &preimage_metadata)?;
        serde_json::json!({
            "schema": "harmonia.interactables.hard_stamp.receipt.v1",
            "ok": true,
            "id": item.id.clone(),
            "kind": "hard-stamp",
            "backup_path": projectio_receipt.backup_path.clone(),
            "backed_up_to": projectio_receipt.backup_path.clone(),
            "before_sha256": projectio_receipt.before_sha256.clone(),
            "reference_sha256": projectio_receipt.struck_sha256.clone(),
            "target_sha256": projectio_receipt.target_sha256.clone(),
            "target": item.target_path.clone(),
            "reference_source": item.reference_source_path.clone(),
            "changed": true,
        })
    };
    receipt["has_run"] = serde_json::Value::Bool(true);
    receipt["config_state"] = serde_json::Value::String("interactable".into());
    let receipts = if compiled_target_absent {
        Vec::new()
    } else {
        vec![serde_json::json!({
            "schema": "harmonia.config_state.receipt.v1",
            "config_state": "interactable",
            "id": item.id,
            "target": item.target_path,
            "reference_id": item.reference_source_path,
            "score": item.recognition_score,
            "actuator": receipt.clone(),
        })]
    };
    if !crate::bands::config_propose::resolve_config_proposal_locked(
        connection,
        &item.id,
        receipts,
    )? {
        return Err("interactable-acceptance-proposal-no-longer-pending".into());
    }
    Ok(receipt)
}


fn run_command_proposal(
    path: &Path,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let payload = item
        .extra
        .get("command_proposal")
        .and_then(Value::as_object)
        .ok_or("command-proposal-payload-missing")?;
    let step_id = payload
        .get("step_id")
        .and_then(Value::as_str)
        .ok_or("command-proposal-step-binding-missing")?;
    let manifest_path = item
        .reference_source_path
        .as_deref()
        .ok_or("command-proposal-manifest-binding-missing")?;
    if !manifest_path.is_absolute()
        || manifest_path.file_name().and_then(|name| name.to_str()) != Some("manifest.json")
        || manifest_path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            != Some(item.module_id.as_str())
    {
        return Err("command-proposal-manifest-binding-invalid".to_string());
    }
    let metadata = fs::symlink_metadata(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-stat-failed {}: {error}", manifest_path.display())
    })?;
    if !metadata.file_type().is_file() || metadata.len() > 256 * 1024 {
        return Err("command-proposal-manifest-not-regular-or-too-large".to_string());
    }
    let manifest_bytes = fs::read(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-read-failed {}: {error}", manifest_path.display())
    })?;
    let manifest_sha = format!("{:x}", Sha256::digest(&manifest_bytes));
    if payload.get("manifest_sha256").and_then(Value::as_str) != Some(manifest_sha.as_str())
        || item.reference_sha.as_deref() != Some(manifest_sha.as_str())
    {
        return Err("command-proposal-manifest-digest-stale".to_string());
    }
    let id_material = format!("{}\0{step_id}\0{}", item.module_id, manifest_path.display());
    let expected_id = format!("config-proposal-{:x}", Sha256::digest(id_material.as_bytes()));
    if item.id != expected_id {
        return Err("command-proposal-id-binding-invalid".to_string());
    }
    let manifest = crate::tools::ladder::load_ladder_manifest(manifest_path)?;
    if manifest.id != item.module_id {
        return Err("command-proposal-module-binding-stale".to_string());
    }
    let step = manifest
        .ladder
        .iter()
        .find(|step| step.step_id == step_id)
        .ok_or("command-proposal-step-binding-stale")?;
    if step.tool != "command" || step.permutation != "propose" {
        return Err("command-proposal-step-permutation-stale".to_string());
    }
    let resolved_args = crate::tools::routine::resolve_args(&step.args, &manifest.constants)?;
    let stored_args = payload
        .get("arguments")
        .ok_or("command-proposal-arguments-missing")?;
    if serde_json::to_value(&resolved_args).map_err(|error| error.to_string())? != *stored_args {
        return Err("command-proposal-arguments-stale".to_string());
    }
    let contract = crate::tools::get("command").ok_or("command-proposal-command-tool-unavailable")?;
    let propose = contract
        .permutation("propose")
        .ok_or("command-proposal-permutation-unavailable")?;
    crate::tools::routine::validate_args(step_id, propose, &resolved_args)
        .map_err(|error| format!("command-proposal-manifest-invalid {}", error.defect))?;
    crate::tools::routine::validate_command_precondition(step_id, "command", "propose", &resolved_args)
        .map_err(|error| format!("command-proposal-manifest-invalid {}", error.defect))?;
    let observation = resolved_args
        .get("observation")
        .and_then(Value::as_object)
        .ok_or("command-proposal-observation-binding-missing")?;
    let expected_stdout = observation
        .get("expected_stdout")
        .and_then(Value::as_str)
        .ok_or("command-proposal-desired-state-missing")?;
    if observation.get("expected_exit_code").and_then(Value::as_i64) != Some(0) {
        return Err("command-proposal-desired-exit-code-invalid".to_string());
    }
    let desired_sha = format!("{:x}", Sha256::digest(expected_stdout.as_bytes()));
    let desired = payload
        .get("desired")
        .ok_or("command-proposal-desired-binding-missing")?;
    if desired.get("exit_code").and_then(Value::as_i64) != Some(0)
        || desired.get("stdout_sha256").and_then(Value::as_str) != Some(desired_sha.as_str())
    {
        return Err("command-proposal-desired-binding-stale".to_string());
    }
    let preimage = payload
        .get("preimage")
        .and_then(Value::as_object)
        .ok_or("command-proposal-preimage-missing")?;
    let preimage_exit = preimage
        .get("exit_code")
        .and_then(Value::as_i64)
        .ok_or("command-proposal-preimage-exit-code-missing")?;
    let preimage_sha = preimage
        .get("stdout_sha256")
        .and_then(Value::as_str)
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or("command-proposal-preimage-digest-invalid")?;
    if item.live_sha.as_deref() != Some(preimage_sha) {
        return Err("command-proposal-preimage-binding-stale".to_string());
    }
    let mut args = resolved_args;
    let mut observation = args
        .get("observation")
        .cloned()
        .and_then(|value| value.as_object().cloned())
        .ok_or("command-proposal-observation-binding-missing")?;
    observation.insert("preimage".to_string(), Value::Object(preimage.clone()));
    args.insert("observation".to_string(), Value::Object(observation));
    let act = contract
        .permutation("act")
        .ok_or("command-proposal-act-permutation-unavailable")?;
    crate::tools::routine::validate_args(step_id, act, &args)
        .map_err(|error| format!("command-proposal-act-invalid {}", error.defect))?;
    crate::tools::routine::validate_command_precondition(step_id, "command", "act", &args)
        .map_err(|error| format!("command-proposal-act-invalid {}", error.defect))?;
    let current_bytes = fs::read(manifest_path).map_err(|error| {
        format!("command-proposal-manifest-reread-failed {}: {error}", manifest_path.display())
    })?;
    if format!("{:x}", Sha256::digest(&current_bytes)) != manifest_sha {
        return Err("command-proposal-manifest-changed-before-act".to_string());
    }
    let invocation_key = invocation
        .and_then(crate::Invocation::key)
        .ok_or("command-proposal-owner-acceptance-required")?;
    let validated = crate::tools::routine::ValidatedStep {
        step_id: step.step_id.clone(),
        tool: "command".to_string(),
        permutation: "act".to_string(),
        args,
        on_failure: step.on_failure.clone(),
    };
    let outcome = crate::atoms::command::execute_validated_step_without_receipt_files(
        &validated,
        &manifest.base_dir,
        Some(invocation_key),
    )?;
    if !outcome.ok {
        let signal = outcome
            .command
            .as_ref()
            .map(|result| result.stderr.as_str())
            .filter(|signal| !signal.is_empty())
            .unwrap_or(outcome.message.as_str());
        return Err(format!("command-proposal-act-refused: {signal}"));
    }
    let receipt = serde_json::json!({
        "schema": "harmonia.interactables.hard_stamp.receipt.v1",
        "ok": true,
        "id": item.id,
        "kind": "hard-stamp",
        "command_proposal": {
            "step_id": step_id,
            "manifest_sha256": manifest_sha,
            "accepted": true,
            "changed": outcome.changed,
            "converged": true,
            "preimage_exit_code": preimage_exit,
            "preimage_stdout_sha256": preimage_sha,
            "desired_stdout_sha256": desired_sha,
            "command_exit_code": outcome.command.as_ref().map(|result| result.code)
        }
    });
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::Remove {
            ids: [item.id.clone()].into_iter().collect(),
            receipts: Vec::new(),
        },
    )?;
    ActionOutcome::receipt(receipt, true, None)
}

fn term_state(newest: Option<&str>, wears: Option<&str>) -> &'static str {
    match (newest, wears) {
        (Some(a), Some(b)) if a == b => "same",
        (Some(_), Some(_)) => "older",
        _ => "unknown",
    }
}

fn member_source<'a>(row: &'a serde_json::Value, name: &str) -> Option<&'a str> {
    row.pointer(&format!("/member_flags/{name}/source_sha"))
        .and_then(serde_json::Value::as_str)
}

fn has_member_flag(row: &serde_json::Value, name: &str) -> bool {
    row.pointer(&format!("/member_flags/{name}"))
        .is_some_and(|flag| flag.is_object() || flag.is_string())
}

fn face_source<'a>(row: &'a serde_json::Value, member: &str) -> Option<&'a str> {
    member_source(row, member)
}

fn canonical_dns_name(value: &str) -> Option<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    (!name.is_empty()
        && !name.ends_with('.')
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }))
    .then(|| format!("{name}."))
}

fn rust_package_manager_lane(profile: &crate::Profile) -> Option<&'static str> {
    match profile.package_authority.as_ref().map(|authority| {
        (authority.os_family.as_str(), authority.package_manager.as_str())
    }) {
        Some(("arch", "pacman")) => Some("pacman"),
        Some(("ubuntu", "apt")) => Some("apt"),
        _ => None,
    }
}

fn parse_toolchain_version(value: &str) -> Option<[u64; 3]> {
    let components = value.split('.').collect::<Vec<_>>();
    if components.len() != 3
        || components.iter().any(|component| {
            component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return None;
    }
    Some([
        components[0].parse().ok()?,
        components[1].parse().ok()?,
        components[2].parse().ok()?,
    ])
}

fn rustup_list_flags(line: &str) -> Option<(&str, Vec<&str>)> {
    let (toolchain, flags) = line.trim().split_once('(')?;
    let flags = flags.strip_suffix(')')?;
    let toolchain = toolchain.trim();
    if toolchain.is_empty() {
        return None;
    }
    Some((
        toolchain,
        flags
            .split(',')
            .map(str::trim)
            .filter(|flag| !flag.is_empty())
            .collect(),
    ))
}

fn rustup_toolchain_matches_watermark(toolchain: &str, watermark: &str) -> bool {
    toolchain == watermark
        || toolchain
            .strip_prefix(watermark)
            .is_some_and(|suffix| suffix.starts_with('-'))
}

pub(crate) fn reconcile_ruyi(
    profile: &crate::Profile,
    self_row: &serde_json::Value,
    roster: &serde_json::Value,
    staves: &[serde_json::Value],
    is_gateway: bool,
) -> Result<Vec<String>, String> {
    reconcile_ruyi_with_household_trust(profile, self_row, roster, staves, is_gateway, None)
}

pub(crate) fn reconcile_ruyi_with_household_trust(
    profile: &crate::Profile,
    self_row: &serde_json::Value,
    roster: &serde_json::Value,
    staves: &[serde_json::Value],
    is_gateway: bool,
    household_trust_renewal: Option<&Value>,
) -> Result<Vec<String>, String> {
    let path = crate::ledger::database_path();
    drop(crate::ledger::writer()?);
    let mut feed = load_feed(&path)?;
    let observed = feed.interactables.clone();
    let created = feed
        .interactables
        .iter()
        .filter(|item| is_ruyi_born_kind(&item.kind))
        .map(|item| (item.id.clone(), item.created_at.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let unknown = feed
        .interactables
        .iter()
        .filter(|item| is_ruyi_born_kind(&item.kind))
        .map(|item| (item.id.clone(), item.extra.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let remove_ids = feed
        .interactables
        .iter()
        .filter(|item| is_ruyi_born_kind(&item.kind))
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    feed.interactables
        .retain(|item| !is_ruyi_born_kind(&item.kind));
    let module = profile
        .caduceus_module_id()
        .ok_or_else(|| "ruyi-caduceus-module-absent".to_string())?;
    let self_mac = self_row.get("mac").and_then(serde_json::Value::as_str);
    let declaration = profile.syzygy_declaration.as_ref();
    let compare_sbin = declaration
        .is_some_and(|declaration| declaration.members.iter().any(|member| member == "sbin"));
    let compare_keyman = declaration
        .is_some_and(|declaration| declaration.members.iter().any(|member| member == "keyman"));
    let face_name = declaration
        .and_then(|declaration| {
            let face = declaration.gui_face.as_deref()?;
            let member = face.to_ascii_lowercase();
            declaration
                .members
                .iter()
                .any(|declared| declared == &member)
                .then_some(member)
        })
        .filter(|face| matches!(face.as_str(), "arcadia" | "coronatio" | "noesis"));
    let newest = [
        self_row
            .get("caduceus_sha")
            .and_then(serde_json::Value::as_str),
        member_source(self_row, "sbin"),
        compare_keyman
            .then(|| member_source(self_row, "keyman"))
            .flatten(),
        face_name
            .as_deref()
            .and_then(|member| face_source(self_row, member)),
    ];
    let now = now_seconds();
    let mut held_back_by = Vec::new();
    for peer in staves {
        let Some(mac) = peer.get("mac").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if Some(mac) == self_mac {
            continue;
        }
        let peer_view = peer
            .pointer("/perspective/self")
            .or_else(|| roster.pointer(&format!("/perspectives/{mac}/self")));
        let peer_caduceus = peer.get("caduceus_sha").and_then(serde_json::Value::as_str);
        let compare_peer_sbin =
            compare_sbin && peer_view.is_some_and(|row| has_member_flag(row, "sbin"));
        let compare_peer_keyman =
            compare_keyman && peer_view.is_some_and(|row| has_member_flag(row, "keyman"));
        let peer_face_name = peer_view
            .and_then(|row| row.get("gui_face"))
            .and_then(serde_json::Value::as_str);
        let compare_peer_face = face_name.as_deref().is_some_and(|member| {
            peer_face_name.is_some_and(|peer_face| {
                peer_face.eq_ignore_ascii_case(member)
                    && peer_view.is_some_and(|row| has_member_flag(row, member))
            })
        });
        let wears = [
            peer_caduceus,
            compare_peer_sbin
                .then(|| peer_view.and_then(|row| member_source(row, "sbin")))
                .flatten(),
            compare_peer_keyman
                .then(|| peer_view.and_then(|row| member_source(row, "keyman")))
                .flatten(),
            compare_peer_face
                .then(|| {
                    peer_view.and_then(|row| {
                        face_name
                            .as_deref()
                            .and_then(|member| face_source(row, member))
                    })
                })
                .flatten(),
        ];
        let terms = [
            term_state(newest[0], wears[0]),
            if compare_peer_sbin {
                term_state(newest[1], wears[1])
            } else {
                "not-compared"
            },
            if compare_peer_keyman {
                term_state(newest[2], wears[2])
            } else {
                "not-compared"
            },
            if compare_peer_face {
                term_state(newest[3], wears[3])
            } else {
                "not-compared"
            },
        ];
        if terms
            .iter()
            .all(|term| *term == "same" || *term == "not-compared")
        {
            continue;
        }
        let hostname = peer
            .get("hostname")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let canonical_name = peer
            .get("canonical_name")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let last_checked = peer.get("last_seen").and_then(serde_json::Value::as_u64);
        let last_event_age_s = last_checked.map(|last| now.saturating_sub(last));
        let last_event_age = last_event_age_s
            .map(|age| format!("{age}s"))
            .unwrap_or_else(|| "unknown".to_string());
        let description = format!(
            "For {hostname} {mac}, the worn terms are (caduceus={}, sbin={}, keyman={}, face={}), the newest terms are (caduceus={}, sbin={}, keyman={}, face={}), the compared-term states are (caduceus={}, sbin={}, keyman={}, face={}), and the last-event age is {last_event_age}.",
            wears[0].unwrap_or("unknown"),
            wears[1].unwrap_or("not-compared"),
            if compare_peer_keyman { wears[2].unwrap_or("unknown") } else { "not-compared" },
            wears[3].unwrap_or("not-compared"),
            newest[0].unwrap_or("unknown"),
            if compare_peer_sbin { newest[1].unwrap_or("unknown") } else { "not-compared" },
            if compare_peer_keyman { newest[2].unwrap_or("unknown") } else { "not-compared" },
            if compare_peer_face { newest[3].unwrap_or("unknown") } else { "not-compared" },
            terms[0],
            terms[1],
            terms[2],
            terms[3],
        );
        let id = format!("ruyi-bump-{}", mac.replace(':', ""));
        held_back_by.push(mac.to_string());
        feed.interactables.push(Interactable {
            id: id.clone(),
            module_id: module.to_string(),
            name: format!("{hostname} {mac}"),
            description,
            kind: "ruyi-bump".into(),
            target_path: None,
            reference_source_path: None,
            drift: DriftSummary {
                content: true,
                mode: false,
                ownership: false,
            },
            created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
            refreshed_at: now.to_string(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: None,
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: format!("harmonia interactable run {id}"),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: serde_json::json!({
                "mac": mac, "hostname": hostname, "canonical_name": canonical_name,
                "wears": {"caduceus": wears[0], "sbin": wears[1], "keyman": wears[2], "face": wears[3]},
                "newest": {"caduceus": newest[0], "sbin": newest[1], "keyman": newest[2], "face": newest[3]},
                "terms": {"caduceus": terms[0], "sbin": terms[1], "keyman": terms[2], "face": terms[3]},
                "last_checked_in_at": last_checked,
                "last_event_age_s": last_event_age_s
            }),
            extra: unknown.get(&id).cloned().unwrap_or_default(),
        });
    }
    let installed = crate::atoms::command::capture("rustc", &["-Vv"]);
    let installed_version = installed
        .ok
        .then(|| {
            installed.stdout.lines().find_map(|line| {
                line.strip_prefix("release:")
                    .map(str::trim)
                    .map(str::to_owned)
            })
        })
        .flatten();
    let rustup_lane = profile
        .modules
        .iter()
        .any(|module| module == "rust-build-toolchain")
        && Path::new("/opt/rustup").is_dir();
    let lane = if let Some(lane) = rust_package_manager_lane(profile) {
        lane
    } else if rustup_lane {
        "rustup"
    } else {
        "none"
    };
    let flag_watermark = self_row
        .get("member_flags")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|flags| flags.iter())
        .filter_map(|(component, flag)| {
            // Both provenance and version belong to the nested release flag;
            // never infer either from the enclosing member's worn build.
            let source_sha = flag.pointer("/release_flag/source_sha")?.as_str()?;
            let version = flag.pointer("/release_flag/rustc_version")?.as_str()?;
            let parsed = parse_toolchain_version(version)?;
            Some((
                parsed,
                version.to_owned(),
                component.clone(),
                source_sha.to_owned(),
            ))
        })
        .max_by(|left, right| left.0.cmp(&right.0).then_with(|| right.2.cmp(&left.2)));
    if let (Some((watermark, watermark_version, component, source_sha)), Some(installed_version)) =
        (flag_watermark, installed_version)
    {
        if let Some(installed_parsed) = parse_toolchain_version(&installed_version) {
            if installed_parsed < watermark && lane != "none" {
                let id = "toolchain-ratchet".to_string();
                let plan = match lane {
                    "rustup" => "rustup-climb",
                    "pacman" => "pacman-evidence",
                    "apt" => "apt-evidence",
                    _ => "package-authority-evidence",
                };
                let witness = serde_json::json!({
                    "component": component,
                    "source_sha": source_sha,
                    "mac": self_mac,
                });
                feed.interactables.push(Interactable {
                    id: id.clone(),
                    module_id: if lane == "rustup" {
                        "rust-build-toolchain".to_string()
                    } else {
                        module.to_string()
                    },
                    name: "Ratchet this body's Rust toolchain".into(),
                    description: format!("Installed rustc {installed_version} is below release watermark {watermark_version} ({component} {source_sha})."),
                    kind: "toolchain-ratchet".into(),
                    target_path: None,
                    reference_source_path: None,
                    drift: DriftSummary { content: true, mode: false, ownership: false },
                    created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
                    refreshed_at: now.to_string(), available_at: None, silenced: false,
                    silenced_at: None, has_run: false, mode: None, owner: None, group: None,
                    source_sha: None, target_sha: None, commits_behind: None,
                    live_sha: None, reference_sha: None, recognition_score: None, diff: None,
                    script: format!("harmonia interactable run {id}"),
                    show_only_if: String::new(), completion_check: String::new(),
                    evidence: serde_json::json!({
                        "installed": installed_version,
                        "watermark": watermark_version,
                        "witness": witness,
                        "lane": lane,
                        "plan": plan,
                    }),
                    extra: unknown.get(&id).cloned().unwrap_or_default(),
                });
            }
        }
    }
    if is_gateway {
        if let Some(unresolved) = roster
            .get("dns_unresolved")
            .and_then(serde_json::Value::as_array)
        {
            let dns_module = profile.dns_module_id().unwrap_or(module);
            for entry in unresolved {
                let Some(hostname) = entry.get("hostname").and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let Some(canonical) = entry
                    .get("canonical_name")
                    .and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let Some(ipv4) = entry.get("ipv4").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let Some(canonical) = canonical_dns_name(canonical) else {
                    continue;
                };
                if ipv4.parse::<std::net::Ipv4Addr>().is_err()
                    || hostname.contains('/')
                    || hostname.contains('\\')
                    || hostname.contains('\n')
                    || hostname.contains('\r')
                {
                    continue;
                }
                let record = format!("local-data: \"{canonical} IN A {ipv4}\"");
                let id = format!("dns-record-{hostname}");
                feed.interactables.push(Interactable {
                    id: id.clone(),
                    module_id: dns_module.to_string(),
                    name: format!("Add DNS record for {hostname}"),
                    description: format!(
                        "Add the validated home.arpa address for {hostname} to Unbound."
                    ),
                    kind: "dns-record".into(),
                    target_path: None,
                    reference_source_path: None,
                    drift: DriftSummary {
                        content: true,
                        mode: false,
                        ownership: false,
                    },
                    created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
                    refreshed_at: now.to_string(),
                    available_at: None,
                    silenced: false,
                    silenced_at: None,
                    has_run: false,
                    mode: None,
                    owner: None,
                    group: None,
                    source_sha: None,
                    target_sha: None,
                    commits_behind: None,
                    live_sha: None,
                    reference_sha: None,
                    recognition_score: None,
                    diff: None,
                    script: format!("harmonia interactable run {id}"),
                    show_only_if: String::new(),
                    completion_check: String::new(),
                    evidence: serde_json::json!({"mac": entry.get("mac"), "hostname": hostname,
                        "canonical_name": canonical, "ipv4": ipv4, "record": record}),
                    extra: unknown.get(&id).cloned().unwrap_or_default(),
                });
            }
        }
    }
    if let Some(evidence) = household_trust_renewal {
        let id = "household-trust-renew".to_string();
        let recorded = evidence
            .get("recorded_fingerprint")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let served = evidence
            .get("served_fingerprint")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        feed.interactables.push(Interactable {
            id: id.clone(),
            module_id: module.to_string(),
            name: "Renew household trust".into(),
            description: format!(
                "The household CA changed from {recorded} to {served}. Press to renew this appliance's trust."
            ),
            kind: "household-trust-renew".into(),
            target_path: None,
            reference_source_path: None,
            drift: DriftSummary {
                content: true,
                mode: false,
                ownership: false,
            },
            created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
            refreshed_at: now.to_string(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: None,
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: "harmonia interactable run household-trust-renew".into(),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: evidence.clone(),
            extra: unknown.get(&id).cloned().unwrap_or_default(),
        });
    }
    feed.interactables.sort_by(|a, b| a.id.cmp(&b.id));
    let entries = feed
        .interactables
        .iter()
        .filter(|item| is_ruyi_born_kind(&item.kind))
        .cloned()
        .collect();
    crate::bands::config_propose::persist_feed_with_intent(
        &path,
        crate::bands::config_propose::FeedPersistenceIntent::ReconcileRuyi {
            entries,
            remove_ids,
            observed,
        },
    )?;
    Ok(held_back_by)
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn household_trust_fingerprint(value: &Value, keys: &[&str]) -> Value {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .map(|fingerprint| Value::String(fingerprint.to_owned()))
        .unwrap_or(Value::Null)
}

fn household_trust_reason(value: &Value) -> Option<String> {
    ["reason", "firstMissingSignal", "first_missing_signal"]
        .iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str).map(str::to_owned))
}

fn persist_household_trust_renew_receipt(
    path: &Path,
    item: &Interactable,
    receipt_seat: &crate::atoms::ask::mint_seats::Seat,
    before_fingerprint: Value,
    after_fingerprint: Value,
    state: String,
    reason: String,
    ok: bool,
) -> Result<ActionOutcome, String> {
    let receipt = serde_json::json!({
        "schema": HOUSEHOLD_TRUST_RENEW_RECEIPT,
        "before_fingerprint": before_fingerprint,
        "after_fingerprint": after_fingerprint,
        "state": state,
        "reason": reason,
        "ok": ok,
    });
    receipt_seat.validate(&receipt)?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let receipt_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("receipts")
        .join(format!("household-trust-renew-{stamp}.json"));
    crate::atoms::attest::write_json_atomic(&receipt_path, &receipt)?;
    let intent = if ok {
        crate::bands::config_propose::FeedPersistenceIntent::Remove {
            ids: [item.id.clone()].into_iter().collect(),
            receipts: vec![receipt.clone()],
        }
    } else {
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()])
    };
    crate::bands::config_propose::persist_feed_with_intent(path, intent)?;
    let error = (!ok).then(|| format!(
        "{}; item-retained",
        receipt["reason"]
            .as_str()
            .unwrap_or("household-trust-renew-refused")
    ));
    ActionOutcome::receipt(receipt, true, error)
}

fn run_household_trust_renew(path: &Path, item: &Interactable) -> Result<ActionOutcome, String> {
    let base = crate::atoms::ask::caduceus_door::base_url().ok();
    let receipt_seat =
        crate::atoms::ask::mint_seats::Seat::load_optional(HOUSEHOLD_TRUST_RENEW_RECEIPT, base).map_err(
            |signal| format!("household-trust-renew-receipt-seat-unavailable: {signal}"),
        )?;
    let before_fingerprint = item
        .evidence
        .get("recorded_fingerprint")
        .cloned()
        .unwrap_or(Value::Null);
    let gateway_seat = match item
        .evidence
        .get("gateway_seat")
        .filter(|seat| seat.is_object())
    {
        Some(seat) => seat,
        None => {
            return persist_household_trust_renew_receipt(
                path,
                item,
                &receipt_seat,
                before_fingerprint,
                Value::Null,
                "refused".into(),
                "household-trust-renew-gateway-seat-absent".into(),
                false,
            )
        }
    };
    let gateway_ip = match gateway_seat
        .get("ipv4")
        .and_then(Value::as_str)
        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
    {
        Some(ip) => ip,
        None => {
            return persist_household_trust_renew_receipt(
                path,
                item,
                &receipt_seat,
                before_fingerprint,
                Value::Null,
                "refused".into(),
                "household-trust-renew-gateway-ipv4-invalid".into(),
                false,
            )
        }
    };
    let gateway_port = match gateway_seat
        .get("caduceus_port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
    {
        Some(port) => port,
        None => {
            return persist_household_trust_renew_receipt(
                path,
                item,
                &receipt_seat,
                before_fingerprint,
                Value::Null,
                "refused".into(),
                "household-trust-renew-gateway-port-absent".into(),
                false,
            )
        }
    };
    let server = format!("{gateway_ip}:{gateway_port}");
    let request = crate::atoms::ask::ruyi::registrant::post_household_trust_fetch(&server, true);
    let (status, response, transport_reason) = match request {
        Ok((status, response)) => (Some(status), response, None),
        Err(reason) => (None, Value::Null, Some(reason)),
    };
    let http_ok = status.is_some_and(|status| (200..300).contains(&status));
    let response_state = response.get("state").and_then(Value::as_str);
    let result_ok = response.get("ok").and_then(Value::as_bool) == Some(true)
        && response_state == Some("installed");
    let ok = transport_reason.is_none() && http_ok && result_ok;
    let after_fingerprint = household_trust_fingerprint(
        &response,
        &[
            "after_fingerprint",
            "served_fingerprint",
            "fingerprint",
            "ca_fingerprint",
        ],
    );
    let state = response_state.unwrap_or("refused").to_owned();
    let reason = transport_reason
        .or_else(|| household_trust_reason(&response))
        .unwrap_or_else(|| match status {
            Some(status) if !(200..300).contains(&status) => format!("http-status-{status}"),
            _ if response_state.is_none() => "trust-fetch-state-absent".into(),
            _ if response.get("ok").and_then(Value::as_bool).is_none() => {
                "trust-fetch-ok-absent".into()
            }
            Some(_) if !result_ok => "trust-fetch-result-refused".into(),
            _ => "none".into(),
        });
    persist_household_trust_renew_receipt(
        path,
        item,
        &receipt_seat,
        before_fingerprint,
        after_fingerprint,
        state,
        reason,
        ok,
    )
}

fn run_ruyi_bump(
    path: &Path,
    _feed: &mut InteractablesFeed,
    _position: usize,
    item: &Interactable,
) -> Result<ActionOutcome, String> {
    let Some(port) = crate::bands::stage_profile::read_device_caduceus_seat_port()? else {
        eprintln!("ruyi-seat-undeclared");
        return Err("ruyi-seat-undeclared".into());
    };
    let mac = item
        .evidence
        .get("mac")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "ruyi-bump-mac-absent".to_string())?;
    let hostname = item
        .evidence
        .get("hostname")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "ruyi-bump-hostname-absent".to_string())?;
    let perspective = crate::atoms::ask::ruyi::read_perspective()?;
    let self_row = perspective
        .get("self")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let host = crate::atoms::ask::ruyi::registrant::routed_host(&self_row)?;
    let (seat_reply, status) =
        crate::atoms::ask::beam::delete(&format!("http://{host}:{port}/api/v1/ruyi/{mac}"))
            .map_err(|error| {
                eprintln!("{error} id={}", item.id);
                error
            })?;
    if !(200..300).contains(&status) && status != 404 {
        eprintln!("ruyi-bump-seat-refused id={} status={status}", item.id);
        return Err(format!("ruyi-bump-seat-refused-{status}"));
    }
    let seat_reply = serde_json::from_str::<serde_json::Value>(&seat_reply)
        .unwrap_or_else(|_| serde_json::json!(seat_reply));
    let receipt = serde_json::json!({
        "schema": crate::atoms::ask::mint_seats::RUYI_BUMP_RECEIPT,
        "ok": true, "id": item.id, "mac": mac, "hostname": hostname,
        "seat_reply": seat_reply, "at": now_seconds()
    });
    if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().ruyi_bump_receipt {
        seat.validate(&receipt)?;
    }
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::Remove {
            ids: [item.id.clone()].into_iter().collect(),
            receipts: vec![receipt.clone()],
        },
    )?;
    ActionOutcome::receipt(receipt, true, None)
}

fn persist_toolchain_preflight_refusal(
    path: &Path,
    item: &Interactable,
    reason: String,
    observed: Value,
) -> Result<ActionOutcome, String> {
    let receipt_observed = observed.clone();
    let before = item.evidence.get("installed").cloned().unwrap_or(Value::Null);
    let readback = observed.pointer("/readback").cloned().unwrap_or(Value::Null);
    let observed_release = observed.pointer("/readback/release").cloned().unwrap_or(Value::Null);
    let receipt = serde_json::json!({
        "schema": "harmonia.config_state.receipt.v1",
        "config_state": "interactable",
        "id": item.id,
        "target": null,
        "reference_id": null,
        "score": null,
        "kind": "toolchain-ratchet",
        "before": before,
        "after": observed_release,
        "watermark": item.evidence.get("watermark").cloned().unwrap_or(Value::Null),
        "witness": item.evidence.get("witness").cloned().unwrap_or(Value::Null),
        "lane": item.evidence.get("lane").cloned().unwrap_or(Value::Null),
        "readback": readback,
        "observed": receipt_observed,
        "actuator": {
            "has_run": true,
            "changed": false,
            "kind": "toolchain-ratchet",
            "observed": observed,
            "could-change": "install the declared Rust release with the rustup-owned module shims",
            "attempt": [],
            "final-state": {"release": observed_release, "converged": false}
        },
        "commands": [],
        "apply": Value::Null,
        "ok": false,
        "first_missing_signal": reason
    });
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()]),
    )
    .map_err(|error| format!("toolchain-ratchet-refusal-receipt-persistence-failed: {error}"))?;
    let signal = receipt["first_missing_signal"].as_str().unwrap_or("toolchain-ratchet-preflight-refused").to_string();
    ActionOutcome::receipt(receipt, true, Some(format!("{signal}; item-retained")))
}

fn run_toolchain_ratchet(
    path: &Path,
    _feed: &mut InteractablesFeed,
    _position: usize,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let mut observed = serde_json::json!({});
    let key = match invocation.and_then(crate::Invocation::key) {
        Some(key) => key,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-invocation-key-missing".into(), observed),
    };
    let evidence = &item.evidence;
    observed["evidence"] = evidence.clone();
    let installed_before = match evidence.get("installed").and_then(Value::as_str) {
        Some(version) => version,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-installed-version-absent".into(), observed),
    };
    observed["installed"] = serde_json::json!(installed_before);
    // This lane-independent comparator permits pacman bodies without a shim.
    let comparator = crate::atoms::command::capture("rustc", &["-Vv"]);
    observed["comparator"] = serde_json::json!({"ok": comparator.ok, "stdout": comparator.stdout});
    if !comparator.ok {
        return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-installed-comparator-failed".into(), observed);
    }
    let installed_verbose = comparator.stdout;
    let installed_now = match installed_verbose.lines().find_map(|line| line.strip_prefix("release:").map(str::trim)) {
        Some(version) => version.to_owned(),
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-installed-readback-absent".into(), observed),
    };
    let current_readback = serde_json::json!({"path":"rustc", "release":installed_now, "verbose":installed_verbose});
    observed["readback"] = current_readback.clone();
    if installed_now != installed_before {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-feed-stale expected={installed_before} actual={installed_now}"), observed);
    }
    let watermark = match evidence.get("watermark").and_then(Value::as_str) {
        Some(version) => version,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-watermark-absent".into(), observed),
    };
    observed["watermark"] = serde_json::json!(watermark);
    let installed_parsed = match parse_toolchain_version(&installed_now) {
        Some(version) => version,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-installed-version-invalid".into(), observed),
    };
    let watermark_parsed = match parse_toolchain_version(&watermark) {
        Some(version) => version,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-watermark-invalid".into(), observed),
    };
    if installed_parsed >= watermark_parsed {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-watermark-stale installed={installed_now} watermark={watermark}"), observed);
    }
    if evidence.pointer("/witness/component").and_then(Value::as_str).is_none()
        || evidence.pointer("/witness/source_sha").and_then(Value::as_str).is_none()
    {
        return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-witness-provenance-absent".into(), observed);
    }
    let lane = match evidence.get("lane").and_then(Value::as_str) {
        Some(lane) => lane,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-lane-absent".into(), observed),
    };
    let witness = evidence.get("witness").cloned().unwrap_or(Value::Null);
    observed["witness"] = witness.clone();
    observed["lane"] = serde_json::json!(lane);
    let (profile, profile_path) = match crate::resolve_certificate_profile() {
        Ok(profile) => profile,
        Err(reason) => return persist_toolchain_preflight_refusal(path, item, reason, observed),
    };
    let actual_lane = if let Some(lane) = rust_package_manager_lane(&profile) {
        lane
    } else if profile.modules.iter().any(|module| module == "rust-build-toolchain")
        && Path::new("/opt/rustup").is_dir()
    {
        "rustup"
    } else {
        "none"
    };
    if actual_lane != lane {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-lane-stale expected={actual_lane} actual={lane}"), observed);
    }
    if matches!(lane, "pacman" | "apt") {
        let package_manager = lane;
        let could_change = if package_manager == "pacman" {
            "pacman package authority is outside this interactable's mutation lane"
        } else {
            "apt package authority is outside this interactable's mutation lane"
        };
        let first_missing_signal = if package_manager == "pacman" {
            "pacman-toolchain-not-applied"
        } else {
            "apt-toolchain-not-applied"
        };
        let receipt = serde_json::json!({
            "schema": "harmonia.config_state.receipt.v1",
            "config_state": "interactable",
            "id": item.id,
            "target": null,
            "reference_id": null,
            "score": null,
            "actuator": {
                "has_run": true,
                "changed": false,
                "kind": "toolchain-ratchet",
                "observed": {"installed": installed_now, "watermark": watermark},
                "could-change": could_change,
                "attempt": [],
                "final-state": {"release": installed_now, "converged": false}
            },
            "kind": "toolchain-ratchet",
            "before": installed_now,
            "after": installed_now,
            "watermark": watermark,
            "witness": witness,
            "lane": lane,
            "distro_evidence": format!("installed rustc release {installed_now}; watermark {watermark}"),
            "commands": [],
            "readback": current_readback,
            "apply": Value::Null,
            "ok": false,
            "first_missing_signal": first_missing_signal
        });
        crate::bands::config_propose::persist_feed_with_intent(
            path,
            crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()]),
        )?;
        return ActionOutcome::receipt(
            receipt,
            true,
            Some(format!("{package_manager}-toolchain-evidence-recorded-item-retained")),
        );
    }
    let module_id = match lane {
        "rustup" => "rust-build-toolchain",
        _ => return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-lane-invalid {lane}"), observed),
    };
    if !profile.modules.iter().any(|module| module == module_id) {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-module-not-declared {module_id}"), observed);
    }
    let module_root = crate::default_module_root(&profile_path);
    let module_dir = match crate::bands::stage_profile::resolve_module_dir(&module_root, module_id) {
        Ok(path) => path,
        Err(reason) => return persist_toolchain_preflight_refusal(path, item, reason, observed),
    };
    let manifest_path = module_dir.join("manifest.json");
    let manifest = match crate::load_ladder_manifest(&manifest_path) {
        Ok(manifest) => manifest,
        Err(reason) => return persist_toolchain_preflight_refusal(path, item, reason, observed),
    };
    if manifest.id != module_id {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-module-id-mismatch {module_id} {}", manifest.id), observed);
    }
    let files_root_rel = match manifest.files_root.as_deref() {
        Some(root) => root,
        None => return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-files-root-undeclared".into(), observed),
    };
    let files_root_path = Path::new(files_root_rel);
    if files_root_path.is_absolute() || files_root_path.components().any(|part| matches!(part, std::path::Component::ParentDir)) {
        return persist_toolchain_preflight_refusal(path, item, "toolchain-ratchet-files-root-invalid".into(), observed);
    }
    let files_root = module_dir.join(files_root_path);
    if !files_root.is_dir() {
        return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-files-root-missing {}", files_root.display()), observed);
    }
    for name in ["rustc", "cargo", "rustup"] {
        let source = files_root.join("usr/local/bin").join(name);
        if !source.is_file() {
            return persist_toolchain_preflight_refusal(path, item, format!("toolchain-ratchet-shim-source-missing {}", source.display()), observed);
        }
    }
    let receipt = serde_json::json!({
        "schema": "harmonia.config_state.receipt.v1", "config_state": "interactable",
        "id": item.id, "target": null, "reference_id": null, "score": null,
        "actuator": {
            "has_run": true, "changed": false, "kind": "toolchain-ratchet",
            "observed": {"installed": installed_before, "watermark": watermark},
            "could-change": "install the declared release watermark with the rustup-owned module shims",
            "attempt": [], "final-state": {"release": installed_before, "converged": false}
        },
        "before": installed_before, "after": Value::Null, "watermark": watermark, "witness": witness, "lane": lane,
        "commands": [], "readback": Value::Null, "apply": Value::Null,
        "ok": false, "first_missing_signal": "toolchain-ratchet-not-completed"
    });
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "toolchain-ratchet",
        serde_json::json!({"id": item.id, "lane": lane}),
        true,
    );
    let commands = std::cell::RefCell::new(Vec::<Value>::new());
    let receipt_state = std::cell::RefCell::new(receipt);
    let apply_failed = std::cell::Cell::new(false);
    let action_failure = std::cell::RefCell::new(None::<String>);
    let rollback_failure = std::cell::RefCell::new(None::<String>);
    let observe_count = std::cell::Cell::new(0usize);
    let executor_invoked = std::cell::Cell::new(false);

    // Keep the existing root/apply refusal ahead of the rustup preimage read.
    let envelope_result: Result<(), String> = (|| {
        if lane != "rustup" || module_id != "rust-build-toolchain" {
            return Err("toolchain-ratchet-lane-module-mismatch".into());
        }
        if unsafe { libc::geteuid() } != 0 {
            return Err("toolchain-ratchet-requires-root".into());
        }
        let (mode, invocation_key) =
            match crate::UpdateMode::from_apply_flag_with_invocation(true, Some(key)) {
                crate::UpdateMode::ApplySoftware(auth, key) => (auth, key),
                crate::UpdateMode::Observe => {
                    return Err("toolchain-ratchet-apply-authorization-missing".into())
                }
            };
        let invocation_key = invocation_key
            .ok_or("toolchain-ratchet-apply-authorization-missing")?;
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
            "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""),
            "interactables", "toolchain-ratchet", "",
        ));
        executor_invoked.set(true);
        let outcome = crate::atoms::comparison::execute_envelope(
            &mut envelope,
            Some(invocation_key),
            || {
                if observe_count.replace(1) == 0 {
                    return Ok(current_readback.clone());
                }
                // The child apply can itself affect the installed toolchain.
                // Verify after it exits, before declaring success or removing the item.
                let readback = run_rustc_readback(&mut *commands.borrow_mut())?;
                let mut receipt = receipt_state.borrow_mut();
                receipt["readback"] = readback.clone();
                receipt["after"] = readback.get("release").cloned().unwrap_or(Value::Null);
                Ok(readback)
            },
            |state| {
                let release = state
                    .get("release")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "toolchain-ratchet-readback-release-absent".to_string())?;
                Ok(if release == watermark {
                    crate::atoms::envelope::CompareOutcome::Current
                } else {
                    crate::atoms::envelope::CompareOutcome::Different
                })
            },
            |_| {
                let row = run_logged(
                    "/opt/cargo/bin/rustup",
                    &["toolchain", "list"],
                    &mut *commands.borrow_mut(),
                )?;
                let toolchains = row
                    .get("stdout")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let prior_toolchain = toolchains
                    .lines()
                    .find_map(|line| {
                        let (toolchain, flags) = rustup_list_flags(line)?;
                        flags
                            .iter()
                            .any(|flag| *flag == "default")
                            .then(|| toolchain.to_owned())
                    })
                    .ok_or_else(|| "rustup-default-toolchain-unreadable".to_string())?;
                let existed = toolchains.lines().any(|line| {
                    line.split_whitespace().next().is_some_and(|toolchain| {
                        rustup_toolchain_matches_watermark(toolchain, watermark)
                    })
                });
                Ok(serde_json::json!({
                    "toolchains": toolchains,
                    "prior_toolchain": prior_toolchain,
                    "existed": existed,
                }))
            },
            |state, acquired| {
                let release = state
                    .get("release")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "toolchain-ratchet-preimage-release-absent".to_string())?;
                if release != installed_before {
                    return Err(format!(
                        "toolchain-ratchet-feed-stale expected={installed_before} actual={release}"
                    ));
                }
                let prior_toolchain = acquired
                    .get("prior_toolchain")
                    .and_then(Value::as_str)
                    .filter(|toolchain| !toolchain.is_empty())
                    .ok_or_else(|| "rustup-default-toolchain-unreadable".to_string())?;
                let existed = acquired
                    .get("existed")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| "rustup-toolchain-existence-unreadable".to_string())?;
                Ok(Some(serde_json::json!({
                    "installed_before": installed_before,
                    "prior_toolchain": prior_toolchain,
                    "watermark": watermark,
                    "existed": existed,
                })))
            },
            |_authorization, action_key, _observed, _acquired, _preimage| {
                let mut command_rows = commands.borrow_mut();
                let mut receipt = receipt_state.borrow_mut();
                let result = run_toolchain_ratchet_action(
                    watermark,
                    &files_root,
                    &mode,
                    action_key,
                    &mut *command_rows,
                    &mut *receipt,
                    &apply_failed,
                );
                if let Err(error) = &result {
                    *action_failure.borrow_mut() = Some(error.clone());
                }
                result
            },
            |_authorization, _action_key, image| {
                let rollback = (|| {
                    let prior_toolchain = image
                        .get("prior_toolchain")
                        .and_then(Value::as_str)
                        .filter(|toolchain| !toolchain.is_empty())
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-default-absent".to_string())?;
                    let installed_before = image
                        .get("installed_before")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-release-absent".to_string())?;
                    let watermark = image
                        .get("watermark")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-watermark-absent".to_string())?;
                    let existed = image
                        .get("existed")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| "toolchain-ratchet-rollback-preimage-existence-absent".to_string())?;
                    restore_rustup_default(
                        prior_toolchain,
                        installed_before,
                        watermark,
                        existed,
                        &mut *commands.borrow_mut(),
                        &mut *receipt_state.borrow_mut(),
                    )
                })();
                if let Err(error) = &rollback {
                    receipt_state.borrow_mut()["rollback_failure"] = serde_json::json!(error);
                    *rollback_failure.borrow_mut() = Some(error.clone());
                }
                rollback
            },
        );
        match outcome {
            Ok(crate::atoms::envelope::CompareOutcome::Different) => Ok(()),
            Ok(other) => Err(format!("toolchain-ratchet-envelope-outcome-unexpected {other:?}")),
            Err(error) => Err(error),
        }
    })();

    let result: Result<(), String> = match envelope_result {
        Ok(()) => {
            let mut receipt = receipt_state.borrow_mut();
            receipt["ok"] = Value::Bool(true);
            receipt["first_missing_signal"] = serde_json::json!("none");
            Ok(())
        },
        Err(error) => {
            let original = action_failure.borrow().clone();
            if apply_failed.get() {
                if let Some(failure) = rollback_failure.borrow().clone() {
                    receipt_state.borrow_mut()["first_missing_signal"] =
                        serde_json::json!(failure);
                    Err(format!("toolchain-ratchet-rollback-failed: {failure}"))
                } else {
                    Err(original.unwrap_or(error))
                }
            } else {
                Err(original.unwrap_or(error))
            }
        }
    };
    if let Err(reason) = &result {
        let needs_signal = {
            let receipt = receipt_state.borrow();
            receipt["first_missing_signal"] == "toolchain-ratchet-not-completed"
                || receipt["first_missing_signal"] == "none"
        };
        if needs_signal {
            receipt_state.borrow_mut()["first_missing_signal"] = serde_json::json!(reason);
        }
    }
    let commands = commands.into_inner();
    let mut receipt = receipt_state.into_inner();
    let remove_item = result.is_ok();
    if !executor_invoked.get() {
        let stamp = crate::module_dispatch::execution_stamp(
            "",
            crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""),
            "interactables",
            "toolchain-ratchet",
            "Blocked",
        );
        envelope.record_stamp(stamp.clone());
        crate::receipts::record_atom_stamp(stamp);
    }
    receipt["commands"] = Value::Array(commands.clone());
    let after = receipt.get("after").cloned().unwrap_or(Value::Null);
    receipt["actuator"] = serde_json::json!({
        "has_run": true,
        "changed": after.as_str().is_some_and(|release| release != installed_before),
        "kind": "toolchain-ratchet",
        "observed": {
            "installed_before": installed_before,
            "watermark": watermark,
            "readback": receipt.get("readback").cloned().unwrap_or(Value::Null),
        },
        "could-change": "install and select the declared Rust release, then converge software",
        "attempt": commands,
        "final-state": {"release": after, "converged": receipt["ok"] == Value::Bool(true)},
    });
    let intent = if remove_item {
        crate::bands::config_propose::FeedPersistenceIntent::Remove {
            ids: [item.id.clone()].into_iter().collect(), receipts: vec![receipt.clone()],
        }
    } else {
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()])
    };
    crate::bands::config_propose::persist_feed_with_intent(path, intent)?;
    ActionOutcome::receipt(receipt, true, result.err())
}

fn run_toolchain_ratchet_action(
    watermark: &str,
    files_root: &Path,
    mode: &crate::SoftwareApplyAuthorization,
    invocation_key: &crate::atoms::r#do::InvocationKey,
    commands: &mut Vec<Value>,
    receipt: &mut Value,
    apply_failed: &std::cell::Cell<bool>,
) -> Result<Value, String> {
    let files = ["rustc", "cargo", "rustup"]
        .into_iter()
        .map(|name| crate::tools::files::FileSpec {
            relative_path: PathBuf::from(format!("usr/local/bin/{name}")),
            mode: None,
        })
        .collect();
    let request = crate::tools::files::FileConvergenceRequest {
        #[cfg(not(test))]
        prior_head: crate::bands::renew_self::content_prior_head(),
        source_root: files_root.to_path_buf(),
        target_root: PathBuf::from("/"),
        files,
        backup_existing: true,
        receipt_name: "toolchain-ratchet-latest".into(),
        owner: Some("root".into()),
        group: Some("root".into()),
    };
    let file_receipt_dir = PathBuf::from(
        "/var/lib/harmonia/receipts/toolchain-ratchet-files-latest",
    );
    let outcome = match crate::atoms::r#do::write_file::place::converge_files_authorized(
        &request,
        &file_receipt_dir,
        Some(mode),
        Some(invocation_key),
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            receipt["shim_convergence"] = serde_json::json!({
                "ok": false,
                "first_missing_signal": error,
            });
            return Err(error);
        }
    };
    receipt["shim_convergence"] = serde_json::to_value(&outcome).unwrap_or(Value::Null);
    if !outcome.ok {
        let missing = if !outcome.missing.is_empty() {
            "missing-target-file".to_string()
        } else {
            outcome.message.clone()
        };
        receipt["shim_convergence"]["first_missing_signal"] =
            serde_json::json!(missing);
        receipt["first_missing_signal"] = serde_json::json!(missing);
        return Err(missing);
    }

    if let Err(error) = run_logged_env(
        "/usr/local/bin/rustup",
        &["toolchain", "install", watermark, "--profile", "minimal"],
        commands,
    ) {
        receipt["first_missing_signal"] = original_tool_sentence(commands, &error);
        return Err(error);
    }
    if let Err(error) = run_logged(
        "/usr/local/bin/rustup",
        &["default", watermark],
        commands,
    ) {
        receipt["first_missing_signal"] = original_tool_sentence(commands, &error);
        return Err(error);
    }
    let readback = match run_rustc_readback(commands) {
        Ok(readback) => readback,
        Err(error) => {
            receipt["first_missing_signal"] = serde_json::json!(error);
            return Err(error);
        }
    };
    receipt["readback"] = readback.clone();
    receipt["after"] = readback.get("release").cloned().unwrap_or(Value::Null);
    let readback_version = readback.get("release").and_then(Value::as_str).unwrap_or("");
    if readback_version != watermark {
        let error = format!(
            "toolchain-ratchet-readback-mismatch expected={watermark} actual={readback_version}"
        );
        receipt["first_missing_signal"] = serde_json::json!(error);
        return Err(error);
    }
    let receipt_dir = PathBuf::from("/var/lib/harmonia/receipts/toolchain-ratchet-latest");
    if let Err(error) = crate::atoms::attest::ensure_engine_dir(&receipt_dir) {
        let failure = format!("toolchain-ratchet-receipt-dir-failed: {error}");
        receipt["first_missing_signal"] = serde_json::json!(failure);
        return Err(failure);
    }
    let executable = match std::env::current_exe() {
        Ok(executable) => executable,
        Err(error) => {
            let failure = format!("toolchain-ratchet-current-exe-failed: {error}");
            receipt["first_missing_signal"] = serde_json::json!(failure);
            return Err(failure);
        }
    };
    let mut command = std::process::Command::new(executable);
    command
        .arg("update")
        .arg("--apply")
        .arg("--receipt-dir")
        .arg(&receipt_dir)
        .env("RUSTUP_HOME", "/opt/rustup")
        .env("CARGO_HOME", "/opt/cargo")
        .env("HARMONIA_TOOLCHAIN_RATCHET_HANDOFF", "1");
    if crate::hyalos::debug_enabled() {
        command.arg(crate::DEBUG_FLAG);
    }
    let output = match command.output() {
        Ok(output) => output,
        Err(error) => {
            let failure = format!("toolchain-ratchet-apply-spawn-failed: {error}");
            receipt["first_missing_signal"] = serde_json::json!(failure);
            return Err(failure);
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let run_path = receipt_dir.join("run.json");
    let run: Value = fs::read_to_string(&run_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null);
    let stdout_lines: Vec<&str> = stdout.lines().collect();
    let current_run = run
        .get("run_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .is_some_and(|id| {
            stdout_lines.windows(2).any(|lines| {
                lines[0] == "schema=harmonia.run_profile.v1"
                    && lines[1].strip_prefix("run_id=") == Some(id)
            })
        });
    receipt["apply"] = serde_json::json!({
        "command": "harmonia update --apply",
        "exit_code": output.status.code(),
        "stdout": stdout,
        "stderr": stderr,
        "run_id": run.get("run_id"),
        "ok": run.get("ok"),
        "current_run": current_run,
        "first_missing_signal": run.get("first_missing_signal"),
        "receipt_path": run_path,
    });
    if !output.status.success()
        || !current_run
        || run.get("ok").and_then(Value::as_bool) != Some(true)
    {
        receipt["first_missing_signal"] = if !current_run {
            serde_json::json!("toolchain-ratchet-apply-receipt-not-current")
        } else {
            run.get("first_missing_signal")
                .cloned()
                .or_else(|| (!stderr.trim().is_empty()).then(|| serde_json::json!(stderr.trim())))
                .unwrap_or_else(|| serde_json::json!("toolchain-ratchet-apply-failed"))
        };
        apply_failed.set(true);
        return Err("toolchain-ratchet-apply-failed".into());
    }
    Ok(serde_json::json!({"completed": true}))
}

fn restore_rustup_default(
    prior_toolchain: &str,
    installed_before: &str,
    watermark: &str,
    existed: bool,
    commands: &mut Vec<Value>,
    receipt: &mut Value,
) -> Result<(), String> {
    let mut failures = Vec::new();
    let default_result = run_logged(
        "/usr/local/bin/rustup",
        &["default", prior_toolchain],
        commands,
    );
    if let Err(error) = &default_result {
        failures.push(format!("rollback-default-failed: {error}"));
    }
    let uninstall_result = if existed {
        None
    } else {
        let result = run_logged(
            "/usr/local/bin/rustup",
            &["toolchain", "uninstall", watermark],
            commands,
        );
        if let Err(error) = &result {
            failures.push(format!("rollback-uninstall-failed: {error}"));
        }
        Some(result)
    };
    let readback_result = run_rustc_readback(commands);
    match &readback_result {
        Ok(readback) => {
            let actual = readback
                .get("release")
                .and_then(Value::as_str)
                .unwrap_or("");
            if actual != installed_before {
                failures.push(format!(
                    "rollback-readback-mismatch expected={installed_before} actual={actual}"
                ));
            }
            receipt["readback"] = readback.clone();
            receipt["after"] = readback.get("release").cloned().unwrap_or(Value::Null);
        }
        Err(error) => {
            receipt["readback"] = serde_json::json!({"path":"/usr/local/bin/rustc", "error":error});
            receipt["after"] = Value::Null;
            failures.push(format!("rollback-readback-failed: {error}"));
        }
    }
    receipt["rollback"] = serde_json::json!({
        "default": default_result.is_ok(),
        "uninstall": uninstall_result.as_ref().map(Result::is_ok),
        "readback": readback_result.as_ref().ok(),
        "errors": failures.clone(),
    });
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn original_tool_sentence(commands: &[Value], error: &str) -> Value {
    commands
        .last()
        .and_then(|row| {
            (row.get("exit_code").and_then(Value::as_i64) != Some(0))
                .then(|| row.get("stderr"))
                .flatten()
        })
        .and_then(Value::as_str)
        .filter(|stderr| !stderr.is_empty())
        .map(|stderr| serde_json::json!(stderr))
        .unwrap_or_else(|| serde_json::json!(error))
}

fn run_logged(program: &str, args: &[&str], commands: &mut Vec<Value>) -> Result<Value, String> {
    run_logged_env(program, args, commands)
}

fn run_logged_env(program: &str, args: &[&str], commands: &mut Vec<Value>) -> Result<Value, String> {
    let output = std::process::Command::new(program).args(args)
        .env("RUSTUP_HOME", "/opt/rustup").env("CARGO_HOME", "/opt/cargo")
        .output().map_err(|error| format!("{program}-spawn-failed: {error}"))?;
    let row = serde_json::json!({"program": program, "args": args, "exit_code": output.status.code(),
        "stdout": String::from_utf8_lossy(&output.stdout), "stderr": String::from_utf8_lossy(&output.stderr)});
    commands.push(row.clone());
    if output.status.success() { Ok(row) } else {
        Err(format!("{program}-failed exit={:?}: {}", output.status.code(), String::from_utf8_lossy(&output.stderr).trim()))
    }
}

fn run_rustc_readback(commands: &mut Vec<Value>) -> Result<Value, String> {
    let output = std::process::Command::new("/usr/local/bin/rustc").arg("-Vv")
        .env("RUSTUP_HOME", "/opt/rustup").env("CARGO_HOME", "/opt/cargo")
        .output().map_err(|error| format!("rustc-readback-spawn-failed: {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    commands.push(serde_json::json!({"program":"/usr/local/bin/rustc", "args":["-Vv"],
        "exit_code":output.status.code(), "stdout":stdout, "stderr":String::from_utf8_lossy(&output.stderr)}));
    if !output.status.success() { return Err("rustc-readback-failed".into()); }
    let release = stdout
        .lines()
        .find_map(|line| line.strip_prefix("release:").map(str::trim))
        .filter(|release| !release.is_empty())
        .ok_or_else(|| "rustc-readback-release-absent".to_string())?;
    Ok(serde_json::json!({"path":"/usr/local/bin/rustc", "release":release, "verbose":stdout}))
}

fn configured_unbound_target() -> PathBuf {
    #[cfg(any(test, feature = "test-facade"))]
    if let Some(root) = env::var_os("HARMONIA_INTERACTABLE_CONFIG_ROOT") {
        return PathBuf::from(root).join("etc/unbound/unbound.conf");
    }
    PathBuf::from("/etc/unbound/unbound.conf")
}

fn insert_dns_record(original: &[u8], record: &str) -> Result<Vec<u8>, String> {
    if record.contains('\n') || record.contains('\r') {
        return Err("dns-record-line-invalid".into());
    }
    let text =
        std::str::from_utf8(original).map_err(|_| "dns-record-config-not-utf8".to_string())?;
    let mut lines = text.lines().map(str::to_owned).collect::<Vec<_>>();
    let server = lines
        .iter()
        .position(|line| line.trim() == "server:")
        .ok_or_else(|| "dns-record-server-block-absent".to_string())?;
    let end = lines
        .iter()
        .enumerate()
        .skip(server + 1)
        .find(|(_, line)| {
            !line.trim().is_empty() && !line.starts_with(' ') && !line.starts_with('\t')
        })
        .map(|(index, _)| index)
        .unwrap_or(lines.len());
    if lines[server + 1..end]
        .iter()
        .any(|line| line.trim() == record)
    {
        return Ok(original.to_vec());
    }
    let last_local = (server + 1..end)
        .rev()
        .find(|index| lines[*index].trim_start().starts_with("local-data:"));
    let insertion = last_local.map(|index| index + 1).unwrap_or(end);
    let indent = last_local
        .map(|index| lines[index].len() - lines[index].trim_start().len())
        .unwrap_or(4);
    lines.insert(insertion, format!("{}{record}", " ".repeat(indent)));
    let mut candidate = lines.join("\n").into_bytes();
    if text.ends_with('\n') {
        candidate.push(b'\n');
    }
    Ok(candidate)
}

fn persist_dns_receipt(
    path: &Path,
    _feed: &mut InteractablesFeed,
    receipt: &serde_json::Value,
) -> Result<(), String> {
    if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().dns_record_receipt {
        seat.validate(receipt)?;
    }
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()]),
    )
    .map(|_| ())
}

fn run_dns_record(
    path: &Path,
    feed: &mut InteractablesFeed,
    _position: usize,
    item: &Interactable,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<ActionOutcome, String> {
    let perspective = crate::atoms::ask::ruyi::read_perspective()?;
    let self_row = perspective
        .get("self")
        .filter(|row| row.is_object())
        .ok_or_else(|| "ruyi-current-self-unavailable".to_string())?;
    let gateway = crate::atoms::ask::ruyi::registrant::default_gateway()?;
    if !crate::atoms::ask::ruyi::registrant::self_is_gateway(&perspective, gateway, self_row) {
        return Err("interactable-kind-not-for-this-body".into());
    }
    let record = item
        .evidence
        .get("record")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "dns-record-evidence-invalid".to_string())?;
    let target = configured_unbound_target();
    let metadata = fs::symlink_metadata(&target)
        .map_err(|error| format!("dns-record-target-stat-failed: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("dns-record-target-not-regular-file".into());
    }
    let original =
        fs::read(&target).map_err(|error| format!("dns-record-target-read-failed: {error}"))?;
    let candidate = insert_dns_record(&original, record)?;
    let scratch = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("interactable-candidates")
        .join(format!("{}.conf", item.id));
    crate::atoms::attest::ensure_engine_dir(scratch.parent().unwrap())
        .map_err(|e| e.to_string())?;
    match crate::atoms::attest::scratch_remove(&scratch) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("dns-record-candidate-write-failed: {e}")),
    }
    crate::atoms::attest::scratch_write_new(&scratch, &candidate, 0o644)
        .map_err(|e| format!("dns-record-candidate-write-failed: {e}"))?;
    #[cfg(any(test, feature = "test-facade"))]
    let check_program = env::var("HARMONIA_UNBOUND_CHECKCONF")
        .unwrap_or_else(|_| "/usr/sbin/unbound-checkconf".into());
    #[cfg(not(any(test, feature = "test-facade")))]
    let check_program = "/usr/sbin/unbound-checkconf".to_string();
    let check = crate::atoms::ask::read_only_command_with_timeout(
        &check_program,
        &[scratch.to_string_lossy().into_owned()],
        Duration::from_secs(10),
    );
    match crate::atoms::attest::scratch_remove(&scratch) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("dns-record-candidate-write-failed: {e}")),
    }
    let mut receipt = serde_json::json!({
        "schema": crate::atoms::ask::mint_seats::DNS_RECORD_RECEIPT,
        "ok": false, "id": item.id, "hostname": item.evidence.get("hostname"),
        "record": record, "checkconf": {"ok": check.ok, "code": check.code,
        "stdout": check.stdout, "stderr": check.stderr}, "reload": null, "at": now_seconds()
    });
    if !check.ok {
        persist_dns_receipt(path, feed, &receipt)?;
        eprintln!("dns-record-checkconf-failed {}", receipt["checkconf"]);
        return Ok(ActionOutcome::value_failure(receipt, "dns-record-checkconf-failed"));
    }
    let invocation =
        invocation.ok_or_else(|| "dns-record-systemd-invocation-key-missing".to_string())?;
    let backup = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("interactables-backups")
        .join(&item.id)
        .join(format!("{}-unbound.conf", now_seconds()));
    let projection = match crate::atoms::projectio::strike(crate::atoms::projectio::Request {
        target: &target,
        desired_bytes: &candidate,
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
        backup_path: &backup,
        witness: crate::atoms::projectio::owner_acceptance(operator_hand()),
    }) {
        Ok(projection) => projection,
        Err(error) => {
            receipt["projectio"] = serde_json::json!({"ok": false, "error": error});
            persist_dns_receipt(path, feed, &receipt)?;
            return Ok(ActionOutcome::value_failure(receipt, "dns-record-projectio-failed"));
        }
    };
    receipt["projectio"] = serde_json::to_value(&projection).map_err(|e| e.to_string())?;
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "dns-record-systemd-reload", serde_json::json!({"service":"unbound"}), true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "interactables", "change-unit", "",
    ));
    let reload_result = std::cell::RefCell::new(None);
    let reload_run = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(invocation),
        || serde_json::to_value(crate::atoms::ask::change_unit::systemctl("is-active-probe", "unbound", false, None, 30)).map_err(|e| e.to_string()),
        // The accepted file projection requires one reload regardless of active state.
        |_| Ok(crate::atoms::envelope::CompareOutcome::Different),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, _, _, _, _| {
            let result = crate::atoms::r#do::change_unit::unit_change_scoped(
                authorization,
                *invocation,
                "unbound",
                crate::atoms::r#do::change_unit::UnitVerb::Reload,
                false,
                None,
                30,
            )?;
            let value = serde_json::to_value(&result).map_err(|e| e.to_string())?;
            *reload_result.borrow_mut() = Some(result);
            Ok(value)
        },
        |_, _, _| Ok(()),
    )?;
    let reload = match reload_run {
        crate::atoms::envelope::CompareOutcome::Different => reload_result.into_inner().ok_or("dns-record-reload-result-missing")?,
        _ => {
            return Err("dns-record-reload-not-authorized".into())
        }
    };
    receipt["reload"] = serde_json::json!({"ok": reload.ok, "code": reload.code,
        "stdout": reload.stdout, "stderr": reload.stderr});
    receipt["ok"] = serde_json::json!(reload.ok);
    if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().dns_record_receipt {
        seat.validate(&receipt)?;
    }
    let intent = if reload.ok {
        crate::bands::config_propose::FeedPersistenceIntent::Remove {
            ids: [item.id.clone()].into_iter().collect(),
            receipts: vec![receipt.clone()],
        }
    } else {
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()])
    };
    crate::bands::config_propose::persist_feed_with_intent(path, intent)?;
    if !reload.ok {
        return Ok(ActionOutcome::value_failure(receipt, "dns-record-reload-failed"));
    }
    ActionOutcome::receipt(receipt, true, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    static INTERACTABLES_ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    #[test]
    fn recognition_wall_uses_known_good_line_denominator() {
        assert_eq!(normalized_line_score(" a \n\n b\n", "a\nb\nc\n"), 2.0 / 3.0);
        assert_eq!(normalized_line_score("one", "two"), 0.0);
        assert_eq!(normalized_line_score("\n \n", ""), 0.0);
    }

    #[test]
    fn recognition_uses_maximum_known_good_and_reference_id_tie_break() {
        let candidates = [
            RecognitionCandidate {
                reference_id: "zeta",
                bytes: b"a\nb\n",
            },
            RecognitionCandidate {
                reference_id: "alpha",
                bytes: b"a\nb\n",
            },
            RecognitionCandidate {
                reference_id: "middle",
                bytes: b"unrelated\n",
            },
        ];
        let result = recognize_against_known_goods(b"a\nb\n", &candidates).unwrap();
        assert_eq!(result.score, 1.0);
        assert_eq!(result.reference_id, "alpha");
    }

    #[test]
    fn fixture_recognition_cases_straddle_wall() {
        let reference = include_str!("../tests/fixtures/harmonia/known-good.conf");
        let above = include_str!("../tests/fixtures/harmonia/live-above-wall.conf");
        let below = include_str!("../tests/fixtures/harmonia/live-below-wall.conf");
        assert!(normalized_line_score(above, reference) >= 0.33);
        assert!(normalized_line_score(below, reference) < 0.33);
    }

    fn fixture(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "harmonia-interactable-accept-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn sentinel_interactable() -> Interactable {
        Interactable {
            id: "test-sentinel".into(),
            module_id: "test".into(),
            name: "test sentinel".into(),
            description: String::new(),
            kind: "test-sentinel".into(),
            target_path: None,
            reference_source_path: None,
            drift: DriftSummary {
                content: false,
                mode: false,
                ownership: false,
            },
            created_at: "100".into(),
            refreshed_at: "100".into(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: None,
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: String::new(),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: serde_json::json!({}),
            extra: serde_json::Map::new(),
        }
    }

    fn item(root: &std::path::Path) -> Interactable {
        Interactable {
            id: "config-proposal-accept-regression".into(),
            module_id: "regression".into(),
            name: "config proposal acceptance".into(),
            description: String::new(),
            kind: "hard-stamp".into(),
            target_path: Some(root.join("config_deploy:interactable/target.conf")),
            reference_source_path: Some(root.join("source.conf")),
            drift: DriftSummary {
                content: true,
                mode: false,
                ownership: false,
            },
            created_at: "0".into(),
            refreshed_at: "0".into(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: Some(0o644),
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: String::new(),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: serde_json::Value::Null,
            extra: serde_json::Map::new(),
        }
    }

    #[test]
    fn toolchain_version_parser_accepts_only_three_decimal_components() {
        assert_eq!(parse_toolchain_version("1.82.0"), Some([1, 82, 0]));
        for value in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.3-nightly",
            "1..3",
            "1.2.x",
            "18446744073709551616.0.0",
        ] {
            assert_eq!(parse_toolchain_version(value), None, "{value}");
        }
    }

}
