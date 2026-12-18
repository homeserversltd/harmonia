use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
#[cfg(any(test, feature = "test-facade"))]
use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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
pub(crate) use crate::bands::config_propose::json_key;
pub(crate) use crate::bands::config_propose::accept::{retire_command_proposal, refresh_command_proposal};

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
                let policy = crate::bands::config_propose::toolchain_ratchet::ToolchainRatchetPolicy {
                    rustup_bin: "/usr/local/bin/rustup", rustup_probe_bin: "/opt/cargo/bin/rustup",
                    rustc_bin: "/usr/local/bin/rustc", comparator_bin: "rustc",
                    rustup_home: "/opt/rustup", cargo_home: "/opt/cargo",
                    rustup_home_key: "RUSTUP_HOME", cargo_home_key: "CARGO_HOME",
                    shim_dir: Path::new("/usr/local/bin"), shim_names: &["rustc", "cargo", "rustup"],
                    handoff_env_key: "HARMONIA_TOOLCHAIN_RATCHET_HANDOFF",
                    apply_receipt_dir: Path::new("/var/lib/harmonia/receipts/toolchain-ratchet-latest"),
                    module_id: "rust-build-toolchain",
                    manifest_name: "manifest.json", run_receipt_name: "run.json",
                };
                return crate::bands::config_propose::toolchain_ratchet::run_toolchain_ratchet(
                    &policy, &path, &mut feed, position, &item, invocation)
            }
            "dns-record" => {
                let default_target = Path::new("/etc/unbound/unbound.conf");
                #[cfg(any(test, feature = "test-facade"))]
                let target = env::var_os("HARMONIA_INTERACTABLE_CONFIG_ROOT")
                    .map(|root| PathBuf::from(root).join("etc/unbound/unbound.conf"))
                    .unwrap_or_else(|| default_target.to_path_buf());
                #[cfg(not(any(test, feature = "test-facade")))]
                let target = default_target.to_path_buf();
                #[cfg(any(test, feature = "test-facade"))]
                let check_program = env::var("HARMONIA_UNBOUND_CHECKCONF")
                    .unwrap_or_else(|_| "/usr/sbin/unbound-checkconf".into());
                #[cfg(not(any(test, feature = "test-facade")))]
                let check_program = "/usr/sbin/unbound-checkconf".to_string();
                return crate::bands::config_propose::dns_record::run_dns_record(
                    &path,
                    &mut feed,
                    position,
                    &item,
                    invocation.and_then(crate::Invocation::key),
                    &target,
                    "unbound.service",
                    &check_program,
                    "unbound.conf",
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
            return crate::bands::config_propose::accept::run_validated_symlink_proposal(&path, &item.id, invocation);
        }
        if item.extra.contains_key("command_proposal") {
            return crate::bands::config_propose::accept::run_command_proposal(&path, &item, invocation);
        }
        crate::bands::config_propose::accept::run_file_config_proposal(&path, &item.id, invocation)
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

pub(crate) fn rust_package_manager_lane(profile: &crate::Profile) -> Option<&'static str> {
    match profile.package_authority.as_ref().map(|authority| {
        (authority.os_family.as_str(), authority.package_manager.as_str())
    }) {
        Some(("arch", "pacman")) => Some("pacman"),
        Some(("ubuntu", "apt")) => Some("apt"),
        _ => None,
    }
}

pub(crate) fn parse_toolchain_version(value: &str) -> Option<[u64; 3]> {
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
