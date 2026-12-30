use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};
use crate::atoms::attest::proposal_feed::{Interactable, InteractablesFeed, make_feed};
use crate::interactables::is_ruyi_born_kind;
use crate::bands::config_propose::json_key;

pub(crate) struct CatalogPolicy {
    pub(crate) silence_schema: &'static str,
    pub(crate) stamp_author: &'static str,
    pub(crate) touch_receipt_dir: &'static str,
}

fn nonempty_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty())
}

fn substantive(line: &str) -> bool {
    let section = line.strip_prefix('[').and_then(|name| name.strip_suffix(']'))
        .is_some_and(|name| name.chars().any(char::is_alphabetic)
            && !name.contains(['[', ']', ',', '"', '\'']));
    !section && !line.starts_with(['#', ';']) && !line.starts_with("//")
        && !line.chars().all(|c| c.is_whitespace() || c.is_ascii_punctuation())
}

fn config_key(line: &str) -> Option<&str> {
    let end = line.find(|c: char| c == '=' || c == ':' || c.is_whitespace())?;
    let (key, rest) = line.split_at(end);
    let mut chars = key.bytes();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
    let rest = rest.trim_start();
    let value = rest.strip_prefix(['=', ':']).unwrap_or(rest).trim_start();
    (valid && !value.is_empty()).then_some(key)
}

/// Score overlap against substantive known-good lines, with key matching as a
/// second signal when the reference has no more than five substantive lines.
pub(crate) fn normalized_line_score(live: &str, reference: &str) -> f64 {
    use std::collections::BTreeSet;
    let mut reference_lines: Vec<_> = nonempty_lines(reference)
        .filter(|line| substantive(line)).collect();
    let substantive_count = reference_lines.len();
    if substantive_count == 0 {
        // A structural-only reference can still be compared by exact lines.
        reference_lines.extend(nonempty_lines(reference));
    }
    let reference: BTreeSet<_> = reference_lines.into_iter().collect();
    if reference.is_empty() { return 0.0; }

    let live: BTreeSet<_> = nonempty_lines(live)
        .filter(|line| substantive_count == 0 || substantive(line)).collect();
    let denominator = reference.len() as f64;
    let exact = live.intersection(&reference).count() as f64 / denominator;
    if !(1..=5).contains(&substantive_count) { return exact; }

    let live_keys: BTreeSet<_> = live.into_iter().filter_map(config_key).collect();
    let reference_keys: BTreeSet<_> = reference.into_iter().filter_map(config_key).collect();
    // Keep unkeyed substantive lines in the denominator so one valid key
    // cannot stand in for an otherwise unmatched reference.
    exact.max(live_keys.intersection(&reference_keys).count() as f64 / denominator)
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
/// A value produced by an interactable action without writing to stdout.
#[derive(Debug, Clone)]
pub(crate) struct ActionOutcome {
    pub(crate) value: Option<Value>,
    pub(crate) error: Option<String>,
}

impl ActionOutcome {
    pub(crate) fn no_output() -> Self {
        Self { value: None, error: None }
    }

    pub(crate) fn failure(error: impl Into<String>) -> Self {
        Self { value: None, error: Some(error.into()) }
    }

    pub(crate) fn value_failure(value: Value, error: impl Into<String>) -> Self {
        Self { value: Some(value), error: Some(error.into()) }
    }

    pub(crate) fn receipt(value: Value, pretty: bool, error: Option<String>) -> Result<Self, String> {
        if pretty {
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        } else {
            serde_json::to_string(&value).map_err(|e| e.to_string())?
        };
        Ok(Self { value: Some(value), error })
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

fn matches_file_sha(path: Option<&Path>, expected: Option<&str>) -> bool {
    let (Some(path), Some(expected)) = (path, expected) else { return false; };
    if crate::atoms::files::validate_interactable_target(path).is_err()
        || !crate::atoms::ask::nofollow_metadata(path).is_ok_and(|m| m.is_file())
    {
        return false;
    }
    let Ok(mut file) = crate::atoms::ask::open_read_only_with_flags(
        path, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    ) else { return false; };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut digest = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return expected == format!("{:x}", digest.finalize()),
            Ok(n) => digest.update(&buffer[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

fn manifest_binding_is_current(binding: &Value) -> bool {
    matches_file_sha(
        binding.get("manifest_path").and_then(Value::as_str).map(Path::new),
        binding.get("manifest_sha256").and_then(Value::as_str),
    )
}

/// Offer projection only: never change ledger state or run an actuator here.
/// Acceptance still rechecks its authoritative preconditions under lock.
fn is_currently_listable(path: &Path, item: &Interactable) -> bool {
    match item.kind.as_str() {
        "homeserver-clock-utc" | "household-zone" | "ruyi-bump" | "household-trust-renew"
        | "hermes-appearance" | "toolchain-ratchet" | "dns-record" | "hard-stamp" => {}
        _ => return false,
    }
    if item.extra.get("config_act_binding").is_some_and(|binding| !manifest_binding_is_current(binding)) {
        return false;
    }
    if item.kind != "hard-stamp" {
        return true;
    }

    // A link snapshot can also live in the keyed config row. Match the
    // acceptance path's precedence when both copies are present.
    let Ok(state) = crate::ledger::config_state(path, &item.id) else { return false; };
    let state_field = |key| state.as_ref().and_then(|value| value.get(key)).filter(|v| !v.is_null());
    if let Some(snapshot) = state_field("validated_symlink")
        .or_else(|| item.extra.get("validated_symlink").filter(|v| !v.is_null()))
    {
        let binding = state_field("config_act_binding").or_else(|| item.extra.get("config_act_binding"));
        if !binding.is_some_and(|binding| {
            item.extra.get("config_act_binding") == Some(binding) || manifest_binding_is_current(binding)
        }) {
            return false;
        }
        let (Some(source), Some(target)) = (item.reference_source_path.as_deref(), item.target_path.as_deref())
            else { return false; };
        return super::validated_symlink_path_observation(source, target).is_ok_and(|observed| {
            ["source", "target", "link_target", "source_sha256"].iter()
                .all(|field| snapshot.get(*field) == observed.get(*field))
        });
    }

    for marker in ["command_proposal", "staff_proposal", "json_key_proposal"] {
        if let Some(binding) = item.extra.get(marker) {
            let expected = binding.get("manifest_sha256").and_then(Value::as_str);
            return expected == item.reference_sha.as_deref()
                && matches_file_sha(item.reference_source_path.as_deref(), expected)
                && (marker != "json_key_proposal" || !json_key::is_satisfied(item));
        }
    }

    let Some(target) = item.target_path.as_deref() else { return false; };
    if item.extra.get("compiled_target_absent").and_then(Value::as_bool) == Some(true) {
        item.live_sha.is_none()
            && crate::atoms::files::validate_interactable_target(target).is_ok()
            && matches!(crate::atoms::ask::nofollow_metadata(target), Err(e) if e.kind() == io::ErrorKind::NotFound)
            && crate::ledger::proposal_source(path, &item.id).is_ok_and(|source| {
                source.is_some_and(|bytes| {
                    item.reference_sha.as_deref() == Some(format!("{:x}", Sha256::digest(&bytes)).as_str())
                })
            })
    } else {
        matches_file_sha(Some(target), item.live_sha.as_deref())
            && crate::ledger::proposal_source(path, &item.id).is_ok_and(|source| source.is_some())
    }
}

pub(crate) fn pending_config_proposal_count() -> usize {
    list_value(None).map(|feed| feed.interactables.len()).unwrap_or(0)
}
/// Return proposals without writing or printing. `None` includes both states;
/// `Some(true)` selects silenced rows and `Some(false)` selects active rows.
pub(crate) fn list_value(silenced: Option<bool>) -> Result<InteractablesFeed, String> {
    let path = crate::ledger::database_path();
    let mut feed = load_feed(&path)?;
    feed.interactables.retain(|item| {
        silenced.map_or(true, |wanted| item.silenced == wanted) && is_currently_listable(&path, item)
    });
    Ok(feed)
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
        "schema": crate::interactables::CATALOG_POLICY.silence_schema,
        "ok": true,
        "converged": true,
        "id": item.id,
        "silenced": item.silenced,
        "silenced_at": item.silenced_at,
        "stamps": [{"by": crate::interactables::CATALOG_POLICY.stamp_author, "at": crate::bands::config_propose::iso8601_now()}],
    }))
}

pub(crate) fn inspect_value(id: &str) -> Result<Interactable, String> {
    crate::ledger::load_proposal(id)?
        .ok_or_else(|| format!("interactable-unknown-id {id}"))
}

pub(crate) fn replay_completion(deed: crate::ledger::CompletionDeed) -> Result<ActionOutcome, String> {
    ActionOutcome::receipt(serde_json::json!({
        "schema": "harmonia.interactables.completion_deed.v1",
        "id": deed.id, "kind": deed.kind, "disposition": deed.disposition.as_str(),
        "ok": true, "changed": deed.changed, "resolved_at": deed.resolved_at, "replayed": true,
    }), true, None)
}

/// Execute one interactable and return its receipt without writing to stdout.
pub(crate) fn run_value(id: &str, invocation: Option<&crate::Invocation>) -> ActionOutcome {
    interactable_run_args_value(&[id.to_owned()], invocation)
}

fn wait_for_engine_run_lock() -> Result<crate::EngineRunLockGuard, crate::EngineRunLockFailure> {
    const WAIT: Duration = Duration::from_secs(60);
    const POLL: Duration = Duration::from_millis(250);
    let started = Instant::now();
    loop {
        match crate::try_acquire_engine_run_lock() {
            Err(crate::EngineRunLockFailure::Busy) => {
                let remaining = WAIT.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(crate::EngineRunLockFailure::Busy);
                }
                std::thread::sleep(remaining.min(POLL));
                if started.elapsed() >= WAIT {
                    return Err(crate::EngineRunLockFailure::Busy);
                }
            }
            result => return result,
        }
    }
}

pub(crate) fn interactable_run_args_value(
    args: &[String],
    invocation: Option<&crate::Invocation>,
) -> ActionOutcome {
    let [id] = args else {
        return ActionOutcome::failure("config-proposal accept requires exactly one <id>".to_string());
    };
    let _run_lock = match wait_for_engine_run_lock() {
        Ok(guard) => guard,
        Err(error) => return ActionOutcome::failure(error.signal()),
    };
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
    if let Err(error) = crate::atoms::r#do::ritual::guard_unarmed_act(
        invocation.and_then(crate::Invocation::key), &profile_id,
    ) {
        return ActionOutcome::failure(error);
    }
    let mut pressed_kind = None;
    let mut replayed = false;
    let result: Result<ActionOutcome, String> = (|| {
        // Run is a mutation: import a pre-molt feed before the first keyed lookup.
        let connection = crate::ledger::writer()?;
        let path = crate::ledger::database_path();
        let Some(item) = crate::ledger::load_proposal_on(&connection, id)? else {
            if let Some(deed) = crate::ledger::load_completion_deed_on(&connection, id)? {
                replayed = true;
                return replay_completion(deed);
            }
            let feed = make_feed(Vec::new());
            if crate::interactables::has_current_completion(&feed, id)? {
                return Ok(ActionOutcome::no_output());
            }
            return Err(format!("interactable-unknown-id {id}"));
        };
        drop(connection);
        pressed_kind = Some(item.kind.clone());
        if let Some(target) = item.target_path.as_deref() {
            crate::atoms::touch::declare_press_target(target, "interactable");
        }
        let mut feed = make_feed(vec![item.clone()]);
        let position = 0;
        crate::interactables::dispatch_item(&path, &mut feed, position, &item, invocation)
    })();
    if replayed {
        return result.unwrap_or_else(ActionOutcome::failure);
    }
    let mut receipt = crate::atoms::touch::receipt();
    if let Some(object) = receipt.as_object_mut() {
        object.insert("id".into(), serde_json::json!(args.first()));
        object.insert("kind".into(), serde_json::json!(pressed_kind));
        if let Some(error) = profile_error {
            object.insert("profile_error".into(), serde_json::json!(error));
        }
    }
    let directory = Path::new(crate::interactables::CATALOG_POLICY.touch_receipt_dir);
    if crate::atoms::attest::ensure_engine_dir(directory).is_ok() {
        if let Ok(bytes) = serde_json::to_vec_pretty(&receipt) {
            let target = directory.join("touch.json");
            let _ = match crate::atoms::ask::nofollow_metadata(&target) {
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
