use crate::interactables::{ActionOutcome, DriftSummary, Interactable};
use crate::Profile;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

pub(crate) struct ZonePolicy {
    pub(crate) resolve_id: &'static str,
    pub(crate) set_id: &'static str,
    pub(crate) module_id: &'static str,
    pub(crate) tool_id: &'static str,
    pub(crate) marker: &'static str,
    pub(crate) evidence_zone_key: &'static str,
    pub(crate) resolve_product: &'static str,
    pub(crate) resolve_authority_error: &'static str,
    pub(crate) follower_authority_error: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) mode_path: &'static str,
    pub(crate) target_path: &'static str,
    pub(crate) zoneinfo_path: &'static str,
    pub(crate) command_env: &'static str,
    pub(crate) command_path: &'static str,
    pub(crate) observe_args: &'static [&'static str],
    pub(crate) mode_section: &'static str,
    pub(crate) mode_key: &'static str,
    pub(crate) follow_value: &'static str,
    pub(crate) signal_prefix: &'static str,
    pub(crate) parse_utc: fn(&str) -> Option<i64>,
    pub(crate) validate_timezone: fn(&str) -> Result<(), String>,
    pub(crate) fresh_timezone: fn(&str) -> Option<String>,
    pub(crate) resolve_name: &'static str,
    pub(crate) resolve_description: &'static str,
    pub(crate) resolve_diff: &'static str,
    pub(crate) resolve_condition: &'static str,
    pub(crate) resolve_completion: &'static str,
    pub(crate) set_name: &'static str,
    pub(crate) set_description: &'static str,
    pub(crate) set_condition: &'static str,
    pub(crate) set_completion: &'static str,
    pub(crate) backend: &'static str,
    pub(crate) watch_operation: &'static str,
    pub(crate) set_operation: &'static str,
    pub(crate) resolve_operation: &'static str,
    pub(crate) follower_products: &'static [&'static str],
}

impl ZonePolicy {
    fn signal(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.signal_prefix)
    }
}

pub(crate) fn proposal_eligible_for_certificate(policy: &ZonePolicy) -> bool {
    crate::device_profile::certificate_product().as_deref() == Ok(policy.resolve_product)
}

pub(crate) fn set_proposal_eligible_for_certificate(policy: &ZonePolicy) -> bool {
    crate::device_profile::certificate_product().ok().is_some_and(|product| policy.follower_products.contains(&product.as_str()))
}

#[derive(Clone)]
enum Fact {
    Fresh,
    Stale { zone: Value, observed_at: Value, valid_until: Value },
}

fn known_product(policy: &ZonePolicy, product: &str) -> bool {
    product == policy.resolve_product || policy.follower_products.contains(&product)
}

fn authority_drift(
    policy: &ZonePolicy,
    profile: &Profile,
    follower: bool,
) -> Result<Option<String>, String> {
    let product = crate::device_profile::certificate_product()?;
    if !known_product(policy, &product) {
        return Err(policy.signal("certificate-product-unknown"));
    }
    let authorized = if follower {
        policy.follower_products.contains(&product.as_str())
    } else {
        product == policy.resolve_product
    };
    if !authorized {
        let expected = if follower {
            policy.follower_products.join(",")
        } else {
            policy.resolve_product.to_string()
        };
        let authority_error = if follower {
            policy.follower_authority_error
        } else {
            policy.resolve_authority_error
        };
        return Ok(Some(format!(
            "{authority_error}; {}product-superseded expected={} actual={}",
            policy.signal_prefix, expected, product
        )));
    }
    if !profile.modules.iter().any(|module| module == policy.module_id) {
        return Ok(Some(format!(
            "{}module-superseded module={}",
            policy.signal_prefix, policy.module_id
        )));
    }
    Ok(None)
}

fn superseded_receipt(id: &str, reason: &str) -> Value {
    json!({
        "id":id,
        "ok":true,
        "changed":false,
        "converged":false,
        "proposal_removed":true,
        "superseded":true,
        "superseded_reason":reason,
        "first_missing_signal":"none"
    })
}

fn complete_yes(
    policy: &ZonePolicy,
    id: &str,
    kind: &str,
    receipt: &Value,
    disposition: crate::ledger::CompletionDisposition,
    changed: bool,
) -> Result<ActionOutcome, String> {
    let path = crate::ledger::database_path();
    match crate::bands::config_propose::persist_feed_with_intent(
        &path,
        crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
            id: id.to_string(),
            kind: kind.to_string(),
            disposition,
            changed,
            receipts: vec![receipt.clone()],
        },
    ) {
        Ok(_) => ActionOutcome::receipt(receipt.clone(), false, None),
        Err(error) => {
            let reason = format!("{}completion-persistence-failed: {error}", policy.signal_prefix);
            let mut failed = receipt.clone();
            failed["ok"] = json!(false);
            failed["first_missing_signal"] = json!(reason);
            failed["proposal_removed"] = json!(false);
            failed["proposal_retained"] = json!(true);
            ActionOutcome::receipt(failed, false, Some(reason))
        }
    }
}

fn valid_utc(policy: &ZonePolicy, value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T'
        || bytes[13] != b':' || bytes[16] != b':' || bytes[19] != b'Z'
        || bytes.iter().enumerate().any(|(i, b)| ![4, 7, 10, 13, 16, 19].contains(&i) && !b.is_ascii_digit())
    {
        return None;
    }
    let year: u32 = value[0..4].parse().ok()?;
    let month: u32 = value[5..7].parse().ok()?;
    let day: u32 = value[8..10].parse().ok()?;
    let hour: u32 = value[11..13].parse().ok()?;
    let minute: u32 = value[14..16].parse().ok()?;
    let second: u32 = value[17..19].parse().ok()?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 if leap => 29, 2 => 28, _ => return None };
    if year == 0 || day == 0 || day > days || hour > 23 || minute > 59 || second > 59 { return None; }
    (policy.parse_utc)(value)
}

fn observe(policy: &ZonePolicy) -> Result<Fact, String> {
    let program = std::env::var(policy.command_env)
        .unwrap_or_else(|_| policy.command_path.into());
    let result = crate::atoms::ask::read_only_command_with_timeout_and_limit(
        &program, &policy.observe_args.iter().map(|arg| (*arg).into()).collect::<Vec<_>>(), Duration::from_secs(15), 65536,
    );
    if !result.ok || result.code != Some(0) || result.stdout.len() >= 65536 {
        return Err(policy.signal("state-command-failed").into());
    }
    let value: Value = serde_json::from_str(&result.stdout)
        .map_err(|_| policy.signal("state-json-invalid").to_string())?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(policy.signal("state-refused").into());
    }
    let state = value.get("state").unwrap_or(&value);
    if state.is_null() {
        return Ok(Fact::Stale { zone: Value::Null, observed_at: Value::Null, valid_until: Value::Null });
    }
    let object = state.as_object().ok_or(policy.signal("state-invalid"))?;
    let zone = object.get("timezone").filter(|v| !v.is_null());

    if zone.is_none() {
        return Ok(Fact::Stale { zone: Value::Null, observed_at: Value::Null, valid_until: Value::Null });
    }
    let zone = zone.and_then(Value::as_str).ok_or(policy.signal("timezone-invalid"))?;
    (policy.validate_timezone)(zone)?;
    Ok(Fact::Fresh)
}

pub(crate) fn is_generated_proposal(policy: &ZonePolicy, item: &Interactable) -> bool {
    item.id == policy.resolve_id && item.module_id == policy.module_id && item.kind == policy.kind
        && item.target_path.is_none() && item.extra.get(policy.marker).and_then(Value::as_str) == Some("resolve")
}

fn reconcile(policy: &ZonePolicy, fact: Option<&Fact>) -> Result<(), String> {
    let path = crate::ledger::database_path();
    let feed = crate::interactables::load_feed_raw(&path)?;
    let matching: Vec<_> = feed.interactables.iter().filter(|item| item.id == policy.resolve_id).collect();
    if matching.iter().any(|item| !is_generated_proposal(policy, item)) {
        return Err(policy.signal("proposal-id-collision").into());
    }
    let ids = matching.iter().map(|item| item.id.clone()).collect::<BTreeSet<_>>();
    let Some(Fact::Stale { zone, observed_at, valid_until }) = fact else {
        if !ids.is_empty() {
            crate::bands::config_propose::persist_feed_with_intent(&path,
                crate::bands::config_propose::FeedPersistenceIntent::Remove { ids, receipts: Vec::new() })?;
        }
        return Ok(());
    };
    let now = crate::bands::config_propose::iso8601_now();
    let mut item = matching.first().map(|item| (*item).clone()).unwrap_or_else(|| Interactable {
        id: policy.resolve_id.into(), module_id: policy.module_id.into(),
        name: policy.resolve_name.into(),
        description: policy.resolve_description.into(),
        kind: policy.kind.into(), target_path: None, reference_source_path: None,
        drift: DriftSummary { content: true, mode: false, ownership: false },
        created_at: now.clone(), refreshed_at: now.clone(), available_at: Some(now.clone()),
        silenced: false, silenced_at: None, has_run: false, mode: None, owner: None, group: None,
        source_sha: None, target_sha: None, commits_behind: None, live_sha: None, reference_sha: None,
        recognition_score: None, diff: Some(policy.resolve_diff.into()),
        script: format!("harmonia interactable run {}", policy.resolve_id),
        show_only_if: policy.resolve_condition.into(),
        completion_check: policy.resolve_completion.into(), evidence: Value::Null,
        extra: serde_json::Map::new(),
    });
    let staged_at = item.evidence.get("staged_at").cloned().unwrap_or_else(|| json!(now));
    item.evidence = json!({(policy.evidence_zone_key):zone,"observed_at":observed_at,"valid_until":valid_until,"staged_at":staged_at});
    item.extra.insert(policy.marker.into(), json!("resolve"));
    if matching.len() == 1 && serde_json::to_value(matching[0]).ok() == serde_json::to_value(&item).ok() {
        return Ok(());
    }
    if !matching.is_empty() { item.refreshed_at = now; }
    crate::bands::config_propose::persist_feed_with_intent(&path,
        crate::bands::config_propose::FeedPersistenceIntent::Upsert {
            entries: vec![item], remove_ids: ids, sort_by_id: true,
        })?;
    Ok(())
}

pub(crate) fn reconcile_for_update(policy: &ZonePolicy, profile: &Profile) {
    if face_authority(policy, profile).is_ok() {
        let observed = observe_face(policy);
        if let Err(reason) = &observed {
            let signal: String = reason.chars().flat_map(char::escape_default).take(700).collect();
            eprintln!("actor=harmonia verb=observe target={} outcome=refused signal={signal}", policy.set_id);
        }
        if let Err(reason) = reconcile_set(policy, observed.as_ref().ok()) {
            eprintln!("actor=harmonia verb=reconcile target={} outcome=failed signal={reason}", policy.set_id);
        }
        return;
    }
    if let Err(reason) = reconcile_set(policy, None) {
        eprintln!("actor=harmonia verb=reconcile target={} outcome=failed signal={reason}", policy.set_id);
    }
    if !matches!(authority_drift(policy, profile, false), Ok(None)) { return; }
    let fact = observe(policy);
    let result = reconcile(policy, fact.as_ref().ok());
    if let Err(reason) = fact.map(|_| ()).and(result) {
        eprintln!("actor=harmonia verb=reconcile target={} outcome=failed signal={reason}", policy.resolve_id);
    }
}

fn face_authority(policy: &ZonePolicy, profile: &Profile) -> Result<(), String> {
    if !policy.follower_products.contains(&crate::device_profile::certificate_product()?.as_str())
        || !profile.modules.iter().any(|module| module == policy.module_id)
    {
        return Err(policy.follower_authority_error.into());
    }
    Ok(())
}

#[derive(Clone)]
struct FaceFact {
    zone: String,
    observed_at: Value,
    valid_until: Value,
    face_zone: String,
}

pub(crate) fn require_follow_mode(policy: &ZonePolicy) -> Result<(), String> {
    let config: Value = serde_json::from_slice(&crate::atoms::ask::bytes(Path::new(policy.mode_path))
        .map_err(|_| policy.signal("mode-unreadable"))?)
        .map_err(|_| policy.signal("mode-invalid"))?;
    let root = config.as_object().ok_or(policy.signal("mode-invalid"))?;
    let mode = match root.get(policy.mode_section) {
        None => policy.follow_value,
        Some(value) => match value.as_object().ok_or(policy.signal("mode-invalid"))?.get(policy.mode_key) {
            None => policy.follow_value,
            Some(value) => value.as_str().ok_or(policy.signal("mode-invalid"))?,
        },
    };
    if mode != policy.follow_value { return Err(policy.signal("not-following").into()); }
    Ok(())
}

// Unresolved authority never permits a retained face proposal or an action.
pub(crate) fn reconcile_unavailable_profile(policy: &ZonePolicy) {
    if let Err(reason) = reconcile_set(policy, None) {
        eprintln!("actor=harmonia verb=reconcile target={} outcome=failed signal={reason}", policy.set_id);
    }
}

fn observe_face(policy: &ZonePolicy) -> Result<FaceFact, String> {
    require_follow_mode(policy)?;
    let (profile, profile_path) = crate::device_profile::resolve_certificate_profile()?;
    face_authority(policy, &profile)?;
    let path = crate::default_module_root(&profile_path).join(policy.module_id).join("manifest.json");
    let manifest: Value = serde_json::from_slice(&crate::atoms::ask::bytes(&path)
        .map_err(|_| policy.signal("manifest-unreadable"))?)
        .map_err(|_| policy.signal("manifest-invalid"))?;
    let step = manifest.get("ladder").and_then(Value::as_array)
        .and_then(|steps| steps.iter().find(|step| step.get("tool").and_then(Value::as_str) == Some(policy.tool_id)
            && step.get("permutation").and_then(Value::as_str) == Some(policy.watch_operation)))
        .ok_or(policy.signal("manifest-step-absent"))?;
    let raw_url = step.pointer("/args/state_url").and_then(Value::as_str).ok_or(policy.signal("url-absent"))?;
    let url = if let Some(name) = raw_url.strip_prefix("$constants.") {
        manifest.get("constants").and_then(|value| value.get(name)).and_then(Value::as_str)
            .ok_or(policy.signal("url-absent"))?
    } else { raw_url };
    if !(url.starts_with("http://") || url.starts_with("https://")) || url.contains(char::is_whitespace)
        || url.contains('?') || url.contains('#') {
        return Err(policy.signal("url-invalid").into());
    }
    let timeout = step.pointer("/args/timeout_secs").and_then(Value::as_u64).unwrap_or(10);
    if timeout == 0 || timeout > 60 { return Err(policy.signal("timeout-invalid").into()); }
    let request = crate::set_clock::Request {
        backend: policy.backend, operation: policy.watch_operation, timezone: None,
        state_url: Some(url), timeout_secs: timeout,
    };
    let observation = crate::atoms::ask::set_clock::clock(&request);
    let remote = observation.remote_state.ok_or(policy.signal("peer-unreadable"))?;
    if !remote.ok || remote.code != 0 { return Err(policy.signal("peer-unreadable").into()); }
    let zone = (policy.fresh_timezone)(&remote.stdout).ok_or(policy.signal("peer-stale"))?;
    if zone.split('/').any(|part| part == "." || part == "..") {
        return Err(policy.signal("peer-invalid").into());
    }
    if !Path::new(policy.zoneinfo_path).join(&zone).is_file() {
        return Err(policy.signal("zoneinfo-not-regular-file").into());
    }
    let value: Value = serde_json::from_str(&remote.stdout).map_err(|_| policy.signal("peer-invalid"))?;
    let state = value.get("state").unwrap_or(&value);
    let until = state.get("valid_until").cloned().unwrap_or(Value::Null);
    if !observation.local_state.ok || observation.local_state.code != Some(0) {
        return Err(policy.signal("face-clock-unreadable").into());
    }
    let face_zone = observation.timezone.filter(|zone| !zone.is_empty() && zone.split('/').all(|part|
        !part.is_empty() && part != "." && part != ".." && part.chars().all(|c|
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))))
        .ok_or(policy.signal("face-clock-invalid"))?;
    Ok(FaceFact { zone, observed_at: state.get("observed_at").cloned().unwrap_or(Value::Null),
        valid_until: until, face_zone })
}

pub(crate) fn is_generated_set_proposal(policy: &ZonePolicy, item: &Interactable) -> bool {
    item.id == policy.set_id && item.module_id == policy.module_id && item.kind == policy.kind
        && item.target_path.as_deref() == Some(Path::new(policy.target_path))
        && item.extra.get(policy.marker).and_then(Value::as_str) == Some("set")
}

fn reconcile_set(policy: &ZonePolicy, fact: Option<&FaceFact>) -> Result<(), String> {
    let path = crate::ledger::database_path();
    let feed = crate::interactables::load_feed_raw(&path)?;
    let matching: Vec<_> = feed.interactables.iter().filter(|item| item.id == policy.set_id).collect();
    if matching.iter().any(|item| !is_generated_set_proposal(policy, item)) {
        return Err(policy.signal("set-proposal-id-collision").into());
    }
    let ids = matching.iter().map(|item| item.id.clone()).collect::<BTreeSet<_>>();
    let Some(fact) = fact.filter(|fact| fact.zone != fact.face_zone) else {
        if !ids.is_empty() {
            crate::bands::config_propose::persist_feed_with_intent(&path,
                crate::bands::config_propose::FeedPersistenceIntent::Remove { ids, receipts: Vec::new() })?;
        }
        return Ok(());
    };
    let now = crate::bands::config_propose::iso8601_now();
    let mut item = matching.first().map(|item| (*item).clone()).unwrap_or_else(|| Interactable {
        id: policy.set_id.into(), module_id: policy.module_id.into(), name: policy.set_name.into(),
        description: policy.set_description.into(), kind: policy.kind.into(),
        target_path: Some(policy.target_path.into()), reference_source_path: None,
        drift: DriftSummary { content: true, mode: false, ownership: false },
        created_at: now.clone(), refreshed_at: now.clone(), available_at: Some(now.clone()),
        silenced: false, silenced_at: None, has_run: false, mode: None, owner: None, group: None,
        source_sha: None, target_sha: None, commits_behind: None, live_sha: None, reference_sha: None,
        recognition_score: None, diff: None, script: format!("harmonia interactable run {}", policy.set_id),
        show_only_if: policy.set_condition.into(), completion_check: policy.set_completion.into(),
        evidence: Value::Null, extra: serde_json::Map::new(),
    });
    let staged_at = item.evidence.get("staged_at").cloned().unwrap_or_else(|| json!(now));
    item.evidence = json!({(policy.evidence_zone_key):fact.zone,"fact_observed_at":fact.observed_at,
        "fact_valid_until":fact.valid_until,"face_zone":fact.face_zone,"face_mode":policy.follow_value,"staged_at":staged_at});
    item.diff = Some(format!("{} -> {}/{}  =>  {}/{}", policy.target_path, policy.zoneinfo_path, fact.face_zone, policy.zoneinfo_path, fact.zone));
    item.extra.insert(policy.marker.into(), json!("set"));
    if matching.len() == 1 && serde_json::to_value(matching[0]).ok() == serde_json::to_value(&item).ok() { return Ok(()); }
    if !matching.is_empty() { item.refreshed_at = now; }
    crate::bands::config_propose::persist_feed_with_intent(&path,
        crate::bands::config_propose::FeedPersistenceIntent::Upsert { entries: vec![item], remove_ids: ids, sort_by_id: true })?;
    Ok(())
}

pub(crate) fn run_set_value(policy: &ZonePolicy,
    path: &Path,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> ActionOutcome {
    match run_set_value_inner(policy, path, item, invocation) {
        Ok(outcome) => outcome,
        Err(reason) => ActionOutcome::failure(reason),
    }
}

fn run_set_value_inner(policy: &ZonePolicy,
    _path: &Path,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    if !is_generated_set_proposal(policy, item) { return Err(policy.signal("set-binding-invalid").into()); }
    let key = invocation.and_then(crate::Invocation::key).ok_or(policy.signal("owner-invocation-required"))?;
    let (profile, _) = crate::device_profile::resolve_certificate_profile()?;
    if let Some(reason) = authority_drift(policy, &profile, true)? {
        let receipt = superseded_receipt(policy.set_id, &reason);
        return complete_yes(
            policy,
            policy.set_id,
            policy.kind,
            &receipt,
            crate::ledger::CompletionDisposition::Superseded,
            false,
        );
    }
    let before = match observe_face(policy) { Ok(fact) => fact, Err(reason) => { reconcile_set(policy, None)?; return Err(reason); } };
    if before.zone == before.face_zone {
        let receipt = json!({
            "id":policy.set_id,
            "ok":true,
            "changed":false,
            "converged":true,
            "proposal_removed":true
        });
        return complete_yes(
            policy,
            policy.set_id,
            policy.kind,
            &receipt,
            crate::ledger::CompletionDisposition::AlreadyTrue,
            false,
        );
    }
    if let Err(reason) = require_follow_mode(policy) {
        reconcile_set(policy, None)?;
        return Err(reason);
    }

    let request = crate::set_clock::Request {
        backend: policy.backend, operation: policy.set_operation, timezone: Some(&before.zone), state_url: None,
        timeout_secs: 15,
    };
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(policy.set_id, json!({"timezone":before.zone}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", policy.module_id, "", "interactables", "set-clock", ""));
    let reads = std::cell::Cell::new(0);
    let readback = std::cell::RefCell::new(None);
    let movement = std::cell::RefCell::new(None);
    let comparison = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(key),
        || {
            let fact = if reads.replace(reads.get() + 1) == 0 { before.clone() } else {
                let result = observe_face(policy);
                *readback.borrow_mut() = Some(result.clone());
                result?
            };
            Ok(json!({"zone":fact.zone,"face_zone":fact.face_zone,"observed_at":fact.observed_at,"valid_until":fact.valid_until}))
        },
        |fact| Ok(if fact["zone"] == fact["face_zone"] { crate::atoms::envelope::CompareOutcome::Current } else { crate::atoms::envelope::CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, _, _, _, _| {
            let result = crate::set_clock::authorized_command(authorization, *key, &request, policy.set_operation, Some(&before.zone))?;
            let value = serde_json::to_value(&result).map_err(|e| e.to_string())?;
            *movement.borrow_mut() = Some(result);
            Ok(value)
        }, |_, _, _| Ok(()),
    );
    let result = match comparison {
        Ok(crate::atoms::envelope::CompareOutcome::Different) => movement.into_inner().ok_or(policy.signal("movement-missing"))?,
        Err(_) if readback.borrow().is_some() => movement.into_inner().ok_or(policy.signal("movement-missing"))?,
        Err(error) => return Err(error),
        _ => return Err(policy.signal("observation-changed").into()),
    };
    let command_receipt = serde_json::from_str::<Value>(&result.stdout).ok();
    let changed = command_receipt.as_ref().and_then(|v| v.get("changed")).and_then(Value::as_bool);
    let success = result.ok && result.code == 0 && command_receipt.as_ref().and_then(|v| v.get("ok")).and_then(Value::as_bool) == Some(true) && changed.is_some();
    let after = match readback.into_inner().ok_or(policy.signal("readback-missing"))? {
        Ok(fact) => fact,
        Err(reason) => {
            reconcile_set(policy, None)?;
            let receipt = json!({"id":policy.set_id,"ok":false,"changed":changed,
                "converged":false,"first_missing_signal":reason});
            return ActionOutcome::receipt(receipt, false, Some(reason));
        }
    };
    let converged = after.face_zone == after.zone;
    let receipt = json!({"id":policy.set_id,"ok":success && converged,"changed":changed,
        "converged":converged,"proposal_removed":converged});
    if success && converged {
        return complete_yes(
            policy,
            policy.set_id,
            policy.kind,
            &receipt,
            crate::ledger::CompletionDisposition::Applied,
            changed.unwrap_or(false),
        );
    }
    reconcile_set(policy, Some(&after))?;
    let error = if !success {
        Some(policy.signal("set-failed").into())
    } else if !converged {
        Some(policy.signal("set-readback-mismatch").into())
    } else {
        None
    };
    ActionOutcome::receipt(receipt, false, error)
}

pub(crate) fn run_value(policy: &ZonePolicy,
    path: &Path,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> ActionOutcome {
    match run_value_inner(policy, path, item, invocation) {
        Ok(outcome) => outcome,
        Err(reason) => ActionOutcome::failure(reason),
    }
}

fn run_value_inner(policy: &ZonePolicy,
    _path: &Path,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    if !is_generated_proposal(policy, item) { return Err(policy.signal("binding-invalid").into()); }
    let key = invocation.and_then(crate::Invocation::key).ok_or(policy.signal("owner-invocation-required"))?;
    let (profile, _) = crate::device_profile::resolve_certificate_profile()?;
    if let Some(reason) = authority_drift(policy, &profile, false)? {
        let receipt = superseded_receipt(policy.resolve_id, &reason);
        return complete_yes(
            policy,
            policy.resolve_id,
            policy.kind,
            &receipt,
            crate::ledger::CompletionDisposition::Superseded,
            false,
        );
    }
    let before = match observe(policy) {
        Ok(fact) => fact,
        Err(reason) => { reconcile(policy, None)?; return Err(reason); }
    };
    if matches!(before, Fact::Fresh) {
        let receipt = json!({
            "id":policy.resolve_id,
            "ok":true,
            "changed":false,
            "converged":true,
            "proposal_removed":true,
            "resolve":"skipped-already-fresh"
        });
        return complete_yes(
            policy,
            policy.resolve_id,
            policy.kind,
            &receipt,
            crate::ledger::CompletionDisposition::AlreadyTrue,
            false,
        );
    }
    let request = crate::set_clock::Request {
        backend: policy.backend, operation: policy.resolve_operation, timezone: None, state_url: None,
        timeout_secs: 15,
    };
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(policy.resolve_id, json!({}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", policy.module_id, "", "interactables", "set-clock", ""));
    let reads = std::cell::Cell::new(0);
    let readback = std::cell::RefCell::new(None);
    let movement = std::cell::RefCell::new(None);
    let comparison = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(key),
        || {
            let fact = if reads.replace(reads.get() + 1) == 0 { before.clone() } else {
                let result = observe(policy);
                *readback.borrow_mut() = Some(result.clone());
                result?
            };
            Ok(match fact { Fact::Fresh => json!({"fresh":true}), Fact::Stale { zone, observed_at, valid_until } => json!({"fresh":false,"zone":zone,"observed_at":observed_at,"valid_until":valid_until}) })
        },
        |fact| Ok(if fact["fresh"].as_bool() == Some(true) { crate::atoms::envelope::CompareOutcome::Current } else { crate::atoms::envelope::CompareOutcome::Different }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, _, _, _, _| {
            let result = crate::set_clock::authorized_command(authorization, *key, &request, policy.resolve_operation, None)?;
            let value = serde_json::to_value(&result).map_err(|e| e.to_string())?;
            *movement.borrow_mut() = Some(result);
            Ok(value)
        }, |_, _, _| Ok(()),
    );
    let after = match readback.into_inner().unwrap_or_else(|| observe(policy)) {
        Ok(fact) => fact,
        Err(reason) => { reconcile(policy, None)?; return Err(reason); }
    };
    let comparison = match comparison {
        Ok(outcome) => outcome,
        Err(error) => {
            reconcile(policy, Some(&after))?;
            return Err(error);
        }
    };
    let result = match comparison {
        crate::atoms::envelope::CompareOutcome::Different => match movement.into_inner() {
            Some(result) => result,
            None => {
                reconcile(policy, Some(&after))?;
                return Err(policy.signal("movement-missing").into());
            }
        },
        _ => {
            reconcile(policy, Some(&after))?;
            return Err(policy.signal("observation-changed").into());
        }
    };
    let resolve_receipt = serde_json::from_str::<Value>(&result.stdout).ok();
    let changed = resolve_receipt.as_ref().and_then(|value| value.get("changed")).and_then(Value::as_bool);
    let resolve_ok = result.ok && result.code == 0 && changed.is_some()
        && resolve_receipt.as_ref().and_then(|value| value.get("ok")).and_then(Value::as_bool) == Some(true);
    let fresh = matches!(after, Fact::Fresh);
    let receipt = json!({"id":policy.resolve_id,"ok":resolve_ok && fresh,"changed":changed,
        "converged":fresh,"proposal_removed":fresh,"first_missing_signal":if !resolve_ok {policy.signal("resolve-failed")} else if !fresh {policy.signal("readback-stale")} else {"none".to_string()}});
    if resolve_ok && fresh {
        return complete_yes(
            policy,
            policy.resolve_id,
            policy.kind,
            &receipt,
            crate::ledger::CompletionDisposition::Applied,
            changed.unwrap_or(false),
        );
    }
    reconcile(policy, Some(&after))?;
    let error = if !resolve_ok {
        Some(policy.signal("resolve-failed"))
    } else {
        Some(policy.signal("readback-stale"))
    };
    ActionOutcome::receipt(receipt, false, error)
}
