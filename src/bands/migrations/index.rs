use crate::{subscription_path, write_json, Profile};

use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

const SCHEMA: &str = "harmonia.hotfix.v1";
const RECEIPT_SCHEMA: &str = "harmonia.hotfix.receipt.v1";

#[derive(Debug)]
struct Scope {
    profiles: Vec<String>,
    bodies: Vec<String>,
}

#[derive(Debug)]
struct Payload {
    file_bytes: Vec<u8>,
    target_path: PathBuf,
    mode: Option<u32>,
    owner: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct HotfixOutcome {
    hotfix_id: String,
    status: &'static str,
    pub(crate) changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_error: Option<String>,
}

fn valid_hotfix_id(id: &str) -> bool {
    id.len() <= 128 && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(crate) fn run_profile_hotfixes(
    profile: &Profile,
    receipt_dir: &Path,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Vec<HotfixOutcome> {
    let mut outcomes = Vec::new();
    for (ordinal, declaration) in profile.hotfixes.iter().enumerate() {
        let mut changed = false;
        match run_one(profile, receipt_dir, declaration, invocation, &mut changed) {
            Ok(Some(outcome)) => outcomes.push(outcome),
            Ok(None) => {},
            Err(signal) => {
                let id = declaration.as_object().and_then(|value| optional_string(value, "id"))
                    .filter(|id| valid_hotfix_id(id)).map(str::to_string)
                    .unwrap_or_else(|| format!(".invalid-{ordinal}"));
                let status = if changed || signal.starts_with("hotfix-receipt-") || signal.starts_with("hotfix-ledger-close-") {
                    "failed"
                } else { "blocked" };
                eprintln!("actor=harmonia verb=hotfix id={id} outcome={status} signal={signal:?}");
                let receipt_error = write_blocked_receipt(profile, receipt_dir, declaration, &id, &signal, status, changed).err();
                if let Some(error) = &receipt_error {
                    eprintln!("actor=harmonia verb=hotfix-receipt id={id} outcome=failed signal={error:?}");
                }
                outcomes.push(HotfixOutcome { hotfix_id: id, status, changed, signal: Some(signal), receipt_error });
            }
        }
    }
    outcomes
}

fn run_one(
    profile: &Profile,
    receipt_dir: &Path,
    declaration: &Value,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    changed: &mut bool,
) -> Result<Option<HotfixOutcome>, String> {
    use crate::atoms::ask::backfill_file::{probe, validate_target};
    use crate::bands::config_propose::catalog::{config_score, RECOGNITION_FLOOR};
    let object = declaration.as_object().ok_or("hotfix-declaration-not-object")?;
    let schema = optional_string(object, "schema").unwrap_or(SCHEMA);
    let id = required_string(object, "id", "hotfix-id-missing")?;
    if !valid_hotfix_id(id) { return Err("hotfix-id-invalid".into()); }
    let description = optional_string(object, "description").unwrap_or_default();
    let scope = parse_scope(object.get("scope"))?;
    let in_scope = (scope.profiles.is_empty()
        || scope.profiles.iter().any(|value| value == &profile.id))
        && (scope.bodies.is_empty() || scope.bodies.iter().any(|value| value == &profile.identity));
    if !in_scope { return Ok(None); }

    let receipt_path = receipt_dir.join("hotfixes").join(format!("{id}.json"));
    let mut receipt = prior_receipt(&receipt_path)?;
    let declaration_sha = crate::atoms::file_sha256(&serde_json::to_vec(declaration).map_err(|error| error.to_string())?);
    let payload = parse_payload(object.get("payload"))?;
    if let Some(payload) = &payload { validate_target(&payload.target_path)?; }
    let (predicate_true, predicate) = observe_predicate(object.get("predicate"), object.get("payload"))?;
    let subscription = subscription_path();
    let ledger_open = crate::hotfix_ledger_entry(&subscription, id)?.is_none();
    let eligible = predicate_true && ledger_open && payload.is_some();
    let mut proved = false;
    let mut tool_receipt = Value::Null;
    if let Some(payload) = payload.as_ref().filter(|_| ledger_open) {
        let ownership = crate::backfill_file::resolve_ownership(payload.owner.as_deref())?;
        let target = &payload.target_path;
        let filename = target.file_name().ok_or("hotfix-target-filename-missing")?;
        let target_sha = crate::atoms::file_sha256(target.as_os_str().as_encoded_bytes());
        // Bind recovery evidence to the concrete target, declaration and body.
        let body_sha = crate::atoms::file_sha256(profile.identity.as_bytes());
        let backup = Path::new(crate::backfill_file::HOTFIX_BACKUP_ROOT).join(id)
            .join(target_sha).join(body_sha).join(&declaration_sha).join(filename);
        let backup_present = crate::backfill_file::hotfix_backup_bytes(&backup)?.is_some();
        if backup_present
            && probe::hotfix_file(target, &payload.file_bytes, payload.mode, ownership)?.file.current()
        {
            proved = true;
        } else if eligible {
            let key = invocation.ok_or("hotfix-ledger-invocation-missing")?;
            crate::atoms::r#do::ritual::authorize_shadow()?;
            let exact = (predicate["family"] == "FileMatchesExactly")
                .then(|| predicate["expected_sha256"].as_str()).flatten();
            let outcome = crate::backfill_file::execute_hotfix(crate::backfill_file::BackfillFileRequest {
                path: target, declared_bytes: &payload.file_bytes, mode: payload.mode,
                ownership, backup: crate::backfill_file::BackupPolicy::Observed(&backup), invocation: Some(key),
            }, |live| {
                if let Some(expected) = exact {
                    return if live.is_some_and(|bytes| crate::atoms::file_sha256(bytes) == expected) { Ok(()) }
                        else { Err("hotfix-exact-preimage-changed".into()) };
                }
                let Some(live) = live else { return Ok(()); };
                if predicate["family"] == "FileAbsent"
                    && predicate["target_path"].as_str().is_some_and(|path| Path::new(path) == target)
                {
                    return Err("hotfix-absent-preimage-changed".into());
                }
                let score = config_score(target, live, &payload.file_bytes);
                if score >= RECOGNITION_FLOOR { Ok(()) }
                else { Err(format!("hotfix-target-unrecognized {} score={score:.6} threshold={RECOGNITION_FLOOR:.2}", target.display())) }
            })?;
            *changed = outcome.hotfix_receipt.changed;
            proved = *changed;
            tool_receipt = serde_json::to_value(&outcome.hotfix_receipt).map_err(|error| error.to_string())?;
        }
    }
    let closure_key = if proved { Some(invocation.ok_or("hotfix-ledger-invocation-missing")?) } else { None };
    let (status, movement, retirement) = if *changed {
        ("applied", "comparison-gated-file-backfill", None)
    } else if proved {
        ("recovered", "prior-file-backfill-verified", None)
    } else if !ledger_open {
        ("retired", "none", Some("ledger-closed"))
    } else if !predicate_true {
        ("retired", "none", Some("predicate-false"))
    } else if payload.is_none() {
        ("retired", "none", Some("payload-absent"))
    } else {
        ("current", "none", Some("target-current-without-movement"))
    };

    receipt.insert("schema".into(), json!(RECEIPT_SCHEMA));
    receipt.insert("hotfix_schema".into(), json!(schema));
    receipt.insert("hotfix_id".into(), json!(id));
    receipt.insert("description".into(), json!(description));
    receipt.insert("profile_id".into(), json!(profile.id));
    receipt.insert("body_identity".into(), json!(profile.identity));
    receipt.insert("scope_observation".into(), json!("in-scope"));
    receipt.insert("predicate_observation".into(), predicate);
    receipt.insert("ledger_state".into(), json!(if ledger_open { "open" } else { "closed" }));
    receipt.insert("eligibility_comparison".into(), json!(if eligible { "nonempty" } else { "empty" }));
    receipt.insert("lifecycle".into(), json!(status));
    receipt.remove("blocker");
    receipt.insert("movement".into(), json!(movement));
    receipt.insert("changed".into(), json!(changed));
    receipt.insert("file_tool_receipt".into(), tool_receipt);
    receipt.insert("retirement".into(), json!(retirement));
    receipt.insert("source_cure_debt".into(), json!(format!("source-cure-required:hotfix:{id}")));
    receipt.insert("declaration".into(), declaration.clone());
    receipt.insert("receipt_stamps".into(), append_stamp(receipt.get("receipt_stamps"),
        if proved { "hotfix-proved" } else { "hotfix-observed" }));
    write_json(&receipt_path, &Value::Object(receipt))
        .map_err(|error| format!("hotfix-receipt-write-failed: {error}"))?;
    if let Some(key) = closure_key {
        crate::close_hotfix_ledger(&subscription, id, &profile.identity, "file-tool-proved", &receipt_path, key)
            .map_err(|error| format!("hotfix-ledger-close-failed: {error}"))?;
    }
    Ok(Some(HotfixOutcome { hotfix_id: id.into(), status, changed: *changed,
        signal: retirement.map(str::to_string), receipt_error: None }))
}

fn write_blocked_receipt(
    profile: &Profile,
    receipt_dir: &Path,
    declaration: &Value,
    id: &str,
    blocker: &str,
    status: &str,
    changed: bool,
) -> Result<(), String> {
    let receipt_path = receipt_dir.join("hotfixes").join(format!("{id}.json"));
    let mut receipt = prior_receipt(&receipt_path)?;
    receipt.insert("schema".into(), json!(RECEIPT_SCHEMA));
    receipt.insert(
        "hotfix_schema".into(),
        json!(declaration
            .as_object()
            .and_then(|object| optional_string(object, "schema"))
            .unwrap_or(SCHEMA)),
    );
    receipt.insert("hotfix_id".into(), json!(id));
    receipt.insert(
        "description".into(),
        json!(declaration
            .as_object()
            .and_then(|object| optional_string(object, "description"))
            .unwrap_or_default()),
    );
    receipt.insert("profile_id".into(), json!(profile.id));
    receipt.insert("body_identity".into(), json!(profile.identity));
    receipt.insert("scope_observation".into(), json!("in-scope-or-unreadable"));
    receipt.insert("lifecycle".into(), json!(status));
    receipt.insert("blocker".into(), json!(blocker));
    receipt.insert("movement".into(), json!("none"));
    receipt.insert("changed".into(), json!(changed));
    receipt.insert("file_tool_receipt".into(), Value::Null);
    receipt.insert(
        "source_cure_debt".into(),
        json!(format!("source-cure-required:hotfix:{id}")),
    );
    receipt.insert("declaration".into(), declaration.clone());
    receipt.insert(
        "receipt_stamps".into(),
        append_stamp(receipt.get("receipt_stamps"), "hotfix-blocked"),
    );
    write_json(&receipt_path, &Value::Object(receipt))
}

fn prior_receipt(path: &Path) -> Result<Map<String, Value>, String> {
    if !crate::atoms::ask::exists(path) {
        return Ok(Map::new());
    }
    let text = crate::atoms::ask::text(path)
        .map_err(|error| format!("hotfix-receipt-read-failed {}: {error}", path.display()))?;
    Ok(serde_json::from_str::<Value>(&text)
        .map_err(|error| format!("hotfix-receipt-parse-failed {}: {error}", path.display()))?
        .as_object()
        .cloned()
        .unwrap_or_default())
}

fn append_stamp(prior: Option<&Value>, stamp: &str) -> Value {
    let mut stamps = prior.and_then(Value::as_array).cloned().unwrap_or_default();
    stamps.push(json!(stamp));
    Value::Array(stamps)
}

fn parse_scope(value: Option<&Value>) -> Result<Scope, String> {
    let Some(value) = value else {
        return Ok(Scope {
            profiles: Vec::new(),
            bodies: Vec::new(),
        });
    };
    if value.is_null() {
        return Ok(Scope {
            profiles: Vec::new(),
            bodies: Vec::new(),
        });
    }
    let object = value
        .as_object()
        .ok_or_else(|| "hotfix-scope-invalid".to_string())?;
    Ok(Scope {
        profiles: string_array(object.get("profiles"), "hotfix-scope-profiles-invalid")?,
        bodies: string_array(object.get("bodies"), "hotfix-scope-bodies-invalid")?,
    })
}

fn parse_payload(value: Option<&Value>) -> Result<Option<Payload>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .ok_or_else(|| "hotfix-payload-invalid".to_string())?;
    let file_bytes = object
        .get("file_bytes")
        .and_then(Value::as_array)
        .ok_or_else(|| "hotfix-payload-file-bytes-missing".to_string())?
        .iter()
        .map(|value| {
            value
                .as_u64()
                .filter(|byte| *byte <= u8::MAX as u64)
                .map(|byte| byte as u8)
                .ok_or_else(|| "hotfix-payload-file-bytes-invalid".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let target_path = PathBuf::from(required_string(
        object,
        "target_path",
        "hotfix-payload-target-path-missing",
    )?);
    let mode = object
        .get("mode")
        .map(|value| {
            value
                .as_u64()
                .filter(|mode| *mode <= 0o777)
                .map(|mode| mode as u32)
                .ok_or_else(|| "hotfix-payload-mode-invalid".to_string())
        })
        .transpose()?;
    let owner = object
        .get("owner")
        .map(|value| {
            value
                .as_str()
                .filter(|owner| !owner.trim().is_empty())
                .map(ToString::to_string)
                .ok_or_else(|| "hotfix-payload-owner-invalid".to_string())
        })
        .transpose()?;
    Ok(Some(Payload {
        file_bytes,
        target_path,
        mode,
        owner,
    }))
}

fn observe_predicate(
    predicate: Option<&Value>,
    payload: Option<&Value>,
) -> Result<(bool, Value), String> {
    crate::backfill_file::observe_predicate(predicate, payload)
}

fn optional_string<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    object
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
}

fn required_string<'a>(
    object: &'a Map<String, Value>,
    name: &str,
    signal: &str,
) -> Result<&'a str, String> {
    optional_string(object, name).ok_or_else(|| signal.to_string())
}

fn string_array(value: Option<&Value>, signal: &str) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .ok_or_else(|| signal.to_string())?
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|item| !item.trim().is_empty())
                .map(ToString::to_string)
                .ok_or_else(|| signal.to_string())
        })
        .collect()
}
