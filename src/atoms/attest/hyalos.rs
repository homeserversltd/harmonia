use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::mem::{offset_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{ffi::OsStrExt, net::UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const HYALOS_PATH: &str = "/api/v1/appliance/hyalos-appliance-log/add-one-reflection-deed-to-the-appliance-log-by-offering-it";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const RETRY_DEADLINE: Duration = Duration::from_secs(3);
const RETRY_BACKOFF: Duration = Duration::from_millis(150);
pub(crate) const MAX_FORWARD_PAYLOAD_BYTES: usize = 1023;
pub(crate) const MAX_FAILED_RUN_PROFILE_PAYLOAD_BYTES: usize = 4096;

static DEBUG_DEEDS: AtomicBool = AtomicBool::new(false);

/// The CLI invocation's mark is visible to every sender in the process.
pub(crate) struct DebugGuard(bool);

impl DebugGuard {
    pub(crate) fn enter(debug: bool) -> Self {
        Self(DEBUG_DEEDS.swap(debug, Ordering::Relaxed))
    }
}

impl Drop for DebugGuard {
    fn drop(&mut self) {
        DEBUG_DEEDS.store(self.0, Ordering::Relaxed);
    }
}

pub(crate) fn debug_enabled() -> bool {
    DEBUG_DEEDS.load(Ordering::Relaxed)
}

thread_local! {
    static READ_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Suppress forwarding for a read invocation, restoring any enclosing scope.
pub(crate) struct ReadGuard(bool);

impl ReadGuard {
    pub(crate) fn enter(read_only: bool) -> Self {
        Self(READ_ONLY.with(|active| active.replace(read_only)))
    }
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        READ_ONLY.with(|active| active.set(self.0));
    }
}

fn receipt_payload(
    kind: &str,
    message: &str,
    mut attributes_redacted: Option<Value>,
    ok: Option<bool>,
    correlation_id: Option<&str>,
) -> Value {
    let mut payload = json!({
        "organ": "harmonia",
        "kind": kind,
        "message": message,
    });
    if attributes_redacted
        .as_ref()
        .and_then(|attributes| attributes.get("run_id"))
        .is_none_or(Value::is_null)
    {
        if let Some(run_id) = crate::receipts::active_run_id() {
            if let Some(Value::Object(attributes)) = &mut attributes_redacted {
                attributes.insert("run_id".into(), Value::String(run_id));
            } else {
                attributes_redacted = Some(json!({ "run_id": run_id }));
            }
        }
    }
    if let Some(attributes) = attributes_redacted {
        payload["attributes_redacted"] = attributes;
    }
    if debug_enabled() {
        payload["debug"] = Value::Bool(true);
    }
    if let Some(value) = ok {
        payload["ok"] = json!(value);
    }
    if let Some(value) = correlation_id {
        payload["correlation_id"] = json!(value);
    }
    payload
}

fn escaped_char_len(character: char) -> usize {
    match character {
        '"' | '\\' | '\u{08}' | '\u{0c}' | '\n' | '\r' | '\t' => 2,
        character if character <= '\u{1f}' => 6,
        character => character.len_utf8(),
    }
}

fn serialized_json_string_len(value: &str) -> usize {
    2 + value.chars().map(escaped_char_len).sum::<usize>()
}

/// Bound one string by its serialized JSON size, keeping UTF-8 scalar and
/// JSON-escape boundaries intact. The suffix makes a shortened value visible.
pub(crate) fn bounded_json_string(value: &str, max_serialized_bytes: usize) -> String {
    if serialized_json_string_len(value) <= max_serialized_bytes {
        return value.to_string();
    }
    if max_serialized_bytes < 2 {
        return String::new();
    }
    let interior_budget = max_serialized_bytes - 2;
    let suffix_budget = if interior_budget >= '…'.len_utf8() {
        '…'.len_utf8()
    } else {
        0
    };
    let prefix_budget = interior_budget - suffix_budget;
    let mut out = String::new();
    let mut used = 0;
    for character in value.chars() {
        let size = escaped_char_len(character);
        if used + size > prefix_budget {
            break;
        }
        out.push(character);
        used += size;
    }
    if suffix_budget > 0 {
        out.push('…');
    }
    out
}

fn replace_ranges(value: &str, mut ranges: Vec<(usize, usize)>) -> String {
    if ranges.is_empty() {
        return value.to_string();
    }
    ranges.sort_unstable_by_key(|range| range.0);
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }

    let mut out = String::with_capacity(value.len());
    let mut cursor = 0;
    for (start, end) in merged {
        if start > cursor {
            out.push_str(&value[cursor..start]);
        }
        out.push_str("[REDACTED]");
        cursor = end;
    }
    out.push_str(&value[cursor..]);
    out
}

fn redact_url_userinfo(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut ranges = Vec::new();
    for (colon, marker) in bytes.windows(3).enumerate() {
        if marker != b"://" {
            continue;
        }
        let scheme_start = bytes[..colon]
            .iter()
            .rposition(|byte| {
                !(byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'.' | b'-'))
            })
            .map_or(0, |index| index + 1);
        if scheme_start == colon || !bytes[scheme_start].is_ascii_alphabetic() {
            continue;
        }
        let authority_start = colon + 3;
        let authority_end = bytes[authority_start..]
            .iter()
            .position(|byte| matches!(*byte, b'/' | b'?' | b'#' | b'<' | b'>' | b'\"' | b'\''))
            .map_or(bytes.len(), |offset| authority_start + offset);
        if let Some(at_offset) = bytes[authority_start..authority_end]
            .iter()
            .rposition(|byte| *byte == b'@')
        {
            let at = authority_start + at_offset;
            if at > authority_start {
                ranges.push((authority_start, at));
            }
        }
    }
    replace_ranges(value, ranges)
}

fn sensitive_query_key(key: &str) -> bool {
    // Query keys may be percent-encoded; decode ASCII before deciding whether
    // a value is sensitive so spelling such as `%74oken` cannot bypass it.
    let bytes = key.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let digit = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(high), Some(low)) = (digit(bytes[index + 1]), digit(bytes[index + 2])) {
                decoded.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    let key = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
    ["token", "key", "secret", "password", "passwd", "credential", "auth", "pin"]
        .iter()
        .any(|part| key.contains(part))
}

fn redact_query_values(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut ranges = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if !matches!(bytes[index], b'?' | b'&' | b';') {
            index += 1;
            continue;
        }
        let start = index + 1;
        let end = bytes[start..]
            .iter()
            .position(|byte| {
                matches!(*byte, b'&' | b';' | b'#' | b'?' | b' ' | b'\t' | b'\"' | b'\'' | b'>')
            })
            .map_or(bytes.len(), |offset| start + offset);
        if let Some(equal) = bytes[start..end].iter().position(|byte| *byte == b'=') {
            let key_end = start + equal;
            if sensitive_query_key(&value[start..key_end]) {
                let secret_start = key_end + 1;
                let secret_end = bytes[secret_start..]
                    .iter()
                    .position(|byte| matches!(*byte, b'&' | b';' | b'#' | b'?' | b'\"' | b'\'' | b'>'))
                    .map_or(bytes.len(), |offset| secret_start + offset);
                if secret_start < secret_end {
                    ranges.push((secret_start, secret_end));
                }
            }
        }
        index = end.max(start);
    }
    replace_ranges(value, ranges)
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn value_end(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return start;
    }
    let quote = match bytes[start] {
        b'\"' | b'\'' => Some(bytes[start]),
        _ => None,
    };
    if let Some(quote) = quote {
        return bytes[start + 1..]
            .iter()
            .position(|byte| *byte == quote)
            .map_or(bytes.len(), |offset| start + 1 + offset);
    }
    bytes[start..]
        .iter()
        .position(|byte| matches!(*byte, b',' | b';' | b')' | b']' | b'}' | b'>' | b'\"' | b'\''))
        .map_or(bytes.len(), |offset| start + offset)
}

fn redact_marker_values(value: &str) -> String {
    let bytes = value.as_bytes();
    let lower = value.to_ascii_lowercase();
    let lowered = lower.as_bytes();
    let mut ranges = Vec::new();

    for marker in ["authorization", "credential", "credentials", "access_token", "api_key", "password", "passwd", "secret", "token", "key", "pin"] {
        let marker_bytes = marker.as_bytes();
        let mut search_from = 0;
        while let Some(relative) = lower[search_from..].find(marker) {
            let start = search_from + relative;
            let end = start + marker_bytes.len();
            let left_ok = start == 0 || !is_word_byte(lowered[start - 1]);
            let right_ok = end == lowered.len() || !is_word_byte(lowered[end]);
            if left_ok && right_ok {
                let mut value_start = end;
                // Quoted JSON/object keys close before the colon.
                if start > 0 && value_start < bytes.len()
                    && matches!(bytes[start - 1], b'\"' | b'\'')
                    && bytes[value_start] == bytes[start - 1]
                {
                    value_start += 1;
                }
                while value_start < bytes.len() && bytes[value_start].is_ascii_whitespace() {
                    value_start += 1;
                }
                if value_start < bytes.len() && matches!(bytes[value_start], b':' | b'=') {
                    value_start += 1;
                    while value_start < bytes.len() && bytes[value_start].is_ascii_whitespace() {
                        value_start += 1;
                    }
                    let mut secret_end = value_end(bytes, value_start);
                    let first_token = value_start + bytes[value_start..secret_end]
                        .iter()
                        .position(|byte| byte.is_ascii_whitespace())
                        .unwrap_or(secret_end - value_start);
                    let scheme = &lower[value_start..first_token];
                    if matches!(scheme, "bearer" | "basic") && first_token < secret_end {
                        let second_start = first_token
                            + bytes[first_token..secret_end]
                                .iter()
                                .take_while(|byte| byte.is_ascii_whitespace())
                                .count();
                        secret_end = value_end(bytes, second_start);
                    }
                    if secret_end > value_start {
                        let redaction_start = if matches!(bytes[value_start], b'\"' | b'\'') {
                            value_start + 1
                        } else {
                            value_start
                        };
                        if secret_end > redaction_start {
                            ranges.push((redaction_start, secret_end));
                        }
                    }
                }
            }
            search_from = end;
            if search_from >= lower.len() {
                break;
            }
        }
    }

    let mut search_from = 0;
    while let Some(relative) = lower[search_from..].find("bearer") {
        let start = search_from + relative;
        let end = start + "bearer".len();
        let left_ok = start == 0 || !is_word_byte(lowered[start - 1]);
        let right_ok = end == lowered.len() || !is_word_byte(lowered[end]);
        if left_ok && right_ok {
            let mut secret_start = end;
            while secret_start < bytes.len() && bytes[secret_start].is_ascii_whitespace() {
                secret_start += 1;
            }
            if secret_start < bytes.len() && matches!(bytes[secret_start], b':' | b'=') {
                secret_start += 1;
                while secret_start < bytes.len() && bytes[secret_start].is_ascii_whitespace() {
                    secret_start += 1;
                }
            }
            let redaction_start = if secret_start < bytes.len()
                && matches!(bytes[secret_start], b'\"' | b'\'')
            {
                secret_start + 1
            } else {
                secret_start
            };
            let secret_end = value_end(bytes, secret_start);
            if secret_end > redaction_start {
                ranges.push((redaction_start, secret_end));
            }
        }
        search_from = end;
        if search_from >= lower.len() {
            break;
        }
    }

    replace_ranges(value, ranges)
}

/// Normalize, redact secrets, then enforce a Unicode-scalar character bound.
pub(crate) fn bounded_diagnostic(value: &str, max_chars: usize) -> String {
    let normalized: String = value
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .collect();
    let redacted = redact_marker_values(&redact_query_values(&redact_url_userinfo(&normalized)));
    redacted.chars().take(max_chars).collect()
}

const FORWARD_METADATA_FIELDS: &[&str] = &[
    "schema",
    "target",
    "duration_scope",
    "run_id",
    "module_id",
    "count",
    "profile_id",
    "outcome",
    "ok",
    "first_missing_signal",
    "changed",
    "mutation",
    "mode",
    "identity_source",
    "child",
    "tool",
    "permutation",
    "state",
    "operation_count",
    "module",
    "module_count",
    "duration_ms",
    "degraded",
    "overall_ok",
    "engine_debt_first_missing_signal",
    "module_artifact_debt_first_missing_signal",
];

fn bounded_scalar(field: &str, value: &Value, string_budget: usize) -> Option<Value> {
    match value {
        // A run id is a join key, not text that can be shortened.
        Value::String(text) if field != "run_id" => {
            Some(Value::String(bounded_json_string(text, string_budget)))
        }
        Value::String(_) | Value::Bool(_) | Value::Number(_) | Value::Null => Some(value.clone()),
        // Forward only the callers' named scalar projections, never detail bodies.
        _ => None,
    }
}

fn bounded_metadata_attributes(
    attributes: Option<&Value>,
    string_budget: usize,
    ok: Option<bool>,
) -> Option<Value> {
    let mut compact = serde_json::Map::new();
    if let Some(fields) = attributes.and_then(Value::as_object) {
        for field in FORWARD_METADATA_FIELDS {
            if let Some(value) = fields
                .get(*field)
                .and_then(|value| bounded_scalar(field, value, string_budget))
            {
                compact.insert((*field).to_string(), value);
            }
        }
    }
    if ok == Some(false) && !compact.contains_key("first_missing_signal") {
        compact.insert(
            "first_missing_signal".into(),
            json!("failure-signal-not-provided"),
        );
    }
    if compact.is_empty() && attributes.is_none() {
        None
    } else {
        Some(Value::Object(compact))
    }
}

fn bounded_compacted_attributes(attributes: Option<&Value>, ok: Option<bool>) -> Value {
    let mut compact = serde_json::Map::new();
    if let Some(fields) = attributes.and_then(Value::as_object) {
        for field in [
            "run_id",
            "child",
            "state",
            "outcome",
            "changed",
            "first_missing_signal",
        ] {
            let budget = if field == "first_missing_signal" { 192 } else { 64 };
            if let Some(value) = fields
                .get(field)
                .and_then(|value| bounded_scalar(field, value, budget))
            {
                compact.insert(field.to_string(), value);
            }
        }
    }
    if ok == Some(false) && !compact.contains_key("first_missing_signal") {
        compact.insert(
            "first_missing_signal".into(),
            json!("failure-signal-not-provided"),
        );
    }
    Value::Object(compact)
}

#[derive(Clone, Debug)]
pub(crate) struct RunProfileFailure {
    pub module: String,
    pub signal: Option<String>,
    pub summary: Option<String>,
    pub detail: Option<String>,
}

#[derive(Clone)]
struct BoundedRunProfileFailure {
    module: String,
    signal: Option<String>,
    summary: Option<String>,
    detail: Option<String>,
}

impl BoundedRunProfileFailure {
    fn from_failure(failure: &RunProfileFailure) -> Self {
        Self {
            module: bounded_diagnostic(&failure.module, 48),
            signal: failure
                .signal
                .as_deref()
                .map(|value| bounded_diagnostic(value, 96)),
            summary: failure
                .summary
                .as_deref()
                .map(|value| bounded_diagnostic(value, 240)),
            detail: failure
                .detail
                .as_deref()
                .map(|value| bounded_diagnostic(value, 1024)),
        }
    }

    fn as_value(&self, detail_limit: usize) -> Value {
        let detail = if detail_limit == 0 {
            None
        } else {
            self.detail
                .as_deref()
                .map(|value| value.chars().take(detail_limit).collect::<String>())
        };
        let mut value = json!({"module": self.module, "signal": self.signal});
        if let Some(summary) = self.summary.as_ref() {
            value["summary"] = json!(summary);
        }
        if let Some(detail) = detail {
            value["detail"] = json!(detail);
        }
        value
    }
}

fn try_forward_bounded_payload(payload: Value, max_payload_bytes: usize) -> Option<bool> {
    let Ok(body) = serde_json::to_vec(&payload) else {
        return None;
    };
    if body.len() > max_payload_bytes {
        return None;
    }
    let kind = payload.get("kind").and_then(Value::as_str).unwrap_or("unknown");
    Some(forward_serialized_payload(body, kind))
}

/// Forward one run-profile deed while preserving its required typed summary.
/// Failure entries are kept in input order; overflow trims only the tail and
/// reports the exact number omitted. Every candidate is measured after JSON
/// escaping against the complete reflector envelope, including its fixed fields.
pub(crate) fn forward_run_profile_deed(
    run_id: &str,
    profile: &str,
    outcome: &str,
    finished_at: &str,
    duration_ms: u128,
    module_count: usize,
    updated_count: usize,
    failures: &[RunProfileFailure],
    updated: &[String],
) {
    let run_id = bounded_json_string(run_id, 80);
    let profile = bounded_json_string(profile, 80);
    let outcome = if outcome == "ok" { "ok" } else { "failed" };
    let finished_at = bounded_json_string(finished_at, 48);
    let duration_ms = u64::try_from(duration_ms).unwrap_or(u64::MAX);
    let module_count = u64::try_from(module_count).unwrap_or(u64::MAX);
    let updated_count = u64::try_from(updated_count).unwrap_or(u64::MAX);
    let message = bounded_json_string(&format!("profile={profile} outcome={outcome}"), 256);
    let max_payload_bytes = if outcome == "ok" {
        MAX_FORWARD_PAYLOAD_BYTES
    } else {
        MAX_FAILED_RUN_PROFILE_PAYLOAD_BYTES
    };
    let safe_failures: Vec<_> = failures
        .iter()
        .map(BoundedRunProfileFailure::from_failure)
        .collect();
    let mut included = Vec::new();
    for (index, _) in safe_failures.iter().enumerate() {
        let mut accepted = None;
        for detail_limit in [1024, 512, 256, 128, 0] {
            let candidate: Vec<Value> = safe_failures[..=index]
                .iter()
                .map(|failure| failure.as_value(detail_limit))
                .collect();
            let attributes = json!({
                "run_id": run_id,
                "profile": profile,
                "outcome": outcome,
                "finished_at": finished_at,
                "duration_ms": duration_ms,
                "module_count": module_count,
                "updated_count": updated_count,
                "failures": candidate,
                "failures_more": failures.len() - candidate.len(),
                "updated": [],
                "updated_more": updated.len(),
            });
            let payload = receipt_payload(
                "harmonia.run_profile",
                &message,
                Some(attributes),
                Some(outcome == "ok"),
                Some(&run_id),
            );
            if serde_json::to_vec(&payload)
                .is_ok_and(|body| body.len() <= max_payload_bytes)
            {
                accepted = Some(candidate);
                break;
            }
        }
        let Some(candidate) = accepted else {
            break;
        };
        included = candidate;
    }
    let attributes = json!({
        "run_id": run_id,
        "profile": profile,
        "outcome": outcome,
        "finished_at": finished_at,
        "duration_ms": duration_ms,
        "module_count": module_count,
        "updated_count": updated_count,
        "failures": included,
        "failures_more": failures.len() - included.len(),
        "updated": [],
        "updated_more": updated.len(),
    });
    let mut payload = receipt_payload(
        "harmonia.run_profile",
        &message,
        Some(attributes),
        Some(outcome == "ok"),
        Some(&run_id),
    );
    let mut included_updated = Vec::new();
    for module_id in updated {
        let mut candidate = included_updated.clone();
        candidate.push(module_id.clone());
        let mut candidate_payload = payload.clone();
        candidate_payload["attributes_redacted"]["updated"] = json!(candidate);
        candidate_payload["attributes_redacted"]["updated_more"] = json!(updated.len() - candidate.len());
        if !serde_json::to_vec(&candidate_payload)
            .is_ok_and(|body| body.len() <= max_payload_bytes)
        {
            break;
        }
        included_updated = candidate;
        payload = candidate_payload;
    }
    if try_forward_bounded_payload(payload, max_payload_bytes).is_none() {
        // Mandatory scalar fields use fixed, serialized-size bounds; this is
        // only reachable if the fixed envelope itself stops fitting.
        eprintln!("harmonia hyalos post=failed kind=harmonia.run_profile first_missing_signal=run-profile-deed-envelope-overflow");
    }
}

/// Forward selected receipt metadata only when its complete Hyalos JSON
/// envelope, including transport fields, fits the one-line ledger bound.
/// Callers must pass metadata projections, never operational detail receipts.
pub(crate) fn forward_bounded_receipt(
    kind: &str,
    message: &str,
    attributes_redacted: Option<Value>,
    ok: Option<bool>,
    correlation_id: Option<&str>,
) -> bool {
    for string_budget in [384, 192, 96, 48, 24, 12, 8] {
        let bounded_kind = bounded_json_string(kind, string_budget);
        let bounded_message = bounded_json_string(message, string_budget);
        let bounded_attributes =
            bounded_metadata_attributes(attributes_redacted.as_ref(), string_budget, ok);
        let bounded_correlation =
            correlation_id.map(|value| bounded_json_string(value, string_budget));
        let payload = receipt_payload(
            &bounded_kind,
            &bounded_message,
            bounded_attributes.clone(),
            ok,
            bounded_correlation.as_deref(),
        );
        if let Some(delivered) = try_forward_bounded_payload(payload, MAX_FORWARD_PAYLOAD_BYTES) {
            return delivered;
        }
    }

    let fallback_attributes = Some(bounded_compacted_attributes(attributes_redacted.as_ref(), ok));
    let fallback_payload = receipt_payload(
        &bounded_json_string(kind, 64),
        &bounded_json_string(message, 64),
        fallback_attributes,
        ok,
        correlation_id.map(|value| bounded_json_string(value, 64)).as_deref(),
    );
    if let Some(delivered) = try_forward_bounded_payload(fallback_payload, MAX_FORWARD_PAYLOAD_BYTES) {
        delivered
    } else {
        // The fixed envelope and capped failure fields fit by construction;
        // retain a bounded local signal if serialization ever violates that invariant.
        eprintln!("harmonia hyalos post=failed kind={:?} first_missing_signal=bounded-forward-payload-overflow", bounded_diagnostic(kind, 96));
        false
    }
}

/// Forward a receipt to Hyalos without affecting Harmonia's local receipt path.
///
/// This is deliberately best-effort: the caller must never observe transport,
/// serialization, or Hyalos errors.
pub(crate) fn forward_receipt(
    kind: &str,
    message: &str,
    attributes_redacted: Option<Value>,
    ok: Option<bool>,
    correlation_id: Option<&str>,
) {
    let normalized = kind.strip_prefix("schema=harmonia.")
        .and_then(|rest| rest.strip_suffix(".v1"))
        .map(|rest| format!("harmonia.{rest}"));
    let kind = normalized.as_deref().unwrap_or(kind);
    let payload = receipt_payload(kind, message, attributes_redacted, ok, correlation_id);
    let Ok(body) = serde_json::to_vec(&payload) else { return; };
    if body.len() > MAX_FORWARD_PAYLOAD_BYTES {
        eprintln!("harmonia hyalos post=failed first_missing_signal=forward-payload-overflow");
        return;
    }
    let _ = forward_serialized_payload(body, kind);
}

fn is_transient_socket_error(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
    )
}

fn forward_serialized_payload(body: Vec<u8>, kind: &str) -> bool {
    if READ_ONLY.with(std::cell::Cell::get) {
        return true;
    }
    let deadline = Instant::now() + RETRY_DEADLINE;
    let path = crate::atoms::ask::caduceus_door::staff_socket_path();
    loop {
        let attempt_deadline = deadline.min(Instant::now() + REQUEST_TIMEOUT);
        match forward_receipt_inner(&path, &body, attempt_deadline) {
            Ok(()) => return true,
            Err(error) => {
                if is_transient_socket_error(error.kind()) {
                    if let Some(left) = deadline.checked_duration_since(Instant::now()) {
                        if !left.is_zero() {
                            std::thread::sleep(RETRY_BACKOFF.min(left));
                            if Instant::now() < deadline {
                                continue;
                            }
                        }
                    }
                }
                let signal = if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
                    || Instant::now() >= deadline
                {
                    "hyalos-door-timeout"
                } else {
                    "hyalos-door-unavailable"
                };
                eprintln!(
                    "harmonia hyalos post=failed kind={:?} first_missing_signal={signal}",
                    bounded_diagnostic(kind, 96)
                );
                return false;
            }
        }
    }
}

fn remaining(deadline: Instant) -> std::io::Result<Duration> {
    deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "hyalos-door-timeout"))
}

fn forward_receipt_inner(path: &Path, body: &[u8], deadline: Instant) -> io::Result<()> {
    let mut stream = connect_hyalos_native(path, deadline)?;
    let header = format!(
        "POST {HYALOS_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()
    );
    for mut bytes in [header.as_bytes(), body] {
        while !bytes.is_empty() {
            stream.set_write_timeout(Some(remaining(deadline)?))?;
            let n = stream.write(bytes)?;
            if n == 0 { return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "hyalos-write")); }
            bytes = &bytes[n..];
        }
    }
    let mut status = Vec::new();
    let mut complete = false;
    for _ in 0..128 {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let mut byte = [0];
        if stream.read(&mut byte)? == 0 { break; }
        if byte[0] == b'\n' { complete = true; break; }
        status.push(byte[0]);
    }
    let status = std::str::from_utf8(&status).map_err(|_| std::io::Error::other("hyalos-status-invalid"))?;
    let mut parts = status.split_whitespace();
    let version = parts.next();
    let code = parts.next().and_then(|s| s.parse::<u16>().ok());
    if !complete || !matches!(version, Some("HTTP/1.0" | "HTTP/1.1"))
        || !code.is_some_and(|code| (200..300).contains(&code)) {
        return Err(std::io::Error::other("hyalos-post-refused"));
    }
    Ok(())
}

/// Connect without waiting on a saturated local listen queue.
fn connect_hyalos_native(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    remaining(deadline)?;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un is plain data; zeroing terminates the pathname.
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "hyalos-socket-path-invalid"));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len = (offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: socket takes scalar arguments. The resulting fd is owned below.
    let raw = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0)
    };
    if raw == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful socket call returned a fresh descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    remaining(deadline)?;
    // SAFETY: address covers len initialized bytes and fd is live. Linux
    // AF_UNIX returns EAGAIN for a full queue; the caller reports timeout.
    if unsafe { libc::connect(fd.as_raw_fd(), (&address as *const libc::sockaddr_un).cast(), len) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    remaining(deadline)?;
    Ok(stream)
}
