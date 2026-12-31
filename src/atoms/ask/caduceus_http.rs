//! Bounded HTTP asks to the body's Caduceus door.
use super::{beam::staff_receipt_matches_path, caduceus_door::staff_curl_args};
use serde_json::Value;
use std::time::Duration;

const ABSENT: &str = "stillness-door-absent";
const UNANSWERED: &str = "stillness-door-unanswered";

pub(super) enum HttpError {
    Transport(String),
    MissingStatus,
    InvalidStatus,
}

/// Capture one GET or JSON POST without interpreting the status or logging the reply.
pub(super) fn caduceus_http_at(
    base: Option<&str>,
    path: &str,
    body: Option<&str>,
    curl_options: &[&str],
) -> Result<(u16, String), HttpError> {
    let mut args: Vec<String> = curl_options.iter().map(|arg| (*arg).into()).collect();
    args.extend(
        [
            "-sS",
            "--connect-timeout",
            "2",
            "--max-time",
            "3",
            "--write-out",
            "\\n%{http_code}",
        ]
        .map(String::from),
    );
    if let Some(body) = body {
        args.extend(["-H", "Content-Type: application/json", "--data-raw", body].map(String::from));
    }
    let args = if let Some(base) = base {
        args.push(format!("{}{path}", base.trim_end_matches('/')));
        args
    } else {
        staff_curl_args(path, args)
    };
    let observed = super::read_only_command_with_timeout_and_limit(
        "/usr/bin/curl",
        &args,
        Duration::from_secs(4),
        super::DOOR_REPLY_LIMIT,
    );
    if !observed.ok {
        return Err(HttpError::Transport(observed.stderr));
    }
    let (body, status) = observed
        .stdout
        .rsplit_once('\n')
        .ok_or(HttpError::MissingStatus)?;
    let status = status
        .trim()
        .parse::<u16>()
        .map_err(|_| HttpError::InvalidStatus)?;
    Ok((status, body.to_owned()))
}

/// Best effort: a hold is already decided, and even an unwinding observer
/// cannot change its outcome or stop the press.
pub(crate) fn hermes_stillness_message() -> String {
    match std::panic::catch_unwind(ask_for_hermes_stillness) {
        Ok(Ok(())) => "stillness=filed".into(),
        Ok(Err(signal)) => format!("stillness=unfiled reason={signal}"),
        Err(_) => format!("stillness=unfiled reason={UNANSWERED}"),
    }
}

pub(crate) fn first_missing_signal(receipt: &Value) -> Option<&Value> {
    // Select by key presence before interpreting null or a legacy sentinel.
    receipt.get("first_missing_signal").or_else(|| receipt.get("firstMissingSignal"))
}

pub(crate) fn unblocked_signal(signal: &Value) -> bool {
    signal.is_null() || matches!(signal.as_str(), Some("" | "none"))
}

pub(crate) fn receipt_reason(receipt: &Value) -> Option<String> {
    receipt.get("reason").and_then(Value::as_str).or_else(|| {
        first_missing_signal(receipt)
            .filter(|signal| !unblocked_signal(signal))
            .and_then(Value::as_str)
    }).map(str::to_owned)
}

fn ask_for_hermes_stillness() -> Result<(), String> {
    let raw = crate::schema::intent_raw("hermes/update/await-stillness").ok_or(UNANSWERED)?;
    let seat: Value = serde_json::from_str(raw).map_err(|_| UNANSWERED)?;
    let intent = seat["intent"].as_str().ok_or(UNANSWERED)?;
    let path = format!("/api/v1/{intent}");
    // The seat declares no payload fields and no authority. Ignore curlrc and
    // proxies so this POST goes only once and only to the declared door.
    let (status, body) = caduceus_http_at(None, &path, Some("{}"), &[])
        .map_err(|_| UNANSWERED)?;
    if matches!(status, 404 | 405) {
        return Err(ABSENT.into());
    }
    let reply: Value = serde_json::from_str(&body).map_err(|_| UNANSWERED)?;
    if !staff_receipt_matches_path(&reply, &path) {
        return Err(UNANSWERED.into());
    }
    let ok = reply["ok"].as_bool().ok_or(UNANSWERED)?;
    let present = reply["waiting_entry_present"].as_bool().ok_or(UNANSWERED)?;
    let state = reply.get("entry_state").ok_or(UNANSWERED)?;
    let signal = first_missing_signal(&reply).ok_or(UNANSWERED)?;
    let declared = |field: &str, value: &Value| {
        seat["returns"][field]["enum"]
            .as_array()
            .is_some_and(|values| values.contains(value))
    };
    let blocked = !unblocked_signal(signal);
    let declared_signals = first_missing_signal(&seat["returns"])
        .and_then(|field| field["enum"].as_array())
        .ok_or(UNANSWERED)?;
    if !declared("entry_state", state) || (blocked && !declared_signals.contains(signal)) {
        return Err(UNANSWERED.into());
    }
    // The seat reserves a null state for the absence of a waiting entry.
    let state_present = !state.is_null();
    if present != state_present {
        return Err(UNANSWERED.into());
    }
    // A successful reply can report an entry that already stood in the queue.
    // Only a signal declared by the seat may leave the transient reply.
    if present {
        if (200..300).contains(&status) && ok {
            Ok(())
        } else {
            Err(UNANSWERED.into())
        }
    } else if blocked {
        Err(signal.as_str().unwrap_or(UNANSWERED).into())
    } else {
        Err(UNANSWERED.into())
    }
}
/// Bounded read-only Xenia health or legacy status GET. Never follow redirects.
pub(crate) fn xenia_get(url: &str, timeout: Duration) -> Result<(u16, Value), String> {
    if !url.starts_with("http://") { return Err("xenia-http-scheme-unsupported".into()); }
    let seconds = format!("{:.3}", timeout.as_secs_f64());
    let args = vec!["-q".into(), "--noproxy".into(), "*".into(), "-sS".into(),
        "--max-time".into(), seconds, "--write-out".into(), "\n%{http_code}".into(), url.into()];
    let observed = super::read_only_command_with_timeout_and_limit(
        "/usr/bin/curl", &args, timeout, super::DOOR_REPLY_LIMIT);
    if !observed.ok { return Err("xenia-observe-unreachable".into()); }
    let (body, status) = observed.stdout.rsplit_once('\n').ok_or("xenia-http-malformed")?;
    let status = status.trim().parse().map_err(|_| "xenia-http-status-missing")?;
    Ok((status, serde_json::from_str(body).unwrap_or(Value::Null)))
}

/// The named runtime census is a read-only POST; old Caduceus exposes a GET.
pub(crate) fn xenia_status(id: &str) -> Result<(u16, Value), String> {
    let path = "/api/v1/appliance/xenia-guest-register/status-one-guest-xenos-runtime-census-by-its-id";
    let body = serde_json::json!({"id": id}).to_string();
    let (status, reply) = caduceus_http_at(None, path, Some(&body), &[])
        .map_err(|_| "xenia-observe-unreachable".to_string())?;
    let (status, reply) = if matches!(status, 404 | 405) {
        caduceus_http_at(None, &format!("/api/v1/xenia/status/{id}"), None, &[])
            .map_err(|_| "xenia-observe-unreachable".to_string())?
    } else {
        (status, reply)
    };
    Ok((status, serde_json::from_str(&reply).unwrap_or(Value::Null)))
}
