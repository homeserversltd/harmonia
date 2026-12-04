//! Bounded HTTP asks to the body's Caduceus door.
use super::{beam::staff_receipt_matches_path, caduceus_door::base_url};
use serde_json::Value;
use std::time::Duration;

const STILLNESS_SEAT: &str =
    include_str!("../../../schema/intents/hermes/update/await-stillness.json");
const ABSENT: &str = "stillness-door-absent";
const UNANSWERED: &str = "stillness-door-unanswered";

pub(super) enum HttpError {
    Transport(String),
    MissingStatus,
    InvalidStatus,
}

/// Capture one GET or JSON POST without interpreting the status or logging the reply.
pub(super) fn caduceus_http_at(
    base: &str,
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
    args.push(format!("{}{path}", base.trim_end_matches('/')));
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

fn ask_for_hermes_stillness() -> Result<(), String> {
    let base = base_url().map_err(|_| ABSENT)?;
    let seat: Value = serde_json::from_str(STILLNESS_SEAT).map_err(|_| UNANSWERED)?;
    let intent = seat["intent"].as_str().ok_or(UNANSWERED)?;
    let path = format!("/api/v1/{intent}");
    // The seat declares no payload fields and no authority. Ignore curlrc and
    // proxies so this POST goes only once and only to the declared door.
    let (status, body) = caduceus_http_at(base, &path, Some("{}"), &["-q", "--noproxy", "*"])
        .map_err(|_| UNANSWERED)?;
    if matches!(status, 404 | 405) {
        return Err(ABSENT.into());
    }
    let reply: Value = serde_json::from_str(&body).map_err(|_| UNANSWERED)?;
    if !staff_receipt_matches_path(&reply, &path) || !reply["ok"].is_boolean() {
        return Err(UNANSWERED.into());
    }
    let present = reply["waiting_entry_present"].as_bool().ok_or(UNANSWERED)?;
    let state = reply.get("entry_state").ok_or(UNANSWERED)?;
    let signal = reply.get("firstMissingSignal").ok_or(UNANSWERED)?;
    let declared = |field: &str, value: &Value| {
        seat["returns"][field]["enum"]
            .as_array()
            .is_some_and(|values| values.contains(value))
    };
    if !declared("entry_state", state) || !declared("firstMissingSignal", signal) {
        return Err(UNANSWERED.into());
    }
    // The seat reserves a null state for the absence of a waiting entry.
    let state_present = !state.is_null();
    if present != state_present {
        return Err(UNANSWERED.into());
    }
    // Report whether an entry stands, not whether this ask changed the queue.
    // Only a signal declared by the seat may leave the transient reply.
    if present {
        Ok(())
    } else {
        Err(signal.as_str().unwrap_or(UNANSWERED).into())
    }
}
