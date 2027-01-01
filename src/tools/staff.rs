use crate::atoms::ask::caduceus_door::{staff_curl_args, staff_socket_path as door, StaffTarget};
use crate::atoms::ask::caduceus_http::{first_missing_signal, unblocked_signal as unblocked};
use crate::atoms::command::{capture_with_options, CaptureOptions, DEFAULT_TIMEOUT_SECS};
use crate::atoms::comparison::{self, ActionAuthorization, DiffDecision};
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use crate::atoms::r#do::InvocationKey;
use crate::tools::ladder::ValidatedStep;
use crate::{CmdResult, OperationOutcome};
use serde_json::{Map, Value};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CURL: &str = "/usr/bin/curl";
static SEND_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn curl_args(intent: &str, json: &str, timeout: u64) -> Vec<String> {
    socket_post_args(intent, json, timeout, vec!["-sS".into(), "--fail-with-body".into()])
}

fn socket_post_args(intent: &str, json: &str, timeout: u64, mut args: Vec<String>) -> Vec<String> {
    args.extend([
        "--connect-timeout".into(), "2".into(), "--max-time".into(), timeout.to_string(),
        "-H".into(), "Content-Type: application/json".into(), "--data-raw".into(), json.into(),
    ]);
    staff_curl_args(&format!("/api/v1/{intent}"), args)
}

fn status_post_args(intent: &str, json: &str, timeout: u64) -> Vec<String> {
    socket_post_args(intent, json, timeout,
        vec!["-sS".into(), "--write-out".into(), "\\n%{http_code}".into()])
}

fn unsupported_route(signal: &str, status: u16, intent: &str) -> String {
    format!("{signal}: HTTP {status} POST /api/v1/{intent}")
}

const HOUSEHOLD_TRUST_INSTALL: &str = "/api/v1/network/house-ca/install-the-house-ca-trust-bundle-fetched-from-a-named-peer-by-its-server";
const HOUSEHOLD_TRUST_FETCH: &str = "/api/v1/cert/trust-fetch";

fn authorized_raw_curl(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    args: &[String],
    stdin: Option<&[u8]>,
    timeout: Duration,
    limit: usize,
) -> Result<crate::atoms::r#do::run_command::RawCommandOutput, String> {
    crate::atoms::r#do::run_command::command_raw_bytes_with_timeout_and_limit(
        authorization, invocation, CURL, args, stdin, timeout, limit,
    )
}

fn household_trust_post_authorized(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    path: &str,
    body: &str,
) -> Result<(u16, String), String> {
    let args = staff_curl_args(path, vec![
        "-sS".into(), "--connect-timeout".into(), "2".into(),
        "--max-time".into(), "3".into(), "--write-out".into(),
        "\\n%{http_code}".into(), "-H".into(),
        "Content-Type: application/json".into(), "--data-raw".into(), body.into(),
    ]);
    let observed = authorized_raw_curl(
        authorization, invocation, &args, None, Duration::from_secs(4),
        crate::atoms::ask::DOOR_REPLY_LIMIT,
    )?;
    if !observed.ok {
        return Err(format!("household-trust-http-transport-failed: {}",
            String::from_utf8_lossy(&observed.stderr).trim()));
    }
    if observed.truncated {
        return Err("household-trust-http-status-invalid".into());
    }
    let response = String::from_utf8_lossy(&observed.stdout);
    let (body, status) = response.rsplit_once('\n')
        .ok_or_else(|| "household-trust-http-status-absent".to_string())?;
    let status = status.trim().parse::<u16>()
        .map_err(|_| "household-trust-http-status-invalid".to_string())?;
    Ok((status, body.to_owned()))
}

pub(crate) fn post_household_trust_fetch_authorized(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    server: &str,
    renew: bool,
) -> Result<(u16, Value), String> {
    let mut body = serde_json::json!({"server": server, "platform": "linux"});
    if renew { body["renew"] = serde_json::json!(true); }
    let body = serde_json::to_string(&body).map_err(|error| error.to_string())?;
    let (status, response) = household_trust_post_authorized(
        authorization, invocation, HOUSEHOLD_TRUST_INSTALL, &body,
    )?;
    if status == 404 || status == 405 {
        let (status, response) = household_trust_post_authorized(
            authorization, invocation, HOUSEHOLD_TRUST_FETCH, &body,
        )?;
        let value = serde_json::from_str(response.trim_end())
            .map_err(|_| "household-trust-response-json-invalid".to_string())?;
        return Ok((status, value));
    }
    let value = serde_json::from_str(response.trim_end())
        .map_err(|_| "household-trust-response-json-invalid".to_string())?;
    Ok((status, value))
}

pub(crate) fn delete_ruyi_seat_authorized(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    target: &StaffTarget,
) -> Result<(String, u16), String> {
    let args = target.curl_args(vec![
        "-sS".into(), "--max-time".into(), "3".into(), "-X".into(), "DELETE".into(),
        "-w".into(), "\n%{http_code}".into(),
    ]);
    let output = authorized_raw_curl(
        authorization, invocation, &args, None, Duration::from_secs(4),
        crate::atoms::ask::DOOR_REPLY_LIMIT,
    )?;
    if !output.ok { return Err("ruyi-bump-transport-failed".into()); }
    if output.truncated { return Err("ruyi-bump-seat-reply-malformed".into()); }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "ruyi-bump-seat-reply-malformed".to_string())?;
    let (body, status) = text.rsplit_once('\n')
        .ok_or_else(|| "ruyi-bump-seat-reply-malformed".to_string())?;
    let status = status.trim().parse::<u16>()
        .map_err(|_| "ruyi-bump-seat-reply-malformed".to_string())?;
    Ok((body.to_owned(), status))
}

pub(crate) fn put_ruyi_row_authorized(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    target: &StaffTarget,
    bytes: &[u8],
) -> Result<String, String> {
    let args = target.curl_args(vec![
        "-fsS".into(), "--max-time".into(), "3".into(), "-X".into(), "PUT".into(),
        "-H".into(), "content-type: application/json".into(),
        "--data-binary".into(), "@-".into(), "-w".into(),
        "\n%{http_code}".into(),
    ]);
    let output = authorized_raw_curl(
        authorization, invocation, &args, Some(bytes), Duration::from_secs(4),
        crate::atoms::ask::DOOR_REPLY_LIMIT,
    )?;
    if !output.ok {
        return Err(if output.code == Some(22) {
            "ruyi-put-refused"
        } else {
            "ruyi-gateway-unreachable"
        }.into());
    }
    if output.truncated { return Err("ruyi-put-response-malformed".into()); }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "ruyi-put-response-malformed".to_string())?;
    let (body, status) = text.rsplit_once('\n')
        .ok_or_else(|| "ruyi-put-response-malformed".to_string())?;
    if !status.parse::<u16>().is_ok_and(|status| (200..300).contains(&status)) {
        return Err("ruyi-put-refused".into());
    }
    Ok(body.to_owned())
}

pub(crate) fn fetch_household_trust_enveloped(
    invocation: Option<InvocationKey>,
    server: &str,
    renew: bool,
) -> Result<(u16, Value), String> {
    let key = invocation.as_ref()
        .ok_or_else(|| "household-trust-invocation-key-absent".to_string())?;
    let mut envelope = AtomEnvelope::for_active_press(
        "household-trust-fetch", serde_json::json!({"server": server, "renew": renew}), true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "staff", "household-trust-fetch", "",
    ));
    let acted = Cell::new(false);
    let result = RefCell::new(None);
    comparison::execute_envelope_once(
        &mut envelope, Some(key),
        || Ok(serde_json::json!(!acted.get())),
        |observed| Ok(if observed.as_bool() == Some(true) {
            CompareOutcome::Different
        } else {
            CompareOutcome::Current
        }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, invocation, _, _, _| {
            *result.borrow_mut() = Some(post_household_trust_fetch_authorized(
                &authorization, *invocation, server, renew,
            )?);
            acted.set(true);
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    result.into_inner().ok_or_else(|| "household-trust-fetch-result-absent".into())
}

pub(crate) fn put_ruyi_row_enveloped(
    invocation: Option<InvocationKey>,
    target: &StaffTarget,
    bytes: &[u8],
) -> Result<String, String> {
    let key = invocation.as_ref()
        .ok_or_else(|| "ruyi-put-invocation-key-absent".to_string())?;
    let mut envelope = AtomEnvelope::for_active_press(
        "ruyi-put-row", serde_json::json!({"url": target.url()}), true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "staff", "ruyi-put-row", "",
    ));
    let acted = Cell::new(false);
    let result = RefCell::new(None);
    comparison::execute_envelope_once(
        &mut envelope, Some(key),
        || Ok(serde_json::json!(!acted.get())),
        |observed| Ok(if observed.as_bool() == Some(true) {
            CompareOutcome::Different
        } else {
            CompareOutcome::Current
        }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, invocation, _, _, _| {
            *result.borrow_mut() = Some(put_ruyi_row_authorized(
                &authorization, *invocation, target, bytes,
            )?);
            acted.set(true);
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    result.into_inner().ok_or_else(|| "ruyi-put-result-absent".into())
}

fn timestamp() -> Option<String> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as libc::time_t;
    crate::atoms::os::utc_timestamp(seconds)
}

fn envelope(intent: &str, id: &str, payload: &Value) -> Option<String> {
    let seat: Value = serde_json::from_str(crate::schema::seat_raw("caduceus.staff.v1")?).ok()?;
    let required = seat.pointer("/kernel/required")?.as_array()?;
    let mut object = Map::new();
    for field in required {
        let key = field.as_str()?;
        let value = match key {
            "schema" => seat.get("schema")?.clone(),
            "intent_id" => Value::String(id.into()),
            "transition" => Value::String(intent.into()),
            "version" => Value::String(env!("CARGO_PKG_VERSION").into()),
            "timestamp" => Value::String(timestamp()?),
            _ => return None,
        };
        object.insert(key.into(), value);
    }
    object.insert("payload".into(), payload.clone());
    serde_json::to_string(&object).ok()
}

pub(crate) fn send_id(step_id: &str, phase: &str) -> String {
    let seq = SEND_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{}-{step_id}-{phase}-{seq}", crate::receipts::run_id_from_stamp())
}

pub(crate) fn resolve_ladder_args(args: &mut BTreeMap<String, Value>) -> Result<(), String> {
    for key in ["observe_intent", "act_intent"] {
        if args.get(key).is_some_and(|value| {
            !value.is_null() && !value.as_str().is_some_and(|path| !path.trim().is_empty())
        }) {
            return Err(format!("staff-ask-{key}-invalid"));
        }
    }
    // The tool registry still requires the legacy step identity. For a split
    // pair it can be derived from the real observe path, not a dummy intent.
    if args.get("intent").is_none_or(Value::is_null) {
        if let (Some(observe), Some(_)) = (
            args.get("observe_intent").filter(|v| v.is_string()),
            args.get("act_intent").filter(|v| v.is_string()),
        ) {
            args.insert("intent".into(), observe.clone());
        }
    }
    Ok(())
}

enum Convergence<'a> {
    Stdout(&'a str),
    Receipt { expected: &'a Value, exact: Option<&'a Value>, spec: &'a Value },
}

impl<'a> Convergence<'a> {
    fn from_spec(spec: &'a Value) -> Option<Self> {
        let exact = spec.get("exact_receipt");
        if let Some(exact) = exact {
            exact.as_object().filter(|fields| !fields.is_empty())?;
        }
        if let Some(expected) = spec.get("receipt").filter(|v| !v.is_null()) {
            expected.as_object().filter(|fields| !fields.is_empty())?;
            Some(Self::Receipt { expected, exact, spec })
        } else if exact.is_none() {
            spec.get("stdout").and_then(Value::as_str).map(Self::Stdout)
        } else {
            None
        }
    }

    fn compare(&self, cmd: Option<&CmdResult>, intent: &str) -> Option<DiffDecision> {
        // Transport failure is never drift, even when stdout names a stale state.
        let cmd = cmd.filter(|r| r.ok && r.code == 0)?;
        match self {
            Self::Stdout(expected) => Some(if cmd.stdout == *expected {
                DiffDecision::Empty
            } else {
                DiffDecision::Different
            }),
            Self::Receipt { expected, exact, spec } => {
                let value = serde_json::from_str(&cmd.stdout).ok()?;
                let receipt = staff_receipt(&value, intent)?;
                let signal = receipt_signal(receipt);
                if unblocked(signal) && matches_receipt_fields(receipt, expected)
                    && exact.is_none_or(|fields| matches_exact_receipt_fields(receipt, fields))
                {
                    return Some(DiffDecision::Empty);
                }
                // A stop can declare drift by an exact signal, by fields with
                // no missing signal (e.g. journal usage "over"), or by both.
                let drift_fields = spec.get("different_receipt").filter(|v| !v.is_null());
                let matches_drift = drift_fields.is_none_or(|fields| matches_receipt_fields(receipt, fields));
                let drift = match spec.get("different_signals").filter(|v| !v.is_null()) {
                    Some(signals) => signal.is_string() && !unblocked(signal)
                        && signals.as_array().is_some_and(|list| list.contains(signal)),
                    None => drift_fields.is_some() && unblocked(signal),
                };
                (matches_drift && drift).then_some(DiffDecision::Different)
            }
        }
    }

    fn act_succeeded(&self, cmd: &CmdResult, intent: &str) -> bool {
        if !cmd.ok || cmd.code != 0 {
            return false;
        }
        if matches!(self, Self::Stdout(_)) {
            return true;
        }
        serde_json::from_str(&cmd.stdout).ok().is_some_and(|value| {
            staff_receipt(&value, intent)
                .is_some_and(|receipt| unblocked(receipt_signal(receipt)))
        })
    }
}

fn receipt_signal(receipt: &Value) -> &Value {
    first_missing_signal(receipt).unwrap_or(&Value::Null)
}

/// The split, receipt-only staff declaration used by ConfigPlane proposals.
pub(crate) struct Proposal<'a> {
    pub(crate) observe_intent: &'a str,
    pub(crate) act_intent: &'a str,
    observe: &'a Value,
    act: &'a Value,
    convergence: Convergence<'a>,
    timeout: u64,
}

impl<'a> Proposal<'a> {
    pub(crate) fn from_args(args: &'a BTreeMap<String, Value>) -> Result<Self, String> {
        let intent = |key: &str| {
            args.get(key).and_then(Value::as_str).filter(|path| {
                path.contains('/') && path.split('/').all(|part| !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()
                        || matches!(b, b'-' | b'_')))
            }).ok_or_else(|| format!("staff-propose-{key}-invalid"))
        };
        let payload = |key: &str| args.get(key).filter(|v| v.is_object())
            .ok_or_else(|| format!("staff-propose-{key}-not-object"));
        let observe_intent = intent("observe_intent")?;
        let act_intent = intent("act_intent")?;
        if observe_intent == act_intent {
            return Err("staff-propose-intents-must-differ".into());
        }
        let convergence = args.get("converged").and_then(Convergence::from_spec)
            .filter(|form| matches!(form, Convergence::Receipt { .. }))
            .ok_or("staff-propose-convergence-receipt-required")?;
        let timeout = args.get("timeout_secs").filter(|v| !v.is_null())
            .map(|v| v.as_u64().filter(|n| *n > 0).ok_or("staff-propose-timeout-invalid"))
            .transpose()?.unwrap_or(DEFAULT_TIMEOUT_SECS);
        Ok(Self {
            observe_intent, act_intent, observe: payload("observe")?, act: payload("act")?,
            convergence, timeout,
        })
    }

    pub(crate) fn observe(&self, id: &str) -> Result<DiffDecision, String> {
        use crate::atoms::r#do::run_command::{capture_command, CaptureBound};
        if !door().exists() {
            return Err("staff-propose-door-absent".into());
        }
        let args = proposal_curl_args(self.observe_intent, id, self.observe, self.timeout)?;
        let output = capture_command(
            std::process::Command::new(CURL).args(&args), None, self.deadline(),
            CaptureBound::Strict(crate::atoms::ask::DOOR_REPLY_LIMIT), CaptureBound::Prefix(0),
        );
        let cmd = proposal_http_body(
            self.observe_intent,
            output.status.is_ok_and(|status| status.success()) && !output.stdout_truncated,
            &output.stdout,
        )?;
        self.convergence.compare(Some(&cmd), self.observe_intent)
            .ok_or_else(|| "staff-propose-observation-receipt-refused".into())
    }

    fn deadline(&self) -> Duration {
        Duration::from_secs(self.timeout.saturating_add(1))
    }

    pub(crate) fn accept(
        &self, step_id: &str, invocation: &InvocationKey,
        revalidate: impl FnOnce() -> Result<(), String>,
    ) -> Result<Value, String> {
        if !door().exists() {
            return Err("staff-propose-door-absent".into());
        }
        let mut envelope = AtomEnvelope::for_active_press(
            "staff-propose", serde_json::json!({"intent": self.act_intent}), true,
        );
        let changed = Cell::new(false);
        let action_id = send_id(step_id, "accept");
        let outcome = comparison::execute_envelope(
            &mut envelope, Some(invocation),
            || Ok(serde_json::json!(self.observe(&send_id(step_id, "verify"))? == DiffDecision::Empty)),
            |current| Ok(if current.as_bool() == Some(true) {
                CompareOutcome::Current
            } else {
                CompareOutcome::Different
            }),
            |_| revalidate().map(|()| Value::Null), |_, _| Ok(None),
            |authorization, key, _, _, _| {
                if !door().exists() {
                    return Err("staff-propose-door-absent".into());
                }
                let args = proposal_curl_args(self.act_intent, &action_id, self.act, self.timeout)?;
                let result = authorized_raw_curl(&authorization, *key, &args, None,
                    self.deadline(), crate::atoms::ask::DOOR_REPLY_LIMIT)
                    .map_err(|_| "staff-propose-act-command-failed")?;
                let cmd = proposal_http_body(self.act_intent, result.ok && !result.truncated, &result.stdout)?;
                let body: Value = serde_json::from_str(&cmd.stdout)
                    .map_err(|_| "staff-propose-act-receipt-refused")?;
                let receipt = staff_receipt(&body, self.act_intent)
                    .filter(|receipt| receipt["converged"].as_bool() != Some(false)
                        && body["converged"].as_bool() != Some(false))
                    .ok_or("staff-propose-act-receipt-refused")?;
                if !self.convergence.act_succeeded(&cmd, self.act_intent) {
                    return Err("staff-propose-act-receipt-refused".into());
                }
                changed.set(receipt["changed"].as_bool().unwrap_or(true));
                Ok(serde_json::json!({"intent_id": action_id, "changed": changed.get()}))
            },
            |_, _, _| Ok(()),
        )?;
        Ok(serde_json::json!({
            "executed": outcome == CompareOutcome::Different,
            "changed": changed.get(),
            "converged": true,
            "intent_id": (outcome == CompareOutcome::Different).then_some(action_id),
        }))
    }
}

fn proposal_curl_args(intent: &str, id: &str, payload: &Value, timeout: u64) -> Result<Vec<String>, String> {
    let json = envelope(intent, id, payload).ok_or("staff-propose-envelope-unavailable")?;
    Ok(status_post_args(intent, &json, timeout))
}

fn proposal_http_body(intent: &str, ok: bool, bytes: &[u8]) -> Result<CmdResult, String> {
    if !ok {
        return Err("staff-propose-unix-transport-failed".into());
    }
    let split = bytes.iter().rposition(|&byte| byte == b'\n')
        .ok_or("staff-propose-http-reply-invalid")?;
    let status = std::str::from_utf8(&bytes[split + 1..]).ok().and_then(|s| s.parse::<u16>().ok())
        .ok_or("staff-propose-http-status-invalid")?;
    if matches!(status, 404 | 405) {
        return Err(unsupported_route("staff-propose-route-unsupported", status, intent));
    }
    if !(200..300).contains(&status) {
        return Err(format!("staff-propose-http-status-{status}"));
    }
    let body = std::str::from_utf8(&bytes[..split]).map_err(|_| "staff-propose-http-reply-invalid")?;
    Ok(CmdResult { ok: true, code: 0, stdout: body.into(), stderr: String::new() })
}

fn matches_receipt_fields(receipt: &Value, expected: &Value) -> bool {
    expected.as_object().is_some_and(|fields| {
        !fields.is_empty() && fields.iter().all(|(path, expected)| {
            // Normalize unblocked values only for the canonical receipt field.
            if path == "first_missing_signal" {
                return first_missing_signal(receipt).map_or(expected.is_null(), |actual| {
                    (unblocked(actual) && unblocked(expected)) || actual == expected
                });
            }
            let actual = path.split('.').try_fold(receipt, |value, key| value.get(key));
            matches_fields(actual.unwrap_or(&Value::Null), expected)
        })
    })
}

fn matches_exact_receipt_fields(receipt: &Value, expected: &Value) -> bool {
    expected.as_object().is_some_and(|fields| !fields.is_empty() && fields.iter().all(|(path, expected)| {
        // A missing member does not equal an explicitly declared JSON null.
        path.split('.').try_fold(receipt, |value, key| value.get(key)) == Some(expected)
    }))
}

fn matches_fields(value: &Value, expected: &Value) -> bool {
    match (value, expected) {
        (Value::Object(actual), Value::Object(fields)) => fields.iter().all(|(key, value)| {
            matches_fields(actual.get(key).unwrap_or(&Value::Null), value)
        }),
        (Value::Array(actual), Value::Array(expected)) => actual.len() == expected.len()
            && actual.iter().zip(expected).all(|(a, e)| matches_fields(a, e)),
        _ => value == expected,
    }
}

fn matches_stop(receipt: &Value, intent: &str) -> bool {
    let (noun, verb) = intent.rsplit_once('/').unwrap_or((intent, ""));
    let stop = &receipt["stop"];
    stop["noun"].as_str() == Some(noun) && stop["verb"].as_str() == Some(verb)
}

fn staff_receipt<'a>(value: &'a Value, intent: &str) -> Option<&'a Value> {
    let seat: Value = serde_json::from_str(crate::schema::seat_raw("caduceus.staff.receipt.v1")?).ok()?;
    let schema = seat["schema"].as_str()?;
    // Successful observation is distinct from current state: a failed read
    // can report the same outcome and signal as genuine, readable drift.
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    if value["schema"].as_str() == Some(schema) {
        return matches_stop(value, intent).then_some(value);
    }
    // Keep the envelope whole. If the door wrapped the canonical receipt,
    // classify the inner return, never an independent outer success bit.
    let inner = value.get("receipt")?;
    let outer_signal = receipt_signal(value);
    (inner["schema"].as_str() == Some(schema)
        && inner["ok"].as_bool() == Some(true)
        && (value["stop"].is_null() || matches_stop(value, intent))
        && matches_stop(inner, intent)
        && (unblocked(outer_signal) || outer_signal == receipt_signal(inner)))
        .then_some(inner)
}

pub(crate) fn receipt_ok(intent: &str, stdout: &str) -> bool {
    serde_json::from_str(stdout).ok().is_some_and(|value| {
        staff_receipt(&value, intent)
            .is_some_and(|receipt| unblocked(receipt_signal(receipt)))
    })
}

pub(crate) fn prepare_socket_request(intent: &str, id: &str, payload: &Value, timeout: u64)
    -> Option<(String, Vec<String>, String)> {
    let json = envelope(intent, id, payload)?;
    let args = curl_args(intent, &json, timeout);
    Some((CURL.into(), args, json))
}

fn result(intent: &str, diff: &str, executed: bool, id: &str, signal: Option<&str>,
          skipped: bool, changed: bool, command: Option<CmdResult>) -> OperationOutcome {
    let mut message = format!("staff ask stop={intent} diff={diff} executed={executed} intent_id={id}");
    if let Some(signal) = signal { message.push(' '); message.push_str(signal); }
    OperationOutcome { ok: signal.is_none(), changed, skipped, message, command }
}

pub(crate) fn capture_intent(intent: &str, id: &str, payload: &Value, options: CaptureOptions<'_>)
    -> Option<CmdResult> {
    let json = envelope(intent, id, payload)?;
    let timeout = if options.timeout_secs == 0 { DEFAULT_TIMEOUT_SECS } else { options.timeout_secs };
    let argv = curl_args(intent, &json, timeout);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut cmd = capture_with_options(CURL, &args, options);
    // A spawn error can contain argv, including the envelope.
    cmd.stderr = cmd.stderr.replace(&json, "[redacted]");
    Some(cmd)
}

const ASK_DOOR_ABSENT: &str = "staff-ask-door-absent";
const ASK_ROUTE_UNSUPPORTED: &str = "staff-ask-route-unsupported";
const ROUTINE_STATUS: &str = "appliance/caduceus-pid2-routines/status-one-routine-by-its-routine-id";
const ROUTINE_ENABLE: &str = "appliance/caduceus-pid2-routines/enable-one-routine-registration-from-its-envelope";

fn compare_routine_registration(cmd: Option<&CmdResult>, id: &str, desired: &Value) -> Option<DiffDecision> {
    let cmd = cmd.filter(|r| r.ok && r.code == 0)?;
    let value = serde_json::from_str(&cmd.stdout).ok()?;
    let receipt = staff_receipt(&value, ROUTINE_STATUS)?;
    if !unblocked(receipt_signal(receipt)) {
        return None;
    }
    let registration = receipt.get("registration")?;
    let actual = registration.get("envelope")?;
    let read_id = |envelope: &Value| {
        envelope.pointer("/routine/routine_id").and_then(Value::as_str) == Some(id)
            && envelope["schema"] == "caduceus.pid2.routine.v1"
    };
    if registration["routine_id"].as_str() != Some(id) || !read_id(actual) || !read_id(desired) {
        return None;
    }
    // A hold or a disabled registration is neither converged nor authorized
    // for enable. Compare the complete desired envelope only on an active seat.
    if registration["enabled"].as_bool() != Some(true) || receipt["held"].as_bool() != Some(false) {
        return None;
    }
    Some(if actual == desired { DiffDecision::Empty } else { DiffDecision::Different })
}

fn ask_http_body(intent: &str, cmd: &mut CmdResult) -> Option<String> {
    if !cmd.ok {
        return None;
    }
    let Some((body, status)) = cmd.stdout.rsplit_once('\n') else {
        cmd.ok = false;
        return None;
    };
    let body_len = body.len();
    let status = status.parse::<u16>().ok();
    cmd.stdout.truncate(body_len);
    // Keep curl's process exit separate from the HTTP verdict.
    cmd.ok = status.is_some_and(|status| (200..300).contains(&status));
    status.filter(|status| matches!(status, 404 | 405))
        .map(|status| unsupported_route(ASK_ROUTE_UNSUPPORTED, status, intent))
}

fn observe(step: &ValidatedStep, intent: &str, phase: &str, timeout: u64)
    -> (String, Option<CmdResult>, Option<String>) {
    use crate::atoms::r#do::run_command::{capture_command, CaptureBound};
    let id = send_id(&step.step_id, phase);
    if !door().exists() {
        return (id, None, Some(ASK_DOOR_ABSENT.into()));
    }
    let Some(json) = envelope(intent, &id, &step.args["observe"]) else {
        return (id, None, None);
    };
    let limit = crate::atoms::ask::DOOR_REPLY_LIMIT;
    let captured = capture_command(
        std::process::Command::new(CURL).args(status_post_args(intent, &json, timeout)), None,
        Duration::from_secs(timeout.saturating_add(1)), CaptureBound::Strict(limit), CaptureBound::Prefix(limit),
    );
    let mut command = CmdResult {
        ok: captured.status.as_ref().is_ok_and(|status| status.success()) && !captured.stdout_truncated,
        code: captured.status.ok().and_then(|status| status.code()).unwrap_or(-1),
        stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&captured.stderr).replace(&json, "[redacted]"),
    };
    let signal = ask_http_body(intent, &mut command);
    (id, Some(command), signal)
}

pub(crate) fn execute_validated_step(step: &ValidatedStep, apply: bool, active_lane: Option<&str>,
    invocation: Option<&InvocationKey>) -> Result<OperationOutcome, String> {
    let intent = step.args.get("intent").and_then(Value::as_str).unwrap_or("");
    let observe_intent = step.args.get("observe_intent").and_then(Value::as_str).unwrap_or(intent);
    let act_intent = step.args.get("act_intent").and_then(Value::as_str).unwrap_or(intent);
    if !door().exists() {
        return Ok(result(observe_intent, "Blocked", false, "none", Some(ASK_DOOR_ABSENT), false, false, None));
    }
    let Some(convergence) = step.args.get("converged").and_then(Convergence::from_spec) else {
        return Ok(result(observe_intent, "Blocked", false, "none", Some("staff-ask-receipt-form-unread"), false, false, None));
    };
    let timeout = step.args.get("timeout_secs").and_then(Value::as_u64)
        .filter(|seconds| *seconds != 0).unwrap_or(DEFAULT_TIMEOUT_SECS);
    let observe_timeout = step.args.get("observe_timeout_secs").and_then(Value::as_u64)
        .filter(|seconds| *seconds != 0).unwrap_or(timeout);
    let lane = step.args.get("lane").and_then(Value::as_str);
    let effective_apply = apply && !(lane.is_some() && lane != active_lane);
    let mut atom = AtomEnvelope::for_active_press("staff-ask", serde_json::json!({"intent": act_intent}), effective_apply);
    atom.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "staff", "staff-ask", ""));

    let observations = Cell::new(0);
    let latest = RefCell::new((String::new(), None, None));
    let act_id = RefCell::new(None::<String>);
    let attempted = Cell::new(false);
    let act_result = RefCell::new(None::<CmdResult>);
    let action = comparison::execute_envelope(&mut atom, invocation,
        || {
            let phase = if observations.replace(observations.get() + 1) == 0 { "observe" } else { "read-back" };
            let (id, last, signal) = observe(step, observe_intent, phase, observe_timeout);
            let comparison = if (observe_intent, act_intent) == (ROUTINE_STATUS, ROUTINE_ENABLE) {
                step.args["observe"]["id"].as_str().filter(|id| !id.is_empty())
                    .and_then(|id| compare_routine_registration(last.as_ref(), id, &step.args["act"]))
            } else {
                convergence.compare(last.as_ref(), observe_intent)
            };
            let decision = match comparison {
                Some(DiffDecision::Empty) => "Empty",
                Some(DiffDecision::Different) => "Different",
                None => "Blocked",
            };
            *latest.borrow_mut() = (id, last, signal);
            Ok(serde_json::json!(decision))
        },
        |decision| Ok(match decision.as_str() {
            Some("Empty") => CompareOutcome::Current,
            Some("Different") => CompareOutcome::Different,
            _ => CompareOutcome::Blocked,
        }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let id = send_id(&step.step_id, "act");
            *act_id.borrow_mut() = Some(id.clone());
            if !door().exists() {
                return Err(ASK_DOOR_ABSENT.into());
            }
            let json = envelope(act_intent, &id, &step.args["act"])
                .ok_or_else(|| "staff-ask-act-failed".to_string())?;
            let argv = status_post_args(act_intent, &json, timeout);
            attempted.set(true);
            let movement = authorized_raw_curl(&authorization, *key, &argv, None,
                Duration::from_secs(timeout.saturating_add(1)), crate::atoms::ask::DOOR_REPLY_LIMIT)
                .map_err(|_| "staff-ask-act-failed".to_string())?;
            let mut act = CmdResult { ok: movement.ok && !movement.truncated, code: movement.code.unwrap_or(-1),
                stdout: String::from_utf8_lossy(&movement.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&movement.stderr).replace(&json, "[redacted]") };
            let signal = ask_http_body(act_intent, &mut act);
            let succeeded = convergence.act_succeeded(&act, act_intent);
            act.stdout = act.stdout.replace(&json, "[redacted]");
            *act_result.borrow_mut() = Some(act);
            if !succeeded { return Err(signal.unwrap_or_else(|| "staff-ask-act-failed".into())); }
            Ok(Value::Null)
        }, |_, _, _| Ok(()));

    let (id, last, observe_signal) = latest.into_inner();
    match action {
        Ok(CompareOutcome::Blocked) => Ok(result(observe_intent, "Blocked", false, &id, Some(observe_signal.as_deref().unwrap_or("staff-ask-observation-failed")), false, false, last)),
        Ok(CompareOutcome::Current) => Ok(result(observe_intent, "Empty", false, &id, None, false, false, last)),
        Ok(CompareOutcome::Planned) => Ok(result(observe_intent, "Different", false, &id, None, false, false, last)),
        Ok(CompareOutcome::Different) => Ok(result(observe_intent, "Different", true, &id, None, false, true, last)),
        Err(_) if observations.get() > 1 => {
            if let Some(signal) = observe_signal.as_deref() {
                return Ok(result(observe_intent, "Blocked", true, &id, Some(signal), false, false, last));
            }
            let signal = match atom.movement.get("verification").and_then(Value::as_str) {
                Some("Different") => "staff-ask-act-did-not-converge",
                _ => "staff-ask-observation-failed",
            };
            Ok(result(observe_intent, "Different", true, &id, Some(signal), false, false, last))
        },
        failure => {
            let id = act_id.into_inner().unwrap_or_else(|| send_id(&step.step_id, "act"));
            let command = if attempted.get() { act_result.into_inner() } else { last };
            let (diff, signal) = match failure.as_ref().err().map(String::as_str) {
                Some(ASK_DOOR_ABSENT) => ("Blocked", ASK_DOOR_ABSENT),
                Some(signal) if signal.strip_prefix(ASK_ROUTE_UNSUPPORTED)
                    .is_some_and(|detail| detail.starts_with(": ")) => ("Blocked", signal),
                _ => ("Different", "staff-ask-act-failed"),
            };
            Ok(result(act_intent, diff, attempted.get(), &id, Some(signal), false, false, command))
        },
    }
}
