use crate::atoms::command::{authorized_capture, capture_with_options, CaptureOptions, DEFAULT_TIMEOUT_SECS};
use crate::atoms::comparison::{self, DiffDecision};
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use crate::atoms::r#do::InvocationKey;
use crate::tools::ladder::ValidatedStep;
use crate::{CmdResult, OperationOutcome};
use serde_json::{Map, Value};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SOCKET: &str = "/run/caduceus/staff.sock";
const CURL: &str = "/usr/bin/curl";
static SEND_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn door() -> PathBuf {
    std::env::var_os("CADUCEUS_STAFF_SOCKET").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(SOCKET))
}

fn curl_args(intent: &str, json: &str, timeout: u64) -> Vec<String> {
    vec!["-sS".into(), "--fail-with-body".into(), "--noproxy".into(), "*".into(),
        "--unix-socket".into(), door().to_string_lossy().into_owned(),
        "--connect-timeout".into(), "2".into(), "--max-time".into(), timeout.to_string(),
        "-H".into(), "Content-Type: application/json".into(), "--data-raw".into(),
        json.into(), format!("http://localhost/api/v1/{intent}")]
}

fn timestamp() -> Option<String> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as libc::time_t;
    let mut utc: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::gmtime_r(&seconds, &mut utc) }.is_null() { return None; }
    Some(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", utc.tm_year + 1900,
        utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec))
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
    Receipt { expected: &'a Value, spec: &'a Value },
}

impl<'a> Convergence<'a> {
    fn from_spec(spec: &'a Value) -> Option<Self> {
        if let Some(expected) = spec.get("receipt").filter(|v| !v.is_null()) {
            expected.as_object().filter(|fields| !fields.is_empty())?;
            Some(Self::Receipt { expected, spec })
        } else {
            spec.get("stdout").and_then(Value::as_str).map(Self::Stdout)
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
            Self::Receipt { expected, spec } => {
                let value = serde_json::from_str(&cmd.stdout).ok()?;
                let receipt = staff_receipt(&value, intent)?;
                let signal = &receipt["firstMissingSignal"];
                if unblocked(signal) && matches_receipt_fields(receipt, expected) {
                    return Some(DiffDecision::Empty);
                }
                // A stop can declare drift by an exact signal, by fields with
                // no missing signal (e.g. journal usage "over"), or by both.
                let drift_fields = spec.get("different_receipt").filter(|v| !v.is_null());
                let matches_drift = drift_fields.is_none_or(|fields| matches_receipt_fields(receipt, fields));
                let drift = match spec.get("different_signals").filter(|v| !v.is_null()) {
                    Some(signals) => signal.as_str().is_some_and(|name| {
                        !name.is_empty() && name != "none"
                            && signals.as_array().is_some_and(|list| list.contains(signal))
                    }),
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
                .is_some_and(|receipt| unblocked(&receipt["firstMissingSignal"]))
        })
    }
}

fn unblocked(signal: &Value) -> bool {
    signal.is_null() || signal.as_str() == Some("none")
}

fn matches_receipt_fields(receipt: &Value, expected: &Value) -> bool {
    expected.as_object().is_some_and(|fields| {
        !fields.is_empty() && fields.iter().all(|(path, expected)| {
            let actual = path.split('.').try_fold(receipt, |value, key| value.get(key));
            matches_fields(actual.unwrap_or(&Value::Null), expected)
        })
    })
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
    let outer_signal = &value["firstMissingSignal"];
    (inner["schema"].as_str() == Some(schema)
        && inner["ok"].as_bool() == Some(true)
        && (value["stop"].is_null() || matches_stop(value, intent))
        && matches_stop(inner, intent)
        && (unblocked(outer_signal) || outer_signal == &inner["firstMissingSignal"]))
        .then_some(inner)
}

pub(crate) fn receipt_ok(intent: &str, stdout: &str) -> bool {
    serde_json::from_str(stdout).ok().is_some_and(|value| {
        staff_receipt(&value, intent)
            .is_some_and(|receipt| unblocked(&receipt["firstMissingSignal"]))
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

fn observe(step: &ValidatedStep, intent: &str, phase: &str, timeout: u64)
    -> (String, Option<CmdResult>) {
    let id = send_id(&step.step_id, phase);
    let command = capture_intent(intent, &id, &step.args["observe"],
        CaptureOptions::new().timeout_secs(timeout).output_limit(usize::MAX));
    (id, command)
}

pub(crate) fn execute_validated_step(step: &ValidatedStep, apply: bool, active_lane: Option<&str>,
    invocation: Option<&InvocationKey>) -> Result<OperationOutcome, String> {
    let intent = step.args.get("intent").and_then(Value::as_str).unwrap_or("");
    let observe_intent = step.args.get("observe_intent").and_then(Value::as_str).unwrap_or(intent);
    let act_intent = step.args.get("act_intent").and_then(Value::as_str).unwrap_or(intent);
    let door = door();
    if !door.exists() {
        return Ok(result(observe_intent, "Empty", false, "none", None, true, false, None));
    }
    let Some(convergence) = step.args.get("converged").and_then(Convergence::from_spec) else {
        return Ok(result(observe_intent, "Blocked", false, "none", Some("staff-ask-receipt-form-unread"), false, false, None));
    };
    let timeout = step.args.get("timeout_secs").and_then(Value::as_u64)
        .filter(|seconds| *seconds != 0).unwrap_or(DEFAULT_TIMEOUT_SECS);
    let lane = step.args.get("lane").and_then(Value::as_str);
    let effective_apply = apply && !(lane.is_some() && lane != active_lane);
    let mut atom = AtomEnvelope::for_active_press("staff-ask", serde_json::json!({"intent": act_intent}), effective_apply);
    atom.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "staff", "staff-ask", ""));

    let observations = Cell::new(0);
    let latest = RefCell::new((String::new(), None));
    let act_id = RefCell::new(None::<String>);
    let attempted = Cell::new(false);
    let act_result = RefCell::new(None::<CmdResult>);
    let action = comparison::execute_envelope(&mut atom, invocation,
        || {
            let phase = if observations.replace(observations.get() + 1) == 0 { "observe" } else { "read-back" };
            let (id, last) = observe(step, observe_intent, phase, timeout);
            let decision = match convergence.compare(last.as_ref(), observe_intent) {
                Some(DiffDecision::Empty) => "Empty",
                Some(DiffDecision::Different) => "Different",
                None => "Blocked",
            };
            *latest.borrow_mut() = (id, last);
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
            let json = envelope(act_intent, &id, &step.args["act"])
                .ok_or_else(|| "staff-ask-act-failed".to_string())?;
            let argv = curl_args(act_intent, &json, timeout);
            attempted.set(true);
            let movement = authorized_capture(&authorization, key, CURL, &argv, None,
                Duration::from_secs(timeout), None, None)
                .map_err(|_| "staff-ask-act-failed".to_string())?;
            let mut act = CmdResult { ok: movement.ok, code: movement.code.unwrap_or(-1),
                stdout: movement.stdout, stderr: movement.stderr.replace(&json, "[redacted]") };
            let succeeded = convergence.act_succeeded(&act, act_intent);
            act.stdout = act.stdout.replace(&json, "[redacted]");
            *act_result.borrow_mut() = Some(act);
            if !succeeded { return Err("staff-ask-act-failed".into()); }
            Ok(Value::Null)
        }, |_, _, _| Ok(()));

    let (id, last) = latest.into_inner();
    match action {
        Ok(CompareOutcome::Blocked) => Ok(result(observe_intent, "Blocked", false, &id, Some("staff-ask-observation-failed"), false, false, last)),
        Ok(CompareOutcome::Current) => Ok(result(observe_intent, "Empty", false, &id, None, false, false, last)),
        Ok(CompareOutcome::Planned) => Ok(result(observe_intent, "Different", false, &id, None, false, false, last)),
        Ok(CompareOutcome::Different) => Ok(result(observe_intent, "Different", true, &id, None, false, true, last)),
        Err(_) if observations.get() > 1 => {
            let signal = match atom.movement.get("verification").and_then(Value::as_str) {
                Some("Different") => "staff-ask-act-did-not-converge",
                _ => "staff-ask-observation-failed",
            };
            Ok(result(observe_intent, "Different", true, &id, Some(signal), false, false, last))
        },
        _ => {
            let id = act_id.into_inner().unwrap_or_else(|| send_id(&step.step_id, "act"));
            let command = if attempted.get() { act_result.into_inner() } else { last };
            Ok(result(act_intent, "Different", attempted.get(), &id, Some("staff-ask-act-failed"), false, false, command))
        },
    }
}
