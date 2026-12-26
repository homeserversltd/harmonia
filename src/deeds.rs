//! One appliance deed stream. Callers supply outcome fields, never a body.
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

thread_local! {
    static ACTIVE_DEEDS: RefCell<Option<Rc<RefCell<DeedCarrier>>>> = const { RefCell::new(None) };
}

/// Invocation-local state carried by one deed/reporting scope.
pub(crate) struct DeedCarrier {
    observation_only: bool,
    context: Option<Context>,
    // One coded signal per surface, never a body/history.
    deed_failure: Option<String>,
    ledger_failure: Option<String>,
    sweep_failure: Option<String>,
}

impl Default for DeedCarrier {
    fn default() -> Self {
        Self {
            observation_only: false,
            context: None,
            deed_failure: None,
            ledger_failure: None,
            sweep_failure: None,
        }
    }
}

/// Installs a fresh carrier for one press and restores its parent on drop.
pub(crate) struct DeedCarrierGuard {
    previous: Option<Rc<RefCell<DeedCarrier>>>,
}

impl DeedCarrierGuard {
    pub(crate) fn press() -> Self {
        let previous = ACTIVE_DEEDS.with(|active| {
            let previous = active.borrow().clone();
            let inherited = previous.as_ref().map(|carrier| {
                let carrier = carrier.borrow();
                DeedCarrier {
                    observation_only: carrier.observation_only,
                    context: carrier.context.clone(),
                    ..DeedCarrier::default()
                }
            }).unwrap_or_default();
            active.replace(Some(Rc::new(RefCell::new(inherited))));
            previous
        });
        Self { previous }
    }

    fn scoped_if_absent() -> Option<Self> {
        ACTIVE_DEEDS.with(|active| {
            if active.borrow().is_some() {
                None
            } else {
                let previous = active.replace(Some(Rc::new(RefCell::new(DeedCarrier::default()))));
                Some(Self { previous })
            }
        })
    }
}

impl Drop for DeedCarrierGuard {
    fn drop(&mut self) {
        ACTIVE_DEEDS.with(|active| { active.replace(self.previous.take()); });
    }
}

fn active_carrier() -> Option<Rc<RefCell<DeedCarrier>>> {
    ACTIVE_DEEDS.with(|active| active.borrow().clone())
}

#[derive(Clone)]
struct Context {
    run_id: Option<String>,
    module_id: Option<String>,
    step_id: Option<String>,
    started: Instant,
    duration_scope: &'static str,
}

pub(crate) fn active_module_id() -> Option<String> {
    active_carrier().and_then(|carrier| carrier.borrow().context.as_ref().and_then(|context| context.module_id.clone()))
}

pub(crate) fn active_step_id() -> Option<String> {
    active_carrier().and_then(|carrier| carrier.borrow().context.as_ref().and_then(|context| context.step_id.clone()))
}

/// Invocation-local identities and elapsed time, released on every return.
/// A step may nest under its run; no receipt body or history is retained.
pub(crate) struct ContextGuard {
    carrier: Rc<RefCell<DeedCarrier>>,
    previous: Option<Context>,
    _scoped_carrier: Option<DeedCarrierGuard>,
}

impl ContextGuard {
    pub(crate) fn enter(run_id: Option<&str>, module_id: Option<&str>, duration_scope: &'static str) -> Self {
        let scoped_carrier = DeedCarrierGuard::scoped_if_absent();
        let carrier = active_carrier().expect("context guard installs a deed carrier");
        let previous = {
            let mut active = carrier.borrow_mut();
            let context = Context {
                run_id: run_id.map(str::to_owned).or_else(|| active.context.as_ref().and_then(|value| value.run_id.clone())),
                module_id: module_id.map(str::to_owned).or_else(|| active.context.as_ref().and_then(|value| value.module_id.clone())),
                step_id: active.context.as_ref().and_then(|value| {
                    if module_id.is_none() || module_id == value.module_id.as_deref() {
                        value.step_id.clone()
                    } else {
                        None
                    }
                }),
                started: Instant::now(),
                duration_scope,
            };
            active.context.replace(context)
        };
        Self { carrier, previous, _scoped_carrier: scoped_carrier }
    }
}

impl ContextGuard {
    pub(crate) fn enter_step(module_id: &str, step_id: &str) -> Self {
        let guard = Self::enter(None, Some(module_id), "step-elapsed");
        if let Some(context) = guard.carrier.borrow_mut().context.as_mut() {
            context.step_id = Some(step_id.to_owned());
        }
        guard
    }
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        self.carrier.borrow_mut().context = previous;
    }
}

/// Report-only failures are failed observations, not failed mutation attempts.
/// The native receipts still carry them; no deed or forwarding is manufactured.
pub(crate) struct ObservationGuard {
    carrier: Rc<RefCell<DeedCarrier>>,
    previous: bool,
    _scoped_carrier: Option<DeedCarrierGuard>,
}

impl ObservationGuard {
    pub(crate) fn enter(observation_only: bool) -> Self {
        let scoped_carrier = DeedCarrierGuard::scoped_if_absent();
        let carrier = active_carrier().expect("observation guard installs a deed carrier");
        let previous = std::mem::replace(&mut carrier.borrow_mut().observation_only, observation_only);
        Self { carrier, previous, _scoped_carrier: scoped_carrier }
    }
}

impl Drop for ObservationGuard {
    fn drop(&mut self) { self.carrier.borrow_mut().observation_only = self.previous; }
}

pub(crate) fn should_record(ok: bool, changed: bool) -> bool {
    // Failures in a run are deeds of the serialized per-module material outcome,
    // not of every atom/press. Standalone atoms still report directly.
    let (material_run, observation_only) = active_carrier().map(|carrier| {
        let carrier = carrier.borrow();
        (
            carrier.context.as_ref().is_some_and(|value| value.run_id.is_some() && value.module_id.is_some()),
            carrier.observation_only,
        )
    }).unwrap_or((false, false));
    if !ok && material_run {
        return false;
    }
    changed || (!ok && !observation_only)
}

fn token(value: &str, limit: usize) -> String {
    value.chars().take(limit).map(|character| {
        if character.is_ascii_alphanumeric() || matches!(character, '-'|'_'|'.'|'/'|':') {
            character
        } else { '_' }
    }).collect()
}

pub(crate) fn coded_signal(error: &str) -> String {
    token(error.split_whitespace().next().unwrap_or("reporting-unavailable").trim_end_matches(':'), 96)
}

pub(crate) fn reporting_failure(surface: &str, error: &str) {
    let signal = coded_signal(error);
    if !matches!(surface, "deed_log" | "profile_ledger" | "receipt_sweep") { return; }
    let Some(carrier) = active_carrier() else { return; };
    let mut carrier = carrier.borrow_mut();
    let slot = match surface {
        "deed_log" => &mut carrier.deed_failure,
        "profile_ledger" => &mut carrier.ledger_failure,
        "receipt_sweep" => &mut carrier.sweep_failure,
        _ => unreachable!(),
    };
    if slot.is_none() { *slot = Some(signal); }
}

pub(crate) fn annotate_reporting(receipt: &mut serde_json::Value) {
    let Some(carrier) = active_carrier() else { return; };
    let signals = {
        let carrier = carrier.borrow();
        [
            ("deed_log", carrier.deed_failure.clone()),
            ("profile_ledger", carrier.ledger_failure.clone()),
            ("receipt_sweep", carrier.sweep_failure.clone()),
        ]
    };
    for (field, signal) in signals {
        if let Some(signal) = signal {
            if !receipt.get(field).is_some_and(serde_json::Value::is_object) {
                receipt[field] = serde_json::json!({});
            }
            receipt[field]["ok"] = serde_json::json!(false);
            receipt[field]["signal"] = serde_json::json!(signal);
        }
    }
}


/// Only a pending handoff needs acknowledgement. Failure is not an action error.
pub(crate) fn record_delivery(
    verb: &str, target: &str, ok: bool, changed: bool, duration_ms: Option<u128>,
    run_id: Option<&str>, module_id: Option<&str>, signal: Option<&str>, count: Option<u64>,
) -> bool {
    let reporting_attempt = matches!(verb, "profile-ledger" | "proposal-rows" | "sweep-retired-receipts");
    if !reporting_attempt && !should_record(ok, changed) { return true; }
    let context = active_carrier().and_then(|carrier| carrier.borrow().context.as_ref().map(|value| (
        value.started.elapsed().as_millis(), value.duration_scope, value.run_id.clone(), value.module_id.clone(),
    )));
    let (duration, scope) = match (duration_ms, context.as_ref()) {
        (Some(value), _) => (Some(value), "operation"),
        (None, Some(context)) => (Some(context.0), context.1),
        (None, None) => (None, "unmeasured"),
    };
    let run_id = run_id.or_else(|| context.as_ref().and_then(|value| value.2.as_deref()));
    let module_id = module_id.or_else(|| context.as_ref().and_then(|value| value.3.as_deref()));
    let line = format!(
        "who=harmonia verb={} target={} outcome={} duration_ms={} duration_scope={} run_id={} module_id={} signal={} count={}\n",
        token(verb,64), token(target,192), if ok {"changed"} else {"failed"},
        duration.map(|value| value.to_string()).unwrap_or_else(|| "none".into()), scope,
        token(run_id.unwrap_or("none"),80), token(module_id.unwrap_or("none"),96),
        token(signal.unwrap_or(if ok {"none"} else {"operation-failed"}),96),
        count.map(|value|value.to_string()).unwrap_or_else(||"none".into()),
    );
    debug_assert!(line.len()<850);
    let delivered = crate::hyalos::forward_bounded_receipt(
        &format!("harmonia.{verb}"), line.trim_end(),
        Some(serde_json::json!({
            "target": token(target, 192), "outcome": if ok { "changed" } else { "failed" },
            "duration_ms": duration.map(|value| value.min(u64::MAX as u128) as u64),
            "duration_scope": scope, "run_id": run_id.map(|value| token(value, 80)),
            "module_id": module_id.map(|value| token(value, 96)),
            "first_missing_signal": signal.map(|value| token(value, 96)), "count": count,
        })), Some(ok), run_id,
    );
    // Terminal run deeds bypass this path. Capture only this delivery's
    // reporting failure for the upcoming receipt projection.
    if !delivered {
        reporting_failure("deed_log", "hyalos-deed-delivery-failed");
    }
    delivered
}

/// Existing callers keep their Result interface, but a deed never fails them.
pub(crate) fn record(
    verb: &str, target: &str, ok: bool, changed: bool, duration_ms: Option<u128>,
    run_id: Option<&str>, module_id: Option<&str>, signal: Option<&str>, count: Option<u64>,
) -> Result<(), String> {
    record_delivery(verb, target, ok, changed, duration_ms, run_id, module_id, signal, count);
    Ok(())
}
