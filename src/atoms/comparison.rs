//! Comparison is the kernel gate between cheap observation and costly action.
//!
//! The only constructors for `ActionAuthorization` and
//! `QuiescenceAuthorization` are private to this module.
//! Consequently an executor that uses `execute` has no action capability on an
//! empty comparison: the action closure is not invoked and cannot receive the
//! authorization value.
//! A Churning comparison cannot receive `QuiescenceAuthorization`; only the
//! real Settled branch mints it.

use crate::atoms::declaration::{self, AttestProjection, Declaration};
use crate::atoms::envelope::{AtomEnvelope, AtomStamp, CompareOutcome};
use crate::atoms::r#do::InvocationKey;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffDecision {
    Empty,
    Different,
}

#[derive(Debug)]
pub(crate) struct ActionAuthorization(());

/// Authority available only to the active rollback callback.
pub(crate) struct RollbackAuthority(());

impl RollbackAuthority {
    pub(crate) fn authorize(&self) -> ActionAuthorization {
        ActionAuthorization(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CeilingAuthorization(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CeilingComparison {
    Empty,
    DifferentAndWithinCeiling,
    CeilingExceeded,
    Incomparable,
}

#[derive(Debug)]
pub(crate) enum CeilingComparisonRun<Observed, Movement> {
    Current { observation: Observed, comparison: CeilingComparison },
    Moved { observation: Observed, comparison: CeilingComparison, movement: Movement },
}

impl<Observed, Movement> CeilingComparisonRun<Observed, Movement> {
    pub(crate) fn observation(&self) -> &Observed {
        match self {
            Self::Current { observation, .. } | Self::Moved { observation, .. } => observation,
        }
    }
    pub(crate) fn comparison(&self) -> CeilingComparison {
        match self {
            Self::Current { comparison, .. } | Self::Moved { comparison, .. } => *comparison,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuiescenceDecision {
    Settled,
    Churning,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct QuiescenceAuthorization(());

/// Compare commit-touch time against a lag window without observing anything.
pub(crate) fn quiescence(
    now: u64,
    last_commit_touch_ts: u64,
    lag_days: u64,
) -> (QuiescenceDecision, Option<QuiescenceAuthorization>) {
    let Some(lag_seconds) = lag_days.checked_mul(86_400) else {
        return (QuiescenceDecision::Churning, None);
    };
    if now < last_commit_touch_ts || now - last_commit_touch_ts < lag_seconds {
        (QuiescenceDecision::Churning, None)
    } else {
        (
            QuiescenceDecision::Settled,
            Some(QuiescenceAuthorization(())),
        )
    }
}

#[derive(Debug)]
pub(crate) enum ComparisonRun<Observed, Movement> {
    Current {
        observation: Observed,
        decision: DiffDecision,
    },
    Moved {
        observation: Observed,
        decision: DiffDecision,
        movement: Movement,
    },
}

impl<Observed, Movement> ComparisonRun<Observed, Movement> {
    pub(crate) fn observation(&self) -> &Observed {
        match self {
            Self::Current { observation, .. } | Self::Moved { observation, .. } => observation,
        }
    }

    pub(crate) fn decision(&self) -> DiffDecision {
        match self {
            Self::Current { decision, .. } | Self::Moved { decision, .. } => *decision,
        }
    }
}



fn finalize_stage7_stamp(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    outcome: Option<CompareOutcome>,
) {
    let mut stamp = envelope.stamp_template.take().unwrap_or_default();
    if stamp.module.is_null() { stamp.module = envelope.routine.get("module").cloned().unwrap_or(Value::Null); }
    if stamp.step.is_null() { stamp.step = envelope.routine.get("step").cloned().unwrap_or(Value::Null); }
    if stamp.at.is_null() { stamp.at = crate::module_dispatch::execution_stamp("", "", "", "", "", "").at; }
    stamp.disposition = match outcome { Some(outcome) => json!(outcome), None => Value::String("Blocked".into()) };
    envelope.record_stamp(stamp.clone());
    crate::receipts::record_atom_stamp(stamp);
}

pub(crate) enum EnvelopeFailure {
    DidNotConverge(crate::atoms::envelope::CompareOutcome),
    Other(String),
}

impl From<String> for EnvelopeFailure {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

impl std::fmt::Display for EnvelopeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DidNotConverge(outcome) => write!(f, "envelope-act-did-not-converge: {outcome:?}"),
            Self::Other(error) => f.write_str(error),
        }
    }
}

pub(crate) struct EnvelopeError<Failure = EnvelopeFailure> {
    pub(crate) failure: Failure,
    rollback_error: Option<String>,
}

impl<Failure> EnvelopeError<Failure> {
    pub(crate) fn rollback_failed(&self) -> bool {
        self.rollback_error.is_some()
    }
}

impl<Failure: From<String>> From<String> for EnvelopeError<Failure> {
    fn from(error: String) -> Self {
        Self { failure: error.into(), rollback_error: None }
    }
}

impl<Failure: std::fmt::Display> std::fmt::Display for EnvelopeError<Failure> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.failure)?;
        if let Some(error) = &self.rollback_error {
            write!(f, "; rollback-failed: {error}")?;
        }
        Ok(())
    }
}

/// The Rust result retains both observations; `envelope.observed` is always the first.
pub(crate) enum EnvelopeRun<O, M> {
    Still { observation: O, outcome: CompareOutcome },
    Moved { before: O, after: O, movement: M },
}

impl<O, M> EnvelopeRun<O, M> {
    fn outcome(&self) -> CompareOutcome {
        match self {
            Self::Still { outcome, .. } => *outcome,
            Self::Moved { .. } => CompareOutcome::Different,
        }
    }

    pub(crate) fn before(&self) -> &O {
        match self {
            Self::Still { observation, .. } | Self::Moved { before: observation, .. } => observation,
        }
    }
}

pub(crate) struct EnvelopeRunError<O, F = EnvelopeFailure> {
    pub(crate) observation: Option<O>,
    pub(crate) error: EnvelopeError<F>,
}

/// Explicit receipt projections; execution callbacks never read these values back.
pub(crate) struct EnvelopeProjection<O, A, P, M> {
    pub(crate) observed: fn(&O) -> Value,
    pub(crate) acquire: fn(&A) -> Value,
    pub(crate) preimage: fn(&P) -> Value,
    pub(crate) movement: fn(&M) -> Value,
}

impl<O, M> EnvelopeProjection<O, (), (), M> {
    pub(crate) fn without_preparation(observed: fn(&O) -> Value, movement: fn(&M) -> Value) -> Self {
        Self { observed, acquire: |_| Value::Null, preimage: |_| Value::Null, movement }
    }
}

const JSON_PROJECTION: EnvelopeProjection<Value, Value, Value, Value> = EnvelopeProjection {
    observed: Value::clone,
    acquire: Value::clone,
    preimage: Value::clone,
    movement: Value::clone,
};

/// Preserve the declaration gate and its stamp provenance for the typed lane.
/// The legacy declaration adapters keep their existing public entry points.
impl Declaration {
    pub(crate) fn bind_generic_envelope(
        &self,
        envelope: &mut AtomEnvelope,
        mut stamp: AtomStamp,
    ) -> Result<(), String> {
        let registered = declaration::get(self.tool)?.ok_or_else(|| format!("unknown-declaration-{}", self.tool))?;
        if registered != self {
            return Err(format!("declaration-seat-mismatch-{}", self.tool));
        }
        let permutation = self.permutations.first()
            .ok_or_else(|| format!("missing-declaration-permutation-{}", self.tool))?;
        declaration::validate(permutation)?;
        if permutation.attest == AttestProjection::AskAndAttest {
            return Err("ask-and-attest-declaration-has-no-act-path".into());
        }
        stamp.tool = Value::String(self.tool.into());
        stamp.atom = self.deed.map(|deed| Value::String(deed.name().into())).unwrap_or(Value::Null);
        envelope.set_stamp_template(stamp);
        Ok(())
    }
}

pub(crate) fn execute_envelope(
    envelope: &mut AtomEnvelope,
    invocation: Option<&InvocationKey>,
    observe: impl FnMut() -> Result<Value, String>,
    compare: impl FnMut(&Value) -> Result<CompareOutcome, String>,
    acquire: impl FnOnce(&Value) -> Result<Value, String>,
    preimage: impl FnOnce(&Value, &Value) -> Result<Option<Value>, String>,
    act: impl FnOnce(ActionAuthorization, &InvocationKey, &Value, &Value, Option<&Value>) -> Result<Value, String>,
    rollback: impl FnOnce(&ActionAuthorization, &InvocationKey, &Value) -> Result<(), String>,
) -> Result<CompareOutcome, String> {
    execute_envelope_generic(envelope, invocation, observe, compare, acquire, preimage, act, rollback, JSON_PROJECTION)
        .map(|run| run.outcome())
        .map_err(|failure| failure.error.to_string())
}

/// Execute the same envelope with fresh, rollback-scoped action authority.
pub(crate) fn execute_envelope_owned_rollback(
    envelope: &mut AtomEnvelope,
    invocation: Option<&InvocationKey>,
    observe: impl FnMut() -> Result<Value, String>,
    compare: impl FnMut(&Value) -> Result<CompareOutcome, String>,
    acquire: impl FnOnce(&Value) -> Result<Value, String>,
    preimage: impl FnOnce(&Value, &Value) -> Result<Option<Value>, String>,
    act: impl FnOnce(ActionAuthorization, &InvocationKey, &Value, &Value, Option<&Value>) -> Result<Value, String>,
    rollback: impl FnOnce(&RollbackAuthority, &InvocationKey, &Value) -> Result<(), String>,
) -> Result<CompareOutcome, String> {
    execute_envelope(
        envelope, invocation, observe, compare, acquire, preimage, act,
        |_, key, image| rollback(&RollbackAuthority(()), key, image),
    )
}

/// Only an explicitly applied difference reaches acquisition or action authority.
/// Verification observes again but never acquires a second time.
pub(crate) fn execute_envelope_generic<O, A, P, M>(
    envelope: &mut AtomEnvelope,
    invocation: Option<&InvocationKey>,
    mut observe: impl FnMut() -> Result<O, String>,
    compare: impl FnMut(&O) -> Result<CompareOutcome, String>,
    acquire: impl FnOnce(&O) -> Result<A, String>,
    preimage: impl FnOnce(&O, &A) -> Result<Option<P>, String>,
    act: impl FnOnce(ActionAuthorization, &InvocationKey, &O, &A, Option<&P>) -> Result<M, String>,
    rollback: impl FnOnce(&ActionAuthorization, &InvocationKey, &P) -> Result<(), String>,
    projection: EnvelopeProjection<O, A, P, M>,
) -> Result<EnvelopeRun<O, M>, EnvelopeRunError<O>> {
    let result = execute_envelope_inner(
        envelope, invocation, |_| observe(), compare, acquire, preimage,
        |authority, key, observed, acquired, image| act(authority, key, observed, acquired, image).map_err(EnvelopeFailure::from),
        rollback, projection, require_current,
    );
    finalize_stage7_stamp(envelope, result.as_ref().ok().map(EnvelopeRun::outcome));
    result
}

fn require_current(outcome: CompareOutcome) -> Result<(), EnvelopeFailure> {
    if outcome == CompareOutcome::Current {
        Ok(())
    } else {
        Err(EnvelopeFailure::DidNotConverge(outcome))
    }
}

fn execute_envelope_inner<O, A, P, M, F: From<String> + std::fmt::Display>(
    envelope: &mut AtomEnvelope,
    invocation: Option<&InvocationKey>,
    mut observe: impl FnMut(Option<&M>) -> Result<O, String>,
    mut compare: impl FnMut(&O) -> Result<CompareOutcome, String>,
    acquire: impl FnOnce(&O) -> Result<A, String>,
    preimage: impl FnOnce(&O, &A) -> Result<Option<P>, String>,
    act: impl FnOnce(ActionAuthorization, &InvocationKey, &O, &A, Option<&P>) -> Result<M, F>,
    rollback: impl FnOnce(&ActionAuthorization, &InvocationKey, &P) -> Result<(), String>,
    projection: EnvelopeProjection<O, A, P, M>,
    accept_verification: impl FnOnce(CompareOutcome) -> Result<(), F>,
) -> Result<EnvelopeRun<O, M>, EnvelopeRunError<O, F>> {
    envelope.observed = Value::Null;
    envelope.diff = Value::Null;
    envelope.acquire = Value::Null;
    envelope.preimage = Value::Null;
    envelope.movement = Value::Null;
    let observation = observe(None).map_err(|error| EnvelopeRunError { observation: None, error: error.into() })?;
    envelope.observed = (projection.observed)(&observation);

    let execution = (|| -> Result<_, EnvelopeError<F>> {
        let mut outcome = compare(&observation)?;
        let apply = envelope.flags.get("apply").and_then(Value::as_bool).unwrap_or(false);
        if outcome == CompareOutcome::Different && !apply {
            outcome = CompareOutcome::Planned;
        }
        envelope.diff = json!(outcome);
        if outcome != CompareOutcome::Different {
            return Ok((outcome, None));
        }
        let key = invocation.ok_or_else(|| "envelope-apply-requires-invocation-key".to_string())?;
        let acquired = acquire(&observation)?;
        envelope.acquire = (projection.acquire)(&acquired);
        let before = preimage(&observation, &acquired)?;
        envelope.preimage = before.as_ref().map(projection.preimage).unwrap_or(Value::Null);
        crate::atoms::r#do::ritual::authorize_shadow()?;
        let rollback_authorization = ActionAuthorization(());
        let restore = || before.as_ref().map(|image| rollback(&rollback_authorization, key, image));
        let movement = match act(ActionAuthorization(()), key, &observation, &acquired, before.as_ref()) {
            Ok(movement) => movement,
            Err(error) => {
                let restored = restore();
                envelope.movement = json!({"action_error": error.to_string(), "rollback": rollback_projection(&restored)});
                return Err(EnvelopeError { failure: error, rollback_error: restored.and_then(Result::err) });
            }
        };
        envelope.movement = json!({"action": (projection.movement)(&movement)});
        let verified = (|| -> Result<_, String> {
            let after = observe(Some(&movement))?;
            let outcome = compare(&after)?;
            envelope.movement["observed_after"] = (projection.observed)(&after);
            envelope.movement["verification"] = json!(outcome);
            Ok((after, outcome))
        })();
        let verified = match verified {
            Ok((after, outcome)) => accept_verification(outcome).map(|()| after).map_err(|error| (error.to_string(), error)),
            Err(error) => Err((error.clone(), error.into())),
        };
        match verified {
            Ok(after) => Ok((outcome, Some((after, movement)))),
            Err((message, error)) => {
                let restored = restore();
                envelope.movement["verification_error"] = json!(message);
                envelope.movement["rollback"] = rollback_projection(&restored);
                Err(EnvelopeError { failure: error, rollback_error: restored.and_then(Result::err) })
            }
        }
    })();
    match execution {
        Ok((_, Some((after, movement)))) => Ok(EnvelopeRun::Moved { before: observation, after, movement }),
        Ok((outcome, None)) => Ok(EnvelopeRun::Still { observation, outcome }),
        Err(error) => Err(EnvelopeRunError { observation: Some(observation), error }),
    }
}

fn rollback_projection(restored: &Option<Result<(), String>>) -> Value {
    match restored {
        Some(Ok(())) => json!("restored"),
        Some(Err(error)) => json!({"error": error}),
        None => Value::Null,
    }
}

/// Execute a ceiling-gated envelope, retaining blocker reasons in the diff.
pub(crate) fn execute_envelope_with_ceiling(
    envelope: &mut AtomEnvelope,
    invocation: Option<&InvocationKey>,
    mut observe: impl FnMut() -> Result<Value, String>,
    mut compare_ceiling: impl FnMut(&serde_json::Value) -> (CeilingComparison, Option<String>),
    acquire: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value, String>,
    preimage: impl FnOnce(&serde_json::Value, &serde_json::Value) -> Result<Option<serde_json::Value>, String>,
    act: impl FnOnce(ActionAuthorization, CeilingAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value, &serde_json::Value, Option<&serde_json::Value>) -> Result<serde_json::Value, String>,
    rollback: impl FnOnce(&ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value) -> Result<(), String>,
) -> Result<crate::atoms::envelope::CompareOutcome, String> {
    let mut reason = None;
    let result = execute_envelope_inner(
        envelope, invocation, |_| observe(),
        |observed| {
            let (decision, blocker) = compare_ceiling(observed);
            let outcome = match decision {
                CeilingComparison::Empty => CompareOutcome::Current,
                CeilingComparison::DifferentAndWithinCeiling => CompareOutcome::Different,
                CeilingComparison::CeilingExceeded | CeilingComparison::Incomparable => {
                    reason = blocker;
                    CompareOutcome::Blocked
                }
            };
            Ok(outcome)
        },
        acquire, preimage,
        |authorization, key, observed, acquired, before| {
            act(authorization, CeilingAuthorization(()), key, observed, acquired, before).map_err(EnvelopeFailure::from)
        },
        rollback, JSON_PROJECTION, require_current,
    );
    if let Some(reason) = reason {
        envelope.diff = json!({"outcome": CompareOutcome::Blocked, "reason": reason});
    }
    finalize_stage7_stamp(envelope, result.as_ref().ok().map(EnvelopeRun::outcome));
    result.map(|run| run.outcome()).map_err(|failure| failure.error.to_string())
}

/// Execute a one-shot action while retaining observation and rollback errors.
pub(crate) fn execute_envelope_once(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    observe: impl FnMut() -> Result<serde_json::Value, String>,
    compare: impl FnMut(&serde_json::Value) -> Result<crate::atoms::envelope::CompareOutcome, String>,
    acquire: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value, String>,
    preimage: impl FnOnce(&serde_json::Value, &serde_json::Value) -> Result<Option<serde_json::Value>, String>,
    act: impl FnOnce(ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value, &serde_json::Value, Option<&serde_json::Value>) -> Result<serde_json::Value, String>,
    rollback: impl FnOnce(&ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value) -> Result<(), String>,
) -> Result<crate::atoms::envelope::CompareOutcome, String> {
    execute_envelope_once_typed(envelope, invocation, observe, compare, acquire, preimage, act, rollback)
        .map_err(|error| error.to_string())
}

pub(crate) fn execute_envelope_once_typed<Failure: From<String> + std::fmt::Display>(
    envelope: &mut AtomEnvelope,
    invocation: Option<&InvocationKey>,
    mut observe: impl FnMut() -> Result<Value, String>,
    compare: impl FnMut(&Value) -> Result<CompareOutcome, String>,
    acquire: impl FnOnce(&Value) -> Result<Value, String>,
    preimage: impl FnOnce(&Value, &Value) -> Result<Option<Value>, String>,
    act: impl FnOnce(ActionAuthorization, &InvocationKey, &Value, &Value, Option<&Value>) -> Result<Value, Failure>,
    rollback: impl FnOnce(&ActionAuthorization, &InvocationKey, &Value) -> Result<(), String>,
) -> Result<CompareOutcome, EnvelopeError<Failure>> {
    execute_envelope_once_generic(envelope, invocation, |_| observe(), compare, acquire, preimage, act, rollback, JSON_PROJECTION)
        .map(|run| run.outcome())
        .map_err(|failure| failure.error)
}

/// One-shot actions still record a second observation and comparison, but do not
/// require `Current`. The verifier receives the typed movement so an action that
/// already obtained its post-state can carry that evidence without another probe.
pub(crate) fn execute_envelope_once_generic<O, A, P, M, F: From<String> + std::fmt::Display>(
    envelope: &mut AtomEnvelope,
    invocation: Option<&InvocationKey>,
    observe: impl FnMut(Option<&M>) -> Result<O, String>,
    compare: impl FnMut(&O) -> Result<CompareOutcome, String>,
    acquire: impl FnOnce(&O) -> Result<A, String>,
    preimage: impl FnOnce(&O, &A) -> Result<Option<P>, String>,
    act: impl FnOnce(ActionAuthorization, &InvocationKey, &O, &A, Option<&P>) -> Result<M, F>,
    rollback: impl FnOnce(&ActionAuthorization, &InvocationKey, &P) -> Result<(), String>,
    projection: EnvelopeProjection<O, A, P, M>,
) -> Result<EnvelopeRun<O, M>, EnvelopeRunError<O, F>> {
    let result = execute_envelope_inner(
        envelope, invocation, observe, compare, acquire, preimage, act, rollback, projection, |_| Ok(()),
    );
    finalize_stage7_stamp(envelope, result.as_ref().ok().map(EnvelopeRun::outcome));
    result
}
