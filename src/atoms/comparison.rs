//! Comparison is the kernel gate between cheap observation and costly action.
//!
//! The only constructors for `ActionAuthorization` and
//! `QuiescenceAuthorization` are private to this module.
//! Consequently an executor that uses `execute` has no action capability on an
//! empty comparison: the action closure is not invoked and cannot receive the
//! authorization value.
//! A Churning comparison cannot receive `QuiescenceAuthorization`; only the
//! real Settled branch mints it.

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

/// Ceiling variant with an optional post-action observation and ordered failure receipt.
pub(crate) fn execute_with_ceiling_failure_receipt<Observed, Movement, Error>(
    operation: &str,
    mut observe: impl FnMut() -> Result<Observed, Error>,
    mut compare: impl FnMut(&Observed) -> CeilingComparison,
    act: impl FnOnce(ActionAuthorization, CeilingAuthorization, &Observed) -> Result<Movement, Error>,
    require_convergence: bool,
    write_failure_receipt: impl FnOnce(&Observed, &Movement, &Observed) -> Result<(), Error>,
) -> Result<CeilingComparisonRun<Observed, Movement>, Error>
where Error: From<String> {
    let before = observe()?;
    let comparison = compare(&before);
    if !matches!(comparison, CeilingComparison::DifferentAndWithinCeiling) {
        return Ok(CeilingComparisonRun::Current { observation: before, comparison });
    }
    crate::atoms::r#do::ritual::authorize_shadow().map_err(Error::from)?;
    let movement = act(ActionAuthorization(()), CeilingAuthorization(()), &before)?;
    if !require_convergence {
        return Ok(CeilingComparisonRun::Moved { observation: before, comparison, movement });
    }
    let after = observe()?;
    if !matches!(compare(&after), CeilingComparison::Empty) {
        write_failure_receipt(&before, &movement, &after)?;
        return Err(format!("{operation}-ceiling-act-did-not-converge").into());
    }
    Ok(CeilingComparisonRun::Moved { observation: after, comparison: CeilingComparison::Empty, movement })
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

/// Runs Observe -> Compare -> Act-if-different.  `act` is structurally absent
/// from the empty branch: it can run only when this executor constructs the
/// private `ActionAuthorization` after a nonempty comparison.
pub(crate) fn execute<Observed, Movement, Error>(
    operation: &str,
    observe: impl FnMut() -> Result<Observed, Error>,
    compare: impl FnMut(&Observed) -> DiffDecision,
    act: impl FnOnce(ActionAuthorization, &Observed) -> Result<Movement, Error>,
) -> Result<ComparisonRun<Observed, Movement>, Error>
where
    Error: From<String>,
{
    execute_with_failure_receipt(
        operation,
        observe,
        compare,
        act,
        |_before, _movement, _after| Ok(()),
    )
}

/// Runs one bounded plan command after a real comparison. This is for
/// planners whose dry-run action is intentionally non-converging: the action
/// still receives authorization only when the observed state differs.
pub(crate) fn execute_once<Observed, Movement, Error>(
    _operation: &str,
    mut observe: impl FnMut() -> Result<Observed, Error>,
    mut compare: impl FnMut(&Observed) -> DiffDecision,
    act: impl FnOnce(ActionAuthorization, &Observed) -> Result<Movement, Error>,
) -> Result<ComparisonRun<Observed, Movement>, Error>
where
    Error: From<String>,
{
    let observation = observe()?;
    match compare(&observation) {
        DiffDecision::Empty => Ok(ComparisonRun::Current {
            observation,
            decision: DiffDecision::Empty,
        }),
        DiffDecision::Different => {
            crate::atoms::r#do::ritual::authorize_shadow().map_err(Error::from)?;
            Ok(ComparisonRun::Moved {
                movement: act(ActionAuthorization(()), &observation)?,
                observation,
                decision: DiffDecision::Different,
            })
        },
    }
}

/// Runs the comparison and gives the owner one last chance to persist the
/// complete guard receipt before a persistent post-act mismatch is returned.
pub(crate) fn execute_with_failure_receipt<Observed, Movement, Error>(
    operation: &str,
    mut observe: impl FnMut() -> Result<Observed, Error>,
    mut compare: impl FnMut(&Observed) -> DiffDecision,
    act: impl FnOnce(ActionAuthorization, &Observed) -> Result<Movement, Error>,
    write_failure_receipt: impl FnOnce(&Observed, &Movement, &Observed) -> Result<(), Error>,
) -> Result<ComparisonRun<Observed, Movement>, Error>
where
    Error: From<String>,
{
    let observed_before = observe()?;
    match compare(&observed_before) {
        DiffDecision::Empty => Ok(ComparisonRun::Current {
            observation: observed_before,
            decision: DiffDecision::Empty,
        }),
        DiffDecision::Different => {
            crate::atoms::r#do::ritual::authorize_shadow().map_err(Error::from)?;
            let movement = act(ActionAuthorization(()), &observed_before)?;
            let observed_after = observe()?;
            if compare(&observed_after) == DiffDecision::Different {
                write_failure_receipt(&observed_before, &movement, &observed_after)?;
                return Err(format!("{operation}-act-did-not-converge").into());
            }
            Ok(ComparisonRun::Moved {
                observation: observed_after,
                decision: DiffDecision::Different,
                movement,
            })
        }
    }
}
pub(crate) fn execute_mode<Observed, Movement, Error>(
    operation: &str,
    mut observe: impl FnMut() -> Result<Observed, Error>,
    mut compare: impl FnMut(&Observed) -> DiffDecision,
    act: impl FnOnce(ActionAuthorization, &Observed) -> Result<Movement, Error>,
    require_convergence: bool,
) -> Result<ComparisonRun<Observed, Movement>, Error>
where
    Error: From<String>,
{
    let observed_before = observe()?;
    match compare(&observed_before) {
        DiffDecision::Empty => Ok(ComparisonRun::Current {
            observation: observed_before,
            decision: DiffDecision::Empty,
        }),
        DiffDecision::Different => {
            crate::atoms::r#do::ritual::authorize_shadow().map_err(Error::from)?;
            let movement = act(ActionAuthorization(()), &observed_before)?;
            if !require_convergence {
                return Ok(ComparisonRun::Moved {
                    observation: observed_before,
                    decision: DiffDecision::Different,
                    movement,
                });
            }
            let observed_after = observe()?;
            if compare(&observed_after) == DiffDecision::Different {
                return Err(format!("{operation}-act-did-not-converge").into());
            }
            Ok(ComparisonRun::Moved {
                observation: observed_after,
                decision: DiffDecision::Different,
                movement,
            })
        }
    }
}

fn finalize_stage7_stamp(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    result: &Result<crate::atoms::envelope::CompareOutcome, String>,
) {
    use serde_json::{json, Value};
    let mut stamp = envelope.stamp_template.take().unwrap_or_default();
    if stamp.module.is_null() { stamp.module = envelope.routine.get("module").cloned().unwrap_or(Value::Null); }
    if stamp.step.is_null() { stamp.step = envelope.routine.get("step").cloned().unwrap_or(Value::Null); }
    if stamp.at.is_null() { stamp.at = crate::module_dispatch::execution_stamp("", "", "", "", "", "").at; }
    stamp.disposition = match result { Ok(outcome) => json!(outcome), Err(_) => Value::String("Blocked".into()) };
    envelope.record_stamp(stamp.clone());
    crate::receipts::record_atom_stamp(stamp);
}

/// The preparatory envelope path. Only a different, explicitly applied input
/// reaches acquisition and the two action capabilities. Verification observes
/// again, but never calls acquisition a second time.
#[allow(dead_code)]
pub(crate) fn execute_envelope(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    observe: impl FnMut() -> Result<serde_json::Value, String>,
    compare: impl FnMut(&serde_json::Value) -> Result<crate::atoms::envelope::CompareOutcome, String>,
    acquire: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value, String>,
    preimage: impl FnOnce(&serde_json::Value, &serde_json::Value) -> Result<Option<serde_json::Value>, String>,
    act: impl FnOnce(ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value, &serde_json::Value, Option<&serde_json::Value>) -> Result<serde_json::Value, String>,
    rollback: impl FnOnce(&ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value) -> Result<(), String>,
) -> Result<crate::atoms::envelope::CompareOutcome, String> {
    let result = execute_envelope_inner(envelope, invocation, observe, compare, acquire, preimage, act, rollback);
    finalize_stage7_stamp(envelope, &result);
    result
}

/// Execute the same envelope with fresh, rollback-scoped action authority.
#[allow(dead_code)]
pub(crate) fn execute_envelope_owned_rollback(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    observe: impl FnMut() -> Result<serde_json::Value, String>,
    compare: impl FnMut(&serde_json::Value) -> Result<crate::atoms::envelope::CompareOutcome, String>,
    acquire: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value, String>,
    preimage: impl FnOnce(&serde_json::Value, &serde_json::Value) -> Result<Option<serde_json::Value>, String>,
    act: impl FnOnce(ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value, &serde_json::Value, Option<&serde_json::Value>) -> Result<serde_json::Value, String>,
    rollback: impl FnOnce(&RollbackAuthority, &crate::atoms::r#do::InvocationKey, &serde_json::Value) -> Result<(), String>,
) -> Result<crate::atoms::envelope::CompareOutcome, String> {
    let result = execute_envelope_inner(
        envelope, invocation, observe, compare, acquire, preimage, act,
        |_, key, image| rollback(&RollbackAuthority(()), key, image),
    );
    finalize_stage7_stamp(envelope, &result);
    result
}

fn execute_envelope_inner(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mut observe: impl FnMut() -> Result<serde_json::Value, String>,
    mut compare: impl FnMut(&serde_json::Value) -> Result<crate::atoms::envelope::CompareOutcome, String>,
    acquire: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value, String>,
    preimage: impl FnOnce(&serde_json::Value, &serde_json::Value) -> Result<Option<serde_json::Value>, String>,
    act: impl FnOnce(ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value, &serde_json::Value, Option<&serde_json::Value>) -> Result<serde_json::Value, String>,
    rollback: impl FnOnce(&ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value) -> Result<(), String>,
) -> Result<crate::atoms::envelope::CompareOutcome, String> {
    use crate::atoms::envelope::CompareOutcome;
    use serde_json::{json, Value};

    envelope.observed = Value::Null;
    envelope.diff = Value::Null;
    envelope.acquire = Value::Null;
    envelope.preimage = Value::Null;
    envelope.movement = Value::Null;
    envelope.observed = observe()?;
    let mut outcome = compare(&envelope.observed)?;
    let apply = envelope.flags.get("apply").and_then(Value::as_bool).unwrap_or(false);
    if outcome == CompareOutcome::Different && !apply {
        outcome = CompareOutcome::Planned;
    }
    envelope.diff = json!(outcome);
    if outcome != CompareOutcome::Different {
        return Ok(outcome);
    }
    let invocation = invocation.ok_or_else(|| "envelope-apply-requires-invocation-key".to_string())?;
    envelope.acquire = acquire(&envelope.observed)?;
    let before = preimage(&envelope.observed, &envelope.acquire)?;
    envelope.preimage = before.clone().unwrap_or(Value::Null);
    crate::atoms::r#do::ritual::authorize_shadow()?;
    let rollback_authorization = ActionAuthorization(());
    let movement = match act(ActionAuthorization(()), invocation, &envelope.observed, &envelope.acquire, before.as_ref()) {
        Ok(movement) => movement,
        Err(error) => {
            let restored = before.as_ref().map(|image| rollback(&rollback_authorization, invocation, image));
            envelope.movement = json!({"action_error": error, "rollback": match &restored {
                Some(Ok(())) => json!("restored"),
                Some(Err(e)) => json!({"error": e}),
                None => Value::Null,
            }});
            return Err(match restored {
                Some(Err(e)) => format!("{error}; rollback-failed: {e}"),
                _ => error,
            });
        }
    };
    envelope.movement = json!({"action": movement});
    let verification = observe().and_then(|after| {
        let result = compare(&after)?;
        envelope.movement = json!({"action": movement, "observed_after": after, "verification": result});
        if result == CompareOutcome::Current {
            Ok(())
        } else {
            Err(format!("envelope-act-did-not-converge: {result:?}"))
        }
    });
    if let Err(error) = verification {
        let restored = match before.as_ref() {
            Some(image) => Some(rollback(&rollback_authorization, invocation, image)),
            None => None,
        };
        let rollback_error = restored.as_ref().and_then(|r| r.as_ref().err()).cloned();
        envelope.movement["verification_error"] = json!(error);
        envelope.movement["rollback"] = match restored {
            Some(Ok(())) => json!("restored"),
            Some(Err(ref e)) => json!({"error": e}),
            None => Value::Null,
        };
        return Err(match rollback_error {
            Some(rollback_error) => format!("{error}; rollback-failed: {rollback_error}"),
            None => error,
        });
    }
    Ok(outcome)
}

/// Execute a ceiling-gated envelope, retaining blocker reasons in the diff.
#[allow(dead_code)]
pub(crate) fn execute_envelope_with_ceiling(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    observe: impl FnMut() -> Result<serde_json::Value, String>,
    mut compare_ceiling: impl FnMut(&serde_json::Value) -> (CeilingComparison, Option<String>),
    acquire: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value, String>,
    preimage: impl FnOnce(&serde_json::Value, &serde_json::Value) -> Result<Option<serde_json::Value>, String>,
    act: impl FnOnce(ActionAuthorization, CeilingAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value, &serde_json::Value, Option<&serde_json::Value>) -> Result<serde_json::Value, String>,
    rollback: impl FnOnce(&ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value) -> Result<(), String>,
) -> Result<crate::atoms::envelope::CompareOutcome, String> {
    use crate::atoms::envelope::CompareOutcome;
    use std::cell::RefCell;

    let reason = RefCell::new(None);
    let result = execute_envelope_inner(
        envelope, invocation, observe,
        |observed| {
            let (decision, blocker) = compare_ceiling(observed);
            let outcome = match decision {
                CeilingComparison::Empty => CompareOutcome::Current,
                CeilingComparison::DifferentAndWithinCeiling => CompareOutcome::Different,
                CeilingComparison::CeilingExceeded | CeilingComparison::Incomparable => {
                    *reason.borrow_mut() = blocker;
                    CompareOutcome::Blocked
                }
            };
            Ok(outcome)
        },
        acquire, preimage,
        |authorization, key, observed, acquired, before| {
            act(authorization, CeilingAuthorization(()), key, observed, acquired, before)
        },
        rollback,
    );
    if let Some(reason) = reason.into_inner() {
        envelope.diff = serde_json::json!({"outcome": CompareOutcome::Blocked, "reason": reason});
    }
    finalize_stage7_stamp(envelope, &result);
    result
}

/// Execute a one-shot action while retaining observation and rollback errors.
#[allow(dead_code)]
pub(crate) fn execute_envelope_once(
    envelope: &mut crate::atoms::envelope::AtomEnvelope,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    mut observe: impl FnMut() -> Result<serde_json::Value, String>,
    mut compare: impl FnMut(&serde_json::Value) -> Result<crate::atoms::envelope::CompareOutcome, String>,
    acquire: impl FnOnce(&serde_json::Value) -> Result<serde_json::Value, String>,
    preimage: impl FnOnce(&serde_json::Value, &serde_json::Value) -> Result<Option<serde_json::Value>, String>,
    act: impl FnOnce(ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value, &serde_json::Value, Option<&serde_json::Value>) -> Result<serde_json::Value, String>,
    rollback: impl FnOnce(&ActionAuthorization, &crate::atoms::r#do::InvocationKey, &serde_json::Value) -> Result<(), String>,
) -> Result<crate::atoms::envelope::CompareOutcome, String> {
    use crate::atoms::envelope::CompareOutcome;
    use serde_json::{json, Value};

    let result = (|| {
    envelope.observed = Value::Null;
    envelope.diff = Value::Null;
    envelope.acquire = Value::Null;
    envelope.preimage = Value::Null;
    envelope.movement = Value::Null;
    envelope.observed = observe()?;
    let mut outcome = compare(&envelope.observed)?;
    let apply = envelope.flags.get("apply").and_then(Value::as_bool).unwrap_or(false);
    if outcome == CompareOutcome::Different && !apply {
        outcome = CompareOutcome::Planned;
    }
    envelope.diff = json!(outcome);
    if outcome != CompareOutcome::Different {
        return Ok(outcome);
    }
    let invocation = invocation.ok_or_else(|| "envelope-apply-requires-invocation-key".to_string())?;
    envelope.acquire = acquire(&envelope.observed)?;
    let before = preimage(&envelope.observed, &envelope.acquire)?;
    envelope.preimage = before.clone().unwrap_or(Value::Null);
    crate::atoms::r#do::ritual::authorize_shadow()?;
    let rollback_authorization = ActionAuthorization(());
    let movement = match act(ActionAuthorization(()), invocation, &envelope.observed, &envelope.acquire, before.as_ref()) {
        Ok(movement) => movement,
        Err(error) => {
            let restored = before.as_ref().map(|image| rollback(&rollback_authorization, invocation, image));
            envelope.movement = json!({"action_error": error, "rollback": match &restored {
                Some(Ok(())) => json!("restored"),
                Some(Err(e)) => json!({"error": e}),
                None => Value::Null,
            }});
            return Err(match restored {
                Some(Err(e)) => format!("{error}; rollback-failed: {e}"),
                _ => error,
            });
        }
    };
    envelope.movement = json!({"action": movement});
    let verification = observe().and_then(|after| {
        let result = compare(&after)?;
        envelope.movement = json!({"action": movement, "observed_after": after, "verification": result});
        Ok(())
    });
    if let Err(error) = verification {
        let restored = match before.as_ref() {
            Some(image) => Some(rollback(&rollback_authorization, invocation, image)),
            None => None,
        };
        let rollback_error = restored.as_ref().and_then(|r| r.as_ref().err()).cloned();
        envelope.movement["verification_error"] = json!(error);
        envelope.movement["rollback"] = match restored {
            Some(Ok(())) => json!("restored"),
            Some(Err(ref e)) => json!({"error": e}),
            None => Value::Null,
        };
        return Err(match rollback_error {
            Some(rollback_error) => format!("{error}; rollback-failed: {rollback_error}"),
            None => error,
        });
    }
    Ok(outcome)
    })();
    finalize_stage7_stamp(envelope, &result);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_comparison_never_invokes_action() {
        let observed = execute(
            "unit",
            || Ok::<_, String>("synthetic-observed-state"),
            |_| DiffDecision::Empty,
            |_, _| -> Result<(), String> { panic!("empty comparison must not authorize action") },
        )
        .expect("empty comparison");
        assert_eq!(observed.decision(), DiffDecision::Empty);
        assert_eq!(observed.observation(), &"synthetic-observed-state");
    }

    #[test]
    fn different_comparison_authorizes_exactly_one_action() {
        let actions = std::cell::Cell::new(0);
        let result = execute_once(
            "unit",
            || Ok::<_, String>(7_u8),
            |_| DiffDecision::Different,
            |_, value| {
                actions.set(actions.get() + 1);
                assert_eq!(*value, 7);
                Ok::<_, String>("planned")
            },
        )
        .expect("different comparison");
        assert_eq!(actions.get(), 1);
        assert_eq!(result.decision(), DiffDecision::Different);
    }

}
