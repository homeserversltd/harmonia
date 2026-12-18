use crate::{CmdResult, OperationOutcome};

/// One bounded systemctl command within the caller's existing envelope.
pub(crate) fn internal_schedule_systemctl(
    authorization: &crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    args: &[&str],
) -> Result<crate::atoms::CommandObservation, String> {
    match args {
        ["daemon-reload"] | ["--no-reload", "enable", _] | ["--no-reload", "disable", "--now", _] => {},
        _ => return Err("harmonia-timer-systemctl-operation-invalid".into()),
    }
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    crate::atoms::r#do::run_command::command_with_timeout(
        authorization, invocation, "/usr/bin/systemctl", &args, std::time::Duration::from_secs(30),
    )
}

pub(crate) fn internal_schedule_daemon_reload(a: &crate::atoms::comparison::ActionAuthorization, k: crate::atoms::r#do::InvocationKey) -> Result<crate::atoms::CommandObservation, String> {
    internal_schedule_systemctl(a, k, &["daemon-reload"])
}
pub(crate) fn internal_schedule_enable(a: &crate::atoms::comparison::ActionAuthorization, k: crate::atoms::r#do::InvocationKey, unit: &str) -> Result<crate::atoms::CommandObservation, String> {
    internal_schedule_systemctl(a, k, &["--no-reload", "enable", unit])
}
pub(crate) fn internal_schedule_disable(a: &crate::atoms::comparison::ActionAuthorization, k: crate::atoms::r#do::InvocationKey, unit: &str) -> Result<crate::atoms::CommandObservation, String> {
    internal_schedule_systemctl(a, k, &["--no-reload", "disable", "--now", unit])
}
use crate::atoms::ask::change_unit;
use crate::atoms::comparison;
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use crate::atoms::r#do::{change_unit::UnitVerb, InvocationKey};
use serde::Serialize;
use crate::atoms::ask::change_unit::show_properties;
use crate::atoms::attest::change_unit::write_show_assert_receipt;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) use crate::atoms::systemd::{
    execute_validated_step, run_action, run_release_account_restart, run_permutation_with_material_gate, validate_candidate_units,
};

#[derive(Clone, Serialize)]
pub(crate) struct UnitState {
    pub(crate) enabled: bool,
    pub(crate) active: bool,
}

pub(crate) fn observe_unit(unit: &str) -> Result<UnitState, String> {
    let expected = BTreeMap::from([
        ("LoadState".into(), Value::Null),
        ("ActiveState".into(), Value::Null),
        ("UnitFileState".into(), Value::Null),
    ]);
    let (command, properties) = change_unit::show_properties(unit, &expected);
    let load = properties.get("LoadState").map(String::as_str);
    if load == Some("not-found") {
        return Ok(UnitState {
            enabled: false,
            active: false,
        });
    }
    if !command.ok || load != Some("loaded") {
        return Err(format!("model-slots-unit-observation-failed:{unit}"));
    }
    let active = properties.get("ActiveState").map(String::as_str);
    let enabled = properties.get("UnitFileState").map(String::as_str);
    if !matches!(active, Some("active" | "inactive" | "failed"))
        || !matches!(enabled, Some("enabled" | "disabled"))
    {
        return Err(format!("model-slots-unit-state-unsettled:{unit}"));
    }
    Ok(UnitState {
        enabled: enabled == Some("enabled"),
        active: active == Some("active"),
    })
}

pub(crate) fn run_unit_action_enveloped(invocation: &InvocationKey, unit: &str, action: &str, timeout_secs: u64) -> Result<(bool, Option<Value>), String> {
    let mut envelope = AtomEnvelope::for_active_press("model-slot-unit", serde_json::json!({"unit": unit, "action": action}), true);
    let after_state: std::cell::RefCell<Option<Value>> = std::cell::RefCell::new(None);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "model-slot-unit", ""));
    let moved = comparison::execute_envelope_once(
        &mut envelope, Some(invocation),
        || {
            if let Some(value) = after_state.borrow().as_ref() { return Ok(value.clone()); }
            serde_json::to_value(observe_unit(unit)?).map_err(|error| error.to_string())
        },
        |state| {
            let different = match action {
                "enable" => state["enabled"].as_bool() == Some(false),
                "disable" => state["enabled"].as_bool() == Some(true),
                "start" => state["active"].as_bool() == Some(false),
                "stop" | "restart" => state["active"].as_bool() == Some(true),
                _ => false,
            };
            Ok(if different {
                CompareOutcome::Different
            } else {
                CompareOutcome::Current
            })
        },
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let verb = match action {
                "enable" => UnitVerb::Enable,
                "disable" => UnitVerb::Disable,
                "start" => UnitVerb::Start,
                "stop" => UnitVerb::Stop,
                "restart" => UnitVerb::Restart,
                _ => return Err("model-slots-action-invalid".to_string()),
            };
            let result = crate::atoms::r#do::change_unit::unit_change_scoped(
                authorization,
                *key,
                unit,
                verb,
                false,
                None,
                timeout_secs,
            )?;
            if !result.ok {
                return Err(format!("model-slots-{action}-failed:{unit}"));
            }
            let after = observe_unit(unit)?;
            let current = match action {
                "enable" => after.enabled,
                "disable" => !after.enabled,
                "start" | "restart" => after.active,
                "stop" => !after.active,
                _ => false,
            };
            if !current {
                return Err(format!("model-slots-{action}-readback-failed:{unit}"));
            }
            *after_state.borrow_mut() = Some(serde_json::to_value(after).map_err(|error| error.to_string())?);
            Ok(serde_json::json!(true))
        },
        |_, _, _| Ok(()),
    );
    let changed = moved? == CompareOutcome::Different;
    Ok((changed, after_state.into_inner()))
}

pub(crate) fn run_daemon_reload_enveloped(invocation: &InvocationKey, timeout_secs: u64) -> Result<(), String> {
    let reloaded = std::cell::Cell::new(false);
    let mut envelope = AtomEnvelope::for_active_press("model-slots-daemon-reload", serde_json::json!({"unit": ""}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "model-slots-daemon-reload", ""));
    let result = comparison::execute_envelope_once(
        &mut envelope, Some(invocation),
        || Ok(serde_json::json!(!reloaded.get())),
        |moved| {
            Ok(if moved.as_bool() == Some(true) {
                CompareOutcome::Different
            } else {
                CompareOutcome::Current
            })
        },
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let result = crate::atoms::r#do::change_unit::unit_change_scoped(
                authorization,
                *key,
                "",
                UnitVerb::DaemonReload,
                false,
                None,
                timeout_secs,
            )?;
            if result.ok {
                reloaded.set(true);
                Ok(Value::Null)
            } else {
                Err("model-slots-daemon-reload-failed".into())
            }
        }, |_, _, _| Ok(()),
    );
    result?;
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn internal_reload_unit_enveloped(
    key: Option<&InvocationKey>, unit: &str, timeout_secs: u64,
) -> Result<crate::atoms::CommandObservation, String> {
    let mut envelope = AtomEnvelope::for_active_press("internal-reload-unit", serde_json::json!({"unit": unit}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "internal-reload-unit", "",
    ));
    let mut result = None;
    let outcome = comparison::execute_envelope_once(
        &mut envelope, key,
        || serde_json::to_value(change_unit::systemctl("is-active-probe", unit, false, None, timeout_secs)).map_err(|e| e.to_string()),
        |_| Ok(CompareOutcome::Different), |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, invocation, _, _, _| {
            let observation = crate::atoms::r#do::change_unit::unit_change_scoped(
                authorization, *invocation, unit, UnitVerb::Reload, false, None, timeout_secs,
            )?;
            let value = serde_json::to_value(&observation).map_err(|e| e.to_string())?;
            result = Some(observation);
            Ok(value)
        },
        |_, _, _| Ok(()),
    )?;
    match outcome {
        CompareOutcome::Different => result.ok_or_else(|| "internal-reload-unit-not-executed".to_string()),
        other => Err(format!("internal-reload-unit-unexpected-outcome:{other:?}")),
    }
}

/// Observe systemd unit properties and assert exact key/value equality.
/// This permutation never mutates systemd, even during apply runs.
fn show_value_matches(key: &str, wanted: &str, actual: &str) -> bool {
    actual == wanted || ((key == "User" || key == "Group") && wanted == "root" && actual.is_empty())
}

pub(crate) fn show_assert(
    receipt_dir: &Path,
    name: &str,
    service: &str,
    expected: &BTreeMap<String, Value>,
) -> Result<OperationOutcome, String> {
    let (command, observed) = show_properties(service, expected);
    let first_divergent = expected.iter().find_map(|(key, wanted)| {
        let wanted = wanted.as_str().map(str::to_owned).unwrap_or_else(|| wanted.to_string());
        match observed.get(key) {
            Some(actual) if show_value_matches(key, &wanted, actual) => None,
            Some(actual) => Some(format!("{key}: expected={wanted} observed={actual}")),
            None => Some(format!("{key}: expected={wanted} observed=<missing>")),
        }
    });
    let ok = command.ok && first_divergent.is_none();
    let message = if !command.ok {
        format!("systemctl show failed for {service} (code={:?}): {}", command.code,
            if command.stderr.is_empty() { &command.stdout } else { &command.stderr })
    } else {
        first_divergent.clone().unwrap_or_else(|| format!("systemd show-assert {service}"))
    };
    write_show_assert_receipt(receipt_dir, name, service, expected, &observed, &command, first_divergent)?;
    Ok(OperationOutcome {
        ok,
        changed: false,
        skipped: false,
        message,
        command: Some(CmdResult { ok, ..command }),
    })
}

#[cfg(test)]
mod tests {
    use super::show_value_matches;

    #[test]
    fn empty_user_and_group_values_match_root() {
        assert!(show_value_matches("User", "root", ""));
        assert!(show_value_matches("Group", "root", ""));
    }

    #[test]
    fn non_root_user_value_does_not_match_root() {
        assert!(!show_value_matches("User", "root", "daemon"));
    }

    #[test]
    fn empty_unset_non_root_property_does_not_match() {
        assert!(!show_value_matches("Description", "expected", ""));
    }
}
