use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::r#do::InvocationKey;
use crate::atoms::CommandObservation;
use std::time::Duration;

pub(crate) enum UnitVerb {
    Start,
    Stop,
    Restart,
    TryRestart,
    Reload,
    Enable,
    Disable,
    EnableNow,
    DisableNow,
    Mask,
    DaemonReload,
}

impl UnitVerb {
    fn argv(&self) -> &'static [&'static str] {
        match self {
            Self::Start => &["start"],
            Self::Stop => &["stop"],
            Self::Restart => &["restart"],
            Self::TryRestart => &["try-restart"],
            Self::Reload => &["reload"],
            Self::Enable => &["enable"],
            Self::Disable => &["disable"],
            Self::EnableNow => &["enable", "--now"],
            Self::DisableNow => &["disable", "--now"],
            Self::Mask => &["mask"],
            Self::DaemonReload => &["daemon-reload"],
        }
    }

    fn targets_unit(&self) -> bool {
        !matches!(self, Self::DaemonReload)
    }
}

fn systemctl_program() -> String {
    "/usr/bin/systemctl".into()
}

pub(crate) fn restore_daemon_reload(
    invocation: InvocationKey,
    user: bool,
    target_user: Option<&str>,
) -> Result<(), String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press(
        "systemd-rollback-daemon-reload", serde_json::json!({"user": user, "target_user": target_user}), true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "systemd-rollback-daemon-reload", ""));
    let reloaded = std::cell::Cell::new(false);
    let outcome = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(&invocation),
        || Ok(serde_json::json!({"reloaded": reloaded.get()})),
        |observed| Ok(if observed["reloaded"].as_bool() == Some(true) { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let result = unit_change_scoped_inner(&authorization, *key, "", UnitVerb::DaemonReload, user, target_user, 30)?;
            if !result.ok {
                return Err(format!("systemd-rollback-daemon-reload-failed: {}", result.stderr.trim()));
            }
            reloaded.set(true);
            Ok(serde_json::Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    if outcome != CompareOutcome::Different {
        return Err(format!("systemd-rollback-daemon-reload-not-executed: {outcome:?}"));
    }
    Ok(())
}

pub(crate) fn restore_service_state(
    invocation: InvocationKey,
    state_before: &crate::atoms::ask::change_unit::ServiceStateSnapshot,
    restart: bool,
    reloaded: bool,
) -> Result<(), String> {
    use crate::atoms::ask::change_unit::ServiceStateSnapshot;
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "systemd-state-restore", serde_json::json!({"unit": state_before.name}), true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "systemd-state-restore", ""));
    let restarted = std::cell::Cell::new(false);
    let result = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(&invocation),
        || {
            let observed = crate::atoms::ask::change_unit::snapshot_service_state(
                &state_before.name,
                state_before.user,
                state_before.target_user.as_deref(),
            )?;
            serde_json::to_value(observed).map_err(|error| error.to_string())
        },
        |observed| {
            // A fresh observation may differ from the scope's planning read.
            // Do not turn an independent restore into a start on a stale cache.
            if !reloaded && (restart || observed["needs_reload"].as_bool() == Some(true)
                || (state_before.active && observed["active"].as_bool() != Some(true)))
            {
                return Err("systemd-state-restore-reload-required".into());
            }
            Ok(if observed["enabled"].as_bool() == Some(state_before.enabled)
                && observed["active"].as_bool() == Some(state_before.active)
                && (!restart || restarted.get())
            {
                crate::atoms::envelope::CompareOutcome::Current
            } else {
                crate::atoms::envelope::CompareOutcome::Different
            })
        },
        |_| Ok(serde_json::Value::Null),
        |_, _| Ok(None),
        |authorization, invocation, observed, _, _| {
            let authorization = &authorization;
            let target_user = state_before.target_user.as_deref();
            if observed["enabled"].as_bool() != Some(state_before.enabled) {
                let verb = if state_before.enabled {
                    UnitVerb::Enable
                } else {
                    UnitVerb::Disable
                };
                let enabled = unit_change_scoped_inner(
                    authorization,
                    *invocation,
                    &state_before.name,
                    verb,
                    state_before.user,
                    target_user,
                    30,
                )?;
                if !enabled.ok {
                    return Err(format!(
                        "systemd-state-restore-enabled-failed-{}",
                        state_before.name
                    ));
                }
                let readback = crate::atoms::ask::change_unit::snapshot_service_state(
                    &state_before.name,
                    state_before.user,
                    target_user,
                )?;
                if readback.enabled != state_before.enabled {
                    return Err(format!(
                        "systemd-state-restore-readback-mismatch-{}-enabled",
                        state_before.name
                    ));
                }
            }
            if restart || observed["active"].as_bool() != Some(state_before.active) {
                let verb = if restart {
                    UnitVerb::Restart
                } else if state_before.active {
                    UnitVerb::Start
                } else {
                    UnitVerb::Stop
                };
                let active = unit_change_scoped_inner(
                    authorization,
                    *invocation,
                    &state_before.name,
                    verb,
                    state_before.user,
                    target_user,
                    30,
                )?;
                if !active.ok {
                    return Err(format!(
                        "systemd-state-restore-active-failed-{}",
                        state_before.name
                    ));
                }
                let readback = crate::atoms::ask::change_unit::snapshot_service_state(
                    &state_before.name,
                    state_before.user,
                    target_user,
                )?;
                if readback.active != state_before.active {
                    return Err(format!(
                        "systemd-state-restore-readback-mismatch-{}-active",
                        state_before.name
                    ));
                }
                if restart {
                    let before: ServiceStateSnapshot = serde_json::from_value(observed.clone())
                        .map_err(|error| error.to_string())?;
                    let had_process = before.main_pid.unwrap_or(0) != 0
                        || before.exec_main_start_timestamp_monotonic.unwrap_or(0) != 0;
                    if had_process && !readback.process_changed_from(&before) {
                        return Err(format!("systemd-state-restore-restart-not-observed-{}", state_before.name));
                    }
                    restarted.set(true);
                }
            }
            Ok(serde_json::Value::Null)
        },
        |_, _, _| Ok(()),
    );
    result?;
    let final_state = crate::atoms::ask::change_unit::snapshot_service_state(
        &state_before.name,
        state_before.user,
        state_before.target_user.as_deref(),
    )?;
    if final_state.enabled != state_before.enabled || final_state.active != state_before.active
        || (restart && !restarted.get())
    {
        return Err(format!(
            "systemd-state-restore-final-mismatch-{}",
            state_before.name
        ));
    }
    Ok(())
}

pub(crate) fn unit_restart_account(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    unit: &str,
    user: &str,
    timeout_secs: u64,
) -> Result<CommandObservation, String> {
    // try-restart never starts an inactive or missing unit if it disappears
    // between the process-identity check and the action.
    let args = crate::atoms::ask::account_systemctl_args(user, &["try-restart".into(), unit.into()])?;
    super::run_command::command_with_timeout(&authorization, invocation, "/usr/bin/setpriv", &args, Duration::from_secs(timeout_secs))
}

pub(crate) fn unit_change_scoped(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    unit: &str,
    verb: UnitVerb,
    user: bool,
    target_user: Option<&str>,
    timeout_secs: u64,
) -> Result<CommandObservation, String> {
    unit_change_scoped_inner(&authorization, invocation, unit, verb, user, target_user, timeout_secs)
}

fn unit_change_scoped_inner(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    unit: &str,
    verb: UnitVerb,
    user: bool,
    target_user: Option<&str>,
    timeout_secs: u64,
) -> Result<CommandObservation, String> {
    let program = systemctl_program();
    let mut args = Vec::new();
    if user {
        args.push("--user".into());
        if let Some(target) = target_user.filter(|v| !v.trim().is_empty()) {
            args.push(format!("--machine={target}@.host"));
        }
    }
    args.extend(verb.argv().iter().map(|arg| (*arg).to_owned()));
    if verb.targets_unit() {
        args.push(unit.to_owned());
    }
    super::run_command::command_with_timeout(
        authorization,
        invocation,
        &program,
        &args,
        Duration::from_secs(timeout_secs),
    )
}
