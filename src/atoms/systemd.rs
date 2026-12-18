use super::comparison::{self, DiffDecision};
use crate::atoms::ask::change_unit;
use crate::atoms::attest::change_unit as attest_change_unit;
use crate::{CmdResult, OperationOutcome};
use serde_json::json;
use std::cell::Cell;
use std::path::Path;

// Package expressions are exact Debian/Arch names or anchored POSIX EREs.
fn package_expression(expression: &str, name: Option<&str>) -> Result<bool, String> {
    if !expression.is_empty() && expression.bytes().all(|c| c.is_ascii_lowercase()
        || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.')) {
        return Ok(name == Some(expression));
    }
    if !expression.starts_with('^') || !expression.ends_with('$')
        || expression.as_bytes()[..expression.len()-1].iter().rev().take_while(|c| **c == b'\\').count() % 2 != 0 {
        return Err("upgraded-package-pattern-unanchored".into());
    }
    // Reject any unescaped alternation outside a parenthesized group. Inside
    // a POSIX bracket expression backslash is literal; a leading ] is also
    // literal, including after ^. Character classes/collating symbols have
    // their own closing pair and cannot close the outer bracket expression.
    let bytes = expression.as_bytes();
    let (mut depth, mut index) = (0usize, 0usize);
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => { index += 2; continue; }
            b'[' => {
                index += 1;
                if bytes.get(index) == Some(&b'^') { index += 1; }
                if bytes.get(index) == Some(&b']') { index += 1; }
                while index < bytes.len() && bytes[index] != b']' {
                    if bytes[index] == b'[' && matches!(bytes.get(index + 1), Some(b':' | b'.' | b'=')) {
                        let delimiter = bytes[index + 1];
                        index += 2;
                        while index + 1 < bytes.len() && !(bytes[index] == delimiter && bytes[index + 1] == b']') { index += 1; }
                        index += 2;
                    } else { index += 1; }
                }
            }
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 => return Err("upgraded-package-pattern-unanchored".into()),
            _ => {}
        }
        index += 1;
    }
    let pattern = std::ffi::CString::new(expression).map_err(|_| "upgraded-package-pattern-invalid")?;
    let mut regex = std::mem::MaybeUninit::<libc::regex_t>::uninit();
    // regfree is called only after a successful regcomp.
    unsafe {
        if libc::regcomp(regex.as_mut_ptr(), pattern.as_ptr(), libc::REG_EXTENDED) != 0 {
            return Err("upgraded-package-pattern-invalid".into());
        }
        let mut regex = regex.assume_init();
        let matched = name.and_then(|n| std::ffi::CString::new(n).ok())
            .is_some_and(|n| {
                let mut m = libc::regmatch_t { rm_so: 0, rm_eo: 0 };
                libc::regexec(&regex, n.as_ptr(), 1, &mut m, 0) == 0
                    && m.rm_so == 0 && m.rm_eo as usize == n.as_bytes().len()
            });
        libc::regfree(&mut regex);
        Ok(matched)
    }
}

pub(crate) fn matching_upgrades(step: &crate::tools::ladder::ValidatedStep, module_dir: &Path, placements: &[serde_json::Value]) -> Option<Vec<serde_json::Value>> {
    let id = step.args.get("upgrade_step")?.as_str()?;
    let expressions = step.args.get("upgraded_packages")?.as_array()?;
    let ran = placements.iter().any(|p| p.get("step_id").and_then(serde_json::Value::as_str) == Some(id)
        && p.get("tool").and_then(serde_json::Value::as_str) == Some("package")
        && p.get("permutation").and_then(serde_json::Value::as_str) == Some("upgrade")
        && matches!(p.get("band").and_then(serde_json::Value::as_str), Some("PackageSet" | "AurRatchet"))
        && p.get("skipped").and_then(serde_json::Value::as_bool) == Some(false));
    if !ran { return Some(Vec::new()); }
    let receipt = std::fs::read(module_dir.join(format!("{id}.json"))).ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let Some(receipt) = receipt else { return Some(Vec::new()); };
    if receipt.get("name").and_then(serde_json::Value::as_str) != Some(id)
        || receipt.get("permutation").and_then(serde_json::Value::as_str) != Some("upgrade") {
        return Some(Vec::new());
    }
    Some(receipt.get("upgraded").and_then(serde_json::Value::as_array).into_iter().flatten()
        .filter(|p| p.get("old").and_then(serde_json::Value::as_str).is_some()
            && p.get("new").and_then(serde_json::Value::as_str).is_some()
            && p.get("name").and_then(serde_json::Value::as_str).is_some_and(|name| {
                let name = name.rsplit_once(':').map_or(name, |(base, _)| base);
                expressions.iter().filter_map(serde_json::Value::as_str)
                    .any(|expression| package_expression(expression, Some(name)).unwrap_or(false))}))
        .cloned().collect())
}

pub(crate) fn validate_upgrade_gate(args: &std::collections::BTreeMap<String, serde_json::Value>) -> Result<(), String> {
    match (args.get("upgrade_step"), args.get("upgraded_packages")) {
        (None, None) => Ok(()),
        (Some(_), Some(packages)) => {
            let packages = packages.as_array().ok_or("upgraded-packages-invalid")?;
            if packages.is_empty() { return Err("upgraded-packages-empty".into()); }
            for package in packages {
                let expression = package.as_str().ok_or("upgraded-package-invalid")?;
                package_expression(expression, None)?;
            }
            Ok(())
        }
        _ => Err("upgrade-step-and-packages-required-together".into()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RestartDecision {
    pub(crate) execute: bool,
    pub(crate) reason: &'static str,
}

pub(crate) fn decide_restart(service_material_changed: bool) -> RestartDecision {
    if service_material_changed {
        RestartDecision {
            execute: true,
            reason: "service-material-changed",
        }
    } else {
        RestartDecision {
            execute: false,
            reason: "service-material-unchanged",
        }
    }
}

pub(crate) fn decide_restart_for_observation(
    observation: &change_unit::Observation,
    material: bool,
) -> RestartDecision {
    match observation.active.as_deref() {
        Some("active") if material => RestartDecision {
            execute: true,
            reason: "service-material-changed",
        },
        Some("active") => RestartDecision {
            execute: false,
            reason: "service-material-unchanged",
        },
        Some("inactive") | Some("failed") | Some("not-found") => RestartDecision {
            execute: material,
            reason: if material { "service-material-changed" } else { "unit-not-active-no-material" },
        },
        _ => RestartDecision {
            execute: false,
            reason: "service-state-unknown",
        },
    }
}

#[derive(Clone)]
struct SystemdMovement {
    outcome: OperationOutcome,
    before: change_unit::Observation,
    after: change_unit::Observation,
}

fn decide_action(
    action: &str,
    observation: &change_unit::Observation,
    service_material_changed: bool,
) -> DiffDecision {
    let unit_absent = observation.load_state.as_deref() == Some("not-found")
        || observation.unit_file_state.as_deref() == Some("not-found");
    let different = match action {
        "unit-present" | "is-active-probe" => false,
        "daemon-reload" => service_material_changed,
        "restart" | "reload" => decide_restart_for_observation(observation, service_material_changed).execute,
        "try-restart" => service_material_changed && observation.active.as_deref() == Some("active"),
        "stop" => service_material_changed && !unit_absent,
        "enable" => observation.enabled.as_deref() != Some("enabled"),
        "enable-now" => {
            observation.enabled.as_deref() != Some("enabled")
                || (service_material_changed
                    && observation.active.as_deref() != Some("active"))
        }
        "disable-stop" => {
            !unit_absent
                && (observation.enabled.as_deref() != Some("disabled")
                    || observation.active.as_deref() == Some("active"))
        }
        "disable-stop-remove" => observation.unit_file_exists && !unit_absent,
        _ => true,
    };
    if different {
        DiffDecision::Different
    } else {
        DiffDecision::Empty
    }
}

pub(crate) fn condition_skip_evidence(
    observation: &change_unit::Observation,
) -> Option<serde_json::Value> {
    let probe = observation.probe.as_ref()?;
    let snapshot = observation.condition_snapshot.as_ref()?;
    if probe.ok
        || probe.code != 3
        || probe.stdout.trim() != "inactive"
        || snapshot.load_state != "loaded"
        || snapshot.active_state != "inactive"
    {
        return None;
    }

    if let Some(live) = snapshot.live_condition_evidence.as_ref() {
        match live.overall_result.as_str() {
            "unmet" if !live.decisive_conditions.is_empty() => {
                return Some(json!({
                    "source": "live-path-read",
                    "load_state": snapshot.load_state,
                    "active_state": snapshot.active_state,
                    "condition_result": snapshot.condition_result,
                    "conditions": snapshot.conditions,
                    "failed_conditions": snapshot.failed_conditions,
                    "condition_name": snapshot.condition_name,
                    "condition_name_source": snapshot.condition_name_source,
                    "status_unmet_summary": snapshot.status_unmet_summary,
                    "live_condition_evidence": live,
                    "needs_daemon_reload": observation.needs_reload,
                    "systemctl_show": observation.condition_show,
                    "systemctl_status": snapshot.status,
                    "systemctl_cat": snapshot.condition_cat,
                    "journal_condition_evidence": snapshot.condition_journal,
                    "systemctl_is_active": probe,
                    "condition_probe_error": observation.condition_probe_error,
                }));
            }
            // A fresh all-met result defeats a stale ConditionResult=no record.
            "met" => return None,
            // An inconsistent declaration cannot establish that an old no
            // still describes a currently met path; do not turn uncertainty
            // into a quiet result.
            "unknown" if live.conditions.iter().any(|condition| {
                condition.evaluated_result == "met"
            }) => return None,
            _ => {}
        }
    }

    if snapshot.condition_result != "no" {
        return None;
    }
    Some(json!({
        "source": "systemd-record",
        "load_state": snapshot.load_state,
        "active_state": snapshot.active_state,
        "condition_result": snapshot.condition_result,
        "conditions": snapshot.conditions,
        "failed_conditions": snapshot.failed_conditions,
        "condition_name": snapshot.condition_name,
        "condition_name_source": snapshot.condition_name_source,
        "status_unmet_summary": snapshot.status_unmet_summary,
        "live_condition_evidence": snapshot.live_condition_evidence,
        "needs_daemon_reload": observation.needs_reload,
        "systemctl_show": observation.condition_show,
        "systemctl_status": snapshot.status,
        "systemctl_cat": snapshot.condition_cat,
        "journal_condition_evidence": snapshot.condition_journal,
        "systemctl_is_active": probe,
        "condition_probe_error": observation.condition_probe_error,
    }))
}

pub(crate) fn validate_candidate_units(
    args: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<(), String> {
    let Some(units) = args
        .get("candidate_units")
        .and_then(serde_json::Value::as_array)
    else {
        return Err("systemd-candidate-units-missing".to_string());
    };
    if units.is_empty() {
        return Err("systemd-candidate-units-empty".to_string());
    }
    for value in units {
        let Some(unit) = value.as_str() else {
            return Err("systemd-candidate-unit-not-string".to_string());
        };
        if !is_removable_unit_basename(unit) {
            return Err(format!("systemd-candidate-unit-invalid-{unit}"));
        }
    }
    Ok(())
}

pub(crate) fn run_permutation(
    receipt_dir: &Path,
    name: &str,
    permutation: &str,
    service: Option<&str>,
    candidate_units: &[String],
    target_user: Option<&str>,
    timeout_secs: u64,
    apply: bool,
    module_changed_before_step: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    run_permutation_with_material_gate(
        receipt_dir,
        name,
        permutation,
        service,
        candidate_units,
        target_user,
        timeout_secs,
        apply,
        module_changed_before_step,
        invocation,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_permutation_with_material_gate(
    receipt_dir: &Path,
    name: &str,
    permutation: &str,
    service: Option<&str>,
    candidate_units: &[String],
    target_user: Option<&str>,
    timeout_secs: u64,
    apply: bool,
    module_changed_before_step: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let user = permutation.starts_with("user-");
    let action = permutation.strip_prefix("user-").unwrap_or(permutation);
    if action == "mask" {
        return run_mask(
            receipt_dir,
            name,
            service.unwrap_or(""),
            user,
            target_user,
            timeout_secs,
            apply,
            invocation,
        );
    }
    if permutation == "enable-first-present-now" {
        return run_enable_first_present_now(
            receipt_dir,
            name,
            candidate_units,
            timeout_secs,
            apply,
            module_changed_before_step,
            invocation,
        );
    }
    if let Some(selected) = service {
        let valid = if matches!(action, "disable-stop" | "disable-stop-remove") {
            is_removable_unit_basename(selected)
        } else {
            is_removable_unit_basename(selected)
        };
        if !valid {
            let error = format!("systemd-unit-name-invalid-{selected}");
            let command = CmdResult {
                ok: false,
                code: -1,
                stdout: String::new(),
                stderr: error.clone(),
            };
            attest_change_unit::write_systemd_receipt(
                receipt_dir,
                name,
                action,
                selected,
                user,
                apply,
                &command,
                None,
                None,
                None,
                None,
                false,
                target_user,
                None,
                module_changed_before_step,
                false,
            )?;
            attest_change_unit::attest_change_unit(receipt_dir, name, action, selected, &command)?;
            return Err(error);
        }
    }
    if action == "restart" {
        return run_restart(
            receipt_dir,
            name,
            service,
            user,
            target_user,
            timeout_secs,
            apply,
            module_changed_before_step,
            invocation,
        );
    }
    run_action(
        receipt_dir,
        name,
        action,
        service,
        user,
        target_user,
        timeout_secs,
        apply,
        module_changed_before_step,
        invocation,
    )
}

fn run_mask(
    receipt_dir: &Path,
    name: &str,
    service: &str,
    user: bool,
    target_user: Option<&str>,
    timeout_secs: u64,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let before = change_unit::state("is-enabled", service, user, target_user, timeout_secs);
    let Some(before) = before else {
        let command = CmdResult {
            ok: false,
            code: -1,
            stdout: String::new(),
            stderr: "systemd-mask-state-read-failed".into(),
        };
        attest_change_unit::write_systemd_receipt(
            receipt_dir,
            name,
            "mask",
            service,
            user,
            apply,
            &command,
            None,
            None,
            None,
            None,
            false,
            target_user,
            None,
            false,
            false,
        )?;
        attest_change_unit::attest_change_unit(receipt_dir, name, "mask", service, &command)?;
        return Ok(OperationOutcome {
            ok: false,
            changed: false,
            skipped: true,
            message: "systemd-mask-state-read-failed".into(),
            command: Some(command),
        });
    };
    if before == "masked" {
        let command = CmdResult {
            ok: true,
            code: 0,
            stdout: "masked".into(),
            stderr: String::new(),
        };
        attest_change_unit::write_systemd_receipt(
            receipt_dir,
            name,
            "mask",
            service,
            user,
            apply,
            &command,
            Some(&before),
            None,
            Some(&before),
            None,
            false,
            target_user,
            None,
            false,
            false,
        )?;
        attest_change_unit::attest_change_unit(receipt_dir, name, "mask", service, &command)?;
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: "converged-quiet".into(),
            command: Some(command),
        });
    }
    if !apply {
        let command = CmdResult {
            ok: true,
            code: 0,
            stdout: format!("planned systemd mask {service}"),
            stderr: String::new(),
        };
        attest_change_unit::write_systemd_receipt(
            receipt_dir,
            name,
            "mask",
            service,
            user,
            false,
            &command,
            Some(&before),
            None,
            Some(&before),
            None,
            false,
            target_user,
            None,
            false,
            false,
        )?;
        attest_change_unit::attest_change_unit(receipt_dir, name, "mask", service, &command)?;
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: true,
            message: format!("planned systemd mask {service}"),
            command: Some(command),
        });
    }
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "systemd-mask", json!({"service": service, "user": user, "target_user": target_user}), true,
    );
    let movement = std::cell::RefCell::new(None);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "systemd-mask", ""));
    let result = comparison::execute_envelope(
        &mut envelope, invocation,
        || {
            change_unit::state("is-enabled", service, user, target_user, timeout_secs)
                .map(serde_json::Value::String).ok_or_else(|| "systemd-mask-state-read-failed".to_string())
        },
        |observed| {
            Ok(if observed.as_str() == Some("masked") {
                crate::atoms::envelope::CompareOutcome::Current
            } else {
                crate::atoms::envelope::CompareOutcome::Different
            })
        },
        |_| Ok(serde_json::Value::Null),
        |_, _| Ok(None),
        |authorization, invocation, _, _, _| {
            let result = crate::atoms::r#do::change_unit::unit_change_scoped(
                authorization,
                *invocation,
                service,
                crate::atoms::r#do::change_unit::UnitVerb::Mask,
                user,
                target_user,
                timeout_secs,
            )?;
            let command = CmdResult {
                ok: result.ok,
                code: result.code.unwrap_or(if result.ok { 0 } else { -1 }),
                stdout: result.stdout,
                stderr: result.stderr,
            };
            let value = serde_json::to_value(&command).map_err(|e| e.to_string())?;
            *movement.borrow_mut() = Some(command);
            Ok(value)
        },
        |_, _, _| Ok(()),
    );
    let run = match result.map_err(|error| {
        if error == "envelope-act-did-not-converge: Different" {
            "systemd-mask-act-did-not-converge".to_string()
        } else if error == "envelope-apply-requires-invocation-key" {
            "invocation-key-missing".to_string()
        } else { error }
    }) {
        Ok(run) => run,
        Err(error) => {
            let command = CmdResult {
                ok: false,
                code: -1,
                stdout: String::new(),
                stderr: error.clone(),
            };
            attest_change_unit::write_systemd_receipt(
                receipt_dir,
                name,
                "mask",
                service,
                user,
                true,
                &command,
                Some(&before),
                None,
                None,
                None,
                false,
                target_user,
                None,
                false,
                false,
            )?;
            attest_change_unit::attest_change_unit(receipt_dir, name, "mask", service, &command)?;
            return Err(error);
        }
    };
    let (command, attempted) = match run {
        crate::atoms::envelope::CompareOutcome::Current => (
            CmdResult {
                ok: true,
                code: 0,
                stdout: "masked".into(),
                stderr: String::new(),
            },
            false,
        ),
        crate::atoms::envelope::CompareOutcome::Different => (movement.into_inner().ok_or("systemd-mask-movement-missing")?, true),
        other => return Err(format!("systemd-mask-unexpected-outcome-{other:?}")),
    };
    attest_change_unit::write_systemd_receipt(
        receipt_dir,
        name,
        "mask",
        service,
        user,
        true,
        &command,
        Some(&before),
        None,
        Some("masked"),
        None,
        command.ok && before != "masked",
        target_user,
        None,
        false,
        attempted,
    )?;
    attest_change_unit::attest_change_unit(receipt_dir, name, "mask", service, &command)?;
    Ok(OperationOutcome {
        ok: command.ok,
        changed: command.ok && before != "masked",
        skipped: false,
        message: if command.ok {
            format!("systemd mask {service}")
        } else {
            "systemd-mask-command-failed".into()
        },
        command: Some(command),
    })
}

fn run_enable_first_present_now(
    receipt_dir: &Path,
    name: &str,
    candidate_units: &[String],
    timeout_secs: u64,
    apply: bool,
    service_material_changed: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let service = select_first_present_unit(candidate_units, timeout_secs)?;
    let outcome = run_action_with_material_gate(
        receipt_dir,
        name,
        "enable-now",
        Some(&service),
        false,
        None,
        timeout_secs,
        apply,
        service_material_changed,
        invocation,
        false,
        true,
    )?;
    attest_change_unit::annotate_candidate_selection(receipt_dir, name, candidate_units, &service)?;
    Ok(OperationOutcome {
        message: format!("systemd enable-first-present-now {service}"),
        ..outcome
    })
}

fn select_first_present_unit(
    candidate_units: &[String],
    timeout_secs: u64,
) -> Result<String, String> {
    first_present_candidate(candidate_units, |unit| {
        let result = change_unit::systemctl("unit-present", unit, false, None, timeout_secs);
        if result.ok && result.stdout.trim() != "not-found" {
            return Ok(true);
        }
        if result.ok || result.stdout.trim() == "not-found" {
            return Ok(false);
        }
        Err(format!(
            "systemd-candidate-probe-failed-{unit}: {}",
            result.stderr
        ))
    })
}

fn first_present_candidate<F>(
    candidate_units: &[String],
    mut is_present: F,
) -> Result<String, String>
where
    F: FnMut(&str) -> Result<bool, String>,
{
    for unit in candidate_units {
        if is_present(unit)? {
            return Ok(unit.clone());
        }
    }
    Err("systemd-candidate-units-none-present".to_string())
}

fn is_removable_unit_basename(unit: &str) -> bool {
    is_syntactic_unit_basename(unit)
        && [
            ".service",
            ".socket",
            ".target",
            ".device",
            ".mount",
            ".automount",
            ".swap",
            ".path",
            ".timer",
            ".slice",
            ".scope",
            ".busname",
            ".snapshot",
        ]
        .iter()
        .any(|suffix| unit.ends_with(suffix))
}

fn is_syntactic_unit_basename(unit: &str) -> bool {
    let path = Path::new(unit);
    !unit.is_empty()
        && !path.is_absolute()
        && path.components().count() == 1
        && path.file_name().is_some()
        && !unit.chars().any(char::is_whitespace)
}

#[allow(clippy::too_many_arguments)]
fn run_restart(
    receipt_dir: &Path,
    name: &str,
    service: Option<&str>,
    user: bool,
    target_user: Option<&str>,
    timeout_secs: u64,
    apply: bool,
    service_material_changed: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    run_action_with_material_gate(
        receipt_dir,
        name,
        "restart",
        service,
        user,
        target_user,
        timeout_secs,
        apply,
        service_material_changed,
        invocation,
        false,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_action(
    receipt_dir: &Path,
    name: &str,
    action: &str,
    service: Option<&str>,
    user: bool,
    target_user: Option<&str>,
    timeout_secs: u64,
    apply: bool,
    service_material_changed: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    run_action_with_material_gate(
        receipt_dir,
        name,
        action,
        service,
        user,
        target_user,
        timeout_secs,
        apply,
        service_material_changed,
        invocation,
        false,
        true,
    )
}

pub(crate) fn run_release_account_restart(
    receipt_dir: &Path,
    name: &str,
    service: &str,
    target_user: &str,
    invocation: &crate::atoms::r#do::InvocationKey,
) -> Result<OperationOutcome, String> {
    run_action_with_material_gate(
        receipt_dir, name, "restart", Some(service), true, Some(target_user),
        30, true, true, Some(invocation), true, true,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_action_with_material_gate(
    receipt_dir: &Path,
    name: &str,
    action: &str,
    service: Option<&str>,
    user: bool,
    target_user: Option<&str>,
    timeout_secs: u64,
    apply: bool,
    service_material_changed: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    direct_account: bool,
    persist_receipt: bool,
) -> Result<OperationOutcome, String> {
    let service = service.unwrap_or("");
    // Edge-trigger actions are consumed only within this comparison run.
    let edge_triggered = matches!(action, "daemon-reload" | "restart" | "reload" | "try-restart");
    let acted = Cell::new(false);
    let observe = || {
        if direct_account {
            change_unit::observe_account_service_state(service, target_user.expect("account scope"), timeout_secs)
        } else {
            change_unit::observe_systemd_state(action, service, user, target_user, timeout_secs)
        }
    };
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "systemd", json!({"service": service, "action": action, "user": user, "target_user": target_user}), apply,
    );
    let latest = std::cell::RefCell::new(None::<change_unit::Observation>);
    let movement = std::cell::RefCell::new(None::<SystemdMovement>);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "systemd", ""));
    let result = comparison::execute_envelope(
        &mut envelope, invocation,
        || {
            let value = observe();
            let json = serde_json::to_value(&value).map_err(|e| e.to_string())?;
            *latest.borrow_mut() = Some(value);
            Ok(json)
        },
        |_| {
            let observation = latest.borrow();
            let observation = observation.as_ref().ok_or("systemd-observation-missing")?;
            let decision = if edge_triggered && acted.get() {
                DiffDecision::Empty
            } else {
                decide_action(action, observation, service_material_changed)
            };
            Ok(if decision == DiffDecision::Empty { crate::atoms::envelope::CompareOutcome::Current } else { crate::atoms::envelope::CompareOutcome::Different })
        },
        |_| Ok(serde_json::Value::Null),
        |_, _| Ok(None),
        |authorization, invocation, _, _, _| {
            let before = latest.borrow().as_ref().ok_or("systemd-observation-missing")?.clone();
            let result: Result<CmdResult, String> = if apply {
                let command = if direct_account {
                    if action != "restart" { return Err("systemd-account-action-unsupported".into()); }
                    crate::atoms::r#do::change_unit::unit_restart_account(
                        authorization, *invocation, service,
                        target_user.expect("account scope"), timeout_secs,
                    ).map(|result| CmdResult {
                        ok: result.ok, code: result.code.unwrap_or(if result.ok { 0 } else { -1 }),
                        stdout: result.stdout, stderr: result.stderr,
                    })
                } else if action == "enable-now" {
                    crate::atoms::r#do::change_unit::unit_change_scoped(
                        authorization,
                        *invocation,
                        service,
                        if service_material_changed {
                            crate::atoms::r#do::change_unit::UnitVerb::EnableNow
                        } else {
                            crate::atoms::r#do::change_unit::UnitVerb::Enable
                        },
                        user,
                        target_user,
                        timeout_secs,
                    )
                    .map(|result| CmdResult {
                        ok: result.ok,
                        code: result.code.unwrap_or(if result.ok { 0 } else { -1 }),
                        stdout: result.stdout,
                        stderr: result.stderr,
                    })
                } else if matches!(action, "disable-stop" | "disable-stop-remove") {
                    crate::atoms::r#do::change_unit::unit_change_scoped(
                        authorization,
                        *invocation,
                        service,
                        crate::atoms::r#do::change_unit::UnitVerb::DisableNow,
                        user,
                        target_user,
                        timeout_secs,
                    )
                    .map(|result| CmdResult {
                        ok: result.ok,
                        code: result.code.unwrap_or(if result.ok { 0 } else { -1 }),
                        stdout: result.stdout,
                        stderr: result.stderr,
                    })
                } else {
                    let verb = match action {
                        "daemon-reload" => crate::atoms::r#do::change_unit::UnitVerb::DaemonReload,
                        "restart" => crate::atoms::r#do::change_unit::UnitVerb::Restart,
                        "reload" => crate::atoms::r#do::change_unit::UnitVerb::Reload,
                        "try-restart" => crate::atoms::r#do::change_unit::UnitVerb::TryRestart,
                        "stop" => crate::atoms::r#do::change_unit::UnitVerb::Stop,
                        "enable" => crate::atoms::r#do::change_unit::UnitVerb::Enable,
                        other => return Err(format!("systemd-action-unsupported-{other}")),
                    };
                    crate::atoms::r#do::change_unit::unit_change_scoped(
                        authorization,
                        *invocation,
                        service,
                        verb,
                        user,
                        target_user,
                        timeout_secs,
                    )
                    .map(|result| CmdResult {
                        ok: result.ok,
                        code: result.code.unwrap_or(if result.ok { 0 } else { -1 }),
                        stdout: result.stdout,
                        stderr: result.stderr,
                    })
                };
                if edge_triggered {
                    // Consume the edge even when the command failed, so the
                    // command outcome is returned rather than reclassified.
                    acted.set(true);
                }
                command
            } else {
                if edge_triggered {
                    acted.set(true);
                }
                Ok(CmdResult {
                    ok: true,
                    code: 0,
                    stdout: format!("planned systemd {action} {service}"),
                    stderr: String::new(),
                })
            };
            let mut result = result?;
            let after = observe();
            if apply && result.ok && matches!(action, "reload" | "try-restart")
                && after.active.as_deref() != Some("active")
            {
                result.ok = false;
                result.code = -1;
                if !result.stderr.is_empty() { result.stderr.push('\n'); }
                result.stderr.push_str("systemd-active-readback-not-active");
            }
            let restart_decision = decide_restart_for_observation(&before, service_material_changed);
            let changed = apply
                && result.ok
                && (before.enabled != after.enabled
                    || before.active != after.active
                    || before.unit_file_state != after.unit_file_state
                    || before.unit_file_exists != after.unit_file_exists
                    || (edge_triggered && service_material_changed)
                    || (action == "restart"
                        && restart_decision.execute
                        && (service_material_changed
                            || restart_decision.reason == "unit-not-active")));
            let result = SystemdMovement {
                outcome: OperationOutcome {
                    ok: result.ok,
                    changed,
                    skipped: !apply,
                    message: if action == "restart" {
                        restart_decision.reason.to_string()
                    } else {
                        format!(
                            "systemd{} {action} {service}",
                            if user { " --user" } else { "" }
                        )
                    },
                    command: Some(result),
                },
                before: before.clone(),
                after,
            };
            let value = json!({"before": result.before, "after": result.after, "command": result.outcome.command});
            *movement.borrow_mut() = Some(result);
            Ok(value)
        },
        |_, _, _| Ok(()),
    );
    let result = result.map_err(|error| {
        if error == "envelope-act-did-not-converge: Different" {
            "systemd-act-did-not-converge".to_string()
        } else if error == "envelope-apply-requires-invocation-key" {
            "invocation-key-missing".to_string()
        } else { error }
    }).and_then(|outcome| {
        let observation = latest.into_inner().ok_or("systemd-observation-missing")?;
        match outcome {
            crate::atoms::envelope::CompareOutcome::Current => Ok(comparison::ComparisonRun::Current { observation, decision: DiffDecision::Empty }),
            crate::atoms::envelope::CompareOutcome::Different => Ok(comparison::ComparisonRun::Moved {
                observation, decision: DiffDecision::Different,
                movement: movement.into_inner().ok_or("systemd-movement-missing")?,
            }),
            crate::atoms::envelope::CompareOutcome::Planned => {
                let after = observe();
                if !edge_triggered && decide_action(action, &after, service_material_changed) != DiffDecision::Empty {
                    return Err("systemd-act-did-not-converge".into());
                }
                let restart_decision = decide_restart_for_observation(&observation, service_material_changed);
                let movement = SystemdMovement { before: observation.clone(), after: after.clone(), outcome: OperationOutcome {
                    ok: true, changed: false, skipped: true,
                    message: if action == "restart" { restart_decision.reason.to_string() } else { format!("systemd{} {action} {service}", if user { " --user" } else { "" }) },
                    command: Some(CmdResult { ok: true, code: 0, stdout: format!("planned systemd {action} {service}"), stderr: String::new() }),
                }};
                Ok(comparison::ComparisonRun::Moved { observation: after, decision: DiffDecision::Different, movement })
            }
            other => Err(format!("systemd-unexpected-outcome-{other:?}")),
        }
    });
    let run = match result {
        Ok(run) => run,
        Err(error) => {
            if !persist_receipt { return Err(error); }
            let command = CmdResult {
                ok: false,
                code: -1,
                stdout: String::new(),
                stderr: error.clone(),
            };
            attest_change_unit::write_systemd_receipt(
                receipt_dir,
                name,
                action,
                service,
                user,
                apply,
                &command,
                None,
                None,
                None,
                None,
                false,
                target_user,
                None,
                service_material_changed,
                false,
            )?;
            attest_change_unit::attest_change_unit(receipt_dir, name, action, service, &command)?;
            return Err(error);
        }
    };
    let observation = run.observation().clone();
    let decision = run.decision();
    let condition_skip_evidence = (action == "is-active-probe")
        .then(|| condition_skip_evidence(&observation))
        .flatten();
    let (outcome, before, after, movement) = match run {
        comparison::ComparisonRun::Current { .. } => {
            let probe = observation.probe.clone().map(|result| {
                if action == "unit-present" {
                    change_unit::unit_present_result(result, service)
                } else {
                    result
                }
            });
            let condition_skip = condition_skip_evidence.is_some();
            (
                OperationOutcome {
                    ok: condition_skip || probe.as_ref().is_none_or(|result| result.ok),
                    changed: false,
                    skipped: true,
                    message: if condition_skip {
                        "systemd-unit-condition-unmet".to_string()
                    } else if matches!(action, "unit-present" | "is-active-probe") {
                        format!(
                            "systemd{} {action} {service}",
                            if user { " --user" } else { "" }
                        )
                    } else {
                        "converged-quiet".to_string()
                    },
                    command: probe,
                },
                observation.clone(),
                observation,
                None,
            )
        }
        comparison::ComparisonRun::Moved { movement, .. } => {
            let before = movement.before.clone();
            let after = movement.after.clone();
            (
                movement.outcome.clone(),
                before,
                after,
                Some(movement.outcome),
            )
        }
    };
    let restart_decision = (action == "restart")
        .then(|| decide_restart_for_observation(&before, service_material_changed));
    let command = outcome.command.clone().unwrap_or(CmdResult {
        ok: outcome.ok,
        code: if outcome.ok { 0 } else { -1 },
        stdout: outcome.message.clone(),
        stderr: String::new(),
    });
    if !persist_receipt { return Ok(outcome); }
    attest_change_unit::write_systemd_receipt(
        receipt_dir,
        name,
        action,
        service,
        user,
        apply,
        &command,
        before.enabled.as_deref(),
        before.active.as_deref(),
        after.enabled.as_deref(),
        after.active.as_deref(),
        outcome.changed,
        target_user,
        restart_decision,
        service_material_changed,
        apply && movement.is_some(),
    )?;
    if let Some(evidence) = condition_skip_evidence.as_ref() {
        attest_change_unit::augment_condition_skip_receipt(receipt_dir, name, evidence)?;
    }
    attest_change_unit::augment_comparison_receipt(
        receipt_dir,
        name,
        attest_change_unit::comparison_fields(
            &before,
            attest_change_unit::desired_state(action, service_material_changed),
            decision,
            movement.as_ref(),
            outcome.changed,
        ),
    )?;
    if action == "restart" && decision == DiffDecision::Empty {
        if let Some(restart) = restart_decision {
            if restart.reason == "unit-not-active-no-material" {
                attest_change_unit::augment_comparison_receipt(receipt_dir, name, json!({
                    "reason": restart.reason,
                }))?;
            }
        }
    }
    if action == "is-active-probe" {
        let snapshot = before.condition_snapshot.as_ref();
        let probe_state = if condition_skip_evidence.is_some() {
            "condition-unmet"
        } else if before.probe.as_ref().is_some_and(|probe| probe.ok) {
            "active"
        } else if before.probe.as_ref().is_some_and(|probe| probe.code == 3 && probe.stdout.trim() == "inactive") {
            "inactive"
        } else {
            "unknown"
        };
        attest_change_unit::augment_comparison_receipt(receipt_dir, name, json!({
            "probe_state": probe_state,
            "active_state": snapshot.map(|s| &s.active_state),
            "sub_state": snapshot.map(|s| &s.sub_state),
            "condition_result": snapshot.map(|s| &s.condition_result),
        }))?;
    }
    crate::atoms::attest::change_unit::attest_change_unit(
        receipt_dir,
        name,
        action,
        service,
        &command,
    )?;
    Ok(outcome)
}

pub(crate) fn execute_after_config_acceptance(
    step: &crate::tools::ladder::ValidatedStep,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    if step.tool != "systemd" || !matches!(step.permutation.as_str(),
        "daemon-reload" | "restart" | "reload" | "user-daemon-reload" | "user-restart" | "user-try-restart")
    {
        return Err("config-acceptance-systemd-step-binding-invalid".into());
    }
    let user = step.permutation.starts_with("user-");
    let action = step.permutation.strip_prefix("user-").unwrap_or(&step.permutation);
    let service = step.args.get("service").and_then(serde_json::Value::as_str);
    if let Some(unit) = service {
        if !is_removable_unit_basename(unit) {
            return Err(format!("systemd-unit-name-invalid-{unit}"));
        }
    }
    run_action_with_material_gate(
        Path::new("."), &step.step_id, action, service, user,
        step.args.get("user").and_then(serde_json::Value::as_str),
        step.args.get("timeout_secs").and_then(serde_json::Value::as_u64).unwrap_or(30),
        true, true, invocation, false, false,
    )
}

pub(crate) fn execute_validated_step(
    step: &crate::tools::ladder::ValidatedStep,
    module_dir: &std::path::Path,
    apply: bool,
    changed: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<crate::OperationOutcome, String> {
    let units: Vec<String> = step
        .args
        .get("candidate_units")
        .and_then(serde_json::Value::as_array)
        .map(|xs| {
            xs.iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    run_permutation(
        module_dir,
        &step.step_id,
        &step.permutation,
        step.args.get("service").and_then(serde_json::Value::as_str),
        &units,
        step.args.get("user").and_then(serde_json::Value::as_str),
        step.args
            .get("timeout_secs")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(30),
        apply,
        changed,
        invocation,
    )
}
