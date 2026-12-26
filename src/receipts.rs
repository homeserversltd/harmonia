use crate::*;
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};

mod carrier;
mod projection;

pub(crate) use carrier::*;
pub(crate) use projection::*;

pub(crate) fn write_json(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    crate::atoms::attest::write_json_atomic(path, value)
}

pub(crate) fn write_tool_receipt(
    receipt_dir: &Path,
    name: &str,
    tool: &str,
    action: &str,
    outcome: &OperationOutcome,
) -> Result<(), String> {
    write_json(
        &receipt_dir.join(format!("{}.json", name)),
        &json!({
            "schema": "harmonia.tool_receipt.v1",
            "operation_id": name,
            "tool": tool,
            "action": action,
            "ok": outcome.ok,
            "changed": outcome.changed,
            "skipped": outcome.skipped,
            "message": outcome.message,
            "command": outcome.command,
            "first_missing_signal": outcome.command.as_ref().map(command_first_missing_signal).unwrap_or(if outcome.ok { "none" } else { "operation-failed" }),
        }),
    )
}
fn command_first_missing_signal(result: &CmdResult) -> &'static str {
    if result.ok {
        "none"
    } else if result.stderr.contains("act-did-not-converge") {
        "act-did-not-converge"
    } else if result.stderr.contains("command-timeout-after-") {
        "command-timeout"
    } else if result.stderr.contains("command-bearer-resolution-failed") {
        "command-bearer-resolution-failed"
    } else if result.stderr.contains("command-spawn-failed") {
        "command-spawn-failed"
    } else if result.stderr.contains("command-wait-failed") {
        "command-wait-failed"
    } else if result.stderr.contains("command-act-observation-failed") {
        "command-act-observation-failed"
    } else if result.stderr.to_ascii_lowercase().contains("birth-debt") || result.stderr.to_ascii_lowercase().contains("birth debt") {
        "birth-debt"
    } else if result.stderr.contains("conflicting files")
        || result.stderr.contains("exists in filesystem")
    {
        "pacman-package-file-conflict"
    } else {
        "command-failed"
    }
}

pub(crate) fn write_command_receipt(
    receipt_dir: &Path,
    name: &str,
    result: &CmdResult,
) -> Result<(), String> {
    write_json(
        &receipt_dir.join(format!("{name}.json")),
        &command_receipt(name, result),
    )
}

pub(crate) fn command_receipt(name: &str, result: &CmdResult) -> serde_json::Value {
    json!({
        "schema": "harmonia.command_receipt.v1",
        "name": name,
        "ok": result.ok,
        "exit_code": result.code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "first_missing_signal": command_first_missing_signal(result),
    })
}

pub(crate) fn write_command_comparison_receipt(
    receipt_dir: &Path,
    name: &str,
    observed_state: &serde_json::Value,
    desired_state: &serde_json::Value,
    diff_decision: &str,
    executed: bool,
    changed: bool,
    final_observed_state: &serde_json::Value,
    result: Option<&CmdResult>,
    step_bearer: &str,
    observation_bearer: Option<&str>,
) -> Result<(), String> {
    write_command_comparison_receipt_inner(
        receipt_dir,
        name,
        observed_state,
        desired_state,
        diff_decision,
        executed,
        changed,
        final_observed_state,
        result,
        Some(step_bearer),
        observation_bearer,
        true,
    )
}

fn write_command_comparison_receipt_inner(
    receipt_dir: &Path,
    name: &str,
    observed_state: &serde_json::Value,
    desired_state: &serde_json::Value,
    diff_decision: &str,
    executed: bool,
    changed: bool,
    final_observed_state: &serde_json::Value,
    result: Option<&CmdResult>,
    step_bearer: Option<&str>,
    observation_bearer: Option<&str>,
    include_result_stdout: bool,
) -> Result<(), String> {
    let mut receipt = json!({
        "schema":"harmonia.command_receipt.v1", "name":name,
        "observed_state":observed_state, "desired_state":desired_state,
        "diff_decision":diff_decision, "movement":if executed { "attempted" } else { "none" },
        "changed":changed, "comparison_changed":diff_decision == "Different", "movement_attempted":executed,
        "proof":if diff_decision == "Blocked" { "blocked" } else if executed && result.is_some_and(|r| r.ok) { "command-completed" } else if executed && result.is_some_and(|r| r.stderr.contains("act-did-not-converge")) { "act-did-not-converge" } else if executed { "command-failed" } else if diff_decision == "Different" { "report-only" } else if diff_decision == "Empty" { "current" } else { "not-applicable" },
        "final_observed_state":final_observed_state,
        "blocker":if diff_decision == "Blocked" { result.map(command_first_missing_signal).unwrap_or("command-act-observation-failed") } else if executed && result.is_some_and(|r| !r.ok) { command_first_missing_signal(result.expect("checked result")) } else { "none" },
        "ok":result.is_none_or(|r| r.ok),
    });
    if let Some(bearer) = step_bearer {
        receipt["bearer"] = json!(bearer);
    }
    if let Some(bearer) = observation_bearer {
        receipt["observation_bearer"] = json!(bearer);
    }
    if let Some(result) = result {
        receipt["stdout_bytes"] = json!(result.stdout.len());
        receipt["stderr_bytes"] = json!(result.stderr.len());
        if include_result_stdout {
            receipt["stdout"] = json!(result.stdout);
        }
        if diff_decision != "Empty" || executed { receipt["exit_code"] = json!(result.code); }
    }
    write_json(&receipt_dir.join(format!("{}.json", name)), &receipt)
}

pub(crate) fn write_command_receipt_with_policy_and_bearer(
    receipt_dir: &Path,
    name: &str,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    result: &CmdResult,
    advisory: bool,
    lane: Option<&str>,
    active_lane: Option<&str>,
    executed: bool,
    skipped: bool,
    bearer: &str,
) -> Result<(), String> {
    write_command_receipt_with_policy_inner(
        receipt_dir, name, program, args, cwd, result, advisory, lane, active_lane, executed,
        skipped, Some(bearer),
    )
}

fn write_command_receipt_with_policy_inner(
    receipt_dir: &Path,
    name: &str,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    result: &CmdResult,
    advisory: bool,
    lane: Option<&str>,
    active_lane: Option<&str>,
    executed: bool,
    skipped: bool,
    bearer: Option<&str>,
) -> Result<(), String> {
    let lane_match = lane.is_none() || lane == active_lane;
    let advisory_triggered = advisory && executed && !result.ok;
    let effective_ok = result.ok || skipped || advisory_triggered;
    let mut receipt = json!({
            "schema": "harmonia.command_receipt.v1",
            "name": name,
            "program": program,
            "args": args,
            "cwd": cwd,
            "ok": effective_ok,
            "exit_code": result.code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "advisory": advisory,
            "advisory_triggered": advisory_triggered,
            "advisory_signal": if advisory_triggered { command_first_missing_signal(result) } else { "none" },
            "lane": lane,
            "requested_lane": lane,
            "active_lane": active_lane,
            "lane_match": lane_match,
            "executed": executed,
            "skipped": skipped,
            "first_missing_signal": if effective_ok { "none" } else { command_first_missing_signal(result) },
        });
    if let Some(bearer) = bearer {
        receipt["bearer"] = json!(bearer);
    }
    write_json(&receipt_dir.join(format!("{}.json", name)), &receipt)
}

pub(crate) fn write_plan_receipts(
    profile: &Profile, module_root: &Path, receipt_dir: &Path,
) -> io::Result<()> {
    crate::bands::report_home::plan_receipts::write_plan_receipts(profile, module_root, receipt_dir)
}
