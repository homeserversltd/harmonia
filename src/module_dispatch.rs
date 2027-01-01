use crate::OperationOutcome;
use std::collections::BTreeMap;

pub(crate) struct ModuleWalkState {
    pub(crate) context: BTreeMap<String, serde_json::Value>,
    pub(crate) children: Vec<serde_json::Value>,
    pub(crate) blocked_by: Option<String>,
    pub(crate) ok: bool,
    pub(crate) changed: bool,
    pub(crate) first_missing_signal: Option<String>,
    pub(crate) stamps: Vec<crate::atoms::envelope::AtomStamp>,
}

pub(crate) struct ModuleExecution {
    pub(crate) ok: bool,
    pub(crate) changed: bool,
    pub(crate) operation_count: usize,
    pub(crate) first_missing_signal: Option<String>,
    pub(crate) failure_summary: Option<String>,
    pub(crate) failure_detail: Option<String>,
    pub(crate) placements: Vec<serde_json::Value>,
    pub(crate) stamps: Vec<crate::atoms::envelope::AtomStamp>,
}

pub(crate) fn execution_stamp(
    band: &str, module: &str, step: &str, tool: &str, atom: &str, disposition: &str,
) -> crate::atoms::envelope::AtomStamp {
    let at = (|| {
        let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        let seconds = libc::time_t::try_from(seconds).ok()?;
        crate::atoms::os::utc_timestamp(seconds)
    })();
    let value = |s: &str| if s.is_empty() { serde_json::Value::Null } else { serde_json::json!(s) };
    crate::atoms::envelope::AtomStamp {
        by: serde_json::json!("harmonia"), at: serde_json::json!(at),
        band: value(band), module: value(module), step: value(step), tool: value(tool),
        atom: value(atom), disposition: value(disposition), ..Default::default()
    }
}

impl ModuleExecution {
    pub(crate) fn held(module: &str, scope: &str) -> Self {
        let mut result = Self {
            ok: true, changed: false, operation_count: 1, first_missing_signal: None,
            failure_summary: None, failure_detail: None,
            placements: Vec::new(), stamps: Vec::new(),
        };
        result.record_placement(serde_json::json!({
            "module": module, "step_id": "hold-scope-check", "tool": "hold-seat",
            "band": "StageProfile", "status": "held", "disposition": "held",
            "hold_scope": scope, "ok": true, "changed": false
        }));
        result
    }

    pub(crate) fn record_failure(&mut self, summary: impl Into<String>, detail: impl Into<String>) {
        if self.failure_summary.is_none() {
            self.failure_summary = Some(summary.into());
        }
        if self.failure_detail.is_none() {
            self.failure_detail = Some(detail.into());
        }
    }

    pub(crate) fn record_outcome_failure(&mut self, summary: impl Into<String>, outcome: &OperationOutcome) {
        let command = outcome.command.as_ref();
        self.record_failure(
            summary,
            Self::format_failure_detail(
                &outcome.message,
                command.map(|result| i64::from(result.code)),
                command.map(|result| result.stderr.as_str()),
            ),
        );
    }

    pub(crate) fn format_failure_detail(message: &str, exit_code: Option<i64>, stderr: Option<&str>) -> String {
        let mut detail = format!("message={message}");
        if let Some(exit_code) = exit_code {
            detail.push_str(&format!("; exit_code={exit_code}"));
        }
        if let Some(stderr) = stderr {
            let tail = Self::stderr_tail(stderr);
            detail.push_str(&format!("; stderr_tail={tail}"));
        }
        detail
    }

    pub(crate) fn failure_summary_for_signal(signal: &str) -> String {
        if signal.contains("candidates-exhausted") {
            "No configured engine artifact candidate could be selected.".into()
        } else if signal.contains("promotion") || signal.contains("promote") || signal.contains("rollback") {
            "The staged Harmonia engine could not be promoted safely.".into()
        } else if signal.contains("possession") || signal.contains("content-seat") {
            "The configured engine source could not be acquired or verified.".into()
        } else if signal.contains("staged-build") || signal.contains("build-failed") {
            "The staged Harmonia engine could not be built.".into()
        } else if signal.contains("artifact-stage") || signal.contains("stage-failed") {
            "The staged Harmonia engine artifact could not be prepared.".into()
        } else if signal.starts_with("step_id=") || signal.contains("routine-child") {
            "A declared module step or routine child failed.".into()
        } else {
            "Module execution failed or was blocked.".into()
        }
    }

    pub(crate) fn failed(signal: &str) -> Self {
        Self {
            ok: false,
            changed: false,
            operation_count: 0,
            first_missing_signal: Some(signal.to_owned()),
            failure_summary: Some(Self::failure_summary_for_signal(signal)),
            failure_detail: Some(format!("signal={signal}")),
            placements: Vec::new(),
            stamps: Vec::new(),
        }
    }

    fn stderr_tail(stderr: &str) -> String {
        let mut lines = stderr.lines().rev().take(8).collect::<Vec<_>>();
        lines.reverse();
        let tail = lines.join("\n");
        let chars = tail.chars().count();
        if chars > 2048 {
            format!("…{}", tail.chars().skip(chars - 2048).collect::<String>())
        } else if tail.is_empty() {
            "(empty)".into()
        } else {
            tail
        }
    }

    pub(crate) fn record_stamp(&mut self, band: &str, module: &str, step: &str, tool: &str, atom: &str, disposition: &str) {
        self.stamps.push(execution_stamp(band, module, step, tool, atom, disposition));
    }

    pub(crate) fn record_placement(&mut self, placement: serde_json::Value) {
        // Routine children are stamped by execute_routine at the actual child outcome.
        if placement.get("status").is_some() && (placement.get("routine").is_none() || placement.get("step_id").is_none()) {
            let field = |key| placement.get(key).and_then(serde_json::Value::as_str).unwrap_or("");
            let atom = if field("status") != "blocked" && placement.get("precondition_for").is_none() && field("tool") == "ask" && field("permutation") == "path-exists" { "crate::atoms::ask::exists" } else { "" };
            self.record_stamp(field("band"), field("module"), field("step_id"), field("tool"), atom, field("status"));
        }
        self.placements.push(placement);
    }
    pub(crate) fn from_operations(
        outcomes: Vec<(&'static str, OperationOutcome)>,
        module_id: &str,
    ) -> Self {
        let mut ok = true;
        let mut changed = false;
        let mut first_missing_signal = None;
        let mut failure_summary = None;
        let mut failure_detail = None;
        for (operation_id, outcome) in &outcomes {
            if outcome.changed {
                changed = true;
            }
            if !outcome.ok {
                ok = false;
                if first_missing_signal.is_none() {
                    first_missing_signal = Some(format!("{}-{}-failed", module_id, operation_id));
                    failure_summary = Some(format!("Operation '{operation_id}' in module '{module_id}' failed."));
                    let command = outcome.command.as_ref();
                    failure_detail = Some(Self::format_failure_detail(
                        &outcome.message,
                        command.map(|result| i64::from(result.code)),
                        command.map(|result| result.stderr.as_str()),
                    ));
                }
            }
        }
        Self {
            ok,
            changed,
            operation_count: outcomes.len(),
            first_missing_signal,
            failure_summary,
            failure_detail,
            placements: Vec::new(),
            stamps: Vec::new(),
        }
    }
}
