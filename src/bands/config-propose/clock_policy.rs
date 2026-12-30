use crate::interactables::{ActionOutcome, DriftSummary, Interactable};
use crate::Profile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

/// Keep clock-specific evidence in this additive marker. The generic `evidence`
/// slot stays null because its canonical receipt one-of does not admit a clock variant.
/// Unknown marker fields survive a read/refresh cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ClockMarker {
    pub(crate) profile: String,
    pub(crate) observed_timezone: String,
    pub(crate) desired_timezone: String,
    #[serde(default, flatten)]
    extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
struct ReconcileSummary {
    ok: bool,
    profile: String,
    observed_timezone: String,
    desired_timezone: String,
    proposal_id: Option<String>,
    proposal_state: &'static str,
    changed: bool,
}

#[derive(Debug)]
struct ClockReadFailure {
    phase: &'static str,
    reason: String,
    command: Option<crate::atoms::CommandObservation>,
    command_label: &'static str,
}

impl ClockReadFailure {
    fn signal(&self) -> String {
        match self.command.as_ref() {
            Some(command) if !command.ok && command.code.is_none() => {
                format!("{}-{}-exit-status-unavailable", self.command_label, self.phase)
            }
            _ => format!("{}-{}-failed", self.command_label, self.phase),
        }
    }

    fn detail(&self) -> String {
        let command = self
            .command
            .as_ref()
            .map(command_value)
            .unwrap_or(Value::Null);
        format!("{} command={command}", self.reason)
    }
}

fn command_value(command: &crate::atoms::CommandObservation) -> Value {
    json!({
        "program": command.program,
        "argv": command.args,
        "exit_code": command.code,
        "signal": Value::Null,
        "signal_observation": if command.code.is_none() && !command.ok {
            json!("not-reported-by-command-helper")
        } else {
            Value::Null
        },
        "ok": command.ok,
        "stdout": command.stdout,
        "stderr": command.stderr,
    })
}

fn command_failure_value(
    phase: &'static str,
    program: &str,
    args: &[String],
    error: &str,
) -> Value {
    json!({
        "phase": phase,
        "program": program,
        "argv": args,
        "exit_code": Value::Null,
        "signal": Value::Null,
        "signal_observation": "not-reported-by-command-helper",
        "error": error,
    })
}


pub(crate) struct ClockPolicy {
    pub(crate) interactable_id: &'static str,
    pub(crate) marker_field: &'static str,
    pub(crate) module_id: &'static str,
    pub(crate) profile_id: &'static str,
    pub(crate) desired_timezone: &'static str,
    pub(crate) accepted_timezones: &'static [&'static str],
    pub(crate) command_path: &'static str,
    pub(crate) command_env: &'static str,
    pub(crate) command_label: &'static str,
    pub(crate) already_current_label: &'static str,
    pub(crate) readback_not_desired_signal: &'static str,
    pub(crate) observation_limit: usize,
    pub(crate) timeout_secs: u64,
    pub(crate) kind: &'static str,
    pub(crate) signal_prefix: &'static str,
    pub(crate) module_authority_error: &'static str,
    pub(crate) refused_signal: &'static str,
    pub(crate) args_error: &'static str,
    pub(crate) reconcile_could_change: &'static str,
    pub(crate) run_could_change: &'static str,
    pub(crate) name: fn(&str) -> String,
    pub(crate) description: fn(&str) -> String,
    pub(crate) show_only_if: &'static str,
    pub(crate) completion_check: &'static str,
}

#[allow(non_snake_case)]
impl ClockPolicy {
        fn signal(&self, suffix: &str) -> String { format!("{}{suffix}", self.signal_prefix) }
    pub(crate) fn proposal_eligible_for_profile(&self, profile: &Profile) -> bool {

        profile.id == self.profile_id && profile.identity == self.profile_id
    }

    fn require_authority(&self, profile: &Profile) -> Result<String, String> {

        let MODULE_ID = self.module_id;

        let certificate_profile = crate::device_profile::certificate_profile()?;
        if certificate_profile != self.profile_id {
            return Err(format!("{}certificate-profile-required actual={certificate_profile}", self.signal_prefix
            ));
        }
        if !profile.modules.iter().any(|module| module == MODULE_ID) {
            return Err(self.module_authority_error.to_string());
        }
        Ok(certificate_profile)
    }

    fn timedatectl_program(&self) -> Result<String, String> {

        let TIMEDATECTL_DEFAULT = self.command_path;

        match std::env::var(self.command_env) {
            Ok(program) if !program.trim().is_empty() => Ok(program),
            Ok(_) => Err(self.signal("timedatectl-override-empty").to_string()),
            Err(std::env::VarError::NotPresent) => Ok(TIMEDATECTL_DEFAULT.to_string()),
            Err(error) => Err(format!("{}timedatectl-override-invalid: {error}", self.signal_prefix
            )),
        }
    }

    fn observe_timezone_with_program(&self,
        program: &str,
        phase: &'static str,
    ) -> Result<String, ClockReadFailure> {

        let OBSERVATION_LIMIT = self.observation_limit;
        let COMMAND_TIMEOUT_SECS = self.timeout_secs;

        let args = vec![
            "show".to_string(),
            "--property=Timezone".to_string(),
            "--value".to_string(),
        ];
        let command = crate::atoms::ask::read_only_command_with_timeout_and_limit(
            program,
            &args,
            Duration::from_secs(COMMAND_TIMEOUT_SECS),
            OBSERVATION_LIMIT,
        );
        if !command.ok || command.code != Some(0) {
            return Err(ClockReadFailure {
                phase,
                command_label: self.command_label,
                reason: format!(
                    "{}-{phase}-failed exit_code={:?} stderr={:?}",
                    self.command_label, command.code, command.stderr
                ),
                command: Some(command),
            });
        }
        if command.stdout.len() >= OBSERVATION_LIMIT {
            return Err(ClockReadFailure {
                phase,
                command_label: self.command_label,
                reason: format!("{}-{phase}-output-limit-reached", self.command_label),
                command: Some(command),
            });
        }
        let timezone = command.stdout.trim();
        if timezone.is_empty() || timezone.chars().any(char::is_control) {
            return Err(ClockReadFailure {
                phase,
                command_label: self.command_label,
                reason: format!("{}-{phase}-timezone-empty-or-malformed", self.command_label),
                command: Some(command),
            });
        }
        Ok(timezone.to_string())
    }

    fn marker_from_item(&self, item: &Interactable) -> Option<ClockMarker> {

        let MARKER_FIELD = self.marker_field;

        serde_json::from_value(item.extra.get(MARKER_FIELD)?.clone()).ok()
    }

    pub(crate) fn is_generated_proposal(&self, item: &Interactable) -> bool {
        let INTERACTABLE_ID = self.interactable_id;

        let MODULE_ID = self.module_id;
        let DESIRED_TIMEZONE = self.desired_timezone;

        if item.id != INTERACTABLE_ID || item.module_id != MODULE_ID || item.kind != self.kind {
            return false;
        }
        self.marker_from_item(item).is_some_and(|marker| {
            marker.profile == self.profile_id
                && marker.desired_timezone == DESIRED_TIMEZONE
                && !marker.observed_timezone.trim().is_empty()
                && !self.is_utc_timezone(&marker.observed_timezone)
        })
    }

    fn is_utc_timezone(&self, timezone: &str) -> bool {

        self.accepted_timezones.contains(&timezone)
    }

    fn validate_marker(&self, item: &Interactable) -> Result<ClockMarker, String> {
        let INTERACTABLE_ID = self.interactable_id;

        let MODULE_ID = self.module_id;
        let DESIRED_TIMEZONE = self.desired_timezone;

        if item.id != INTERACTABLE_ID || item.kind != self.kind || item.module_id != MODULE_ID {
            return Err(self.signal("interactable-binding-invalid").to_string());
        }
        let marker =
            self.marker_from_item(item).ok_or_else(|| self.signal("marker-invalid").to_string())?;
        if marker.profile.trim().is_empty()
            || marker.profile != marker.profile.trim()
            || marker.profile.contains('/')
            || marker.profile.contains('\\')
            || marker.profile == "."
            || marker.profile == ".."
            || marker.profile.chars().any(char::is_control)
            || marker.desired_timezone != DESIRED_TIMEZONE
            || marker.observed_timezone.trim().is_empty()
            || self.is_utc_timezone(&marker.observed_timezone)
        {
            return Err(self.signal("marker-binding-invalid").to_string());
        }
        Ok(marker)
    }

    pub(crate) fn reconcile_for_update(&self, profile: &Profile) {
        let INTERACTABLE_ID = self.interactable_id;

        let started = Instant::now();
        let result = (|| {
            if crate::device_profile::certificate_profile()? != self.profile_id {
                return Ok(());
            }
            self.reconcile_profile(profile).map(|_| ())
        })();
        if let Err(reason) = result {
            let signal = self.reconcile_failure_signal(&reason);
            let duration_ms = started.elapsed().as_millis();
            let _ = writeln!(
                std::io::stderr().lock(),
                "actor=harmonia verb=reconcile target={INTERACTABLE_ID} outcome=failed duration_ms={duration_ms} id={INTERACTABLE_ID} signal={signal}"
            );
        }
    }

    pub(crate) fn reconcile_from_certificate_value(&self, args: &[String]) -> ActionOutcome {

        match self.reconcile_from_certificate_inner(args) {
            Ok(outcome) => outcome,
            Err(reason) => ActionOutcome::failure(reason),
        }
    }

    fn reconcile_from_certificate_inner(&self, args: &[String]) -> Result<ActionOutcome, String> {

        if !args.is_empty() {
            let reason = self.args_error.to_string();
            return self.emit_reconcile_refusal(&reason);
        }
        let (profile, _) = match crate::device_profile::resolve_certificate_profile() {
            Ok(resolved) => resolved,
            Err(reason) => return self.emit_reconcile_refusal(&reason),
        };
        if let Err(reason) = self.require_authority(&profile) {
            return self.emit_reconcile_refusal(&reason);
        }
        match self.reconcile_profile(&profile) {
            Ok(summary) => ActionOutcome::receipt(self.reconcile_receipt(&summary), false, None),
            Err(reason) => self.emit_reconcile_refusal(&reason),
        }
    }

    fn reconcile_receipt(&self, summary: &ReconcileSummary) -> Value {
        let INTERACTABLE_ID = self.interactable_id;

        json!({
            "schema": "harmonia.config_state.receipt.v1",
            "config_state": "interactable",
            "id": INTERACTABLE_ID,
            "target": Value::Null,
            "reference_id": Value::Null,
            "score": Value::Null,
            "kind": self.kind,
            "before": summary.observed_timezone,
            "after": summary.observed_timezone,
            "actuator": {
                "has_run": false,
                "changed": summary.changed,
                "kind": self.kind,
                "observed": {
                    "profile": summary.profile,
                    "timezone": summary.observed_timezone,
                },
                "could-change": self.reconcile_could_change,
                "attempt": [],
                "final-state": {
                    "timezone": summary.observed_timezone,
                    "proposal_id": summary.proposal_id,
                    "proposal_state": summary.proposal_state,
                },
            },
            "ok": summary.ok,
            "first_missing_signal": "none",
        })
    }

    fn emit_reconcile_refusal(&self, reason: &str) -> Result<ActionOutcome, String> {
        let INTERACTABLE_ID = self.interactable_id;

        let receipt = json!({
            "schema": "harmonia.config_state.receipt.v1",
            "config_state": "interactable",
            "id": INTERACTABLE_ID,
            "target": Value::Null,
            "reference_id": Value::Null,
            "score": Value::Null,
            "kind": self.kind,
            "ok": false,
            "first_missing_signal": reason,
        });
        ActionOutcome::receipt(receipt, false, Some(reason.to_string()))
    }

    fn reconcile_failure_signal(&self, reason: &str) -> String {

        if reason.starts_with(&self.signal("proposal-persistence-failed")) {
            self.signal("proposal-persistence-failed").to_string()
        } else if reason.contains("proposal-id-collision") {
            self.signal("proposal-id-collision").to_string()
        } else if reason.starts_with("interactables-feed-") {
            self.signal("feed-observation-failed").to_string()
        } else if reason.starts_with(&format!("{}-read-", self.command_label)) {
            self.signal("timedatectl-read-failed").to_string()
        } else if reason.starts_with(&self.signal("timedatectl-override-")) {
            self.signal("timedatectl-override-failed").to_string()
        } else if reason.starts_with("device-profile-certificate-")
            || reason.starts_with("device-profile-profile-")
            || reason.starts_with(&self.signal("certificate-profile-"))
        {
            self.signal("certificate-failed").to_string()
        } else if reason.starts_with(&self.signal("module-authority-")) {
            self.signal("module-authority-failed").to_string()
        } else {
            self.signal("reconcile-failed").to_string()
        }
    }

    fn reconcile_profile(&self, profile: &Profile) -> Result<ReconcileSummary, String> {

        self.require_authority(profile)?;
        let program = self.timedatectl_program()?;
        let timezone = self.observe_timezone_with_program(&program, "read")
            .map_err(|failure| format!("{}: {}", failure.signal(), failure.detail()))?;
        self.reconcile_observation(profile, &timezone)
    }

    fn reconcile_observation(&self,
        profile: &Profile,
        observed_timezone: &str,
    ) -> Result<ReconcileSummary, String> {
        let INTERACTABLE_ID = self.interactable_id;
        let MARKER_FIELD = self.marker_field;
        let MODULE_ID = self.module_id;
        let DESIRED_TIMEZONE = self.desired_timezone;

        self.require_authority(profile)?;
        if observed_timezone.trim().is_empty() {
            return Err(self.signal("observed-timezone-empty").to_string());
        }
        let path = crate::ledger::database_path();
        let feed = crate::interactables::load_feed_raw(&path)?;
        let matching = feed
            .interactables
            .iter()
            .filter(|item| item.id == INTERACTABLE_ID)
            .collect::<Vec<_>>();
        if matching.iter().any(|item| !self.is_generated_proposal(item)) {
            return Err(self.signal("proposal-id-collision").to_string());
        }
        let matching_ids = matching
            .iter()
            .map(|item| item.id.clone())
            .collect::<BTreeSet<_>>();

        if self.is_utc_timezone(observed_timezone) {
            let changed = !matching.is_empty();
            if changed {
                crate::bands::config_propose::persist_feed_with_intent(
                    &path,
                    crate::bands::config_propose::FeedPersistenceIntent::Remove {
                        ids: matching_ids,
                        receipts: Vec::new(),
                    },
                )
                .map_err(|error| {
                    format!("{}proposal-persistence-failed: {error}", self.signal_prefix)
                })?;
            }
            return Ok(ReconcileSummary {
                ok: true,
                profile: profile.id.clone(),
                observed_timezone: observed_timezone.to_string(),
                desired_timezone: DESIRED_TIMEZONE.to_string(),
                proposal_id: None,
                proposal_state: if changed { "removed" } else { "absent" },
                changed,
            });
        }

        let mut prior = matching.first().map(|item| (*item).clone());
        let name = (self.name)(observed_timezone);
        let description = (self.description)(observed_timezone);
        let mut marker = prior
            .as_ref()
            .and_then(|item| self.marker_from_item(item))
            .unwrap_or_else(|| ClockMarker {
                profile: self.profile_id.to_string(),
                observed_timezone: String::new(),
                desired_timezone: DESIRED_TIMEZONE.to_string(),
                extra: serde_json::Map::new(),
            });
        marker.profile = self.profile_id.to_string();
        marker.observed_timezone = observed_timezone.to_string();
        marker.desired_timezone = DESIRED_TIMEZONE.to_string();
        let marker_value = serde_json::to_value(&marker).map_err(|error| error.to_string())?;
        let now = crate::bands::config_propose::iso8601_now();
        let mut item = match prior.take() {
            Some(item) => item,
            None => Interactable {
                id: INTERACTABLE_ID.to_string(),
                module_id: MODULE_ID.to_string(),
                name: name.clone(),
                description: description.clone(),
                kind: self.kind.to_string(),
                target_path: None,
                reference_source_path: None,
                drift: DriftSummary {
                    content: true,
                    mode: false,
                    ownership: false,
                },
                created_at: now.clone(),
                refreshed_at: now.clone(),
                available_at: Some(now.clone()),
                silenced: false,
                silenced_at: None,
                has_run: false,
                mode: None,
                owner: None,
                group: None,
                source_sha: None,
                target_sha: None,
                commits_behind: None,
                live_sha: None,
                reference_sha: None,
                recognition_score: None,
                diff: None,
                script: String::new(),
                show_only_if: String::new(),
                completion_check: String::new(),
                evidence: Value::Null,
                extra: serde_json::Map::new(),
            },
        };
        for duplicate in matching.iter().skip(1) {
            for (key, value) in &duplicate.extra {
                item.extra
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }
        }
        item.id = INTERACTABLE_ID.to_string();
        item.module_id = MODULE_ID.to_string();
        item.name = name;
        item.description = description;
        item.kind = self.kind.to_string();
        item.target_path = None;
        item.reference_source_path = None;
        item.drift = DriftSummary {
            content: true,
            mode: false,
            ownership: false,
        };
        item.diff = Some(format!(
            "observed timezone={observed_timezone}; desired timezone={DESIRED_TIMEZONE}"
        ));
        item.script = format!("harmonia interactable run {INTERACTABLE_ID}");
        item.show_only_if = self.show_only_if.to_string();
        item.completion_check = self.completion_check.to_string();
        item.extra.insert(MARKER_FIELD.to_string(), marker_value);

        let previous = matching.first().map(|item| serde_json::to_value(item));
        let current = serde_json::to_value(&item).map_err(|error| error.to_string())?;
        let unchanged = previous
            .transpose()
            .map_err(|error| error.to_string())?
            .is_some_and(|previous| previous == current)
            && matching.len() == 1;
        if unchanged {
            return Ok(ReconcileSummary {
                ok: true,
                profile: profile.id.clone(),
                observed_timezone: observed_timezone.to_string(),
                desired_timezone: DESIRED_TIMEZONE.to_string(),
                proposal_id: Some(INTERACTABLE_ID.to_string()),
                proposal_state: "current",
                changed: false,
            });
        }
        if !matching.is_empty() {
            item.refreshed_at = crate::bands::config_propose::iso8601_now();
        }
        let mut remove_ids = BTreeSet::new();
        if !matching.is_empty() {
            remove_ids.insert(INTERACTABLE_ID.to_string());
        }
        crate::bands::config_propose::persist_feed_with_intent(
            &path,
            crate::bands::config_propose::FeedPersistenceIntent::Upsert {
                entries: vec![item],
                remove_ids,
                sort_by_id: true,
            },
        )
        .map_err(|error| format!("{}proposal-persistence-failed: {error}", self.signal_prefix))?;
        Ok(ReconcileSummary {
            ok: true,
            profile: profile.id.clone(),
            observed_timezone: observed_timezone.to_string(),
            desired_timezone: DESIRED_TIMEZONE.to_string(),
            proposal_id: Some(INTERACTABLE_ID.to_string()),
            proposal_state: if matching.is_empty() {
                "offered"
            } else {
                "refreshed"
            },
            changed: true,
        })
    }

    fn run_receipt(&self,
        before: Option<&str>,
        after: Option<&str>,
        observed: Value,
        attempt: Vec<Value>,
        changed: bool,
        ok: bool,
        first_missing_signal: Option<String>,
        proposal_removed: bool,
        proposal_retained: bool,
    ) -> Value {
        let INTERACTABLE_ID = self.interactable_id;

        json!({
            "schema": "harmonia.config_state.receipt.v1",
            "config_state": "interactable",
            "id": INTERACTABLE_ID,
            "target": Value::Null,
            "reference_id": Value::Null,
            "score": Value::Null,
            "kind": self.kind,
            "before": before,
            "after": after,
            "actuator": {
                "has_run": true,
                "changed": changed,
                "kind": self.kind,
                "observed": observed,
                "could-change": self.run_could_change,
                "attempt": attempt,
                "final-state": {
                    "timezone": after,
                    "converged": after.is_some_and(|zone| self.is_utc_timezone(zone)),
                    "proposal_removed": proposal_removed,
                    "proposal_retained": proposal_retained,
                },
            },
            "ok": ok,
            "first_missing_signal": first_missing_signal.unwrap_or_else(|| "none".to_string()),
        })
    }

    fn emit_run_receipt(&self, receipt: &Value) -> Result<ActionOutcome, String> {

        let error = if receipt.get("ok").and_then(Value::as_bool) == Some(true) {
            None
        } else {
            Some(
                receipt
                    .get("first_missing_signal")
                    .and_then(Value::as_str)
                    .unwrap_or(self.refused_signal)
                    .to_string(),
            )
        };
        ActionOutcome::receipt(receipt.clone(), true, error)
    }

    fn read_failure_receipt(&self,
        phase: &'static str,
        failure: &ClockReadFailure,
        before: Option<&str>,
        attempt: Vec<Value>,
        after: Option<&str>,
        changed: bool,
        proposal_retained: bool,
    ) -> Value {

        self.run_receipt(
            before,
            after,
            json!({
                "phase": phase,
                "error": failure.reason,
                "command": failure.command.as_ref().map(command_value),
            }),
            attempt,
            changed,
            false,
            Some(failure.signal()),
            false,
            proposal_retained,
        )
    }

    fn run_refusal_receipt(&self, reason: &str) -> Value {

        self.run_receipt(
            None,
            None,
            json!({"phase":"preflight","error":reason}),
            Vec::new(),
            false,
            false,
            Some(reason.to_string()),
            false,
            true,
        )
    }

    fn authority_drift(&self, profile: &Profile) -> Option<String> {
        if profile.id != self.profile_id || profile.identity != self.profile_id {
            Some(format!(
                "{}profile-superseded expected={} actual={} identity={}",
                self.signal_prefix, self.profile_id, profile.id, profile.identity
            ))
        } else if !profile.modules.iter().any(|module| module == self.module_id) {
            Some(self.module_authority_error.to_string())
        } else {
            None
        }
    }

    fn superseded_run_receipt(&self, phase: &str, reason: &str) -> Value {
        let mut receipt = self.run_receipt(
            None,
            None,
            json!({"phase":phase,"error":reason}),
            Vec::new(),
            false,
            true,
            None,
            true,
            false,
        );
        receipt["superseded"] = json!(true);
        receipt["actuator"]["final-state"]["superseded"] = json!(true);
        receipt
    }

    fn complete_yes(
        &self,
        receipt: &Value,
        disposition: crate::ledger::CompletionDisposition,
        changed: bool,
    ) -> Result<ActionOutcome, String> {
        let path = crate::ledger::database_path();
        match crate::bands::config_propose::persist_feed_with_intent(
            &path,
            crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
                id: self.interactable_id.to_string(),
                kind: self.kind.to_string(),
                disposition,
                changed,
                receipts: vec![receipt.clone()],
            },
        ) {
            Ok(_) => ActionOutcome::receipt(receipt.clone(), true, None),
            Err(error) => {
                let reason = format!("{}completion-persistence-failed: {error}", self.signal_prefix);
                let mut failed = receipt.clone();
                failed["ok"] = json!(false);
                failed["first_missing_signal"] = json!(reason);
                failed["actuator"]["final-state"]["proposal_removed"] = json!(false);
                failed["actuator"]["final-state"]["proposal_retained"] = json!(true);
                ActionOutcome::receipt(failed, true, Some(reason))
            }
        }
    }

    pub(crate) fn run_value(&self,
        path: &Path,
        item: &Interactable,
        invocation: Option<&crate::Invocation>,
    ) -> ActionOutcome {

        match self.run_value_inner(path, item, invocation) {
            Ok(outcome) => outcome,
            Err(reason) => ActionOutcome::failure(reason),
        }
    }

    fn run_value_inner(&self,
        _path: &Path,
        item: &Interactable,
        invocation: Option<&crate::Invocation>,
    ) -> Result<ActionOutcome, String> {
        let INTERACTABLE_ID = self.interactable_id;
        let MARKER_FIELD = self.marker_field;

        let DESIRED_TIMEZONE = self.desired_timezone;

        let COMMAND_TIMEOUT_SECS = self.timeout_secs;

        if item.id != INTERACTABLE_ID || !item.extra.contains_key(MARKER_FIELD) {
            return self.emit_run_receipt(&self.run_refusal_receipt(
                &self.signal("dispatch-binding-invalid"),
            ));
        }
        let marker = match self.validate_marker(item) {
            Ok(marker) => marker,
            Err(reason) => return self.emit_run_receipt(&self.run_refusal_receipt(&reason)),
        };
        let invocation_key = match invocation.and_then(crate::Invocation::key) {
            Some(key) => key,
            None => {
                return self.emit_run_receipt(&self.run_refusal_receipt(
                    &self.signal("operator-invocation-required"),
                ));
            }
        };
        let (profile, _) = match crate::device_profile::resolve_certificate_profile() {
            Ok(resolved) => resolved,
            Err(reason) => return self.emit_run_receipt(&self.run_refusal_receipt(&reason)),
        };
        if let Some(reason) = self.authority_drift(&profile) {
            let receipt = self.superseded_run_receipt("authority", &reason);
            return self.complete_yes(
                &receipt,
                crate::ledger::CompletionDisposition::Superseded,
                false,
            );
        }
        if marker.profile != profile.id {
            let reason = format!(
                "{}profile-stale expected={} actual={}",
                self.signal_prefix, profile.id, marker.profile
            );
            let receipt = self.superseded_run_receipt("marker", &reason);
            return self.complete_yes(
                &receipt,
                crate::ledger::CompletionDisposition::Superseded,
                false,
            );
        }
        let program = match self.timedatectl_program() {
            Ok(program) => program,
            Err(reason) => return self.emit_run_receipt(&self.run_refusal_receipt(&reason)),
        };
        let before = match self.observe_timezone_with_program(&program, "read") {
            Ok(timezone) => timezone,
            Err(failure) => {
                let receipt =
                    self.read_failure_receipt("before", &failure, None, Vec::new(), None, false, true);
                return self.emit_run_receipt(&receipt);
            }
        };
        if self.is_utc_timezone(&before) {
            let receipt = self.run_receipt(
                Some(&before),
                Some(&before),
                json!({"timezone":before,"setter_skipped":self.already_current_label}),
                Vec::new(),
                false,
                true,
                None,
                true,
                false,
            );
            return self.complete_yes(
                &receipt,
                crate::ledger::CompletionDisposition::AlreadyTrue,
                false,
            );
        }
        if let Err(reason) = self.reconcile_observation(&profile, &before) {
            let receipt = self.run_receipt(
                Some(&before),
                None,
                json!({"phase":"proposal-reconcile","timezone":before,"error":reason}),
                Vec::new(),
                false,
                false,
                Some(self.reconcile_failure_signal(&reason)),
                false,
                true,
            );
            return self.emit_run_receipt(&receipt);
        }

        // The press observes again immediately before comparing and authorizing the
        // one bounded setter. This read is independent of Ruyi and source acquisition.
        let current = match self.observe_timezone_with_program(&program, "read") {
            Ok(timezone) => timezone,
            Err(failure) => {
                let receipt = self.read_failure_receipt(
                    "before-set",
                    &failure,
                    Some(&before),
                    Vec::new(),
                    None,
                    false,
                    true,
                );
                return self.emit_run_receipt(&receipt);
            }
        };
        if self.is_utc_timezone(&current) {
            let receipt = self.run_receipt(
                Some(&before),
                Some(&current),
                json!({"timezone_before":before,"timezone_before_set":current,"setter_skipped":self.already_current_label}),
                Vec::new(),
                false,
                true,
                None,
                true,
                false,
            );
            return self.complete_yes(
                &receipt,
                crate::ledger::CompletionDisposition::AlreadyTrue,
                false,
            );
        }
        if let Err(reason) = self.reconcile_observation(&profile, &current) {
            let receipt = self.run_receipt(
                Some(&current),
                None,
                json!({"phase":"proposal-reconcile-before-set","timezone":current,"error":reason}),
                Vec::new(),
                false,
                false,
                Some(self.reconcile_failure_signal(&reason)),
                false,
                true,
            );
            return self.emit_run_receipt(&receipt);
        }

        let args = vec!["set-timezone".to_string(), DESIRED_TIMEZONE.to_string()];
        let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
            self.interactable_id, json!({"timezone": DESIRED_TIMEZONE}), true,
        );
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
            "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""), "interactables", "set-clock", "",
        ));
        let reads = std::cell::Cell::new(0);
        let readback = std::cell::RefCell::new(None);
        let movement = std::cell::RefCell::new(None);
        let comparison = crate::atoms::comparison::execute_envelope_once(
            &mut envelope, Some(invocation_key),
            || {
                if reads.replace(reads.get() + 1) == 0 { return Ok(json!({"timezone":current})); }
                let result = self.observe_timezone_with_program(&program, "readback");
                let value = result.as_ref().map(|timezone| json!({"timezone":timezone}))
                    .map_err(|_| self.signal("readback-failed").to_string());
                *readback.borrow_mut() = Some(result);
                value
            },
            |timezone| {
                Ok(if timezone.get("timezone").and_then(Value::as_str).is_some_and(|zone| self.is_utc_timezone(zone)) {
                    crate::atoms::envelope::CompareOutcome::Current
                } else {
                    crate::atoms::envelope::CompareOutcome::Different
                })
            },
            |_| Ok(Value::Null), |_, _| Ok(None),
            |authorization, _, _, _, _| {
                let result = crate::set_clock::authorized_timezone_command(
                    authorization, *invocation_key, &program, DESIRED_TIMEZONE,
                    Duration::from_secs(COMMAND_TIMEOUT_SECS),
                );
                *movement.borrow_mut() = Some(result);
                Ok(Value::Null)
            },
            |_, _, _| Ok(()),
        );
        if comparison.is_err() && readback.borrow().as_ref().is_some_and(Result::is_err) {
            let attempted = movement.into_inner().ok_or(self.signal("movement-missing"))?;
            let attempt = match &attempted {
                Ok(command) => vec![command_value(command)],
                Err(error) => vec![command_failure_value("set", &program, &args, error)],
            };
            let failure = readback.into_inner().expect("readback").err().expect("failure");
            let receipt = self.read_failure_receipt("readback", &failure, Some(&current), attempt, None, false, true);
            return self.emit_run_receipt(&receipt);
        }
        let comparison = comparison.map_err(|error| format!("{}comparison-failed: {error}", self.signal_prefix))?;
        let attempted = match comparison {
            crate::atoms::envelope::CompareOutcome::Current => {
                let observation = current.clone();
                // This branch is defensive; current was freshly observed non-UTC.
                let receipt = self.run_receipt(
                    Some(&observation),
                    Some(&observation),
                    json!({"timezone":observation,"setter_skipped":self.already_current_label}),
                    Vec::new(),
                    false,
                    true,
                    None,
                    true,
                    false,
                );
                return self.complete_yes(
                    &receipt,
                    crate::ledger::CompletionDisposition::AlreadyTrue,
                    false,
                );
            }
            crate::atoms::envelope::CompareOutcome::Different => movement.into_inner().ok_or(self.signal("movement-missing"))?,
            other => return Err(format!("{}unexpected-outcome-{other:?}", self.signal_prefix)),
        };
        let attempt = match &attempted {
            Ok(command) => vec![command_value(command)],
            Err(error) => vec![command_failure_value("set", &program, &args, error)],
        };
        let set_ok = attempted
            .as_ref()
            .is_ok_and(|command| command.ok && command.code == Some(0));
        let after = match readback.into_inner().ok_or(self.signal("readback-missing"))? {
            Ok(timezone) => Some(timezone),
            Err(failure) => {
                let receipt = self.read_failure_receipt(
                    "readback",
                    &failure,
                    Some(&current),
                    attempt,
                    None,
                    false,
                    true,
                );
                return self.emit_run_receipt(&receipt);
            }
        };
        let after = after.expect("successful readback is present");
        let changed = after != current;
        let mut proposal_removed = false;
        let mut proposal_retained = true;
        let mut proposal_failure = None;
        if set_ok && self.is_utc_timezone(&after) {
            proposal_removed = true;
            proposal_retained = false;
        } else if set_ok {
            if let Err(reason) = self.reconcile_observation(&profile, &after) {
                proposal_failure = Some(format!("{}: {reason}", self.reconcile_failure_signal(&reason)));
            }
        }
        let set_failure = match attempted.as_ref() {
            Ok(command) if !set_ok => Some(format!(
                "{}-set-failed exit_code={:?} stderr={:?}",
                self.command_label, command.code, command.stderr
            )),
            Err(error) => Some(format!("{}-set-command-failed: {error}", self.command_label)),
            _ => None,
        };
        let readback_failure =
            (!self.is_utc_timezone(&after) && set_ok).then(|| self.readback_not_desired_signal.to_string());
        let first_missing_signal = set_failure
            .or(readback_failure)
            .or(proposal_failure.clone());
        let ok = set_ok && self.is_utc_timezone(&after) && proposal_failure.is_none() && proposal_removed;
        let receipt = self.run_receipt(
            Some(&current),
            Some(&after),
            json!({
                "timezone_before_set": current,
                "timezone_after_set": after,
                "set_ok": set_ok,
                "set_command": attempted.as_ref().map(command_value).unwrap_or_else(|error| json!({"error":error})),
                "proposal_reconciliation_failure": proposal_failure,
            }),
            attempt,
            changed,
            ok,
            first_missing_signal,
            proposal_removed,
            proposal_retained,
        );
        if ok {
            self.complete_yes(
                &receipt,
                crate::ledger::CompletionDisposition::Applied,
                changed,
            )
        } else {
            self.emit_run_receipt(&receipt)
        }
    }
}
