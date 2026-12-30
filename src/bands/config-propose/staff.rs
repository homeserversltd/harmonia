//! A ConfigPlane row carries one staff declaration, not a continuation.
use super::{accept::read_config_act_manifest, iso8601_now, persist_feed_with_intent, FeedPersistenceIntent};
use crate::atoms::comparison::DiffDecision;
use crate::interactables::{load_feed, ActionOutcome, DriftSummary, Interactable};
use crate::tools::ladder::{load_ladder_manifest_with_context, validate_ladder, LadderManifest, ValidatedStep};
use crate::tools::staff::{send_id, Proposal};
use crate::{Invocation, OperationOutcome};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const MARKER: &str = "staff_proposal";

#[derive(Deserialize, Serialize)]
struct Binding {
    step_id: String,
    manifest_sha256: String,
    arguments_sha256: String,
    #[serde(default)]
    execution_sha256: String,
    selected_profile_index: Option<PathBuf>,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else {
        std::env::current_dir().map(|cwd| cwd.join(path)).map_err(|e| e.to_string())
    }
}

impl Binding {
    fn id(&self, module_id: &str, path: &Path) -> Result<String, String> {
        let identity = serde_json::json!({
            "marker": MARKER,
            "module_id": module_id,
            "manifest_path": path,
            "step_id": self.step_id,
            "selected_profile_index": self.selected_profile_index,
            "execution_sha256": self.execution_sha256,
        });
        let identity = serde_json::to_vec(&identity).map_err(|e| e.to_string())?;
        Ok(format!("config-proposal-{}", digest(&identity)))
    }

    fn check_step(&self, module_id: &str, path: &Path) -> Result<ValidatedStep, String> {
        if !path.is_absolute() || path.file_name().and_then(|p| p.to_str()) != Some("manifest.json")
            || path.parent().and_then(Path::file_name).and_then(|p| p.to_str()) != Some(module_id)
            || self.selected_profile_index.as_ref().is_some_and(|index| !index.is_absolute())
        {
            return Err("staff-proposal-manifest-binding-invalid".into());
        }
        let before = read_config_act_manifest(path)?;
        let manifest = load_ladder_manifest_with_context(path, false, self.selected_profile_index.as_deref())?;
        if manifest.id != module_id || manifest.category.as_deref() != Some("interactable") {
            return Err("staff-proposal-module-binding-invalid".into());
        }
        let step = validate_ladder(&manifest).map_err(|err| err.first_missing_signal())?
            .into_iter().find(|step| step.step_id == self.step_id && step.tool == "staff"
                && step.permutation == "propose")
            .ok_or("staff-proposal-step-binding-stale")?;
        if arguments_digest(&step)? != self.arguments_sha256 {
            return Err("staff-proposal-arguments-stale".into());
        }
        let execution_sha = super::proposals::canonical_offer_digest(
            module_id, self.selected_profile_index.as_deref(),
            std::slice::from_ref(&step), &[], &serde_json::Value::Null,
        )?;
        if self.execution_sha256.is_empty() || execution_sha != self.execution_sha256 {
            return Err("staff-proposal-execution-binding-stale".into());
        }
        if read_config_act_manifest(path)? != before {
            return Err("staff-proposal-manifest-changed-during-validation".into());
        }
        Ok(step)
    }
}

fn arguments_digest(step: &ValidatedStep) -> Result<String, String> {
    serde_json::to_vec(&step.args).map(|bytes| digest(&bytes)).map_err(|e| e.to_string())
}

/// Update has no invocation or apply capability at this seam.
pub(crate) fn observe_step(manifest: &LadderManifest, step: &ValidatedStep) -> Result<OperationOutcome, String> {
    let path = absolute(&manifest.base_dir.join("manifest.json"))?;
    let selected_profile_index = manifest.selected_profile_index.as_deref().map(absolute).transpose()?;
    let execution_sha256 = super::proposals::canonical_offer_digest(
        &manifest.id, selected_profile_index.as_deref(),
        std::slice::from_ref(step), &[], &serde_json::Value::Null,
    )?;
    let binding = Binding {
        step_id: step.step_id.clone(),
        manifest_sha256: digest(&read_config_act_manifest(&path)?),
        arguments_sha256: arguments_digest(step)?,
        execution_sha256,
        selected_profile_index,
    };
    let checked = binding.check_step(&manifest.id, &path)?;
    let intent = Proposal::from_args(&checked.args)?;
    let send = send_id(&step.step_id, "observe");
    let decision = intent.observe(&send)?;
    binding.check_step(&manifest.id, &path)?;

    let ledger = crate::ledger::database_path();
    let id = binding.id(&manifest.id, &path)?;
    let feed = load_feed(&ledger)?;
    let mut remove_ids: BTreeSet<_> = feed.interactables.iter().filter(|item| {
        item.module_id == manifest.id && item.extra.get(MARKER)
            .and_then(|marker| marker["step_id"].as_str()) == Some(step.step_id.as_str())
    }).map(|item| item.id.clone()).collect();
    let mut entries = Vec::new();
    if decision == DiffDecision::Different {
        remove_ids.remove(&id);
        if !feed.interactables.iter().any(|item| item.id == id) {
            let now = iso8601_now();
            entries.push(Interactable {
                id: id.clone(), module_id: manifest.id.clone(),
                name: format!("{}: {}", manifest.id, step.step_id),
                description: format!("{} reported drift; accept to run {}.", intent.observe_intent, intent.act_intent),
                kind: "hard-stamp".into(), target_path: None, reference_source_path: Some(path),
                drift: DriftSummary { content: true, mode: false, ownership: false },
                created_at: now.clone(), refreshed_at: now.clone(), available_at: Some(now),
                silenced: false, silenced_at: None, has_run: false,
                mode: None, owner: None, group: None, source_sha: None, target_sha: None,
                commits_behind: None, live_sha: None, reference_sha: Some(binding.manifest_sha256.clone()),
                recognition_score: None, diff: None,
                script: format!("harmonia interactable run {id}"),
                show_only_if: "staff_state=drift".into(), completion_check: "staff_state=current".into(),
                evidence: json!({"observe_intent": intent.observe_intent, "act_intent": intent.act_intent}),
                extra: [(MARKER.into(), json!(binding))].into_iter().collect(),
            });
        }
    }
    if !entries.is_empty() || !remove_ids.is_empty() {
        persist_feed_with_intent(&ledger, FeedPersistenceIntent::Upsert {
            entries, remove_ids, sort_by_id: true,
        })?;
    }
    let offered = if decision == DiffDecision::Different { id.as_str() } else { "none" };
    Ok(OperationOutcome {
        ok: true, changed: false, skipped: false, command: None,
        message: format!("staff propose stop={} diff={decision:?} executed=false intent_id={send} proposal_id={offered}",
            intent.observe_intent),
    })
}

/// CLI and GUI both reach this only through the keyed interactable door. The
/// engine run lock held by that door also excludes concurrent profile updates.
pub(crate) fn run(
    ledger: &Path, item: &Interactable, invocation: Option<&Invocation>,
) -> Result<ActionOutcome, String> {
    let key = invocation.and_then(Invocation::key).ok_or("staff-proposal-owner-acceptance-required")?;
    let binding: Binding = serde_json::from_value(item.extra[MARKER].clone())
        .map_err(|_| "staff-proposal-binding-invalid")?;
    let path = item.reference_source_path.as_deref().ok_or("staff-proposal-manifest-binding-missing")?;
    if item.has_run || item.target_path.is_some() || item.id != binding.id(&item.module_id, path)?
        || item.reference_sha.as_deref() != Some(binding.manifest_sha256.as_str())
    {
        return Err("staff-proposal-id-binding-invalid".into());
    }
    let step = binding.check_step(&item.module_id, path)?;
    let intent = Proposal::from_args(&step.args)?;
    let outcome = intent.accept(&binding.step_id, key, || {
        binding.check_step(&item.module_id, path).map(|_| ())
    })?;
    persist_feed_with_intent(ledger, FeedPersistenceIntent::CompleteYes {
        id: item.id.clone(), kind: item.kind.clone(),
        disposition: if outcome["executed"].as_bool() == Some(true) {
            crate::ledger::CompletionDisposition::Applied
        } else {
            crate::ledger::CompletionDisposition::AlreadyTrue
        },
        changed: outcome["changed"].as_bool() == Some(true), receipts: Vec::new(),
    })?;
    ActionOutcome::receipt(json!({
        "schema": "harmonia.interactables.hard_stamp.receipt.v1",
        "ok": true, "id": item.id, "kind": "hard-stamp",
        "staff_proposal": {"step_id": binding.step_id, "manifest_sha256": binding.manifest_sha256,
            "execution_sha256": binding.execution_sha256,
            "accepted": true, "observe_intent": intent.observe_intent, "act_intent": intent.act_intent,
            "outcome": outcome},
    }), true, None)
}

pub(crate) fn offer_is_current(item: &Interactable) -> bool {
    let Some(value) = item.extra.get(MARKER) else { return false; };
    let Ok(binding) = serde_json::from_value::<Binding>(value.clone()) else { return false; };
    let Some(path) = item.reference_source_path.as_deref() else { return false; };
    !item.has_run && item.target_path.is_none()
        && item.reference_sha.as_deref() == Some(binding.manifest_sha256.as_str())
        && binding.id(&item.module_id, path).is_ok_and(|expected| expected == item.id)
        && binding.check_step(&item.module_id, path).is_ok()
}
