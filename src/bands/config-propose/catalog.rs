use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use crate::interactables::{is_ruyi_born_kind, FEED_SCHEMA};
use crate::bands::config_propose::json_key;

pub(crate) struct CatalogPolicy {
    pub(crate) silence_schema: &'static str,
    pub(crate) stamp_author: &'static str,
    pub(crate) touch_receipt_dir: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InteractablesFeed {
    pub(crate) schema: String,
    #[serde(default)]
    pub(crate) interactables: Vec<Interactable>,
    #[serde(default)]
    pub(crate) receipts: Vec<serde_json::Value>,
    #[serde(flatten)]
    pub(crate) extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Interactable {
    pub(crate) id: String,
    pub(crate) module_id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) description: String,
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reference_source_path: Option<PathBuf>,
    pub(crate) drift: DriftSummary,
    pub(crate) created_at: String,
    pub(crate) refreshed_at: String,
    /// UTC time when this item became available, or was last re-reported.
    /// Legacy rows omit this field and deserialize as null.
    #[serde(default)]
    pub(crate) available_at: Option<String>,
    #[serde(default)]
    pub(crate) silenced: bool,
    #[serde(default)]
    pub(crate) silenced_at: Option<String>,
    pub(crate) has_run: bool,
    #[serde(default)]
    pub(crate) mode: Option<u32>,
    #[serde(default)]
    pub(crate) owner: Option<String>,
    #[serde(default)]
    pub(crate) group: Option<String>,
    /// Local source commit compared with `target_sha` for source-shaped items.
    /// File convergence proposals have no source-commit authority, so this
    /// remains null without changing their existing shape.
    #[serde(default)]
    pub(crate) source_sha: Option<String>,
    /// Observed target commit for source-shaped items, when the possession lane
    /// can observe it without a separate source acquisition.
    #[serde(default)]
    pub(crate) target_sha: Option<String>,
    /// Number of commits from `source_sha` to `target_sha`; null means the
    /// source lane did not establish a comparable Git pair.
    #[serde(default)]
    pub(crate) commits_behind: Option<u64>,
    /// Recognition-wall evidence. These fields are additive so old feeds remain readable.
    #[serde(default)]
    pub(crate) live_sha: Option<String>,
    #[serde(default)]
    pub(crate) reference_sha: Option<String>,
    #[serde(default)]
    pub(crate) recognition_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) diff: Option<String>,
    #[serde(default)]
    pub(crate) script: String,
    #[serde(default)]
    pub(crate) show_only_if: String,
    #[serde(default)]
    pub(crate) completion_check: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub(crate) evidence: serde_json::Value,
    #[serde(flatten)]
    pub(crate) extra: serde_json::Map<String, serde_json::Value>,
}

/// Compare configuration by meaningful lines, not formatting noise. The score is
/// the shared normalized-line set divided by the known-good/reference set.
pub(crate) fn normalized_line_score(live: &str, reference: &str) -> f64 {
    use std::collections::BTreeSet;
    let lines = |text: &str| -> BTreeSet<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    let live = lines(live);
    let reference = lines(reference);
    let denominator = reference.len();
    if denominator == 0 {
        0.0
    } else {
        live.intersection(&reference).count() as f64 / denominator as f64
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RecognitionCandidate<'a> {
    pub(crate) reference_id: &'a str,
    pub(crate) bytes: &'a [u8],
}
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RecognitionResult {
    pub(crate) score: f64,
    pub(crate) reference_id: String,
}
pub(crate) fn recognize_against_known_goods(
    live: &[u8],
    candidates: &[RecognitionCandidate<'_>],
) -> Option<RecognitionResult> {
    candidates
        .iter()
        .map(|c| RecognitionResult {
            score: normalized_line_score(
                &String::from_utf8_lossy(live),
                &String::from_utf8_lossy(c.bytes),
            ),
            reference_id: c.reference_id.to_string(),
        })
        .max_by(|a, b| {
            a.score
                .total_cmp(&b.score)
                .then_with(|| b.reference_id.cmp(&a.reference_id))
        })
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DriftSummary {
    pub(crate) content: bool,
    pub(crate) mode: bool,
    pub(crate) ownership: bool,
}

/// A value produced by an interactable action without writing to stdout.
#[derive(Debug, Clone)]
pub(crate) struct ActionOutcome {
    pub(crate) value: Option<Value>,
    pub(crate) error: Option<String>,
}

impl ActionOutcome {
    pub(crate) fn no_output() -> Self {
        Self { value: None, error: None }
    }

    pub(crate) fn failure(error: impl Into<String>) -> Self {
        Self { value: None, error: Some(error.into()) }
    }

    pub(crate) fn value_failure(value: Value, error: impl Into<String>) -> Self {
        Self { value: Some(value), error: Some(error.into()) }
    }

    pub(crate) fn receipt(value: Value, pretty: bool, error: Option<String>) -> Result<Self, String> {
        if pretty {
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        } else {
            serde_json::to_string(&value).map_err(|e| e.to_string())?
        };
        Ok(Self { value: Some(value), error })
    }
}
pub(crate) fn make_feed(interactables: Vec<Interactable>) -> InteractablesFeed {
    InteractablesFeed {
        schema: FEED_SCHEMA.to_string(),
        interactables,
        receipts: Vec::new(),
        extra: serde_json::Map::new(),
    }
}

pub(crate) fn load_feed(path: &Path) -> Result<InteractablesFeed, String> {
    let mut feed = load_feed_raw(path)?;
    feed.interactables
        .retain(|item| item.kind != "engine-replacement");
    Ok(feed)
}

pub(crate) fn ruyi_born_proposals() -> Result<Vec<Value>, String> {
    let feed = load_feed(&crate::ledger::database_path())?;
    Ok(feed
        .interactables
        .iter()
        .filter(|item| is_ruyi_born_kind(&item.kind))
        .map(|item| {
            serde_json::json!({
                "id": item.id.clone(),
                "kind": item.kind.clone(),
                "name": item.name.clone(),
                "description": item.description.clone(),
                "evidence": item.evidence.clone(),
                "refreshed_at": item.refreshed_at.clone(),
                "silenced": item.silenced
            })
        })
        .collect())
}

pub(crate) fn load_feed_raw(_path: &Path) -> Result<InteractablesFeed, String> {
    crate::ledger::load_proposals()
}

pub(crate) fn pending_config_proposal_count() -> usize {
    load_feed(&crate::ledger::database_path())
        .map(|feed| {
            feed.interactables
                .iter()
                .filter(|item| !json_key::is_satisfied(item))
                .count()
        })
        .unwrap_or(0)
}
/// Return proposals without writing or printing. `None` includes both states;
/// `Some(true)` selects silenced rows and `Some(false)` selects active rows.
pub(crate) fn list_value(silenced: Option<bool>) -> Result<InteractablesFeed, String> {
    let mut feed = load_feed(&crate::ledger::database_path())?;
    feed.interactables.retain(|item| {
        silenced.map_or(true, |wanted| item.silenced == wanted) && !json_key::is_satisfied(item)
    });
    Ok(feed)
}

pub(crate) fn silence_value(id: &str, silenced: bool) -> Result<Value, String> {
    let item = crate::ledger::with_proposal_transaction(|connection| {
        let mut item = crate::ledger::load_proposal_on(connection, id)?
            .ok_or_else(|| format!("interactable-unknown-id {id}"))?;
        item.silenced = silenced;
        item.silenced_at = if silenced {
            Some(crate::bands::config_propose::iso8601_now())
        } else {
            None
        };
        crate::ledger::set_proposal_silence_on(connection, &item)?;
        Ok(item)
    })?;
    Ok(serde_json::json!({
        "schema": crate::interactables::CATALOG_POLICY.silence_schema,
        "ok": true,
        "converged": true,
        "id": item.id,
        "silenced": item.silenced,
        "silenced_at": item.silenced_at,
        "stamps": [{"by": crate::interactables::CATALOG_POLICY.stamp_author, "at": crate::bands::config_propose::iso8601_now()}],
    }))
}

pub(crate) fn inspect_value(id: &str) -> Result<Interactable, String> {
    let item = crate::ledger::load_proposal(id)?
        .ok_or_else(|| format!("interactable-unknown-id {id}"))?;
    item.diff.as_deref()
        .ok_or_else(|| format!("interactable-diff-absent {id}"))?;
    Ok(item)
}

/// Execute one interactable and return its receipt without writing to stdout.
pub(crate) fn run_value(id: &str, invocation: Option<&crate::Invocation>) -> ActionOutcome {
    interactable_run_args_value(&[id.to_owned()], invocation)
}

pub(crate) fn interactable_run_args_value(
    args: &[String],
    invocation: Option<&crate::Invocation>,
) -> ActionOutcome {
    let [id] = args else {
        return ActionOutcome::failure("config-proposal accept requires exactly one <id>".to_string());
    };
    let _run_lock = match crate::try_acquire_engine_run_lock() {
        Ok(guard) => guard,
        Err(error) => return ActionOutcome::failure(error.signal()),
    };
    let _touch = crate::atoms::touch::TouchGuard::start();
    let (profile_id, profile_error) = match crate::device_profile::resolve_certificate_profile() {
        Ok((profile, _)) => {
            crate::atoms::touch::attach(crate::atoms::touch::load(
                &crate::bands::renew_self::engine_source_root(), &profile.id,
            ));
            (profile.id, None)
        }
        Err(error) => ("interactable".to_owned(), Some(error)),
    };
    if let Err(error) = crate::atoms::r#do::ritual::guard_unarmed_act(
        invocation.and_then(crate::Invocation::key), &profile_id,
    ) {
        return ActionOutcome::failure(error);
    }
    let mut pressed_kind = None;
    let result: Result<ActionOutcome, String> = (|| {
        // Run is a mutation: import a pre-molt feed before the first keyed lookup.
        drop(crate::ledger::writer()?);
        let path = crate::ledger::database_path();
        let Some(item) = crate::ledger::load_proposal(id)? else {
            let feed = make_feed(Vec::new());
            if crate::interactables::has_current_completion(&feed, id)? {
                return Ok(ActionOutcome::no_output());
            }
            return Err(format!("interactable-unknown-id {id}"));
        };
        pressed_kind = Some(item.kind.clone());
        if let Some(target) = item.target_path.as_deref() {
            crate::atoms::touch::declare_press_target(target, "interactable");
        }
        let mut feed = make_feed(vec![item.clone()]);
        let position = 0;
        crate::interactables::dispatch_item(&path, &mut feed, position, &item, invocation)
    })();
    let mut receipt = crate::atoms::touch::receipt();
    if let Some(object) = receipt.as_object_mut() {
        object.insert("id".into(), serde_json::json!(args.first()));
        object.insert("kind".into(), serde_json::json!(pressed_kind));
        if let Some(error) = profile_error {
            object.insert("profile_error".into(), serde_json::json!(error));
        }
    }
    let directory = Path::new(crate::interactables::CATALOG_POLICY.touch_receipt_dir);
    if crate::atoms::attest::ensure_engine_dir(directory).is_ok() {
        if let Ok(bytes) = serde_json::to_vec_pretty(&receipt) {
            let target = directory.join("touch.json");
            let _ = match crate::atoms::ask::nofollow_metadata(&target) {
                Ok(metadata) if metadata.file_type().is_file() =>
                    crate::atoms::attest::put_engine_file_owned(&target, &bytes, metadata.mode() & 0o7777, metadata.uid(), metadata.gid()),
                Ok(_) => Err(std::io::Error::other(format!("touch-receipt-target-not-regular {}", target.display()))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound =>
                    crate::atoms::attest::put_engine_file(&target, &bytes, 0o644),
                Err(error) => Err(error),
            };
        }
    }
    result.unwrap_or_else(ActionOutcome::failure)
}
