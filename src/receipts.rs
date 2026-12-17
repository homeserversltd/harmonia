use crate::*;
use serde_json::json;
use std::cell::RefCell;
use std::rc::Rc;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub(crate) struct ReceiptCarrier {
    run_id: Option<String>,
    intent_id: Option<String>,
    active_kernel: Option<serde_json::Value>,
    atom_stamps: Vec<crate::atoms::envelope::AtomStamp>,
    json_run_stdout: bool,
    receipt_directory: Option<PathBuf>,
    proposal_observation: Option<Option<usize>>,
    content_prior_head: Option<Option<String>>,
    beam_receipt: Option<serde_json::Value>,
    update_set_receipt: Option<serde_json::Value>,
    content_seat_receipt: Option<serde_json::Value>,
    preflight_receipt: Option<serde_json::Value>,
    sibling_paths: BTreeMap<SiblingReceipt, PathBuf>,
    config_source_step: Option<String>,
    config_active_lane: Option<String>,
    config_witnesses: BTreeMap<(String, String, String, String), serde_json::Value>,
    config_recognitions: BTreeMap<String, serde_json::Value>,
}

type ReceiptRef = Rc<RefCell<ReceiptCarrier>>;
thread_local! {
    static ACTIVE_RECEIPT: RefCell<Option<ReceiptRef>> = const { RefCell::new(None) };
}

fn active_receipt() -> Option<ReceiptRef> {
    ACTIVE_RECEIPT.with(|active| active.borrow().clone())
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum SiblingReceipt { Beam, UpdateSet, ContentSeat, Preflight }

impl ReceiptCarrier {
    fn sibling(&self, kind: SiblingReceipt) -> &Option<serde_json::Value> {
        match kind {
            SiblingReceipt::Beam => &self.beam_receipt,
            SiblingReceipt::UpdateSet => &self.update_set_receipt,
            SiblingReceipt::ContentSeat => &self.content_seat_receipt,
            SiblingReceipt::Preflight => &self.preflight_receipt,
        }
    }

    fn sibling_mut(&mut self, kind: SiblingReceipt) -> &mut Option<serde_json::Value> {
        match kind {
            SiblingReceipt::Beam => &mut self.beam_receipt,
            SiblingReceipt::UpdateSet => &mut self.update_set_receipt,
            SiblingReceipt::ContentSeat => &mut self.content_seat_receipt,
            SiblingReceipt::Preflight => &mut self.preflight_receipt,
        }
    }
}

pub(crate) fn sibling_receipt(kind: SiblingReceipt, path: &Path) -> Option<serde_json::Value> {
    active_receipt().and_then(|carrier| {
        let carrier = carrier.borrow();
        (carrier.sibling_paths.get(&kind).map(PathBuf::as_path) == Some(path))
            .then(|| carrier.sibling(kind).clone()).flatten()
    })
}

pub(crate) fn update_set_for_boundary(boundary: &Path) -> Option<serde_json::Value> {
    active_receipt().and_then(|carrier| {
        let carrier = carrier.borrow();
        let parent = carrier.sibling_paths.get(&SiblingReceipt::UpdateSet)?.parent()?;
        boundary.starts_with(parent).then(|| carrier.update_set_receipt.clone()).flatten()
    })
}

pub(crate) fn write_sibling_receipt(path: &Path, value: &serde_json::Value, kind: SiblingReceipt) -> Result<(), String> {
    let stamped = crate::atoms::attest::write_json_atomic_stamped(path, value)?;
    if let Some(carrier) = active_receipt() {
        let mut carrier = carrier.borrow_mut();
        *carrier.sibling_mut(kind) = Some(stamped);
        carrier.sibling_paths.insert(kind, path.to_path_buf());
    }
    Ok(())
}

/// Install a fresh press while inheriting the enclosing invocation's identity.
pub(crate) struct ReceiptCarrierGuard {
    previous: Option<ReceiptRef>,
}
impl ReceiptCarrierGuard {
    pub(crate) fn start() -> Self {
        let previous = active_receipt();
        let mut carrier = ReceiptCarrier::default();
        if let Some(outer) = &previous {
            let outer = outer.borrow();
            carrier.run_id = outer.run_id.clone();
            carrier.intent_id = outer.intent_id.clone();
            carrier.active_kernel = outer.active_kernel.clone();
            carrier.json_run_stdout = outer.json_run_stdout;
            carrier.receipt_directory = outer.receipt_directory.clone();
            carrier.proposal_observation = outer.proposal_observation;
            carrier.config_source_step = outer.config_source_step.clone();
            carrier.config_active_lane = outer.config_active_lane.clone();
        }
        ACTIVE_RECEIPT.with(|active| active.replace(Some(Rc::new(RefCell::new(carrier)))));
        Self { previous }
    }
}
impl Drop for ReceiptCarrierGuard {
    fn drop(&mut self) {
        if let Some(outer) = &self.previous {
            if let Some(inner) = active_receipt() {
                outer.borrow_mut().atom_stamps.extend(
                    std::mem::take(&mut inner.borrow_mut().atom_stamps),
                );
            }
        }
        ACTIVE_RECEIPT.with(|active| { active.replace(self.previous.take()); });
    }
}

// Field guards share a carrier, creating a temporary one only when needed.
struct ReceiptLease { carrier: ReceiptRef, installed: bool }
impl ReceiptLease {
    fn acquire() -> Self {
        if let Some(carrier) = active_receipt() { return Self { carrier, installed: false }; }
        let carrier = Rc::new(RefCell::new(ReceiptCarrier::default()));
        ACTIVE_RECEIPT.with(|active| { active.replace(Some(Rc::clone(&carrier))); });
        Self { carrier, installed: true }
    }
}
impl Drop for ReceiptLease {
    fn drop(&mut self) {
        if self.installed { ACTIVE_RECEIPT.with(|active| { active.replace(None); }); }
    }
}

pub(crate) struct ConfigSourceStepGuard { lease: ReceiptLease, previous: Option<String> }
impl ConfigSourceStepGuard {
    pub(crate) fn enter(step_id: &str) -> Self {
        let lease = ReceiptLease::acquire();
        let previous = lease.carrier.borrow_mut().config_source_step.replace(step_id.to_owned());
        Self { lease, previous }
    }
}
impl Drop for ConfigSourceStepGuard {
    fn drop(&mut self) { self.lease.carrier.borrow_mut().config_source_step = self.previous.take(); }
}
pub(crate) fn config_source_step() -> Option<String> {
    active_receipt().and_then(|carrier| carrier.borrow().config_source_step.clone())
}

pub(crate) struct ConfigActiveLaneGuard { lease: ReceiptLease, previous: Option<String> }
impl ConfigActiveLaneGuard {
    pub(crate) fn enter(lane: Option<&str>) -> Self {
        let lease = ReceiptLease::acquire();
        let previous = std::mem::replace(&mut lease.carrier.borrow_mut().config_active_lane, lane.map(str::to_owned));
        Self { lease, previous }
    }
}
impl Drop for ConfigActiveLaneGuard {
    fn drop(&mut self) { self.lease.carrier.borrow_mut().config_active_lane = self.previous.take(); }
}
pub(crate) fn config_active_lane() -> Option<String> {
    active_receipt().and_then(|carrier| carrier.borrow().config_active_lane.clone())
}

/// Reuse the enclosing press, or retain a temporary carrier for standalone preflight.
pub(crate) struct ContentPriorHeadGuard { _lease: ReceiptLease }
impl ContentPriorHeadGuard {
    pub(crate) fn enter() -> Self { Self { _lease: ReceiptLease::acquire() } }
}

pub(crate) fn captured_content_prior_head() -> Option<Option<String>> {
    active_receipt().and_then(|carrier| carrier.borrow().content_prior_head.clone())
}

pub(crate) fn set_content_prior_head(prior: Option<Option<String>>) {
    let carrier = active_receipt().expect("content prior head requires an active receipt carrier");
    carrier.borrow_mut().content_prior_head = prior;
}

pub(crate) struct KernelGuard { lease: ReceiptLease, previous: Option<serde_json::Value> }
impl KernelGuard {
    pub(crate) fn enter(kernel: Option<serde_json::Value>) -> Self {
        let lease = ReceiptLease::acquire();
        let previous = std::mem::replace(&mut lease.carrier.borrow_mut().active_kernel, kernel);
        Self { lease, previous }
    }
}
impl Drop for KernelGuard {
    fn drop(&mut self) { self.lease.carrier.borrow_mut().active_kernel = self.previous.take(); }
}

#[allow(dead_code)]
pub(crate) fn active_kernel() -> Option<serde_json::Value> {
    active_receipt().and_then(|carrier| carrier.borrow().active_kernel.clone())
}

#[allow(dead_code)]
pub(crate) fn record_atom_stamp(stamp: crate::atoms::envelope::AtomStamp) {
    if let Some(carrier) = active_receipt() { carrier.borrow_mut().atom_stamps.push(stamp); }
}

pub(crate) fn take_atom_stamps() -> Vec<crate::atoms::envelope::AtomStamp> {
    active_receipt().map(|carrier| std::mem::take(&mut carrier.borrow_mut().atom_stamps)).unwrap_or_default()
}

pub(crate) struct ProposalObservationGuard {
    lease: ReceiptLease,
    previous: Option<Option<usize>>,
}

fn observe_pending_proposals() -> Option<usize> {
    crate::interactables::load_feed(&crate::ledger::database_path())
        .ok().map(|feed| feed.interactables.iter()
            .filter(|item| !crate::interactables::json_key::is_satisfied(item)).count())
}

impl ProposalObservationGuard {
    pub(crate) fn enter() -> Self {
        let lease = ReceiptLease::acquire();
        let previous = lease.carrier.borrow().proposal_observation;
        let observed = previous.unwrap_or_else(observe_pending_proposals);
        lease.carrier.borrow_mut().proposal_observation = Some(observed);
        Self { lease, previous }
    }
}

impl Drop for ProposalObservationGuard {
    fn drop(&mut self) {
        self.lease.carrier.borrow_mut().proposal_observation = self.previous;
    }
}

pub(crate) struct RunIdGuard { lease: ReceiptLease, previous: Option<String> }

impl RunIdGuard {
    pub(crate) fn enter(run_id: &str) -> Self {
        let lease = ReceiptLease::acquire();
        let previous = lease.carrier.borrow_mut().run_id.replace(run_id.to_owned());
        Self { lease, previous }
    }
}
impl Drop for RunIdGuard {
    fn drop(&mut self) { self.lease.carrier.borrow_mut().run_id = self.previous.take(); }
}

pub(crate) struct IntentIdGuard { lease: ReceiptLease, previous: Option<String> }
impl IntentIdGuard {
    pub(crate) fn enter(intent_id: Option<&str>) -> Self {
        let lease = ReceiptLease::acquire();
        let previous = std::mem::replace(&mut lease.carrier.borrow_mut().intent_id, intent_id.map(str::to_owned));
        Self { lease, previous }
    }
}
impl Drop for IntentIdGuard {
    fn drop(&mut self) { self.lease.carrier.borrow_mut().intent_id = self.previous.take(); }
}

pub(crate) fn active_intent_id() -> Option<String> {
    active_receipt().and_then(|carrier| carrier.borrow().intent_id.clone())
}

pub(crate) fn bind_run_intent(receipt: &mut serde_json::Value) {
    if let Some(intent_id) = active_intent_id() {
        receipt["intent_id"] = json!(intent_id);
    }
}

pub(crate) struct JsonRunStdoutGuard { lease: ReceiptLease, previous: bool }
impl JsonRunStdoutGuard {
    pub(crate) fn enter(enabled: bool) -> Self {
        let lease = ReceiptLease::acquire();
        let previous = std::mem::replace(&mut lease.carrier.borrow_mut().json_run_stdout, enabled);
        Self { lease, previous }
    }
}
impl Drop for JsonRunStdoutGuard {
    fn drop(&mut self) { self.lease.carrier.borrow_mut().json_run_stdout = self.previous; }
}
pub(crate) fn json_run_stdout() -> bool {
    active_receipt().is_some_and(|carrier| carrier.borrow().json_run_stdout)
}

pub(crate) fn write_json(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    crate::atoms::attest::write_json_atomic(path, value)
}

pub(crate) fn persist_engine_run_receipt(path: &Path, receipt: &serde_json::Value) -> Result<bool, String> {
    // A read-only no-op must not attempt a replacement. Normal writable plan
    // receipts remain available to the CLI and other readers.
    if receipt["mutation"].as_bool() == Some(false)
        && receipt["changed"].as_bool() == Some(false)
        && receipt["ok"].as_bool() == Some(true)
        && receipt["overall_ok"].as_bool() == Some(true)
    {
        use std::os::unix::ffi::OsStrExt;
        if let Some(parent) = path.parent() {
            if let Ok(parent) = std::ffi::CString::new(parent.as_os_str().as_bytes()) {
                if unsafe { libc::faccessat(libc::AT_FDCWD, parent.as_ptr(), libc::W_OK, libc::AT_EACCESS) } != 0 {
                    let error = std::io::Error::last_os_error();
                    if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EROFS)) {
                        return Ok(false);
                    }
                }
            }
        }
    }
    write_json(path, receipt).map(|()| true)
}

/// Observe the current run without minting a new one.
pub(crate) fn active_run_id() -> Option<String> {
    active_receipt().and_then(|carrier| carrier.borrow().run_id.clone())
}

pub(crate) fn run_id_from_stamp() -> String {
    if let Some(run_id) = active_run_id() {
        return run_id;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("run-{nanos}")
}

pub(crate) struct ReceiptScopeGuard { lease: ReceiptLease, previous: Option<PathBuf> }
impl ReceiptScopeGuard {
    pub(crate) fn enter(path: &Path) -> Self {
        let lease = ReceiptLease::acquire();
        let previous = lease.carrier.borrow_mut().receipt_directory.replace(absolute_receipt_path(path));
        Self { lease, previous }
    }
}
impl Drop for ReceiptScopeGuard {
    fn drop(&mut self) { self.lease.carrier.borrow_mut().receipt_directory = self.previous.take(); }
}

fn absolute_receipt_path(path: &Path) -> PathBuf {
    if path.is_absolute() { path.to_path_buf() }
    else { std::env::current_dir().unwrap_or_default().join(path) }
}

/// Only receipt files receive the press identity; appliance settings and other
/// JSON documents using the same atomic writer retain their original shape.
pub(crate) fn receipt_run_id(path: &Path) -> Option<String> {
    let path = absolute_receipt_path(path);
    let in_receipts = path.starts_with("/var/lib/harmonia/receipts")
        || active_receipt().is_some_and(|carrier| carrier.borrow().receipt_directory.as_ref().is_some_and(|root| path.starts_with(root)));
    if !in_receipts { return None; }
    active_run_id()
}

pub(crate) fn is_current_run_receipt(receipt: &serde_json::Value) -> bool {
    active_run_id().as_ref().is_none_or(|run_id| {
        receipt.get("run_id").and_then(serde_json::Value::as_str) == Some(run_id.as_str())
    })
}

pub(crate) fn receipt_root_for(receipt_dir: &Path) -> PathBuf {
    receipt_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| receipt_dir.to_path_buf())
}

pub(crate) struct ProfileLedgerEntry<'a> {
    pub module_id: &'a str,
    pub ok: bool,
    pub changed: bool,
    pub operation_count: usize,
    pub first_missing_signal: &'a str,
    pub receipt_dir: &'a Path,
    pub module_version: Option<&'a str>,
    pub step: Option<&'a str>,
    pub error: Option<&'a str>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ProfileLedgerWriteReport {
    pub(crate) unparsable_lines: usize,
    pub(crate) read_warnings: Vec<String>,
}

pub(crate) fn write_profile_ledger_run(
    _receipt_dir: &Path, _latest_path: Option<&Path>, profile: &Profile,
    run_id: &str, entries: &[ProfileLedgerEntry<'_>],
) -> Result<ProfileLedgerWriteReport, String> {
    match crate::ledger::record(profile, run_id, entries) {
        Ok(()) => Ok(ProfileLedgerWriteReport::default()),
        Err(error) => {
            let signal = crate::deeds::coded_signal(&error);
            crate::deeds::reporting_failure("profile_ledger", &signal);
            let _ = crate::deeds::record("profile-ledger", crate::ledger::DATABASE, false, false,
                None, Some(run_id), None, Some(&signal), None);
            Ok(ProfileLedgerWriteReport { unparsable_lines: 0, read_warnings: vec![signal] })
        }
    }
}

fn update_run_receipt_projection(
    receipt_dir: &Path,
    report: &ProfileLedgerWriteReport,
) -> Result<(), String> {
    let path = receipt_dir.join("run.json");
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| format!("run-receipt-projection-observe-failed {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!("run-receipt-projection-collision {}", path.display()));
    }
    let bytes = fs::read(&path)
        .map_err(|error| format!("run-receipt-projection-read-failed {}: {error}", path.display()))?;
    let mut receipt = serde_json::from_slice::<serde_json::Value>(&bytes)
        .map_err(|error| format!("run-receipt-projection-parse-failed {}: {error}", path.display()))?;
    if receipt.get("schema").and_then(serde_json::Value::as_str)
        != Some("harmonia.run_profile.v1")
    {
        return Err(format!("run-receipt-projection-schema-mismatch {}", path.display()));
    }
    if !receipt.is_object() {
        return Err(format!("run-receipt-projection-not-object {}", path.display()));
    }
    apply_profile_ledger_projection(&mut receipt, report);
    write_json(&path, &receipt)
}

pub(crate) fn apply_profile_ledger_projection(
    receipt: &mut serde_json::Value,
    report: &ProfileLedgerWriteReport,
) {
    receipt["profile_ledger"] = json!({
        "ok": true,
        "signal": null,
        "unparsable_lines": report.unparsable_lines,
        "read_warnings": report.read_warnings,
    });
    crate::deeds::annotate_reporting(receipt);
}

pub(crate) fn record_profile_ledger_projection(
    receipt_dir: &Path,
    report: &ProfileLedgerWriteReport,
) -> Result<(), String> {
    update_run_receipt_projection(receipt_dir, report)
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

#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct ConfigSurfaceReceipt { config_state: String, score: f64, reference_id: String, id: String, target: String }

pub(crate) fn reset_config_state_recognitions() {
    if let Some(carrier) = active_receipt() { carrier.borrow_mut().config_recognitions.clear(); }
}
pub(crate) fn take_config_state_recognitions() -> BTreeMap<String, serde_json::Value> {
    active_receipt().map(|carrier| std::mem::take(&mut carrier.borrow_mut().config_recognitions)).unwrap_or_default()
}
pub(crate) fn with_config_state_recognitions<R>(f: impl FnOnce(&mut BTreeMap<String, serde_json::Value>) -> R) -> R {
    if let Some(carrier) = active_receipt() { f(&mut carrier.borrow_mut().config_recognitions) }
    else { f(&mut BTreeMap::new()) }
}

pub(crate) fn clear_config_state_receipts(_receipt_dir: &Path) -> Result<(), String> {
    crate::bands::config_propose::reset_config_state_recognitions();
    if let Some(carrier) = active_receipt() { carrier.borrow_mut().config_witnesses.clear(); }
    Ok(())
}

pub(crate) fn retain_config_witness(witness: &crate::atoms::attest::ConfigPlaneWitness) -> Result<(), String> {
    let value=serde_json::to_value(witness).map_err(|error|error.to_string())?;
    if let Some(carrier) = active_receipt() {
        carrier.borrow_mut().config_witnesses.entry((witness.module_id.clone(),witness.path.clone(),value["category"].as_str().unwrap_or_default().to_owned(),value["disposition"].as_str().unwrap_or_default().to_owned()))
            .or_insert(value);
    }
    Ok(())
}

fn collect_config_surfaces(_receipt_dir: &Path) -> Vec<serde_json::Value> {
    let state_path = crate::ledger::database_path();
    let mut legacy = crate::bands::config_propose::take_config_state_recognitions()
        .into_iter()
        .filter_map(|(id, current)| {
            // Look up only this invocation's recognized keys. A refusal or a
            // reporting-store failure has reply-local evidence but no live row.
            let value = crate::ledger::config_state(&state_path, &id).ok().flatten()
                .filter(is_current_run_receipt).unwrap_or(current);
            if value.get("schema").and_then(serde_json::Value::as_str)
                != Some("harmonia.config_state.v1")
            {
                return None;
            }
            if !is_current_run_receipt(&value) { return None; }
            let record = serde_json::from_value::<ConfigSurfaceReceipt>(value.clone()).ok()?;
            // Keep the existing config-surface shape and additive fields verbatim.
            Some((record.id, record.target, value))
        })
        .collect::<Vec<_>>();
    legacy.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.to_string().cmp(&b.2.to_string()))
    });

    let typed = active_receipt().map(|carrier| std::mem::take(&mut carrier.borrow_mut().config_witnesses)).unwrap_or_default()
        .into_iter().map(|((module,path,category,disposition),value)|(module,path,category,disposition,value))
        .collect::<Vec<_>>();

    let typed_targets = typed
        .iter()
        .map(|(_, path, _, _, _)| path.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let mut sidecars_by_target =
        std::collections::BTreeMap::<String, Vec<serde_json::Value>>::new();
    let mut standalone_legacy = Vec::new();
    for (_, target, value) in legacy {
        if typed_targets.contains(&target) {
            sidecars_by_target.entry(target).or_default().push(value);
        } else {
            standalone_legacy.push(value);
        }
    }

    let mut attached_targets = std::collections::BTreeSet::new();
    let typed_records = typed.into_iter().map(|(_, path, _, _, mut value)| {
        if attached_targets.insert(path.clone()) {
            if let Some(sidecars) = sidecars_by_target.remove(&path) {
                if let Some(object) = value.as_object_mut() {
                    object.insert(
                        "legacy_config_state_evidence".to_string(),
                        serde_json::Value::Array(sidecars),
                    );
                }
            }
        }
        value
    });

    standalone_legacy.into_iter().chain(typed_records).collect()
}

pub(crate) fn write_engine_run_receipt_with_duration_and_steps(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
) -> Result<(), String> {
    write_engine_run_receipt_with_duration_and_steps_and_debt(
        receipt_dir,
        profile,
        apply,
        ok,
        changed,
        module_count,
        operation_count,
        first_missing_signal,
        module_root,
        suite_ok,
        run_duration_ms,
        module_steps,
        None,
        None,
    )
}

fn valid_member_sha(value: Option<&serde_json::Value>) -> Option<&str> {
    value
        .and_then(serde_json::Value::as_str)
        .filter(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn face_member(update_set: &serde_json::Value) -> Option<&str> {
    let is_face = |name: &str| !name.is_empty() && !matches!(name, "caduceus" | "sbin" | "harmonia");
    if let Some(member) = update_set["gui_member"].as_str() {
        return is_face(member).then_some(member);
    }
    // Without the explicit GUI identity, don't guess between distinct members.
    let mut names = update_set["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["member"].as_str())
        .chain(
            update_set["wukong_staff_member_sources"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, _)| name.as_str()),
        )
        .filter(|name| is_face(name));
    let face = names.next()?;
    names.all(|name| name == face).then_some(face)
}

fn member_commits<'a>(
    update_set: &'a serde_json::Value,
    name: &str,
) -> (Option<&'a str>, Option<&'a str>) {
    let members = update_set["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["member"].as_str() == Some(name));
    let staff = update_set["wukong_staff_member_sources"].get(name);
    let member_source = members.clone().find_map(|row| valid_member_sha(row.get("source_sha")));
    let release_source = valid_member_sha(update_set["member_flags"][name].get("source_sha"))
        .or_else(|| valid_member_sha(update_set["member_flag_observations"][name]["selected"].get("source_sha")));
    // The transaction writer also puts its selected Release SHA in members[].
    // Do not report that echo as an observation of the member's actual commit.
    let observed = match staff.and_then(|row| row.get("source_sha")) {
        Some(source) => valid_member_sha(Some(source)),
        None => member_source.filter(|sha| !release_source.is_some_and(|flag| flag.eq_ignore_ascii_case(sha))),
    };
    let candidate = ["effective_target", "stamp_sha"]
        .into_iter()
        .find_map(|field| {
            valid_member_sha(staff.and_then(|row| row.get(field)))
                .or_else(|| members.clone().find_map(|row| valid_member_sha(row.get(field))))
        })
        .or(release_source);
    (observed, candidate)
}

/// Add run-level evidence without replacing any existing receipt fields.
/// `committed` is unknown until the rolling transaction reaches its commit.
pub(crate) fn project_run_alkahest(
    receipt: &mut serde_json::Value,
    committed: Option<bool>,
    promoted: &[String],
    receipt_dir: &Path,
) {
    project_run_alkahest_with_stamps(receipt, committed, promoted, receipt_dir, &[]);
}

fn project_run_alkahest_with_stamps(
    receipt: &mut serde_json::Value,
    committed: Option<bool>,
    promoted: &[String],
    receipt_dir: &Path,
    execution_stamps: &[crate::atoms::envelope::AtomStamp],
) {
    use sha2::{Digest, Sha256};
    let steps = receipt.get("steps").and_then(serde_json::Value::as_array)
        .cloned().unwrap_or_default();
    let attempts: Vec<serde_json::Value> = steps.iter().map(|module| {
        let outcome = &module["outcome"];
        let module_ok = outcome.get("ok").and_then(serde_json::Value::as_bool);
        let failed = module.get("attempt").and_then(serde_json::Value::as_array)
            .and_then(|items| items.iter().find(|item| {
                item.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
                    || item.pointer("/outcome/ok").and_then(serde_json::Value::as_bool) == Some(false)
            }));
        let signal = outcome.get("first_missing_signal").and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && *s != "none");
        let step = if module_ok == Some(false) {
            failed.and_then(|value| value.get("step_id")).and_then(serde_json::Value::as_str)
                .or_else(|| signal.and_then(|s| s.split_whitespace().find_map(|w| w.strip_prefix("step_id="))))
        } else { None };
        json!({"module":module.get("module"), "step":step, "ok":module_ok,
            "changed":outcome.get("changed"), "signal":signal})
    }).collect();
    let pending = active_receipt().and_then(|carrier| carrier.borrow().proposal_observation)
        .unwrap_or_else(observe_pending_proposals);
    let ok = receipt.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let steps_ok = steps.iter().all(|module| {
        module.pointer("/outcome/ok").and_then(serde_json::Value::as_bool) == Some(true)
            && module.get("attempt").and_then(serde_json::Value::as_array)
                .is_none_or(|items| items.iter().all(|item| {
                    item.get("ok").or_else(|| item.pointer("/outcome/ok"))
                        .and_then(serde_json::Value::as_bool) == Some(true)
                }))
    });
    let converged = if !steps_ok { Some(false) } else { committed };
    let mut promoted = promoted.to_vec();
    promoted.sort();
    let digest = if promoted.is_empty() { None } else {
        let hex = format!("{:x}", Sha256::digest(promoted.join("\n").as_bytes()));
        Some(hex[..12].to_string())
    };
    if converged == Some(false) || pending.is_none() {
        receipt["ok"] = json!(false);
        if receipt.get("overall_ok").is_some() { receipt["overall_ok"] = json!(false); }
        if pending.is_none() && receipt.get("first_missing_signal").and_then(serde_json::Value::as_str) == Some("none") {
            receipt["first_missing_signal"] = json!("proposal-observation-failed");
        }
    }
    let beam_path = receipt_dir.join("beam.json");
    let beam_value = match sibling_receipt(SiblingReceipt::Beam, &beam_path) {
        Some(value) => Ok(value),
        None => match fs::read(&beam_path) {
            Err(_) => Err("beam-receipt-unavailable"),
            Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(|_| "beam-receipt-malformed"),
        },
    };
    let (beam, beam_error) = match beam_value {
        Err(error) => (None, Some(error)),
        Ok(value) if value.get("schema").and_then(serde_json::Value::as_str) != Some("harmonia.beam-compare.v1") =>
            (None, Some("beam-receipt-schema-mismatch")),
        Ok(value) if !is_current_run_receipt(&value) => (None, Some("beam-receipt-stale")),
        Ok(value) => (Some(value), None),
    };
    // The comparison's door projection exists only after BeamDoor validation;
    // it does not carry the original door's `ok` field.
    let observed_caduceus = beam.as_ref().and_then(|beam| valid_member_sha(beam.pointer("/door/caduceus_sha")));
    let candidate_caduceus = beam.as_ref().and_then(|beam| valid_member_sha(beam.pointer("/lock/caduceus_sha")));
    let missing_beam_signal = beam_error.or_else(|| beam.as_ref()
        .and_then(|value| value.get("first_missing_signal"))
        .and_then(serde_json::Value::as_str).filter(|signal| *signal != "none"));
    let observed_signal = if observed_caduceus.is_some() { None } else {
        Some(missing_beam_signal.unwrap_or("beam-door-unobserved"))
    };
    let candidate_signal = if candidate_caduceus.is_some() { None } else {
        Some(missing_beam_signal.unwrap_or("beam-lock-unobserved"))
    };
    let update_set_path = receipt_dir.join("update-set.json");
    let update_set = sibling_receipt(SiblingReceipt::UpdateSet, &update_set_path)
    .or_else(|| crate::atoms::attest::convergence_receipts::read_regular_json(&update_set_path).ok().flatten())
    .filter(|value| {
        value["schema"].as_str() == Some("harmonia.update-set.v1") && is_current_run_receipt(value)
    });
    let (observed_sbin, candidate_sbin) = update_set
        .as_ref()
        .map(|set| member_commits(set, "sbin"))
        .unwrap_or_default();
    let (observed_face, candidate_face) = update_set
        .as_ref()
        .and_then(|set| face_member(set).map(|member| member_commits(set, member)))
        .unwrap_or_default();
    fn diff(observed: Option<&str>, candidate: Option<&str>) -> Option<bool> {
        observed.zip(candidate).map(|(a, b)| !a.eq_ignore_ascii_case(b))
    }
    bind_run_intent(receipt);
    receipt["observed"] = json!({"set":{"caduceus":observed_caduceus,"sbin":observed_sbin,"face":observed_face},
        "set_signal":{"caduceus":observed_signal,"sbin":observed_sbin.is_none().then_some("member-not-observed"),
            "face":observed_face.is_none().then_some("member-not-observed")},
        "timer":null,"proposals_pending":pending,
        "proposal_signal":if pending.is_none() { Some("proposal-observation-failed") } else { None }});
    receipt["could_change_to"] = json!({"set":{"caduceus":candidate_caduceus,"sbin":candidate_sbin,"face":candidate_face},
        "set_signal":{"caduceus":candidate_signal,"sbin":candidate_sbin.is_none().then_some("candidate-not-observed"),
            "face":candidate_face.is_none().then_some("candidate-not-observed")},
        "diff":{"caduceus":diff(observed_caduceus,candidate_caduceus),"sbin":diff(observed_sbin,candidate_sbin),
            "face":diff(observed_face,candidate_face)}});
    receipt["attempt"] = json!(attempts);
    receipt["touch"] = crate::atoms::touch::receipt();
    // A transaction can reproject its closure after settlement. Keep its
    // execution stamps and closing press intact rather than replacing them.
    let stamps = receipt.pointer("/final_receipt/stamps")
        .and_then(serde_json::Value::as_array).cloned()
        .unwrap_or_else(|| {
            let mut stamps = json!(execution_stamps).as_array().cloned().unwrap_or_default();
            stamps.push(json!({"by":"harmonia","at":crate::bands::config_propose::iso8601_now()}));
            stamps
        });
    receipt["final_receipt"] = json!({"ok":ok && converged != Some(false) && pending.is_some(),
        "converged":converged,"promoted":promoted,"set_digest":digest,
        "stamps":stamps});
}

pub(crate) fn write_engine_run_receipt_with_duration_and_steps_and_debt(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
    engine_debt: Option<&serde_json::Value>,
    module_artifact_debt: Option<&[serde_json::Value]>,
) -> Result<(), String> {
    write_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir, profile, apply, ok, changed, module_count, operation_count,
        first_missing_signal, module_root, suite_ok, run_duration_ms, module_steps,
        engine_debt, module_artifact_debt, &[], None,
    )
}

pub(crate) fn write_engine_run_receipt_with_stamps_and_ledger(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
    engine_debt: Option<&serde_json::Value>,
    module_artifact_debt: Option<&[serde_json::Value]>,
    stamps: &[crate::atoms::envelope::AtomStamp],
    ledger_report: Option<&ProfileLedgerWriteReport>,
) -> Result<(), String> {
    let receipt = build_engine_run_receipt_with_stamps_and_ledger(
        receipt_dir, profile, apply, ok, changed, module_count, operation_count,
        first_missing_signal, module_root, suite_ok, run_duration_ms, module_steps,
        engine_debt, module_artifact_debt, stamps, ledger_report,
    )?;
    persist_engine_run_receipt(&receipt_dir.join("run.json"), &receipt).map(|_| ())
}

pub(crate) fn build_engine_run_receipt_with_stamps_and_ledger(
    receipt_dir: &Path,
    profile: &Profile,
    apply: bool,
    ok: bool,
    changed: bool,
    module_count: usize,
    operation_count: usize,
    first_missing_signal: &str,
    module_root: &Path,
    suite_ok: bool,
    run_duration_ms: u128,
    module_steps: Option<&[serde_json::Value]>,
    engine_debt: Option<&serde_json::Value>,
    module_artifact_debt: Option<&[serde_json::Value]>,
    stamps: &[crate::atoms::envelope::AtomStamp],
    ledger_report: Option<&ProfileLedgerWriteReport>,
) -> Result<serde_json::Value, String> {
    let mut receipt = json!({
            "schema": "harmonia.run_profile.v1",
            "run_id": run_id_from_stamp(),
            "ok": ok,
            "changed": changed,
            "mutation": apply,
            "mode": if apply { "apply" } else { "report-only" },
            "profile_id": profile.id,
            "identity": profile.identity,
            "identity_source": run_identity_source(),
            "module_count": module_count,
            "operation_count": operation_count,
            "config_proposal_count": crate::pending_config_proposal_count(),
            "run_duration_ms": run_duration_ms,
            "first_missing_signal": first_missing_signal,
            "module_spine_entered": module_root,
            "selected_profile": profile.id,
            "suite_ok": suite_ok,
            // Additive closing surface: older readers may ignore this field.
            "steps": module_steps.map_or_else(|| json!([]), |steps| json!(steps)),
            "module_artifact_debt": module_artifact_debt.unwrap_or(&[]),
        });
    if let Some(engine_debt) = engine_debt {
        receipt["engine_debt"] = engine_debt.clone();
    }
    let degraded = engine_debt.is_some()
        || module_artifact_debt.is_some_and(|debts| !debts.is_empty());
    receipt["overall_ok"] = json!(ok && !degraded);
    if degraded {
        receipt["degraded"] = json!(true);
    }
    receipt["config_surfaces"] = json!(collect_config_surfaces(receipt_dir));
    if let Some(base_id) = crate::bands::stage_profile::profile_extends(module_root)? {
        receipt["extends"] = json!(base_id);
        receipt["base_profile_id"] = json!(base_id);
        receipt["union_module_count"] = json!(profile.modules.len());
    }
    if let Some(excluded_module_ids) = crate::bands::stage_profile::profile_excludes(module_root)? {
        receipt["excluded_module_ids"] = json!(excluded_module_ids);
    }
    crate::deeds::annotate_reporting(&mut receipt);
    project_run_alkahest_with_stamps(&mut receipt, None, &[], receipt_dir, stamps);
    if let Some(report) = ledger_report {
        apply_profile_ledger_projection(&mut receipt, report);
    }
    Ok(receipt)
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
        &receipt_dir.join(format!("{}.json", name)),
        &json!({
            "schema": "harmonia.command_receipt.v1",
            "name": name,
            "ok": result.ok,
            "exit_code": result.code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "first_missing_signal": command_first_missing_signal(result),
        }),
    )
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
    profile: &Profile,
    module_root: &Path,
    receipt_dir: &Path,
) -> io::Result<()> {
    let extension = crate::bands::stage_profile::profile_extends(module_root)
        .map_err(io::Error::other)?;
    let projection = crate::bands::stage_profile::load_profile_projection(
        profile,
        module_root,
        &std::collections::BTreeSet::new(),
    )
    .map_err(io::Error::other)?;
    let mut ok = true;
    let mut first_missing_signal = "none".to_string();

    let mut model_slots_plan = None;

    if profile.modules.is_empty() {
        ok = false;
        first_missing_signal = "profile-modules-empty".to_string();
    }
    for module in &profile.modules {
        if projection.authority_excluded.contains(module) {
            continue;
        }
        if let Some(error) = projection.errors.get(module) {
            ok = false;
            if first_missing_signal == "none" {
                first_missing_signal = error.clone();
            }
            continue;
        }
        let module_dir = crate::bands::stage_profile::resolve_module_dir(module_root, module)
            .map_err(io::Error::other)?;
        let manifest_path = module_dir.join("manifest.json");
        let planned = if crate::atoms::ask::exists(&manifest_path)
            && is_ladder_manifest(&manifest_path)
        {
            let projected_manifest = projection
                .modules.get(module)
                .and_then(|projected| match &projected.loaded {
                    crate::bands::stage_profile::LoadedModule::Ladder(manifest) => {
                        Some(manifest.clone())
                    }
                });
            let selected_profile_index = module_root
                .parent()
                .map(|profile_root| profile_root.join("index.json"))
                .filter(|path| path.is_file());
            let loaded = if let Some(manifest) = projected_manifest {
                Ok(manifest)
            } else {
                crate::tools::ladder::load_ladder_manifest_with_context(
                    &manifest_path,
                    false,
                    selected_profile_index.as_deref(),
                )
            };
            loaded.and_then(|manifest| {
                if manifest.id != *module {
                    return Err(format!(
                        "module-id-mismatch expected={module} got={}",
                        manifest.id
                    ));
                }
                // Projection replaces package pins on every module after its
                // initial validation. Revalidate that effective declaration for
                // plan-run instead of reusing the pre-projection step cache.
                let steps = validate_ladder(&manifest).map_err(|err| err.first_missing_signal())?;
                crate::tools::routine::project_manifest_routines(&manifest, &steps)?;
                for step in steps {
                    if step.tool == "systemd" && step.permutation == "model-slots" {
                        model_slots_plan = Some(serde_json::to_value(
                            crate::bands::systemd_units::template_instances::plan(&module_dir, &step.args).map_err(|error| {
                                if first_missing_signal == "none" {
                                    first_missing_signal = error.clone();
                                }
                                error
                            })?,
                        ).map_err(|error| error.to_string())?);
                    }
                    if step.tool == "command" && step.permutation == "act" {
                        crate::tools::routine::command_skip_if_absent(&step.args)?;
                    }
                }
                Ok(())
            })
        } else {
            Err(format!("module-ladder-manifest-missing-or-invalid {}", manifest_path.display()))
        };
        match planned {
            Ok(_) => {}
            Err(_err) => {
                ok = false;
                if first_missing_signal == "none" {
                    first_missing_signal = format!("module-missing-{module}");
                }
            }
        }
    }

    let mut run = json!({
            "schema": "harmonia.run.v1",
            "ok": ok,
            "mutation": false,
            "profile_id": profile.id,
            "identity": profile.identity,
            "identity_source": run_identity_source(),
            "module_count": profile.modules.len(),
            "authority_excluded_module_ids": projection.authority_excluded,
            "module_ids": profile.modules,
            "first_missing_signal": first_missing_signal,
        });
    if let Some(plan) = model_slots_plan {
        run["model_slots"] = plan;
    }
    if let Some(base_id) = extension {
        run["extends"] = json!(base_id);
        run["base_profile_id"] = json!(base_id);
        run["union_module_count"] = json!(profile.modules.len());
    }
    if let Some(excluded_module_ids) =
        crate::bands::stage_profile::profile_excludes(module_root).map_err(io::Error::other)?
    {
        run["excluded_module_ids"] = json!(excluded_module_ids);
    }
    crate::atoms::attest::write_json_atomic(&receipt_dir.join("run.json"), &run)
        .map_err(io::Error::other)?;
    Ok(())
}
