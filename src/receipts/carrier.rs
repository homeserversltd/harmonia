use super::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub(crate) struct ReceiptCarrier {
    run_id: Option<String>,
    intent_id: Option<String>,
    active_kernel: Option<serde_json::Value>,
    atom_stamps: Vec<crate::atoms::envelope::AtomStamp>,
    json_run_stdout: bool,
    receipt_directory: Option<PathBuf>,
    pub(super) proposal_observation: Option<Option<usize>>,
    content_prior_head: Option<Option<String>>,
    beam_receipt: Option<serde_json::Value>,
    update_set_receipt: Option<serde_json::Value>,
    content_seat_receipt: Option<serde_json::Value>,
    preflight_receipt: Option<serde_json::Value>,
    sibling_paths: BTreeMap<SiblingReceipt, PathBuf>,
    config_source_step: Option<String>,
    config_active_lane: Option<String>,
    pub(super) config_witnesses: BTreeMap<(String, String, String, String), serde_json::Value>,
    config_recognitions: BTreeMap<String, serde_json::Value>,
}

pub(super) type ReceiptRef = Rc<RefCell<ReceiptCarrier>>;
thread_local! {
    static ACTIVE_RECEIPT: RefCell<Option<ReceiptRef>> = const { RefCell::new(None) };
}

pub(super) fn active_receipt() -> Option<ReceiptRef> {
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

pub(crate) fn active_kernel() -> Option<serde_json::Value> {
    active_receipt().and_then(|carrier| carrier.borrow().active_kernel.clone())
}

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

pub(super) fn observe_pending_proposals() -> Option<usize> {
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
