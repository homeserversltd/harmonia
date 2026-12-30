//! Harmonia's keyed application state facade.
use serde_json::Value;
use std::path::PathBuf;

pub(crate) const DATABASE: &str = "/var/lib/harmonia/harmonia.sqlite3";

#[derive(Clone, Copy)]
pub(crate) enum CompletionDisposition {
    Applied,
    AlreadyTrue,
    Superseded,
}

impl CompletionDisposition {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::AlreadyTrue => "already-true",
            Self::Superseded => "superseded",
        }
    }
}

pub(crate) struct CompletionDeed {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) disposition: CompletionDisposition,
    pub(crate) changed: bool,
    pub(crate) resolved_at: String,
}

pub(crate) struct ConfigProposal {
    pub(crate) id: String,
    pub(crate) state: Value,
    pub(crate) source: Vec<u8>,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct ConfigNotice {
    pub(crate) target_path: PathBuf,
    pub(crate) live_sha: String,
    pub(crate) nearest_ref_sha: String,
    pub(crate) nearest_reference: String,
    pub(crate) score: f64,
    pub(crate) threshold: f64,
    pub(crate) reason: String,
}

pub(crate) struct ConfigCustodyUpdate {
    pub(crate) module_id: String,
    pub(crate) target_path: PathBuf,
    pub(crate) ancestor_oid: Option<String>,
    pub(crate) notice: Option<ConfigNotice>,
    pub(crate) absent: bool,
}

pub(crate) struct RollbackPress {
    pub(crate) run_id: String,
    pub(crate) pid: u32,
    pub(crate) start_ticks: Option<u64>,
    pub(crate) state: String,
    pub(crate) roots: Vec<PathBuf>,
    pub(crate) building_roots: Vec<PathBuf>,
}

pub(crate) struct RollbackNodeRow {
    pub path: Vec<u8>, pub kind: String, pub mode: u32, pub uid: u32, pub gid: u32,
    pub sha256: Option<Vec<u8>>, pub link: Option<Vec<u8>>,
}
pub(crate) struct RollbackRows {
    pub roots: Vec<(Vec<u8>, String)>, pub nodes: Vec<RollbackNodeRow>,
}

pub(crate) struct RollbackPointerRow {
    pub(crate) integration_root: PathBuf,
    pub(crate) surface: String,
    pub(crate) from_run_id: Option<String>,
    pub(crate) to_run_id: Option<String>,
    pub(crate) pending_to_run_id: Option<String>,
}

pub(crate) use crate::atoms::attest::ledger_store::{
    database_path,
    config_ancestor,
    put_config_ancestor_on,
    load_config_notices_on,
    config_custody_surfaces_on,
    clear_config_custody_on,
    update_config_custody_on,
    reader,
    writer,
    record_appearance_facts,
    record,
    ledger_value,
    config_state,
    proposal_source,
    proposal_backing_on,
    has_proposal_source_on,
    load_proposals_on,
    load_proposal_on,
    load_proposal,
    load_completion_deed_on,
    complete_proposal_on,
    set_proposal_silence_on,
    remove_proposal_on,
    validate_proposals_on,
    has_proposal_kind,
    load_proposals,
    rollback_begin,
    rollback_append_roots,
    rollback_hold_appended_roots,
    rollback_abort_appended_roots,
    rollback_mark,
    rollback_begin_pointer_move,
    rollback_commit_pointer_move,
    rollback_delete,
    rollback_takeover,
    rollback_rows,
    rollback_clear_dead,
    rollback_read,
    with_proposal_transaction,
    save_proposals_on,
    retire_unmatched_ruyi_on,
    retire_unseen_documents_on,
    adopted_homes_on,
    adopted_homes,
    appearance_completed,
};
