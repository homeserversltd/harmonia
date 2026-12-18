use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) const SUBSCRIPTION_SCHEMA: &str = "harmonia.subscription.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SubscriptionModuleReceived {
    pub version: String,
    pub tree_sha256: String,
    pub received_at_run_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SubscriptionRecord {
    pub schema: String,
    pub lane: String,
    pub source: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub selected_profile: String,
    pub engine_version_received: String,
    #[serde(default)]
    pub modules: BTreeMap<String, SubscriptionModuleReceived>,
    pub updated_at_unix_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SubscriptionModuleUpdate {
    pub id: String,
    pub version: String,
    pub tree_sha256: String,
    pub received_at_run_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SubscriptionUpdate {
    pub lane: String,
    pub source: String,
    pub ref_name: String,
    pub selected_profile: String,
    pub engine_version_received: String,
    pub modules: Vec<SubscriptionModuleUpdate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SubscriptionModuleStatus {
    pub id: String,
    pub status: String,
    pub record_version: Option<String>,
    pub capsule_version: String,
    pub record_tree_sha256: Option<String>,
    pub capsule_tree_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SubscriptionShowReceipt {
    pub(crate) schema: &'static str,
    pub(crate) ok: bool,
    pub(crate) path: String,
    pub(crate) record: Option<Value>,
    pub(crate) first_missing_signal: String,
}

pub(crate) use crate::bands::stage_profile::subscription::*;
