//! The in-memory form carried by the seven-stage atom lifecycle.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum CompareOutcome {
    Current,
    Planned,
    Held,
    Deferred,
    Debt,
    Blocked,
    Different,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct AtomStamp {
    pub by: Value,
    pub at: Value,
    pub band: Value,
    pub module: Value,
    pub step: Value,
    pub tool: Value,
    pub atom: Value,
    pub disposition: Value,
    pub touched: Vec<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AtomEnvelope {
    pub schema: String,
    pub kernel: Value,
    #[serde(default)]
    pub routine: Value,
    #[serde(default)]
    pub target: Value,
    #[serde(default)]
    pub flags: Value,
    #[serde(default)]
    pub observed: Value,
    #[serde(default)]
    pub diff: Value,
    #[serde(default)]
    pub acquire: Value,
    #[serde(default)]
    pub preimage: Value,
    #[serde(default)]
    pub movement: Value,
    #[serde(default)]
    pub outputs: Value,
    #[serde(default)]
    pub stamps: Vec<AtomStamp>,
    #[serde(skip)]
    pub(crate) stamp_template: Option<AtomStamp>,
    #[serde(default)]
    pub touch: Value,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[allow(dead_code)]
impl AtomEnvelope {
    pub(crate) fn new(kernel: Value) -> Self {
        Self {
            schema: "harmonia.atom-envelope.v1".into(), kernel,
            routine: Value::Null, target: Value::Null, flags: Value::Null,
            observed: Value::Null, diff: Value::Null, acquire: Value::Null,
            preimage: Value::Null, movement: Value::Null, outputs: Value::Null,
            stamps: Vec::new(), stamp_template: None, touch: Value::Null, extra: BTreeMap::new(),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn for_active_press(transition: &str, target: Value, apply: bool) -> Self {
        let kernel = crate::receipts::active_kernel().unwrap_or_else(|| {
            let mut kernel = crate::command_envelope::build_cli_envelope(
                transition, Value::Null, Value::Null,
            );
            let object = kernel.as_object_mut().expect("CLI envelope is an object");
            object.remove("target");
            object.remove("flags");
            if let Some(intent_id) = crate::receipts::active_intent_id().filter(|id| !id.is_empty()) {
                object.insert("intent_id".into(), Value::String(intent_id));
            }
            kernel
        });
        let mut envelope = Self::new(kernel);
        envelope.routine = serde_json::json!({
            "module": crate::deeds::active_module_id(), "step": crate::deeds::active_step_id(),
        });
        envelope.target = target;
        envelope.flags = serde_json::json!({"apply": apply});
        envelope
    }

    pub(crate) fn set_stamp_template(&mut self, stamp: AtomStamp) {
        self.stamp_template = Some(stamp);
    }

    pub(crate) fn record_stamp(&mut self, stamp: AtomStamp) {
        self.stamps.push(stamp);
    }

    pub(crate) fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("AtomEnvelope contains JSON values")
    }

    pub(crate) fn is_accepted(&self) -> bool {
        crate::schema::accepts("harmonia.atom-envelope.v1", &self.to_value())
    }
}
