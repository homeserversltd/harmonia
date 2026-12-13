//! Build-time cooked Harmonia schema declarations.
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded_schemas.rs"));
}
mod commands {
    include!(concat!(env!("OUT_DIR"), "/command_table.rs"));
}

pub use commands::{route_for_cli, CommandSeat, COMMAND_NAMES, VARIANT_SEATS};
pub use embedded::EMBEDDED_INDEX;

pub struct SchemaRegistry {
    seats: BTreeMap<&'static str, Value>,
    commands: BTreeMap<&'static str, Value>,
    intents: BTreeMap<&'static str, Value>,
}

fn parse(entries: &'static [(&'static str, &'static str)]) -> BTreeMap<&'static str, Value> {
    entries.iter().map(|(name, raw)| (*name, serde_json::from_str(raw)
        .expect("build-validated embedded schema"))).collect()
}

static REGISTRY: OnceLock<SchemaRegistry> = OnceLock::new();

pub fn registry() -> &'static SchemaRegistry {
    REGISTRY.get_or_init(|| SchemaRegistry {
        seats: parse(embedded::EMBEDDED_SEATS),
        commands: parse(embedded::EMBEDDED_COMMANDS),
        intents: parse(embedded::EMBEDDED_INTENTS),
    })
}

fn raw(entries: &'static [(&'static str, &'static str)], name: &str) -> Option<&'static str> {
    entries.iter().find_map(|(key, value)| (*key == name).then_some(*value))
}

pub fn seat(id: &str) -> Option<&'static Value> { registry().seats.get(id) }
pub fn seat_raw(id: &str) -> Option<&'static str> { raw(embedded::EMBEDDED_SEATS, id) }
pub fn command(name: &str) -> Option<&'static Value> { registry().commands.get(name) }
pub fn intent(path: &str) -> Option<&'static Value> { registry().intents.get(path) }
pub fn intent_raw(path: &str) -> Option<&'static str> { raw(embedded::EMBEDDED_INTENTS, path) }
pub fn touch_resolved_raw(profile: &str) -> Option<&'static str> { raw(embedded::EMBEDDED_TOUCH_RESOLVED, profile) }

/// The diagnostic version and timestamp must be present, but their values do
/// not decide admission. The identity and transition must be nonempty strings.
pub fn accepts_kernel(envelope: &Value) -> bool {
    let Some(object) = envelope.as_object() else { return false; };
    ["schema", "intent_id", "transition"].iter().all(|key| {
        object.get(*key).and_then(Value::as_str).is_some_and(|s| !s.is_empty())
    }) && object.contains_key("version") && object.contains_key("timestamp")
}

pub fn accepts(id: &str, value: &Value) -> bool {
    if !value.is_object() || value.get("schema").and_then(Value::as_str) != Some(id) {
        return false;
    }
    let declares_kernel = seat(id).and_then(|seat| seat.pointer("/kernel/required"))
        .and_then(Value::as_array).is_some();
    !declares_kernel || accepts_kernel(value)
}

pub fn counts() -> (usize, usize, usize, usize) {
    (embedded::EMBEDDED_SEATS.len(), embedded::EMBEDDED_COMMANDS.len(),
     embedded::EMBEDDED_INTENTS.len(), embedded::EMBEDDED_TOUCH_RESOLVED.len())
}
