mod lowering;
pub(crate) use lowering::{lower_xenia_steps, reshape_routines};

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const REGISTER_PATH: &str = "/etc/appliance/xenia.json";
const UNIT_ROOT: &str = "/etc/systemd/system";
static DEBUG_SCHEMA_BASE: OnceLock<String> = OnceLock::new();
#[derive(Debug, Clone)]
pub(crate) struct Register {
    pub raw: Value,
    pub xenoi: BTreeMap<String, Value>,
    pub entry_refusals: BTreeMap<String, String>,
}

pub(crate) fn register_path() -> PathBuf {
    std::env::var_os("HARMONIA_XENIA_REGISTER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(REGISTER_PATH))
}

pub(crate) fn unit_root() -> PathBuf {
    std::env::var_os("HARMONIA_XENIA_UNIT_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(UNIT_ROOT))
}

pub(crate) fn set_debug_schema_base(base: &str) -> Result<(), String> {
    let base = base.trim_end_matches('/');
    if base.is_empty() || !base.starts_with("http://") || base.contains(['\n', '\r']) {
        return Err("xenia-schema-base-invalid".into());
    }
    DEBUG_SCHEMA_BASE
        .set(base.to_owned())
        .map_err(|_| "xenia-schema-base-already-set".to_string())
}

fn debug_schema_base() -> Option<&'static str> {
    DEBUG_SCHEMA_BASE.get().map(String::as_str)
}

pub(crate) fn load_register(path: &Path, schema_base: Option<&str>) -> Result<Register, String> {
    if !path.exists() {
        return Ok(Register {
            raw: json!({"schema":"appliance.xenia.v1","xenoi":{}}),
            xenoi: BTreeMap::new(),
            entry_refusals: BTreeMap::new(),
        });
    }
    let bytes = fs::read(path)
        .map_err(|e| format!("xenia-register-read-failed {}: {e}", path.display()))?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Register {
            raw: json!({"schema":"appliance.xenia.v1","xenoi":{}}),
            xenoi: BTreeMap::new(),
            entry_refusals: BTreeMap::new(),
        });
    }
    let raw: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("xenia-register-malformed: {e}"))?;
    if raw.get("schema").and_then(Value::as_str) != Some("appliance.xenia.v1") {
        return Err("xenia-register-foreign-schema".into());
    }
    let seat = (match schema_base {
        Some(base) => crate::atoms::ask::mint_seats::Seat::load("appliance.xenia.v1", base),
        None => crate::atoms::ask::mint_seats::xenia(),
    })
    .map_err(|raw| format!("xenia-seat-unreachable reason={raw}"))?;
    seat.validate(&raw)?;
    let xenoi = match raw.get("xenoi") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(value) => value
            .as_object()
            .ok_or("xenia-register-xenoi-not-object")?
            .iter()
            .map(|(id, entry)| (id.clone(), entry.clone()))
            .collect(),
    };
    let entry_refusals = xenoi
        .iter()
        .filter_map(|(id, entry)| {
            seat.validate(entry)
                .err()
                .or_else(|| {
                    (entry.get("id").and_then(Value::as_str) != Some(id.as_str()))
                        .then(|| format!("xenia-register-key-id-mismatch-{id}"))
                })
                .map(|reason| (id.clone(), reason))
        })
        .collect();
    Ok(Register {
        raw,
        xenoi,
        entry_refusals,
    })
}

pub(crate) fn xenia_root() -> PathBuf {
    std::env::var_os("HARMONIA_XENIA_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/xenia"))
}
