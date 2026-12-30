mod lowering;
pub(crate) use lowering::{lower_xenia_steps, reshape_routines};

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const REGISTER_PATH: &str = "/etc/appliance/xenia.json";
const UNIT_ROOT: &str = "/etc/systemd/system";
pub(crate) struct RegisterSource<'a> {
    pub(crate) path: &'a Path,
}
#[derive(Debug, Clone)]
pub(crate) struct Register {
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

pub(crate) fn load_register(path: &Path) -> Result<Register, String> {
    if !path.exists() {
        return Ok(Register {
            xenoi: BTreeMap::new(),
            entry_refusals: BTreeMap::new(),
        });
    }
    let bytes = fs::read(path)
        .map_err(|e| format!("xenia-register-read-failed {}: {e}", path.display()))?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Register {
            xenoi: BTreeMap::new(),
            entry_refusals: BTreeMap::new(),
        });
    }
    let raw: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("xenia-register-malformed: {e}"))?;
    if raw.get("schema").and_then(Value::as_str) != Some("appliance.xenia.v1") {
        return Err("xenia-register-foreign-schema".into());
    }
    let seat = crate::atoms::ask::mint_seats::xenia()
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
        xenoi,
        entry_refusals,
    })
}

pub(crate) fn xenia_root() -> PathBuf {
    std::env::var_os("HARMONIA_XENIA_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/xenia"))
}
