//! Repository member release flag validation and typed observation.
use serde_json::Value;

#[derive(Debug, Clone)]
pub(crate) struct Observation {
    pub(crate) selected: Option<Value>,
    pub(crate) signal: String,
    pub(crate) malformed_flags: usize,
    pub(crate) credential: &'static str,
    pub(crate) refusals: Vec<Value>,
    pub(crate) candidate_receipts: Vec<Value>,
    pub(crate) download: Option<crate::atoms::ask::fetch_artifact::Download>,
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}


pub(crate) fn validate(
    flag: &Value,
    tag: &str,
    component: &str,
    seat: &super::mint_seats::Seat,
) -> Result<(), String> {
    seat.validate(flag)?;
    if flag.get("component").and_then(Value::as_str) != Some(component) {
        return Err(format!("syzygy-flag-component-invalid {component}"));
    }
    if !hex(tag, 40) || flag.get("source_sha").and_then(Value::as_str) != Some(tag) {
        return Err(format!("syzygy-flag-source-sha-invalid {component}"));
    }
    for name in ["flagged_at", "pipeline_url"] {
        if flag
            .get(name)
            .is_some_and(|value| value.as_str().is_none_or(|s| s.trim().is_empty()))
        {
            return Err(format!("syzygy-flag-{name}-invalid {component}"));
        }
    }
    for name in ["env_sha", "sha256"] {
        if !matches!(flag.get(name), None | Some(Value::Null))
            && !flag
                .get(name)
                .and_then(Value::as_str)
                .is_some_and(|value| hex(value, 64))
        {
            return Err(format!("syzygy-flag-{name}-invalid {component}"));
        }
    }
    Ok(())
}
