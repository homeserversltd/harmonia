//! Repository member release evidence, separate from compiled beam acceptance.
use serde_json::{json, Value};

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

impl Observation {
    pub(crate) fn evidence(&self) -> Value {
        json!({"selected": self.selected, "signal": self.signal,
            "malformed_flags": self.malformed_flags, "credential": self.credential,
            "refusals": self.refusals, "release_candidates": self.candidate_receipts})
    }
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

pub(crate) fn resolve_sbin(seat: &super::mint_seats::Seat) -> Observation {
    resolve_component("sbin", seat)
}

pub(crate) fn resolve_component(component: &str, seat: &super::mint_seats::Seat) -> Observation {
    resolve_configured_component(component, None, seat)
}

/// Resolve the member's configured release flag and, when requested, acquire
/// its binary and checksum from that exact selected release.
pub(crate) fn resolve_binary_component(
    component: &str,
    asset: &str,
    seat: &super::mint_seats::Seat,
) -> Observation {
    resolve_configured_component(component, Some(asset), seat)
}

fn resolve_configured_component(
    component: &str,
    asset: Option<&str>,
    seat: &super::mint_seats::Seat,
) -> Observation {
    let config_path = crate::bands::source_authority::appliance_config_path();
    let profile_path = crate::device_profile::device_profile_certificate_path();
    let resolution = crate::bands::source_authority::resolve_source(
        crate::bands::source_authority::SourceAuthority::ApplianceConfig {
            config_path: &config_path,
            profile_path: &profile_path,
        },
        component,
        "member-flag",
        if asset.is_some() {
            "release-binary-source"
        } else {
            "release-flag-observation"
        },
        None,
        None,
    );
    let Some(source_resolution) = resolution.resolution else {
        let blocker = resolution
            .blocker
            .unwrap_or_else(|| "source-resolution-unavailable".into());
        return Observation {
            selected: None,
            signal: format!("syzygy-flag-unresolvable {component}"),
            malformed_flags: 0,
            credential: "absent",
            refusals: vec![json!({
                "candidate_locator": config_path.display().to_string(),
                "provider": null,
                "url": config_path.display().to_string(),
                "signal": blocker,
            })],
            candidate_receipts: Vec::new(),
            download: None,
        };
    };
    let probe = crate::bands::renew_self::probe_member_release_candidates(
        component,
        &source_resolution,
        asset,
        seat,
    );
    Observation {
        signal: if probe.selected.is_some() {
            "none".into()
        } else if probe.had_unresolvable_refusal {
            format!("syzygy-flag-unresolvable {component}")
        } else {
            format!("syzygy-flag-absent {component}")
        },
        selected: probe.selected,
        malformed_flags: probe.malformed_flags,
        credential: probe.credential,
        refusals: probe.refusals,
        candidate_receipts: probe.receipts,
        download: probe.download,
    }
}
