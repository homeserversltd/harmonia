//! Resolve and project configured member release-candidate observations.
use crate::atoms::ask::{member_flag::Observation, mint_seats::Seat};
use serde_json::{json, Value};

pub(super) fn evidence(observed: &Observation) -> Value {
    json!({"selected": observed.selected, "signal": observed.signal,
        "malformed_flags": observed.malformed_flags, "credential": observed.credential,
        "refusals": observed.refusals, "release_candidates": observed.candidate_receipts})
}

pub(crate) fn resolve_component(component: &str, seat: &Seat) -> Observation {
    resolve_configured_component(component, None, seat)
}

/// Resolve the member's configured release flag and, when requested, acquire
/// its binary and checksum from that exact selected release.
pub(super) fn resolve_binary_component(component: &str, asset: &str) -> Result<(Observation, Value), String> {
    let seat = crate::atoms::ask::mint_seats::at_start()
        .release_flag
        .as_ref()
        .map_err(|error| format!("release-binary-release-flag-seat-unavailable: {error}"))?;
    let observed = resolve_configured_component(component, Some(asset), seat);
    let projected = evidence(&observed);
    Ok((observed, projected))
}

fn resolve_configured_component(
    component: &str,
    asset: Option<&str>,
    seat: &Seat,
) -> Observation {
    let config_path = crate::atoms::ask::device_config::appliance_config_path();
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
    let probe = super::release_candidates::probe_member_release_candidates(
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
