use crate::{ModuleExecution, Profile, ProfileProjection};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) fn evaluate_global_beam_gate(
    profile: &Profile,
    receipt_dir: &Path,
    mode_apply: bool,
    projection: &mut ProfileProjection,
    carrier: Option<&crate::bands::transaction::RunCarrierRef>,
    states: &mut BTreeMap<String, ModuleExecution>,
    halted: &mut BTreeSet<String>,
    ok: &mut bool,
    outside_module_failure: &mut bool,
    first_missing_signal: &mut String,
) -> Result<(), String> {
    let door_url = crate::atoms::ask::beam::door_url();
    let mut beam = match door_url.as_deref() {
        Ok(url) => beam_receipt(None, url)?,
        Err(_) => beam_bind_undeclared_receipt(),
    };
    // Developer mode is never inferred from engine configuration. Source
    // policy and locators come only from the profile certificate.
    let developer_mode = false;
    let beam_authorization = authorize_beam(&mut beam, mode_apply, developer_mode);
    if let (Some(authorization), Ok(url)) = (beam_authorization.as_ref(), door_url.as_deref()) {
        match projection.authorize_beam_convergence(authorization, receipt_dir, url) {
            Ok(true) => {
                if let Some(carrier) = carrier {
                    let mut value = carrier.borrow_mut();
                    let Some(transaction) = value.sealed_projection.as_mut() else {
                        return Err("stage-profile-transaction-missing".to_string());
                    };
                    transaction.authorize_caduceus_source(authorization)?;
                    value.projection = Some(projection.clone());
                }
            }
            Ok(false) => {
                projection.beam_finalization = None;
                beam.authorization = BeamAuthorizationReceipt::None;
                beam.first_missing_signal = "beam-convergence-lane-absent";
            }
            Err(signal @ ("beam-convergence-lane-absent" | "beam-convergence-lane-ambiguous")) => {
                projection.beam_finalization = None;
                beam.authorization = BeamAuthorizationReceipt::None;
                beam.first_missing_signal = signal;
            }
            Err(error) => return Err(error.to_string()),
        }
    } else {
        projection.beam_finalization = None;
    }
    let mut beam_value = serde_json::to_value(&beam)
        .map_err(|error| format!("beam-receipt-serialize-failed: {error}"))?;
    beam_value["wukong_staff_stamp"] =
        crate::atoms::ask::collective_stamp::current().as_json();
    crate::receipts::write_sibling_receipt(&receipt_dir.join("beam.json"), &beam_value, crate::receipts::SiblingReceipt::Beam)?;
    if matches!(beam.first_missing_signal, "beam-lock-malformed" | "beam-door-malformed") {
        *ok = false;
        *outside_module_failure = true;
        if *first_missing_signal == "none" {
            *first_missing_signal = beam.first_missing_signal.to_string();
        }
        for module_id in &profile.modules {
            if projection.authority_excluded.contains(module_id) {
                continue;
            }
            halted.insert(module_id.clone());
            let state = states.entry(module_id.clone()).or_insert(ModuleExecution {
                ok: false,
                changed: false,
                operation_count: 0,
                first_missing_signal: Some(beam.first_missing_signal.to_string()),
                failure_summary: Some("The global beam gate rejected this module run.".to_string()),
                failure_detail: Some(format!("signal={}", beam.first_missing_signal)),
                placements: Vec::new(),
                stamps: Vec::new(),
            });
            state.ok = false;
            state
                .first_missing_signal
                .get_or_insert_with(|| beam.first_missing_signal.to_string());
            state.record_failure(
                "The global beam gate rejected this module run.",
                format!("signal={}", beam.first_missing_signal),
            );
        }
        return Ok(());
    }
    if !matches!(
        beam.first_missing_signal,
        "none"
            | "beam-door-unreachable"
            | "caduceus-bind-undeclared"
            | "beam-lock-absent"
            | "beam-divergent-caduceus_sha"
            | "beam-divergent-env_sha"
            | "beam-convergence-lane-absent"
            | "beam-convergence-lane-ambiguous"
            | "beam-flag-absent"
            | "beam-flag-unresolvable"
    ) {
        *ok = false;
        *outside_module_failure = true;
        if *first_missing_signal == "none" {
            *first_missing_signal = beam.first_missing_signal.to_string();
        }
    }
    Ok(())
}

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BeamLockProjection {
    pub caduceus_sha: String,
    pub env_sha: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BeamDoorProjection {
    pub caduceus_sha: String,
    pub env_sha: String,
    pub profile: String,
    pub gui_face: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BeamResolvedFrom {
    pub version: String,
    pub flagged_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BeamCompareReceipt {
    pub schema: &'static str,
    pub state: &'static str,
    pub converged: bool,
    pub lock: Option<BeamLockProjection>,
    pub lock_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_from: Option<BeamResolvedFrom>,
    pub malformed_flags: usize,
    pub credential: &'static str,
    pub door: Option<BeamDoorProjection>,
    pub first_divergent_member: Option<&'static str>,
    pub first_missing_signal: &'static str,
    pub authorization: BeamAuthorizationReceipt,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum BeamAuthorizationReceipt {
    None,
    TripleLadder,
    HeldDeveloperMode,
}

pub(crate) fn compare_beam(
    lock: Option<crate::atoms::ask::beam::BeamLock>,
    door: Result<crate::atoms::ask::beam::BeamDoor, String>,
) -> BeamCompareReceipt {
    let Some(lock) = lock else {
        return BeamCompareReceipt {
            schema: "harmonia.beam-compare.v1",
            state: "pre-declaration",
            converged: false,
            lock: None,
            lock_source: "literal",
            resolved_from: None,
            malformed_flags: 0,
            credential: "absent",
            door: None,
            first_divergent_member: None,
            first_missing_signal: "beam-lock-absent",
            authorization: BeamAuthorizationReceipt::None,
        };
    };
    let lock_projection = BeamLockProjection {
        caduceus_sha: lock.caduceus_sha().expect("legacy beam lock").to_owned(),
        env_sha: lock.env_sha().expect("legacy beam lock").to_owned(),
    };
    let door = match door {
        Ok(door) => door,
        Err(signal) => {
            return BeamCompareReceipt {
                schema: "harmonia.beam-compare.v1",
                state: "divergent",
                converged: false,
                lock: Some(lock_projection),
                lock_source: "literal",
                resolved_from: None,
                malformed_flags: 0,
                credential: "absent",
                door: None,
                first_divergent_member: None,
                first_missing_signal: if signal == "beam-door-unreachable" {
                    "beam-door-unreachable"
                } else {
                    "beam-door-malformed"
                },
                authorization: BeamAuthorizationReceipt::None,
            };
        }
    };
    let member = if lock.caduceus_sha().expect("legacy beam lock") != door.caduceus_sha {
        Some("caduceus_sha")
    } else if lock.env_sha().expect("legacy beam lock") != door.env_sha {
        Some("env_sha")
    } else {
        None
    };
    let door_projection = BeamDoorProjection {
        caduceus_sha: door.caduceus_sha,
        env_sha: door.env_sha,
        profile: door.profile,
        gui_face: door.gui_face,
    };
    BeamCompareReceipt {
        schema: "harmonia.beam-compare.v1",
        state: if member.is_some() { "divergent" } else { "aligned" },
        converged: member.is_none(),
        lock: Some(lock_projection),
        lock_source: "literal",
        resolved_from: None,
        malformed_flags: 0,
        credential: "absent",
        door: Some(door_projection),
        first_divergent_member: member,
        first_missing_signal: if member == Some("caduceus_sha") {
            "beam-divergent-caduceus_sha"
        } else if member == Some("env_sha") {
            "beam-divergent-env_sha"
        } else {
            "none"
        },
        authorization: BeamAuthorizationReceipt::None,
    }
}

pub(crate) fn authorize_beam(
    receipt: &mut BeamCompareReceipt,
    apply: bool,
    developer_mode: bool,
) -> Option<crate::atoms::ask::beam::BeamConvergenceAuthorization> {
    let lock = receipt.lock.as_ref()?;
    let divergent = !receipt.converged && receipt.first_divergent_member.is_some();
    let authorization = crate::atoms::ask::beam::authorize_convergence(
        &lock.caduceus_sha,
        receipt.first_divergent_member,
        divergent,
        apply,
        developer_mode,
    );
    receipt.authorization = if developer_mode && divergent {
        BeamAuthorizationReceipt::HeldDeveloperMode
    } else if divergent && !developer_mode {
        BeamAuthorizationReceipt::TripleLadder
    } else {
        BeamAuthorizationReceipt::None
    };
    authorization
}

pub(crate) fn finalize_beam_after_health(
    authorization: Option<&crate::atoms::ask::beam::BeamConvergenceAuthorization>,
    receipt_dir: &Path,
    door_url: &str,
) -> Result<(), String> {
    let mut receipt = None;
    for attempt in 0..5 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        let observed = beam_receipt(None, door_url)?;
        let converged = observed.converged;
        receipt = Some(observed);
        if converged {
            break;
        }
    }
    let mut receipt = receipt.expect("beam finalization performs five-read loop");
    receipt.authorization = authorization.map_or(BeamAuthorizationReceipt::None, |_| {
        BeamAuthorizationReceipt::TripleLadder
    });
    let value = serde_json::to_value(&receipt)
        .map_err(|error| format!("beam-receipt-serialize-failed: {error}"))?;
    crate::write_json(&receipt_dir.join("beam-after.json"), &value)
}
pub(super) fn beam_receipt_with_resolver(
    lock_path: Option<&Path>,
    door_url: &str,
    resolve_slot: impl FnOnce(
        &crate::atoms::ask::beam::BeamLock,
    ) -> Result<
        crate::atoms::ask::beam::ResolvedBeamLock,
        crate::atoms::ask::beam::SlotResolutionError,
    >,
) -> Result<BeamCompareReceipt, String> {
    let lock = match lock_path {
        Some(path) => crate::atoms::ask::beam::read_lock_path(path),
        None => crate::atoms::ask::beam::read_embedded_lock().map(Some),
    };
    let lock = match lock {
        Ok(Some(slot @ crate::atoms::ask::beam::BeamLock::Slot { .. })) => {
            match resolve_slot(&slot) {
                Ok(resolved) => {
                    let mut receipt = compare_beam(
                        Some(resolved.lock),
                        crate::atoms::ask::beam::fetch_door(door_url),
                    );
                    receipt.lock_source = "slot-resolved";
                    receipt.resolved_from = Some(BeamResolvedFrom {
                        version: resolved.version,
                        flagged_at: resolved.flagged_at,
                    });
                    receipt.malformed_flags = resolved.malformed_flags;
                    receipt.credential = resolved.credential;
                    return Ok(receipt);
                }
                Err(error) => {
                    return Ok(BeamCompareReceipt {
                        schema: "harmonia.beam-compare.v1",
                        state: "pre-declaration",
                        converged: false,
                        lock: None,
                        lock_source: "slot-resolved",
                        resolved_from: None,
                        malformed_flags: error.malformed_flags,
                        credential: error.credential,
                        door: None,
                        first_divergent_member: None,
                        first_missing_signal: if error.signal == "beam-flag-absent" {
                            "beam-flag-absent"
                        } else {
                            "beam-flag-unresolvable"
                        },
                        authorization: BeamAuthorizationReceipt::None,
                    });
                }
            }
        }
        Ok(lock) => lock,
        Err(_) => {
            return Ok(BeamCompareReceipt {
                schema: "harmonia.beam-compare.v1",
                state: "divergent",
                converged: false,
                lock: None,
                lock_source: "literal",
                resolved_from: None,
                malformed_flags: 0,
                credential: "absent",
                door: None,
                first_divergent_member: None,
                first_missing_signal: "beam-lock-malformed",
                authorization: BeamAuthorizationReceipt::None,
            });
        }
    };
    Ok(compare_beam(
        lock,
        crate::atoms::ask::beam::fetch_door(door_url),
    ))
}

/// Missing appliance configuration is an honest door absence. Do not resolve
/// release flags or mint convergence authority for an undeclared door.
pub(crate) fn beam_bind_undeclared_receipt() -> BeamCompareReceipt {
    let mut receipt = compare_beam(
        None,
        Err(crate::atoms::ask::caduceus_door::UNDECLARED.into()),
    );
    receipt.first_missing_signal = crate::atoms::ask::caduceus_door::UNDECLARED;
    receipt
}

pub(crate) fn beam_receipt(
    lock_path: Option<&Path>,
    door_url: &str,
) -> Result<BeamCompareReceipt, String> {
    beam_receipt_with_resolver(lock_path, door_url, crate::atoms::ask::beam::resolve_slot)
}
