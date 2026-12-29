//! Attest custody for Ruyi state and event receipts.
use crate::atoms::ask::caduceus_door::StaffTarget;
use crate::atoms::ask::ruyi::*;
use crate::atoms::ask::ruyi::registrant::*;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};


impl DeclaredServices {
    fn save_receipt(&self, dir: &Path, mut value: Value) -> Result<Value, String> {
        if let Some(first_invalid) = &self.first_invalid {
            let signal = value["first_missing_signal"].as_str().unwrap_or("none");
            value["first_missing_signal"] = json!(if signal == "none" {
                "ruyi-service-declaration-invalid".to_owned()
            } else {
                format!("{signal}; ruyi-service-declaration-invalid")
            });
            value["service_declaration_first_invalid"] = json!(first_invalid);
        }
        save_receipt(dir, value)
    }
}

fn persist_seed_if_absent(
    identity: LocalIdentity,
    profile: crate::Profile,
    harmonia_sha: Option<&str>,
    beam_door: impl FnOnce() -> Option<crate::atoms::ask::beam::BeamDoor>,
) -> Result<bool, String> {
    match fs::symlink_metadata(ruyi_path()) {
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("ruyi-state-read-failed: {error}")),
    }
    let beam_door = beam_door().ok_or_else(|| "ruyi-beam-door-unavailable".to_string())?;
    let (_, perspective) =
        seed_perspective_for_with_harmonia_sha(identity, profile, Some(beam_door), harmonia_sha)?;
    let bytes = serde_json::to_vec(&perspective).map_err(|error| error.to_string())?;
    super::write_state_bytes_atomic(&ruyi_path(), &bytes)?;
    Ok(true)
}

fn amend_update_set_held_back_by(dir: &Path, held_back_by: &Value) -> Result<(), String> {
    let path = dir.join("update-set.json");
    let mut value: Value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::UpdateSet, &path) {
        Some(value) => value,
        None => {
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(format!("update-set-read-failed: {error}")),
            };
            serde_json::from_slice(&bytes).map_err(|error| format!("update-set-parse-failed: {error}"))?
        }
    };
    value["held_back_by"] = held_back_by.clone();
    crate::receipts::write_sibling_receipt(&path, &value, crate::receipts::SiblingReceipt::UpdateSet)
}

fn save_receipt_with_seat(
    dir: &Path,
    mut value: Value,
    seat: Option<&crate::atoms::ask::mint_seats::Seat>,
) -> Result<Value, String> {
    validate_own_receipt_with_seat(&mut value, seat);
    crate::atoms::attest::write_json_atomic(&dir.join("ruyi.json"), &value)?;
    Ok(value)
}

fn save_receipt(dir: &Path, value: Value) -> Result<Value, String> {
    let seat = at_start().register.as_ref().ok();
    save_receipt_with_seat(dir, value, seat)
}

pub(crate) fn save_identity_absent(dir: &Path, event: &str, detail: &str) -> Result<Value, String> {
    let mut result = receipt(
        "pre-declaration",
        Value::Null,
        Vec::new(),
        "ruyi-identity-absent",
    );
    result["event"] = json!(event);
    if event == "staff-start" {
        result["staff_start_wait_ms"] = json!(0);
    }
    result["detail"] = json!(detail);
    DeclaredServices::read().save_receipt(dir, result)
}

pub(crate) fn save_registration_failure(dir: &Path, detail: &str) -> Result<Value, String> {
    let mut result = receipt(
        "pre-declaration",
        Value::Null,
        Vec::new(),
        "ruyi-registration-failed",
    );
    result["event"] = json!("new-artifact");
    result["detail"] = json!(detail);
    DeclaredServices::read().save_receipt(dir, result)
}

/// A finished preflight receipt or an exchange ready for caller-owned effects.
pub(crate) enum RuyiPreparation {
    Terminal(Value),
    Prepared(PreparedRuyiRegistration),
}

/// A receipt that needs no PUT, or the single PUT payload for the caller.
pub(crate) enum RuyiPutStage {
    Terminal(Value),
    Pending(PendingRuyiPut),
}

pub(crate) struct PreparedRuyiRegistration {
    /// When present, the caller performs this fetch action before `stage_put`.
    pub(crate) fetch_plan: Option<HouseholdTrustFetchPlan>,
    profile: crate::Profile,
    row: Value,
    perspective: Value,
    seats: &'static Seats,
    event: String,
    wait_ms: Option<u64>,
    dir: PathBuf,
    services: DeclaredServices,
    roster: Value,
    staves: Vec<Value>,
    is_gateway: bool,
    signal: String,
    household_trust: HouseholdTrustObservation,
    put_target: StaffTarget,
}

pub(crate) struct PendingRuyiPut {
    pub(crate) target: StaffTarget,
    pub(crate) bytes: Vec<u8>,
    row: Value,
    staves: Vec<Value>,
    signal: String,
    held_back_by: Vec<String>,
    is_gateway: bool,
    perspective: Value,
    seats: &'static Seats,
    event: String,
    wait_ms: Option<u64>,
    dir: PathBuf,
    services: DeclaredServices,
}

/// Reuse the committed mint and its raw evidence; do not resolve any member again.
pub(crate) fn prepare_register_promoted(
    profile: &crate::Profile,
    run_id: &str,
    transaction: &crate::atoms::r#do::transaction::TransactionReceipt,
    evidence: &crate::atoms::attest::SyzygyEvidence,
    identity: &LocalIdentity,
    dir: &Path,
) -> Result<RuyiPreparation, String> {
    let services = DeclaredServices::read();
    match persist_seed_if_absent(
        identity.clone(),
        profile.clone(),
        HARMONIA_BUILD_SHA,
        || {
            crate::atoms::ask::beam::fetch_door(None).ok()
        },
    ) {
        Ok(_) => {}
        Err(signal) => {
            return Ok(RuyiPreparation::Terminal(services.save_receipt(
                dir,
                receipt("pre-declaration", Value::Null, Vec::new(), &signal),
            )?));
        }
    };
    let Some(port) = port() else {
        return Ok(RuyiPreparation::Terminal(services.save_receipt(
            dir,
            receipt(
                "pre-declaration",
                Value::Null,
                Vec::new(),
                "ruyi-seat-undeclared",
            ),
        )?));
    };
    let beam = evidence.observations.get("caduceus");
    // A failed slot resolution also has lock:null. Only explicit absence means
    // the carried lock is absent; failed resolution must keep a non-null self.
    let lock_absent = beam
        .and_then(|beam| beam.get("first_missing_signal"))
        .and_then(Value::as_str)
        == Some("beam-lock-absent");
    if profile.id.is_empty() || lock_absent {
        return Ok(RuyiPreparation::Terminal(services.save_receipt(
            dir,
            receipt(
                "pre-declaration",
                Value::Null,
                Vec::new(),
                if lock_absent {
                    "ruyi-beam-lock-absent"
                } else {
                    "ruyi-profile-absent"
                },
            ),
        )?));
    }
    let seats = at_start();
    let mut prior = prior_perspective()?;
    let mut row = prior
        .get("self")
        .filter(|row| row.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let caduceus_port = caduceus_port();
    let mut updates = json!({
        "schema": ROW_SCHEMA, "mac": identity.mac, "hostname": identity.hostname,
        "canonical_name": canonical_name(&identity.hostname), "ipv4": identity.ipv4,
        "profile": profile.id, "gui_face": transaction.gui,
        "caduceus_port": caduceus_port,
        "caduceus_sha": if evidence.caduceus_sha.is_empty() { Value::Null } else { json!(evidence.caduceus_sha) },
        "env_sha": if evidence.env_sha.is_empty() { Value::Null } else { json!(evidence.env_sha) },
        "harmonia_sha": HARMONIA_BUILD_SHA,
        "harmonia_rustc_version": compiled_rustc_version(),
        "rustc_installed": installed_rustc_version(),
        "syzygy_sha": if evidence.mint.signal == "none" {
            evidence.mint.syzygy_sha.clone()
        } else {
            None
        },
        "syzygy_signal": evidence.mint.signal,
        "stamp_verdict": evidence.stamp_verdict,
        "stamp_sha": evidence.matched_stamp_sha(),
        "stamp_signal": evidence.stamp_signal,
        "member_flags": evidence.member_flags,
        "last_seen": now()?, "last_update": {"run_id": run_id, "converged": true}
    });
    updates["fire_seal"] = evidence
        .observations
        .get("wukong_fire_seal")
        .filter(|fire_seal| {
            fire_seal.get("status").and_then(Value::as_str) == Some("VALID")
                && evidence
                    .observations
                    .get("wukong_fire_seal_members_match")
                    .and_then(Value::as_bool)
                    == Some(true)
        })
        .map(|fire_seal| {
            json!({
                "band": fire_seal.get("band").cloned().unwrap_or(Value::Null),
                "licensee": fire_seal.get("licensee").cloned().unwrap_or(Value::Null),
                "issued": fire_seal.get("issued").cloned().unwrap_or(Value::Null),
            })
        })
        .unwrap_or(Value::Null);
    merge_fields(&mut row, updates);
    if caduceus_port.is_none() {
        row.as_object_mut()
            .expect("Ruyi self row is assembled as an object")
            .remove("caduceus_port");
    }
    for field in ["harmonia_rustc_version", "rustc_installed"] {
        if row.get(field).is_some_and(Value::is_null) {
            row.as_object_mut()
                .expect("Ruyi self row is assembled as an object")
                .remove(field);
        }
    }
    refresh_release_identity(&mut row);
    prior["self"] = row.clone();
    prepare_exchange(
        profile,
        row,
        prior,
        seats,
        port,
        "new-artifact",
        None,
        dir,
        services,
    )
}

fn persist_household_trust(dir: &Path, value: &Value) {
    let path = dir.join("household-trust.json");
    if let Err(error) = crate::atoms::attest::write_json_atomic(&path, value) {
        eprintln!(
            "household-trust-receipt-write-failed {}: {error}",
            path.display()
        );
    }
}

fn finish_exchange_terminal(
    event: &str,
    wait_ms: Option<u64>,
    dir: &Path,
    services: &DeclaredServices,
    mut result: Value,
) -> Result<RuyiPreparation, String> {
    result["event"] = json!(event);
    if let Some(wait_ms) = wait_ms {
        result["staff_start_wait_ms"] = json!(wait_ms);
    }
    amend_update_set_held_back_by(dir, &result["held_back_by"])?;
    Ok(RuyiPreparation::Terminal(services.save_receipt(dir, result)?))
}

fn prepare_exchange(
    profile: &crate::Profile,
    mut row: Value,
    mut perspective: Value,
    seats: &'static Seats,
    port: u16,
    event: &str,
    wait_ms: Option<u64>,
    dir: &Path,
    services: DeclaredServices,
) -> Result<RuyiPreparation, String> {
    // Both event paths replace the current announcement, including clearing an
    // old services key. A beam failure must not preserve a stale declaration.
    services.apply_to(&mut row);
    let signal = match seats.signal() {
        Ok(signal) => signal,
        Err(error) => {
            return finish_exchange_terminal(
                event,
                wait_ms,
                dir,
                &services,
                receipt("refused", row, Vec::new(), &error),
            )
        }
    };
    row["harmonia_sha"] = json!(HARMONIA_BUILD_SHA);
    if let Some(signal) = declaration_signal(&row) {
        return finish_exchange_terminal(
            event,
            wait_ms,
            dir,
            &services,
            receipt("pre-declaration", row, Vec::new(), signal),
        );
    }

    let Some(mac) = row
        .get("mac")
        .and_then(Value::as_str)
        .filter(|mac| valid_mac(mac))
        .map(str::to_owned)
    else {
        return finish_exchange_terminal(
            event,
            wait_ms,
            dir,
            &services,
            receipt("refused", row, Vec::new(), "ruyi-mac-invalid"),
        );
    };
    let is_gateway = self_is_gateway(&perspective, port, &row);
    let target = if is_gateway {
        StaffTarget::Local(ROSTER_PATH.into())
    } else {
        match default_gateway() {
            Ok(gateway) => StaffTarget::Tcp(format!("http://{gateway}:{port}{ROSTER_PATH}")),
            Err(error) => {
                return finish_exchange_terminal(
                    event,
                    wait_ms,
                    dir,
                    &services,
                    receipt("gateway-unreachable", row, Vec::new(), &error),
                );
            }
        }
    };
    perspective["self"] = row.clone();
    perspective["written_at"] = json!(now()?);
    // Observe the roster before changing the feed: an unavailable gateway leaves
    // both the persisted perspective and the interactables feed untouched.
    let roster = match get_roster(&target) {
        Ok(roster) => roster,
        Err(error) => {
            let state = if error == "ruyi-gateway-unreachable" {
                "gateway-unreachable"
            } else {
                "refused"
            };
            return finish_exchange_terminal(
                event,
                wait_ms,
                dir,
                &services,
                receipt(state, row, Vec::new(), &error),
            );
        }
    };
    if !roster.is_object() || roster.get("ok").and_then(Value::as_bool) == Some(false) {
        return finish_exchange_terminal(
            event,
            wait_ms,
            dir,
            &services,
            receipt("refused", row, Vec::new(), "ruyi-roster-malformed"),
        );
    }
    if !roster_schema_matches(&roster) {
        return finish_exchange_terminal(
            event,
            wait_ms,
            dir,
            &services,
            receipt("refused", row, Vec::new(), "ruyi-roster-schema-foreign"),
        );
    }
    let staves = match roster.get("staves") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(staves)) if staves.iter().all(Value::is_object) => staves.clone(),
        _ => {
            return finish_exchange_terminal(
                event,
                wait_ms,
                dir,
                &services,
                receipt("refused", row, Vec::new(), "ruyi-roster-malformed"),
            )
        }
    };
    for stave in &staves {
        if stave
            .get("schema")
            .is_some_and(|schema| schema.as_str() != Some(ROW_SCHEMA))
        {
            return finish_exchange_terminal(
                event,
                wait_ms,
                dir,
                &services,
                receipt("refused", row, staves.clone(), "ruyi-row-schema-foreign"),
            );
        }
    }
    if let Err(error) = accumulate(&mut perspective, &roster, &staves, &mac) {
        return finish_exchange_terminal(
            event,
            wait_ms,
            dir,
            &services,
            receipt("refused", row, staves, &error),
        );
    }
    let household_trust = observe_household_trust(profile, event, &roster, &staves, is_gateway);
    let fetch_plan = household_trust.fetch_plan.clone();
    Ok(RuyiPreparation::Prepared(PreparedRuyiRegistration {
        fetch_plan,
        profile: profile.clone(),
        row,
        perspective,
        seats,
        event: event.to_owned(),
        wait_ms,
        dir: dir.to_path_buf(),
        services,
        roster,
        staves,
        is_gateway,
        signal: signal.to_owned(),
        household_trust,
        put_target: target.append(&format!("/{mac}")),
    }))
}

pub(crate) fn stage_put(
    prepared: PreparedRuyiRegistration,
    fetch_result: Option<Result<(u16, Value), String>>,
    reconcile: impl FnOnce(&crate::Profile, &Value, &Value, &[Value], bool, Option<&Value>) -> Result<Vec<String>, String>,
    read_proposals: impl FnOnce() -> Result<Vec<Value>, String>,
) -> Result<RuyiPutStage, String> {
    let PreparedRuyiRegistration {
        fetch_plan,
        profile,
        row,
        mut perspective,
        seats,
        event,
        wait_ms,
        dir,
        services,
        roster,
        staves,
        is_gateway,
        signal,
        household_trust,
        put_target,
    } = prepared;
    let mut household_trust = household_trust;
    household_trust.fetch_plan = fetch_plan;
    let household_trust = if household_trust.fetch_plan.is_some() {
        crate::atoms::ask::ruyi::registrant::apply_household_trust_fetch_result(
            household_trust,
            fetch_result.unwrap_or_else(|| Err("household-trust-fetch-result-absent".into())),
        )
    } else {
        household_trust
    };
    persist_household_trust(&dir, &household_trust.receipt);
    if !household_trust.receipt["gateway_seat"].is_null() {
        perspective["gateway_seat"] = household_trust.receipt["gateway_seat"].clone();
    }
    let held_back_by = reconcile(
        &profile,
        &row,
        &roster,
        &staves,
        is_gateway,
        household_trust.renewal.as_ref(),
    )?;
    perspective["why"] = json!({
        "computed_at": now()?,
        "held_back_by": held_back_by,
        "proposals": read_proposals()?
    });
    perspective["written_at"] = json!(now()?);
    // Preserve the last observed seat so the next event can take the persisted
    // mac arm before its separate local-seat observation.
    // `gateway_seat` already includes only the Caduceus port resolved from the
    // matching staves row; do not replace that evidence with the unadorned seat.
    if let Ok(seat) = &seats.perspective {
        if let Err(error) = seat.validate_ruyi(&perspective) {
            return finish_exchange_terminal(
                &event,
                wait_ms,
                &dir,
                &services,
                receipt("refused", row, staves, &error),
            )
            .map(|terminal| match terminal {
                RuyiPreparation::Terminal(result) => RuyiPutStage::Terminal(result),
                RuyiPreparation::Prepared(_) => unreachable!("terminal helper prepares no PUT"),
            });
        }
    }
    let mut payload = row.clone();
    payload["fire_seal"] = row.get("fire_seal").cloned().unwrap_or(Value::Null);
    payload["perspective"] = perspective.clone();
    let bytes = serde_json::to_vec(&payload).map_err(|error| error.to_string())?;
    Ok(RuyiPutStage::Pending(PendingRuyiPut {
        target: put_target,
        bytes,
        row,
        staves,
        signal,
        held_back_by,
        is_gateway,
        perspective,
        seats,
        event,
        wait_ms,
        dir,
        services,
    }))
}

pub(crate) fn finalize(
    pending: PendingRuyiPut,
    put_result: Result<String, String>,
) -> Result<Value, String> {
    let mut result = receipt(
        if pending.is_gateway {
            "self-is-gateway"
        } else {
            "registered"
        },
        pending.row,
        pending.staves,
        &pending.signal,
    );
    result["held_back_by"] = json!(pending.held_back_by);
    if let Err(error) = put_result {
        result["state"] = json!(if error == "ruyi-gateway-unreachable" {
            "gateway-unreachable"
        } else {
            "refused"
        });
        result["first_missing_signal"] = json!(error);
    }
    let receipt_refused =
        validate_own_receipt_with_seat(&mut result, pending.seats.register.as_ref().ok());
    if !receipt_refused {
        let bytes = serde_json::to_vec(&pending.perspective).map_err(|error| error.to_string())?;
        super::write_state_bytes_atomic(&ruyi_path(), &bytes)?;
    }
    result["event"] = json!(pending.event);
    if let Some(wait_ms) = pending.wait_ms {
        result["staff_start_wait_ms"] = json!(wait_ms);
    }
    amend_update_set_held_back_by(&pending.dir, &result["held_back_by"])?;
    pending.services.save_receipt(&pending.dir, result)
}

fn refresh_release_identity(row: &mut Value) {
    match fetch_local_release_identity() {
        Some(identity) => row["release_identity"] = identity,
        None => {
            row.as_object_mut()
                .expect("Ruyi self row is an object")
                .remove("release_identity");
        }
    }
}

/// StaffStart uses the existing self envelope; it never applies or moves a rung.
pub(crate) fn prepare_announce(
    resolve_profile: impl FnOnce() -> Result<(crate::Profile, PathBuf), String>,
) -> Result<RuyiPreparation, String> {
    let services = DeclaredServices::read();
    let receipt_root = PathBuf::from("/var/lib/harmonia/receipts");
    let dir = receipt_root.join("ruyi-staff-start");
    let seed_absent = match fs::symlink_metadata(ruyi_path()) {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => return Err(format!("ruyi-state-read-failed: {error}")),
    };
    let identity = match local_identity() {
        Ok(identity) => identity,
        Err(error) => {
            return Ok(RuyiPreparation::Terminal(save_identity_absent(
                &dir,
                "staff-start",
                &error,
            )?))
        }
    };
    let (profile, _) = match resolve_profile() {
        Ok(profile) => profile,
        Err(error) => {
            let mut result = receipt(
                "pre-declaration",
                Value::Null,
                Vec::new(),
                "ruyi-profile-absent",
            );
            result["event"] = json!("staff-start");
            result["staff_start_wait_ms"] = json!(0);
            result["detail"] = json!(error);
            return Ok(RuyiPreparation::Terminal(services.save_receipt(&dir, result)?));
        }
    };
    let Some(port) = port() else {
        let mut result = receipt(
            "pre-declaration",
            Value::Null,
            Vec::new(),
            "ruyi-seat-undeclared",
        );
        result["event"] = json!("staff-start");
        result["staff_start_wait_ms"] = json!(0);
        return Ok(RuyiPreparation::Terminal(services.save_receipt(&dir, result)?));
    };
    match fs::metadata(crate::device_profile::device_profile_certificate_path()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut result = receipt(
                "pre-declaration",
                Value::Null,
                Vec::new(),
                "ruyi-profile-absent",
            );
            result["event"] = json!("staff-start");
            result["staff_start_wait_ms"] = json!(0);
            return Ok(RuyiPreparation::Terminal(services.save_receipt(&dir, result)?));
        }
        Err(error) => return Err(format!("ruyi-profile-read-failed: {error}")),
        Ok(_) => {}
    }
    let (wait_ms, ready) = wait_for_staff();
    if seed_absent {
        if !ready {
            match fs::symlink_metadata(ruyi_path()) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let mut result = receipt(
                        "pre-declaration",
                        Value::Null,
                        Vec::new(),
                        "ruyi-beam-door-unavailable",
                    );
                    result["event"] = json!("staff-start");
                    result["staff_start_wait_ms"] = json!(wait_ms);
                    return Ok(RuyiPreparation::Terminal(services.save_receipt(&dir, result)?));
                }
                Err(error) => return Err(format!("ruyi-state-read-failed: {error}")),
                Ok(_) => {}
            }
        } else if let Err(signal) =
            persist_seed_if_absent(identity.clone(), profile.clone(), HARMONIA_BUILD_SHA, || {
                crate::atoms::ask::beam::fetch_door(None).ok()
            })
        {
            let mut result = receipt("pre-declaration", Value::Null, Vec::new(), &signal);
            result["event"] = json!("staff-start");
            result["staff_start_wait_ms"] = json!(wait_ms);
            return Ok(RuyiPreparation::Terminal(services.save_receipt(&dir, result)?));
        }
    }
    // Cooked declarations remain available even when the staff is not ready.
    let seats = at_start();
    let mut prior = read_perspective_with_seats(seats)?;
    let Some(row) = prior.get("self").filter(|row| row.is_object()).cloned() else {
        let mut result = receipt(
            "pre-declaration",
            Value::Null,
            Vec::new(),
            "ruyi-self-row-absent",
        );
        result["event"] = json!("staff-start");
        result["staff_start_wait_ms"] = json!(wait_ms);
        return Ok(RuyiPreparation::Terminal(services.save_receipt(&dir, result)?));
    };
    let mut row = refresh_self_row_from_local_beam(row, &profile, HARMONIA_BUILD_SHA);
    merge_fields(&mut row, json!({
        "mac": identity.mac, "hostname": identity.hostname, "ipv4": identity.ipv4,
        "canonical_name": canonical_name(&identity.hostname), "profile": profile.id,
    }));
    match caduceus_port() {
        Some(port) => row["caduceus_port"] = json!(port),
        None => {
            row.as_object_mut()
                .expect("Ruyi self row is an object")
                .remove("caduceus_port");
        }
    }
    refresh_release_identity(&mut row);
    prior["self"] = row.clone();
    prepare_exchange(
        &profile,
        row,
        prior,
        seats,
        port,
        "staff-start",
        Some(wait_ms),
        &dir,
        services,
    )
}
