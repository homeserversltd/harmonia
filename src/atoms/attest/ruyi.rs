//! Attest custody for Ruyi state and event receipts.
use crate::atoms::ask::ruyi::*;
use crate::atoms::ask::ruyi::registrant::*;
use serde_json::{json, Value};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Persist one validated local row through Projectio's private engine-state membrane.
pub(crate) fn write_row(row: &RuyiRow) -> Result<crate::atoms::projectio::Receipt, String> {
    let bytes = serialize_row(row)?;
    super::write_state_bytes_atomic(&ruyi_path(), &bytes)
}

/// Build and persist the row created by a committed apply transaction.
pub(crate) fn write_committed_state(
    profile: &crate::Profile,
    run_id: &str,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    mint: &crate::atoms::attest::SyzygyMint,
    identity: &LocalIdentity,
) -> Result<crate::atoms::projectio::Receipt, String> {
    if receipt.state != crate::atoms::r#do::transaction::TransactionState::Committed {
        return Err("ruyi-transaction-not-committed".into());
    }
    if let Some(error) = mint_error(mint) {
        return Err(error);
    }
    if !valid_run_id(run_id) {
        return Err("ruyi-run-id-invalid".into());
    }
    let last_seen = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "ruyi-clock-invalid".to_string())?
        .as_secs();
    let row = RuyiRow {
        schema: ROW_SCHEMA.into(),
        mac: identity.mac.clone(),
        hostname: identity.hostname.clone(),
        canonical_name: canonical_name(&identity.hostname),
        ipv4: identity.ipv4.clone(),
        profile: profile.id.clone(),
        gui_face: receipt.gui.clone(),
        caduceus_port: registrant::caduceus_port(),
        caduceus_sha: mint.caduceus_sha.clone(),
        env_sha: mint.env_sha.clone(),
        rustc_version: None,
        harmonia_rustc_version: None,
        rustc_installed: None,
        harmonia_sha: HARMONIA_BUILD_SHA.unwrap_or_default().to_owned(),
        syzygy_sha: if mint.signal == "none" {
            mint.syzygy_sha.clone()
        } else {
            None
        },
        stamp_sha: None,
        release_identity: None,
        last_seen,
        last_update: LastUpdate {
            run_id: run_id.into(),
            converged: true,
        },
    };
    validate_row(&row)?;
    let mut value = serde_json::to_value(&row).map_err(|error| error.to_string())?;
    value["syzygy_signal"] = serde_json::json!(mint.signal);
    if row.caduceus_sha.is_empty() {
        value["caduceus_sha"] = serde_json::Value::Null;
    }
    if row.env_sha.is_empty() {
        value["env_sha"] = serde_json::Value::Null;
    }
    // Preserve additive fields in the existing raw envelope, including nested
    // last_update evidence. Old digest bytes are overwritten even on absence.
    let mut raw = match fs::read(ruyi_path()) {
        Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|_| "ruyi-state-json-invalid".to_string())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            serde_json::json!({"schema": ROW_SCHEMA})
        }
        Err(error) => return Err(format!("ruyi-state-read-failed: {error}")),
    };
    if raw.get("schema").and_then(serde_json::Value::as_str) != Some(ROW_SCHEMA) {
        return Err("ruyi-schema-invalid".into());
    }
    merge_fields(&mut raw, value);
    if row.caduceus_port.is_none() {
        raw.as_object_mut()
            .expect("Ruyi state is assembled as an object")
            .remove("caduceus_port");
    }
    let bytes = serde_json::to_vec(&raw).map_err(|error| error.to_string())?;
    super::write_state_bytes_atomic(&ruyi_path(), &bytes)
}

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

/// Reuse the committed mint and its raw evidence; do not resolve any member again.
pub(crate) fn register_promoted(
    profile: &crate::Profile,
    run_id: &str,
    transaction: &crate::atoms::r#do::transaction::TransactionReceipt,
    evidence: &crate::atoms::attest::SyzygyEvidence,
    identity: &LocalIdentity,
    dir: &Path,
) -> Result<Value, String> {
    let services = DeclaredServices::read();
    match persist_seed_if_absent(
        identity.clone(),
        profile.clone(),
        HARMONIA_BUILD_SHA,
        || {
            crate::atoms::ask::beam::door_url()
                .ok()
                .and_then(|url| crate::atoms::ask::beam::fetch_door(&url).ok())
        },
    ) {
        Ok(_) => {}
        Err(signal) => {
            return services.save_receipt(
                dir,
                receipt("pre-declaration", Value::Null, Vec::new(), &signal),
            );
        }
    };
    let Some(port) = port() else {
        return services.save_receipt(
            dir,
            receipt(
                "pre-declaration",
                Value::Null,
                Vec::new(),
                "ruyi-seat-undeclared",
            ),
        );
    };
    let beam = evidence.observations.get("caduceus");
    // A failed slot resolution also has lock:null. Only explicit absence means
    // the carried lock is absent; failed resolution must keep a non-null self.
    let lock_absent = beam
        .and_then(|beam| beam.get("first_missing_signal"))
        .and_then(Value::as_str)
        == Some("beam-lock-absent");
    if profile.id.is_empty() || lock_absent {
        return services.save_receipt(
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
        );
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
    prior["self"] = row.clone();
    let result = exchange(profile, row, prior, seats, port, "new-artifact", dir, &services)?;
    amend_update_set_held_back_by(dir, &result["held_back_by"])?;
    services.save_receipt(dir, result)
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

fn exchange(
    profile: &crate::Profile,
    mut row: Value,
    mut perspective: Value,
    seats: &Seats,
    port: u16,
    event: &str,
    dir: &Path,
    services: &DeclaredServices,
) -> Result<Value, String> {
    // Both event paths replace the current announcement, including clearing an
    // old services key. A beam failure must not preserve a stale declaration.
    services.apply_to(&mut row);
    let signal = match seats.signal() {
        Ok(signal) => signal,
        Err(error) => return Ok(receipt("refused", row, Vec::new(), &error)),
    };
    row["harmonia_sha"] = json!(HARMONIA_BUILD_SHA);
    if let Some(signal) = declaration_signal(&row) {
        return Ok(receipt("pre-declaration", row, Vec::new(), signal));
    }

    let Some(mac) = row
        .get("mac")
        .and_then(Value::as_str)
        .filter(|mac| valid_mac(mac))
        .map(str::to_owned)
    else {
        return Ok(receipt("refused", row, Vec::new(), "ruyi-mac-invalid"));
    };
    let is_gateway = self_is_gateway(&perspective, port, &row);
    let host = if is_gateway {
        Ipv4Addr::LOCALHOST
    } else {
        match default_gateway() {
            Ok(gateway) => gateway,
            Err(error) => {
                return Ok(receipt("gateway-unreachable", row, Vec::new(), &error));
            }
        }
    };
    let url = format!("http://{host}:{port}{ROSTER_PATH}");
    perspective["self"] = row.clone();
    perspective["written_at"] = json!(now()?);
    // Observe the roster before changing the feed: an unavailable gateway leaves
    // both the persisted perspective and the interactables feed untouched.
    let roster = match get_roster(&url) {
        Ok(roster) => roster,
        Err(error) => {
            let state = if error == "ruyi-gateway-unreachable" {
                "gateway-unreachable"
            } else {
                "refused"
            };
            return Ok(receipt(state, row, Vec::new(), &error));
        }
    };
    if !roster.is_object() || roster.get("ok").and_then(Value::as_bool) == Some(false) {
        return Ok(receipt("refused", row, Vec::new(), "ruyi-roster-malformed"));
    }
    if !roster_schema_matches(&roster) {
        return Ok(receipt(
            "refused",
            row,
            Vec::new(),
            "ruyi-roster-schema-foreign",
        ));
    }
    let staves = match roster.get("staves") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(staves)) if staves.iter().all(Value::is_object) => staves.clone(),
        _ => return Ok(receipt("refused", row, Vec::new(), "ruyi-roster-malformed")),
    };
    for stave in &staves {
        if stave
            .get("schema")
            .is_some_and(|schema| schema.as_str() != Some(ROW_SCHEMA))
        {
            return Ok(receipt(
                "refused",
                row,
                staves.clone(),
                "ruyi-row-schema-foreign",
            ));
        }
    }
    if let Err(error) = accumulate(&mut perspective, &roster, &staves, &mac) {
        return Ok(receipt("refused", row, staves, &error));
    }
    let household_trust = observe_household_trust(profile, event, &roster, &staves, is_gateway);
    persist_household_trust(dir, &household_trust.receipt);
    if !household_trust.receipt["gateway_seat"].is_null() {
        perspective["gateway_seat"] = household_trust.receipt["gateway_seat"].clone();
    }
    let held_back_by = crate::interactables::reconcile_ruyi_with_household_trust(
        profile,
        &row,
        &roster,
        &staves,
        is_gateway,
        household_trust.renewal.as_ref(),
    )?;
    perspective["why"] = json!({
        "computed_at": now()?,
        "held_back_by": held_back_by,
        "proposals": crate::interactables::ruyi_born_proposals()?
    });
    perspective["written_at"] = json!(now()?);
    // Preserve the last observed seat so the next event can take the persisted
    // mac arm before its separate local-seat observation.
    // `gateway_seat` already includes only the Caduceus port resolved from the
    // matching staves row; do not replace that evidence with the unadorned seat.
    if let Ok(seat) = &seats.perspective {
        if let Err(error) = seat.validate_ruyi(&perspective) {
            return Ok(receipt("refused", row, staves, &error));
        }
    }
    let mut payload = row.clone();
    payload["fire_seal"] = row.get("fire_seal").cloned().unwrap_or(Value::Null);
    payload["perspective"] = perspective.clone();
    let bytes = serde_json::to_vec(&payload).map_err(|error| error.to_string())?;
    // The row and its finalized perspective travel in the single post-reconcile PUT.
    let put = crate::atoms::ask::beam::put_json(&format!("{url}/{mac}"), &bytes);
    let mut result = receipt(
        if is_gateway {
            "self-is-gateway"
        } else {
            "registered"
        },
        row,
        staves,
        signal,
    );
    result["held_back_by"] = json!(held_back_by);
    if let Err(error) = put {
        result["state"] = json!(if error == "ruyi-gateway-unreachable" {
            "gateway-unreachable"
        } else {
            "refused"
        });
        result["first_missing_signal"] = json!(error);
    }
    if validate_own_receipt_with_seat(&mut result, seats.register.as_ref().ok()) {
        return Ok(result);
    }
    let bytes = serde_json::to_vec(&perspective).map_err(|error| error.to_string())?;
    super::write_state_bytes_atomic(&ruyi_path(), &bytes)?;
    Ok(result)
}

/// StaffStart uses the existing self envelope; it never applies or moves a rung.
pub(crate) fn announce() -> Result<Value, String> {
    let services = DeclaredServices::read();
    #[cfg(any(test, feature = "test-facade"))]
    let receipt_root = std::env::var_os("HARMONIA_RECEIPTS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/harmonia/receipts"));
    #[cfg(not(any(test, feature = "test-facade")))]
    let receipt_root = PathBuf::from("/var/lib/harmonia/receipts");
    let dir = receipt_root.join("ruyi-staff-start");
    let seed_absent = match fs::symlink_metadata(ruyi_path()) {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => return Err(format!("ruyi-state-read-failed: {error}")),
    };
    let identity = match local_identity() {
        Ok(identity) => identity,
        Err(error) => return save_identity_absent(&dir, "staff-start", &error),
    };
    let (profile, _) = match crate::device_profile::resolve_certificate_profile() {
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
            return services.save_receipt(&dir, result);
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
        return services.save_receipt(&dir, result);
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
            return services.save_receipt(&dir, result);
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
                    return services.save_receipt(&dir, result);
                }
                Err(error) => return Err(format!("ruyi-state-read-failed: {error}")),
                Ok(_) => {}
            }
        } else if let Err(signal) =
            persist_seed_if_absent(identity, profile.clone(), HARMONIA_BUILD_SHA, || {
                crate::atoms::ask::beam::door_url()
                    .ok()
                    .and_then(|url| crate::atoms::ask::beam::fetch_door(&url).ok())
            })
        {
            let mut result = receipt("pre-declaration", Value::Null, Vec::new(), &signal);
            result["event"] = json!("staff-start");
            result["staff_start_wait_ms"] = json!(wait_ms);
            return services.save_receipt(&dir, result);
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
        return services.save_receipt(&dir, result);
    };
    let mut row = refresh_self_row_from_local_beam(row, &profile, HARMONIA_BUILD_SHA);
    let release_identity = caduceus_port().and_then(fetch_local_release_identity);
    match release_identity {
        Some(identity) => row["release_identity"] = identity,
        None => {
            row.as_object_mut()
                .expect("Ruyi self row is an object")
                .remove("release_identity");
        }
    }
    prior["self"] = row.clone();
    let mut result = exchange(&profile, row, prior, seats, port, "staff-start", &dir, &services)?;
    result["event"] = json!("staff-start");
    result["staff_start_wait_ms"] = json!(wait_ms);
    amend_update_set_held_back_by(&dir, &result["held_back_by"])?;
    services.save_receipt(&dir, result)
}
