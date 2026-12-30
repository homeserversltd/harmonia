//! Apply member release and collective-stamp policy to committed transaction evidence.
use super::member_flag;
use crate::atoms::attest::{SyzygyEvidence, SyzygyMint, transaction_value, valid_lower_hex};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fs, path::Path};

fn committed_beam(dir: &Path) -> Result<serde_json::Value, String> {
    let path = dir.join("beam.json");
    let value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Beam, &path) {
        Some(value) => value,
        None => {
            let bytes = fs::read(path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    "syzygy-beam-receipt-absent".to_string()
                } else {
                    "syzygy-beam-receipt-malformed".to_string()
                }
            })?;
            serde_json::from_slice(&bytes).map_err(|_| "syzygy-beam-receipt-malformed".to_string())?
        }
    };
    if value.get("schema").and_then(serde_json::Value::as_str) != Some("harmonia.beam-compare.v1") {
        return Err("syzygy-beam-receipt-malformed".into());
    }
    Ok(value)
}

fn committed_routine_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    member: &str,
    tools: &[&str],
    output_name: &str,
) -> Option<String> {
    let modules = receipt.member_modules.get(member)?;
    let run_id = crate::receipts::active_run_id()?;
    let mut observed = BTreeSet::new();
    for module in modules {
        let mut components = Path::new(module).components();
        if !matches!(components.next(), Some(std::path::Component::Normal(_)))
            || components.next().is_some()
        {
            return None;
        }
        let module_dir = dir.join("modules").join(module);
        let routines = fs::read_dir(&module_dir).ok()?;
        for routine in routines {
            let routine = routine.ok()?;
            if !routine.file_type().ok()?.is_dir() {
                continue;
            }
            let children = fs::read_dir(routine.path()).ok()?;
            for child in children {
                let child = child.ok()?;
                if !child.file_type().ok()?.is_dir() {
                    continue;
                }
                let path = child.path().join("routine-child.json");
                let bytes = match fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return None,
                };
                let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
                if value.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
                    || value.get("schema").and_then(serde_json::Value::as_str)
                    != Some("harmonia.routine.child-receipt.v1")
                    || value.get("state").and_then(serde_json::Value::as_str) != Some("completed")
                    || value.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
                    || !value
                        .get("tool")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|tool| tools.contains(&tool))
                {
                    continue;
                }
                if let Some(source_sha) = value
                    .pointer(&format!("/outputs/{output_name}"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|sha| valid_lower_hex(sha, 40))
                {
                    observed.insert(source_sha.to_owned());
                }
            }
        }
    }
    if observed.len() == 1 {
        observed.into_iter().next()
    } else {
        None
    }
}

/// Read the documentation member's worn identity from this committed run's
/// direct git-artifact sync receipt, never from the newest desired release flag.
fn committed_documentation_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
) -> Option<String> {
    let modules = receipt.member_modules.get("documentation")?;
    if modules.len() != 1 || modules[0] != "documentation" {
        return None;
    }
    let run_id = crate::receipts::active_run_id()?;
    let module_dir = dir.join("modules").join("documentation");
    let source: serde_json::Value =
        serde_json::from_slice(&fs::read(module_dir.join("documentation-source-sync.json")).ok()?)
            .ok()?;
    let command: serde_json::Value = serde_json::from_slice(
        &fs::read(module_dir.join("documentation-source-sync.command.json")).ok()?,
    )
    .ok()?;
    if source.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
        || command.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
        || command.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        || command.get("code").and_then(serde_json::Value::as_i64) != Some(0)
    {
        return None;
    }
    source
        .get("resolved_commit")
        .and_then(serde_json::Value::as_str)
        .filter(|sha| valid_lower_hex(sha, 40))
        .map(str::to_owned)
}

/// None means no flat step was committed; Some(None) means it was refused.
fn committed_sbin_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
) -> Option<Option<String>> {
    let run_id = crate::receipts::active_run_id()?;
    let modules = match receipt.member_modules.get("sbin") {
        Some(modules) if modules.len() == 1 && modules[0] == "sbin" => modules,
        _ => return Some(None),
    };
    let module_dir = dir.join("modules").join(&modules[0]);
    let bytes = match fs::read(module_dir.join("sbin-source-sync.json")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(None),
    };
    let Ok(source) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Some(None);
    };
    if source.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str()) {
        return None;
    }
    let command: serde_json::Value = match fs::read(module_dir.join("sbin-source-sync.command.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    {
        Some(value) => value,
        None => return Some(None),
    };
    if command.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
        || command.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        || command.get("code").and_then(serde_json::Value::as_i64) != Some(0)
    {
        return Some(None);
    }
    Some(source.get("resolved_commit")
        .and_then(serde_json::Value::as_str)
        .filter(|sha| valid_lower_hex(sha, 40))
        .map(str::to_owned))
}

/// Read Keyman's worn source from this run's committed step receipt.
fn committed_keyman_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
) -> Option<String> {
    let modules = receipt.member_modules.get("keyman")?;
    if modules.len() != 1 {
        return None;
    }
    let module_dir = dir.join("modules").join(&modules[0]);
    // A reused latest receipt directory may still contain prior runs' files.
    let run_id = crate::receipts::active_run_id()?;
    let mut observed = BTreeSet::new();
    for step in ["keyman-source", "keyman-source-repository"] {
        let bytes = match fs::read(module_dir.join(format!("{step}.json"))) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let source: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if source.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str()) {
            continue;
        }
        let command: serde_json::Value = serde_json::from_slice(
            &fs::read(module_dir.join(format!("{step}.command.json"))).ok()?,
        )
        .ok()?;
        if command.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
            || command.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
            || command.get("code").and_then(serde_json::Value::as_i64) != Some(0)
        {
            return None;
        }
        let sha = source
            .get("resolved_commit")
            .and_then(serde_json::Value::as_str)
            .filter(|sha| valid_lower_hex(sha, 40))?;
        observed.insert(sha.to_owned());
    }
    if !observed.is_empty() {
        return (observed.len() == 1).then(|| observed.into_iter().next()).flatten();
    }
    let binary: serde_json::Value = serde_json::from_slice(
        &fs::read(module_dir.join("keyman-rust-release.json")).ok()?,
    ).ok()?;
    if binary.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
        || binary.get("tool").and_then(serde_json::Value::as_str) != Some("release-binary")
        || binary.get("component").and_then(serde_json::Value::as_str) != Some("keyman")
        || binary.get("committed").and_then(serde_json::Value::as_bool) != Some(true)
        || binary.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        || !(binary.get("skipped").and_then(serde_json::Value::as_bool) == Some(false)
            || binary.get("verified_current").and_then(serde_json::Value::as_bool) == Some(true))
    {
        return None;
    }
    let sha = binary.get("source_sha").and_then(serde_json::Value::as_str)
        .filter(|sha| valid_lower_hex(sha, 40))?;
    if binary.get("selected_tag").and_then(serde_json::Value::as_str)
        != Some(format!("sha-{sha}").as_str())
    {
        return None;
    }
    Some(sha.to_owned())
}

/// Read Rebis's worn source from this run's committed release receipt.
fn committed_rebis_source_sha(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
) -> Option<String> {
    let modules = receipt.member_modules.get("rebis")?;
    if modules.len() != 1 {
        return None;
    }
    let run_id = crate::receipts::active_run_id()?;
    let binary: serde_json::Value = serde_json::from_slice(
        &fs::read(dir.join("modules").join(&modules[0]).join("rebis-rust-release.json")).ok()?,
    ).ok()?;
    if binary.get("run_id").and_then(serde_json::Value::as_str) != Some(run_id.as_str())
        || binary.get("tool").and_then(serde_json::Value::as_str) != Some("release-binary")
        || binary.get("component").and_then(serde_json::Value::as_str) != Some("rebis")
        || binary.get("committed").and_then(serde_json::Value::as_bool) != Some(true)
        || binary.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        || !(binary.get("skipped").and_then(serde_json::Value::as_bool) == Some(false)
            || binary.get("verified_current").and_then(serde_json::Value::as_bool) == Some(true))
    {
        return None;
    }
    let sha = binary.get("source_sha").and_then(serde_json::Value::as_str)
        .filter(|sha| valid_lower_hex(sha, 40))?;
    if binary.get("selected_tag").and_then(serde_json::Value::as_str)
        != Some(format!("sha-{sha}").as_str())
    {
        return None;
    }
    Some(sha.to_owned())
}

pub(crate) fn committed_syzygy_mint_with_sudoers(
    dir: &Path,
    receipt: &crate::atoms::r#do::transaction::TransactionReceipt,
    declared_fragments: &BTreeMap<String, Vec<String>>,
    committed_targets: &[crate::atoms::r#do::transaction::Target],
) -> SyzygyEvidence {
    use serde_json::{json, Value};
    let mut evidence = SyzygyEvidence {
        mint: SyzygyMint::failed("none".into()),
        member_flags: json!({}),
        observations: json!({}),
        stamp_verdict: None,
        stamp_sha: None,
        stamp_signal: "wukong-staff-stamp-not-observed".into(),
    };
    for child in &receipt.children {
        evidence.member_flags[&child.member] = json!(format!("syzygy-flag-absent {}", child.member));
    }
    if receipt.state != crate::atoms::r#do::transaction::TransactionState::Committed {
        evidence.mint.signal = "syzygy-transaction-not-committed".into();
        return evidence;
    }
    let seats = crate::atoms::ask::mint_seats::at_start();
    evidence.observations["schema_seats"] = json!({
        "estate.release-flag.v1": seats.release_flag.as_ref().err().map(String::as_str).unwrap_or("loaded"),
        "harmonia.update-set.v1": seats.update_set.as_ref().err().map(String::as_str).unwrap_or("loaded")
    });
    let mut signals = Vec::<String>::new();
    if let Some(signal) = seats.signal() { signals.push(signal.to_owned()); }
    let members = receipt.children.iter().map(|child| child.member.as_str()).collect::<BTreeSet<_>>();
    evidence.member_flags["harmonia"] = json!({"source_sha": receipt.source_head});
    match committed_beam(dir) {
        Ok(beam) => {
            evidence.observations["caduceus"] = beam.clone();
            for (name, length) in [("caduceus_sha", 40), ("env_sha", 64)] {
                match beam.get("lock").and_then(|lock| lock.get(name)) {
                    None | Some(Value::Null) => signals.push(format!("syzygy-beam-{name}-absent")),
                    Some(value) => match value.as_str() {
                        Some(sha) if valid_lower_hex(sha, length) => {
                            if name == "caduceus_sha" { evidence.mint.caduceus_sha = sha.to_owned(); }
                            else { evidence.mint.env_sha = sha.to_owned(); }
                        }
                        _ => signals.push(format!("syzygy-beam-{name}-invalid")),
                    }
                }
            }
            if !evidence.mint.caduceus_sha.is_empty() {
                evidence.member_flags["caduceus"] = json!({
                    "source_sha": evidence.mint.caduceus_sha,
                    "flagged_at": beam.pointer("/resolved_from/flagged_at"),
                    "malformed_flags": beam.get("malformed_flags").and_then(Value::as_u64).unwrap_or(0)
                });
            } else {
                evidence.member_flags["caduceus"] = json!(signals.last());
            }
            // Preserve the selected public release flag independently of the
            // beam-worn SHA so consumers can use its rustc_version watermark.
            if members.contains("caduceus") {
                if let Ok(seat) = &seats.release_flag {
                    let observed = member_flag::resolve_component("caduceus", seat);
                    evidence.observations["caduceus_release_flag"] = member_flag::evidence(&observed);
                    if observed.signal == "none" {
                        if let Some(flag) = observed.selected {
                            if !evidence.member_flags["caduceus"].is_object() {
                                evidence.member_flags["caduceus"] = json!({
                                    "source_sha": if evidence.mint.caduceus_sha.is_empty() { Value::Null } else { json!(evidence.mint.caduceus_sha) },
                                    "flagged_at": Value::Null,
                                    "malformed_flags": observed.malformed_flags
                                });
                            }
                            evidence.member_flags["caduceus"]["release_flag"] = flag;
                        }
                    }
                }
            }
        }
        Err(signal) => {
            evidence.member_flags["caduceus"] = json!(signal);
            signals.push(signal);
        }
    }
    if !members.contains("caduceus") { signals.push("syzygy-caduceus-member-missing".into()); }
    if members.contains("sbin") {
        match &seats.release_flag {
            Ok(seat) => {
                let observed = member_flag::resolve_component("sbin", seat);
                evidence.observations["sbin"] = member_flag::evidence(&observed);
                if observed.signal == "none" {
                    if let Some(flag) = &observed.selected {
                        evidence.mint.partner_sha = flag.get("source_sha").and_then(Value::as_str).unwrap_or_default().to_owned();
                        evidence.member_flags["sbin"] = json!({
                            "source_sha": evidence.mint.partner_sha,
                            "flagged_at": flag.get("flagged_at"),
                            "malformed_flags": observed.malformed_flags,
                            "release_flag": flag
                        });
                    }
                } else {
                    evidence.member_flags["sbin"] = json!(observed.signal);
                    signals.push(observed.signal);
                }
            }
            Err(signal) => {
                evidence.member_flags["sbin"] = json!(signal);
            }
        }
    } else {
        signals.push("syzygy-required-partner-missing".into());
    }
    // Sway and Hyprland are packages, not repository vertices. Every other
    // declared GUI member resolves its own repository flag on the known-good axis.
    if !matches!(receipt.gui.as_deref(), Some("Hyprland" | "Sway")) {
        let gui_member = receipt.gui_member.as_deref().or(match receipt.gui.as_deref() {
            Some("Arcadia") => Some("arcadia"),
            Some("Coronatio") => Some("coronatio"),
            Some("Noesis") => Some("noesis"),
            _ => None,
        });
        if let Some(member) = gui_member {
            let component = if member.eq_ignore_ascii_case("arcadia") {
                "arcadia"
            } else if member.eq_ignore_ascii_case("coronatio") {
                "coronatio"
            } else if member.eq_ignore_ascii_case("noesis") {
                "noesis"
            } else {
                member
            };
            match &seats.release_flag {
                Ok(seat) => {
                    let observed =
                        member_flag::resolve_component(component, seat);
                    evidence.observations[member] = member_flag::evidence(&observed);
                    if observed.signal == "none" {
                        if let Some(flag) = &observed.selected {
                            evidence.mint.gui_sha = Some(
                                flag.get("source_sha")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                            );
                            evidence.member_flags[member] = json!({
                                "source_sha": evidence.mint.gui_sha,
                                "flagged_at": flag.get("flagged_at"),
                                "malformed_flags": observed.malformed_flags,
                                "release_flag": flag
                            });
                        }
                    } else {
                        evidence.member_flags[member] = json!(observed.signal);
                        signals.push(observed.signal);
                    }
                }
                Err(signal) => {
                    evidence.member_flags[member] = json!(signal);
                }
            }
        }
    }
    if members.contains("keyman") {
        match &seats.release_flag {
            Ok(seat) => {
                let observed = member_flag::resolve_component("keyman", seat);
                evidence.observations["keyman"] = member_flag::evidence(&observed);
                if observed.signal == "none" {
                    if let Some(flag) = &observed.selected {
                        evidence.mint.keyman_sha = Some(
                            flag.get("source_sha")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                        );
                        evidence.member_flags["keyman"] = json!({
                            "source_sha": evidence.mint.keyman_sha,
                            "flagged_at": flag.get("flagged_at"),
                            "malformed_flags": observed.malformed_flags,
                            "release_flag": flag
                        });
                    } else {
                        let signal = "syzygy-flag-absent keyman";
                        evidence.member_flags["keyman"] = json!(signal);
                        signals.push(signal.into());
                    }
                } else {
                    evidence.member_flags["keyman"] = json!(observed.signal);
                    signals.push(observed.signal);
                }
            }
            Err(seat_signal) => {
                let signal = format!("syzygy-flag-unresolvable keyman ({seat_signal})");
                evidence.member_flags["keyman"] = json!(signal);
                signals.push(signal);
            }
        }
    }
    if members.contains("documentation") {
        match &seats.release_flag {
            Ok(seat) => {
                let observed =
                    member_flag::resolve_component("documentation", seat);
                evidence.observations["documentation"] = member_flag::evidence(&observed);
                if observed.signal == "none" {
                    if let Some(flag) = &observed.selected {
                        evidence.member_flags["documentation"] = json!({
                            "source_sha": flag.get("source_sha"),
                            "flagged_at": flag.get("flagged_at"),
                            "malformed_flags": observed.malformed_flags,
                            "release_flag": flag
                        });
                    }
                } else {
                    evidence.member_flags["documentation"] = json!(observed.signal);
                    signals.push(observed.signal);
                }
            }
            Err(signal) => {
                evidence.member_flags["documentation"] = json!(signal);
            }
        }
    }
    if members.contains("rebis") {
        match &seats.release_flag {
            Ok(seat) => {
                let observed = member_flag::resolve_component("rebis", seat);
                evidence.observations["rebis"] = member_flag::evidence(&observed);
                if observed.signal == "none" {
                    if let Some(flag) = &observed.selected {
                        evidence.member_flags["rebis"] = json!({
                            "source_sha": flag.get("source_sha"),
                            "flagged_at": flag.get("flagged_at"),
                            "malformed_flags": observed.malformed_flags,
                            "release_flag": flag
                        });
                    } else {
                        let signal = "syzygy-flag-absent rebis";
                        evidence.member_flags["rebis"] = json!(signal);
                        signals.push(signal.into());
                    }
                } else {
                    evidence.member_flags["rebis"] = json!(observed.signal);
                    signals.push(observed.signal);
                }
            }
            Err(seat_signal) => {
                let signal = format!("syzygy-flag-unresolvable rebis ({seat_signal})");
                evidence.member_flags["rebis"] = json!(signal);
                signals.push(signal);
            }
        }
    }
    if members.contains("sudoers") {
        let mut fragments = declared_fragments
            .values()
            .flat_map(|names| names.iter().cloned())
            .collect::<Vec<_>>();
        fragments.sort();
        fragments.dedup();
        if !receipt.member_modules.contains_key("sudoers") {
            let signal = "sudoers-module-absent";
            evidence.member_flags["sudoers"] = json!(signal);
        } else if fragments.is_empty() {
            let signal = "sudoers-fragments-absent";
            evidence.member_flags["sudoers"] = json!(signal);
        } else {
            let mut digest = Sha256::new();
            let mut failure = None;
            for name in &fragments {
                let target = committed_targets.iter().find(|target| {
                    target.member == "sudoers"
                        && target.path.parent() == Some(Path::new("/etc/sudoers.d"))
                        && target.path.file_name().and_then(|value| value.to_str())
                            == Some(name.as_str())
                });
                let Some(target) = target else {
                    failure = Some(format!("sudoers-fragment-target-absent {name}"));
                    break;
                };
                let bytes = match fs::read(&target.path) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        failure = Some(format!("sudoers-fragment-target-unreadable {name}"));
                        break;
                    }
                };
                digest.update(name.as_bytes());
                digest.update([0]);
                digest.update(&bytes);
                digest.update([0]);
            }
            if let Some(signal) = failure {
                evidence.member_flags["sudoers"] = json!(signal);
            } else {
                evidence.member_flags["sudoers"] = json!({
                    "source_sha": receipt.source_head,
                    "pinned_by": receipt.source_head,
                    "fragments": fragments,
                    "fragments_sha256": format!("{:x}", digest.finalize())
                });
            }
        }
    }
    if signals.is_empty() {
        match crate::atoms::r#do::transaction::compute_syzygy_sha(
            &evidence.mint.caduceus_sha,
            &evidence.mint.partner_sha,
            evidence.mint.gui_sha.as_deref(),
            evidence.mint.keyman_sha.as_deref(),
        ) {
            Ok(sha) => evidence.mint.syzygy_sha = Some(sha),
            Err(signal) => signals.push(signal),
        }
    }
    evidence.mint.signal = signals.first().cloned().unwrap_or_else(|| "none".into());
    evidence.observations["signals"] = json!(signals);
    let stamp = crate::atoms::ask::collective_stamp::current_with_fire_seal();
    evidence.stamp_verdict = stamp.verdict.clone();
    evidence.stamp_sha = if stamp.verdict.as_deref() == Some("VALID") {
        stamp
            .stamp_sha
            .as_deref()
            .filter(|sha| valid_lower_hex(sha, 64))
            .map(str::to_owned)
    } else {
        None
    };
    evidence.stamp_signal = stamp.signal.clone();
    evidence.observations["wukong_staff_stamp"] = stamp.as_json();
    let mut fire_seal_members_match = false;
    if let Some(fire_seal) = stamp.fire_seal.as_ref() {
        evidence.observations["wukong_fire_seal"] =
            crate::atoms::ask::collective_stamp::FireSealObservation::as_json(fire_seal);
        fire_seal_members_match = stamp.list_unreadable().is_none()
            && stamp.has_safe_member()
            && fire_seal.status == "VALID";
    }
    let stamp_valid = stamp.verdict.as_deref() == Some("VALID");
    if stamp_valid || stamp.has_safe_member() {
        let mut actual_sources = serde_json::Map::new();
        let mut first_stamp_signal = None;
        for member in &stamp.declared_members {
            let mode = stamp.member_mode(member);
            if !stamp_valid && mode != "safe" {
                continue;
            }
            let (actual_sha, provenance) = match member.as_str() {
                // The committed beam is the worn Caduceus proof; the resolver's
                // selected release flag is only the desired source watermark.
                "caduceus" => (
                    (!evidence.mint.caduceus_sha.is_empty())
                        .then(|| evidence.mint.caduceus_sha.clone()),
                    "beam.lock.caduceus_sha",
                ),
                "harmonia" => (
                    valid_lower_hex(&receipt.source_head, 40)
                        .then(|| receipt.source_head.clone()),
                    "transaction.source_head",
                ),
                "sbin" => match committed_sbin_source_sha(dir, receipt) {
                    Some(sha) => (sha, "modules.sbin.sbin-source-sync.json+command.json"),
                    None => (
                        committed_routine_source_sha(
                            dir,
                            receipt,
                            member,
                            &["pull-repo"],
                            "resolved_commit",
                        ),
                        "routine-child.outputs.resolved_commit",
                    ),
                },
                "coronatio" | "arcadia" | "noesis" => (
                    committed_routine_source_sha(
                        dir,
                        receipt,
                        member,
                        &["fetch-artifact", "build-crate", "build"],
                        "source_build_sha",
                    ),
                    "routine-child.outputs.source_build_sha",
                ),
                "documentation" => (
                    committed_documentation_source_sha(dir, receipt),
                    "modules.documentation.documentation-source-sync.json+command.json",
                ),
                "keyman" => (
                    committed_keyman_source_sha(dir, receipt),
                    "keyman committed git-artifact or release-binary receipt",
                ),
                "rebis" => (
                    committed_rebis_source_sha(dir, receipt),
                    "rebis committed release-binary receipt",
                ),
                _ => (None, "unsupported-member"),
            };
            let expected_sha = stamp.stamp_target(member);
            let matches = actual_sha
                .as_deref()
                .zip(expected_sha)
                .map(|(actual, expected)| actual == expected);
            if fire_seal_members_match && mode == "safe" {
                fire_seal_members_match = actual_sha
                    .as_deref()
                    .zip(stamp.seal_target(member))
                    .is_some_and(|(actual, expected)| actual == expected);
            }
            actual_sources.insert(
                member.clone(),
                json!({
                    "source_sha": actual_sha,
                    "stamp_sha": expected_sha,
                    "effective_target": stamp.target(member),
                    "matches": matches,
                    "provenance": provenance,
                    "mode": mode,
                    "followed": if stamp.seal_target(member).is_some() {
                        "seal"
                    } else if stamp.fire_seal.is_none() && expected_sha.is_some() {
                        "stamp"
                    } else if mode == "safe" {
                        "blocked"
                    } else {
                        "newest"
                    },
                }),
            );
            match (actual_sha.as_deref(), expected_sha) {
                (Some(actual), Some(expected)) if actual == expected => {}
                (Some(_), _) if mode == "safe" => {
                    first_stamp_signal
                        .get_or_insert_with(|| format!("wukong-staff-unstamped {member}"));
                }
                (Some(_), _) => {}
                (None, _) => {
                    first_stamp_signal.get_or_insert_with(|| {
                        format!("wukong-staff-committed-source-unavailable {member}")
                    });
                }
            }
        }
        evidence.observations["wukong_staff_member_sources"] = Value::Object(actual_sources);
        if stamp_valid {
            evidence.stamp_signal = first_stamp_signal.unwrap_or_else(|| {
                if !stamp.declared_members.is_empty()
                    && !stamp.declared_members.iter().any(|member| stamp.member_mode(member) == "safe")
                {
                    "wukong-staff-not-followed".into()
                } else {
                    "none".into()
                }
            });
        }
    }
    if let Some(fire_seal) = stamp.fire_seal.as_ref() {
        evidence.observations["wukong_fire_seal_members_match"] = json!(fire_seal_members_match);
        let signal = if let Some(cause) = stamp.list_unreadable() {
            format!("wukong-safe-modules-list-unreadable {cause}")
        } else if stamp.has_safe_member() && !fire_seal_members_match {
            format!("wukong-fire-unsealed {}", fire_seal.profile)
        } else {
            "none".into()
        };
        evidence.observations["wukong_fire_seal_close_signal"] = json!(signal);
        if evidence.mint.signal == "none" && signal != "none" {
            evidence.mint.signal = signal.clone();
            signals.push(signal);
            evidence.observations["signals"] = json!(signals);
        }
    }
    // Validate before any consumer can persist the mint. A desync refuses the
    // digest, never the already committed module transaction or its receipt.
    let value = transaction_value(receipt, &evidence, None);
    if let Ok(seat) = &seats.update_set {
        if let Err(signal) = seat.validate(&value) {
            evidence.mint.syzygy_sha = None;
            evidence.mint.signal = signal.clone();
            evidence.observations["update_set_seat"] = json!(signal);
        }
    }
    evidence
}
