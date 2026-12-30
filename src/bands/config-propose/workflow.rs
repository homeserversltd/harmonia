use crate::atoms::ask::caduceus_door::StaffTarget;
use crate::interactables::{ActionOutcome, DriftSummary, Interactable, InteractablesFeed, load_feed};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) struct Policy {
    pub(crate) primary_member: &'static str,
    pub(crate) secondary_member: &'static str,
    pub(crate) primary_sha_field: &'static str,
    pub(crate) module_absent: &'static str,
    pub(crate) toolchain_module: &'static str,
    pub(crate) toolchain_home: &'static str,
    pub(crate) toolchain_lane: &'static str,
    pub(crate) toolchain_plan: &'static str,
    pub(crate) peer_id_prefix: &'static str,
    pub(crate) trust_kind: &'static str,
    pub(crate) seat_unavailable: &'static str,
    pub(crate) seat_undeclared: &'static str,
    pub(crate) delete_route_prefix: &'static str,
    pub(crate) delete_refused: &'static str,
    pub(crate) peer_kind: &'static str,
    pub(crate) primary_label: &'static str,
    pub(crate) compiler: &'static str,
    pub(crate) version_pointer: &'static str,
    pub(crate) toolchain_name: &'static str,
    pub(crate) trust_name: &'static str,
    pub(crate) trust_script: &'static str,
    pub(crate) trust_refused: &'static str,
    pub(crate) gateway_absent: &'static str,
    pub(crate) gateway_invalid_ip: &'static str,
    pub(crate) gateway_port_key: &'static str,
    pub(crate) gateway_invalid_port: &'static str,
    pub(crate) peer_mac_absent: &'static str,
    pub(crate) peer_hostname_absent: &'static str,
    pub(crate) faces: &'static [&'static str],
    pub(crate) born_kind: fn(&str) -> bool,
    pub(crate) bump_schema: &'static str,
    pub(crate) validate_bump: fn(&Value) -> Result<(), String>,
    pub(crate) receipt_schema: &'static str,
    pub(crate) module: fn(&crate::Profile) -> Option<&str>,
    pub(crate) dns_module: fn(&crate::Profile) -> Option<&str>,
    pub(crate) package_lane: fn(&crate::Profile) -> Option<&'static str>,
    pub(crate) port: fn() -> Result<Option<u16>, String>,
    pub(crate) perspective: fn() -> Result<Value, String>,
    pub(crate) routed_host: fn(&Value) -> Result<Option<std::net::Ipv4Addr>, String>,
    pub(crate) post: fn(
        &crate::atoms::comparison::ActionAuthorization,
        crate::atoms::r#do::InvocationKey,
        &str,
        bool,
    ) -> Result<(u16, Value), String>,
    pub(crate) delete: fn(
        &crate::atoms::comparison::ActionAuthorization,
        crate::atoms::r#do::InvocationKey,
        &StaffTarget,
    ) -> Result<(String, u16), String>,
    pub(crate) script: fn(&str) -> String,
    pub(crate) peer_description: fn(&str, &str, &[Option<&str>; 4], &[Option<&str>; 4], &[&str; 4], &str, bool, bool, bool) -> String,
    pub(crate) toolchain_description: fn(&str, &str, &str, &str) -> String,
    pub(crate) dns_description: fn(&str) -> String,
    pub(crate) trust_description: fn(&str, &str) -> String,
}

fn term_state(newest: Option<&str>, wears: Option<&str>) -> &'static str {
    match (newest, wears) {
        (Some(a), Some(b)) if a == b => "same",
        (Some(_), Some(_)) => "older",
        _ => "unknown",
    }
}

fn member_source<'a>(row: &'a serde_json::Value, name: &str) -> Option<&'a str> {
    row.pointer(&format!("/member_flags/{name}/source_sha"))
        .and_then(serde_json::Value::as_str)
}

fn has_member_flag(row: &serde_json::Value, name: &str) -> bool {
    row.pointer(&format!("/member_flags/{name}"))
        .is_some_and(|flag| flag.is_object() || flag.is_string())
}

fn face_source<'a>(row: &'a serde_json::Value, member: &str) -> Option<&'a str> {
    member_source(row, member)
}

fn canonical_dns_name(value: &str) -> Option<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    (!name.is_empty()
        && !name.ends_with('.')
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }))
    .then(|| format!("{name}."))
}

pub(crate) fn reconcile(
    p: &Policy,
    profile: &crate::Profile,
    self_row: &serde_json::Value,
    roster: &serde_json::Value,
    staves: &[serde_json::Value],
    is_gateway: bool,
    household_trust_renewal: Option<&Value>,
) -> Result<Vec<String>, String> {
    let path = crate::ledger::database_path();
    drop(crate::ledger::writer()?);
    let mut feed = load_feed(&path)?;
    let observed = feed.interactables.clone();
    let created = feed
        .interactables
        .iter()
        .filter(|item| (p.born_kind)(&item.kind))
        .map(|item| (item.id.clone(), item.created_at.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let unknown = feed
        .interactables
        .iter()
        .filter(|item| (p.born_kind)(&item.kind))
        .map(|item| (item.id.clone(), item.extra.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut remove_ids = feed
        .interactables
        .iter()
        .filter(|item| (p.born_kind)(&item.kind))
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    feed.interactables
        .retain(|item| !(p.born_kind)(&item.kind));
    let module = (p.module)(profile)
        .ok_or_else(|| p.module_absent.to_string())?;
    let self_mac = self_row.get("mac").and_then(serde_json::Value::as_str);
    let declaration = profile.syzygy_declaration.as_ref();
    let compare_primary = declaration
        .is_some_and(|declaration| declaration.members.iter().any(|member| member == p.primary_member));
    let compare_secondary = declaration
        .is_some_and(|declaration| declaration.members.iter().any(|member| member == p.secondary_member));
    let face_name = declaration
        .and_then(|declaration| {
            let face = declaration.gui_face.as_deref()?;
            let member = face.to_ascii_lowercase();
            declaration
                .members
                .iter()
                .any(|declared| declared == &member)
                .then_some(member)
        })
        .filter(|face| p.faces.contains(&face.as_str()));
    let newest = [
        self_row
            .get(p.primary_sha_field)
            .and_then(serde_json::Value::as_str),
        member_source(self_row, p.primary_member),
        compare_secondary
            .then(|| member_source(self_row, p.secondary_member))
            .flatten(),
        face_name
            .as_deref()
            .and_then(|member| face_source(self_row, member)),
    ];
    let now = now_seconds();
    let mut held_back_by = Vec::new();
    for peer in staves {
        let Some(mac) = peer.get("mac").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if Some(mac) == self_mac {
            continue;
        }
        let peer_view = peer
            .pointer("/perspective/self")
            .or_else(|| roster.pointer(&format!("/perspectives/{mac}/self")));
        let peer_primary = peer.get(p.primary_sha_field).and_then(serde_json::Value::as_str);
        let compare_peer_primary =
            compare_primary && peer_view.is_some_and(|row| has_member_flag(row, p.primary_member));
        let compare_peer_secondary =
            compare_secondary && peer_view.is_some_and(|row| has_member_flag(row, p.secondary_member));
        let peer_face_name = peer_view
            .and_then(|row| row.get("gui_face"))
            .and_then(serde_json::Value::as_str);
        let compare_peer_face = face_name.as_deref().is_some_and(|member| {
            peer_face_name.is_some_and(|peer_face| {
                peer_face.eq_ignore_ascii_case(member)
                    && peer_view.is_some_and(|row| has_member_flag(row, member))
            })
        });
        let wears = [
            peer_primary,
            compare_peer_primary
                .then(|| peer_view.and_then(|row| member_source(row, p.primary_member)))
                .flatten(),
            compare_peer_secondary
                .then(|| peer_view.and_then(|row| member_source(row, p.secondary_member)))
                .flatten(),
            compare_peer_face
                .then(|| {
                    peer_view.and_then(|row| {
                        face_name
                            .as_deref()
                            .and_then(|member| face_source(row, member))
                    })
                })
                .flatten(),
        ];
        let terms = [
            term_state(newest[0], wears[0]),
            if compare_peer_primary {
                term_state(newest[1], wears[1])
            } else {
                "not-compared"
            },
            if compare_peer_secondary {
                term_state(newest[2], wears[2])
            } else {
                "not-compared"
            },
            if compare_peer_face {
                term_state(newest[3], wears[3])
            } else {
                "not-compared"
            },
        ];
        if terms
            .iter()
            .all(|term| *term == "same" || *term == "not-compared")
        {
            continue;
        }
        let hostname = peer
            .get("hostname")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let canonical_name = peer
            .get("canonical_name")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let last_checked = peer.get("last_seen").and_then(serde_json::Value::as_u64);
        let last_event_age_s = last_checked.map(|last| now.saturating_sub(last));
        let last_event_age = last_event_age_s
            .map(|age| format!("{age}s"))
            .unwrap_or_else(|| "unknown".to_string());
        let description = (p.peer_description)(hostname, mac, &wears, &newest, &terms, &last_event_age, compare_peer_primary, compare_peer_secondary, compare_peer_face);
        let id = format!("{}{}", p.peer_id_prefix, mac.replace(':', ""));
        held_back_by.push(mac.to_string());
        feed.interactables.push(Interactable {
            id: id.clone(),
            module_id: module.to_string(),
            name: format!("{hostname} {mac}"),
            description,
            kind: p.peer_kind.into(),
            target_path: None,
            reference_source_path: None,
            drift: DriftSummary {
                content: true,
                mode: false,
                ownership: false,
            },
            created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
            refreshed_at: now.to_string(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: None,
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: (p.script)(&id),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: serde_json::json!({
                "mac": mac, "hostname": hostname, "canonical_name": canonical_name,
                "wears": {(p.primary_label): wears[0], (p.primary_member): wears[1], (p.secondary_member): wears[2], "face": wears[3]},
                "newest": {(p.primary_label): newest[0], (p.primary_member): newest[1], (p.secondary_member): newest[2], "face": newest[3]},
                "terms": {(p.primary_label): terms[0], (p.primary_member): terms[1], (p.secondary_member): terms[2], "face": terms[3]},
                "last_checked_in_at": last_checked,
                "last_event_age_s": last_event_age_s
            }),
            extra: unknown.get(&id).cloned().unwrap_or_default(),
        });
    }
    let installed = crate::atoms::command::capture(p.compiler, &["-Vv"]);
    let installed_version = installed
        .ok
        .then(|| {
            installed.stdout.lines().find_map(|line| {
                line.strip_prefix("release:")
                    .map(str::trim)
                    .map(str::to_owned)
            })
        })
        .flatten();
    let rustup_lane = profile
        .modules
        .iter()
        .any(|module| module == p.toolchain_module)
        && crate::atoms::ask::is_dir(Path::new(p.toolchain_home));
    let lane = if let Some(lane) = (p.package_lane)(profile) {
        lane
    } else if rustup_lane {
        p.toolchain_lane
    } else {
        "none"
    };
    let flag_watermark = self_row
        .get("member_flags")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|flags| flags.iter())
        .filter_map(|(component, flag)| {
            // Both provenance and version belong to the nested release flag;
            // never infer either from the enclosing member's worn build.
            let source_sha = flag.pointer("/release_flag/source_sha")?.as_str()?;
            let version = flag.pointer(p.version_pointer)?.as_str()?;
            let parsed = crate::interactables::parse_toolchain_version(version)?;
            Some((
                parsed,
                version.to_owned(),
                component.clone(),
                source_sha.to_owned(),
            ))
        })
        .max_by(|left, right| left.0.cmp(&right.0).then_with(|| right.2.cmp(&left.2)));
    if let (Some((watermark, watermark_version, component, source_sha)), Some(installed_version)) =
        (flag_watermark, installed_version)
    {
        if let Some(installed_parsed) = crate::interactables::parse_toolchain_version(&installed_version) {
            if installed_parsed < watermark && lane == p.toolchain_lane
                && super::toolchain_ratchet::shims_ready()
            {
                let id = "toolchain-ratchet".to_string();
                let witness = serde_json::json!({
                    "component": component,
                    "source_sha": source_sha,
                    "mac": self_mac,
                });
                feed.interactables.push(Interactable {
                    id: id.clone(),
                    module_id: p.toolchain_module.to_string(),
                    name: p.toolchain_name.into(),
                    description: (p.toolchain_description)(&installed_version, &watermark_version, &component, &source_sha),
                    kind: "toolchain-ratchet".into(),
                    target_path: None,
                    reference_source_path: None,
                    drift: DriftSummary { content: true, mode: false, ownership: false },
                    created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
                    refreshed_at: now.to_string(), available_at: None, silenced: false,
                    silenced_at: None, has_run: false, mode: None, owner: None, group: None,
                    source_sha: None, target_sha: None, commits_behind: None,
                    live_sha: None, reference_sha: None, recognition_score: None, diff: None,
                    script: (p.script)(&id),
                    show_only_if: String::new(), completion_check: String::new(),
                    evidence: serde_json::json!({
                        "installed": installed_version,
                        "watermark": watermark_version,
                        "witness": witness,
                        "lane": lane,
                        "plan": p.toolchain_plan,
                    }),
                    extra: unknown.get(&id).cloned().unwrap_or_default(),
                });
            }
        }
    }
    if is_gateway {
        if let Some(unresolved) = roster
            .get("dns_unresolved")
            .and_then(serde_json::Value::as_array)
        {
            let dns_module = (p.dns_module)(profile).unwrap_or(module);
            for entry in unresolved {
                let Some(hostname) = entry.get("hostname").and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let Some(canonical) = entry
                    .get("canonical_name")
                    .and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let Some(ipv4) = entry.get("ipv4").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let Some(canonical) = canonical_dns_name(canonical) else {
                    continue;
                };
                if ipv4.parse::<std::net::Ipv4Addr>().is_err()
                    || hostname.contains('/')
                    || hostname.contains('\\')
                    || hostname.contains('\n')
                    || hostname.contains('\r')
                {
                    continue;
                }
                let record = format!("local-data: \"{canonical} IN A {ipv4}\"");
                if !super::dns_record::offerable(&record) {
                    continue;
                }
                let id = format!("dns-record-{hostname}");
                feed.interactables.push(Interactable {
                    id: id.clone(),
                    module_id: dns_module.to_string(),
                    name: format!("Add DNS record for {hostname}"),
                    description: (p.dns_description)(hostname),
                    kind: "dns-record".into(),
                    target_path: None,
                    reference_source_path: None,
                    drift: DriftSummary {
                        content: true,
                        mode: false,
                        ownership: false,
                    },
                    created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
                    refreshed_at: now.to_string(),
                    available_at: None,
                    silenced: false,
                    silenced_at: None,
                    has_run: false,
                    mode: None,
                    owner: None,
                    group: None,
                    source_sha: None,
                    target_sha: None,
                    commits_behind: None,
                    live_sha: None,
                    reference_sha: None,
                    recognition_score: None,
                    diff: None,
                    script: (p.script)(&id),
                    show_only_if: String::new(),
                    completion_check: String::new(),
                    evidence: serde_json::json!({"mac": entry.get("mac"), "hostname": hostname,
                        "canonical_name": canonical, "ipv4": ipv4, "record": record}),
                    extra: unknown.get(&id).cloned().unwrap_or_default(),
                });
            }
        }
    }
    if let Some(evidence) = household_trust_renewal.filter(|evidence| parse_gateway_seat(p, evidence).is_ok()) {
        let id = p.trust_kind.to_string();
        let recorded = evidence
            .get("recorded_fingerprint")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let served = evidence
            .get("served_fingerprint")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        feed.interactables.push(Interactable {
            id: id.clone(),
            module_id: module.to_string(),
            name: p.trust_name.into(),
            description: (p.trust_description)(recorded, served),
            kind: p.trust_kind.into(),
            target_path: None,
            reference_source_path: None,
            drift: DriftSummary {
                content: true,
                mode: false,
                ownership: false,
            },
            created_at: created.get(&id).cloned().unwrap_or_else(|| now.to_string()),
            refreshed_at: now.to_string(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: None,
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: p.trust_script.into(),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: evidence.clone(),
            extra: unknown.get(&id).cloned().unwrap_or_default(),
        });
    }
    feed.interactables.sort_by(|a, b| a.id.cmp(&b.id));
    let entries: Vec<_> = feed
        .interactables
        .iter()
        .filter(|item| (p.born_kind)(&item.kind))
        .cloned()
        .collect();
    // Leave surviving rows in place for Upsert to carry their dispositions.
    for entry in &entries {
        remove_ids.remove(&entry.id);
    }
    crate::bands::config_propose::persist_feed_with_intent(
        &path,
        crate::bands::config_propose::FeedPersistenceIntent::ReconcileRuyi {
            entries,
            remove_ids,
            observed,
        },
    )?;
    Ok(held_back_by)
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn household_trust_fingerprint(value: &Value, keys: &[&str]) -> Value {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .map(|fingerprint| Value::String(fingerprint.to_owned()))
        .unwrap_or(Value::Null)
}

fn household_trust_reason(value: &Value) -> Option<String> {
    ["reason", "firstMissingSignal", "first_missing_signal"]
        .iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str).map(str::to_owned))
}

const HOUSEHOLD_TRUST_RENEW_MAX_BYTES: usize = 16 * 1024;

fn is_legacy_household_trust_receipt(name: &str, trust_kind: &str) -> bool {
    let Some(timestamp) = name
        .strip_prefix(&format!("{trust_kind}-"))
        .and_then(|name| name.strip_suffix(".json"))
    else {
        return false;
    };
    !timestamp.is_empty() && timestamp.bytes().all(|byte| byte.is_ascii_digit())
}

fn remove_legacy_household_trust_receipts(directory: &Path, trust_kind: &str) -> Result<(), String> {
    let entries = std::fs::read_dir(directory)
        .map_err(|error| format!("household-trust-renew-receipt-list-failed: {error}"))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("household-trust-renew-receipt-list-failed: {error}"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue; };
        if !is_legacy_household_trust_receipt(name, trust_kind) {
            continue;
        }
        let candidate = entry.path();
        let metadata = std::fs::symlink_metadata(&candidate)
            .map_err(|error| format!("household-trust-renew-receipt-stat-failed: {error}"))?;
        if metadata.file_type().is_file() && !metadata.file_type().is_symlink() {
            std::fs::remove_file(&candidate)
                .map_err(|error| format!("household-trust-renew-receipt-retire-failed: {error}"))?;
        }
    }
    Ok(())
}

fn persist_household_trust_renew_receipt(
    p: &Policy,
    path: &Path,
    item: &Interactable,
    receipt_seat: &crate::atoms::ask::mint_seats::Seat,
    before_fingerprint: Value,
    after_fingerprint: Value,
    state: String,
    reason: String,
    ok: bool,
) -> Result<ActionOutcome, String> {
    let receipt = serde_json::json!({
        "schema": p.receipt_schema,
        "before_fingerprint": before_fingerprint,
        "after_fingerprint": after_fingerprint,
        "state": state,
        "reason": reason,
        "ok": ok,
    });
    receipt_seat.validate(&receipt)?;
    let receipt_dir = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("receipts");
    let receipt_path = receipt_dir.join(format!("{}-latest.json", p.trust_kind));
    let mut bounded_receipt = receipt.clone();
    if let Some(run_id) = crate::receipts::receipt_run_id(&receipt_path) {
        if let Some(object) = bounded_receipt.as_object_mut() {
            object.insert("run_id".into(), serde_json::json!(run_id));
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&bounded_receipt)
        .map_err(|error| format!("household-trust-renew-receipt-serialize-failed: {error}"))?;
    bytes.push(b'\n');
    if bytes.len() > HOUSEHOLD_TRUST_RENEW_MAX_BYTES {
        return Err("household-trust-renew-receipt-too-large".into());
    }
    // Keep the offer retryable if the latest receipt cannot be written.
    crate::atoms::attest::write_bytes_atomic(&receipt_path, &bytes)?;
    let intent = if ok {
        let changed = before_fingerprint.is_null() || after_fingerprint.is_null()
            || before_fingerprint != after_fingerprint;
        crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
            id: item.id.clone(), kind: item.kind.clone(),
            disposition: crate::ledger::CompletionDisposition::Applied, changed,
            receipts: vec![receipt.clone()],
        }
    } else {
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()])
    };
    crate::bands::config_propose::persist_feed_with_intent(path, intent)?;
    // Do not retire historical receipts until the ledger records this attempt.
    remove_legacy_household_trust_receipts(&receipt_dir, p.trust_kind)?;
    let error = (!ok).then(|| format!(
        "{}; item-retained",
        receipt["reason"]
            .as_str()
            .unwrap_or(p.trust_refused)
    ));
    ActionOutcome::receipt(receipt, true, error)
}

fn parse_gateway_seat(p: &Policy, evidence: &Value) -> Result<std::net::SocketAddrV4, &'static str> {
    let seat = evidence.get("gateway_seat").filter(|seat| seat.is_object())
        .ok_or(p.gateway_absent)?;
    let ip = seat.get("ipv4").and_then(Value::as_str)
        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok()).ok_or(p.gateway_invalid_ip)?;
    let port = seat.get(p.gateway_port_key).and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok()).filter(|port| *port != 0)
        .ok_or(p.gateway_invalid_port)?;
    Ok(std::net::SocketAddrV4::new(ip, port))
}

pub(crate) fn run_trust(
    p: &Policy,
    path: &Path,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let key = invocation
        .and_then(crate::Invocation::key)
        .ok_or_else(|| "household-trust-renew-invocation-key-absent".to_string())?;
    let receipt_seat =
        crate::atoms::ask::mint_seats::Seat::load(p.receipt_schema).map_err(
            |signal| format!("{}: {signal}", p.seat_unavailable),
        )?;
    let before_fingerprint = item
        .evidence
        .get("recorded_fingerprint")
        .cloned()
        .unwrap_or(Value::Null);
    let server = match parse_gateway_seat(p, &item.evidence) {
        Ok(server) => server.to_string(),
        Err(reason) => {
            return persist_household_trust_renew_receipt(
                p, path,
                item,
                &receipt_seat,
                before_fingerprint,
                Value::Null,
                "refused".into(),
                reason.into(),
                false,
            )
        }
    };
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "household-trust-renew",
        serde_json::json!({"server": server, "fetch": true}),
        true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "",
        crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""),
        "interactables",
        "household-trust-renew",
        "",
    ));
    let mut request = None;
    let envelope_result = crate::atoms::comparison::execute_envelope_once(
        &mut envelope,
        Some(key),
        || Ok(serde_json::json!({"server": server, "fetch": true})),
        |_| Ok(crate::atoms::envelope::CompareOutcome::Different),
        |_| Ok(Value::Null),
        |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let result = (p.post)(&authorization, *key, &server, true);
            let movement = result.as_ref().map(|(status, _)| serde_json::json!({"http_status": status}))
                .map_err(Clone::clone);
            request = Some(result);
            movement
        },
        |_, _, _| Ok(()),
    );
    if request.as_ref().is_none_or(Result::is_ok) { envelope_result?; }
    let request = request.ok_or_else(|| p.trust_refused.to_string())?;
    let (status, response, transport_reason) = match request {
        Ok((status, response)) => (Some(status), response, None),
        Err(reason) => (None, Value::Null, Some(reason)),
    };
    let http_ok = status.is_some_and(|status| (200..300).contains(&status));
    let response_state = response.get("state").and_then(Value::as_str);
    let result_ok = response.get("ok").and_then(Value::as_bool) == Some(true)
        && response_state == Some("installed");
    let ok = transport_reason.is_none() && http_ok && result_ok;
    let after_fingerprint = household_trust_fingerprint(
        &response,
        &[
            "after_fingerprint",
            "served_fingerprint",
            "fingerprint",
            "ca_fingerprint",
        ],
    );
    let state = response_state.unwrap_or("refused").to_owned();
    let reason = transport_reason
        .or_else(|| household_trust_reason(&response))
        .unwrap_or_else(|| match status {
            Some(status) if !(200..300).contains(&status) => format!("http-status-{status}"),
            _ if response_state.is_none() => "trust-fetch-state-absent".into(),
            _ if response.get("ok").and_then(Value::as_bool).is_none() => {
                "trust-fetch-ok-absent".into()
            }
            Some(_) if !result_ok => "trust-fetch-result-refused".into(),
            _ => "none".into(),
        });
    persist_household_trust_renew_receipt(
        p, path,
        item,
        &receipt_seat,
        before_fingerprint,
        after_fingerprint,
        state,
        reason,
        ok,
    )
}

pub(crate) fn run_bump(
    p: &Policy,
    path: &Path,
    _feed: &mut InteractablesFeed,
    _position: usize,
    item: &Interactable,
    invocation: Option<&crate::Invocation>,
) -> Result<ActionOutcome, String> {
    let key = invocation
        .and_then(crate::Invocation::key)
        .ok_or_else(|| "ruyi-bump-invocation-key-absent".to_string())?;
    let Some(port) = (p.port)()? else {
        eprintln!("{}", p.seat_undeclared);
        return Err(p.seat_undeclared.into());
    };
    let mac = item
        .evidence
        .get("mac")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| p.peer_mac_absent.to_string())?;
    let hostname = item
        .evidence
        .get("hostname")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| p.peer_hostname_absent.to_string())?;
    let perspective = (p.perspective)()?;
    let self_row = perspective
        .get("self")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let route = format!("{}{mac}", p.delete_route_prefix);
    let target = match (p.routed_host)(&self_row)? {
        Some(host) => StaffTarget::Tcp(format!("http://{host}:{port}{route}")),
        None => StaffTarget::Local(route),
    };
    let url = target.url();
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "ruyi-bump",
        serde_json::json!({"url": url}),
        true,
    );
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "",
        crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""),
        "interactables",
        "ruyi-bump",
        "",
    ));
    let mut deletion = None;
    crate::atoms::comparison::execute_envelope_once(
        &mut envelope,
        Some(key),
        || Ok(serde_json::json!({"url": url})),
        |_| Ok(crate::atoms::envelope::CompareOutcome::Different),
        |_| Ok(Value::Null),
        |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let result = (p.delete)(&authorization, *key, &target)?;
            let movement = serde_json::json!({"http_status": result.1});
            deletion = Some(result);
            Ok(movement)
        },
        |_, _, _| Ok(()),
    )?;
    let (seat_reply, status) = deletion.ok_or_else(|| "ruyi-bump-delete-not-run".to_string())?;
    if !(200..300).contains(&status) && status != 404 {
        eprintln!("{} id={} status={status}", p.delete_refused, item.id);
        return Err(format!("{}-{status}", p.delete_refused));
    }
    let seat_reply = serde_json::from_str::<serde_json::Value>(&seat_reply)
        .unwrap_or_else(|_| serde_json::json!(seat_reply));
    let receipt = serde_json::json!({
        "schema": p.bump_schema,
        "ok": true, "id": item.id, "mac": mac, "hostname": hostname,
        "seat_reply": seat_reply, "at": now_seconds()
    });
    (p.validate_bump)(&receipt)?;
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
            id: item.id.clone(), kind: item.kind.clone(),
            disposition: if status == 404 { crate::ledger::CompletionDisposition::AlreadyTrue }
                else { crate::ledger::CompletionDisposition::Applied },
            changed: status != 404,
            receipts: vec![receipt.clone()],
        },
    )?;
    ActionOutcome::receipt(receipt, true, None)
}
