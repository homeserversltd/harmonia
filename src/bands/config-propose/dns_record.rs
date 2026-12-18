use crate::atoms::projectio as projection_types;
use crate::interactables::{operator_hand, ActionOutcome, Interactable, InteractablesFeed};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_secs()).unwrap_or(0)
}

fn insert_dns_record(original: &[u8], record: &str) -> Result<Vec<u8>, String> {
    if record.contains('\n') || record.contains('\r') {
        return Err("dns-record-line-invalid".into());
    }
    let text =
        std::str::from_utf8(original).map_err(|_| "dns-record-config-not-utf8".to_string())?;
    let mut lines = text.lines().map(str::to_owned).collect::<Vec<_>>();
    let server = lines
        .iter()
        .position(|line| line.trim() == "server:")
        .ok_or_else(|| "dns-record-server-block-absent".to_string())?;
    let end = lines
        .iter()
        .enumerate()
        .skip(server + 1)
        .find(|(_, line)| {
            !line.trim().is_empty() && !line.starts_with(' ') && !line.starts_with('\t')
        })
        .map(|(index, _)| index)
        .unwrap_or(lines.len());
    if lines[server + 1..end]
        .iter()
        .any(|line| line.trim() == record)
    {
        return Ok(original.to_vec());
    }
    let last_local = (server + 1..end)
        .rev()
        .find(|index| lines[*index].trim_start().starts_with("local-data:"));
    let insertion = last_local.map(|index| index + 1).unwrap_or(end);
    let indent = last_local
        .map(|index| lines[index].len() - lines[index].trim_start().len())
        .unwrap_or(4);
    lines.insert(insertion, format!("{}{record}", " ".repeat(indent)));
    let mut candidate = lines.join("\n").into_bytes();
    if text.ends_with('\n') {
        candidate.push(b'\n');
    }
    Ok(candidate)
}

fn persist_dns_receipt(
    path: &Path,
    _feed: &mut InteractablesFeed,
    receipt: &serde_json::Value,
) -> Result<(), String> {
    if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().dns_record_receipt {
        seat.validate(receipt)?;
    }
    crate::bands::config_propose::persist_feed_with_intent(
        path,
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()]),
    )
    .map(|_| ())
}

pub(crate) fn run_dns_record(
    path: &Path,
    feed: &mut InteractablesFeed,
    _position: usize,
    item: &Interactable,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    target: &Path,
    dns_reload_unit: &str,
    check_program: &str,
    backup_filename: &str,
) -> Result<ActionOutcome, String> {
    let perspective = crate::atoms::ask::ruyi::read_perspective()?;
    let self_row = perspective
        .get("self")
        .filter(|row| row.is_object())
        .ok_or_else(|| "ruyi-current-self-unavailable".to_string())?;
    let gateway = crate::atoms::ask::ruyi::registrant::default_gateway()?;
    if !crate::atoms::ask::ruyi::registrant::self_is_gateway(&perspective, gateway, self_row) {
        return Err("interactable-kind-not-for-this-body".into());
    }
    let record = item
        .evidence
        .get("record")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "dns-record-evidence-invalid".to_string())?;
    let metadata = fs::symlink_metadata(&target)
        .map_err(|error| format!("dns-record-target-stat-failed: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("dns-record-target-not-regular-file".into());
    }
    let original =
        fs::read(&target).map_err(|error| format!("dns-record-target-read-failed: {error}"))?;
    let candidate = insert_dns_record(&original, record)?;
    let scratch = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("interactable-candidates")
        .join(format!("{}.conf", item.id));
    crate::atoms::attest::ensure_engine_dir(scratch.parent().unwrap())
        .map_err(|e| e.to_string())?;
    match crate::atoms::attest::scratch_remove(&scratch) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("dns-record-candidate-write-failed: {e}")),
    }
    crate::atoms::attest::scratch_write_new(&scratch, &candidate, 0o644)
        .map_err(|e| format!("dns-record-candidate-write-failed: {e}"))?;
    let check = crate::atoms::ask::read_only_command_with_timeout(
        check_program,
        &[scratch.to_string_lossy().into_owned()],
        Duration::from_secs(10),
    );
    match crate::atoms::attest::scratch_remove(&scratch) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("dns-record-candidate-write-failed: {e}")),
    }
    let mut receipt = serde_json::json!({
        "schema": crate::atoms::ask::mint_seats::DNS_RECORD_RECEIPT,
        "ok": false, "id": item.id, "hostname": item.evidence.get("hostname"),
        "record": record, "checkconf": {"ok": check.ok, "code": check.code,
        "stdout": check.stdout, "stderr": check.stderr}, "reload": null, "at": now_seconds()
    });
    if !check.ok {
        persist_dns_receipt(path, feed, &receipt)?;
        eprintln!("dns-record-checkconf-failed {}", receipt["checkconf"]);
        return Ok(ActionOutcome::value_failure(receipt, "dns-record-checkconf-failed"));
    }
    let invocation =
        invocation.ok_or_else(|| "dns-record-systemd-invocation-key-missing".to_string())?;
    let backup = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("interactables-backups")
        .join(&item.id)
        .join(format!("{}-{backup_filename}", now_seconds()));
    let projection = match crate::tools::files::internal_project_strike(Some(invocation), projection_types::Request {
        target: &target,
        desired_bytes: &candidate,
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
        backup_path: &backup,
        witness: projection_types::owner_acceptance(operator_hand()),
    }) {
        Ok(projection) => projection,
        Err(error) => {
            receipt["projectio"] = serde_json::json!({"ok": false, "error": error});
            persist_dns_receipt(path, feed, &receipt)?;
            return Ok(ActionOutcome::value_failure(receipt, "dns-record-projectio-failed"));
        }
    };
    receipt["projectio"] = serde_json::to_value(&projection).map_err(|e| e.to_string())?;
    let reload = crate::tools::systemd::internal_reload_unit_enveloped(
        Some(invocation), dns_reload_unit, 30,
    ).map_err(|error| {
        if error == "internal-reload-unit-not-executed" {
            "dns-record-reload-result-missing".to_string()
        } else if error.starts_with("internal-reload-unit-unexpected-outcome:") {
            "dns-record-reload-not-authorized".to_string()
        } else {
            error
        }
    })?;
    receipt["reload"] = serde_json::json!({"ok": reload.ok, "code": reload.code,
        "stdout": reload.stdout, "stderr": reload.stderr});
    receipt["ok"] = serde_json::json!(reload.ok);
    if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().dns_record_receipt {
        seat.validate(&receipt)?;
    }
    let intent = if reload.ok {
        crate::bands::config_propose::FeedPersistenceIntent::Remove {
            ids: [item.id.clone()].into_iter().collect(),
            receipts: vec![receipt.clone()],
        }
    } else {
        crate::bands::config_propose::FeedPersistenceIntent::AppendReceipts(vec![receipt.clone()])
    };
    crate::bands::config_propose::persist_feed_with_intent(path, intent)?;
    if !reload.ok {
        return Ok(ActionOutcome::value_failure(receipt, "dns-record-reload-failed"));
    }
    ActionOutcome::receipt(receipt, true, None)
}
