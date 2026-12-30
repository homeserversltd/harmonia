use crate::interactables::{operator_hand, ActionOutcome, Interactable, InteractablesFeed};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const TARGET: &str = "/etc/unbound/unbound.conf";
pub(crate) const CHECK_PROGRAM: &str = "/usr/sbin/unbound-checkconf";

struct CheckedCandidate {
    metadata: std::fs::Metadata,
    original: Vec<u8>,
    bytes: Vec<u8>,
    check: crate::atoms::CommandObservation,
}

pub(crate) fn offerable(record: &str) -> bool {
    matches!(preflight_dns_record(Path::new(TARGET), record, CHECK_PROGRAM),
        Ok(Some(candidate)) if candidate.check.ok)
}

// None means the record is already present. Do not touch the live config or
// ledger here: the only write is a private candidate for the parser.
fn preflight_dns_record(
    target: &Path,
    record: &str,
    check_program: &str,
) -> Result<Option<CheckedCandidate>, String> {
    let mut file = crate::atoms::ask::open_read_only_with_flags(
        target, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    ).map_err(|error| format!("dns-record-target-open-failed: {error}"))?;
    let metadata = file.metadata()
        .map_err(|error| format!("dns-record-target-stat-failed: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("dns-record-target-not-regular-file".into());
    }
    let mut original = Vec::new();
    file.read_to_end(&mut original)
        .map_err(|error| format!("dns-record-target-read-failed: {error}"))?;
    let bytes = insert_dns_record(&original, record)?;
    if bytes == original {
        return Ok(None);
    }

    let scratch = crate::atoms::attest::scratch_temp_dir(
        &std::env::temp_dir(), std::ffi::OsStr::new("harmonia-dns-record-"),
    ).map_err(|error| format!("dns-record-candidate-write-failed: {error}"))?;
    let candidate = scratch.join("unbound.conf");
    let checked = crate::atoms::attest::scratch_write_new(&candidate, &bytes, 0o600)
        .map_err(|error| format!("dns-record-candidate-write-failed: {error}"))
        .and_then(|()| {
            let path = candidate.to_str().ok_or("dns-record-candidate-path-not-utf8")?;
            Ok(crate::atoms::ask::read_only_command_with_timeout(
                check_program, &[path.to_owned()], Duration::from_secs(10),
            ))
        });
    // Cleanup also runs after a partial write, parser refusal, spawn error or timeout.
    crate::atoms::attest::scratch_remove_tree(&scratch)
        .map_err(|error| format!("dns-record-candidate-cleanup-failed: {error}"))?;
    let check = checked?;
    Ok(Some(CheckedCandidate { metadata, original, bytes, check }))
}

fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_secs()).unwrap_or(0)
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRecord {
    owner: String,
    rr_type: String,
    ttl: Option<String>,
    rdata: String,
}

fn strip_comment(line: &str) -> (&str, Option<usize>) {
    let mut quoted = None;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted.is_some() && character == '\\' {
            escaped = true;
            continue;
        }
        if quoted == Some(character) {
            quoted = None;
        } else if quoted.is_none() && matches!(character, '\'' | '"') {
            quoted = Some(character);
        } else if character == '#' && quoted.is_none() {
            return (&line[..index], Some(index));
        }
    }
    (line, None)
}

fn line_parts(line: &str) -> (&str, &str) {
    let (body, ending) = line.strip_suffix('\n').map_or((line, ""), |body| (body, "\n"));
    if let Some(body) = body.strip_suffix('\r') {
        (body, &line[body.len()..])
    } else {
        (body, ending)
    }
}

fn dns_words(value: &str) -> Vec<(&str, usize, usize)> {
    let mut words = Vec::new();
    let mut start = None;
    for (index, character) in value.char_indices() {
        if character.is_whitespace() {
            if let Some(word_start) = start.take() {
                words.push((&value[word_start..index], word_start, index));
            }
        } else if start.is_none() {
            start = Some(index);
        }
    }
    if let Some(word_start) = start {
        words.push((&value[word_start..], word_start, value.len()));
    }
    words
}

fn normalized_dns_owner(owner: &str) -> Option<String> {
    if owner == "." {
        return Some(".".into());
    }
    let name = owner.strip_suffix('.').unwrap_or(owner);
    (!name.is_empty() && !name.ends_with('.') && !name.bytes().any(|byte| byte.is_ascii_whitespace()))
        .then(|| name.to_ascii_lowercase())
}

fn parse_record_data(value: &str) -> Option<ParsedRecord> {
    let words = dns_words(value);
    let (owner, _, _) = *words.first()?;
    let owner = normalized_dns_owner(owner)?;
    let mut index = 1;
    let mut ttl = None;
    let mut saw_in = false;
    while let Some((word, _, _)) = words.get(index).copied() {
        if ttl.is_none() && !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit()) {
            ttl = Some(word.to_owned());
            index += 1;
        } else if !saw_in && word.eq_ignore_ascii_case("IN") {
            saw_in = true;
            index += 1;
        } else {
            break;
        }
    }
    let (rr_type, _, type_end) = *words.get(index)?;
    let rdata = value[type_end..].trim().to_owned();
    if rdata.is_empty() {
        return None;
    }
    Some(ParsedRecord {
        owner,
        rr_type: rr_type.to_ascii_uppercase(),
        ttl,
        rdata,
    })
}

fn parse_local_data(line: &str) -> Option<ParsedRecord> {
    let (without_comment, _) = strip_comment(line);
    let trimmed = without_comment.trim_start();
    let value = trimmed.strip_prefix("local-data:")?;
    let value = value.trim();
    if let Some(quote) = value.chars().next().filter(|c| matches!(c, '\'' | '"')) {
        let quoted = &value[quote.len_utf8()..];
        let mut escaped = false;
        for (index, character) in quoted.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
            } else if character == quote {
                if !quoted[index + character.len_utf8()..].trim().is_empty() {
                    return None;
                }
                return parse_record_data(&quoted[..index]);
            }
        }
        None
    } else {
        parse_record_data(value)
    }
}

fn is_single_valued(rr_type: &str) -> bool {
    matches!(rr_type, "A" | "AAAA" | "CNAME" | "PTR")
}

fn same_record_data(left: &ParsedRecord, right: &ParsedRecord) -> bool {
    left.owner == right.owner && left.rr_type == right.rr_type
        && left.ttl == right.ttl && left.rdata == right.rdata
}

fn replace_record_line(line: &str, record: &str) -> String {
    let (body, ending) = line_parts(line);
    let (without_comment, comment_at) = strip_comment(body);
    let indent = without_comment.len() - without_comment.trim_start().len();
    let mut replaced = format!("{}{}", &body[..indent], record.trim());
    if comment_at.is_some() {
        let comment_start = without_comment.trim_end_matches(char::is_whitespace).len();
        replaced.push_str(&body[comment_start..]);
    }
    replaced.push_str(ending);
    replaced
}

fn remove_record_line(line: &str) -> Option<String> {
    let (body, ending) = line_parts(line);
    let (without_comment, comment_at) = strip_comment(body);
    let indent = without_comment.len() - without_comment.trim_start().len();
    if comment_at.is_none() {
        return None;
    }
    let comment_start = without_comment.trim_end_matches(char::is_whitespace).len();
    Some(format!("{}{}{}", &body[..indent], &body[comment_start..], ending))
}

fn insert_dns_record(original: &[u8], record: &str) -> Result<Vec<u8>, String> {
    if record.contains('\n') || record.contains('\r') {
        return Err("dns-record-line-invalid".into());
    }
    let text =
        std::str::from_utf8(original).map_err(|_| "dns-record-config-not-utf8".to_string())?;
    let record = record.trim();
    let target = parse_local_data(record).ok_or_else(|| "dns-record-line-invalid".to_string())?;
    let mut lines = text.split_inclusive('\n').map(str::to_owned).collect::<Vec<_>>();
    let server = lines
        .iter()
        .position(|line| {
            let (body, _) = line_parts(line);
            strip_comment(body).0.trim() == "server:"
        })
        .ok_or_else(|| "dns-record-server-block-absent".to_string())?;
    let end = lines
        .iter()
        .enumerate()
        .skip(server + 1)
        .find(|(_, line)| {
            let (body, _) = line_parts(line);
            let active = strip_comment(body).0;
            matches!(active.trim(),
                "server:" | "stub-zone:" | "forward-zone:" | "auth-zone:" | "view:"
                | "remote-control:" | "cachedb:" | "dnstap:" | "python:"
                | "dynlib:" | "respip:" | "rpz:" | "ipset:" | "dnscrypt:"
            )
        })
        .map(|(index, _)| index)
        .unwrap_or(lines.len());
    let matching = (server + 1..end)
        .filter(|index| parse_local_data(&lines[*index]).is_some_and(|existing| {
            existing.owner == target.owner && existing.rr_type == target.rr_type
        }))
        .collect::<Vec<_>>();
    if is_single_valued(&target.rr_type) && !matching.is_empty() {
        if matching.len() == 1
            && parse_local_data(&lines[matching[0]]).is_some_and(|existing| same_record_data(&existing, &target))
        {
            return Ok(original.to_vec());
        }
        let first = matching[0];
        lines[first] = replace_record_line(&lines[first], record);
        for index in matching.into_iter().skip(1).rev() {
            if let Some(comment) = remove_record_line(&lines[index]) {
                lines[index] = comment;
            } else {
                lines.remove(index);
            }
        }
        return Ok(lines.concat().into_bytes());
    }
    if matching.iter().any(|index| {
        parse_local_data(&lines[*index]).is_some_and(|existing| same_record_data(&existing, &target))
    }) {
        return Ok(original.to_vec());
    }
    let last_local = (server + 1..end)
        .rev()
        .find(|index| parse_local_data(&lines[*index]).is_some());
    let insertion = last_local.map(|index| index + 1).unwrap_or(end);
    let indent = last_local
        .map(|index| {
            let (body, _) = line_parts(&lines[index]);
            body.len() - body.trim_start().len()
        })
        .unwrap_or(4);
    let newline = lines
        .iter()
        .find_map(|line| line.ends_with("\r\n").then_some("\r\n"))
        .unwrap_or("\n");
    if insertion == lines.len() {
        if let Some(last) = lines.last_mut() {
            if !last.ends_with('\n') {
                last.push_str(newline);
                lines.push(format!("{}{record}", " ".repeat(indent)));
                return Ok(lines.concat().into_bytes());
            }
        }
    }
    lines.insert(insertion, format!("{}{record}{newline}", " ".repeat(indent)));
    Ok(lines.concat().into_bytes())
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
    let Some(CheckedCandidate { metadata, original, bytes: candidate, check }) =
        preflight_dns_record(target, record, check_program)? else {
        let receipt = serde_json::json!({
            "schema": crate::atoms::ask::mint_seats::DNS_RECORD_RECEIPT,
            "ok": true,
            "id": item.id,
            "hostname": item.evidence.get("hostname"),
            "record": record,
            "changed": false,
            "target": target,
            "checkconf": {"skipped": "already-current"},
            "at": now_seconds()
        });
        if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().dns_record_receipt {
            seat.validate(&receipt)?;
        }
        crate::bands::config_propose::persist_feed_with_intent(
            path,
            crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
                id: item.id.clone(),
                kind: item.kind.clone(),
                disposition: crate::ledger::CompletionDisposition::AlreadyTrue,
                changed: false,
                receipts: vec![receipt.clone()],
            },
        )?;
        return ActionOutcome::receipt(receipt, true, None);
    };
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
    let backup_stamp = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|error| format!("dns-record-backup-clock-failed: {error}"))?.as_nanos();
    let backup = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("interactables-backups")
        .join(&item.id)
        .join(format!("{backup_stamp}-{backup_filename}"));
    let projection = match crate::tools::files::internal_project_if_current(Some(invocation), crate::tools::files::ProjectionRequest {
        target: &target,
        desired_bytes: &candidate,
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
        backup_path: &backup,
        witness: crate::tools::files::projection_owner(operator_hand()),
    }, &original, &metadata) {
        Ok(projection) => projection,
        Err(error) => {
            receipt["projectio"] = serde_json::json!({"ok": false, "error": error});
            persist_dns_receipt(path, feed, &receipt)?;
            return Ok(ActionOutcome::value_failure(receipt, "dns-record-projectio-failed"));
        }
    };
    let changed = projection.before_sha256 != projection.target_sha256;
    receipt["projectio"] = serde_json::to_value(&projection).map_err(|e| e.to_string())?;
    receipt["target"] = serde_json::json!(target);
    receipt["backup_path"] = serde_json::json!(projection.backup_path);
    let rollback = super::accept::ConfigFileRollback::from_projection(projection, metadata);
    let candidate_sha = format!("{:x}", Sha256::digest(&candidate));
    let projection_readback_ok = receipt.pointer("/projectio/readback_sha256")
        .and_then(serde_json::Value::as_str) == Some(candidate_sha.as_str());
    if !projection_readback_ok {
        let error = "dns-record-projectio-readback-mismatch";
        receipt["rollback"] = match rollback.restore(target, Some(invocation)) {
            Ok(()) => serde_json::json!({"ok": true, "file_restored": true}),
            Err(restore_error) => serde_json::json!({"ok": false, "error": restore_error}),
        };
        receipt["first_missing_signal"] = serde_json::json!(error);
        persist_dns_receipt(path, feed, &receipt)?;
        return Ok(ActionOutcome::value_failure(receipt, error));
    }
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
    });
    let failure = match reload {
        Ok(reload) => {
            receipt["reload"] = serde_json::json!({"ok": reload.ok, "code": reload.code,
                "stdout": reload.stdout, "stderr": reload.stderr});
            (!reload.ok).then(|| "dns-record-reload-failed".to_owned())
        }
        Err(error) => {
            receipt["reload"] = serde_json::json!({"ok": false, "error": error});
            Some(error)
        }
    };
    if let Some(mut error) = failure {
        match rollback.restore(target, Some(invocation)) {
            Ok(()) => {
                let recovery = crate::tools::systemd::internal_reload_unit_enveloped(Some(invocation), dns_reload_unit, 30);
                let recovery = match recovery {
                    Ok(result) => serde_json::json!({"ok": result.ok, "code": result.code, "stderr": result.stderr}),
                    Err(error) => serde_json::json!({"ok": false, "error": error}),
                };
                let ok = recovery["ok"].as_bool() == Some(true);
                receipt["rollback"] = serde_json::json!({"ok": ok, "file_restored": true, "reload": recovery});
                if !ok { error.push_str("; rollback-systemd-failed"); }
            }
            Err(restore_error) => {
                receipt["rollback"] = serde_json::json!({"ok": false, "error": restore_error});
                error.push_str(&format!("; rollback-failed: {restore_error}"));
            }
        }
        receipt["first_missing_signal"] = serde_json::json!(error);
        if let Err(persist_error) = persist_dns_receipt(path, feed, &receipt) {
            error.push_str(&format!("; dns-record-receipt-write-failed: {persist_error}"));
        }
        return Ok(ActionOutcome::value_failure(receipt, error));
    }
    receipt["ok"] = serde_json::Value::Bool(true);
    if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().dns_record_receipt {
        seat.validate(&receipt)?;
    }
    let intent = crate::bands::config_propose::FeedPersistenceIntent::CompleteYes {
        id: item.id.clone(),
        kind: item.kind.clone(),
        disposition: crate::ledger::CompletionDisposition::Applied,
        changed,
        receipts: vec![receipt.clone()],
    };
    crate::bands::config_propose::persist_feed_with_intent(path, intent)?;
    if changed {
        super::backups::retire_completed(path, &item.id)?;
    }
    ActionOutcome::receipt(receipt, true, None)
}
