use crate::OperationOutcome;
use crate::tools::xenia::{register_path, unit_root, xenia_root};
use crate::atoms::ask::xenia_seat::{open_xenia_seat_directory, open_xenia_seat_file};
use crate::atoms::ask::caduceus_http::{xenia_get, xenia_status};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn health_url(endpoint: &str, route: &str) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    if endpoint.ends_with(route) {
        endpoint.to_owned()
    } else {
        format!("{endpoint}/{}", route.trim_start_matches('/'))
    }
}

fn base_url(explicit: Option<&str>) -> Result<String, String> {
    if let Some(value) = explicit {
        Ok(format!("http://{}", value.trim_start_matches("http://")))
    } else {
        crate::atoms::ask::caduceus_door::base_url()
            .map(str::to_owned)
            .map_err(str::to_owned)
    }
}

fn post_once(
    base: &str, path: &str, payload: &Value,
    invocation: &crate::atoms::r#do::InvocationKey, allow_fallback: bool,
    observed: &Value, wanted: &Value, fields: &[&str],
) -> Result<(u16, Value), String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let argv = vec!["-q".into(), "--noproxy".into(), "*".into(), "-sS".into(),
        "--max-time".into(), "5".into(), "-H".into(), "Content-Type: application/json".into(),
        "--data-raw".into(), payload.to_string(), "--write-out".into(), "\n%{http_code}".into(),
        format!("{base}{path}")];
    let mut envelope = AtomEnvelope::for_active_press("xenia-observe-stamp", json!({"path":path}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "xenia-runtime", "run-command", ""));
    let mut answer = None;
    crate::atoms::comparison::execute_envelope_once(
        &mut envelope, Some(invocation), || Ok(observed.clone()),
        |current| Ok(if current.as_object().is_none() || fields.iter().any(|field| {
            current.get(*field).unwrap_or(&Value::Null) != &wanted[*field]
        }) { CompareOutcome::Different } else { CompareOutcome::Current }),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            let response = crate::atoms::r#do::run_command::command_with_timeout(
                &authorization, *key, "/usr/bin/curl", &argv, Duration::from_secs(5))
                .map_err(|_| "xenia-observe-unreachable".to_string())?;
            if !response.ok { return Err("xenia-observe-unreachable".into()); }
            let (body, code) = response.stdout.rsplit_once('\n').ok_or("xenia-observe-unreachable")?;
            let status: u16 = code.trim().parse().map_err(|_| "xenia-observe-unreachable")?;
            let value: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            if !(allow_fallback && matches!(status, 404 | 405)) {
                if status >= 500 { return Err("xenia-observe-unreachable".into()); }
                let schema_matches = value.get("schema").and_then(Value::as_str) == Some("caduceus.xenia.verdict.v1")
                    || crate::atoms::ask::beam::staff_receipt_matches_path(&value, path);
                if (400..500).contains(&status) || !schema_matches
                    || value.get("ok").and_then(Value::as_bool) != Some(true)
                    || value.get("verdict").and_then(Value::as_str) != Some("admissible") {
                    let check = value.get("check").or_else(|| value.get("verdict"))
                        .and_then(Value::as_str).unwrap_or("invalid-verdict");
                    return Err(format!("xenia-observe-refused {check}"));
                }
                if status != 200 { return Err("xenia-observe-unreachable".into()); }
            }
            answer = Some((status, value));
            Ok(Value::Null)
        }, |_, _, _| Ok(()),
    )?;
    answer.ok_or_else(|| "xenia-observe-unreachable".into())
}

fn xenia_seat_present(
    args: &BTreeMap<String, Value>,
    _apply: bool,
) -> Result<(OperationOutcome, BTreeMap<String, Value>), String> {
    let id = args.get("id").and_then(Value::as_str).ok_or("xenia-id-missing")?;
    let owner = args.get("owner").and_then(Value::as_str).ok_or("xenia-owner-missing")?;
    let seat = Path::new(args.get("seat").and_then(Value::as_str).ok_or("xenia-seat-missing")?);
    let bin = Path::new(args.get("bin").and_then(Value::as_str).ok_or("xenia-guest-not-installed")?);
    let unit = args.get("unit").and_then(Value::as_str).ok_or("xenia-guest-not-installed")?;
    if seat != xenia_root().join(id) || bin.parent() != Some(seat) || unit != format!("{id}.service") {
        return Err("xenia-install-path-mismatch".into());
    }
    let directory = open_xenia_seat_directory(seat).map_err(|error| {
        if error == "seat-absent" || error == "xenia-seat-parent-absent" {
            "xenia-guest-not-installed".to_string()
        } else { error }
    })?;
    let binary = open_xenia_seat_file(&directory, bin.file_name().ok_or("xenia-guest-not-installed")?)?
        .ok_or("xenia-guest-not-installed")?;
    let meta = binary.metadata().map_err(|e| format!("xenia-binary-stat-failed: {e}"))?;
    if !unit_root().join(unit).is_file() {
        return Err("xenia-guest-not-installed".into());
    }
    let service = crate::atoms::ask::change_unit::observe_systemd_state("restart", unit, false, None, 30);
    if service.load_state.as_deref() != Some("loaded")
        || !matches!(service.active.as_deref(), Some("active" | "inactive" | "failed")) {
        return Err("xenia-unit-not-ready-for-update".into());
    }
    let (uid, gid) = crate::atoms::r#do::pull_repo::xenia_owner_ids(owner)
        .map_err(|_| "xenia-install-owner-unknown".to_string())?;
    if meta.uid() != uid || meta.gid() != gid {
        return Err("xenia-guest-ownership-mismatch".into());
    }
    Ok((OperationOutcome {
        ok: true, changed: false, skipped: false,
        message: "xenia-guest-installed".into(), command: None,
    }, BTreeMap::from([
        ("uid".into(), json!(uid)), ("gid".into(), json!(gid)),
        ("mode".into(), json!(meta.mode() & 0o7777)),
    ])))
}

pub(crate) fn execute_routine_child(
    permutation: &str,
    args: &BTreeMap<String, Value>,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<(OperationOutcome, BTreeMap<String, Value>), String> {
    match permutation {
        "seat-present" => xenia_seat_present(args, apply),
        "observe-stamp" => {
            if args.get("restart_changed").and_then(Value::as_bool) != Some(true) {
                return Ok((OperationOutcome {
                    ok: true, changed: false, skipped: true,
                    message: "xenia-restart-not-performed".into(), command: None,
                }, BTreeMap::new()));
            }
            if !apply {
                return Ok((
                    OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: true,
                        message: "xenia-observe-planned".into(),
                        command: None,
                    },
                    BTreeMap::new(),
                ));
            }
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or("xenia-id-missing")?;
            let source_sha = args.get("source_sha").cloned().unwrap_or(Value::Null);
            let health = args.get("health").cloned().unwrap_or(Value::Null);
            let version = args.get("version").cloned().unwrap_or(Value::Null);
            let endpoint = args.get("endpoint").cloned().unwrap_or(Value::Null);
            // Comparing local facts must not depend on an answering observe door.
            let path = register_path();
            let bytes = crate::atoms::ask::raw_text(&path)
                .map_err(|error| format!("xenia-register-read-failed {}: {error}", path.display()))?;
            let register: Value = serde_json::from_str(&bytes)
                .map_err(|error| format!("xenia-register-malformed: {error}"))?;
            if register.get("schema").and_then(Value::as_str) != Some("appliance.xenia.v1") {
                return Err("xenia-register-foreign-schema".into());
            }
            let entry = register
                .get("xenoi")
                .and_then(|xenoi| xenoi.get(id))
                .ok_or_else(|| format!("xenia-observe-entry-absent id={id}"))?;
            let mut installed = json!({
                "version": version,
                "source_sha": source_sha,
                "kit_band": null,
                "health": health
            });
            let mut discovered = json!({
                "endpoint": endpoint,
                "content_kind": null,
                "rung": "probe"
            });
            let snapshot_differs = |name: &str, fields: &[&str], wanted: &Value| {
                let Some(current) = entry.get(name).and_then(Value::as_object) else {
                    return true;
                };
                fields.iter().any(|field| {
                    current.get(*field).unwrap_or(&Value::Null) != &wanted[*field]
                })
            };
            let installed_due = snapshot_differs(
                "installed",
                &["source_sha", "health", "version", "kit_band"],
                &installed,
            );
            let discovered_due = snapshot_differs(
                "discovered",
                &["endpoint"],
                &discovered,
            );
            if !installed_due && !discovered_due {
                return Ok((
                    OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: false,
                        message: "xenia-observe-current".into(),
                        command: None,
                    },
                    BTreeMap::new(),
                ));
            }
            let invocation_key = invocation.ok_or("xenia-observe-invocation-key-absent")?;
            let proved_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| format!("xenia-observe-clock-failed: {error}"))?
                .as_secs();
            installed["proved_at"] = json!(proved_at);
            discovered["at"] = json!(proved_at);
            let base = crate::atoms::ask::caduceus_door::base_url().map_err(str::to_owned)?;
            let legacy_path = format!("/api/v1/xenia/{id}/observe");
            let named_path = "/api/v1/appliance/xenia-guest-register/set-one-guest-xenos-installed-or-discovered-snapshot-by-its-id";
            let post_observation = |name: &str, wanted: &Value, fields: &[&str]| -> Result<bool, String> {
                let payload = json!({(name): wanted});
                let mut named_payload = payload.clone();
                named_payload.as_object_mut().ok_or("xenia-observe-payload-invalid")?
                    .insert("id".into(), json!(id));
                let observed = entry.get(name).unwrap_or(&Value::Null);
                let response = post_once(base, named_path, &named_payload, invocation_key, true, observed, wanted, fields)?;
                let (_, value) = if matches!(response.0, 404 | 405) {
                    post_once(base, &legacy_path, &payload, invocation_key, false, observed, wanted, fields)?
                } else { response };
                Ok(value.get("changed").and_then(Value::as_bool).unwrap_or(false))
            };
            let installed_changed = if installed_due {
                post_observation("installed", &installed, &["source_sha", "health", "version", "kit_band"])?
            } else {
                false
            };
            let discovered_changed = if discovered_due {
                post_observation("discovered", &discovered, &["endpoint"])?
            } else {
                false
            };
            Ok((
                OperationOutcome {
                    ok: true,
                    changed: installed_changed || discovered_changed,
                    skipped: false,
                    message: "xenia-observed".into(),
                    command: None,
                },
                BTreeMap::from([("verdict".into(), json!("admissible"))]),
            ))
        }
        _ => Err(format!(
            "xenia-runtime-permutation-unsupported-{permutation}"
        )),
    }
}

pub(crate) fn execute_refusal(
    args: &BTreeMap<String, Value>,
    apply: bool,
) -> Result<OperationOutcome, String> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .ok_or("xenia-id-missing")?;
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .ok_or("xenia-refusal-reason-missing")?;
    if !apply {
        return Ok(OperationOutcome {
            ok: false,
            changed: false,
            skipped: true,
            message: format!("xenia-entry-refused id={id} reason={reason}"),
            command: None,
        });
    }
    let bounded_id = crate::hyalos::bounded_json_string(id, 96);
    let bounded_reason = crate::hyalos::bounded_json_string(reason, 320);
    let message = format!("xenia runtime outcome=failed id={bounded_id} reason={bounded_reason}");
    crate::hyalos::forward_bounded_receipt(
        "xenia",
        &message,
        Some(json!({"id":bounded_id,"outcome":"failed","reason":bounded_reason})),
        Some(false),
        Some(&bounded_id),
    );
    Ok(OperationOutcome {
        ok: false,
        changed: false,
        skipped: false,
        message: format!("xenia-entry-refused id={id} reason={reason}"),
        command: None,
    })
}

fn health_source_sha(value: &Value) -> Option<String> {
    value
        .get("running_source_sha")
        .or_else(|| value.get("source_sha"))
        .or_else(|| value.pointer("/runtime/running_source_sha"))
        .or_else(|| value.pointer("/runtime/source_sha"))
        .and_then(Value::as_str)
        .filter(|sha| !sha.is_empty())
        .map(str::to_owned)
}

pub(crate) fn execute_health_read(
    args: &BTreeMap<String, Value>,
) -> Result<(OperationOutcome, BTreeMap<String, Value>), String> {
    let id = args.get("id").and_then(Value::as_str).ok_or("xenia-id-missing")?;
    let endpoint = base_url(None).ok().and_then(|base| {
        xenia_status(&base, id)
            .ok().filter(|(status, _)| *status == 200).and_then(|(_, value)| {
                value.pointer("/runtime/listeners/0/endpoint").and_then(Value::as_str)
                    .filter(|endpoint| !endpoint.trim().is_empty())
                    .or_else(|| value.pointer("/entry/discovered/endpoint").and_then(Value::as_str)
                        .filter(|endpoint| !endpoint.trim().is_empty()))
                    .map(str::to_owned)
            })
    }).or_else(|| args.get("endpoint").and_then(Value::as_str)
        .filter(|endpoint| !endpoint.trim().is_empty()).map(str::to_owned));
    let route = args.get("health_route").and_then(Value::as_str)
        .filter(|route| route.starts_with('/')).unwrap_or("/health");
    let running_source_sha = endpoint.and_then(|endpoint| {
        xenia_get(&health_url(&endpoint, route), Duration::from_secs(3))
            .ok().filter(|(status, _)| *status == 200)
            .and_then(|(_, value)| health_source_sha(&value))
    });
    Ok((OperationOutcome {
        ok: true, changed: false, skipped: false,
        message: "xenia-health-read".into(), command: None,
    }, BTreeMap::from([("running_source_sha".into(), json!(running_source_sha))])))
}

pub(crate) fn execute_status_door(
    args: &BTreeMap<String, Value>,
) -> Result<(OperationOutcome, BTreeMap<String, Value>), String> {
    if args.get("restart_changed").and_then(Value::as_bool) != Some(true) {
        return Ok((OperationOutcome {
            ok: true, changed: false, skipped: true,
            message: "xenia-restart-not-performed".into(), command: None,
        }, BTreeMap::new()));
    }
    let base = base_url(None)?;
    execute_status_door_at_base(args, &base)
}

fn execute_status_door_at_base(
    args: &BTreeMap<String, Value>,
    base: &str,
) -> Result<(OperationOutcome, BTreeMap<String, Value>), String> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .ok_or("xenia-id-missing")?;
    let expected = args
        .get("resolved_commit")
        .and_then(Value::as_str)
        .filter(|sha| !sha.is_empty())
        .ok_or("xenia-source-press-sha-missing")?;
    let retries = crate::atoms::health::DEFAULT_PROBE_RETRIES as u64;
    let pause = 1;
    let mut status_seen = false;
    let mut active_seen = false;
    let mut endpoint_seen = false;
    let mut last_health_error = None;
    for attempt in 0..retries {
        if let Ok((200, value)) = xenia_status(base, id) {
            status_seen = true;
            if value.pointer("/runtime/state").and_then(Value::as_str) == Some("active") {
                active_seen = true;
                let endpoint = value
                    .pointer("/runtime/listeners/0/endpoint")
                    .and_then(Value::as_str)
                    .filter(|endpoint| !endpoint.trim().is_empty())
                    .or_else(|| {
                        args.get("endpoint")
                            .and_then(Value::as_str)
                            .filter(|endpoint| !endpoint.trim().is_empty())
                    })
                    .or_else(|| {
                        value
                            .pointer("/entry/discovered/endpoint")
                            .and_then(Value::as_str)
                            .filter(|endpoint| !endpoint.trim().is_empty())
                    });
                let Some(endpoint) = endpoint else {
                    last_health_error = Some("xenia-health-endpoint-missing");
                    if attempt + 1 < retries {
                        std::thread::sleep(Duration::from_secs(pause));
                    }
                    continue;
                };
                endpoint_seen = true;
                let route = args
                    .get("health_route")
                    .and_then(Value::as_str)
                    .filter(|route| route.starts_with('/'))
                    .unwrap_or("/health");
                let url = health_url(endpoint, route);
                match xenia_get(&url, Duration::from_secs(3)) {
                    Ok((200, health_value)) => match health_source_sha(&health_value) {
                        None => last_health_error = Some("xenia-health-source-sha-missing"),
                        Some(running_source_sha) if running_source_sha != expected => {
                            last_health_error = Some("xenia-running-sha-mismatch")
                        }
                        Some(running_source_sha) => {
                            let mut out = BTreeMap::new();
                            out.insert("health".into(), json!("healthy"));
                            out.insert("running_source_sha".into(), json!(running_source_sha));
                            out.insert("endpoint".into(), Value::String(endpoint.to_owned()));
                            return Ok((
                                OperationOutcome {
                                    ok: true,
                                    changed: false,
                                    skipped: false,
                                    message: "xenia-healthy".into(),
                                    command: None,
                                },
                                out,
                            ));
                        }
                    },
                    _ => last_health_error = Some("xenia-health-unreachable"),
                }
            }
        }
        if attempt + 1 < retries {
            std::thread::sleep(Duration::from_secs(pause));
        }
    }
    if active_seen {
        if !endpoint_seen {
            Err("xenia-health-endpoint-missing".into())
        } else {
            Err(last_health_error.unwrap_or("xenia-health-unreachable").into())
        }
    } else if status_seen {
        Err("xenia-unit-not-active".into())
    } else {
        Err("xenia-unit-status-unreachable".into())
    }
}