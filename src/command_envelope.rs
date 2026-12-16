//! CLI command envelopes and their answered receipts.
use crate::atoms::envelope::AtomStamp;
use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static STDIN_ENVELOPE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

struct StdinEnvelopeGuard(Option<String>);

impl StdinEnvelopeGuard {
    fn enter(text: Option<String>) -> Self {
        Self(STDIN_ENVELOPE.with(|slot| slot.replace(text)))
    }
}

impl Drop for StdinEnvelopeGuard {
    fn drop(&mut self) {
        STDIN_ENVELOPE.with(|slot| { slot.replace(self.0.take()); });
    }
}

pub(crate) fn materialize_stdin_envelope(argv: &mut [String]) {
    if let Some(index) = argv.windows(2).position(|pair| pair[0] == "--envelope" && pair[1] == "-") {
        STDIN_ENVELOPE.with(|slot| {
            if let Some(text) = slot.borrow().as_ref() { argv[index + 1] = text.clone(); }
        });
    }
}

fn timestamp() -> Option<String> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let seconds = libc::time_t::try_from(seconds).ok()?;
    let mut utc: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::gmtime_r(&seconds, &mut utc) }.is_null() { return None; }
    Some(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", utc.tm_year + 1900,
        utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec))
}

fn fresh_intent() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|time| time.as_nanos()).unwrap_or_default();
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("harmonia-cli-{}-{nanos}-{sequence}", std::process::id())
}

pub(crate) fn build_cli_envelope(command: &str, target: Value, flags: Value) -> Value {
    json!({
        "schema": "harmonia.command.v1", "intent_id": fresh_intent(),
        "transition": command, "version": "1.0.0", "timestamp": timestamp(),
        "target": target, "flags": flags,
    })
}

fn read_envelope(arg: &str) -> Result<(Value, Option<String>), String> {
    let text = if arg == "-" {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)
            .map_err(|e| format!("command-envelope-read-failed:{e}"))?;
        text
    } else if arg.trim_start().starts_with('{') {
        arg.to_owned()
    } else {
        std::fs::read_to_string(arg).map_err(|e| format!("command-envelope-read-failed:{e}"))?
    };
    let envelope = serde_json::from_str(&text).map_err(|e| format!("command-envelope-json-invalid:{e}"))?;
    Ok((envelope, (arg == "-").then_some(text)))
}

fn receipt(envelope: Value, result: Result<Value, String>, stamped: bool) -> (Value, i32) {
    let command = envelope.get("transition").and_then(Value::as_str).unwrap_or("").to_owned();
    let intent_id = envelope.get("intent_id").and_then(Value::as_str).map(str::to_owned);
    let (ok, payload, signal) = match result {
        Ok(payload) => (true, payload, None),
        Err(signal) => (false, Value::Null, Some(signal)),
    };
    let observed = if ok { payload.clone() } else { json!({"first_missing_signal": signal}) };
    let mutating = matches!(command.as_str(), "interactable/run" | "interactable/silence"
        | "interactable/unsilence" | "interactable/reconcile" | "timer/install"
        | "timer/uninstall" | "rollback-dismiss" | "ruyi/announce" | "capsule/pack" | "molt")
        || (command == "renew-self" && flag(&envelope, "apply", "--apply").and_then(Value::as_bool) == Some(true))
        || (command == "capsule/install" && command_apply(&envelope).ok() == Some(true));
    let mut stamps = crate::receipts::take_atom_stamps();
    if stamped {
        stamps.push(AtomStamp {
            by: json!("harmonia"), at: json!(timestamp()), band: json!("cli"),
            tool: json!(command), atom: json!(if mutating { "execute" } else { "observe" }),
            disposition: json!(if ok { if mutating { "completed" } else { "observed" } } else { "blocked" }),
            ..Default::default()
        });
    }
    // The receipt seat requires an object, even when the rejected input is not one.
    let envelope = if envelope.is_object() { envelope } else { json!({}) };
    (json!({
        "schema": "harmonia.receipt.v1", "schema_version": "1.0.0", "ok": ok,
        "first_missing_signal": signal, "command": command, "intent_id": intent_id,
        "envelope": envelope, "observed": observed, "could_change_to": null,
        "attempt": [], "final_receipt": {"ok": ok, "converged": null, "stamps": stamps},
        "payload": payload,
    }), if ok { 0 } else { 1 })
}

fn print_receipt(envelope: Value, result: Result<Value, String>, stamped: bool) -> i32 {
    let (value, code) = receipt(envelope, result, stamped);
    println!("{value}");
    code
}

fn toolbelt_payload() -> Result<Value, String> {
    let declarations = crate::tools::declaration::all()?.iter().map(|d| json!({
        "tool": d.tool, "deed": d.deed.map(|v| v.name()).unwrap_or("ask"),
        "comparison": format!("{:?}", d.comparison), "attest": format!("{:?}", d.attest),
        "inputs": d.inputs.len(),
    })).collect::<Vec<_>>();
    let tools = crate::tools::all().iter().map(|tool| {
        let placements = tool.permutations.iter().filter_map(|p| p.placement.map(|p| p.name()))
            .collect::<std::collections::BTreeSet<_>>();
        let permutations = tool.permutations.iter().map(|p| json!({
            "name": p.name, "band": p.placement.map(|p| p.name()).unwrap_or("none"),
            "args": p.args.iter().map(|a| json!({"name": a.name, "kind": a.kind.name(), "required": a.required})).collect::<Vec<_>>()
        })).collect::<Vec<_>>();
        json!({"name": tool.name, "permutations": permutations, "placements": placements,
            "act_rung": crate::tools::act_rung(tool.name).as_str(), "primitive_family": tool.description})
    }).collect::<Vec<_>>();
    Ok(json!({"schema": "harmonia.toolbelt.v1", "ok": true,
        "tool_count": crate::tools::all().len(), "declarations": declarations, "tools": tools}))
}

fn explain_payload() -> Result<Value, String> {
    let cadence = crate::bands::stage_profile::read_device_update_cadence()?;
    let stamp = crate::atoms::ask::collective_stamp::current_with_fire_seal();
    let mut data = json!({
        "schema": "harmonia.explain.v1", "ok": true, "name": "harmonia",
        "version": crate::VERSION, "compiled_component": crate::COMPILED_COMPONENT,
        "update_interval": cadence.calendar, "update_interval_source": cadence.source,
        "wukong_staff_stamp_source": stamp.stamp_source.as_deref()
            .map(crate::atoms::ask::collective_stamp::safe_source_label).unwrap_or_else(|| "none".into()),
        "wukong_staff_stamp_key_id": stamp.key_id.as_deref().unwrap_or("none"),
        "wukong_staff_stamp_verdict": stamp.verdict.as_deref().unwrap_or("UNAVAILABLE"),
        "wukong_staff_stamp_signal": stamp.signal,
        "wukong_staff_stamp_sha": stamp.stamp_sha.as_deref().unwrap_or("none"),
        "covenant": "Rust update manager and appliance-profile execution engine",
        "shell": "bootstrap-only", "python_helper_lane": "false",
        "profiles": "homeserver,homesi,hometv", "homeconsole_identity": "homeconsole"
    });
    let object = data.as_object_mut().expect("object literal");
    for member in &stamp.declared_members {
        object.insert(format!("mode_{member}"), json!(stamp.member_mode(member)));
    }
    if let Some(seal) = &stamp.fire_seal {
        object.insert("wukong_fire_seal_profile".into(), json!(seal.profile));
        object.insert("wukong_fire_seal_status".into(), json!(seal.status));
        object.insert("wukong_fire_seal_band".into(), json!(seal.band.as_deref().unwrap_or("none")));
        object.insert("wukong_fire_seal_signal".into(), json!(seal.signal));
        let mut targets = stamp.declared_members.iter().filter_map(|member|
            stamp.target(member).map(|target| (member.clone(), target.to_owned())))
            .collect::<std::collections::BTreeMap<_, _>>();
        targets.entry("caduceus".into()).or_insert_with(|| "none".into());
        for (member, target) in targets { object.insert(format!("effective_target_{member}"), json!(target)); }
    }
    Ok(data)
}

fn touch_payload(envelope: &Value) -> Result<Value, String> {
    let path = envelope.pointer("/target/path").and_then(Value::as_str)
        .filter(|s| !s.is_empty()).ok_or("touch-check-path-missing")?;
    let profile = match envelope.pointer("/target/profile_id").and_then(Value::as_str) {
        Some(profile) => profile.to_owned(),
        None => crate::device_profile::certificate_profile()?,
    };
    let declaration = match envelope.pointer("/flags/root").and_then(Value::as_str) {
        Some(root) => crate::atoms::touch::load(Path::new(root), &profile),
        None => crate::atoms::touch::load_cooked(&profile),
    };
    Ok(crate::atoms::touch::check(&declaration, path))
}

fn rollback_dismiss_payload(envelope: &Value) -> Result<Value, String> {
    let run_id = envelope.pointer("/flags/run_id").and_then(Value::as_str)
        .or_else(|| envelope.pointer("/flags/--run-id").and_then(Value::as_str))
        .filter(|id| !id.is_empty() && !id.starts_with('-'))
        .ok_or("rollback-dismiss-run-id-missing")?;
    crate::rollback_dismiss_value(run_id)
}

fn flag<'a>(envelope: &'a Value, plain: &str, cli: &str) -> Option<&'a Value> {
    envelope.get("flags").and_then(|flags| flags.get(plain).filter(|v| !v.is_null())
        .or_else(|| flags.get(cli).filter(|v| !v.is_null())))
}

fn target_id(envelope: &Value) -> Result<&str, String> {
    envelope.pointer("/target/id").and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| "interactable-target-id-missing".into())
}

fn action_result(outcome: crate::interactables::ActionOutcome) -> (Result<Value, String>, Option<Value>) {
    match outcome.error {
        Some(error) => (Err(error), outcome.value),
        None => (Ok(outcome.value.unwrap_or(Value::Null)), None),
    }
}

fn timer_payload(envelope: &Value, installing: bool) -> Result<Value, String> {
    use crate::bands::renew_self::schedule::{self, TimerRequest};
    let root = envelope.pointer("/target/systemd_root").filter(|v| !v.is_null())
        .map(|v| v.as_str().map(str::to_owned).ok_or("timer-systemd-root-invalid"))
        .transpose()?;
    let field = |plain: &str, cli: &str| -> Result<Option<String>, String> {
        flag(envelope, plain, cli).map(|v| v.as_str().map(str::to_owned)
            .ok_or_else(|| format!("timer-{plain}-invalid"))).transpose()
    };
    let request = TimerRequest {
        root,
        calendar: field("calendar", "--calendar")?,
        config: field("config", "--config")?,
        no_enable: flag(envelope, "no_enable", "--no-enable").and_then(Value::as_bool) == Some(true),
        no_reload: flag(envelope, "no_reload", "--no-reload").and_then(Value::as_bool) == Some(true),
        no_start: flag(envelope, "no_start", "--no-start").and_then(Value::as_bool) == Some(true),
        help: flag(envelope, "help", "--help").and_then(Value::as_bool) == Some(true),
        apply: flag(envelope, "apply", "--apply").and_then(Value::as_bool) == Some(true),
        dry_run: flag(envelope, "dry_run", "--dry-run").and_then(Value::as_bool) == Some(true),
    };
    let force_dry_run = !request.apply || request.dry_run;
    let invocation = crate::invocation_face::mint_for(if installing { "install-timer" } else { "uninstall-timer" }, true);
    let key = invocation.key().ok_or("schedule-invocation-key-missing")?;
    let result = if installing {
        schedule::install_timer_options(request, key, force_dry_run)
    } else {
        schedule::uninstall_timer_options(request, key, force_dry_run)
    };
    result.map(|output| output.payload).map_err(|failure| failure.signal)
}

fn update_envelope(envelope: &Value, command: &str, cli_face: Option<&str>) -> Result<(Value, Result<(), String>), String> {
    for room in ["target", "flags"] {
        if envelope.get(room).is_some_and(|value| !value.is_null() && !value.is_object()) {
            return Err(format!("update-{room}-invalid"));
        }
    }
    if let Some(flags) = envelope.get("flags").and_then(Value::as_object) {
        for name in ["apply", "--apply"] {
            if flags.get(name).is_some_and(|value| !value.is_null() && !value.is_boolean()) {
                return Err(format!("update-flag-{name}-invalid"));
            }
        }
        if command == "update" {
            for name in ["require_categories", "--require-categories"] {
                if flags.get(name).is_some_and(|value| !value.is_null() && !value.is_boolean()) {
                    return Err(format!("update-flag-{name}-invalid"));
                }
            }
        }
    }
    let profile = envelope.pointer("/target/profile_index_json").filter(|v| !v.is_null())
        .map(|v| v.as_str().filter(|s| !s.is_empty() && !s.starts_with('-'))
            .ok_or("update-profile-index-invalid"))
        .transpose()?;
    if command == "update-module" && profile.is_none() {
        return Err("update-module-profile-index-missing".into());
    }
    let asserted = match cli_face {
        Some("homeserver-update") => Some("homeserver"),
        Some("homeconsole-update") => Some("homeconsole"),
        Some("tv-update") => Some("hometv"),
        _ => None,
    };
    let manifest = if cli_face == Some("homeconsole-sync") {
        Some(flag(envelope, "module", "--module").and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            .ok_or("homeconsole-sync-module-missing")?)
    } else { None };
    if (asserted.is_some() || manifest.is_some()) && profile.is_none() {
        return Err("update-profile-index-missing".into());
    }
    let module = if command == "update-module" && manifest.is_none() {
        Some(flag(envelope, "module", "--module").and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            .ok_or("update-module-module-missing")?)
    } else { None };
    let apply = flag(envelope, "apply", "--apply").and_then(Value::as_bool) == Some(true);
    let require_categories = command == "update" && profile.is_some()
        && flag(envelope, "require_categories", "--require-categories").and_then(Value::as_bool) == Some(true);
    let explicit_receipt = flag(envelope, "receipt_dir", "--receipt-dir");
    let receipt_dir = if let Some(value) = explicit_receipt {
        let path = value.as_str().filter(|s| !s.is_empty() && !s.starts_with('-'))
            .ok_or("update-receipt-dir-invalid")?;
        PathBuf::from(path)
    } else if manifest.is_some() {
        PathBuf::from("/var/lib/harmonia/receipts/homeconsole-sync-latest")
    } else if let Some(asserted) = asserted {
        match asserted {
            "homeserver" => crate::homeserver_update_receipt_latest(),
            "homeconsole" => crate::homeconsole_update_receipt_latest(),
            "hometv" => crate::hometv_update_receipt_latest(),
            _ => return Err("update-asserted-profile-invalid".into()),
        }
    } else if command == "update-module" {
        PathBuf::from("/var/lib/harmonia/receipts/update-module-latest")
    } else if profile.is_some() {
        PathBuf::from("target/harmonia-run-profile")
    } else {
        PathBuf::from("/var/lib/harmonia/receipts/update-latest")
    };
    let face = if command == "update" && profile.is_some() { "run-profile" } else { command };
    let invocation = crate::invocation_face::mint_for(face, apply);
    let run_id = invocation.context().map(|context| context.run_id.clone())
        .unwrap_or_else(crate::receipts::run_id_from_stamp);
    let _run_id = crate::receipts::RunIdGuard::enter(&run_id);
    let _intent = crate::receipts::IntentIdGuard::enter(envelope["intent_id"].as_str());
    let _stdout = crate::receipts::JsonRunStdoutGuard::enter(true);
    let result = {
        let nested_run_id = crate::receipts::run_id_from_stamp();
        let _nested_run_id = crate::receipts::RunIdGuard::enter(&nested_run_id);
        let _receipt_scope = explicit_receipt.map(|_| crate::receipts::ReceiptScopeGuard::enter(&receipt_dir));
        if let Some(path) = manifest {
            crate::homeconsole_sync_typed(profile.expect("sync profile validated"), path, &receipt_dir, apply, &invocation)
        } else if let Some(asserted) = asserted {
            crate::asserted_update_typed(profile.expect("asserted profile validated"), &receipt_dir, apply, asserted, &invocation)
        } else if let Some(module_id) = module {
            crate::update_module_typed(crate::UpdateModuleArgs {
                profile_path: PathBuf::from(profile.expect("module profile validated")),
                module_id: module_id.to_owned(),
                receipt_dir: explicit_receipt.map(|_| receipt_dir.clone()),
                apply,
            }, invocation.key(), true)
        } else if let Some(path) = profile {
            crate::run_profile_typed(path, &receipt_dir, apply, require_categories, &invocation)
        } else {
            crate::run_certificate_update_typed(apply, &receipt_dir, invocation)
        }
    };
    Ok(crate::bands::report_home::finish_cli_run_receipt_value(&receipt_dir, apply, result))
}

fn dispatch_update(envelope: Value, command: &str, cli_face: Option<&str>) -> i32 {
    let (payload, result) = match update_envelope(&envelope, command, cli_face) {
        Ok(outcome) => outcome,
        Err(error) => return print_receipt(envelope, Err(error), false),
    };
    let result = match result {
        Ok(()) if payload.get("ok").and_then(Value::as_bool) != Some(true)
            || payload.pointer("/final_receipt/converged").and_then(Value::as_bool) == Some(false) =>
            Err(payload.get("first_missing_signal").and_then(Value::as_str)
                .filter(|s| *s != "none" && !s.is_empty())
                .unwrap_or("run-receipt-not-ok").to_owned()),
        other => other,
    };
    let (mut answer, code) = receipt(envelope, result.map(|_| payload.clone()), false);
    let remaining = answer["final_receipt"]["stamps"].as_array().cloned().unwrap_or_default();
    for key in ["observed", "could_change_to", "attempt", "final_receipt", "run_id"] {
        if let Some(value) = payload.get(key) { answer[key] = value.clone(); }
    }
    if payload.get("final_receipt").is_some() && !remaining.is_empty() {
        if !answer["final_receipt"]["stamps"].is_array() {
            answer["final_receipt"]["stamps"] = json!([]);
        }
        answer["final_receipt"]["stamps"].as_array_mut().expect("stamps array").extend(remaining);
    }
    answer["payload"] = payload;
    println!("{answer}");
    code
}

fn diagnostic_field<'a>(envelope: &'a Value, name: &str, cli: &str) -> Result<Option<&'a str>, String> {
    let cli_name = cli.trim_start_matches('-').replace('-', "_");
    let value = envelope.get("target").and_then(|target| target.get(name)).filter(|v| !v.is_null())
        .or_else(|| flag(envelope, name, cli))
        .or_else(|| envelope.get("flags").and_then(|flags| flags.get(&cli_name)).filter(|v| !v.is_null()));
    value.map(|v| v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| format!("diagnostic-{name}-invalid"))).transpose()
}

fn diagnostic_required<'a>(envelope: &'a Value, name: &str, cli: &str) -> Result<&'a str, String> {
    diagnostic_field(envelope, name, cli)?.ok_or_else(|| format!("diagnostic-{name}-missing"))
}

fn command_apply(envelope: &Value) -> Result<bool, String> {
    match envelope.pointer("/target/apply").filter(|v| !v.is_null())
        .or_else(|| flag(envelope, "apply", "--apply")) {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or_else(|| "capsule-apply-invalid".into()),
    }
}

fn diagnostic_number(envelope: &Value, name: &str, cli: &str, default: u64) -> Result<u64, String> {
    match flag(envelope, name, cli) {
        None => Ok(default),
        Some(value) => value.as_u64().or_else(|| value.as_str().and_then(|s| s.parse().ok()))
            .filter(|n| *n > 0).ok_or_else(|| format!("diagnostic-{name}-invalid")),
    }
}

fn diagnostic(envelope: &Value, command: &str) -> Result<Value, (String, Option<Value>)> {
    macro_rules! plain { ($value:expr) => { $value.map_err(|error| (error.to_string(), None))? }; }
    for name in ["target", "flags"] {
        if let Some(value) = envelope.get(name) {
            if !value.is_null() && !value.is_object() {
                return Err((format!("diagnostic-{name}-invalid"), None));
            }
        }
    }
    let field = |name, cli| diagnostic_field(envelope, name, cli);
    let required = |name, cli| diagnostic_required(envelope, name, cli);
    let categories = if matches!(command, "validate-ladder" | "plan-run") {
        match flag(envelope, "require_categories", "--require-categories") {
            None => false,
            Some(value) => value.as_bool().ok_or_else(|| ("diagnostic-require_categories-invalid".into(), None))?,
        }
    } else {
        false
    };
    match command {
        "capsule/pack" => {
            let profile = plain!(required("profile_id", "--profile-id"));
            let out = plain!(required("output_dir", "--out"));
            let root = plain!(field("harmonia_root", "--harmonia-root")).unwrap_or(crate::SOURCE_ROOT);
            let invocation = crate::invocation_face::mint(&["capsule".into(), "pack".into()]);
            let key = invocation.key().ok_or_else(|| ("capsule-pack-invocation-key-missing".into(), None))?;
            Ok(plain!(crate::capsule_pack_value(profile, Path::new(out), Path::new(root), key)))
        }
        "capsule/verify" => {
            let dir = plain!(required("capsule_dir", "--capsule-dir"));
            crate::capsule_verify_value(Path::new(dir))
        }
        "capsule/install" => {
            let dir = plain!(required("capsule_dir", "--capsule-dir"));
            let config = plain!(field("config_dir", "--config-dir")).unwrap_or("/etc/harmonia");
            let apply = plain!(command_apply(envelope));
            let invocation = if apply {
                Some(crate::invocation_face::mint(&["capsule".into(), "install".into(), "--apply".into()]))
            } else { None };
            crate::capsule_install_value(Path::new(dir), Path::new(config), apply,
                invocation.as_ref().and_then(|value| value.key()))
        }
        "molt" => {
            let profile = plain!(required("profile_id", "--profile-id"));
            let out = PathBuf::from(plain!(required("output_dir", "--out")));
            let root = plain!(field("harmonia_root", "--harmonia-root")).unwrap_or(crate::SOURCE_ROOT);
            let receipt_dir = plain!(field("receipt_dir", "--receipt-dir"))
                .map(PathBuf::from).unwrap_or_else(|| out.join("receipts"));
            let mode = plain!(crate::MoltMode::parse(plain!(field("mode", "--mode")).map(str::to_owned)));
            Ok(plain!(crate::molt_value(Path::new(root), profile, &out, &receipt_dir, mode)))
        }
        "renew-self" => {
            let dir = flag(envelope, "receipt_dir", "--receipt-dir")
                .and_then(Value::as_str).filter(|s| !s.is_empty())
                .ok_or_else(|| ("renew-self-receipt-dir-missing-or-invalid".into(), None))?;
            let root = plain!(field("module_root", "--module-root")).unwrap_or("");
            let apply = match flag(envelope, "apply", "--apply") {
                None => false,
                Some(value) => value.as_bool().ok_or_else(|| ("renew-self-apply-invalid".into(), None))?,
            };
            let mut args = vec!["renew-self".into()];
            if apply { args.push("--apply".into()); }
            let invocation = crate::invocation_face::mint(&args);
            crate::renew_self_value(Path::new(dir), Path::new(root), apply, &invocation)
        }
        "ledger" => {
            let module = plain!(field("module", "--module"));
            let page = plain!(diagnostic_number(envelope, "page", "--page", 1));
            let per_page = plain!(diagnostic_number(envelope, "per_page", "--per-page", 25));
            Ok(plain!(crate::ledger::ledger_value(module, page, per_page)))
        }
        "subscription/show" => {
            let path = plain!(field("subscription_record", "--subscription-record"))
                .map(PathBuf::from).unwrap_or_else(crate::subscription::subscription_path);
            let value = plain!(crate::subscription::show_value(&path));
            let ok = value.ok;
            let payload = plain!(serde_json::to_value(value));
            if ok { Ok(payload) } else { Err(("subscription-record-absent".into(), Some(payload))) }
        }
        "beam" => {
            let lock = plain!(field("lock_path", "--lock"));
            let url = plain!(field("door_url", "--door-url"));
            let (value, result) = plain!(crate::beam_value(lock.map(Path::new), url));
            let payload = plain!(serde_json::to_value(value));
            result.map(|_| payload.clone()).map_err(|error| (error, Some(payload)))
        }
        "xenia/plan" => {
            let register = plain!(required("register", "--register"));
            let base = plain!(field("schema_base", "--schema-base"));
            let value = plain!(crate::xenia_plan_value(Path::new(register), base));
            Ok(plain!(serde_json::to_value(value)))
        }
        "validate-ladder" => {
            let path = plain!(required("manifest", "--manifest"));
            let profile = plain!(field("profile_index", "--profile-index"));
            crate::validate_ladder_value(path, categories, profile.map(Path::new))
        }
        "inspect-profile" => {
            let profile = plain!(required("profile_index", "--profile-index"));
            Ok(plain!(crate::inspect_profile_value(profile)))
        }
        "plan-run" => {
            let profile = plain!(required("profile_index", "--profile-index"));
            let dir = plain!(field("receipt_dir", "--receipt-dir"))
                .map(PathBuf::from).unwrap_or_else(|| PathBuf::from("target/harmonia-receipts"));
            Ok(plain!(crate::plan_run_value(profile, dir, categories)))
        }
        _ => Err((format!("command-envelope-unwired:{command}"), None)),
    }
}

fn dispatch(envelope: Value, cli_face: Option<&str>) -> i32 {
    if !crate::schema::accepts("harmonia.command.v1", &envelope) {
        return print_receipt(envelope, Err("command-envelope-kernel-invalid".into()), false);
    }
    let projected_kernel = json!({
        "schema": envelope["schema"], "intent_id": envelope["intent_id"],
        "transition": envelope["transition"], "version": envelope["version"],
        "timestamp": envelope["timestamp"],
    });
    let _kernel = crate::receipts::KernelGuard::enter(Some(projected_kernel));
    let transition = envelope["transition"].as_str().expect("accepted kernel").to_owned();
    if cli_face.is_some() && matches!(transition.as_str(), "update" | "renew-self")
        && flag(&envelope, "help", "--help").and_then(Value::as_bool) == Some(true) {
        let usage = if transition == "update" {
            "usage: harmonia tv-update <profiles/hometv/index.json> [--apply] [--receipt-dir <path>]"
        } else {
            "usage: harmonia renew-self (--plan|--apply) --receipt-dir <path> [--module-root <path>]"
        };
        return print_receipt(envelope, Ok(json!({"usage": usage})), false);
    }
    if matches!(transition.as_str(), "update" | "update-module") {
        return dispatch_update(envelope, &transition, cli_face);
    }
    let read_only = matches!(transition.as_str(), "version" | "ruyi" | "toolbelt" | "explain" | "touch/check"
        | "interactable/list" | "interactable/inspect" | "update-check"
        | "ledger" | "beam" | "xenia/plan" | "subscription/show" | "validate-ladder"
        | "inspect-profile" | "plan-run")
        || crate::schema::VARIANT_SEATS.iter().any(|seat| seat.name == transition && seat.read_only);
    let _read_forwarding = read_only.then(|| crate::hyalos::ReadGuard::enter(true));
    let _read_deeds = read_only.then(|| crate::deeds::ObservationGuard::enter(true));
    let mut failure_payload = None;
    let result = match transition.as_str() {
        "version" => Ok(crate::version_payload()),
        "ruyi" => crate::ruyi_show_value(),
        "capsule" => Err("capsule-subcommand-required".into()),
        "toolbelt" => toolbelt_payload(),
        "explain" => explain_payload(),
        "touch/check" => touch_payload(&envelope),
        "update-check" => crate::atoms::ask::update_check::observe_value(),
        "ruyi/show" => crate::ruyi_show_value(),
        "ruyi/announce" => crate::ruyi_announce_value(),
        "interactable/list" => crate::interactables::list_value(
            (flag(&envelope, "silenced", "--silenced").and_then(Value::as_bool) == Some(true)).then_some(true)
        ).and_then(|feed| serde_json::to_value(feed).map_err(|e| e.to_string())),
        "interactable/inspect" => target_id(&envelope).and_then(crate::interactables::inspect_value)
            .and_then(|item| serde_json::to_value(item).map_err(|e| e.to_string())),
        "interactable/silence" | "interactable/unsilence" => target_id(&envelope)
            .and_then(|id| crate::interactables::silence_value(id, transition == "interactable/silence")),
        "interactable/run" => match target_id(&envelope) {
            Ok(id) => {
                let invocation = crate::invocation_face::mint(&["interactable".into(), "run".into(), id.into()]);
                let (result, payload) = action_result(crate::interactables::run_value(id, Some(&invocation)));
                failure_payload = payload;
                result
            }
            Err(error) => Err(error),
        },
        "interactable/reconcile" => {
            let (result, payload) = action_result(crate::interactables::reconcile_value(&[]));
            failure_payload = payload;
            result
        },
        "timer/install" => timer_payload(&envelope, true),
        "timer/uninstall" => timer_payload(&envelope, false),
        "rollback-dismiss" => rollback_dismiss_payload(&envelope),
        "ledger" | "beam" | "xenia/plan" | "subscription/show" | "validate-ladder"
        | "inspect-profile" | "plan-run" | "renew-self" | "capsule/pack" | "capsule/verify"
        | "capsule/install" | "molt" => match diagnostic(&envelope, &transition) {
            Ok(value) => Ok(value),
            Err((error, payload)) => { failure_payload = payload; Err(error) }
        },
        _ if crate::schema::command(&transition).is_some() =>
            return print_receipt(envelope, Err(format!("command-envelope-unwired:{transition}")), false),
        _ => return print_receipt(envelope, Err(format!("command-unknown:{transition}")), false),
    };
    let current_check = cli_face.is_some() && transition == "update-check"
        && result.as_ref().ok().and_then(|value| value.get("pending")).and_then(Value::as_bool) == Some(false);
    if let Some(payload) = failure_payload {
        let (mut answer, code) = receipt(envelope, result, true);
        answer["payload"] = payload;
        println!("{answer}");
        code
    } else {
        let code = print_receipt(envelope, result, true);
        if code == 0 && current_check { 7 } else { code }
    }
}

fn touch_cli(args: &[String]) -> Result<(Value, Value), String> {
    let mut target = Map::new();
    let mut flags = Map::new();
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => index += 1,
            "--root" | "--profile" => {
                let value = args.get(index + 1).ok_or("touch check option requires a value")?;
                let (map, key) = if args[index] == "--root" { (&mut flags, "root") }
                    else { (&mut target, "profile_id") };
                if map.insert(key.into(), json!(value)).is_some() {
                    return Err(format!("touch check duplicate {}", args[index]));
                }
                index += 2;
            }
            value if value.starts_with('-') => return Err(format!("touch check unknown option: {value}")),
            value => {
                if target.insert("path".into(), json!(value)).is_some() { return Err("touch check requires one path".into()); }
                index += 1;
            }
        }
    }
    Ok((Value::Object(target), Value::Object(flags)))
}

fn timer_cli(args: &[String]) -> Result<(Value, Value), String> {
    let mut target = Map::new();
    let mut flags = Map::new();
    let mut iter = args.iter().skip(1).map(String::as_str);
    while let Some(arg) = iter.next() {
        let (key, inline) = arg.split_once('=').map_or((arg, None), |(k, v)| (k, Some(v)));
        match key {
            "--json" if inline.is_none() => {},
            "--help" | "-h" if inline.is_none() => { flags.insert("help".into(), json!(true)); break; },
            "--systemd-root" | "--systemd-dir" | "--calendar" | "--config" => {
                let value = inline.or_else(|| iter.next().filter(|v| !v.starts_with('-')))
                    .filter(|v| !v.is_empty()).ok_or_else(|| format!("timer-option-value-missing:{key}"))?;
                if matches!(key, "--systemd-root" | "--systemd-dir") {
                    target.insert("systemd_root".into(), json!(value));
                } else {
                    flags.insert(key.trim_start_matches("--").into(), json!(value));
                }
            }
            "--apply" | "--dry-run" | "--no-enable" | "--no-start" | "--no-reload" if inline.is_none() => {
                flags.insert(key.trim_start_matches("--").replace('-', "_"), json!(true));
            }
            _ => return Err(format!("timer-option-invalid:{arg}")),
        }
    }
    Ok((Value::Object(target), Value::Object(flags)))
}

fn cli_parts(route: &str, args: &[String]) -> Result<(Value, Value), String> {
    let first = args[0].as_str();
    if route == "touch/check" { return touch_cli(args); }
    if matches!(route, "timer/install" | "timer/uninstall") { return timer_cli(args); }
    let mut target = Map::new();
    let mut flags = Map::new();
    let mut start = if matches!(first, "interactable" | "config-proposal" | "touch" | "xenia" | "subscription") { 2 }
        else if first == "capsule" && route != "capsule" { 2 }
        else if first == "ruyi" && args.get(1).is_some_and(|v| v == "show" || v == "announce") { 2 }
        else { 1 };
    if route == "update-check" && args.get(1).is_some_and(|v| v == "--check") { start = 2; }
    let positional = match route {
        "validate-ladder" => Some("manifest"),
        "inspect-profile" | "plan-run" => Some("profile_index"),
        "update" if first != "update" => Some("profile_index_json"),
        "update-module" => Some("profile_index_json"),
        "interactable/inspect" | "interactable/run" | "interactable/silence" | "interactable/unsilence" => Some("id"),
        "capsule/pack" | "molt" => Some("profile_id"),
        "capsule/verify" | "capsule/install" => Some("capsule_dir"),
        _ => None,
    };
    let mut check_count = usize::from(route == "update-check" && start == 2);
    let mut index = start;
    while index < args.len() {
        let arg = args[index].as_str();
        if route == "update-check" && arg == "--check" { check_count += 1; index += 1; continue; }
        if !arg.starts_with('-') {
            let key = positional.ok_or_else(|| format!("unexpected-argument:{arg}"))?;
            if target.insert(key.into(), json!(arg)).is_some() { return Err(format!("duplicate-operand:{arg}")); }
            index += 1;
            continue;
        }
        let (key, value_field, boolean) = match (route, arg) {
            ("update" | "update-module" | "capsule/install" | "renew-self", "--apply") => ("apply", false, true),
            ("update" | "update-module" | "plan-run" | "renew-self" | "molt", "--receipt-dir") => ("receipt_dir", false, false),
            ("update", "--require-categories") if first == "run-profile" => ("require_categories", false, true),
            ("validate-ladder" | "plan-run", "--require-categories") => ("require_categories", false, true),
            ("update-module" | "ledger", "--module") => ("module", false, false),
            ("interactable/list", "--silenced") => ("silenced", false, true),
            ("rollback-dismiss", "--run-id") => ("run_id", false, false),
            ("ledger", "--page") => ("page", false, false),
            ("ledger", "--per-page") => ("per_page", false, false),
            ("beam", "--lock") => ("lock_path", true, false),
            ("beam", "--door-url") => ("door_url", true, false),
            ("xenia/plan", "--register") => ("register", true, false),
            ("xenia/plan", "--schema-base") => ("schema_base", true, false),
            ("validate-ladder", "--profile-index") => ("profile_index", true, false),
            ("capsule/pack" | "molt", "--out") => ("output_dir", true, false),
            ("capsule/pack" | "molt", "--harmonia-root") => ("harmonia_root", true, false),
            ("capsule/install", "--config-dir") => ("config_dir", true, false),
            ("molt", "--mode") => ("mode", true, false),
            ("renew-self", "--module-root") => ("module_root", true, false),
            ("renew-self", "--plan") => ("plan", false, true),
            ("renew-self", "--help") | ("update", "--help") if first == "tv-update" || first == "renew-self" => ("help", false, true),
            _ => return Err(format!("unexpected-option:{arg}")),
        };
        let value = if boolean { json!(true) } else {
            index += 1;
            let value = args.get(index).filter(|v| !v.is_empty() && !v.starts_with('-'))
                .ok_or_else(|| format!("option-value-missing:{arg}"))?;
            json!(value)
        };
        let map = if value_field { &mut target } else { &mut flags };
        if map.insert(key.into(), value).is_some() { return Err(format!("duplicate-option:{arg}")); }
        index += 1;
    }
    if route == "update-check" && check_count != 1 { return Err("update-check-arguments-invalid".into()); }
    if route == "update" && first != "update" && !target.contains_key("profile_index_json")
        && !(first == "tv-update" && flags.get("help") == Some(&json!(true))) {
        return Err(format!("{first}-profile-index-missing"));
    }
    if first == "homeconsole-sync" && !flags.contains_key("module") {
        return Err("homeconsole-sync-module-missing".into());
    }
    Ok((Value::Object(target), Value::Object(flags)))
}

/// Route named commands through the cooked command envelope.
pub(crate) fn invoke(args: &[String]) -> Option<i32> {
    if args.first().map(String::as_str) == Some("--envelope") {
        return Some(match args.get(1) {
            Some(arg) => match read_envelope(arg) {
                Ok((envelope, stdin_text)) => {
                    let _stdin = StdinEnvelopeGuard::enter(stdin_text);
                    dispatch(envelope, None)
                },
                Err(error) => print_receipt(json!({}), Err(error), false),
            },
            None => print_receipt(json!({}), Err("command-envelope-argument-missing".into()), false),
        });
    }
    let mut clean = Vec::new();
    let mut intent: Option<String> = None;
    let mut invalid_intent = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" if i > 0 => { i += 1; },
            "--intent-id" if i > 0 => {
                let value = args.get(i + 1).filter(|s| !s.is_empty() && !s.starts_with('-'));
                if intent.is_some() || value.is_none() { invalid_intent = true; }
                if let Some(value) = value { intent = Some(value.clone()); i += 2; } else { i += 1; }
            },
            _ => { clean.push(args[i].clone()); i += 1; },
        }
    }
    let route = if clean.first().is_some_and(|v| v == "update") && clean.iter().skip(1).any(|v| v == "--check") {
        "update-check"
    } else if matches!((clean.first().map(String::as_str), clean.get(1).map(String::as_str)),
        (Some("interactable" | "config-proposal"), Some("accept" | "swap"))) {
        "interactable/run"
    } else { crate::schema::route_for_cli(&clean)? };
    let parts = if invalid_intent { Err("command-intent-id-invalid".into()) } else { cli_parts(route, &clean) };
    let (target, flags) = match parts {
        Ok(parts) => parts,
        Err(error) => {
            let mut envelope = build_cli_envelope(route, Value::Null, Value::Null);
            if let Some(id) = intent { envelope["intent_id"] = json!(id); }
            return Some(print_receipt(envelope, Err(error), false));
        }
    };
    let mut envelope = build_cli_envelope(route, target, flags);
    if let Some(id) = intent { envelope["intent_id"] = json!(id); }
    Some(dispatch(envelope, clean.first().map(String::as_str)))
}
