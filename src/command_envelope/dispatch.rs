use super::{flag, print_json, print_receipt, receipt};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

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
    const ROOT_HINT: &str = "run as root (e.g. sudo harmonia explain)";
    let stamp = crate::atoms::ask::collective_stamp::current_with_fire_seal();
    if let Some(cause) = stamp.malformed_safe_modules() {
        return Err(format!("wukong-safe-modules-list-unreadable {cause}"));
    }
    // Malformed legacy cadence is advisory; permission denial keeps the
    // explicit refusal and root hint of the deployed explain face.
    let (calendar, cadence_source, cadence_signal) = match crate::bands::stage_profile::read_device_update_cadence() {
        Ok(cadence) => (Some(cadence.calendar), cadence.source, None),
        Err(error) if error.starts_with("appliance-config-read-failed ") && error.contains("Permission denied") => {
            return Err(format!("appliance-config-read-failed: Permission denied; {ROOT_HINT}"));
        }
        Err(signal) => (None, "unavailable", Some(signal)),
    };
    let mut data = json!({
        "schema": "harmonia.explain.v1", "ok": true, "name": "harmonia",
        "version": crate::VERSION, "compiled_component": crate::COMPILED_COMPONENT,
        "self_update_press_continuation": 1,
        "update_interval": calendar, "update_interval_source": cadence_source,
        "update_interval_signal": cadence_signal,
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
    if stamp.signal == "wukong-staff-forge-credential-permission-denied" {
        object.insert("privilege_hint".into(), json!(ROOT_HINT));
    }
    if let Some(cause) = stamp.list_unreadable() {
        object.insert("wukong_safe_modules_list_unreadable".into(), json!(cause));
    }
    let unrecognized: Vec<_> = stamp.safe_modules.iter().filter(|member| {
        member.as_str() == "hermes-agent" || !stamp.declared_members.contains(member)
    }).collect();
    if !unrecognized.is_empty() {
        object.insert("wukong_safe_modules_unrecognized".into(), json!(unrecognized));
    }
    for member in &stamp.declared_members {
        object.insert(format!("mode_{member}"), json!(stamp.member_mode(member)));
    }
    if let Some(seal) = &stamp.fire_seal {
        object.insert("wukong_fire_seal_profile".into(), json!(seal.profile));
        object.insert("wukong_fire_seal_status".into(), json!(seal.status));
        object.insert("wukong_fire_seal_band".into(), json!(seal.band.as_deref().unwrap_or("none")));
        object.insert("wukong_fire_seal_signal".into(), json!(seal.signal));
        object.insert("wukong_fire_seal_source".into(), json!(seal.source.as_deref().unwrap_or("none")));
        object.insert("wukong_fire_seal_issued".into(), json!(seal.issued.as_deref().unwrap_or("none")));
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

fn dispatch_update(envelope: Value, command: &str, cli_face: Option<&str>, pretty: bool) -> i32 {
    let (payload, result) = match update_envelope(&envelope, command, cli_face) {
        Ok(outcome) => outcome,
        Err(error) => return print_receipt(envelope, Err(error), false, pretty),
    };
    let result = match result {
        Ok(()) if payload.get("ok").and_then(Value::as_bool) != Some(true)
            || payload.pointer("/final_receipt/converged").and_then(Value::as_bool) == Some(false) =>
            Err(payload.get("first_missing_signal").and_then(Value::as_str)
                .filter(|s| *s != "none" && !s.is_empty())
                .unwrap_or("run-receipt-not-ok").to_owned()),
        other => other,
    };
    let (mut answer, code) = receipt(envelope, result.map(|_| Value::Null), false);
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
    print_json(&answer, pretty);
    code
}

fn diagnostic_field<'a>(envelope: &'a Value, name: &str, cli: &str) -> Result<Option<&'a str>, String> {
    let cli_name = cli.trim_start_matches('-').replace('-', "_");
    let value = target_field(envelope, name)
        .or_else(|| flag(envelope, name, cli))
        .or_else(|| envelope.get("flags").and_then(|flags| flags.get(&cli_name)).filter(|v| !v.is_null()));
    diagnostic_text(value, name)
}

fn target_field<'a>(envelope: &'a Value, name: &str) -> Option<&'a Value> {
    envelope.get("target").and_then(|target| target.get(name)).filter(|v| !v.is_null())
}

fn diagnostic_text<'a>(value: Option<&'a Value>, name: &str) -> Result<Option<&'a str>, String> {
    value.map(|v| v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| format!("diagnostic-{name}-invalid"))).transpose()
}

fn diagnostic_required<'a>(envelope: &'a Value, name: &str, cli: &str) -> Result<&'a str, String> {
    diagnostic_field(envelope, name, cli)?.ok_or_else(|| format!("diagnostic-{name}-missing"))
}

pub(super) fn command_apply(envelope: &Value) -> Result<bool, String> {
    match flag(envelope, "apply", "--apply") {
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
    let target = |name| diagnostic_text(target_field(envelope, name), name);
    let required_target = |name| target(name)?.ok_or_else(|| format!("diagnostic-{name}-missing"));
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
            let out = plain!(required_target("output_dir"));
            let root = plain!(target("harmonia_root")).unwrap_or(crate::SOURCE_ROOT);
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
            let config = plain!(target("config_dir")).unwrap_or("/etc/harmonia");
            let apply = plain!(command_apply(envelope));
            let invocation = if apply {
                Some(crate::invocation_face::mint(&["capsule".into(), "install".into(), "--apply".into()]))
            } else { None };
            crate::capsule_install_value(Path::new(dir), Path::new(config), apply,
                invocation.as_ref().and_then(|value| value.key()))
        }
        "molt" => {
            let profile = plain!(required("profile_id", "--profile-id"));
            let out = PathBuf::from(plain!(required_target("output_dir")));
            let root = plain!(target("harmonia_root")).unwrap_or(crate::SOURCE_ROOT);
            let receipt_dir = plain!(field("receipt_dir", "--receipt-dir"))
                .map(PathBuf::from).unwrap_or_else(|| out.join("receipts"));
            let mode = plain!(crate::MoltMode::parse(plain!(field("mode", "--mode")).map(str::to_owned)));
            Ok(plain!(crate::molt_value(Path::new(root), profile, &out, &receipt_dir, mode)))
        }
        "renew-self" => {
            let dir = flag(envelope, "receipt_dir", "--receipt-dir")
                .and_then(Value::as_str).filter(|s| !s.is_empty())
                .ok_or_else(|| ("renew-self-receipt-dir-missing-or-invalid".into(), None))?;
            let root = plain!(diagnostic_text(flag(envelope, "module_root", "--module-root"), "module_root")).map(Path::new);
            let apply = match flag(envelope, "apply", "--apply") {
                None => false,
                Some(value) => value.as_bool().ok_or_else(|| ("renew-self-apply-invalid".into(), None))?,
            };
            let mut args = vec!["renew-self".into()];
            if apply { args.push("--apply".into()); }
            let invocation = crate::invocation_face::mint(&args);
            crate::renew_self_value(Path::new(dir), root, apply, &invocation)
        }
        "ledger" => {
            let module = plain!(target("module"));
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
            let lock = plain!(target("lock_path"));
            let url = plain!(target("door_url"));
            let (value, result) = plain!(crate::beam_value(lock.map(Path::new), url));
            let payload = plain!(serde_json::to_value(value));
            result.map(|_| payload.clone()).map_err(|error| (error, Some(payload)))
        }
        "xenia/plan" => {
            let register = plain!(required_target("register"));
            let value = plain!(crate::xenia_plan_value(Path::new(register)));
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

pub(super) fn dispatch(envelope: Value, cli_face: Option<&str>, pretty: bool) -> i32 {
    if !crate::schema::accepts("harmonia.command.v1", &envelope) {
        return print_receipt(envelope, Err("command-envelope-kernel-invalid".into()), false, pretty);
    }
    let projected_kernel = json!({
        "schema": envelope["schema"], "intent_id": envelope["intent_id"],
        "transition": envelope["transition"], "version": envelope["version"],
        "timestamp": envelope["timestamp"],
    });
    let _kernel = crate::receipts::KernelGuard::enter(Some(projected_kernel));
    let transition = envelope["transition"].as_str().expect("accepted kernel").to_owned();
    if let Err(error) = crate::schema::accepts_command(&transition, &envelope) {
        return print_receipt(envelope, Err(error), false, pretty);
    }
    let _press = (matches!(transition.as_str(), "update" | "update-module" | "renew-self")
        && flag(&envelope, "apply", "--apply").and_then(Value::as_bool) == Some(true))
        .then(|| super::PressGuard::enter(&envelope, cli_face, pretty));
    if matches!(transition.as_str(), "update" | "update-module") {
        return dispatch_update(envelope, &transition, cli_face, pretty);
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
        "update-check" => crate::bands::update_check::observe_value(),
        "ruyi/show" => crate::ruyi_show_value(),
        "ruyi/announce" => {
            let invocation = crate::invocation_face::staff_start();
            crate::ruyi_announce_value(Some(&invocation))
        },
        "interactable/list" => {
            let silenced = flag(&envelope, "silenced", "--silenced").and_then(Value::as_bool) == Some(true);
            let all = flag(&envelope, "all", "--all").and_then(Value::as_bool) == Some(true);
            if silenced && all {
                Err("interactable-list-conflicting-flags: --silenced and --all are mutually exclusive".into())
            } else {
                crate::interactables::list_payload((!all).then_some(silenced))
            }
        },
        "interactable/inspect" => target_id(&envelope).and_then(crate::interactables::inspect_value)
            .and_then(|item| serde_json::to_value(item).map_err(|e| e.to_string()))
            .map(|mut payload| {
                // Inspect always answers the diff field; list and storage keep their existing shape.
                if payload.get("diff").is_none() { payload["diff"] = Value::Null; }
                payload
            }),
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
            return print_receipt(envelope, Err(format!("command-envelope-unwired:{transition}")), false, pretty),
        _ => return print_receipt(envelope, Err(format!("command-unknown:{transition}")), false, pretty),
    };
    let current_check = cli_face.is_some() && transition == "update-check"
        && result.as_ref().ok().and_then(|value| value.get("pending")).and_then(Value::as_bool) == Some(false);
    if let Some(payload) = failure_payload {
        let (mut answer, code) = receipt(envelope, result, true);
        answer["payload"] = payload;
        print_json(&answer, pretty);
        code
    } else {
        let code = print_receipt(envelope, result, true, pretty);
        if code == 0 && current_check { 7 } else { code }
    }
}
