use serde_json::{json, Map, Value};

fn touch_cli(args: &[String]) -> Result<(Value, Value), String> {
    let mut target = Map::new();
    let mut flags = Map::new();
    let mut index = 2;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => index += 1,
            "--root" | "--profile" => {
                let value = args.get(index + 1).filter(|v| !v.is_empty() && !v.starts_with('-'))
                    .ok_or_else(|| format!("option-value-missing:{}", args[index]))?;
                let (map, key) = if args[index] == "--root" { (&mut flags, "root") }
                    else { (&mut target, "profile_id") };
                if map.insert(key.into(), json!(value)).is_some() {
                    return Err(format!("duplicate-option:{}", args[index]));
                }
                index += 2;
            }
            value if value.starts_with('-') => return Err(format!("unexpected-option:{value}")),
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

pub(super) fn cli_parts(route: &str, args: &[String]) -> Result<(Value, Value), String> {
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
