//! CLI command envelopes and their answered receipts.
use crate::atoms::envelope::AtomStamp;
use serde_json::{json, Value};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

mod cli_parse;
mod dispatch;

use cli_parse::cli_parts;
use dispatch::{command_apply, dispatch};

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
        crate::atoms::ask::raw_text(std::path::Path::new(arg)).map_err(|e| format!("command-envelope-read-failed:{e}"))?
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
    let observed = if ok { Value::Null } else { json!({"first_missing_signal": signal}) };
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

fn print_json(value: &Value, pretty: bool) {
    if pretty {
        println!("{}", serde_json::to_string_pretty(value).expect("serialize receipt JSON value"));
    } else {
        println!("{value}");
    }
}

fn print_receipt(envelope: Value, result: Result<Value, String>, stamped: bool, pretty: bool) -> i32 {
    let (value, code) = receipt(envelope, result, stamped);
    print_json(&value, pretty);
    code
}

fn usage_refusal(route: &str, token: &str, signal: &str, options: Vec<String>, prefix: &[String], pretty: bool) -> i32 {
    let envelope = build_cli_envelope(route, Value::Null, Value::Null);
    let (mut answer, _) = receipt(envelope, Err(signal.to_owned()), false);
    let base = if prefix.is_empty() { "harmonia".to_owned() } else { format!("harmonia {}", prefix.join(" ")) };
    let next_commands: Vec<String> = if route.is_empty() && !options.is_empty() {
        options.iter().map(|option| format!("{base} {option} --help")).collect()
    } else { vec![format!("{base} --help")] };
    answer["payload"] = json!({"offending_token": token, "valid_options": options, "next_commands": next_commands});
    print_json(&answer, pretty);
    2
}

fn flag<'a>(envelope: &'a Value, plain: &str, cli: &str) -> Option<&'a Value> {
    envelope.get("flags").and_then(|flags| flags.get(plain).filter(|v| !v.is_null())
        .or_else(|| flags.get(cli).filter(|v| !v.is_null())))
}

fn cli_route(args: &[String]) -> Option<&'static str> {
    if args.first().is_some_and(|v| v == "update") && args.iter().skip(1).any(|v| v == "--check") {
        Some("update-check")
    } else if matches!((args.first().map(String::as_str), args.get(1).map(String::as_str)),
        (Some("interactable" | "config-proposal"), Some("accept" | "swap"))) {
        Some("interactable/run")
    } else { crate::schema::route_for_cli(args) }
}

/// Route named commands through the cooked command envelope.
pub(crate) fn invoke(args: &[String]) -> Option<i32> {
    let pretty = args.iter().any(|arg| arg == "--pretty");
    let cleaned;
    let args = if pretty {
        cleaned = args.iter().filter(|arg| *arg != "--pretty").cloned().collect::<Vec<_>>();
        cleaned.as_slice()
    } else { args };
    if args.first().map(String::as_str) == Some("--envelope") {
        return Some(match args.get(1) {
            Some(arg) => match read_envelope(arg) {
                Ok((envelope, stdin_text)) => {
                    let _stdin = StdinEnvelopeGuard::enter(stdin_text);
                    dispatch(envelope, None, pretty)
                },
                Err(error) => print_receipt(json!({}), Err(error), false, pretty),
            },
            None => print_receipt(json!({}), Err("command-envelope-argument-missing".into()), false, pretty),
        });
    }
    if args.is_empty() || args == ["--help"] || args == ["-h"] || args == ["help"] {
        println!("{}", crate::schema::cli_help(&[], None));
        return Some(0);
    }
    if let Some(index) = args.iter().position(|arg| arg == "--help" || arg == "-h") {
        let prefix = &args[..index];
        let route = cli_route(prefix);
        if !crate::schema::cli_children(prefix).is_empty() {
            println!("{}", crate::schema::cli_help(prefix, route));
            return Some(0);
        }
        if let Some(name) = route {
            let canonical = crate::schema::cli_route_tokens(name);
            println!("{}", crate::schema::cli_help(&canonical, Some(name)));
            return Some(0);
        }
    }
    let children = crate::schema::cli_children(args);
    if !children.is_empty() {
        return Some(usage_refusal("", args.last().map(String::as_str).unwrap_or(""), "subcommand-required", children, args, pretty));
    }
    let mut clean = Vec::new();
    let mut intent: Option<String> = None;
    let mut invalid_intent: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" if i > 0 => { i += 1; },
            "--intent-id" if i > 0 => {
                let value = args.get(i + 1).filter(|s| !s.is_empty() && !s.starts_with('-'));
                if value.is_none() { invalid_intent = Some("option-value-missing:--intent-id".into()); }
                else if intent.is_some() { invalid_intent = Some("duplicate-option:--intent-id".into()); }
                if let Some(value) = value { intent = Some(value.clone()); i += 2; } else { i += 1; }
            },
            _ => { clean.push(args[i].clone()); i += 1; },
        }
    }
    let route = if let Some(route) = cli_route(&clean) { route }
    else {
        let mut prefix = Vec::new();
        for token in &clean {
            if crate::schema::cli_children(&prefix).contains(token) { prefix.push(token.clone()); }
            else { break; }
        }
        let token = clean.get(prefix.len()).map(String::as_str).unwrap_or("");
        return Some(usage_refusal("", token, "unknown-command", crate::schema::cli_children(&prefix), &prefix, pretty));
    };
    let parts = if let Some(error) = invalid_intent { Err(error) } else { cli_parts(route, &clean) };
    let (target, flags) = match parts {
        Ok(parts) => parts,
        Err(error) => {
            if let Some((kind, token)) = error.split_once(':') {
                if kind == "unexpected-argument" {
                    let prefix: Vec<String> = clean.iter().take(1).cloned().collect();
                    let children = crate::schema::cli_children(&prefix);
                    if !children.is_empty() {
                        return Some(usage_refusal("", token, "unknown-command", children, &prefix, pretty));
                    }
                }
                if matches!(kind, "unexpected-option" | "option-value-missing" | "duplicate-option" | "timer-option-invalid" | "timer-option-value-missing") {
                    let prefix = crate::schema::cli_route_tokens(route);
                    let options = crate::schema::cli_options(route, clean.first().map(String::as_str).unwrap_or(""));
                    return Some(usage_refusal(route, token, &error, options, &prefix, pretty));
                }
            }
            let mut envelope = build_cli_envelope(route, Value::Null, Value::Null);
            if let Some(id) = intent { envelope["intent_id"] = json!(id); }
            return Some(print_receipt(envelope, Err(error), false, pretty));
        }
    };
    let mut envelope = build_cli_envelope(route, target, flags);
    if let Some(id) = intent { envelope["intent_id"] = json!(id); }
    Some(dispatch(envelope, clean.first().map(String::as_str), pretty))
}
