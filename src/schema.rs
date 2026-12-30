//! Build-time cooked Harmonia schema declarations.
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded_schemas.rs"));
}
mod commands {
    include!(concat!(env!("OUT_DIR"), "/command_table.rs"));
}

pub use commands::{route_for_cli, CommandSeat, COMMAND_NAMES, VARIANT_SEATS};
pub use embedded::EMBEDDED_INDEX;

pub struct SchemaRegistry {
    seats: BTreeMap<&'static str, Value>,
    commands: BTreeMap<&'static str, Value>,
    intents: BTreeMap<&'static str, Value>,
}

fn parse(entries: &'static [(&'static str, &'static str)]) -> BTreeMap<&'static str, Value> {
    entries.iter().map(|(name, raw)| (*name, serde_json::from_str(raw)
        .expect("build-validated embedded schema"))).collect()
}

static REGISTRY: OnceLock<SchemaRegistry> = OnceLock::new();

pub fn registry() -> &'static SchemaRegistry {
    REGISTRY.get_or_init(|| SchemaRegistry {
        seats: parse(embedded::EMBEDDED_SEATS),
        commands: parse(embedded::EMBEDDED_COMMANDS),
        intents: parse(embedded::EMBEDDED_INTENTS),
    })
}

fn raw(entries: &'static [(&'static str, &'static str)], name: &str) -> Option<&'static str> {
    entries.iter().find_map(|(key, value)| (*key == name).then_some(*value))
}

pub fn seat(id: &str) -> Option<&'static Value> { registry().seats.get(id) }
pub fn seat_raw(id: &str) -> Option<&'static str> { raw(embedded::EMBEDDED_SEATS, id) }
pub fn command(name: &str) -> Option<&'static Value> { registry().commands.get(name) }

/// Immediate schema-declared branches, excluding option tokens such as update --check.
pub fn cli_children(prefix: &[String]) -> Vec<String> {
    children_from_routes(prefix, commands::CLI_ROUTES)
}

/// Root discovery is canonical; nested branches retain compatibility routes.
pub fn cli_canonical_children(prefix: &[String]) -> Vec<String> {
    if prefix.is_empty() {
        children_from_routes(prefix, commands::CANONICAL_ROUTES)
    } else {
        cli_children(prefix)
    }
}

fn children_from_routes(prefix: &[String], routes: &[(&[&str], &str)]) -> Vec<String> {
    let mut children = std::collections::BTreeSet::new();
    for (tokens, _) in routes {
        if tokens.len() > prefix.len() && tokens.iter().zip(prefix).all(|(a, b)| *a == b)
            && !tokens[prefix.len()].starts_with('-') {
            children.insert(tokens[prefix.len()].to_owned());
        }
    }
    children.into_iter().collect()
}

fn cli_option_visible(field: &Value, face: &str) -> bool {
    field.get("accepted").and_then(Value::as_bool) != Some(false)
        && field.get("applies_to").and_then(Value::as_array)
            .is_none_or(|faces| faces.iter().any(|v| v.as_str() == Some(face)))
}

pub fn cli_options(route: &str, face: &str) -> Vec<String> {
    let mut options = std::collections::BTreeSet::new();
    if let Some(seat) = command(route) {
        if let Some(flags) = seat.pointer("/flags/fields").and_then(Value::as_object) {
            for (name, field) in flags {
                if cli_option_visible(field, face) { options.insert(name.clone()); }
            }
        }
        if let Some(targets) = seat.pointer("/target/fields").and_then(Value::as_object) {
            for field in targets.values().filter(|field| cli_option_visible(field, face)) {
                if let Some(option) = field.pointer("/argv/0").and_then(Value::as_str)
                    .filter(|token| token.starts_with("--")) {
                    options.insert(option.to_owned());
                }
            }
        }
    }
    for (tokens, _) in commands::CANONICAL_ROUTES {
        if tokens.len() == 2 && tokens[0] == face && tokens[1].starts_with('-') {
            options.insert(tokens[1].to_owned());
        }
    }
    options.insert("--help".into());
    options.insert("-h".into());
    options.insert("--pretty".into());
    options.into_iter().collect()
}

pub fn cli_route_tokens(route: &str) -> Vec<String> {
    commands::CANONICAL_ROUTES.iter().find(|(_, name)| *name == route)
        .map(|(tokens, _)| tokens.iter().map(|s| (*s).to_owned()).collect())
        .unwrap_or_default()
}

pub fn cli_help(prefix: &[String], route: Option<&str>) -> String {
    if prefix.is_empty() {
        let children = cli_canonical_children(prefix);
        return format!("harmonia\nCommands: {}\nReceipts: minified JSON by default; use --pretty for indented JSON.\nRun: harmonia update --help", children.join(" "));
    }
    let walked = format!("harmonia {}", prefix.join(" "));
    let children = cli_children(prefix);
    if !children.is_empty() {
        return format!("{walked}\nChoose a command from the available branches. Each branch provides its own help.\nCommands: {}\nRun: {walked} {} --help", children.join(" "), children[0]);
    }
    let Some(name) = route else { return format!("{walked}\nNo command is available here. See the root help.\nRun: harmonia --help"); };
    let seat = command(name);
    let parent = name.split_once('/').and_then(|(parent, _)| command(parent));
    let line = |key: &str| seat.and_then(|v| v.pointer(&format!("/six_lines/{key}")))
        .or_else(|| parent.and_then(|v| v.pointer(&format!("/six_lines/{key}"))))
        .and_then(Value::as_str).unwrap_or("");
    let face = prefix.first().map(String::as_str).unwrap_or("");
    let targets = seat.and_then(|v| v.pointer("/target/required")).and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).unwrap_or_default();
    let no_required_flags = seat.and_then(|v| v.pointer("/flags/required")).and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    let safe_read = seat.and_then(|v| v.get("read_only").or_else(|| v.get("mutation_allowed")))
        .and_then(Value::as_bool).is_some_and(|value| {
            if seat.and_then(|v| v.get("read_only")).is_some() { value } else { !value }
        });
    let example = if targets.is_empty() && no_required_flags && safe_read {
        format!("\nRun: {walked}")
    } else { String::new() };
    let exits = seat.and_then(|v| v.pointer("/returns/cli_exit_codes")).and_then(Value::as_object)
        .map(|codes| codes.iter().filter_map(|(code, meaning)| {
            meaning.as_str().map(|text| format!("{code} = {text}"))
        }).collect::<Vec<_>>().join(", "));
    let exits = exits.map(|codes| format!("\nExit codes: {codes}")).unwrap_or_default();
    format!("{walked}\n{}\n{}\nTargets: {}\nOptions: {}{exits}{example}\nHelp: {walked} --help", line("struck"), line("done"), if targets.is_empty() { "none" } else { &targets }, cli_options(name, face).join(" "))
}
pub fn intent(path: &str) -> Option<&'static Value> { registry().intents.get(path) }
pub fn intent_raw(path: &str) -> Option<&'static str> { raw(embedded::EMBEDDED_INTENTS, path) }
pub fn touch_resolved_raw(profile: &str) -> Option<&'static str> { raw(embedded::EMBEDDED_TOUCH_RESOLVED, profile) }

/// Check the kernel shape without imposing a specific version or timestamp value.
pub fn accepts_kernel(envelope: &Value) -> bool {
    let Some(object) = envelope.as_object() else { return false; };
    let nonempty_text = |value: &Value| value.as_str().is_some_and(|s| !s.is_empty());
    ["schema", "intent_id", "transition", "timestamp"].iter().all(|key| {
        object.get(*key).is_some_and(nonempty_text)
    }) && object.get("version").is_some_and(|version| {
        nonempty_text(version) || version.is_i64() || version.is_u64()
    })
}

pub fn accepts(id: &str, value: &Value) -> bool {
    let Some(object) = value.as_object() else { return false; };
    if object.get("schema").and_then(Value::as_str) != Some(id) {
        return false;
    }
    let Some(schema) = seat(id) else { return false; };
    if let Some(required) = schema.get("required") {
        let Some(keys) = required.as_array() else { return false; };
        if !keys.iter().all(|key| {
            let Some(key) = key.as_str() else { return false; };
            match object.get(key) {
                None => false,
                Some(Value::Null) => {
                    let declaration = schema.get("fields").and_then(|fields| fields.get(key))
                        .or_else(|| schema.get("properties").and_then(|fields| fields.get(key)));
                    match declaration.and_then(|field| field.get("type")) {
                        Some(Value::String(kind)) => kind == "null",
                        Some(Value::Array(kinds)) => {
                            kinds.iter().any(|kind| kind.as_str() == Some("null"))
                        }
                        _ => false,
                    }
                }
                Some(_) => true,
            }
        }) {
            return false;
        }
    }
    let declares_kernel = schema.pointer("/kernel/required").and_then(Value::as_array).is_some();
    !declares_kernel || accepts_kernel(value)
}

fn matches_command_type(kind: &Value, value: &Value) -> bool {
    if let Some(kinds) = kind.as_array() {
        return kinds.iter().any(|kind| matches_command_type(kind, value));
    }
    match kind.as_str() {
        Some("boolean") => value.is_boolean(),
        Some("string" | "path" | "url" | "absolute-path") => value.is_string(),
        Some("integer") => value.is_i64() || value.is_u64(),
        // v1 ledger envelopes may carry a positive integer as text.
        Some("positive-integer") => value.as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
            .is_some_and(|number| number > 0),
        Some("array") => value.is_array(),
        Some("object") => value.is_object(),
        Some("null") => value.is_null(),
        _ => false,
    }
}

fn flag_spellings(name: &str) -> (String, String) {
    let stem = name.strip_prefix("--").unwrap_or(name);
    (stem.replace('-', "_"), format!("--{}", stem.replace('_', "-")))
}

// Keep this list aligned with diagnostic_required's v1 flag fallback. A
// target-only operand (e.g. capsule/pack output_dir) has no such fallback.
fn legacy_target_flag(transition: &str, name: &str) -> bool {
    matches!((transition, name),
        ("capsule/pack" | "molt", "profile_id") |
        ("capsule/verify" | "capsule/install", "capsule_dir") |
        ("validate-ladder", "manifest") |
        ("inspect-profile" | "plan-run", "profile_index"))
}

/// Validate command inputs after the transport kernel, without rewriting them.
pub fn accepts_command(transition: &str, envelope: &Value) -> Result<(), String> {
    let seat = command(transition).ok_or_else(|| format!("command-unknown:{transition}"))?;
    for room in ["target", "flags"] {
        if envelope.get(room).is_some_and(|value| !value.is_null() && !value.is_object()) {
            return Err(format!("command-room-invalid:{room}"));
        }
    }
    let flags = envelope.get("flags");
    for room in ["target", "flags"] {
        let Some(declaration) = seat.get(room) else { continue; };
        let required = declaration.get("required").and_then(Value::as_array)
            .ok_or_else(|| format!("command-seat-invalid:{transition}:{room}.required"))?;
        let fields = declaration.get("fields").and_then(Value::as_object)
            .ok_or_else(|| format!("command-seat-invalid:{transition}:{room}.fields"))?;
        let inputs = envelope.get(room);
        // applies_to describes CLI help visibility, not raw envelope admission.
        for (name, field) in fields {
            let Some(kind) = field.get("type") else {
                return Err(format!("command-seat-invalid:{transition}:{room}.{name}.type"));
            };
            let check = |key: &str, value: Option<&Value>| {
                if value.is_some_and(|value| !value.is_null() && !matches_command_type(kind, value)) {
                    return Err(format!("command-field-type-invalid:{room}.{key}"));
                }
                Ok(())
            };
            if room == "flags" {
                let (plain, cli) = flag_spellings(name);
                check(&plain, flags.and_then(|flags| flags.get(&plain)))?;
                check(&cli, flags.and_then(|flags| flags.get(&cli)))?;
            } else {
                check(name, inputs.and_then(|inputs| inputs.get(name)))?;
            }
        }
        for name in required {
            let name = name.as_str().ok_or_else(|| format!("command-seat-invalid:{transition}:{room}.required"))?;
            let kind = fields.get(name).and_then(|field| field.get("type"))
                .ok_or_else(|| format!("command-seat-invalid:{transition}:{room}.{name}.type"))?;
            let allow_null = matches_command_type(kind, &Value::Null);
            let present = |value: Option<&Value>| value.is_some_and(|value| !value.is_null() || allow_null);
            let current = inputs.and_then(|inputs| inputs.get(name));
            if room == "target" && present(current) {
                continue;
            }
            if room == "flags" || legacy_target_flag(transition, name) {
                let (plain, cli) = flag_spellings(name);
                let plain_value = flags.and_then(|flags| flags.get(&plain));
                let cli_value = flags.and_then(|flags| flags.get(&cli));
                let compat = plain_value.filter(|value| !value.is_null())
                    .or_else(|| cli_value.filter(|value| !value.is_null()))
                    .or(plain_value).or(cli_value);
                if present(compat) {
                    if !compat.is_some_and(|value| matches_command_type(kind, value)) {
                        return Err(format!("command-field-type-invalid:{room}.{name}"));
                    }
                    continue;
                }
            }
            return Err(format!("command-field-missing:{room}.{name}"));
        }
    }
    Ok(())
}

pub fn counts() -> (usize, usize, usize, usize) {
    (embedded::EMBEDDED_SEATS.len(), embedded::EMBEDDED_COMMANDS.len(),
     embedded::EMBEDDED_INTENTS.len(), embedded::EMBEDDED_TOUCH_RESOLVED.len())
}
