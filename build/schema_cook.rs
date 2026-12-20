use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir).expect("read schema directory")
        .map(|entry| entry.expect("read schema entry")).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "json") {
            println!("cargo:rerun-if-changed={}", path.display());
            files.push(path);
        }
    }
}

fn read_object(path: &Path) -> (String, Value) {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let value: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(value.is_object(), "{} must be an object", path.display());
    (raw, value)
}

fn relative_name(path: &Path, root: &Path) -> String {
    path.strip_prefix(root).expect("schema path under root")
        .with_extension("").to_str().expect("UTF-8 schema path").replace('\\', "/")
}

fn emit_table(out: &mut String, name: &str, entries: &[(String, String)]) {
    out.push_str(&format!("pub static {name}: &[(&str, &str)] = &[\n"));
    for (key, raw) in entries {
        out.push_str(&format!("    ({key:?}, {raw:?}),\n"));
    }
    out.push_str("];\n");
}

fn aliases(value: &Value) -> Vec<Vec<String>> {
    value.get("aliases").map(|aliases| {
        aliases.as_array().expect("aliases array").iter().map(|alias| {
            let tokens: Vec<String> = alias.as_array().expect("alias token array").iter()
                .map(|token| token.as_str().filter(|s| !s.is_empty())
                    .expect("non-empty alias token").to_owned()).collect();
            assert!(!tokens.is_empty(), "empty alias token array");
            tokens
        }).collect()
    }).unwrap_or_default()
}

pub fn generate() {
    println!("cargo:rerun-if-changed=schema");
    let mut files = Vec::new();
    walk(Path::new("schema"), &mut files);
    let (index, index_value) = read_object(Path::new("schema/index.json"));
    let indexed = index_value.get("seats").and_then(Value::as_object).expect("schema index seats");
    for entry in indexed.values() {
        for key in ["file", "folder"] {
            if let Some(path) = entry.get(key).and_then(Value::as_str) {
                assert!(Path::new(path).exists(), "indexed schema path missing: {path}");
            }
        }
    }
    for path in &files {
        if path == Path::new("schema/index.json") { continue; }
        let covered = if path.parent() == Some(Path::new("schema")) {
            indexed.values().any(|entry| entry.get("file").and_then(Value::as_str)
                .is_some_and(|file| Path::new(file) == path))
        } else {
            indexed.values().any(|entry| entry.get("folder").and_then(Value::as_str)
                .is_some_and(|folder| path.starts_with(Path::new(folder))))
        };
        assert!(covered, "unindexed schema file: {}", path.display());
    }
    let mut seats = Vec::new();
    let mut commands = Vec::new();
    let mut intents = Vec::new();
    let mut resolved = Vec::new();
    let mut routes: Vec<(Vec<String>, String)> = Vec::new();
    let mut canonical: Vec<(Vec<String>, String)> = Vec::new();
    let mut variants: Vec<(String, Vec<String>, bool)> = Vec::new();
    for path in files {
        if path == Path::new("schema/index.json") { continue; }
        let (raw, value) = read_object(&path);
        let schema = value.get("schema").and_then(Value::as_str);
        if path.parent() == Some(Path::new("schema")) {
            let name = relative_name(&path, Path::new("schema"));
            assert_eq!(schema, Some(name.as_str()), "{}", path.display());
            seats.push((name, raw));
        } else if path.starts_with("schema/commands") {
            let name = relative_name(&path, Path::new("schema/commands"));
            assert_eq!(schema, Some("harmonia.command.v1"), "{}", path.display());
            assert_eq!(value.get("command").and_then(Value::as_str), Some(name.as_str()), "{}", path.display());
            assert_eq!(value.pointer("/returns/receipt_schema").and_then(Value::as_str), Some("harmonia.receipt.v1"), "{}", path.display());
            let tokens = value.get("cli_tokens").and_then(Value::as_array).expect("cli_tokens array");
            assert!(!tokens.is_empty(), "empty cli_tokens: {}", path.display());
            let tokens: Vec<String> = tokens.iter().map(|v| v.as_str().filter(|s| !s.is_empty()).expect("non-empty cli token").to_owned()).collect();
            for alias in aliases(&value) {
                routes.push((alias, name.clone()));
            }
            if let Some(aliases) = value.get("legacy_aliases") {
                for alias in aliases.as_array().expect("legacy_aliases array") {
                    routes.push((vec![alias.as_str().filter(|s| !s.is_empty()).expect("non-empty legacy alias").to_owned()], name.clone()));
                }
            }
            let mut parent_claimed = false;
            if let Some(declared) = value.get("variants") {
                for variant in declared.as_array().expect("variants array") {
                    let variant_name = variant.get("path").and_then(Value::as_str)
                        .filter(|v| v.starts_with(&format!("{name}/"))).expect("variant path");
                    let variant_tokens: Vec<String> = variant.get("cli_tokens").and_then(Value::as_array)
                        .expect("variant cli_tokens array").iter().map(|v| v.as_str()
                            .filter(|s| !s.is_empty()).expect("variant cli token").to_owned()).collect();
                    assert!(!variant_tokens.is_empty(), "empty variant cli_tokens: {variant_name}");
                    let mutates = variant.get("mutation_allowed").and_then(Value::as_bool)
                        .expect("variant mutation_allowed");
                    // Pack creates an artifact tree even though it does not mutate appliance configuration.
                    let read_only = !mutates && variant_name != "capsule/pack";
                    let mut seat = variant.clone();
                    let object = seat.as_object_mut().expect("variant object");
                    object.insert("schema".into(), Value::String("harmonia.command.v1".into()));
                    object.insert("command".into(), Value::String(variant_name.to_owned()));
                    object.insert("read_only".into(), Value::Bool(read_only));
                    commands.push((variant_name.to_owned(), serde_json::to_string(&seat).expect("variant JSON")));
                    routes.push((variant_tokens.clone(), variant_name.to_owned()));
                    canonical.push((variant_tokens.clone(), variant_name.to_owned()));
                    for alias in aliases(variant) {
                        parent_claimed |= alias == tokens;
                        routes.push((alias, variant_name.to_owned()));
                    }
                    variants.push((variant_name.to_owned(), variant_tokens, read_only));
                }
            }
            if value.get("variants").is_none() { canonical.push((tokens.clone(), name.clone())); }
            if !parent_claimed { routes.push((tokens, name.clone())); }
            commands.push((name, raw));
        } else if path.starts_with("schema/intents") {
            let name = relative_name(&path, Path::new("schema/intents"));
            assert_eq!(schema, Some("caduceus.staff.v1"), "{}", path.display());
            assert_eq!(value.get("intent").and_then(Value::as_str), Some(name.as_str()), "{}", path.display());
            intents.push((name, raw));
        } else if path.starts_with("schema/touch/resolved") && path.parent() == Some(Path::new("schema/touch/resolved")) {
            let name = relative_name(&path, Path::new("schema/touch/resolved"));
            assert_eq!(schema, Some("harmonia.touch.resolved.v1"), "{}", path.display());
            resolved.push((name, raw));
        } else {
            panic!("unclassified schema file: {}", path.display());
        }
    }
    let mut schemas = format!("pub static EMBEDDED_INDEX: &str = {index:?};\n");
    emit_table(&mut schemas, "EMBEDDED_SEATS", &seats);
    emit_table(&mut schemas, "EMBEDDED_COMMANDS", &commands);
    emit_table(&mut schemas, "EMBEDDED_INTENTS", &intents);
    emit_table(&mut schemas, "EMBEDDED_TOUCH_RESOLVED", &resolved);
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("embedded_schemas.rs"), schemas).expect("write embedded schemas");
    routes.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    for pair in routes.windows(2) {
        assert!(pair[0].0 != pair[1].0 || pair[0].1 == pair[1].1, "ambiguous command route {:?}", pair[0].0);
    }
    let mut table = String::from("pub struct CommandSeat { pub name: &'static str, pub cli_tokens: &'static [&'static str], pub read_only: bool }\npub static VARIANT_SEATS: &[CommandSeat] = &[\n");
    for (name, tokens, read_only) in &variants {
        table.push_str(&format!("    CommandSeat {{ name: {name:?}, cli_tokens: &{:?}, read_only: {read_only} }},\n", tokens));
    }
    table.push_str("];\npub static CANONICAL_ROUTES: &[(&[&str], &str)] = &[\n");
    for (tokens, name) in &canonical {
        table.push_str(&format!("    (&{:?}, {name:?}),\n", tokens));
    }
    table.push_str("];\npub static CLI_ROUTES: &[(&[&str], &str)] = &[\n");
    for (tokens, name) in &routes {
        table.push_str(&format!("    (&{:?}, {name:?}),\n", tokens));
    }
    table.push_str("];\npub static COMMAND_NAMES: &[&str] = &[\n");
    for (name, _) in &commands { table.push_str(&format!("    {name:?},\n")); }
    table.push_str("];\npub fn route_for_cli(args: &[String]) -> Option<&'static str> {\n");
    for (tokens, name) in routes {
        table.push_str(&format!("    if args.len() >= {}", tokens.len()));
        for (i, token) in tokens.iter().enumerate() {
            table.push_str(&format!(" && args[{i}] == {token:?}"));
        }
        table.push_str(&format!(" {{ return Some({name:?}); }}\n"));
    }
    table.push_str("    None\n}\n");
    fs::write(out.join("command_table.rs"), table).expect("write command table");
}
