use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::{fs, path::Path};

const INDEX: &str = "src/tools/index.json";

#[derive(Deserialize)]
struct Registry {
    schema: String,
    registry_authority: String,
    entries: Vec<Contract>,
}

#[derive(Deserialize)]
struct Contract {
    name: String,
    description: String,
    routine_summonable: bool,
    permutations: Vec<Permutation>,
}

#[derive(Deserialize)]
struct Permutation {
    name: String,
    description: String,
    args: Vec<Arg>,
    placement: Option<String>,
    routine_summonable: Option<bool>,
    #[serde(default)]
    internal: bool,
    #[serde(default)]
    touches: Option<Touches>,
}

#[derive(Deserialize)]
struct Arg {
    name: String,
    kind: String,
    required: bool,
}

#[derive(Deserialize)]
struct Touches {
    #[serde(default)]
    paths: Vec<Value>,
    #[serde(default)]
    operations: Vec<Value>,
}

fn kind(value: &str, context: &str) -> &'static str {
    match value {
        "string" => "String",
        "bool" => "Bool",
        "integer" => "Integer",
        "string_array" => "StringArray",
        "json" => "Json",
        _ => panic!("{context}: unknown tool argument kind: {value}"),
    }
}

fn placement(value: Option<&str>, context: &str) -> String {
    match value {
        None => "None".into(),
        Some(value @ ("RenewSelf" | "Migrations" | "StageProfile" | "ManagedFiles"
            | "ServiceRuntime" | "PackageSet" | "AurRatchet" | "DotFiles" | "ConfigPropose"
            | "SystemdUnits" | "HermesMaintenance" | "ReportHome")) => format!("Some(Placement::{value})"),
        Some(value) => panic!("{context}: unknown tool placement: {value}"),
    }
}

fn required_text<'a>(value: &'a Value, key: &str, context: &str) -> &'a str {
    value[key].as_str().filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("{context}: {key} must be a nonempty string"))
}

fn selector<'a>(value: &Value, keys: &[&'a str], context: &str) -> &'a str {
    let mut present = keys.iter().copied().filter(|key| value.get(*key).is_some());
    let selected = present.next();
    assert!(selected.is_some() && present.next().is_none(), "{context}: expected exactly one of {keys:?}");
    selected.unwrap()
}

fn validate_touches(touches: &Touches, args: &BTreeSet<&str>, context: &str) {
    let arg = |rule: &Value, key: &str, context: &str| {
        let name = required_text(rule, key, context);
        assert!(args.contains(name), "{context}: {key} names undeclared argument {name:?}");
    };
    let fixed_list = |field: &Value, context: &str| {
        let is_text = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty());
        assert!(is_text(field) || field.as_array().is_some_and(|a| !a.is_empty() && a.iter().all(is_text)),
            "{context}: fixed must be a nonempty string or list of nonempty strings");
    };
    for (i, rule) in touches.paths.iter().enumerate() {
        let context = &format!("{context} touches.paths[{i}]");
        match selector(rule, &["arg", "join", "list", "source_tree", "files_root", "fixed"], context) {
            "arg" => {
                arg(rule, "arg", context);
                assert!(rule.get("tree").is_none_or(Value::is_boolean), "{context}: tree must be a boolean");
            }
            "join" => {
                let join = &rule["join"];
                match selector(join, &["root", "root_fixed"], context) {
                    "root" => arg(join, "root", context),
                    _ => { required_text(join, "root_fixed", context); }
                }
                match selector(join, &["list", "arg", "fixed"], context) {
                    "fixed" => fixed_list(&join["fixed"], context),
                    key => arg(join, key, context),
                }
            }
            "list" => {
                arg(rule, "list", context);
                required_text(rule, "field", context);
            }
            "source_tree" => {
                arg(&rule["source_tree"], "source", context);
                if rule["source_tree"].get("root").is_some() {
                    arg(&rule["source_tree"], "root", context);
                }
            }
            "files_root" => assert_eq!(rule["files_root"], true, "{context}: files_root must be true"),
            _ => {
                required_text(rule, "fixed", context);
                if rule.get("when").is_some() {
                    arg(rule, "when", context);
                }
            }
        }
    }
    for (i, rule) in touches.operations.iter().enumerate() {
        let context = &format!("{context} touches.operations[{i}]");
        match required_text(rule, "kind", context) {
            "package-upgrade" => assert!(rule.get("arg").is_none() && rule.get("fixed").is_none(),
                "{context}: package-upgrade always matches *"),
            "package" | "command" | "unit" => match selector(rule, &["arg", "fixed"], context) {
                "arg" => arg(rule, "arg", context),
                _ => fixed_list(&rule["fixed"], context),
            },
            kind => panic!("{context}: unknown operation kind {kind:?}"),
        }
    }
}

fn unique<'a>(names: &mut BTreeSet<&'a str>, name: &'a str, context: &str) {
    assert!(!name.trim().is_empty(), "{context}: empty name");
    assert!(names.insert(name), "{context}: duplicate name {name:?}");
}

pub fn generate(out: &Path) -> Value {
    println!("cargo:rerun-if-changed={INDEX}");
    let bytes = fs::read(INDEX).unwrap_or_else(|e| panic!("{INDEX}: {e}"));
    let registry: Registry = serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{INDEX}: {e}"));
    assert_eq!(registry.schema, "harmonia.tool-registry.v1", "{INDEX}: schema");
    assert_eq!(registry.registry_authority, "embedded JSON tool registry", "{INDEX}: registry_authority");
    assert!(!registry.entries.is_empty(), "{INDEX}: empty entries");

    let mut table = String::from("static CONTRACTS: &[ToolContract] = &[\n");
    let mut tools = BTreeSet::new();
    let mut summonable = BTreeSet::new();
    for tool in &registry.entries {
        unique(&mut tools, &tool.name, INDEX);
        let context = format!("{INDEX}: {}", tool.name);
        assert!(!tool.description.trim().is_empty(), "{context}: empty description");
        assert!(!tool.permutations.is_empty(), "{context}: empty permutations");
        writeln!(table, "ToolContract {{ name: {:?}, description: {:?}, permutations: &[", tool.name, tool.description).unwrap();
        let mut permutations = BTreeSet::new();
        for perm in &tool.permutations {
            unique(&mut permutations, &perm.name, &context);
            let context = format!("{context}/{}", perm.name);
            assert!(!perm.description.trim().is_empty(), "{context}: empty description");
            if !perm.internal && perm.routine_summonable.unwrap_or(tool.routine_summonable) {
                summonable.insert((&tool.name, &perm.name));
            }
            let placement = placement(perm.placement.as_deref(), &context);
            writeln!(table, "ToolPermutation {{ name: {:?}, description: {:?}, placement: {placement}, internal: {}, args: &[",
                perm.name, perm.description, perm.internal).unwrap();
            let mut args = BTreeSet::new();
            for arg in &perm.args {
                unique(&mut args, &arg.name, &context);
                let kind = kind(&arg.kind, &format!("{context} arg {}", arg.name));
                writeln!(table, "ToolArg {{ name: {:?}, kind: ToolArgKind::{kind}, required: {} }},",
                    arg.name, arg.required).unwrap();
            }
            if let Some(touches) = &perm.touches {
                validate_touches(touches, &args, &context);
            }
            table.push_str("] },\n");
        }
        table.push_str("] },\n");
    }
    table.push_str("];\nstatic ROUTINE_SUMMONABLE: &[(&str, &str)] = &[\n");
    for (name, permutation) in summonable {
        writeln!(table, "({name:?}, {permutation:?}),").unwrap();
    }
    table.push_str("];\n");
    fs::write(out.join("tool_registry.rs"), table).expect("write cooked tool registry");
    // The pool cook consumes the same declaration, including validated touch rules.
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{INDEX}: {e}"))
}
