use serde_json::Value;
use std::fs;
use std::path::Path;

use crate::tools::ladder::{
    CommandPrecondition, LadderManifest, LadderStep, LadderValidationError, OnFailure,
};

use crate::tools;
use serde_json::Map;
use std::collections::BTreeMap;

pub(crate) fn resolve_args(
    args: &BTreeMap<String, Value>,
    constants: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, Value>, String> {
    let mut out = BTreeMap::new();
    for (key, value) in args {
        out.insert(key.clone(), resolve_value(value, constants)?);
    }
    Ok(out)
}

fn resolve_value(value: &Value, constants: &BTreeMap<String, Value>) -> Result<Value, String> {
    match value {
        Value::String(s) => {
            if let Some(name) = s.strip_prefix("$constants.") {
                constants
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("dangling-constant-{}", name))
            } else if let Some(name) = s.strip_prefix("${").and_then(|rest| rest.strip_suffix('}'))
            {
                constants
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("dangling-constant-{}", name))
            } else {
                Ok(value.clone())
            }
        }
        Value::Array(items) => Ok(Value::Array(
            items
                .iter()
                .map(|item| resolve_value(item, constants))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                out.insert(key.clone(), resolve_value(item, constants)?);
            }
            Ok(Value::Object(out))
        }
        _ => Ok(value.clone()),
    }
}

pub(crate) fn validate_args(
    step_id: &str,
    permutation: &tools::ToolPermutation,
    args: &BTreeMap<String, Value>,
) -> Result<(), LadderValidationError> {
    for arg in permutation.args {
        if arg.required && !args.contains_key(arg.name) {
            return Err(LadderValidationError {
                step_id: step_id.into(),
                defect: format!("missing-argument-{}", arg.name),
            });
        }
        if let Some(value) = args.get(arg.name) {
            // `daily_window` is declared only by hermes-maintenance; allow its
            // explicit null and reject other non-string JSON values before the
            // generic kind check so the legacy path and refusal are stable.
            if arg.name == "daily_window" && !arg.required {
                if value.is_null() {
                    continue;
                }
                if !value.is_string() {
                    return Err(LadderValidationError {
                        step_id: step_id.into(),
                        defect: "hermes-maintenance-daily-window-malformed".into(),
                    });
                }
            }
            if value.as_object().is_some_and(is_optional_routine_reference) {
                continue;
            }
            if !arg.kind.matches(value) {
                return Err(LadderValidationError {
                    step_id: step_id.into(),
                    defect: format!("type-mismatch-{}-expected-{}", arg.name, arg.kind.name()),
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn command_precondition(
    args: &BTreeMap<String, Value>,
) -> Result<Option<CommandPrecondition>, String> {
    let Some(value) = args.get("precondition") else {
        return Ok(None);
    };
    let precondition = serde_json::from_value(value.clone())
        .map_err(|error| format!("precondition-invalid: {error}"))?;
    Ok(Some(precondition))
}

pub(crate) fn command_skip_if_absent(
    args: &BTreeMap<String, Value>,
) -> Result<Option<String>, String> {
    let Some(value) = args.get("skip_if_absent").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let path = value
        .as_str()
        .filter(|path| !path.trim().is_empty())
        .ok_or_else(|| "command-skip-if-absent-invalid".to_string())?;
    match fs::metadata(path) {
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Some(path.to_owned())),
        Err(error) => Err(format!("command-skip-if-absent-observe-failed {path}: {error}")),
    }
}

pub(crate) fn validate_command_precondition(
    step_id: &str,
    tool: &str,
    permutation: &str,
    args: &BTreeMap<String, Value>,
) -> Result<(), LadderValidationError> {
    if tool != "command" { return Ok(()); }
    if let Some(value) = args.get("bearer") {
        if !value.as_str().is_some_and(|bearer| !bearer.trim().is_empty()) {
            return Err(LadderValidationError {
                step_id: step_id.into(),
                defect: "command-bearer-invalid".into(),
            });
        }
    }
    let program = args.get("program").and_then(Value::as_str).unwrap_or("");
    let argv = args.get("args").and_then(Value::as_array).cloned().unwrap_or_default();
    let path_values = std::iter::once(program).chain(argv.iter().filter_map(Value::as_str)).chain(args.get("cwd").and_then(Value::as_str));
    if path_values.clone().any(|value| value.contains("${module_dir}") && !value.starts_with("${module_dir}/")) {
        return Err(LadderValidationError { step_id: step_id.into(), defect: "command-module-dir-token-invalid".into() });
    }
    if shell_command(program, &argv) || inline_payload(program, &argv) {
        return Err(LadderValidationError { step_id: step_id.into(), defect: "command-shell-string-refused".into() });
    }
    if matches!(permutation, "act" | "propose") {
        let Some(observation) = args.get("observation").and_then(Value::as_object) else {
            return Err(LadderValidationError { step_id: step_id.into(), defect: "command-act-observation-missing".into() });
        };
        let program_probe = observation.contains_key("program");
        let module_signal = observation.get("kind").and_then(Value::as_str) == Some("module_changed_before_step");
        if program_probe == module_signal {
            return Err(LadderValidationError { step_id: step_id.into(), defect: "command-observation-must-select-one-kind".into() });
        }
        if module_signal {
            if permutation == "propose" {
                return Err(LadderValidationError { step_id: step_id.into(), defect: "command-proposal-module-signal-unsupported".into() });
            }
            if observation.len() != 1 { return Err(LadderValidationError { step_id: step_id.into(), defect: "command-observation-invalid-module-signal".into() }); }
        } else {
            if let Some(value) = observation.get("bearer") {
                if !value.as_str().is_some_and(|bearer| !bearer.trim().is_empty()) {
                    return Err(LadderValidationError {
                        step_id: step_id.into(),
                        defect: "command-observation-bearer-invalid".into(),
                    });
                }
            }
            let observe_program = observation.get("program").and_then(Value::as_str).unwrap_or("");
            let observe_args = observation.get("args").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut values = std::iter::once(observe_program).chain(observe_args.iter().filter_map(Value::as_str)).chain(observation.get("cwd").and_then(Value::as_str));
            if values.any(|value| value.contains("${module_dir}") && !value.starts_with("${module_dir}/")) {
                return Err(LadderValidationError { step_id: step_id.into(), defect: "command-module-dir-token-invalid".into() });
            }
            if shell_command(observe_program, &observe_args) || inline_payload(observe_program, &observe_args) {
                return Err(LadderValidationError { step_id: step_id.into(), defect: "command-observation-shell-string-refused".into() });
            }
            if observe_program.trim().is_empty() {
                return Err(LadderValidationError { step_id: step_id.into(), defect: "command-observation-program-empty".into() });
            }
            let allowed = ["program", "args", "cwd", "expected_exit_code", "expected_stdout", "bearer", "preimage"];
            let preimage_valid = observation.get("preimage").is_none_or(|value| {
                permutation == "act"
                    && value.as_object().is_some_and(|preimage| {
                        preimage.len() == 2
                            && preimage.get("exit_code").and_then(Value::as_i64).is_some()
                            && preimage.get("stdout_sha256").and_then(Value::as_str).is_some_and(|digest| {
                                digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                            })
                    })
            });
            if observation.keys().any(|key| !allowed.contains(&key.as_str()))
                || observation.get("args").is_some_and(|value| !value.as_array().is_some_and(|items| items.iter().all(Value::is_string)))
                || observation.get("cwd").is_some_and(|value| !value.is_string())
                || observation.get("expected_stdout").is_some_and(|value| !value.is_string())
                || observation.get("expected_exit_code").and_then(Value::as_i64).is_none()
                || !preimage_valid
                || (permutation == "propose"
                    && (observation.get("expected_exit_code").and_then(Value::as_i64) != Some(0)
                        || !observation.get("expected_stdout").is_some_and(Value::is_string)))
            {
                return Err(LadderValidationError { step_id: step_id.into(), defect: "command-observation-invalid-field-or-type".into() });
            }
        }
    }
    if let Some(value) = args.get("skip_if_absent").filter(|value| !value.is_null()) {
        let path = value.as_str().unwrap_or("");
        let path_value = Path::new(path);
        if permutation != "act"
            || !path_value.is_absolute()
            || path.trim().is_empty()
            || path_value
                .components()
                .any(|component| matches!(component, std::path::Component::CurDir | std::path::Component::ParentDir))
        {
            return Err(LadderValidationError {
                step_id: step_id.into(),
                defect: "command-skip-if-absent-invalid".into(),
            });
        }
    }
    if let Some(value) = args.get("precondition") {
        let precondition = serde_json::from_value::<CommandPrecondition>(value.clone())
            .map_err(|error| LadderValidationError { step_id: step_id.into(), defect: format!("precondition-invalid: {error}") })?;
        if permutation != "capture" { return Err(LadderValidationError { step_id: step_id.into(), defect: "precondition-requires-command-capture".into() }); }
        if precondition.program.trim().is_empty() { return Err(LadderValidationError { step_id: step_id.into(), defect: "precondition-program-empty".into() }); }
        if precondition.timeout_secs == Some(0) { return Err(LadderValidationError { step_id: step_id.into(), defect: "precondition-timeout-secs-zero".into() }); }
    }
    Ok(())
}

fn shell_command(program: &str, args: &[Value]) -> bool {
    fn shell_name(value: &str) -> bool {
        matches!(
            Path::new(value).file_name().and_then(|name| name.to_str()),
            Some("sh" | "bash" | "dash" | "ash" | "zsh" | "ksh")
        )
    }
    fn command_option(value: &str) -> bool {
        value == "--command"
            || value.strip_prefix('-').is_some_and(|letters| {
                !letters.is_empty()
                    && letters.bytes().all(|byte| byte.is_ascii_alphabetic())
                    && letters.as_bytes().contains(&b'c')
            })
    }

    let tokens = args
        .iter()
        .filter_map(Value::as_str)
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>();
    let has_shell = shell_name(program) || tokens.iter().any(|token| shell_name(token));
    has_shell && tokens.iter().any(|token| command_option(token))
}
fn inline_payload(program: &str, args: &[Value]) -> bool {
    let base = Path::new(program).file_name().and_then(|name| name.to_str()).unwrap_or("");
    let interpreter = matches!(base, "python"|"python2"|"python3"|"perl"|"ruby"|"node"|"php");
    interpreter && args.iter().filter_map(Value::as_str).any(|arg| matches!(arg, "-c"|"-e"|"--eval"))
}
fn validate_files_metadata_args(
    step_id: &str,
    args: &BTreeMap<String, Value>,
) -> Result<(), LadderValidationError> {
    let invalid = |defect: &str| LadderValidationError {
        step_id: step_id.into(),
        defect: defect.into(),
    };
    let Some(items) = args.get("files").and_then(Value::as_array) else {
        return Err(invalid("files-metadata-files-missing"));
    };
    if items.is_empty() {
        return Err(invalid("files-metadata-files-empty"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for item in items {
        let Some(spec) = item.as_object() else {
            return Err(invalid("files-metadata-entry-not-object"));
        };
        let path = spec.get("path").and_then(Value::as_str).unwrap_or("");
        if !Path::new(path).is_absolute() || !seen.insert(path) {
            return Err(invalid("files-metadata-path-invalid-or-duplicate"));
        }
        for key in ["owner", "group"] {
            if !spec.get(key).and_then(Value::as_str).is_some_and(|value| !value.trim().is_empty()) {
                return Err(invalid(if key == "owner" { "files-metadata-owner-missing" } else { "files-metadata-group-missing" }));
            }
        }
        if !spec.get("mode").and_then(Value::as_u64).is_some_and(|mode| mode <= 0o7777) {
            return Err(invalid("files-metadata-mode-invalid"));
        }
    }
    Ok(())
}

pub(crate) fn validate_tool_semantics(
    step_id: &str,
    tool: &str,
    permutation: &str,
    args: &BTreeMap<String, Value>,
) -> Result<(), LadderValidationError> {
    match (tool, permutation) {
        ("staff", "propose") => tools::staff::Proposal::from_args(args)
            .map(|_| ())
            .map_err(|defect| LadderValidationError { step_id: step_id.into(), defect }),
        ("systemd", "enable-first-present-now") => tools::systemd::validate_candidate_units(args)
            .map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            }),
        ("service-runtime", "converge") => tools::service_runtime::validate_ladder_args(args)
            .map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            }),
        ("aur", permutation) => {
            tools::aur::validate_ladder_args(permutation, args).map_err(|defect| {
                LadderValidationError {
                    step_id: step_id.into(),
                    defect,
                }
            })
        }
        ("household-time", permutation) => {
            tools::household_time::validate_ladder_args(permutation, args).map_err(|defect| {
                LadderValidationError {
                    step_id: step_id.into(),
                    defect,
                }
            })
        }
        ("files", "managed-files") => crate::atoms::ask::parse_managed_file_modes(args)
            .map(|_| ())
            .map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            }),
        ("files", "metadata") => validate_files_metadata_args(step_id, args),
        ("files", "json-key-proposal") => validate_json_key_args(args)
            .map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            }),
        ("files", "executable-present") => crate::tools::files::validate_executable_present_args(args)
            .map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            }),
        ("ask", "path-exists") => {
            tools::ask::validate_ladder_args(args).map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            })
        }
        ("files", "symlink-converge") => crate::tools::files::validate_symlink_converge_args(args)
            .map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            }),
        ("venv", "converge") => {
            tools::venv::validate_ladder_args(args).map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            })
        }
        ("hermes-maintenance", "converge") => {
            validate_hermes_maintenance_args(args).map_err(|defect| {
                LadderValidationError {
                    step_id: step_id.into(),
                    defect,
                }
            })
        }

        _ => Ok(()),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ValidatedStep {
    pub step_id: String,
    pub tool: String,
    pub permutation: String,
    pub args: BTreeMap<String, Value>,
    pub on_failure: OnFailure,
}

#[derive(Debug, Clone)]
pub(crate) struct ProjectedRoutineChild {
    pub name: String,
    pub tool: String,
    pub permutation: String,
    pub args: BTreeMap<String, Value>,
    pub on_failure: OnFailure,
    pub band: crate::tools::Placement,
}

pub(crate) fn project_routine_children(
    step: &LadderStep,
    constants: &BTreeMap<String, Value>,
) -> Result<Vec<ProjectedRoutineChild>, LadderValidationError> {
    step.steps
        .iter()
        .map(|child| {
            if child.tool == "files"
                && child.permutation.as_deref() == Some("json-key-proposal")
            {
                return Err(LadderValidationError {
                    step_id: step.step_id.clone(),
                    defect: "json-key-proposal-routine-unsupported".into(),
                });
            }
            let contract = tools::get(&child.tool).ok_or_else(|| LadderValidationError {
                step_id: step.step_id.clone(),
                defect: format!("routine-tool-not-found-{}", child.tool),
            })?;
            let permutation = child
                .permutation
                .as_deref()
                .or_else(|| contract.permutations.first().map(|p| p.name))
                .unwrap_or("");
            let declaration =
                contract
                    .permutation(permutation)
                    .ok_or_else(|| LadderValidationError {
                        step_id: step.step_id.clone(),
                        defect: format!(
                            "routine-undeclared-permutation-{}-{}",
                            child.tool, permutation
                        ),
                    })?;
            let args =
                resolve_args(&child.args, constants).map_err(|defect| LadderValidationError {
                    step_id: step.step_id.clone(),
                    defect,
                })?;
            validate_args(&step.step_id, declaration, &args)?;
            validate_tool_semantics(&step.step_id, &child.tool, permutation, &args)?;
            validate_command_precondition(&step.step_id, &child.tool, permutation, &args)?;
            let band = declaration
                .placement
                .ok_or_else(|| LadderValidationError {
                    step_id: step.step_id.clone(),
                    defect: format!(
                        "unknown-tool-band tool={} permutation={}",
                        child.tool, permutation
                    ),
                })?;
            Ok(ProjectedRoutineChild {
                name: child.name.clone(),
                tool: child.tool.clone(),
                permutation: permutation.into(),
                args,
                on_failure: step.on_failure,
                band,
            })
        })
        .collect()
}

pub(crate) fn placement_for_step(step: &ValidatedStep) -> Result<crate::tools::Placement, String> {
    if step.tool == "routine" {
        return Err(format!("routine-has-no-band step_id={}", step.step_id));
    }
    let permutation = tools::get(&step.tool)
        .and_then(|tool| tool.permutation(&step.permutation))
        .ok_or_else(|| {
            format!(
                "unknown-tool-band tool={} permutation={}",
                step.tool, step.permutation
            )
        })?;
    permutation
        .placement
        .ok_or_else(|| {
            format!(
                "unknown-tool-band tool={} permutation={}",
                step.tool, step.permutation
            )
        })
}

pub(crate) fn project_manifest_routines(
    manifest: &LadderManifest,
    steps: &[ValidatedStep],
) -> Result<BTreeMap<String, Vec<ProjectedRoutineChild>>, String> {
    let mut projected = BTreeMap::new();
    for step in steps.iter().filter(|step| step.tool == "routine") {
        let source = manifest
            .ladder
            .iter()
            .find(|candidate| candidate.step_id == step.step_id)
            .ok_or_else(|| format!("routine-step-missing-{}", step.step_id))?;
        let children = project_routine_children(source, &manifest.constants)
            .map_err(|error| format!("module-invalid {}", error.first_missing_signal()))?;
        projected.insert(step.step_id.clone(), children);
    }
    Ok(projected)
}

fn is_optional_routine_reference(map: &Map<String, Value>) -> bool {
    map.get("from").and_then(Value::as_str).is_some()
        && map.keys().all(|key| key == "from" || key == "default")
}

pub(crate) fn validate_daily_window_args(args: &BTreeMap<String, Value>) -> Result<(), String> {
    match args.get("daily_window") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(value)) => parse_daily_window(value),
        Some(_) => Err("hermes-maintenance-daily-window-malformed".into()),
    }
}

pub(crate) fn validate_hermes_maintenance_args(args: &BTreeMap<String, Value>) -> Result<(), String> {
    validate_daily_window_args(args)?;
    let component = args.get("component").and_then(Value::as_str).ok_or("component-required")?;
    if component.is_empty() || component.len() > 64
        || !component.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("component-invalid".into());
    }
    let upstream_url = args.get("upstream_url").and_then(Value::as_str).ok_or("upstream-url-required")?;
    if !maintenance_safe_url(upstream_url) {
        return Err("upstream-url-invalid".into());
    }
    let owner = args
        .get("owner")
        .and_then(Value::as_str)
        .ok_or("owner-name-required")?;
    if owner.is_empty()
        || owner.len() > 64
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("owner-must-be-account-name-not-path".into());
    }
    for name in ["source_root", "launcher"] {
        let value = args
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{name}-required"))?;
        if !Path::new(value).is_absolute() || value.contains('\0') {
            return Err(format!("{name}-must-be-absolute-path"));
        }
    }
    let source_root = Path::new(
        args.get("source_root")
            .and_then(Value::as_str)
            .ok_or("source_root-required")?,
    );
    let launcher = Path::new(
        args.get("launcher")
            .and_then(Value::as_str)
            .ok_or("launcher-required")?,
    );
    validate_launcher_declaration(owner, source_root, launcher)?;
    if args
        .get("branch")
        .is_some_and(|value| value.as_str().is_none())
    {
        return Err("branch-must-be-string".into());
    }
    if args
        .get("branch")
        .and_then(Value::as_str)
        .is_some_and(|branch| branch != "main")
    {
        return Err("upstream-branch-must-be-main".into());
    }
    Ok(())
}

fn validate_launcher_declaration(
    owner: &str,
    source_root: &Path,
    launcher: &Path,
) -> Result<(), String> {
    // Declaration validation is lexical and host-free. Account resolution and
    // filesystem custody checks belong to observe/launcher binding.
    let rejected = launcher.display();
    let allowed_external = std::path::PathBuf::from(format!("/home/{owner}/.local/bin/hermes"));
    let allowed_internal = source_root.join(".hermes/bin/hermes");
    if launcher.as_os_str() == allowed_external.as_os_str()
        || launcher.as_os_str() == allowed_internal.as_os_str()
    {
        Ok(())
    } else {
        Err(format!(
            "hermes-maintenance-launcher-declaration-not-converging: {rejected}"
        ))
    }
}

fn parse_daily_window(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() != 11
        || bytes[2] != b':'
        || bytes[5] != b'-'
        || bytes[8] != b':'
        || [0, 1, 3, 4, 6, 7, 9, 10]
            .into_iter()
            .any(|index| !bytes[index].is_ascii_digit())
    {
        return Err("hermes-maintenance-daily-window-malformed".into());
    }
    let start_hour = daily_window_two_digits(&bytes[0..2]);
    let start_minute = daily_window_two_digits(&bytes[3..5]);
    let end_hour = daily_window_two_digits(&bytes[6..8]);
    let end_minute = daily_window_two_digits(&bytes[9..11]);
    if start_hour > 23 || end_hour > 23 || start_minute > 59 || end_minute > 59 {
        return Err("hermes-maintenance-daily-window-time-invalid".into());
    }
    let start_minute = start_hour * 60 + start_minute;
    let end_minute = end_hour * 60 + end_minute;
    if end_minute <= start_minute {
        return Err("hermes-maintenance-daily-window-reversed".into());
    }
    Ok(())
}

fn daily_window_two_digits(bytes: &[u8]) -> u16 {
    u16::from(bytes[0] - b'0') * 10 + u16::from(bytes[1] - b'0')
}

fn maintenance_safe_url(value: &str) -> bool {
    if value.is_empty() || value.starts_with('-') || value.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || value.contains('?') || value.contains('#') || value.contains('\\') {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if ["token=", "secret=", "password=", "private_key", "access_key"].iter().any(|marker| lower.contains(marker)) {
        return false;
    }
    if let Some(rest) = value.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        return !authority.is_empty() && !authority.contains('@') && rest.contains('/');
    }
    if let Some(rest) = value.strip_prefix("ssh://") {
        let authority = rest.split('/').next().unwrap_or("");
        return !authority.is_empty() && (!authority.contains('@') || authority.strip_prefix("git@").is_some_and(|host| !host.is_empty() && !host.contains('@'))) && rest.contains('/');
    }
    value.strip_prefix("git@").and_then(|rest| rest.split_once(':'))
        .is_some_and(|(host, path)| !host.is_empty() && !host.contains('@') && !path.is_empty())
}


fn json_key_target_allowed(target: &Path) -> Result<(), String> {
    if !target.is_absolute()
        || target
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("json-key-target-path-invalid".into());
    }
    crate::atoms::files::validate_interactable_target(target)?;
    if target == Path::new("/etc/appliance/profile.json")
        || target == Path::new("/etc/appliance/config.factory")
    {
        return Err("json-key-identity-target-refused".into());
    }
    if !matches!(
        crate::atoms::files::classify_target(target),
        crate::atoms::files::TargetClass::Config
    ) {
        return Err("json-key-config-plane-required".into());
    }
    Ok(())
}

fn validate_json_key_args(args: &BTreeMap<String, Value>) -> Result<(), String> {
    let target = args
        .get("target")
        .and_then(Value::as_str)
        .ok_or("json-key-target-required")?;
    json_key_target_allowed(Path::new(target))?;
    if args.get("key").and_then(Value::as_str).is_none() {
        return Err("json-key-key-required".into());
    }
    let name = args
        .get("receipt_name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or("json-key-receipt-name-required")?;
    crate::atoms::files::validate_receipt_name(name)
}
