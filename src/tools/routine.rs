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
        ("files", "managed-files") => crate::bands::managed_files::parse_managed_file_modes(args)
            .map(|_| ())
            .map_err(|defect| LadderValidationError {
                step_id: step_id.into(),
                defect,
            }),
        ("files", "metadata") => validate_files_metadata_args(step_id, args),
        ("files", "json-key-proposal") => crate::interactables::json_key::validate_args(args)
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
            crate::bands::hermes_maintenance::validate_args(args).map_err(|defect| {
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
    pub band: crate::bands::Band,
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
                .map(crate::tools::Placement::band)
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

pub(crate) fn placement_for_step(step: &ValidatedStep) -> Result<crate::bands::Band, String> {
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
        .map(crate::tools::Placement::band)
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
