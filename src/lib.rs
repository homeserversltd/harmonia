// Nested update bands still speak the human format. Give JSON presses one
// stdout owner without redirecting a file descriptor a renewed engine inherits.
macro_rules! println {
    () => { $crate::bands::report_home::legacy_stdout(format_args!("")) };
    ($($arg:tt)+) => { $crate::bands::report_home::legacy_stdout(format_args!($($arg)+)) };
}

mod atoms;
#[path = "tools/backfill-file/index.rs"]
mod backfill_file;
#[path = "tools/build-crate/index.rs"]
pub(crate) mod build_crate;
#[path = "tools/build-venv/index.rs"]
pub(crate) mod build_venv;
#[path = "tools/check-health/index.rs"]
pub(crate) mod check_health;
mod demo_registry;
#[cfg(feature = "test-facade")]
pub mod filesystem;
pub(crate) mod known_good_ledger;
pub(crate) use atoms::attest::hyalos;

#[path = "tools/place-file/index.rs"]
mod place_file;
#[path = "tools/pull-repo/index.rs"]
pub(crate) mod pull_repo;
#[path = "tools/ratchet-aur-package/index.rs"]
pub(crate) mod ratchet_aur_package;
#[path = "tools/remove-file/index.rs"]
mod remove_file;
#[path = "tools/set-clock/index.rs"]
pub(crate) mod set_clock;
#[path = "tools/index.rs"]
pub mod tools;

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const COMPILED_COMPONENT: &str = env!("HARMONIA_COMPONENT");
pub(crate) const SOURCE_ROOT: &str = "/opt/harmonia/source";

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Profile {
    id: String,
    identity: String,
    #[serde(default)]
    dotfile_pool: Option<String>,
    #[serde(default)]
    dotfile_overlay_pools: Option<Vec<String>>,
    #[serde(default)]
    package_authority: Option<PackageAuthority>,
    #[serde(default)]
    modules: Vec<String>,
    /// Raw declarations preserve future additive fields across engine hops.
    #[serde(default)]
    hotfixes: Vec<serde_json::Value>,
    #[serde(skip)]
    syzygy_declaration: Option<SyzygyDeclaration>,
}

impl Profile {
    pub(crate) fn caduceus_module_id(&self) -> Option<&str> {
        self.modules
            .iter()
            .find(|module| module.as_str() == "caduceus")
            .or_else(|| {
                self.modules
                    .iter()
                    .find(|module| module.contains("caduceus"))
            })
            .map(String::as_str)
    }

    pub(crate) fn dns_module_id(&self) -> Option<&str> {
        self.modules
            .iter()
            .find(|module| matches!(module.as_str(), "dns" | "unbound" | "firewall"))
            .map(String::as_str)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct SyzygyDeclaration {
    pub schema: String,
    pub members: Vec<String>,
    pub gui_face: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
struct PackageAuthority {
    os_family: String,
    package_manager: String,
    #[serde(skip)]
    selected_profile_index: Option<PathBuf>,
}

impl PackageAuthority {
    fn backend(&self) -> Result<PackageBackend, String> {
        match (self.os_family.as_str(), self.package_manager.as_str()) {
            ("arch", "pacman") => Ok(PackageBackend::Pacman),
            ("ubuntu", "apt") => Ok(PackageBackend::Apt),
            ("debian", "apt") => Ok(PackageBackend::Apt),
            (os_family, package_manager) => Err(format!(
                "profile-package-authority-unsupported-os_family={os_family}-package_manager={package_manager}"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageBackend {
    Pacman,
    Apt,
}

impl PackageBackend {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pacman => "pacman",
            Self::Apt => "apt",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ManagedFileManifest {
    path: String,
    content: String,
    #[serde(default)]
    mode: Option<u32>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    legacy_transition_note: Option<String>,
}


#[derive(Debug, Clone, Deserialize, Serialize)]
struct TemplateFileManifest {
    source: String,
    target: String,
    #[serde(default)]
    mode: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ModuleManifest {
    id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    install_bin: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    expected_contains: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    remote: Option<String>,
    #[serde(default)]
    lock: Option<String>,
    #[serde(default)]
    source_dir: Option<String>,
    #[serde(default)]
    install_profile: Option<String>,
    #[serde(default)]
    target_dir: Option<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    package_conflict_policy: Option<String>,
    #[serde(default)]
    package_conflict_paths: Vec<String>,
    #[serde(default)]
    expected_files: Vec<String>,
    #[serde(default)]
    binaries: Vec<String>,
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    user_services: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    managed_files: Vec<ManagedFileManifest>,

    #[serde(default)]
    caduceus_commands: Vec<String>,
    #[serde(default)]
    template_files: Vec<TemplateFileManifest>,
    #[serde(default)]
    variables: HashMap<String, String>,
    #[serde(default)]
    optional: bool,
    #[serde(default)]
    optional_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CmdResult {
    ok: bool,
    code: i32,
    stdout: String,
    stderr: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct PinnedArtifactsLock {
    schema: String,
    profile: String,
    artifacts: HashMap<String, PinnedArtifact>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct PinnedArtifact {
    version: String,
    path: String,
    sha256: String,
    #[serde(default = "known_good_policy")]
    policy: String,
    #[serde(default)]
    source: Option<String>,
}

fn known_good_policy() -> String {
    "known-good".to_string()
}

#[derive(Debug, Clone, Serialize)]
struct PinnedArtifactStatus {
    name: String,
    version: String,
    path: String,
    expected_sha256: String,
    actual_sha256: Option<String>,
    exists: bool,
    ok: bool,
    policy: String,
}

#[derive(Debug, Clone)]
struct OperationOutcome {
    ok: bool,
    changed: bool,
    skipped: bool,
    message: String,
    command: Option<CmdResult>,
}

#[path = "bands/index.rs"]
mod bands;

pub(crate) use bands::compare::homeconsole_arcadia_check;
pub(crate) use ratchet_aur_package::pinned_artifacts_command;

pub mod device_profile;
mod interactables;
mod module_dispatch;
mod receipts;
mod ledger;
mod deeds;
mod subscription;

pub(crate) use atoms::attest::convergence_receipts::*;
pub(crate) use atoms::r#do::convergence_lock::*;
pub(crate) use atoms::r#do::transaction::RunContext;
pub(crate) use bands::renew_self::schedule;
pub(crate) use bands::stage_profile::capsule::*;
pub(crate) use bands::stage_profile::groups::*;
pub(crate) use bands::stage_profile::molt::*;
pub(crate) use bands::stage_profile::projection::*;
pub(crate) use bands::{
    run_profile_engine, run_profile_engine_with_preflight, run_profile_engine_with_projection,
};
pub(crate) use device_profile::*;
pub(crate) use interactables::*;
pub(crate) use module_dispatch::*;
pub(crate) use receipts::*;
pub(crate) use subscription::*;
pub(crate) use tools::command::harmonia_root_from_module_root;
pub(crate) use tools::command::{command_capture, command_capture_with_timeout};
pub(crate) use tools::ladder::*;

/// The outer invocation is the sole owner of both optional invocation state
/// values. The run context deliberately does not own or clone the key.
pub struct Invocation(Option<atoms::r#do::InvocationKey>, Option<RunContext>);

impl Invocation {
    pub(crate) fn key(&self) -> Option<&atoms::r#do::InvocationKey> {
        self.0.as_ref()
    }

    pub(crate) fn context(&self) -> Option<&RunContext> {
        self.1.as_ref()
    }
}

mod invocation_face {
    pub(crate) struct Mint(());

    pub(super) fn mint(args: &[String]) -> super::Invocation {
        let applies = args.iter().any(|arg| arg == "--apply")
            || args.first().is_some_and(|arg| {
                matches!(
                    arg.as_str(),
                    "capsule" | "acquire-source" | "install-timer" | "uninstall-timer"
                )
            })
            || matches!(args, [command, action, ..] if matches!(command.as_str(), "interactable" | "config-proposal") && matches!(action.as_str(), "run" | "accept" | "swap"));
        let key = super::atoms::r#do::InvocationKey::from_apply_or_timer(applies, Mint(()));
        let context = key.as_ref().map(|_| super::RunContext {
            run_id: super::run_id_from_stamp(),
            profile: "production".into(),
            face: args.first().cloned().unwrap_or_else(|| "invoke".into()),
            carrier: std::rc::Rc::new(std::cell::RefCell::new(
                crate::atoms::r#do::transaction::RunCarrier::default(),
            )),
        });
        super::Invocation(key, context)
    }
}

pub(crate) const DEBUG_FLAG: &str = "--debug";

fn take_debug_flag(args: &mut Vec<String>) -> hyalos::DebugGuard {
    let count = args.len();
    args.retain(|arg| arg != DEBUG_FLAG);
    hyalos::DebugGuard::enter(args.len() != count)
}

pub fn invoke_with_exit_code(mut args: Vec<String>) -> i32 {
    let _debug = take_debug_flag(&mut args);
    if let Some(code) = crate::atoms::ask::update_check::invoke_check(&args) {
        return code;
    }

    match invoke_command(args) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("harmonia_error={err}");
            1
        }
    }
}

pub fn invoke(mut args: Vec<String>) -> Result<(), String> {
    let _debug = take_debug_flag(&mut args);
    if let Some(code) = crate::atoms::ask::update_check::invoke_check(&args) {
        return if matches!(code, 0 | 7) { Ok(()) } else { Err("update-check-failed".into()) };
    }
    invoke_command(args)
}

#[derive(Default)]
struct CliRunReceiptOptions<'a> {
    json: bool,
    intent_id: Option<&'a str>,
    error: Option<&'static str>,
}

impl<'a> CliRunReceiptOptions<'a> {
    fn from_args(args: &'a [String]) -> Self {
        let mut options = Self::default();
        let Some((command, tail)) = args.split_first() else {
            return options;
        };
        let allow_json = matches!(command.as_str(), "update" | "update-module");
        if !allow_json && !matches!(command.as_str(), "run-profile" | "homeconsole-update") {
            return options;
        }
        let mut args = tail.iter().map(String::as_str).peekable();
        while let Some(arg) = args.next() {
            match arg {
                "--receipt-dir" if command == "update-module" => {
                    args.next_if(|value| !value.is_empty() && !value.starts_with('-'));
                }
                "--receipt-dir" => {
                    args.next();
                }
                "--module" if command == "update-module" => {
                    args.next_if(|value| !value.is_empty() && !value.starts_with('-'));
                }
                "--json" if allow_json => {
                    if std::mem::replace(&mut options.json, true) {
                        options.error.get_or_insert("duplicate --json");
                    }
                }
                "--intent-id" => {
                    match args.next_if(|value| !value.is_empty() && !value.starts_with('-')) {
                        Some(value) if options.intent_id.is_none() => options.intent_id = Some(value),
                        Some(_) => {
                            options.error.get_or_insert("duplicate --intent-id");
                        }
                        None => {
                            options.error.get_or_insert("--intent-id requires <id>");
                        }
                    }
                }
                _ => {}
            }
        }
        options
    }
}

fn invoke_command(args: Vec<String>) -> Result<(), String> {
    // Each actual consumer loads its seat lazily. Quiet commands ask no doors.
    let invocation = invocation_face::mint(&args);
    let options = CliRunReceiptOptions::from_args(&args);
    if !options.json && options.intent_id.is_none() {
        return match options.error {
            Some(error) => Err(error.into()),
            None => run(args, invocation),
        };
    }

    let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(|| match args[0].as_str() {
        "update" => PathBuf::from("/var/lib/harmonia/receipts/update-latest"),
        "update-module" => PathBuf::from("/var/lib/harmonia/receipts/update-module-latest"),
        "homeconsole-update" => homeconsole_update_receipt_latest(),
        _ => PathBuf::from("target/harmonia-run-profile"),
    });
    let run_id = invocation
        .context()
        .map(|context| context.run_id.clone())
        .unwrap_or_else(run_id_from_stamp);
    let _run_id = RunIdGuard::enter(&run_id);
    let _intent_id = IntentIdGuard::enter(options.intent_id);
    let _json_stdout = JsonRunStdoutGuard::enter(options.json);
    let apply = if args[0] == "update" {
        update_apply_requested(&args, &invocation)
    } else {
        invocation.key().is_some()
    };
    let result = match options.error {
        Some(error) => Err(error.into()),
        None => run(args, invocation),
    };
    bands::report_home::finish_cli_run_receipt(&receipt_dir, apply, result)
}

/// Validate a member-scoped update target without touching the filesystem.
/// The appliance-facing default remains rooted at `/`; callers that operate
/// in an isolated filesystem may provide an explicit absolute root.
#[cfg(feature = "test-facade")]
pub fn validate_update_target(
    path: &Path,
    member: &str,
    root: Option<&Path>,
) -> Result<(), String> {
    match root {
        Some(root) => atoms::r#do::transaction::validate_exact_root_at(path, member, root),
        None => atoms::r#do::transaction::validate_exact_root(path, member),
    }
}

fn xenia_command(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("plan") => {
            let register =
                value_arg(args, "--register").ok_or("xenia plan requires --register <path>")?;
            let schema_base = value_arg_string(args, "--schema-base");
            std::env::set_var("HARMONIA_XENIA_REGISTER", &register);
            if let Some(base) = schema_base {
                crate::bands::xenia::set_debug_schema_base(&base)?;
            }
            let manifest = load_ladder_manifest(
                &Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("profiles/homeserver/modules/xenia/manifest.json"),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&manifest)
                    .map_err(|e| format!("xenia-plan-serialize-failed: {e}"))?
            );
            Ok(())
        }
        _ => Err("xenia requires plan".into()),
    }
}

fn update_apply_requested(args: &[String], invocation: &Invocation) -> bool {
    invocation.key().is_some()
        && device_profile::parse_update_mode(&args[1..], invocation.key())
            .is_ok_and(|mode| mode.is_software_apply())
}

fn write_cli_run_refusal(
    receipt_dir: &Path,
    fallback_stem: &str,
    apply: bool,
    profile_id: Option<&str>,
    reason: &str,
) -> Result<(), String> {
    let receipt = json!({
        "schema": "harmonia.run_profile.v1", "ok": false, "changed": false,
        "mutation": apply, "mode": "refused", "profile_id": profile_id,
        "identity": serde_json::Value::Null,
        "identity_source": device_profile::run_identity_source(),
        "first_missing_signal": reason,
    });
    device_profile::persist_fixed_refusal(
        receipt_dir,
        fallback_stem,
        &receipt,
        reason,
        "run-refusal-receipt-failed",
    )
}

fn touch_command(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("check") {
        return Err("touch requires check <path> [--profile <id>] [--root <dir>]".into());
    }
    let mut root = None;
    let mut profile = None;
    let mut path = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--root" | "--profile" => {
                let value = args.get(index + 1).ok_or("touch check option requires a value")?;
                if args[index] == "--root" {
                    if root.replace(PathBuf::from(value)).is_some() { return Err("touch check duplicate --root".into()); }
                } else if profile.replace(value.clone()).is_some() {
                    return Err("touch check duplicate --profile".into());
                }
                index += 2;
            }
            option if option.starts_with('-') => return Err(format!("touch check unknown option: {option}")),
            value => {
                if path.replace(value.to_owned()).is_some() { return Err("touch check requires one path".into()); }
                index += 1;
            }
        }
    }
    let path = path.ok_or("touch check requires a path")?;
    let profile = match profile {
        Some(value) => value,
        None => device_profile::certificate_profile()?,
    };
    let root = root.unwrap_or_else(crate::bands::renew_self::engine_source_root);
    let declaration = crate::atoms::touch::load(&root, &profile);
    println!("{}", crate::atoms::touch::check(&declaration, &path));
    Ok(())
}

fn rollback_dismiss_command(args: &[String]) -> Result<(), String> {
    let mut run_id = None;
    let mut json_requested = false;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "--run-id" if run_id.is_none() => {
                run_id = Some(
                    args.next()
                        .filter(|value| !value.is_empty() && !value.starts_with('-'))
                        .ok_or("rollback-dismiss requires --run-id <id>")?,
                );
            }
            "--json" if !json_requested => json_requested = true,
            "--run-id" | "--json" => return Err(format!("rollback-dismiss duplicate flag: {arg}")),
            _ => return Err(format!("rollback-dismiss unexpected argument: {arg}")),
        }
    }
    let run_id = run_id.ok_or("rollback-dismiss requires --run-id <id>")?;
    let profile_id = crate::device_profile::resolve_certificate_profile()
        .map(|(profile, _)| profile.id)
        .unwrap_or_else(|_| "rollback-dismiss".to_owned());
    let count = crate::atoms::r#do::ritual::dismiss_dead_shadow(run_id, &profile_id)?;
    if json_requested {
        println!(
            "{}",
            json!({
                "ok": true,
                "run_id": run_id,
                "dismissed": true,
                "removed_shadows": count,
                "firstMissingSignal": "none",
            })
        );
    } else {
        println!("ok=true\nrun_id={run_id}\ndismissed=true\nremoved_shadows={count}");
    }
    Ok(())
}

pub(crate) fn run(args: Vec<String>, invocation: Invocation) -> Result<(), String> {
    // Read routes share one invocation-local boundary, including their helpers.
    // Mixed command families are classified by their subcommand instead.
    let read_only = match args.first().map(String::as_str) {
        Some("explain" | "toolbelt" | "list-tools" | "validate-ladder" | "inspect-profile"
            | "plan-run" | "resolve-source" | "beam" | "xenia" | "subscription"
            | "homeconsole-arcadia-check" | "ledger") => true,
        Some("touch") => matches!(args.get(1).map(String::as_str), Some("check")),
        Some("interactable" | "config-proposal") =>
            matches!(args.get(1).map(String::as_str), Some("list" | "inspect")),
        Some("capsule") => args.get(1).is_some_and(|arg| arg == "verify"),
        Some("run-profile") => !args.iter().any(|arg| arg == "--apply"),
        Some("ruyi") => matches!(args.get(1).map(String::as_str), None | Some("show")),
        Some("demo") => matches!(args.get(1).map(String::as_str), None | Some("list")),
        Some("pinned-artifacts") => args.get(1).is_some_and(|arg| arg == "check"),
        _ => false,
    };
    let _read_forwarding = hyalos::ReadGuard::enter(read_only);
    let _read_deeds = deeds::ObservationGuard::enter(read_only);
    let run_id = crate::receipts::run_id_from_stamp();
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&run_id);
    let _receipt_scope = receipt_dir_arg(&args).map(|path| crate::receipts::ReceiptScopeGuard::enter(&path));
    match args.first().map(String::as_str) {
        Some("touch") => touch_command(&args[1..]),
        Some("ledger") => ledger::command(&args[1..]),
        Some("rollback-dismiss") => rollback_dismiss_command(&args[1..]),
        Some("interactable") | Some("config-proposal") => {
            interactable_command(&args[1..], Some(&invocation))
        }
        Some("install-timer") => bands::renew_self::schedule::install_timer(
            &args[1..],
            invocation
                .key()
                .ok_or_else(|| "schedule-invocation-key-missing".to_string())?,
        ),
        Some("uninstall-timer") => bands::renew_self::schedule::uninstall_timer(
            &args[1..],
            invocation
                .key()
                .ok_or_else(|| "schedule-invocation-key-missing".to_string())?,
        ),
        Some("renew-self") => renew_self_command(&args[1..], &invocation),
        Some("update") => {
            device_profile::validate_update_dispatch(&args[1..], invocation.key())?;
            let apply = update_apply_requested(&args, &invocation);
            if env::var("HARMONIA_TOOLCHAIN_RATCHET_HANDOFF").ok().as_deref() != Some("1") {
                schedule::reconcile_update_timer(apply, invocation.key())?;
            }
            update_from_certificate(&args[1..], invocation)
        }
        Some("demo") => demo_command(&args[1..], invocation),
        Some("beam") => beam_command(&args[1..]),
        Some("ruyi") => ruyi_command(&args[1..]),
        Some("xenia") => xenia_command(&args[1..]),
        Some("explain") => explain(),
        Some("toolbelt") | Some("list-tools") => toolbelt(),
        Some("validate-ladder") => {
            let path = args
                .get(1)
                .ok_or("validate-ladder requires <manifest.json>")?;
            let selected_profile_index = value_arg(&args, "--profile-index");
            let manifest = load_ladder_manifest_with_context(
                Path::new(path),
                args.iter().any(|arg| arg == "--require-categories"),
                selected_profile_index.as_deref(),
            )?;
            match validate_ladder(&manifest) {
                Ok(steps) => {
                    println!("schema=harmonia.ladder.validate.v1");
                    println!("ok=true");
                    println!("module_id={}", manifest.id);
                    println!("version={}", manifest.version);
                    println!("step_count={}", steps.len());
                    println!("first_missing_signal=none");
                    Ok(())
                }
                Err(err) => {
                    println!("schema=harmonia.ladder.validate.v1");
                    println!("ok=false");
                    println!("module_id={}", manifest.id);
                    println!("version={}", manifest.version);
                    println!("first_missing_signal={}", err.first_missing_signal());
                    Err(format!("module-invalid {}", err.first_missing_signal()))
                }
            }
        }
        Some("resolve-source") => {
            let component = args.get(1).ok_or(
                "resolve-source requires <component> and exactly one source class: --certificate <profile-path> [--config <config-path>] or --entry-file <path> --entry-id <id>",
            )?;
            let profile_path = value_arg(&args, "--certificate");
            let config = value_arg(&args, "--config")
                .unwrap_or_else(crate::bands::pull_source::appliance_config_path);
            let entry_file = value_arg(&args, "--entry-file");
            let owning_module = value_arg(&args, "--owner-module")
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_else(|| "engine-plane".to_string());
            let step_id = value_arg(&args, "--step-id")
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_else(|| "source-resolution".to_string());
            let schema_base = value_arg_string(&args, "--schema-base");
            let forge_base = value_arg_string(&args, "--forge-base").unwrap_or_else(|| {
                crate::atoms::ask::fetch_artifact::DEFAULT_FORGE_API_ROOT.to_string()
            });
            let artifact_name =
                value_arg_string(&args, "--artifact-name").unwrap_or_else(|| component.to_string());
            let profile = value_arg_string(&args, "--profile");
            let receipt = match (profile_path.as_deref(), entry_file.as_deref()) {
                (Some(path), None) => crate::bands::pull_source::resolve_source_json(
                    crate::bands::pull_source::SourceAuthority::ApplianceConfig {
                        config_path: &config,
                        profile_path: path,
                    },
                    component,
                    &owning_module,
                    &step_id,
                    schema_base.as_deref(),
                    None,
                ),
                (None, Some(path)) => {
                    let entry_id = value_arg_string(&args, "--entry-id")
                        .ok_or("resolve-source --entry-file requires --entry-id <id>")?;
                    let entry: serde_json::Value =
                        serde_json::from_slice(&std::fs::read(path).map_err(|error| {
                            format!("xenia-entry-read-failed {}: {error}", path.display())
                        })?)
                        .map_err(|error| format!("xenia-entry-malformed: {error}"))?;
                    crate::bands::pull_source::resolve_source_json(
                        crate::bands::pull_source::SourceAuthority::XeniaEntry {
                            entry_id: &entry_id,
                            entry: &entry,
                        },
                        component,
                        &owning_module,
                        &step_id,
                        schema_base.as_deref(),
                        Some(crate::bands::pull_source::XeniaReleaseProbe {
                            forge_base: &forge_base,
                            artifact_name: &artifact_name,
                            profile: profile.as_deref(),
                        }),
                    )
                }
                _ => return Err(
                    "resolve-source requires exactly one source class: --certificate or --entry-file"
                        .into(),
                ),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&receipt)
                    .map_err(|err| format!("source-receipt-serialize-failed: {err}"))?
            );
            if receipt["ok"] == false {
                return Err(receipt["blocker"]
                    .as_str()
                    .unwrap_or("source-resolution-failed")
                    .to_string());
            }
            Ok(())
        }
        Some("acquire-source") => {
            let component = args.get(1).ok_or(
                "acquire-source requires <component> and exactly one source class: --certificate <profile-path> [--config <config-path>] or --entry-file <path> --entry-id <id>",
            )?;
            let profile_path = value_arg(&args, "--certificate");
            let config = value_arg(&args, "--config")
                .unwrap_or_else(crate::bands::pull_source::appliance_config_path);
            let entry_file = value_arg(&args, "--entry-file");
            let schema_base = value_arg_string(&args, "--schema-base");
            match (profile_path.as_deref(), entry_file.as_deref()) {
                (Some(profile_path), None) => {
                    let destination = match value_arg(&args, "--destination") {
                        Some(destination) => destination,
                        None => {
                            let error = "acquire-source --certificate requires --destination <path>";
                            attest_acquire_source_pre_outcome_failure(&args, component, error)?;
                            return Err(error.into());
                        }
                    };
                    let mut resolution = crate::bands::pull_source::resolve_source(
                        crate::bands::pull_source::SourceAuthority::ApplianceConfig {
                            config_path: &config,
                            profile_path,
                        },
                        component,
                        "engine-plane",
                        "source-acquisition",
                        schema_base.as_deref(),
                        None,
                    );
                    if let Some(ref blocker) = resolution.blocker {
                        let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(|| PathBuf::from("target/harmonia-receipts"));
                        let receipt_name = acquire_source_receipt_name(component);
                        let source = crate::atoms::git_artifact::SourceReceipt { attempts: Vec::new(), served_index: None, resolved_commit: None, promotion: format!("source-resolution-failed: {blocker}") };
                        let command = crate::bands::pull_source::source_outcome_command(&crate::atoms::git_artifact::SourceOutcome { ok: false, changed: false, receipt: source.clone() });
                        crate::atoms::attest::prepare_receipt_parent(&receipt_dir).map_err(|error| format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed=false; {error}"))?;
                        crate::atoms::attest::pull_repo::write_receipts_with_truth(&receipt_dir, &receipt_name, &source, &command, false, false).map_err(|error| format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed=false; {error}"))?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&resolution)
                                .map_err(|err| format!("source-receipt-serialize-failed: {err}"))?
                        );
                        return Err(blocker.clone());
                    }
                    let Some(plan) = resolution.resolution.clone() else {
                        let blocker = "source-acquisition-plan-missing";
                        resolution.ok = false; resolution.blocker = Some(blocker.into());
                        resolution.revalidate();
                        let dir = receipt_dir_arg(&args).unwrap_or_else(|| PathBuf::from("target/harmonia-receipts"));
                        let name = acquire_source_receipt_name(component);
                        let source = crate::atoms::git_artifact::SourceReceipt { attempts: Vec::new(), served_index: None, resolved_commit: None, promotion: blocker.into() };
                        let command = crate::bands::pull_source::source_outcome_command(&crate::atoms::git_artifact::SourceOutcome { ok: false, changed: false, receipt: source.clone() });
                        crate::atoms::attest::prepare_receipt_parent(&dir).map_err(|error| format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed=false; {error}"))?;
                        crate::atoms::attest::pull_repo::write_receipts_with_truth(&dir, &name, &source, &command, false, false).map_err(|error| format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed=false; {error}"))?;
                        println!("{}", serde_json::to_string_pretty(&resolution).map_err(|err| format!("source-receipt-serialize-failed: {err}"))?);
                        return Err(blocker.into());
                    };
                    let expected_commit = value_arg_string(&args, "--expected-commit");
                    let acquisition = crate::bands::pull_source::bridge_acquisition_plan(
                        &plan,
                        destination,
                        expected_commit,
                    );
                    let outcome =
                        crate::atoms::r#do::pull_repo::source_orchestration::acquire_source(&acquisition, invocation.key());
                    resolution.network_access = true;
                    resolution.ok = outcome.ok;
                    if !outcome.ok {
                        resolution.blocker = Some("source-acquisition-failed".to_string());
                    }
                    resolution.resolved_revision = outcome.receipt.resolved_commit.clone();
                    resolution.digest = None;
                    if outcome.ok && resolution.resolved_revision.is_none() {
                        resolution.ok = false;
                        resolution.blocker =
                            Some("acquisition-resolved-commit-unavailable".to_string());
                    }
                    resolution.revalidate();
                    let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(|| PathBuf::from("target/harmonia-receipts"));
                    let receipt_name = acquire_source_receipt_name(component);
                    let command_receipt = crate::bands::pull_source::source_outcome_command(&outcome);
                    crate::atoms::attest::prepare_receipt_parent(&receipt_dir).map_err(|error| format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed={}; {error}", outcome.changed))?;
                    crate::atoms::attest::pull_repo::write_receipts_with_truth(&receipt_dir, &receipt_name, &outcome.receipt, &command_receipt, outcome.ok, outcome.changed).map_err(|error| format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed={}; {error}", outcome.changed))?;
                    let resolution_ok = resolution.ok;
                    let resolution_blocker = resolution.blocker.clone();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "schema": "harmonia.engine.source_acquisition.v1",
                            "ok": resolution_ok,
                            "changed": outcome.changed,
                            "component": component,
                            "requested_ref": plan.requested_ref,
                            "source_resolution": resolution,
                            "attempts": outcome.receipt.attempts.iter().map(|attempt| json!({
                                "index": attempt.index,
                                "kind": format!("{:?}", attempt.kind).to_ascii_lowercase(),
                                "locator": attempt.locator,
                                "credential_selector": attempt.credential_selector,
                                "credential_scope_applied": false,
                                "disposition": attempt.disposition,
                                "resolved_commit": attempt.resolved_commit,
                                "external_freshness": attempt.external_freshness,
                                "detail": attempt.detail,
                            })).collect::<Vec<_>>(),
                            "served_index": outcome.receipt.served_index,
                            "resolved_commit": outcome.receipt.resolved_commit,
                            "promotion": outcome.receipt.promotion,
                        }))
                        .map_err(|err| format!(
                            "source-acquisition-receipt-serialize-failed: {err}"
                        ))?
                    );
                    if !resolution_ok {
                        return Err(resolution_blocker
                            .unwrap_or_else(|| "source-acquisition-failed".to_string()));
                    }
                    Ok(())
                }
                (None, Some(entry_file)) => {
                    let entry_id = match value_arg_string(&args, "--entry-id") {
                        Some(entry_id) => entry_id,
                        None => {
                            let error = "acquire-source --entry-file requires --entry-id <id>";
                            attest_acquire_source_pre_outcome_failure(&args, component, error)?;
                            return Err(error.into());
                        }
                    };
                    let entry_bytes = match std::fs::read(entry_file) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            let message = format!("xenia-entry-read-failed {}: {error}", entry_file.display());
                            attest_acquire_source_pre_outcome_failure(&args, component, &message)?;
                            return Err(message);
                        }
                    };
                    let entry: serde_json::Value = match serde_json::from_slice(&entry_bytes) {
                        Ok(entry) => entry,
                        Err(error) => {
                            let message = format!("xenia-entry-malformed: {error}");
                            attest_acquire_source_pre_outcome_failure(&args, component, &message)?;
                            return Err(message);
                        }
                    };
                    let forge_base = value_arg_string(&args, "--forge-base").unwrap_or_else(|| {
                        crate::atoms::ask::fetch_artifact::DEFAULT_FORGE_API_ROOT.to_string()
                    });
                    let artifact_name = value_arg_string(&args, "--artifact-name")
                        .unwrap_or_else(|| component.to_string());
                    let profile = value_arg_string(&args, "--profile");
                    let receipt = crate::bands::pull_source::resolve_source(
                        crate::bands::pull_source::SourceAuthority::XeniaEntry {
                            entry_id: &entry_id,
                            entry: &entry,
                        },
                        component,
                        "engine-plane",
                        "source-acquisition",
                        schema_base.as_deref(),
                        Some(crate::bands::pull_source::XeniaReleaseProbe {
                            forge_base: &forge_base,
                            artifact_name: &artifact_name,
                            profile: profile.as_deref(),
                        }),
                    );
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&receipt)
                            .map_err(|err| format!("source-receipt-serialize-failed: {err}"))?
                    );
                    if let Some(blocker) = receipt.blocker {
                        attest_acquire_source_pre_outcome_failure(&args, component, &blocker)?;
                        return Err(blocker);
                    }
                    // Entry-file mode resolves the Xenia declaration only. It does not
                    // acquire or install a source, so no pull-repo success is attested.
                    Ok(())
                }
                _ => {
                    let error = "acquire-source requires exactly one source class: --certificate or --entry-file";
                    attest_acquire_source_pre_outcome_failure(&args, component, error)?;
                    Err(error.into())
                }
            }
        }
        Some("inspect-profile") => {
            let path = args
                .get(1)
                .ok_or("inspect-profile requires <profile-index-json>")?;
            let profile_path = Path::new(path);
            let profile = load_profile(profile_path).map_err(|e| e.to_string())?;
            let module_root = default_module_root(profile_path);
            let projection = load_profile_projection(
                &profile, &module_root, &std::collections::BTreeSet::new(),
            )?;
            if let Some((id, error)) = projection.errors.iter().next() {
                return Err(format!("module-unresolved id={id} {error}"));
            }
            let module_seats = profile
                .modules
                .iter()
                .map(|module_id| {
                    let module_dir =
                        crate::bands::stage_profile::resolve_module_dir(&module_root, module_id)?;
                    if !lawful_module_manifest_exists(&module_dir) {
                        return Err(format!(
                            "module-missing id={} local_root={} shared_root={}",
                            module_id,
                            module_root.display(),
                            crate::bands::stage_profile::shared_module_root(&module_root)
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "none".to_string())
                        ));
                    }
                    let seat = if projection.authority_excluded.contains(module_id) {
                        "authority-excluded"
                    } else if crate::bands::stage_profile::module_uses_shared_seat(
                        &module_root,
                        &module_dir,
                    ) {
                        "shared"
                    } else {
                        "profile"
                    };
                    Ok(format!("{module_id}:{seat}"))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let extension = crate::bands::stage_profile::profile_extends(&module_root)?;
            let excluded_module_ids =
                crate::bands::stage_profile::profile_excludes(&module_root)?;
            let plan = projection.derive_standing_update_plan(&profile, &module_root)?;
            let module_is_member = |member: &str, module_id: &str| {
                plan.member_modules
                    .get(member)
                    .is_some_and(|modules| modules.iter().any(|id| id.as_str() == module_id))
            };
            let pinned_module_membership = profile
                .modules
                .iter()
                .map(|module_id| {
                    let classification = if module_is_member("caduceus", module_id) {
                        "caduceus"
                    } else if module_is_member("sbin", module_id) {
                        "sbin"
                    } else if module_is_member("sudoers", module_id) {
                        "sudoers"
                    } else if module_is_member("keyman", module_id) {
                        "keyman"
                    } else if plan
                        .gui_member
                        .as_deref()
                        .is_some_and(|member| module_is_member(member, module_id))
                    {
                        "gui-face"
                    } else {
                        "unpinned"
                    };
                    format!("{module_id}:{classification}")
                })
                .collect::<Vec<_>>();
            println!("schema=harmonia.profile.inspect.v1");
            println!("ok=true");
            println!("profile_id={}", profile.id);
            println!("identity={}", profile.identity);
            println!("module_count={}", profile.modules.len());
            if let Some(base_id) = extension.as_deref() {
                println!("extends={base_id}");
                println!("base_profile_id={base_id}");
                println!("union_module_count={}", profile.modules.len());
            }
            if let Some(module_ids) = excluded_module_ids.as_ref() {
                println!("excluded_module_ids={}", module_ids.join(","));
            }
            if let Some(authority) = &profile.package_authority {
                println!("package_authority={}/{}", authority.os_family, authority.package_manager);
            }
            println!("modules={}", profile.modules.join(","));
            println!("module_seats={}", module_seats.join(","));
            println!("module_status={}", profile.modules.iter().map(|id| {
                let status = if projection.authority_excluded.contains(id) {
                    "authority-excluded"
                } else {
                    "resolved"
                };
                format!("{id}:{status}")
            }).collect::<Vec<_>>().join(","));
            println!(
                "pinned_module_membership={}",
                pinned_module_membership.join(",")
            );
            let safe_modules = crate::bands::stage_profile::groups::read_device_module_policy()
                .map(|policy| policy.safe_modules).unwrap_or_default();
            let census = profile.modules.iter()
                .filter(|id| !projection.outside_set(id, true) && projection.modules.contains_key(*id))
                .map(|id| {
                    let targets = plan.targets.iter().filter(|target| &target.module == id && safe_modules.contains(id)).count();
                    let services = plan.services.iter().filter(|service| &service.module == id && safe_modules.contains(id)).count();
                    format!("{id}:{targets}/{services}")
                }).collect::<Vec<_>>();
            println!("census={}", census.join(","));
            Ok(())
        }
        Some("plan-run") => {
            let path = args
                .get(1)
                .ok_or("plan-run requires <profile-index-json>")?;
            let receipt_dir =
                receipt_dir_arg(&args).unwrap_or_else(|| PathBuf::from("target/harmonia-receipts"));
            let profile_path = Path::new(path);
            let profile = load_profile(profile_path).map_err(|e| e.to_string())?;
            let module_root = default_module_root(profile_path);
            let profile_requires_categories = std::fs::read_to_string(path)
                .ok()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                .and_then(|value| {
                    value
                        .get("categories_required")
                        .and_then(serde_json::Value::as_bool)
                })
                .unwrap_or(false);
            validate_profile_managed_file_categories(
                &profile,
                &module_root,
                profile_requires_categories || args.iter().any(|arg| arg == "--require-categories"),
            )?;
            let observe = UpdateMode::Observe;
            crate::bands::stage_profile::reconcile_legacy_module_seats(
                &profile,
                &module_root,
                &receipt_dir,
                &observe,
            )?;
            write_plan_receipts(&profile, &module_root, &receipt_dir).map_err(|e| e.to_string())?;
            println!("schema=harmonia.plan_run.v1");
            println!("ok=true");
            println!("profile_id={}", profile.id);
            println!("receipt_dir={}", receipt_dir.display());
            println!("mutation=false");
            Ok(())
        }
        Some("run-profile") => {
            let receipt_dir = receipt_dir_arg(&args)
                .unwrap_or_else(|| PathBuf::from("target/harmonia-run-profile"));
            let apply = args.iter().any(|arg| arg == "--apply");
            let Some(path) = args.get(1) else {
                let reason = "run-profile requires <profile-index-json>";
                write_cli_run_refusal(&receipt_dir, "run-profile", apply, None, reason)?;
                return Err(reason.into());
            };
            let module_root = default_module_root(Path::new(path));
            let profile = match load_profile(Path::new(path)) {
                Ok(profile) => profile,
                Err(error) => {
                    let reason = error.to_string();
                    write_cli_run_refusal(
                        &receipt_dir,
                        "run-profile",
                        apply,
                        None,
                        &reason,
                    )?;
                    return Err(reason);
                }
            };
            let fallback_stem = match profile.id.as_str() {
                "hometv" => "hometv-update",
                "homeconsole" => "homeconsole-update",
                "homeserver" => "homeserver-update",
                _ => "run-profile",
            };
            let mode = UpdateMode::from_apply_flag_with_invocation(
                apply,
                invocation.key(),
            );
            let profile_requires_categories = std::fs::read_to_string(path)
                .ok()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                .and_then(|value| {
                    value
                        .get("categories_required")
                        .and_then(serde_json::Value::as_bool)
                })
                .unwrap_or(false);
            let require_categories =
                args.iter().any(|arg| arg == "--require-categories") || profile_requires_categories;
            if let Err(reason) =
                validate_profile_managed_file_categories(&profile, &module_root, require_categories)
            {
                write_cli_run_refusal(
                    &receipt_dir,
                    fallback_stem,
                    mode.is_software_apply(),
                    Some(&profile.id),
                    &reason,
                )?;
                return Err(reason);
            }
            let _proposal_observation = crate::receipts::ProposalObservationGuard::enter();
            let run_rolling: fn(&Profile, &Path, &Path, UpdateMode<'_>) -> Result<(), String> =
                if profile.id == "homeserver" && profile.identity == "homeserver" {
                    homeserver_update
                } else if profile.id == "homeconsole" && profile.identity == "homeconsole" {
                    homeconsole_update
                } else if is_hometv_update_profile(&profile) {
                    hometv_update
                } else {
                    return run_profile_engine(&profile, &module_root, &receipt_dir, mode);
                };
            crate::interactables::reconcile_for_profile_run(&profile);
            run_rolling(&profile, &module_root, &receipt_dir, mode)
        }
        Some("capsule") => {
            let action = args
                .get(1)
                .ok_or("capsule requires <pack|verify|install>")?;
            match action.as_str() {
                "pack" => {
                    let profile_id = args.get(2).ok_or("capsule pack requires <profile-id>")?;
                    let output_dir =
                        value_arg(&args, "--out").ok_or("capsule pack requires --out <dir>")?;
                    let harmonia_root = value_arg(&args, "--harmonia-root")
                        .unwrap_or_else(|| PathBuf::from(SOURCE_ROOT));
                    capsule_pack_with_invocation(
                        profile_id,
                        &output_dir,
                        &harmonia_root,
                        invocation
                            .key()
                            .ok_or_else(|| "capsule-pack-invocation-key-missing".to_string())?,
                    )
                }
                "verify" => {
                    let capsule_dir = args.get(2).ok_or("capsule verify requires <dir>")?;
                    capsule_verify(Path::new(capsule_dir)).map(|_| ())
                }
                "install" => {
                    let capsule_dir = args.get(2).ok_or("capsule install requires <dir>")?;
                    let apply = args.iter().any(|arg| arg == "--apply");
                    let config_dir = value_arg(&args, "--config-dir")
                        .unwrap_or_else(|| PathBuf::from("/etc/harmonia"));
                    capsule_install_with_invocation(
                        Path::new(capsule_dir),
                        &config_dir,
                        apply,
                        invocation.key(),
                    )
                }
                other => Err(format!("capsule-action-unsupported-{other}")),
            }
        }
        Some("subscription") => {
            let action = args.get(1).ok_or("subscription requires <show>")?;
            match action.as_str() {
                "show" => subscription_show(&subscription_path()),
                other => Err(format!("subscription-action-unsupported-{other}")),
            }
        }
        Some("molt") => {
            let profile_id = args.get(1).ok_or("molt requires <profile-id>")?;
            let output_dir = value_arg(&args, "--out").ok_or("molt requires --out <path>")?;
            let harmonia_root =
                value_arg(&args, "--harmonia-root").unwrap_or_else(|| PathBuf::from(SOURCE_ROOT));
            let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(|| output_dir.join("receipts"));
            let mode = MoltMode::parse(value_arg_string(&args, "--mode"))?;
            molt(&harmonia_root, profile_id, &output_dir, &receipt_dir, mode)
        }
        Some("pinned-artifacts") => {
            let action = args
                .get(1)
                .ok_or("pinned-artifacts requires <check|nudge|bless>")?;
            let path = args
                .get(2)
                .ok_or("pinned-artifacts requires <profile-index-json>")?;
            let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
            let receipt_dir = receipt_dir_arg(&args)
                .unwrap_or_else(|| PathBuf::from("target/harmonia-pinned-artifacts"));
            let lock_path =
                value_arg(&args, "--lock").unwrap_or_else(|| default_pinned_lock_path(&profile));
            pinned_artifacts_command(action, &profile, &lock_path, &receipt_dir, &args)
        }
        Some("homeserver-update") => {
            let path = args
                .get(1)
                .ok_or("homeserver-update requires <profile-index-json>")?;
            let receipt_dir =
                receipt_dir_arg(&args).unwrap_or_else(homeserver_update_receipt_latest);
            let mode = UpdateMode::from_apply_flag_with_invocation(
                args.iter().any(|arg| arg == "--apply"),
                invocation.key(),
            );
            verify_asserted_profile("homeserver")?;
            let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
            let module_root = default_module_root(Path::new(path));
            crate::interactables::homeserver_clock_utc::reconcile_for_update(&profile);
            crate::interactables::household_zone::reconcile_for_update(&profile);
            homeserver_update(&profile, &module_root, &receipt_dir, mode)
        }
        Some("homeconsole-update") => {
            let path = args
                .get(1)
                .ok_or("homeconsole-update requires <profile-index-json>")?;
            let receipt_dir =
                receipt_dir_arg(&args).unwrap_or_else(homeconsole_update_receipt_latest);
            let mode = UpdateMode::from_apply_flag_with_invocation(
                args.iter().any(|arg| arg == "--apply"),
                invocation.key(),
            );
            verify_asserted_profile("homeconsole")?;
            let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
            let module_root = default_module_root(Path::new(path));
            crate::interactables::household_zone::reconcile_for_update(&profile);
            homeconsole_update(&profile, &module_root, &receipt_dir, mode)
        }
        Some("tv-update" | "hometv-update") => {
            if args.get(1).is_some_and(|arg| arg == "--help") {
                println!("usage: harmonia hometv-update <profiles/hometv/index.json> [--apply] [--receipt-dir <path>]");
                return Ok(());
            }
            let path = args
                .get(1)
                .ok_or("hometv-update requires <profile-index-json>")?;
            let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(hometv_update_receipt_latest);
            let mode = UpdateMode::from_apply_flag_with_invocation(
                args.iter().any(|arg| arg == "--apply"),
                invocation.key(),
            );
            verify_asserted_profile("hometv")?;
            let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
            let module_root = default_module_root(Path::new(path));
            crate::interactables::household_zone::reconcile_for_update(&profile);
            hometv_update(&profile, &module_root, &receipt_dir, mode)
        }
        Some("update-module") => update_module_command(&args, invocation.key()),
        Some("homeconsole-local-ai-update") => {
            let path = args
                .get(1)
                .ok_or("homeconsole-local-ai-update requires <profile-index-json>")?;
            let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(|| {
                PathBuf::from("/var/lib/harmonia/receipts/local-ai-runtime-latest")
            });
            let mode = UpdateMode::from_apply_flag_with_invocation(
                args.iter().any(|arg| arg == "--apply"),
                invocation.key(),
            );
            let apply = mode.is_software_apply();
            let module_root = default_module_root(Path::new(path));
            let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
            if profile.id != "homeconsole" || profile.identity != "homeconsole" {
                return Err(format!(
                    "homeconsole-local-ai-update requires homeconsole/homeconsole profile, got {}/{}",
                    profile.id, profile.identity
                ));
            }
            let module = load_module(&module_root.join("local-ai-runtime").join("sidecar.json"))?;
            let harmonia_root = harmonia_root_from_module_root(&module_root);
            let run_started = std::time::Instant::now();
            let execution = execute_profile_module(
                &module,
                &module_root,
                &receipt_dir,
                mode.software_authorization(),
                &harmonia_root,
                mode.invocation(),
                None,
            )?;
            let module_steps = [crate::bands::report_home::closing_module_step(
                &module.id, &execution, &receipt_dir, &crate::receipts::run_id_from_stamp(),
            )];
            write_engine_run_receipt_with_duration_and_steps(
                &receipt_dir,
                &profile,
                apply,
                execution.ok,
                execution.changed,
                1,
                execution.operation_count,
                execution.first_missing_signal.as_deref().unwrap_or("none"),
                &module_root,
                execution.ok,
                run_started.elapsed().as_millis(),
                Some(&module_steps),
            )?;
            println!("schema=harmonia.local_ai_runtime.v1");
            hyalos::forward_receipt(
                "schema=harmonia.local_ai_runtime.v1",
                &format!("schema=harmonia.local_ai_runtime.v1 ok={}", execution.ok),
                Some(
                    serde_json::json!({"schema": "harmonia.local_ai_runtime.v1", "ok": execution.ok}),
                ),
                Some(execution.ok),
                None,
            );
            println!("ok={}", execution.ok);
            println!("changed={}", execution.changed);
            println!("profile_id={}", profile.id);
            println!("operation_count={}", execution.operation_count);
            println!(
                "first_missing_signal={}",
                execution.first_missing_signal.as_deref().unwrap_or("none")
            );
            println!("receipt_dir={}", receipt_dir.display());
            if execution.ok {
                Ok(())
            } else {
                Err(execution
                    .first_missing_signal
                    .unwrap_or_else(|| "local-ai-runtime-failed".to_string()))
            }
        }
        Some("homeconsole-sync") => {
            let path = args
                .get(1)
                .ok_or("homeconsole-sync requires <profile-index-json>")?;
            let module_path =
                value_arg(&args, "--module").ok_or("homeconsole-sync requires --module <path>")?;
            let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(|| {
                PathBuf::from("/var/lib/harmonia/receipts/homeconsole-sync-latest")
            });
            let mode = UpdateMode::from_apply_flag_with_invocation(
                args.iter().any(|arg| arg == "--apply"),
                invocation.key(),
            );
            let apply = mode.is_software_apply();
            let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
            if profile.id != "homeconsole" || profile.identity != "homeconsole" {
                return Err(format!(
                    "homeconsole-sync requires homeconsole/homeconsole profile, got {}/{}",
                    profile.id, profile.identity
                ));
            }
            let module = load_module(Path::new(&module_path))?;
            let module_root = default_module_root(Path::new(path));
            let harmonia_root = harmonia_root_from_module_root(&module_root);
            let run_started = std::time::Instant::now();
            let execution = execute_profile_module(
                &module,
                &module_root,
                &receipt_dir,
                mode.software_authorization(),
                &harmonia_root,
                mode.invocation(),
                Some("homeconsole-sync"),
            )?;
            let module_steps = [crate::bands::report_home::closing_module_step(
                &module.id, &execution, &receipt_dir, &crate::receipts::run_id_from_stamp(),
            )];
            write_engine_run_receipt_with_duration_and_steps(
                &receipt_dir,
                &profile,
                apply,
                execution.ok,
                execution.changed,
                1,
                execution.operation_count,
                execution.first_missing_signal.as_deref().unwrap_or("none"),
                &module_root,
                execution.ok,
                run_started.elapsed().as_millis(),
                Some(&module_steps),
            )?;
            println!("schema=harmonia.homeconsole_sync.v1");
            hyalos::forward_receipt(
                "schema=harmonia.homeconsole_sync.v1",
                &format!("schema=harmonia.homeconsole_sync.v1 ok={}", execution.ok),
                Some(
                    serde_json::json!({"schema": "harmonia.homeconsole_sync.v1", "ok": execution.ok}),
                ),
                Some(execution.ok),
                None,
            );
            println!("ok={}", execution.ok);
            println!("changed={}", execution.changed);
            println!("profile_id={}", profile.id);
            println!("operation_count={}", execution.operation_count);
            println!(
                "first_missing_signal={}",
                execution.first_missing_signal.as_deref().unwrap_or("none")
            );
            println!("receipt_dir={}", receipt_dir.display());
            if execution.ok {
                Ok(())
            } else {
                Err(execution
                    .first_missing_signal
                    .unwrap_or_else(|| "homeconsole-sync-failed".to_string()))
            }
        }
        Some("homeconsole-arcadia-check") => {
            let path = args
                .get(1)
                .ok_or("homeconsole-arcadia-check requires <profile-index-json>")?;
            let receipt_dir = receipt_dir_arg(&args).unwrap_or_else(|| {
                PathBuf::from("/var/lib/harmonia/receipts/arcadia-check-latest")
            });
            let repo = value_arg_string(&args, "--repo")
                .unwrap_or_else(|| "https://git.home.arpa/HOMESERVERSLTD/arcadia.git".to_string());
            let branch = value_arg_string(&args, "--branch").unwrap_or_else(|| "main".to_string());
            let current_sha_file = value_arg(&args, "--current-sha-file")
                .unwrap_or_else(|| PathBuf::from("/var/lib/harmonia/state/arcadia.sha"));
            let upstream_sha_file = value_arg(&args, "--upstream-sha-file");
            let insecure_tls = args.iter().any(|arg| arg == "--insecure-tls");
            let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
            homeconsole_arcadia_check(
                &profile,
                &receipt_dir,
                &repo,
                &branch,
                &current_sha_file,
                upstream_sha_file.as_deref(),
                insecure_tls,
            )
        }
        _ => usage(),
    }
}

pub(crate) fn toolbelt() -> Result<(), String> {
    println!("schema=harmonia.toolbelt.v1");
    println!("ok=true");
    println!("tool_count={}", tools::all().len());
    for declaration in tools::declaration::all()? {
        println!(
            "declaration={} deed={} comparison={:?} attest={:?} inputs={}",
            declaration.tool,
            declaration.deed.map(|d| d.name()).unwrap_or("ask"),
            declaration.comparison,
            declaration.attest,
            declaration.inputs.len()
        );
    }
    for tool in tools::all() {
        let permutations: Vec<&str> = tool.permutations.iter().map(|p| p.name).collect();
        let placements: std::collections::BTreeSet<&str> = tool
            .permutations
            .iter()
            .filter_map(|permutation| permutation.placement.map(|placement| placement.name()))
            .collect();
        println!(
            "tool={} permutations={} placements={} act_rung={} primitive_family={}",
            tool.name,
            permutations.join(","),
            if placements.is_empty() {
                "none".to_string()
            } else {
                placements.into_iter().collect::<Vec<_>>().join(",")
            },
            tools::act_rung(tool.name).as_str(),
            tool.description,
        );
        for permutation in tool.permutations {
            let args: Vec<String> = permutation
                .args
                .iter()
                .map(|arg| {
                    format!(
                        "{}:{}:{}",
                        arg.name,
                        arg.kind.name(),
                        if arg.required { "required" } else { "optional" }
                    )
                })
                .collect();
            println!(
                "tool={} permutation={} band={} args={}",
                tool.name,
                permutation.name,
                permutation
                    .placement
                    .map(|placement| placement.name())
                    .unwrap_or("none"),
                args.join(",")
            );
        }
    }
    Ok(())
}

pub(crate) fn explain() -> Result<(), String> {
    let cadence = bands::stage_profile::read_device_update_cadence()?;
    let stamp = atoms::ask::collective_stamp::current_with_fire_seal();
    let mut effective_targets = stamp
        .declared_members
        .iter()
        .filter_map(|member| {
            stamp
                .target(member)
                .map(|target| (member.clone(), serde_json::json!(target)))
        })
        .collect::<serde_json::Map<String, serde_json::Value>>();
    effective_targets
        .entry("caduceus".to_owned())
        .or_insert(serde_json::Value::Null);
    println!("schema=harmonia.explain.v1");
    println!("ok=true");
    println!("name=harmonia");
    println!("version={}", VERSION);
    println!("compiled_component={}", COMPILED_COMPONENT);
    println!("update_interval={}", cadence.calendar);
    println!("update_interval_source={}", cadence.source);
    let stamp_source_label = stamp
        .stamp_source
        .as_deref()
        .map(atoms::ask::collective_stamp::safe_source_label)
        .unwrap_or_else(|| "none".to_owned());
    println!("wukong_staff_stamp_source={stamp_source_label}");
    println!(
        "wukong_staff_stamp_key_id={}",
        stamp.key_id.as_deref().unwrap_or("none")
    );
    println!(
        "wukong_staff_stamp_verdict={}",
        stamp.verdict.as_deref().unwrap_or("UNAVAILABLE")
    );
    println!("wukong_staff_stamp_signal={}", stamp.signal);
    println!(
        "wukong_staff_stamp_sha={}",
        stamp.stamp_sha.as_deref().unwrap_or("none")
    );
    let mut printed_members = std::collections::HashSet::new();
    for member in &stamp.declared_members {
        if printed_members.insert(member) {
            println!("mode_{member}={}", stamp.member_mode(member));
        }
    }
    if let Some(fire_seal) = stamp.fire_seal.as_ref() {
        println!("wukong_fire_seal_profile={}", fire_seal.profile);
        println!("wukong_fire_seal_status={}", fire_seal.status);
        println!(
            "wukong_fire_seal_band={}",
            fire_seal.band.as_deref().unwrap_or("none")
        );
        println!("wukong_fire_seal_signal={}", fire_seal.signal);
        for (member, target) in effective_targets {
            println!(
                "effective_target_{member}={}",
                target.as_str().unwrap_or("none")
            );
        }
    }
    println!("covenant=Rust update manager and appliance-profile execution engine");
    println!("shell=bootstrap-only");
    println!("python_helper_lane=false");
    println!("profiles=homeserver,homesi,hometv");
    println!("homeconsole_identity=homeconsole");
    Ok(())
}

fn demo_command(args: &[String], _invocation: Invocation) -> Result<(), String> {
    let name = args.first().map(String::as_str);
    if name.is_none() || name == Some("list") {
        println!("schema=harmonia.demo.list.v1");
        println!("ok=true");
        for name in demo_registry::NAMES {
            println!("name={name}");
        }
        return Ok(());
    }
    let name = name.unwrap();
    if !demo_registry::NAMES.contains(&name) {
        return Err(format!("unknown-demo-name={name}"));
    }
    demo_registry::run(name)
}

fn ruyi_command(args: &[String]) -> Result<(), String> {
    let output = match args.first().map(String::as_str) {
        None | Some("show") if args.len() <= 1 => {
            let row = crate::atoms::ask::ruyi::read_perspective()?;
            serde_json::to_string_pretty(&row)
        }
        Some("announce") if args.len() == 1 => {
            let row = crate::atoms::ask::ruyi::announce()?;
            let mut deed = serde_json::Map::new();
            // Encoded string budgets leave room for keys, a u64 wait, and the newline.
            for (key, budget) in [
                ("event", 64),
                ("state", 64),
                ("first_missing_signal", 256),
                ("detail", 512),
            ] {
                if let Some(text) = row.get(key).and_then(serde_json::Value::as_str) {
                    deed.insert(key.into(), json!(hyalos::bounded_json_string(text, budget)));
                }
            }
            if let Some(wait_ms) = row["staff_start_wait_ms"].as_u64() {
                deed.insert("staff_start_wait_ms".into(), json!(wait_ms));
            }
            serde_json::to_string(&deed)
        }
        _ => return Err("usage: harmonia ruyi [show|announce]".into()),
    }
    .map_err(|e| e.to_string())?;
    println!("{output}");
    Ok(())
}

fn beam_command(args: &[String]) -> Result<(), String> {
    let mut lock_path = None;
    let mut door_url = None;
    let mut index = 0;
    while index < args.len() {
        let name = args[index].as_str();
        if name != "--lock" && name != "--door-url" {
            return Err(format!("beam-unknown-argument-{name}"));
        }
        if index + 1 >= args.len() {
            return Err(format!("{name} requires value"));
        }
        let value = args[index + 1].clone();
        if name == "--lock" {
            if lock_path.is_some() {
                return Err("beam-duplicate---lock".into());
            }
            lock_path = Some(PathBuf::from(value));
        } else {
            if door_url.is_some() {
                return Err("beam-duplicate---door-url".into());
            }
            door_url = Some(value);
        }
        index += 2;
    }
    let door_url = door_url.or_else(|| crate::atoms::ask::beam::door_url().ok());
    let receipt = match door_url.as_deref() {
        Some(url) => bands::compare::beam_receipt(lock_path.as_deref(), url)?,
        None => bands::compare::beam_bind_undeclared_receipt(),
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?
    );
    match receipt.first_missing_signal {
        "beam-door-unreachable" | "beam-lock-absent" => Ok(()),
        "beam-lock-malformed" | "beam-door-malformed" => {
            Err(receipt.first_missing_signal.to_string())
        }
        _ if receipt.first_divergent_member.is_some() => Err(receipt
            .first_divergent_member
            .unwrap_or("beam-divergent")
            .to_string()),
        _ => Ok(()),
    }
}

pub(crate) fn usage() -> Result<(), String> {
    println!("harmonia {}", VERSION);
    println!("usage:");
    println!("  --debug (any position): mark this invocation's Hyalos deeds for full logging");
    println!("  harmonia demo [<name>|list]");
    println!("  harmonia explain");
    println!("  harmonia inspect-profile <profiles/<id>/index.json>");
    println!("  harmonia toolbelt");
    println!("  harmonia beam [--lock <path>] [--door-url <url>]");
    println!("  harmonia ruyi [show|announce]");
    println!("  harmonia xenia plan --register <path> [--schema-base <url>]");
    println!("  harmonia config-proposal list [--json]");
    println!("  harmonia config-proposal accept <id>");
    println!("  harmonia interactable inspect <id> [--json]");
    println!("  harmonia interactable reconcile");
    println!("  harmonia install-timer [--systemd-root <path>] [--dry-run]");
    println!("  harmonia uninstall-timer [--systemd-root <path>] [--dry-run]");
    println!("  harmonia validate-ladder <manifest.json>");
    println!("  harmonia resolve-source <component> (--certificate <profile-path> [--config <config-path>] | --entry-file <path> --entry-id <id>) [--owner-module <id>] [--step-id <id>] [--artifact-name <binary>] [--profile <profile>] [--forge-base <url>] [--schema-base <url>]");
    println!("  harmonia acquire-source <component> --certificate <profile-path> [--config <config-path>] --destination <path> [--expected-commit <sha>] [--schema-base <url>]");
    println!("  harmonia acquire-source <component> --entry-file <path> --entry-id <id> [--artifact-name <binary>] [--profile <profile>] [--forge-base <url>] [--schema-base <url>]");
    println!("  harmonia plan-run <profiles/<id>/index.json> [--receipt-dir <path>]");
    println!("  harmonia renew-self (--plan|--apply) --receipt-dir <path> [--module-root <path>]");
    println!("  harmonia update --check");
    println!("  harmonia update [--apply] [--receipt-dir <path>] [--json] [--intent-id <id>]");
    println!("  harmonia rollback-dismiss --run-id <id> [--json]");
    println!("  harmonia run-profile <profiles/<id>/index.json> [--apply] [--receipt-dir <path>] [--intent-id <id>]");
    println!("  harmonia subscription show");
    println!("  harmonia molt <profile-id> --out <path> [--harmonia-root <path>] [--mode copy|symlink] [--receipt-dir <path>]");
    println!("  harmonia pinned-artifacts check <profiles/<id>/index.json> [--lock <path>] [--receipt-dir <path>]");
    println!("  harmonia pinned-artifacts nudge <profiles/<id>/index.json> --lock <path> --artifact <name> --candidate <path> --version <version> --sha256 <sha256> [--receipt-dir <path>]");
    println!("  harmonia pinned-artifacts bless <profiles/<id>/index.json> --lock <path> --artifact <name> --candidate <path> --version <version> --sha256 <sha256> [--install-path <path>] [--apply] [--receipt-dir <path>]");
    println!("  harmonia homeserver-update <profiles/homeserver/index.json> [--apply] [--receipt-dir <path>]");
    println!("  harmonia homeconsole-update <profiles/homeconsole/index.json> [--apply] [--receipt-dir <path>] [--intent-id <id>]");
    println!("  harmonia hometv-update <profiles/hometv/index.json> [--apply] [--receipt-dir <path>]");
    println!("  harmonia homeconsole-local-ai-update <profiles/homeconsole/index.json> [--apply] [--receipt-dir <path>]");
    println!("  harmonia update-module <profiles/<id>/index.json> --module <id> [--apply] [--receipt-dir <path>] [--json] [--intent-id <id>]");
    println!("  harmonia homeconsole-sync <profiles/homeconsole/index.json> --module <path> [--apply] [--receipt-dir <path>]");
    println!("  harmonia homeconsole-arcadia-check <profiles/homeconsole/index.json> [--repo <url>] [--branch main] [--current-sha-file <path>] [--upstream-sha-file <path>] [--insecure-tls] [--receipt-dir <path>]");
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct UpdateModuleArgs {
    profile_path: PathBuf,
    module_id: String,
    receipt_dir: Option<PathBuf>,
    apply: bool,
}

fn parse_update_module_args(args: &[String]) -> Result<UpdateModuleArgs, String> {
    let mut profile_path = None;
    let mut module_id = None;
    let mut receipt_dir = None;
    let mut apply = false;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--apply" => {
                if apply {
                    return Err("update-module rejects duplicate --apply".to_string());
                }
                apply = true;
                index += 1;
            }
            "--json" => index += 1,
            "--intent-id" => {
                args.get(index + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or("--intent-id requires <id>")?;
                index += 2;
            }
            "--module" => {
                if module_id.is_some() {
                    return Err("update-module rejects duplicate --module".to_string());
                }
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or("update-module requires --module <id>")?;
                module_id = Some(value.clone());
                index += 2;
            }
            "--receipt-dir" => {
                if receipt_dir.is_some() {
                    return Err("update-module rejects duplicate --receipt-dir".to_string());
                }
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or("update-module requires --receipt-dir <path>")?;
                receipt_dir = Some(PathBuf::from(value));
                index += 2;
            }
            value if value.starts_with('-') => {
                return Err(format!("update-module rejects unrelated flag {value}"));
            }
            value => {
                if profile_path.is_some() {
                    return Err(
                        "update-module requires exactly one positional profile path".to_string()
                    );
                }
                profile_path = Some(PathBuf::from(value));
                index += 1;
            }
        }
    }
    Ok(UpdateModuleArgs {
        profile_path: profile_path.ok_or("update-module requires <profile-index-json>")?,
        module_id: module_id.ok_or("update-module requires --module <id>")?,
        receipt_dir,
        apply,
    })
}

fn update_module_command(
    args: &[String],
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<(), String> {
    let parsed = parse_update_module_args(args)?;
    let mut profile = load_profile(&parsed.profile_path).map_err(|e| e.to_string())?;
    if !profile.modules.iter().any(|id| id == &parsed.module_id) {
        return Err(format!("module-not-in-profile-spine-{}", parsed.module_id));
    }

    let policy = read_device_module_policy()?;
    profile.syzygy_declaration = policy.syzygy_declaration.clone();
    let module_root = default_module_root(&parsed.profile_path);
    let projection =
        load_profile_projection(&profile, &module_root, &std::collections::BTreeSet::new())?;
    let update_plan = projection.derive_update_plan(&profile, &module_root)?;
    if update_plan
        .member_modules
        .values()
        .any(|members| members.iter().any(|member| member == &parsed.module_id))
    {
        return Err(format!(
            "module-is-pinned-syzygy-member-{}",
            parsed.module_id
        ));
    }
    if policy.disabled_modules.contains(&parsed.module_id) {
        return Err(format!("module-disabled-{}", parsed.module_id));
    }

    let receipt_dir = parsed
        .receipt_dir
        .as_deref()
        .unwrap_or_else(|| Path::new("/var/lib/harmonia/receipts/update-module-latest"));
    let profile_receipt = json_run_stdout() || active_intent_id().is_some();
    if projection.authority_excluded.contains(&parsed.module_id) {
        if profile_receipt {
            let mut receipt = json!({
                "schema": "harmonia.run_profile.v1", "run_id": run_id_from_stamp(),
                "ok": true, "changed": false, "module_id": parsed.module_id,
                "profile_id": profile.id, "identity": profile.identity,
                "mutation": false, "mode": "skipped", "status": "authority-excluded",
                "first_missing_signal": "none",
            });
            bind_run_intent(&mut receipt);
            write_json(&receipt_dir.join("run.json"), &receipt)?;
        }
        println!("ok=true");
        println!("module_id={}", parsed.module_id);
        println!("status=authority-excluded");
        return Ok(());
    }
    let projected = projection
        .modules
        .get(&parsed.module_id)
        .ok_or_else(|| {
            projection
                .errors
                .get(&parsed.module_id)
                .cloned()
                .unwrap_or_else(|| format!("module-not-in-projection-{}", parsed.module_id))
        })?;
    let module_dir =
        crate::bands::stage_profile::resolve_module_dir(&module_root, &parsed.module_id)?;
    let execution_module_root = module_dir.parent().unwrap_or(module_root.as_path());
    let mode = UpdateMode::from_apply_flag_with_invocation(parsed.apply, invocation);
    if mode.is_software_apply() {
        crate::atoms::r#do::ritual::guard_unarmed_act(mode.invocation(), &profile.id)?;
    }
    let harmonia_root = harmonia_root_from_module_root(&module_root);
    let execution = match &projected.loaded {
        LoadedModule::Sidecar(module) => execute_profile_module(
            module,
            execution_module_root,
            receipt_dir,
            mode.software_authorization(),
            &harmonia_root,
            mode.invocation(),
            None,
        ),
        LoadedModule::Ladder(manifest) => {
            let module_receipt_dir = receipt_dir.join("modules").join(&parsed.module_id);
            let mut routine_states = std::collections::BTreeMap::new();
            let mut halted_steps = crate::bands::HaltedSteps::new();
            let files = crate::bands::backfill_files::execute_files(
                manifest,
                &module_receipt_dir,
                mode.software_authorization(),
                profile.package_authority.as_ref(),
                mode.invocation(),
                mode.is_software_apply(),
                false,
                &mut routine_states,
                &projected.steps,
                &projected.routines,
                &mut halted_steps,
            )?;
            let continue_to_proposals =
                files.ok || manifest.isolation.as_deref() == Some("per-step");
            let files_changed = files.changed;
            let mut execution = ModuleExecution {
                ok: files.ok,
                changed: files.changed,
                operation_count: files.operation_count,
                first_missing_signal: files.first_missing_signal,
                placements: files.placements,
            };
            if continue_to_proposals {
                let proposals = crate::bands::propose_edits::execute_manifest_band(
                    manifest,
                    &module_receipt_dir,
                    &module_dir,
                    mode.software_authorization(),
                    profile.package_authority.as_ref(),
                    mode.invocation(),
                    mode.is_software_apply(),
                    &mut routine_states,
                    &projected.steps,
                    &projected.routines,
                    &mut halted_steps,
                    None,
                    files_changed,
                )?;
                execution.ok &= proposals.ok;
                execution.changed |= proposals.changed;
                execution.operation_count += proposals.operation_count;
                if execution.first_missing_signal.is_none() {
                    execution.first_missing_signal = proposals.first_missing_signal;
                }
                execution.placements.extend(proposals.placements);
            }
            Ok(execution)
        }
    }?;
    let first_missing_signal = execution.first_missing_signal.as_deref().unwrap_or("none");
    let mut receipt = json!({
        "schema": "harmonia.update_module.v1",
        "module_id": parsed.module_id,
        "profile_id": profile.id,
        "identity": profile.identity,
        "ok": execution.ok,
        "changed": execution.changed,
        "operation_count": execution.operation_count,
        "first_missing_signal": first_missing_signal,
    });
    if profile_receipt {
        receipt["schema"] = json!("harmonia.run_profile.v1");
        receipt["run_id"] = json!(run_id_from_stamp());
        receipt["identity_source"] = json!(device_profile::run_identity_source());
        receipt["mutation"] = json!(mode.is_software_apply());
        receipt["mode"] = json!(if mode.is_software_apply() {
            "apply"
        } else {
            "report-only"
        });
        receipt["module_count"] = json!(1);
        bind_run_intent(&mut receipt);
    }
    write_json(&receipt_dir.join("run.json"), &receipt)?;
    println!("schema=harmonia.update_module.v1");
    hyalos::forward_receipt(
        "schema=harmonia.update_module.v1",
        &format!("schema=harmonia.update_module.v1 ok={}", execution.ok),
        Some(serde_json::json!({
            "schema": "harmonia.update_module.v1",
            "ok": execution.ok
        })),
        Some(execution.ok),
        None,
    );
    println!("module_id={}", parsed.module_id);
    println!("profile_id={}", profile.id);
    println!("identity={}", profile.identity);
    println!("ok={}", execution.ok);
    println!("changed={}", execution.changed);
    println!("operation_count={}", execution.operation_count);
    println!("first_missing_signal={}", first_missing_signal);
    println!("receipt_dir={}", receipt_dir.display());
    if execution.ok {
        Ok(())
    } else {
        Err(first_missing_signal.to_string())
    }
}

fn renew_self_command(args: &[String], invocation: &Invocation) -> Result<(), String> {
    if args == ["--help"] {
        println!("usage: harmonia renew-self (--plan|--apply) --receipt-dir <path> [--module-root <path>]");
        return Ok(());
    }
    let apply = args.iter().any(|a| a == "--apply");
    let receipt_dir =
        value_arg(args, "--receipt-dir").ok_or("renew-self-requires---receipt-dir-<path>")?;
    let module_root = value_arg(args, "--module-root").unwrap_or_default();
    let execution = bands::renew_self::run(&module_root, &receipt_dir, apply, invocation.key())?;
    let output = json!({"schema": bands::renew_self::PREFLIGHT_SCHEMA, "ok": execution.ok, "apply": apply, "changed": execution.changed, "operation_count": execution.operation_count, "first_missing_signal": execution.first_missing_signal.as_deref().unwrap_or("none"), "receipt_dir": receipt_dir, "module_root": module_root, "authority": "engine-preflight-only", "module_bands": false});
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?
    );
    if execution.ok {
        Ok(())
    } else {
        Err(execution
            .first_missing_signal
            .unwrap_or_else(|| "engine-preflight-failed".into()))
    }
}

fn acquire_source_receipt_name(component: &str) -> String {
    let safe = component.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect::<String>();
    format!("acquire-source-{safe}")
}

fn attest_acquire_source_pre_outcome_failure(
    args: &[String],
    component: &str,
    detail: &str,
) -> Result<(), String> {
    let receipt_dir = receipt_dir_arg(args).unwrap_or_else(|| PathBuf::from("target/harmonia-receipts"));
    let receipt_name = acquire_source_receipt_name(component);
    let source = crate::atoms::git_artifact::SourceReceipt {
        attempts: Vec::new(),
        served_index: None,
        resolved_commit: None,
        promotion: format!("source-acquisition-pre-outcome-failed: {detail}"),
    };
    let command = crate::bands::pull_source::source_outcome_command(
        &crate::atoms::git_artifact::SourceOutcome {
            ok: false,
            changed: false,
            receipt: source.clone(),
        },
    );
    crate::atoms::attest::prepare_receipt_parent(&receipt_dir).map_err(|error| {
        format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed=false; {error}")
    })?;
    crate::atoms::attest::pull_repo::write_receipts_with_truth(
        &receipt_dir,
        &receipt_name,
        &source,
        &command,
        false,
        false,
    )
    .map_err(|error| {
        format!("source-acquisition-receipt-persist-failed; acquisition_may_have_changed=false; {error}")
    })
}

pub(crate) fn receipt_dir_arg(args: &[String]) -> Option<PathBuf> {
    value_arg(args, "--receipt-dir")
}

pub(crate) fn value_arg(args: &[String], name: &str) -> Option<PathBuf> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| PathBuf::from(&pair[1]))
}

pub(crate) fn value_arg_string(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

pub(crate) fn default_module_root(profile_path: &Path) -> PathBuf {
    let profile_dir = profile_path.parent().unwrap_or_else(|| Path::new("."));
    profile_dir.join("modules")
}

#[cfg(test)]
mod update_module_tests {
    use super::*;

    #[test]
    fn update_module_parser_requires_one_profile_and_module() {
        let parsed = parse_update_module_args(&[
            "update-module".into(),
            "profiles/demo/index.json".into(),
            "--module".into(),
            "alpha".into(),
            "--apply".into(),
            "--receipt-dir".into(),
            "receipts".into(),
        ])
        .expect("closed update-module arguments parse");
        assert_eq!(
            parsed.profile_path,
            PathBuf::from("profiles/demo/index.json")
        );
        assert_eq!(parsed.module_id, "alpha");
        assert_eq!(parsed.receipt_dir, Some(PathBuf::from("receipts")));
        assert!(parsed.apply);
    }

    #[test]
    fn update_module_parser_rejects_duplicates_and_unrelated_flags() {
        let duplicate = parse_update_module_args(&[
            "update-module".into(),
            "profile.json".into(),
            "--module".into(),
            "alpha".into(),
            "--module".into(),
            "beta".into(),
        ])
        .unwrap_err();
        assert_eq!(duplicate, "update-module rejects duplicate --module");

        let unrelated = parse_update_module_args(&[
            "update-module".into(),
            "profile.json".into(),
            "--module".into(),
            "alpha".into(),
            "--unknown".into(),
        ])
        .unwrap_err();
        assert_eq!(unrelated, "update-module rejects unrelated flag --unknown");
    }
}

#[cfg(test)]
mod plan_run_tests {
    use super::*;
    use std::fs;

    #[test]
    fn plan_run_front_door_reports_pending_legacy_shed_without_mutation() {
        let root = std::env::temp_dir().join(format!(
            "harmonia-plan-run-front-door-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let profile_dir = root.join("profiles/demo");
        let profile_modules = profile_dir.join("modules/alpha");
        let legacy_module = root.join("modules/alpha");
        let receipts = root.join("receipts");
        fs::create_dir_all(&profile_modules).unwrap();
        fs::create_dir_all(&legacy_module).unwrap();
        fs::write(
            profile_dir.join("index.json"),
            r#"{"id":"demo","identity":"test","modules":["alpha"]}"#,
        )
        .unwrap();
        fs::write(profile_modules.join("manifest.json"), b"{} ").unwrap();
        fs::write(profile_modules.join("sidecar.json"), r#"{"id":"alpha"}"#).unwrap();
        fs::write(legacy_module.join("manifest.json"), b"{} ").unwrap();

        let result = invoke(vec![
            "plan-run".into(),
            profile_dir.join("index.json").display().to_string(),
            "--receipt-dir".into(),
            receipts.display().to_string(),
        ]);
        assert!(result.is_ok(), "plan-run failed: {result:?}");
        assert!(legacy_module.join("manifest.json").exists());
        assert!(receipts.join("run.json").exists());
        let shed: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(receipts.join("module-seat-shed.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(shed["first_missing_signal"], "module-seat-shed-pending");
        assert_eq!(shed["attempt"]["mutation"], false);
        assert_eq!(shed["final"]["ok"], false);
        assert_eq!(shed["ok"], false);
        fs::remove_dir_all(root).unwrap();
    }
}
