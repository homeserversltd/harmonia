// Nested update bands still speak the human format. Give JSON presses one
// stdout owner without redirecting a file descriptor a renewed engine inherits.
macro_rules! println {
    () => { $crate::bands::report_home::legacy_stdout(format_args!("")) };
    ($($arg:tt)+) => { $crate::bands::report_home::legacy_stdout(format_args!($($arg)+)) };
}

mod atoms;
pub(crate) mod command_envelope;
pub mod schema;
#[path = "tools/backfill-file/index.rs"]
mod backfill_file;
#[path = "tools/build-crate/index.rs"]
pub(crate) mod build_crate;
#[path = "tools/build-venv/index.rs"]
pub(crate) mod build_venv;
#[path = "tools/check-health/index.rs"]
pub(crate) mod check_health;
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

pub mod device_profile;
mod interactables;
mod module_dispatch;
mod receipts;
mod ledger;
mod deeds;
mod subscription;

pub(crate) use atoms::attest::convergence_receipts::*;
pub(crate) use atoms::r#do::transaction::convergence_lock::*;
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

pub(crate) use bands::update_dispatch::{UpdateModuleArgs, update_module_typed, plan_run_value};
use bands::update_dispatch::ProfileUpdatePolicy;
fn homeserver_update() -> ProfileUpdatePolicy {
    ProfileUpdatePolicy { expected: "homeserver", normalize: false, refusal_stem: "homeserver-update", lock_path: homeserver_update_lock_path, materialize_receipt: materialize_homeserver_receipt_dir, acquire_lock: try_acquire_homeserver_update_lock }
}
fn homeconsole_update() -> ProfileUpdatePolicy {
    ProfileUpdatePolicy { expected: "homeconsole", normalize: false, refusal_stem: "homeconsole-update", lock_path: homeconsole_update_lock_path, materialize_receipt: materialize_homeconsole_receipt_dir, acquire_lock: try_acquire_homeconsole_update_lock }
}
fn hometv_update() -> ProfileUpdatePolicy {
    ProfileUpdatePolicy { expected: "hometv", normalize: true, refusal_stem: "hometv-update", lock_path: hometv_update_lock_path, materialize_receipt: materialize_hometv_receipt_dir, acquire_lock: try_acquire_hometv_update_lock }
}
fn policy(expected: &'static str) -> Option<ProfileUpdatePolicy> {
    Some(match expected {
        "homeserver" => homeserver_update(),
        "homeconsole" => homeconsole_update(),
        "hometv" => hometv_update(),
        _ => return None,
    })
}
fn profile_policy(profile: &Profile) -> Option<ProfileUpdatePolicy> {
    if profile.id == "homeserver" && profile.identity == "homeserver" { policy("homeserver") }
    else if profile.id == "homeconsole" && profile.identity == "homeconsole" { policy("homeconsole") }
    else if device_profile::is_hometv_update_profile(profile) { policy("hometv") }
    else { None }
}
fn profile_refusal_stem(id: &str) -> &'static str {
    match id {
        "homeserver" => "homeserver-update",
        "homeconsole" => "homeconsole-update",
        "hometv" => "hometv-update",
        _ => "run-profile",
    }
}
fn certificate_policy(profile: &Profile) -> ProfileUpdatePolicy {
    match profile.id.as_str() { "homeserver" => policy("homeserver").unwrap(), "homeconsole" => policy("homeconsole").unwrap(), _ => policy("hometv").unwrap() }
}
fn certificate_before(profile: &Profile) { interactables::homeserver_clock_utc::reconcile_for_update(profile); interactables::household_zone::reconcile_for_update(profile); }
fn certificate_after(profile: &Profile) { interactables::household_zone::reconcile_for_update(profile); }
pub(crate) fn run_certificate_update_typed(apply: bool, dir: &Path, invocation: Invocation) -> Result<(), String> {
    bands::update_dispatch::run_certificate_update_typed(apply, dir, invocation, certificate_policy, interactables::household_zone::reconcile_unavailable_profile, certificate_before, certificate_after)
}
pub(crate) fn run_profile_typed(path: &str, dir: &Path, apply: bool, require: bool, invocation: &Invocation) -> Result<(),String> {
    bands::update_dispatch::run_profile_typed(path, dir, apply, require, invocation, profile_policy, profile_refusal_stem, interactables::reconcile_for_profile_run)
}
pub(crate) fn asserted_update_typed(path: &str, dir: &Path, apply: bool, asserted: &str, invocation: &Invocation) -> Result<(),String> {
    let policy = policy(match asserted { "homeserver" => "homeserver", "homeconsole" => "homeconsole", "hometv" => "hometv", _ => return Err(format!("update-asserted-profile-invalid:{asserted}")) }).unwrap();
    fn household(profile: &Profile) { interactables::household_zone::reconcile_for_update(profile); }
    let reconcile = if asserted == "homeserver" { certificate_before } else { household };
    bands::update_dispatch::asserted_update_typed(path, dir, apply, asserted, invocation, &policy, reconcile)
}
pub(crate) fn homeconsole_sync_typed(path: &str, module: &str, dir: &Path, apply: bool, invocation: &Invocation) -> Result<(),String> {
    bands::update_dispatch::run_single_module_sync_typed(path, module, dir, apply, invocation, "homeconsole", "homeconsole-sync", "harmonia.homeconsole_sync.v1")
}
pub(crate) fn inspect_profile_value(path: &str) -> Result<serde_json::Value,String> {
    bands::update_dispatch::inspect_profile_value(path, &[("caduceus","caduceus"),("sbin","sbin"),("sudoers","sudoers"),("keyman","keyman")])
}

pub(crate) use interactables::*;
pub(crate) use module_dispatch::*;
pub(crate) use receipts::*;
pub(crate) use subscription::*;
pub(crate) use tools::command::harmonia_root_from_module_root;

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
                    "capsule" | "install-timer" | "uninstall-timer"
                )
            })
            || matches!(args, [command, action, ..] if matches!(command.as_str(), "interactable" | "config-proposal") && matches!(action.as_str(), "run" | "accept" | "swap"));
        mint_for(args.first().map(String::as_str).unwrap_or("invoke"), applies)
    }

    pub(super) fn mint_for(face: &str, applies: bool) -> super::Invocation {
        let key = super::atoms::r#do::InvocationKey::from_apply_or_timer(applies, Mint(()));
        let context = key.as_ref().map(|_| super::RunContext {
            run_id: super::run_id_from_stamp(),
            profile: "production".into(),
            face: face.to_owned(),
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
    if let Some(code) = command_envelope::invoke(&args) {
        return code;
    }
    if let Some(code) = crate::atoms::ask::update_check::invoke_check(&args) {
        return code;
    }

    match fallback(&args) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("harmonia_error={err}");
            1
        }
    }
}

pub fn invoke(mut args: Vec<String>) -> Result<(), String> {
    let _debug = take_debug_flag(&mut args);
    if let Some(code) = command_envelope::invoke(&args) {
        return if matches!(code, 0 | 7) { Ok(()) } else { Err(format!("command-envelope-exit-{code}")) };
    }
    if let Some(code) = crate::atoms::ask::update_check::invoke_check(&args) {
        return if matches!(code, 0 | 7) { Ok(()) } else { Err("update-check-failed".into()) };
    }
    fallback(&args)
}

fn fallback(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("--help" | "-h" | "help") | None => usage(),
        Some(command) => { usage()?; Err(format!("unknown-command:{command}")) }
    }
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

fn diagnostic_value(lines: Vec<String>) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for line in &lines {
        if let Some((key, value)) = line.split_once('=') {
            let value = match key {
                "ok" | "mutation" => value.parse::<bool>().map(|v| json!(v)).unwrap_or_else(|_| json!(value)),
                "module_count" | "union_module_count" | "step_count" => value.parse::<u64>().map(|v| json!(v)).unwrap_or_else(|_| json!(value)),
                _ => json!(value),
            };
            object.insert(key.to_owned(), value);
        }
    }
    object.insert("legacy_lines".into(), json!(lines));
    serde_json::Value::Object(object)
}

pub(crate) fn validate_ladder_value(path: &str, require_categories: bool, profile_index: Option<&Path>) -> Result<serde_json::Value, (String, Option<serde_json::Value>)> {
    let manifest = load_ladder_manifest_with_context(Path::new(path), require_categories, profile_index)
        .map_err(|error| (error, None))?;
    let mut lines = vec!["schema=harmonia.ladder.validate.v1".to_owned()];
    match validate_ladder(&manifest) {
        Ok(steps) => {
            lines.extend(["ok=true".into(), format!("module_id={}", manifest.id),
                format!("version={}", manifest.version), format!("step_count={}", steps.len()),
                "first_missing_signal=none".into()]);
            Ok(diagnostic_value(lines))
        }
        Err(err) => {
            let signal = err.first_missing_signal();
            lines.extend(["ok=false".into(), format!("module_id={}", manifest.id),
                format!("version={}", manifest.version), format!("first_missing_signal={signal}")]);
            Err((format!("module-invalid {signal}"), Some(diagnostic_value(lines))))
        }
    }
}

pub(crate) fn xenia_plan_value(register: &Path, schema_base: Option<&str>) -> Result<crate::tools::ladder::LadderManifest, String> {
    std::env::set_var("HARMONIA_XENIA_REGISTER", register);
    if let Some(base) = schema_base { crate::tools::xenia::set_debug_schema_base(base)?; }
    load_ladder_manifest(&Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("profiles/homeserver/modules/xenia/manifest.json"))
}

pub(crate) fn rollback_dismiss_value(run_id: &str) -> Result<serde_json::Value, String> {
    if run_id.is_empty() || run_id.starts_with('-') {
        return Err("rollback-dismiss requires --run-id <id>".into());
    }
    let profile_id = crate::device_profile::resolve_certificate_profile()
        .map(|(profile, _)| profile.id)
        .unwrap_or_else(|_| "rollback-dismiss".to_owned());
    let count = crate::atoms::r#do::ritual::dismiss_dead_shadow(run_id, &profile_id)?;
    Ok(json!({
        "ok": true,
        "run_id": run_id,
        "dismissed": true,
        "removed_shadows": count,
        "firstMissingSignal": "none",
    }))
}

pub(crate) fn version_payload() -> serde_json::Value {
    let marker = std::hint::black_box(env!("HARMONIA_LIVENESS_MARKER"));
    let sha = marker.strip_prefix("harmonia.liveness.v1").unwrap_or("unknown");
    json!({"binary": "harmonia", "component": COMPILED_COMPONENT, "source_sha": sha})
}

pub(crate) fn ruyi_show_value() -> Result<serde_json::Value, String> {
    crate::atoms::ask::ruyi::read_perspective()
}

pub(crate) fn ruyi_announce_value() -> Result<serde_json::Value, String> {
    let row = crate::atoms::attest::ruyi::announce()?;
    let mut deed = serde_json::Map::new();
    // Encoded string budgets leave room for keys, a u64 wait, and the newline.
    for (key, budget) in [("event", 64), ("state", 64), ("first_missing_signal", 256), ("detail", 512)] {
        if let Some(text) = row.get(key).and_then(serde_json::Value::as_str) {
            deed.insert(key.into(), json!(hyalos::bounded_json_string(text, budget)));
        }
    }
    if let Some(wait_ms) = row["staff_start_wait_ms"].as_u64() {
        deed.insert("staff_start_wait_ms".into(), json!(wait_ms));
    }
    Ok(serde_json::Value::Object(deed))
}

pub(crate) fn beam_value(lock_path: Option<&Path>, door_url: Option<&str>) -> Result<(bands::beam::BeamCompareReceipt, Result<(), String>), String> {
    let door_url = door_url.map(str::to_owned).or_else(|| crate::atoms::ask::beam::door_url().ok());
    let receipt = match door_url.as_deref() {
        Some(url) => bands::beam::beam_receipt(lock_path, url)?,
        None => bands::beam::beam_bind_undeclared_receipt(),
    };
    let result = match receipt.first_missing_signal {
        "beam-door-unreachable" | "beam-lock-absent" => Ok(()),
        "beam-lock-malformed" | "beam-door-malformed" => Err(receipt.first_missing_signal.to_string()),
        _ if receipt.first_divergent_member.is_some() => Err(receipt.first_divergent_member.unwrap_or("beam-divergent").to_string()),
        _ => Ok(()),
    };
    Ok((receipt, result))
}

pub(crate) fn usage() -> Result<(), String> {
    println!("harmonia {}", VERSION);
    println!("usage:");
    println!("  --debug (any position): mark this invocation's Hyalos deeds for full logging");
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
    println!("  harmonia plan-run <profiles/<id>/index.json> [--receipt-dir <path>]");
    println!("  harmonia renew-self (--plan|--apply) --receipt-dir <path> [--module-root <path>]");
    println!("  harmonia update --check");
    println!("  harmonia update [--apply] [--receipt-dir <path>] [--json] [--intent-id <id>]");
    println!("  harmonia rollback-dismiss --run-id <id> [--json]");
    println!("  harmonia run-profile <profiles/<id>/index.json> [--apply] [--receipt-dir <path>] [--intent-id <id>]");
    println!("  harmonia subscription show");
    println!("  harmonia molt <profile-id> --out <path> [--harmonia-root <path>] [--mode copy|symlink] [--receipt-dir <path>]");
    println!("  harmonia homeserver-update <profiles/homeserver/index.json> [--apply] [--receipt-dir <path>]");
    println!("  harmonia homeconsole-update <profiles/homeconsole/index.json> [--apply] [--receipt-dir <path>] [--intent-id <id>]");
    println!("  harmonia tv-update <profiles/hometv/index.json> [--apply] [--receipt-dir <path>]");
    println!("  harmonia update-module <profiles/<id>/index.json> --module <id> [--apply] [--receipt-dir <path>] [--json] [--intent-id <id>]");
    println!("  harmonia homeconsole-sync <profiles/homeconsole/index.json> --module <path> [--apply] [--receipt-dir <path>]");
    Ok(())
}

#[cfg(test)]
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

pub(crate) fn renew_self_value(receipt_dir: &Path, module_root: &Path, apply: bool, invocation: &Invocation) -> Result<serde_json::Value, (String, Option<serde_json::Value>)> {
    let execution = bands::renew_self::run(module_root, receipt_dir, apply, invocation.key())
        .map_err(|signal| {
            let output = json!({"schema": bands::renew_self::PREFLIGHT_SCHEMA, "ok": false, "apply": apply, "changed": null, "operation_count": null, "first_missing_signal": signal, "receipt_dir": receipt_dir, "module_root": module_root, "authority": "engine-preflight-only", "module_bands": false});
            (signal, Some(output))
        })?;
    let output = json!({"schema": bands::renew_self::PREFLIGHT_SCHEMA, "ok": execution.ok, "apply": apply, "changed": execution.changed, "operation_count": execution.operation_count, "first_missing_signal": execution.first_missing_signal.as_deref().unwrap_or("none"), "receipt_dir": receipt_dir, "module_root": module_root, "authority": "engine-preflight-only", "module_bands": false});
    if execution.ok {
        Ok(output)
    } else {
        Err((execution.first_missing_signal.unwrap_or_else(|| "engine-preflight-failed".into()), Some(output)))
    }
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
