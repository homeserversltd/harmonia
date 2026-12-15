//! Observe and repair the declared Hermes installation through its native updater.
mod daily_window;
mod gateway_hold;
mod source_catalog;
mod observe_native;
mod transact_update;
use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::projectio::{self, EngineStateWitness};
use crate::atoms::r#do::InvocationKey;
use crate::{OperationOutcome, SoftwareApplyAuthorization};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const OFFICIAL_URL: &str = "https://github.com/NousResearch/hermes-agent.git";
const OFFICIAL_URL_NO_GIT: &str = "https://github.com/NousResearch/hermes-agent";
const OFFICIAL_SSH_SCP: &str = "git@github.com:NousResearch/hermes-agent.git";
const OFFICIAL_SSH_SCP_NO_GIT: &str = "git@github.com:NousResearch/hermes-agent";
const OFFICIAL_SSH: &str = "ssh://git@github.com/NousResearch/hermes-agent.git";
const OFFICIAL_SSH_NO_GIT: &str = "ssh://git@github.com/NousResearch/hermes-agent";
const OWNER_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const UPDATER_TIMEOUT_SECS: u64 = 3600;
const COMMAND_OUTPUT_LIMIT: usize = 16 * 1024 * 1024;
const UPDATER_OUTPUT_TAIL_BYTES: usize = 4096;
const UPDATE_MARKER_MAX_AGE_SECS: f64 = 20.0 * 60.0;
const UPDATE_MARKER_FUTURE_SKEW_SECS: f64 = 5.0;
const UPDATE_MARKER_CREATE_TIME_TOLERANCE_SECS: f64 = 2.0;
const UPDATE_MARKER_MAX_BYTES: u64 = 8192;
const LAUNCHER_MAX_BYTES: u64 = 1024 * 1024;

pub(crate) use observe_native::{Observation, ObservationBinding};
pub(crate) use transact_update::Movement;
use observe_native::{canonical_install_root, canonical_install_root_path};
use transact_update::{git_text, now_nanos, restore_snapshot, RestoredLauncher};

#[derive(Clone)]
struct OwnerContext {
    name: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
    hermes_home: PathBuf,
    command_bearer: crate::atoms::command::CommandBearer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReceiptCustody {
    uid: u32,
    gid: u32,
}

impl ReceiptCustody {
    fn current() -> Self {
        Self {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    fn validate_current(self) -> Result<(), String> {
        if self == Self::current() {
            Ok(())
        } else {
            Err("native-receipt-engine-custody-changed".into())
        }
    }
}

fn resolve_owner_context(name: &str) -> Result<OwnerContext, String> {
    let c_name = CString::new(name).map_err(|_| "owner-account-name-invalid")?;
    let (uid, gid, home) = unsafe {
        let entry = libc::getpwnam(c_name.as_ptr());
        if entry.is_null() {
            return Err(format!("owner-account-unknown-{name}"));
        }
        let entry = &*entry;
        if entry.pw_dir.is_null() {
            return Err("owner-account-home-invalid".into());
        }
        let home = std::ffi::CStr::from_ptr(entry.pw_dir)
            .to_str()
            .map_err(|_| "owner-account-home-invalid")?;
        (entry.pw_uid, entry.pw_gid, PathBuf::from(home))
    };
    if uid == 0 {
        return Err("maintenance-custody-declared-owner-must-be-non-root".into());
    }
    if !home.is_absolute() {
        return Err("owner-account-home-invalid".into());
    }
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid != 0 && effective_uid != uid {
        return Err("maintenance-custody-euid-does-not-match-declared-owner".into());
    }
    let home = home
        .canonicalize()
        .map_err(|error| format!("owner-account-home-unavailable: {error}"))?;
    let home_metadata = fs::symlink_metadata(&home)
        .map_err(|error| format!("owner-account-home-unavailable: {error}"))?;
    if home_metadata.file_type().is_symlink()
        || !home_metadata.is_dir()
        || home_metadata.uid() != uid
    {
        return Err("owner-account-home-not-owner-controlled".into());
    }
    let hermes_home = home.join(".hermes");
    let command_bearer = crate::atoms::command::resolve_command_bearer(Some(name));
    if !command_bearer.is_explicit() || command_bearer.actual() != name {
        return Err("maintenance-custody-command-bearer-resolution-failed".into());
    }
    Ok(OwnerContext {
        name: name.to_owned(),
        uid,
        gid,
        home,
        hermes_home,
        command_bearer,
    })
}

fn validate_caller_identity(owner: &OwnerContext) -> Result<(), String> {
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid == 0 || effective_uid == owner.uid {
        Ok(())
    } else {
        Err("maintenance-custody-euid-does-not-match-declared-owner".into())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Request {
    owner: String,
    source_root: PathBuf,
    launcher: PathBuf,
    upstream_url: String,
    branch: String,
    receipt_dir: PathBuf,
    receipt_name: String,
    receipt_custody: ReceiptCustody,
}

#[derive(Debug, Serialize)]
struct RunReceipt {
    ok: bool,
    apply: bool,
    changed: bool,
    status: String,
    owner: String,
    uid: u32,
    home: String,
    timeout_secs: u64,
    source_root: String,
    launcher: String,
    candidate_resolution: &'static str,
    candidate_taken: Option<String>,
    candidates_skipped: Vec<String>,
    origin_before: Option<String>,
    selected_origin: Option<String>,
    pre_sha: Option<String>,
    target_sha: Option<String>,
    post_sha: Option<String>,
    movement: String,
    stage: String,
    updater_exit_code: Option<i32>,
    restart_obligation_settle: Option<String>,
    updater_stdout_tail: String,
    updater_stderr_tail: String,
    restored_launchers: Vec<RestoredLauncher>,
    stash_names_created: Vec<String>,
    byte_equal_paths_set_aside: usize,
    stash_restore_sha: Option<String>,
    stash_restore_outcome: Option<String>,
    preserved_refs_created: Vec<String>,
    config_sha256_before: Option<String>,
    config_sha256_after: Option<String>,
    env_sha256_before: Option<String>,
    env_sha256_after: Option<String>,
    duration_ms: u128,
    native_update_receipt_path: Option<String>,
    launcher_sha256_before: Option<String>,
    launcher_sha256_after: Option<String>,
    branch_before: Option<String>,
    reasons: Vec<String>,
    error: Option<String>,
}

impl Request {
    fn from_args(
        args: &BTreeMap<String, Value>,
        receipt_dir: &Path,
        receipt_name: &str,
        receipt_custody: ReceiptCustody,
    ) -> Result<Self, String> {
        let mut components = Path::new(receipt_name).components();
        if receipt_name.is_empty()
            || receipt_name.contains('/')
            || Path::new(receipt_name).is_absolute()
            || !matches!(components.next(), Some(std::path::Component::Normal(c)) if !c.is_empty())
            || components.next().is_some()
            || receipt_name == "routine-child"
        {
            return Err("hermes-maintenance-receipt-name-invalid".into());
        }
        let text = |key: &str| {
            args.get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("hermes-maintenance-argument-{key}-missing"))
        };
        Ok(Self {
            owner: text("owner")?,
            source_root: PathBuf::from(text("source_root")?),
            launcher: PathBuf::from(text("launcher")?),
            upstream_url: args
                .get("upstream_url")
                .and_then(Value::as_str)
                .unwrap_or(OFFICIAL_URL)
                .to_owned(),
            branch: args
                .get("branch")
                .and_then(Value::as_str)
                .unwrap_or("main")
                .to_owned(),
            receipt_dir: receipt_dir.to_path_buf(),
            receipt_name: receipt_name.to_owned(),
            receipt_custody,
        })
    }
}

pub(crate) fn execute_step(
    step: &crate::tools::routine::ValidatedStep,
    receipt_dir: &Path,
    software: Option<&SoftwareApplyAuthorization>,
    invocation: Option<&InvocationKey>,
) -> Result<OperationOutcome, String> {
    execute_step_with_outputs(step, receipt_dir, software, invocation).map(|(outcome, _)| outcome)
}

/// The routine executor carries deferral and once-per-day evidence in-memory
/// into its outer receipt. Direct tool callers retain the historical outcome-only API.
pub(crate) fn execute_step_with_outputs(
    step: &crate::tools::routine::ValidatedStep,
    receipt_dir: &Path,
    software: Option<&SoftwareApplyAuthorization>,
    invocation: Option<&InvocationKey>,
) -> Result<(OperationOutcome, BTreeMap<String, Value>), String> {
    validate_args(&step.args)?;
    let configured_window = step
        .args
        .get("daily_window")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let parsed_window = daily_window::parse_args(&step.args)?;
    let clock = parsed_window
        .map(|_| daily_window::local_clock())
        .transpose()?;
    if let (Some(window), Some(clock), Some(configured)) =
        (parsed_window, clock.as_ref(), configured_window.as_deref())
    {
        if daily_window::outside(window, clock) {
            let outputs = daily_window::outside_outputs(window, clock, configured)?;
            return Ok((daily_window_deferred_outcome(&outputs), outputs));
        }
    }
    let request = Request::from_args(
        &step.args,
        receipt_dir,
        &step.step_id,
        ReceiptCustody::current(),
    )?;
    // A same-day engine-owned record is a read-only deferral, not authority to
    // observe or act. Decide it before NSS owner resolution so this quiet path
    // cannot open nscd; any non-deferral still resolves and validates the owner
    // and install root before receipt validation or observation below.
    let mut daily_permit = if let (Some(window), Some(clock)) = (parsed_window, clock) {
        let canonical_source_root = canonical_install_root_path(&request.source_root)?;
        let (permit, deferral) = daily_window::open_permit(
            window,
            clock,
            &canonical_source_root,
            &request.owner,
        )?;
        if let Some(outputs) = deferral {
            return Ok((daily_window_deferred_outcome(&outputs), outputs));
        }
        Some(permit)
    } else {
        None
    };

    let owner = resolve_owner_context(&request.owner)?;
    if let Some(permit) = daily_permit.as_ref() {
        permit.validate_install_owner_uid(owner.uid)?;
    }
    validate_caller_identity(&owner)?;
    if parsed_window.is_some() {
        canonical_install_root(&request.source_root, owner.uid)?;
    }

    // The optional state guard precedes this leaf's receipt-shape check and
    // source/Git/network/Hermes path. The routine dispatcher may already have
    // prepared its generic outer/child receipt directories before this call.
    // This function deliberately does not acquire engine-run.lock: live update
    // and transaction callers already hold their non-reentrant EngineRunLockGuard
    // for the full operation. Generic run-profile callers do not provide that
    // serialization boundary.
    validate_receipt_shapes_readonly(&request)?;
    let apply = software.is_some();
    let binding_slot = std::cell::RefCell::new(None::<ObservationBinding>);
    let initial_slot = std::cell::RefCell::new(None::<Observation>);
    let movement_slot = std::cell::RefCell::new(None::<Movement>);
    let source_skipped = std::cell::RefCell::new(Vec::<String>::new());
    let post_slot = std::cell::RefCell::new(None::<Observation>);
    let held_slot = std::cell::RefCell::new(None::<gateway_hold::Hold>);
    let declaration = crate::atoms::declaration::get("hermes-maintenance")?.ok_or("unknown-declaration-hermes-maintenance")?;
    let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
        "hermes-maintenance", serde_json::json!({"source_root": request.source_root}), apply,
    );
    let stamp = crate::module_dispatch::execution_stamp(
        "hermes-maintenance", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "hermes-maintenance", "", "",
    );
    let run = declaration.execute_envelope_once(
        &mut envelope, stamp, invocation,
        || {
            if let Some(post) = post_slot.borrow_mut().take() {
                return Ok(serde_json::json!({"changed": post.changed}));
            }
            let observation = {
                let mut binding = binding_slot.borrow_mut();
                observe_native::observe(&owner, &request, &mut binding, &mut source_skipped.borrow_mut())?
            };
            // Only an applying, differing step needs this final observation
            // before it can authorize movement. A hold is neither Current nor Moved.
            if apply && observation.changed {
                if let Some(hold) = gateway_hold::active_work_hold(&owner.hermes_home, owner.uid) {
                    *held_slot.borrow_mut() = Some(hold);
                    return Ok(serde_json::json!({"changed": observation.changed, "held": true}));
                }
            }
            if initial_slot.borrow().is_none() {
                *initial_slot.borrow_mut() = Some(observation.clone());
            }
            Ok(serde_json::json!({"changed": observation.changed}))
        },
        |observation| {
            Ok(if observation["held"].as_bool() == Some(true) {
                crate::atoms::envelope::CompareOutcome::Held
            } else if observation["changed"].as_bool() == Some(true) {
                crate::atoms::envelope::CompareOutcome::Different
            } else {
                crate::atoms::envelope::CompareOutcome::Current
            })
        },
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, _, _, _, _| {
            let software = software
                .ok_or_else(|| "hermes-maintenance-software-authorization-missing".to_string())?;
            let key = invocation
                .ok_or_else(|| "hermes-maintenance-invocation-key-missing".to_string())?;
            let initial = initial_slot.borrow();
            let observation = initial.as_ref().ok_or("hermes-maintenance-initial-observation-missing")?;
            let movement = transact_update::apply(&owner,
                &authorization,
                key,
                software,
                &request,
                observation,
            )?;
            let mut movement = movement;
            let post = {
                let mut binding = binding_slot.borrow_mut();
                observe_native::observe(&owner, &request, &mut binding, &mut source_skipped.borrow_mut())
            }.and_then(|after| {
                if apply && after.changed {
                    Err("converge-act-did-not-converge".to_string())
                } else {
                    *post_slot.borrow_mut() = Some(after);
                    Ok(())
                }
            });
            if let Err(mut error) = post {
                if movement.ok {
                    let rollback = movement.snapshot.clone()
                        .ok_or_else(|| "rollback-snapshot-missing".to_string())
                        .and_then(|snapshot| restore_snapshot(&owner, &authorization, &snapshot, &mut movement));
                    match rollback {
                        Ok(()) => {
                            movement.ok = false;
                            movement.changed = false;
                            movement.stage = "rolled-back".into();
                            movement.error = Some("post-update-observation-failed; rollback=pre-sha-and-launcher-restored-runnable".into());
                            movement.post_sha = git_text(&owner, &observation.source_root, &["rev-parse", "HEAD"]).ok();
                            error = format!("failed-stage=post-update-observation rollback=pre-sha-and-launcher-restored-runnable; original={error}");
                        }
                        Err(debt) => {
                            movement.ok = false;
                            movement.changed = false;
                            movement.stage = "rollback-refused-debt".into();
                            movement.error = Some(format!("rollback-refused-debt={debt}"));
                            error = format!("failed-stage=post-update-observation rollback-refused-debt={debt}; original={error}");
                        }
                    }
                }
                *movement_slot.borrow_mut() = Some(movement);
                return Err(error.into());
            }
            *movement_slot.borrow_mut() = Some(movement.clone());
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    );
    let run = match run {
        Ok(crate::atoms::envelope::CompareOutcome::Held) => Err(StepStop::Held(
            held_slot.into_inner().ok_or("hermes-maintenance-hold-missing")?,
        )),
        Ok(outcome) => Ok(outcome),
        Err(error) if error == "envelope-apply-requires-invocation-key" => Err(StepStop::Failed("hermes-maintenance-invocation-key-missing".into())),
        Err(error) => Err(StepStop::Failed(error)),
    };
    match run {
        Ok(crate::atoms::envelope::CompareOutcome::Current | crate::atoms::envelope::CompareOutcome::Planned) => {
            let observation = initial_slot.borrow().clone().ok_or("hermes-maintenance-initial-observation-missing")?;
            if observation.changed && !apply {
                receipt(&owner,
                    &request,
                    &observation,
                    false,
                    None,
                )?;
                return Ok((
                    OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: true,
                        message: "hermes-maintenance-drift-observed-no-write".into(),
                        command: None,
                    },
                    BTreeMap::new(),
                ));
            }
            if observation.changed {
                return Err("hermes-maintenance-diff-lost-before-action".into());
            }
            Ok((
                OperationOutcome {
                    ok: true,
                    changed: false,
                    skipped: !apply,
                    message: "hermes-maintenance-current".into(),
                    command: None,
                },
                BTreeMap::from([("byte_equal_paths_set_aside".into(), Value::from(observation.byte_equal_paths_set_aside as u64))]),
            ))
        }
        Ok(crate::atoms::envelope::CompareOutcome::Different) => {
            let movement = movement_slot.borrow().clone().ok_or("hermes-maintenance-movement-missing")?;
            let initial = initial_slot
                .borrow()
                .clone()
                .ok_or("hermes-maintenance-initial-observation-missing")?;
            let mut movement = movement;
            let mut outputs = BTreeMap::new();
            if let Some(permit) = daily_permit.as_mut() {
                if movement.ok && movement.changed && movement.stage == "complete" {
                    match movement.post_sha.as_deref() {
                        Some(post_sha) => match permit.record_proven_move(post_sha) {
                            Ok(recorded) => outputs = recorded,
                            Err(error) => {
                                let message = format!(
                                    "hermes-maintenance-daily-window-record-persistence-failed: {error}"
                                );
                                movement.stage = "daily-window-record-persistence-failed".into();
                                movement.error = Some(message.clone());
                                outputs = BTreeMap::from([
                                    (
                                        "reason".into(),
                                        Value::String("record-persistence-failed".into()),
                                    ),
                                    ("zone_source".into(), Value::String("/etc/localtime".into())),
                                    ("post_sha".into(), Value::String(post_sha.into())),
                                    (
                                        "record_path".into(),
                                        Value::String(permit.record_path().into()),
                                    ),
                                    ("error".into(), Value::String(error)),
                                ]);
                            }
                        },
                        None => {
                            let error = "hermes-maintenance-daily-window-post-sha-missing";
                            movement.ok = false;
                            movement.stage = "daily-window-record-persistence-failed".into();
                            movement.error = Some(error.into());
                            outputs = BTreeMap::from([
                                (
                                    "reason".into(),
                                    Value::String("record-persistence-failed".into()),
                                ),
                                ("error".into(), Value::String(error.into())),
                            ]);
                        }
                    }
                }
            }
            receipt(&owner,
                &request,
                &initial,
                apply,
                Some(&movement),
            )?;
            Ok((
                OperationOutcome {
                    ok: movement.ok,
                    changed: movement.changed,
                    skipped: false,
                    message: movement
                        .error
                        .clone()
                        .unwrap_or_else(|| "hermes-maintenance-native-update-proved".into()),
                    command: None,
                },
                outputs,
            ))
        }
        Ok(other) => Err(format!("hermes-maintenance-unexpected-outcome-{other:?}")),
        Err(StepStop::Held(hold)) => {
            let message = match hold {
                gateway_hold::Hold::Working(units) => {
                    format!("hermes-maintenance-held-hermes-working reason=working units={units}")
                }
                gateway_hold::Hold::Silent => "hermes-maintenance-held-hermes-working reason=silent".into(),
            };
            let stillness = crate::atoms::ask::caduceus_http::hermes_stillness_message();
            Ok((
                OperationOutcome {
                    ok: true,
                    changed: false,
                    skipped: true,
                    message: format!("{message} {stillness}"),
                    command: None,
                },
                BTreeMap::new(),
            ))
        }
        Err(StepStop::Failed(original_error)) => {
            let initial = initial_slot.borrow().clone();
            let mut movement = movement_slot.borrow().clone();
            let error = original_error;
            if let (Some(initial), Some(movement)) = (initial.as_ref(), movement.as_mut()) {
                receipt(&owner,
                    &request,
                    initial,
                    apply,
                    Some(movement),
                )?;
            } else {
                failure(&owner,
                    &request,
                    initial.as_ref(),
                    apply,
                    "observe-or-act",
                    &error,
                    &source_skipped.borrow(),
                )?;
            }
            Err(error)
        }
    }
}

enum StepStop {
    Held(gateway_hold::Hold),
    Failed(String),
}

impl From<String> for StepStop {
    fn from(error: String) -> Self {
        Self::Failed(error)
    }
}

fn daily_window_deferred_outcome(outputs: &BTreeMap<String, Value>) -> OperationOutcome {
    let text = |key: &str| {
        outputs
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    };
    let message = format!(
        "hermes-maintenance-daily-window-deferred reason={} local_date={} local_time={} zone_source={} next_window_start={}",
        text("reason"),
        text("local_date"),
        text("local_time"),
        text("zone_source"),
        text("next_window_start"),
    );
    let message = outputs
        .get("post_sha")
        .and_then(Value::as_str)
        .map(|post_sha| format!("{message} post_sha={post_sha}"))
        .unwrap_or(message);
    OperationOutcome {
        ok: true,
        changed: false,
        skipped: true,
        message,
        command: None,
    }
}

pub(crate) fn validate_daily_window_args(args: &BTreeMap<String, Value>) -> Result<(), String> {
    daily_window::validate_args(args)
}

pub(crate) fn validate_args(args: &BTreeMap<String, Value>) -> Result<(), String> {
    validate_daily_window_args(args)?;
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
        .get("upstream_url")
        .is_some_and(|value| value.as_str().is_none())
    {
        return Err("upstream-url-must-be-string".into());
    }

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
    let allowed_external = PathBuf::from(format!("/home/{owner}/.local/bin/hermes"));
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

fn official_url(url: &str) -> bool {
    matches!(
        url.trim_end_matches('/'),
        OFFICIAL_URL
            | OFFICIAL_URL_NO_GIT
            | OFFICIAL_SSH_SCP
            | OFFICIAL_SSH_SCP_NO_GIT
            | OFFICIAL_SSH
            | OFFICIAL_SSH_NO_GIT
    )
}

fn receipt(owner: &OwnerContext,
    request: &Request,
    observation: &Observation,
    apply: bool,
    movement: Option<&Movement>,
) -> Result<(), String> {
    let receipt = match movement {
        Some(movement) => RunReceipt {
            ok: movement.ok,
            apply,
            changed: movement.changed,
            status: if movement.ok {
                "updated"
            } else if movement.stage == "rolled-back" {
                "rolled-back"
            } else {
                "failed"
            }
            .into(),
            owner: owner.name.clone(),
            uid: owner.uid,
            home: owner.home.to_string_lossy().into_owned(),
            timeout_secs: UPDATER_TIMEOUT_SECS,
            source_root: observation.source_root.to_string_lossy().into_owned(),
            launcher: observation.launcher.to_string_lossy().into_owned(),
            candidate_resolution: if observation.source_selection.catalog.declared { "declared-candidates" } else { "legacy-single-url" },
            candidate_taken: Some(observation.source_selection.candidate.url.clone()),
            candidates_skipped: observation.source_selection.skipped.clone(),
            pre_sha: Some(movement.pre_sha.clone()),
            origin_before: Some(observation.origin_before.clone()),
            selected_origin: Some(observation.source_selection.candidate.url.clone()),
            target_sha: Some(movement.target_sha.clone()),
            post_sha: movement.post_sha.clone(),
            movement: movement.movement.clone(),
            stage: movement.stage.clone(),
            updater_exit_code: movement.updater_exit_code,
            restart_obligation_settle: movement.restart_obligation_settle.clone(),
            updater_stdout_tail: movement.updater_stdout_tail.clone(),
            updater_stderr_tail: movement.updater_stderr_tail.clone(),
            restored_launchers: movement.restored_launchers.clone(),
            stash_names_created: movement.stash_names_created.clone(),
            byte_equal_paths_set_aside: observation.byte_equal_paths_set_aside,
            stash_restore_sha: movement.stash_restore_sha.clone(),
            stash_restore_outcome: movement.stash_restore_outcome.clone(),
            preserved_refs_created: movement.preserved_refs_created.clone(),
            config_sha256_before: movement.config_sha256_before.clone(),
            config_sha256_after: movement.config_sha256_after.clone(),
            env_sha256_before: movement.env_sha256_before.clone(),
            env_sha256_after: movement.env_sha256_after.clone(),
            duration_ms: movement.duration_ms,
            native_update_receipt_path: movement.native_update_receipt_path.clone(),
            launcher_sha256_before: Some(observation.launcher_sha256.clone()),
            launcher_sha256_after: fs::read(&observation.launcher)
                .ok()
                .map(|bytes| digest(&bytes)),
            branch_before: observation.branch.clone(),
            reasons: observation.reasons.clone(),
            error: movement.error.clone(),
        },
        None => RunReceipt {
            ok: true,
            apply,
            changed: false,
            status: if apply { "current" } else { "proposal" }.into(),
            owner: owner.name.clone(),
            uid: owner.uid,
            home: owner.home.to_string_lossy().into_owned(),
            timeout_secs: UPDATER_TIMEOUT_SECS,
            source_root: observation.source_root.to_string_lossy().into_owned(),
            launcher: observation.launcher.to_string_lossy().into_owned(),
            candidate_resolution: if observation.source_selection.catalog.declared { "declared-candidates" } else { "legacy-single-url" },
            candidate_taken: Some(observation.source_selection.candidate.url.clone()),
            candidates_skipped: observation.source_selection.skipped.clone(),
            pre_sha: Some(observation.anchor_sha.clone()),
            origin_before: Some(observation.origin_before.clone()),
            selected_origin: Some(observation.source_selection.candidate.url.clone()),
            target_sha: Some(observation.target_sha.clone()),
            post_sha: Some(observation.anchor_sha.clone()),
            movement: "none".into(),
            stage: "observe".into(),
            updater_exit_code: None,
            restart_obligation_settle: None,
            updater_stdout_tail: String::new(),
            updater_stderr_tail: String::new(),
            restored_launchers: Vec::new(),
            stash_names_created: Vec::new(),
            byte_equal_paths_set_aside: observation.byte_equal_paths_set_aside,
            stash_restore_sha: None,
            stash_restore_outcome: None,
            preserved_refs_created: Vec::new(),
            config_sha256_before: None,
            config_sha256_after: None,
            env_sha256_before: None,
            env_sha256_after: None,
            duration_ms: 0,
            native_update_receipt_path: None,
            launcher_sha256_before: Some(observation.launcher_sha256.clone()),
            launcher_sha256_after: Some(observation.launcher_sha256.clone()),
            branch_before: observation.branch.clone(),
            reasons: observation.reasons.clone(),
            error: None,
        },
    };
    write_receipt(request, &receipt)
}

fn failure(owner: &OwnerContext,
    request: &Request,
    observation: Option<&Observation>,
    apply: bool,
    stage: &str,
    error: &str,
    skipped: &[String],
) -> Result<(), String> {
    let receipt = RunReceipt {
        ok: false,
        apply,
        changed: false,
        status: "failed".into(),
        byte_equal_paths_set_aside: observation.map_or(0, |value| value.byte_equal_paths_set_aside),
        owner: owner.name.clone(),
        uid: owner.uid,
        home: owner.home.to_string_lossy().into_owned(),
        timeout_secs: UPDATER_TIMEOUT_SECS,
        source_root: request.source_root.to_string_lossy().into_owned(),
        launcher: request.launcher.to_string_lossy().into_owned(),
        candidate_resolution: match observation {
            Some(value) if value.source_selection.catalog.declared => "declared-candidates",
            Some(_) => "legacy-single-url",
            None if !skipped.is_empty() => "attempted-candidates",
            None => "unresolved",
        },
        candidate_taken: observation.map(|value| value.source_selection.candidate.url.clone()),
        candidates_skipped: observation.map(|value| value.source_selection.skipped.clone()).unwrap_or_else(|| skipped.to_vec()),
        origin_before: observation.map(|value| value.origin_before.clone()),
        selected_origin: observation.map(|value| value.source_selection.candidate.url.clone()),
        pre_sha: observation.map(|value| value.anchor_sha.clone()),
        target_sha: observation.map(|value| value.target_sha.clone()),
        post_sha: observation.map(|value| value.anchor_sha.clone()),
        movement: "none".into(),
        stage: stage.into(),
        updater_exit_code: None,
        restart_obligation_settle: None,
        updater_stdout_tail: String::new(),
        updater_stderr_tail: String::new(),
        restored_launchers: Vec::new(),
        stash_names_created: Vec::new(),
        stash_restore_sha: None,
        stash_restore_outcome: None,
        preserved_refs_created: Vec::new(),
        config_sha256_before: None,
        config_sha256_after: None,
        env_sha256_before: None,
        env_sha256_after: None,
        duration_ms: 0,
        native_update_receipt_path: None,
        launcher_sha256_before: observation.map(|value| value.launcher_sha256.clone()),
        launcher_sha256_after: observation.map(|value| value.launcher_sha256.clone()),
        branch_before: observation.and_then(|value| value.branch.clone()),
        reasons: observation
            .map(|value| value.reasons.clone())
            .unwrap_or_default(),
        error: Some(error.to_owned()),
    };
    write_receipt(request, &receipt)
}

fn write_receipt(request: &Request, receipt: &RunReceipt) -> Result<(), String> {
    prepare_receipt_directory(&request.receipt_dir, request.receipt_custody)?;
    validate_receipt_output_custody(request)?;
    let receipt_path = request
        .receipt_dir
        .join(format!("{}.json", request.receipt_name));
    let mut bytes = serde_json::to_vec_pretty(receipt).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    atomic_write_owned(
        &receipt_path,
        &bytes,
        request.receipt_custody.uid,
        request.receipt_custody.gid,
        0o644,
    )?;
    let log = Path::new("harmonia");
    crate::atoms::attest::attest(
        &log,
        &crate::atoms::Receipt {
            atom: "hermes-maintenance".into(),
            ok: receipt.ok,
            drift: if receipt.changed {
                crate::atoms::Drift::File {
                    expected_sha256: receipt.target_sha.clone().unwrap_or_default(),
                    actual_sha256: receipt.post_sha.clone(),
                }
            } else {
                crate::atoms::Drift::Current
            },
            message: format!(
                "status={} changed={} stage={}",
                receipt.status, receipt.changed, receipt.stage
            ),
        },
        &[], receipt.changed)?;
    Ok(())
}

fn validate_receipt_shapes_readonly(request: &Request) -> Result<(), String> {
    if !request.receipt_dir.is_absolute() {
        return Err("managed-directory-must-be-absolute".into());
    }
    let mut current = PathBuf::new();
    for component in request.receipt_dir.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(format!(
                    "managed-directory-path-not-real-directory-{}",
                    current.display()
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(format!("receipt-directory-observe-failed: {error}")),
        }
    }
    Ok(())
}

fn validate_receipt_output_custody(request: &Request) -> Result<(), String> {
    request.receipt_custody.validate_current()?;
    validate_receipt_shapes_readonly(request)?;
    match fs::symlink_metadata(&request.receipt_dir) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == request.receipt_custody.uid
                && metadata.gid() == request.receipt_custody.gid =>
        {
            validate_receipt_file_shape(
                &request
                    .receipt_dir
                    .join(format!("{}.json", request.receipt_name)),
                request.receipt_custody,
                "native-receipt-file",
            )?;
            validate_receipt_file_shape(
                &request.receipt_dir.join("harmonia"),
                request.receipt_custody,
                "native-receipt-log",
            )?;
        }
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            return Err("receipt-directory-not-engine-controlled".into());
        }
        Ok(_) => return Err("managed-directory-path-not-real-directory".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err("receipt-directory-unavailable".into());
        }
        Err(error) => return Err(format!("receipt-directory-observe-failed: {error}")),
    }
    Ok(())
}

fn validate_receipt_file_shape(
    path: &Path,
    custody: ReceiptCustody,
    label: &str,
) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == custody.uid
                && metadata.gid() == custody.gid
                && metadata.nlink() == 1 =>
        {
            Ok(())
        }
        Ok(_) => Err(format!("{label}-not-engine-controlled")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{label}-observe-failed: {error}")),
    }
}

fn prepare_receipt_directory(path: &Path, custody: ReceiptCustody) -> Result<(), String> {
    let witness = projectio::engine_state_witness();
    if !path.is_absolute() {
        return Err("managed-directory-must-be-absolute".into());
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(format!(
                    "managed-directory-path-not-real-directory-{}",
                    current.display()
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                projectio::engine_make_dir(&witness, &current)
                    .map_err(|error| format!("receipt-directory-create-failed: {error}"))?;
                own_path(&witness, &current, custody.uid, custody.gid, 0o700, true)?;
            }
            Err(error) => return Err(format!("receipt-directory-observe-failed: {error}")),
        }
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != custody.uid
        || metadata.gid() != custody.gid
    {
        return Err("receipt-directory-not-engine-controlled".into());
    }
    Ok(())
}

fn own_path(witness: &EngineStateWitness, path: &Path, uid: u32, gid: u32, mode: u32, record: bool) -> Result<(), String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    let recorded = record.then_some(path);
    projectio::act_fd_owner(witness, &file, uid, gid, recorded)
        .map_err(|error| format!("managed-path-owner-assignment-failed: {error}"))?;
    projectio::act_fd_mode(witness, &file, mode, recorded)
        .map_err(|error| error.to_string())
}

fn atomic_write_owned(
    path: &Path,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<(), String> {
    let witness = projectio::engine_state_witness();
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == uid
                && metadata.gid() == gid
                && metadata.nlink() == 1 => {}
        Ok(_) => return Err("native-receipt-file-not-engine-controlled".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("receipt-file-observe-failed: {error}")),
    }
    let parent = path.parent().ok_or("native-receipt-parent-missing")?;
    let temp = parent.join(format!(
        ".hermes-maintenance-receipt-{}-{}.tmp",
        std::process::id(),
        now_nanos()?
    ));
    let parent_fd = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|error| format!("native-receipt-temp-create-failed: {error}"))?;
    let file = projectio::act_at_create_new(&witness, &parent_fd, temp.file_name().ok_or("native-receipt-temp-name-missing")?, mode, None)
        .map_err(|error| format!("native-receipt-temp-create-failed: {error}"))?;
    let result = (|| -> Result<(), String> {
        projectio::act_fd_write(&witness, &file, bytes, None).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if (metadata.uid(), metadata.gid()) != (uid, gid) {
            projectio::act_fd_owner(&witness, &file, uid, gid, None)
                .map_err(|error| format!("native-receipt-temp-owner-assignment-failed: {error}"))?;
        }
        projectio::act_fd_mode(&witness, &file, mode, None)
            .map_err(|error| error.to_string())?;
        Ok(())
    })();
    if let Err(error) = result {
        drop(file);
        let _ = projectio::act_scratch_remove(&witness, &temp);
        return Err(error);
    }
    drop(file);
    projectio::engine_rename(&witness, &temp, path, true, false).map_err(|error| {
        let _ = projectio::act_scratch_remove(&witness, &temp);
        format!("native-receipt-atomic-promote-failed: {error}")
    })?;
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|error| format!("native-receipt-parent-sync-failed: {error}"))
}


fn digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    hex(&hash)
}
fn hex(bytes: &[u8]) -> String {
    const H: &[u8] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(H[(byte >> 4) as usize] as char);
        output.push(H[(byte & 0x0f) as usize] as char);
    }
    output
}
