use super::*;
use super::observe_native::{
    canonical_install_root, canonical_parent_file, inspect_native_install_state,
    local_work_status, read_owner_file, reject_symlink_components, source_status_is_clean,
    static_runnable_probe, update_marker_present, updater_is_live, validate_launcher_binding,
    validate_origin,
};
use super::source_catalog;

const GATEWAY_UNIT: &str = "hermes-gateway.service";

struct GatewayUnitSnapshot {
    bytes: Vec<u8>,
    mode: u32,
    gid: u32,
}

fn fd_child(directory: &File, name: &OsStr) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name)
}

fn gateway_unit_parent(owner: &OwnerContext) -> std::io::Result<Option<File>> {
    use std::path::Component;
    let path = owner.home.join(".config/systemd/user");
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(std::io::Error::other("gateway-unit-parent-not-absolute"));
    }
    let mut directory = File::open("/")?;
    for component in components {
        let Component::Normal(name) = component else {
            return Err(std::io::Error::other("gateway-unit-parent-invalid-component"));
        };
        directory = match crate::atoms::ask::open_read_only_with_flags(
            &fd_child(&directory, name),
            libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) {
            Ok(next) => next,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
    }
    Ok(Some(directory))
}

fn gateway_unit_bytes(path: &Path, observed: &fs::Metadata) -> std::io::Result<Vec<u8>> {
    let file = crate::atoms::ask::open_read_only_with_flags(
        path, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    )?;
    let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.uid(), m.gid(), m.mode(), m.ctime(), m.ctime_nsec());
    if identity(&file.metadata()?) != identity(observed) {
        return Err(std::io::Error::other("gateway-unit-changed-before-read"));
    }
    let mut bytes = Vec::new();
    file.take(LAUNCHER_MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LAUNCHER_MAX_BYTES || identity(&fs::symlink_metadata(path)?) != identity(observed) {
        return Err(std::io::Error::other("gateway-unit-oversized-or-changed-during-read"));
    }
    Ok(bytes)
}

fn snapshot_gateway_unit(owner: &OwnerContext) -> std::io::Result<Option<GatewayUnitSnapshot>> {
    let Some(directory) = gateway_unit_parent(owner)? else { return Ok(None); };
    let path = fd_child(&directory, OsStr::new(GATEWAY_UNIT));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && metadata.uid() == owner.uid => metadata,
        Ok(_) => return Err(std::io::Error::other("gateway-unit-not-owner-controlled-regular-file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(Some(GatewayUnitSnapshot {
        bytes: gateway_unit_bytes(&path, &metadata)?,
        mode: metadata.mode() & 0o7777,
        gid: metadata.gid(),
    }))
}

fn restore_gateway_unit(
    owner: &OwnerContext,
    snapshot: &GatewayUnitSnapshot,
) -> std::io::Result<()> {
    let directory = gateway_unit_parent(owner)?
        .ok_or_else(|| std::io::Error::other("gateway-unit-parent-disappeared"))?;
    let name = OsStr::new(GATEWAY_UNIT);
    let path = fd_child(&directory, name);
    let matches_snapshot = |metadata: &fs::Metadata, gid| {
        metadata.is_file() && metadata.uid() == owner.uid && metadata.gid() == gid
            && metadata.mode() & 0o7777 == snapshot.mode
            && metadata.len() == snapshot.bytes.len() as u64
    };
    match fs::symlink_metadata(&path) {
        Ok(metadata) if matches_snapshot(&metadata, snapshot.gid) => {
            if gateway_unit_bytes(&path, &metadata)? == snapshot.bytes {
                return Ok(());
            }
        }
        Ok(_) => {} // Replace the directory entry, never follow it.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let temporary = unique_name(".hermes-gateway-restore");
    let temporary = OsStr::new(&temporary);
    let file = attest::engine_at_create_new(&directory, temporary, 0o600, None)?;
    let temporary_path = fd_child(&directory, temporary);
    let named_temporary = owner.home.join(".config/systemd/user").join(temporary);
    let result = (|| {
        attest::engine_fd_write(&file, &snapshot.bytes, None)?;
        let metadata = file.metadata()?;
        if (metadata.uid(), metadata.gid()) != (owner.uid, owner.gid) {
            attest::engine_fd_owner(&file, owner.uid, owner.gid, None)?;
        }
        attest::engine_fd_mode(&file, snapshot.mode, None)?;
        file.sync_all()?;
        let named_parent = gateway_unit_parent(owner)?
            .ok_or_else(|| std::io::Error::other("gateway-unit-parent-disappeared"))?;
        let pinned = directory.metadata()?;
        let named = named_parent.metadata()?;
        if (pinned.dev(), pinned.ino()) != (named.dev(), named.ino()) {
            return Err(std::io::Error::other("gateway-unit-parent-changed-before-restore"));
        }
        crate::atoms::ask::check_at_identity(&directory, temporary, &file, &named_temporary)?;
        attest::engine_at_rename(&directory, temporary, &directory, name, None, None)?;
        directory.sync_all()?;
        let named_parent = gateway_unit_parent(owner)?
            .ok_or_else(|| std::io::Error::other("gateway-unit-parent-disappeared"))?;
        let named_path = fd_child(&named_parent, name);
        let restored = fs::symlink_metadata(&named_path)?;
        if !matches_snapshot(&restored, owner.gid) || gateway_unit_bytes(&named_path, &restored)? != snapshot.bytes {
            return Err(std::io::Error::other("gateway-unit-restore-readback-mismatch"));
        }
        Ok(())
    })();
    if let Err(cause) = result {
        if fs::symlink_metadata(&temporary_path).ok().zip(file.metadata().ok())
            .is_some_and(|(named, held)| (named.dev(), named.ino()) == (held.dev(), held.ino()))
        {
            attest::engine_at_unlink(&directory, temporary, false, None)
                .map_err(|error| std::io::Error::other(format!("{cause}; gateway-unit-temp-cleanup-failed: {error}")))?;
        }
        return Err(cause);
    }
    Ok(())
}


pub(super) struct CapturedOutput {
    pub(super) status: CapturedStatus,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}
pub(super) struct CapturedStatus {
    pub(super) success: bool,
    pub(super) code: Option<i32>,
}
impl CapturedStatus {
    pub(super) fn success(&self) -> bool {
        self.success
    }
    pub(super) fn code(&self) -> Option<i32> {
        self.code
    }
}

fn owner_environment(owner: &OwnerContext) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("HOME".into(), owner.home.to_string_lossy().into_owned()),
        ("USER".into(), owner.name.clone()),
        ("LOGNAME".into(), owner.name.clone()),
        (
            "XDG_CONFIG_HOME".into(),
            owner.home.join(".config").to_string_lossy().into_owned(),
        ),
        ("PATH".into(), OWNER_PATH.into()),
        (
            "HERMES_HOME".into(),
            owner.hermes_home.to_string_lossy().into_owned(),
        ),
        (
            "TMPDIR".into(),
            owner
                .home
                .join(".cache/hermes-maintenance/tmp")
                .to_string_lossy()
                .into_owned(),
        ),
    ])
}

pub(super) fn run_owner_command(owner: &OwnerContext,
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: BTreeMap<String, String>,
    timeout_secs: u64,
) -> Result<CapturedOutput, String> {
    let mut env = owner_environment(&owner);
    env.extend(extra_env);
    let cwd = cwd
        .map(|path| {
            path.to_str()
                .ok_or_else(|| "maintenance-command-cwd-not-utf8".to_string())
        })
        .transpose()?;
    let output = crate::atoms::command::capture_bytes_with_command_bearer_and_env(
        program,
        args,
        cwd,
        &owner.command_bearer,
        env,
        timeout_secs,
        COMMAND_OUTPUT_LIMIT,
    )?;
    Ok(CapturedOutput {
        status: CapturedStatus {
            success: output.status.success(),
            code: output.status.code(),
        },
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

// Only names are observed; the upstream process owns the record and its bytes.
fn restart_obligation_stands(dir: &Path) -> Result<bool, ()> {
    let entries = match crate::atoms::ask::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(()),
    };
    for entry in entries {
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        let bytes = name.as_bytes();
        if bytes.starts_with(b"host-update-restart") && bytes.ends_with(b".json") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn settle_restart_obligation(
    owner: &OwnerContext,
    launcher: &Path,
    cwd: &Path,
    updater_env: &BTreeMap<String, String>,
) -> String {
    let mut env = owner_environment(owner);
    env.extend(updater_env.clone());
    let dir = if let Some(dir) = env.get("HERMES_GATEWAY_LOCK_DIR").filter(|s| !s.is_empty()) {
        PathBuf::from(dir)
    } else {
        let state = env.get("XDG_STATE_HOME").map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| owner.home.join(".local/state"));
        state.join("hermes/gateway-locks")
    };
    match restart_obligation_stands(&dir) {
        Ok(false) => "stood=false launch=false".into(),
        Err(()) => "stood=unknown launch=false".into(),
        Ok(true) => {
            let result = run_owner_command(owner,
                &launcher.to_string_lossy(),
                &["gateway", "--help"],
                Some(cwd),
                updater_env.clone(),
                60,
            );
            let exit = match result {
                Ok(output) => output.status.code().map(|code| code.to_string()).unwrap_or_else(|| "signal".into()),
                Err(_) => "error-or-timeout".into(),
            };
            let after = match restart_obligation_stands(&dir) {
                Ok(true) => "true",
                Ok(false) => "false",
                Err(()) => "unknown",
            };
            format!("stood=true launch=true exit={exit} after={after}")
        }
    }
}

struct UpdaterOutput {
    status: CapturedStatus,
    stdout_tail: String,
    stderr_tail: String,
    error: Option<String>,
}

fn run_owner_updater(owner: &OwnerContext,
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: BTreeMap<String, String>,
    timeout_secs: u64,
) -> Result<UpdaterOutput, String> {
    let mut env = owner_environment(&owner);
    env.extend(extra_env);
    let cwd = cwd
        .map(|path| {
            path.to_str()
                .ok_or_else(|| "maintenance-command-cwd-not-utf8".to_string())
        })
        .transpose()?;
    let output = crate::atoms::command::capture_bytes_with_command_bearer_and_env_tail(
        program,
        args,
        cwd,
        &owner.command_bearer,
        env,
        timeout_secs,
        COMMAND_OUTPUT_LIMIT,
        UPDATER_OUTPUT_TAIL_BYTES,
    )?;
    Ok(UpdaterOutput {
        status: CapturedStatus {
            success: output
                .status
                .as_ref()
                .is_some_and(std::process::ExitStatus::success),
            code: output.status.as_ref().and_then(std::process::ExitStatus::code),
        },
        stdout_tail: bounded_utf8_tail(&output.stdout_tail, UPDATER_OUTPUT_TAIL_BYTES),
        stderr_tail: bounded_utf8_tail(&output.stderr_tail, UPDATER_OUTPUT_TAIL_BYTES),
        error: output.error,
    })
}

fn bounded_utf8_tail(bytes: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut start = text.len();
    for (index, _) in text.char_indices().rev() {
        if text.len() - index > limit {
            break;
        }
        start = index;
    }
    text[start..].to_owned()
}


#[derive(Debug, Clone)]
pub(super) struct RollbackSnapshot {
    source_root: PathBuf,
    launcher: PathBuf,
    launcher_directory: PathBuf,
    launcher_directory_mode: u32,
    launcher_directory_uid: u32,
    launcher_directory_gid: u32,
    launcher_directory_dev: u64,
    launcher_directory_ino: u64,
    pre_sha: String,
    origin_before: String,
    selected_origin: String,
    branch: Option<String>,
    launchers: Vec<LauncherSnapshot>,
    owner_uid: u32,
}

#[derive(Debug, Clone)]
struct LauncherSnapshot {
    path: PathBuf,
    bytes: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone)]
struct LauncherDirectorySnapshot {
    path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct RestoredLauncher {
    path: String,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UntrackedWorkSnapshot {
    path: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    symlink: bool,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalWorkSnapshot {
    status: Vec<u8>,
    staged_diff: Vec<u8>,
    worktree_diff: Vec<u8>,
    untracked: Vec<UntrackedWorkSnapshot>,
}

#[derive(Debug, Clone)]
pub(crate) struct Movement {
    pub(crate) pre_sha: String,
    pub(crate) target_sha: String,
    pub(crate) post_sha: Option<String>,
    pub(crate) movement: String,
    pub(crate) stage: String,
    pub(crate) updater_exit_code: Option<i32>,
    pub(crate) restart_obligation_settle: Option<String>,
    pub(crate) updater_stdout_tail: String,
    pub(crate) updater_stderr_tail: String,
    pub(super) restored_launchers: Vec<RestoredLauncher>,
    pub(crate) stash_names_created: Vec<String>,
    pub(crate) stash_restore_sha: Option<String>,
    pub(crate) stash_restore_outcome: Option<String>,
    pub(crate) preserved_refs_created: Vec<String>,
    pub(crate) config_sha256_before: Option<String>,
    pub(crate) config_sha256_after: Option<String>,
    pub(crate) env_sha256_before: Option<String>,
    pub(crate) env_sha256_after: Option<String>,
    pub(crate) duration_ms: u128,
    pub(crate) native_update_receipt_path: Option<String>,
    pub(crate) changed: bool,
    pub(crate) ok: bool,
    pub(crate) error: Option<String>,
    pub(super) snapshot: Option<RollbackSnapshot>,
}

#[derive(Clone, Copy)]
enum ApplyStage {
    PreAction,
    PreserveHeadRef,
    PreserveLocalWorktree,
    OriginSelection,
    NativeUpdate,
    PostUpdateProof,
}

impl ApplyStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::PreAction => "pre-action",
            Self::PreserveHeadRef => "preserve-head-ref",
            Self::PreserveLocalWorktree => "preserve-local-worktree",
            Self::OriginSelection => "origin-selection",
            Self::NativeUpdate => "native-update",
            Self::PostUpdateProof => "post-update-proof",
        }
    }

    fn failed(self, cause: impl Into<String>) -> ApplyError {
        ApplyError::RollbackRequired { stage: self, cause: cause.into() }
    }
}

enum LiveUpdaterRetry {
    BeforeStash,
    AfterStash,
    AfterStashCheckFailed(String),
}

enum ApplyError {
    Retry(LiveUpdaterRetry),
    RollbackRequired { stage: ApplyStage, cause: String },
}

pub(super) fn apply(owner: &OwnerContext,
    invocation: &InvocationKey,
    _software: &SoftwareApplyAuthorization,
    request: &Request,
    observed: &Observation,
    expected_basename: &str,
) -> Result<Movement, String> {
    let started = Instant::now();
    if owner.name != observed.owner || owner.uid != observed.owner_uid {
        return Err("failed-stage=custody-owner-binding predecessor=preserved".into());
    }
    validate_caller_identity(&owner)
        .map_err(|_| "failed-stage=custody-euid predecessor=preserved".to_string())?;
    prepare_receipt_directory(&request.receipt_dir, request.receipt_custody)?;
    validate_receipt_output_custody(request)?;
    let current_origin = validate_origin(owner, &observed.source_root, &observed.source_selection.catalog)
        .map_err(|error| format!("failed-stage=foreign-origin predecessor=preserved: {error}"))?;
    if current_origin != observed.origin_before {
        return Err("failed-stage=origin-changed predecessor=preserved".into());
    }

    if updater_is_live(&observed.source_root, &owner)? {
        return Err("failed-stage=native-updater-live-retry predecessor=preserved".into());
    }
    if canonical_install_root(&request.source_root, owner.uid)? != observed.source_root
        || canonical_parent_file(&request.launcher, expected_basename)? != observed.launcher
    {
        return Err("failed-stage=pre-action-custody-binding predecessor=preserved".into());
    }
    let pre_sha = git_text(owner, &observed.source_root, &["rev-parse", "HEAD"])?;
    if pre_sha != observed.anchor_sha {
        return Err("failed-stage=pre-action-source-changed predecessor=preserved".into());
    }
    let launcher_bytes = crate::atoms::ask::bytes(&observed.launcher).map_err(|error| {
        format!("failed-stage=pre-action-launcher-read predecessor=preserved: {error}")
    })?;
    if digest(&launcher_bytes) != observed.launcher_sha256 {
        return Err("failed-stage=pre-action-launcher-changed predecessor=preserved".into());
    }
    static_runnable_probe(&observed.launcher, &launcher_bytes)?;
    let (launcher_directory, launchers) = snapshot_launchers(
        &observed.launcher,
        &observed.source_root,
        &owner,
        &launcher_bytes,
    )?;
    let gateway_unit = snapshot_gateway_unit(owner).map_err(|error| {
        format!("failed-stage=gateway-unit-snapshot predecessor=preserved: {error}")
    })?;
    let snapshot = RollbackSnapshot {
        source_root: observed.source_root.clone(),
        launcher: observed.launcher.clone(),
        launcher_directory: launcher_directory.path,
        launcher_directory_mode: launcher_directory.mode,
        launcher_directory_uid: launcher_directory.uid,
        launcher_directory_gid: launcher_directory.gid,
        launcher_directory_dev: launcher_directory.dev,
        launcher_directory_ino: launcher_directory.ino,
        pre_sha: pre_sha.clone(),
        origin_before: observed.origin_before.clone(),
        selected_origin: observed.source_selection.candidate.url.clone(),
        branch: observed.branch.clone(),
        launchers,
        owner_uid: owner.uid,
    };
    let mut movement = Movement {
        pre_sha: pre_sha.clone(),
        target_sha: observed.target_sha.clone(),
        post_sha: None,
        movement: "not-started".into(),
        stage: "pre-action".into(),
        updater_exit_code: None,
        restart_obligation_settle: None,
        updater_stdout_tail: String::new(),
        updater_stderr_tail: String::new(),
        restored_launchers: Vec::new(),
        stash_names_created: Vec::new(),
        stash_restore_sha: None,
        stash_restore_outcome: None,
        preserved_refs_created: Vec::new(),
        config_sha256_before: hash_optional_file(&owner.hermes_home.join("config.yaml"))?,
        config_sha256_after: None,
        env_sha256_before: hash_optional_file(&owner.hermes_home.join(".env"))?,
        env_sha256_after: None,
        duration_ms: 0,
        native_update_receipt_path: None,
        changed: false,
        ok: false,
        error: None,
        snapshot: Some(snapshot.clone()),
    };
    let previous_native_receipt =
        latest_native_receipt(&owner.hermes_home.join("logs/update_receipts"));
    let action_scratch = isolated_tempdir(owner)?;
    let mut pre_update_stash_sha = None;
    let mut pre_update_work_snapshot = None;
    let mut pre_update_work_snapshot_error = None;
    let action_result = (|| -> Result<(), ApplyError> {
        let mut stage = ApplyStage::PreAction;
        if updater_is_live(&observed.source_root, &owner).map_err(|cause| stage.failed(cause))? {
            return Err(ApplyError::Retry(LiveUpdaterRetry::BeforeStash));
        }
        stage = ApplyStage::PreserveHeadRef;
        let ref_name = preserve_head_ref(owner, &observed.source_root, &pre_sha).map_err(|cause| stage.failed(cause))?;
        movement.preserved_refs_created.push(ref_name);
        stage = ApplyStage::PreserveLocalWorktree;
        let status = git_output_raw(owner,
            &observed.source_root,
            &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        ).map_err(|cause| stage.failed(cause))?;
        if !status.status.success() {
            return Err(stage.failed("source-status-before-stash-failed"));
        }
        if !local_work_status(owner, &observed.source_root, &status.stdout).map_err(|cause| stage.failed(cause))?.0.is_empty() {
            match snapshot_local_worktree(owner, &observed.source_root) {
                Ok(snapshot) => pre_update_work_snapshot = Some(snapshot),
                Err(error) => pre_update_work_snapshot_error = Some(error),
            }
            let stash_message = unique_name("hermes-maintenance-preserved");
            if updater_is_live(&observed.source_root, &owner).map_err(|cause| stage.failed(cause))? {
                return Err(ApplyError::Retry(LiveUpdaterRetry::BeforeStash));
            }
            let stash = git_output(owner,
                &observed.source_root,
                &[
                    "stash",
                    "push",
                    "--include-untracked",
                    "--message",
                    &stash_message,
                ],
            ).map_err(|cause| stage.failed(cause))?;
            if !stash.status.success() {
                return Err(stage.failed("local-work-stash-failed"));
            }
            let stash_subject = git_text(owner,
                &observed.source_root,
                &["stash", "list", "--format=%gs", "-n", "1"],
            ).map_err(|cause| stage.failed(cause))?;
            if !stash_subject.contains(&stash_message) {
                return Err(stage.failed("local-work-stash-readback-missing"));
            }
            let stash_sha = git_text(owner,
                &observed.source_root,
                &["rev-parse", "--verify", "refs/stash"],
            ).map_err(|cause| stage.failed(cause))?;
            validate_sha(&stash_sha, "stash").map_err(|cause| stage.failed(cause))?;
            let after_stash = git_output_raw(owner,
                &observed.source_root,
                &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
            ).map_err(|cause| stage.failed(cause))?;
            if !after_stash.status.success() || !local_work_status(owner, &observed.source_root, &after_stash.stdout).map_err(|cause| stage.failed(cause))?.0.is_empty() {
                return Err(stage.failed("local-work-stash-incomplete"));
            }
            pre_update_stash_sha = Some(stash_sha.clone());
            movement
                .stash_names_created
                .push(format!("stash@{{0}}:{stash_message}:{stash_sha}"));
        }
        match updater_is_live(&observed.source_root, &owner) {
            Ok(false) => {}
            Ok(true) => return Err(ApplyError::Retry(LiveUpdaterRetry::AfterStash)),
            Err(error) => return Err(ApplyError::Retry(LiveUpdaterRetry::AfterStashCheckFailed(error))),
        }
        stage = ApplyStage::OriginSelection;
        if git_text(owner, &observed.source_root, &["remote", "get-url", "origin"]).map_err(|cause| stage.failed(cause))? != observed.origin_before {
            return Err(stage.failed("origin-changed-by-another-actor"));
        }
        if observed.origin_before != observed.source_selection.candidate.url {
            let set = git_output(owner, &observed.source_root, &["remote", "set-url", "origin", &observed.source_selection.candidate.url]).map_err(|cause| stage.failed(cause))?;
            if !set.status.success() {
                return Err(stage.failed("origin-set-url-failed"));
            }
        }
        if git_text(owner, &observed.source_root, &["remote", "get-url", "origin"]).map_err(|cause| stage.failed(cause))?
            != observed.source_selection.candidate.url
        {
            return Err(stage.failed("selected-origin-effective-url-mismatch"));
        }
        stage = ApplyStage::NativeUpdate;
        let args = [
            "update",
            "--yes",
            "--no-backup",
            "--no-gateway-restart",
            "--branch",
            "main",
        ];
        let mut updater_env = source_catalog::git_environment(&observed.source_selection.candidate).map_err(|cause| stage.failed(cause))?;
        updater_env.insert("TMPDIR".into(), action_scratch.path.to_string_lossy().into_owned());
        let authenticated = updater_env.contains_key("HARMONIA_FORGEJO_TOKEN");
        movement.restart_obligation_settle = Some(settle_restart_obligation(
            &owner,
            &observed.launcher,
            &observed.source_root,
            &updater_env,
        ));
        let result = run_owner_updater(owner,
            &observed.launcher.to_string_lossy(),
            &args,
            Some(&observed.source_root),
            updater_env,
            UPDATER_TIMEOUT_SECS,
        );
        // The updater can change the unit even when it exits unsuccessfully.
        // Restore before interpreting its result or letting the ladder reload systemd.
        if let Some(snapshot) = gateway_unit.as_ref() {
            restore_gateway_unit(owner, snapshot)
                .map_err(|error| stage.failed(format!("gateway-unit-restore-failed: {error}")))?;
        }
        match result {
            Ok(output) => {
                movement.updater_exit_code = output.status.code();
                if !authenticated {
                    movement.updater_stdout_tail = output.stdout_tail.clone();
                    movement.updater_stderr_tail = output.stderr_tail.clone();
                }
                if let Some(error) = output.error {
                    let cause = if authenticated {
                        "native-updater-capture-failed".into()
                    } else {
                        format!("native-updater-capture-failed: {error}")
                    };
                    return Err(stage.failed(cause));
                }
                if !output.status.success() {
                    return Err(stage.failed("native-updater-returned-nonzero"));
                }
            }
            Err(error) => return Err(stage.failed(format!("native-updater-start-failed: {error}"))),
        }
        stage = ApplyStage::PostUpdateProof;
        let post_sha = git_text(owner, &observed.source_root, &["rev-parse", "HEAD"]).map_err(|cause| stage.failed(cause))?;
        validate_sha(&post_sha, "post-update-head").map_err(|cause| stage.failed(cause))?;
        if !is_ancestor(owner, &observed.source_root, &observed.target_sha, &post_sha).map_err(|cause| stage.failed(cause))? {
            return Err(stage.failed("post-update-head-is-not-target-or-descendant"));
        }
        if validate_origin(owner, &observed.source_root, &observed.source_selection.catalog).map_err(|cause| stage.failed(cause))? != observed.source_selection.candidate.url {
            return Err(stage.failed("post-update-origin-changed"));
        }
        let post_branch = git_optional_text(owner,
            &observed.source_root,
            &["symbolic-ref", "--quiet", "--short", "HEAD"],
        ).map_err(|cause| stage.failed(cause))?;
        if post_branch.as_deref() != Some("main") {
            return Err(stage.failed("post-update-branch-is-not-main"));
        }
        let source_status = git_output_raw(owner,
            &observed.source_root,
            &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        ).map_err(|cause| stage.failed(cause))?;
        if !source_status.status.success() {
            return Err(stage.failed("post-update-source-not-clean"));
        }
        let launcher_after = crate::atoms::ask::bytes(&observed.launcher)
            .map_err(|error| format!("post-update-launcher-read-failed: {error}")).map_err(|cause| stage.failed(cause))?;
        validate_launcher_binding(
            &observed.source_root,
            &observed.launcher,
            &owner,
            &launcher_after,
            expected_basename,
        ).map_err(|cause| stage.failed(cause))?;
        static_runnable_probe(&observed.launcher, &launcher_after).map_err(|cause| stage.failed(cause))?;
        let native_state =
            inspect_native_install_state(&observed.source_root, &observed.launcher, &owner, &post_sha, expected_basename).map_err(|cause| stage.failed(cause))?;
        if !native_state.reasons.is_empty() || update_marker_present(&observed.source_root, &owner).map_err(|cause| stage.failed(cause))? {
            return Err(stage.failed(format!(
                "post-update-native-install-not-current reasons={}",
                native_state.reasons.join(",")
            )));
        }
        let (local_status, _) = local_work_status(owner, &observed.source_root, &source_status.stdout).map_err(|cause| stage.failed(cause))?;
        if !source_status_is_clean(&local_status, native_state.stamp_coherent) {
            return Err(stage.failed("post-update-source-not-clean"));
        }
        prove_launch_isolated(owner, &observed.launcher, &observed.source_root).map_err(|cause| stage.failed(cause))?;
        movement.post_sha = Some(post_sha.clone());
        movement.config_sha256_after = hash_optional_file(&owner.hermes_home.join("config.yaml")).map_err(|cause| stage.failed(cause))?;
        movement.env_sha256_after = hash_optional_file(&owner.hermes_home.join(".env")).map_err(|cause| stage.failed(cause))?;
        let current_native_receipt =
            latest_native_receipt(&owner.hermes_home.join("logs/update_receipts"));
        movement.native_update_receipt_path =
            current_native_receipt.filter(|path| Some(path) != previous_native_receipt.as_ref());
        movement.changed = post_sha != pre_sha
            || observed.origin_before != observed.source_selection.candidate.url
            || post_branch != observed.branch
            || digest(&launcher_after) != observed.launcher_sha256
            || native_state.stamp_fields != observed.native_stamp_fields;
        movement.movement = if !movement.changed {
            "native-update-completed-without-installation-movement"
        } else if post_sha != pre_sha {
            "official-main-advanced"
        } else {
            "native-installation-layout-advanced"
        }
        .into();
        movement.ok = true;
        movement.stage = "complete".into();
        Ok(())
    })();
    match action_result {
        Ok(()) => {}
        Err(ApplyError::Retry(retry)) => {
            let (after_stash, cause) = match retry {
                LiveUpdaterRetry::BeforeStash => (false, "native-updater-live-retry".into()),
                LiveUpdaterRetry::AfterStash => (true, "native-updater-live-retry".into()),
                LiveUpdaterRetry::AfterStashCheckFailed(error) => (
                    true,
                    format!("native-updater-live-check-after-stash-failed: {error}"),
                ),
            };
            movement.movement = "retry-live-native-updater".into();
            movement.stage = "live-updater-retry".into();
            movement.post_sha = git_text(owner, &observed.source_root, &["rev-parse", "HEAD"]).ok();
            movement.config_sha256_after =
                hash_optional_file(&owner.hermes_home.join("config.yaml")).ok().flatten();
            movement.env_sha256_after =
                hash_optional_file(&owner.hermes_home.join(".env")).ok().flatten();
            let mut error = format!("failed-stage={}; {cause}", ApplyStage::NativeUpdate.as_str());
            if after_stash {
                if let Some(stash_sha) = pre_update_stash_sha.as_deref() {
                    movement.stash_restore_sha = Some(stash_sha.to_owned());
                    match restore_created_stash(
                        owner,
                        &observed.source_root,
                        stash_sha,
                        pre_update_work_snapshot.as_ref(),
                        pre_update_work_snapshot_error.as_deref(),
                    ) {
                        Ok(()) => movement.stash_restore_outcome = Some("restored-and-verified".into()),
                        Err(debt) => {
                            movement.stash_restore_outcome = Some(format!("restore-refused-debt={debt}"));
                            error = format!("{error}; stash-restore-refused-debt={debt}");
                        }
                    }
                } else {
                    movement.stash_restore_outcome = Some("not-needed-no-stash".into());
                }
            }
            movement.error = Some(error);
        }
        Err(ApplyError::RollbackRequired { stage, cause }) => {
            movement.stage = stage.as_str().into();
            movement.movement = "rolled-back-after-native-update-failure".into();
            let rollback_result = restore_snapshot(owner, invocation, &snapshot, &mut movement);
            movement.post_sha = git_text(owner, &observed.source_root, &["rev-parse", "HEAD"]).ok();
            movement.config_sha256_after =
                hash_optional_file(&owner.hermes_home.join("config.yaml")).ok().flatten();
            movement.env_sha256_after =
                hash_optional_file(&owner.hermes_home.join(".env")).ok().flatten();
            movement.native_update_receipt_path =
                latest_native_receipt(&owner.hermes_home.join("logs/update_receipts"))
                    .filter(|path| Some(path) != previous_native_receipt.as_ref());
            let rollback = match rollback_result {
                Ok(()) => {
                    movement.stage = "rolled-back".into();
                    "rollback=pre-sha-and-launcher-restored-runnable".into()
                }
                Err(error) => format!("rollback-refused-debt={error}"),
            };
            movement.changed = false;
            movement.ok = false;
            movement.error = Some(format!("failed-stage={}; {cause}; {rollback}", stage.as_str()));
        }
    }
    movement.duration_ms = started.elapsed().as_millis();
    Ok(movement)
}

fn snapshot_launchers(
    launcher: &Path,
    source_root: &Path,
    owner: &OwnerContext,
    expected_main_bytes: &[u8],
) -> Result<(LauncherDirectorySnapshot, Vec<LauncherSnapshot>), String> {
    let directory_path = launcher
        .parent()
        .ok_or("launcher-parent-missing")?
        .to_path_buf();
    let directory = launcher_directory_snapshot(&directory_path, owner.uid)?;
    let source_bytes = source_root.as_os_str().as_bytes().to_vec();
    let mut launchers = Vec::new();
    let mut main_included = false;
    let entries = crate::atoms::ask::read_dir(&directory_path)
        .map_err(|error| format!("launcher-directory-census-failed: {error}"))?;
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("launcher-directory-entry-read-failed: {error}"))?;
        let path = entry.path();
        if path == launcher {
            let (bytes, metadata) = read_owner_executable_launcher(&path, owner.uid)?;
            if bytes != expected_main_bytes {
                return Err("pre-action-launcher-changed-during-snapshot".into());
            }
            launchers.push(LauncherSnapshot {
                path,
                bytes,
                mode: metadata.permissions().mode() & 0o7777,
                uid: metadata.uid(),
                gid: metadata.gid(),
            });
            main_included = true;
            continue;
        }
        let metadata = match crate::atoms::ask::nofollow_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("launcher-sibling-observe-failed: {error}")),
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != owner.uid
            || metadata.permissions().mode() & 0o111 == 0
        {
            continue;
        }
        if !file_contains_bytes(&path, &source_bytes, owner.uid)? {
            continue;
        }
        let (bytes, metadata) = read_owner_executable_launcher(&path, owner.uid)?;
        if source_bytes.is_empty()
            || !bytes
                .windows(source_bytes.len())
                .any(|window| window == source_bytes)
        {
            return Err("launcher-source-binding-changed-during-snapshot".into());
        }
        launchers.push(LauncherSnapshot {
            path,
            bytes,
            mode: metadata.permissions().mode() & 0o7777,
            uid: metadata.uid(),
            gid: metadata.gid(),
        });
    }
    if !main_included {
        return Err("declared-launcher-not-in-launcher-directory-census".into());
    }
    verify_launcher_directory(&directory, owner.uid)?;
    Ok((directory, launchers))
}

fn file_contains_bytes(path: &Path, needle: &[u8], owner_uid: u32) -> Result<bool, String> {
    if needle.is_empty() {
        return Ok(false);
    }
    let before = match crate::atoms::ask::nofollow_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("launcher-census-stat-failed: {error}")),
    };
    if !before.is_file()
        || before.file_type().is_symlink()
        || before.uid() != owner_uid
        || before.permissions().mode() & 0o111 == 0
    {
        return Ok(false);
    }
    let mut file = match crate::atoms::ask::open_read_only_with_flags(path, libc::O_NOFOLLOW | libc::O_CLOEXEC)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("launcher-census-open-failed: {error}")),
    };
    let opened = file
        .metadata()
        .map_err(|error| format!("launcher-census-fstat-failed: {error}"))?;
    if !opened.is_file()
        || opened.uid() != owner_uid
        || opened.dev() != before.dev()
        || opened.ino() != before.ino()
    {
        return Ok(false);
    }
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut carry = Vec::with_capacity(needle.len().saturating_sub(1));
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|error| format!("launcher-census-read-failed: {error}"))?;
        if count == 0 {
            return Ok(false);
        }
        let mut window = Vec::with_capacity(carry.len() + count);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buffer[..count]);
        if window
            .windows(needle.len())
            .any(|candidate| candidate == needle)
        {
            return Ok(true);
        }
        let keep = needle.len().saturating_sub(1).min(window.len());
        carry.clear();
        carry.extend_from_slice(&window[window.len() - keep..]);
    }
}

fn launcher_directory_snapshot(
    path: &Path,
    owner_uid: u32,
) -> Result<LauncherDirectorySnapshot, String> {
    let metadata = crate::atoms::ask::nofollow_metadata(path)
        .map_err(|error| format!("launcher-directory-observe-failed: {error}"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != owner_uid {
        return Err("launcher-directory-not-owner-controlled-real-directory".into());
    }
    Ok(LauncherDirectorySnapshot {
        path: path.to_path_buf(),
        mode: metadata.permissions().mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

fn verify_launcher_directory(
    expected: &LauncherDirectorySnapshot,
    owner_uid: u32,
) -> Result<(), String> {
    let current = launcher_directory_snapshot(&expected.path, owner_uid)?;
    if current.mode != expected.mode
        || current.uid != expected.uid
        || current.gid != expected.gid
        || current.dev != expected.dev
        || current.ino != expected.ino
    {
        return Err("rollback-launcher-directory-custody-changed".into());
    }
    Ok(())
}

fn read_owner_executable_launcher(
    path: &Path,
    owner_uid: u32,
) -> Result<(Vec<u8>, fs::Metadata), String> {
    let before = crate::atoms::ask::nofollow_metadata(path)
        .map_err(|error| format!("launcher-snapshot-stat-failed: {error}"))?;
    if !before.is_file()
        || before.file_type().is_symlink()
        || before.uid() != owner_uid
        || before.nlink() != 1
        || before.permissions().mode() & 0o111 == 0
        || before.len() > LAUNCHER_MAX_BYTES
    {
        return Err("launcher-snapshot-file-not-owner-controlled-executable".into());
    }
    let file = crate::atoms::ask::open_read_only_with_flags(path, libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .map_err(|error| format!("launcher-snapshot-open-failed: {error}"))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("launcher-snapshot-fstat-failed: {error}"))?;
    if !opened.is_file()
        || opened.uid() != owner_uid
        || opened.nlink() != 1
        || opened.len() > LAUNCHER_MAX_BYTES
        || opened.dev() != before.dev()
        || opened.ino() != before.ino()
    {
        return Err("launcher-snapshot-file-custody-changed".into());
    }
    let mut bytes = Vec::with_capacity(opened.len().min(LAUNCHER_MAX_BYTES) as usize);
    Read::take(file, LAUNCHER_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("launcher-snapshot-read-failed: {error}"))?;
    if bytes.len() as u64 > LAUNCHER_MAX_BYTES {
        return Err("launcher-size-exceeds-bound".into());
    }
    let after = crate::atoms::ask::nofollow_metadata(path)
        .map_err(|error| format!("launcher-snapshot-readback-stat-failed: {error}"))?;
    if !after.is_file()
        || after.file_type().is_symlink()
        || after.uid() != owner_uid
        || after.nlink() != 1
        || after.dev() != opened.dev()
        || after.ino() != opened.ino()
        || after.len() != bytes.len() as u64
    {
        return Err("launcher-snapshot-file-changed-during-read".into());
    }
    Ok((bytes, opened))
}

fn preserve_head_ref(owner: &OwnerContext, root: &Path, sha: &str) -> Result<String, String> {
    let ref_name = format!(
        "refs/hermes-maintenance/preserved/{}-{}",
        std::process::id(),
        now_nanos()?
    );
    let output = git_output(owner, root, &["update-ref", &ref_name, sha])?;
    if !output.status.success() {
        return Err("pre-update-head-preservation-ref-failed".into());
    }
    if git_text(owner, root, &["rev-parse", "--verify", &ref_name])? != sha {
        return Err("pre-update-head-preservation-ref-readback-mismatch".into());
    }
    Ok(ref_name)
}

fn snapshot_local_worktree(owner: &OwnerContext, root: &Path) -> Result<LocalWorkSnapshot, String> {
    let status = git_output_raw(owner,
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    if !status.status.success() {
        return Err("stash-restore-status-snapshot-failed".into());
    }
    let staged = git_output_raw(owner,
        root,
        &[
            "diff",
            "--cached",
            "--binary",
            "--no-ext-diff",
            "--no-textconv",
        ],
    )?;
    if !staged.status.success() {
        return Err("stash-restore-index-snapshot-failed".into());
    }
    let worktree = git_output_raw(owner,
        root,
        &["diff", "--binary", "--no-ext-diff", "--no-textconv"],
    )?;
    if !worktree.status.success() {
        return Err("stash-restore-worktree-snapshot-failed".into());
    }
    let untracked_output = git_output_raw(owner,
        root,
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "--full-name",
            "-z",
        ],
    )?;
    if !untracked_output.status.success() {
        return Err("stash-restore-untracked-list-snapshot-failed".into());
    }
    let mut untracked = Vec::new();
    for raw_path in untracked_output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        let relative = Path::new(OsStr::from_bytes(raw_path));
        if relative.is_absolute()
            || relative
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err("stash-restore-untracked-path-invalid".into());
        }
        let path = root.join(relative);
        let metadata = crate::atoms::ask::nofollow_metadata(&path)
            .map_err(|error| format!("stash-restore-untracked-stat-failed: {error}"))?;
        let symlink = metadata.file_type().is_symlink();
        let bytes = if symlink {
            crate::atoms::ask::read_link(&path)
                .map_err(|error| format!("stash-restore-untracked-symlink-read-failed: {error}"))?
                .as_os_str()
                .as_bytes()
                .to_vec()
        } else if metadata.is_file() {
            crate::atoms::ask::bytes(&path)
                .map_err(|error| format!("stash-restore-untracked-file-read-failed: {error}"))?
        } else {
            return Err("stash-restore-untracked-entry-not-file-or-symlink".into());
        };
        untracked.push(UntrackedWorkSnapshot {
            path: raw_path.to_vec(),
            mode: metadata.permissions().mode() & 0o7777,
            uid: metadata.uid(),
            gid: metadata.gid(),
            symlink,
            sha256: digest(&bytes),
        });
    }
    let status_readback = git_output_raw(owner,
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    if !status_readback.status.success() || status_readback.stdout != status.stdout {
        return Err("stash-restore-worktree-changed-during-snapshot".into());
    }
    Ok(LocalWorkSnapshot {
        status: status.stdout,
        staged_diff: staged.stdout,
        worktree_diff: worktree.stdout,
        untracked,
    })
}

fn restore_created_stash(owner: &OwnerContext,
    root: &Path,
    stash_sha: &str,
    expected: Option<&LocalWorkSnapshot>,
    snapshot_error: Option<&str>,
) -> Result<(), String> {
    validate_sha(stash_sha, "stash")?;
    let applied = git_output(owner, root, &["stash", "apply", "--index", stash_sha])?;
    if !applied.status.success() {
        return Err(format!(
            "stash-apply-index-failed-exit-{:?}",
            applied.status.code()
        ));
    }
    if let Some(error) = snapshot_error {
        return Err(format!("stash-restore-preimage-unavailable: {error}"));
    }
    let expected = expected.ok_or("stash-restore-preimage-unavailable")?;
    let actual = snapshot_local_worktree(owner, root)?;
    if &actual != expected {
        return Err("stash-restore-index-worktree-untracked-readback-mismatch".into());
    }
    Ok(())
}

fn preserve_post_update_worktree(
    root: &Path,
    movement: &mut Movement,
    owner: &OwnerContext,
) -> Result<(), String> {
    let status = git_output_raw(owner,
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    if !status.status.success() {
        return Err("rollback-post-update-status-failed".into());
    }
    if local_work_status(owner, root, &status.stdout)?.0.is_empty() {
        return Ok(());
    }
    let stash_message = unique_name("hermes-maintenance-post-update-preserved");
    if updater_is_live(root, owner)? {
        return Err("native-updater-live-retry".into());
    }
    let stash = git_output(owner,
        root,
        &[
            "stash",
            "push",
            "--include-untracked",
            "--message",
            &stash_message,
        ],
    )?;
    if !stash.status.success() {
        return Err("rollback-post-update-work-stash-failed".into());
    }
    let stash_subject = git_text(owner, root, &["stash", "list", "--format=%gs", "-n", "1"])?;
    if !stash_subject.contains(&stash_message) {
        return Err("rollback-post-update-work-stash-readback-missing".into());
    }
    let stash_sha = git_text(owner, root, &["rev-parse", "--verify", "refs/stash"])?;
    validate_sha(&stash_sha, "rollback-stash")?;
    let after_stash = git_output_raw(owner,
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    if !after_stash.status.success() || !local_work_status(owner, root, &after_stash.stdout)?.0.is_empty() {
        return Err("rollback-post-update-work-stash-incomplete".into());
    }
    movement
        .stash_names_created
        .push(format!("stash@{{0}}:{stash_message}:{stash_sha}"));
    Ok(())
}

pub(super) fn restore_snapshot(owner: &OwnerContext,
    key: &InvocationKey,
    snapshot: &RollbackSnapshot,
    movement: &mut Movement,
) -> Result<(), String> {
    if owner.uid != snapshot.owner_uid {
        return Err("rollback-owner-binding-changed".into());
    }
    if updater_is_live(&snapshot.source_root, &owner)? {
        return Err("rollback-refused-while-native-updater-live".into());
    }
    let current_origin = git_text(owner, &snapshot.source_root, &["remote", "get-url", "origin"])?;
    if current_origin != snapshot.origin_before && current_origin != snapshot.selected_origin {
        return Err("rollback-origin-changed-by-another-actor".into());
    }
    if current_origin != snapshot.origin_before {
        let restored = git_output(owner, &snapshot.source_root, &["remote", "set-url", "origin", &snapshot.origin_before])?;
        if !restored.status.success() || git_text(owner, &snapshot.source_root, &["remote", "get-url", "origin"])? != snapshot.origin_before {
            return Err("rollback-origin-restore-failed".into());
        }
    }
    if git_text(owner,
        &snapshot.source_root,
        &[
            "cat-file",
            "-e",
            &format!("{}^{{commit}}", snapshot.pre_sha),
        ],
    )
    .is_err()
    {
        return Err("rollback-pre-sha-object-unavailable".into());
    }
    let current_sha = git_text(owner, &snapshot.source_root, &["rev-parse", "HEAD"])?;
    let current_branch = git_optional_text(owner,
        &snapshot.source_root,
        &["symbolic-ref", "--quiet", "--short", "HEAD"],
    )?;
    if current_sha != snapshot.pre_sha || current_branch != snapshot.branch {
        preserve_post_update_worktree(&snapshot.source_root, movement, owner)?;
        if let Some(branch) = snapshot.branch.as_deref() {
            let exists = git_output(owner,
                &snapshot.source_root,
                &[
                    "show-ref",
                    "--verify",
                    "--quiet",
                    &format!("refs/heads/{branch}"),
                ],
            )?;
            if exists.status.code() == Some(0) {
                if updater_is_live(&snapshot.source_root, &owner)? {
                    return Err("native-updater-live-retry".into());
                }
                let switched = git_output(owner,
                    &snapshot.source_root,
                    &["switch", "--quiet", "--force", "--", branch],
                )?;
                if !switched.status.success() {
                    return Err("rollback-original-branch-switch-failed".into());
                }
                if updater_is_live(&snapshot.source_root, &owner)? {
                    return Err("native-updater-live-retry".into());
                }
                let reset = git_output(owner,
                    &snapshot.source_root,
                    &["reset", "--hard", &snapshot.pre_sha],
                )?;
                if !reset.status.success() {
                    return Err("rollback-source-reset-failed".into());
                }
            } else {
                if updater_is_live(&snapshot.source_root, &owner)? {
                    return Err("native-updater-live-retry".into());
                }
                let create = git_output(owner,
                    &snapshot.source_root,
                    &[
                        "switch",
                        "--quiet",
                        "--force",
                        "-c",
                        branch,
                        &snapshot.pre_sha,
                    ],
                )?;
                if !create.status.success() {
                    return Err("rollback-original-branch-recreate-failed".into());
                }
            }
        } else {
            if updater_is_live(&snapshot.source_root, &owner)? {
                return Err("native-updater-live-retry".into());
            }
            let switched = git_output(owner,
                &snapshot.source_root,
                &[
                    "switch",
                    "--quiet",
                    "--force",
                    "--detach",
                    &snapshot.pre_sha,
                ],
            )?;
            if !switched.status.success() {
                return Err("rollback-detached-head-restore-failed".into());
            }
        }
    }
    if git_text(owner, &snapshot.source_root, &["rev-parse", "HEAD"])? != snapshot.pre_sha
        || git_optional_text(owner,
            &snapshot.source_root,
            &["symbolic-ref", "--quiet", "--short", "HEAD"],
        )? != snapshot.branch
    {
        return Err("rollback-source-sha-or-branch-readback-mismatch".into());
    }
    let directory = LauncherDirectorySnapshot {
        path: snapshot.launcher_directory.clone(),
        mode: snapshot.launcher_directory_mode,
        uid: snapshot.launcher_directory_uid,
        gid: snapshot.launcher_directory_gid,
        dev: snapshot.launcher_directory_dev,
        ino: snapshot.launcher_directory_ino,
    };
    let mut main_bytes = None;
    for launcher in &snapshot.launchers {
        if updater_is_live(&snapshot.source_root, &owner)? {
            return Err("native-updater-live-retry".into());
        }
        let restored = restore_launcher(key, launcher, &directory, owner.uid)?;
        if restored != launcher.bytes {
            return Err(format!(
                "rollback-launcher-byte-readback-mismatch-{}",
                launcher.path.display()
            ));
        }
        movement.restored_launchers.push(RestoredLauncher {
            path: launcher.path.to_string_lossy().into_owned(),
            sha256: digest(&restored),
        });
        if launcher.path == snapshot.launcher {
            main_bytes = Some(restored);
        }
    }
    let main_bytes = main_bytes.ok_or("rollback-main-launcher-snapshot-missing")?;
    static_runnable_probe(&snapshot.launcher, &main_bytes)?;
    prove_launch_isolated(owner, &snapshot.launcher, &snapshot.source_root)?;
    Ok(())
}

fn restore_launcher(
    key: &InvocationKey,
    snapshot: &LauncherSnapshot,
    directory: &LauncherDirectorySnapshot,
    owner_uid: u32,
) -> Result<Vec<u8>, String> {
    verify_launcher_directory(directory, owner_uid)?;
    let original_target = restorable_launcher_identity(&snapshot.path, owner_uid)?;
    let basename = snapshot
        .path
        .file_name()
        .ok_or("rollback-launcher-basename-missing")?;
    let temp = directory.path.join(format!(
        ".hermes-maintenance-rollback-{}-{}-{}.tmp",
        std::process::id(),
        now_nanos()?,
        basename.to_string_lossy()
    ));
    let parent = crate::atoms::ask::open_read_only_with_flags(&directory.path, libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .map_err(|error| format!("rollback-launcher-temp-create-failed: {error}"))?;
    let file = attest::engine_at_create_new(&parent, temp.file_name().ok_or("rollback-launcher-basename-missing")?, snapshot.mode, None)
        .map_err(|error| format!("rollback-launcher-temp-create-failed: {error}"))?;
    let write_result = (|| -> Result<(), String> {
        attest::engine_fd_write(&file, &snapshot.bytes, None)
            .map_err(|error| error.to_string())?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if (metadata.uid(), metadata.gid()) != (snapshot.uid, snapshot.gid) {
            attest::engine_fd_owner(&file, snapshot.uid, snapshot.gid, None)
                .map_err(|error| format!("rollback-launcher-owner-restore-failed: {error}"))?;
        }
        attest::engine_fd_mode(&file, snapshot.mode, None)
            .map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        Ok(())
    })();
    if let Err(error) = write_result {
        drop(file);
        let _ = attest::scratch_remove(&temp);
        return Err(error);
    }
    drop(file);
    verify_launcher_directory(directory, owner_uid)?;
    if restorable_launcher_identity(&snapshot.path, owner_uid)? != original_target {
        let _ = attest::scratch_remove(&temp);
        return Err("rollback-launcher-target-changed-before-promote".into());
    }
    crate::tools::files::rename_lanes(key, &temp, &snapshot.path, true, false).map_err(|error| {
        let _ = attest::scratch_remove(&temp);
        format!("rollback-launcher-atomic-rename-failed: {error}")
    })?;
    verify_launcher_directory(directory, owner_uid)?;
    File::open(&directory.path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("rollback-launcher-parent-sync-failed: {error}"))?;
    let (restored, metadata) = read_owner_executable_launcher(&snapshot.path, owner_uid)?;
    if restored != snapshot.bytes
        || metadata.permissions().mode() & 0o7777 != snapshot.mode
        || metadata.uid() != snapshot.uid
        || metadata.gid() != snapshot.gid
    {
        return Err("rollback-launcher-readback-mismatch".into());
    }
    Ok(restored)
}

fn restorable_launcher_identity(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<(u64, u64)>, String> {
    match crate::atoms::ask::nofollow_metadata(path) {
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == owner_uid
                && metadata.nlink() == 1 =>
        {
            Ok(Some((metadata.dev(), metadata.ino())))
        }
        Ok(_) => Err("rollback-launcher-target-custody-changed".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("rollback-launcher-stat-failed: {error}")),
    }
}

pub(super) fn git_text(owner: &OwnerContext, root: &Path, args: &[&str]) -> Result<String, String> {
    let output = git_output(owner, root, args)?;
    if !output.status.success() {
        return Err(format!(
            "git-command-failed-{}-exit-{:?}",
            args.join("-"),
            output.status.code()
        ));
    }
    String::from_utf8(output.stdout)
        .map(|text| text.trim().to_owned())
        .map_err(|_| "git-command-output-not-utf8".into())
}
pub(super) fn git_optional_text(owner: &OwnerContext, root: &Path, args: &[&str]) -> Result<Option<String>, String> {
    let output = git_output(owner, root, args)?;
    match output.status.code() {
        Some(0) => String::from_utf8(output.stdout)
            .map(|text| Some(text.trim().to_owned()))
            .map_err(|_| "git-command-output-not-utf8".into()),
        Some(1) => Ok(None),
        code => Err(format!(
            "git-command-failed-{}-exit-{code:?}",
            args.join("-")
        )),
    }
}
pub(super) fn git_output(owner: &OwnerContext, root: &Path, args: &[&str]) -> Result<CapturedOutput, String> {
    let root = root.to_str().ok_or("maintenance-git-path-not-utf8")?;
    let mut argv = vec!["-C", root];
    argv.extend_from_slice(args);
    run_owner_command(owner,
        "git",
        &argv,
        None,
        BTreeMap::from([
            ("GIT_OPTIONAL_LOCKS".into(), "0".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
        ]),
        UPDATER_TIMEOUT_SECS,
    )
}
pub(super) fn git_output_raw(owner: &OwnerContext, root: &Path, args: &[&str]) -> Result<Output, String> {
    let root = root.to_str().ok_or("maintenance-git-path-not-utf8")?;
    let mut argv = vec!["-C", root];
    argv.extend_from_slice(args);
    let mut env = owner_environment(&owner);
    env.insert("GIT_OPTIONAL_LOCKS".into(), "0".into());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    crate::atoms::command::capture_bytes_with_command_bearer_and_env(
        "git",
        &argv,
        None,
        &owner.command_bearer,
        env,
        UPDATER_TIMEOUT_SECS,
        COMMAND_OUTPUT_LIMIT,
    )
}
pub(super) fn is_ancestor(owner: &OwnerContext, root: &Path, older: &str, newer: &str) -> Result<bool, String> {
    let output = git_output(owner, root, &["merge-base", "--is-ancestor", older, newer])?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        code => Err(format!("git-ancestry-check-failed-exit-{code:?}")),
    }
}
pub(super) fn validate_sha(value: &str, label: &str) -> Result<(), String> {
    if matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!("{label}-sha-invalid"))
    }
}

fn prove_launch_isolated(owner: &OwnerContext, launcher: &Path, source_root: &Path) -> Result<(), String> {
    let temp = isolated_tempdir(owner)?;
    let hermes_home = temp.path.join("hermes-home");
    let config_home = temp.path.join("config");
    let data_home = temp.path.join("data");
    let state_home = temp.path.join("state");
    let cache_home = temp.path.join("cache");
    let tmp_dir = temp.path.join("tmp");
    for path in [
        &hermes_home,
        &config_home,
        &data_home,
        &state_home,
        &cache_home,
        &tmp_dir,
    ] {
        attest::scratch_make_dir_new(path)
            .map_err(|error| format!("isolated-profile-directory-create-failed: {error}"))?;
        own_path(
            path,
            owner.uid,
            owner.gid,
            0o700,
            false,
        )?;
    }
    // Both the native launcher and the born venv fallback can enter Hermes's
    // dependency manager. Preserve its committed selection when one exists;
    // a legacy installation with no selection still gets the isolated probe.
    stage_isolated_native_dependency_selection(source_root, &hermes_home, &owner)?;
    let output = run_owner_command(owner,
        &launcher.to_string_lossy(),
        &["--version"],
        Some(source_root),
        BTreeMap::from([
            (
                "HOME".into(),
                hermes_home.to_string_lossy().into_owned(),
            ),
            (
                "HERMES_HOME".into(),
                hermes_home.to_string_lossy().into_owned(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                config_home.to_string_lossy().into_owned(),
            ),
            (
                "XDG_DATA_HOME".into(),
                data_home.to_string_lossy().into_owned(),
            ),
            (
                "XDG_STATE_HOME".into(),
                state_home.to_string_lossy().into_owned(),
            ),
            (
                "XDG_CACHE_HOME".into(),
                cache_home.to_string_lossy().into_owned(),
            ),
            ("TMPDIR".into(), tmp_dir.to_string_lossy().into_owned()),
            ("HERMES_DISABLE_LAZY_INSTALLS".into(), "1".into()),
            ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
        ]),
        120,
    )?;
    if output.status.success() {
        Ok(())
    } else {
        Err("isolated-launch-version-probe-failed".into())
    }
}

fn stage_isolated_native_dependency_selection(
    source_root: &Path,
    isolated_hermes_home: &Path,
    owner: &OwnerContext,
) -> Result<(), String> {
    let canonical_root = crate::atoms::ask::canonicalize_path(source_root)
        .map_err(|error| format!("isolated-native-source-root-unavailable: {error}"))?;
    let canonical_text = canonical_root
        .to_str()
        .ok_or("isolated-native-source-root-not-utf8")?;
    let install_digest = digest(canonical_text.as_bytes());
    let install_key = &install_digest[..16];
    let source_install = owner.hermes_home.join("installs").join(install_key);
    reject_symlink_components(&source_install)
        .map_err(|_| "isolated-native-install-state-not-real")?;
    let source_facts = source_install.join("facts.json");
    let Some(facts) = read_owner_file(
        &source_facts,
        owner,
        4 * 1024 * 1024,
        "isolated-native-runtime-facts",
    )? else {
        return Ok(());
    };
    let parsed = serde_json::from_slice::<Value>(&facts)
        .map_err(|_| "isolated-native-runtime-facts-invalid")?;
    let environment = parsed
        .get("packages")
        .and_then(|packages| packages.get("venv"))
        .and_then(|venv| venv.get("environment"))
        .and_then(Value::as_str)
        .ok_or("isolated-native-dependency-selection-missing")?;
    let environment = Path::new(environment);
    if !environment.is_absolute() {
        return Err("isolated-native-dependency-environment-not-absolute".into());
    }

    let source_generations = source_install.join("environments");
    reject_symlink_components(&source_generations)
        .map_err(|_| "isolated-native-environments-path-not-real")?;
    let canonical_generations = crate::atoms::ask::canonicalize_path(&source_generations)
        .map_err(|error| format!("isolated-native-environments-unavailable: {error}"))?;
    let canonical_environment = crate::atoms::ask::canonicalize_path(environment)
        .map_err(|error| format!("isolated-native-dependency-environment-unavailable: {error}"))?;
    let environment_metadata = crate::atoms::ask::nofollow_metadata(&canonical_environment)
        .map_err(|error| format!("isolated-native-dependency-environment-stat-failed: {error}"))?;
    if !canonical_environment.starts_with(&canonical_generations)
        || !environment_metadata.is_dir()
        || environment_metadata.file_type().is_symlink()
        || environment_metadata.uid() != owner.uid
        || !crate::atoms::ask::metadata(&canonical_environment.join("pyvenv.cfg")).is_ok_and(|metadata| metadata.is_file())
    {
        return Err("isolated-native-dependency-environment-not-owner-controlled".into());
    }

    let isolated_installs = isolated_hermes_home.join("installs");
    attest::scratch_make_dir_new(&isolated_installs)
        .map_err(|error| format!("isolated-native-installs-create-failed: {error}"))?;
    own_path(&isolated_installs, owner.uid, owner.gid, 0o700, false)?;
    let isolated_install = isolated_installs.join(install_key);
    attest::scratch_make_dir_new(&isolated_install)
        .map_err(|error| format!("isolated-native-install-create-failed: {error}"))?;
    own_path(&isolated_install, owner.uid, owner.gid, 0o700, false)?;
    // Upstream resolves the selected venv and requires it below the active install state's
    // environments directory. Keep its facts bytes unchanged and expose only that path in the
    // temporary home; the dependency generation itself remains in the owner's store.
    attest::scratch_symlink(
        &canonical_generations,
        &isolated_install.join("environments"),
    )
    .map_err(|error| format!("isolated-native-environments-link-failed: {error}"))?;
    write_isolated_owner_file(&isolated_install.join("facts.json"), &facts, owner)
}

fn write_isolated_owner_file(
    path: &Path,
    bytes: &[u8],
    owner: &OwnerContext,
) -> Result<(), String> {
    let parent = path.parent().ok_or("isolated-native-facts-parent-missing")?;
    let directory = crate::atoms::ask::open_read_only_with_flags(parent, libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .map_err(|error| format!("isolated-native-facts-create-failed: {error}"))?;
    let file = attest::engine_at_create_new(&directory, path.file_name().ok_or("isolated-native-facts-name-missing")?, 0o600, None)
        .map_err(|error| format!("isolated-native-facts-create-failed: {error}"))?;
    attest::engine_fd_write(&file, bytes, None)
        .map_err(|error| format!("isolated-native-facts-write-failed: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("isolated-native-facts-sync-failed: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("isolated-native-facts-stat-failed: {error}"))?;
    if (metadata.uid(), metadata.gid()) != (owner.uid, owner.gid) {
        attest::engine_fd_owner(&file, owner.uid, owner.gid, None)
            .map_err(|error| format!("isolated-native-facts-owner-assignment-failed: {error}"))?;
    }
    attest::engine_fd_mode(&file, 0o600, None)
        .map_err(|error| format!("isolated-native-facts-mode-set-failed: {error}"))
}

struct ScopedTempDir {
    path: PathBuf,
    created_parents: Vec<PathBuf>,
}
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = attest::scratch_remove_tree(&self.path);
        for parent in self.created_parents.iter().rev() {
            let _ = attest::scratch_remove_dir(parent);
        }
    }
}
fn isolated_tempdir(owner: &OwnerContext) -> Result<ScopedTempDir, String> {
    let base = owner.home.join(".cache/hermes-maintenance/tmp");
    let created_parents =
        create_owned_directory_tree_track(&base, &owner.home, owner.uid, owner.gid)?;
    for _ in 0..128 {
        let path = base.join(format!(
            "hermes-maintenance-{}-{}-{}",
            std::process::id(),
            now_nanos()?,
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        match attest::scratch_make_dir_new(&path) {
            Ok(()) => {
                own_path(&path, owner.uid, owner.gid, 0o700, false)?;
                return Ok(ScopedTempDir {
                    path,
                    created_parents,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("isolated-temporary-directory-failed: {error}")),
        }
    }
    Err("isolated-temporary-directory-name-collision-limit".into())
}
fn create_owned_directory_tree_track(
    path: &Path,
    owner_home: &Path,
    uid: u32,
    gid: u32,
) -> Result<Vec<PathBuf>, String> {
    if !path.is_absolute() || !owner_home.is_absolute() || !path.starts_with(owner_home) {
        return Err("temporary-parent-outside-owner-home".into());
    }
    let mut current = PathBuf::new();
    let mut created = Vec::new();
    for component in path.components() {
        current.push(component);
        match crate::atoms::ask::nofollow_metadata(&current) {
            Ok(metadata) => {
                if !metadata.is_dir()
                    || metadata.file_type().is_symlink()
                    || (current.starts_with(owner_home) && metadata.uid() != uid)
                {
                    return Err(format!(
                        "temporary-parent-not-owner-controlled-{}",
                        current.display()
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                attest::scratch_make_dir_new(&current)
                    .map_err(|error| format!("temporary-parent-create-failed: {error}"))?;
                own_path(&current, uid, gid, 0o700, false)?;
                created.push(current.clone());
            }
            Err(error) => return Err(format!("temporary-parent-observe-failed: {error}")),
        }
    }
    Ok(created)
}

fn hash_optional_file(path: &Path) -> Result<Option<String>, String> {
    match crate::atoms::ask::nofollow_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            let bytes =
                crate::atoms::ask::bytes(path).map_err(|error| format!("config-hash-read-failed: {error}"))?;
            Ok(Some(digest(&bytes)))
        }
        Ok(_) => Err("config-hash-path-not-regular-file".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("config-hash-observe-failed: {error}")),
    }
}

fn latest_native_receipt(directory: &Path) -> Option<String> {
    let entries = crate::atoms::ask::read_dir(directory).ok()?;
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            let unique_name = name.strip_prefix("update_")?.strip_suffix(".json")?;
            if unique_name.is_empty() {
                return None;
            }
            let metadata = crate::atoms::ask::nofollow_metadata(&entry.path()).ok()?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return None;
            }
            Some((metadata.modified().ok()?, entry.path()))
        })
        .max_by(|(left_modified, left_path), (right_modified, right_path)| {
            left_modified
                .cmp(right_modified)
                .then_with(|| left_path.cmp(right_path))
        })
        .map(|(_, path)| path.to_string_lossy().into_owned())
}

fn unique_name(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        now_nanos().unwrap_or_default()
    )
}
pub(super) fn now_nanos() -> Result<u128, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos())
}
