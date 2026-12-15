use super::*;
use super::transact_update::{
    run_owner_command, CapturedOutput, git_optional_text, git_output, git_output_raw, git_text,
    is_ancestor, validate_sha,
};

#[derive(Debug, Clone)]
pub(crate) struct Observation {
    pub(crate) owner: String,
    pub(crate) owner_uid: u32,
    pub(crate) source_root: PathBuf,
    pub(crate) launcher: PathBuf,
    pub(crate) anchor_sha: String,
    pub(crate) target_sha: String,
    pub(super) source_selection: source_catalog::Selection,
    pub(super) origin_before: String,
    pub(crate) launcher_sha256: String,
    pub(crate) branch: Option<String>,
    pub(super) native_stamp_fields: Option<InstallStampFields>,
    pub(super) byte_equal_paths_set_aside: usize,
    pub(crate) changed: bool,
    pub(crate) reasons: Vec<String>,
}

/// Invocation-local identity binding; the installed HEAD is expected to move
/// between the first and post-action observations.
#[derive(Debug, Clone)]
pub(crate) struct ObservationBinding {
    owner: String,
    declared_source_root: PathBuf,
    declared_launcher: PathBuf,
    source_root: PathBuf,
    launcher: PathBuf,
    owner_uid: u32,
    target_sha: String,
    source_selection: source_catalog::Selection,
}

pub(super) fn observe(owner: &OwnerContext,
    request: &Request,
    retained: &mut Option<ObservationBinding>,
    skipped: &mut Vec<String>,
) -> Result<Observation, String> {
    if request.branch != "main" {
        return Err("upstream-branch-must-be-main".into());
    }
    if owner.name != request.owner {
        return Err("maintenance-observation-custody-binding-changed".into());
    }
    validate_caller_identity(&owner)?;
    let first = retained.is_none();
    let root = canonical_install_root(&request.source_root, owner.uid)?;
    let launcher = canonical_parent_file(&request.launcher)?;
    let catalog = if let Some(binding) = retained.as_ref() {
        binding.source_selection.catalog.clone()
    } else {
        source_catalog::Catalog::load()?
    };
    if !catalog.allows(&request.upstream_url) {
        return Err("upstream-url-not-declared".into());
    }
    let origin_before = validate_origin(owner, &root, &catalog)?;
    if updater_is_live(&root, &owner)? {
        return Err("native-updater-live-retry".into());
    }
    let selection = if let Some(binding) = retained.as_ref() {
        if binding.owner != request.owner
            || binding.declared_source_root != request.source_root
            || binding.declared_launcher != request.launcher
            || binding.source_root != root
            || binding.launcher != launcher
            || binding.owner_uid != owner.uid
        {
            return Err("maintenance-observation-custody-binding-changed".into());
        }
        binding.source_selection.clone()
    } else {
        catalog.select(owner, skipped)?
    };
    if validate_origin(owner, &root, &catalog)? != origin_before {
        return Err("origin-changed-during-observation".into());
    }
    let target_sha = selection.target_sha.clone();
    let pre_sha = git_text(owner, &root, &["rev-parse", "HEAD"])?;
    validate_sha(&pre_sha, "installed-head")?;
    let branch = git_optional_text(owner, &root, &["symbolic-ref", "--quiet", "--short", "HEAD"])?;
    let status = git_output_raw(owner,
        &root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    if !status.status.success() {
        return Err("installed-source-status-failed".into());
    }
    let launcher_meta = fs::symlink_metadata(&launcher)
        .map_err(|error| format!("launcher-observe-failed: {error}"))?;
    if !launcher_meta.is_file()
        || launcher_meta.file_type().is_symlink()
        || launcher_meta.uid() != owner.uid
        || launcher_meta.nlink() != 1
        || launcher_meta.permissions().mode() & 0o111 == 0
    {
        return Err("launcher-not-owner-controlled-executable-regular-file".into());
    }
    let launcher_bytes =
        fs::read(&launcher).map_err(|error| format!("launcher-read-failed: {error}"))?;
    if launcher_bytes.len() > 1024 * 1024 {
        return Err("launcher-size-exceeds-bound".into());
    }
    validate_launcher_binding(&root, &launcher, &owner, &launcher_bytes)?;
    static_runnable_probe(&launcher, &launcher_bytes)?;
    let native_state = inspect_native_install_state(&root, &launcher, &owner, &pre_sha)?;
    let (local_status, byte_equal_paths_set_aside) = local_work_status(owner, &root, &status.stdout)?;
    let dirty = !source_status_is_clean(&local_status, native_state.stamp_coherent);
    let mut reasons = native_state.reasons.clone();
    if origin_before != selection.candidate.url {
        reasons.push("origin-differs-from-declared-source".into());
    }
    let target_or_retained_descendant =
        pre_sha == target_sha || (!first && is_ancestor(owner, &root, &target_sha, &pre_sha)?);
    if !target_or_retained_descendant {
        reasons.push("installed-head-differs-from-official-main".into());
    }
    if branch.as_deref() != Some("main") {
        reasons.push("installed-checkout-not-main".into());
    }
    if dirty {
        reasons.push("installed-worktree-dirty".into());
    }
    if update_marker_present(&root, &owner)? {
        reasons.push("native-update-marker-present".into());
    }
    let observation = Observation {
        owner: request.owner.clone(),
        owner_uid: owner.uid,
        source_root: root.clone(),
        launcher: launcher.clone(),
        anchor_sha: pre_sha,
        target_sha: target_sha.clone(),
        source_selection: selection.clone(),
        origin_before,
        launcher_sha256: digest(&launcher_bytes),
        branch,
        native_stamp_fields: native_state.stamp_fields.clone(),
        byte_equal_paths_set_aside,
        changed: !reasons.is_empty(),
        reasons,
    };
    if first {
        *retained = Some(ObservationBinding {
            owner: request.owner.clone(),
            declared_source_root: request.source_root.clone(),
            declared_launcher: request.launcher.clone(),
            source_root: root,
            launcher,
            owner_uid: owner.uid,
            target_sha,
            source_selection: selection,
        });
    }
    Ok(observation)
}

pub(super) fn canonical_install_root(path: &Path, owner_uid: u32) -> Result<PathBuf, String> {
    let canonical = canonical_install_root_path(path)?;
    let metadata = fs::symlink_metadata(&canonical)
        .map_err(|error| format!("hermes-install-root-stat-failed: {error}"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != owner_uid {
        return Err("hermes-install-root-not-owner-controlled".into());
    }
    if !canonical.join(".git").exists() {
        return Err("hermes-install-not-installed".into());
    }
    Ok(canonical)
}

pub(super) fn canonical_install_root_path(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "hermes-install-not-installed".to_string()
        } else {
            format!("hermes-install-root-unavailable: {error}")
        }
    })
}

pub(super) fn canonical_parent_file(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("launcher-must-be-absolute".into());
    }
    if path.file_name().and_then(OsStr::to_str) != Some("hermes") {
        return Err("launcher-basename-must-be-hermes".into());
    }
    let parent = path
        .parent()
        .ok_or("launcher-parent-missing")?
        .canonicalize()
        .map_err(|error| format!("launcher-parent-unavailable: {error}"))?;
    let full = parent.join(path.file_name().ok_or("launcher-basename-missing")?);
    let metadata = fs::symlink_metadata(&full).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "hermes-install-not-installed".to_string()
        } else {
            format!("launcher-unavailable: {error}")
        }
    })?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("launcher-must-be-regular-nonsymlink".into());
    }
    Ok(full)
}

pub(super) fn validate_launcher_binding(
    root: &Path,
    launcher: &Path,
    owner: &OwnerContext,
    bytes: &[u8],
) -> Result<(), String> {
    let internal = root.join(".hermes/bin/hermes");
    let external = owner.home.join(".local/bin/hermes");
    if launcher == internal {
        return Ok(());
    }
    if launcher != external {
        return Err(format!(
            "hermes-maintenance-launcher-declaration-not-converging: {}",
            launcher.display()
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "launcher-not-recognized-text")?;
    let root_text = root.to_string_lossy();
    let internal_text = internal.to_string_lossy();
    let bound_to_root = text.contains(internal_text.as_ref())
        || (text.contains(root_text.as_ref())
            && (text.contains("venv/bin/hermes")
                || text.contains("hermes_cli.main")
                || text.contains("cd ")
                || text.contains("cd\\t")));
    if !bound_to_root {
        return Err("external-launcher-does-not-bind-declared-install".into());
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(super) struct NativeInstallState {
    pub(super) stamp_fields: Option<InstallStampFields>,
    pub(super) stamp_coherent: bool,
    pub(super) reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InstallStampFields {
    commit: Option<Value>,
    branch: Option<Value>,
    dirty: Option<Value>,
    schema_version: Option<Value>,
    update_mechanism: Option<Value>,
}

impl InstallStampFields {
    fn from_stamp(stamp: &Value) -> Self {
        let mut commit = stamp.get("commit").cloned();
        if let Some(Value::String(value)) = &mut commit {
            *value = value.to_ascii_lowercase();
        }
        Self {
            commit,
            branch: stamp.get("branch").cloned(),
            dirty: stamp.get("dirty").cloned(),
            schema_version: stamp.get("schemaVersion").cloned(),
            update_mechanism: stamp.get("updateMechanism").cloned(),
        }
    }
}

/// Read the native source-install identity and managed runtime without
/// executing Hermes or creating an observation profile. Upstream's plain
/// `--version` path is not an observation: its update check writes a cache.
pub(super) fn inspect_native_install_state(
    root: &Path,
    launcher: &Path,
    owner: &OwnerContext,
    head: &str,
) -> Result<NativeInstallState, String> {
    let internal_launcher = root.join(".hermes/bin/hermes");
    let external_launcher = owner.home.join(".local/bin/hermes");
    let layout = if launcher == internal_launcher {
        "native-internal".to_owned()
    } else if launcher == external_launcher {
        "native-external".to_owned()
    } else {
        "legacy".to_owned()
    };
    let mut reasons = Vec::new();
    if layout == "legacy" {
        reasons.push("legacy-install-layout".into());
    }

    // Upstream may ignore this generated stamp in Git; validate its bytes independently.
    let stamp_path = root.join("install-stamp.json");
    let stamp_bytes = read_owner_file(&stamp_path, owner, 1024 * 1024, "native-install-stamp")?;
    let mut stamp_fields = None;
    let mut stamp_coherent = false;
    // Native bootstrap installs may omit runtimeDir; their managed tools live outside source_root.
    let mut runtime_root = owner.hermes_home.join("tools");
    match stamp_bytes {
        Some(bytes) => {
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(stamp) if stamp.is_object() => {
                    stamp_fields = Some(InstallStampFields::from_stamp(&stamp));
                    let commit = stamp.get("commit").and_then(Value::as_str);
                    stamp_coherent = stamp.get("schemaVersion").and_then(Value::as_u64) == Some(2)
                        && commit.is_some_and(|value| value.eq_ignore_ascii_case(head))
                        && stamp.get("updateMechanism").and_then(Value::as_str) == Some("self")
                        && stamp.get("dirty").and_then(Value::as_bool) == Some(false)
                        && stamp.get("branch").and_then(Value::as_str) == Some("main");
                    if !stamp_coherent {
                        reasons.push("native-install-stamp-not-coherent".into());
                    }
                    match stamp.get("runtimeDir") {
                        None | Some(Value::Null) => {}
                        Some(Value::String(value)) if !value.is_empty() => {
                            let declared = PathBuf::from(value);
                            runtime_root = if declared.is_absolute() {
                                declared
                            } else {
                                root.join(declared)
                            };
                        }
                        Some(_) => reasons.push("native-runtime-directory-invalid".into()),
                    }
                }
                _ => reasons.push("native-install-stamp-invalid".into()),
            }
        }
        None => reasons.push("native-install-stamp-missing".into()),
    }

    let facts_path = runtime_root.join("facts.json");
    if reject_symlink_components(&runtime_root).is_err() {
        reasons.push("native-runtime-path-not-real".into());
    } else {
        match read_owner_file(&facts_path, owner, 4 * 1024 * 1024, "native-runtime-facts")? {
            Some(bytes) => {
                let entry = serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .and_then(|facts| {
                        facts
                            .get("packages")?
                            .get("python")?
                            .get("entry")?
                            .as_str()
                            .map(str::to_owned)
                    });
                let Some(entry) = entry else {
                    reasons.push("native-runtime-python-entry-missing".into());
                    return Ok(NativeInstallState {
                        stamp_fields,
                        stamp_coherent,
                        reasons,
                    });
                };
                let entry_path = Path::new(&entry);
                if entry_path.is_absolute()
                    || entry_path.components().any(|component| {
                        !matches!(component, std::path::Component::Normal(_))
                    })
                {
                    reasons.push("native-runtime-python-entry-invalid".into());
                } else {
                    let python = runtime_root.join(entry_path).join("bin/python3");
                    if canonical_runtime_executable(&python, owner).is_err() {
                        reasons.push("native-runtime-python-not-runnable".into());
                    }
                }
            }
            None => reasons.push("native-runtime-facts-missing".into()),
        }
    }

    Ok(NativeInstallState {
        stamp_fields,
        stamp_coherent,
        reasons,
    })
}

fn git_path_output(owner: &OwnerContext, root: &Path, args: &[&str], path: &[u8]) -> Result<CapturedOutput, String> {
    if let Ok(path) = std::str::from_utf8(path) {
        let mut argv = args.to_vec();
        argv.extend(["--", path]);
        return git_output(owner, root, &argv);
    }
    // The command API accepts UTF-8 argv. Encode non-UTF-8 path bytes as
    // shell printf octals, then pass them as one quoted Git argument.
    let encoded: String = path.iter().map(|byte| format!("\\0{byte:03o}")).collect();
    let script = "p=$(printf '%bX' \"$1\"); p=${p%X}; shift; exec git \"$@\" -- \"$p\"";
    let mut argv = vec!["-c", script, "git-path", encoded.as_str()];
    argv.extend_from_slice(args);
    run_owner_command(owner, "sh", &argv, Some(root), BTreeMap::from([
        ("GIT_OPTIONAL_LOCKS".into(), "0".into()),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
    ]), UPDATER_TIMEOUT_SECS)
}

fn raw_file_matches_head(owner: &OwnerContext, root: &Path, raw_path: &[u8]) -> Result<bool, String> {
    let relative = Path::new(OsStr::from_bytes(raw_path));
    if relative.is_absolute() || relative.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
        return Ok(false);
    }
    match fs::symlink_metadata(root.join(relative)) {
        Ok(value) if value.is_file() && !value.file_type().is_symlink() => {},
        _ => return Ok(false),
    }
    let tree = git_path_output(owner, root, &["--literal-pathspecs", "ls-tree", "-z", "--full-tree", "HEAD"], raw_path)?;
    if !tree.status.success() { return Ok(false) }
    let Some(row) = tree.stdout.strip_suffix(b"\0") else { return Ok(false) };
    let Some(tab) = row.iter().position(|b| *b == b'\t') else { return Ok(false) };
    let (header, found_path) = (&row[..tab], &row[tab + 1..]);
    if found_path != raw_path { return Ok(false) }
    let mut fields = header.split(|b| *b == b' ');
    let (Some(mode), Some(kind), Some(oid), None) = (fields.next(), fields.next(), fields.next(), fields.next()) else { return Ok(false) };
    if kind != b"blob" || !matches!(mode, b"100644" | b"100755") {
        return Ok(false);
    }
    let hash = git_path_output(owner, root, &["hash-object", "--no-filters"], raw_path)?;
    Ok(hash.status.success() && hash.stdout.strip_suffix(b"\n") == Some(oid))
}

pub(super) fn local_work_status(owner: &OwnerContext, root: &Path, status: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut remaining = status;
    let mut local = Vec::new();
    let mut count = 0;
    while !remaining.is_empty() {
        let end = remaining.iter().position(|b| *b == 0).ok_or("source-status-malformed")?;
        let entry = &remaining[..end];
        remaining = &remaining[end + 1..];
        if entry.len() < 4 || entry[2] != b' ' { return Err("source-status-malformed".into()) }
        let rename = matches!(entry[0], b'R' | b'C') || matches!(entry[1], b'R' | b'C');
        let original = if rename {
            let end = remaining.iter().position(|b| *b == 0).ok_or("source-status-malformed")?;
            let path = &remaining[..end];
            remaining = &remaining[end + 1..];
            Some(path)
        } else { None };
        if &entry[..3] == b" M " && raw_file_matches_head(owner, root, &entry[3..])? {
            count += 1;
        } else {
            local.extend_from_slice(entry);
            local.push(0);
            if let Some(path) = original { local.extend_from_slice(path); local.push(0); }
        }
    }
    Ok((local, count))
}

/// `--porcelain=v1 -z` may expose this generated untracked stamp when upstream
/// does not ignore it. Only its exact path with a coherent stamp is tolerated;
/// tracked modifications and all other worktree entries remain dirty.
pub(super) fn source_status_is_clean(status: &[u8], stamp_coherent: bool) -> bool {
    status.is_empty() || (stamp_coherent && status == b"?? install-stamp.json\0")
}

fn canonical_runtime_executable(path: &Path, owner: &OwnerContext) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .ok_or("native-runtime-python-parent-missing")?;
    reject_symlink_components(parent).map_err(|_| "native-runtime-python-parent-not-real")?;
    let canonical_parent = parent
        .canonicalize()
        .map_err(|error| format!("native-runtime-python-parent-unavailable: {error}"))?;
    let resolved = path
        .canonicalize()
        .map_err(|error| format!("native-runtime-python-unavailable: {error}"))?;
    if !resolved.starts_with(&canonical_parent) {
        return Err("native-runtime-python-target-outside-runtime-bin".into());
    }
    let metadata = fs::symlink_metadata(&resolved)
        .map_err(|error| format!("native-runtime-python-stat-failed: {error}"))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner.uid
        || metadata.permissions().mode() & 0o111 == 0
    {
        return Err("native-runtime-python-not-owner-controlled-executable".into());
    }
    Ok(resolved)
}

pub(super) fn read_owner_file(
    path: &Path,
    owner: &OwnerContext,
    limit: u64,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{label}-observe-failed: {error}")),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner.uid
        || metadata.gid() != owner.gid
        || metadata.nlink() != 1
        || metadata.len() > limit
    {
        return Err(format!("{label}-not-owner-controlled-regular-file"));
    }
    fs::read(path)
        .map(Some)
        .map_err(|error| format!("{label}-read-failed: {error}"))
}

pub(super) fn reject_symlink_components(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("managed-runtime-path-not-absolute".into());
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!("managed-runtime-path-has-symlink-{}", current.display()))
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("managed-runtime-path-observe-failed: {error}")),
        }
    }
    Ok(())
}

pub(super) fn static_runnable_probe(launcher: &Path, bytes: &[u8]) -> Result<(), String> {
    let metadata = fs::symlink_metadata(launcher)
        .map_err(|error| format!("launcher-runnable-stat-failed: {error}"))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o111 == 0
    {
        return Err("launcher-not-runnable-executable-file".into());
    }
    if bytes.starts_with(b"\x7fELF") {
        return Ok(());
    }
    let line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let shebang = line.strip_prefix(b"#!").ok_or("launcher-shebang-missing")?;
    let text = std::str::from_utf8(shebang)
        .map_err(|_| "launcher-shebang-not-utf8")?
        .trim();
    let mut words = text.split_whitespace();
    let interpreter = words.next().ok_or("launcher-interpreter-missing")?;
    let executable = if interpreter == "/usr/bin/env" {
        let command = words
            .find(|word| !word.starts_with('-'))
            .ok_or("launcher-env-interpreter-missing")?;
        find_on_fixed_path(command).ok_or("launcher-env-interpreter-unavailable")?
    } else {
        PathBuf::from(interpreter)
    };
    let interpreter_meta = fs::metadata(&executable)
        .map_err(|error| format!("launcher-interpreter-unavailable: {error}"))?;
    if !interpreter_meta.is_file() || interpreter_meta.permissions().mode() & 0o111 == 0 {
        return Err("launcher-interpreter-not-executable".into());
    }
    Ok(())
}

fn find_on_fixed_path(command: &str) -> Option<PathBuf> {
    if command.contains('/') {
        let path = PathBuf::from(command);
        return path.is_file().then_some(path);
    }
    OWNER_PATH
        .split(':')
        .map(|directory| Path::new(directory).join(command))
        .find(|path| path.is_file())
}

fn resolve_remote_main(owner: &OwnerContext, url: &str) -> Result<String, String> {
    let output = run_owner_command(owner,
        "git",
        &["ls-remote", url, "refs/heads/main"],
        None,
        BTreeMap::from([
            ("GIT_OPTIONAL_LOCKS".into(), "0".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
        ]),
        900,
    )
    .map_err(|error| format!("upstream-main-resolution-failed: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "upstream-main-resolution-failed-exit-{:?}",
            output.status.code()
        ));
    }
    let text =
        std::str::from_utf8(&output.stdout).map_err(|_| "upstream-main-response-not-utf8")?;
    let mut fields = text.split_whitespace();
    let sha = fields.next().ok_or("upstream-main-absent")?;
    let reference = fields.next().ok_or("upstream-main-ref-absent")?;
    if reference != "refs/heads/main" {
        return Err("upstream-main-resolution-malformed".into());
    }
    validate_sha(sha, "upstream-main")?;
    Ok(sha.to_ascii_lowercase())
}

pub(super) fn validate_origin(owner: &OwnerContext, root: &Path, catalog: &source_catalog::Catalog) -> Result<String, String> {
    let origin = git_text(owner, root, &["remote", "get-url", "origin"])?;
    if !catalog.allows(&origin) {
        return Err("foreign-origin-preserved".into());
    }
    Ok(origin)
}

pub(super) fn update_marker_present(root: &Path, owner: &OwnerContext) -> Result<bool, String> {
    for marker in [
        root.join(".hermes-update-in-progress"),
        owner.hermes_home.join(".hermes-update-in-progress"),
    ] {
        match fs::symlink_metadata(&marker) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("native-update-marker-observe-failed: {error}")),
        }
    }
    Ok(false)
}

pub(super) fn updater_is_live(root: &Path, owner: &OwnerContext) -> Result<bool, String> {
    let common = PathBuf::from(git_text(owner, root, &["rev-parse", "--git-common-dir"])?);
    let common = if common.is_absolute() {
        common
    } else {
        root.join(common)
    };
    let common = common
        .canonicalize()
        .map_err(|error| format!("git-common-dir-unavailable: {error}"))?;
    let lock = common.join("hermes-update.lock");
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock)
    {
        Ok(file) => {
            let metadata = file.metadata().map_err(|error| error.to_string())?;
            if !metadata.is_file() || metadata.nlink() != 1 || metadata.uid() != owner.uid {
                return Err("upstream-update-lock-not-owner-controlled".into());
            }
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(true);
                }
                return Err(format!("upstream-update-lock-probe-failed: {error}"));
            }
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } != 0 {
                return Err(format!(
                    "upstream-update-lock-probe-release-failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("upstream-update-lock-probe-failed: {error}")),
    }
    for marker in [
        root.join(".hermes-update-in-progress"),
        owner.hermes_home.join(".hermes-update-in-progress"),
    ] {
        if marker_pid_live(&marker, owner.uid)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone)]
struct UpdateMarkerSnapshot {
    bytes: Vec<u8>,
    metadata: fs::Metadata,
}

#[derive(Clone)]
struct MarkerClaim {
    pid: Option<i32>,
    started_at: Option<String>,
    creation_time: Option<String>,
}

struct LinuxProcessIdentity {
    start_epoch: Option<f64>,
}

fn marker_pid_live(path: &Path, owner_uid: u32) -> Result<bool, String> {
    let Some(snapshot) = read_update_marker_snapshot(path, owner_uid)? else {
        return Ok(false);
    };
    Ok(marker_snapshot_has_live_claim(&snapshot))
}

fn read_update_marker_snapshot(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<UpdateMarkerSnapshot>, String> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("native-update-marker-observe-failed: {error}")),
    };
    if !before.is_file()
        || before.file_type().is_symlink()
        || before.uid() != owner_uid
        || before.nlink() != 1
        || before.len() > UPDATE_MARKER_MAX_BYTES
    {
        return Err("native-update-marker-shape-invalid".into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("native-update-marker-open-failed: {error}"))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("native-update-marker-fstat-failed: {error}"))?;
    if !opened.is_file()
        || opened.uid() != owner_uid
        || opened.nlink() != 1
        || opened.len() > UPDATE_MARKER_MAX_BYTES
        || opened.dev() != before.dev()
        || opened.ino() != before.ino()
    {
        return Err("native-update-marker-custody-changed".into());
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    Read::take(file, UPDATE_MARKER_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("native-update-marker-read-failed: {error}"))?;
    if bytes.len() as u64 > UPDATE_MARKER_MAX_BYTES {
        return Err("native-update-marker-size-exceeds-bound".into());
    }
    let after = fs::symlink_metadata(path)
        .map_err(|error| format!("native-update-marker-readback-stat-failed: {error}"))?;
    if !after.is_file()
        || after.file_type().is_symlink()
        || after.uid() != owner_uid
        || after.nlink() != 1
        || after.dev() != opened.dev()
        || after.ino() != opened.ino()
        || after.len() != bytes.len() as u64
        || marker_metadata_mtime(&after) != marker_metadata_mtime(&opened)
    {
        return Err("native-update-marker-changed-during-read".into());
    }
    Ok(Some(UpdateMarkerSnapshot {
        bytes,
        metadata: opened,
    }))
}

fn marker_metadata_mtime(metadata: &fs::Metadata) -> f64 {
    metadata.mtime() as f64 + metadata.mtime_nsec() as f64 / 1_000_000_000.0
}

fn marker_snapshot_has_live_claim(snapshot: &UpdateMarkerSnapshot) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(f64::NAN);
    marker_claims(&snapshot.bytes)
        .iter()
        .any(|claim| marker_claim_is_live(claim, marker_metadata_mtime(&snapshot.metadata), now))
}

fn marker_claim_is_live(claim: &MarkerClaim, mtime: f64, now: f64) -> bool {
    let Some(pid) = claim.pid.filter(|pid| *pid > 1) else {
        return false;
    };
    let Some(identity) = linux_process_identity(pid) else {
        return false;
    };
    if let Some(raw_creation_time) = claim.creation_time.as_deref() {
        let Ok(expected) = raw_creation_time.parse::<f64>() else {
            return false;
        };
        if !expected.is_finite() || expected <= 0.0 {
            return false;
        }
        return identity.start_epoch.is_some_and(|observed| {
            observed.is_finite()
                && (observed - expected).abs() <= UPDATE_MARKER_CREATE_TIME_TOLERANCE_SECS
        });
    }
    let timestamp = match claim.started_at.as_deref() {
        Some(raw) => match raw.parse::<f64>() {
            Ok(timestamp) if timestamp.is_finite() && timestamp > 0.0 => timestamp,
            _ => return false,
        },
        None => mtime,
    };
    timestamp.is_finite()
        && timestamp <= now + UPDATE_MARKER_FUTURE_SKEW_SECS
        && now - timestamp <= UPDATE_MARKER_MAX_AGE_SECS
}

fn linux_process_identity(pid: i32) -> Option<LinuxProcessIdentity> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    let state = *fields.first()?;
    if matches!(state, "Z" | "X") {
        return None;
    }
    let start_ticks = fields.get(19)?.parse::<u64>().ok()?;
    let boot_epoch = fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .parse::<u64>()
        .ok()? as f64;
    let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let start_epoch = (ticks_per_second > 0)
        .then(|| boot_epoch + start_ticks as f64 / ticks_per_second as f64);
    Some(LinuxProcessIdentity { start_epoch })
}

fn marker_claims(bytes: &[u8]) -> Vec<MarkerClaim> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let text = text.trim_start_matches(|character: char| {
        character.is_whitespace() || character == '\u{feff}'
    });
    if let Ok(value) = serde_json::from_str::<Value>(text.trim()) {
        if value.is_object() {
            return json_marker_claims(&value);
        }
    }
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let Some(first) = lines.first() else {
        return Vec::new();
    };
    let mut claims = vec![MarkerClaim {
        pid: parse_pid(first),
        started_at: lines.get(1).map(|line| line.to_string()),
        creation_time: None,
    }];
    for line in lines.iter().skip(2) {
        if let Some(raw) = line.strip_prefix("ct:") {
            claims[0].creation_time = Some(if claims[0].creation_time.is_some() {
                String::new()
            } else {
                raw.trim().to_string()
            });
        } else if let Some(claim) = parse_delegate_claim(line, claims[0].started_at.clone()) {
            claims.push(claim);
        }
    }
    claims
}

fn json_marker_claims(value: &Value) -> Vec<MarkerClaim> {
    let mut claims = Vec::new();
    let pid = value.get("pid").or_else(|| value.get("process_id"));
    if pid.is_some() {
        claims.push(MarkerClaim {
            pid: pid.and_then(json_pid),
            started_at: json_raw_field(value, &["started_at", "startedAt"]),
            creation_time: json_raw_field(value, &["ct", "creation_time"]),
        });
    }
    if let Some(delegate) = value.get("delegate") {
        if delegate.is_object() {
            let pid = delegate
                .get("pid")
                .or_else(|| delegate.get("process_id"));
            if pid.is_some() {
                claims.push(MarkerClaim {
                    pid: pid.and_then(json_pid),
                    started_at: json_raw_field(delegate, &["started_at", "startedAt"]),
                    creation_time: json_raw_field(delegate, &["ct", "creation_time"]),
                });
            }
        }
    }
    if value.get("delegate_pid").is_some() {
        claims.push(MarkerClaim {
            pid: value.get("delegate_pid").and_then(json_pid),
            started_at: json_raw_field(value, &["started_at", "startedAt"]),
            creation_time: json_raw_field(value, &["delegate_ct", "delegate_creation_time"]),
        });
    }
    claims
}

fn json_raw_field(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        value.get(*key).map(|value| match value {
            Value::String(text) => text.trim().to_string(),
            Value::Number(number) => number.to_string(),
            _ => String::new(),
        })
    })
}

fn json_pid(value: &Value) -> Option<i32> {
    value
        .as_i64()
        .and_then(|pid| i32::try_from(pid).ok())
        .or_else(|| value.as_str().and_then(parse_pid))
}

fn parse_pid(value: &str) -> Option<i32> {
    value.trim().parse::<i32>().ok().filter(|pid| *pid > 1)
}

fn parse_delegate_claim(line: &str, started_at: Option<String>) -> Option<MarkerClaim> {
    let rest = line.strip_prefix("delegate:")?.trim();
    let mut words = rest.split_whitespace();
    let pid = words.next().and_then(parse_pid);
    let creation_time = words.find_map(|word| {
        word.strip_prefix("ct:")
            .map(|value| value.trim().to_string())
    });
    Some(MarkerClaim {
        pid,
        started_at,
        creation_time,
    })
}
