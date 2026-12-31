use serde::Deserialize;

pub(crate) use crate::atoms::r#do::projectio::OwnerAcceptance;
pub(crate) fn internal_owner_acceptance() -> OwnerAcceptance {
    crate::atoms::r#do::projectio::owner_acceptance(crate::interactables::operator_hand())
}
pub(crate) fn internal_owner_request<'a>(target: &'a Path, desired_bytes: &'a [u8], mode: u32, uid: u32, gid: u32, backup_path: &'a Path) -> crate::atoms::r#do::projectio::Request<'a> {
    crate::atoms::r#do::projectio::Request { target, desired_bytes, mode, uid, gid, backup_path, witness: internal_owner_acceptance() }
}

// Owner-scoped single-act crossings; the enclosing band supplies the envelope.
pub(crate) fn internal_owner_remove_empty_at(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    parent: &std::fs::File,
    name: &std::ffi::OsStr,
    path: &Path,
) -> Result<(), String> {
    crate::atoms::r#do::remove_dir::owner_remove_empty_at(authorization, invocation, witness, parent, name, path)
}

pub(crate) fn internal_owner_make_dir_at(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    parent: &std::fs::File,
    name: &std::ffi::OsStr,
    mode: u32,
    path: Option<&Path>,
) -> std::io::Result<std::fs::File> {
    crate::atoms::r#do::make_dir::owner_make_dir_at(authorization, invocation, witness, parent, name, mode, path)
}

pub(crate) fn internal_owner_fd_chown(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    fd: &std::fs::File,
    uid: libc::uid_t,
    gid: libc::gid_t,
    path: Option<&Path>,
) -> std::io::Result<()> {
    crate::atoms::r#do::change_owner::owner_fd_chown(authorization, invocation, witness, fd, uid, gid, path)
}

pub(crate) fn internal_owner_strike(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    request: crate::atoms::r#do::projectio::Request<'_>,
) -> Result<crate::atoms::r#do::projectio::Receipt, String> {
    crate::atoms::r#do::write_file::owner_strike(authorization, invocation, request)
}

pub(crate) fn internal_owner_create_new_at(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    mode: u32,
    path: Option<&std::path::Path>,
) -> std::io::Result<std::fs::File> {
    crate::atoms::r#do::write_file::owner_create_new_at(authorization, invocation, witness, dir, name, mode, path)
}

pub(crate) fn internal_owner_fd_write(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    fd: &std::fs::File,
    bytes: &[u8],
    path: Option<&std::path::Path>,
) -> std::io::Result<()> {
    crate::atoms::r#do::write_file::owner_fd_write(authorization, invocation, witness, fd, bytes, path)
}

pub(crate) fn internal_owner_fd_chmod(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    fd: &std::fs::File,
    mode: u32,
    path: Option<&Path>,
) -> std::io::Result<()> {
    crate::atoms::r#do::change_mode::owner_fd_chmod(authorization, invocation, witness, fd, mode, path)
}

pub(crate) fn internal_owner_fd_link_at(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    fd: &std::fs::File,
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    path: Option<&std::path::Path>,
) -> std::io::Result<()> {
    crate::atoms::r#do::make_link::owner_fd_link_at(authorization, invocation, witness, fd, dir, name, path)
}

pub(crate) fn internal_owner_unlink_at(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    path: Option<&Path>,
) -> std::io::Result<()> {
    crate::atoms::r#do::remove_file::owner_unlink_at(authorization, invocation, witness, dir, name, path)
}

pub(crate) fn internal_owner_remove_if_current(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    path: &Path,
    expected: &[u8],
    scratch: bool,
) -> Result<(), String> {
    crate::atoms::r#do::remove_file::owner_remove_if_current(authorization, invocation, witness, path, expected, scratch)
}

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

pub(crate) const SKIN_NAME: &str = "homeserver-llc";
pub(crate) const SKIN_SHA256: &str = "ca3f783b8eff409a3f675ccb3b1f26838d9c2e899a879ca7f0b7c28f32565921";
pub(crate) const MAX_SKIN_BYTES: u64 = 2 * 1024 * 1024;

// Fixed adapter text only: it accepts an operation and an already-validated home path,
// never a caller-supplied program, shell fragment, config body, or asset content.
const HERMES_ADAPTER: &str = r#"
import contextlib, io, json, os, sys
from pathlib import Path

def run():
    action, source_root = sys.argv[1], Path(sys.argv[2])
    sys.path.insert(0, str(source_root))
    from hermes_constants import get_hermes_home
    if action == "homes":
        from hermes_cli.profiles import list_profile_names
        root = Path(get_hermes_home())
        return {"ok": True, "homes": [{"name": name, "home": str(root if name == "default" else root / "profiles" / name)} for name in list_profile_names()]}
    home = Path(sys.argv[3])
    os.environ["HERMES_HOME"] = str(home)
    if Path(get_hermes_home()) != home:
        return {"ok": False, "signal": "hermes-home-routing-mismatch"}
    from hermes_cli import config
    path = config.get_config_path()
    if action in ("observe", "set", "restore", "backup"):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            raw = config.require_readable_config_before_write(path)
        display = raw.get("display", {})
        if not isinstance(display, dict):
            return {"ok": False, "signal": "hermes-display-section-malformed"}
        selected = display.get("skin")
        if selected is not None and not isinstance(selected, str):
            return {"ok": False, "signal": "hermes-display-skin-malformed"}
        if action == "observe":
            return {"ok": True, "selected_skin": selected}
        if action == "backup":
            if not path.exists() or path.stat().st_size == 0:
                return {"ok": True, "backup_path": None}
            from hermes_cli.config_backups import backup_config, list_config_backups
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                backup = backup_config(path, "harmonia-appearance")
                if backup is None:
                    copies = list_config_backups(path, "harmonia-appearance")
                    if copies and copies[0].is_file() and copies[0].read_bytes() == path.read_bytes():
                        backup = copies[0]
            if backup is None:
                return {"ok": False, "signal": "hermes-config-backup-failed"}
            return {"ok": True, "backup_path": str(backup)}
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                if action == "set":
                    config.set_config_value("display.skin", "homeserver-llc")
                else:
                    original = json.loads(sys.argv[4])
                    if original is None:
                        config.unset_config_value("display.skin")
                    else:
                        config.set_config_value("display.skin", original)
                raw = config.require_readable_config_before_write(path)
                current = raw.get("display", {})
                value = current.get("skin") if isinstance(current, dict) else None
                from hermes_cli.skin_engine import load_skin
                skin = load_skin("homeserver-llc")
                banner = skin.banner_logo
                return {"ok": True, "selected_skin": value, "loader_name": skin.name,
                        "background": skin.colors.get("background"), "banner_logo": banner}
        except BaseException:
            return {"ok": False, "signal": "hermes-native-config-write-failed"}
    if action == "load":
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                from hermes_cli.skin_engine import load_skin
                skin = load_skin("homeserver-llc")
            return {"ok": True, "loader_name": skin.name,
                    "background": skin.colors.get("background"), "banner_logo": skin.banner_logo}
        except BaseException:
            return {"ok": False, "signal": "hermes-skin-loader-failed"}
    return {"ok": False, "signal": "hermes-adapter-operation-invalid"}

try:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        result = run()
except BaseException:
    result = {"ok": False, "signal": "hermes-native-adapter-failed"}
sys.stdout.write(json.dumps(result, separators=(",", ":")))
"#;

#[derive(Debug, Deserialize)]
struct NativeHome {
    name: String,
    home: PathBuf,
}
#[derive(Debug, Deserialize)]
struct HomesReply {
    ok: bool,
    #[serde(default)]
    homes: Vec<NativeHome>,
    signal: Option<String>,
}
#[derive(Debug, Deserialize)]
pub(crate) struct AdapterReply {
    pub(crate) ok: bool,
    pub(crate) signal: Option<String>,
    pub(crate) selected_skin: Option<String>,
    pub(crate) backup_path: Option<PathBuf>,
    pub(crate) loader_name: Option<String>,
    pub(crate) background: Option<String>,
    pub(crate) banner_logo: Option<String>,
}
#[derive(Debug)]
pub(crate) struct Runtime {
    pub(crate) root: PathBuf,
    pub(crate) source_root: PathBuf,
    pub(crate) python: PathBuf,
    pub(crate) owner_name: String,
    pub(crate) owner_home: PathBuf,
    pub(crate) uid: u32,
}
#[derive(Debug, Clone)]
pub(crate) struct Home {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) skins: PathBuf,
    pub(crate) asset: PathBuf,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}
#[derive(Debug, Clone)]
pub(crate) struct Observation {
    pub(crate) selected_skin: Option<String>,
    pub(crate) skin_sha256: Option<String>,
}
pub(crate) fn discover_runtime() -> Result<Option<Runtime>, String> {
    let owner_home = if crate::atoms::os::effective_uid() == 0 {
        let owner = env::var("SUDO_USER").unwrap_or_else(|_| "owner".into());
        if owner == "root" { return Err("hermes-owner-account-invalid".into()); }
        passwd_home(&owner)?
    } else {
        env::var_os("HOME").map(PathBuf::from)
            .ok_or_else(|| "hermes-owner-home-unavailable".to_string())?
    };
    let suffix = env::var("HERMES_DATA_DIR_SUFFIX").unwrap_or_default();
    let native_root = owner_home.join(format!(".hermes{suffix}"));
    let root = if let Some(raw) = env::var_os("HERMES_HOME") {
        let expanded = expand_home(Path::new(&raw), &owner_home)?;
        if expanded.starts_with(&native_root) {
            native_root
        } else if expanded.parent().and_then(Path::file_name) == Some(OsStr::new("profiles")) {
            expanded.parent().and_then(Path::parent).map(Path::to_path_buf)
                .ok_or_else(|| "hermes-home-root-unresolvable".to_string())?
        } else {
            expanded
        }
    } else {
        native_root
    };
    match fs::symlink_metadata(&root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("hermes-home-root-unreadable".into()),
        Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() => return Err("hermes-home-root-unsafe".into()),
        Ok(_) => {}
    }
    let root_meta = fs::symlink_metadata(&root).map_err(|_| "hermes-home-root-unreadable")?;
    let uid = root_meta.uid();
    if uid == 0 { return Err("hermes-home-root-owner-is-root".into()); }
    let owner_name = passwd_name(uid)?;
    if crate::atoms::os::effective_uid() != 0 && crate::atoms::os::effective_uid() != uid {
        return Err("hermes-appearance-owner-custody-mismatch".into());
    }
    let owner_home = passwd_home(&owner_name)?;
    let source_root = match env::var_os("HERMES_PYTHON_SRC_ROOT") {
        Some(path) => PathBuf::from(path),
        None => {
            let default_source = root.join("hermes-agent");
            // A dangling symlink is a configured entry, not an absent checkout.
            match fs::symlink_metadata(&default_source) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err("hermes-python-source-root-unavailable".into()),
                Ok(_) => default_source,
            }
        }
    };
    let source_root = source_root.canonicalize().map_err(|_| "hermes-python-source-root-unavailable")?;
    let source_config = source_root.join("hermes_cli/config.py");
    if !fs::symlink_metadata(&source_config).is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink()) {
        return Err("hermes-python-source-root-invalid".into());
    }
    let source_text = source_root.to_str().ok_or("hermes-python-source-root-non-utf8")?;
    let install_hash = format!("{:x}", Sha256::digest(source_text.as_bytes()));
    let state = root.join("installs").join(&install_hash[..16]);
    let facts_path = state.join("facts.json");
    let facts_meta = fs::symlink_metadata(&facts_path).map_err(|_| "hermes-selected-environment-facts-unavailable")?;
    if !facts_meta.is_file() || facts_meta.file_type().is_symlink() || facts_meta.uid() != uid {
        return Err("hermes-selected-environment-facts-unsafe".into());
    }
    let facts: Value = serde_json::from_slice(&fs::read(&facts_path).map_err(|_| "hermes-selected-environment-facts-unreadable")?)
        .map_err(|_| "hermes-selected-environment-facts-invalid")?;
    let environment = facts.pointer("/packages/venv/environment").and_then(Value::as_str)
        .ok_or("hermes-selected-environment-absent")?;
    let environment = PathBuf::from(environment);
    let canonical_environment = environment.canonicalize().map_err(|_| "hermes-selected-environment-unavailable")?;
    let generations = state.join("environments").canonicalize().map_err(|_| "hermes-selected-environment-root-unavailable")?;
    if !canonical_environment.starts_with(&generations) || !canonical_environment.join("pyvenv.cfg").is_file() {
        return Err("hermes-selected-environment-outside-install".into());
    }
    let python = canonical_environment.join("bin/python");
    let python_meta = fs::metadata(&python).map_err(|_| "hermes-selected-python-unavailable")?;
    if !python_meta.is_file() || python_meta.mode() & 0o111 == 0 {
        return Err("hermes-selected-python-not-executable".into());
    }
    Ok(Some(Runtime { root, source_root, python, owner_name, owner_home, uid }))
}

fn expand_home(raw: &Path, owner_home: &Path) -> Result<PathBuf, String> {
    let text = raw.to_str().ok_or("hermes-home-path-non-utf8")?;
    let mut expanded = text.replace("${HOME}", &owner_home.to_string_lossy()).replace("$HOME", &owner_home.to_string_lossy());
    if expanded == "~" { expanded = owner_home.to_string_lossy().into_owned(); }
    else if expanded.starts_with("~/") { expanded = format!("{}{}", owner_home.display(), &expanded[1..]); }
    if expanded.contains('$') || expanded.contains('%') { return Err("hermes-home-path-expansion-unsupported".into()); }
    let path = PathBuf::from(expanded);
    if !path.is_absolute() { return Err("hermes-home-path-not-absolute".into()); }
    Ok(path)
}

fn passwd_name(uid: u32) -> Result<String, String> {
    let name = crate::atoms::os::account_by_uid(uid).ok_or("hermes-owner-account-unavailable")?;
    if name.is_empty() || name == "root" { return Err("hermes-owner-account-invalid".into()); }
    Ok(name)
}
fn passwd_home(name: &str) -> Result<PathBuf, String> {
    let name = CString::new(name).map_err(|_| "hermes-owner-account-invalid")?;
    let account = crate::atoms::os::account(&name).ok_or("hermes-owner-account-unavailable")?;
    let path = account.home.as_deref().filter(|home| !home.to_bytes().is_empty())
        .ok_or("hermes-owner-home-unavailable")?;
    Ok(PathBuf::from(path.to_string_lossy().into_owned()))
}

pub(crate) fn enumerate_homes(runtime: &Runtime, preflight: bool) -> Result<Vec<Home>, String> {
    let reply: HomesReply = helper(runtime, "homes", &runtime.root, None)?;
    if !reply.ok { return Err(reply.signal.unwrap_or_else(|| "hermes-profile-discovery-failed".into())); }
    let mut result = Vec::new();
    let mut names = BTreeSet::new();
    for native in reply.homes {
        if !names.insert(native.name.clone()) || native.name.is_empty() {
            return Err("hermes-profile-list-malformed".into());
        }
        let expected = if native.name == "default" { runtime.root.clone() } else {
            if Path::new(&native.name).components().count() != 1 || Path::new(&native.name).components().any(|part| !matches!(part, Component::Normal(_))) {
                return Err("hermes-profile-name-unsafe".into());
            }
            runtime.root.join("profiles").join(&native.name)
        };
        if native.home != expected { return Err("hermes-profile-home-routing-mismatch".into()); }
        let (uid, gid) = if preflight {
            ensure_no_symlink_components(&expected).map_err(|_| "hermes-profile-home-path-unsafe")?;
            let meta = fs::symlink_metadata(&expected).map_err(|_| "hermes-profile-home-missing")?;
            if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != runtime.uid {
                return Err("hermes-profile-home-owner-or-type-invalid".into());
            }
            (meta.uid(), meta.gid())
        } else {
            (runtime.uid, 0)
        };
        let home = Home {
            name: native.name,
            config: expected.join("config.yaml"),
            skins: expected.join("skins"),
            asset: expected.join("skins").join(format!("{SKIN_NAME}.yaml")),
            path: expected,
            uid,
            gid,
        };
        if preflight { preflight_home(&home)?; }
        result.push(home);
    }
    if !names.contains("default") { return Err("hermes-default-home-not-declared".into()); }
    Ok(result)
}

pub(crate) fn preflight_home(home: &Home) -> Result<(), String> {
    ensure_no_symlink_components(&home.path).map_err(|_| "hermes-home-path-symlink")?;
    let meta = fs::symlink_metadata(&home.path).map_err(|_| "hermes-home-missing")?;
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != home.uid || meta.gid() != home.gid {
        return Err("hermes-home-owner-or-type-invalid".into());
    }
    check_required_file(&home.config, home.uid, home.gid)?;
    match fs::symlink_metadata(&home.skins) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("hermes-skins-directory-unreadable".into()),
        Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != home.uid || meta.gid() != home.gid => return Err("hermes-skins-directory-unsafe".into()),
        Ok(_) => {}
    }
    ensure_no_symlink_components(&home.skins).map_err(|_| "hermes-skins-path-symlink")?;
    check_optional_file(&home.asset, home.uid, home.gid, true)?;
    Ok(())
}
fn check_required_file(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    ensure_no_symlink_components(path).map_err(|_| "hermes-target-path-symlink")?;
    let meta = fs::symlink_metadata(path).map_err(|_| "hermes-config-file-missing-or-unreadable")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.uid() != uid || meta.gid() != gid {
        return Err("hermes-config-file-unsafe".into());
    }
    Ok(())
}
fn check_optional_file(path: &Path, uid: u32, gid: u32, is_asset: bool) -> Result<(), String> {
    ensure_no_symlink_components(path).map_err(|_| "hermes-target-path-symlink")?;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("hermes-target-file-unreadable".into()),
        Ok(meta) if !meta.is_file() || meta.file_type().is_symlink() || meta.uid() != uid || meta.gid() != gid || (is_asset && meta.len() > MAX_SKIN_BYTES) => Err("hermes-target-file-unsafe".into()),
        Ok(_) => Ok(()),
    }
}
pub(crate) fn preflight_config_backup(home: &Home) -> Result<(), String> {
    for path in [home.path.join("backups"), home.path.join("backups/config")] {
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("hermes-config-backup-path-unreadable".into()),
            Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != home.uid => return Err("hermes-config-backup-path-unsafe".into()),
            Ok(_) => {}
        }
    }
    Ok(())
}

pub(crate) fn observe_home(runtime: &Runtime, home: &Home) -> Result<Observation, String> {
    preflight_home(home)?;
    let reply: AdapterReply = helper(runtime, "observe", &home.path, None)?;
    if !reply.ok { return Err(reply.signal.unwrap_or_else(|| "hermes-config-observation-failed".into())); }
    let skin_sha256 = match fs::symlink_metadata(&home.asset) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("hermes-skin-asset-stat-failed".into()),
        Ok(meta) if !meta.is_file() || meta.file_type().is_symlink() => return Err("hermes-skin-asset-unsafe".into()),
        Ok(_) => Some(hash_file(&home.asset)?),
    };
    Ok(Observation { selected_skin: reply.selected_skin, skin_sha256 })
}

fn helper<T: for<'de> Deserialize<'de>>(runtime: &Runtime, action: &str, home: &Path, restore: Option<&Option<String>>) -> Result<T, String> {
    let python = runtime.python.to_str().ok_or("hermes-selected-python-non-utf8")?;
    let source = runtime.source_root.to_str().ok_or("hermes-python-source-non-utf8")?;
    let home_text = home.to_str().ok_or("hermes-home-path-non-utf8")?;
    let restore_arg = restore.map(|value| serde_json::to_string(value).unwrap_or_else(|_| "null".into()));
    let mut args = vec!["-I", "-B", "-c", HERMES_ADAPTER, action, source, home_text];
    if let Some(value) = restore_arg.as_deref() { args.push(value); }
    let mut environment = BTreeMap::new();
    environment.insert("HOME".into(), runtime.owner_home.to_string_lossy().into_owned());
    environment.insert("HERMES_HOME".into(), home_text.into());
    environment.insert("PYTHONDONTWRITEBYTECODE".into(), "1".into());
    let result = crate::atoms::command::capture_with_cwd_as_bearer_and_env_and_timeout(
        python, &args, Some(source), &runtime.owner_name, environment, 20,
    );
    if !result.ok { return Err(format!("hermes-native-helper-failed action={action}")); }
    serde_json::from_str(&result.stdout).map_err(|_| format!("hermes-native-helper-response-invalid action={action}"))
}

pub(crate) fn adapter(runtime: &Runtime, action: &str, home: &Home, restore: Option<&Option<String>>) -> Result<AdapterReply, String> {
    helper(runtime, action, &home.path, restore)
}

pub(crate) fn mutating_adapter(
    runtime: &Runtime, action: &str, home: &Home, restore: Option<&Option<String>>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<AdapterReply, String> {
    let python = runtime.python.to_str().ok_or("hermes-selected-python-non-utf8")?;
    let source = runtime.source_root.to_str().ok_or("hermes-python-source-non-utf8")?;
    let home_text = home.path.to_str().ok_or("hermes-home-path-non-utf8")?;
    let mut args = vec!["-I", "-B", "-c", HERMES_ADAPTER, action, source, home_text]
        .into_iter().map(str::to_owned).collect::<Vec<_>>();
    if let Some(value) = restore {
        args.push(serde_json::to_string(value).unwrap_or_else(|_| "null".into()));
    }
    let owner_home = runtime.owner_home.to_string_lossy();
    let environment = [("HOME", owner_home.as_ref()), ("HERMES_HOME", home_text), ("PYTHONDONTWRITEBYTECODE", "1")];
    let result = one_shot_atom("run-command", &home.path, invocation, |authorization, key| {
        crate::atoms::command::authorized_capture_as_bearer_with_env(
            authorization, *key, python, &args, Some(&runtime.source_root),
            &runtime.owner_name, &environment, 20,
        )
    })?;
    if !result.ok { return Err(format!("hermes-native-helper-failed action={action}")); }
    serde_json::from_str(&result.stdout).map_err(|_| format!("hermes-native-helper-response-invalid action={action}"))
}
pub(crate) fn hash_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|_| "hermes-file-hash-open-failed")?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = file.read(&mut buffer).map_err(|_| "hermes-file-hash-read-failed")?;
        if count == 0 { break; }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
// Each call is already gated by its caller's comparison or rollback decision.
// The one-shot observation carries that decision, while the closed verb retains
// its own native readback and error semantics.
fn one_shot_atom<T>(
    operation: &str, target: &Path, invocation: Option<&crate::atoms::r#do::InvocationKey>,
    act: impl FnOnce(crate::atoms::comparison::ActionAuthorization, &crate::atoms::r#do::InvocationKey) -> Result<T, String>,
) -> Result<T, String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"path": target}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "hermes-appearance", operation, "",
    ));
    let mut result = None;
    let outcome = crate::atoms::comparison::execute_envelope_once(
        &mut envelope, invocation, || Ok(json!(true)), |_| Ok(CompareOutcome::Different),
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| { result = Some(act(authorization, key)?); Ok(Value::Null) },
        |_, _, _| Ok(()),
    )?;
    match outcome {
        CompareOutcome::Different => result.ok_or_else(|| format!("{operation}-not-executed")),
        other => Err(format!("{operation}-unexpected-outcome:{other:?}")),
    }
}
pub(crate) fn ensure_no_symlink_components(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Err("hermes-appearance-backup-path-symlink".into()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err("hermes-appearance-backup-path-unreadable".into()),
        }
    }
    Ok(())
}
