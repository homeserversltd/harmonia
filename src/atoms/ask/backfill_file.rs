//! One single-act tool that brings one file to its declared bytes and metadata.

use crate::atoms::Receipt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub(crate) struct DeclaredOwnership {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum BackupPolicy<'a> {
    None,
    Observed(&'a Path),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackfillFileObservation {
    pub existed: bool,
    pub backup_exists: bool,
    pub regular: bool,
    pub bytes_equal: bool,
    pub mode: Option<u32>,
    pub mode_equal: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub owner_equal: bool,
    pub group_equal: bool,
}

impl BackfillFileObservation {
    pub(crate) fn current(&self) -> bool {
        self.regular && self.bytes_equal && self.mode_equal && self.owner_equal && self.group_equal
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub(crate) struct BackfillFileMovement {
    pub bytes: bool,
    pub mode: bool,
    pub owner: bool,
    pub created: bool,
    pub backed_up: Option<PathBuf>,
}

impl BackfillFileMovement {
    pub(crate) fn changed(&self) -> bool {
        self.bytes || self.mode || self.owner || self.created
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct HotfixFileBackfillOutcome {
    pub ok: bool,
    pub changed: bool,
    pub target_path: PathBuf,
    pub movement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<PathBuf>,
}

#[derive(Debug)]
pub(crate) struct BackfillFileOutcome {
    pub movement: BackfillFileMovement,
    pub receipt: Receipt,
    pub hotfix_receipt: HotfixFileBackfillOutcome,
}

pub(crate) fn resolve_ownership(owner: Option<&str>) -> Result<DeclaredOwnership, String> {
    let uid = owner.map(resolve_uid).transpose()?;
    Ok(DeclaredOwnership { uid, gid: None })
}
#[cfg(unix)]
fn resolve_uid(value: &str) -> Result<u32, String> {
    if let Ok(uid) = value.parse::<u32>() {
        return Ok(uid);
    }
    let name = std::ffi::CString::new(value).map_err(|_| "hotfix-owner-invalid".to_string())?;
    crate::atoms::os::account(&name)
        .map(|entry| entry.uid)
        .ok_or_else(|| format!("hotfix-owner-unknown {value}"))
}
#[cfg(not(unix))]
fn resolve_uid(value: &str) -> Result<u32, String> {
    Err(format!("hotfix-owner-unsupported {value}"))
}

pub(crate) fn validate_target(path: &Path) -> Result<(), String> {
    validate_backfill_target(path)?;
    if path == Path::new("/etc/appliance/config.json")
        || path.starts_with("/etc/sudoers.d")
        || path.starts_with("/etc/homeserver")
        || path.starts_with("/var/lib/harmonia")
        || path.components().any(|part| matches!(part, std::path::Component::Normal(name) if name.as_encoded_bytes().starts_with(b".")))
    {
        return Err(format!("hotfix-target-identity-or-config-wall {}", path.display()));
    }
    // The shape gate must also hold at the real parent, not through an alias.
    let parent = path.parent().ok_or("hotfix-target-parent-missing")?;
    let resolved = parent.canonicalize()
        .map_err(|error| format!("hotfix-target-parent-unreadable {}: {error}", parent.display()))?;
    if resolved != parent {
        return Err(format!("hotfix-target-parent-alias-refused {}", parent.display()));
    }
    Ok(())
}

pub(crate) fn validate_backfill_target(path: &Path) -> Result<(), String> {
    crate::atoms::files::validate_interactable_target(path)?;
    use std::path::Component;
    let file_name = path.file_name().and_then(|v| v.to_str()).unwrap_or("");
    let home_dotfile = path.starts_with("/home")
        && path
            .components()
            .any(|c| matches!(c,Component::Normal(v) if v.to_string_lossy().starts_with('.')));
    let key_material=file_name.starts_with("id_") || [".key",".pem",".p12",".pfx"].iter().any(|x|file_name.ends_with(x)) || path.components().any(|c| matches!(c,Component::Normal(v) if matches!(v.to_str(),Some("key")|Some("keys")|Some("private")|Some("credentials")|Some("secrets"))));
    let accounts = matches!(
        path.to_str(),
        Some("/etc/passwd" | "/etc/shadow" | "/etc/group" | "/etc/gshadow" | "/etc/sudoers")
    );
    let homeserver = matches!(
        path.to_str(),
        Some("/etc/homeserver/config.json" | "/etc/homeserver.json")
    ) || path.starts_with("/var/www/homeserver");
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.starts_with("/root")
        || home_dotfile
        || file_name == "authorized_keys"
        || key_material
        || accounts
        || homeserver
        || path
            .components()
            .any(|c| matches!(c,Component::Normal(v) if v==".ssh"))
    {
        return Err(format!(
            "hotfix-target-identity-or-config-wall {}",
            path.display()
        ));
    }
    Ok(())
}

pub(crate) mod probe {
    use super::*;
    use serde_json::{json, Map, Value};

    pub(crate) fn file(
        path: &Path,
        declared_bytes: &[u8],
        declared_mode: Option<u32>,
        ownership: DeclaredOwnership,
        backup_path: Option<&Path>,
    ) -> Result<BackfillFileObservation, String> {
        let typed = crate::atoms::ask::write_file::probe(
            path,
            declared_bytes,
            declared_mode,
            ownership.uid,
            ownership.gid,
            Vec::new(),
        )?;
        let preimage = typed.preimage;
        let existed = preimage.present;
        let backup_exists = backup_path
            .map(crate::atoms::ask::path_kind)
            .transpose()?
            .flatten()
            .is_some();
        let regular = matches!(preimage.kind, Some(crate::atoms::ask::FsKind::File));
        let bytes_equal = regular && preimage.bytes.as_deref() == Some(declared_bytes);
        let mode = if regular { preimage.mode } else { None };
        let uid = if regular { preimage.uid } else { None };
        let gid = if regular { preimage.gid } else { None };
        Ok(BackfillFileObservation {
            existed,
            backup_exists,
            regular,
            bytes_equal,
            mode,
            mode_equal: regular && declared_mode.map_or(true, |wanted| mode == Some(wanted)),
            uid,
            gid,
            owner_equal: regular && ownership.uid.map_or(true, |wanted| uid == Some(wanted)),
            group_equal: regular && ownership.gid.map_or(true, |wanted| gid == Some(wanted)),
        })
    }

    #[derive(Clone, PartialEq, Eq)]
    pub(crate) struct HotfixPreimage {
        pub(crate) file: BackfillFileObservation,
        pub(crate) bytes: Option<Vec<u8>>,
        identity: Option<(u64, u64)>,
    }

    pub(crate) fn hotfix_file(
        path: &Path, declared_bytes: &[u8], mode: Option<u32>, owner: DeclaredOwnership,
    ) -> Result<HotfixPreimage, String> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let Some(before) = crate::atoms::files::target_metadata(path)? else {
            return Ok(HotfixPreimage { file: BackfillFileObservation {
                existed: false, backup_exists: false, regular: false, bytes_equal: false,
                mode: None, mode_equal: false, uid: None, gid: None, owner_equal: false, group_equal: false,
            }, bytes: None, identity: None });
        };
        let io_error = |error| format!("hotfix-target-observe-failed {}: {error}", path.display());
        let mut file = crate::atoms::ask::open_read_only_with_flags(path,
            libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).map_err(io_error)?;
        let opened = file.metadata().map_err(io_error)?;
        let identity = (before.dev(), before.ino());
        if !opened.is_file() || (opened.dev(), opened.ino()) != identity {
            return Err("hotfix-target-preimage-changed".into());
        }
        let mut live = Vec::new();
        file.read_to_end(&mut live).map_err(io_error)?;
        let observed_mode = opened.mode() & 0o7777;
        Ok(HotfixPreimage { file: BackfillFileObservation {
            existed: true, backup_exists: false, regular: true, bytes_equal: live == declared_bytes,
            mode: Some(observed_mode), mode_equal: mode.is_none_or(|wanted| observed_mode == wanted),
            uid: Some(opened.uid()), gid: Some(opened.gid()),
            owner_equal: owner.uid.is_none_or(|wanted| opened.uid() == wanted),
            group_equal: owner.gid.is_none_or(|wanted| opened.gid() == wanted),
        }, bytes: Some(live), identity: Some(identity) })
    }

    pub(crate) fn predicate(
        predicate: Option<&Value>,
        payload: Option<&Value>,
    ) -> Result<(bool, Value), String> {
        let family = predicate
            .and_then(Value::as_object)
            .and_then(|o| o.get("family"))
            .and_then(Value::as_str)
            .filter(|family| !family.trim().is_empty())
            .ok_or("hotfix-predicate-required")?;
        let args = predicate
            .and_then(Value::as_object)
            .and_then(|o| o.get("args"))
            .and_then(Value::as_object);
        let path_arg = |name: &str| {
            args.and_then(|a| a.get(name))
                .and_then(Value::as_str)
                .or_else(|| {
                    payload
                        .and_then(Value::as_object)
                        .and_then(|a| a.get("target_path"))
                        .and_then(Value::as_str)
                })
                .ok_or_else(|| format!("hotfix-{family}-target-path-missing"))
        };
        match family {
            "Always" => Ok((true, json!({"family":"Always","condition":"always"}))),
            "FileAbsent" => {
                let path = path_arg("target_path")?;
                let absent = crate::atoms::ask::path_kind(Path::new(path))?.is_none();
                Ok((
                    absent,
                    json!({"family":family,"target_path":path,"condition":if absent{"absent"}else{"present"}}),
                ))
            }
            "FileMatchesExactly" => {
                let path = path_arg("target_path")?;
                if payload.and_then(|value| value.get("target_path")).and_then(Value::as_str)
                    .is_some_and(|target| Path::new(target) != Path::new(path))
                {
                    return Err("hotfix-file-matches-target-mismatch".into());
                }
                let expected = args
                    .and_then(|a| a.get("sha256"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| "hotfix-file-matches-sha256-missing".to_string())?;
                if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("hotfix-file-matches-sha256-invalid".into());
                }
                let expected = expected.to_ascii_lowercase();
                let actual = crate::atoms::files::read_target_optional(Path::new(path))?
                    .map(|bytes| crate::atoms::file_sha256(&bytes));
                let matches = actual.as_deref() == Some(expected.as_str());
                Ok((
                    matches,
                    json!({"family":family,"target_path":path,"expected_sha256":expected,"actual_sha256":actual,"condition":if matches{"matches"}else{"different-or-absent"}}),
                ))
            }
            "EngineAtOrAbove" => {
                let args =
                    args.ok_or_else(|| "hotfix-engine-at-or-above-args-missing".to_string())?;
                let minimum =
                    required_string(args, "minimum", "hotfix-engine-at-or-above-minimum-missing")?;
                let observed = crate::VERSION;
                let at_or_above = !version_below(observed, minimum)?;
                Ok((
                    at_or_above,
                    json!({"family":family,"observed_version":observed,"minimum":minimum,"condition":if at_or_above{"at-or-above"}else{"below-minimum"}}),
                ))
            }
            "VersionBelow" => {
                let args = args.ok_or_else(|| "hotfix-version-below-args-missing".to_string())?;
                let path =
                    required_string(args, "version_path", "hotfix-version-below-witness-missing")?;
                let minimum =
                    required_string(args, "minimum", "hotfix-version-below-minimum-missing")?;
                let bytes = crate::atoms::files::read_target_optional(Path::new(path))?
                    .ok_or("hotfix-version-witness-absent")?;
                let observed = std::str::from_utf8(&bytes)
                    .map_err(|_| "hotfix-version-unparseable")?.trim();
                if observed.is_empty() { return Err("hotfix-version-witness-empty".into()); }
                let below = version_below(observed, minimum)?;
                Ok((
                    below,
                    json!({"family":family,"version_path":path,"observed_version":observed,"minimum":minimum,"condition":if below{"below"}else{"current-or-newer"}}),
                ))
            }
            other => Err(format!("hotfix-predicate-unsupported {other}")),
        }
    }
    fn version_below(observed: &str, minimum: &str) -> Result<bool, String> {
        let parse = |version: &str| semver::Version::parse(version.strip_prefix('v').unwrap_or(version))
            .map_err(|_| "hotfix-version-unparseable".to_string());
        Ok(parse(observed)?.cmp_precedence(&parse(minimum)?).is_lt())
    }
    fn required_string<'a>(o: &'a Map<String, Value>, n: &str, e: &str) -> Result<&'a str, String> {
        o.get(n)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| e.to_string())
    }
}
