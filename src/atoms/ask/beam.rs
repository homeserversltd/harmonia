use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub(crate) const LOCK_SCHEMA: &str = "harmonia.beam-lock.v1";
pub(crate) const SLOT_SCHEMA: &str = "harmonia.beam-slot.v1";
pub(crate) const DOOR_SCHEMA: &str = "caduceus.beam.v1";
const STAFF_RECEIPT_SCHEMA: &str = "caduceus.staff.receipt.v1";

/// A shared receipt's schema identifies its family, not the door that answered.
pub(crate) fn staff_receipt_matches_path(reply: &Value, requested_path: &str) -> bool {
    if reply.get("schema").and_then(Value::as_str) != Some(STAFF_RECEIPT_SCHEMA) {
        return false;
    }
    let Some(command) = requested_path.strip_prefix("/api/v1/").filter(|path| !path.is_empty()) else {
        return false;
    };
    let (noun, verb) = command.rsplit_once('/').unwrap_or((command, ""));
    reply.pointer("/stop/noun").and_then(Value::as_str) == Some(noun)
        && reply.pointer("/stop/verb").and_then(Value::as_str) == Some(verb)
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum BeamLock {
    Legacy {
        schema: String,
        caduceus_sha: String,
        env_sha: String,
        minted_from: MintedFrom,
    },
    Slot {
        schema: String,
        component: String,
        resolve: String,
        registry_base: String,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedBeamLock {
    pub lock: BeamLock,
    pub version: String,
    pub flagged_at: String,
    pub credential: &'static str,
    pub malformed_flags: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlotResolutionError {
    pub signal: String,
    pub credential: &'static str,
    pub malformed_flags: usize,
}
impl SlotResolutionError {
    fn new(signal: impl Into<String>, credential: &'static str) -> Self {
        Self {
            signal: signal.into(),
            credential,
            malformed_flags: 0,
        }
    }
    fn with_malformed_flags(
        signal: impl Into<String>,
        credential: &'static str,
        malformed_flags: usize,
    ) -> Self {
        Self {
            signal: signal.into(),
            credential,
            malformed_flags,
        }
    }
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct MintedFrom {
    pub harmonia_sha: String,
    pub caduceus_release_tag: String,
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct BeamDoor {
    pub schema: String,
    pub ok: bool,
    pub service: String,
    pub caduceus_sha: String,
    pub env_sha: String,
    #[serde(default)]
    pub rustc_version: Option<String>,
    #[serde(default)]
    pub stamp_sha: Option<String>,
    pub profile: String,
    pub gui_face: Option<String>,
    pub syzygy_sha: Option<String>,
}

/// Capability minted only by the beam comparison owner for the exact locked
/// Caduceus release. Callers can carry it, but cannot construct one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BeamConvergenceAuthorization {
    caduceus_sha: String,
    refetch: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingBeamFinalization {
    pub authorization: BeamConvergenceAuthorization,
    pub receipt_dir: PathBuf,
}
impl BeamLock {
    pub(crate) fn caduceus_sha(&self) -> Option<&str> {
        match self {
            Self::Legacy { caduceus_sha, .. } => Some(caduceus_sha),
            Self::Slot { .. } => None,
        }
    }

    pub(crate) fn env_sha(&self) -> Option<&str> {
        match self {
            Self::Legacy { env_sha, .. } => Some(env_sha),
            Self::Slot { .. } => None,
        }
    }
}

impl BeamConvergenceAuthorization {
    pub(crate) fn caduceus_sha(&self) -> &str {
        &self.caduceus_sha
    }
    pub(crate) fn refetch(&self) -> bool {
        self.refetch
    }
}

pub(crate) fn authorize_convergence(
    caduceus_sha: &str,
    divergent_member: Option<&str>,
    divergent: bool,
    apply: bool,
    developer_mode: bool,
) -> Option<BeamConvergenceAuthorization> {
    (divergent && apply && !developer_mode).then(|| BeamConvergenceAuthorization {
        caduceus_sha: caduceus_sha.to_owned(),
        refetch: divergent_member == Some("env_sha"),
    })
}

pub(crate) fn parse_lock(raw: &str) -> Result<BeamLock, String> {
    let lock = serde_json::from_str(raw).map_err(|_| "beam-lock-malformed".to_string())?;
    validate_lock(lock)
}
pub(crate) fn parse_door(raw: &str) -> Result<BeamDoor, String> {
    validate_door(decode_door(raw)?)
}
fn decode_door(raw: &str) -> Result<BeamDoor, String> {
    serde_json::from_str(raw).map_err(|_| "beam-door-malformed".to_string())
}
pub(crate) fn read_embedded_lock() -> Result<BeamLock, String> {
    parse_lock(include_str!("../../../locks/beam.json"))
}
pub(crate) fn read_lock_path(path: &std::path::Path) -> Result<Option<BeamLock>, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => parse_lock(&raw).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("beam-lock-malformed".to_string()),
    }
}
pub(crate) fn fetch_door(override_url: Option<&str>) -> Result<BeamDoor, String> {
    use super::caduceus_door::StaffTarget;
    let target = match override_url {
        Some(url) => StaffTarget::Tcp(url.to_owned()),
        None => StaffTarget::Local("/api/v1/beam".into()),
    };
    let args = target.curl_args(vec!["-fsS".into(), "--max-time".into(), "3".into()]);
    let url = target.url();
    let result = crate::atoms::ask::read_only_command_with_timeout_and_limit(
        "/usr/bin/curl",
        &args,
        Duration::from_secs(4),
        crate::atoms::ask::DOOR_REPLY_LIMIT,
    );
    if !result.ok {
        return Err("beam-door-unreachable".into());
    }
    let raw = &result.stdout;
    // The explicit beam URL can differ from the default. Bind to its path,
    // not the default route or any name supplied by the answer.
    let target = url.split(['?', '#']).next().unwrap_or_default();
    let target = target.split_once("://").map_or(target, |(_, rest)| rest);
    if let Some(start) = target.find('/') {
        if serde_json::from_str(raw)
            .is_ok_and(|reply| staff_receipt_matches_path(&reply, &target[start..]))
        {
            return validate_door_fields(decode_door(raw)?);
        }
    }
    parse_door(raw)
}
pub(crate) fn validate_lock(lock: BeamLock) -> Result<BeamLock, String> {
    match &lock {
        BeamLock::Legacy {
            schema,
            caduceus_sha,
            env_sha,
            minted_from,
        } if schema == LOCK_SCHEMA
            && hex_len(caduceus_sha, 40)
            && hex_len(env_sha, 64)
            && hex_len(&minted_from.harmonia_sha, 40)
            && hex_len(&minted_from.caduceus_release_tag, 40) =>
        {
            Ok(lock)
        }
        BeamLock::Slot {
            schema,
            component,
            resolve,
            registry_base,
        } if schema == SLOT_SCHEMA
            && component == "caduceus"
            && resolve == "latest-flagged-release"
            && !registry_base.trim().is_empty() =>
        {
            Ok(lock)
        }
        _ => Err("beam-lock-malformed".into()),
    }
}
pub(crate) fn validate_door(door: BeamDoor) -> Result<BeamDoor, String> {
    if door.schema != DOOR_SCHEMA {
        return Err("beam-door-malformed".into());
    }
    validate_door_fields(door)
}
fn validate_door_fields(mut door: BeamDoor) -> Result<BeamDoor, String> {
    if !door.ok
        || door.service != "caduceus"
        || !hex_len(&door.caduceus_sha, 40)
        || !hex_len(&door.env_sha, 64)
        || door.profile.is_empty()
        || door.syzygy_sha.as_deref().is_some_and(|s| !hex_len(s, 64))
    {
        return Err("beam-door-malformed".into());
    }
    if door
        .stamp_sha
        .as_deref()
        .is_some_and(|sha| !lower_hex_len(sha, 64))
    {
        door.stamp_sha = None;
    }
    Ok(door)
}
fn hex_len(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn lower_hex_len(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn flag_request(
    url: &str,
    destination: &std::path::Path,
    token: Option<&str>,
) -> Result<(u16, bool), String> {
    let mut command = Command::new("curl");
    command.args([
        "--disable",
        "--globoff",
        "--proto",
        "=https",
        "--fail",
        "--silent",
        "--show-error",
        "--max-time",
        "3",
        "--output",
    ]);
    command
        .arg(destination)
        .args(["--write-out", "%{http_code}"]);
    if let Some(token) = token {
        if token.bytes().any(|byte| byte.is_ascii_control()) {
            return Err("beam-flag-unresolvable".into());
        }
        // Authenticated requests never follow redirects, including on the listing.
        command
            .args(["--header", "@-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command
            .args(["--", url])
            .spawn()
            .map_err(|_| "beam-flag-unresolvable".to_string())?;
        child
            .stdin
            .take()
            .ok_or_else(|| "beam-flag-unresolvable".to_string())?
            .write_all(format!("Authorization: token {token}\n").as_bytes())
            .map_err(|_| "beam-flag-unresolvable".to_string())?;
        let output = child
            .wait_with_output()
            .map_err(|_| "beam-flag-unresolvable".to_string())?;
        let status = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        return Ok((status, output.status.success() || (status == 404 && output.status.code() == Some(22))));
    }
    let output = command
        .args(["--location", "--proto-redir", "=https", "--", url])
        .output()
        .map_err(|_| "beam-flag-unresolvable".to_string())?;
    let status = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap_or(0);
    Ok((status, output.status.success() || (status == 404 && output.status.code() == Some(22))))
}
fn fetch_flag(
    url: &str,
    destination: &std::path::Path,
    token: Option<&str>,
) -> Result<u16, String> {
    let memo_key = format!("pub:{}:{url}", if token.is_some() { "auth" } else { "anon" });
    let status = crate::atoms::ask::fetch_artifact::memo_release_identity(
        &memo_key,
        destination,
        || {
            let (status, complete) = flag_request(url, destination, token)?;
            Ok((status, if complete && (status == 200 || status == 404) { Some(status) } else { None }))
        },
        |status, write_error| if write_error.is_some() { 0 } else { status },
    )?;
    if status == 401 || status == 403 {
        return Err("beam-flag-unresolvable".into());
    }
    Ok(status)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct ForgejoRelease {
    id: u64,
    tag_name: String,
    #[serde(default)]
    target_commitish: Option<String>,
    created_at: String,
    assets: Vec<ForgejoAsset>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct ForgejoAsset {
    name: String,
    browser_download_url: String,
}

fn https_authority(url: &str) -> Option<&str> {
    let authority = url.strip_prefix("https://")?.split(['/', '?', '#']).next()?;
    // Compare literal host and port, excluding userinfo and encoded authority bytes.
    (!authority.is_empty()
        && authority.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        }))
    .then_some(authority)
}

pub(crate) fn resolve_slot(slot: &BeamLock) -> Result<ResolvedBeamLock, SlotResolutionError> {
    let stamp = crate::atoms::ask::collective_stamp::current();
    if let Some(cause) = stamp.malformed_safe_modules() {
        return Err(SlotResolutionError::new(cause, "absent"));
    }
    let target = stamp.target("caduceus");
    if stamp.member_mode("caduceus") == "safe" && target.is_none() {
        return Err(SlotResolutionError::new(
            crate::bands::source_authority::safe_member_pin_blocker(&stamp, "caduceus"),
            "absent",
        ));
    }
    resolve_slot_with_credential_source_and_target(slot, target, |listing_url| {
        crate::atoms::forge_credential::credential_for_url(listing_url)
    })
}



fn resolve_slot_with_credential_source_and_target(
    slot: &BeamLock,
    pinned_release_sha: Option<&str>,
    resolve_credential: impl FnOnce(
        &str,
    ) -> Result<
        Option<crate::atoms::forge_credential::Credential>,
        String,
    >,
) -> Result<ResolvedBeamLock, SlotResolutionError> {
    let BeamLock::Slot {
        component,
        registry_base,
        ..
    } = slot
    else {
        return Err(SlotResolutionError::new("beam-flag-unresolvable", "absent"));
    };
    let authority = if let Some((authority, _)) = registry_base.split_once("/api/packages/") {
        authority
    } else {
        registry_base.trim_end_matches('/')
    };
    let api = format!("{authority}/api/v1/repos/HOMESERVERSLTD/{component}/releases");
    let dir = std::env::temp_dir().join(format!(
        "harmonia-beam-slot-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    crate::atoms::attest::scratch_make_dir(&dir)
        .map_err(|_| SlotResolutionError::new("beam-flag-unresolvable", "absent"))?;
    let listing_path = dir.join("listing");
    let listing_url = format!("{api}?limit=50&page=1");
    let listing_authority = https_authority(&listing_url);
    let credential = resolve_credential(&listing_url)
        .map_err(|signal| SlotResolutionError::new(signal, "absent"))?;
    let credential_state = if credential.is_some() {
        "present"
    } else {
        "absent"
    };
    let token = credential
        .as_ref()
        .map(|credential| credential.token.as_str());
    let mut releases = Vec::new();
    if let Some(source_sha) = pinned_release_sha {
        let tag = format!("sha-{source_sha}");
        let exact_url = format!("{api}/tags/{tag}");
        let status = fetch_flag(&exact_url, &listing_path, token)
            .map_err(|signal| SlotResolutionError::new(signal, credential_state))?;
        if status != 404 {
            if !(200..300).contains(&status) {
                let _ = crate::atoms::attest::scratch_remove_tree(&dir);
                return Err(SlotResolutionError::new("beam-flag-unresolvable", credential_state));
            }
            let release: ForgejoRelease = serde_json::from_slice(&std::fs::read(&listing_path).map_err(|_| {
                SlotResolutionError::new("beam-flag-unresolvable", credential_state)
            })?)
            .map_err(|_| SlotResolutionError::new("beam-flag-unresolvable", credential_state))?;
            if release.tag_name == tag && release.target_commitish.as_deref() == Some(source_sha) {
                releases.push(release);
            }
        }
    } else {
        // Preserve the unpinned bounded newest-release window.
        for page in 1..=5 {
            let listing_url = format!("{api}?limit=50&page={page}");
            let status = fetch_flag(&listing_url, &listing_path, token)
                .map_err(|signal| SlotResolutionError::new(signal, credential_state))?;
            if !(200..300).contains(&status) {
                let _ = crate::atoms::attest::scratch_remove_tree(&dir);
                return Err(SlotResolutionError::new(
                    "beam-flag-unresolvable",
                    credential_state,
                ));
            }
            let page_releases: Vec<ForgejoRelease> =
                serde_json::from_slice(&std::fs::read(&listing_path).map_err(|_| {
                    SlotResolutionError::new("beam-flag-unresolvable", credential_state)
                })?)
                .map_err(|_| SlotResolutionError::new("beam-flag-unresolvable", credential_state))?;
            let page_len = page_releases.len();
            for release in page_releases {
                let Some(source_sha) =
                    crate::tools::git_artifact::source_sha_from_release_tag(&release.tag_name)
                else {
                    continue;
                };
                // Keep the historical unpinned filter ahead of fetching a
                // release.flag; malformed flags on unrelated tags stay irrelevant.
                if release.target_commitish.as_deref() == Some(source_sha) {
                    releases.push(release);
                }
            }
            if page_len < 50 {
                break;
            }
        }
    }
    releases.sort_by(|left, right| {
        super::rfc3339::order_key(&right.created_at)
            .cmp(&super::rfc3339::order_key(&left.created_at))
            .then_with(|| right.id.cmp(&left.id))
    });
    let mut selected: Option<(String, String, String)> = None;
    let mut malformed_flags = 0;
    for release in releases.into_iter().take(20) {
        let Some(asset) = release
            .assets
            .iter()
            .find(|asset| asset.name == "release.flag")
        else {
            continue;
        };
        if https_authority(&asset.browser_download_url)
            .is_none_or(|authority| token.is_some() && listing_authority != Some(authority))
        {
            let _ = crate::atoms::attest::scratch_remove_tree(&dir);
            return Err(SlotResolutionError::with_malformed_flags(
                "beam-flag-unresolvable",
                credential_state,
                malformed_flags,
            ));
        }
        let flag_path = dir.join("flag");
        let status =
            fetch_flag(&asset.browser_download_url, &flag_path, token).map_err(|signal| {
                SlotResolutionError::with_malformed_flags(signal, credential_state, malformed_flags)
            })?;
        if status == 404 {
            continue;
        }
        if !(200..300).contains(&status) {
            let _ = crate::atoms::attest::scratch_remove_tree(&dir);
            return Err(SlotResolutionError::with_malformed_flags(
                "beam-flag-unresolvable",
                credential_state,
                malformed_flags,
            ));
        }
        let bytes = std::fs::read(&flag_path).map_err(|_| {
            let _ = crate::atoms::attest::scratch_remove_tree(&dir);
            SlotResolutionError::with_malformed_flags(
                "beam-flag-unresolvable", credential_state, malformed_flags,
            )
        })?;
        let Ok(flag) = serde_json::from_slice::<Value>(&bytes) else {
            malformed_flags += 1;
            continue;
        };
        let seat = super::mint_seats::at_start().release_flag.as_ref().map_err(|_| {
            let _ = crate::atoms::attest::scratch_remove_tree(&dir);
            SlotResolutionError::with_malformed_flags(
                "beam-flag-unresolvable", credential_state, malformed_flags,
            )
        })?;
        let Some(source_sha) = release.target_commitish.as_deref() else {
            continue;
        };
        if super::member_flag::validate(&flag, source_sha, component, seat).is_err()
            || !flag.get("sha256").and_then(Value::as_str).is_some_and(|sha| lower_hex_len(sha, 64))
            || !flag.get("pipeline_url").and_then(Value::as_str).is_some_and(|url| !url.trim().is_empty())
        {
            malformed_flags += 1;
            continue;
        }
        let Some((flagged_at, env_sha)) = flag.get("flagged_at").and_then(Value::as_str)
            .zip(flag.get("env_sha").and_then(Value::as_str).filter(|sha| lower_hex_len(sha, 64)))
        else {
            malformed_flags += 1;
            continue;
        };
        if selected.as_ref().is_none_or(|(_, at, _)| {
            super::rfc3339::order_key(flagged_at) > super::rfc3339::order_key(at)
        }) {
            selected = Some((source_sha.to_owned(), flagged_at.to_owned(), env_sha.to_owned()));
        }
    }
    let _ = crate::atoms::attest::scratch_remove_tree(&dir);
    let Some((version, flagged_at, env_sha)) = selected else {
        return Err(SlotResolutionError::with_malformed_flags(
            "beam-flag-absent",
            credential_state,
            malformed_flags,
        ));
    };
    Ok(ResolvedBeamLock {
        lock: BeamLock::Legacy {
            schema: LOCK_SCHEMA.into(),
            caduceus_sha: version.clone(),
            env_sha,
            minted_from: MintedFrom {
                harmonia_sha: "0".repeat(40),
                caduceus_release_tag: version.clone(),
            },
        },
        version,
        flagged_at,
        credential: credential_state,
        malformed_flags,
    })
}
