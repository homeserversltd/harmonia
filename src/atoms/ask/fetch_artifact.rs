//! Observation and bounded acquisition for Forgejo generic artifacts.
use crate::atoms::git_artifact::{ReleaseAssets, ReleaseRequest};
use crate::atoms::attest;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command as ReleaseCommand, Stdio as ReleaseStdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
const MAX_ARCHIVE_MEMBER_BYTES: u64 = 64 * 1024 * 1024;

fn safe_archive_member(value: &str) -> bool {
    !value.is_empty() && value != "." && value != ".."
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
}

/// Extract only the exact member to stdout, never archive paths to the body.
/// Both the member list and decompressed bytes are bounded before promotion.
pub(crate) fn extract_archive_member(archive: &[u8], member: &str) -> Result<Vec<u8>, String> {
    if !safe_archive_member(member) {
        return Err("external-release-member-invalid".into());
    }
    let path = std::env::temp_dir().join(format!(
        "harmonia-external-archive-{}", unique_temp_suffix()
    ));
    if let Err(error) = crate::atoms::attest::scratch_write_new(&path, archive, 0o644) {
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            let _ = crate::atoms::attest::scratch_remove(&path);
        }
        return Err(format!("external-release-archive-stage-failed: {error}"));
    }
    let result = (|| {
        let list = bounded_unzip(&["-Z1", path.to_str().ok_or("external-release-stage-path-invalid")?], 1024 * 1024)?;
        let list = std::str::from_utf8(&list).map_err(|_| "external-release-member-list-invalid")?;
        if list.lines().filter(|line| *line == member).count() != 1 {
            return Err("external-release-member-missing-or-duplicate".into());
        }
        let bytes = bounded_unzip(&["-p", path.to_str().ok_or("external-release-stage-path-invalid")?, member], MAX_ARCHIVE_MEMBER_BYTES)?;
        if bytes.is_empty() { return Err("external-release-member-empty".into()); }
        Ok(bytes)
    })();
    let _ = crate::atoms::attest::scratch_remove(&path);
    result
}

pub(crate) fn safe_nested_member(member: &str) -> bool {
    !member.is_empty() && member.split('/').all(safe_archive_member)
}

/// GNU tar lists and streams a single regular member, never extracting paths.
/// Escaped listings plus the restricted member alphabet make duplicate and type
/// checks unambiguous even if the archive contains malicious filenames.
pub(crate) fn extract_pinned_tar(archive: &[u8], member: &str) -> Result<Vec<u8>, String> {
    if !safe_nested_member(member) { return Err("pinned-release-member-invalid".into()); }
    let path = std::env::temp_dir().join(format!("harmonia-pinned-archive-{}", unique_temp_suffix()));
    if let Err(error) = crate::atoms::attest::scratch_write_new(&path, archive, 0o644) {
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            let _ = crate::atoms::attest::scratch_remove(&path);
        }
        return Err(format!("pinned-release-archive-stage-failed: {error}"));
    }
    let result = (|| {
        let archive_path = path.to_str().ok_or("pinned-release-stage-path-invalid")?;
        let list = bounded_tar(&["--list", "--gzip", "--file", archive_path, "--quoting-style=escape"], 1024 * 1024)?;
        let list = std::str::from_utf8(&list).map_err(|_| "pinned-release-member-list-invalid")?;
        if list.lines().filter(|line| *line == member).count() != 1 {
            return Err("pinned-release-member-missing-or-duplicate".into());
        }
        let detail = bounded_tar(&["--list", "--verbose", "--gzip", "--file", archive_path, "--quoting-style=escape", "--no-wildcards", "--", member], 1024 * 1024)?;
        let detail = std::str::from_utf8(&detail).map_err(|_| "pinned-release-member-type-invalid")?;
        if detail.lines().count() != 1 || !detail.starts_with('-') {
            return Err("pinned-release-member-not-regular-or-symlink".into());
        }
        let bytes = bounded_tar(&["--extract", "--to-stdout", "--gzip", "--file", archive_path, "--no-wildcards", "--", member], MAX_ARCHIVE_MEMBER_BYTES)?;
        if bytes.is_empty() { return Err("pinned-release-member-empty".into()); }
        Ok(bytes)
    })();
    let _ = crate::atoms::attest::scratch_remove(&path);
    result
}

fn archive_capture(program: &str, args: &[&str], env_remove: &[&str], limit: u64, prefix: &str) -> Result<Vec<u8>, String> {
    use crate::atoms::ask::BoundedBytesError;
    crate::atoms::ask::capture_bounded_bytes(program, args, env_remove, limit).map_err(|error| match error {
        BoundedBytesError::Spawn(error) => format!("{prefix}-unavailable: {error}"),
        BoundedBytesError::OutputMissing => format!("{prefix}-output-missing"),
        BoundedBytesError::OutputTooLargeOrUnreadable => format!("{prefix}-output-too-large-or-unreadable"),
        BoundedBytesError::Wait(error) => format!("{prefix}-wait-failed: {error}"),
        BoundedBytesError::NonZeroExit => format!("{prefix}-failed"),
    })
}

fn bounded_unzip(args: &[&str], limit: u64) -> Result<Vec<u8>, String> {
    archive_capture("/usr/bin/unzip", args, &[], limit, "external-release-unzip")
}

fn bounded_tar(args: &[&str], limit: u64) -> Result<Vec<u8>, String> {
    archive_capture("/usr/bin/tar", args, &["TAR_OPTIONS", "GZIP"], limit, "pinned-release-tar")
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const INSPECTION_MAX_BODY_BYTES: &str = "67108864";
const INSPECTION_OVERSIZE_BLOCKER: &str = "release-inspection-fetch-oversize max_bytes=67108864";

// One press runs in one process after engine re-exec. Serialize first reads so
// even concurrent consumers share the first successful identity observation.
static RELEASE_IDENTITIES: OnceLock<Mutex<BTreeMap<String, (u16, Vec<u8>)>>> = OnceLock::new();

pub(crate) fn memo_release_identity<T>(
    url: &str,
    destination: &Path,
    fetch: impl FnOnce() -> Result<(T, Option<u16>), String>,
    replay: impl FnOnce(u16, Option<std::io::Error>) -> T,
) -> Result<T, String> {
    let mut memo = RELEASE_IDENTITIES.get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((status, body)) = memo.get(url) {
        let write_error = if *status == 200 {
            // The caller can reuse a scratch destination; stage then replace it.
            let temp = destination.with_extension(format!("memo-{}", unique_temp_suffix()));
            let result = attest::scratch_write_new(&temp, body, 0o644)
                .and_then(|_| attest::engine_rename(&temp, destination, true, true));
            if result.is_err() { let _ = attest::scratch_remove(&temp); }
            result.err()
        } else { None };
        return Ok(replay(*status, write_error));
    }
    let (result, status) = fetch()?;
    match status {
        Some(200) => if let Ok(body) = fs::read(destination) {
            memo.insert(url.to_owned(), (200, body));
        },
        Some(404) => { memo.insert(url.to_owned(), (404, Vec::new())); },
        _ => {}
    }
    Ok(result)
}

fn memo_curl(url: &str, path: &Path, args: &[String], credential: Option<&crate::atoms::forge_credential::Credential>, inspection_bounds: bool, own_forge: bool) -> Result<crate::CmdResult, String> {
    let memo_key = if own_forge { format!("xenia-own-forge:{url}") } else { url.to_owned() };
    memo_release_identity(&memo_key, path, || {
        let result = run_release_curl(args, credential, own_forge)?;
        let status = match (result.code, result.stdout.trim()) {
            (0, "200") => Some(200),
            (22, "404") => Some(404),
            _ => None,
        };
        Ok((result, status))
    }, |status, write_error| {
        let write_failed = write_error.is_some();
        let oversized = status == 200 && inspection_bounds
            && fs::metadata(path).is_ok_and(|metadata| metadata.len() > 67_108_864);
        crate::CmdResult {
            ok: status == 200 && !oversized && !write_failed,
            code: if write_failed { 23 } else if oversized { 63 } else if status == 200 { 0 } else { 22 },
            stdout: status.to_string(),
            stderr: if write_failed { "curl: (23) Failed writing received data to disk/application".into() } else if status == 404 { "curl: (22) The requested URL returned error: 404".into() } else { String::new() },
        }
    })
}

pub(crate) fn is_external_release_kind(kind: &str) -> bool {
    matches!(kind, "forgejo-release" | "github-release")
}

/// Shared, network-free shape authority for external release candidates.
pub(crate) fn external_release_candidate_shape<'a>(
    kind: &str,
    locator: &'a str,
    asset_name: &str,
) -> Result<(&'a str, &'a str, &'a str), String> {
    if !safe_asset_name(asset_name) {
        return Err("external-release-asset-invalid".into());
    }
    let rest = locator.strip_prefix("https://")
        .ok_or("external-release-url-must-be-https")?;
    let (host, repo_path) = rest.split_once('/').ok_or("external-release-repository-invalid")?;
    let (owner, repo) = repo_path.trim_end_matches('/').split_once('/')
        .ok_or("external-release-repository-invalid")?;
    if host.is_empty() || host.contains(['@', '?', '#'])
        || !safe_release_segment(owner) || !safe_release_segment(repo)
        || owner.contains(['?', '#']) || repo.contains(['?', '#']) {
        return Err("external-release-repository-invalid".into());
    }
    match kind {
        "forgejo-release" => {},
        "github-release" if host == "github.com" => {},
        _ => return Err("external-release-provider-invalid".into()),
    }
    Ok((host, owner, repo))
}

/// Acquire a third-party release archive without imposing the house's
/// release.flag contract. Forgejo supplies a sidecar; GitHub supplies a digest.
pub(crate) fn fetch_external_archive(
    kind: &str,
    locator: &str,
    asset_name: &str,
) -> Result<(String, Vec<u8>), String> {
    let (host, owner, repo) = external_release_candidate_shape(kind, locator, asset_name)?;
    let base_url = if kind == "github-release" {
        "https://api.github.com".to_string()
    } else {
        format!("https://{host}")
    };
    #[cfg(feature = "test-facade")]
    let base_url = {
        let key = if kind == "forgejo-release" { "HARMONIA_TEST_EXTERNAL_FORGE_API" } else { "HARMONIA_TEST_EXTERNAL_GITHUB_API" };
        match std::env::var(key) {
            Ok(value) => {
                let port = value.strip_prefix("http://127.0.0.1:")
                    .and_then(|port| port.parse::<u16>().ok()).filter(|port| *port != 0)
                    .ok_or("external-release-fixture-api-not-loopback")?;
                format!("http://127.0.0.1:{port}")
            }
            Err(std::env::VarError::NotPresent) => base_url,
            Err(_) => return Err("external-release-fixture-api-invalid".into()),
        }
    };
    let credential = if kind == "forgejo-release" {
        crate::atoms::forge_credential::credential_for_url(&base_url)?
    } else { None };
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(), base_url: base_url.clone(), owner: owner.into(), repo: repo.into(),
        credential_scope_found: credential.is_some(), credential,
        credential_host: crate::atoms::forge_credential::url_host(&base_url),
        cache_dir: std::env::temp_dir().join(format!("harmonia-external-release-{}", unique_temp_suffix())),
    };
    let result = (|| {
        let metadata = if kind == "github-release" {
            lookup_release_metadata_inner(&request, "latest", true)?
                .ok_or("external-release-latest-missing")?
        } else {
            let mut releases = lookup_published_releases(&request)?;
            releases.retain(|release| !release.draft);
            releases.sort_by(|a, b| b.created_at_order.cmp(&a.created_at_order).then_with(|| b.id.cmp(&a.id)));
            let latest = releases.first().ok_or("external-release-latest-missing")?;
            lookup_release_metadata_single(&request, &latest.tag_name, true)?
                .ok_or("external-release-latest-missing")?
        };
        let tag = metadata.tag_name.as_deref().ok_or("external-release-tag-missing")?;
        let selected = metadata.assets.as_array().and_then(|assets| assets.iter().find(|entry|
            entry.get("name").and_then(Value::as_str) == Some(asset_name)))
            .ok_or("external-release-asset-missing")?;
        let expected = if kind == "github-release" {
            selected.get("digest").and_then(Value::as_str)
                .and_then(|digest| digest.strip_prefix("sha256:"))
                .filter(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("external-release-github-digest-missing-or-invalid")?.to_ascii_lowercase()
        } else {
            let sidecar_name = format!("{asset_name}.sha256");
            let sidecar_url = release_asset_url(&metadata, tag, &sidecar_name)?;
            let sidecar = download_release_identity(&request, &sidecar_url, &sidecar_name, true)?;
            let text = std::str::from_utf8(&sidecar).map_err(|_| "external-release-sidecar-invalid")?;
            let mut parts = text.split_whitespace();
            let digest = parts.next().filter(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("external-release-sidecar-invalid")?;
            if parts.next().is_some_and(|name| name.trim_start_matches('*') != asset_name) || parts.next().is_some() {
                return Err("external-release-sidecar-name-mismatch".into());
            }
            digest.to_ascii_lowercase()
        };
        let asset_url = release_asset_url(&metadata, tag, asset_name)?;
        let bytes = download_release_asset(&request, &asset_url, asset_name, true)?;
        if crate::atoms::file_sha256(&bytes) != expected {
            return Err("external-release-digest-mismatch".into());
        }
        Ok((tag.to_string(), bytes))
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

/// Fetch an exact third-party release; its declared digest is checked by the caller.
/// The unpinned external and release.flag paths are deliberately unchanged.
pub(crate) fn fetch_pinned_external_archive(
    kind: &str, locator: &str, asset_name: &str, tag: &str,
) -> Result<Vec<u8>, String> {
    let (host, owner, repo) = external_release_candidate_shape(kind, locator, asset_name)?;
    if matches!(tag, "" | "." | ".." | "latest") || !tag.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'+')) {
        return Err("pinned-release-tag-invalid".into());
    }
    let base_url = if kind == "github-release" { "https://api.github.com".to_string() } else { format!("https://{host}") };
    let credential = if kind == "forgejo-release" {
        crate::atoms::forge_credential::credential_for_url(&base_url)?
    } else { None };
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(), base_url: base_url.clone(), owner: owner.into(), repo: repo.into(),
        credential_scope_found: credential.is_some(), credential,
        credential_host: crate::atoms::forge_credential::url_host(&base_url),
        cache_dir: std::env::temp_dir().join(format!("harmonia-pinned-release-{}", unique_temp_suffix())),
    };
    let result = (|| {
        let metadata = lookup_release_metadata_single(&request, tag, true)?
            .ok_or("pinned-release-tag-missing")?;
        if metadata.tag_name.as_deref() != Some(tag) || metadata.draft {
            return Err("pinned-release-tag-mismatch-or-draft".into());
        }
        let assets = metadata.assets.as_array().ok_or("pinned-release-assets-invalid")?;
        if assets.iter().filter(|entry| entry.get("name").and_then(Value::as_str) == Some(asset_name)).count() != 1 {
            return Err("pinned-release-asset-missing-or-duplicate".into());
        }
        let url = release_asset_url(&metadata, tag, asset_name)?;
        download_release_asset(&request, &url, asset_name, true)
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

pub(crate) fn unique_temp_suffix() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

#[derive(Clone)]
struct ReleaseMetadata {
    url: String,
    tag_name: Option<String>,
    target_commitish: String,
    created_at: Option<String>,
    draft: bool,
    assets: serde_json::Value,
}

pub(crate) struct ReleaseObservation {
    pub source_sha: String,
    pub digest: String,
    tag: String,
    metadata: ReleaseMetadata,
    flag: Vec<u8>,
    sidecar_name: String,
    sidecar: Vec<u8>,
    releases: Option<Vec<PublishedRelease>>,
}

#[derive(Debug, Clone)]
pub(crate) struct ReleaseFlagCandidate {
    // Stamped member reads expose the pin selector here; metadata_url is the
    // actual Release locator and may use a different tag.
    pub tag_name: String,
    pub target_commitish: String,
    pub metadata_url: String,
    pub created_at: Option<String>,
    pub flag: Result<Value, String>,
}
fn release_api(r: &ReleaseRequest) -> String {
    let b = r.base_url.trim_end_matches('/');
    if r.kind == "forgejo-release" && !b.ends_with("/api/v1") {
        format!("{b}/api/v1")
    } else {
        b.to_string()
    }
}
fn lookup_release_metadata(
    r: &ReleaseRequest,
    tag: &str,
) -> Result<Option<ReleaseMetadata>, String> {
    lookup_release_metadata_inner(r, tag, false)
}
fn lookup_release_metadata_inner(
    r: &ReleaseRequest,
    tag: &str,
    inspection_bounds: bool,
) -> Result<Option<ReleaseMetadata>, String> {
    if let Some(source_sha) = source_sha_from_release_tag(tag) {
        let sha_tag = release_tag_for_source_sha(source_sha).expect("validated source SHA");
        if let Some(release) = lookup_release_metadata_single(r, &sha_tag, inspection_bounds)? {
            return Ok(Some(release));
        }
        return lookup_release_metadata_single(r, source_sha, inspection_bounds);
    }
    lookup_release_metadata_single(r, tag, inspection_bounds)
}

fn lookup_release_metadata_single(
    r: &ReleaseRequest,
    tag: &str,
    inspection_bounds: bool,
) -> Result<Option<ReleaseMetadata>, String> {
    lookup_release_metadata_with_tag_mode(r, tag, inspection_bounds, false)
}

fn lookup_release_metadata_with_tag_mode(
    r: &ReleaseRequest,
    tag: &str,
    inspection_bounds: bool,
    exact_tag: bool,
) -> Result<Option<ReleaseMetadata>, String> {
    let api = release_api(r);
    let url = if r.kind == "github-release" && tag == "latest" && !exact_tag {
        format!("{api}/repos/{}/{}/releases/latest", r.owner, r.repo)
    } else {
        release_metadata_url_for_request(&api, &r.owner, &r.repo, tag)
    };
    attest::scratch_make_dir(&r.cache_dir).map_err(|e| format!("release-cache-create-failed: {e}"))?;
    let path = r
        .cache_dir
        .join(format!(".metadata-{}", unique_temp_suffix()));
    let mut args = if inspection_bounds {
        inspection_curl_args(&url, &path.to_string_lossy())
    } else {
        curl_args(&url, &path.to_string_lossy())
    };
    args.extend(["-w".into(), "%{http_code}".into()]);
    let result = memo_curl(&url, &path, &args, r.credential_for_url(&url), inspection_bounds, r.own_forge_for_url(&url))?;
    if result.stdout.trim() == "404" {
        let _ = attest::scratch_remove(&path);
        return Ok(None);
    }
    if inspection_bounds && result.code == 63 {
        let _ = attest::scratch_remove(&path);
        return Err(INSPECTION_OVERSIZE_BLOCKER.into());
    }
    if !result.ok {
        let _ = attest::scratch_remove(&path);
        let error = format!("release-metadata-fetch-failed: {}", result.stderr);
        let error_with_status = format!("{error} http_status={}", result.stdout.trim());
        return Err(if r.credential_for_url(&url).is_none() {
            crate::atoms::ask::fetch_artifact::normalize_auth_required_error(
                &error_with_status,
                &url,
            )
            .unwrap_or(error)
        } else {
            error
        });
    }
    let text =
        fs::read_to_string(&path).map_err(|e| format!("release-metadata-read-failed: {e}"))?;
    let _ = attest::scratch_remove(&path);
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("release-metadata-malformed: {e}"))?;
    let target_commitish = value
        .get("target_commitish")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let assets = value
        .get("assets")
        .cloned()
        .ok_or_else(|| "release-assets-missing".to_string())?;
    Ok(Some(ReleaseMetadata {
        url,
        tag_name: value.get("tag_name").and_then(Value::as_str).map(str::to_owned),
        target_commitish,
        created_at: value
            .get("created_at")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        draft: value.get("draft").and_then(Value::as_bool).unwrap_or(false),
        assets,
    }))
}
fn release_asset_url(m: &ReleaseMetadata, tag: &str, name: &str) -> Result<String, String> {
    m.assets
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|x| x.get("name").and_then(serde_json::Value::as_str) == Some(name))
        })
        .and_then(|x| x.get("browser_download_url").or_else(|| x.get("url")))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("release-asset-missing tag={tag} asset={name}"))
}
fn optional_release_asset_url(m: &ReleaseMetadata, name: &str) -> Option<String> {
    let asset = m
        .assets
        .as_array()?
        .iter()
        .find(|asset| asset.get("name").and_then(serde_json::Value::as_str) == Some(name))?;
    asset
        .get("browser_download_url")
        .or_else(|| asset.get("url"))?
        .as_str()
        .map(str::to_owned)
}
fn download_release_asset(
    r: &ReleaseRequest,
    url: &str,
    name: &str,
    inspection_bounds: bool,
) -> Result<Vec<u8>, String> {
    download_release_asset_with_role(r, url, name, inspection_bounds, false)
}

fn download_release_identity(
    r: &ReleaseRequest,
    url: &str,
    name: &str,
    inspection_bounds: bool,
) -> Result<Vec<u8>, String> {
    download_release_asset_with_role(r, url, name, inspection_bounds, true)
}

fn download_release_asset_with_role(
    r: &ReleaseRequest,
    url: &str,
    name: &str,
    inspection_bounds: bool,
    identity: bool,
) -> Result<Vec<u8>, String> {
    let p = r
        .cache_dir
        .join(format!(".{name}-{}", unique_temp_suffix()));
    let mut args = if inspection_bounds {
        inspection_curl_args(url, &p.to_string_lossy())
    } else {
        curl_args(url, &p.to_string_lossy())
    };
    let x = if identity && (name == "release.flag" || name.ends_with(".sha256")) {
        args.extend(["-w".into(), "%{http_code}".into()]);
        memo_curl(url, &p, &args, r.credential_for_url(url), inspection_bounds, r.own_forge_for_url(url))?
    } else {
        run_release_curl(&args, r.credential_for_url(url), r.own_forge_for_url(url))?
    };
    if inspection_bounds && x.code == 63 {
        let _ = attest::scratch_remove(&p);
        return Err(INSPECTION_OVERSIZE_BLOCKER.into());
    }
    if !x.ok {
        let _ = attest::scratch_remove(&p);
        let error = format!("release-asset-fetch-failed: {}", x.stderr);
        return Err(if r.credential_for_url(&url).is_none() {
            crate::atoms::ask::fetch_artifact::normalize_auth_required_error(&error, url)
                .unwrap_or(error)
        } else {
            error
        });
    }
    let b = fs::read(&p).map_err(|e| format!("release-asset-read-failed: {e}"))?;
    let _ = attest::scratch_remove(&p);
    Ok(b)
}

fn release_flag_refusal(provider: &str, reason: &str) -> String {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("forgejo-credential-missing") || lower.contains("credential-missing") {
        format!("release-flag-forgejo-credential-missing provider={provider}")
    } else if ["tls", "ssl", "certificate"].iter().any(|word| lower.contains(word)) {
        format!("release-flag-tls-refused provider={provider}")
    } else if let Some(status) = reason
        .split_whitespace()
        .find_map(|part| part.strip_prefix("http_status="))
    {
        format!("release-flag-http-status-{status} provider={provider}")
    } else {
        format!("release-flag-release-refused provider={provider} reason={reason}")
    }
}

fn decode_release_flag(bytes: Vec<u8>, provider: &str, tag: &str) -> Result<Value, String> {
    serde_json::from_slice(&bytes)
        .map_err(|_| format!("release-flag-json-malformed provider={provider} tag={tag}"))
}

/// Read the pinned member's flag without consulting a release listing.
/// The caller still performs the normal member-seat validation.
pub(crate) fn read_pinned_member_release_flag(
    provider: &str,
    component: &str,
    release_repo: &str,
    api_root: &str,
    pinned_source_sha: &str,
) -> Result<Vec<ReleaseFlagCandidate>, String> {
    if !validate_source_sha(pinned_source_sha) {
        return Err(format!("release-flag-source-commit-invalid provider={provider}"));
    }
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| format!("release-flag-repository-invalid provider={provider}"))?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(format!("release-flag-repository-invalid provider={provider}"));
    }
    validate_segment(component, "component")?;
    validate_segment(owner, "release-owner")?;
    validate_segment(repo, "release-repo")?;
    let kind = match provider {
        "forgejo" => "forgejo-release",
        "github" => "github-release",
        _ => return Err(format!("release-flag-provider-unsupported provider={provider}")),
    };
    let credential = if provider == "forgejo" {
        crate::atoms::forge_credential::credential_for_url(api_root)?
    } else {
        None
    };
    let credential_scope_found = credential.is_some();
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: std::env::temp_dir().join(format!(
            "harmonia-pinned-member-release-flag-{}",
            unique_temp_suffix()
        )),
    };
    let tag = pinned_release_lookup_tag(&request, pinned_source_sha);
    let target_url = release_metadata_url_for_request(
        &release_api(&request),
        &request.owner,
        &request.repo,
        &tag,
    );
    let result = (|| {
        let Some(metadata) = lookup_release_metadata_with_tag_mode(&request, &tag, true, true)? else {
            return Ok(Vec::new());
        };
        if metadata.tag_name.as_deref() != Some(tag.as_str()) {
            return Err(format!(
                "release-flag-selected-release-changed provider={provider} tag={tag}"
            ));
        }
        let metadata_url = metadata.url.clone();
        let flag = if metadata.draft {
            Err(format!("release-flag-release-draft provider={provider} tag={tag}"))
        } else if provider == "github" && metadata.target_commitish != pinned_source_sha {
            Err(format!(
                "release-flag-target-commit-mismatch provider={provider} tag={tag} url={metadata_url}"
            ))
        } else {
            match optional_release_asset_url(&metadata, "release.flag") {
                Some(url) => download_release_identity(&request, &url, "release.flag", true)
                    .and_then(|bytes| decode_release_flag(bytes, provider, &tag))
                    .and_then(|flag| {
                        if provider == "github"
                            && flag.get("source_sha").and_then(Value::as_str) != Some(pinned_source_sha)
                        {
                            return Err("release-flag-source-sha-mismatch".into());
                        }
                        Ok(flag)
                    })
                    .map_err(|reason| {
                        format!(
                            "{} url={metadata_url}",
                            release_flag_refusal(provider, &reason)
                        )
                    }),
                None => Err(format!("release-flag-asset-missing provider={provider} tag={tag}")),
            }
        };
        Ok(vec![ReleaseFlagCandidate {
            tag_name: format!("sha-{pinned_source_sha}"),
            target_commitish: metadata.target_commitish,
            metadata_url,
            created_at: metadata.created_at,
            flag,
        }])
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result.map_err(|error| {
        if error.contains(" url=") {
            error
        } else {
            format!(
                "{} url={target_url}",
                release_flag_refusal(provider, &error)
            )
        }
    })
}

/// Read only release.flag assets for one configured repository candidate.
/// GitHub uses its exact anonymous `/releases/latest` resource; Forgejo is
/// bounded to its SHA-tagged releases and retains the complete raw flag.
pub(crate) fn read_member_release_flags(
    provider: &str,
    component: &str,
    release_repo: &str,
    api_root: &str,
) -> Result<Vec<ReleaseFlagCandidate>, String> {
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| format!("release-flag-repository-invalid provider={provider}"))?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(format!("release-flag-repository-invalid provider={provider}"));
    }
    validate_segment(component, "component")?;
    validate_segment(owner, "release-owner")?;
    validate_segment(repo, "release-repo")?;
    let kind = match provider {
        "forgejo" => "forgejo-release",
        "github" => "github-release",
        _ => return Err(format!("release-flag-provider-unsupported provider={provider}")),
    };
    let credential = if provider == "forgejo" {
        crate::atoms::forge_credential::credential_for_url(api_root)?
    } else {
        None
    };
    let credential_scope_found = credential.is_some();
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: std::env::temp_dir().join(format!(
            "harmonia-member-release-flags-{}",
            unique_temp_suffix()
        )),
    };
    let result: Result<Vec<ReleaseFlagCandidate>, String> = (|| {
        if provider == "github" {
            let Some(metadata) = lookup_release_metadata_single(&request, "latest", true)? else {
                let metadata_url = format!(
                    "{}/repos/{}/{}/releases/latest",
                    release_api(&request),
                    request.owner,
                    request.repo
                );
                return Ok(vec![ReleaseFlagCandidate {
                    tag_name: "latest".into(),
                    target_commitish: String::new(),
                    metadata_url,
                    created_at: None,
                    flag: Err(format!(
                        "release-flag-http-status-404 provider={provider}"
                    )),
                }]);
            };
            let tag = metadata.tag_name.clone().unwrap_or_else(|| "latest".into());
            let metadata_url = metadata.url.clone();
            let flag = match optional_release_asset_url(&metadata, "release.flag") {
                Some(url) => download_release_identity(&request, &url, "release.flag", true)
                    .and_then(|bytes| decode_release_flag(bytes, provider, &tag)),
                None => Err(format!("release-flag-asset-missing provider={provider} tag={tag}")),
            };
            return Ok(vec![ReleaseFlagCandidate {
                tag_name: tag,
                target_commitish: metadata.target_commitish,
                metadata_url,
                created_at: metadata.created_at,
                flag,
            }]);
        }

        let mut releases = lookup_published_releases(&request)?;
        releases.sort_by(|left, right| {
            right
                .created_at_order
                .cmp(&left.created_at_order)
                .then_with(|| right.id.cmp(&left.id))
        });
        let mut candidates = Vec::new();
        for release in releases {
            let Some(tag_sha) = release.tag_name.strip_prefix("sha-") else {
                continue;
            };
            if candidates.len() == 20 {
                break;
            }
            let expected_sha = tag_sha.to_owned();
            let tag = release.tag_name.clone();
            let created_at = Some(release.created_at.clone());
            let metadata_url = release_metadata_url_for_request(
                &release_api(&request),
                &request.owner,
                &request.repo,
                &tag,
            );
            let candidate_flag = (|| {
                if !validate_source_sha(&expected_sha) {
                    return Err(format!(
                        "release-flag-source-commit-invalid provider={provider} tag={tag}"
                    ));
                }
                if release.target_commitish.as_deref() != Some(expected_sha.as_str()) {
                    return Err(format!(
                        "release-flag-target-commit-mismatch provider={provider} tag={tag}"
                    ));
                }
                if release.draft {
                    return Err(format!("release-flag-release-draft provider={provider} tag={tag}"));
                }
                if !release.has_asset("release.flag") {
                    return Err(format!("release-flag-asset-missing provider={provider} tag={tag}"));
                }
                let Some(metadata) = lookup_release_metadata_single(&request, &tag, true)? else {
                    return Err(format!("release-flag-release-absent provider={provider} tag={tag}"));
                };
                if metadata.target_commitish != expected_sha {
                    return Err(format!(
                        "release-flag-target-commit-mismatch provider={provider} tag={tag}"
                    ));
                }
                let Some(url) = optional_release_asset_url(&metadata, "release.flag") else {
                    return Err(format!("release-flag-asset-missing provider={provider} tag={tag}"));
                };
                download_release_identity(&request, &url, "release.flag", true)
                    .and_then(|bytes| decode_release_flag(bytes, provider, &tag))
            })()
            .map_err(|reason| {
                format!(
                    "{} url={metadata_url}",
                    release_flag_refusal(provider, &reason)
                )
            });
            candidates.push(ReleaseFlagCandidate {
                tag_name: tag,
                target_commitish: release.target_commitish.unwrap_or_default(),
                metadata_url,
                created_at,
                flag: candidate_flag,
            });
        }
        Ok(candidates)
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    let target_url = if provider == "github" {
        format!(
            "{}/repos/{}/{}/releases/latest",
            release_api(&request),
            request.owner,
            request.repo
        )
    } else {
        format!(
            "{}/repos/{}/{}/releases",
            release_api(&request),
            request.owner,
            request.repo
        )
    };
    result.map_err(|error| {
        format!(
            "{} url={target_url}",
            release_flag_refusal(provider, &error)
        )
    })
}

pub(crate) fn fetch_release_assets(
    r: &ReleaseRequest,
    tag: &str,
    asset_name: &str,
    sidecar_name: &str,
) -> Result<Option<ReleaseAssets>, String> {
    fetch_release_assets_inner(r, tag, asset_name, sidecar_name, false, true, false)
}
pub(crate) fn fetch_release_assets_for_inspection(
    r: &ReleaseRequest,
    tag: &str,
    asset_name: &str,
    sidecar_name: &str,
) -> Result<Option<ReleaseAssets>, String> {
    fetch_release_assets_inner(r, tag, asset_name, sidecar_name, true, false, false)
}

/// Fetch one release's ordered artifact set from a single metadata observation.
/// The profile-aware Caduceus flag covers every published profile, so callers
/// must verify all binaries and sidecars before trusting its aggregate digest.
pub(crate) fn fetch_release_asset_set_for_inspection(
    request: &ReleaseRequest,
    tag: &str,
    selected_tag: &str,
    asset_names: &[(&str, &str)],
    observation: Option<&ReleaseObservation>,
) -> Result<Option<(Vec<ReleaseAssets>, Option<String>)>, String> {
    if asset_names.is_empty()
        || !matches!(request.kind.as_str(), "forgejo-release" | "github-release")
        || !safe_release_segment(tag)
        || !safe_release_segment(&request.owner)
        || !safe_release_segment(&request.repo)
        || asset_names
            .iter()
            .any(|(asset, sidecar)| !safe_asset_name(asset) || !safe_asset_name(sidecar))
    {
        return Err("release-declaration-incomplete".into());
    }
    let observation = observation.filter(|seen| selected_tag == seen.tag);
    if observation.is_some() {
        attest::scratch_make_dir(&request.cache_dir)
            .map_err(|error| format!("release-cache-create-failed: {error}"))?;
    }
    let metadata = if let Some(seen) = observation { seen.metadata.clone() } else {
        let Some(metadata) = lookup_release_metadata_inner(request, tag, true)? else { return Ok(None); };
        metadata
    };
    fetch_release_asset_set_from_metadata(request, tag, &metadata, asset_names, observation).map(Some)
}

fn fetch_release_asset_set_from_metadata(
    request: &ReleaseRequest,
    tag: &str,
    metadata: &ReleaseMetadata,
    asset_names: &[(&str, &str)],
    observation: Option<&ReleaseObservation>,
) -> Result<(Vec<ReleaseAssets>, Option<String>), String> {
    if source_sha_from_release_tag(tag)
        .is_some_and(|source_sha| metadata.target_commitish != source_sha)
    {
        return Err("fetch-artifact-release-commit-mismatch".into());
    }
    let created_at = metadata.created_at.clone();
    let flag_url = optional_release_asset_url(&metadata, "release.flag")
        .ok_or_else(|| "release-asset-missing tag=release.flag asset=release.flag".to_string())?;
    let release_flag = if let Some(seen) = observation { seen.flag.clone() } else {
        download_release_identity(request, &flag_url, "release.flag", true)?
    };
    let mut releases = Vec::with_capacity(asset_names.len());
    for (asset_name, sidecar_name) in asset_names {
        let artifact_url = release_asset_url(&metadata, tag, asset_name)?;
        let sidecar_url = release_asset_url(&metadata, tag, sidecar_name)?;
        releases.push(ReleaseAssets {
            artifact: download_release_asset(request, &artifact_url, asset_name, true)?,
            sidecar: if let Some(seen) = observation.filter(|seen| seen.sidecar_name == *sidecar_name) {
                seen.sidecar.clone()
            } else { download_release_identity(request, &sidecar_url, sidecar_name, true)? },
            release_flag: Some(release_flag.clone()),
            metadata_url: metadata.url.clone(),
            target_commitish: metadata.target_commitish.clone(),
        });
    }
    Ok((releases, created_at))
}

fn fetch_release_assets_for_pinned_inspection(
    r: &ReleaseRequest,
    tag: &str,
    asset_name: &str,
    sidecar_name: &str,
) -> Result<Option<ReleaseAssets>, String> {
    fetch_release_assets_inner(r, tag, asset_name, sidecar_name, true, false, true)
}
fn fetch_release_assets_inner(
    r: &ReleaseRequest,
    tag: &str,
    asset_name: &str,
    sidecar_name: &str,
    inspect_release_flag: bool,
    require_tag_commitish_match: bool,
    pin_to_target_commitish: bool,
) -> Result<Option<ReleaseAssets>, String> {
    Ok(fetch_release_assets_inner_with_created_at(
        r,
        tag,
        asset_name,
        sidecar_name,
        inspect_release_flag,
        require_tag_commitish_match,
        pin_to_target_commitish,
    )?
    .map(|(assets, _created_at)| assets))
}

fn fetch_release_assets_inner_with_created_at(
    r: &ReleaseRequest,
    tag: &str,
    asset_name: &str,
    sidecar_name: &str,
    inspect_release_flag: bool,
    require_tag_commitish_match: bool,
    pin_to_target_commitish: bool,
) -> Result<Option<(ReleaseAssets, Option<String>)>, String> {
    if !matches!(r.kind.as_str(), "forgejo-release" | "github-release")
        || !safe_release_segment(tag)
        || !safe_release_segment(&r.owner)
        || !safe_release_segment(&r.repo)
        || !safe_asset_name(asset_name)
        || !safe_asset_name(sidecar_name)
    {
        return Err("release-declaration-incomplete".into());
    }
    // Pinned discovery uses the listed tag only as an exact metadata locator.
    let metadata = if pin_to_target_commitish {
        lookup_release_metadata_single(r, tag, inspect_release_flag)?
    } else {
        lookup_release_metadata_inner(r, tag, inspect_release_flag)?
    };
    let Some(m) = metadata else {
        return Ok(None);
    };
    let created_at = m.created_at.clone();
    let expected_commit = source_sha_from_release_tag(tag);
    if !pin_to_target_commitish
        && (expected_commit.is_some_and(|source_sha| m.target_commitish != source_sha)
            || (require_tag_commitish_match
                && expected_commit.is_none()
                && m.target_commitish != tag))
    {
        return Err("fetch-artifact-release-commit-mismatch".into());
    }
    let au = release_asset_url(&m, tag, asset_name)?;
    let su = release_asset_url(&m, tag, sidecar_name)?;
    let release_flag = inspect_release_flag
        .then(|| optional_release_asset_url(&m, "release.flag"))
        .flatten()
        .map(|url| download_release_identity(r, &url, "release.flag", inspect_release_flag))
        .transpose()?;
    Ok(Some((
        ReleaseAssets {
            artifact: download_release_asset(r, &au, asset_name, inspect_release_flag)?,
            sidecar: download_release_identity(r, &su, sidecar_name, inspect_release_flag)?,
            release_flag,
            metadata_url: m.url,
            target_commitish: m.target_commitish,
        },
        created_at,
    )))
}

pub(crate) fn fetch_release_asset(
    request: &ReleaseRequest,
    tag: &str,
    asset_name: &str,
    apply: bool,
) -> Result<crate::CmdResult, String> {
    if !matches!(request.kind.as_str(), "forgejo-release" | "github-release")
        || !safe_release_segment(tag)
        || !safe_release_segment(&request.owner)
        || !safe_release_segment(&request.repo)
        || !safe_asset_name(asset_name)
    {
        return Ok(miss("release-declaration-incomplete"));
    }
    if !apply {
        return Ok(crate::CmdResult {
            ok: true,
            code: 0,
            stdout: format!("release-asset-planned tag={tag} asset={asset_name}"),
            stderr: String::new(),
        });
    }
    let Some(metadata) = (match lookup_release_metadata(request, tag) {
        Ok(v) => v,
        Err(e) => return Ok(miss(e)),
    }) else {
        return Ok(miss(format!("release-absent tag={tag}")));
    };
    if metadata.target_commitish != source_sha_from_release_tag(tag).unwrap_or(tag) {
        return Ok(miss("fetch-artifact-release-commit-mismatch"));
    }
    let url = match release_asset_url(&metadata, tag, asset_name) {
        Ok(v) => v,
        Err(e) => return Ok(miss(e)),
    };
    let destination = request.cache_dir.join(asset_name);
    let temp = request
        .cache_dir
        .join(format!(".{asset_name}.download-{}", unique_temp_suffix()));
    let bytes = match download_release_asset(request, &url, asset_name, false) {
        Ok(v) => v,
        Err(e) => return Ok(miss(e)),
    };
    if let Err(e) = attest::scratch_write_new(&temp, &bytes, 0o644)
        .and_then(|_| attest::engine_rename(&temp, &destination, true, true)) {
        let _ = attest::scratch_remove(&temp);
        return Ok(miss(format!("release-asset-promote-failed: {e}")));
    }
    Ok(crate::CmdResult {
        ok: true,
        code: 0,
        stdout: String::new(),
        stderr: String::new(),
    })
}
fn release_metadata_url_for_request(api: &str, owner: &str, repo: &str, tag: &str) -> String {
    format!("{api}/repos/{owner}/{repo}/releases/tags/{tag}")
}

fn pinned_release_lookup_tag(request: &ReleaseRequest, source_sha: &str) -> String {
    if request.kind == "github-release" {
        "latest".into()
    } else {
        format!("sha-{source_sha}")
    }
}

pub(crate) fn release_tag_for_source_sha(source_sha: &str) -> Option<String> {
    (source_sha.len() == 40
        && source_sha
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| format!("sha-{source_sha}"))
}

pub(crate) fn source_sha_from_release_tag(tag: &str) -> Option<&str> {
    let source_sha = tag.strip_prefix("sha-").unwrap_or(tag);
    (source_sha.len() == 40
        && source_sha
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then_some(source_sha)
}

fn curl_args(url: &str, output: &str) -> Vec<String> {
    vec![
        "-fsSL".into(),
        "--max-time".into(),
        "120".into(),
        "-o".into(),
        output.into(),
        url.into(),
    ]
}
fn inspection_curl_args(url: &str, output: &str) -> Vec<String> {
    vec![
        "-fsSL".into(),
        "--connect-timeout".into(),
        "5".into(),
        "--max-time".into(),
        "120".into(),
        "--max-filesize".into(),
        INSPECTION_MAX_BODY_BYTES.into(),
        "-o".into(),
        output.into(),
        url.into(),
    ]
}
fn miss(message: impl Into<String>) -> crate::CmdResult {
    crate::CmdResult {
        ok: false,
        code: 22,
        stdout: String::new(),
        stderr: message.into(),
    }
}

fn safe_release_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|character| !character.is_control() && character != '/' && character != '\\')
}

fn safe_asset_name(value: &str) -> bool {
    safe_release_segment(value) && !value.contains('/') && !value.contains('\\')
}

fn run_release_curl(
    args: &[String],
    credential: Option<&crate::atoms::forge_credential::Credential>,
    own_forge: bool,
) -> Result<crate::CmdResult, String> {
    if !own_forge { return run_curl(args, credential); }
    let has_status = args.iter().any(|arg| arg == "-w");
    let mut loopback = args.to_vec();
    if !has_status { loopback.extend(["-w".into(), "%{http_code}".into()]); }
    loopback.extend(["--resolve".into(), "git.home.arpa:443:127.0.0.1".into(),
        "--noproxy".into(), "git.home.arpa".into()]);
    let cert = std::env::var_os("CADUCEUS_CERT_DIR")
        .map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/var/lib/caduceus/certs"))
        .join("ca.pem");
    if fs::File::open(&cert).is_ok() {
        loopback.extend(["--cacert".into(), cert.to_string_lossy().into_owned()]);
    }
    let mut result = run_curl(&loopback, credential)?;
    if matches!(result.code, 7 | 35 | 60) && result.stdout.trim() == "000" {
        result = run_curl(args, credential)?;
    } else if !has_status {
        result.stdout.clear();
    }
    Ok(result)
}

fn run_curl(
    args: &[String],
    credential: Option<&crate::atoms::forge_credential::Credential>,
) -> Result<crate::CmdResult, String> {
    let header = credential.map(|credential| {
        format!("Authorization: token {}\n", credential.token)
    });
    let mut command = ReleaseCommand::new("/usr/bin/curl");
    command.args(args);
    if header.is_some() {
        command.args(["-H", "@-"]);
        command.stdin(ReleaseStdio::piped());
    }
    command.stdout(ReleaseStdio::piped()).stderr(ReleaseStdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("release-curl-start-failed: {e}"))?;
    if let Some(header) = header {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "release-curl-stdin-unavailable".to_string())?;
        stdin
            .write_all(header.as_bytes())
            .map_err(|e| format!("release-token-delivery-failed: {e}"))?;
    }
    let o = child
        .wait_with_output()
        .map_err(|e| format!("release-curl-wait-failed: {e}"))?;
    Ok(crate::CmdResult {
        ok: o.status.success(),
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&o.stderr).trim().to_string(),
    })
}


pub(crate) const MANIFEST_SCHEMA: &str = "estate.artifact.manifest.v1";
pub(crate) const DEFAULT_FORGE_API_ROOT: &str = "https://git.home.arpa/api/v1";
pub(crate) const DEFAULT_PROFILE_SOURCE: &str = "/etc/appliance/profile.json";
pub(crate) const PROFILE_AXIS: &str = "profile";
pub(crate) const BUILD_TARGET: &str = "x86_64-unknown-linux-gnu";
const MAX_STDERR_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: &str = "67108864";

fn trim_trailing_crlf(value: &str) -> &str {
    value.trim_end_matches(|character: char| character == '\r' || character == '\n')
}

fn release_api_root(api_root: &str) -> String {
    let base = api_root.trim_end_matches('/');
    if base.ends_with("/api/v1") {
        base.to_owned()
    } else {
        format!("{base}/api/v1")
    }
}

pub(crate) fn release_metadata_url(api_root: &str, release_repo: &str, tag: &str) -> String {
    let (owner, repo) = release_repo.split_once('/').unwrap_or((release_repo, ""));
    let tag = crate::atoms::ask::fetch_artifact::source_sha_from_release_tag(tag)
        .and_then(crate::atoms::ask::fetch_artifact::release_tag_for_source_sha)
        .unwrap_or_else(|| tag.to_owned());
    format!(
        "{}/repos/{owner}/{repo}/releases/tags/{tag}",
        release_api_root(api_root)
    )
}

pub(crate) fn is_http_status(error: &str, status: &str) -> bool {
    error
        .split(|character: char| !character.is_ascii_digit())
        .any(|part| part == status)
}

fn has_optional_detail(error: &str, prefix: &str) -> bool {
    error == prefix
        || error
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(':') || rest.starts_with(' '))
}

pub(crate) fn auth_required_url(error: &str, fallback_url: &str) -> Option<String> {
    for prefix in [
        "fetch-artifact-auth-required url=",
        "fetch-artifact-auth-required-non-estate-registry url=",
    ] {
        if let Some(url) = error.strip_prefix(prefix) {
            return Some(if url.is_empty() {
                fallback_url.to_owned()
            } else {
                url.to_owned()
            });
        }
    }
    if error == "fetch-artifact-auth-required"
        || error == "fetch-artifact-auth-required-non-estate-registry"
    {
        return Some(fallback_url.to_owned());
    }
    if has_optional_detail(error, "fetch-artifact-registry-refused-401")
        || has_optional_detail(error, "fetch-artifact-registry-refused-403")
    {
        return Some(fallback_url.to_owned());
    }
    if (has_optional_detail(error, "release-metadata-fetch-failed")
        || has_optional_detail(error, "release-asset-fetch-failed")
        || has_optional_detail(error, "release-asset-download-failed"))
        && (is_http_status(error, "401") || is_http_status(error, "403"))
    {
        return Some(fallback_url.to_owned());
    }
    None
}

pub(crate) fn normalize_auth_required_error(error: &str, fallback_url: &str) -> Option<String> {
    auth_required_url(error, fallback_url)
        .map(|url| format!("fetch-artifact-auth-required url={url}"))
}

pub(crate) fn build_environment_prefix(component: &str) -> String {
    let mut prefix = component
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>();
    prefix.push('_');
    prefix
}

pub(crate) fn build_environment_variables(
    component: &str,
    source_build_sha: &str,
    environment_sha: &str,
) -> Vec<(String, String)> {
    let prefix = build_environment_prefix(component);
    vec![
        (format!("{prefix}BUILD_SHA"), source_build_sha.into()),
        (format!("{prefix}SOURCE_SHA"), source_build_sha.into()),
        (format!("{prefix}BUILD_ENV_SHA"), environment_sha.into()),
    ]
}

pub(crate) fn build_environment(
    component: &str,
    source_build_sha: &str,
) -> Result<(Vec<(String, String)>, String), String> {
    let rustc = crate::atoms::command::capture("rustc", &["-Vv"]);
    if !rustc.ok {
        return Err(format!(
            "fetch-artifact-build-rustc-version-failed: {}",
            rustc.stderr
        ));
    }
    let cargo = crate::atoms::command::capture("cargo", &["-V"]);
    if !cargo.ok {
        return Err(format!(
            "fetch-artifact-build-cargo-version-failed: {}",
            cargo.stderr
        ));
    }
    let material = format!(
        "{}
{}
{}
",
        trim_trailing_crlf(&rustc.stdout),
        trim_trailing_crlf(&cargo.stdout),
        BUILD_TARGET
    );
    let environment_sha = crate::atoms::file_sha256(material.as_bytes());
    Ok((
        build_environment_variables(component, source_build_sha, &environment_sha),
        environment_sha,
    ))
}

pub(crate) fn profile_axis_declared(args: &BTreeMap<String, Value>) -> Result<bool, String> {
    match args.get("profile_axis") {
        None => Ok(false),
        Some(value) if value.as_str() == Some(PROFILE_AXIS) => Ok(true),
        Some(_) => Err("fetch-artifact-profile-axis-invalid".into()),
    }
}

pub(crate) fn read_profile_source(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => "fetch-artifact-profile-source-missing",
        _ => "fetch-artifact-profile-source-unreadable",
    })?;
    let value: Value =
        serde_json::from_str(&text).map_err(|_| "fetch-artifact-profile-source-malformed")?;
    let profile = value
        .get("profile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|profile| !profile.is_empty())
        .ok_or("fetch-artifact-profile-source-profile-missing")?;
    Ok(profile.to_owned())
}

pub(crate) fn resolved_profile_segment(profile: &str) -> Result<String, String> {
    validate_segment(profile, "profile")?;
    let profile = crate::device_profile::normalize_profile_id(profile);
    Ok(
        if CADUCEUS_RELEASE_PROFILES
            .iter()
            .any(|release_profile| profile.eq_ignore_ascii_case(release_profile))
        {
            profile.to_ascii_lowercase()
        } else {
            "specula".to_owned()
        },
    )
}

pub(crate) fn profile_release_names(
    artifact_name: &str,
    profile: &str,
    asset_name: Option<&str>,
    sidecar_name: Option<&str>,
) -> Result<(String, String), String> {
    validate_segment(profile, "profile")?;
    let profile = crate::device_profile::normalize_profile_id(profile);
    profile_release_names_for_segment(artifact_name, profile, asset_name, sidecar_name)
}

pub(crate) fn profile_release_names_for_segment(
    artifact_name: &str,
    resolved_profile_segment: &str,
    asset_name: Option<&str>,
    sidecar_name: Option<&str>,
) -> Result<(String, String), String> {
    let expected_asset = format!("{artifact_name}-{resolved_profile_segment}-x86_64");
    let expected_sidecar = format!("{expected_asset}.sha256");
    if asset_name.is_some_and(|name| name != expected_asset.as_str()) {
        return Err("fetch-artifact-profile-asset-name-mismatch".into());
    }
    if sidecar_name.is_some_and(|name| name != expected_sidecar.as_str()) {
        return Err("fetch-artifact-profile-sidecar-name-mismatch".into());
    }
    Ok((
        asset_name.unwrap_or(&expected_asset).to_owned(),
        sidecar_name.unwrap_or(&expected_sidecar).to_owned(),
    ))
}

fn hex_boundary(bytes: &[u8], start: usize, sha: &[u8]) -> bool {
    bytes.get(start..start + sha.len()) == Some(sha)
        && !bytes
            .get(start.wrapping_sub(1))
            .is_some_and(|b| b.is_ascii_hexdigit())
        && !bytes
            .get(start + sha.len())
            .is_some_and(|b| b.is_ascii_hexdigit())
}

pub(crate) fn identity_matches_bytes(
    bytes: &[u8],
    source_sha: &str,
    identity: &str,
    component: &str,
) -> bool {
    // Only an undeclared native Release chooses its identity from the bytes.
    let identity = if identity == "native-release-auto" {
        let marker = format!("{component}.liveness.v1");
        if bytes.windows(marker.len()).any(|window| window == marker.as_bytes()) {
            "liveness-marker"
        } else {
            "embedded-sha"
        }
    } else {
        identity
    };
    let marker = if identity == "embedded-sha" {
        None
    } else {
        Some(format!("{component}.liveness.v1").into_bytes())
    };
    if let Some(marker) = marker {
        // The marker anchors the compiled build-sha constant; the exact 40-hex
        // match is the identity (pali:harmonia-component-release-identity-law).
        // rustc packs string literals back to back, so the byte after the sha is
        // whatever literal follows (a real caduceus binary carries "caduceus-p...",
        // a hex digit) and is never a boundary signal here.
        return bytes.windows(marker.len()).enumerate().any(|(i, w)| {
            if w != marker {
                return false;
            }
            let start = i + marker.len();
            bytes.get(start..start + source_sha.len()) == Some(source_sha.as_bytes())
        });
    }
    bytes
        .windows(source_sha.len())
        .enumerate()
        .any(|(i, _)| hex_boundary(bytes, i, source_sha.as_bytes()))
}

pub(crate) fn identity_matches(
    destination: &Path,
    source_sha: &str,
    identity: &str,
    component: &str,
) -> bool {
    fs::read(destination)
        .is_ok_and(|bytes| identity_matches_bytes(&bytes, source_sha, identity, component))
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Manifest {
    pub schema: String,
    pub component: String,
    pub source_sha: String,
    pub target: String,
    pub sha256: String,
    pub built_at: String,
    pub pipeline_url: String,
    /// BeamPair toolchain identity minted by CI (pali:harmonia-beam-syzygy-law):
    /// sha256(rustc -Vv || cargo -V || target triple). Optional so manifests
    /// published before 2026-09-02 still parse; when present it SHALL be 64-hex.
    #[serde(default)]
    pub env_sha: Option<String>,
    #[serde(default)]
    pub rustc_version: Option<String>,
}
#[derive(Debug, Clone)]
pub(crate) struct Download {
    pub manifest: Manifest,
    pub bytes: Vec<u8>,
    pub identity: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ReleaseInspection {
    pub resolved_revision: String,
    pub digest: String,
    pub version: Option<Value>,
    pub release_tag: String,
    pub candidate_url: Option<String>,
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_hexdigit())
}
pub(crate) fn validate_source_sha(value: &str) -> bool {
    is_hex(value, 40)
}
fn validate_segment(value: &str, field: &str) -> Result<(), String> {
    if value.trim().is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
    {
        return Err(format!("fetch-artifact-{field}-invalid"));
    }
    Ok(())
}

pub(crate) fn validate_manifest(
    manifest: &Manifest,
    expected_component: &str,
    expected_source_sha: &str,
) -> Result<(), String> {
    if manifest.schema != MANIFEST_SCHEMA {
        return Err("fetch-artifact-manifest-schema-mismatch".into());
    }
    if manifest.component != expected_component {
        return Err("fetch-artifact-manifest-component-mismatch".into());
    }
    if manifest.source_sha != expected_source_sha || !validate_source_sha(&manifest.source_sha) {
        return Err("fetch-artifact-manifest-source-sha-mismatch".into());
    }
    if !is_hex(&manifest.sha256, 64) {
        return Err("fetch-artifact-manifest-sha256-malformed".into());
    }
    if let Some(env_sha) = manifest.env_sha.as_deref() {
        if !is_hex(env_sha, 64) {
            return Err("fetch-artifact-manifest-env-sha-malformed".into());
        }
    }
    for (value, field) in [
        (&manifest.target, "target"),
        (&manifest.built_at, "built-at"),
        (&manifest.pipeline_url, "pipeline-url"),
    ] {
        if value.trim().is_empty() {
            return Err(format!("fetch-artifact-manifest-{field}-missing"));
        }
    }
    Ok(())
}
pub(crate) fn artifact_url(base: &str, component: &str, source_sha: &str, name: &str) -> String {
    format!(
        "{}/{}/{}/{}",
        base.trim_end_matches('/'),
        component,
        source_sha,
        name
    )
}
fn curl_to_file(
    url: &str,
    destination: &Path,
    stderr_path: &Path,
    token: Option<&str>,
) -> Result<u16, String> {
    let mut command = Command::new("curl");
    command.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--connect-timeout",
        "5",
        "--max-time",
        "30",
        "--max-filesize",
        MAX_BODY_BYTES,
        "--output",
        destination.to_str().ok_or("fetch-artifact-path-invalid")?,
        "--stderr",
        stderr_path.to_str().ok_or("fetch-artifact-path-invalid")?,
        "--write-out",
        "%{http_code}",
        url,
    ]);
    let output = if let Some(token) = token {
        let escaped = token.replace('\\', "\\\\").replace('"', "\\\"");
        command
            .arg("--config")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| format!("fetch-artifact-registry-unreachable: {e}"))?;
        child
            .stdin
            .take()
            .ok_or_else(|| "fetch-artifact-auth-config-failed".to_string())?
            .write_all(format!("header = \"Authorization: token {escaped}\"\n").as_bytes())
            .map_err(|e| format!("fetch-artifact-auth-config-failed: {e}"))?;
        child.wait_with_output()
    } else {
        command.output()
    };
    let output = output.map_err(|e| format!("fetch-artifact-registry-unreachable: {e}"))?;
    let status = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u16>()
        .unwrap_or(0);
    if token.is_none() && (status == 401 || status == 403) {
        return Err(format!("fetch-artifact-auth-required url={url}"));
    }
    if !(200..300).contains(&status) || !output.status.success() {
        let stderr = fs::read(stderr_path).unwrap_or_default();
        let detail = String::from_utf8_lossy(&stderr[..stderr.len().min(MAX_STDERR_BYTES)])
            .trim()
            .to_string();
        return if detail.is_empty() {
            Err(format!("fetch-artifact-registry-refused-{status}"))
        } else {
            Err(format!(
                "fetch-artifact-registry-refused-{status}: {detail}"
            ))
        };
    }
    Ok(status)
}

fn curl_with_resolved_credential(
    url: &str,
    destination: &Path,
    credential_path: &Path,
    estate_host: &str,
) -> Result<u16, String> {
    // Credential placement and resolution obey pali:keyman-forgejo-token-one-place-law.
    let credential =
        match crate::atoms::forge_credential::resolve_for_url_at(url, credential_path, estate_host)
        {
            crate::atoms::forge_credential::Outcome::Present { token, .. } => Some(token),
            crate::atoms::forge_credential::Outcome::Absent => None,
            crate::atoms::forge_credential::Outcome::Err(reason) => return Err(reason),
        };
    let stderr_path = destination.with_extension("stderr");
    let result = curl_to_file(url, destination, &stderr_path, credential.as_deref());
    let _ = attest::scratch_remove(&stderr_path);
    result.map_err(|error| normalize_auth_required_error(&error, url).unwrap_or(error))
}

pub(crate) fn credential_state_for_url(url: &str) -> Result<&'static str, String> {
    match crate::atoms::forge_credential::resolve_for_url(url) {
        crate::atoms::forge_credential::Outcome::Present { .. } => Ok("present"),
        crate::atoms::forge_credential::Outcome::Absent => Ok("absent"),
        crate::atoms::forge_credential::Outcome::Err(reason) => Err(reason),
    }
}

pub(crate) fn download(
    component: &str,
    registry_base: &str,
    source_sha: &str,
    artifact_name: &str,
) -> Result<Download, String> {
    download_with_credential_source(
        component,
        registry_base,
        source_sha,
        artifact_name,
        Path::new(crate::atoms::forge_credential::ROOT_PLANE_FORGEJO_CREDENTIAL),
        crate::atoms::forge_credential::ESTATE_FORGEJO_HOST,
    )
}

#[cfg(test)]
pub(crate) fn download_with_credential_path(
    component: &str,
    registry_base: &str,
    source_sha: &str,
    artifact_name: &str,
    credential_path: &Path,
    estate_host: &str,
) -> Result<Download, String> {
    download_with_credential_source(
        component,
        registry_base,
        source_sha,
        artifact_name,
        credential_path,
        estate_host,
    )
}

fn download_with_credential_source(
    component: &str,
    registry_base: &str,
    source_sha: &str,
    artifact_name: &str,
    credential_path: &Path,
    estate_host: &str,
) -> Result<Download, String> {
    validate_segment(component, "component")?;
    validate_segment(artifact_name, "artifact-name")?;
    if !validate_source_sha(source_sha) {
        return Err("fetch-artifact-source-sha-invalid".into());
    }
    if registry_base.trim().is_empty() {
        return Err("fetch-artifact-registry-base-missing".into());
    }
    let directory = std::env::temp_dir().join(format!(
        "harmonia-fetch-{source_sha}-{}",
        unique_temp_suffix()
    ));
    attest::scratch_make_dir(&directory)
        .map_err(|e| format!("fetch-artifact-temp-create-failed: {e}"))?;
    let result = (|| {
        let manifest_path = directory.join("manifest.json");
        let artifact_path = directory.join("artifact");
        curl_with_resolved_credential(
            &artifact_url(registry_base, component, source_sha, "manifest.json"),
            &manifest_path,
            credential_path,
            estate_host,
        )?;
        let manifest: Manifest = serde_json::from_slice(
            &fs::read(&manifest_path)
                .map_err(|e| format!("fetch-artifact-manifest-read-failed: {e}"))?,
        )
        .map_err(|e| format!("fetch-artifact-manifest-malformed: {e}"))?;
        validate_manifest(&manifest, component, source_sha)?;
        curl_with_resolved_credential(
            &artifact_url(registry_base, component, source_sha, artifact_name),
            &artifact_path,
            credential_path,
            estate_host,
        )?;
        let bytes = fs::read(&artifact_path)
            .map_err(|e| format!("fetch-artifact-download-read-failed: {e}"))?;
        if bytes.len()
            > MAX_BODY_BYTES
                .parse::<usize>()
                .expect("constant is numeric")
        {
            return Err("fetch-artifact-download-too-large".into());
        }
        Ok(Download {
            manifest,
            bytes,
            identity: "liveness-marker".into(),
        })
    })();
    let _ = attest::scratch_remove_tree(&directory);
    result
}
fn release_source_revision(
    release: &ReleaseAssets,
    component: &str,
    schema_base: Option<&str>,
) -> Result<(String, Option<Value>), String> {
    let Some(flag_bytes) = release.release_flag.as_deref() else {
        return Ok((release.target_commitish.clone(), None));
    };
    let (source_sha, version) = release_flag_source_revision(flag_bytes, component, schema_base)?;
    if release.target_commitish != source_sha {
        return Err("fetch-artifact-release-commit-mismatch".into());
    }
    Ok((source_sha, version))
}

fn release_flag_source_revision(
    flag_bytes: &[u8],
    component: &str,
    schema_base: Option<&str>,
) -> Result<(String, Option<Value>), String> {
    let flag: Value = serde_json::from_slice(flag_bytes)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    if let Some(base) = schema_base {
        let seat = crate::atoms::ask::mint_seats::Seat::load(
            crate::atoms::ask::mint_seats::RELEASE_FLAG,
            base,
        )?;
        seat.validate(&flag)?;
    } else {
        let seat = crate::atoms::ask::mint_seats::at_start()
            .release_flag
            .as_ref()
            .map_err(|reason| reason.clone())?;
        seat.validate(&flag)?;
    }
    if flag.get("component").and_then(Value::as_str) != Some(component) {
        return Err("fetch-artifact-release-flag-component-mismatch".into());
    }
    let source_sha = flag
        .get("source_sha")
        .and_then(Value::as_str)
        .ok_or("fetch-artifact-release-flag-source-sha-missing")?;
    if !validate_source_sha(source_sha) {
        return Err("fetch-artifact-release-flag-source-sha-invalid".into());
    }
    Ok((
        source_sha.to_owned(),
        flag.pointer("/lineage/version").cloned(),
    ))
}

fn xenia_release_metadata(request: &ReleaseRequest, reference: &str) -> Result<Option<ReleaseMetadata>, String> {
    if validate_source_sha(reference) {
        let reference = reference.to_ascii_lowercase();
        if let Some(metadata) = lookup_release_metadata_single(request, &reference, true)? {
            return Ok(Some(metadata));
        }
        return lookup_release_metadata_single(request, &format!("sha-{reference}"), true);
    }
    if reference.is_empty() || reference.starts_with('/') || reference.contains("..")
        || !reference.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')) {
        return Err("xenia-release-ref-invalid".into());
    }
    let mut releases = lookup_published_releases(request)?;
    releases.retain(|release| !release.draft && release.target_commitish.as_deref().is_some_and(validate_source_sha));
    releases.sort_by(|a, b| b.created_at_order.cmp(&a.created_at_order).then_with(|| b.id.cmp(&a.id)));
    let mut history = std::collections::HashSet::new();
    let targets: std::collections::HashSet<_> = releases.iter().filter_map(|r| r.target_commitish.clone()).collect();
    let encoded = reference.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-') {
        (b as char).to_string()
    } else { format!("%{b:02X}") }).collect::<String>();
    let mut complete = false;
    for page in 1..=RELEASE_LIST_MAX_PAGES {
        let url = format!("{}/repos/{}/{}/commits?sha={encoded}&limit={RELEASE_LIST_PAGE_SIZE}&page={page}",
            release_api(request), request.owner, request.repo);
        let bytes = download_release_asset(request, &url, "branch-history", true)?;
        let commits: Vec<Value> = serde_json::from_slice(&bytes).map_err(|_| "xenia-release-branch-history-invalid")?;
        if commits.len() > RELEASE_LIST_PAGE_SIZE { return Err("xenia-release-branch-history-invalid".into()); }
        for commit in &commits {
            let sha = commit.get("sha").and_then(Value::as_str).filter(|s| validate_source_sha(s))
                .ok_or("xenia-release-branch-history-invalid")?;
            history.insert(sha.to_owned());
        }
        // Once the newest listed release is in the branch, no older release
        // can outrank it.  Otherwise keep scanning until every higher-ranked
        // candidate is ruled in or the branch history is exhausted.
        let newest_is_on_branch = releases.first().and_then(|release| release.target_commitish.as_ref())
            .is_some_and(|sha| history.contains(sha));
        if newest_is_on_branch || targets.is_subset(&history) || commits.len() < RELEASE_LIST_PAGE_SIZE {
            complete = true;
            break;
        }
    }
    if !complete { return Err("xenia-release-branch-history-limit".into()); }
    let Some(release) = releases.iter().find(|release| release.target_commitish.as_ref().is_some_and(|sha| history.contains(sha))) else {
        return Ok(None);
    };
    lookup_release_metadata_single(request, &release.tag_name, true)
}

fn inspect_xenia_metadata(
    request: &ReleaseRequest, metadata: &ReleaseMetadata, reference: &str,
    asset: &str, schema_base: Option<&str>, flag_component: &str, candidate_url: Option<&str>,
) -> Result<ReleaseInspection, String> {
    let tag = metadata.tag_name.as_deref().filter(|tag| safe_release_segment(tag))
        .ok_or("xenia-release-tag-invalid")?;
    if metadata.draft || optional_release_asset_url(metadata, asset).is_none() {
        return Err("xenia-release-unavailable".into());
    }
    let url = optional_release_asset_url(metadata, "release.flag").ok_or("xenia-release-unverified")?;
    let flag_bytes = download_release_identity(request, &url, "release.flag", true)?;
    let (resolved_revision, version) = release_flag_source_revision(&flag_bytes, flag_component, schema_base)?;
    let valid_tag = if candidate_url.is_some() { tag == "latest" } else { tag == resolved_revision || tag == format!("sha-{resolved_revision}") };
    if metadata.target_commitish != resolved_revision || !valid_tag {
        return Err("xenia-release-source-mismatch".into());
    }
    if validate_source_sha(reference) && !resolved_revision.eq_ignore_ascii_case(reference) {
        return Err("xenia-release-source-mismatch".into());
    }
    let flag: Value = serde_json::from_slice(&flag_bytes).map_err(|_| "xenia-release-flag-malformed")?;
    let digest = flag.get("sha256").and_then(Value::as_str)
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .ok_or("xenia-release-digest-unproven")?.to_owned();
    Ok(ReleaseInspection { resolved_revision, digest, version, release_tag: tag.to_owned(), candidate_url: candidate_url.map(str::to_owned) })
}

pub(crate) fn inspect_release(
    _component: &str, release_repo: &str, reference: &str, api_root: &str,
    asset: &str, _sidecar: &str, release_schema_base: Option<&str>, candidates: &[String],
) -> Result<Option<ReleaseInspection>, String> {
    let (owner, repo) = release_repo.split_once('/').ok_or("fetch-artifact-release-repo-invalid")?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') { return Err("fetch-artifact-release-repo-invalid".into()); }
    let credential = crate::atoms::forge_credential::credential_for_url(api_root)?;
    let request = ReleaseRequest { own_forge: !owner.eq_ignore_ascii_case("HOMESERVERSLTD"), kind: "forgejo-release".into(), base_url: api_root.into(),
        owner: owner.into(), repo: repo.into(), credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found: credential.is_some(), credential,
        cache_dir: std::env::temp_dir().join(format!("harmonia-xenia-release-{}", unique_temp_suffix())) };
    let result = (|| {
        if candidates.is_empty() {
            let Some(metadata) = xenia_release_metadata(&request, reference)? else { return Ok(None); };
            return inspect_xenia_metadata(&request, &metadata, reference, asset, release_schema_base, repo, None).map(Some);
        }
        if !validate_source_sha(reference) && (reference.is_empty() || reference.starts_with('/') || reference.contains("..")
            || !reference.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))) {
            return Err("xenia-release-ref-invalid".into());
        }
        attest::scratch_make_dir(&request.cache_dir).map_err(|error| format!("release-cache-create-failed: {error}"))?;
        let mut candidate_requests = Vec::new();
        for url in candidates {
            let (_, candidate_owner, candidate_repo) = external_release_candidate_shape("github-release", url, asset)?;
            candidate_requests.push((url, ReleaseRequest { own_forge: false,
                kind: "github-release".into(), base_url: "https://api.github.com".into(),
                owner: candidate_owner.into(), repo: candidate_repo.into(), credential: None,
                credential_host: None, credential_scope_found: false,
                cache_dir: request.cache_dir.join(format!("candidate-{}", unique_temp_suffix())),
            }, None::<Option<ReleaseMetadata>>));
        }
        let mut page = 1;
        loop {
            let commits = if validate_source_sha(reference) {
                vec![reference.to_ascii_lowercase()]
            } else {
                let encoded = reference.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-') {
                    (b as char).to_string()
                } else { format!("%{b:02X}") }).collect::<String>();
                let url = format!("{}/repos/{}/{}/commits?sha={encoded}&limit={RELEASE_LIST_PAGE_SIZE}&page={page}", release_api(&request), owner, repo);
                let bytes = download_release_asset(&request, &url, "branch-history", true)?;
                let values: Vec<Value> = serde_json::from_slice(&bytes).map_err(|_| "xenia-release-branch-history-invalid")?;
                if values.len() > RELEASE_LIST_PAGE_SIZE { return Err("xenia-release-branch-history-invalid".into()); }
                values.iter().map(|value| value.get("sha").and_then(Value::as_str)
                    .filter(|sha| validate_source_sha(sha)).map(|sha| sha.to_ascii_lowercase())
                    .ok_or_else(|| "xenia-release-branch-history-invalid".to_string())).collect::<Result<Vec<_>, _>>()?
            };
            for sha in &commits {
                if let Some(metadata) = xenia_release_metadata(&request, sha)? {
                    return inspect_xenia_metadata(&request, &metadata, sha, asset, release_schema_base, repo, None).map(Some);
                }
                for (url, candidate, cached) in &mut candidate_requests {
                    if cached.is_none() {
                        *cached = Some(lookup_release_metadata_with_tag_mode(candidate, "latest", true, true)?);
                    }
                    if let Some(metadata) = cached.as_ref().and_then(Option::as_ref) {
                        if metadata.target_commitish.eq_ignore_ascii_case(sha) {
                            return inspect_xenia_metadata(candidate, metadata, sha, asset, release_schema_base, repo, Some(url)).map(Some);
                        }
                    }
                }
            }
            if validate_source_sha(reference) || commits.len() < RELEASE_LIST_PAGE_SIZE { return Ok(None); }
            if page == RELEASE_LIST_MAX_PAGES { return Err("xenia-release-branch-history-limit".into()); }
            page += 1;
        }
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

pub(crate) fn download_xenia_release(
    component: &str, release_repo: &str, tag: &str, api_root: &str, asset: &str,
    expected_sha: &str, expected_digest: &str, identity: &str, candidate_url: Option<&str>,
) -> Result<Download, String> {
    let (owner, repo) = release_repo.split_once('/').ok_or("fetch-artifact-release-repo-invalid")?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') { return Err("fetch-artifact-release-repo-invalid".into()); }
    let (kind, base, selected_owner, selected_repo, credential) = if let Some(url) = candidate_url {
        let (_, owner, repo) = external_release_candidate_shape("github-release", url, asset)?;
        ("github-release", "https://api.github.com", owner, repo, None)
    } else {
        ("forgejo-release", api_root, owner, repo, crate::atoms::forge_credential::credential_for_url(api_root)?)
    };
    let request = ReleaseRequest { own_forge: candidate_url.is_none() && !owner.eq_ignore_ascii_case("HOMESERVERSLTD"), kind: kind.into(), base_url: base.into(),
        owner: selected_owner.into(), repo: selected_repo.into(), credential_host: crate::atoms::forge_credential::url_host(base),
        credential_scope_found: credential.is_some(), credential,
        cache_dir: std::env::temp_dir().join(format!("harmonia-xenia-release-{}", unique_temp_suffix())) };
    let result = (|| {
        let metadata = lookup_release_metadata_with_tag_mode(&request, tag, true, candidate_url.is_some())?.ok_or("xenia-release-unavailable")?;
        if metadata.tag_name.as_deref() != Some(tag) { return Err("xenia-release-tag-changed".into()); }
        let inspected = inspect_xenia_metadata(&request, &metadata, expected_sha, asset, None, repo, candidate_url)?;
        if inspected.resolved_revision != expected_sha || inspected.digest != expected_digest {
            return Err("xenia-release-changed-during-update".into());
        }
        if candidate_url.is_some() {
            let sidecar_name = format!("{asset}.sha256");
            let sidecar_url = release_asset_url(&metadata, tag, &sidecar_name)?;
            let sidecar = download_release_identity(&request, &sidecar_url, &sidecar_name, true)?;
            let expected = format!("{expected_digest}  {asset}");
            if std::str::from_utf8(&sidecar).map_err(|_| "xenia-release-sidecar-invalid")?.trim_end_matches(['\r', '\n']) != expected {
                return Err("xenia-release-sidecar-mismatch".into());
            }
        }
        let url = release_asset_url(&metadata, tag, asset)?;
        let bytes = download_release_asset(&request, &url, asset, true)?;
        if crate::atoms::file_sha256(&bytes) != expected_digest { return Err("xenia-release-digest-mismatch".into()); }
        Ok(Download { manifest: Manifest { schema: MANIFEST_SCHEMA.into(), component: component.into(),
            source_sha: inspected.resolved_revision, target: std::env::consts::ARCH.into(),
            sha256: inspected.digest, built_at: tag.into(), pipeline_url: metadata.url,
            env_sha: None, rustc_version: None }, bytes, identity: identity.into() })
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

/// Read the public engine release with the stricter contract used by the
/// self-update lane. A flagless exact-SHA release is deliberately reported as
/// absent so the caller can use its pinned source fallback; a present flag
/// must be complete and bound to the exact admitted source SHA.
pub(crate) fn download_engine_release(
    component: &str,
    release_repo: &str,
    api_root: &str,
    source_sha: &str,
    release_schema_base: Option<&str>,
) -> Result<Option<Download>, String> {
    if !validate_source_sha(source_sha) {
        return Err("fetch-artifact-engine-source-sha-invalid".into());
    }
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "fetch-artifact-release-repo-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("fetch-artifact-release-repo-invalid".into());
    }
    let credential = crate::atoms::forge_credential::credential_for_url(api_root)?;
    let credential_scope_found = credential.is_some();
    let request = ReleaseRequest { own_forge: false,
        kind: "forgejo-release".into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: std::env::temp_dir()
            .join(format!("harmonia-engine-release-{}", unique_temp_suffix())),
    };
    let result: Result<Option<Download>, String> = (|| {
        let Some(release) = fetch_release_assets_for_inspection(
            &request,
            source_sha,
            "harmonia-x86_64",
            "harmonia-x86_64.sha256",
        )?
        else {
            return Ok(None);
        };
        if release.target_commitish != source_sha {
            return Err("fetch-artifact-engine-release-target-mismatch".into());
        }
        let digest = crate::atoms::file_sha256(&release.artifact);
        let (resolved_revision, _version) =
            release_source_revision(&release, component, release_schema_base)?;
        if resolved_revision != source_sha {
            return Err("fetch-artifact-engine-release-source-mismatch".into());
        }
        if release.release_flag.is_none() {
            return Ok(None);
        }
        let sidecar_text = String::from_utf8(release.sidecar)
            .map_err(|_| "fetch-artifact-release-sidecar-malformed".to_string())?;
        if sidecar_text != format!("{digest}  harmonia-x86_64\n") {
            return Err("fetch-artifact-release-sidecar-mismatch".into());
        }
        let flag_bytes = release.release_flag.as_deref().expect("checked above");
        let flag: Value = serde_json::from_slice(flag_bytes)
            .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
        if flag.get("component").and_then(Value::as_str) != Some(component)
            || flag.get("source_sha").and_then(Value::as_str) != Some(source_sha)
            || flag.get("sha256").and_then(Value::as_str) != Some(digest.as_str())
            || !flag
                .get("env_sha")
                .and_then(Value::as_str)
                .is_some_and(|value| is_hex(value, 64))
            || !flag
                .get("pipeline_url")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty())
        {
            return Err("fetch-artifact-release-flag-binding-mismatch".into());
        }
        Ok(Some(Download {
            manifest: Manifest {
                schema: MANIFEST_SCHEMA.into(),
                component: component.into(),
                source_sha: resolved_revision,
                target: BUILD_TARGET.into(),
                sha256: digest,
                built_at: source_sha.into(),
                pipeline_url: release.metadata_url,
                env_sha: flag
                    .get("env_sha")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                rustc_version: flag
                    .get("rustc_version")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            },
            bytes: release.artifact,
            identity: "engine-release".into(),
        }))
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    match result {
        Err(error) if !credential_scope_found => {
            let metadata_url = release_metadata_url(api_root, release_repo, source_sha);
            Err(normalize_auth_required_error(&error, &metadata_url).unwrap_or(error))
        }
        other => other,
    }
}

/// Observe a release's digest without acquiring the artifact bytes. The release
/// metadata and checksum sidecar are the bounded currentness witness; binary
/// acquisition remains unreachable until the caller compares this digest.
pub(crate) fn probe_release_digest(
    binary_name: &str,
    release_repo: &str,
    tag: &str,
    api_root: &str,
    asset_name: Option<&str>,
    sidecar_name: Option<&str>,
    source_build_sha: &str,
) -> Result<Option<String>, String> {
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "fetch-artifact-release-repo-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("fetch-artifact-release-repo-invalid".into());
    }
    let asset = asset_name.map(str::to_owned).unwrap_or_else(|| format!("{binary_name}-x86_64"));
    let sidecar = sidecar_name.map(str::to_owned).unwrap_or_else(|| format!("{asset}.sha256"));
    let credential = crate::atoms::forge_credential::credential_for_url(api_root)?;
    let request = ReleaseRequest { own_forge: false,
        kind: "forgejo-release".into(), base_url: api_root.into(), owner: owner.into(), repo: repo.into(),
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found: credential.is_some(), credential,
        cache_dir: std::env::temp_dir().join(format!("harmonia-release-probe-{}", unique_temp_suffix())),
    };
    let result = (|| {
        let Some(metadata) = lookup_release_metadata(&request, tag)? else { return Ok(None); };
        let expected_commit = source_sha_from_release_tag(tag).unwrap_or(source_build_sha);
        if metadata.target_commitish != expected_commit {
            return Err("fetch-artifact-release-commit-mismatch".into());
        }
        let url = release_asset_url(&metadata, tag, &sidecar)?;
        let bytes = download_release_identity(&request, &url, &sidecar, true)?;
        let text = String::from_utf8(bytes).map_err(|_| "fetch-artifact-release-sidecar-malformed".to_string())?;
        let line = text.trim_end_matches(['\r', '\n']);
        if line.contains('\n') || line.contains('\r') {
            return Err("fetch-artifact-release-sidecar-malformed".into());
        }
        let (digest, named_asset) = line.split_once("  ").ok_or_else(|| "fetch-artifact-release-sidecar-malformed".to_string())?;
        if !is_hex(digest, 64) || named_asset != asset {
            return Err("fetch-artifact-release-sidecar-malformed".into());
        }
        Ok(Some(digest.to_owned()))
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

pub(crate) fn download_release(
    component: &str,
    binary_name: &str,
    _source_dir: &Path,
    release_repo: &str,
    tag: Option<&str>,
    api_root: &str,
    asset_name: Option<&str>,
    sidecar_name: Option<&str>,
    identity: &str,
    source_build_sha: &str,
) -> Result<Option<Download>, String> {
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "fetch-artifact-release-repo-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("fetch-artifact-release-repo-invalid".into());
    }
    let tag = match tag.filter(|value| !value.trim().is_empty()) {
        Some(value) => value.to_owned(),
        None => source_build_sha.to_owned(),
    };
    let asset = asset_name
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{binary_name}-x86_64"));
    let sidecar = sidecar_name
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{asset}.sha256"));
    let credential = crate::atoms::forge_credential::credential_for_url(api_root)?;
    let credential_scope_found = credential.is_some();
    let credential_host = crate::atoms::forge_credential::url_host(api_root);
    let request = ReleaseRequest { own_forge: false,
        kind: "forgejo-release".into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host,
        credential_scope_found,
        cache_dir: std::env::temp_dir().join(format!("harmonia-release-{}", unique_temp_suffix())),
    };
    let result: Result<Option<Download>, String> = (|| {
        let Some(release) = fetch_release_assets(&request, &tag, &asset, &sidecar)? else {
            return Ok(None);
        };
        let digest = crate::atoms::file_sha256(&release.artifact);
        let (resolved_revision, _version) = release_source_revision(&release, repo, None)?;
        let sidecar_text = String::from_utf8(release.sidecar)
            .map_err(|_| "fetch-artifact-release-sidecar-malformed".to_string())?;
        let expected = format!("{digest}  {asset}");
        if !is_hex(&digest, 64) || sidecar_text.trim_end_matches(['\r', '\n']) != expected {
            return Err("fetch-artifact-release-sidecar-mismatch".into());
        }
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            component: component.into(),
            source_sha: resolved_revision,
            target: std::env::consts::ARCH.into(),
            sha256: digest,
            built_at: crate::atoms::ask::fetch_artifact::source_sha_from_release_tag(&tag)
                .unwrap_or(&tag)
                .to_owned(),
            pipeline_url: release.metadata_url,
            env_sha: None,
            rustc_version: None,
        };
        Ok(Some(Download {
            manifest,
            bytes: release.artifact,
            identity: identity.into(),
        }))
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    match result {
        Err(error) if !credential_scope_found => {
            let metadata_url = release_metadata_url(api_root, release_repo, &tag);
            Err(normalize_auth_required_error(&error, &metadata_url).unwrap_or(error))
        }
        other => other,
    }
}
pub(crate) fn download_latest_release(
    component: &str,
    release_repo: &str,
    api_root: &str,
    asset_name: &str,
    sidecar_name: &str,
    identity: &str,
    release_schema_base: Option<&str>,
) -> Result<Option<Download>, String> {
    let mut download = download_latest_engine_release_for_assets(
        component,
        release_repo,
        api_root,
        asset_name,
        sidecar_name,
        None,
        None,
        release_schema_base,
        None,
    )?;
    if let Some(download) = download.as_mut() {
        download.identity = identity.to_owned();
    }
    Ok(download)
}

pub(crate) fn download_pinned_release(
    component: &str,
    release_repo: &str,
    api_root: &str,
    asset_name: &str,
    sidecar_name: &str,
    identity: &str,
    pinned_release_sha: &str,
    release_schema_base: Option<&str>,
) -> Result<Download, String> {
    if !validate_source_sha(pinned_release_sha) {
        return Err("fetch-artifact-pinned-release-sha-invalid".into());
    }
    let pinned_release_sha = pinned_release_sha.to_ascii_lowercase();
    download_release_with_pin(
        component,
        release_repo,
        api_root,
        asset_name,
        sidecar_name,
        identity,
        release_schema_base,
        Some(&pinned_release_sha),
    )?
    .ok_or_else(|| "fetch-artifact-pinned-release-missing".into())
}

const CADUCEUS_RELEASE_PROFILES: [&str; 5] = ["homeserver", "homeconsole", "hometv", "homesi", "specula"];

fn fetch_exact_pinned_asset_set(
    request: &ReleaseRequest,
    source_sha: &str,
    asset_set: &[(String, String)],
    observation: Option<&ReleaseObservation>,
) -> Result<Option<(Vec<ReleaseAssets>, Option<String>)>, String> {
    let tag = pinned_release_lookup_tag(request, source_sha);
    let tag = tag.as_str();
    if asset_set.is_empty()
        || !matches!(request.kind.as_str(), "forgejo-release" | "github-release")
        || !safe_release_segment(tag)
    {
        return Err("release-declaration-incomplete".into());
    }
    let observation = observation.filter(|seen| seen.tag == tag);
    if observation.is_some() {
        attest::scratch_make_dir(&request.cache_dir)
            .map_err(|error| format!("release-cache-create-failed: {error}"))?;
    }
    let metadata = if let Some(seen) = observation {
        seen.metadata.clone()
    } else {
        let Some(metadata) = lookup_release_metadata_with_tag_mode(request, tag, true, true)? else {
            return Ok(None);
        };
        metadata
    };
    if metadata.tag_name.as_deref() != Some(tag) {
        return Err("fetch-artifact-pinned-release-tag-mismatch".into());
    }
    if metadata.draft {
        return Err("fetch-artifact-release-draft".into());
    }
    // Unlike Forgejo's immutable SHA tag, GitHub's locator alone binds no SHA.
    // The caller still verifies the flag's source and the downloaded digests.
    if request.kind == "github-release" && metadata.target_commitish != source_sha {
        return Err("fetch-artifact-release-commit-mismatch".into());
    }
    if asset_set.iter().any(|(asset_name, sidecar_name)| {
        optional_release_asset_url(&metadata, asset_name).is_none()
            || optional_release_asset_url(&metadata, sidecar_name).is_none()
    }) {
        return Err("fetch-artifact-release-assets-incomplete".into());
    }
    let flag_url = optional_release_asset_url(&metadata, "release.flag")
        .ok_or_else(|| "fetch-artifact-release-flag-missing".to_string())?;
    let flag = if let Some(seen) = observation { seen.flag.clone() } else {
        download_release_identity(request, &flag_url, "release.flag", true)?
    };
    if request.kind == "github-release" {
        let flag: Value = serde_json::from_slice(&flag)
            .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
        if flag.get("source_sha").and_then(Value::as_str) != Some(source_sha) {
            return Err("fetch-artifact-release-source-mismatch".into());
        }
    }
    let mut assets = Vec::with_capacity(asset_set.len());
    for (asset_name, sidecar_name) in asset_set {
        if !safe_asset_name(asset_name) || !safe_asset_name(sidecar_name) {
            return Err("release-declaration-incomplete".into());
        }
        let artifact_url = release_asset_url(&metadata, tag, asset_name)?;
        let sidecar_url = release_asset_url(&metadata, tag, sidecar_name)?;
        assets.push(ReleaseAssets {
            artifact: download_release_asset(request, &artifact_url, asset_name, true)?,
            sidecar: if let Some(seen) = observation.filter(|seen| seen.sidecar_name == *sidecar_name) {
                seen.sidecar.clone()
            } else { download_release_identity(request, &sidecar_url, sidecar_name, true)? },
            release_flag: Some(flag.clone()),
            metadata_url: metadata.url.clone(),
            target_commitish: metadata.target_commitish.clone(),
        });
    }
    Ok(Some((assets, metadata.created_at)))
}

fn verify_exact_pinned_module_release(
    component: &str,
    selected_asset: &str,
    asset_set: &[(String, String)],
    releases: &[ReleaseAssets],
    source_sha: &str,
    created_at: Option<&str>,
    release_schema_base: Option<&str>,
    strict_engine_flag: bool,
    identity: &str,
) -> Result<(Download, Value), String> {
    if !validate_source_sha(source_sha) || releases.len() != asset_set.len() || releases.is_empty() {
        return Err("fetch-artifact-release-assets-incomplete".into());
    }
    let selected_index = asset_set
        .iter()
        .position(|(asset, _)| asset == selected_asset)
        .ok_or_else(|| "fetch-artifact-release-selected-asset-missing".to_string())?;
    let flag_bytes = releases[selected_index]
        .release_flag
        .as_deref()
        .ok_or_else(|| "fetch-artifact-release-flag-missing".to_string())?;
    let (flag_sha, _) = release_flag_source_revision(flag_bytes, component, release_schema_base)?;
    if flag_sha != source_sha || releases.iter().any(|release| {
        release.release_flag.as_deref() != Some(flag_bytes)
    }) {
        return Err("fetch-artifact-release-source-mismatch".into());
    }
    let mut digests = Vec::with_capacity(releases.len());
    for (release, (asset, _)) in releases.iter().zip(asset_set) {
        let digest = crate::atoms::file_sha256(&release.artifact);
        let sidecar = String::from_utf8(release.sidecar.clone())
            .map_err(|_| "fetch-artifact-release-sidecar-malformed".to_string())?;
        if !is_hex(&digest, 64) || sidecar != format!("{digest}  {asset}\n") {
            return Err("fetch-artifact-release-sidecar-mismatch".into());
        }
        digests.push(digest);
    }
    let selected_digest = digests[selected_index].clone();
    let flag: Value = serde_json::from_slice(flag_bytes)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    let expected_flag_digest =
        module_release_flag_digest(component, asset_set, &digests, selected_index)?;
    if flag.get("sha256").is_some_and(|value| value.as_str() != Some(expected_flag_digest.as_str())) {
        return Err("fetch-artifact-release-flag-digest-mismatch".into());
    }
    let env_sha = match flag.get("env_sha") {
        None | Some(Value::Null) if !strict_engine_flag => None,
        None | Some(Value::Null) => return Err("fetch-artifact-release-flag-env-sha-invalid".into()),
        Some(Value::String(value)) if is_hex(value, 64) => Some(value.clone()),
        Some(_) => return Err("fetch-artifact-release-flag-env-sha-invalid".into()),
    };
    let pipeline_url = flag
        .get("pipeline_url")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| "fetch-artifact-release-flag-pipeline-url-missing".to_string())?;
    let download = Download {
        manifest: Manifest {
            schema: MANIFEST_SCHEMA.into(),
            component: component.into(),
            source_sha: flag_sha,
            target: BUILD_TARGET.into(),
            sha256: selected_digest,
            built_at: created_at.unwrap_or(source_sha).to_owned(),
            pipeline_url: pipeline_url.to_owned(),
            env_sha,
            rustc_version: flag
                .get("rustc_version")
                .and_then(Value::as_str)
                .map(str::to_owned),
        },
        bytes: releases[selected_index].artifact.clone(),
        identity: identity.into(),
    };
    Ok((download, flag))
}

pub(crate) fn download_pinned_engine_release_for_provider(
    provider: &str,
    component: &str,
    release_repo: &str,
    api_root: &str,
    source_sha: &str,
    release_schema_base: Option<&str>,
    observation: Option<&ReleaseObservation>,
) -> Result<Option<Download>, String> {
    if !validate_source_sha(source_sha) {
        return Err("fetch-artifact-pinned-release-sha-invalid".into());
    }
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "fetch-artifact-release-repo-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("fetch-artifact-release-repo-invalid".into());
    }
    let (kind, credential) = match provider {
        "forgejo" => ("forgejo-release", crate::atoms::forge_credential::credential_for_url(api_root)?),
        "github" => ("github-release", None),
        _ => return Err(format!("release-flag-provider-unsupported provider={provider}")),
    };
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found: credential.is_some(),
        credential,
        cache_dir: std::env::temp_dir().join(format!("harmonia-pinned-engine-{}", unique_temp_suffix())),
    };
    let asset_set = vec![("harmonia-x86_64".to_owned(), "harmonia-x86_64.sha256".to_owned())];
    let result = (|| {
        let Some((assets, created_at)) =
            fetch_exact_pinned_asset_set(&request, source_sha, &asset_set, observation)?
        else {
            return Ok(None);
        };
        let (download, _) = verify_exact_pinned_module_release(
            component,
            "harmonia-x86_64",
            &asset_set,
            &assets,
            source_sha,
            created_at.as_deref(),
            release_schema_base,
            true,
            "engine-release",
        )?;
        Ok(Some(download))
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

/// Observe the same first eligible module release without acquiring its binaries.
/// A missing or invalid witness is deliberately returned to the caller as an
/// error: only a complete observation may establish Current.
pub(crate) fn observe_module_release_identity(
    provider: &str,
    component: &str,
    release_repo: &str,
    api_root: &str,
    asset_name: &str,
    sidecar_name: &str,
    profile: Option<&str>,
    pin: Option<&str>,
    schema_base: Option<&str>,
) -> Result<Option<ReleaseObservation>, String> {
    let (owner, repo) = release_repo.split_once('/').ok_or("release-repository-invalid")?;
    validate_segment(owner, "release-owner")?;
    validate_segment(repo, "release-repo")?;
    validate_segment(component, "component")?;
    validate_segment(asset_name, "asset-name")?;
    validate_segment(sidecar_name, "sidecar-name")?;
    if pin.is_some_and(|sha| !validate_source_sha(sha)) {
        return Err("fetch-artifact-pinned-release-sha-invalid".into());
    }
    let credential = if provider == "forgejo" {
        crate::atoms::forge_credential::credential_for_url(api_root)?
    } else if provider == "github" { None } else { return Err("release-provider-invalid".into()); };
    let request = ReleaseRequest { own_forge: false,
        kind: format!("{provider}-release"), base_url: api_root.into(), owner: owner.into(), repo: repo.into(),
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found: credential.is_some(), credential,
        cache_dir: std::env::temp_dir().join(format!("harmonia-module-observe-{}", unique_temp_suffix())),
    };
    let result = (|| {
        let asset_set = module_release_asset_set(component, asset_name, sidecar_name, profile);
        let mut observed_releases = None;
        let metadata = if let Some(sha) = pin {
            let tag = pinned_release_lookup_tag(&request, sha);
            let Some(metadata) = lookup_release_metadata_with_tag_mode(&request, &tag, true, true)? else {
                return Ok(None);
            };
            if metadata.tag_name.as_deref() != Some(tag.as_str()) {
                return Err("release-tag-mismatch".into());
            }
            metadata
        } else if provider == "github" {
            let Some(metadata) = lookup_release_metadata_single(&request, "latest", true)? else { return Ok(None); };
            metadata
        } else {
            let mut releases = lookup_published_releases(&request)?;
            releases.sort_by(|a, b| b.created_at_order.cmp(&a.created_at_order).then_with(|| b.id.cmp(&a.id)));
            let Some(candidate) = releases.iter().find(|candidate| {
                !candidate.draft && source_sha_from_release_tag(&candidate.tag_name).is_some()
                    && candidate.has_asset("release.flag")
                    && asset_set.iter().all(|(asset, sidecar)| candidate.has_asset(asset) && candidate.has_asset(sidecar))
            }) else { return Ok(None); };
            let Some(metadata) = lookup_release_metadata_inner(&request, &candidate.tag_name, true)? else { return Ok(None); };
            observed_releases = Some(releases);
            metadata
        };
        if metadata.draft || asset_set.iter().any(|(asset, sidecar)|
            optional_release_asset_url(&metadata, asset).is_none() || optional_release_asset_url(&metadata, sidecar).is_none()) {
            return Err("release-assets-incomplete".into());
        }
        let tag = metadata.tag_name.as_deref().ok_or("release-tag-missing")?;
        let flag_url = release_asset_url(&metadata, tag, "release.flag")?;
        let flag = download_release_identity(&request, &flag_url, "release.flag", true)?;
        let (source_sha, _) = release_flag_source_revision(&flag, component, schema_base)?;
        if pin.is_some_and(|sha| sha != source_sha) || metadata.target_commitish != source_sha
            || (provider == "forgejo" && pin.is_none() && source_sha_from_release_tag(tag) != Some(source_sha.as_str())) {
            return Err("release-source-mismatch".into());
        }
        let flag_value: Value = serde_json::from_slice(&flag).map_err(|_| "release-flag-malformed")?;
        if !flag_value.get("pipeline_url").and_then(Value::as_str).is_some_and(|v| !v.trim().is_empty())
            || flag_value.get("env_sha").is_some_and(|v| !v.is_null() && !v.as_str().is_some_and(|s| is_hex(s, 64)))
            || (matches!(component, "harmonia" | "harmonia-monad")
                && !flag_value.get("env_sha").and_then(Value::as_str).is_some_and(|s| is_hex(s, 64))) {
            return Err("release-flag-invalid".into());
        }
        let url = release_asset_url(&metadata, tag, sidecar_name)?;
        let sidecar = download_release_identity(&request, &url, sidecar_name, true)?;
        let text = std::str::from_utf8(&sidecar).map_err(|_| "release-sidecar-malformed")?;
        let (digest, name) = text.strip_suffix('\n').and_then(|line| line.split_once("  ")).ok_or("release-sidecar-malformed")?;
        if !is_hex(digest, 64) || name != asset_name { return Err("release-sidecar-malformed".into()); }
        // Engine flags bind the single selected engine asset. A flag that
        // disagrees with its sidecar cannot establish a complete identity.
        if matches!(component, "harmonia" | "harmonia-monad")
            && flag_value.get("sha256").is_some_and(|value| value.as_str() != Some(digest))
        {
            return Err("release-flag-sidecar-mismatch".into());
        }
        let digest = digest.to_owned();
        let tag = tag.to_owned();
        Ok(Some(ReleaseObservation { source_sha, digest, tag, metadata, flag,
            sidecar_name: sidecar_name.to_owned(), sidecar, releases: observed_releases }))
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

/// Module Release path: same bounded release-list and exact-latest machinery as
/// the engine, with asset names selected by the module/profile declaration.
pub(crate) fn download_latest_engine_release_for_assets(
    component: &str,
    release_repo: &str,
    api_root: &str,
    asset_name: &str,
    sidecar_name: &str,
    profile: Option<&str>,
    pinned_release_sha: Option<&str>,
    release_schema_base: Option<&str>,
    observation: Option<&ReleaseObservation>,
) -> Result<Option<Download>, String> {
    if let Some(source_sha) = pinned_release_sha {
        if !validate_source_sha(source_sha) {
            return Err("fetch-artifact-pinned-release-sha-invalid".into());
        }
    }
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "fetch-artifact-release-repo-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("fetch-artifact-release-repo-invalid".into());
    }
    validate_segment(component, "component")?;
    validate_segment(asset_name, "asset-name")?;
    validate_segment(sidecar_name, "sidecar-name")?;
    let asset_set = module_release_asset_set(component, asset_name, sidecar_name, profile);
    let credential = crate::atoms::forge_credential::credential_for_url(api_root)?;
    let credential_scope_found = credential.is_some();
    let request = ReleaseRequest { own_forge: false,
        kind: "forgejo-release".into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: std::env::temp_dir().join(format!(
            "harmonia-module-release-{}",
            unique_temp_suffix()
        )),
    };
    let result = (|| {
        if let Some(source_sha) = pinned_release_sha {
            let Some((assets, created_at)) =
                fetch_exact_pinned_asset_set(&request, source_sha, &asset_set, observation)?
            else {
                return Err("fetch-artifact-pinned-release-missing".into());
            };
            let (download, _) = verify_exact_pinned_module_release(
                component,
                asset_name,
                &asset_set,
                &assets,
                source_sha,
                created_at.as_deref(),
                release_schema_base,
                false,
                component,
            )?;
            return Ok(Some(download));
        }
        let mut releases = if let Some(releases) = observation.and_then(|seen| seen.releases.as_ref()) {
            releases.clone()
        } else { lookup_published_releases(&request)? };
        releases.sort_by(|left, right| {
            right
                .created_at_order
                .cmp(&left.created_at_order)
                .then_with(|| right.id.cmp(&left.id))
        });
        let mut saw_pinned_target = false;
        for candidate in releases {
            if let Some(pinned) = pinned_release_sha {
                if candidate.target_commitish.as_deref() != Some(pinned) {
                    continue;
                }
                saw_pinned_target = true;
            }
            if candidate.draft
                || !candidate.has_asset("release.flag")
                || asset_set.iter().any(|(asset, sidecar)| {
                    !candidate.has_asset(asset) || !candidate.has_asset(sidecar)
                })
            {
                continue;
            }
            let expected_source_sha = if let Some(pinned) = pinned_release_sha {
                pinned
            } else {
                let Some(tagged_source_sha) = source_sha_from_release_tag(&candidate.tag_name)
                else {
                    continue;
                };
                tagged_source_sha
            };
            let refs = asset_set
                .iter()
                .map(|(asset, sidecar)| (asset.as_str(), sidecar.as_str()))
                .collect::<Vec<_>>();
            let fetched = fetch_release_asset_set_for_inspection(
                &request,
                &candidate.tag_name,
                &candidate.tag_name,
                &refs,
                observation,
            );
            let (assets, _created_at) = match fetched {
                Ok(Some(value)) => value,
                Ok(None) => continue,
                Err(error) if ineligible_release_error(&error) => continue,
                Err(error) => return Err(error),
            };
            if assets.iter().any(|asset| asset.target_commitish != expected_source_sha) {
                continue;
            }
            match verify_module_release_assets(
                component,
                asset_name,
                &asset_set,
                &assets,
                Some(expected_source_sha),
                Some(candidate.created_at.as_str()),
                profile,
                release_schema_base,
            ) {
                Ok(download) => return Ok(Some(download)),
                Err(error) if module_release_candidate_refusal(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        if pinned_release_sha.is_some() && saw_pinned_target {
            return Err("fetch-artifact-pinned-release-mismatch".into());
        }
        if pinned_release_sha.is_some() {
            return Err("fetch-artifact-pinned-release-missing".into());
        }
        Ok(None)
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    match result {
        Err(error) if !credential_scope_found => {
            let metadata_url = format!(
                "{}/repos/{release_repo}/releases",
                release_api_root(api_root)
            );
            Err(normalize_auth_required_error(&error, &metadata_url).unwrap_or(error))
        }
        other => other,
    }
}

/// GitHub Release source candidates are intentionally exact `latest` tags;
/// this generic form keeps the same rule while accepting module/profile assets.
pub(crate) fn download_github_latest_engine_release_for_assets(
    component: &str,
    release_repo: &str,
    api_root: &str,
    asset_name: &str,
    sidecar_name: &str,
    profile: Option<&str>,
    pinned_release_sha: Option<&str>,
    release_schema_base: Option<&str>,
    observation: Option<&ReleaseObservation>,
) -> Result<Option<Download>, String> {
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "fetch-artifact-release-repo-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("fetch-artifact-release-repo-invalid".into());
    }
    validate_segment(component, "component")?;
    validate_segment(owner, "release-owner")?;
    validate_segment(repo, "release-repo")?;
    validate_segment(asset_name, "asset-name")?;
    validate_segment(sidecar_name, "sidecar-name")?;
    if pinned_release_sha.is_some_and(|sha| !validate_source_sha(sha)) {
        return Err("fetch-artifact-pinned-release-sha-invalid".into());
    }
    let asset_set = module_release_asset_set(component, asset_name, sidecar_name, profile);
    let request = ReleaseRequest { own_forge: false,
        kind: "github-release".into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential: None,
        credential_host: None,
        credential_scope_found: false,
        cache_dir: std::env::temp_dir().join(format!(
            "harmonia-github-module-release-{}",
            unique_temp_suffix()
        )),
    };
    let result = (|| {
        if let Some(source_sha) = pinned_release_sha {
            let Some((assets, created_at)) =
                fetch_exact_pinned_asset_set(&request, source_sha, &asset_set, observation)?
            else {
                return Err("fetch-artifact-pinned-release-missing".into());
            };
            let (download, _) = verify_exact_pinned_module_release(
                component,
                asset_name,
                &asset_set,
                &assets,
                source_sha,
                created_at.as_deref(),
                release_schema_base,
                false,
                component,
            )?;
            return Ok(Some(download));
        }
        let refs = asset_set
            .iter()
            .map(|(asset, sidecar)| (asset.as_str(), sidecar.as_str()))
            .collect::<Vec<_>>();
        // The observation resolved the rolling alias once for this press. Keep
        // that concrete selection distinct from the alias used by the fallback.
        let selected_tag = observation.map(|seen| seen.tag.as_str()).unwrap_or("latest");
        let Some((assets, created_at)) =
            fetch_release_asset_set_for_inspection(&request, "latest", selected_tag, &refs, observation)?
        else {
            return Ok(None);
        };
        let created_at = created_at
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| "fetch-artifact-github-release-created-at-missing".to_string())?;
        verify_module_release_assets(
            component,
            asset_name,
            &asset_set,
            &assets,
            pinned_release_sha,
            Some(&created_at),
            profile,
            release_schema_base,
        )
        .map(Some)
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result
}

pub(crate) fn module_release_asset_set(
    component: &str,
    asset_name: &str,
    sidecar_name: &str,
    _profile: Option<&str>,
) -> Vec<(String, String)> {
    if component == "caduceus" {
        CADUCEUS_RELEASE_PROFILES
            .iter()
            .map(|profile| {
                let asset = format!("caduceus-{profile}-x86_64");
                (asset.clone(), format!("{asset}.sha256"))
            })
            .collect()
    } else {
        vec![(asset_name.to_owned(), sidecar_name.to_owned())]
    }
}

fn verify_module_release_assets(
    component: &str,
    selected_asset: &str,
    asset_set: &[(String, String)],
    releases: &[ReleaseAssets],
    expected_source_sha: Option<&str>,
    created_at: Option<&str>,
    _profile: Option<&str>,
    release_schema_base: Option<&str>,
) -> Result<Download, String> {
    if releases.len() != asset_set.len() || releases.is_empty() {
        return Err("fetch-artifact-release-assets-incomplete".into());
    }
    let selected_index = asset_set
        .iter()
        .position(|(asset, _)| asset == selected_asset)
        .ok_or_else(|| "fetch-artifact-release-selected-asset-missing".to_string())?;
    let selected = &releases[selected_index];
    let flag_bytes = selected
        .release_flag
        .as_deref()
        .ok_or_else(|| "fetch-artifact-release-flag-missing".to_string())?;
    let (source_sha, _) = release_source_revision(selected, component, release_schema_base)?;
    if expected_source_sha.is_some_and(|expected| expected != source_sha)
        || releases.iter().any(|release| {
            release.target_commitish != selected.target_commitish
                || release.release_flag.as_deref() != Some(flag_bytes)
        })
    {
        return Err("fetch-artifact-release-source-mismatch".into());
    }
    let mut digests = Vec::with_capacity(releases.len());
    for (index, release) in releases.iter().enumerate() {
        let digest = crate::atoms::file_sha256(&release.artifact);
        let sidecar = String::from_utf8(release.sidecar.clone())
            .map_err(|_| "fetch-artifact-release-sidecar-malformed".to_string())?;
        let expected = format!("{digest}  {}\n", asset_set[index].0);
        if !is_hex(&digest, 64) || sidecar != expected {
            return Err("fetch-artifact-release-sidecar-mismatch".into());
        }
        digests.push(digest);
    }
    let selected_digest = digests[selected_index].clone();
    let expected_flag_digest =
        module_release_flag_digest(component, asset_set, &digests, selected_index)?;
    let flag: Value = serde_json::from_slice(flag_bytes)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    if let Some(value) = flag.get("sha256") {
        if value.as_str() != Some(expected_flag_digest.as_str()) {
            return Err("fetch-artifact-release-flag-digest-mismatch".into());
        }
    }
    let env_sha = match flag.get("env_sha") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if is_hex(value, 64) => Some(value.clone()),
        Some(_) => return Err("fetch-artifact-release-flag-env-sha-invalid".into()),
    };
    let pipeline_url = flag
        .get("pipeline_url")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| "fetch-artifact-release-flag-pipeline-url-missing".to_string())?;
    let _ = pipeline_url;
    Ok(Download {
        manifest: Manifest {
            schema: MANIFEST_SCHEMA.into(),
            component: component.into(),
            source_sha,
            target: BUILD_TARGET.into(),
            sha256: selected_digest,
            built_at: created_at.unwrap_or(&selected.target_commitish).to_owned(),
            pipeline_url: pipeline_url.to_owned(),
            env_sha,
            rustc_version: flag
                .get("rustc_version")
                .and_then(Value::as_str)
                .map(str::to_owned),
        },
        bytes: selected.artifact.clone(),
        identity: "engine-release".into(),
    })
}

fn verify_module_release_assets_with_flag(
    component: &str,
    selected_asset: &str,
    asset_set: &[(String, String)],
    releases: &[ReleaseAssets],
    expected_source_sha: &str,
    created_at: Option<&str>,
) -> Result<(Download, Value), String> {
    let download = verify_module_release_assets(
        component,
        selected_asset,
        asset_set,
        releases,
        Some(expected_source_sha),
        created_at,
        None,
        None,
    )?;
    let selected_index = asset_set
        .iter()
        .position(|(asset, _)| asset == selected_asset)
        .ok_or_else(|| "fetch-artifact-release-selected-asset-missing".to_string())?;
    let flag_bytes = releases
        .get(selected_index)
        .and_then(|release| release.release_flag.as_deref())
        .ok_or_else(|| "fetch-artifact-release-flag-missing".to_string())?;
    let flag: Value = serde_json::from_slice(flag_bytes)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    verify_required_member_flag_digest(component, selected_asset, asset_set, releases, &flag)?;
    Ok((download, flag))
}

/// Acquire an asset and its release.flag from the same exact metadata response.
/// GitHub's metadata locator is `/releases/latest`; Forgejo uses the selected
/// SHA-tagged release. The flag digest is mandatory for this binary lane.
pub(crate) fn download_member_release_binary(
    provider: &str,
    component: &str,
    release_repo: &str,
    api_root: &str,
    release_tag: &str,
    expected_tag: &str,
    expected_flag: &Value,
    asset_name: &str,
) -> Result<Option<Download>, String> {
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "release-flag-repository-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("release-flag-repository-invalid".into());
    }
    validate_segment(component, "component")?;
    validate_segment(owner, "release-owner")?;
    validate_segment(repo, "release-repo")?;
    validate_segment(asset_name, "asset-name")?;
    let kind = match provider {
        "forgejo" => "forgejo-release",
        "github" => "github-release",
        _ => return Err(format!("release-flag-provider-unsupported provider={provider}")),
    };
    let credential = if provider == "forgejo" {
        crate::atoms::forge_credential::credential_for_url(api_root)?
    } else {
        None
    };
    let credential_scope_found = credential.is_some();
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: std::env::temp_dir().join(format!(
            "harmonia-member-release-binary-{}",
            unique_temp_suffix()
        )),
    };
    let result = (|| {
        let expected_source_sha = expected_flag
            .get("source_sha")
            .and_then(Value::as_str)
            .filter(|source_sha| validate_source_sha(source_sha))
            .ok_or_else(|| "release-flag-source-sha-invalid".to_string())?;
        let stamped_exact_pin = crate::atoms::ask::collective_stamp::target_sha(component)
            .as_deref()
            == Some(expected_source_sha);
        if stamped_exact_pin
            && (expected_tag == format!("sha-{expected_source_sha}")
                || (provider == "github" && expected_tag == "latest"))
        {
            let sidecar_name = format!("{asset_name}.sha256");
            let asset_set = module_release_asset_set(component, asset_name, &sidecar_name, None);
            let Some((assets, created_at)) =
                fetch_exact_pinned_asset_set(&request, expected_source_sha, &asset_set, None)?
            else {
                return Ok(None);
            };
            let (download, fetched_flag) = verify_exact_pinned_module_release(
                component,
                asset_name,
                &asset_set,
                &assets,
                expected_source_sha,
                created_at.as_deref(),
                None,
                false,
                "engine-release",
            )?;
            if component == "caduceus" {
                verify_required_member_flag_digest(
                    component,
                    asset_name,
                    &asset_set,
                    &assets,
                    &fetched_flag,
                )?;
            }
            if &fetched_flag != expected_flag {
                return Err(format!(
                    "release-flag-selected-release-changed provider={provider} tag={expected_tag} url={}",
                    assets.first().map(|release| release.metadata_url.as_str()).unwrap_or_default()
                ));
            }
            return Ok(Some(download));
        }
        let metadata_tag = if provider == "github" { "latest" } else { release_tag };
        let Some(metadata) = lookup_release_metadata_single(&request, metadata_tag, true)? else {
            return Ok(None);
        };
        if metadata.tag_name.as_deref() != Some(expected_tag) {
            return Err(format!(
                "release-flag-selected-release-changed provider={provider} expected_tag={expected_tag} observed_tag={} url={}",
                metadata.tag_name.as_deref().unwrap_or("unknown"),
                metadata.url
            ));
        }
        let source_sha = expected_flag
            .get("source_sha")
            .and_then(Value::as_str)
            .filter(|source_sha| validate_source_sha(source_sha))
            .ok_or_else(|| "release-flag-source-sha-invalid".to_string())?;
        if metadata.target_commitish != source_sha {
            return Err(format!(
                "release-flag-target-commit-mismatch provider={provider} tag={expected_tag} url={}",
                metadata.url
            ));
        }
        let sidecar = format!("{asset_name}.sha256");
        let asset_set = module_release_asset_set(component, asset_name, &sidecar, None);
        let refs = asset_set
            .iter()
            .map(|(asset, sidecar)| (asset.as_str(), sidecar.as_str()))
            .collect::<Vec<_>>();
        let (assets, created_at) =
            fetch_release_asset_set_from_metadata(&request, metadata_tag, &metadata, &refs, None)?;
        let (download, fetched_flag) = verify_module_release_assets_with_flag(
            component,
            asset_name,
            &asset_set,
            &assets,
            source_sha,
            created_at.as_deref(),
        )?;
        if &fetched_flag != expected_flag {
            return Err(format!(
                "release-flag-selected-release-changed provider={provider} tag={expected_tag} url={}",
                metadata.url
            ));
        }
        Ok(Some(download))
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    result.map_err(|error| {
        let target_url = if provider == "github" {
            format!(
                "{}/repos/{owner}/{repo}/releases/latest",
                release_api(&request)
            )
        } else {
            release_metadata_url_for_request(
                &release_api(&request),
                &request.owner,
                &request.repo,
                release_tag,
            )
        };
        if error.contains(" url=") {
            error
        } else {
            format!("{error} url={target_url}")
        }
    })
}

fn caduceus_profile_map_digest(
    asset_set: &[(String, String)],
    digests: &[String],
) -> Result<String, String> {
    if asset_set.len() != CADUCEUS_RELEASE_PROFILES.len() || digests.len() != asset_set.len() {
        return Err("fetch-artifact-release-profile-digest-set-incomplete".into());
    }
    let entries = CADUCEUS_RELEASE_PROFILES
        .iter()
        .zip(digests)
        .map(|(profile, digest)| format!("\"{profile}\":\"{digest}\""))
        .collect::<Vec<_>>()
        .join(",");
    Ok(crate::atoms::file_sha256(format!("{{{entries}}}").as_bytes()))
}

fn module_release_flag_digest(
    component: &str,
    asset_set: &[(String, String)],
    digests: &[String],
    selected_index: usize,
) -> Result<String, String> {
    if component == "caduceus" {
        caduceus_profile_map_digest(asset_set, digests)
    } else {
        digests
            .get(selected_index)
            .cloned()
            .ok_or_else(|| "fetch-artifact-release-selected-asset-missing".to_string())
    }
}

fn verify_required_member_flag_digest(
    component: &str,
    selected_asset: &str,
    asset_set: &[(String, String)],
    releases: &[ReleaseAssets],
    flag: &Value,
) -> Result<(), String> {
    let selected_index = asset_set
        .iter()
        .position(|(asset, _)| asset == selected_asset)
        .ok_or_else(|| "fetch-artifact-release-selected-asset-missing".to_string())?;
    let digests = releases
        .iter()
        .map(|release| crate::atoms::file_sha256(&release.artifact))
        .collect::<Vec<_>>();
    let expected_digest =
        module_release_flag_digest(component, asset_set, &digests, selected_index)?;
    if flag.get("sha256").and_then(Value::as_str) != Some(expected_digest.as_str()) {
        return Err("fetch-artifact-release-flag-digest-required-or-mismatched".into());
    }
    Ok(())
}

fn module_release_candidate_refusal(error: &str) -> bool {
    ineligible_release_error(error)
        || error.starts_with("schema-")
        || error.starts_with("fetch-artifact-release-")
}

fn download_release_with_pin(
    component: &str,
    release_repo: &str,
    api_root: &str,
    asset_name: &str,
    sidecar_name: &str,
    identity: &str,
    release_schema_base: Option<&str>,
    pinned_release_sha: Option<&str>,
) -> Result<Option<Download>, String> {
    let (owner, repo) = release_repo
        .split_once('/')
        .ok_or_else(|| "fetch-artifact-release-repo-invalid".to_string())?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err("fetch-artifact-release-repo-invalid".into());
    }
    validate_segment(component, "component")?;
    validate_segment(asset_name, "asset-name")?;
    validate_segment(sidecar_name, "sidecar-name")?;
    let credential = crate::atoms::forge_credential::credential_for_url(api_root)?;
    let credential_scope_found = credential.is_some();
    let request = ReleaseRequest { own_forge: false,
        kind: "forgejo-release".into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: std::env::temp_dir().join(format!(
            "harmonia-latest-release-{}",
            unique_temp_suffix()
        )),
    };
    let result = (|| {
        let mut releases = lookup_published_releases(&request)?;
        releases.sort_by(|left, right| {
            right
                .created_at_order
                .cmp(&left.created_at_order)
                .then_with(|| right.id.cmp(&left.id))
        });
        let mut saw_pinned_target = false;
        for candidate in releases {
            if let Some(pinned_release_sha) = pinned_release_sha {
                if candidate.target_commitish.as_deref() != Some(pinned_release_sha) {
                    continue;
                }
                saw_pinned_target = true;
            }
            if candidate.draft
                || !candidate.has_asset(asset_name)
                || !candidate.has_asset(sidecar_name)
                || !candidate.has_asset("release.flag")
            {
                continue;
            }
            let expected_source_sha = if let Some(pinned_release_sha) = pinned_release_sha {
                pinned_release_sha
            } else {
                let Some(tagged_source_sha) = source_sha_from_release_tag(&candidate.tag_name)
                else {
                    continue;
                };
                tagged_source_sha
            };
            let release_result = if pinned_release_sha.is_some() {
                fetch_release_assets_for_pinned_inspection(
                    &request,
                    &candidate.tag_name,
                    asset_name,
                    sidecar_name,
                )
            } else {
                fetch_release_assets_for_inspection(
                    &request,
                    &candidate.tag_name,
                    asset_name,
                    sidecar_name,
                )
            };
            let release = match release_result {
                Ok(Some(release)) => release,
                Ok(None) => continue,
                Err(error) if ineligible_release_error(&error) => continue,
                Err(error) => return Err(error),
            };
            if release.target_commitish != expected_source_sha {
                continue;
            }
            let Some(flag_bytes) = release.release_flag.as_deref() else {
                continue;
            };
            let (source_sha, _version) =
                match release_source_revision(&release, repo, release_schema_base) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
            if source_sha != expected_source_sha {
                continue;
            }
            let digest = crate::atoms::file_sha256(&release.artifact);
            let Ok(sidecar_text) = String::from_utf8(release.sidecar) else {
                continue;
            };
            if sidecar_text.trim_end_matches(['\r', '\n']) != format!("{digest}  {asset_name}") {
                continue;
            }
            let flag: Value = match serde_json::from_slice(flag_bytes) {
                Ok(flag) => flag,
                Err(_) => continue,
            };
            let flag_digest_matches = if pinned_release_sha.is_some() {
                flag.get("sha256")
                    .map_or(true, |value| value.as_str() == Some(digest.as_str()))
            } else {
                flag.get("sha256")
                    .and_then(Value::as_str)
                    .is_some_and(|value| is_hex(value, 64))
            };
            let flag_environment_is_valid = if pinned_release_sha.is_some() {
                flag.get("env_sha").map_or(true, |value| {
                    value.as_str().is_some_and(|value| is_hex(value, 64))
                })
            } else {
                flag.get("env_sha")
                    .and_then(Value::as_str)
                    .is_some_and(|value| is_hex(value, 64))
            };
            if !flag_digest_matches
                || !flag_environment_is_valid
                || !flag
                    .get("pipeline_url")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.trim().is_empty())
            {
                continue;
            }
            return Ok(Some(Download {
                manifest: Manifest {
                    schema: MANIFEST_SCHEMA.into(),
                    component: component.into(),
                    source_sha,
                    target: BUILD_TARGET.into(),
                    sha256: digest,
                    built_at: candidate.created_at,
                    pipeline_url: release.metadata_url,
                    env_sha: flag
                        .get("env_sha")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    rustc_version: flag
                        .get("rustc_version")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                },
                bytes: release.artifact,
                identity: identity.into(),
            }));
        }
        if pinned_release_sha.is_some() && saw_pinned_target {
            return Err("fetch-artifact-pinned-release-mismatch".into());
        }
        if pinned_release_sha.is_some() {
            return Err("fetch-artifact-pinned-release-missing".into());
        }
        Ok(None)
    })();
    let _ = attest::scratch_remove_tree(&request.cache_dir);
    match result {
        Err(error) if !credential_scope_found => {
            let metadata_url = format!(
                "{}/repos/{release_repo}/releases",
                release_api_root(api_root)
            );
            Err(normalize_auth_required_error(&error, &metadata_url).unwrap_or(error))
        }
        other => other,
    }
}

pub(crate) fn download_latest_engine_release(
    component: &str,
    release_repo: &str,
    api_root: &str,
    release_schema_base: Option<&str>,
    observation: Option<&ReleaseObservation>,
) -> Result<Option<Download>, String> {
    download_latest_engine_release_for_assets(
        component,
        release_repo,
        api_root,
        "harmonia-x86_64",
        "harmonia-x86_64.sha256",
        None,
        None,
        release_schema_base,
        observation,
    )
}

/// Read the explicitly configured GitHub rolling release as a public fallback.
/// Its fixed `latest` tag is resolved exactly, never by selecting an arbitrary
/// newest release from the repository's history.
pub(crate) fn download_github_latest_engine_release(
    component: &str,
    release_repo: &str,
    api_root: &str,
    release_schema_base: Option<&str>,
    observation: Option<&ReleaseObservation>,
) -> Result<Option<Download>, String> {
    download_github_latest_engine_release_for_assets(
        component,
        release_repo,
        api_root,
        "harmonia-x86_64",
        "harmonia-x86_64.sha256",
        None,
        None,
        release_schema_base,
        observation,
    )
}

#[derive(Debug, Clone)]
struct PublishedRelease {
    id: u64,
    created_at: String,
    created_at_order: i128,
    tag_name: String,
    target_commitish: Option<String>,
    draft: bool,
    assets: Value,
}

impl PublishedRelease {
    fn has_asset(&self, name: &str) -> bool {
        self.assets.as_array().is_some_and(|assets| {
            assets.iter().any(|asset| {
                asset.get("name").and_then(Value::as_str) == Some(name)
                    && asset
                        .get("browser_download_url")
                        .or_else(|| asset.get("url"))
                        .and_then(Value::as_str)
                        .is_some_and(|url| !url.trim().is_empty())
            })
        })
    }
}

const RELEASE_LIST_PAGE_SIZE: usize = 50;
const RELEASE_LIST_MAX_PAGES: usize = 100;

fn lookup_published_releases(request: &ReleaseRequest) -> Result<Vec<PublishedRelease>, String> {
    let api = release_api(request);
    let url = format!(
        "{api}/repos/{}/{}/releases",
        request.owner, request.repo
    );
    attest::scratch_make_dir(&request.cache_dir)
        .map_err(|error| format!("release-cache-create-failed: {error}"))?;
    let mut releases = Vec::new();
    for page in 1..=RELEASE_LIST_MAX_PAGES {
        let page_url = format!("{url}?limit={RELEASE_LIST_PAGE_SIZE}&page={page}");
        let path = request
            .cache_dir
            .join(format!(".release-list-{}", unique_temp_suffix()));
        let args = inspection_curl_args(&page_url, &path.to_string_lossy());
        let mut args = args;
        args.extend(["-w".into(), "%{http_code}".into()]);
        let response = memo_curl(&page_url, &path, &args, request.credential_for_url(&page_url), true, request.own_forge_for_url(&page_url))?;
        if response.code == 63 {
            let _ = attest::scratch_remove(&path);
            return Err(INSPECTION_OVERSIZE_BLOCKER.into());
        }
        if !response.ok {
            let _ = attest::scratch_remove(&path);
            let error = format!(
                "release-list-fetch-failed: {} http_status={}",
                response.stderr,
                response.stdout.trim()
            );
            return Err(if request.credential_for_url(&page_url).is_none() {
                normalize_auth_required_error(&error, &page_url).unwrap_or(error)
            } else {
                error
            });
        }
        let bytes = fs::read(&path)
            .map_err(|error| format!("release-list-read-failed: {error}"))?;
        let _ = attest::scratch_remove(&path);
        let page_releases: Vec<Value> = serde_json::from_slice(&bytes)
            .map_err(|error| format!("release-list-malformed: {error}"))?;
        if page_releases.len() > RELEASE_LIST_PAGE_SIZE {
            return Err("release-list-page-over-limit".into());
        }
        for release in &page_releases {
            let id = release
                .get("id")
                .and_then(Value::as_u64)
                .ok_or("release-list-id-missing-or-invalid")?;
            let created_at = release
                .get("created_at")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or("release-list-created-at-missing")?;
            let created_at_order = rfc3339_order_key(created_at)
                .ok_or("release-list-created-at-invalid")?;
            let tag_name = release
                .get("tag_name")
                .and_then(Value::as_str)
                .filter(|value| safe_release_segment(value))
                .ok_or("release-list-tag-invalid")?;
            let assets = release
                .get("assets")
                .cloned()
                .filter(Value::is_array)
                .ok_or("release-list-assets-missing")?;
            let target_commitish = release
                .get("target_commitish")
                .and_then(Value::as_str)
                .map(str::to_owned);
            releases.push(PublishedRelease {
                id,
                created_at: created_at.to_owned(),
                created_at_order,
                tag_name: tag_name.to_owned(),
                target_commitish,
                draft: release.get("draft").and_then(Value::as_bool).unwrap_or(false),
                assets,
            });
        }
        if page_releases.len() < RELEASE_LIST_PAGE_SIZE {
            return Ok(releases);
        }
    }
    Err("release-list-page-limit-exceeded".into())
}

fn rfc3339_order_key(value: &str) -> Option<i128> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let parse = |start: usize, end: usize| -> Option<i64> {
        value.get(start..end)?.parse::<i64>().ok()
    };
    let year = parse(0, 4)?;
    let month = parse(5, 7)?;
    let day = parse(8, 10)?;
    let hour = parse(11, 13)?;
    let minute = parse(14, 16)?;
    let second = parse(17, 19)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut index = 19;
    let mut nanos = 0_i64;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == fraction_start {
            return None;
        }
        let fraction = value.get(fraction_start..index)?;
        let first_nine = &fraction[..fraction.len().min(9)];
        nanos = first_nine.parse::<i64>().ok()?;
        for _ in first_nine.len()..9 {
            nanos *= 10;
        }
    }
    let offset_seconds = match bytes.get(index).copied()? {
        b'Z' if index + 1 == bytes.len() => 0_i64,
        sign @ (b'+' | b'-') if index + 6 == bytes.len() && bytes.get(index + 3) == Some(&b':') => {
            let hours = value.get(index + 1..index + 3)?.parse::<i64>().ok()?;
            let minutes = value.get(index + 4..index + 6)?.parse::<i64>().ok()?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let offset = hours * 3600 + minutes * 60;
            if sign == b'+' { offset } else { -offset }
        }
        _ => return None,
    };
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_seconds;
    Some(i128::from(seconds) * 1_000_000_000 + i128::from(nanos))
}

fn ineligible_release_error(error: &str) -> bool {
    [
        "fetch-artifact-release-commit-mismatch",
        "release-asset-missing",
        "release-assets-missing",
        "release-metadata-malformed",
        "fetch-artifact-release-flag-",
        "fetch-artifact-release-sidecar-",
    ]
    .iter()
    .any(|prefix| error.starts_with(prefix))
}

pub(crate) fn destination_identity(destination: &Path, source_sha: &str) -> bool {
    identity_matches(destination, source_sha, "liveness-marker", "caduceus")
}

#[cfg(test)]
mod tests {
    use super::*;
    const RELEASE_SOURCE_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn native_release_fixture(identity: &str) -> Result<crate::OperationOutcome, String> {
        let source_dir = tempfile::tempdir().unwrap();
        fs::write(
            source_dir.path().join("Cargo.toml"),
            "[package]\nname=\"fixture\"\nversion=\"1.2.3\"\n",
        )
        .unwrap();
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let artifact =
            format!("caduceus.liveness.v1{RELEASE_SOURCE_SHA}caduceus-profile").into_bytes();
        let digest = crate::atoms::file_sha256(&artifact);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let release_body = serde_json::json!({
            "target_commitish": RELEASE_SOURCE_SHA,
            "assets": [
                {"name": "fixture-x86_64", "browser_download_url": format!("http://{address}/artifact")},
                {"name": "fixture-x86_64.sha256", "browser_download_url": format!("http://{address}/sidecar")},
            ],
        }).to_string().into_bytes();
        let served_artifact = artifact.clone();
        let server = thread::spawn(move || {
            let release_path =
                format!("/api/v1/repos/OWNER/REPO/releases/tags/sha-{RELEASE_SOURCE_SHA}");
            for (path, body) in [
                (release_path, release_body),
                ("/artifact".into(), served_artifact.clone()),
                (
                    "/sidecar".into(),
                    format!("{digest}  fixture-x86_64\n").into_bytes(),
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..n]);
                assert!(request.starts_with(&format!("GET {path} ")));
                assert!(!request
                    .lines()
                    .any(|line| line.to_ascii_lowercase().starts_with("authorization:")));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let destination = source_dir.path().join("target/harmonia-release/fixture");
        let installed = source_dir.path().join("installed");
        let receipt_dir = source_dir.path().join("receipts");
        let args = [
            ("component", serde_json::json!("caduceus")),
            ("release_repo", serde_json::json!("OWNER/REPO")),
            (
                "api_root",
                serde_json::json!(format!("http://{address}/api/v1")),
            ),
            ("source_build_sha", serde_json::json!(RELEASE_SOURCE_SHA)),
            ("artifact_name", serde_json::json!("fixture")),
            ("identity", serde_json::json!(identity)),
            ("source_dir", serde_json::json!(source_dir.path())),
            ("destination", serde_json::json!(&destination)),
            ("installed_binary", serde_json::json!(&installed)),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome =
            crate::tools::fetch_artifact::execute(&args, &receipt_dir, true, Some(&invocation));
        server.join().unwrap();
        if outcome.is_ok() {
            assert_eq!(fs::read(&destination).unwrap(), artifact);
        }
        outcome
    }

    #[test]
    fn engine_release_fixture_requires_full_sha_assets_sidecar_and_loaded_flag_seat() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let artifact = b"native-harmonia-engine-artifact".to_vec();
        let digest = crate::atoms::file_sha256(&artifact);
        let env_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let flag = serde_json::json!({
            "schema": "estate.release-flag.v1",
            "component": "harmonia",
            "source_sha": RELEASE_SOURCE_SHA,
            "env_sha": env_sha,
            "sha256": digest,
            "flagged_at": "2026-09-21T00:00:00Z",
            "pipeline_url": "https://ci.home.arpa/harmonia/1"
        });
        let schema = serde_json::json!({
            "schema": "estate.release-flag.v1",
            "required": [
                "schema", "component", "source_sha", "env_sha", "sha256",
                "flagged_at", "pipeline_url"
            ],
            "fields": {}
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let release_path = format!("/api/v1/repos/OWNER/REPO/releases/tags/sha-{RELEASE_SOURCE_SHA}");
        let responses = vec![
            (
                release_path,
                serde_json::json!({
                    "tag_name": format!("sha-{RELEASE_SOURCE_SHA}"),
                    "name": RELEASE_SOURCE_SHA,
                    "target_commitish": RELEASE_SOURCE_SHA,
                    "assets": [
                        {"name": "harmonia-x86_64", "browser_download_url": format!("http://{address}/artifact")},
                        {"name": "harmonia-x86_64.sha256", "browser_download_url": format!("http://{address}/sidecar")},
                        {"name": "release.flag", "browser_download_url": format!("http://{address}/flag")}
                    ]
                }).to_string().into_bytes(),
            ),
            ("/flag".into(), serde_json::to_vec(&flag).unwrap()),
            ("/artifact".into(), artifact.clone()),
            (
                "/sidecar".into(),
                format!("{digest}  harmonia-x86_64\n").into_bytes(),
            ),
            (
                format!("/api/v1/schema/estate.release-flag.v1"),
                serde_json::to_vec(&schema).unwrap(),
            ),
        ];
        let server = thread::spawn(move || {
            for (path, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0_u8; 4096];
                let length = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..length]);
                assert!(request.starts_with(&format!("GET {path} ")));
                assert!(!request
                    .lines()
                    .any(|line| line.to_ascii_lowercase().starts_with("authorization:")));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let api_root = format!("http://{address}/api/v1");
        let download = download_engine_release(
            "harmonia",
            "OWNER/REPO",
            &api_root,
            RELEASE_SOURCE_SHA,
            Some(&format!("http://{address}")),
        )
        .unwrap()
        .expect("strict engine release fixture should be present");
        server.join().unwrap();
        assert_eq!(download.bytes, artifact);
        assert_eq!(download.manifest.source_sha, RELEASE_SOURCE_SHA);
        assert_eq!(download.manifest.sha256, digest);
        assert_eq!(download.manifest.env_sha.as_deref(), Some(env_sha));
    }

    #[test]
    fn flagless_exact_sha_release_selects_pinned_source_lane() {
        let release = ReleaseAssets {
            artifact: b"native-harmonia-engine-artifact".to_vec(),
            sidecar: Vec::new(),
            release_flag: None,
            metadata_url: "https://git.home.arpa/release".into(),
            target_commitish: RELEASE_SOURCE_SHA.into(),
        };
        let (resolved, flag) = release_source_revision(&release, "harmonia", None).unwrap();
        assert_eq!(resolved, RELEASE_SOURCE_SHA);
        assert!(flag.is_none());
    }

    #[test]
    fn foreign_component_release_flag_is_refused_after_schema_validation() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4096];
            let length = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..length]);
            assert!(request.starts_with("GET /api/v1/schema/estate.release-flag.v1 "));
            let schema = serde_json::json!({
                "schema": "estate.release-flag.v1",
                "required": [
                    "schema", "component", "source_sha", "env_sha", "sha256",
                    "flagged_at", "pipeline_url"
                ],
                "fields": {}
            });
            let body = serde_json::to_vec(&schema).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        });
        let release = ReleaseAssets {
            artifact: Vec::new(),
            sidecar: Vec::new(),
            release_flag: Some(
                serde_json::to_vec(&serde_json::json!({
                    "schema": "estate.release-flag.v1",
                    "component": "harmonia-monad",
                    "source_sha": RELEASE_SOURCE_SHA,
                    "env_sha": "a".repeat(64),
                    "sha256": "b".repeat(64),
                    "flagged_at": "2026-09-21T00:00:00Z",
                    "pipeline_url": "https://ci.home.arpa/harmonia/1"
                }))
                .unwrap(),
            ),
            metadata_url: "https://git.home.arpa/release".into(),
            target_commitish: RELEASE_SOURCE_SHA.into(),
        };
        let error =
            release_source_revision(&release, "harmonia", Some(&format!("http://{address}")))
                .unwrap_err();
        server.join().unwrap();
        assert_eq!(error, "fetch-artifact-release-flag-component-mismatch");
    }

    #[test]
    fn native_release_fixture_http_server_stages_binary_and_verifies_sidecar() {
        let outcome = native_release_fixture("liveness-marker").unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        assert_eq!(outcome.message, "fetch-artifact-installed");
    }

    #[test]
    fn native_release_fixture_http_server_rejects_embedded_identity() {
        let error = native_release_fixture("embedded-sha").unwrap_err();
        assert_eq!(error, "fetch-artifact-source-identity-missing");
    }

    #[test]
    fn authenticated_curl_captures_status_and_uses_forgejo_token_header() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4096];
            let length = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..length]);
            assert!(request.contains("Authorization: token test-token"));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let directory =
            std::env::temp_dir().join(format!("harmonia-fetch-auth-test-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let destination = directory.join("artifact");
        let stderr_path = directory.join("stderr");
        let result = curl_to_file(
            &format!("http://{address}/artifact"),
            &destination,
            &stderr_path,
            Some("test-token"),
        );
        server.join().unwrap();
        let _ = fs::remove_dir_all(&directory);
        assert_eq!(result.unwrap(), 200);
    }

    #[test]
    fn forgejo_credential_contract_registry_present_header_and_absent_anonymous() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;
        use std::thread;

        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let artifact = b"registry-artifact";
        let digest = crate::atoms::file_sha256(artifact);
        for (credential_contents, expected_header, trace) in [
            (Some("FORGEJO_TOKEN=test-token\n"), true, "present"),
            (None, false, "absent"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let digest = digest.clone();
            let server = thread::spawn(move || {
                for (path, body) in [
                    (
                        format!("/caduceus/{source_sha}/manifest.json"),
                        format!(
                            r#"{{"schema":"estate.artifact.manifest.v1","component":"caduceus","source_sha":"{source_sha}","target":"x86_64","sha256":"{digest}","built_at":"now","pipeline_url":"https://ci"}}"#
                        )
                        .into_bytes(),
                    ),
                    (format!("/caduceus/{source_sha}/artifact"), artifact.to_vec()),
                ] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = [0_u8; 4096];
                    let length = stream.read(&mut request).unwrap();
                    let request = String::from_utf8_lossy(&request[..length]);
                    assert!(request.starts_with(&format!("GET {path} ")));
                    assert_eq!(request.contains("Authorization: token test-token"), expected_header);
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    stream.write_all(&body).unwrap();
                }
            });
            let credential = tempfile::NamedTempFile::new().unwrap();
            if let Some(contents) = credential_contents {
                std::fs::write(credential.path(), contents).unwrap();
                let mut permissions = std::fs::metadata(credential.path()).unwrap().permissions();
                permissions.set_mode(0o600);
                std::fs::set_permissions(credential.path(), permissions).unwrap();
            }
            let missing = credential.path().with_extension("missing");
            let credential_path = if credential_contents.is_some() {
                credential.path()
            } else {
                missing.as_path()
            };
            let result = download_with_credential_path(
                "caduceus",
                &format!("http://{address}"),
                source_sha,
                "artifact",
                credential_path,
                &address.ip().to_string(),
            );
            server.join().unwrap();
            assert!(result.is_ok(), "registry fixture failed for {trace}");
            println!(
                "trace registry credential={trace} header={}",
                if expected_header { "present" } else { "absent" }
            );
        }
    }

    #[test]
    fn fetch_artifact_manifest_mismatch() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(pair) => break pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5))
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            let mut request = [0_u8; 2048];
            let length = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..length]);
            assert!(request.starts_with(
                "GET /caduceus/0123456789abcdef0123456789abcdef01234567/manifest.json"
            ));
            let body = format!(
                r#"{{"schema":"{}","component":"other","source_sha":"{}","target":"x86_64","sha256":"{}","built_at":"now","pipeline_url":"https://ci"}}"#,
                MANIFEST_SCHEMA,
                sha,
                "a".repeat(64)
            );
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
            thread::sleep(std::time::Duration::from_millis(100));
            assert!(
                listener.accept().is_err(),
                "artifact endpoint was contacted"
            );
        });
        let result = download("caduceus", &format!("http://{address}"), sha, "artifact");
        server.join().unwrap();
        assert_eq!(
            result.expect_err("manifest mismatch should reject before artifact fetch"),
            "fetch-artifact-manifest-component-mismatch"
        );
    }

    #[test]
    fn caduceus_build_environment_prefix_exports_source_and_build_sha() {
        let environment = build_environment_variables("caduceus", "source-sha", "environment-sha");
        assert_eq!(build_environment_prefix("caduceus"), "CADUCEUS_");
        assert_eq!(
            environment,
            vec![
                ("CADUCEUS_BUILD_SHA".into(), "source-sha".into()),
                ("CADUCEUS_SOURCE_SHA".into(), "source-sha".into()),
                ("CADUCEUS_BUILD_ENV_SHA".into(), "environment-sha".into()),
            ]
        );
    }

    #[test]
    fn coronatio_build_environment_prefix_exports_source_and_build_sha() {
        let environment = build_environment_variables("coronatio", "source-sha", "environment-sha");
        assert_eq!(build_environment_prefix("coronatio"), "CORONATIO_");
        assert_eq!(
            environment,
            vec![
                ("CORONATIO_BUILD_SHA".into(), "source-sha".into()),
                ("CORONATIO_SOURCE_SHA".into(), "source-sha".into()),
                ("CORONATIO_BUILD_ENV_SHA".into(), "environment-sha".into()),
            ]
        );
    }

    #[test]
    fn dashed_component_build_environment_prefix_replaces_separator() {
        let environment = build_environment_variables("foo-bar", "source-sha", "environment-sha");
        assert_eq!(build_environment_prefix("foo-bar"), "FOO_BAR_");
        assert_eq!(
            environment,
            vec![
                ("FOO_BAR_BUILD_SHA".into(), "source-sha".into()),
                ("FOO_BAR_SOURCE_SHA".into(), "source-sha".into()),
                ("FOO_BAR_BUILD_ENV_SHA".into(), "environment-sha".into()),
            ]
        );
    }

    #[test]
    fn build_environment_normalizes_only_trailing_crlf() {
        assert_eq!(trim_trailing_crlf(" \trustc -Vv\r\n"), " \trustc -Vv");
        assert_eq!(trim_trailing_crlf("\nrustc -Vv"), "\nrustc -Vv");
        assert_eq!(trim_trailing_crlf("rustc -Vv \t\r\n"), "rustc -Vv \t");
    }

    #[test]
    fn bare_auth_required_fixture_normalizes_with_fallback_url() {
        let url = "https://git.home.arpa/api/v1/refusing";
        assert_eq!(
            normalize_auth_required_error("fetch-artifact-auth-required", url),
            Some(format!("fetch-artifact-auth-required url={url}"))
        );
    }

    #[test]
    fn release_metadata_403_fixture_normalizes_with_fallback_url() {
        let url = "https://git.home.arpa/api/v1/refusing";
        assert_eq!(
            normalize_auth_required_error(
                "release-metadata-fetch-failed: curl: (22) The requested URL returned error: 403",
                url,
            ),
            Some(format!("fetch-artifact-auth-required url={url}"))
        );
    }
}
