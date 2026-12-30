//! Observation and bounded acquisition for Forgejo generic artifacts.
use crate::atoms::git_artifact::{ReleaseAssets, ReleaseRequest};
use crate::atoms::attest;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use super::{http, CaptureError};
use std::fs;
use std::path::{Path, PathBuf};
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
    let stage = FetchStage::create("harmonia-external-archive-")
        .map_err(|error| format!("external-release-archive-stage-failed: {error}"))?;
    let path = stage.0.join("archive");
    attest::scratch_write_new(&path, archive, 0o600)
        .map_err(|error| format!("external-release-archive-stage-failed: {error}"))?;
    let list = bounded_unzip(&["-Z1", path.to_str().ok_or("external-release-stage-path-invalid")?], 1024 * 1024)?;
    let list = std::str::from_utf8(&list).map_err(|_| "external-release-member-list-invalid")?;
    if list.lines().filter(|line| *line == member).count() != 1 {
        return Err("external-release-member-missing-or-duplicate".into());
    }
    let bytes = bounded_unzip(&["-p", path.to_str().ok_or("external-release-stage-path-invalid")?, member], MAX_ARCHIVE_MEMBER_BYTES)?;
    if bytes.is_empty() { return Err("external-release-member-empty".into()); }
    Ok(bytes)
}

pub(crate) fn safe_nested_member(member: &str) -> bool {
    !member.is_empty() && member.split('/').all(safe_archive_member)
}

/// GNU tar lists and streams a single regular member, never extracting paths.
/// Escaped listings plus the restricted member alphabet make duplicate and type
/// checks unambiguous even if the archive contains malicious filenames.
pub(crate) fn extract_pinned_tar(archive: &[u8], member: &str) -> Result<Vec<u8>, String> {
    if !safe_nested_member(member) { return Err("pinned-release-member-invalid".into()); }
    let stage = FetchStage::create("harmonia-pinned-archive-")
        .map_err(|error| format!("pinned-release-archive-stage-failed: {error}"))?;
    let path = stage.0.join("archive");
    attest::scratch_write_new(&path, archive, 0o600)
        .map_err(|error| format!("pinned-release-archive-stage-failed: {error}"))?;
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
}

fn archive_capture(program: &str, args: &[&str], env_remove: &[&str], limit: u64, prefix: &str) -> Result<Vec<u8>, String> {
    use crate::atoms::ask::BoundedBytesError;
    crate::atoms::ask::capture_bounded_bytes(program, args, env_remove, limit).map_err(|error| match error {
        BoundedBytesError::Spawn(error) => format!("{prefix}-unavailable: {error}"),
        BoundedBytesError::TimedOut => format!("{prefix}-timed-out"),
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
const ARTIFACT_MAX_BODY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const INSPECTION_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;
const INSPECTION_OVERSIZE_BLOCKER: &str = "release-inspection-fetch-oversize max_bytes=16777216";
const RELEASE_CURL_SECONDS: u64 = 120;
const REGISTRY_CURL_SECONDS: u64 = 30;

struct FetchStage(PathBuf);

impl FetchStage {
    fn create(prefix: &str) -> std::io::Result<Self> {
        let parent = http::trusted_temp_root()?;
        Self::create_in(&parent, prefix).map(Self)
    }

    fn create_in(parent: &Path, prefix: &str) -> std::io::Result<PathBuf> {
        use std::os::unix::fs::DirBuilderExt;
        // DirBuilder::create is exclusive with recursive off and sets privacy at creation.
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        for _ in 0..128 {
            let path = parent.join(format!("{prefix}{}", unique_temp_suffix()));
            match builder.create(&path) {
                Ok(()) => return Ok(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temporary name attempts exhausted"))
    }

    fn release(prefix: &str) -> Result<Self, String> {
        Self::create(prefix).map_err(|error| format!("release-cache-create-failed: {error}"))
    }
}

impl Drop for FetchStage {
    fn drop(&mut self) {
        let _ = attest::scratch_remove_tree(&self.0);
    }
}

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

fn memo_curl(url: &str, path: &Path, max_bytes: u64, credential: Option<&crate::atoms::forge_credential::Credential>, inspection_bounds: bool, own_forge: bool) -> Result<crate::CmdResult, String> {
    let memo_key = format!(
        "{}:{}:{url}",
        if own_forge { "own" } else { "pub" },
        if credential.is_some() { "auth" } else { "anon" },
    );
    memo_release_identity(&memo_key, path, || {
        let result = run_release_curl(url, &path.to_string_lossy(), max_bytes, credential, own_forge, true)?;
        let status = match (result.code, result.stdout.trim()) {
            (0, "200") => Some(200),
            (22, "404") => Some(404),
            _ => None,
        };
        Ok((result, status))
    }, |status, write_error| {
        let write_failed = write_error.is_some();
        let oversized = status == 200 && inspection_bounds
            && fs::metadata(path).is_ok_and(|metadata| metadata.len() > INSPECTION_MAX_BODY_BYTES);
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
    let credential = if kind == "forgejo-release" {
        crate::atoms::forge_credential::credential_for_url(&base_url)?
    } else { None };
    let stage = FetchStage::release("harmonia-external-release-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(), base_url: base_url.clone(), owner: owner.into(), repo: repo.into(),
        credential_scope_found: credential.is_some(), credential,
        credential_host: crate::atoms::forge_credential::url_host(&base_url),
        cache_dir: stage.0.clone(),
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
    let stage = FetchStage::release("harmonia-pinned-release-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(), base_url: base_url.clone(), owner: owner.into(), repo: repo.into(),
        credential_scope_found: credential.is_some(), credential,
        credential_host: crate::atoms::forge_credential::url_host(&base_url),
        cache_dir: stage.0.clone(),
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
    pub content_release: Option<ContentRelease>,
    tag: String,
    metadata: ReleaseMetadata,
    flag: Vec<u8>,
    sidecar_name: String,
    sidecar: Vec<u8>,
    releases: Option<Vec<PublishedRelease>>,
}

const CONTENT_ASSET: &str = "harmonia-content.tar.gz";
const CONTENT_SIDECAR: &str = "harmonia-content.tar.gz.sha256";

/// Companion URLs and digest from the same metadata/flag pair as the binary.
#[derive(Clone, Debug)]
pub(crate) struct ContentRelease {
    digest: Result<String, &'static str>,
    asset: Option<String>,
    sidecar: Option<String>,
    kind: String,
    base_url: String,
}

impl ContentRelease {
    fn from_metadata(request: &ReleaseRequest, metadata: &ReleaseMetadata, flag: &Value) -> Option<Self> {
        if !matches!(flag.get("component").and_then(Value::as_str), Some("harmonia" | "harmonia-monad")) {
            return None;
        }
        let digest = match flag.get("content_sha256") {
            None => Err("engine-content-digest-missing"),
            Some(Value::String(digest)) if digest.len() == 64 && digest.bytes().all(|byte|
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) => Ok(digest.clone()),
            Some(_) => Err("engine-content-digest-malformed"),
        };
        Some(Self {
            digest,
            asset: optional_release_asset_url(metadata, CONTENT_ASSET),
            sidecar: optional_release_asset_url(metadata, CONTENT_SIDECAR),
            kind: request.kind.clone(),
            base_url: request.base_url.clone(),
        })
    }

    pub(crate) fn download_verified(&self) -> Result<Vec<u8>, String> {
        let digest = self.digest.as_ref().map_err(|error| *error)?;
        let asset = self.asset.as_deref().ok_or("engine-content-asset-missing")?;
        let sidecar = self.sidecar.as_deref().ok_or("engine-content-sidecar-missing")?;
        let stage = FetchStage::release("harmonia-content-release-")?;
        let credential = if self.kind == "forgejo-release" {
            crate::atoms::forge_credential::credential_for_url(&self.base_url)?
        } else { None };
        let request = ReleaseRequest {
            own_forge: false,
            kind: self.kind.clone(),
            base_url: self.base_url.clone(),
            owner: String::new(),
            repo: String::new(),
            credential_host: crate::atoms::forge_credential::url_host(&self.base_url),
            credential_scope_found: credential.is_some(),
            credential,
            cache_dir: stage.0.clone(),
        };
        let sidecar = download_release_identity(&request, sidecar, CONTENT_SIDECAR, true)
            .map_err(|err| format!("engine-content-sidecar-fetch-failed: {err}"))?;
        if sidecar != format!("{digest}  {CONTENT_ASSET}\n").as_bytes() {
            return Err("engine-content-sidecar-mismatch".into());
        }
        let bytes = download_release_asset_with_role(&request, asset, CONTENT_ASSET, true, ReleaseBody::Content)
            .map_err(|err| format!("engine-content-asset-fetch-failed: {err}"))?;
        if &crate::atoms::file_sha256(&bytes) != digest {
            return Err("engine-content-digest-mismatch".into());
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ReleaseFlagCandidate {
    // Stamped member reads expose the pin selector here; metadata_url is the
    // actual Release locator and may use a different tag.
    pub tag_name: String,
    pub target_commitish: String,
    pub metadata_url: String,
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
    let path = r
        .cache_dir
        .join(format!(".metadata-{}", unique_temp_suffix()));
    let own_forge = r.checked_own_forge_for_url(&url)?;
    let result = memo_curl(&url, &path, INSPECTION_MAX_BODY_BYTES, r.credential_for_url(&url), true, own_forge)?;
    // Reserve absence for curl's HTTP error exit with an observed 404, as in
    // the memo. A transport or local write failure may also report HTTP status.
    if (result.code, result.stdout.trim()) == (22, "404") {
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
    download_release_asset_with_role(r, url, name, inspection_bounds, ReleaseBody::Artifact)
}

fn download_release_identity(
    r: &ReleaseRequest,
    url: &str,
    name: &str,
    inspection_bounds: bool,
) -> Result<Vec<u8>, String> {
    download_release_asset_with_role(r, url, name, inspection_bounds, ReleaseBody::Identity)
}

#[derive(Clone, Copy)]
enum ReleaseBody { Artifact, Content, Metadata, Identity }

fn download_release_asset_with_role(
    r: &ReleaseRequest,
    url: &str,
    name: &str,
    inspection_bounds: bool,
    role: ReleaseBody,
) -> Result<Vec<u8>, String> {
    let p = r.cache_dir.join(format!(".asset-{}", unique_temp_suffix()));
    let metadata = matches!(role, ReleaseBody::Metadata | ReleaseBody::Identity);
    let max_bytes = match role {
        ReleaseBody::Artifact => ARTIFACT_MAX_BODY_BYTES,
        ReleaseBody::Content => MAX_ARCHIVE_MEMBER_BYTES,
        _ => INSPECTION_MAX_BODY_BYTES,
    };
    let own_forge = r.checked_own_forge_for_url(url)?;
    let x = if matches!(role, ReleaseBody::Identity) && (name == "release.flag" || name.ends_with(".sha256")) {
        memo_curl(url, &p, max_bytes, r.credential_for_url(url), true, own_forge)?
    } else {
        run_release_curl(url, &p.to_string_lossy(), max_bytes, r.credential_for_url(url), own_forge, false)?
    };
    if inspection_bounds && metadata && x.code == 63 {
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
    attempted_target: &mut Option<String>,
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
    let stage = FetchStage::release("harmonia-pinned-member-release-flag-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: stage.0.clone(),
    };
    let mut lookup_url = None;
    let result = (|| {
        let Some((metadata, selected_tag)) =
            lookup_pinned_release_metadata(&request, pinned_source_sha, true, Some(&mut lookup_url))?
        else {
            return Ok(Vec::new());
        };
        if metadata.tag_name.as_deref() != Some(selected_tag.as_str()) {
            return Err(format!(
                "release-flag-selected-release-changed provider={provider} tag={selected_tag}"
            ));
        }
        let metadata_url = metadata.url.clone();
        let flag = if metadata.draft {
            Err(format!("release-flag-release-draft provider={provider} tag={selected_tag}"))
        } else if metadata.target_commitish != pinned_source_sha {
            Err(format!(
                "release-flag-target-commit-mismatch provider={provider} tag={selected_tag} url={metadata_url}"
            ))
        } else {
            match optional_release_asset_url(&metadata, "release.flag") {
                Some(url) => download_release_identity(&request, &url, "release.flag", true)
                    .and_then(|bytes| decode_release_flag(bytes, provider, &selected_tag))
                    .and_then(|flag| {
                        if flag.get("source_sha").and_then(Value::as_str) != Some(pinned_source_sha) {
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
                None => Err(format!("release-flag-asset-missing provider={provider} tag={selected_tag}")),
            }
        };
        Ok(vec![ReleaseFlagCandidate {
            tag_name: selected_tag,
            target_commitish: metadata.target_commitish,
            metadata_url,
            flag,
        }])
    })();
    if provider == "github" && lookup_url.is_some() {
        attempted_target.clone_from(&lookup_url);
    }
    result.map_err(|error| {
        if error.contains(" url=") {
            error
        } else {
            format!(
                "{} url={}",
                release_flag_refusal(provider, &error),
                lookup_url.unwrap_or_else(|| release_metadata_url_for_request(
                    &release_api(&request), &request.owner, &request.repo,
                    &if provider == "github" { pinned_github_release_tag() } else { format!("sha-{pinned_source_sha}") },
                ))
            )
        }
    })
}

/// Read only release.flag assets for one configured repository candidate.
/// GitHub uses its exact anonymous `/releases/tags/latest` resource; Forgejo is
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
    let stage = FetchStage::release("harmonia-member-release-flags-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: stage.0.clone(),
    };
    let result: Result<Vec<ReleaseFlagCandidate>, String> = (|| {
        if provider == "github" {
            let Some(metadata) = lookup_release_metadata_with_tag_mode(&request, "latest", true, true)? else {
                let metadata_url = release_metadata_url_for_request(
                    &release_api(&request),
                    &request.owner,
                    &request.repo,
                    "latest",
                );
                return Ok(vec![ReleaseFlagCandidate {
                    tag_name: "latest".into(),
                    target_commitish: String::new(),
                    metadata_url,
                    flag: Err(format!(
                        "release-flag-http-status-404 provider={provider}"
                    )),
                }]);
            };
            if metadata.tag_name.as_deref() != Some("latest") {
                return Err(format!("release-flag-selected-release-changed provider={provider} tag=latest"));
            }
            let tag = "latest".to_owned();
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
                flag: candidate_flag,
            });
        }
        Ok(candidates)
    })();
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
    let metadata = if let Some(seen) = observation { seen.metadata.clone() } else {
        let metadata = if request.kind == "github-release" && tag == "latest" {
            lookup_release_metadata_with_tag_mode(request, tag, true, true)?
        } else {
            lookup_release_metadata_inner(request, tag, true)?
        };
        let Some(metadata) = metadata else { return Ok(None); };
        metadata
    };
    if request.kind == "github-release" && tag == "latest"
        && metadata.tag_name.as_deref() != Some("latest")
    {
        return Err("fetch-artifact-pinned-release-tag-mismatch".into());
    }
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
    let content_release = serde_json::from_slice::<Value>(&release_flag).ok()
        .and_then(|flag| ContentRelease::from_metadata(request, metadata, &flag));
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
            content_release: content_release.clone(),
        });
    }
    Ok((releases, created_at))
}

fn release_metadata_url_for_request(api: &str, owner: &str, repo: &str, tag: &str) -> String {
    format!("{api}/repos/{owner}/{repo}/releases/tags/{tag}")
}

pub(crate) fn pinned_github_release_tag() -> String {
    // Select the body's SKU, not the profile axis of a particular binary asset.
    crate::device_profile::own_sold_profile()
        .filter(|profile| safe_release_segment(profile))
        .map_or_else(|| "latest".into(), |profile| format!("latest-{profile}"))
}

fn lookup_pinned_release_metadata(
    request: &ReleaseRequest,
    source_sha: &str,
    inspection_bounds: bool,
    mut attempted_target: Option<&mut Option<String>>,
) -> Result<Option<(ReleaseMetadata, String)>, String> {
    if request.kind != "github-release" {
        let tag = format!("sha-{source_sha}");
        return lookup_release_metadata_with_tag_mode(request, &tag, inspection_bounds, true)
            .map(|metadata| metadata.map(|metadata| (metadata, tag)));
    }

    let preferred = pinned_github_release_tag();
    let fallback = (preferred != "latest").then_some("latest");
    for tag in std::iter::once(preferred.as_str()).chain(fallback) {
        let url = release_metadata_url_for_request(
            &release_api(request), &request.owner, &request.repo, tag,
        );
        if let Some(target) = attempted_target.as_deref_mut() {
            *target = Some(url.clone());
        }
        // Only a confirmed HTTP 404 returns None and allows the next tag.
        if let Some(metadata) = lookup_release_metadata_with_tag_mode(request, tag, inspection_bounds, true)
            .map_err(|error| format!("{error} url={url}"))?
        {
            return Ok(Some((metadata, tag.to_owned())));
        }
    }
    Ok(None)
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
    url: &str,
    destination: &str,
    max_bytes: u64,
    credential: Option<&crate::atoms::forge_credential::Credential>,
    own_forge: bool,
    report_status: bool,
) -> Result<crate::CmdResult, String> {
    let mut request = http::Request::download(url, destination, max_bytes, RELEASE_CURL_SECONDS);
    let cert = std::env::var_os("CADUCEUS_CERT_DIR")
        .map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/var/lib/caduceus/certs"))
        .join("ca.pem");
    if own_forge {
        request.route = Some(http::Route {
            resolve: "git.home.arpa:443:127.0.0.1",
            no_proxy: "git.home.arpa",
            ca_cert: fs::File::open(&cert).is_ok().then_some(cert.as_path()),
        });
    }
    let token = credential.map(|credential| credential.token.as_str());
    let response = run_curl(request, token)?;
    Ok(crate::CmdResult {
        ok: response.ok,
        code: response.code,
        stdout: match response.status.filter(|_| report_status) {
            Some(status) => format!("{status:03}"),
            None => String::new(),
        },
        stderr: response.stderr,
    })
}

fn run_curl(request: http::Request<'_>, token: Option<&str>) -> Result<http::Response, String> {
    http::get(request, token).map_err(|error| match error {
        http::Error::Capture(CaptureError::Spawn(error)) => format!("release-curl-start-failed: {error}"),
        http::Error::Capture(CaptureError::Input(error)) => format!("release-token-delivery-failed: {error}"),
        http::Error::Capture(CaptureError::Timeout) => "release-curl-timed-out".into(),
        http::Error::InvalidToken => "release-token-delivery-failed: invalid credential".into(),
        http::Error::InsecureUrl => "fetch-artifact-url-must-be-https".into(),
        http::Error::Capture(error) => format!("release-curl-wait-failed: {error}"),
    })
}

pub(crate) const MANIFEST_SCHEMA: &str = "estate.artifact.manifest.v1";
pub(crate) const DEFAULT_FORGE_API_ROOT: &str = "https://git.home.arpa/api/v1";
pub(crate) const DEFAULT_PROFILE_SOURCE: &str = "/etc/appliance/profile.json";
pub(crate) const PROFILE_AXIS: &str = "profile";
pub(crate) const BUILD_TARGET: &str = "x86_64-unknown-linux-gnu";
const REGISTRY_MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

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
        // match identifies the release.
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
    /// Toolchain fingerprint recorded when the release artifact is built:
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
    pub content_release: Option<ContentRelease>,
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
    token: Option<&str>,
    max_bytes: u64,
) -> Result<u16, String> {
    let path = destination.to_str().ok_or("fetch-artifact-path-invalid")?;
    let request = http::Request::download(url, path, max_bytes, REGISTRY_CURL_SECONDS);
    let output = http::get(request, token).map_err(|error| match error {
        http::Error::Capture(CaptureError::Input(error)) => format!("fetch-artifact-auth-config-failed: {error}"),
        http::Error::Capture(CaptureError::Timeout) => "fetch-artifact-registry-timed-out".into(),
        http::Error::InvalidToken => "fetch-artifact-auth-config-failed: invalid credential".into(),
        http::Error::InsecureUrl => "fetch-artifact-url-must-be-https".into(),
        http::Error::Capture(error) => format!("fetch-artifact-registry-unreachable: {error}"),
    })?;
    let status = output.status.unwrap_or(0);
    if token.is_none() && (status == 401 || status == 403) {
        return Err(format!("fetch-artifact-auth-required url={url}"));
    }
    if !(200..300).contains(&status) || !output.ok {
        return if output.stderr.is_empty() {
            Err(format!("fetch-artifact-registry-refused-{status}"))
        } else {
            Err(format!("fetch-artifact-registry-refused-{status}: {}", output.stderr))
        };
    }
    if fs::metadata(destination).is_ok_and(|metadata| metadata.len() > max_bytes) {
        return Err("fetch-artifact-download-too-large".into());
    }
    Ok(status)
}

fn curl_with_resolved_credential(
    url: &str,
    destination: &Path,
    credential_path: &Path,
    estate_host: &str,
    max_bytes: u64,
) -> Result<u16, String> {
    // Resolve the configured credential only for the designated forge host.
    let credential =
        match crate::atoms::forge_credential::resolve_for_url_at(url, credential_path, estate_host)
        {
            crate::atoms::forge_credential::Outcome::Present { token, .. } => Some(token),
            crate::atoms::forge_credential::Outcome::Absent => None,
            crate::atoms::forge_credential::Outcome::Err(reason) => return Err(reason),
        };
    curl_to_file(url, destination, credential.as_deref(), max_bytes)
        .map_err(|error| normalize_auth_required_error(&error, url).unwrap_or(error))
}

pub(crate) fn credential_state_for_url(url: &str) -> Result<&'static str, String> {
    credential_state_for_url_with_route(url, false)
}

pub(crate) fn credential_state_for_url_with_route(url: &str, own_forge: bool) -> Result<&'static str, String> {
    match crate::atoms::forge_credential::resolve_for_url_with_route(url, own_forge) {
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
    let stage = FetchStage::create("harmonia-fetch-")
        .map_err(|error| format!("fetch-artifact-temp-create-failed: {error}"))?;
    let manifest_path = stage.0.join("manifest.json");
    let artifact_path = stage.0.join("artifact");
    curl_with_resolved_credential(
        &artifact_url(registry_base, component, source_sha, "manifest.json"),
        &manifest_path, credential_path, estate_host, INSPECTION_MAX_BODY_BYTES,
    )?;
    let manifest: Manifest = serde_json::from_slice(
        &fs::read(&manifest_path)
            .map_err(|e| format!("fetch-artifact-manifest-read-failed: {e}"))?,
    )
    .map_err(|e| format!("fetch-artifact-manifest-malformed: {e}"))?;
    validate_manifest(&manifest, component, source_sha)?;
    curl_with_resolved_credential(
        &artifact_url(registry_base, component, source_sha, artifact_name),
        &artifact_path, credential_path, estate_host, REGISTRY_MAX_BODY_BYTES,
    )?;
    let bytes = fs::read(&artifact_path)
        .map_err(|e| format!("fetch-artifact-download-read-failed: {e}"))?;
    Ok(Download { manifest, bytes, identity: "liveness-marker".into(), content_release: None })
}
fn release_source_revision(
    release: &ReleaseAssets,
    component: &str,
) -> Result<(String, Option<Value>), String> {
    let Some(flag_bytes) = release.release_flag.as_deref() else {
        return Err("fetch-artifact-release-flag-missing".into());
    };
    let (source_sha, version) = release_flag_source_revision(flag_bytes, component)?;
    if release.target_commitish != source_sha {
        return Err("fetch-artifact-release-commit-mismatch".into());
    }
    Ok((source_sha, version))
}

fn release_flag_source_revision(
    flag_bytes: &[u8],
    component: &str,
) -> Result<(String, Option<Value>), String> {
    let flag: Value = serde_json::from_slice(flag_bytes)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    let seat = crate::atoms::ask::mint_seats::at_start()
        .release_flag
        .as_ref()
        .map_err(Clone::clone)?;
    seat.validate(&flag)?;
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
        let bytes = download_release_asset_with_role(request, &url, "branch-history", true, ReleaseBody::Metadata)?;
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
    asset: &str, flag_component: &str, candidate_url: Option<&str>,
) -> Result<ReleaseInspection, String> {
    let tag = metadata.tag_name.as_deref().filter(|tag| safe_release_segment(tag))
        .ok_or("xenia-release-tag-invalid")?;
    if metadata.draft || optional_release_asset_url(metadata, asset).is_none() {
        return Err("xenia-release-unavailable".into());
    }
    let url = optional_release_asset_url(metadata, "release.flag").ok_or("xenia-release-unverified")?;
    let flag_bytes = download_release_identity(request, &url, "release.flag", true)?;
    let (resolved_revision, version) = release_flag_source_revision(&flag_bytes, flag_component)?;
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
    asset: &str, _sidecar: &str, candidates: &[String],
) -> Result<Option<ReleaseInspection>, String> {
    let (owner, repo) = release_repo.split_once('/').ok_or("fetch-artifact-release-repo-invalid")?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') { return Err("fetch-artifact-release-repo-invalid".into()); }
    let own_forge = !owner.eq_ignore_ascii_case("HOMESERVERSLTD");
    let credential = crate::atoms::forge_credential::credential_for_url_with_route(api_root, own_forge)?;
    let stage = FetchStage::release("harmonia-xenia-release-")?;
    let request = ReleaseRequest { own_forge, kind: "forgejo-release".into(), base_url: api_root.into(),
        owner: owner.into(), repo: repo.into(), credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found: credential.is_some(), credential,
        cache_dir: stage.0.clone() };
    let result = (|| {
        if candidates.is_empty() {
            let Some(metadata) = xenia_release_metadata(&request, reference)? else { return Ok(None); };
            return inspect_xenia_metadata(&request, &metadata, reference, asset, repo, None).map(Some);
        }
        if !validate_source_sha(reference) && (reference.is_empty() || reference.starts_with('/') || reference.contains("..")
            || !reference.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))) {
            return Err("xenia-release-ref-invalid".into());
        }
        let mut candidate_requests = Vec::new();
        for url in candidates {
            let (_, candidate_owner, candidate_repo) = external_release_candidate_shape("github-release", url, asset)?;
            candidate_requests.push((url, ReleaseRequest { own_forge: false,
                kind: "github-release".into(), base_url: "https://api.github.com".into(),
                owner: candidate_owner.into(), repo: candidate_repo.into(), credential: None,
                credential_host: None, credential_scope_found: false,
                cache_dir: FetchStage::create_in(&request.cache_dir, "candidate-")
                    .map_err(|error| format!("release-cache-create-failed: {error}"))?,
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
                let bytes = download_release_asset_with_role(&request, &url, "branch-history", true, ReleaseBody::Metadata)?;
                let values: Vec<Value> = serde_json::from_slice(&bytes).map_err(|_| "xenia-release-branch-history-invalid")?;
                if values.len() > RELEASE_LIST_PAGE_SIZE { return Err("xenia-release-branch-history-invalid".into()); }
                values.iter().map(|value| value.get("sha").and_then(Value::as_str)
                    .filter(|sha| validate_source_sha(sha)).map(|sha| sha.to_ascii_lowercase())
                    .ok_or_else(|| "xenia-release-branch-history-invalid".to_string())).collect::<Result<Vec<_>, _>>()?
            };
            for sha in &commits {
                if let Some(metadata) = xenia_release_metadata(&request, sha)? {
                    return inspect_xenia_metadata(&request, &metadata, sha, asset, repo, None).map(Some);
                }
                for (url, candidate, cached) in &mut candidate_requests {
                    if cached.is_none() {
                        *cached = Some(lookup_release_metadata_with_tag_mode(candidate, "latest", true, true)?);
                    }
                    if let Some(metadata) = cached.as_ref().and_then(Option::as_ref) {
                        if metadata.target_commitish.eq_ignore_ascii_case(sha) {
                            return inspect_xenia_metadata(candidate, metadata, sha, asset, repo, Some(url)).map(Some);
                        }
                    }
                }
            }
            if validate_source_sha(reference) || commits.len() < RELEASE_LIST_PAGE_SIZE { return Ok(None); }
            if page == RELEASE_LIST_MAX_PAGES { return Err("xenia-release-branch-history-limit".into()); }
            page += 1;
        }
    })();
    result
}

pub(crate) fn download_xenia_release(
    component: &str, release_repo: &str, tag: &str, api_root: &str, asset: &str,
    expected_sha: &str, expected_digest: &str, identity: &str, candidate_url: Option<&str>,
) -> Result<Download, String> {
    let (owner, repo) = release_repo.split_once('/').ok_or("fetch-artifact-release-repo-invalid")?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') { return Err("fetch-artifact-release-repo-invalid".into()); }
    let own_forge = candidate_url.is_none() && !owner.eq_ignore_ascii_case("HOMESERVERSLTD");
    let (kind, base, selected_owner, selected_repo, credential) = if let Some(url) = candidate_url {
        let (_, owner, repo) = external_release_candidate_shape("github-release", url, asset)?;
        ("github-release", "https://api.github.com", owner, repo, None)
    } else {
        ("forgejo-release", api_root, owner, repo, crate::atoms::forge_credential::credential_for_url_with_route(api_root, own_forge)?)
    };
    let stage = FetchStage::release("harmonia-xenia-release-")?;
    let request = ReleaseRequest { own_forge, kind: kind.into(), base_url: base.into(),
        owner: selected_owner.into(), repo: selected_repo.into(), credential_host: crate::atoms::forge_credential::url_host(base),
        credential_scope_found: credential.is_some(), credential,
        cache_dir: stage.0.clone() };
    let result = (|| {
        let metadata = lookup_release_metadata_with_tag_mode(&request, tag, true, candidate_url.is_some())?.ok_or("xenia-release-unavailable")?;
        if metadata.tag_name.as_deref() != Some(tag) { return Err("xenia-release-tag-changed".into()); }
        let inspected = inspect_xenia_metadata(&request, &metadata, expected_sha, asset, repo, candidate_url)?;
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
            env_sha: None, rustc_version: None }, bytes, identity: identity.into(), content_release: None })
    })();
    result
}


const CADUCEUS_RELEASE_PROFILES: [&str; 5] = ["homeserver", "homeconsole", "hometv", "homesi", "specula"];

fn fetch_exact_pinned_asset_set(
    request: &ReleaseRequest,
    source_sha: &str,
    asset_set: &[(String, String)],
    observation: Option<&ReleaseObservation>,
    attempted_target: Option<&mut Option<String>>,
) -> Result<Option<(Vec<ReleaseAssets>, Option<String>)>, String> {
    let github = request.kind == "github-release";
    let safe_tag = github || safe_release_segment(&format!("sha-{source_sha}"));
    if asset_set.is_empty()
        || !matches!(request.kind.as_str(), "forgejo-release" | "github-release")
        || !safe_tag
    {
        return Err("release-declaration-incomplete".into());
    }
    let observation = observation.filter(|seen| seen.source_sha == source_sha);
    let metadata_and_tag = if let Some(seen) = observation.filter(|_| !github) {
        Some((seen.metadata.clone(), seen.tag.clone()))
    } else {
        lookup_pinned_release_metadata(request, source_sha, true, attempted_target)?
    };
    let Some((metadata, tag)) = metadata_and_tag else {
        return Ok(None);
    };
    let observation = observation.filter(|seen| {
        seen.tag == tag && (!github || seen.metadata.url == metadata.url)
    });
    if metadata.tag_name.as_deref() != Some(tag.as_str()) {
        return Err("fetch-artifact-pinned-release-tag-mismatch".into());
    }
    if metadata.draft {
        return Err("fetch-artifact-release-draft".into());
    }
    if metadata.target_commitish != source_sha {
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
    let flag_value: Value = serde_json::from_slice(&flag)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    if flag_value.get("source_sha").and_then(Value::as_str) != Some(source_sha) {
        return Err("fetch-artifact-release-source-mismatch".into());
    }
    let mut assets = Vec::with_capacity(asset_set.len());
    for (asset_name, sidecar_name) in asset_set {
        if !safe_asset_name(asset_name) || !safe_asset_name(sidecar_name) {
            return Err("release-declaration-incomplete".into());
        }
        let artifact_url = release_asset_url(&metadata, &tag, asset_name)?;
        let sidecar_url = release_asset_url(&metadata, &tag, sidecar_name)?;
        assets.push(ReleaseAssets {
            artifact: download_release_asset(request, &artifact_url, asset_name, true)?,
            sidecar: if let Some(seen) = observation.filter(|seen| seen.sidecar_name == *sidecar_name) {
                seen.sidecar.clone()
            } else { download_release_identity(request, &sidecar_url, sidecar_name, true)? },
            release_flag: Some(flag.clone()),
            metadata_url: metadata.url.clone(),
            target_commitish: metadata.target_commitish.clone(),
            content_release: ContentRelease::from_metadata(request, &metadata, &flag_value),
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
    let flag: Value = serde_json::from_slice(flag_bytes)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    if flag.get("sha256").and_then(Value::as_str).is_none() {
        return Err("fetch-artifact-release-flag-digest-mismatch".into());
    }
    let (flag_sha, _) = release_flag_source_revision(flag_bytes, component)?;
    if flag_sha != source_sha
        || releases.iter().any(|release| {
            release.target_commitish != source_sha
                || release.release_flag.as_deref() != Some(flag_bytes)
        })
    {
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
    let expected_flag_digest =
        module_release_flag_digest(component, asset_set, &digests, selected_index)?;
    if flag.get("sha256").and_then(Value::as_str) != Some(expected_flag_digest.as_str()) {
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
        content_release: releases[selected_index].content_release.clone(),
    };
    Ok((download, flag))
}

pub(crate) fn download_pinned_engine_release_for_provider(
    provider: &str,
    component: &str,
    release_repo: &str,
    api_root: &str,
    source_sha: &str,
    observation: Option<&ReleaseObservation>,
    attempted_target: Option<&mut Option<String>>,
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
    let stage = FetchStage::release("harmonia-pinned-engine-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found: credential.is_some(),
        credential,
        cache_dir: stage.0.clone(),
    };
    let asset_set = vec![("harmonia-x86_64".to_owned(), "harmonia-x86_64.sha256".to_owned())];
    let result = (|| {
        let Some((assets, created_at)) =
            fetch_exact_pinned_asset_set(&request, source_sha, &asset_set, observation, attempted_target)?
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
            true,
            "engine-release",
        )?;
        Ok(Some(download))
    })();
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
    let stage = FetchStage::release("harmonia-module-observe-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: format!("{provider}-release"), base_url: api_root.into(), owner: owner.into(), repo: repo.into(),
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found: credential.is_some(), credential,
        cache_dir: stage.0.clone(),
    };
    let result = (|| {
        let asset_set = module_release_asset_set(component, asset_name, sidecar_name, profile);
        let mut observed_releases = None;
        let (metadata, selected_tag) = if let Some(sha) = pin {
            let Some((metadata, tag)) = lookup_pinned_release_metadata(&request, sha, true, None)? else {
                return Ok(None);
            };
            if metadata.tag_name.as_deref() != Some(tag.as_str()) {
                return Err("release-tag-mismatch".into());
            }
            (metadata, tag)
        } else if provider == "github" {
            let Some(metadata) = lookup_release_metadata_with_tag_mode(&request, "latest", true, true)? else {
                return Ok(None);
            };
            if metadata.tag_name.as_deref() != Some("latest") {
                return Err("release-tag-mismatch".into());
            }
            (metadata, "latest".to_owned())
        } else {
            let mut releases = lookup_published_releases(&request)?;
            releases.sort_by(|a, b| b.created_at_order.cmp(&a.created_at_order).then_with(|| b.id.cmp(&a.id)));
            let Some(candidate) = releases.iter().find(|candidate| {
                !candidate.draft && source_sha_from_release_tag(&candidate.tag_name).is_some()
                    && candidate.has_asset("release.flag")
                    && asset_set.iter().all(|(asset, sidecar)| candidate.has_asset(asset) && candidate.has_asset(sidecar))
            }) else { return Ok(None); };
            let Some(metadata) = lookup_release_metadata_inner(&request, &candidate.tag_name, true)? else { return Ok(None); };
            let tag = candidate.tag_name.clone();
            observed_releases = Some(releases);
            (metadata, tag)
        };
        if metadata.draft || asset_set.iter().any(|(asset, sidecar)|
            optional_release_asset_url(&metadata, asset).is_none() || optional_release_asset_url(&metadata, sidecar).is_none()) {
            return Err("release-assets-incomplete".into());
        }
        let tag = selected_tag.as_str();
        if metadata.tag_name.as_deref() != Some(tag) {
            return Err("release-tag-mismatch".into());
        }
        let flag_url = release_asset_url(&metadata, tag, "release.flag")?;
        let flag = download_release_identity(&request, &flag_url, "release.flag", true)?;
        let (source_sha, _) = release_flag_source_revision(&flag, component)?;
        if pin.is_some_and(|sha| sha != source_sha) || metadata.target_commitish != source_sha
            || (provider == "forgejo" && pin.is_none() && source_sha_from_release_tag(tag) != Some(source_sha.as_str())) {
            return Err("release-source-mismatch".into());
        }
        let flag_value: Value = serde_json::from_slice(&flag).map_err(|_| "release-flag-malformed")?;
        let flag_digest = flag_value.get("sha256").and_then(Value::as_str)
            .filter(|value| is_hex(value, 64))
            .ok_or("release-flag-sidecar-mismatch")?;
        if !flag_value.get("pipeline_url").and_then(Value::as_str).is_some_and(|v| !v.trim().is_empty())
            || flag_value.get("env_sha").is_some_and(|v| !v.is_null() && !v.as_str().is_some_and(|s| is_hex(s, 64)))
            || (matches!(component, "harmonia" | "harmonia-monad")
                && !flag_value.get("env_sha").and_then(Value::as_str).is_some_and(|s| is_hex(s, 64))) {
            return Err("release-flag-invalid".into());
        }
        let url = release_asset_url(&metadata, tag, sidecar_name)?;
        let sidecar = download_release_identity(&request, &url, sidecar_name, true)?;
        let text = std::str::from_utf8(&sidecar).map_err(|_| "release-flag-sidecar-mismatch")?;
        let (digest, name) = text.strip_suffix('\n').and_then(|line| line.split_once("  "))
            .ok_or("release-flag-sidecar-mismatch")?;
        if !is_hex(digest, 64)
            || name != asset_name
            || text != format!("{digest}  {asset_name}\n")
            || (component != "caduceus" && flag_digest != digest)
        {
            return Err("release-flag-sidecar-mismatch".into());
        }
        let digest = digest.to_owned();
        let tag = tag.to_owned();
        let content_release = ContentRelease::from_metadata(&request, &metadata, &flag_value);
        Ok(Some(ReleaseObservation { source_sha, digest, content_release, tag, metadata, flag,
            sidecar_name: sidecar_name.to_owned(), sidecar, releases: observed_releases }))
    })();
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
    let stage = FetchStage::release("harmonia-module-release-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: "forgejo-release".into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: stage.0.clone(),
    };
    let result = (|| {
        if let Some(source_sha) = pinned_release_sha {
            let Some((assets, created_at)) =
                fetch_exact_pinned_asset_set(&request, source_sha, &asset_set, observation, None)?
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
        for candidate in releases {
            if candidate.draft
                || !candidate.has_asset("release.flag")
                || asset_set.iter().any(|(asset, sidecar)| {
                    !candidate.has_asset(asset) || !candidate.has_asset(sidecar)
                })
            {
                continue;
            }
            let Some(expected_source_sha) = source_sha_from_release_tag(&candidate.tag_name) else {
                continue;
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
            ) {
                Ok(download) => return Ok(Some(download)),
                Err(error) if module_release_candidate_refusal(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    })();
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
    observation: Option<&ReleaseObservation>,
    attempted_target: Option<&mut Option<String>>,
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
    let stage = FetchStage::release("harmonia-github-module-release-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: "github-release".into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential: None,
        credential_host: None,
        credential_scope_found: false,
        cache_dir: stage.0.clone(),
    };
    let result = (|| {
        if let Some(source_sha) = pinned_release_sha {
            let Some((assets, created_at)) =
                fetch_exact_pinned_asset_set(&request, source_sha, &asset_set, observation, attempted_target)?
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
            None,
            Some(&created_at),
            profile,
        )
        .map(Some)
    })();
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
    let flag: Value = serde_json::from_slice(flag_bytes)
        .map_err(|_| "fetch-artifact-release-flag-malformed".to_string())?;
    if flag.get("sha256").and_then(Value::as_str).is_none() {
        return Err("fetch-artifact-release-flag-digest-mismatch".into());
    }
    let (source_sha, _) = release_source_revision(selected, component)?;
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
    if flag.get("sha256").and_then(Value::as_str) != Some(expected_flag_digest.as_str()) {
        return Err("fetch-artifact-release-flag-digest-mismatch".into());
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
        content_release: selected.content_release.clone(),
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
/// GitHub uses the exact rolling tag resource; Forgejo uses the selected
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
    pinned_source_sha: Option<&str>,
    attempted_target: &mut Option<String>,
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
    let stage = FetchStage::release("harmonia-member-release-binary-")?;
    let request = ReleaseRequest { own_forge: false,
        kind: kind.into(),
        base_url: api_root.into(),
        owner: owner.into(),
        repo: repo.into(),
        credential,
        credential_host: crate::atoms::forge_credential::url_host(api_root),
        credential_scope_found,
        cache_dir: stage.0.clone(),
    };
    let mut lookup_url = None;
    let result = (|| {
        let expected_source_sha = expected_flag
            .get("source_sha")
            .and_then(Value::as_str)
            .filter(|source_sha| validate_source_sha(source_sha))
            .ok_or_else(|| "release-flag-source-sha-invalid".to_string())?;
        let stamped_exact_pin = crate::atoms::ask::collective_stamp::target_sha(component)
            .as_deref()
            == Some(expected_source_sha);
        let github_pin = pinned_source_sha.filter(|_| provider == "github");
        if github_pin.is_some_and(|pin| pin != expected_source_sha) {
            return Err("fetch-artifact-pinned-release-source-mismatch".into());
        }
        if github_pin.is_some()
            || (stamped_exact_pin
                && (expected_tag == format!("sha-{expected_source_sha}")
                    || (provider == "github" && expected_tag == "latest"))) {
            let sidecar_name = format!("{asset_name}.sha256");
            let asset_set = module_release_asset_set(component, asset_name, &sidecar_name, None);
            let Some((assets, created_at)) =
                fetch_exact_pinned_asset_set(&request, expected_source_sha, &asset_set, None, Some(&mut lookup_url))?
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
        let metadata = if provider == "github" {
            lookup_release_metadata_with_tag_mode(&request, metadata_tag, true, true)?
        } else {
            lookup_release_metadata_single(&request, metadata_tag, true)?
        };
        let Some(metadata) = metadata else {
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
    if provider == "github" && lookup_url.is_some() {
        attempted_target.clone_from(&lookup_url);
    }
    result.map_err(|error| {
        let target_url = if let Some(url) = lookup_url.filter(|_| provider == "github") {
            url
        } else if provider == "github" {
            format!(
                "{}/repos/{owner}/{repo}/releases/tags/latest",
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

pub(crate) fn download_latest_engine_release(
    component: &str,
    release_repo: &str,
    api_root: &str,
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
        observation,
        None,
    )
}

#[derive(Debug, Clone)]
struct PublishedRelease {
    id: u64,
    created_at: String,
    created_at_order: (i64, i64, String),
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
    let mut releases = Vec::new();
    for page in 1..=RELEASE_LIST_MAX_PAGES {
        let page_url = format!("{url}?limit={RELEASE_LIST_PAGE_SIZE}&page={page}");
        let path = request
            .cache_dir
            .join(format!(".release-list-{}", unique_temp_suffix()));
        let own_forge = request.checked_own_forge_for_url(&page_url)?;
        let response = memo_curl(&page_url, &path, INSPECTION_MAX_BODY_BYTES, request.credential_for_url(&page_url), true, own_forge)?;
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
            let (utc_minutes, second, fraction) = crate::atoms::ask::rfc3339::order_key(created_at)
                .ok_or("release-list-created-at-invalid")?;
            let created_at_order = (utc_minutes, second, fraction.to_owned());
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
