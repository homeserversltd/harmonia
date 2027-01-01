//! Release and source observations for the trace-free update check.
use crate::atoms::ask::{http, rfc3339};
use crate::atoms::forge_credential::{resolve_for_url_with_route, Outcome};
use crate::tools::ladder::{LadderManifest, ValidatedStep};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

#[derive(Clone, Copy)]
enum ReleaseProvider {
    Forgejo { own_forge: bool },
    GitHub,
}

fn allowed_url(url: &str, provider: ReleaseProvider) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false; };
    let Some((host, _)) = rest.split_once('/') else { return false; };
    if url.bytes().any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace() || byte == b'\\') {
        return false;
    }
    match provider {
        ReleaseProvider::Forgejo { .. } => host == "git.home.arpa",
        ReleaseProvider::GitHub => matches!(host, "api.github.com" | "github.com" | "objects.githubusercontent.com" | "release-assets.githubusercontent.com"),
    }
}

fn get(url: &str, limit: usize, provider: ReleaseProvider) -> Result<Vec<u8>, String> {
    get_optional(url, limit, provider)?.ok_or_else(|| "update-check-release-unreachable".into())
}

fn get_optional(url: &str, limit: usize, provider: ReleaseProvider) -> Result<Option<Vec<u8>>, String> {
    if !allowed_url(url, provider) {
        return Err("update-check-release-url-invalid".into());
    }
    let mut request = http::Request::read(url, limit);
    let cert = http::own_forge_ca_path();
    let token = if let ReleaseProvider::Forgejo { own_forge } = provider {
        request.follow_redirects = false;
        if own_forge { request.route = Some(http::Route::own_forge(&cert)); }
        match resolve_for_url_with_route(url, own_forge) {
            Outcome::Present { token, .. } => Some(token),
            Outcome::Absent => None,
            Outcome::Err(_) => return Err("update-check-release-credential-unavailable".into()),
        }
    } else { None };
    let response = http::get(request, token.as_deref()).map_err(|error| match error {
        http::Error::InvalidToken => "update-check-release-credential-invalid",
        http::Error::InsecureUrl => "update-check-release-url-invalid",
        http::Error::Capture(_) => "update-check-release-unreachable",
    })?;
    if let Some(limited) = response.rate_limited { return Err(limited.signal(url)); }
    if response.ok && response.status == Some(404) {
        return Ok(None);
    }
    if response.code == 63 || response.body_truncated {
        return Err("update-check-release-output-unavailable".into());
    }
    if !response.ok || !response.status.is_some_and(|status| (200..300).contains(&status)) {
        return Err("update-check-release-unreachable".into());
    }
    Ok(Some(response.body))
}

fn repository<'a>(kind: &str, locator: &'a str) -> Option<(ReleaseProvider, &'a str, &'a str)> {
    if kind != "git" { return None; }
    let (forgejo, path) = if let Some(path) = locator.strip_prefix("https://git.home.arpa/") {
        (true, path)
    } else if let Some(path) = locator.strip_prefix("https://github.com/") {
        (false, path)
    } else {
        return None;
    };
    let (owner, repo) = path.split_once('/')?;
    // Follow the release reader's own-forge convention: household namespaces
    // address the local forge; the upstream estate organisation does not.
    let provider = if forgejo {
        ReleaseProvider::Forgejo { own_forge: !owner.eq_ignore_ascii_case("HOMESERVERSLTD") }
    } else { ReleaseProvider::GitHub };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let valid = |part: &str| !part.is_empty() && part != "." && part != ".."
        && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    (valid(owner) && valid(repo)).then_some((provider, owner, repo))
}

type Flag = (String, String, String);

fn collect_release_flags(
    release: &Value,
    provider: ReleaseProvider,
    component: &str,
    seat: &crate::atoms::ask::mint_seats::Seat,
    flags: &mut Vec<Flag>,
) -> Result<(), String> {
    if release.get("draft").and_then(Value::as_bool) == Some(true) { return Ok(()); }
    let Some(target_sha) = release.get("target_commitish").and_then(Value::as_str).filter(|s| valid_hex(s, 40)) else { return Ok(()); };
    let Some(assets) = release.get("assets").and_then(Value::as_array) else { return Ok(()); };
    for asset in assets.iter().filter(|asset| asset.get("name").and_then(Value::as_str) == Some("release.flag")) {
        let url = asset.get("browser_download_url").and_then(Value::as_str).ok_or("update-check-release-flag-invalid")?;
        let bytes = get(url, 65536, provider)?;
        let Ok(flag) = serde_json::from_slice::<Value>(&bytes) else { continue; };
        if crate::atoms::ask::member_flag::validate(&flag, target_sha, component, seat).is_err() { continue; }
        let Some(digest) = flag.get("sha256").and_then(Value::as_str).filter(|s| valid_hex(s, 64)) else { continue; };
        let Some(time) = flag.get("flagged_at").and_then(Value::as_str).filter(|s| rfc3339::order_key(s).is_some()) else { continue; };
        flags.push((time.to_owned(), target_sha.to_owned(), digest.to_owned()));
    }
    Ok(())
}

fn candidate_flags(
    provider: ReleaseProvider,
    owner: &str,
    repo: &str,
    component: &str,
    seat: &crate::atoms::ask::mint_seats::Seat,
    sold_pin_profile: Option<&str>,
) -> Result<Vec<Flag>, String> {
    let mut flags = Vec::new();
    match provider {
        ReleaseProvider::Forgejo { .. } => {
            let mut complete = false;
            for page in 1..=5 {
                let url = format!("https://git.home.arpa/api/v1/repos/{owner}/{repo}/releases?limit=50&page={page}");
                let rows: Vec<Value> = serde_json::from_slice(&get(&url, 4 * 1024 * 1024, provider)?).map_err(|_| "update-check-release-list-invalid")?;
                let count = rows.len();
                if count > 50 { return Err("update-check-release-list-invalid".into()); }
                for release in &rows { collect_release_flags(release, provider, component, seat, &mut flags)?; }
                if count < 50 { complete = true; break; }
            }
            if !complete { return Err("update-check-release-list-incomplete".into()); }
        }
        ReleaseProvider::GitHub => {
            let url = format!("https://api.github.com/repos/{owner}/{repo}/releases/tags/latest");
            let sku_release = if let Some(profile) = sold_pin_profile {
                get_optional(&format!("{url}-{profile}"), 4 * 1024 * 1024, provider)?
            } else {
                None
            };
            let bytes = match sku_release {
                Some(bytes) => bytes,
                None => get(&url, 4 * 1024 * 1024, provider)?,
            };
            let release: Value = serde_json::from_slice(&bytes).map_err(|_| "update-check-release-list-invalid")?;
            collect_release_flags(&release, provider, component, seat, &mut flags)?;
        }
    }
    flags.sort_by(|a, b| rfc3339::order_key(&b.0).cmp(&rfc3339::order_key(&a.0)));
    Ok(flags)
}

fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn keyman_source_sha(installed_path: &str) -> Option<String> {
    use crate::atoms::r#do::run_command::{capture_command, CaptureBound};
    use std::process::Command;
    use std::time::Duration;

    // Resolve relative paths against the same cwd as File::open, never PATH.
    let path = std::path::absolute(installed_path).ok()?;
    let mut command = Command::new(path);
    command.arg("version").env_clear();
    let output = capture_command(
        &mut command, None, Duration::from_secs(2),
        CaptureBound::Strict(4096), CaptureBound::Prefix(0),
    );
    if !output.status.ok()?.success() { return None; }
    let version: Value = serde_json::from_slice(&output.stdout).ok()?;
    let sha = version.get("source_sha")?.as_str()?;
    (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then(|| sha.to_owned())
}

pub(crate) fn binary(step: &ValidatedStep, surface: &str, releases_newer: &mut Vec<Value>) -> Result<bool, String> {
    let component = step.args.get("component").and_then(Value::as_str).filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')).ok_or("update-check-release-component-invalid")?;
    let target = step.args.get("installed_binary").or_else(|| step.args.get("path"))
        .and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("update-check-release-target-missing")?;
    let mut file = std::fs::File::open(target).map_err(|_| "update-check-release-target-unavailable")?;
    if !file.metadata().map_err(|_| "update-check-release-target-unavailable")?.is_file() { return Err("update-check-release-target-unavailable".into()); }
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop { let n = file.read(&mut buffer).map_err(|_| "update-check-release-target-unavailable")?; if n == 0 { break; } hash.update(&buffer[..n]); }
    let installed = format!("{:x}", hash.finalize());
    let config_path = crate::atoms::ask::device_config::appliance_config_path();
    let profile_path = crate::device_profile::device_profile_certificate_path();
    let resolution = crate::bands::source_authority::resolve_source(
        crate::bands::source_authority::SourceAuthority::ApplianceConfig {
            config_path: &config_path,
            profile_path: &profile_path,
        },
        component, "update-check", "release-check", None,
    );
    let Some(source_resolution) = resolution.resolution else {
        return Err(resolution.blocker.unwrap_or_else(|| "update-check-source-unavailable".into()));
    };
    let stamp = crate::atoms::ask::collective_stamp::current_with_fire_seal();
    let pinned_sha = if stamp.member_mode(component) == "safe" {
        Some(stamp.target(component).ok_or_else(|| crate::bands::source_authority::safe_member_pin_blocker(&stamp, component))?)
    } else {
        None
    };
    let seat = crate::atoms::ask::mint_seats::Seat::load(crate::atoms::ask::mint_seats::RELEASE_FLAG)
        .map_err(|_| "update-check-release-schema-unavailable")?;
    let sold_pin_profile = pinned_sha.and_then(|_| crate::device_profile::own_sold_profile());
    let mut last_error = "update-check-source-unavailable".to_owned();
    let mut selected = None;
    for candidate in &source_resolution.candidates {
        let Some((provider, owner, repo)) = repository(&candidate.kind, &candidate.locator) else { continue; };
        let flags = match candidate_flags(provider, owner, repo, component, &seat, sold_pin_profile.as_deref()) {
            Ok(flags) => flags,
            Err(error) => { last_error = error; continue; }
        };
        let index = flags.iter().position(|flag| pinned_sha.is_none_or(|pin| flag.1 == pin));
        if let Some(index) = index {
            selected = Some((flags, index));
            break;
        }
        last_error = "update-check-release-flag-unavailable".into();
    }
    let (flags, index) = selected.ok_or(last_error)?;
    let newest = &flags[index];
    if newest.2 == installed { return Ok(false); }
    let matched = flags.iter().find(|flag| flag.2 == installed).map(|flag| flag.1.as_str());
    let door_sha = if matched.is_none() && component == "caduceus" {
        crate::atoms::ask::beam::fetch_door(None).ok()
            .map(|door| door.caduceus_sha)
    } else {
        None
    };
    if door_sha.as_deref().is_some_and(|sha| sha.eq_ignore_ascii_case(&newest.1)) { return Ok(false); }
    let keyman_sha = if matched.is_none() && component == "keyman" {
        keyman_source_sha(target)
    } else {
        None
    };
    if keyman_sha.as_deref().is_some_and(|sha| sha.eq_ignore_ascii_case(&newest.1)) { return Ok(false); }
    let worn = matched.or(door_sha.as_deref()).or(keyman_sha.as_deref()).unwrap_or("unknown-build");
    releases_newer.push(json!({"surface":surface,"worn":worn,"newest":&newest.1}));
    Ok(true)
}

pub(crate) fn source(step: &ValidatedStep, manifest: &LadderManifest, surface: &str, releases_newer: &mut Vec<Value>) -> Result<bool, String> {
    let plan = crate::bands::service_runtime::source_steps::routine_source_plan(step, manifest)?;
    if !plan.destination.join(".git").exists() { return Err("update-check-checkout-unavailable".into()); }
    let candidate = plan.candidates.iter().find(|c| c.kind == crate::atoms::git_artifact::SourceCandidateKind::Git).ok_or("update-check-source-remote-unavailable")?;
    let request = crate::atoms::git_artifact::scoped_request(&plan, candidate, plan.destination.clone());
    let cwd = plan.destination.to_str().ok_or("update-check-checkout-unavailable")?;
    let read = |args: &[&str], dir: Option<&str>| crate::atoms::ask::pull_repo::git_observe(&request, args, dir);
    let status = read(&["--no-optional-locks", "status", "--porcelain", "--untracked-files=all"], Some(cwd));
    if !status.ok || !status.stdout.is_empty() { return Err("update-check-checkout-dirty-or-unavailable".into()); }
    let head = read(&["--no-optional-locks", "rev-parse", "HEAD^{commit}"], Some(cwd));
    let worn = head.stdout.trim();
    if !head.ok || !valid_hex(worn, 40) { return Err("update-check-checkout-head-unavailable".into()); }
    // The acquisition plan may replace the declared branch with a stamped
    // commit.  A stamp is not a remote ref and cannot answer its current tip.
    let component = step.args.get("component").and_then(Value::as_str).ok_or("update-check-source-component-missing")?;
    let config: Value = serde_json::from_slice(&std::fs::read(crate::atoms::ask::device_config::appliance_config_path())
        .map_err(|_| "update-check-source-config-unavailable")?)
        .map_err(|_| "update-check-source-config-invalid")?;
    let configured = config.get("sources").and_then(|v| v.get(component))
        .and_then(|v| v.get("ref")).and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).ok_or("update-check-source-ref-unavailable")?;
    let branch = if plan.source_policy == "developer" { "main" } else { configured };
    if valid_hex(branch, 40) { return Err("update-check-source-ref-not-branch".into()); }
    let reference = if branch.starts_with("refs/") { branch.to_owned() } else { format!("refs/heads/{branch}") };
    let remote = read(&["--no-optional-locks", "ls-remote", "--refs", &candidate.locator, &reference], None);
    let newest = remote.stdout.lines().find_map(|line| line.split_once('\t').filter(|(_, name)| *name == reference).map(|(sha, _)| sha)).filter(|s| valid_hex(s, 40)).ok_or("update-check-source-tip-unavailable")?;
    if !remote.ok { return Err("update-check-source-tip-unavailable".into()); }
    if worn == newest { return Ok(false); }
    releases_newer.push(json!({"surface":surface,"worn":worn,"newest":newest}));
    Ok(true)
}
