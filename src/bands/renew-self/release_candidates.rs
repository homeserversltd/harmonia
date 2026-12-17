use super::*;

/// Canonicalize only the estate Forgejo URL forms that are allowed to reach
/// the fixed-custody Git tool. Public HTTPS remains opaque and unchanged.
pub(crate) fn canonicalize_git_candidate(url: &str) -> Result<String, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("git-candidate-url-empty".into());
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return Err("git-candidate-https-credential-bearing".into());
        }
        return Ok(url.to_string());
    }
    let path = if let Some(rest) = url.strip_prefix("git@git.home.arpa:") {
        rest
    } else if let Some(rest) = url.strip_prefix("ssh://git@git.home.arpa/") {
        rest
    } else {
        return Err(format!(
            "git-candidate-unsupported-or-credential-bearing-url {url}"
        ));
    };
    if path.contains(['?', '#', '\r', '\n']) {
        return Err("git-candidate-path-query-or-fragment".into());
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() < 2
        || parts
            .iter()
            .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return Err(format!("git-candidate-estate-path-invalid {url}"));
    }
    Ok(format!("https://git.home.arpa/{path}"))
}

pub(super) fn release_identity_from_candidate(locator: &str) -> Result<(String, String), String> {
    let canonical = canonicalize_git_candidate(locator)?;
    let (scheme, rest) = canonical
        .split_once("://")
        .ok_or_else(|| format!("engine-release-candidate-url-unparseable target={locator}"))?;
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| format!("engine-release-candidate-path-missing target={locator}"))?;
    if scheme != "https" || authority != "git.home.arpa" {
        return Err(format!(
            "engine-release-candidate-unsupported-forgejo-host target={locator}"
        ));
    }
    let mut parts = path.trim_matches('/').split('/');
    let owner = parts.next().unwrap_or_default();
    let raw_repo = parts.next().unwrap_or_default();
    if owner.is_empty() || raw_repo.is_empty() || parts.next().is_some() {
        return Err(format!(
            "engine-release-candidate-repo-ambiguous target={locator}"
        ));
    }
    let repo = raw_repo.strip_suffix(".git").unwrap_or(raw_repo);
    if repo.is_empty() {
        return Err(format!(
            "engine-release-candidate-repo-invalid target={locator}"
        ));
    }
    Ok((
        "https://git.home.arpa/api/v1".into(),
        format!("{owner}/{repo}"),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EngineReleaseProvider {
    Forgejo,
    GitHub,
}

impl EngineReleaseProvider {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Forgejo => "forgejo",
            Self::GitHub => "github",
        }
    }

    fn release_target(self, locator: &str) -> String {
        match self {
            Self::Forgejo => format!("{locator}@newest-sha-release"),
            Self::GitHub => format!("{locator}@releases/tags/latest"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EngineReleaseSource {
    pub(super) provider: EngineReleaseProvider,
    pub(super) api_root: String,
    pub(super) repository: String,
}

pub(super) fn github_release_repository_from_candidate(locator: &str) -> Result<String, String> {
    let locator = locator.trim();
    let path = if let Some(rest) = locator.strip_prefix("https://") {
        let (authority, path) = rest
            .split_once('/')
            .ok_or_else(|| format!("engine-release-candidate-path-missing target={locator}"))?;
        if !authority.eq_ignore_ascii_case("github.com") {
            return Err(format!(
                "engine-release-candidate-unsupported-github-host target={locator}"
            ));
        }
        path
    } else if let Some(rest) = locator.strip_prefix("ssh://git@") {
        let (authority, path) = rest
            .split_once('/')
            .ok_or_else(|| format!("engine-release-candidate-path-missing target={locator}"))?;
        if !authority.eq_ignore_ascii_case("github.com") {
            return Err(format!(
                "engine-release-candidate-unsupported-github-host target={locator}"
            ));
        }
        path
    } else if let Some(path) = locator.strip_prefix("git@github.com:") {
        path
    } else {
        return Err(format!(
            "engine-release-candidate-unsupported-provider target={locator}"
        ));
    };
    if path.contains(['?', '#', '\r', '\n', '@']) {
        return Err(format!(
            "engine-release-candidate-path-invalid target={locator}"
        ));
    }
    let mut parts = path.trim_matches('/').split('/');
    let owner = parts.next().unwrap_or_default();
    let raw_repo = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || owner.is_empty()
        || raw_repo.is_empty()
        || !owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(format!(
            "engine-release-candidate-repo-ambiguous target={locator}"
        ));
    }
    let repo = raw_repo.strip_suffix(".git").unwrap_or(raw_repo);
    if repo.is_empty()
        || !repo
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || repo == "."
        || repo == ".."
    {
        return Err(format!(
            "engine-release-candidate-repo-invalid target={locator}"
        ));
    }
    Ok(format!("{owner}/{repo}"))
}

pub(super) fn engine_release_api_root(
    provider: EngineReleaseProvider,
    production_root: &str,
) -> Result<String, String> {
    #[cfg(not(any(test, feature = "test-facade")))]
    let _ = provider;
    #[cfg(any(test, feature = "test-facade"))]
    if let Some(root) = test_engine_release_api_root(provider)? {
        return Ok(root);
    }
    Ok(production_root.to_owned())
}

#[cfg(any(test, feature = "test-facade"))]
pub(super) fn test_engine_release_api_root(provider: EngineReleaseProvider) -> Result<Option<String>, String> {
    let variable = match provider {
        EngineReleaseProvider::Forgejo => "HARMONIA_TEST_FORGEJO_RELEASE_API_BASE",
        EngineReleaseProvider::GitHub => "HARMONIA_TEST_GITHUB_RELEASE_API_BASE",
    };
    let Some(value) = env::var_os(variable) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .ok_or_else(|| {
            format!(
                "engine-release-test-api-base-invalid provider={}",
                provider.name()
            )
        })?
        .trim_end_matches('/');
    let Some(rest) = value.strip_prefix("http://") else {
        return Err(format!(
            "engine-release-test-api-base-invalid provider={}",
            provider.name()
        ));
    };
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, ""), |(authority, path)| (authority, path));
    let port = if let Some(port) = authority.strip_prefix("127.0.0.1:") {
        port
    } else if let Some(port) = authority.strip_prefix("[::1]:") {
        port
    } else {
        return Err(format!(
            "engine-release-test-api-base-invalid provider={}",
            provider.name()
        ));
    };
    if port.parse::<u16>().ok().filter(|port| *port != 0).is_none()
        || path.contains(['?', '#', '\\', '\r', '\n'])
        || match provider {
            EngineReleaseProvider::Forgejo => !path.is_empty() && path != "api/v1",
            EngineReleaseProvider::GitHub => !path.is_empty(),
        }
    {
        return Err(format!(
            "engine-release-test-api-base-invalid provider={}",
            provider.name()
        ));
    }
    Ok(Some(value.to_owned()))
}

pub(super) fn engine_release_source_for_candidate(
    candidate: &crate::atoms::git_artifact::SourceCandidate,
) -> Result<EngineReleaseSource, String> {
    if candidate.kind != crate::atoms::git_artifact::SourceCandidateKind::Git {
        return Err(format!(
            "engine-release-candidate-kind-unsupported kind={:?}",
            candidate.kind
        ));
    }
    if candidate.locator.starts_with("git@git.home.arpa:")
        || candidate.locator.starts_with("ssh://git@git.home.arpa/")
        || candidate.locator.starts_with("https://git.home.arpa/")
    {
        let (production_root, repository) = release_identity_from_candidate(&candidate.locator)?;
        return Ok(EngineReleaseSource {
            provider: EngineReleaseProvider::Forgejo,
            api_root: engine_release_api_root(EngineReleaseProvider::Forgejo, &production_root)?,
            repository,
        });
    }
    let repository = github_release_repository_from_candidate(&candidate.locator)?;
    Ok(EngineReleaseSource {
        provider: EngineReleaseProvider::GitHub,
        api_root: engine_release_api_root(EngineReleaseProvider::GitHub, "https://api.github.com")?,
        repository,
    })
}

pub(super) fn engine_release_candidate_receipt(
    index: usize,
    candidate: &crate::atoms::git_artifact::SourceCandidate,
    provider: Option<&str>,
    target: Option<&str>,
    attempt_state: &str,
    disposition: &str,
    source_sha: Option<&str>,
    digest: Option<&str>,
    blocker: Option<&str>,
    operation: &str,
    release_refusals: &[Value],
) -> Value {
    json!({
        "candidate_index": index,
        "candidate_kind": match candidate.kind {
            crate::atoms::git_artifact::SourceCandidateKind::Git => "git",
            crate::atoms::git_artifact::SourceCandidateKind::LocalCheckout => "local-checkout",
        },
        "candidate_locator": candidate.locator,
        "observed": {
            "configured": true,
            "provider": provider,
            "target": target,
        },
        "could-change": false,
        "attempt": {
            "operation": operation,
            "state": attempt_state,
        },
        "final-state": {
            "disposition": disposition,
            "selected": disposition == "selected",
            "source_sha": source_sha,
            "sha256": digest,
            "blocker": blocker,
        },
        "release_candidate_refusals": release_refusals,
    })
}

#[derive(Clone, Copy)]
pub(super) enum ReleaseCandidateReceiptMode {
    Engine,
    Module,
    MemberFlag,
    MemberFlagBinary,
}

pub(super) struct ReleaseCandidateProbe {
    pub(super) download: Option<crate::atoms::ask::fetch_artifact::Download>,
    pub(super) selected_flag: Option<Value>,
    pub(super) receipts: Vec<Value>,
    pub(super) refusals: Vec<Value>,
    pub(super) malformed_flags: usize,
    pub(super) credential: &'static str,
    pub(super) had_unresolvable_refusal: bool,
}

pub(super) struct MemberReleaseCandidateAttempt {
    selected_flag: Option<Value>,
    download: Option<crate::atoms::ask::fetch_artifact::Download>,
    source_sha: Option<String>,
    digest: Option<String>,
    attempt_state: &'static str,
    disposition: &'static str,
    blocker: Option<String>,
    refusals: Vec<Value>,
    malformed_flags: usize,
    credential: &'static str,
    had_unresolvable_refusal: bool,
}

pub(super) fn member_release_candidate_target(
    source: &EngineReleaseSource,
    pinned_release_sha: Option<&str>,
) -> String {
    let root = source.api_root.trim_end_matches('/');
    if let Some(sha) = pinned_release_sha {
        return format!("{root}/repos/{}/releases/tags/sha-{sha}", source.repository);
    }
    match source.provider {
        EngineReleaseProvider::GitHub => {
            format!("{root}/repos/{}/releases/latest", source.repository)
        }
        EngineReleaseProvider::Forgejo => {
            format!("{root}/repos/{}/releases", source.repository)
        }
    }
}

pub(super) fn member_release_refusal(
    candidate_locator: &str,
    provider: &str,
    tag: Option<&str>,
    url: &str,
    signal: &str,
    flag: Option<&Value>,
    credential: &str,
) -> Value {
    json!({
        "candidate_locator": candidate_locator,
        "provider": provider,
        "tag": tag,
        "url": url,
        "signal": signal,
        "flag": flag,
        "credential": credential,
    })
}

pub(super) fn member_release_unresolvable(signal: &str) -> bool {
    let lower = signal.to_ascii_lowercase();
    [
        "credential-missing",
        "auth-required",
        "tls",
        "ssl",
        "certificate",
        "http-status-",
        "fetch-failed",
        "unreachable",
        "curl-start-failed",
        "timeout",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(super) fn attempt_member_release_candidate(
    component: &str,
    candidate_locator: &str,
    source: &EngineReleaseSource,
    asset: Option<&str>,
    pinned_release_sha: Option<&str>,
    seat: &crate::atoms::ask::mint_seats::Seat,
) -> MemberReleaseCandidateAttempt {
    use crate::atoms::ask::fetch_artifact::{
        download_member_release_binary, read_member_release_flags,
        read_pinned_member_release_flag, validate_source_sha,
    };

    let provider = source.provider.name();
    let target_url = member_release_candidate_target(source, pinned_release_sha);
    let credential = if source.provider == EngineReleaseProvider::Forgejo {
        match crate::atoms::ask::fetch_artifact::credential_state_for_url(&source.api_root) {
            Ok(state) => state,
            Err(error) => {
                let refusal = member_release_refusal(
                    candidate_locator,
                    provider,
                    None,
                    &target_url,
                    &error,
                    None,
                    "error",
                );
                return MemberReleaseCandidateAttempt {
                    selected_flag: None,
                    download: None,
                    source_sha: None,
                    digest: None,
                    attempt_state: "candidate-refused",
                    disposition: "refused",
                    blocker: Some(error),
                    refusals: vec![refusal],
                    malformed_flags: 0,
                    credential: "error",
                    had_unresolvable_refusal: true,
                };
            }
        }
    } else {
        "absent"
    };
    let candidates_result = if let Some(pinned) = pinned_release_sha {
        read_pinned_member_release_flag(
            provider,
            component,
            &source.repository,
            &source.api_root,
            pinned,
        )
    } else {
        read_member_release_flags(
            provider,
            component,
            &source.repository,
            &source.api_root,
        )
    };
    let mut candidates = match candidates_result {
        Ok(candidates) => candidates,
        Err(error) => {
            let refusal = member_release_refusal(
                candidate_locator,
                provider,
                None,
                &target_url,
                &error,
                None,
                credential,
            );
            return MemberReleaseCandidateAttempt {
                selected_flag: None,
                download: None,
                source_sha: None,
                digest: None,
                attempt_state: "candidate-refused",
                disposition: "refused",
                blocker: Some(error.clone()),
                refusals: vec![refusal],
                malformed_flags: 0,
                credential,
                had_unresolvable_refusal: member_release_unresolvable(&error),
            };
        }
    };
    if let Some(pinned) = pinned_release_sha {
        candidates.retain(|candidate| {
            candidate.tag_name == format!("sha-{pinned}")
        });
    }
    if candidates.is_empty() {
        let blocker = format!("release-flag-no-published-candidates provider={provider} url={target_url}");
        return MemberReleaseCandidateAttempt {
            selected_flag: None,
            download: None,
            source_sha: None,
            digest: None,
            attempt_state: "completed",
            disposition: "unavailable",
            blocker: Some(blocker),
            refusals: Vec::new(),
            malformed_flags: 0,
            credential,
            had_unresolvable_refusal: false,
        };
    }

    let mut refusals = Vec::new();
    let mut malformed_flags = 0;
    let mut valid_flags = Vec::new();
    let mut last_blocker = None;
    let mut had_unresolvable_refusal = false;
    for release in candidates {
        let flag = match release.flag.clone() {
            Ok(flag) => flag,
            Err(signal) => {
                if signal.contains("json-malformed") {
                    malformed_flags += 1;
                }
                had_unresolvable_refusal |= member_release_unresolvable(&signal);
                last_blocker = Some(signal.clone());
                refusals.push(member_release_refusal(
                    candidate_locator,
                    provider,
                    Some(&release.tag_name),
                    &release.metadata_url,
                    &signal,
                    None,
                    credential,
                ));
                continue;
            }
        };
        let target_sha = pinned_release_sha.unwrap_or(release.target_commitish.as_str());
        let tag_binding_valid = if let Some(pinned) = pinned_release_sha {
            release.tag_name == format!("sha-{pinned}")
                && flag.get("source_sha").and_then(Value::as_str) == Some(pinned)
                && validate_source_sha(pinned)
        } else if source.provider == EngineReleaseProvider::Forgejo {
            release
                .tag_name
                .strip_prefix("sha-")
                .is_some_and(|tag_sha| tag_sha == target_sha && validate_source_sha(tag_sha))
        } else {
            validate_source_sha(target_sha)
        };
        let validation = if !tag_binding_valid {
            Err(format!(
                "release-flag-target-commit-mismatch provider={provider} tag={} url={}",
                release.tag_name, release.metadata_url
            ))
        } else {
            crate::atoms::ask::member_flag::validate(&flag, target_sha, component, seat)
        };
        if let Err(signal) = validation {
            malformed_flags += 1;
            last_blocker = Some(signal.clone());
            refusals.push(member_release_refusal(
                candidate_locator,
                provider,
                Some(&release.tag_name),
                &release.metadata_url,
                &signal,
                Some(&flag),
                credential,
            ));
            continue;
        }
        valid_flags.push((release, flag));
    }
    valid_flags.sort_by(|(left_release, left_flag), (right_release, right_flag)| {
        right_flag
            .get("flagged_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .cmp(
                left_flag
                    .get("flagged_at")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )
            .then_with(|| right_release.tag_name.cmp(&left_release.tag_name))
    });

    for (release, flag) in valid_flags {
        let source_sha = flag
            .get("source_sha")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let flag_digest = flag
            .get("sha256")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(asset) = asset {
            let release_tag = if source.provider == EngineReleaseProvider::GitHub
                && pinned_release_sha.is_none()
            {
                "latest"
            } else {
                &release.tag_name
            };
            match download_member_release_binary(
                provider,
                component,
                &source.repository,
                &source.api_root,
                release_tag,
                &release.tag_name,
                &flag,
                asset,
            ) {
                Ok(Some(download)) => {
                    let digest = download.manifest.sha256.clone();
                    return MemberReleaseCandidateAttempt {
                        selected_flag: Some(flag),
                        download: Some(download),
                        source_sha,
                        digest: Some(digest),
                        attempt_state: "completed",
                        disposition: "selected",
                        blocker: None,
                        refusals,
                        malformed_flags,
                        credential,
                        had_unresolvable_refusal,
                    };
                }
                Ok(None) => {
                    let signal = format!(
                        "release-binary-release-absent provider={provider} tag={} url={}",
                        release.tag_name, release.metadata_url
                    );
                    last_blocker = Some(signal.clone());
                    had_unresolvable_refusal = true;
                    refusals.push(member_release_refusal(
                        candidate_locator,
                        provider,
                        Some(&release.tag_name),
                        &release.metadata_url,
                        &signal,
                        Some(&flag),
                        credential,
                    ));
                }
                Err(signal) => {
                    last_blocker = Some(signal.clone());
                    had_unresolvable_refusal |= member_release_unresolvable(&signal)
                        || signal.contains("release-binary")
                        || signal.contains("digest");
                    refusals.push(member_release_refusal(
                        candidate_locator,
                        provider,
                        Some(&release.tag_name),
                        &release.metadata_url,
                        &signal,
                        Some(&flag),
                        credential,
                    ));
                }
            }
        } else {
            return MemberReleaseCandidateAttempt {
                selected_flag: Some(flag),
                download: None,
                source_sha,
                digest: flag_digest,
                attempt_state: "completed",
                disposition: "selected",
                blocker: None,
                refusals,
                malformed_flags,
                credential,
                had_unresolvable_refusal,
            };
        }
    }
    let disposition = if last_blocker.is_some() {
        "refused"
    } else {
        "unavailable"
    };
    MemberReleaseCandidateAttempt {
        selected_flag: None,
        download: None,
        source_sha: None,
        digest: None,
        attempt_state: if disposition == "refused" {
            "candidate-refused"
        } else {
            "completed"
        },
        disposition,
        blocker: last_blocker.or_else(|| Some(format!("release-flag-no-eligible-candidate provider={provider} url={target_url}"))),
        refusals,
        malformed_flags,
        credential,
        had_unresolvable_refusal,
    }
}

pub(super) fn module_release_candidate_receipt(
    index: usize,
    candidate: &crate::atoms::git_artifact::SourceCandidate,
    candidate_name: &str,
    requested_assets: &[Value],
    provider: Option<&str>,
    target: Option<&str>,
    attempt_state: &str,
    disposition: &str,
    source_sha: Option<&str>,
    digest: Option<&str>,
    blocker: Option<&str>,
) -> Value {
    json!({
        "candidate_index": index,
        "candidate_kind": match candidate.kind {
            crate::atoms::git_artifact::SourceCandidateKind::Git => "git",
            crate::atoms::git_artifact::SourceCandidateKind::LocalCheckout => "local-checkout",
        },
        "candidate_locator": candidate.locator,
        "candidate_name": candidate_name,
        "requested_assets": requested_assets,
        "observed": {"configured": true, "provider": provider, "target": target},
        "could-change": false,
        "attempt": {"operation": "inspect-and-validate-module-release", "state": attempt_state},
        "final-state": {"disposition": disposition, "selected": disposition == "selected", "source_sha": source_sha, "sha256": digest, "blocker": blocker},
    })
}

pub(super) fn probe_engine_release_candidates(
    component: &str,
    candidates: &[crate::atoms::git_artifact::SourceCandidate],
    asset_name: &str,
    sidecar_name: &str,
    profile: Option<&str>,
    pinned_release_sha: Option<&str>,
    release_schema_base: Option<&str>,
    mode: ReleaseCandidateReceiptMode,
    member_flag_seat: Option<&crate::atoms::ask::mint_seats::Seat>,
    observation: Option<&crate::atoms::ask::fetch_artifact::ReleaseObservation>,
) -> ReleaseCandidateProbe {
    use crate::atoms::ask::fetch_artifact::{
        download_github_latest_engine_release_for_assets,
        download_latest_engine_release_for_assets, module_release_asset_set,
    };

    let member_flag_mode = matches!(
        mode,
        ReleaseCandidateReceiptMode::MemberFlag | ReleaseCandidateReceiptMode::MemberFlagBinary
    );
    let stamp = crate::atoms::ask::collective_stamp::current();
    let stamp_target = stamp.target(component).map(str::to_owned);
    if stamp.member_mode(component) == "safe"
        && stamp_target.is_none()
        && pinned_release_sha.is_none()
    {
        let signal = crate::bands::source_authority::safe_member_pin_blocker(&stamp, component);
        return ReleaseCandidateProbe {
            download: None,
            selected_flag: None,
            receipts: Vec::new(),
            refusals: vec![json!({
                "candidate_locator": null,
                "provider": null,
                "tag": null,
                "url": null,
                "signal": signal,
                "flag": null,
                "credential": "absent",
            })],
            malformed_flags: 0,
            credential: "absent",
            had_unresolvable_refusal: true,
        };
    }
    let effective_pinned_sha = stamp_target.as_deref().or(pinned_release_sha);
    let requested_assets = if member_flag_mode {
        let mut requested = vec![json!({"asset_name":"release.flag"})];
        if matches!(mode, ReleaseCandidateReceiptMode::MemberFlagBinary) {
            requested.extend(
                module_release_asset_set(component, asset_name, sidecar_name, profile)
                    .into_iter()
                    .map(|(asset_name, sidecar_name)| {
                        json!({"asset_name":asset_name,"sidecar_name":sidecar_name})
                    }),
            );
        }
        requested
    } else {
        module_release_asset_set(component, asset_name, sidecar_name, profile)
            .into_iter()
            .map(|(asset_name, sidecar_name)| {
                json!({"asset_name":asset_name,"sidecar_name":sidecar_name})
            })
            .collect::<Vec<_>>()
    };
    let mut receipts = Vec::with_capacity(candidates.len());
    let mut selected_download = None;
    let mut selected_flag = None;
    let mut refusals = Vec::new();
    let mut malformed_flags = 0;
    let mut credential = "absent";
    let mut had_unresolvable_refusal = false;

    for (index, candidate) in candidates.iter().enumerate() {
        let candidate_index = index + 1;
        let candidate_name = candidate
            .locator
            .rsplit(['/', ':'])
            .next()
            .unwrap_or(candidate.locator.as_str())
            .trim_end_matches(".git")
            .to_owned();
        if selected_download.is_some() || selected_flag.is_some() {
            match mode {
                ReleaseCandidateReceiptMode::Engine => {
                    receipts.push(engine_release_candidate_receipt(
                        candidate_index,
                        candidate,
                        None,
                        None,
                        "not-attempted",
                        "not-attempted",
                        None,
                        None,
                        Some("higher-priority-candidate-selected"),
                        "inspect-and-validate-engine-release",
                        &[],
                    ));
                }
                ReleaseCandidateReceiptMode::MemberFlag
                | ReleaseCandidateReceiptMode::MemberFlagBinary => {
                    receipts.push(engine_release_candidate_receipt(
                        candidate_index,
                        candidate,
                        None,
                        None,
                        "not-attempted",
                        "not-attempted",
                        None,
                        None,
                        Some("higher-priority-candidate-selected"),
                        if matches!(mode, ReleaseCandidateReceiptMode::MemberFlagBinary) {
                            "inspect-flag-and-digest-verified-binary"
                        } else {
                            "inspect-and-validate-member-release-flag"
                        },
                        &[],
                    ));
                }
                ReleaseCandidateReceiptMode::Module => {
                    receipts.push(module_release_candidate_receipt(
                        candidate_index,
                        candidate,
                        &candidate_name,
                        &requested_assets,
                        None,
                        None,
                        "not-attempted",
                        "not-attempted",
                        None,
                        None,
                        Some("higher-priority-candidate-selected"),
                    ));
                }
            }
            continue;
        }

        let observation = if index == 0 { observation } else { None };
        let mut provider_name = None;
        let mut target = Some(format!("{}@release-source", candidate.locator));
        let mut release_refusals = Vec::new();
        let (attempt_state, disposition, blocker, source_sha, digest) =
            match engine_release_source_for_candidate(candidate) {
                Err(error) => {
                    let (attempt_state, disposition) = match mode {
                        ReleaseCandidateReceiptMode::Engine
                            if candidate.kind
                                == crate::atoms::git_artifact::SourceCandidateKind::LocalCheckout =>
                        {
                            ("candidate-validation-completed", "not-release-candidate")
                        }
                        ReleaseCandidateReceiptMode::Engine => {
                            ("candidate-validation-completed", "refused")
                        }
                        ReleaseCandidateReceiptMode::Module
                        | ReleaseCandidateReceiptMode::MemberFlag
                        | ReleaseCandidateReceiptMode::MemberFlagBinary => {
                            ("candidate-refused", "refused")
                        }
                    };
                    if member_flag_mode {
                        let provider = match candidate.kind {
                            crate::atoms::git_artifact::SourceCandidateKind::LocalCheckout => {
                                "local-checkout"
                            }
                            crate::atoms::git_artifact::SourceCandidateKind::Git
                                if candidate.locator.contains("github.com") => "github",
                            crate::atoms::git_artifact::SourceCandidateKind::Git
                                if candidate.locator.contains("git.home.arpa") => "forgejo",
                            crate::atoms::git_artifact::SourceCandidateKind::Git => "unsupported",
                        };
                        provider_name = Some(provider);
                        target = Some(candidate.locator.clone());
                        release_refusals.push(member_release_refusal(
                            &candidate.locator,
                            provider,
                            None,
                            &candidate.locator,
                            &error,
                            None,
                            "absent",
                        ));
                        had_unresolvable_refusal = true;
                    }
                    (attempt_state, disposition, Some(error), None, None)
                }
                Ok(source) => {
                    provider_name = Some(source.provider.name());
                    if member_flag_mode {
                        target = Some(member_release_candidate_target(
                            &source,
                            effective_pinned_sha,
                        ));
                        match member_flag_seat {
                            Some(seat) => {
                                let attempt = attempt_member_release_candidate(
                                    component,
                                    &candidate.locator,
                                    &source,
                                    if matches!(mode, ReleaseCandidateReceiptMode::MemberFlagBinary) {
                                        Some(asset_name)
                                    } else {
                                        None
                                    },
                                    effective_pinned_sha,
                                    seat,
                                );
                                malformed_flags += attempt.malformed_flags;
                                had_unresolvable_refusal |= attempt.had_unresolvable_refusal;
                                if attempt.credential != "absent" {
                                    credential = attempt.credential;
                                }
                                refusals.extend(attempt.refusals.iter().cloned());
                                release_refusals = attempt.refusals;
                                selected_flag = attempt.selected_flag;
                                selected_download = attempt.download;
                                (
                                    attempt.attempt_state,
                                    attempt.disposition,
                                    attempt.blocker,
                                    attempt.source_sha,
                                    attempt.digest,
                                )
                            }
                            None => {
                                let signal = "member-release-flag-seat-unavailable".to_string();
                                had_unresolvable_refusal = true;
                                let target_url = target
                                    .as_deref()
                                    .unwrap_or(candidate.locator.as_str());
                                release_refusals.push(member_release_refusal(
                                    &candidate.locator,
                                    source.provider.name(),
                                    None,
                                    target_url,
                                    &signal,
                                    None,
                                    "not-observed",
                                ));
                                ("candidate-refused", "refused", Some(signal), None, None)
                            }
                        }
                    } else {
                        target = Some(if let Some(pinned_release_sha) = effective_pinned_sha {
                            member_release_candidate_target(&source, Some(pinned_release_sha))
                        } else {
                            source.provider.release_target(&candidate.locator)
                        });
                        let fetched = match mode {
                            ReleaseCandidateReceiptMode::Engine => download_engine_release_for_preflight(
                                component,
                                &source,
                                effective_pinned_sha,
                                observation,
                            ),
                            ReleaseCandidateReceiptMode::Module => match source.provider {
                                EngineReleaseProvider::Forgejo => {
                                    download_latest_engine_release_for_assets(
                                        component,
                                        &source.repository,
                                        &source.api_root,
                                        asset_name,
                                        sidecar_name,
                                        profile,
                                        effective_pinned_sha,
                                        release_schema_base,
                                        observation,
                                    )
                                }
                                EngineReleaseProvider::GitHub => {
                                    download_github_latest_engine_release_for_assets(
                                        component,
                                        &source.repository,
                                        &source.api_root,
                                        asset_name,
                                        sidecar_name,
                                        profile,
                                        effective_pinned_sha,
                                        release_schema_base,
                                        observation,
                                    )
                                }
                                _ => unreachable!("release provider enum is exhaustive"),
                            },
                            ReleaseCandidateReceiptMode::MemberFlag
                            | ReleaseCandidateReceiptMode::MemberFlagBinary => {
                                unreachable!("member-flag modes handled above")
                            }
                        };
                        match fetched {
                            Ok(Some(download)) => {
                                let valid_sha = match mode {
                                    ReleaseCandidateReceiptMode::Engine => {
                                        crate::atoms::git_artifact::is_lower_hex_sha(
                                            &download.manifest.source_sha,
                                        )
                                    }
                                    ReleaseCandidateReceiptMode::Module => {
                                        crate::atoms::ask::fetch_artifact::validate_source_sha(
                                            &download.manifest.source_sha,
                                        )
                                    }
                                    ReleaseCandidateReceiptMode::MemberFlag
                                    | ReleaseCandidateReceiptMode::MemberFlagBinary => false,
                                };
                                let source_sha = download.manifest.source_sha.clone();
                                let digest = download.manifest.sha256.clone();
                                if valid_sha {
                                    selected_download = Some(download);
                                    (
                                        "completed",
                                        "selected",
                                        None,
                                        Some(source_sha),
                                        Some(digest),
                                    )
                                } else {
                                    let signal = if matches!(mode, ReleaseCandidateReceiptMode::Engine) {
                                        "engine-artifact-source-sha-invalid"
                                    } else {
                                        "module-release-source-sha-invalid"
                                    };
                                    (
                                        "completed",
                                        "refused",
                                        Some(signal.to_owned()),
                                        Some(source_sha),
                                        Some(digest),
                                    )
                                }
                            }
                            Ok(None) => match mode {
                                ReleaseCandidateReceiptMode::Engine => (
                                    "completed",
                                    "unavailable",
                                    Some("no-eligible-release-returned".to_owned()),
                                    None,
                                    None,
                                ),
                                ReleaseCandidateReceiptMode::Module => (
                                    "candidate-refused",
                                    "refused",
                                    Some("no-eligible-release-returned".to_owned()),
                                    None,
                                    None,
                                ),
                                ReleaseCandidateReceiptMode::MemberFlag
                                | ReleaseCandidateReceiptMode::MemberFlagBinary => unreachable!(),
                            },
                            Err(error) => match mode {
                                ReleaseCandidateReceiptMode::Engine => {
                                    ("failed", "failed", Some(error), None, None)
                                }
                                ReleaseCandidateReceiptMode::Module => {
                                    ("candidate-refused", "refused", Some(error), None, None)
                                }
                                ReleaseCandidateReceiptMode::MemberFlag
                                | ReleaseCandidateReceiptMode::MemberFlagBinary => unreachable!(),
                            },
                        }
                    }
                }
            };
        match mode {
            ReleaseCandidateReceiptMode::Engine => {
                receipts.push(engine_release_candidate_receipt(
                    candidate_index,
                    candidate,
                    provider_name.as_deref(),
                    target.as_deref(),
                    attempt_state,
                    disposition,
                    source_sha.as_deref(),
                    digest.as_deref(),
                    blocker.as_deref(),
                    "inspect-and-validate-engine-release",
                    &[],
                ));
            }
            ReleaseCandidateReceiptMode::MemberFlag
            | ReleaseCandidateReceiptMode::MemberFlagBinary => {
                receipts.push(engine_release_candidate_receipt(
                    candidate_index,
                    candidate,
                    provider_name.as_deref(),
                    target.as_deref(),
                    attempt_state,
                    disposition,
                    source_sha.as_deref(),
                    digest.as_deref(),
                    blocker.as_deref(),
                    if matches!(mode, ReleaseCandidateReceiptMode::MemberFlagBinary) {
                        "inspect-flag-and-digest-verified-binary"
                    } else {
                        "inspect-and-validate-member-release-flag"
                    },
                    &release_refusals,
                ));
            }
            ReleaseCandidateReceiptMode::Module => {
                receipts.push(module_release_candidate_receipt(
                    candidate_index,
                    candidate,
                    &candidate_name,
                    &requested_assets,
                    provider_name.as_deref(),
                    target.as_deref(),
                    attempt_state,
                    disposition,
                    source_sha.as_deref(),
                    digest.as_deref(),
                    blocker.as_deref(),
                ));
            }
        }
    }
    ReleaseCandidateProbe {
        download: selected_download,
        selected_flag,
        receipts,
        refusals,
        malformed_flags,
        credential,
        had_unresolvable_refusal,
    }
}

pub(crate) struct MemberReleaseProbe {
    pub(crate) selected: Option<Value>,
    pub(crate) download: Option<crate::atoms::ask::fetch_artifact::Download>,
    pub(crate) receipts: Vec<Value>,
    pub(crate) refusals: Vec<Value>,
    pub(crate) malformed_flags: usize,
    pub(crate) credential: &'static str,
    pub(crate) had_unresolvable_refusal: bool,
}

pub(crate) fn probe_member_release_candidates(
    component: &str,
    resolution: &crate::bands::source_authority::SourceResolution,
    asset: Option<&str>,
    seat: &crate::atoms::ask::mint_seats::Seat,
) -> MemberReleaseProbe {
    let source_plan = crate::bands::source_authority::bridge_acquisition_plan(
        resolution,
        engine_source_root(),
        None,
    );
    let asset_name = asset.unwrap_or("release.flag");
    let sidecar_name = asset
        .map(|asset| format!("{asset}.sha256"))
        .unwrap_or_else(|| "release.flag.sha256".into());
    let probe = probe_engine_release_candidates(
        component,
        &source_plan.candidates,
        asset_name,
        &sidecar_name,
        None,
        None,
        None,
        if asset.is_some() {
            ReleaseCandidateReceiptMode::MemberFlagBinary
        } else {
            ReleaseCandidateReceiptMode::MemberFlag
        },
        Some(seat),
        None,
    );
    MemberReleaseProbe {
        selected: probe.selected_flag,
        download: probe.download,
        receipts: probe.receipts,
        refusals: probe.refusals,
        malformed_flags: probe.malformed_flags,
        credential: probe.credential,
        had_unresolvable_refusal: probe.had_unresolvable_refusal,
    }
}

pub(crate) fn download_module_release_candidates(
    component: &str,
    resolution: &crate::bands::source_authority::SourceResolution,
    asset_name: &str,
    sidecar_name: &str,
    profile: Option<&str>,
    pinned_release_sha: Option<&str>,
    release_schema_base: Option<&str>,
    installed_digest: Option<&str>,
) -> (
    Option<crate::atoms::ask::fetch_artifact::Download>,
    Vec<Value>,
    Option<(String, String)>,
) {
    let source_plan = crate::bands::source_authority::bridge_acquisition_plan(
        resolution,
        engine_source_root(),
        None,
    );
    // Do not skip a higher-priority candidate on an inconclusive observation:
    // the existing acquisition path decides all fallback and refusal behavior.
    let mut observation = None;
    if let (Some(installed), Some(candidate)) = (installed_digest, source_plan.candidates.first()) {
        if let Ok(source) = engine_release_source_for_candidate(candidate) {
            let stamp = crate::atoms::ask::collective_stamp::current();
            let pin = stamp.target(component).or(pinned_release_sha);
            if let Ok(Some(seen)) = crate::atoms::ask::fetch_artifact::observe_module_release_identity(
                source.provider.name(), component, &source.repository, &source.api_root,
                asset_name, sidecar_name, profile, pin, release_schema_base,
            ) {
                if installed == seen.digest {
                    return (None, Vec::new(), Some((seen.source_sha, seen.digest)));
                }
                observation = Some(seen);
            }
        }
    }
    let probe = probe_engine_release_candidates(
        component,
        &source_plan.candidates,
        asset_name,
        sidecar_name,
        profile,
        pinned_release_sha,
        release_schema_base,
        ReleaseCandidateReceiptMode::Module,
        None,
        observation.as_ref(),
    );
    (probe.download, probe.receipts, None)
}

pub(super) fn download_engine_release_for_preflight(
    component: &str,
    source: &EngineReleaseSource,
    pinned_release_sha: Option<&str>,
    observation: Option<&crate::atoms::ask::fetch_artifact::ReleaseObservation>,
) -> Result<Option<crate::atoms::ask::fetch_artifact::Download>, String> {
    #[cfg(test)]
    if let Some(injected) = injected_engine_release() {
        return Ok(injected);
    }
    if let Some(source_sha) = pinned_release_sha {
        let download = crate::atoms::ask::fetch_artifact::download_pinned_engine_release_for_provider(
            source.provider.name(),
            component,
            &source.repository,
            &source.api_root,
            source_sha,
            None,
            observation,
        )?;
        return download
            .map(Some)
            .ok_or_else(|| "fetch-artifact-pinned-release-missing".into());
    }
    match source.provider {
        EngineReleaseProvider::Forgejo => {
            crate::atoms::ask::fetch_artifact::download_latest_engine_release(
                component,
                &source.repository,
                &source.api_root,
                None,
                observation,
            )
        }
        EngineReleaseProvider::GitHub => {
            crate::atoms::ask::fetch_artifact::download_github_latest_engine_release(
                component,
                &source.repository,
                &source.api_root,
                None,
                observation,
            )
        }
    }
}
