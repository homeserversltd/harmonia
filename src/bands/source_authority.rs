use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

// Engine-plane source authority resolution.
//
// Appliance configuration remains a data-only resolution path. Xenia-entry
// authority validates its admitted release source and inspects the immutable
// release metadata, artifact, sidecar, and optional release.flag. The caller
// owns persistence and execution.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const SOURCE_PLAN_SCHEMA: &str = "harmonia.engine.source_plan.v1";
pub(crate) const SOURCE_RECEIPT_SCHEMA: &str = "harmonia.engine.source_resolution.v1";
pub(crate) const XENIA_SCHEMA: &str = "appliance.xenia.v1";
pub(crate) const DEVICE_PROFILE_SCHEMA: &str = "homeserver.device-profile.v1";
const APPLIANCE_CONFIG_PATH: &str = "/etc/appliance/config.json";

pub(crate) fn appliance_config_path() -> PathBuf {
    #[cfg(any(test, feature = "test-facade"))]
    if let Some(path) = std::env::var_os("HARMONIA_TEST_APPLIANCE_CONFIG_PATH") {
        return PathBuf::from(path);
    }
    PathBuf::from(APPLIANCE_CONFIG_PATH)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ArtifactHeadDivergenceCanary {
    pub schema: &'static str,
    pub source_policy: String,
    pub component: String,
    pub head_commit: Option<String>,
    pub blessed_commit: Option<String>,
    pub diverged: Option<bool>,
    pub commit_gap: Option<u64>,
    pub first_observed: Option<u64>,
    pub persistence: Option<u64>,
    pub unobservable_reason: Option<String>,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CanaryState {
    head_commit: Option<String>,
    blessed_commit: Option<String>,
    first_observed: Option<u64>,
}

fn valid_commit(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| v.len() == 40 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
}

/// Select declared provenance before any observed build-probe fallback.
pub(crate) fn select_blessed_ref(declared: Option<&str>, fallback: Option<&str>) -> Option<String> {
    valid_commit(declared).or_else(|| valid_commit(fallback))
}

/// Report-only comparison of the pulled source head and the blessed artifact.
/// This function never gates execution and mutates only its receipt/state files.
struct CanaryLock {
    path: PathBuf,
    contents: Vec<u8>,
}
impl Drop for CanaryLock {
    fn drop(&mut self) {
        let _ = crate::atoms::attest::remove_engine_file_if_matches(&self.path, &self.contents);
    }
}

pub(crate) fn component_state_key(component: &str) -> String {
    component.bytes().map(|b| format!("{b:02x}")).collect()
}

/// Report-only comparison of executed source and artifact identity.
/// Computation and tracking never participate in routine success/gates.
pub(crate) fn artifact_head_divergence_canary_with_bearer(
    receipt_dir: &Path,
    component: &str,
    source_policy: &str,
    pull_happened: bool,
    source_dir: Option<&Path>,
    resolved_head: Option<&str>,
    blessed_ref: Option<&str>,
    _installed_binary: Option<&Path>,
    bearer: &str,
) -> Result<ArtifactHeadDivergenceCanary, String> {
    let head_commit = pull_happened.then(|| valid_commit(resolved_head)).flatten();
    // This argument is supplied only from executed source/build receipts.  Do
    // not inspect arbitrary artifact bytes: that would invent an identity.
    let blessed_commit = valid_commit(blessed_ref);
    let mut reason = None;
    let commit_gap = match (
        head_commit.as_deref(),
        blessed_commit.as_deref(),
        source_dir,
    ) {
        (Some(head), Some(blessed), Some(repo)) => {
            let request = crate::atoms::git_artifact::Request::new(
                None,
                repo.to_path_buf(),
                String::new(),
                String::new(),
            )
            .with_bearer(bearer)
            .with_safe_directory(repo);
            let cwd = repo.to_str();
            let local = |commit: &str| {
                let object = format!("{commit}^{{commit}}");
                crate::atoms::ask::pull_repo::git_observe(
                    &request,
                    &["cat-file", "-e", &object],
                    cwd,
                )
                .ok
            };
            if !local(head) || !local(blessed) {
                reason = Some("commit-not-locally-present".into());
                None
            } else {
                let range = format!("{blessed}..{head}");
                match crate::atoms::ask::pull_repo::git_observe(
                    &request,
                    &["rev-list", &range],
                    cwd,
                ) {
                    output if output.ok => Some(output.stdout.lines().count() as u64),
                    _ => {
                        reason = Some("commit-gap-unobservable".into());
                        None
                    }
                }
            }
        }
        (Some(_), Some(_), None) => {
            reason = Some("source-repository-unobservable".into());
            None
        }
        (None, _, _) => {
            reason = Some("pull-head-unobservable".into());
            None
        }
        (_, None, _) => {
            reason = Some("blessed-commit-unobservable".into());
            None
        }
    };
    let diverged = head_commit
        .as_deref()
        .zip(blessed_commit.as_deref())
        .map(|(h, b)| h != b);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let state_dir = receipt_dir
        .join("state")
        .join("artifact-head-divergence-canary");
    let state_path = state_dir.join(format!("{}.json", component_state_key(component)));
    let lock_path = state_path.with_extension("json.lock");
    let mut tracking_error = None;
    let mut first_observed = None;
    let mut persistence = None;
    if let Err(error) = crate::atoms::attest::ensure_engine_dir(&state_dir) {
        tracking_error = Some(format!("canary-state-dir: {error}"));
    } else {
        static LOCK_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = LOCK_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let contents = format!("pid={} sequence={sequence}\n", std::process::id()).into_bytes();
        match crate::atoms::attest::create_engine_file_exclusive(&lock_path, &contents, 0o644) {
            Ok(()) => {
                let _lock = CanaryLock { path: lock_path.clone(), contents: contents.clone() };
                let previous: CanaryState = crate::atoms::ask::bytes(&state_path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                    .unwrap_or_default();
                let pair = (head_commit.clone(), blessed_commit.clone());
                first_observed = if diverged == Some(true)
                    && (previous.head_commit, previous.blessed_commit) == pair
                {
                    previous.first_observed
                } else if diverged == Some(true) {
                    Some(now)
                } else {
                    None
                };
                persistence = first_observed.map(|first| now.saturating_sub(first));
                let state = CanaryState {
                    head_commit: head_commit.clone(),
                    blessed_commit: blessed_commit.clone(),
                    first_observed,
                };
                if let Err(error) = crate::write_json(
                    &state_path,
                    &serde_json::to_value(&state)
                        .map_err(|e| format!("canary-state-serialize: {e}"))?,
                ) {
                    tracking_error = Some(error);
                }
            }
            Err(error) => {
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    let _ = crate::atoms::attest::remove_engine_file_if_matches(&lock_path, &contents);
                }
                tracking_error = Some(format!("canary-state-lock: {error}"));
            }
        }
    }
    let mut receipt = ArtifactHeadDivergenceCanary {
        schema: "harmonia.artifact_head_divergence_canary.v1",
        source_policy: source_policy.to_owned(),
        component: component.to_owned(),
        head_commit,
        blessed_commit,
        diverged,
        commit_gap,
        first_observed,
        persistence,
        unobservable_reason: tracking_error.or(reason),
        ok: true,
    };
    receipt.ok = receipt
        .unobservable_reason
        .as_deref()
        .map_or(true, |value| !value.starts_with("canary-state-"));
    let value =
        serde_json::to_value(&receipt).map_err(|e| format!("canary-receipt-serialize: {e}"))?;
    if let Err(error) = crate::write_json(
        &receipt_dir.join("artifact-head-divergence-canary.json"),
        &value,
    ) {
        return Err(format!("canary-receipt-write: {error}"));
    }
    Ok(receipt)
}

#[cfg(test)]
pub(crate) fn artifact_head_divergence_canary(
    receipt_dir: &Path,
    component: &str,
    source_policy: &str,
    pull_happened: bool,
    source_dir: Option<&Path>,
    resolved_head: Option<&str>,
    blessed_ref: Option<&str>,
    installed_binary: Option<&Path>,
) -> Result<ArtifactHeadDivergenceCanary, String> {
    artifact_head_divergence_canary_with_bearer(
        receipt_dir,
        component,
        source_policy,
        pull_happened,
        source_dir,
        resolved_head,
        blessed_ref,
        installed_binary,
        crate::tools::service_runtime::DEFAULT_BEARER,
    )
}

pub(crate) fn default_source_policy() -> String {
    "artifact".to_string()
}

pub(crate) fn validate_source_policy(policy: Option<&str>) -> Result<String, String> {
    let policy = policy.unwrap_or("artifact");
    if matches!(policy, "artifact" | "developer") {
        Ok(policy.to_string())
    } else {
        Err(format!("source-policy-invalid policy={policy}"))
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SourceCandidatePlan {
    pub kind: String,
    pub locator: String,
    pub credential_selector: Option<String>,
    pub freshness_authority: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SourceResolution {
    pub schema: &'static str,
    pub source_policy: String,
    pub component: String,
    pub requested_ref: String,
    pub candidates: Vec<SourceCandidatePlan>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum SourceAuthority<'a> {
    ApplianceConfig {
        config_path: &'a Path,
        profile_path: &'a Path,
    },
    XeniaEntry {
        entry_id: &'a str,
        entry: &'a Value,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct XeniaReleaseProbe<'a> {
    pub forge_base: &'a str,
    pub artifact_name: &'a str,
    pub profile: Option<&'a str>,
}

impl SourceAuthority<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::ApplianceConfig { .. } => "appliance-config",
            Self::XeniaEntry { .. } => "xenia-entry",
        }
    }

    fn reference(self) -> String {
        match self {
            Self::ApplianceConfig { config_path, .. } => config_path.display().to_string(),
            Self::XeniaEntry { entry_id, .. } => entry_id.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SourceResolutionReceipt {
    pub schema: &'static str,
    pub source_policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<&'static str>,
    pub ok: bool,
    pub mutation: bool,
    pub network_access: bool,
    pub certificate_path: String,
    pub certificate_schema: Option<String>,
    pub component: String,
    pub owning_module: String,
    pub step_id: String,
    pub requested_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blessed_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub followed: Option<&'static str>,
    pub ordered_candidate_identities: Vec<String>,
    pub credential_selectors: Vec<String>,
    pub blocker: Option<String>,
    pub resolution: Option<SourceResolution>,
    pub authority: &'static str,
    pub authority_ref: String,
    pub resolved_revision: Option<String>,
    pub digest: Option<String>,
    #[serde(skip)]
    pub selected_release_tag: Option<String>,
    #[serde(skip)]
    pub selected_candidate_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_resolution_seat_observation: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Certificate {
    schema: String,
    #[serde(default)]
    source_policy: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApplianceConfig {
    #[serde(default)]
    sources: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct SourceDeclaration {
    #[serde(rename = "ref")]
    reference: String,
    candidates: Vec<SourceCandidate>,
}

#[derive(Debug, Deserialize)]
struct SourceCandidate {
    kind: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    credential_selector: Option<String>,
}

fn receipt(
    authority: SourceAuthority<'_>,
    certificate_schema: Option<String>,
    source_policy: String,
    component: &str,
    owning_module: &str,
    step_id: &str,
    requested_ref: Option<String>,
    candidates: Vec<String>,
    selectors: Vec<String>,
    blocker: Option<String>,
    resolution: Option<SourceResolution>,
) -> SourceResolutionReceipt {
    let resolution = if blocker.is_none() { resolution } else { None };
    let blessed_ref = (source_policy == "developer")
        .then(|| {
            requested_ref.as_deref().filter(|reference| {
                reference.len() == 40 && reference.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        })
        .flatten()
        .map(str::to_string);
    SourceResolutionReceipt {
        schema: SOURCE_RECEIPT_SCHEMA,
        source_policy,
        source_kind: None,
        ok: blocker.is_none(),
        mutation: false,
        network_access: false,
        certificate_path: match authority {
            SourceAuthority::ApplianceConfig { profile_path, .. } => {
                profile_path.display().to_string()
            }
            SourceAuthority::XeniaEntry { .. } => String::new(),
        },
        certificate_schema,
        component: component.to_string(),
        owning_module: owning_module.to_string(),
        step_id: step_id.to_string(),
        requested_ref,
        blessed_ref,
        mode: None,
        followed: None,
        ordered_candidate_identities: candidates,
        credential_selectors: selectors,
        blocker,
        resolution,
        authority: authority.name(),
        authority_ref: authority.reference(),
        resolved_revision: None,
        digest: None,
        selected_release_tag: None,
        selected_candidate_url: None,
        version: None,
        source_resolution_seat_observation: None,
    }
}

fn blocker_receipt(
    authority: SourceAuthority<'_>,
    certificate_schema: Option<String>,
    source_policy: String,
    component: &str,
    owning_module: &str,
    step_id: &str,
    blocker: String,
) -> SourceResolutionReceipt {
    receipt(
        authority,
        certificate_schema,
        source_policy,
        component,
        owning_module,
        step_id,
        None,
        Vec::new(),
        Vec::new(),
        Some(blocker),
        None,
    )
}

fn validate_receipt_against_seat(
    receipt: &mut SourceResolutionReceipt,
    seat: &crate::atoms::ask::mint_seats::Seat,
) {
    let raw = match serde_json::to_value(&*receipt) {
        Ok(raw) => raw,
        Err(error) => {
            receipt.ok = false;
            receipt.blocker = Some(format!("source-receipt-serialize-failed: {error}"));
            receipt.resolution = None;
            receipt.resolved_revision = None;
            receipt.digest = None;
            return;
        }
    };
    if let Err(blocker) = seat.validate(&raw) {
        receipt.ok = false;
        receipt.blocker = Some(blocker);
        receipt.resolution = None;
        receipt.resolved_revision = None;
        receipt.digest = None;
    }
}

fn parse_certificate(path: &Path) -> Result<Certificate, String> {
    let text = crate::atoms::ask::raw_text(path)
        .map_err(|err| format!("source-certificate-read-failed {}: {err}", path.display()))?;
    let certificate: Certificate = serde_json::from_str(&text)
        .map_err(|err| format!("source-certificate-parse-failed {}: {err}", path.display()))?;
    if certificate.schema != DEVICE_PROFILE_SCHEMA {
        return Err(format!(
            "source-certificate-schema-foreign expected={DEVICE_PROFILE_SCHEMA} got={}",
            certificate.schema
        ));
    }
    Ok(certificate)
}

fn parse_appliance_config(path: &Path) -> Result<ApplianceConfig, String> {
    let text = crate::atoms::ask::raw_text(path)
        .map_err(|err| format!("appliance-config-read-failed {}: {err}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|err| format!("appliance-config-parse-failed {}: {err}", path.display()))
}

fn locator_is_safe(locator: &str) -> bool {
    let lower = locator.to_ascii_lowercase();
    if [
        "token=",
        "secret=",
        "password=",
        "private_key",
        "access_key",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return false;
    }
    let Some((_, after_scheme)) = locator.split_once("://") else {
        return true;
    };
    let authority = after_scheme.split('/').next().unwrap_or_default();
    !authority.contains('@')
}

pub(crate) fn selector_is_safe(selector: &str) -> bool {
    let selector = selector.trim();
    !selector.is_empty()
        && selector.chars().enumerate().all(|(index, ch)| match index {
            0 => ch.is_ascii_alphabetic(),
            _ => ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'),
        })
        && !selector.contains("..")
        && !selector.contains('/')
        && !selector.contains('\\')
        && !["token", "secret", "password", "private", "key-path"]
            .iter()
            .any(|forbidden| selector.to_ascii_lowercase().contains(forbidden))
}

/// Bridge configured candidates into the owner-only Git acquisition lane.
/// Forward the validated, normalized selector to the credential-bound lane.
pub(crate) fn bridge_acquisition_plan(
    resolution: &SourceResolution,
    destination: PathBuf,
    expected_commit: Option<String>,
) -> crate::tools::git_artifact::SourcePlan {
    crate::tools::git_artifact::SourcePlan {
        candidates: resolution
            .candidates
            .iter()
            .map(|candidate| crate::tools::git_artifact::SourceCandidate {
                kind: match candidate.kind.as_str() {
                    "git" => crate::tools::git_artifact::SourceCandidateKind::Git,
                    "local-checkout" => {
                        crate::tools::git_artifact::SourceCandidateKind::LocalCheckout
                    }
                    _ => unreachable!("source resolution admits only supported candidate kinds"),
                },
                locator: candidate.locator.clone(),
                credential_selector: candidate.credential_selector.as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            })
            .collect(),
        reference: resolution.requested_ref.clone(),
        source_policy: resolution.source_policy.clone(),
        destination,
        expected_commit,
        bearer: "owner".to_string(),
    }
}

fn candidate_plan(
    candidate: &SourceCandidate,
    ordinal: usize,
) -> Result<(SourceCandidatePlan, String, Option<String>), String> {
    let (locator, freshness_authority) = match candidate.kind.as_str() {
        "git" => {
            if candidate
                .url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
                || candidate.path.is_some()
            {
                return Err(format!(
                    "source-candidate-invalid component-candidate={ordinal} kind=git"
                ));
            }
            (candidate.url.as_ref().unwrap().trim().to_string(), None)
        }
        "local-checkout" => {
            if candidate
                .path
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
                || candidate.url.is_some()
            {
                return Err(format!(
                    "source-candidate-invalid component-candidate={ordinal} kind=local-checkout"
                ));
            }
            (
                candidate.path.as_ref().unwrap().trim().to_string(),
                Some("external-owner-plane-freshness-not-verified-by-harmonia".to_string()),
            )
        }
        other => {
            return Err(format!(
                "source-candidate-kind-unsupported component-candidate={ordinal} kind={other}"
            ));
        }
    };
    if !locator_is_safe(&locator) {
        return Err(format!(
            "source-candidate-locator-secret-like component-candidate={ordinal}"
        ));
    }
    if let Some(selector) = candidate.credential_selector.as_deref() {
        if !selector_is_safe(selector) {
            return Err(format!(
                "source-credential-selector-invalid component-candidate={ordinal}"
            ));
        }
    }
    Ok((
        SourceCandidatePlan {
            kind: candidate.kind.clone(),
            locator,
            credential_selector: candidate.credential_selector.clone(),
            freshness_authority,
        },
        format!("{}:{ordinal}", candidate.kind),
        candidate.credential_selector.clone(),
    ))
}

/// Resolve one component without mutating local state. Authority selection is
/// explicit and never falls through to a component-name lookup or another form.
pub(crate) fn resolve_source(
    authority: SourceAuthority<'_>,
    component: &str,
    owning_module: &str,
    step_id: &str,
    schema_base: Option<&str>,
    xenia_probe: Option<XeniaReleaseProbe<'_>>,
) -> SourceResolutionReceipt {
    let load_source_seat = || match schema_base {
        Some(base) => crate::atoms::ask::mint_seats::Seat::load(SOURCE_RECEIPT_SCHEMA, base),
        None => crate::atoms::ask::mint_seats::source_resolution(),
    };
    match authority {
        SourceAuthority::ApplianceConfig {
            config_path,
            profile_path,
        } => {
            let mut receipt = resolve_appliance_config_source(
                authority,
                config_path,
                profile_path,
                component,
                owning_module,
                step_id,
            );
            match load_source_seat() {
                Ok(seat) => {
                    validate_receipt_against_seat(&mut receipt, &seat);
                }
                Err(reason) if !reason.starts_with("schema-seat-desync") => {
                    receipt.source_resolution_seat_observation = Some(format!(
                        "source-resolution-seat-unavailable reason={reason}"
                    ));
                }
                Err(blocker) => {
                    receipt.ok = false;
                    receipt.blocker = Some(blocker);
                    receipt.resolution = None;
                    receipt.resolved_revision = None;
                    receipt.digest = None;
                }
            }
            receipt
        }
        SourceAuthority::XeniaEntry { entry_id, entry } => {
            let source_seat = match load_source_seat() {
                Ok(seat) => seat,
                Err(blocker) => {
                    return blocker_receipt(
                        authority,
                        None,
                        default_source_policy(),
                        component,
                        owning_module,
                        step_id,
                        blocker,
                    );
                }
            };
            let mut receipt = resolve_xenia_source(
                authority,
                entry_id,
                entry,
                component,
                owning_module,
                step_id,
                schema_base,
                xenia_probe,
            );
            validate_receipt_against_seat(&mut receipt, &source_seat);
            receipt
        }
    }
}

pub(crate) fn safe_member_pin_blocker(
    observation: &crate::atoms::ask::collective_stamp::StampObservation,
    component: &str,
) -> String {
    if observation.fire_seal.as_ref().is_some_and(|seal| seal.status == "VALID")
        || observation.verdict.as_deref() == Some("VALID")
    {
        format!("wukong-safe-member-term-absent component={component}")
    } else {
        format!(
            "wukong-safe-member-stamp-unavailable component={component} signal={}",
            observation.signal
        )
    }
}

fn resolve_appliance_config_source(
    authority: SourceAuthority<'_>,
    config_path: &Path,
    certificate_path: &Path,
    component: &str,
    owning_module: &str,
    step_id: &str,
) -> SourceResolutionReceipt {
    let certificate = match parse_certificate(certificate_path) {
        Ok(certificate) => certificate,
        Err(blocker) => {
            return blocker_receipt(
                authority,
                None,
                default_source_policy(),
                component,
                owning_module,
                step_id,
                blocker,
            );
        }
    };
    let schema = Some(certificate.schema.clone());
    let source_policy = match validate_source_policy(certificate.source_policy.as_deref()) {
        Ok(policy) => policy,
        Err(blocker) => {
            return blocker_receipt(
                authority,
                schema,
                certificate
                    .source_policy
                    .clone()
                    .unwrap_or_else(default_source_policy),
                component,
                owning_module,
                step_id,
                blocker,
            );
        }
    };
    let observation = crate::atoms::ask::collective_stamp::current_with_fire_seal();
    if let Some(signal @ ("safe-modules-not-a-list" | "appliance-config-malformed")) = observation.list_unreadable() {
        return blocker_receipt(
            authority, schema, source_policy, component, owning_module, step_id, signal.to_owned(),
        );
    }
    let config = match parse_appliance_config(config_path) {
        Ok(config) => config,
        Err(blocker) => {
            return blocker_receipt(
                authority,
                schema,
                source_policy,
                component,
                owning_module,
                step_id,
                blocker,
            );
        }
    };
    let Some(declaration) = config.sources.get(component) else {
        return blocker_receipt(
            authority,
            schema,
            source_policy.clone(),
            component,
            owning_module,
            step_id,
            format!("source-component-undeclared component={component}"),
        );
    };
    let declaration: SourceDeclaration = match serde_json::from_value(declaration.clone()) {
        Ok(declaration) => declaration,
        Err(err) => {
            return blocker_receipt(
                authority,
                schema,
                source_policy.clone(),
                component,
                owning_module,
                step_id,
                format!(
                    "appliance-config-parse-failed {}: {err}",
                    config_path.display()
                ),
            );
        }
    };
    let configured_ref = declaration.reference.trim();
    if configured_ref.is_empty() {
        return blocker_receipt(
            authority,
            schema,
            source_policy.clone(),
            component,
            owning_module,
            step_id,
            format!("source-ref-empty component={component}"),
        );
    }
    if declaration.candidates.is_empty() {
        return receipt(
            authority,
            schema,
            source_policy.clone(),
            component,
            owning_module,
            step_id,
            Some(configured_ref.to_string()),
            Vec::new(),
            Vec::new(),
            Some(format!("source-candidates-empty component={component}")),
            None,
        );
    }

    // Safe membership governs the target independently of source policy.
    let stamped_ref = observation.target(component).map(str::to_owned);
    let mode = observation.member_mode(component);
    if mode == "safe" && stamped_ref.is_none() {
        let mut result = blocker_receipt(
            authority,
            schema,
            source_policy,
            component,
            owning_module,
            step_id,
            safe_member_pin_blocker(&observation, component),
        );
        result.mode = Some(mode);
        return result;
    }
    let requested_ref = if source_policy == "developer" && mode != "safe" {
        "main".to_owned()
    } else {
        stamped_ref.clone().unwrap_or_else(|| configured_ref.to_owned())
    };
    let mut candidates = Vec::new();
    let mut identities = Vec::new();
    let mut selectors = Vec::new();
    for (index, candidate) in declaration.candidates.iter().enumerate() {
        match candidate_plan(candidate, index + 1) {
            Ok((plan, identity, selector)) => {
                candidates.push(plan);
                identities.push(identity);
                if let Some(selector) = selector {
                    selectors.push(selector);
                }
            }
            Err(blocker) => {
                identities.push(format!("{}:{}", candidate.kind, index + 1));
                return receipt(
                    authority,
                    schema,
                    source_policy.clone(),
                    component,
                    owning_module,
                    step_id,
                    Some(requested_ref.clone()),
                    identities,
                    selectors,
                    Some(blocker),
                    None,
                );
            }
        }
    }
    let resolution = SourceResolution {
        schema: SOURCE_PLAN_SCHEMA,
        source_policy: source_policy.clone(),
        component: component.to_string(),
        requested_ref: requested_ref.clone(),
        candidates,
    };
    let mut result = receipt(
        authority,
        schema,
        source_policy,
        component,
        owning_module,
        step_id,
        Some(requested_ref),
        identities,
        selectors,
        None,
        Some(resolution),
    );
    if result.source_policy == "developer" && mode != "safe" {
        result.followed = Some("newest");
        result.blessed_ref = valid_commit(stamped_ref.as_deref())
            .or_else(|| valid_commit(Some(configured_ref)));
    } else if observation.seal_target(component).is_some() {
        result.followed = Some("seal");
    } else if observation.stamp_target(component).is_some() {
        result.followed = Some("stamp");
    } else {
        result.followed = Some("newest");
    }
    result.mode = Some(mode);
    result
}

fn resolve_xenia_source(
    authority: SourceAuthority<'_>,
    entry_id: &str,
    entry: &Value,
    component: &str,
    owning_module: &str,
    step_id: &str,
    schema_base: Option<&str>,
    probe: Option<XeniaReleaseProbe<'_>>,
) -> SourceResolutionReceipt {
    let xenia_seat = match schema_base {
        Some(base) => crate::atoms::ask::mint_seats::Seat::load(XENIA_SCHEMA, base),
        None => crate::atoms::ask::mint_seats::xenia(),
    };
    let xenia_seat = match xenia_seat {
        Ok(seat) => seat,
        Err(blocker) => {
            return blocker_receipt(
                authority,
                None,
                default_source_policy(),
                component,
                owning_module,
                step_id,
                blocker,
            );
        }
    };
    if let Err(blocker) = xenia_seat.validate(entry) {
        return blocker_receipt(
            authority,
            Some(XENIA_SCHEMA.into()),
            default_source_policy(),
            component,
            owning_module,
            step_id,
            blocker,
        );
    }
    if entry.get("id").and_then(Value::as_str) != Some(entry_id) {
        return blocker_receipt(
            authority,
            Some(XENIA_SCHEMA.into()),
            default_source_policy(),
            component,
            owning_module,
            step_id,
            format!("xenia-entry-id-mismatch authority_ref={entry_id}"),
        );
    }
    if component != entry_id {
        return blocker_receipt(
            authority,
            Some(XENIA_SCHEMA.into()),
            default_source_policy(),
            component,
            owning_module,
            step_id,
            format!(
                "xenia-entry-component-mismatch component={component} authority_ref={entry_id}"
            ),
        );
    }
    let Some(source) = entry.get("source").and_then(Value::as_object) else {
        return blocker_receipt(
            authority,
            Some(XENIA_SCHEMA.into()),
            default_source_policy(),
            component,
            owning_module,
            step_id,
            "schema-frozen-kernel-missing appliance.xenia.v1.source".into(),
        );
    };
    let candidates = match source.get("candidates") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) if !items.is_empty() => {
            let mut urls = Vec::new();
            for item in items {
                let url = item.get("url").and_then(Value::as_str);
                if item.get("kind").and_then(Value::as_str) != Some("release")
                    || !item.get("credential_selector").is_none_or(Value::is_null)
                    || !url.is_some_and(|url| crate::atoms::ask::fetch_artifact::external_release_candidate_shape("github-release", url, "artifact").is_ok()) {
                    return blocker_receipt(authority, Some(XENIA_SCHEMA.into()), default_source_policy(), component, owning_module, step_id, "source-road-deferred".into());
                }
                urls.push(url.unwrap().to_owned());
            }
            urls
        }
        Some(_) => return blocker_receipt(authority, Some(XENIA_SCHEMA.into()), default_source_policy(), component, owning_module, step_id, "source-road-deferred".into()),
    };
    if source.get("kind").and_then(Value::as_str) == Some("clone") {
        return blocker_receipt(authority, Some(XENIA_SCHEMA.into()), default_source_policy(), component, owning_module, step_id, "clone-road-retired".into());
    }
    let release_repo = source
        .get("release_repo")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested_ref = source
        .get("ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let (Some(release_repo), Some(requested_ref)) = (release_repo, requested_ref) else {
        return blocker_receipt(
            authority,
            Some(XENIA_SCHEMA.into()),
            default_source_policy(),
            component,
            owning_module,
            step_id,
            "xenia-release-source-incomplete".into(),
        );
    };
    let requested_ref = requested_ref.to_owned();
    let resolution = SourceResolution {
        schema: SOURCE_PLAN_SCHEMA,
        source_policy: "artifact".into(),
        component: component.to_string(),
        requested_ref: requested_ref.to_string(),
        candidates: vec![SourceCandidatePlan {
            kind: "release".into(),
            locator: release_repo.to_string(),
            credential_selector: None,
            freshness_authority: None,
        }],
    };
    let mut result = receipt(
        authority,
        Some(XENIA_SCHEMA.into()),
        "artifact".into(),
        component,
        owning_module,
        step_id,
        Some(requested_ref.to_string()),
        vec!["release:1".into()],
        Vec::new(),
        None,
        Some(resolution),
    );
    let forge_base = probe
        .map(|probe| probe.forge_base)
        .unwrap_or(crate::atoms::ask::fetch_artifact::DEFAULT_FORGE_API_ROOT);
    let artifact_name = probe.map(|probe| probe.artifact_name).unwrap_or(component);
    let profile = probe.and_then(|probe| probe.profile);
    let (asset, sidecar) = match profile {
        Some(profile) => match crate::atoms::ask::fetch_artifact::profile_release_names(
            artifact_name,
            profile,
            None,
            None,
        ) {
            Ok(names) => names,
            Err(blocker) => {
                result.ok = false;
                result.blocker = Some(blocker);
                result.resolution = None;
                return result;
            }
        },
        None => {
            let asset = format!("{artifact_name}-x86_64");
            let sidecar = format!("{asset}.sha256");
            (asset, sidecar)
        }
    };
    result.network_access = true;
    match crate::atoms::ask::fetch_artifact::inspect_release(
        component,
        release_repo,
        &requested_ref,
        forge_base,
        &asset,
        &sidecar,
        schema_base,
        &candidates,
    ) {
        Ok(Some(evidence)) => {
            result.selected_candidate_url = evidence.candidate_url;
            result.resolved_revision = Some(evidence.resolved_revision);
            result.digest = Some(evidence.digest);
            result.version = evidence.version;
            result.selected_release_tag = Some(evidence.release_tag);
        }
        Ok(None) => {
            result.ok = false;
            result.blocker = Some("release-metadata-unavailable".into());
            result.resolution = None;
        }
        Err(blocker) => {
            result.ok = false;
            result.blocker = Some(blocker);
            result.resolution = None;
        }
    }
    result
}

/// Validate every configured source entry before any profile or module execution.
/// An omitted `sources` object is deliberately an empty declaration set, allowing
/// appliance configuration to remain valid until a later slice names consumers.
pub(crate) fn validate_declared_sources(
    certificate_path: &Path,
) -> Result<Vec<SourceResolutionReceipt>, String> {
    let certificate = parse_certificate(certificate_path)?;
    let source_policy = validate_source_policy(certificate.source_policy.as_deref())?;
    let config_path = appliance_config_path();
    let config = parse_appliance_config(&config_path)?;
    let components: Vec<String> = config.sources.keys().cloned().collect();
    let mut receipts = Vec::new();
    for component in components {
        // The optional stamp locator is observational, not a normal Git source
        // candidate or a gate on configured-source validation.
        if component == "wukong-staff" {
            continue;
        }
        let source = &config.sources[&component];
        let candidates = source.get("candidates").and_then(Value::as_array);
        let is_release = candidates.is_some_and(|items| items.iter().any(|item| {
            item.get("kind").and_then(Value::as_str)
                .is_some_and(crate::atoms::ask::fetch_artifact::is_external_release_kind)
        }));
        if is_release {
            let validate = || -> Result<Vec<String>, String> {
                let items = candidates.ok_or("external-release-candidates-missing")?;
                for (index, item) in items.iter().enumerate() {
                    let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
                    if !crate::atoms::ask::fetch_artifact::is_external_release_kind(kind) {
                        if matches!(kind, "git" | "local-checkout") {
                            return Err(format!("external-release-provider-invalid component-candidate={} kind={kind}", index + 1));
                        }
                        return Err(format!("source-candidate-kind-unsupported component-candidate={} kind={kind}", index + 1));
                    }
                }
                if source.get("ref").and_then(Value::as_str) != Some("latest") {
                    return Err("external-release-ref-must-be-latest".into());
                }
                let asset = source.get("asset").and_then(Value::as_str).unwrap_or("");
                let mut identities = Vec::new();
                for (index, item) in items.iter().enumerate() {
                    let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
                    let locator = item.get("url").and_then(Value::as_str).unwrap_or("");
                    if !locator_is_safe(locator) {
                        return Err(format!("source-candidate-locator-secret-like component-candidate={}", index + 1));
                    }
                    if let Some(selector) = item.get("credential_selector").and_then(Value::as_str) {
                        if !selector_is_safe(selector) {
                            return Err(format!("source-credential-selector-invalid component-candidate={}", index + 1));
                        }
                    }
                    crate::atoms::ask::fetch_artifact::external_release_candidate_shape(kind, locator, asset)?;
                    identities.push(format!("{kind}:{}", index + 1));
                }
                Ok(identities)
            };
            let identities = validate().map_err(|blocker| format!(
                "source-validation-blocker component={component} config={} owner_module=engine-plane step_id=appliance-config-source-validation blocker={blocker}",
                config_path.display()
            ))?;
            let mut result = receipt(
                SourceAuthority::ApplianceConfig { config_path: &config_path, profile_path: certificate_path },
                Some(certificate.schema.clone()), source_policy.clone(), &component,
                "engine-plane", "appliance-config-source-validation", Some("latest".into()),
                identities, Vec::new(), None, None,
            );
            result.source_kind = Some("release-binary");
            receipts.push(result);
            continue;
        }
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: &config_path,
                profile_path: certificate_path,
            },
            &component,
            "engine-plane",
            "appliance-config-source-validation",
            None,
            None,
        );
        if let Some(blocker) = resolution.blocker.clone() {
            return Err(format!(
                "source-validation-blocker component={} config={} owner_module={} step_id={} blocker={blocker}",
                resolution.component,
                resolution.authority_ref,
                resolution.owning_module,
                resolution.step_id,
            ));
        }
        receipts.push(resolution);
    }
    Ok(receipts)
}
