use super::Band;
use crate::tools;
use crate::tools::ladder::{LadderManifest, ProjectedRoutineChild, ValidatedStep};
use crate::CmdResult;
use crate::ModuleExecution;
use crate::OperationOutcome;
use crate::{
    LoadedModule, PackageAuthority, Profile, ProfileProjection, SoftwareApplyAuthorization,
    UpdateMode,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::Path;

pub(crate) fn enter(enter: &mut impl FnMut(Band) -> Result<(), String>) -> Result<(), String> {
    enter(Band::PullSource)
}

// Engine-plane source authority resolution.
//
// Appliance configuration remains a data-only resolution path. Xenia-entry
// authority validates its admitted release source and inspects the immutable
// release metadata, artifact, sidecar, and optional release.flag. The caller
// owns persistence and execution.

use serde::{Deserialize, Serialize};
use serde_json::json;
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
        let witness = crate::atoms::projectio::engine_state_witness();
        let _ = crate::atoms::projectio::engine_remove_if(&witness, &self.path, &self.contents, false);
    }
}

fn component_state_key(component: &str) -> String {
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
    let witness = crate::atoms::projectio::engine_state_witness();
    if let Err(error) = crate::atoms::projectio::engine_make_dir(&witness, &state_dir) {
        tracking_error = Some(format!("canary-state-dir: {error}"));
    } else {
        static LOCK_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = LOCK_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let contents = format!("pid={} sequence={sequence}\n", std::process::id()).into_bytes();
        match crate::atoms::projectio::engine_create_new(&witness, &lock_path, &contents, 0o644) {
            Ok(()) => {
                let _lock = CanaryLock { path: lock_path.clone(), contents: contents.clone() };
                let previous: CanaryState = fs::read(&state_path)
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
                    let _ = crate::atoms::projectio::engine_remove_if(&witness, &lock_path, &contents, false);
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
    #[serde(skip)]
    validation_seat: Option<crate::atoms::ask::mint_seats::Seat>,
}

impl SourceResolutionReceipt {
    pub(crate) fn revalidate(&mut self) {
        let Some(seat) = self.validation_seat.take() else {
            self.ok = false;
            self.blocker = Some("source-resolution-seat-unavailable-for-revalidation".into());
            self.resolution = None;
            self.resolved_revision = None;
            self.digest = None;
            self.version = None;
            return;
        };
        validate_receipt_against_seat(self, &seat);
        self.validation_seat = Some(seat);
    }
}

#[cfg(test)]
mod artifact_head_divergence_canary_tests {
    use super::*;
    use std::process::Command;

    fn fixture(name: &str) -> (tempfile::TempDir, PathBuf) {
        let prefix = format!("harmonia-canary-{name}-");
        let root = tempfile::Builder::new().prefix(&prefix).tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "one",
            ])
            .current_dir(&repo)
            .status()
            .unwrap();
        (root, repo)
    }

    fn head(repo: &Path) -> String {
        String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .into()
    }

    #[test]
    fn divergent_pair_reports_gap_and_persistence() {
        let (root, repo) = fixture("divergent");
        let blessed = head(&repo);
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "two",
            ])
            .current_dir(&repo)
            .status()
            .unwrap();
        let current = head(&repo);
        let first = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        let second = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        assert_eq!(first.commit_gap, Some(1));
        assert_eq!(first.diverged, Some(true));
        assert_eq!(second.first_observed, first.first_observed);
        assert!(second.persistence.is_some());
    }

    #[test]
    fn identical_pair_is_not_diverged() {
        let (root, repo) = fixture("identical");
        let commit = head(&repo);
        let receipt = artifact_head_divergence_canary(
            root.path(),
            "component",
            "artifact",
            true,
            Some(&repo),
            Some(&commit),
            Some(&commit),
            None,
        )
        .unwrap();
        assert_eq!(receipt.diverged, Some(false));
        assert_eq!(receipt.commit_gap, Some(0));
    }

    #[test]
    fn missing_pull_head_is_explicitly_unobservable() {
        let (root, repo) = fixture("unknown-head");
        let commit = head(&repo);
        let receipt = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            false,
            Some(&repo),
            Some(&commit),
            Some(&commit),
            None,
        )
        .unwrap();
        assert_eq!(receipt.head_commit, None);
        assert_eq!(receipt.blessed_commit, Some(commit));
        assert_eq!(receipt.diverged, None);
        assert_eq!(
            receipt.unobservable_reason.as_deref(),
            Some("pull-head-unobservable")
        );
    }

    #[test]
    fn arbitrary_binary_bytes_do_not_supply_blessed_identity() {
        let (root, repo) = fixture("binary-identity");
        let commit = head(&repo);
        let binary = root.path().join("installed");
        std::fs::write(&binary, format!("prefix-{commit}-suffix")).unwrap();
        let receipt = artifact_head_divergence_canary(
            root.path(),
            "component",
            "artifact",
            true,
            Some(&repo),
            Some(&commit),
            None,
            Some(&binary),
        )
        .unwrap();
        assert_eq!(receipt.blessed_commit, None);
        assert_eq!(receipt.diverged, None);
        assert_eq!(
            receipt.unobservable_reason.as_deref(),
            Some("blessed-commit-unobservable")
        );
    }

    #[test]
    fn persistence_is_carried_by_state_file() {
        let (root, repo) = fixture("state-file");
        let blessed = head(&repo);
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "two",
            ])
            .current_dir(&repo)
            .status()
            .unwrap();
        let current = head(&repo);
        let first = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        let second = artifact_head_divergence_canary(
            root.path(),
            "component",
            "developer",
            true,
            Some(&repo),
            Some(&current),
            select_blessed_ref(Some(&blessed), Some(&current)).as_deref(),
            None,
        )
        .unwrap();
        assert_eq!(first.first_observed, second.first_observed);
        assert!(root
            .path()
            .join("state/artifact-head-divergence-canary")
            .join(format!("{}.json", component_state_key("component")))
            .is_file());
    }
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
        validation_seat: None,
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
    let text = fs::read_to_string(path)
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
    let text = fs::read_to_string(path)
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
/// Selectors remain metadata until that lane can protect credential-bearing
/// command output and report the selected credential scope correctly.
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
                credential_selector: None,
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
                    receipt.validation_seat = Some(seat);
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
            receipt.validation_seat = Some(source_seat);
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

    // A stamp selects artifact provenance, never the developer build source.
    let observation = crate::atoms::ask::collective_stamp::current_with_fire_seal();
    let stamped_ref = observation.target(component).map(str::to_owned);
    let mode = observation.member_mode(component);
    if source_policy != "developer" && mode == "safe" && stamped_ref.is_none() {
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
    let requested_ref = if source_policy == "developer" {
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
    if result.source_policy == "developer" {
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

pub(crate) fn resolve_source_json(
    authority: SourceAuthority<'_>,
    component: &str,
    owning_module: &str,
    step_id: &str,
    schema_base: Option<&str>,
    xenia_probe: Option<XeniaReleaseProbe<'_>>,
) -> Value {
    let receipt = resolve_source(
        authority,
        component,
        owning_module,
        step_id,
        schema_base,
        xenia_probe,
    );
    let mut value = serde_json::to_value(receipt).unwrap_or_else(|err| {
        json!({
            "schema": SOURCE_RECEIPT_SCHEMA,
            "ok": false,
            "mutation": false,
            "network_access": false,
            "component": component,
            "owning_module": owning_module,
            "step_id": step_id,
            "authority": authority.name(),
            "authority_ref": authority.reference(),
            "resolved_revision": null,
            "digest": null,
            "blocker": format!("source-receipt-serialize-failed: {err}"),
        })
    });
    // A known safe member can refuse without following a source. Keep other omissions as-is.
    if value["mode"] == "safe" && value.get("followed").is_none() {
        value["followed"] = Value::Null;
    }
    value
}

fn string_arg<'a>(args: &'a BTreeMap<String, Value>, name: &str) -> &'a str {
    args.get(name).and_then(Value::as_str).unwrap_or("")
}
fn optional_string_arg<'a>(args: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    args.get(name).and_then(Value::as_str)
}

fn is_sbin_source_sync(step: &ValidatedStep, manifest: &LadderManifest) -> bool {
    manifest.id == "sbin"
        && step.step_id == "sbin-source-sync"
        && string_arg(&step.args, "component") == "sbin"
}

fn is_documentation_source_sync(step: &ValidatedStep, manifest: &LadderManifest) -> bool {
    manifest.id == "documentation"
        && step.step_id == "documentation-source-sync"
        && step.tool == "git-artifact"
        && step.permutation == "sync"
        && string_arg(&step.args, "component") == "documentation"
}

fn path_is_git_checkout(destination_path: &Path, bearer: &str) -> bool {
    let Ok(destination) = destination_path.canonicalize() else {
        return false;
    };
    if !destination.is_dir() {
        return false;
    }
    let Some(cwd) = destination_path.to_str() else {
        return false;
    };
    let request = tools::git_artifact::Request::new(
        None,
        destination_path.to_path_buf(),
        String::new(),
        String::new(),
    )
    .with_bearer(bearer.to_string())
    .with_safe_directory(destination_path.to_path_buf());
    let top_level = crate::atoms::ask::pull_repo::git_observe(
        &request,
        &["rev-parse", "--show-toplevel"],
        Some(cwd),
    );
    top_level.ok
        && Path::new(top_level.stdout.trim())
            .canonicalize()
            .is_ok_and(|resolved| resolved == destination)
}

fn destination_is_git_checkout(plan: &tools::git_artifact::SourcePlan) -> bool {
    path_is_git_checkout(&plan.destination, &plan.bearer)
}

fn sbin_prerequisite_refusals(
    manifest: &LadderManifest,
    projected_steps: &[ValidatedStep],
) -> Vec<(String, String)> {
    if manifest.id != "sbin" {
        return Vec::new();
    }
    let source_step = projected_steps
        .iter()
        .find(|step| is_sbin_source_sync(step, manifest));
    let mut refusals = Vec::new();

    if let Some(source_step) = source_step {
        let source_path = optional_string_arg(&source_step.args, "path")
            .or_else(|| optional_string_arg(&source_step.args, "source_dir"))
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from);
        match source_path {
            Some(path) if path_is_git_checkout(&path, "owner") => {}
            Some(path) => refusals.push((
                source_step.step_id.clone(),
                format!("sbin-source-checkout-required {}", path.display()),
            )),
            None => refusals.push((
                source_step.step_id.clone(),
                "sbin-source-checkout-required path-missing".into(),
            )),
        }
    } else {
        refusals.push((
            "sbin-source-sync".into(),
            "sbin-source-checkout-required step-missing".into(),
        ));
    }

    let venv_step = projected_steps
        .iter()
        .find(|step| step.step_id == "caduceus-venv-converge" && step.tool == "venv");
    let venv_path = venv_step
        .and_then(|step| optional_string_arg(&step.args, "venv"))
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    match venv_path {
        Some(path) => {
            if let Err(refusal) = crate::atoms::ask::build_venv::validate_installed_venv(&path) {
                refusals.push(("caduceus-venv-converge".into(), refusal));
            }
        }
        None => refusals.push((
            "caduceus-venv-converge".into(),
            "sbin-venv-absent-or-invalid path-missing".into(),
        )),
    }

    let shelf_step = projected_steps.iter().find(|step| {
        step.step_id == "sbin-source-shelf-sweep"
            && step.tool == "files"
            && step.permutation == "source-shelf-sweep"
    });
    let shelf_path = shelf_step
        .and_then(|step| optional_string_arg(&step.args, "target_shelf"))
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from);
    match shelf_path {
        Some(path) => {
            if let Err(refusal) =
                crate::atoms::r#do::source_shelf::validate_sbin_installed_target_shelf(&path)
            {
                refusals.push(("sbin-source-shelf-sweep".into(), refusal));
            }
        }
        None => refusals.push((
            "sbin-source-shelf-sweep".into(),
            "sbin-source-shelf-birth-install-required path-missing".into(),
        )),
    }

    refusals
}

pub(crate) fn execute_git_artifact_step(
    step: &ValidatedStep,
    manifest: &LadderManifest,
    module_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let source_plan = routine_source_plan(step, manifest)?;
    let checkout_signal = if is_sbin_source_sync(step, manifest) {
        Some("sbin-source-checkout-required")
    } else if is_documentation_source_sync(step, manifest) {
        Some("documentation-source-checkout-required")
    } else {
        None
    };
    let missing_checkout =
        checkout_signal.filter(|_| !destination_is_git_checkout(&source_plan));
    let outcome = if let Some(signal) = missing_checkout {
        tools::git_artifact::SourceOutcome {
            ok: false,
            changed: false,
            receipt: tools::git_artifact::SourceReceipt {
                attempts: Vec::new(),
                served_index: None,
                resolved_commit: None,
                promotion: signal.to_string(),
            },
        }
    } else if apply {
        crate::pull_repo::acquire_source(&source_plan, invocation)
    } else {
        tools::git_artifact::SourceOutcome {
            ok: true,
            changed: false,
            receipt: tools::git_artifact::SourceReceipt {
                attempts: Vec::new(),
                served_index: None,
                resolved_commit: None,
                promotion: "planned source acquisition".to_string(),
            },
        }
    };
    let command = source_outcome_command(&outcome);
    crate::write_tool_receipt(
        module_dir,
        &step.step_id,
        "git-artifact",
        "sync",
        &OperationOutcome {
            ok: outcome.ok,
            changed: outcome.changed,
            skipped: !apply,
            message: outcome.receipt.promotion.clone(),
            command: Some(command.clone()),
        },
    )?;
    crate::atoms::attest::pull_repo::write_receipts_with_truth(
        module_dir, &step.step_id, &outcome.receipt, &command, outcome.ok, outcome.changed,
    )?;
    Ok(OperationOutcome {
        ok: outcome.ok,
        changed: outcome.changed,
        skipped: !apply,
        message: outcome.receipt.promotion,
        command: Some(command),
    })
}

fn routine_source_plan_with_blessed_ref(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<(tools::git_artifact::SourcePlan, Option<String>), String> {
    let component = string_arg(&step.args, "component");
    if component.trim().is_empty() {
        return Err(format!(
            "source-component-missing module={} step_id={}",
            manifest.id, step.step_id
        ));
    }
    let destination = optional_string_arg(&step.args, "path")
        .or_else(|| optional_string_arg(&step.args, "source_dir"))
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "source-destination-missing module={} step_id={}",
                manifest.id, step.step_id
            )
        })?;
    let certificate = crate::device_profile_certificate_path();
    let config = appliance_config_path();
    let config_resolution = crate::bands::pull_source::resolve_source(
        crate::bands::pull_source::SourceAuthority::ApplianceConfig {
            config_path: &config,
            profile_path: &certificate,
        },
        component,
        &manifest.id,
        &step.step_id,
        None,
        None,
    );
    // Carry the exact validated value from this receipt before resolution is
    // reduced to the acquisition plan. Do not re-read or infer it later.
    let blessed_ref = config_resolution.blessed_ref.clone();
    if let Some(blocker) = config_resolution.blocker {
        return Err(format!(
            "source-resolution-blocked module={} step_id={} component={} blocker={blocker}",
            manifest.id, step.step_id, component
        ));
    }
    let resolution = config_resolution.resolution.ok_or_else(|| {
        format!(
            "source-resolution-blocked module={} step_id={} component={} blocker=source-resolution-plan-missing",
            manifest.id, step.step_id, component
        )
    })?;
    let expected_commit = expected_commit_for_resolution(&resolution);
    let plan = crate::bands::pull_source::bridge_acquisition_plan(
        &resolution,
        PathBuf::from(destination),
        expected_commit,
    );
    Ok((plan, blessed_ref))
}

pub(crate) fn routine_source_plan(
    step: &ValidatedStep,
    manifest: &LadderManifest,
) -> Result<tools::git_artifact::SourcePlan, String> {
    routine_source_plan_with_blessed_ref(step, manifest).map(|(plan, _)| plan)
}

pub(crate) fn execute_source(
    plan: &tools::git_artifact::SourcePlan,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> tools::git_artifact::SourceOutcome {
    if apply {
        return crate::pull_repo::acquire_source(plan, invocation);
    }
    if let Some(outcome) = crate::pull_repo::observe_source(plan) {
        return outcome;
    }
    let local = crate::atoms::ask::pull_repo::source_head(&plan.destination, &plan.bearer);
    let resolved_commit = local
        .ok
        .then(|| local.stdout.trim().to_string())
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    tools::git_artifact::SourceOutcome {
        ok: true,
        changed: false,
        receipt: tools::git_artifact::SourceReceipt {
            attempts: Vec::new(),
            served_index: None,
            resolved_commit,
            promotion: "planned source acquisition".into(),
        },
    }
}

/// Execute the complete PullSource band lifecycle for one projected module.
/// Selection, preconditions, authority gating, failure policy, and accumulation
/// intentionally live here rather than in the ladder compatibility executor.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_manifest_band(
    manifest: &LadderManifest,
    module_dir: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
    mode_apply: bool,
    routine_states: &mut BTreeMap<String, crate::ModuleWalkState>,
    projected_steps: &[ValidatedStep],
    projected_routines: &BTreeMap<String, Vec<ProjectedRoutineChild>>,
    halted_steps: &mut crate::bands::HaltedSteps,
) -> Result<ModuleExecution, String> {
    crate::atoms::attest::prepare_receipt_parent(module_dir)?;
    let mut result = ModuleExecution {
        ok: true,
        changed: false,
        operation_count: 0,
        first_missing_signal: None,
        placements: Vec::new(),
    };
    if mode_apply {
        let refusals = sbin_prerequisite_refusals(manifest, projected_steps);
        if !refusals.is_empty() {
            result.ok = false;
            result.operation_count += 1;
            for (step_id, message) in refusals {
                result
                    .first_missing_signal
                    .get_or_insert_with(|| format!("step_id={step_id} defect={message}"));
                result.placements.push(serde_json::json!({
                    "step_id": format!("{step_id}#preflight"),
                    "tool": "sbin-prerequisites",
                    "permutation": "observe",
                    "band": "PullSource",
                    "status": "blocked",
                    "ok": false,
                    "changed": false,
                    "message": message,
                    "module": manifest.id,
                    "precondition_for": step_id
                }));
            }
            for step in projected_steps {
                crate::bands::halt_step(
                    halted_steps,
                    &manifest.id,
                    &step.step_id,
                    crate::bands::Band::PullSource,
                );
            }
        }
    }
    for step in projected_steps {
        if step.tool == "routine" {
            let children = projected_routines
                .get(&step.step_id)
                .ok_or_else(|| "routine-step-missing".to_string())?;
            if !children
                .iter()
                .any(|child| child.band == crate::bands::Band::PullSource)
            {
                continue;
            }
        } else if crate::tools::routine::placement_for_step(step)? != crate::bands::Band::PullSource
        {
            continue;
        }
        if crate::bands::step_halted(halted_steps, &manifest.id, &step.step_id) {
            let origin_band = halted_steps
                .get(&(manifest.id.clone(), step.step_id.clone()))
                .cloned()
                .expect("halted step retains its originating band");
            result.placements.push(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"PullSource","status":"blocked","blocked_by":{"step_id":step.step_id,"origin_band":origin_band},"module":manifest.id}));
            continue;
        }
        if let Some(precondition) = if step.tool == "routine" {
            None
        } else {
            crate::tools::routine::command_precondition(&step.args)?
        } {
            result.operation_count += 1;
            let probe = crate::bands::compare::execute_command_precondition(
                step,
                &precondition,
                manifest,
                module_dir,
            )?;
            result.placements.push(serde_json::json!({"step_id":format!("{}#precondition", step.step_id),"tool":step.tool,"permutation":step.permutation,"band":"PullSource","status":if probe.ok {"completed"} else {"blocked"},"ok":probe.ok,"changed":probe.changed,"skipped":probe.skipped,"message":probe.message,"command":probe.command,"module":manifest.id,"precondition_for":step.step_id}));
            if !probe.ok {
                result.ok = false;
                let detail = probe
                    .command
                    .as_ref()
                    .map(|r| format!("exit_code={} stderr={}", r.code, r.stderr))
                    .unwrap_or_else(|| probe.message.clone());
                let signal = format!(
                    "step_id={} state=blocked probe_error={detail}",
                    step.step_id
                );
                result.first_missing_signal.get_or_insert(signal);
                if manifest.isolation.as_deref() == Some("per-step") {
                    crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::PullSource);
                    continue;
                }
                break;
            }
        }
        result.operation_count += 1;
        let outcome = if step.tool == "routine" {
            crate::tools::routine::execute_routine(
                step,
                manifest,
                module_dir,
                auth,
                pa,
                mode_apply,
                key,
                Some(routine_states),
                crate::bands::Band::PullSource,
                projected_routines
                    .get(&step.step_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
        } else {
            crate::tools::routine::execute_validated_step(
                step, manifest, module_dir, auth, pa, false, key, None,
            )?
        };
        if step.tool == "routine" {
            let routine = routine_states
                .get(&step.step_id)
                .ok_or_else(|| "routine-state-missing".to_string())?;
            for child in projected_routines
                .get(&step.step_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if child.band != crate::bands::Band::PullSource {
                    continue;
                }
                let receipt = routine
                    .children
                    .iter()
                    .find(|r| r.get("name").and_then(Value::as_str) == Some(child.name.as_str()))
                    .ok_or_else(|| format!("routine-child-receipt-missing-{}", child.name))?;
                result.placements.push(serde_json::json!({"step_id":child.name,"tool":child.tool,"permutation":child.permutation,"band":"PullSource","status":receipt.get("state").and_then(Value::as_str).unwrap_or("failed"),"ok":receipt.get("ok").and_then(Value::as_bool).unwrap_or(false),"changed":receipt.get("changed").and_then(Value::as_bool).unwrap_or(false),"module":manifest.id,"routine":step.step_id}));
            }
        } else {
            result.placements.push(serde_json::json!({"step_id":step.step_id,"tool":step.tool,"permutation":step.permutation,"band":"PullSource","status":if outcome.ok {"completed"} else {"failed"},"ok":outcome.ok,"changed":outcome.changed,"skipped":outcome.skipped,"message":outcome.message,"command":outcome.command,"module":manifest.id}));
        }
        result.changed |= outcome.changed;
        if !outcome.ok {
            result.ok = false;
            result.first_missing_signal.get_or_insert_with(|| {
                format!("step_id={} defect={}", step.step_id, outcome.message)
            });
            if manifest.isolation.as_deref() == Some("per-step") {
                crate::bands::halt_step(halted_steps, &manifest.id, &step.step_id, crate::bands::Band::PullSource);
            }
            if step.on_failure == crate::tools::ladder::OnFailure::Stop
                && manifest.isolation.as_deref() != Some("per-step")
            {
                break;
            }
        }
    }
    Ok(result)
}

fn expected_commit_for_resolution(resolution: &SourceResolution) -> Option<String> {
    if resolution.source_policy == "developer" {
        return None;
    }
    if let Some(source_sha) = crate::atoms::ask::collective_stamp::target_sha(&resolution.component) {
        return Some(source_sha);
    }
    if resolution.source_policy == "artifact" {
        crate::tools::git_artifact::source_sha_from_release_tag(&resolution.requested_ref)
            .map(str::to_owned)
    } else {
        None
    }
}

use crate::receipts::event;
pub(crate) fn execute_manifest_modules(
    profile: &Profile,
    receipt_dir: &Path,
    mode: &UpdateMode,
    mode_apply: bool,
    disabled_modules: &BTreeSet<String>,
    projection: &ProfileProjection,
    states: &mut BTreeMap<String, ModuleExecution>,
    routines: &mut BTreeMap<String, BTreeMap<String, crate::ModuleWalkState>>,
    halted: &mut BTreeSet<String>,
    halted_steps: &mut crate::bands::HaltedSteps,
    module_count: &mut usize,
    operation_count: &mut usize,
    changed: &mut bool,
    ok: &mut bool,
    first_missing_signal: &mut String,
    events: &mut crate::receipts::EventSink,
) -> Result<(), String> {
    for module_id in &profile.modules {
        if disabled_modules.contains(module_id)
            || halted.contains(module_id)
            || projection.authority_excluded.contains(module_id)
        {
            continue;
        }
        let Some(projected) = projection.modules.get(module_id) else {
            let err = projection
                .errors
                .get(module_id)
                .cloned()
                .unwrap_or_else(|| format!("module-not-in-projection-{module_id}"));
            let state = states.entry(module_id.clone()).or_insert(ModuleExecution {
                ok: true,
                changed: false,
                operation_count: 0,
                first_missing_signal: None,
                placements: Vec::new(),
            });
            state.ok = false;
            state.first_missing_signal.get_or_insert(err.clone());
            halted.insert(module_id.clone());
            if !projection.outside_set(module_id, mode_apply) { *ok = false; }
            if *first_missing_signal == "none" {
                *first_missing_signal = err.clone();
            }
            event(events, "module-rejected", false, &err)?;
            continue;
        };
        let per_step_isolation = matches!(
            &projected.loaded,
            LoadedModule::Ladder(manifest) if manifest.isolation.as_deref() == Some("per-step")
        );
        *module_count = profile.modules.len();
        let result = match &projected.loaded {
            LoadedModule::Ladder(manifest) => {
                let _shadow_module = crate::atoms::r#do::ritual::scope_shadow_module(&manifest.id);
                execute_manifest_band(
                    manifest,
                    &receipt_dir.join("modules").join(module_id),
                    mode.software_authorization(),
                    profile.package_authority.as_ref(),
                    mode.invocation(),
                    mode_apply,
                    routines.entry(module_id.clone()).or_default(),
                    &projected.steps,
                    &projected.routines,
                    halted_steps,
                )
            }
            LoadedModule::Sidecar(_) => Err("module-sidecar-not-band-executable".to_string()),
        };
        let state = states.entry(module_id.clone()).or_insert(ModuleExecution {
            ok: true,
            changed: false,
            operation_count: 0,
            first_missing_signal: None,
            placements: Vec::new(),
        });
        match result {
            Ok(part) => {
                state.operation_count += part.operation_count;
                state.changed |= part.changed;
                state.placements.extend(part.placements);
                *operation_count += part.operation_count;
                *changed |= part.changed;
                if !part.ok {
                    state.ok = false;
                    state.first_missing_signal = state
                        .first_missing_signal
                        .take()
                        .or(part.first_missing_signal);
                    if !projection.outside_set(module_id, mode_apply) { *ok = false; }
                    if !per_step_isolation {
                        halted.insert(module_id.clone());
                    }
                    if *first_missing_signal == "none" {
                        *first_missing_signal = state
                            .first_missing_signal
                            .clone()
                            .unwrap_or_else(|| format!("module-failed-{module_id}"));
                    }
                }
                event(
                    events,
                    "module-band",
                    part.ok,
                    &format!(
                        "{} band=PullSource steps={}",
                        module_id, part.operation_count
                    ),
                )?;
            }
            Err(err) => {
                state.ok = false;
                state.first_missing_signal.get_or_insert(err.clone());
                if !per_step_isolation {
                    halted.insert(module_id.clone());
                }
                if !projection.outside_set(module_id, mode_apply) { *ok = false; }
                if *first_missing_signal == "none" {
                    *first_missing_signal = err.clone();
                }
                event(events, "module-rejected", false, &err)?;
            }
        }
    }
    Ok(())
}

fn routine_source_outputs(
    plan: &tools::git_artifact::SourcePlan,
    outcome: &tools::git_artifact::SourceOutcome,
    blessed_ref: Option<&str>,
) -> BTreeMap<String, serde_json::Value> {
    let mut out: BTreeMap<String, serde_json::Value> = [
        ("path".into(), serde_json::json!(plan.destination)),
        ("changed".into(), serde_json::json!(outcome.changed)),
        ("source_reference".into(), serde_json::json!(plan.reference)),
        ("source_remote".into(), serde_json::json!(plan.reference)),
    ]
    .into_iter()
    .collect();
    if plan.source_policy == "developer" {
        out.insert("source_policy".into(), serde_json::json!("developer"));
    }
    // Preserve receipt provenance in the executed child context.
    if let Some(blessed_ref) = blessed_ref {
        out.insert("blessed_ref".into(), serde_json::json!(blessed_ref));
    }
    if let Some(commit) = outcome.receipt.resolved_commit.clone() {
        out.insert("resolved_commit".into(), serde_json::json!(commit));
    }
    out
}

pub(crate) fn source_outcome_command(outcome: &tools::git_artifact::SourceOutcome) -> CmdResult {
    CmdResult {
        ok: outcome.ok,
        code: if outcome.ok { 0 } else { 1 },
        stdout: outcome.receipt.promotion.clone(),
        stderr: if outcome.ok {
            String::new()
        } else {
            outcome.receipt.promotion.clone()
        },
    }
}

pub(crate) fn execute_routine_child(
    tool: &str,
    requested_permutation: Option<&str>,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
    manifest: &crate::tools::ladder::LadderManifest,
    receipt_dir: &std::path::Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<
    (
        crate::OperationOutcome,
        std::collections::BTreeMap<String, serde_json::Value>,
    ),
    String,
> {
    let contract =
        crate::tools::get(tool).ok_or_else(|| format!("routine-tool-not-found-{tool}"))?;
    let permutation = requested_permutation
        .and_then(|name| contract.permutation(name))
        .or_else(|| contract.permutations.first())
        .ok_or_else(|| format!("routine-tool-no-permutation-{tool}"))?;
    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    let name = tool.to_string();
    match tool {
        "pull-repo" => {
            if args.get("authority").and_then(Value::as_str) == Some("xenia-entry") {
                let entry_id = args
                    .get("entry_id")
                    .and_then(Value::as_str)
                    .ok_or("xenia-entry-id-missing")?;
                let entry = args.get("entry").ok_or("xenia-entry-missing")?;
                let artifact_name = args
                    .get("artifact_name")
                    .and_then(Value::as_str)
                    .unwrap_or(entry_id);
                let resolution = resolve_source(
                    SourceAuthority::XeniaEntry { entry_id, entry },
                    entry_id,
                    &manifest.id,
                    &name,
                    args.get("schema_base").and_then(Value::as_str),
                    Some(XeniaReleaseProbe {
                        forge_base: crate::atoms::ask::fetch_artifact::DEFAULT_FORGE_API_ROOT,
                        artifact_name,
                        profile: None,
                    }),
                );
                if let Some(blocker) = resolution.blocker.clone() {
                    return Err(blocker);
                }
                let resolved = resolution
                    .resolved_revision
                    .clone()
                    .ok_or("xenia-resolved-revision-missing")?;
                let digest = resolution.digest.clone().ok_or("xenia-digest-missing")?;
                let mut outputs = BTreeMap::from([
                    (
                        "path".into(),
                        json!(args.get("path").and_then(Value::as_str)),
                    ),
                    (
                        "source_reference".into(),
                        json!(entry.pointer("/source/ref").and_then(Value::as_str)),
                    ),
                    (
                        "source_remote".into(),
                        json!(entry
                            .pointer("/source/release_repo")
                            .and_then(Value::as_str)),
                    ),
                    ("resolved_commit".into(), json!(resolved)),
                    (
                        "resolved_revision".into(),
                        json!(resolution.resolved_revision),
                    ),
                    ("digest".into(), json!(digest)),
                    ("release_tag".into(), json!(resolution.selected_release_tag)),
                    (
                        "version".into(),
                        resolution.version.clone().unwrap_or(Value::Null),
                    ),
                    ("road".into(), json!("artifact")),
                    ("digest_supplier".into(), json!("release")),
                    ("authority".into(), json!("xenia-entry")),
                    ("entry_id".into(), json!(entry_id)),
                    ("entry".into(), entry.clone()),
                    ("source_policy".into(), json!("artifact")),
                    ("changed".into(), json!(false)),
                ]);
                outputs.insert("source".into(), json!(if resolution.selected_candidate_url.is_some() { "candidate" } else { "forge" }));
                outputs.insert("candidate_url".into(), json!(resolution.selected_candidate_url));
                return Ok((
                    OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: false,
                        message: "xenia-source-resolved".into(),
                        command: None,
                    },
                    outputs,
                ));
            }
            let step = crate::tools::ladder::ValidatedStep {
                step_id: name.clone(),
                tool: tool.into(),
                permutation: permutation.name.into(),
                args: args.clone(),
                on_failure: crate::tools::ladder::OnFailure::Stop,
            };
            let (plan, blessed_ref) =
                crate::bands::pull_source::routine_source_plan_with_blessed_ref(&step, manifest)?;
            let o = crate::bands::pull_source::execute_source(&plan, apply, invocation);
            let out = routine_source_outputs(&plan, &o, blessed_ref.as_deref());
            let result = OperationOutcome {
                ok: o.ok,
                changed: o.changed,
                skipped: !apply,
                message: o.receipt.promotion.clone(),
                command: None,
            };
            crate::write_json(
                &receipt_dir.join(format!("{name}.json")),
                &serde_json::json!({"schema":"harmonia.routine_tool.receipt.v1","ok":o.ok,"changed":o.changed,"skipped":!apply,"promotion":o.receipt.promotion}),
            )?;
            crate::pull_repo::attest_source(&receipt_dir.join("pull-repo"), &o)?;
            Ok((result, out))
        }
        _ => Err(format!("routine-tool-not-summonable-{tool}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn appliance_config_fixture(
        discriminator: &str,
        component: &str,
        selector: Option<&str>,
    ) -> (tempfile::NamedTempFile, tempfile::NamedTempFile) {
        let config_prefix = format!("harmonia-appliance-config-{discriminator}-");
        let config = tempfile::Builder::new()
            .prefix(&config_prefix)
            .suffix(".json")
            .tempfile()
            .unwrap();
        let profile_prefix = format!("harmonia-device-profile-{discriminator}-");
        let profile = tempfile::Builder::new()
            .prefix(&profile_prefix)
            .suffix(".json")
            .tempfile()
            .unwrap();
        let selector = selector
            .map(|value| format!(",\"credential_selector\":\"{value}\""))
            .unwrap_or_default();
        std::fs::write(
            config.path(),
            format!(
                r#"{{"sources":{{"{component}":{{"ref":"main","candidates":[{{"kind":"git","url":"https://git.home.arpa/HOMESERVERSLTD/{component}.git"{selector}}}]}}}}}}"#
            ),
        )
        .unwrap();
        std::fs::write(
            profile.path(),
            r#"{"schema":"homeserver.device-profile.v1","source_policy":"developer"}"#,
        )
        .unwrap();
        (config, profile)
    }

    #[test]
    fn developer_source_policy_resolves_from_appliance_config_and_device_profile() {
        let (config_path, profile_path) = appliance_config_fixture(
            "developer_source_policy_resolves_from_appliance_config_and_device_profile",
            "harmonia",
            None,
        );
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "harmonia",
            "test",
            "source",
            None,
            None,
        );
        assert!(resolution.ok);
        assert_eq!(resolution.source_policy, "developer");
        assert_eq!(
            resolution.certificate_path,
            profile_path.path().display().to_string()
        );
        assert_eq!(resolution.resolution.unwrap().requested_ref, "main");
    }

    #[test]
    fn undeclared_component_is_hard_blocked() {
        let (config_path, profile_path) =
            appliance_config_fixture("undeclared_component_is_hard_blocked", "harmonia", None);
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "sbin",
            "test",
            "source",
            None,
            None,
        );
        assert_eq!(
            resolution.blocker.as_deref(),
            Some("source-component-undeclared component=sbin")
        );
    }

    #[test]
    fn valid_selector_is_carried_in_receipt_but_stripped_from_git_plan() {
        let (config_path, profile_path) = appliance_config_fixture(
            "valid_selector_is_carried_in_receipt_but_stripped_from_git_plan",
            "harmonia",
            Some("owner-forge-ssh"),
        );
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "harmonia",
            "test",
            "source",
            None,
            None,
        );
        assert_eq!(resolution.credential_selectors, vec!["owner-forge-ssh"]);
        let plan = bridge_acquisition_plan(
            &resolution.resolution.unwrap(),
            PathBuf::from("/var/lib/harmonia/source"),
            None,
        );
        assert_eq!(plan.bearer, "owner");
        assert!(plan
            .candidates
            .iter()
            .all(|candidate| candidate.credential_selector.is_none()));
    }

    #[test]
    fn invalid_selector_is_blocked() {
        let (config_path, profile_path) = appliance_config_fixture(
            "invalid_selector_is_blocked",
            "harmonia",
            Some("../secret"),
        );
        let resolution = resolve_source(
            SourceAuthority::ApplianceConfig {
                config_path: config_path.path(),
                profile_path: profile_path.path(),
            },
            "harmonia",
            "test",
            "source",
            None,
            None,
        );
        assert_eq!(
            resolution.blocker.as_deref(),
            Some("source-credential-selector-invalid component-candidate=1")
        );
    }

    #[test]
    fn expected_commit_accepts_sha_prefixed_and_bare_artifact_refs_only() {
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let resolution = |source_policy: &str, requested_ref: String| SourceResolution {
            schema: SOURCE_RECEIPT_SCHEMA,
            source_policy: source_policy.to_string(),
            component: "harmonia".to_string(),
            requested_ref,
            candidates: vec![],
        };

        assert_eq!(
            expected_commit_for_resolution(&resolution("artifact", format!("sha-{source_sha}"))),
            Some(source_sha.to_string())
        );
        assert_eq!(
            expected_commit_for_resolution(&resolution("artifact", source_sha.to_string())),
            Some(source_sha.to_string())
        );
        assert_eq!(
            expected_commit_for_resolution(&resolution("artifact", "sha-not-a-commit".into())),
            None
        );
        assert_eq!(
            expected_commit_for_resolution(&resolution("developer", format!("sha-{source_sha}"))),
            None
        );
    }
}
