use super::Band;
use std::path::Path;

use crate::module_dispatch::ModuleExecution;

#[path = "schedule.rs"]
pub(crate) mod schedule;

pub(crate) fn enter(enter: &mut impl FnMut(Band) -> Result<(), String>) -> Result<(), String> {
    enter(Band::RenewSelf)
}

/// Renew-self band entry point for the existing engine-preflight implementation.
pub(crate) fn run(
    module_root: &Path,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<ModuleExecution, String> {
    let _content_prior_head_guard = crate::receipts::ContentPriorHeadGuard::enter();
    clear_content_prior_head();
    #[cfg(feature = "test-facade")]
    let outcome = if env::var(RENEW_SELF_FIXTURE_ENV).as_deref() == Ok("ground-two-pass-v1") {
        run_ground_fixture_preflight(module_root, receipt_dir, apply, invocation)
    } else {
        run_engine_preflight(module_root, receipt_dir, apply, invocation)
    };
    #[cfg(not(feature = "test-facade"))]
    let outcome = run_engine_preflight(module_root, receipt_dir, apply, invocation);
    let mut execution = outcome?;
    let disposition = if execution.ok { "completed" } else { "failed" };
    execution.record_stamp("RenewSelf", "harmonia", "preflight", "renew-self", "", disposition);
    Ok(execution)
}

#[cfg(feature = "test-facade")]
fn canonical_path_with_missing_tail(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("renew-self-fixture-path-not-absolute".into());
    }
    let mut existing = path;
    let mut tail = Vec::new();
    while !crate::atoms::ask::exists(existing) {
        let name = existing
            .file_name()
            .ok_or_else(|| "renew-self-fixture-path-no-existing-ancestor".to_string())?;
        tail.push(name.to_os_string());
        existing = existing
            .parent()
            .ok_or_else(|| "renew-self-fixture-path-no-existing-ancestor".to_string())?;
    }
    let mut canonical = crate::atoms::ask::canonicalize_path(existing)
        .map_err(|error| format!("renew-self-fixture-path-canonicalize-failed: {error}"))?;
    for part in tail.iter().rev() {
        canonical.push(part);
    }
    Ok(canonical)
}

#[cfg(feature = "test-facade")]
fn run_ground_fixture_preflight(
    module_root: &Path,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<ModuleExecution, String> {
    if !apply || invocation.is_none() {
        return Err("renew-self-fixture-requires-apply-invocation".into());
    }
    let receipt = canonical_path_with_missing_tail(receipt_dir)?;
    let fixture_root = receipt
        .ancestors()
        .find(|path| path.file_name().and_then(|name| name.to_str()) == Some("fixture-receipts"))
        .ok_or_else(|| "renew-self-fixture-receipts-root-absent".to_string())?;
    let fixture_root = crate::atoms::ask::canonicalize_path(fixture_root)
        .map_err(|error| format!("renew-self-fixture-root-canonicalize-failed: {error}"))?;
    let ground = std::env::current_dir()
        .and_then(|path| crate::atoms::ask::canonicalize_path(&path))
        .map_err(|error| format!("renew-self-fixture-ground-canonicalize-failed: {error}"))?;
    if fixture_root != ground.join("fixture-receipts") {
        return Err("renew-self-fixture-root-not-current-ground".into());
    }
    let module = canonical_path_with_missing_tail(module_root)?;
    let install_bin = canonical_path_with_missing_tail(&engine_install_bin())?;
    let staged = canonical_path_with_missing_tail(&staged_bin())?;
    let source_root = canonical_path_with_missing_tail(&engine_source_root())?;
    for (label, path) in [
        ("receipt", &receipt),
        ("module", &module),
        ("installed", &install_bin),
        ("staged", &staged),
        ("source", &source_root),
    ] {
        if !path.starts_with(&fixture_root) {
            return Err(format!("renew-self-fixture-{label}-path-outside-ground"));
        }
    }
    crate::atoms::attest::prepare_receipt_parent(&receipt)?;
    let staged_sha = sha256_file(&staged)
        .map_err(|error| format!("renew-self-fixture-staged-digest-failed: {error}"))?;
    let install_before = install_bin_fingerprint(&install_bin);
    let preflight_dir = receipt.join("engine-preflight");
    crate::atoms::attest::prepare_receipt_parent(&preflight_dir)?;
    if !self_update_reexec_guard_active()
        && env::var("HARMONIA_RENEW_SELF_FIXTURE_HANDOFF_COLLISION").as_deref() == Ok("1")
    {
        fs::create_dir(preflight_dir.join("self-update-reexec.generation-1.json"))
            .map_err(|error| format!("renew-self-fixture-handoff-collision-create-failed: {error}"))?;
    }
    post_stage_preflight(
        module_root,
        &preflight_dir,
        &install_bin,
        &staged,
        install_before,
        crate::COMPILED_COMPONENT.to_string(),
        None,
        None,
        true,
        invocation,
        Some("ground-fixture".into()),
        None,
        None,
        1,
        false,
        "none".into(),
        Some(staged_sha),
        None,
        |plan, authorization, invocation| crate::tools::files::internal_replace_process(plan, authorization, invocation),
    )
}

/// Only this proof result is safe to defer until StageProfile has molted the
/// installed module root. All other preflight failures retain normal semantics.
pub(crate) fn is_stale_staged_validation_failure(execution: &ModuleExecution) -> bool {
    matches!(
        execution.first_missing_signal.as_deref(),
        Some("engine-proof-validate-ladder-failed") | Some("engine-proof-plan-run-failed")
    )
}

mod acquire;
mod build_identity;
mod promote;
mod reexec_handoff;
mod release_candidates;

pub(crate) use acquire::*;
pub(crate) use build_identity::*;
pub(crate) use promote::*;
pub(crate) use reexec_handoff::*;
pub(crate) use release_candidates::*;

use crate::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;

pub(crate) const PREFLIGHT_SCHEMA: &str = "harmonia.engine.preflight.v1";
#[cfg(feature = "test-facade")]
const RENEW_SELF_FIXTURE_ENV: &str = "HARMONIA_RENEW_SELF_FIXTURE";
#[cfg(test)]
mod release_transport_tests {
    use super::{
        SELF_UPDATE_REEXEC_ENV, build_environment_for_source_head, build_environment_sha,
        capture_build_environment, emit_preflight_receipt, engine_source_gate,
        engine_source_gate_for_component, engine_source_gate_for_component_at,
        ignored_engine_component, ignored_engine_component_receipt_line, install_bin_fingerprint,
        promote_staged_binary, promotion_changed, release_identity_from_candidate,
        rollback_process_plan, self_update_reexec_guard_active, self_update_reexec_receipt,
        should_self_update_reexec, should_self_update_reexec_for_guard, source_fallback_plan,
        update_engine_preflight_contract,
    };
    use serde_json::json;
    use std::sync::{Mutex, OnceLock};
    use tempfile::{NamedTempFile, tempdir};

    static REEXEC_ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    struct ReexecEnvGuard(Option<std::ffi::OsString>);

    impl ReexecEnvGuard {
        fn activate() -> Self {
            let previous = std::env::var_os(SELF_UPDATE_REEXEC_ENV);
            std::env::set_var(SELF_UPDATE_REEXEC_ENV, "1");
            Self(previous)
        }
    }

    impl Drop for ReexecEnvGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(value) => std::env::set_var(SELF_UPDATE_REEXEC_ENV, value),
                None => std::env::remove_var(SELF_UPDATE_REEXEC_ENV),
            }
        }
    }

    #[test]
    fn running_fingerprint_reads_deleted_proc_executable_magic_link() {
        const CHILD_MARKER: &str = "HARMONIA_TEST_DELETED_EXE_CHILD";
        const EXPECTED_SHA: &str = "HARMONIA_TEST_DELETED_EXE_SHA";

        if std::env::var_os(CHILD_MARKER).is_some() {
            std::env::remove_var("HARMONIA_TEST_ENGINE_RUNNING_SHA");
            let executable = std::env::current_exe().unwrap();
            let expected = std::env::var(EXPECTED_SHA).unwrap();
            std::fs::remove_file(&executable).unwrap();
            let target = std::fs::read_link("/proc/self/exe").unwrap();
            assert!(
                target.to_string_lossy().ends_with(" (deleted)"),
                "{target:?}"
            );
            assert!(!executable.exists());
            assert_eq!(
                super::running_binary_fingerprint().as_deref(),
                Some(expected.as_str())
            );
            return;
        }

        let root = tempdir().unwrap();
        let executable = std::env::current_exe().unwrap();
        let expected = install_bin_fingerprint(&executable).unwrap();
        let copied_executable = root.path().join("deleted-executable-test");
        std::fs::copy(&executable, &copied_executable).unwrap();
        let test_name = std::thread::current().name().unwrap().to_string();
        let output = std::process::Command::new(&copied_executable)
            .args(["--exact", &test_name, "--nocapture"])
            .env(CHILD_MARKER, "1")
            .env(EXPECTED_SHA, expected)
            .env_remove("HARMONIA_TEST_ENGINE_RUNNING_SHA")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn content_seat_receipt_reports_exact_pair_and_report_only_mismatch_without_mutation() {
        use super::write_content_seat_observation;
        use crate::tools::git_artifact::{SourcePlan, SourceReceipt};

        let root = tempdir().unwrap();
        let receipt_dir = root.path().join("receipts");
        std::fs::create_dir_all(&receipt_dir).unwrap();
        let content = root.path().join("content");
        std::fs::create_dir_all(&content).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&content)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.name", "Harmonia Test"]);
        git(&["config", "user.email", "harmonia-test@example.invalid"]);
        std::fs::write(content.join("module.txt"), "first\n").unwrap();
        git(&["add", "module.txt"]);
        git(&["commit", "-qm", "first"]);
        let expected = crate::atoms::ask::pull_repo::source_head(&content, "owner")
            .stdout
            .trim()
            .to_string();
        let plan = SourcePlan {
            candidates: Vec::new(),
            reference: expected.clone(),
            source_policy: "artifact".into(),
            destination: content.clone(),
            expected_commit: Some(expected.clone()),
            bearer: "owner".into(),
        };
        let outcome = |observed: &str| crate::tools::git_artifact::SourceOutcome {
            ok: true,
            changed: false,
            receipt: SourceReceipt {
                attempts: Vec::new(),
                served_index: Some(0),
                resolved_commit: Some(observed.into()),
                promotion: "observed source head".into(),
            },
        };

        let paired = write_content_seat_observation(
            &plan,
            &expected,
            true,
            &outcome(&expected),
            &receipt_dir,
        )
        .unwrap();
        assert!(paired.matches);
        let receipt: serde_json::Value = serde_json::from_slice(
            &std::fs::read(receipt_dir.join("content-seat.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["expected_head"], expected);
        assert_eq!(receipt["observed_head"], expected);
        assert_eq!(receipt["matches"], true);
        assert_eq!(receipt["attempt"], "acquire-exact-source-head");
        assert_eq!(receipt["could_change"], true);
        assert_eq!(receipt["source_mutation"], false);
        assert_eq!(receipt["promotion_allowed"], true);

        std::fs::write(content.join("module.txt"), "second\n").unwrap();
        git(&["add", "module.txt"]);
        git(&["commit", "-qm", "second"]);
        let drift = crate::atoms::ask::pull_repo::source_head(&content, "owner")
            .stdout
            .trim()
            .to_string();
        let mismatched = write_content_seat_observation(
            &plan,
            &expected,
            false,
            &outcome(&expected),
            &receipt_dir,
        )
        .unwrap();
        assert!(!mismatched.matches);
        let receipt: serde_json::Value = serde_json::from_slice(
            &std::fs::read(receipt_dir.join("content-seat.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["observed_head"], drift);
        assert_eq!(receipt["matches"], false);
        assert_eq!(receipt["first_missing_signal"], "engine-content-seat-head-mismatch");
        assert_eq!(receipt["attempt"], "observe-only");
        assert_eq!(receipt["source_mutation"], false);
        assert_eq!(receipt["promotion_allowed"], false);
    }

    #[test]
    fn content_seat_move_failure_keeps_installed_engine_unpromoted() {
        use super::post_stage_preflight;

        let root = tempdir().unwrap();
        let preflight = root.path().join("engine-preflight");
        let installed = root.path().join("installed-harmonia");
        let staged = root.path().join("staged-harmonia");
        let module_root = root.path().join("profiles/demo/modules");
        std::fs::create_dir_all(&preflight).unwrap();
        std::fs::create_dir_all(&module_root).unwrap();
        std::fs::write(&installed, b"old engine").unwrap();
        std::fs::write(&staged, b"candidate engine").unwrap();
        let old_digest = install_bin_fingerprint(&installed).unwrap();
        let staged_digest = install_bin_fingerprint(&staged).unwrap();
        let target = "0123456789abcdef0123456789abcdef01234567";

        let execution = post_stage_preflight(
            &module_root,
            &preflight,
            &installed,
            &staged,
            Some(old_digest),
            "harmonia".into(),
            None,
            Some(target.into()),
            true,
            None,
            Some("artifact".into()),
            Some(target),
            None,
            1,
            false,
            "engine-content-seat-move-failed".into(),
            Some(staged_digest),
            None,
            |_, _| panic!("content-seat failure must skip process replacement"),
        )
        .unwrap();

        assert!(!execution.ok);
        assert_eq!(execution.first_missing_signal.as_deref(), Some("engine-content-seat-move-failed"));
        assert_eq!(std::fs::read(&installed).unwrap(), b"old engine");
        let receipt: serde_json::Value = serde_json::from_slice(
            &std::fs::read(preflight.join("run.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["ok"], false);
        assert_eq!(receipt["stage"], "engine-content-seat-move-failed");
        assert_eq!(receipt["old_engine_preserved"], true);
    }

    #[test]
    fn preimage_requires_metadata_and_retains_executable_mode() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempdir().unwrap();
        let path = root.path().join("engine");
        std::fs::write(&path, b"old engine").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o751)).unwrap();
        let (bytes, mode) = super::read_install_preimage(&path).unwrap();
        assert_eq!(bytes.as_deref(), Some(&b"old engine"[..]));
        assert_eq!(mode.map(|mode| mode & 0o7777), Some(0o751));
        let missing = super::read_install_preimage(&root.path().join("absent")).unwrap();
        assert_eq!(missing, (None, None));
    }

    #[test]
    fn failed_rollback_marks_old_engine_not_preserved() {
        let root = tempdir().unwrap();
        let preflight = root.path().join("preflight");
        std::fs::create_dir_all(&preflight).unwrap();
        super::write_json(
            &preflight.join("run.json"),
            &serde_json::json!({"old_engine_preserved": true}),
        )
        .unwrap();
        let plan = rollback_process_plan(
            &root.path().join("missing-parent/engine"),
            &preflight.join("replace-process.json"),
            Some(b"old engine".to_vec()),
            Some(0o755),
        );
        let signal = super::rollback_after_install(&plan, &preflight, "engine-test-failure");
        assert!(signal.contains("engine-rollback-failed"));
        super::emit_preflight_receipt(
            &root.path().join("profile/modules"),
            &preflight, "harmonia", None, None, None, None, false, true, false, &signal, 1, None,
            None,
        )
        .unwrap();
        super::update_engine_preflight_contract(&preflight, None, None, None).unwrap();
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(preflight.join("run.json")).unwrap()).unwrap();
        assert_eq!(receipt["old_engine_preserved"], false, "signal={signal}");
        assert_eq!(receipt["ok"], false);
    }

    #[test]
    fn rollback_failure_signal_marks_engine_unpreserved_without_prior_receipt() {
        let root = tempdir().unwrap();
        let preflight = root.path().join("preflight");
        std::fs::create_dir_all(&preflight).unwrap();
        let signal = "engine-promotion-failed; engine-rollback-failed: restore refused";
        emit_preflight_receipt(
            &root.path().join("profile/modules"),
            &preflight, "harmonia", None, None, None, None, false, true, false, signal, 1, None,
            None,
        )
        .unwrap();
        update_engine_preflight_contract(&preflight, None, None, None).unwrap();
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(preflight.join("run.json")).unwrap()).unwrap();
        assert_eq!(receipt["old_engine_preserved"], false);
        assert_eq!(receipt["first_missing_signal"], signal);
        assert_eq!(receipt["ok"], false);
    }

    #[test]
    fn valid_build_environment_has_build_identity_and_known_env_hash() {
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let identity = build_environment_for_source_head(
            source_sha,
            "rustc 1.85.0 (fake)",
            "cargo 1.85.0 (fake)",
            "x86_64-unknown-linux-gnu",
        );

        assert_eq!(identity.environment.len(), 3);
        assert_eq!(
            identity.environment,
            vec![
                ("HARMONIA_BUILD_SHA".to_string(), source_sha.to_string()),
                (
                    "HARMONIA_BUILD_ENV_SHA".to_string(),
                    "0e5eb85d1e4bda0a9e1ab61a3e0c21fd31bb198df218061c31168969ea51d4f1".to_string(),
                ),
                (
                    "HARMONIA_COMPONENT".to_string(),
                    crate::COMPILED_COMPONENT.to_string(),
                ),
            ]
        );
        assert_eq!(
            identity.env_sha.as_deref(),
            Some("0e5eb85d1e4bda0a9e1ab61a3e0c21fd31bb198df218061c31168969ea51d4f1")
        );
    }

    #[test]
    fn serving_candidate_derives_release_owner_and_repo_without_guessing() {
        assert_eq!(
            release_identity_from_candidate("git@git.home.arpa:HOMESERVERSLTD/harmonia.git")
                .unwrap(),
            (
                "https://git.home.arpa/api/v1".to_string(),
                "HOMESERVERSLTD/harmonia".to_string()
            )
        );
        assert!(
            release_identity_from_candidate(
                "https://git.home.arpa/HOMESERVERSLTD/harmonia/extra.git"
            )
            .is_err()
        );
        assert_eq!(
            release_identity_from_candidate("https://github.com/HOMESERVERSLTD/harmonia.git")
                .unwrap_err(),
            "engine-release-candidate-unsupported-forgejo-host target=https://github.com/HOMESERVERSLTD/harmonia.git"
        );
    }

    #[test]
    fn preflight_receipt_records_lane_and_never_waits_for_bless() {
        let root = tempdir().unwrap();
        let preflight = root.path().join("engine-preflight");
        std::fs::create_dir_all(&preflight).unwrap();
        let source = "a".repeat(40);
        let staged = "b".repeat(64);
        emit_preflight_receipt(
            &root.path().join("profile/modules"),
            &preflight,
            "harmonia",
            None,
            Some(&source),
            Some(&staged),
            Some(&staged),
            true,
            true,
            true,
            "none",
            3,
            None,
            None,
        )
        .unwrap();
        update_engine_preflight_contract(&preflight, Some("artifact"), Some(&source), None)
            .unwrap();
        let receipt: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(preflight.join("run.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["artifact_ratchet"], "version+sha-lock");
        assert_eq!(receipt["engine_lane"], "artifact");
        assert_eq!(receipt["nudge"], "evidence");
        assert_eq!(receipt["bless"], "the-apply-press");
        assert_eq!(receipt["stage"], "complete");
        assert!(receipt.get("waiting_for_bless").is_none());
    }

    #[test]
    fn invalid_build_environment_is_empty_and_has_neither_variable() {
        let identity = capture_build_environment("not-a-valid-source-head").unwrap();

        assert!(identity.environment.is_empty());
        assert_eq!(identity.env_sha, None);
    }

    #[test]
    fn fixed_input_build_environment_hash_is_deterministic_and_trailing_crlf_equivalent() {
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let first = build_environment_for_source_head(
            source_sha,
            "rustc 1.85.0 (fake)",
            "cargo 1.85.0 (fake)",
            "x86_64-unknown-linux-gnu",
        );
        let second = build_environment_for_source_head(
            source_sha,
            "rustc 1.85.0 (fake)\r\n\n",
            "cargo 1.85.0 (fake)\n\r",
            "x86_64-unknown-linux-gnu",
        );

        assert_eq!(
            build_environment_sha(
                "rustc 1.85.0 (fake)",
                "cargo 1.85.0 (fake)",
                "x86_64-unknown-linux-gnu",
                crate::COMPILED_COMPONENT,
            ),
            build_environment_sha(
                "rustc 1.85.0 (fake)",
                "cargo 1.85.0 (fake)",
                "x86_64-unknown-linux-gnu",
                crate::COMPILED_COMPONENT,
            )
        );
        assert_eq!(first, second);
    }

    #[test]
    fn build_environment_hash_changes_when_compiled_component_changes() {
        let first = build_environment_sha(
            "rustc 1.85.0 (fake)",
            "cargo 1.85.0 (fake)",
            "x86_64-unknown-linux-gnu",
            "harmonia",
        );
        let second = build_environment_sha(
            "rustc 1.85.0 (fake)",
            "cargo 1.85.0 (fake)",
            "x86_64-unknown-linux-gnu",
            "harmonia-monad",
        );

        assert_ne!(first, second);
    }

    fn certificate_fixture(
        legacy_component: Option<&str>,
        source_components: &[&str],
    ) -> NamedTempFile {
        let mut kernel = json!({"profile": "homeserver"});
        if let Some(component) = legacy_component {
            kernel["engine_component"] = json!(component);
        }
        let sources = source_components
            .iter()
            .map(|component| {
                (
                    (*component).to_string(),
                    json!({
                        "ref": "main",
                        "candidates": [{
                            "kind": "git",
                            "url": format!("https://git.home.arpa/HOMESERVERSLTD/{component}.git")
                        }]
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let certificate = json!({
            "schema": "homeserver.device-profile.v1",
            "kernel": kernel,
            "source_policy": "developer",
            "sources": sources,
        });
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), serde_json::to_vec(&certificate).unwrap()).unwrap();
        file
    }

    #[test]
    fn source_fallback_keeps_configured_ref_and_pins_resolved_release_commit() {
        let resolved_release_tag = "0123456789abcdef0123456789abcdef01234567";
        let resolution = crate::bands::source_authority::SourceResolution {
            schema: "harmonia.engine.source_resolution.v1",
            source_policy: "developer".into(),
            component: "harmonia".into(),
            requested_ref: "main".into(),
            candidates: vec![crate::bands::source_authority::SourceCandidatePlan {
                kind: "git".into(),
                locator: "https://git.home.arpa/HOMESERVERSLTD/harmonia.git".into(),
                credential_selector: None,
                freshness_authority: None,
            }],
        };
        let plan = source_fallback_plan(&resolution, resolved_release_tag);
        assert_eq!(plan.reference, "main");
        assert_eq!(plan.expected_commit.as_deref(), Some(resolved_release_tag));
        assert_ne!(plan.reference, "HEAD");
        assert!(plan.expected_commit.as_deref().is_some_and(
            |value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        ));
    }

    #[test]
    fn public_source_resolves_without_legacy_engine_component() {
        let certificate = certificate_fixture(None, &["harmonia"]);
        let (component, resolution) =
            engine_source_gate_for_component(certificate.path(), "harmonia").unwrap();

        assert_eq!(component, "harmonia");
        assert_eq!(resolution.component, "harmonia");
        assert_eq!(resolution.requested_ref, "main");
    }

    #[test]
    fn public_and_private_identity_sources_resolve_independently() {
        let private_component = ["harmonia", "monad"].join("-");
        let components = vec!["harmonia", private_component.as_str()];
        let certificate = certificate_fixture(None, &components);

        for component in components {
            let (resolved_component, resolution) =
                engine_source_gate_for_component(certificate.path(), component).unwrap();
            assert_eq!(resolved_component, component);
            assert_eq!(resolution.component, component);
            assert_eq!(resolution.requested_ref, "main");
        }
    }

    #[test]
    fn missing_compiled_identity_source_refuses_exactly_and_preserves_installed_engine() {
        let certificate = certificate_fixture(Some("legacy"), &["not-the-engine"]);
        let root = tempfile::tempdir().unwrap();
        let installed_engine = root.path().join("installed/harmonia");
        std::fs::create_dir_all(installed_engine.parent().unwrap()).unwrap();
        std::fs::write(&installed_engine, b"old-engine-sentinel").unwrap();
        let source_destination = root.path().join("source");
        let build_destination = root.path().join("build");

        let config_path = root.path().join("config.json");
        std::fs::write(&config_path, br#"{"sources":{}}"#).unwrap();

        let result = engine_source_gate_for_component_at(
            &config_path,
            certificate.path(),
            crate::COMPILED_COMPONENT,
        );

        assert!(matches!(
            &result,
            Err(signal) if signal == &format!(
                "appliance-config-source-absent component={}",
                crate::COMPILED_COMPONENT
            )
        ));
        assert_eq!(
            std::fs::read(&installed_engine).unwrap(),
            b"old-engine-sentinel"
        );
        assert!(!source_destination.exists());
        assert!(!build_destination.exists());
    }

    #[test]
    fn disagreeing_legacy_engine_component_is_ignored_with_receipt_line() {
        let certificate =
            certificate_fixture(Some("legacy-component"), &[crate::COMPILED_COMPONENT]);
        let ignored = ignored_engine_component(certificate.path(), crate::COMPILED_COMPONENT)
            .expect("disagreeing legacy field is reported");

        assert_eq!(ignored, "legacy-component");
        assert_eq!(
            ignored_engine_component_receipt_line(Some(&ignored)),
            "engine_component_ignored: legacy-component"
        );
        assert!(engine_source_gate(certificate.path()).is_ok());
    }

    #[test]
    fn promoted_stub_successor_from_absent_install_receipts_reexec_and_guard_blocks_second_exec() {
        let _env_lock = REEXEC_ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap();
        let root = tempdir().unwrap();
        let running = root.path().join("running-harmonia");
        let successor = root.path().join("stub-successor");
        let installed = root.path().join("installed/harmonia");
        let preflight_dir = root.path().join("engine-preflight");
        std::fs::create_dir_all(&preflight_dir).unwrap();
        std::fs::write(&running, b"running-engine").unwrap();
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::write(&successor, b"promoted-stub-successor").unwrap();
        let from_sha = install_bin_fingerprint(&running).unwrap();
        let install_before = install_bin_fingerprint(&installed);
        assert!(install_before.is_none());
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let promotion = promote_staged_binary(
            &successor,
            &installed,
            true,
            Some(&invocation),
            &preflight_dir,
        )
        .unwrap();
        assert!(promotion.ok);
        let installed_after = install_bin_fingerprint(&installed);
        let to_sha = installed_after.clone().unwrap();
        assert!(promotion_changed(
            true,
            promotion.ok,
            install_before.as_deref(),
            installed_after.as_deref(),
        ));
        assert!(should_self_update_reexec_for_guard(
            true,
            Some("old-generation"),
            Some("new-generation"),
            false,
        ));
        assert!(!should_self_update_reexec_for_guard(
            false,
            Some("current-generation"),
            Some("current-generation"),
            true,
        ));
        assert!(!should_self_update_reexec_for_guard(
            true,
            Some("old-generation"),
            Some("new-generation"),
            true,
        ));

        let reexec = self_update_reexec_receipt(true, Some(from_sha.clone()), Some(to_sha.clone()))
            .expect("changed promoted successor requires reexec");
        emit_preflight_receipt(
            &root.path().join("profile/modules"),
            &preflight_dir,
            "harmonia",
            None,
            None,
            None,
            Some(&to_sha),
            true,
            true,
            true,
            "none",
            1,
            None,
            Some(&reexec),
        )
        .unwrap();
        let receipt: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(preflight_dir.join("run.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["reexec"]["from_sha"], from_sha);
        assert_eq!(receipt["reexec"]["to_sha"], to_sha);
        assert_eq!(receipt["reexec"]["generation"], 1);

        let _env_guard = ReexecEnvGuard::activate();
        assert!(self_update_reexec_guard_active());
        assert!(!should_self_update_reexec(
            true,
            Some("old".into()),
            Some("new".into()),
        ));
        assert!(
            self_update_reexec_receipt(true, Some("old".into()), Some("new".into()),).is_none()
        );
    }

    #[test]
    fn proof_passing_successor_runs_real_post_stage_branch_and_receipts_before_exec() {
        use std::os::unix::fs::PermissionsExt;

        let _env_lock = REEXEC_ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = tempdir().unwrap();
        let installed = root.path().join("installed/harmonia");
        let staged = root.path().join("staged/harmonia");
        let module_root = root.path().join("profile/modules");
        let profile_index = root.path().join("profile/index.json");
        let preflight = root.path().join("engine-preflight");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::create_dir_all(module_root.join("sample")).unwrap();
        std::fs::create_dir_all(&preflight).unwrap();
        std::fs::write(&installed, b"old installed engine").unwrap();
        std::fs::write(&staged, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(module_root.join("sample/manifest.json"), b"{}\n").unwrap();
        std::fs::write(&profile_index, b"{}\n").unwrap();
        let installed_before = install_bin_fingerprint(&installed).unwrap();
        let from_sha = super::running_binary_fingerprint().unwrap();
        let to_sha = install_bin_fingerprint(&staged).unwrap();
        assert_ne!(from_sha, to_sha);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();

        let execution = super::post_stage_preflight(
            &module_root,
            &preflight,
            &installed,
            &staged,
            Some(installed_before),
            "harmonia".into(),
            None,
            None,
            true,
            Some(&invocation),
            Some("source".into()),
            None,
            None,
            1,
            false,
            "none".into(),
            Some(to_sha.clone()),
            None,
            |plan, _| {
                let receipt: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(preflight.join("run.json")).unwrap())
                        .unwrap();
                assert_eq!(receipt["ok"], true);
                assert_eq!(receipt["installed_sha256"], to_sha);
                assert_eq!(receipt["reexec"]["from_sha"], from_sha);
                assert_eq!(receipt["reexec"]["to_sha"], to_sha);
                assert_eq!(plan.successor, installed);
                Ok(())
            },
        )
        .unwrap();
        assert!(execution.ok, "{:?}", execution.first_missing_signal);
        assert_eq!(
            install_bin_fingerprint(&installed).as_deref(),
            Some(to_sha.as_str())
        );
    }

    #[test]
    fn installed_candidate_equal_but_running_old_still_reexecs() {
        use std::os::unix::fs::PermissionsExt;

        let _env_lock = REEXEC_ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = tempdir().unwrap();
        let installed = root.path().join("installed/harmonia");
        let staged = root.path().join("staged/harmonia");
        let module_root = root.path().join("profile/modules");
        let preflight = root.path().join("engine-preflight");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::create_dir_all(module_root.join("sample")).unwrap();
        std::fs::create_dir_all(&preflight).unwrap();
        std::fs::write(&staged, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::copy(&staged, &installed).unwrap();
        std::fs::write(module_root.join("sample/manifest.json"), b"{}\n").unwrap();
        std::fs::write(root.path().join("profile/index.json"), b"{}\n").unwrap();
        let digest = install_bin_fingerprint(&installed).unwrap();
        let running = super::running_binary_fingerprint().unwrap();
        assert_ne!(running, digest);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let execution = super::post_stage_preflight(
            &module_root,
            &preflight,
            &installed,
            &staged,
            Some(digest.clone()),
            "harmonia".into(),
            None,
            None,
            true,
            Some(&invocation),
            Some("source".into()),
            None,
            None,
            1,
            false,
            "none".into(),
            Some(digest.clone()),
            None,
            |plan, _| {
                let receipt: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(preflight.join("run.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(receipt["ok"], true);
                assert_eq!(receipt["reexec"]["from_sha"], running);
                assert_eq!(receipt["reexec"]["to_sha"], digest);
                assert_eq!(plan.successor, installed);
                Ok(())
            },
        )
        .unwrap();
        assert!(execution.ok, "{:?}", execution.first_missing_signal);
    }

    #[test]
    fn guarded_stale_running_digest_fails_closed_without_second_exec() {
        use std::os::unix::fs::PermissionsExt;

        let _env_lock = REEXEC_ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env_guard = ReexecEnvGuard::activate();
        let root = tempdir().unwrap();
        let installed = root.path().join("installed/harmonia");
        let staged = root.path().join("staged/harmonia");
        let module_root = root.path().join("profile/modules");
        let preflight = root.path().join("engine-preflight");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::create_dir_all(module_root.join("sample")).unwrap();
        std::fs::create_dir_all(&preflight).unwrap();
        std::fs::write(&staged, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::copy(&staged, &installed).unwrap();
        std::fs::write(module_root.join("sample/manifest.json"), b"{}\n").unwrap();
        std::fs::write(root.path().join("profile/index.json"), b"{}\n").unwrap();
        let digest = install_bin_fingerprint(&installed).unwrap();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();

        let execution = super::post_stage_preflight(
            &module_root,
            &preflight,
            &installed,
            &staged,
            Some(digest.clone()),
            "harmonia".into(),
            None,
            None,
            true,
            Some(&invocation),
            Some("source".into()),
            None,
            None,
            1,
            false,
            "none".into(),
            Some(digest.clone()),
            None,
            |_, _| panic!("guarded stale engine must not attempt a second exec"),
        )
        .unwrap();
        assert!(!execution.ok);
        assert_eq!(
            execution.first_missing_signal.as_deref(),
            Some("engine-reexec-guard-running-digest-mismatch")
        );
        assert_eq!(install_bin_fingerprint(&installed).as_deref(), Some(digest.as_str()));
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(preflight.join("run.json")).unwrap()).unwrap();
        assert_eq!(receipt["old_engine_preserved"], true);
        assert_eq!(receipt["first_missing_signal"], "engine-reexec-guard-running-digest-mismatch");
    }

    #[test]
    fn guarded_current_engine_proceeds_without_unnecessary_exec() {
        use std::os::unix::fs::PermissionsExt;

        let _env_lock = REEXEC_ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _env_guard = ReexecEnvGuard::activate();
        let root = tempdir().unwrap();
        let installed = root.path().join("installed/harmonia");
        let staged = root.path().join("staged/harmonia");
        let module_root = root.path().join("profile/modules");
        let preflight = root.path().join("engine-preflight");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::create_dir_all(module_root.join("sample")).unwrap();
        std::fs::create_dir_all(&preflight).unwrap();
        std::fs::write(&staged, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&installed, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(module_root.join("sample/manifest.json"), b"{}\n").unwrap();
        std::fs::write(root.path().join("profile/index.json"), b"{}\n").unwrap();
        let digest = install_bin_fingerprint(&installed).unwrap();
        std::env::set_var("HARMONIA_TEST_ENGINE_RUNNING_SHA", &digest);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();

        let execution = super::post_stage_preflight(
            &module_root,
            &preflight,
            &installed,
            &staged,
            Some(digest.clone()),
            "harmonia".into(),
            None,
            None,
            true,
            Some(&invocation),
            Some("source".into()),
            None,
            None,
            1,
            false,
            "none".into(),
            Some(digest.clone()),
            None,
            |_, _| panic!("matching guarded engine must not re-exec"),
        )
        .unwrap();
        std::env::remove_var("HARMONIA_TEST_ENGINE_RUNNING_SHA");
        assert!(execution.ok, "{:?}", execution.first_missing_signal);
        assert_eq!(install_bin_fingerprint(&installed).as_deref(), Some(digest.as_str()));
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(preflight.join("run.json")).unwrap()).unwrap();
        assert_eq!(receipt["ok"], true);
        assert_eq!(receipt["old_engine_preserved"], true);
        assert_eq!(receipt["reexec"], serde_json::Value::Null);
    }

    #[test]
    fn failed_successor_proof_runs_real_post_stage_branch_and_keeps_installed_preimage() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempdir().unwrap();
        let installed = root.path().join("installed/harmonia");
        let staged = root.path().join("staged/harmonia");
        let module_root = root.path().join("profile/modules-empty");
        let profile_index = root.path().join("profile/index.json");
        let preflight = root.path().join("engine-preflight");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&module_root).unwrap();
        std::fs::create_dir_all(&preflight).unwrap();
        std::fs::write(&installed, b"installed old engine").unwrap();
        std::fs::write(&staged, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&profile_index, b"{}\n").unwrap();
        let installed_sha = install_bin_fingerprint(&installed).unwrap();
        let staged_sha = install_bin_fingerprint(&staged).unwrap();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();

        let execution = super::post_stage_preflight(
            &module_root,
            &preflight,
            &installed,
            &staged,
            Some(installed_sha.clone()),
            "harmonia".into(),
            None,
            None,
            true,
            Some(&invocation),
            Some("source".into()),
            None,
            None,
            1,
            false,
            "none".into(),
            Some(staged_sha.clone()),
            None,
            |_plan, _invocation| panic!("proof failure must never attempt process replacement"),
        )
        .unwrap();
        assert!(!execution.ok);
        assert_eq!(
            execution.first_missing_signal.as_deref(),
            Some("engine-proof-validate-ladder-failed")
        );
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(preflight.join("run.json")).unwrap()).unwrap();
        assert_eq!(receipt["ok"], false);
        assert_eq!(receipt["stage"], "engine-proof-validate-ladder-failed");
        assert_eq!(receipt["installed_sha256"], installed_sha);
        assert_eq!(receipt["staged_sha256"], staged_sha);
        assert_eq!(std::fs::read(installed).unwrap(), b"installed old engine");
    }

    #[test]
    fn reexec_rollback_failure_remains_red_and_marks_old_engine_not_preserved() {
        use std::os::unix::fs::PermissionsExt;

        let _env_lock = REEXEC_ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = tempdir().unwrap();
        let installed = root.path().join("installed/harmonia");
        let staged = root.path().join("staged/harmonia");
        let module_root = root.path().join("profile/modules");
        let profile_index = root.path().join("profile/index.json");
        let preflight = root.path().join("engine-preflight");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::create_dir_all(module_root.join("sample")).unwrap();
        std::fs::create_dir_all(&preflight).unwrap();
        std::fs::write(&installed, b"old installed engine").unwrap();
        std::fs::write(&staged, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(module_root.join("sample/manifest.json"), b"{}\n").unwrap();
        std::fs::write(&profile_index, b"{}\n").unwrap();
        let staged_sha = install_bin_fingerprint(&staged).unwrap();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();

        let execution = super::post_stage_preflight(
            &module_root,
            &preflight,
            &installed,
            &staged,
            None,
            "harmonia".into(),
            None,
            None,
            true,
            Some(&invocation),
            Some("source".into()),
            None,
            None,
            1,
            false,
            "none".into(),
            Some(staged_sha),
            None,
            |_, _| {
                std::fs::remove_file(&installed).unwrap();
                std::fs::create_dir(&installed).unwrap();
                std::fs::write(installed.join("blocks-restore"), b"not empty").unwrap();
                Err("replace-process-rollback-failed: fixture restore refusal".into())
            },
        )
        .unwrap();
        assert!(!execution.ok);
        assert!(
            execution
                .first_missing_signal
                .as_deref()
                .unwrap()
                .contains("replace-process-rollback-failed")
        );
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(preflight.join("run.json")).unwrap()).unwrap();
        assert_eq!(receipt["ok"], false);
        assert_eq!(receipt["old_engine_preserved"], false);
        assert_eq!(receipt["reexec"], serde_json::Value::Null);
        assert!(
            receipt["stage"]
                .as_str()
                .unwrap()
                .contains("replace-process-rollback-failed")
        );
    }

    #[test]
    fn no_promotion_receipts_null_reexec() {
        let root = tempdir().unwrap();
        let preflight_dir = root.path().join("engine-preflight");
        std::fs::create_dir_all(&preflight_dir).unwrap();
        assert!(!promotion_changed(false, false, None, None));
        assert!(!promotion_changed(true, true, Some("same"), Some("same")));
        emit_preflight_receipt(
            &root.path().join("profile/modules"),
            &preflight_dir,
            "harmonia",
            None,
            None,
            None,
            None,
            true,
            true,
            false,
            "none",
            0,
            None,
            None,
        )
        .unwrap();
        let receipt: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(preflight_dir.join("run.json")).unwrap())
                .unwrap();
        assert!(receipt["reexec"].is_null());
    }
}
