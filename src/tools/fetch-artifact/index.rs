use serde_json::Value;
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use std::path::{Component, Path, PathBuf};

/// The private Release scratch seat derived from an existing source checkout.
#[derive(Debug, Clone)]
pub(crate) struct ReleaseStagingRoot {
    source: PathBuf,
    root: PathBuf,
}

impl ReleaseStagingRoot {
    pub(crate) fn from_source(source: &Path) -> Option<Self> {
        if !source.is_absolute() || source.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
            return None;
        }
        Some(Self { source: source.to_path_buf(), root: source.join("target/harmonia-release") })
    }
}

fn verify_download(download: &crate::atoms::ask::fetch_artifact::Download) -> Result<(), String> {
    if !crate::atoms::ask::fetch_artifact::validate_source_sha(&download.manifest.source_sha) {
        return Err("fetch-artifact-source-identity-invalid".into());
    }
    if crate::atoms::file_sha256(&download.bytes) != download.manifest.sha256 {
        return Err("fetch-artifact-sha256-mismatch".into());
    }
    if !crate::atoms::ask::fetch_artifact::identity_matches_bytes(
        &download.bytes, &download.manifest.source_sha, &download.identity, &download.manifest.component
    ) {
        return Err("fetch-artifact-source-identity-missing".into());
    }
    Ok(())
}

pub(crate) struct FetchArtifactExecution {
    pub outcome: crate::OperationOutcome,
    pub source_sha: String,
    pub artifact_path: std::path::PathBuf,
}

pub(crate) struct XeniaStage {
    dir: std::path::PathBuf,
    cleanup: bool,
}

impl XeniaStage {
    pub(crate) fn create() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("harmonia-xenia-stage-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default().as_nanos()));
        crate::atoms::attest::scratch_make_dir_new(&dir).map_err(|e| format!("xenia-stage-create-failed: {e}"))?;
        Ok(Self { dir, cleanup: true })
    }
    pub(crate) fn from_artifact(path: &Path) -> Option<Self> {
        let dir = path.parent()?;
        if path.file_name()? != "artifact" || dir.parent()? != std::env::temp_dir()
            || !dir.file_name()?.to_str()?.starts_with("harmonia-xenia-stage-") { return None; }
        Some(Self { dir: dir.to_path_buf(), cleanup: true })
    }
    pub(crate) fn artifact(&self) -> std::path::PathBuf { self.dir.join("artifact") }
    pub(crate) fn handoff(&mut self) { self.cleanup = false; }
}

impl Drop for XeniaStage {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = crate::atoms::attest::scratch_remove(&self.artifact());
            let _ = crate::atoms::attest::scratch_remove_dir(&self.dir);
        }
    }
}

pub(crate) fn stamp_observe_only(component: &str, destination: &Path, outcome: CompareOutcome) -> Result<(), String> {
    let declaration = declaration()?.ok_or("unknown-declaration-fetch-artifact")?;
    let mut envelope = AtomEnvelope::for_active_press(
        "fetch-artifact", serde_json::json!({"component": component, "destination": destination}), false,
    );
    let stamp = crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""),
        "fetch-artifact", "write-file", "",
    );
    declaration.execute_envelope_once(
        &mut envelope, stamp, None,
        || Ok(serde_json::json!({"outcome": format!("{outcome:?}")})),
        |_| Ok(outcome), |_| Ok(Value::Null), |_, _| Ok(None),
        |_, _, _, _, _| Err("fetch-artifact-unexpected-act".into()),
        |_, _, _| Ok(()),
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn place_verified_download(
    component: &str,
    destination: &Path,
    receipt_dir: &Path,
    download: &crate::atoms::ask::fetch_artifact::Download,
    effective_source_sha: &str,
    release_staging: Option<&ReleaseStagingRoot>,
    xenia_artifact: bool,
    invocation: &crate::atoms::r#do::InvocationKey,
) -> Result<CompareOutcome, String> {
    let mut envelope = AtomEnvelope::for_active_press(
        "fetch-artifact", serde_json::json!({"component": component, "destination": destination}), true,
    );
    // Force Drift only for the pre-act observation; allow convergence afterward.
    let force_stage_pre_act = std::cell::Cell::new(true);
    let stamp = crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""),
        "fetch-artifact", "write-file", "",
    );
    let declaration = declaration()?.ok_or("unknown-declaration-fetch-artifact")?;
    let result = declaration.execute_envelope(
        &mut envelope,
        stamp,
        Some(invocation),
        || {
            if force_stage_pre_act.replace(false) {
                Ok(serde_json::json!(false))
            } else {
                Ok(serde_json::json!(crate::known_good_ledger::sha256_file(destination)
                    .is_ok_and(|digest| digest == download.manifest.sha256)
                    || crate::atoms::ask::fetch_artifact::identity_matches(
                        destination, effective_source_sha, &download.identity, component,
                    )))
            }
        },
        |seen| Ok(if seen.as_bool() == Some(true) {
            CompareOutcome::Current
        } else {
            CompareOutcome::Different
        }),
        |_| Ok(Value::Null),
        |_, _| Ok(None),
        |authorization, key, _, _, _| {
            verify_download(download)?;
            crate::atoms::r#do::write_file::place_verified_artifact(
                authorization,
                *key,
                destination,
                &download.bytes,
                release_staging.map(|staging| (staging.source.as_path(), staging.root.as_path())),
                xenia_artifact,
            )?;
            Ok(Value::Null)
        },
        |_, _, _| Ok(()),
    );
    let run = match result {
        Ok(run) => run,
        Err(error) => {
            let error = if envelope.movement.get("verification_error")
                .and_then(Value::as_str)
                .is_some_and(|signal| signal.starts_with("envelope-act-did-not-converge:"))
            {
                "fetch-artifact-act-did-not-converge".to_string()
            } else {
                error
            };
            let _ = crate::atoms::attest::fetch_artifact::attest(
                &receipt_dir.join("harmonia-atoms.log"),
                false,
                false,
                &format!("state=Drift; care=atomic install failed; after=Drift; error={error}"),
            );
            return Err(error);
        }
    };
    Ok(run)
}

pub(crate) fn declaration(
) -> Result<Option<&'static crate::tools::declaration::Declaration>, String> {
    crate::tools::declaration::get("fetch-artifact")
}

#[cfg(test)]
mod tests {
    use super::execute;
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        fs,
        io::{Read, Write},
        net::TcpListener,
        path::PathBuf,
        thread,
    };

    const SOURCE_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const ARTIFACT_NAME: &str = "fallback-fixture";

    fn source_fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname = \"fallback-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.path().join("Cargo.lock"),
            "# This file is automatically @generated by Cargo.\nversion = 3\n\n[[package]]\nname = \"fallback-fixture\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            root.path().join("src/main.rs"),
            "fn main() { println!(\"{}\", concat!(\"caduceus.liveness.v1\", env!(\"CADUCEUS_BUILD_SHA\"))); }\n",
        )
        .unwrap();
        root
    }

    fn embedded_source_fixture() -> tempfile::TempDir {
        let root = source_fixture();
        fs::write(
            root.path().join("src/main.rs"),
            "fn main() { print!(\"caduceus.liveness.v1{}x{}y\", env!(\"CADUCEUS_BUILD_SHA\"), env!(\"CARTRIDGE_SOURCE_SHA\")); }\n",
        )
        .unwrap();
        root
    }

    fn release_fallback_args(
        root: &std::path::Path,
        api_root: String,
        destination: &std::path::Path,
        installed_binary: &std::path::Path,
    ) -> BTreeMap<String, serde_json::Value> {
        [
            ("component", json!("caduceus")),
            ("release_repo", json!("OWNER/REPO")),
            ("api_root", json!(api_root)),
            ("source_build_sha", json!(SOURCE_SHA)),
            ("artifact_name", json!(ARTIFACT_NAME)),
            ("source_dir", json!(root)),
            ("destination", json!(destination)),
            ("installed_binary", json!(installed_binary)),
            ("bearer", json!("owner")),
            ("identity", json!("liveness-marker")),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect()
    }

    fn one_response_server(status: u16) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let length = stream.read(&mut request).unwrap();
            let expected = format!(
                "GET /api/v1/repos/OWNER/REPO/releases/tags/sha-{SOURCE_SHA} "
            );
            assert!(String::from_utf8_lossy(&request[..length]).starts_with(&expected));
            let reason = match status {
                401 => "Unauthorized",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Unexpected",
            };
            write!(
                stream,
                "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            if status == 404 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let length = stream.read(&mut request).unwrap();
                assert!(String::from_utf8_lossy(&request[..length]).starts_with(&format!(
                    "GET /api/v1/repos/OWNER/REPO/releases/tags/{SOURCE_SHA} "
                )));
                write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        (format!("http://{address}/api/v1"), server)
    }

    #[test]
    fn release_404_builds_source_fallback_and_installs_destination() {
        #[cfg(feature = "test-facade")]
        let _bearer_guard = crate::atoms::command::install_test_current_effective_user();
        let root = source_fixture();
        let destination = root.path().join("destination");
        let installed_binary = root.path().join("installed");
        let receipts = root.path().join("receipts");
        let (api_root, server) = one_response_server(404);
        let args = release_fallback_args(root.path(), api_root, &destination, &installed_binary);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(&args, &receipts, true, Some(&invocation)).unwrap();
        server.join().unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        assert!(!outcome.skipped);
        assert!(destination.exists());
        assert!(crate::atoms::ask::fetch_artifact::identity_matches(
            &destination,
            SOURCE_SHA,
            "liveness-marker",
            "caduceus"
        ));
    }

    #[test]
    fn release_404_source_policy_builds_and_installs_embedded_sha_artifact() {
        let root = embedded_source_fixture();
        let destination = root.path().join("destination");
        let installed_binary = root.path().join("installed");
        let receipts = root.path().join("receipts");
        let (api_root, server) = one_response_server(404);
        let mut args = release_fallback_args(
            root.path(),
            api_root,
            &destination,
            &installed_binary,
        );
        args.insert("identity".into(), json!("embedded-sha"));
        args.insert("source_policy".into(), json!("source"));
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(&args, &receipts, true, Some(&invocation)).unwrap();
        server.join().unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        let staged = root.path().join("target/release").join(ARTIFACT_NAME);
        assert!(staged.is_file());
        let bytes = fs::read(&destination).unwrap();
        let offset = bytes
            .windows(SOURCE_SHA.len())
            .enumerate()
            .find_map(|(offset, window)| {
                (window == SOURCE_SHA.as_bytes()
                    && offset > 0
                    && offset + SOURCE_SHA.len() < bytes.len()
                    && !bytes[offset - 1].is_ascii_hexdigit()
                    && !bytes[offset + SOURCE_SHA.len()].is_ascii_hexdigit())
                    .then_some(offset)
            })
            .expect("CARTRIDGE_SOURCE_SHA must be embedded at a hex boundary");
        assert!(offset > 0);
        assert!(!bytes[offset - 1].is_ascii_hexdigit());
        assert!(offset + SOURCE_SHA.len() < bytes.len());
        assert!(!bytes[offset + SOURCE_SHA.len()].is_ascii_hexdigit());
        assert!(crate::atoms::ask::fetch_artifact::identity_matches(
            &destination,
            SOURCE_SHA,
            "embedded-sha",
            "caduceus"
        ));
    }

    #[test]
    fn release_401_writes_fallback_schema_and_installs_destination() {
        #[cfg(feature = "test-facade")]
        let _bearer_guard = crate::atoms::command::install_test_current_effective_user();
        let root = source_fixture();
        let destination = root.path().join("destination");
        let installed_binary = root.path().join("installed");
        let receipts = root.path().join("receipts");
        let (api_root, server) = one_response_server(401);
        let expected_artifact_url =
            format!("{api_root}/repos/OWNER/REPO/releases/tags/sha-{SOURCE_SHA}");
        let args = release_fallback_args(root.path(), api_root, &destination, &installed_binary);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(&args, &receipts, true, Some(&invocation)).unwrap();
        server.join().unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        let fallback: serde_json::Value =
            serde_json::from_slice(&fs::read(receipts.join("fallback.json")).unwrap()).unwrap();
        assert_eq!(fallback["schema"], "harmonia.fetch-artifact.fallback.v1");
        assert_eq!(fallback["fallback_reason"], "auth-required");
        assert_eq!(fallback["artifact_url"], expected_artifact_url);
        assert_eq!(fallback["source_build_sha"], SOURCE_SHA);
        assert!(destination.exists());
    }

    #[test]
    fn registry_403_builds_source_fallback_and_records_refusing_manifest_url() {
        #[cfg(feature = "test-facade")]
        let _bearer_guard = crate::atoms::command::install_test_current_effective_user();
        let root = source_fixture();
        let destination = root.path().join("destination");
        let installed_binary = root.path().join("installed");
        let receipts = root.path().join("receipts");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let length = stream.read(&mut request).unwrap();
            assert!(String::from_utf8_lossy(&request[..length]).starts_with(
                "GET /caduceus/0123456789abcdef0123456789abcdef01234567/manifest.json "
            ));
            write!(
                stream,
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let registry_base = format!("http://{address}");
        let expected_manifest_url = format!("{registry_base}/caduceus/{SOURCE_SHA}/manifest.json");
        let args: BTreeMap<String, serde_json::Value> = [
            ("component", json!("caduceus")),
            ("registry_base", json!(&registry_base)),
            ("source_build_sha", json!(SOURCE_SHA)),
            ("artifact_name", json!(ARTIFACT_NAME)),
            ("source_dir", json!(root.path())),
            ("destination", json!(&destination)),
            ("installed_binary", json!(&installed_binary)),
            ("bearer", json!("owner")),
            ("identity", json!("liveness-marker")),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(&args, &receipts, true, Some(&invocation)).unwrap();
        server.join().unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        let fallback: serde_json::Value =
            serde_json::from_slice(&fs::read(receipts.join("fallback.json")).unwrap()).unwrap();
        assert_eq!(fallback["fallback_reason"], "auth-required");
        assert_eq!(fallback["artifact_url"], expected_manifest_url);
        assert_eq!(fallback["source_build_sha"], SOURCE_SHA);
        assert!(destination.exists());
    }

    #[test]
    fn release_500_refuses_without_invoking_source_fallback_build() {
        let root = source_fixture();
        let destination = root.path().join("destination");
        let installed_binary = root.path().join("installed");
        let receipts = root.path().join("receipts");
        let (api_root, server) = one_response_server(500);
        let args = release_fallback_args(root.path(), api_root, &destination, &installed_binary);
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let error = execute(&args, &receipts, true, Some(&invocation))
            .expect_err("server failure must not invoke source fallback");
        server.join().unwrap();
        assert!(error.contains("500"), "unexpected error: {error}");
        assert!(!root
            .path()
            .join("target/release")
            .join(ARTIFACT_NAME)
            .exists());
        assert!(!destination.exists());
    }

    #[test]
    fn staged_present_stale_installed_identity_is_drift_and_downloads_fresh_artifact() {
        let old = "0123456789abcdef0123456789abcdef01234567";
        let new = "fedcba9876543210fedcba9876543210fedcba98";
        let root =
            std::env::temp_dir().join(format!("harmonia-fetch-identity-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let installed = root.join("installed");
        let destination = root.join("destination");
        let receipts = root.join("receipts");
        fs::write(&installed, format!("caduceus.liveness.v1{old}")).unwrap();
        fs::write(
            &destination,
            format!("caduceus.liveness.v1{new}:staged-by-earlier-run"),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for path in [
                format!("/caduceus/{new}/manifest.json"),
                format!("/caduceus/{new}/artifact"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap();
                assert!(String::from_utf8_lossy(&request[..n]).starts_with(&format!("GET {path} ")));
                let body = if path.ends_with("manifest.json") {
                    format!(
                        r#"{{"schema":"estate.artifact.manifest.v1","component":"caduceus","source_sha":"{new}","target":"x86_64","sha256":"9dd6c95a5644c1d55a1f7ac5302dad5564637d79f55924c9949427a0efca1ec1","built_at":"now","pipeline_url":"https://ci"}}"#
                    )
                } else {
                    format!("caduceus.liveness.v1{new}")
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });
        let args: BTreeMap<String, serde_json::Value> = [
            ("component", json!("caduceus")),
            ("registry_base", json!(format!("http://{address}"))),
            ("source_build_sha", json!(new)),
            ("artifact_name", json!("artifact")),
            ("destination", json!(PathBuf::from(&destination))),
            ("installed_binary", json!(PathBuf::from(&installed))),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(&args, &receipts, true, Some(&invocation)).unwrap();
        server.join().unwrap();
        assert_eq!(outcome.message, "fetch-artifact-installed");
        assert!(outcome.ok);
        assert!(!outcome.skipped);
        assert!(outcome.changed);
        assert_eq!(
            fs::read(&destination).unwrap(),
            format!("caduceus.liveness.v1{new}").as_bytes()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn profile_source_refusal_preserves_installed_bytes_before_download() {
        let root = tempfile::tempdir().unwrap();
        let installed = root.path().join("installed");
        let before = b"installed-before-profile-blocker";
        fs::write(&installed, before).unwrap();
        let cases = [
            (
                "missing",
                root.path().join("missing"),
                "fetch-artifact-profile-source-missing",
            ),
            (
                "unreadable",
                root.path().join("unreadable"),
                "fetch-artifact-profile-source-unreadable",
            ),
            (
                "malformed",
                root.path().join("malformed.json"),
                "fetch-artifact-profile-source-malformed",
            ),
            (
                "profile-less",
                root.path().join("profile-less.json"),
                "fetch-artifact-profile-source-profile-missing",
            ),
        ];
        fs::create_dir(cases[1].1.clone()).unwrap();
        fs::write(&cases[2].1, "{").unwrap();
        fs::write(&cases[3].1, "{}").unwrap();

        for (name, profile_source, expected) in cases {
            let destination = root.path().join(format!("destination-{name}"));
            let args: BTreeMap<String, serde_json::Value> = [
                ("component", json!("fixture")),
                ("release_repo", json!("OWNER/REPO")),
                ("api_root", json!("http://127.0.0.1:1/api/v1")),
                (
                    "source_build_sha",
                    json!("0123456789abcdef0123456789abcdef01234567"),
                ),
                ("artifact_name", json!("fixture")),
                ("profile_axis", json!("profile")),
                ("profile_source", json!(profile_source)),
                ("destination", json!(&destination)),
                ("installed_binary", json!(&installed)),
            ]
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect();
            let error = execute(&args, &root.path().join("receipts"), true, None)
                .expect_err("profile source blocker");
            assert_eq!(error, expected, "case={name}");
            assert_eq!(fs::read(&installed).unwrap(), before, "case={name}");
            assert!(!destination.exists(), "case={name}");
        }
    }

    #[test]
    fn profile_axis_rejects_invalid_axis_before_profile_source_read() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("destination");
        let installed = root.path().join("installed");
        let args: BTreeMap<String, serde_json::Value> = [
            ("component", json!("fixture")),
            ("release_repo", json!("OWNER/REPO")),
            (
                "source_build_sha",
                json!("0123456789abcdef0123456789abcdef01234567"),
            ),
            ("profile_axis", json!("unsupported")),
            ("destination", json!(&destination)),
            ("installed_binary", json!(&installed)),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();

        let error = execute(&args, &root.path().join("receipts"), true, None)
            .expect_err("invalid profile axis");
        assert_eq!(error, "fetch-artifact-profile-axis-invalid");
    }

    #[test]
    fn profile_axis_rejects_unsafe_profile_and_name_overrides() {
        let root = tempfile::tempdir().unwrap();
        let profile_source = root.path().join("profile.json");
        fs::write(&profile_source, r#"{"profile":"../homeserver"}"#).unwrap();
        let destination = root.path().join("destination");
        let installed = root.path().join("installed");
        let base_args: BTreeMap<String, serde_json::Value> = [
            ("component", json!("fixture")),
            ("release_repo", json!("OWNER/REPO")),
            (
                "source_build_sha",
                json!("0123456789abcdef0123456789abcdef01234567"),
            ),
            ("artifact_name", json!("fixture")),
            ("profile_axis", json!("profile")),
            ("profile_source", json!(&profile_source)),
            ("destination", json!(&destination)),
            ("installed_binary", json!(&installed)),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();
        let error = execute(&base_args, &root.path().join("receipts"), true, None)
            .expect_err("unsafe profile");
        assert_eq!(error, "fetch-artifact-profile-invalid");

        fs::write(&profile_source, r#"{"profile":"homeserver"}"#).unwrap();
        for (key, value, expected) in [
            (
                "asset_name",
                "fixture-x86_64",
                "fetch-artifact-profile-asset-name-mismatch",
            ),
            (
                "sidecar_name",
                "fixture-homeserver-x86_64.digest",
                "fetch-artifact-profile-sidecar-name-mismatch",
            ),
        ] {
            let mut args = base_args.clone();
            args.insert(key.into(), json!(value));
            let error = execute(&args, &root.path().join("receipts"), true, None)
                .expect_err("profile name override");
            assert_eq!(error, expected, "override={key}");
        }
    }

    #[test]
    fn profile_axis_native_release_uses_profile_specific_asset_and_sidecar() {
        let root = tempfile::tempdir().unwrap();
        let profile_source = root.path().join("profile.json");
        fs::write(&profile_source, r#"{"profile":"homeserver"}"#).unwrap();
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let artifact = format!("profile-specific-release-artifact-{source_sha}").into_bytes();
        let digest = crate::atoms::file_sha256(&artifact);
        let asset_name = "caduceus-homeserver-x86_64";
        let sidecar_name = "caduceus-homeserver-x86_64.sha256";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let release_body = json!({
            "target_commitish": source_sha,
            "assets": [
                {
                    "name": asset_name,
                    "browser_download_url": format!("http://{address}/artifact"),
                },
                {
                    "name": sidecar_name,
                    "browser_download_url": format!("http://{address}/sidecar"),
                },
            ],
        })
        .to_string()
        .into_bytes();
        let artifact_for_server = artifact.clone();
        let server = thread::spawn(move || {
            for (path, body) in [
                (
                    format!("/api/v1/repos/OWNER/REPO/releases/tags/sha-{source_sha}"),
                    release_body,
                ),
                ("/artifact".into(), artifact_for_server),
                (
                    "/sidecar".into(),
                    format!("{digest}  {asset_name}\n").into_bytes(),
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap();
                assert!(
                    String::from_utf8_lossy(&request[..n]).starts_with(&format!("GET {path} ")),
                    "unexpected request for {path}"
                );
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let destination = root.path().join("destination");
        let installed = root.path().join("installed");
        let args: BTreeMap<String, serde_json::Value> = [
            ("component", json!("caduceus")),
            ("release_repo", json!("OWNER/REPO")),
            ("api_root", json!(format!("http://{address}/api/v1"))),
            ("source_build_sha", json!(source_sha)),
            ("artifact_name", json!("caduceus")),
            ("profile_axis", json!("profile")),
            ("profile_source", json!(&profile_source)),
            ("destination", json!(&destination)),
            ("installed_binary", json!(&installed)),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(
            &args,
            &root.path().join("receipts"),
            true,
            Some(&invocation),
        )
        .unwrap();
        server.join().unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        assert_eq!(fs::read(destination).unwrap(), artifact);
    }

    #[test]
    fn native_release_refetches_marker_current_but_byte_drifted_install() {
        let root = tempfile::tempdir().unwrap();
        let source_sha = "0123456789abcdef0123456789abcdef01234567";
        let artifact = format!("release-bytes-{source_sha}").into_bytes();
        let digest = crate::atoms::file_sha256(&artifact);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let release_body = json!({
            "target_commitish": source_sha,
            "assets": [
                {"name":"fixture-x86_64","browser_download_url":format!("http://{address}/artifact")},
                {"name":"fixture-x86_64.sha256","browser_download_url":format!("http://{address}/sidecar")}
            ]
        })
        .to_string()
        .into_bytes();
        let artifact_for_server = artifact.clone();
        let server = thread::spawn(move || {
            for (path, body) in [
                (
                    format!("/api/v1/repos/OWNER/REPO/releases/tags/sha-{source_sha}"),
                    release_body,
                ),
                ("/artifact".into(), artifact_for_server),
                (
                    "/sidecar".into(),
                    format!("{digest}  fixture-x86_64\n").into_bytes(),
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap();
                assert!(String::from_utf8_lossy(&request[..n]).starts_with(&format!("GET {path} ")));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let installed = root.path().join("installed");
        let destination = root.path().join("destination");
        let receipts = root.path().join("receipts");
        fs::write(&installed, format!("hand-restored-{source_sha}-different")).unwrap();
        let args: BTreeMap<String, serde_json::Value> = [
            ("component", json!("fixture")),
            ("release_repo", json!("OWNER/REPO")),
            ("api_root", json!(format!("http://{address}/api/v1"))),
            ("source_build_sha", json!(source_sha)),
            ("artifact_name", json!("fixture")),
            ("identity", json!("embedded-sha")),
            ("destination", json!(&destination)),
            ("installed_binary", json!(&installed)),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(&args, &receipts, true, Some(&invocation)).unwrap();
        server.join().unwrap();
        assert!(outcome.ok);
        assert!(outcome.changed);
        assert_eq!(fs::read(destination).unwrap(), artifact);
    }

    #[test]
    fn beam_refetches_current_embedded_identity() {
        let new = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        let installed = root.join("installed");
        let destination = root.join("destination");
        let receipts = root.join("receipts");
        fs::write(&installed, format!("caduceus.liveness.v1{new}")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for path in [
                format!("/caduceus/{new}/manifest.json"),
                format!("/caduceus/{new}/artifact"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap();
                assert!(String::from_utf8_lossy(&request[..n]).starts_with(&format!("GET {path} ")));
                let body = if path.ends_with("manifest.json") {
                    format!(
                        r#"{{"schema":"estate.artifact.manifest.v1","component":"caduceus","source_sha":"{new}","target":"x86_64","sha256":"32f70da4e10cc86076da0e00a3b783ed3c2731302adc851d9e32fad57cbb7c20","built_at":"now","pipeline_url":"https://ci"}}"#
                    )
                } else {
                    format!("caduceus.liveness.v1{new}")
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });
        let args: BTreeMap<String, serde_json::Value> = [
            ("component", json!("caduceus")),
            ("registry_base", json!(format!("http://{address}"))),
            ("source_build_sha", json!(new)),
            ("beam_refetch", json!(true)),
            ("artifact_name", json!("artifact")),
            ("destination", json!(PathBuf::from(&destination))),
            ("installed_binary", json!(PathBuf::from(&installed))),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect();
        let invocation = crate::atoms::r#do::InvocationKey::for_apply();
        let outcome = execute(&args, &receipts, true, Some(&invocation)).unwrap();
        server.join().unwrap();
        assert_eq!(outcome.message, "fetch-artifact-installed");
        let atom_log = fs::read_to_string(receipts.join("harmonia-atoms.log")).unwrap();
        assert!(atom_log.contains("fetch-artifact-refetch-beam-env-sha"));
        assert!(outcome.ok);
        assert!(!outcome.skipped);
        assert!(outcome.changed);
        assert_eq!(
            fs::read(&destination).unwrap(),
            format!("caduceus.liveness.v1{new}").as_bytes()
        );
    }
}
