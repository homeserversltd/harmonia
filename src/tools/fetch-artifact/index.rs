use serde_json::Value;
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use std::path::{Component, Path, PathBuf};

/// The private Release scratch seat normally anchored to a source checkout.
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

    pub(crate) fn source_missing(&self) -> bool {
        std::fs::symlink_metadata(&self.source)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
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

#[derive(Debug, Clone)]
pub(crate) struct ModuleArtifactExhaustion {
    pub(crate) receipt: Value,
}

pub(crate) struct FetchArtifactExecution {
    pub outcome: crate::OperationOutcome,
    pub source_sha: String,
    pub artifact_path: std::path::PathBuf,
    pub artifact_acquisition: bool,
    pub module_artifact_exhaustion: Option<ModuleArtifactExhaustion>,
}

pub(crate) struct TransientReleaseStage {
    dir: std::path::PathBuf,
    cleanup: bool,
}

impl TransientReleaseStage {
    fn prefix(guest: bool) -> &'static str {
        if guest { "harmonia-xenia-stage-" } else { "harmonia-release-stage-" }
    }

    pub(crate) fn create(guest: bool) -> Result<Self, String> {
        let prefix = Self::prefix(guest);
        let dir = std::env::temp_dir().join(format!("{prefix}{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default().as_nanos()));
        crate::atoms::attest::scratch_make_dir_new(&dir).map_err(|e| {
            let stage = if guest { "xenia" } else { "release" };
            format!("{stage}-stage-create-failed: {e}")
        })?;
        Ok(Self { dir, cleanup: true })
    }
    pub(crate) fn from_artifact(path: &Path, guest: bool) -> Option<Self> {
        let dir = path.parent()?;
        let prefix = format!("{}{}-", Self::prefix(guest), std::process::id());
        if path.file_name()? != "artifact" || dir.parent()? != std::env::temp_dir()
            || !dir.file_name()?.to_str()?.starts_with(&prefix) { return None; }
        Some(Self { dir: dir.to_path_buf(), cleanup: true })
    }
    pub(crate) fn artifact(&self) -> std::path::PathBuf { self.dir.join("artifact") }
    pub(crate) fn handoff(&mut self) { self.cleanup = false; }
}

impl Drop for TransientReleaseStage {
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
