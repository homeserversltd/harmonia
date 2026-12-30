//! One single-act tool that brings one file to its declared bytes and metadata.
use crate::atoms::files::{
    classify_request, observed_ownership, reject_ssh_path, resolve_gid, resolve_uid,
    same_file_bytes, source_mode, target_mode, unified_file_diff, validate_receipt_name,
    validate_specs, convergence_receipt_projection, write_convergence_projection,
    write_unified_diff_receipt, FileConvergenceEntry, FileConvergenceOutcome,
    FileConvergenceRequest, TargetClass, UnifiedFileDiff,
};
use crate::atoms::{self, Drift, Receipt};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy)]
pub(crate) struct DeclaredOwnership {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum BackupPolicy<'a> {
    None,
    To(&'a Path),
}

pub(crate) struct PlaceFileRequest<'a> {
    pub path: &'a Path,
    pub declared_bytes: &'a [u8],
    pub mode: Option<u32>,
    pub ownership: DeclaredOwnership,
    pub backup: BackupPolicy<'a>,
    pub invocation: Option<&'a atoms::r#do::InvocationKey>,
    pub pre_write_validator: Option<&'a mut dyn FnMut(&Path, &[u8]) -> Result<(), String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlaceFileObservation {
    pub existed: bool,
    pub regular: bool,
    pub bytes_equal: bool,
    pub mode: Option<u32>,
    pub mode_equal: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub owner_equal: bool,
    pub group_equal: bool,
}

impl PlaceFileObservation {
    fn current(&self) -> bool {
        self.regular && self.bytes_equal && self.mode_equal && self.owner_equal && self.group_equal
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct PlaceFileMovement {
    pub bytes: bool,
    pub mode: bool,
    pub owner: bool,
    pub created: bool,
    pub backed_up: Option<PathBuf>,
}

impl PlaceFileMovement {
    pub(crate) fn changed(&self) -> bool {
        self.bytes || self.mode || self.owner || self.created
    }
}

#[derive(Debug)]
pub(crate) struct PlaceFileOutcome {
    pub before_observation: PlaceFileObservation,
    pub diff_decision: crate::atoms::comparison::DiffDecision,
    pub observation: PlaceFileObservation,
    pub movement: PlaceFileMovement,
    pub receipt: Receipt,
}

trait FileEnvelopeObservation {
    fn envelope_value(&self) -> serde_json::Value;
}
impl FileEnvelopeObservation for PlaceFileObservation {
    fn envelope_value(&self) -> serde_json::Value { observation_projection(self) }
}
impl FileEnvelopeObservation for (PathBuf, PathBuf) {
    fn envelope_value(&self) -> serde_json::Value { json!({"source_root": self.0, "target_root": self.1}) }
}
trait FileEnvelopeMovement {
    fn envelope_value(&self) -> serde_json::Value;
}
impl FileEnvelopeMovement for PlaceFileMovement {
    fn envelope_value(&self) -> serde_json::Value { movement_projection(self) }
}
impl FileEnvelopeMovement for () {
    fn envelope_value(&self) -> serde_json::Value { serde_json::Value::Null }
}

// The envelope carries both typed observations. A dry-run has no actuator capability.
fn file_envelope<O: Clone + FileEnvelopeObservation, M: FileEnvelopeMovement>(
    operation: &str,
    path: &Path,
    invocation: Option<&atoms::r#do::InvocationKey>,
    observe: impl FnMut() -> Result<O, String>,
    mut compare: impl FnMut(&O) -> crate::atoms::comparison::DiffDecision,
    act: impl FnOnce(crate::atoms::comparison::ActionAuthorization, &O) -> Result<M, String>,
) -> Result<(O, crate::atoms::comparison::ComparisonRun<O, M>), String> {
    use crate::atoms::comparison::{self, ComparisonRun, DiffDecision, EnvelopeFailure, EnvelopeProjection, EnvelopeRun};
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"path": path}), invocation.is_some());
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), "place-file", operation, ""));
    let result = comparison::execute_envelope_generic(
        &mut envelope, invocation, observe,
        |observation| Ok(match compare(observation) {
            DiffDecision::Empty => CompareOutcome::Current,
            DiffDecision::Different => CompareOutcome::Different,
        }),
        |_| Ok(()), |_, _| Ok(None),
        |authorization, _, observation, _, _| act(authorization, observation),
        |_, _, _| Ok(()),
        EnvelopeProjection::without_preparation(O::envelope_value, M::envelope_value),
    );
    match result {
        Ok(EnvelopeRun::Still { observation, outcome: outcome @ (CompareOutcome::Current | CompareOutcome::Planned) }) => {
            let decision = if outcome == CompareOutcome::Current { DiffDecision::Empty } else { DiffDecision::Different };
            Ok((observation.clone(), ComparisonRun::Current { observation, decision }))
        }
        Ok(EnvelopeRun::Moved { before, after, movement }) => Ok((before, ComparisonRun::Moved {
            observation: after, decision: DiffDecision::Different, movement,
        })),
        Ok(EnvelopeRun::Still { outcome, .. }) => Err(format!("{operation}-unexpected-outcome-{outcome:?}")),
        Err(failure) => match failure.error.failure {
            EnvelopeFailure::DidNotConverge(_) => Err(format!("{operation}-act-did-not-converge")),
            EnvelopeFailure::Other(_) => Err(failure.error.to_string()),
        },
    }
}

pub(crate) fn execute(request: PlaceFileRequest<'_>) -> Result<PlaceFileOutcome, String> {
    execute_with_authority(request, Authority::Machine)
}

pub(crate) fn update_existing_xenia(request: PlaceFileRequest<'_>) -> Result<PlaceFileOutcome, String> {
    execute_with_authority(request, Authority::XeniaExisting)
}

fn execute_estate_owned_declared_sudoers_fragment_at(
    request: PlaceFileRequest<'_>,
    target_root: &Path,
) -> Result<PlaceFileOutcome, String> {
    if request.path.parent() != Some(target_root)
        || request.mode != Some(0o440)
        || request.ownership.uid != Some(0)
        || request.ownership.gid != Some(0)
        || !matches!(request.backup, BackupPolicy::None)
    {
        return Err("declared-sudoers-forced-clobber-contract-refused".into());
    }
    if request.invocation.is_some() && request.pre_write_validator.is_none() {
        return Err("declared-sudoers-validator-required".into());
    }
    execute_with_authority(request, Authority::EstateOwnedDeclaredSudoers)
}

enum Authority {
    Machine,
    XeniaExisting,
    EstateOwnedDeclaredSudoers,
}

fn execute_with_authority(
    mut request: PlaceFileRequest<'_>,
    authority: Authority,
) -> Result<PlaceFileOutcome, String> {
    match crate::atoms::files::classify_target(request.path) {
        crate::atoms::files::TargetClass::Refused(reason) => return Err(reason),
        crate::atoms::files::TargetClass::Config
            if request.invocation.is_some() && matches!(&authority, Authority::Machine | Authority::XeniaExisting) =>
        {
            return Err("configuration-actuator-authority-refused".into())
        }
        _ => {}
    }
    if let Ok(metadata) = std::fs::symlink_metadata(request.path) {
        if !metadata.file_type().is_file() {
            return Err(format!(
                "place-file-target-collision-{} {}",
                collision_kind(&metadata),
                request.path.display()
            ));
        }
    }
    let (before_observation, run) = file_envelope(
        "place-file", request.path, request.invocation,
        || {
            let observation = probe::file(
                request.path,
                request.declared_bytes,
                request.mode,
                request.ownership,
            )?;
            if matches!(&authority, Authority::XeniaExisting) && !observation.regular {
                return Err("xenia-guest-not-installed".into());
            }
            Ok(observation)
        },
        |observation| {
            if observation.current() {
                crate::atoms::comparison::DiffDecision::Empty
            } else {
                crate::atoms::comparison::DiffDecision::Different
            }
        },
        |authorization, observation| {
            let authorization = &authorization;
            let Some(invocation) = request.invocation else {
                return Ok(PlaceFileMovement::default());
            };
            if matches!(&authority, Authority::XeniaExisting) {
                return mutation::update_existing_xenia(
                    authorization, invocation, request.path, request.declared_bytes,
                    request.mode, request.ownership, observation,
                );
            }
            if !observation.bytes_equal {
                if let Some(validator) = request.pre_write_validator.as_mut() {
                    validator(request.path, request.declared_bytes)?;
                }
            }
            mutation::place(
                authorization,
                invocation,
                request.path,
                request.declared_bytes,
                request.mode,
                request.ownership,
                request.backup,
                observation,
            )
        },
    )?;
    let diff_decision = run.decision();
    let observation = run.observation().clone();
    let movement = match run {
        crate::atoms::comparison::ComparisonRun::Current { .. } => PlaceFileMovement::default(),
        crate::atoms::comparison::ComparisonRun::Moved { movement, .. } => movement,
    };
    let drift = if observation.current() {
        Drift::Current
    } else {
        Drift::File {
            expected_sha256: atoms::file_sha256(request.declared_bytes),
            actual_sha256: observation
                .regular
                .then(|| std::fs::read(request.path).ok())
                .flatten()
                .map(|bytes| atoms::file_sha256(&bytes)),
        }
    };
    let receipt = receipt::receipt(
        request.path,
        drift,
        &before_observation,
        &observation,
        diff_decision,
        request.declared_bytes,
        request.mode,
        request.ownership,
        &movement,
    );
    Ok(PlaceFileOutcome {
        before_observation,
        diff_decision,
        observation,
        movement,
        receipt,
    })
}


fn collision_kind(m: &fs::Metadata) -> &'static str {
    if m.file_type().is_symlink() {
        "symlink"
    } else if m.is_dir() {
        "directory"
    } else {
        "non-regular"
    }
}
mod probe {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    pub(super) fn file(
        path: &Path,
        declared_bytes: &[u8],
        declared_mode: Option<u32>,
        ownership: DeclaredOwnership,
    ) -> Result<PlaceFileObservation, String> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(format!(
                    "place-file-metadata-failed {}: {error}",
                    path.display()
                ))
            }
        };
        let existed = metadata.is_some();
        let regular = metadata
            .as_ref()
            .is_some_and(|metadata| metadata.file_type().is_file());
        let bytes_equal = regular
            && std::fs::read(path)
                .map(|bytes| bytes == declared_bytes)
                .map_err(|error| format!("place-file-read-failed {}: {error}", path.display()))?;
        let mode = if regular {
            crate::atoms::files::target_mode(path)?
        } else {
            None
        };
        #[cfg(unix)]
        let (uid, gid) = metadata
            .as_ref()
            .map(|metadata| (Some(metadata.uid()), Some(metadata.gid())))
            .unwrap_or((None, None));
        #[cfg(not(unix))]
        let (uid, gid) = (None, None);
        Ok(PlaceFileObservation {
            existed,
            regular,
            bytes_equal,
            mode,
            mode_equal: regular && declared_mode.map_or(true, |wanted| mode == Some(wanted)),
            uid,
            gid,
            owner_equal: regular && ownership.uid.map_or(true, |wanted| uid == Some(wanted)),
            group_equal: regular && ownership.gid.map_or(true, |wanted| gid == Some(wanted)),
        })
    }
}

mod mutation {
    use super::*;
    use crate::atoms::comparison::ActionAuthorization;
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::MetadataExt;

    #[cfg(target_os = "linux")]
    pub(super) fn update_existing_xenia(
        authorization: &ActionAuthorization,
        invocation: &atoms::r#do::InvocationKey,
        path: &Path,
        bytes: &[u8],
        mode: Option<u32>,
        ownership: DeclaredOwnership,
        observation: &PlaceFileObservation,
    ) -> Result<PlaceFileMovement, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path.parent().ok_or("xenia-guest-not-installed")?;
        let name = path.file_name().ok_or("xenia-guest-not-installed")?.to_string_lossy();
        let temp = parent.join(format!(".{name}.xenia-update-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default().as_nanos()));
        let mut exchanged = false;
        let mut candidate_identity = None;
        let result = (|| -> Result<(), String> {
            let seat = std::fs::OpenOptions::new().read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(parent).map_err(|e| format!("xenia-update-temp-create-failed: {e}"))?;
            let temp_name = temp.file_name().ok_or("xenia-guest-not-installed")?;
            let file = crate::atoms::r#do::projectio::act_at_create_new(authorization, &seat, temp_name, 0o600, None)
                .map_err(|e| format!("xenia-update-temp-create-failed: {e}"))?;
            let m = file.metadata().map_err(|e| e.to_string())?;
            candidate_identity = Some((m.dev(), m.ino()));
            crate::atoms::r#do::projectio::act_fd_write(authorization, &file, bytes, None)
                .map_err(|e| format!("xenia-update-temp-write-failed: {e}"))?;
            let uid = ownership.uid.ok_or("xenia-update-owner-missing")?;
            let gid = ownership.gid.ok_or("xenia-update-group-missing")?;
            crate::atoms::r#do::projectio::act_fd_owner(authorization, &file, uid, gid, None)
                .map_err(|e| format!("xenia-update-owner-failed: {e}"))?;
            crate::atoms::r#do::projectio::act_fd_mode(authorization, &file, mode.ok_or("xenia-update-mode-missing")?, None)
                .map_err(|e| format!("xenia-update-mode-failed: {e}"))?;
            file.sync_all().map_err(|e| format!("xenia-update-sync-failed: {e}"))?;
            if let Err(error) = crate::atoms::r#do::projectio::act_exchange_files(authorization, &temp, path) {
                if error.kind() == std::io::ErrorKind::NotFound { return Err("xenia-guest-not-installed".into()); }
                return Err(format!("xenia-update-exchange-failed: {error}"));
            }
            exchanged = true;
            crate::atoms::r#do::projectio::act_scratch_remove(authorization, &temp).map_err(|e| format!("xenia-update-prior-remove-failed: {e}"))?;
            crate::atoms::r#do::projectio::act_sync(authorization, parent)
                .map_err(|e| format!("xenia-update-parent-sync-failed: {e}"))?;
            Ok(())
        })();
        if result.is_err() && !exchanged {
            let still_candidate = candidate_identity.map_or(false, |identity| {
                fs::symlink_metadata(&temp).is_ok_and(|m| (m.dev(), m.ino()) == identity)
            });
            if still_candidate { let _ = crate::atoms::r#do::projectio::act_scratch_remove(authorization, &temp); }
        }
        result?;
        let _ = (authorization, invocation);
        Ok(PlaceFileMovement { bytes: !observation.bytes_equal, mode: !observation.mode_equal,
            owner: !observation.owner_equal || !observation.group_equal, created: false, backed_up: None })
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn update_existing_xenia(
        _authorization: &ActionAuthorization, _invocation: &atoms::r#do::InvocationKey,
        _path: &Path, _bytes: &[u8], _mode: Option<u32>, _ownership: DeclaredOwnership,
        _observation: &PlaceFileObservation,
    ) -> Result<PlaceFileMovement, String> {
        Err("xenia-update-atomic-exchange-unavailable".into())
    }

    pub(super) fn place(
        authorization: &ActionAuthorization,
        invocation: &atoms::r#do::InvocationKey,
        path: &Path,
        declared_bytes: &[u8],
        declared_mode: Option<u32>,
        ownership: DeclaredOwnership,
        backup: BackupPolicy<'_>,
        observation: &PlaceFileObservation,
    ) -> Result<PlaceFileMovement, String> {
        let created = !observation.existed;
        let bytes = !observation.bytes_equal;
        let mode = !observation.mode_equal;
        let owner = !observation.owner_equal || !observation.group_equal;
        let backup_to = match backup {
            BackupPolicy::To(path) if observation.existed && (bytes || mode || owner) => Some(path),
            BackupPolicy::None | BackupPolicy::To(_) => None,
        };
        let write_bytes = bytes;
        let result = atoms::r#do::write_file::file_write(
            authorization,
            *invocation,
            path,
            declared_bytes,
            atoms::r#do::write_file::FileWriteOptions {
                write_bytes,
                mode: if write_bytes {
                    declared_mode.or(observation.mode)
                } else {
                    mode.then_some(declared_mode).flatten()
                },
                uid: if write_bytes {
                    ownership.uid
                } else {
                    (!observation.owner_equal)
                        .then_some(ownership.uid)
                        .flatten()
                },
                gid: if write_bytes {
                    ownership.gid
                } else {
                    (!observation.group_equal)
                        .then_some(ownership.gid)
                        .flatten()
                },
                backup_to,
            },
        )?;
        Ok(PlaceFileMovement {
            bytes,
            mode,
            owner,
            created,
            backed_up: result.backed_up,
        })
    }
}

mod receipt {
    use super::*;

    fn observation_fields(prefix: &str, observation: &PlaceFileObservation) -> String {
        format!(
            "{prefix}_exists={} {prefix}_regular={} {prefix}_bytes_equal={} {prefix}_mode={:?} {prefix}_mode_equal={} {prefix}_uid={:?} {prefix}_gid={:?} {prefix}_owner_equal={} {prefix}_group_equal={}",
            observation.existed,
            observation.regular,
            observation.bytes_equal,
            observation.mode,
            observation.mode_equal,
            observation.uid,
            observation.gid,
            observation.owner_equal,
            observation.group_equal,
        )
    }

    pub(super) fn receipt(
        path: &Path,
        drift: Drift,
        before: &PlaceFileObservation,
        after: &PlaceFileObservation,
        diff_decision: crate::atoms::comparison::DiffDecision,
        declared_bytes: &[u8],
        declared_mode: Option<u32>,
        ownership: DeclaredOwnership,
        movement: &PlaceFileMovement,
    ) -> Receipt {
        Receipt {
            atom: "place-file".into(),
            ok: true,
            drift,
            message: format!(
                "path={}; diff_decision={:?}; {}; {}; desired_bytes_sha256={}; desired_bytes_len={}; desired_mode={:?}; desired_uid={:?}; desired_gid={:?}; movement_bytes={}; movement_mode={}; movement_owner={}; movement_created={}; backed_up={}",
                path.display(),
                diff_decision,
                observation_fields("before", before),
                observation_fields("after", after),
                atoms::file_sha256(declared_bytes),
                declared_bytes.len(),
                declared_mode,
                ownership.uid,
                ownership.gid,
                movement.bytes,
                movement.mode,
                movement.owner,
                movement.created,
                movement
                    .backed_up
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default()
            ),
        }
    }
}


// Managed-file convergence ownership lives with the place-file do seat.
pub(crate) fn write_compatibility_projection(
    path: &Path,
    projection: &serde_json::Value,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        crate::atoms::attest::prepare_receipt_parent(parent)?;
    }
    crate::atoms::attest::write_json_atomic(path, projection)
}

fn observation_projection(observation: &PlaceFileObservation) -> serde_json::Value {
    json!({
        "exists":observation.existed,
        "regular":observation.regular,
        "bytes_equal":observation.bytes_equal,
        "mode":observation.mode,
        "mode_equal":observation.mode_equal,
        "uid":observation.uid,
        "gid":observation.gid,
        "owner_equal":observation.owner_equal,
        "group_equal":observation.group_equal,
    })
}

fn movement_projection(movement: &PlaceFileMovement) -> serde_json::Value {
    json!({
        "bytes":movement.bytes,
        "mode":movement.mode,
        "owner":movement.owner,
        "created":movement.created,
        "backed_up":movement.backed_up,
    })
}

pub(crate) fn write_compatibility_projection_after_attest(
    receipt_dir: &Path,
    path: &Path,
    receipt: &Receipt,
    projection: &serde_json::Value,
) -> Result<(), String> {
    let changed = projection.get("apply").and_then(serde_json::Value::as_bool) != Some(false)
        && projection.get("truthful_changed").or_else(|| projection.get("changed"))
            .and_then(serde_json::Value::as_bool).unwrap_or(false);
    crate::atoms::attest::attest(&receipt_dir.join("harmonia"), receipt, &[], changed)?;
    write_compatibility_projection(path, projection)
}

/// Convert typed placement evidence into the stable compatibility fields only
/// after its central atom receipt has been written.
pub(crate) fn write_place_file_compatibility_projection(
    receipt_dir: &Path,
    path: &Path,
    outcome: &PlaceFileOutcome,
    projection: &serde_json::Value,
) -> Result<(), String> {
    let mut projection = projection.clone();
    let object = projection
        .as_object_mut()
        .ok_or_else(|| "place-file-compatibility-projection-not-object".to_string())?;
    object.insert(
        "observed_state".into(),
        observation_projection(&outcome.before_observation),
    );
    object.insert(
        "final_state".into(),
        observation_projection(&outcome.observation),
    );
    let diff_decision = match outcome.diff_decision {
        crate::atoms::comparison::DiffDecision::Empty => "Empty",
        crate::atoms::comparison::DiffDecision::Different => "Different",
    };
    object.insert("diff_decision".into(), json!(diff_decision));
    let movement_key = if object.contains_key("movement") {
        "movement_details"
    } else {
        "movement"
    };
    object.insert(movement_key.into(), movement_projection(&outcome.movement));
    object.insert("receipt".into(), json!(outcome.receipt));
    write_compatibility_projection_after_attest(
        receipt_dir,
        path,
        &outcome.receipt,
        &projection,
    )
}

pub(crate) fn write_compile_fragments_no_claim_projection(
    receipt_dir: &Path,
    target: &Path,
    selected_appliance: &str,
) -> Result<(), String> {
    let receipt = Receipt {
        atom: "place-file".into(),
        ok: true,
        drift: Drift::Current,
        message: "compile-fragments-no-claim".into(),
    };
    let projection = json!({
        "schema":"harmonia.compile-fragments.receipt.v1",
        "ok":true,
        "changed":false,
        "skipped":true,
        "artifact":"no-claim",
        "target":target,
        "selected_appliance":selected_appliance,
        "bytes":0,
    });
    write_compatibility_projection_after_attest(
        receipt_dir,
        &receipt_dir.join("compile-fragments.json"),
        &receipt,
        &projection,
    )
}

pub(crate) fn write_compile_fragments_config_projection(
    receipt_dir: &Path,
    target: &Path,
    selected_appliance: &str,
    bytes: usize,
    outcome: &FileConvergenceOutcome,
    config_state: &str,
    skipped: bool,
    absent_offer_persisted: bool,
) -> Result<(), String> {
    let message = format!("compile-fragments-config-{config_state}");
    let target_entry = outcome.entries.first();
    let target_exists_before = target_entry.is_some_and(|entry| entry.target_exists_before);
    let target_exists_after = target_entry.is_some_and(|entry| entry.target_exists_after);
    let converged = outcome.ok
        && target_entry.is_some_and(|entry| {
            entry.target_exists_after
                && entry.content_equal_after
                && entry.mode_equal_after
                && !entry.ownership_changed
        });
    let receipt = Receipt {
        atom: "place-file".into(),
        ok: outcome.ok || absent_offer_persisted,
        drift: Drift::Current,
        message,
    };
    let projection = json!({
        "schema":"harmonia.compile-fragments.receipt.v1",
        "ok":outcome.ok || absent_offer_persisted,
        "changed":crate::atoms::files::convergence_truthful_changed(
            &outcome.entries, false, outcome.config_state,
        ),
        "ownership_changed":outcome.ownership_changed,
        "skipped":skipped,
        "config_state":config_state,
        "recognition_ok":outcome.ok || absent_offer_persisted,
        "compiled_target_absent":absent_offer_persisted,
        "target_exists_before":target_exists_before,
        "target_exists_after":target_exists_after,
        "converged":converged,
        "missing":outcome.missing,
        "convergence_message":outcome.message,
        "target":target,
        "selected_appliance":selected_appliance,
        "bytes":bytes,
    });
    write_compatibility_projection_after_attest(
        receipt_dir,
        &receipt_dir.join("compile-fragments.json"),
        &receipt,
        &projection,
    )
}

pub(crate) fn write_compile_fragments_place_file_projection(
    receipt_dir: &Path,
    target: &Path,
    selected_appliance: &str,
    bytes: usize,
    outcome: &PlaceFileOutcome,
    skipped: bool,
) -> Result<(), String> {
    let projection = json!({
        "schema":"harmonia.compile-fragments.receipt.v1",
        "ok":outcome.receipt.ok,
        "changed":outcome.movement.changed(),
        "skipped":skipped,
        "target":target,
        "selected_appliance":selected_appliance,
        "bytes":bytes,
    });
    write_place_file_compatibility_projection(
        receipt_dir,
        &receipt_dir.join("compile-fragments.json"),
        outcome,
        &projection,
    )
}

pub(crate) struct FilesSummaryProjection {
    pub name: String,
    pub schema: String,
    pub ok: bool,
    pub apply: bool,
    pub config_state: String,
    pub config_surfaces: serde_json::Value,
    pub module: String,
    pub source_dir: PathBuf,
    pub target_dir: PathBuf,
    pub checked_file_count: usize,
    pub written_file_count: usize,
    pub backed_up_file_count: usize,
    pub changed: bool,
    pub ownership_changed: bool,
    pub missing: Vec<String>,
    pub authority: String,
    pub waybar_contract: serde_json::Value,
    pub first_missing_signal: String,
    pub score: Option<serde_json::Value>,
    pub reference_id: Option<serde_json::Value>,
}

/// Write the managed-files summary as an atom-owned compatibility projection.
/// The aggregate typed receipt is centrally attested before the JSON view lands.
pub(crate) fn write_files_summary_compatibility_projection(
    receipt_dir: &Path,
    summary: FilesSummaryProjection,
) -> Result<(), String> {
    let receipt = Receipt {
        atom: "place-file".into(),
        ok: summary.ok,
        drift: Drift::Current,
        message: format!(
            "files-summary checked={} written={} backed_up={} changed={} ownership_changed={} config_state={}",
            summary.checked_file_count,
            summary.written_file_count,
            summary.backed_up_file_count,
            summary.changed,
            summary.ownership_changed,
            summary.config_state,
        ),
    };
    let mut projection = json!({
        "schema":summary.schema,
        "ok":summary.ok,
        "apply":summary.apply,
        "config_state":summary.config_state,
        "config_surfaces":summary.config_surfaces,
        "module":summary.module,
        "source_dir":summary.source_dir,
        "target_dir":summary.target_dir,
        "checked_file_count":summary.checked_file_count,
        "written_file_count":summary.written_file_count,
        "backed_up_file_count":summary.backed_up_file_count,
        "changed":summary.changed,
        "ownership_changed":summary.ownership_changed,
        "missing":summary.missing,
        "authority":summary.authority,
        "waybar_contract":summary.waybar_contract,
        "first_missing_signal":summary.first_missing_signal,
    });
    let object = projection
        .as_object_mut()
        .ok_or_else(|| "files-summary-compatibility-projection-not-object".to_string())?;
    if let Some(score) = summary.score {
        object.insert("score".into(), score);
    }
    if let Some(reference_id) = summary.reference_id {
        object.insert("reference_id".into(), reference_id);
    }
    write_compatibility_projection_after_attest(
        receipt_dir,
        &receipt_dir.join(format!("{}.json", summary.name)),
        &receipt,
        &projection,
    )
}

/// Run the declared hotfix file step through the typed place-file atom and
/// return the established files-tool receipt as an attested projection.
pub(crate) fn hotfix_file_backfill(
    path: &Path,
    declared_bytes: &[u8],
    mode: Option<u32>,
    ownership: DeclaredOwnership,
    owner: Option<&str>,
    apply: bool,
    invocation: Option<&atoms::r#do::InvocationKey>,
    receipt_dir: &Path,
    step_id: &str,
) -> Result<crate::OperationOutcome, String> {
    let compatibility_path = receipt_dir.join(format!("{step_id}.json"));
    let expected_sha256 = atoms::file_sha256(declared_bytes);
    let mut execute_started = false;
    let result = (|| {
        crate::atoms::ask::backfill_file::validate_target(path)?;
        match crate::atoms::files::classify_target(path) {
            crate::atoms::files::TargetClass::Refused(reason) => return Err(reason),
            crate::atoms::files::TargetClass::Config => {
                return Err(format!(
                    "configuration-actuator-authority-refused {}",
                    path.display()
                ));
            }
            crate::atoms::files::TargetClass::Software => {}
        }
        if apply && invocation.is_none() {
            return Err("hotfix-file-backfill-invocation-key-missing".into());
        }
        let actuator_invocation = apply.then_some(invocation).flatten();
        execute_started = true;
        execute(PlaceFileRequest {
            path,
            declared_bytes,
            mode,
            ownership,
            backup: BackupPolicy::None,
            invocation: actuator_invocation,
            pre_write_validator: None,
        })
    })();
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(error) => {
            let actual_sha256 = fs::symlink_metadata(path)
                .ok()
                .filter(|metadata| metadata.file_type().is_file())
                .and_then(|_| fs::read(path).ok())
                .map(|bytes| atoms::file_sha256(&bytes));
            let refused = !execute_started;
            let movement = if !apply {
                "none"
            } else if refused {
                "refused"
            } else {
                "attempted"
            };
            let receipt = Receipt {
                atom: "place-file".into(),
                ok: false,
                drift: Drift::File {
                    expected_sha256: expected_sha256.clone(),
                    actual_sha256,
                },
                message: format!("path={} blocker={error}", path.display()),
            };
            let projection = json!({
                "schema":"harmonia.tool_receipt.v1",
                "operation_id":step_id,
                "tool":"files",
                "action":"hotfix-file-backfill",
                "ok":false,
                "changed":null,
                "skipped":!apply || refused,
                "message":error.clone(),
                "command":null,
                "first_missing_signal":error.clone(),
                "observed_state":null,
                "desired_state":{
                    "path":path,
                    "bytes_sha256":expected_sha256,
                    "bytes":declared_bytes.len(),
                    "mode":mode,
                    "owner":owner,
                    "uid":ownership.uid,
                    "gid":ownership.gid,
                },
                "diff_decision":"blocked",
                "movement":movement,
                "final_state":null,
                "truthful_changed":null,
                "proof":"place-file-action-failed",
                "blocker":error.clone(),
                "receipt":receipt,
            });
            write_compatibility_projection_after_attest(
                receipt_dir,
                &compatibility_path,
                &receipt,
                &projection,
            )?;
            return Err(error);
        }
    };
    let changed = outcome.movement.changed();
    let different = if apply {
        changed
    } else {
        !outcome.observation.current()
    };
    let diff_decision = if different { "Different" } else { "Empty" };
    let movement = if !apply || !different {
        if different { "report-only" } else { "none" }
    } else {
        "attempted"
    };
    let proof = if !outcome.receipt.ok {
        "place-file-action-failed"
    } else if different && !apply {
        "report-only"
    } else if different {
        "place-file-readback"
    } else {
        "current"
    };
    let projection = json!({
        "schema":"harmonia.tool_receipt.v1",
        "operation_id":step_id,
        "tool":"files",
        "action":"hotfix-file-backfill",
        "ok":outcome.receipt.ok,
        "changed":changed,
        "skipped":!apply || !different,
        "message":outcome.receipt.message,
        "command":null,
        "first_missing_signal":"none",
        "movement":movement,
        "desired_state":{
            "path":path,
            "bytes_sha256":expected_sha256,
            "bytes":declared_bytes.len(),
            "mode":mode,
            "owner":owner,
            "uid":ownership.uid,
            "gid":ownership.gid,
        },
        "diff_decision":diff_decision,
        "final_state":observation_projection(&outcome.observation),
        "truthful_changed":changed,
        "proof":proof,
        "blocker":"none",
    });
    write_place_file_compatibility_projection(
        receipt_dir,
        &compatibility_path,
        &outcome,
        &projection,
    )?;
    Ok(crate::OperationOutcome {
        ok: outcome.receipt.ok,
        changed,
        skipped: !apply || !different,
        message: outcome.receipt.message,
        command: None,
    })
}

pub(crate) fn same_root_directory_sync(
    source_root: &Path,
    target_root: &Path,
    receipt_dir: &Path,
    step_id: &str,
    apply: bool,
    allowed: bool,
) -> Result<Option<crate::OperationOutcome>, String> {
    if !allowed || source_root != target_root {
        return Ok(None);
    }
    let observed = file_envelope(
        "directory-sync", source_root, None,
        || {
            let source = source_root.canonicalize().map_err(|error| {
                format!("directory-sync-source-root-observation-failed: {error}")
            })?;
            let target = target_root.canonicalize().map_err(|error| {
                format!("directory-sync-target-root-observation-failed: {error}")
            })?;
            if !source.is_dir() || !target.is_dir() {
                return Err("directory-sync-same-root-not-directory".to_string());
            }
            Ok::<_, String>((source, target))
        },
        |(source, target)| {
            if source == target {
                crate::atoms::comparison::DiffDecision::Empty
            } else {
                crate::atoms::comparison::DiffDecision::Different
            }
        },
        |_, _| Err::<(), String>("directory-sync-same-root-drift".into()),
    ).and_then(|(_, run)| if run.decision() == crate::atoms::comparison::DiffDecision::Different {
        Err("directory-sync-same-root-drift".into())
    } else { Ok(run) });
    let (observed_state, diff_decision, ok, blocker): (serde_json::Value, &str, bool, String) = match observed {
        Ok(crate::atoms::comparison::ComparisonRun::Current { observation, decision }) => (
            json!({"source_root":observation.0,"target_root":observation.1,"same_root":true}),
            if decision == crate::atoms::comparison::DiffDecision::Empty { "empty" } else { "different" },
            decision == crate::atoms::comparison::DiffDecision::Empty,
            if decision == crate::atoms::comparison::DiffDecision::Empty { "none" } else { "directory-sync-same-root-drift" }.to_string(),
        ),
        Ok(crate::atoms::comparison::ComparisonRun::Moved { .. }) => (
            json!({"source_root":source_root,"target_root":target_root,"same_root":false}),
            "different", false, "directory-sync-same-root-unexpected-movement".to_string(),
        ),
        Err(error) => (
            json!({"source_root":source_root,"target_root":target_root,"same_root":false}),
            "blocked", false, error,
        ),
    };
    let outcome = crate::OperationOutcome {
        ok,
        changed: false,
        skipped: !apply,
        message: if ok {
            format!("directory-sync same-root verified {}", source_root.display())
        } else {
            blocker.to_string()
        },
        command: None,
    };
    let receipt = Receipt {
        atom: "place-file".into(),
        ok,
        drift: Drift::Current,
        message: format!("directory-sync diff={diff_decision} movement=none changed=false blocker={blocker}"),
    };
    if !(ok && diff_decision == "empty") {
        crate::atoms::attest::attest(&receipt_dir.join("harmonia"), &receipt, &[], false)?;
    }
    write_compatibility_projection(
        &receipt_dir.join(format!("{step_id}.json")),
        &json!({
            "schema":"harmonia.tool_receipt.v1", "operation_id":step_id,
            "tool":"files", "action":"directory-sync", "ok":ok,
            "changed":false, "skipped":!apply, "message":outcome.message,
            "command":null, "first_missing_signal":blocker,
            "observed_state":observed_state,
            "desired_state":{"directory_sync":"verified"},
            "diff_decision":diff_decision, "movement":"none", "truthful_changed":false,
        }),
    )?;
    Ok(Some(outcome))
}

fn partial_convergence_outcome(
    checked: usize,
    written: usize,
    backed_up: usize,
    missing: &[String],
    entries: &[FileConvergenceEntry],
    signal: &str,
) -> FileConvergenceOutcome {
    FileConvergenceOutcome {
        ok: false,
        changed: entries.iter().any(|entry| entry.changed) || written > 0 || backed_up > 0,
        ownership_changed: entries.iter().any(|entry| entry.ownership_changed),
        config_state: None,
        checked,
        written,
        backed_up,
        missing: missing.to_vec(),
        entries: entries.to_vec(),
        message: signal.to_string(),
    }
}

fn attest_place_file_failure(receipt_dir: &Path, signal: &str) -> Result<Receipt, String> {
    let receipt = Receipt {
        atom: "place-file".into(),
        ok: false,
        drift: Drift::Current,
        message: signal.to_string(),
    };
    crate::atoms::attest::attest(&receipt_dir.join("harmonia"), &receipt, &[], false)?;
    Ok(receipt)
}

fn write_convergence_projection_after_attest(
    receipt_dir: &Path,
    request: &FileConvergenceRequest,
    outcome: &FileConvergenceOutcome,
    apply: bool,
    config_state: Option<crate::atoms::files::ConfigConvergenceState>,
    typed_receipts: &[Receipt],
) -> Result<(), String> {
    let projection = convergence_receipt_projection(
        request,
        outcome,
        apply,
        config_state,
        typed_receipts,
    );
    write_convergence_projection(receipt_dir, request, &projection)
}



pub(crate) fn converge_declared_sudoers_fragments_authorized_at_with_validator(
    request: &FileConvergenceRequest,
    receipt_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    target_root: &Path,
    validator: Option<&mut dyn FnMut(&Path, &[u8]) -> Result<(), String>>,
) -> Result<FileConvergenceOutcome, String> {
    if authorization.is_some() && invocation.is_none() {
        return Err("declared-sudoers-forced-clobber-invocation-required".into());
    }
    let exact_fragment_set = request.target_root == target_root
        && !request.backup_existing
        && request.owner.as_deref() == Some("root")
        && request.group.as_deref() == Some("root")
        && request.files.iter().all(|file| {
            file.mode == Some(0o440)
                && file.relative_path.components().count() == 1
                && file.relative_path.file_name().is_some()
        });
    if !exact_fragment_set {
        return Err("declared-sudoers-forced-clobber-contract-refused".into());
    }
    converge_files_authorized_with_policy(
        request,
        receipt_dir,
        authorization,
        invocation,
        ConvergencePolicy::EstateOwnedDeclaredSudoers(target_root.to_path_buf()),
        validator,
    )
}

enum ConvergencePolicy {
    Interactable {
        policy: crate::atoms::files::InteractablePolicy,
        ladder_optional: Option<bool>,
    },
    EstateOwnedDeclaredSudoers(PathBuf),
}

pub(crate) fn converge_files_authorized_with_interactable_policy(
    request: &FileConvergenceRequest,
    receipt_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    interactable_policy: crate::atoms::files::InteractablePolicy,
    ladder_optional: Option<bool>,
) -> Result<FileConvergenceOutcome, String> {
    converge_files_authorized_with_policy(
        request,
        receipt_dir,
        authorization,
        invocation,
        ConvergencePolicy::Interactable { policy: interactable_policy, ladder_optional },
        None,
    )
}

fn converge_files_authorized_with_policy(
    request: &FileConvergenceRequest,
    receipt_dir: &Path,
    authorization: Option<&crate::SoftwareApplyAuthorization>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    policy: ConvergencePolicy,
    mut validator: Option<&mut dyn FnMut(&Path, &[u8]) -> Result<(), String>>,
) -> Result<FileConvergenceOutcome, String> {
    if request.files.is_empty() {
        return Err("files-converge-empty-request".to_string());
    }
    validate_receipt_name(&request.receipt_name)?;
    validate_specs(&request.files)?;
    let classes = classify_request(request)?;
    let has_config = classes
        .iter()
        .any(|class| matches!(class, TargetClass::Config));
    let config_state = match &policy {
        ConvergencePolicy::Interactable { policy: interactable_policy, .. } if has_config => {
            Some(match interactable_policy {
                crate::atoms::files::InteractablePolicy::Default => {
                    crate::atoms::files::ConfigConvergenceState::ProposalEligible
                }
                crate::atoms::files::InteractablePolicy::SuppressInteractable => {
                    crate::atoms::files::ConfigConvergenceState::InteractableExempt
                }
            })
        }
        _ => None,
    };
    let apply = authorization.is_some()
        && match &policy {
            // This variant is constructed only after the dedicated sudoers
            // contract gate has matched the exact target and metadata shape.
            ConvergencePolicy::EstateOwnedDeclaredSudoers(_) => true,
            ConvergencePolicy::Interactable { .. } => classes
                .iter()
                .all(|class| matches!(class, TargetClass::Software)),
        };
    // InvocationKey is an actuator bearer, never an observation/proposal bearer.
    let actuation_invocation = apply.then_some(invocation).flatten();
    for spec in &request.files {
        reject_ssh_path(&request.target_root.join(&spec.relative_path))?;
    }
    let desired_uid = request
        .owner
        .as_deref()
        .map(resolve_uid)
        .transpose()
        .map_err(|error| format!("files-converge-owner-resolution-failed: {error}"))?;
    let desired_gid = request
        .group
        .as_deref()
        .map(resolve_gid)
        .transpose()
        .map_err(|error| format!("files-converge-group-resolution-failed: {error}"))?;
    let ownership_source = if desired_uid.is_some() || desired_gid.is_some() {
        "declared"
    } else {
        "ambient"
    };

    let mut entries = Vec::new();
    let mut missing = Vec::new();
    let mut typed_receipts = Vec::new();
    let mut written = 0usize;
    let mut backed_up = 0usize;
    let ladder_optional = match &policy {
        ConvergencePolicy::Interactable { ladder_optional, .. } => *ladder_optional,
        _ => None,
    };

    for (spec, class) in request.files.iter().zip(&classes) {
        let source = request.source_root.join(&spec.relative_path);
        let target = request.target_root.join(&spec.relative_path);
        let relative_path = spec.relative_path.to_string_lossy().to_string();
        let source_exists = source.is_file();
        let target_exists_before = match fs::symlink_metadata(&target) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound || ladder_optional.is_none() => false,
            Err(error) => return Err(format!("files-target-observe-failed {}: {error}", target.display())),
        };
        if !source_exists {
            missing.push(relative_path.clone());
            entries.push(FileConvergenceEntry {
                relative_path,
                source,
                target,
                source_exists,
                target_exists_before,
                content_equal_before: false,
                mode_equal_before: false,
                target_exists_after: target_exists_before,
                content_equal_after: false,
                mode_equal_after: false,
                changed: false,
                backed_up_to: None,
                final_mode: spec.mode,
                ownership_source: ownership_source.to_string(),
                observed_uid_before: None,
                observed_gid_before: None,
                observed_uid_after: None,
                observed_gid_after: None,
                ownership_changed: false,
                observed_uid: None,
                observed_gid: None,
                diff: None,
                diff_omitted: None,
            });
            continue;
        }

        let config_target = matches!(class, TargetClass::Config);
        let final_mode = if matches!(class, TargetClass::Software) {
            spec.mode.or_else(|| source_mode(&source).ok())
        } else {
            spec.mode
        };
        let preserve_target_mode = config_target && final_mode.is_none();
        let absent_config_proposal = config_target
            && matches!(
                &policy,
                ConvergencePolicy::Interactable {
                    policy: crate::atoms::files::InteractablePolicy::Default,
                    ..
                }
            );
        if !target_exists_before
            && !matches!(&policy, ConvergencePolicy::EstateOwnedDeclaredSudoers(_))
            && !absent_config_proposal
        {
            let file_diff = if ladder_optional == Some(true) {
                UnifiedFileDiff::default()
            } else {
                missing.push(target.display().to_string());
                unified_file_diff(&source, &target)?
            };
            if let Some(diff) = file_diff.text.as_deref() {
                write_unified_diff_receipt(
                    receipt_dir,
                    &request.receipt_name,
                    &relative_path,
                    diff,
                )?;
            }
            entries.push(FileConvergenceEntry {
                relative_path,
                source,
                target,
                source_exists,
                target_exists_before: false,
                content_equal_before: false,
                mode_equal_before: false,
                target_exists_after: false,
                content_equal_after: false,
                mode_equal_after: false,
                changed: false,
                backed_up_to: None,
                final_mode,
                ownership_source: ownership_source.to_string(),
                observed_uid_before: None,
                observed_gid_before: None,
                observed_uid_after: None,
                observed_gid_after: None,
                ownership_changed: false,
                observed_uid: None,
                observed_gid: None,
                diff: file_diff.text,
                diff_omitted: file_diff.omitted,
            });
            continue;
        }

        let content_equal_before = if target.is_file() {
            match same_file_bytes(&source, &target) {
                Ok(equal) => equal,
                Err(signal) => {
                    let receipt = attest_place_file_failure(receipt_dir, &signal)?;
                    typed_receipts.push(receipt);
                    let outcome = partial_convergence_outcome(
                        request.files.len(),
                        written,
                        backed_up,
                        &missing,
                        &entries,
                        &signal,
                    );
                    write_convergence_projection_after_attest(
                        receipt_dir,
                        request,
                        &outcome,
                        apply,
                        config_state,
                        &typed_receipts,
                    )?;
                    return Err(signal);
                }
            }
        } else {
            false
        };
        let mode_equal_before = if target_exists_before {
            preserve_target_mode || target_mode(&target)? == final_mode
        } else {
            false
        };
        let (observed_uid_before, observed_gid_before) = observed_ownership(&target)?;
        let ownership_changed = desired_uid
            .map(|uid| observed_uid_before != Some(uid))
            .unwrap_or(false)
            || desired_gid
                .map(|gid| observed_gid_before != Some(gid))
                .unwrap_or(false);
        let content_changed = !content_equal_before || !mode_equal_before;
        let entry_changed = content_changed || ownership_changed;
        let file_diff = if !content_equal_before {
            unified_file_diff(&source, &target)?
        } else {
            UnifiedFileDiff::default()
        };
        if let Some(diff) = file_diff.text.as_deref() {
            write_unified_diff_receipt(receipt_dir, &request.receipt_name, &relative_path, diff)?;
        }
        let desired_bytes = fs::read(&source)
            .map_err(|error| format!("files-source-read-failed {}: {error}", source.display()))?;
        let backup_path = receipt_dir.join("backups").join(&spec.relative_path);
        if !apply {
            // Observe/compare/propose is a terminal lane: no actuator call and no
            // InvocationKey may cross into a mutation-capable descendant.
            entries.push(FileConvergenceEntry {
                relative_path,
                source,
                target,
                source_exists,
                target_exists_before,
                content_equal_before,
                mode_equal_before,
                target_exists_after: target_exists_before,
                content_equal_after: content_equal_before,
                mode_equal_after: mode_equal_before,
                changed: entry_changed,
                backed_up_to: None,
                final_mode,
                ownership_source: ownership_source.to_string(),
                observed_uid_before,
                observed_gid_before,
                observed_uid_after: observed_uid_before,
                observed_gid_after: observed_gid_before,
                ownership_changed,
                observed_uid: observed_uid_before,
                observed_gid: observed_gid_before,
                diff: file_diff.text,
                diff_omitted: file_diff.omitted,
            });
            continue;
        }
        let place_request = crate::place_file::PlaceFileRequest {
            path: &target,
            declared_bytes: &desired_bytes,
            mode: final_mode,
            ownership: crate::place_file::DeclaredOwnership {
                uid: desired_uid,
                gid: desired_gid,
            },
            backup: if request.backup_existing && content_changed {
                crate::place_file::BackupPolicy::To(&backup_path)
            } else {
                crate::place_file::BackupPolicy::None
            },
            invocation: actuation_invocation,
            pre_write_validator: validator.as_mut().map(|v| &mut **v as &mut dyn FnMut(&Path, &[u8]) -> Result<(), String>),
        };
        let place = match &policy {
            ConvergencePolicy::EstateOwnedDeclaredSudoers(target_root) => {
                execute_estate_owned_declared_sudoers_fragment_at(place_request, target_root)
            }
            _ => crate::place_file::execute(place_request),
        };
        let (backed_up_to, wrote_content, truthful_changed) = match place {
            Ok(outcome) => {
                let receipt = outcome.receipt;
                crate::atoms::attest::attest(
                    &receipt_dir.join("harmonia"),
                    &receipt,
                    &[], outcome.movement.changed())?;
                typed_receipts.push(receipt);
                let changed = outcome.movement.changed();
                (
                    outcome.movement.backed_up,
                    outcome.movement.bytes || outcome.movement.mode,
                    changed,
                )
            }
            Err(signal) => {
                let receipt = attest_place_file_failure(receipt_dir, &signal)?;
                typed_receipts.push(receipt);
                let outcome = partial_convergence_outcome(
                    request.files.len(),
                    written,
                    backed_up,
                    &missing,
                    &entries,
                    &signal,
                );
                write_convergence_projection_after_attest(
                    receipt_dir,
                    request,
                    &outcome,
                    apply,
                    config_state,
                    &typed_receipts,
                )?;
                return Err(signal);
            }
        };
        if backed_up_to.is_some() {
            backed_up += 1;
        }
        if wrote_content {
            written += 1;
        }

        let target_exists_after = target.exists();
        let content_equal_after = if target_exists_after {
            same_file_bytes(&source, &target)?
        } else {
            false
        };
        let mode_equal_after = if target_exists_after {
            preserve_target_mode || target_mode(&target)? == final_mode
        } else {
            false
        };
        let (observed_uid_after, observed_gid_after) = observed_ownership(&target)?;
        let ownership_equal_after = desired_uid
            .map(|uid| observed_uid_after == Some(uid))
            .unwrap_or(true)
            && desired_gid
                .map(|gid| observed_gid_after == Some(gid))
                .unwrap_or(true);
        if apply
            && (!target_exists_after
                || !content_equal_after
                || !mode_equal_after
                || !ownership_equal_after)
        {
            let signal = format!(
                "files-converge-post-write-readback-failed {}",
                target.display()
            );
            let mut failure_entries = entries.clone();
            failure_entries.push(FileConvergenceEntry {
                relative_path: relative_path.clone(),
                source: source.clone(),
                target: target.clone(),
                source_exists,
                target_exists_before,
                content_equal_before,
                mode_equal_before,
                target_exists_after,
                content_equal_after,
                mode_equal_after,
                changed: truthful_changed,
                backed_up_to: backed_up_to.clone(),
                final_mode,
                ownership_source: ownership_source.to_string(),
                observed_uid_before,
                observed_gid_before,
                observed_uid_after,
                observed_gid_after,
                ownership_changed,
                observed_uid: observed_uid_after,
                observed_gid: observed_gid_after,
                diff: file_diff.text.clone(),
                diff_omitted: file_diff.omitted.clone(),
            });
            let outcome = partial_convergence_outcome(
                request.files.len(),
                written,
                backed_up,
                &missing,
                &failure_entries,
                &signal,
            );
            write_convergence_projection_after_attest(
                receipt_dir,
                request,
                &outcome,
                apply,
                config_state,
                &typed_receipts,
            )?;
            return Err(signal);
        }

        entries.push(FileConvergenceEntry {
            relative_path,
            source,
            target,
            source_exists,
            target_exists_before,
            content_equal_before,
            mode_equal_before,
            target_exists_after,
            content_equal_after,
            mode_equal_after,
            changed: entry_changed,
            backed_up_to,
            final_mode,
            ownership_source: ownership_source.to_string(),
            observed_uid_before,
            observed_gid_before,
            observed_uid_after,
            observed_gid_after,
            ownership_changed,
            observed_uid: observed_uid_after,
            observed_gid: observed_gid_after,
            diff: file_diff.text,
            diff_omitted: file_diff.omitted,
        });
    }

    let ok = missing.is_empty();
    let changed = entries.iter().any(|entry| entry.changed);
    let ownership_changed = entries.iter().any(|entry| entry.ownership_changed);
    let outcome = FileConvergenceOutcome {
        ok,
        changed,
        ownership_changed,
        config_state,
        checked: request.files.len(),
        written,
        backed_up,
        missing,
        entries,
        message: if ok {
            format!(
                "{} files {} from {} to {}",
                request.files.len(),
                if apply { "converged" } else { "planned" },
                request.source_root.display(),
                request.target_root.display()
            )
        } else {
            "files convergence incomplete".to_string()
        },
    };
    write_convergence_projection_after_attest(
        receipt_dir,
        request,
        &outcome,
        apply,
        config_state,
        &typed_receipts,
    )?;
    Ok(outcome)
}

/// A verified preimage kept by the receipt backup. The fields describe the
/// bytes and mode observed by the placing Tool before its atomic swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BinaryPreimage {
    pub path: PathBuf,
    pub sha256: String,
    pub mode: u32,
}

const ENGINE_BINARY_MODE: u32 = 0o755;
const STREAM_BUFFER_BYTES: usize = 64 * 1024;
static ENGINE_BINARY_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct EngineBinaryObservation {
    staged_sha256: String,
    staged_identity: (u64, u64),
    staged_len: u64,
    installed_sha256: Option<String>,
    installed_identity: Option<(u64, u64)>,
    installed: PlaceFileObservation,
}

impl FileEnvelopeObservation for EngineBinaryObservation {
    fn envelope_value(&self) -> serde_json::Value {
        json!({
            "staged_sha256": self.staged_sha256,
            "staged_dev_ino": self.staged_identity,
            "staged_len": self.staged_len,
            "installed_sha256": self.installed_sha256,
            "installed_dev_ino": self.installed_identity,
            "installed": observation_projection(&self.installed),
        })
    }
}

/// Stream-verify and atomically promote a staged engine binary.
///
/// `rollback` is filled from the exact pre-swap Tool observation after its
/// receipt backup has been verified and made durable. The promotion identity
/// is recorded immediately after the successful rename/exchange, before any
/// later readback or directory-sync can fail.
pub(crate) fn place_engine_binary(
    staged: &Path,
    installed: &Path,
    backup: &Path,
    expected_sha: &str,
    invocation: Option<&atoms::r#do::InvocationKey>,
    promoted_identity: &mut Option<(u64, u64)>,
    rollback: &mut Option<BinaryPreimage>,
) -> Result<PlaceFileOutcome, String> {
    *promoted_identity = None;
    *rollback = None;
    let expected_sha = expected_sha.to_ascii_lowercase();
    if expected_sha.len() != 64 || !expected_sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("engine-binary-expected-sha256-invalid".into());
    }
    validate_engine_binary_paths(staged, installed, backup)?;
    match crate::atoms::files::classify_target(installed) {
        TargetClass::Software => {}
        TargetClass::Config => return Err("engine-binary-configuration-target-refused".into()),
        TargetClass::Refused(reason) => return Err(reason),
    }
    crate::atoms::files::reject_ssh_path(installed)?;

    let (before, run) = file_envelope(
        "place-engine-binary",
        installed,
        invocation,
        || observe_engine_binary(staged, installed, &expected_sha),
        |observation| {
            if observation.installed.current() {
                crate::atoms::comparison::DiffDecision::Empty
            } else {
                crate::atoms::comparison::DiffDecision::Different
            }
        },
        |authorization, observation| {
            let Some(invocation) = invocation else {
                return Ok(PlaceFileMovement::default());
            };
            promote_engine_binary(
                &authorization,
                invocation,
                staged,
                installed,
                backup,
                &expected_sha,
                observation,
                promoted_identity,
                rollback,
            )
        },
    )?;

    let decision = run.decision();
    let after = run.observation().clone();
    let after_observation = after.installed.clone();
    let movement = match run {
        crate::atoms::comparison::ComparisonRun::Current { .. } => PlaceFileMovement::default(),
        crate::atoms::comparison::ComparisonRun::Moved { movement, .. } => movement,
    };
    let drift = if after_observation.current() {
        Drift::Current
    } else {
        Drift::File {
            expected_sha256: expected_sha.clone(),
            actual_sha256: after.installed_sha256.clone(),
        }
    };
    let receipt = Receipt {
        atom: "place-file".into(),
        ok: true,
        drift,
        message: format!(
            "path={}; diff_decision={decision:?}; desired_bytes_sha256={expected_sha}; desired_bytes_len={}; desired_mode={ENGINE_BINARY_MODE:#o}; desired_uid=preserve; desired_gid=preserve; movement_bytes={}; movement_mode={}; movement_owner={}; movement_created={}; backed_up={}",
            installed.display(),
            after.staged_len,
            movement.bytes,
            movement.mode,
            movement.owner,
            movement.created,
            movement.backed_up.as_ref().map(|path| path.display().to_string()).unwrap_or_default(),
        ),
    };
    Ok(PlaceFileOutcome {
        before_observation: before.installed,
        diff_decision: decision,
        observation: after_observation,
        movement,
        receipt,
    })
}

fn observe_engine_binary(
    staged: &Path,
    installed: &Path,
    expected_sha: &str,
) -> Result<EngineBinaryObservation, String> {
    let (staged_metadata, staged_sha256) = stream_regular_path(staged)
        .map_err(|error| format!("engine-binary-stage-observation-failed {}: {error}", staged.display()))?;
    if staged_sha256 != expected_sha {
        return Err(format!("engine-binary-stage-digest-mismatch expected={expected_sha} actual={staged_sha256}"));
    }
    let installed_image = stream_regular_path_optional(installed)
        .map_err(|error| format!("engine-binary-install-observation-failed {}: {error}", installed.display()))?;
    let (installed_metadata, installed_sha256) = match installed_image {
        Some((metadata, sha256)) => (Some(metadata), Some(sha256)),
        None => (None, None),
    };
    let regular = installed_metadata.is_some();
    let mode = installed_metadata.as_ref().map(|metadata| metadata.mode() & 0o7777);
    let uid = installed_metadata.as_ref().map(MetadataExt::uid);
    let gid = installed_metadata.as_ref().map(MetadataExt::gid);
    let installed = PlaceFileObservation {
        existed: regular,
        regular,
        bytes_equal: installed_sha256.as_deref() == Some(expected_sha),
        mode,
        mode_equal: regular && mode == Some(ENGINE_BINARY_MODE),
        uid,
        gid,
        // The existing Tool's binary placement preserves uid/gid, and an
        // absent target follows projectio's effective uid/gid creation rule.
        owner_equal: regular,
        group_equal: regular,
    };
    Ok(EngineBinaryObservation {
        staged_sha256,
        staged_identity: file_identity(&staged_metadata),
        staged_len: staged_metadata.len(),
        installed_sha256,
        installed_identity: installed_metadata.as_ref().map(file_identity),
        installed,
    })
}

fn promote_engine_binary(
    authorization: &crate::atoms::comparison::ActionAuthorization,
    invocation: &atoms::r#do::InvocationKey,
    staged: &Path,
    installed: &Path,
    backup: &Path,
    expected_sha: &str,
    observation: &EngineBinaryObservation,
    promoted_identity: &mut Option<(u64, u64)>,
    rollback: &mut Option<BinaryPreimage>,
) -> Result<PlaceFileMovement, String> {
    let prior_metadata = match fs::symlink_metadata(installed) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            if Some(file_identity(&metadata)) != observation.installed_identity {
                return Err("engine-binary-install-changed-before-promotion".into());
            }
            Some(metadata)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !observation.installed.existed => None,
        Ok(_) => return Err("engine-binary-install-collision".into()),
        Err(error) => return Err(format!("engine-binary-install-recheck-failed: {error}")),
    };

    if let Some(metadata) = prior_metadata.as_ref() {
        let sha256 = observation.installed_sha256.as_deref()
            .ok_or("engine-binary-prior-digest-missing")?;
        let mode = metadata.mode() & 0o7777;
        ensure_binary_backup(authorization, installed, backup, metadata, sha256)?;
        // This is the exact Tool observation, now grounded in a verified,
        // durable backup. It is set before any install-name mutation.
        *rollback = Some(BinaryPreimage {
            path: backup.to_path_buf(),
            sha256: sha256.to_string(),
            mode,
        });
    } else {
        *rollback = None;
    }

    let install_parent = installed.parent().ok_or("engine-binary-install-parent-missing")?;
    ensure_directory_chain(install_parent, false)?;
    let (candidate_path, mut candidate) = create_sibling_file(installed, "engine-promote")?;
    let candidate_metadata = candidate.metadata().map_err(|error| format!("engine-binary-candidate-stat-failed: {error}"))?;
    let candidate_identity = file_identity(&candidate_metadata);
    let prior_uid = prior_metadata.as_ref().map(MetadataExt::uid).unwrap_or_else(crate::atoms::os::effective_uid);
    let prior_gid = prior_metadata.as_ref().map(MetadataExt::gid).unwrap_or_else(crate::atoms::os::effective_gid);
    let candidate_result = (|| -> Result<(), String> {
        let (mut source, source_metadata) = open_regular(staged)
            .map_err(|error| format!("engine-binary-stage-open-failed: {error}"))?;
        if file_identity(&source_metadata) != observation.staged_identity {
            return Err("engine-binary-stage-changed-before-copy".into());
        }
        let copied_sha = copy_stream_sha256(&mut source, &mut candidate, staged)?;
        if copied_sha != expected_sha {
            return Err("engine-binary-stage-changed-during-copy".into());
        }
        set_fd_owner_mode(&candidate, prior_uid, prior_gid, ENGINE_BINARY_MODE)?;
        candidate.sync_all().map_err(|error| format!("engine-binary-candidate-sync-failed: {error}"))?;
        let candidate_after = candidate.metadata().map_err(|error| format!("engine-binary-candidate-readback-failed: {error}"))?;
        if file_identity(&candidate_after) != candidate_identity
            || candidate_after.mode() & 0o7777 != ENGINE_BINARY_MODE
            || candidate_after.uid() != prior_uid
            || candidate_after.gid() != prior_gid
        {
            return Err("engine-binary-candidate-metadata-mismatch".into());
        }
        ensure_expected_install_identity(installed, observation.installed_identity)?;
        let latest_stage = fs::symlink_metadata(staged)
            .map_err(|error| format!("engine-binary-stage-recheck-failed: {error}"))?;
        if file_identity(&latest_stage) != observation.staged_identity {
            return Err("engine-binary-stage-name-changed-before-promotion".into());
        }
        ensure_engine_preimage_matches(installed, observation)?;

        match observation.installed_identity {
            Some(prior_identity) => rename_exchange(&candidate_path, installed)
                .map_err(|error| format!("engine-binary-promotion-exchange-failed: {error}"))
                .and_then(|()| {
                    // This assignment intentionally precedes all post-rename I/O.
                    *promoted_identity = Some(candidate_identity);
                    crate::atoms::touch::record_lane(installed, "known-good");
                    let exchanged = fs::symlink_metadata(&candidate_path)
                        .map_err(|error| format!("engine-binary-exchanged-prior-stat-failed: {error}"))?;
                    if !exchanged.is_file() || file_identity(&exchanged) != prior_identity {
                        return match rename_exchange(&candidate_path, installed) {
                            Ok(()) => {
                                *promoted_identity = None;
                                Err("engine-binary-install-changed-at-promotion".into())
                            }
                            Err(error) => Err(format!("engine-binary-install-changed-at-promotion; exchange-back-failed: {error}")),
                        };
                    }
                    fs::remove_file(&candidate_path)
                        .map_err(|error| format!("engine-binary-prior-sibling-remove-failed: {error}"))
                }),
            None => rename_noreplace(&candidate_path, installed)
                .map_err(|error| format!("engine-binary-promotion-rename-failed: {error}"))
                .map(|()| {
                    // Keep this adjacent to the successful rename: a later
                    // sync/readback failure must still permit guarded rollback.
                    *promoted_identity = Some(candidate_identity);
                    crate::atoms::touch::record_lane(installed, "known-good");
                }),
        }?;
        sync_directory(install_parent).map_err(|error| format!("engine-binary-install-parent-sync-failed: {error}"))?;
        let (after_metadata, after_sha) = stream_regular_path(installed)
            .map_err(|error| format!("engine-binary-install-readback-failed: {error}"))?;
        if after_sha != expected_sha
            || after_metadata.mode() & 0o7777 != ENGINE_BINARY_MODE
            || after_metadata.uid() != prior_uid
            || after_metadata.gid() != prior_gid
            || Some(file_identity(&after_metadata)) != *promoted_identity
        {
            return Err("engine-binary-install-readback-mismatch".into());
        }
        let _ = invocation;
        Ok(())
    })();
    if let Err(error) = candidate_result {
        let cleanup = remove_owned_sibling(&candidate_path, candidate_identity);
        return Err(match cleanup {
            Ok(()) => error,
            Err(cleanup) => format!("{error}; engine-binary-candidate-cleanup-failed: {cleanup}"),
        });
    }
    let _ = candidate;
    Ok(PlaceFileMovement {
        bytes: !observation.installed.bytes_equal,
        mode: !observation.installed.mode_equal,
        owner: false,
        created: !observation.installed.existed,
        backed_up: prior_metadata.map(|_| backup.to_path_buf()),
    })
}

fn ensure_binary_backup(
    authorization: &crate::atoms::comparison::ActionAuthorization,
    installed: &Path,
    backup: &Path,
    prior_metadata: &fs::Metadata,
    prior_sha256: &str,
) -> Result<(), String> {
    let parent = backup.parent().ok_or("engine-binary-backup-parent-missing")?;
    crate::atoms::r#do::projectio::act_make_dir(authorization, parent)
        .map_err(|error| format!("engine-binary-backup-parent-create-failed: {error}"))?;
    ensure_directory_chain(parent, false)?;
    let prior_identity = file_identity(prior_metadata);
    match fs::symlink_metadata(backup) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() || file_identity(&metadata) != prior_identity {
                return Err("engine-binary-backup-name-collision".into());
            }
            verify_backup(backup, prior_sha256, prior_metadata.mode() & 0o7777, prior_metadata.uid(), prior_metadata.gid())?;
            sync_directory(parent).map_err(|error| format!("engine-binary-backup-parent-sync-failed: {error}"))?;
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("engine-binary-backup-observation-failed: {error}")),
    }

    match fs::hard_link(installed, backup) {
        Ok(()) => {
            let result = verify_backup(backup, prior_sha256, prior_metadata.mode() & 0o7777, prior_metadata.uid(), prior_metadata.gid())
                .and_then(|()| ensure_expected_install_identity(installed, Some(prior_identity)))
                .and_then(|()| sync_directory(parent).map_err(|error| format!("engine-binary-backup-parent-sync-failed: {error}")));
            result.map_err(|error| backup_failure(error, parent, &[(backup, prior_identity)]))
        }
        Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
            copy_backup_across_devices(installed, backup, prior_metadata, prior_sha256)
        }
        Err(error) => Err(format!("engine-binary-backup-link-failed: {error}")),
    }
}

fn copy_backup_across_devices(
    installed: &Path,
    backup: &Path,
    prior_metadata: &fs::Metadata,
    prior_sha256: &str,
) -> Result<(), String> {
    let parent = backup.parent().ok_or("engine-binary-backup-parent-missing")?;
    let (temp_path, mut temp) = create_sibling_file(backup, "engine-backup")?;
    let temp_identity = file_identity(&temp.metadata().map_err(|error| format!("engine-binary-backup-temp-stat-failed: {error}"))?);
    let result = (|| -> Result<(), String> {
        let (mut source, source_metadata) = open_regular(installed)
            .map_err(|error| format!("engine-binary-backup-source-open-failed: {error}"))?;
        if file_identity(&source_metadata) != file_identity(prior_metadata) {
            return Err("engine-binary-backup-source-changed".into());
        }
        if copy_stream_sha256(&mut source, &mut temp, installed)? != prior_sha256 {
            return Err("engine-binary-backup-copy-digest-mismatch".into());
        }
        set_fd_owner_mode(&temp, prior_metadata.uid(), prior_metadata.gid(), prior_metadata.mode() & 0o7777)?;
        temp.sync_all().map_err(|error| format!("engine-binary-backup-temp-sync-failed: {error}"))?;
        if file_identity(&fs::symlink_metadata(installed).map_err(|error| error.to_string())?) != file_identity(prior_metadata) {
            return Err("engine-binary-backup-source-changed-during-copy".into());
        }
        fs::hard_link(&temp_path, backup)
            .map_err(|error| format!("engine-binary-backup-publish-failed: {error}"))?;
        fs::remove_file(&temp_path).map_err(|error| format!("engine-binary-backup-temp-unlink-failed: {error}"))?;
        verify_backup(backup, prior_sha256, prior_metadata.mode() & 0o7777, prior_metadata.uid(), prior_metadata.gid())?;
        sync_directory(parent)
            .map_err(|error| format!("engine-binary-backup-parent-sync-failed: {error}"))
    })();
    result.map_err(|error| backup_failure(error, parent, &[(backup, temp_identity), (&temp_path, temp_identity)]))
}

fn backup_failure(mut error: String, parent: &Path, names: &[(&Path, (u64, u64))]) -> String {
    // A copied backup is published by linking the temporary inode. Clean up
    // only that inode, leave any colliding file alone, and report unsynced cleanup.
    for &(path, identity) in names {
        if let Err(cleanup) = remove_owned_sibling(path, identity) {
            error.push_str(&format!("; engine-binary-backup-cleanup-failed {}: {cleanup}", path.display()));
        }
    }
    if let Err(sync) = sync_directory(parent) {
        error.push_str(&format!("; engine-binary-backup-cleanup-sync-failed: {sync}"));
    }
    error
}

/// Restore the recorded preimage only while the installed leaf is still the
/// inode this promotion created. The backup name is retained on success.
pub(crate) fn restore_engine_binary(
    authorization: &crate::atoms::comparison::ActionAuthorization,
    invocation: atoms::r#do::InvocationKey,
    installed: &Path,
    promoted_identity: (u64, u64),
    preimage: Option<&BinaryPreimage>,
) -> Result<(), String> {
    validate_existing_engine_path(installed)?;
    match crate::atoms::files::classify_target(installed) {
        TargetClass::Software => {}
        TargetClass::Config => return Err("engine-binary-configuration-target-refused".into()),
        TargetClass::Refused(reason) => return Err(reason),
    }
    crate::atoms::files::reject_ssh_path(installed)?;
    let current = fs::symlink_metadata(installed)
        .map_err(|error| format!("engine-binary-rollback-installed-observation-failed: {error}"))?;
    if !current.is_file() || current.file_type().is_symlink() || file_identity(&current) != promoted_identity {
        return Err("engine-binary-rollback-foreign-image-refused".into());
    }
    let parent = installed.parent().ok_or("engine-binary-rollback-parent-missing")?;
    if let Some(preimage) = preimage {
        if preimage.sha256.len() != 64 || !preimage.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("engine-binary-rollback-preimage-sha256-invalid".into());
        }
        validate_existing_engine_path(&preimage.path)?;
        if preimage.path == installed {
            return Err("engine-binary-rollback-backup-alias-refused".into());
        }
        let (backup_metadata, backup_sha) = stream_regular_path(&preimage.path)
            .map_err(|error| format!("engine-binary-rollback-backup-observation-failed: {error}"))?;
        if backup_sha != preimage.sha256.to_ascii_lowercase()
            || backup_metadata.mode() & 0o7777 != preimage.mode & 0o7777
        {
            return Err("engine-binary-rollback-backup-mismatch".into());
        }
        let candidate_path = unused_sibling_path(installed, "engine-rollback")?;
        let mut candidate_identity = None;
        let mut linked = false;
        let result = (|| -> Result<(), String> {
            match fs::hard_link(&preimage.path, &candidate_path) {
                Ok(()) => {
                    let candidate_metadata = fs::symlink_metadata(&candidate_path)
                        .map_err(|error| format!("engine-binary-rollback-candidate-stat-failed: {error}"))?;
                    if file_identity(&candidate_metadata) != file_identity(&backup_metadata) {
                        return Err("engine-binary-rollback-backup-name-changed".into());
                    }
                    candidate_identity = Some(file_identity(&candidate_metadata));
                    linked = true;
                }
                Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
                    let mut candidate = create_new_sibling_at(&candidate_path)?;
                    let candidate_metadata = candidate.metadata().map_err(|error| error.to_string())?;
                    candidate_identity = Some(file_identity(&candidate_metadata));
                    copy_regular_to_existing_candidate(&preimage.path, &mut candidate, &backup_metadata, &preimage.sha256)?;
                }
                Err(error) => return Err(format!("engine-binary-rollback-link-failed: {error}")),
            }
            let candidate_metadata = fs::symlink_metadata(&candidate_path)
                .map_err(|error| format!("engine-binary-rollback-candidate-stat-failed: {error}"))?;
            if !candidate_metadata.is_file() || candidate_metadata.mode() & 0o7777 != preimage.mode & 0o7777 {
                return Err("engine-binary-rollback-candidate-metadata-mismatch".into());
            }
            if file_identity(&fs::symlink_metadata(installed).map_err(|error| error.to_string())?) != promoted_identity {
                return Err("engine-binary-rollback-foreign-image-refused".into());
            }
            rename_exchange(&candidate_path, installed)
                .map_err(|error| format!("engine-binary-rollback-exchange-failed: {error}"))?;
            let displaced = fs::symlink_metadata(&candidate_path)
                .map_err(|error| format!("engine-binary-rollback-displaced-stat-failed: {error}"))?;
            if !displaced.is_file() || file_identity(&displaced) != promoted_identity {
                return match rename_exchange(&candidate_path, installed) {
                    Ok(()) => Err("engine-binary-rollback-foreign-image-refused".into()),
                    Err(error) => Err(format!("engine-binary-rollback-foreign-image-refused; exchange-back-failed: {error}")),
                };
            }
            crate::atoms::touch::record_lane(installed, "known-good");
            fs::remove_file(&candidate_path)
                .map_err(|error| format!("engine-binary-rollback-displaced-remove-failed: {error}"))?;
            sync_directory(parent).map_err(|error| format!("engine-binary-rollback-parent-sync-failed: {error}"))?;
            let (restored_metadata, restored_sha) = stream_regular_path(installed)
                .map_err(|error| format!("engine-binary-rollback-readback-failed: {error}"))?;
            if restored_sha != preimage.sha256.to_ascii_lowercase()
                || restored_metadata.mode() & 0o7777 != preimage.mode & 0o7777
                || (linked
                    && file_identity(&backup_metadata) != file_identity(&restored_metadata))
            {
                return Err("engine-binary-rollback-readback-mismatch".into());
            }
            let _ = (authorization, invocation);
            Ok(())
        })();
        if let Some(identity) = candidate_identity {
            if result.is_err() { let _ = remove_owned_sibling(&candidate_path, identity); }
        }
        result
    } else {
        if file_identity(&fs::symlink_metadata(installed).map_err(|error| error.to_string())?) != promoted_identity {
            return Err("engine-binary-rollback-foreign-image-refused".into());
        }
        crate::atoms::r#do::projectio::act_remove(authorization, installed, false)
            .map_err(|error| format!("engine-binary-rollback-remove-failed: {error}"))?;
        crate::atoms::touch::record_lane(installed, "known-good");
        sync_directory(parent).map_err(|error| format!("engine-binary-rollback-parent-sync-failed: {error}"))?;
        let _ = invocation;
        Ok(())
    }
}

fn copy_regular_to_existing_candidate(
    source: &Path,
    target: &mut fs::File,
    source_metadata: &fs::Metadata,
    expected_sha256: &str,
) -> Result<(), String> {
    let (mut input, opened_metadata) = open_regular(source)
        .map_err(|error| format!("engine-binary-copy-source-open-failed: {error}"))?;
    if file_identity(&opened_metadata) != file_identity(source_metadata) {
        return Err("engine-binary-copy-source-changed".into());
    }
    if copy_stream_sha256(&mut input, target, source)? != expected_sha256.to_ascii_lowercase() {
        return Err("engine-binary-copy-digest-mismatch".into());
    }
    set_fd_owner_mode(target, source_metadata.uid(), source_metadata.gid(), source_metadata.mode() & 0o7777)?;
    target.sync_all().map_err(|error| format!("engine-binary-copy-sync-failed: {error}"))
}

fn validate_engine_binary_paths(staged: &Path, installed: &Path, backup: &Path) -> Result<(), String> {
    validate_existing_engine_path(staged)?;
    validate_existing_engine_path(installed)?;
    validate_clean_engine_path(backup)?;
    if staged == installed || backup == installed || backup == staged {
        return Err("engine-binary-path-alias-refused".into());
    }
    ensure_directory_chain(staged.parent().ok_or("engine-binary-stage-parent-missing")?, false)?;
    ensure_directory_chain(installed.parent().ok_or("engine-binary-install-parent-missing")?, false)?;
    ensure_directory_chain(backup.parent().ok_or("engine-binary-backup-parent-missing")?, true)
}

fn validate_existing_engine_path(path: &Path) -> Result<(), String> {
    validate_clean_engine_path(path)?;
    ensure_directory_chain(path.parent().ok_or("engine-binary-path-parent-missing")?, false)
}

fn validate_clean_engine_path(path: &Path) -> Result<(), String> {
    let raw = path.to_str().ok_or("engine-binary-path-not-utf8")?;
    if !path.is_absolute()
        || raw == "/"
        || !raw.starts_with('/')
        || raw.split('/').skip(1).any(|part| part.is_empty() || part == "." || part == "..")
        || path.components().any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
        || path.file_name().is_none()
    {
        return Err("engine-binary-path-must-be-clean-absolute-path".into());
    }
    Ok(())
}

fn ensure_directory_chain(parent: &Path, allow_missing: bool) -> Result<(), String> {
    let mut prefix = PathBuf::from("/");
    for component in parent.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => prefix.push(name),
            _ => return Err("engine-binary-parent-path-invalid".into()),
        }
        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => return Err(format!("engine-binary-parent-not-directory {}", prefix.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && allow_missing => return Ok(()),
            Err(error) => return Err(format!("engine-binary-parent-observation-failed {}: {error}", prefix.display())),
        }
    }
    Ok(())
}

fn stream_regular_path(path: &Path) -> Result<(fs::Metadata, String), String> {
    stream_regular_path_optional(path)?.ok_or_else(|| format!("regular-file-absent {}", path.display()))
}

fn stream_regular_path_optional(path: &Path) -> Result<Option<(fs::Metadata, String)>, String> {
    let path_metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if !path_metadata.is_file() || path_metadata.file_type().is_symlink() {
        return Err("not-a-regular-file".into());
    }
    let (file, opened_metadata) = open_regular(path)
        .map_err(|error| format!("regular-file-open-failed {}: {error}", path.display()))?;
    if file_identity(&path_metadata) != file_identity(&opened_metadata) {
        return Err("file-name-changed-during-open".into());
    }
    let sha256 = stream_file_sha256(file, path, &opened_metadata)?;
    let final_metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if file_identity(&final_metadata) != file_identity(&opened_metadata) {
        return Err("file-name-changed-during-read".into());
    }
    Ok(Some((final_metadata, sha256)))
}

fn open_regular(path: &Path) -> std::io::Result<(fs::File, fs::Metadata)> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() || before.file_type().is_symlink() {
        return Err(std::io::Error::other("not-a-regular-file"));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || file_identity(&opened) != file_identity(&before) {
        return Err(std::io::Error::other("file-name-changed-during-open"));
    }
    Ok((file, opened))
}

fn stream_file_sha256(mut file: fs::File, path: &Path, before: &fs::Metadata) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; STREAM_BUFFER_BYTES];
    loop {
        let count = file.read(&mut buffer).map_err(|error| format!("stream-read-failed {}: {error}", path.display()))?;
        if count == 0 { break; }
        hasher.update(&buffer[..count]);
    }
    let after = file.metadata().map_err(|error| format!("stream-stat-failed {}: {error}", path.display()))?;
    if !same_file_snapshot(before, &after) {
        return Err(format!("stream-file-changed {}", path.display()));
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn copy_stream_sha256(source: &mut fs::File, target: &mut fs::File, path: &Path) -> Result<String, String> {
    let before = source.metadata().map_err(|error| format!("stream-copy-stat-failed {}: {error}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; STREAM_BUFFER_BYTES];
    loop {
        let count = source.read(&mut buffer).map_err(|error| format!("stream-copy-read-failed {}: {error}", path.display()))?;
        if count == 0 { break; }
        target.write_all(&buffer[..count]).map_err(|error| format!("stream-copy-write-failed: {error}"))?;
        hasher.update(&buffer[..count]);
    }
    let after = source.metadata().map_err(|error| format!("stream-copy-stat-failed {}: {error}", path.display()))?;
    if !same_file_snapshot(&before, &after) {
        return Err(format!("stream-copy-source-changed {}", path.display()));
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn same_file_snapshot(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    file_identity(left) == file_identity(right)
        && left.len() == right.len()
        && left.mode() == right.mode()
        && left.uid() == right.uid()
        && left.gid() == right.gid()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

fn file_identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn ensure_expected_install_identity(path: &Path, expected: Option<(u64, u64)>) -> Result<(), String> {
    match (expected, fs::symlink_metadata(path)) {
        (None, Err(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        (Some(identity), Ok(metadata)) if metadata.is_file() && !metadata.file_type().is_symlink() && file_identity(&metadata) == identity => Ok(()),
        _ => Err("engine-binary-install-changed-before-promotion".into()),
    }
}

fn ensure_engine_preimage_matches(path: &Path, observation: &EngineBinaryObservation) -> Result<(), String> {
    let current = stream_regular_path_optional(path)
        .map_err(|error| format!("engine-binary-final-preimage-observation-failed: {error}"))?;
    match current {
        None if observation.installed_identity.is_none() => Ok(()),
        Some((metadata, sha256))
            if Some(file_identity(&metadata)) == observation.installed_identity
                && observation.installed_sha256.as_deref() == Some(sha256.as_str())
                && Some(metadata.mode() & 0o7777) == observation.installed.mode
                && Some(metadata.uid()) == observation.installed.uid
                && Some(metadata.gid()) == observation.installed.gid => Ok(()),
        _ => Err("engine-binary-preimage-changed-before-swap".into()),
    }
}

fn verify_backup(path: &Path, expected_sha: &str, mode: u32, uid: u32, gid: u32) -> Result<(), String> {
    let (metadata, sha256) = stream_regular_path(path)
        .map_err(|error| format!("engine-binary-backup-readback-failed: {error}"))?;
    if sha256 != expected_sha || metadata.mode() & 0o7777 != mode & 0o7777 || metadata.uid() != uid || metadata.gid() != gid {
        return Err("engine-binary-backup-readback-mismatch".into());
    }
    Ok(())
}

fn create_sibling_file(target: &Path, purpose: &str) -> Result<(PathBuf, fs::File), String> {
    let parent = target.parent().ok_or("engine-binary-sibling-parent-missing")?;
    let name = target.file_name().ok_or("engine-binary-sibling-name-missing")?.to_string_lossy();
    for _ in 0..128 {
        let sequence = ENGINE_BINARY_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".{name}.{purpose}-{}-{sequence}", std::process::id()));
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("engine-binary-sibling-create-failed: {error}")),
        }
    }
    Err("engine-binary-sibling-name-exhausted".into())
}

fn unused_sibling_path(target: &Path, purpose: &str) -> Result<PathBuf, String> {
    let parent = target.parent().ok_or("engine-binary-sibling-parent-missing")?;
    let name = target.file_name().ok_or("engine-binary-sibling-name-missing")?.to_string_lossy();
    for _ in 0..128 {
        let sequence = ENGINE_BINARY_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".{name}.{purpose}-{}-{sequence}", std::process::id()));
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(path),
            Ok(_) => continue,
            Err(error) => return Err(format!("engine-binary-sibling-observation-failed: {error}")),
        }
    }
    Err("engine-binary-sibling-name-exhausted".into())
}

fn create_new_sibling_at(path: &Path) -> Result<fs::File, String> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("engine-binary-sibling-create-failed: {error}"))
}

fn set_fd_owner_mode(file: &fs::File, uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    fchown(file, (uid != !0).then_some(uid), (gid != !0).then_some(gid))
        .map_err(|error| format!("engine-binary-fchown-failed: {error}"))?;
    file.set_permissions(fs::Permissions::from_mode(mode & 0o7777))
        .map_err(|error| format!("engine-binary-fchmod-failed: {error}"))?;
    Ok(())
}

fn sync_directory(path: &Path) -> std::io::Result<()> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_dir() || before.file_type().is_symlink() {
        return Err(std::io::Error::other("not-a-directory"));
    }
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let opened = directory.metadata()?;
    if file_identity(&before) != file_identity(&opened) {
        return Err(std::io::Error::other("directory-name-changed"));
    }
    directory.sync_all()
}

fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    rename_at(from, to, libc::RENAME_NOREPLACE)
}

fn rename_exchange(left: &Path, right: &Path) -> std::io::Result<()> {
    rename_at(left, right, libc::RENAME_EXCHANGE)
}

fn rename_at(from: &Path, to: &Path, flags: libc::c_uint) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(from.as_os_str().as_bytes())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    #[cfg(target_os = "linux")]
    let result = unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), flags) };
    #[cfg(not(target_os = "linux"))]
    let result = { let _ = (from, to, flags); -1 };
    if result == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

fn remove_owned_sibling(path: &Path, expected: (u64, u64)) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() && file_identity(&metadata) == expected => {
            fs::remove_file(path).map_err(|error| error.to_string())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}
