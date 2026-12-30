//! Authorized backfill mutation orchestration.
pub(crate) use crate::atoms::ask::backfill_file::{
    resolve_ownership, BackfillFileMovement, BackfillFileObservation, BackfillFileOutcome,
    BackupPolicy, DeclaredOwnership, HotfixFileBackfillOutcome,
};

pub(crate) struct BackfillFileRequest<'a> {
    pub path: &'a Path,
    pub declared_bytes: &'a [u8],
    pub mode: Option<u32>,
    pub ownership: DeclaredOwnership,
    pub backup: BackupPolicy<'a>,
    pub invocation: Option<&'a atoms::r#do::InvocationKey>,
}
use crate::atoms::{self, Drift, Receipt};
use serde_json::json;
use std::path::Path;
trait BackfillEnvelopeObservation {
    fn envelope_value(&self) -> serde_json::Value;
}
impl BackfillEnvelopeObservation for BackfillFileObservation {
    fn envelope_value(&self) -> serde_json::Value {
        json!({"existed": self.existed, "backup_exists": self.backup_exists, "regular": self.regular,
            "bytes_equal": self.bytes_equal, "mode": self.mode, "mode_equal": self.mode_equal,
            "uid": self.uid, "gid": self.gid, "owner_equal": self.owner_equal, "group_equal": self.group_equal})
    }
}
trait BackfillEnvelopeMovement {
    fn envelope_value(&self) -> serde_json::Value;
}
impl BackfillEnvelopeMovement for BackfillFileMovement {
    fn envelope_value(&self) -> serde_json::Value { json!(self) }
}

// Adapt typed observations without replacing the envelope's real observe/act path.
fn backfill_envelope<O: Clone + BackfillEnvelopeObservation, M: BackfillEnvelopeMovement>(
    operation: &str, path: &Path, invocation: Option<&atoms::r#do::InvocationKey>,
    apply: bool, declaration: bool, planned: Option<M>,
    mut observe: impl FnMut() -> Result<O, String>,
    mut compare: impl FnMut(&O) -> crate::atoms::comparison::DiffDecision,
    act: impl FnOnce(crate::atoms::comparison::ActionAuthorization, &O) -> Result<M, String>,
) -> Result<crate::atoms::comparison::ComparisonRun<O, M>, String> {
    use crate::atoms::comparison::{self, ComparisonRun, DiffDecision};
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use std::cell::RefCell;
    let mut envelope = AtomEnvelope::for_active_press(operation, json!({"path": path}), apply);
    let observed = RefCell::new(None::<O>);
    let movement = RefCell::new(None::<M>);
    let observe_json = || { let value = observe()?; let json = value.envelope_value(); *observed.borrow_mut() = Some(value); Ok(json) };
    let compare_json = |_: &serde_json::Value| Ok(if compare(observed.borrow().as_ref().ok_or("backfill-observation-missing")?) == DiffDecision::Empty { CompareOutcome::Current } else { CompareOutcome::Different });
    let act_json = |authorization, _: &atoms::r#do::InvocationKey, _: &serde_json::Value, _: &serde_json::Value, _: Option<&serde_json::Value>| {
        let value = act(authorization, observed.borrow().as_ref().ok_or("backfill-observation-missing")?)?;
        let json = value.envelope_value(); *movement.borrow_mut() = Some(value); Ok(json)
    };
    let stamp = crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), operation, operation, "");
    let result = if declaration {
        let seat = crate::atoms::declaration::get("backfill-file")?.ok_or("unknown-declaration-backfill-file")?;
        seat.execute_envelope(&mut envelope, stamp, invocation, observe_json, compare_json,
            |_| Ok(serde_json::Value::Null), |_, _| Ok(None), act_json, |_, _, _| Ok(()))
    } else {
        envelope.set_stamp_template(stamp);
        comparison::execute_envelope(&mut envelope, invocation, observe_json, compare_json,
            |_| Ok(serde_json::Value::Null), |_, _| Ok(None), act_json, |_, _, _| Ok(()))
    };
    match result {
        Ok(CompareOutcome::Current) => Ok(ComparisonRun::Current { observation: observed.into_inner().ok_or("backfill-observation-missing")?, decision: DiffDecision::Empty }),
        Ok(CompareOutcome::Planned) => match planned {
            Some(movement) => Ok(ComparisonRun::Moved { observation: observed.into_inner().ok_or("backfill-observation-missing")?, decision: DiffDecision::Different, movement }),
            None => Err(format!("{operation}-act-did-not-converge")),
        },
        Ok(CompareOutcome::Different) => Ok(ComparisonRun::Moved { observation: observed.into_inner().ok_or("backfill-observation-missing")?, decision: DiffDecision::Different, movement: movement.into_inner().ok_or("backfill-movement-missing")? }),
        Ok(other) => Err(format!("{operation}-unexpected-outcome-{other:?}")),
        Err(_error) if envelope.movement.get("verification_error").and_then(serde_json::Value::as_str).is_some_and(|v| v.starts_with("envelope-act-did-not-converge:")) => Err(format!("{operation}-act-did-not-converge")),
        Err(error) => Err(error),
    }
}

pub(crate) fn execute(request: BackfillFileRequest<'_>) -> Result<BackfillFileOutcome, String> {
    crate::atoms::ask::backfill_file::validate_backfill_target(request.path)?;
    let backup_path = match request.backup {
        BackupPolicy::Observed(path) => Some(path),
        BackupPolicy::None => None,
    };
    let run = backfill_envelope(
        "backfill-file", request.path, request.invocation, request.invocation.is_some(), true, None,
        || {
            crate::atoms::ask::backfill_file::probe::file(
                request.path,
                request.declared_bytes,
                request.mode,
                request.ownership,
                backup_path,
            )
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
                return Ok(BackfillFileMovement::default());
            };
            mutation::place(
                authorization,
                &invocation,
                request.path,
                request.declared_bytes,
                request.mode,
                request.ownership,
                mutation::BackfillFileAction {
                    bytes: !observation.bytes_equal,
                    mode: !observation.mode_equal,
                    owner: !observation.owner_equal || !observation.group_equal,
                    created: !observation.existed,
                    backup_to: match request.backup {
                        BackupPolicy::Observed(path)
                            if observation.existed
                                && (!observation.bytes_equal
                                    || !observation.mode_equal
                                    || !observation.owner_equal
                                    || !observation.group_equal) =>
                        {
                            Some(path)
                        }
                        BackupPolicy::None | BackupPolicy::Observed(_) => None,
                    },
                    backup_exists: observation.backup_exists,
                    existing_target_needs_change: observation.existed
                        && (!observation.bytes_equal
                            || !observation.mode_equal
                            || !observation.owner_equal
                            || !observation.group_equal),
                },
            )
        },
    )?;
    let movement = match &run {
        crate::atoms::comparison::ComparisonRun::Current { .. } => BackfillFileMovement::default(),
        crate::atoms::comparison::ComparisonRun::Moved { movement, .. } => movement.clone(),
    };
    let observation = if movement.changed() {
        let post_action = crate::atoms::ask::backfill_file::probe::file(
            request.path,
            request.declared_bytes,
            request.mode,
            request.ownership,
            backup_path,
        )
        .map_err(|_| format!("backfill-file-readback-failed {}", request.path.display()))?;
        if !post_action.current() {
            return Err(format!(
                "backfill-file-readback-failed {}",
                request.path.display()
            ));
        }
        post_action
    } else {
        run.observation().clone()
    };
    let drift = if observation.current() {
        Drift::Current
    } else {
        Drift::File {
            expected_sha256: atoms::file_sha256(request.declared_bytes),
            actual_sha256: if observation.regular {
                crate::atoms::ask::file_if_present(request.path)?
                    .map(|observation| atoms::file_sha256(&observation.bytes))
            } else {
                None
            },
        }
    };
    let receipt = receipt::receipt(request.path, drift, &movement);
    let hotfix_receipt = receipt::hotfix_receipt(request.path, &movement);
    Ok(BackfillFileOutcome {
        movement,
        receipt,
        hotfix_receipt,
    })
}

// Hotfixes have stronger preimage and backup custody than generic backfills.
impl BackfillEnvelopeObservation for crate::atoms::ask::backfill_file::probe::HotfixPreimage {
    fn envelope_value(&self) -> serde_json::Value { self.file.envelope_value() }
}

pub(crate) const HOTFIX_BACKUP_ROOT: &str = "/var/lib/harmonia/hotfix-backups";

fn backup_directory(path: &Path) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::fs::MetadataExt;
    let open = atoms::ask::open_read_only_with_flags(path, libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let dir = match open {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("hotfix-backup-directory-refused {}: {error}", path.display())),
    };
    let metadata = dir.metadata().map_err(|error| error.to_string())?;
    if metadata.uid() != atoms::os::effective_uid()
        || (path.starts_with(HOTFIX_BACKUP_ROOT) && metadata.mode() & 0o077 != 0)
        || metadata.mode() & 0o022 != 0
    {
        return Err(format!("hotfix-backup-directory-not-private {}", path.display()));
    }
    Ok(Some(dir))
}

fn backup_directories(path: &Path) -> Result<Vec<&Path>, String> {
    let root = Path::new(HOTFIX_BACKUP_ROOT);
    let parent = path.parent().filter(|parent| parent.starts_with(root))
        .ok_or("hotfix-backup-outside-private-state")?;
    let state = root.parent().ok_or("hotfix-backup-state-parent-missing")?;
    if state.canonicalize().map_err(|error| format!("hotfix-backup-state-unavailable: {error}"))? != state {
        return Err("hotfix-backup-state-alias-refused".into());
    }
    Ok(parent.ancestors().take_while(|ancestor| ancestor.starts_with(state)).collect())
}

pub(crate) fn hotfix_backup_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::os::unix::fs::MetadataExt;
    for dir in backup_directories(path)?.into_iter().rev() {
        if backup_directory(dir)?.is_none() { return Ok(None); }
    }
    if let Some(metadata) = atoms::files::target_metadata(path)? {
        if metadata.uid() != atoms::os::effective_uid() || metadata.mode() & 0o077 != 0 {
            return Err(format!("hotfix-backup-file-not-private {}", path.display()));
        }
    }
    atoms::files::read_target_optional(path)
}

fn save_hotfix_backup(
    authorization: &atoms::comparison::ActionAuthorization, path: &Path, bytes: &[u8],
) -> Result<(), String> {
    use atoms::r#do::projectio;
    let mut parent: Option<std::fs::File> = None;
    for dir in backup_directories(path)?.into_iter().rev() {
        parent = Some(match backup_directory(dir)? {
            Some(opened) => opened,
            None => {
                let parent = parent.as_ref().ok_or("hotfix-backup-state-unavailable")?;
                let name = dir.file_name().ok_or("hotfix-backup-directory-name-missing")?;
                let opened = projectio::act_at_make_dir(authorization, parent, name, 0o700, Some(dir))
                    .map_err(|error| format!("hotfix-backup-directory-create-failed {}: {error}", dir.display()))?;
                parent.sync_all().map_err(|error| format!("hotfix-backup-directory-sync-failed: {error}"))?;
                opened
            }
        });
    }
    projectio::act_put(authorization, path, bytes, Some(0o600), None, None)
        .map_err(|error| format!("hotfix-backup-write-failed {}: {error}", path.display()))?;
    Ok(())
}

pub(crate) fn execute_hotfix(
    request: BackfillFileRequest<'_>,
    authorize_preimage: impl Fn(Option<&[u8]>) -> Result<(), String>,
) -> Result<BackfillFileOutcome, String> {
    use crate::atoms::ask::backfill_file::{probe, validate_target};
    use crate::atoms::comparison::DiffDecision;
    let invocation = request.invocation.ok_or("hotfix-ledger-invocation-missing")?;
    validate_target(request.path)?;
    let BackupPolicy::Observed(backup_path) = request.backup else {
        return Err("hotfix-private-backup-required".into());
    };
    let observe = || probe::hotfix_file(request.path, request.declared_bytes, request.mode, request.ownership);
    let run = backfill_envelope(
        "backfill-file", request.path, Some(invocation), true, true, None,
        observe,
        |before| if before.file.current() { DiffDecision::Empty } else { DiffDecision::Different },
        |authorization, before| {
            validate_target(request.path)?;
            authorize_preimage(before.bytes.as_deref())?;
            let existing = hotfix_backup_bytes(backup_path)?;
            let backed_up = match (&before.bytes, existing) {
                (Some(bytes), None) => {
                    save_hotfix_backup(&authorization, backup_path, bytes)?;
                    Some(backup_path.to_path_buf())
                }
                (Some(bytes), Some(saved)) if bytes == &saved => Some(backup_path.to_path_buf()),
                (None, None) => None,
                _ => return Err("hotfix-backup-preimage-mismatch".into()),
            };
            if observe()? != *before {
                return Err("hotfix-target-preimage-changed".into());
            }
            // Complete byte and metadata placement in one atomic write.
            atoms::r#do::write_file::file_write(&authorization, *invocation,
                request.path, request.declared_bytes, atoms::r#do::write_file::FileWriteOptions {
                    write_bytes: true, mode: request.mode, uid: request.ownership.uid,
                    gid: request.ownership.gid, backup_to: None,
                })?;
            Ok(BackfillFileMovement {
                bytes: !before.file.bytes_equal,
                mode: !before.file.mode_equal,
                owner: !before.file.owner_equal || !before.file.group_equal,
                created: !before.file.existed,
                backed_up,
            })
        },
    )?;
    let movement = match run {
        crate::atoms::comparison::ComparisonRun::Current { .. } => BackfillFileMovement::default(),
        crate::atoms::comparison::ComparisonRun::Moved { movement, .. } => movement,
    };
    Ok(BackfillFileOutcome {
        receipt: receipt::receipt(request.path, Drift::Current, &movement),
        hotfix_receipt: receipt::hotfix_receipt(request.path, &movement),
        movement,
    })
}

pub(crate) fn observe_predicate(
    predicate: Option<&serde_json::Value>,
    payload: Option<&serde_json::Value>,
) -> Result<(bool, serde_json::Value), String> {
    crate::atoms::ask::backfill_file::probe::predicate(predicate, payload)
}


mod mutation {
    use super::*;
    use crate::atoms::comparison::ActionAuthorization;

    pub(super) struct BackfillFileAction<'a> {
        pub bytes: bool,
        pub mode: bool,
        pub owner: bool,
        pub created: bool,
        pub backup_to: Option<&'a Path>,
        pub backup_exists: bool,
        pub existing_target_needs_change: bool,
    }

    pub(super) fn place(
        authorization: &ActionAuthorization,
        invocation: &atoms::r#do::InvocationKey,
        path: &Path,
        declared_bytes: &[u8],
        declared_mode: Option<u32>,
        ownership: DeclaredOwnership,
        action: BackfillFileAction<'_>,
    ) -> Result<BackfillFileMovement, String> {
        if action.existing_target_needs_change && action.backup_exists {
            let path = action.backup_to.expect("backup path for existing target");
            return Err(format!("backfill-file-backup-exists {}", path.display()));
        }
        let result = atoms::r#do::write_file::file_write(
            authorization,
            *invocation,
            path,
            declared_bytes,
            atoms::r#do::write_file::FileWriteOptions {
                write_bytes: action.bytes,
                mode: if action.bytes {
                    declared_mode
                } else {
                    action.mode.then_some(declared_mode).flatten()
                },
                uid: if action.bytes {
                    ownership.uid
                } else {
                    action.owner.then_some(ownership.uid).flatten()
                },
                gid: if action.bytes {
                    ownership.gid
                } else {
                    action.owner.then_some(ownership.gid).flatten()
                },
                backup_to: action.backup_to,
            },
        )?;
        Ok(BackfillFileMovement {
            bytes: action.bytes,
            mode: action.mode,
            owner: action.owner,
            created: action.created,
            backed_up: result.backed_up,
        })
    }
}

mod receipt {
    use super::*;

    pub(super) fn receipt(path: &Path, drift: Drift, movement: &BackfillFileMovement) -> Receipt {
        Receipt {
            atom: "backfill-file".into(),
            ok: true,
            drift,
            message: format!(
                "path={}; bytes={}; mode={}; owner={}; created={}; backed_up={}",
                path.display(),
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

    pub(super) fn hotfix_receipt(path: &Path, movement: &BackfillFileMovement) -> HotfixFileBackfillOutcome {
        HotfixFileBackfillOutcome {
            ok: true,
            changed: movement.changed(),
            target_path: path.to_path_buf(),
            movement: (if movement.changed() { "atomic-file-backfill" } else { "none" }).into(),
            backup_path: movement.backed_up.clone(),
        }
    }
}
