//! Typed lchown owner actuator.
use crate::atoms::r#do::InvocationKey;
use crate::atoms::{Drift, Receipt};
use crate::atoms::comparison::ActionAuthorization;
use serde_json::{json, Value};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
pub(crate) fn owner_fd_chown(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    fd: &std::fs::File,
    uid: libc::uid_t,
    gid: libc::gid_t,
    path: Option<&Path>,
) -> std::io::Result<()> {
    let _ = (authorization, invocation);
    crate::atoms::r#do::projectio::act_fd_owner(witness, fd, uid, gid, path)
}

#[allow(dead_code)]
pub(crate) fn scratch_chown(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path, uid: libc::uid_t, gid: libc::gid_t) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_scratch_chown(&authorization, path, uid, gid)
}
#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub path: PathBuf,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub no_follow: bool,
}
pub(crate) fn change(a: &ActionAuthorization, i: InvocationKey, p: &Plan) -> Result<(), String> {
    if p.uid.is_none() && p.gid.is_none() {
        return Err("change-owner-owner-missing".into());
    };
    if !p.no_follow {
        return Err("change-owner-no-follow-required".into());
    };
    let _c = CString::new(p.path.as_os_str().as_bytes())
        .map_err(|_| "change-owner-path-nul".to_string())?;
    let u = p.uid.map_or(!0, |v| v) as libc::uid_t;
    let g = p.gid.map_or(!0, |v| v) as libc::gid_t;
    crate::atoms::r#do::projectio::act_owner(a, &p.path, u, g)
        .map_err(|e| format!("change-owner-failed: {e}"))?;
    let _ = (a, i);
    Ok(())
}

/// Observe, compare, and conditionally change one target's ownership. The
/// InvocationKey is required at the mutation boundary; the typed atom closes
/// its own central receipt before returning a compatibility projection.
fn valid_metadata_preimage(preimage: &crate::atoms::ask::FsPreimage) -> Result<(), String> {
    if !preimage.present {
        return Err(format!(
            "files-metadata-target-absent {}",
            preimage.path.display()
        ));
    }
    match preimage.kind {
        Some(crate::atoms::ask::FsKind::File | crate::atoms::ask::FsKind::Directory) => Ok(()),
        Some(crate::atoms::ask::FsKind::Symlink) => Err(format!(
            "files-metadata-symlink-refused {}",
            preimage.path.display()
        )),
        _ => Err(format!(
            "files-metadata-target-kind-refused {}",
            preimage.path.display()
        )),
    }
}

fn metadata_state(observation: &crate::atoms::ask::change_owner::Observation) -> Value {
    let identity = observation
        .link_identity
        .map(|identity| json!({"device":identity.device,"inode":identity.inode}));
    json!({
        "path":observation.path,
        "exists":observation.preimage.present,
        "kind":format!("{:?}", observation.preimage.kind),
        "uid":observation.prior_uid,
        "gid":observation.prior_gid,
        "identity":identity,
    })
}

pub(crate) fn reconcile(
    plan: &Plan,
    apply: bool,
    invocation: Option<InvocationKey>,
    receipt_log: &Path,
) -> Result<Value, String> {
    let desired_uid = plan.uid;
    let desired_gid = plan.gid;
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use std::cell::{Cell, RefCell};
    let first = RefCell::new(None);
    let compared = Cell::new(None);
    let attempted = Cell::new(false);
    let mut envelope = AtomEnvelope::for_active_press("change-owner", json!({"path":plan.path}), apply);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", "change-owner", ""));
    let result = crate::atoms::comparison::execute_envelope(
        &mut envelope, invocation.as_ref(),
        || {
            let observation = crate::atoms::ask::change_owner::probe(&plan.path, desired_uid, desired_gid)?;
            if first.borrow().is_none() { *first.borrow_mut() = Some(observation.clone()); }
            valid_metadata_preimage(&observation.preimage)?;
            Ok(metadata_state(&observation))
        },
        |observed| {
            let first = first.borrow();
            let original = first.as_ref().ok_or("change-owner-observation-missing")?;
            if observed["identity"] != metadata_state(original)["identity"] { return Err("change-owner-identity-changed".into()); }
            let different = observed.get("uid") != Some(&json!(desired_uid)) || observed.get("gid") != Some(&json!(desired_gid));
            if compared.get().is_none() { compared.set(Some(different)); }
            Ok(if different { CompareOutcome::Different } else { CompareOutcome::Current })
        },
        |_| Ok(Value::Null),
        |observed, _| {
            let first = first.borrow();
            let first = first.as_ref().ok_or("change-owner-observation-missing")?;
            let path = CString::new(plan.path.as_os_str().as_bytes()).map_err(|_| "change-owner-path-nul")?;
            if unsafe { libc::llistxattr(path.as_ptr(), std::ptr::null_mut(), 0) } < 0 {
                return Err(format!("change-owner-preimage-xattrs-failed: {}", std::io::Error::last_os_error()));
            }
            Ok(Some(json!({"identity":observed["identity"], "uid":first.prior_uid, "gid":first.prior_gid, "mode":first.preimage.mode,
                "xattrs":first.preimage.xattrs.iter().map(|x| json!({"name":x.name,"value":x.value})).collect::<Vec<_>>()})))
        },
        |authorization, key, _, _, _| {
            attempted.set(true);
            change(&authorization, *key, plan)?;
            Ok(json!(true))
        },
        |authorization, _key, before| {
            let now = crate::atoms::ask::change_owner::probe(&plan.path, desired_uid, desired_gid)?;
            valid_metadata_preimage(&now.preimage)?;
            if metadata_state(&now)["identity"] != before["identity"] { return Err("change-owner-rollback-identity-changed".into()); }
            let uid = before["uid"].as_u64().ok_or("change-owner-rollback-uid-missing")? as u32;
            let gid = before["gid"].as_u64().ok_or("change-owner-rollback-gid-missing")? as u32;
            let mode = before["mode"].as_u64().ok_or("change-owner-rollback-mode-missing")? as u32;
            crate::atoms::r#do::projectio::act_owner(authorization, &plan.path, uid, gid).map_err(|e| format!("change-owner-rollback-failed: {e}"))?;
            crate::atoms::r#do::projectio::act_mode(authorization, &plan.path, mode).map_err(|e| format!("change-owner-rollback-mode-failed: {e}"))?;
            let first = first.borrow();
            let original = first.as_ref().ok_or("change-owner-observation-missing")?;
            let current = crate::atoms::ask::change_owner::probe(&plan.path, Some(uid), Some(gid))?;
            if metadata_state(&current)["identity"] != before["identity"] { return Err("change-owner-rollback-identity-changed".into()); }
            for attr in &current.preimage.xattrs {
                if !original.preimage.xattrs.iter().any(|old| old.name == attr.name) {
                    crate::atoms::r#do::projectio::act_xattr_remove(authorization, &plan.path, std::ffi::OsStr::from_bytes(&attr.name)).map_err(|e| format!("change-owner-rollback-xattr-remove-failed: {e}"))?;
                }
            }
            for attr in &original.preimage.xattrs {
                crate::atoms::r#do::projectio::act_xattr_set(authorization, &plan.path, std::ffi::OsStr::from_bytes(&attr.name), &attr.value).map_err(|e| format!("change-owner-rollback-xattr-set-failed: {e}"))?;
            }
            let restored = crate::atoms::ask::change_owner::probe(&plan.path, Some(uid), Some(gid))?;
            let xattrs_match = restored.preimage.xattrs.len() == original.preimage.xattrs.len()
                && original.preimage.xattrs.iter().all(|old| restored.preimage.xattrs.contains(old));
            if metadata_state(&restored)["identity"] != before["identity"] || restored.prior_uid != Some(uid) || restored.prior_gid != Some(gid) || restored.preimage.mode != Some(mode) || !xattrs_match { return Err("change-owner-rollback-readback-failed".into()); }
            Ok(())
        },
    );
    let observed_before = first.into_inner();
    let compared_different = compared.get();
    let movement_attempted = attempted.get();
    let run = match result {
        Ok(outcome) => {
            let observation = observed_before.clone().ok_or("change-owner-observation-missing")?;
            let decision = if compared_different == Some(true) { crate::atoms::comparison::DiffDecision::Different } else { crate::atoms::comparison::DiffDecision::Empty };
            if outcome == CompareOutcome::Current { Ok(crate::atoms::comparison::ComparisonRun::Current { observation, decision }) }
            else { Ok(crate::atoms::comparison::ComparisonRun::Moved { observation, decision, movement: movement_attempted }) }
        }
        Err(error) if error == "envelope-apply-requires-invocation-key" => Err("change-owner-invocation-key-missing".to_string()),
        Err(error) => Err(error),
    };
    let (observation, decision, attempted) = match run {
        Ok(crate::atoms::comparison::ComparisonRun::Current {
            observation,
            decision,
        }) => (observation, decision, false),
        Ok(crate::atoms::comparison::ComparisonRun::Moved {
            observation,
            decision,
            movement,
        }) => (observation, decision, movement),
        Err(error) => {
            let (after, readback_blocker) = if movement_attempted {
                match crate::atoms::ask::change_owner::probe(&plan.path, desired_uid, desired_gid) {
                    Ok(after) => {
                        let blocker = valid_metadata_preimage(&after.preimage).err();
                        (Some(after), blocker)
                    }
                    Err(error) => (None, Some(error)),
                }
            } else {
                (None, None)
            };
            let observed_state = observed_before.as_ref().map(metadata_state);
            let final_state = after.as_ref().map(metadata_state);
            let changed = match (observed_before.as_ref(), after.as_ref()) {
                (Some(before), Some(after)) => {
                    Some(before.prior_uid != after.prior_uid || before.prior_gid != after.prior_gid)
                }
                (_, _) if !movement_attempted => Some(false),
                _ => None,
            };
            let changed_value = changed.map_or(Value::Null, |changed| json!(changed));
            let diff_decision = match compared_different {
                Some(true) => "Different",
                Some(false) => "Empty",
                None => "blocked",
            };
            let movement = if movement_attempted {
                "attempted"
            } else {
                "none"
            };
            let proof = if compared_different.is_some() {
                "metadata-action-failed"
            } else {
                "metadata-observation-blocked"
            };
            let desired_state = json!({"uid":desired_uid,"gid":desired_gid});
            let evidence = json!({
                "observed_state":observed_state.clone(),
                "desired_state":desired_state.clone(),
                "diff_decision":diff_decision,
                "movement":movement,
                "changed":changed_value.clone(),
                "final_state":final_state.clone(),
                "blocker":error.clone(),
                "readback_blocker":readback_blocker.clone(),
            });
            let receipt = Receipt {
                atom: "change-owner".into(),
                ok: false,
                drift: Drift::Current,
                message: format!("path={} metadata-failure={evidence}", plan.path.display()),
            };
            crate::atoms::attest::attest(receipt_log, &receipt, &[], changed_value.as_bool().unwrap_or(false))?;
            return Ok(json!({
                "atom":"change-owner", "ok":false,
                "observed_state":observed_state,
                "desired_state":desired_state,
                "diff_decision":diff_decision, "movement":movement,
                "final_state":final_state, "proof":proof, "blocker":error,
                "readback_blocker":readback_blocker,
                "changed":changed_value,
            }));
        }
    };
    let after = crate::atoms::ask::change_owner::probe(&plan.path, desired_uid, desired_gid);
    let (after_observation, after_error) = match after {
        Ok(after) => {
            let error = valid_metadata_preimage(&after.preimage).err();
            (Some(after), error)
        }
        Err(error) => (None, Some(error)),
    };
    let final_uid = after_observation.as_ref().and_then(|after| after.prior_uid);
    let final_gid = after_observation.as_ref().and_then(|after| after.prior_gid);
    let before_uid = observation.prior_uid;
    let before_gid = observation.prior_gid;
    let changed = after_observation
        .as_ref()
        .map(|after| before_uid != after.prior_uid || before_gid != after.prior_gid);
    let different = decision == crate::atoms::comparison::DiffDecision::Different;
    let mut blocker = after_error.unwrap_or_else(|| "none".into());
    if apply
        && different
        && blocker == "none"
        && (final_uid != desired_uid || final_gid != desired_gid)
    {
        blocker = "change-owner-act-did-not-converge".into();
    }
    let ok = blocker == "none";
    let movement = if !different {
        "none"
    } else if attempted {
        "attempted"
    } else {
        "report-only"
    };
    let diff_decision = if different { "Different" } else { "Empty" };
    let proof = if !ok && attempted {
        "metadata-action-failed"
    } else if !ok {
        "metadata-observation-blocked"
    } else if different && !apply {
        "report-only"
    } else if different {
        "metadata-readback"
    } else {
        "current"
    };
    let observed_state = metadata_state(&observation);
    let final_state = after_observation.as_ref().map(metadata_state);
    let receipt = Receipt {
        atom: "change-owner".into(),
        ok,
        drift: Drift::Current,
        message: format!(
            "path={} observed_uid={:?} observed_gid={:?} desired_uid={:?} desired_gid={:?} diff={} movement={} changed={:?} final_uid={:?} final_gid={:?} blocker={}",
            plan.path.display(), before_uid, before_gid, desired_uid, desired_gid,
            diff_decision, movement, changed, final_uid, final_gid, blocker
        ),
    };
    crate::atoms::attest::attest(receipt_log, &receipt, &[], changed.unwrap_or(false))?;
    Ok(json!({
        "atom":"change-owner", "ok":ok, "changed":changed,
        "observed_state":observed_state,
        "desired_state":{"uid":desired_uid,"gid":desired_gid},
        "diff_decision":diff_decision, "movement":movement,
        "final_state":final_state, "proof":proof, "blocker":blocker,
    }))
}
