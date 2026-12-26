//! Git repository pull-source actuator.
//!
//! This deed owns clone/fetch/checkout/fast-forward and staged promotion;
//! typed Ask owns observations; this atom owns orchestration and mutation;
//! declarations and compatibility types are exposed through the tool facade.

use crate::atoms::git_artifact::{
    self, scoped_request, source_attempt, CommandReceipt, Request, SourceAttemptReceipt,
    SourceCandidateKind, SourceOutcome, SourcePlan, SourceReceipt,
};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::atoms::git_artifact::git_command_context;

fn capture_git(request: &Request, args: &[&str], cwd: Option<&str>) -> CommandReceipt {
    let context = match git_command_context(request) {
        Ok(context) => context,
        Err(stderr) => return CommandReceipt {
            ok: false,
            code: -1,
            stdout: String::new(),
            stderr,
        },
    };
    let mut owned_args = context.config_args;
    owned_args.extend(args.iter().map(|arg| (*arg).to_string()));
    let refs = owned_args.iter().map(String::as_str).collect::<Vec<_>>();
    // Capture redacts both context.env credentials and inherited secret env
    // values before any Git output can enter an attempt receipt.
    crate::atoms::command::capture_with_cwd_as_bearer_and_env(
        "/usr/bin/git", &refs, cwd, &request.bearer, context.env,
    )
}

#[derive(Debug, Default)]
struct BearerPathPreparation {
    changed: bool,
    transcript: Vec<String>,
}

fn clobber_dirty_destination(
    request: &Request,
    destination: &Path,
    commit: &str,
    paths: &[String],
) -> Result<String, String> {
    let cwd = destination
        .to_str()
        .ok_or_else(|| "destination-path-not-utf8".to_string())?;
    let reset = capture_git(request, &["reset", "--hard", commit], Some(cwd));
    if !reset.ok {
        return Err(format!("dirty-destination-reset-failed: {}", reset.stderr));
    }
    let clean = capture_git(request, &["clean", "-fd"], Some(cwd));
    if !clean.ok {
        return Err(format!("dirty-destination-clean-failed: {}", clean.stderr));
    }
    Ok(format!(
        "clobbered-dirty-destination; discarded_paths={}",
        paths.join(", ")
    ))
}


fn bearer_ids(bearer: &str) -> Result<(u32, u32), String> {
    let name = std::ffi::CString::new(bearer).map_err(|_| "git-bearer-invalid-name".to_string())?;
    let account = crate::atoms::os::account(&name)
        .ok_or_else(|| format!("git-bearer-unknown {bearer}"))?;
    if account.uid == 0 || account.gid == 0 {
        return Err(format!("git-bearer-root-refused {bearer}"));
    }
    Ok((account.uid, account.gid))
}


fn chown_new_bearer_path(authorization: &crate::atoms::comparison::ActionAuthorization, path: &Path, uid: u32, gid: u32) -> Result<Option<String>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        format!(
            "git-owner-source-path-stat-failed {}: {err}",
            path.display()
        )
    })?;
    let previous_uid = metadata.uid();
    let previous_gid = metadata.gid();
    if previous_uid == uid && previous_gid == gid {
        return Ok(None);
    }
    crate::atoms::r#do::projectio::act_owner(authorization, path, uid, gid)
        .map_err(|error| format!("git-owner-source-path-chown-failed {}: {error}", path.display()))?;
    Ok(Some(format!(
        "git-owner-source-path-ownership-repaired path={} before={previous_uid}:{previous_gid} after={uid}:{gid}",
        path.display()
    )))
}

pub(crate) fn acquire_source(
    authorization: &crate::atoms::comparison::ActionAuthorization,
    _invocation: crate::atoms::r#do::InvocationKey,
    plan: &SourcePlan,
    observations: &[crate::atoms::ask::pull_repo::SourceObservation],
) -> SourceOutcome {
    let mut attempts = Vec::new();
    let mut precondition = Vec::new();
    let mut precondition_changed = false;
    let mut candidate_parent_prepared = false;
    let parent = match plan.destination.parent() {
        Some(parent) => parent,
        None => return source_failure(attempts, "destination-has-no-parent", false),
    };
    if !parent.exists() {
        return source_failure(attempts, &format!("source-acquire-destination-parent-absent {}; birth places the parent", parent.display()), false);
    }
    let stem = plan
        .destination
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or("source");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_nanos())
        .unwrap_or(0);

    for (offset, candidate) in plan.candidates.iter().enumerate() {
        let index = offset + 1;
        let candidate_was_dirty = candidate.kind == SourceCandidateKind::Git
            && observations.get(index - 1).is_some_and(|observation| observation.dirty);
        match candidate.kind {
            SourceCandidateKind::LocalCheckout => {
                let source = PathBuf::from(&candidate.locator);
                if let Err(detail) = local_checkout_source_preflight(&source) {
                    attempts.push(source_attempt(
                        index,
                        candidate,
                        "unavailable",
                        None,
                        true,
                        detail,
                    ));
                    continue;
                }
                let request = scoped_request(plan, candidate, source.clone());
                let observation = observations.get(index - 1).cloned().unwrap_or_default();
                let head = observation.local_head.clone().map(|stdout| CommandReceipt { ok: true, code: 0, stdout, stderr: String::new() }).unwrap_or_else(|| CommandReceipt { ok: false, code: -1, stdout: String::new(), stderr: "local-checkout-head-unavailable".into() });
                if !head.ok {
                    attempts.push(source_attempt(
                        index,
                        candidate,
                        "unavailable",
                        None,
                        true,
                        head.stderr,
                    ));
                    continue;
                }
                let commit = head.stdout.trim().to_string();
                let pinned = plan.expected_commit.as_deref() == Some(plan.reference.as_str())
                    && crate::atoms::git_artifact::is_lower_hex_sha(&plan.reference);
                if plan.source_policy == "developer" && !pinned
                    && observation.remote_head.as_deref() != Some(commit.as_str())
                {
                    attempts.push(source_attempt(
                        index,
                        candidate,
                        "hard-red-identity",
                        Some(commit),
                        true,
                        "developer-local-checkout-not-main-head".into(),
                    ));
                    return source_hard_red(attempts, precondition_changed);
                }
                if let Some(expected) = plan.expected_commit.as_deref() {
                    if commit != expected {
                        attempts.push(source_attempt(
                            index,
                            candidate,
                            "hard-red-identity",
                            Some(commit),
                            true,
                            "expected-commit-mismatch".into(),
                        ));
                        return source_hard_red(attempts, precondition_changed);
                    }
                }
                if !candidate_parent_prepared {
                    let preparation = match prepare_source_acquisition_parent(authorization, plan) {
                        Ok(preparation) => preparation,
                        Err(detail) => {
                            attempts.push(source_attempt(
                                index,
                                candidate,
                                "hard-red-precondition",
                                Some(commit),
                                true,
                                detail,
                            ));
                            return source_hard_red(attempts, precondition_changed);
                        }
                    };
                    precondition_changed |= preparation.changed;
                    precondition.extend(preparation.transcript);
                }
                match project_local_checkout(&request, &source, &plan.destination, &commit, &observation) {
                    Ok((changed, clobber_detail, stage)) => {
                        attempts.push(source_attempt(
                            index,
                            candidate,
                            if clobber_detail.is_some() {
                                "clobbered-dirty-destination"
                            } else {
                                "served-external-projected"
                            },
                            Some(commit.clone()),
                            true,
                            {
                                let detail = match (changed, clobber_detail.as_deref()) {
                                    (_, Some(detail)) => detail.to_string(),
                                    (true, None) => "head-observed; freshness-is-external; destination-projected".into(),
                                    (false, None) => "head-observed; freshness-is-external; destination-already-projects-observed-head".into(),
                                };
                                format!("{}\nstaged-source-index={index}\nstaged-source-path={}", source_acquisition_detail(&precondition, &detail), stage.display())
                            },
                        ));
                        return SourceOutcome {
                            ok: true,
                            changed: precondition_changed || changed,
                            receipt: SourceReceipt {
                                attempts,
                                served_index: Some(index),
                                resolved_commit: Some(commit),
                                promotion: {
                                    let detail = if changed {
                                        clobber_detail.clone().unwrap_or_else(|| "local-checkout-observed; external freshness authority; destination-projected".into())
                                    } else {
                                        clobber_detail.clone().unwrap_or_else(|| "local-checkout-observed; external freshness authority; destination-already-projects-observed-head".into())
                                    };
                                    format!("{detail}\nstaged-source-index={index}\nstaged-source-path={}", stage.display())
                                },
                            },
                        };
                    }
                    Err(detail) => {
                        attempts.push(source_attempt(
                            index,
                            candidate,
                            "hard-red-projection",
                            Some(commit),
                            true,
                            source_acquisition_detail(&precondition, &detail),
                        ));
                        return source_hard_red(attempts, precondition_changed);
                    }
                }
            }
            SourceCandidateKind::Git => {
                // All Git-state reads are supplied by the typed Ask observation.
                let observation = observations.get(index - 1).cloned().unwrap_or_default();
                if candidate_was_dirty && !observation.expected_matches {
                    attempts.push(source_attempt(index, candidate, "hard-red-identity", observation.remote_head.clone(), false, "expected-commit-mismatch".into()));
                    return source_hard_red(attempts, precondition_changed);
                }
                if candidate_was_dirty {
                    let Some(commit) = observation.remote_head.as_deref() else { continue };
                    let request = scoped_request(plan, candidate, plan.destination.clone());
                    let commit_expression = format!("{commit}^{{commit}}");
                    let destination_commit = crate::atoms::ask::pull_repo::git_observe(
                        &request,
                        &["cat-file", "-e", &commit_expression],
                        plan.destination.to_str(),
                    );
                    if destination_commit.ok {
                        precondition.push(
                            "destination-holds-resolved-commit; destination-fetch-before-clobber skipped"
                                .into(),
                        );
                    } else {
                        let fetch_command = format!(
                            "/usr/bin/git fetch --no-tags {:?} {:?}",
                            candidate.locator, plan.reference
                        );
                        let fetch = capture_git(
                            &request,
                            &["fetch", "--no-tags", &candidate.locator, &plan.reference],
                            plan.destination.to_str(),
                        );
                        if !fetch.ok {
                            attempts.push(source_attempt(
                                index,
                                candidate,
                                "unavailable",
                                Some(commit.to_string()),
                                false,
                                format!(
                                    "destination-fetch-before-clobber-failed command={fetch_command}; exit={} stderr={}",
                                    fetch.code, fetch.stderr
                                ),
                            ));
                            continue;
                        }
                        precondition.push(format!(
                            "destination-fetch-before-clobber command={fetch_command}; exit={} ok=true",
                            fetch.code
                        ));
                    }
                    match clobber_dirty_destination(&request, &plan.destination, commit, &observation.dirty_paths) {
                        Ok(detail) => precondition.push(detail),
                        Err(detail) => {
                            attempts.push(source_attempt(
                                index,
                                candidate,
                                "hard-red-precondition",
                                Some(commit.to_string()),
                                false,
                                source_acquisition_detail(&precondition, &detail),
                            ));
                            return source_hard_red(attempts, precondition_changed);
                        }
                    }
                }
                if observation.remote_head.is_none() {
                    continue;
                }
            }
        }
        if !candidate_parent_prepared {
            let preparation = match prepare_source_acquisition_parent(authorization, plan) {
                Ok(preparation) => preparation,
                Err(detail) => {
                    attempts.push(source_attempt(
                        index,
                        candidate,
                        "hard-red-precondition",
                        None,
                        false,
                        detail,
                    ));
                    return source_hard_red(attempts, precondition_changed);
                }
            };
            precondition_changed |= preparation.changed;
            precondition.extend(preparation.transcript);
            candidate_parent_prepared = true;
        }
        let stage = parent.join(format!(
            ".{stem}.source-acquire-{}-{nonce}-candidate-{index}",
            std::process::id()
        ));
        let _guard = SourceStagingGuard(stage.clone());
        let request = scoped_request(plan, candidate, stage.clone());
        let clone_command = format!(
            "/usr/bin/git clone --no-checkout {:?} {:?}",
            candidate.locator,
            stage.to_string_lossy()
        );
        let clone = capture_git(
            &request,
            &[
                "clone",
                "--no-checkout",
                &candidate.locator,
                stage.to_string_lossy().as_ref(),
            ],
            None,
        );
        if !clone.ok {
            let _ = crate::atoms::r#do::projectio::act_scratch_remove_tree(authorization, &stage);
            attempts.push(source_attempt(
                index,
                candidate,
                "unavailable",
                None,
                false,
                source_acquisition_detail(
                    &precondition,
                    &format!("command={clone_command}; stderr={}", clone.stderr),
                ),
            ));
            continue;
        }
        let fetch_command = format!("/usr/bin/git fetch --no-tags origin {:?}", plan.reference);
        let fetch = capture_git(
            &request,
            &["fetch", "--no-tags", "origin", &plan.reference],
            stage.to_str(),
        );
        if !fetch.ok {
            let _ = crate::atoms::r#do::projectio::act_scratch_remove_tree(authorization, &stage);
            attempts.push(source_attempt(
                index,
                candidate,
                "unavailable",
                None,
                false,
                source_acquisition_detail(
                    &precondition,
                    &format!("command={fetch_command}; stderr={}", fetch.stderr),
                ),
            ));
            continue;
        }
        let (head, checkout_command) = if git_artifact::is_lower_hex_sha(&plan.reference) {
            (
                capture_git(&request, &["checkout", "--detach", "FETCH_HEAD"], stage.to_str()),
                "/usr/bin/git checkout --detach FETCH_HEAD".to_string(),
            )
        } else {
            (
                capture_git(
                    &request,
                    &["checkout", "-B", &plan.reference, "FETCH_HEAD"],
                    stage.to_str(),
                ),
                format!("/usr/bin/git checkout -B {:?} FETCH_HEAD", plan.reference),
            )
        };
        if !head.ok {
            attempts.push(source_attempt(
                index,
                candidate,
                "hard-red-identity",
                None,
                false,
                source_acquisition_detail(
                    &precondition,
                    &format!("command={checkout_command}; stderr={}", head.stderr),
                ),
            ));
            return source_hard_red(attempts, precondition_changed);
        }
        attempts.push(source_attempt(
            index,
            candidate,
            "staged",
            None,
            false,
            source_acquisition_detail(&precondition, format!("staged-source-index={index}; staged-source-path={}", stage.display()).as_str()),
        ));
        std::mem::forget(_guard);
        return SourceOutcome { ok: true, changed: true, receipt: SourceReceipt { attempts, served_index: Some(index), resolved_commit: None, promotion: format!("staged-source-index={index}\nstaged-source-path={}", stage.display()) } };
    }
    // Every failed candidate is staged under a guarded sibling and removed before
    // reaching this terminal outcome. The source destination is therefore
    // preserved, so the module receipt must not claim a source change.
    source_failure(attempts, "all-candidates-unavailable", false)
}

fn local_checkout_source_preflight(source: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source).map_err(|err| {
        format!(
            "local-checkout-source-stat-failed {}: {err}",
            source.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "local-checkout-source-symlink-refused {}",
            source.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!(
            "local-checkout-source-not-directory {}",
            source.display()
        ));
    }
    Ok(())
}

/// Clone a local source into a same-parent staging directory, attest that its
/// immutable commit equals the observed external head, then atomically install
/// it at the declared destination. The source is never used as a destination,
/// never fetched, and never checked out.
fn project_local_checkout(
    request: &Request,
    source: &Path,
    destination: &Path,
    observed_commit: &str,
    observation: &crate::atoms::ask::pull_repo::SourceObservation,
) -> Result<(bool, Option<String>, PathBuf), String> {
    let mut clobber_detail: Option<String> = None;
    let destination_state = match fs::symlink_metadata(destination) {
        Ok(metadata) => Some(metadata),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(format!(
                "local-checkout-destination-stat-failed {}: {err}",
                destination.display()
            ));
        }
    };
    if let Some(metadata) = destination_state {
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "local-checkout-destination-symlink-refused {}",
                destination.display()
            ));
        }
        if !metadata.is_dir() {
            return Err(format!(
                "local-checkout-destination-not-directory-refused {}",
                destination.display()
            ));
        }
        if !observation.destination_is_git_checkout {
            return Err(format!("local-checkout-destination-not-git-refused {}", destination.display()));
        }
        let dirty_paths = observation.dirty_paths.clone();
        if dirty_paths.is_empty() {
            if observation.local_head.as_deref() == Some(observed_commit) { /* still project through a fresh stage */ }
            if !observation.destination_is_ancestor {
                return Err(format!("local-checkout-destination-divergent-refused {}", destination.display()));
            }
        } else {
            let fetch = capture_git(
                request,
                &["fetch", "--no-tags", source.to_string_lossy().as_ref(), "HEAD"],
                destination.to_str(),
            );
            if !fetch.ok {
                return Err(format!(
                    "local-checkout-destination-fetch-before-clobber-failed: {}",
                    fetch.stderr
                ));
            }
            clobber_detail = Some(clobber_dirty_destination(
                request,
                destination,
                observed_commit,
                &dirty_paths,
            )?);
        }
    }

    let parent = destination
        .parent()
        .ok_or_else(|| "destination-has-no-parent".to_string())?;
    let stem = destination
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("source");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let stage = parent.join(format!(
        ".{stem}.local-checkout-projection-{}-{nonce}",
        std::process::id()
    ));
    let _guard = SourceStagingGuard(stage.clone());
    let clone = capture_git(
        request,
        &[
            "clone",
            "--no-local",
            "--no-hardlinks",
            source.to_string_lossy().as_ref(),
            stage.to_string_lossy().as_ref(),
        ],
        None,
    );
    if !clone.ok {
        return Err(format!(
            "local-checkout-projection-clone-failed: {}",
            clone.stderr
        ));
    }
    std::mem::forget(_guard);
    Ok((true, clobber_detail, stage))
}

fn prepare_source_acquisition_parent(authorization: &crate::atoms::comparison::ActionAuthorization, plan: &SourcePlan) -> Result<BearerPathPreparation, String> {
    if crate::atoms::os::effective_uid() != 0 {
        return Ok(BearerPathPreparation::default());
    }
    let parent = plan
        .destination
        .parent()
        .ok_or_else(|| "destination-has-no-parent".to_string())?;
    if !parent.exists() {
        return Err(format!("source-acquire-destination-parent-absent {}; birth places the parent", parent.display()));
    }
    let (uid, gid) = bearer_ids(&plan.bearer)?;
    let mut preparation = BearerPathPreparation::default();
    match chown_new_bearer_path(authorization, parent, uid, gid)? {
        Some(change) => {
            preparation.changed = true;
            preparation.transcript.push(format!(
                "source-acquire-precondition role=candidate-parent bearer={} {}",
                plan.bearer, change
            ));
        }
        None => preparation.transcript.push(format!(
            "source-acquire-precondition role=candidate-parent bearer={} path={} owner={uid}:{gid} state=satisfied",
            plan.bearer,
            parent.display()
        )),
    }
    Ok(preparation)
}

fn source_acquisition_detail(precondition: &[String], detail: &str) -> String {
    if precondition.is_empty() {
        detail.to_string()
    } else {
        format!("{}; {detail}", precondition.join("; "))
    }
}

struct SourceStagingGuard(PathBuf);
impl Drop for SourceStagingGuard {
    fn drop(&mut self) {
        let _ = crate::atoms::attest::scratch_remove_tree(&self.0);
    }
}

fn promote_staged_source(authorization: &crate::atoms::comparison::ActionAuthorization, _invocation: crate::atoms::r#do::InvocationKey, stage: &Path, destination: &Path) -> Result<(), String> {
    let parent = destination
        .parent()
        .ok_or_else(|| "destination-has-no-parent".to_string())?;
    if stage.parent() != Some(parent) {
        return Err("unsafe-cross-filesystem-promotion-refused".into());
    }
    if !destination.exists() {
        return Err(format!("pull-repo-destination-absent {}; birth places the destination", destination.display()));
    }
    let backup = destination.with_file_name(format!(
        "{}.source-backup-{}",
        destination
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("source"),
        std::process::id()
    ));
    crate::atoms::r#do::projectio::act_rename(authorization, destination, &backup, false, true).map_err(|err| format!("promotion-backup-failed: {err}"))?;
    match crate::atoms::r#do::projectio::act_rename(authorization, stage, destination, true, false) {
        Ok(()) => {
            let _ = crate::atoms::attest::scratch_remove_tree(&backup);
            Ok(())
        }
        Err(err) => {
            let restore = crate::atoms::r#do::projectio::act_rename(authorization, &backup, destination, true, false);
            Err(format!(
                "promotion-install-failed: {err}; restore={restore:?}"
            ))
        }
    }
}

fn discard_staged_source(stage: &Path) {
    let _ = crate::atoms::attest::scratch_remove_tree(stage);
}

fn source_failure(
    attempts: Vec<SourceAttemptReceipt>,
    detail: &str,
    changed: bool,
) -> SourceOutcome {
    SourceOutcome {
        ok: false,
        changed,
        receipt: SourceReceipt {
            attempts,
            served_index: None,
            resolved_commit: None,
            promotion: detail.into(),
        },
    }
}
fn source_hard_red(attempts: Vec<SourceAttemptReceipt>, changed: bool) -> SourceOutcome {
    SourceOutcome {
        ok: false,
        changed,
        receipt: SourceReceipt {
            attempts,
            served_index: None,
            resolved_commit: None,
            promotion: "hard-red; no-next-candidate".into(),
        },
    }
}

pub(crate) fn git_acquire(
    authorization: &crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    callback: impl FnOnce(
        &crate::atoms::comparison::ActionAuthorization,
        crate::atoms::r#do::InvocationKey,
    ) -> SourceOutcome,
) -> SourceOutcome {
    callback(authorization, invocation)
}


pub(crate) fn xenia_owner_ids(owner: &str) -> Result<(u32, u32), String> {
    let name = std::ffi::CString::new(owner).map_err(|_| "xenia-owner-invalid".to_string())?;
    let account = crate::atoms::os::account(&name)
        .ok_or_else(|| format!("xenia-owner-absent {owner}"))?;
    let group = std::ffi::CString::new("xenia").map_err(|_| "xenia-group-invalid".to_string())?;
    let shared = unsafe { libc::getgrnam(group.as_ptr()) };
    if shared.is_null() {
        return Err("xenia-group-absent".into());
    }
    Ok((account.uid, unsafe { (*shared).gr_gid }))
}

/// Source orchestration is owned by the pull-repo Do atom.
pub(crate) mod source_orchestration {
    use crate::atoms::git_artifact::{self, SourceOutcome, SourcePlan, SourceCandidateKind, source_attempt};
    use std::cell::RefCell;
    use std::path::PathBuf;
    use crate::{tools::comparison::{self}, CmdResult};

    trait EnvelopeObservation: Clone {
        fn value(&self) -> serde_json::Value;
        fn from_value(value: &serde_json::Value) -> Result<Self, String>;
    }

    fn boolean(value: &serde_json::Value, key: &str) -> Result<bool, String> {
        value.get(key).and_then(serde_json::Value::as_bool).ok_or_else(|| format!("pull-repo-envelope-observation-invalid:{key}"))
    }
    fn string(value: &serde_json::Value, key: &str) -> Result<String, String> {
        value.get(key).and_then(serde_json::Value::as_str).map(str::to_owned).ok_or_else(|| format!("pull-repo-envelope-observation-invalid:{key}"))
    }
    fn optional_string(value: &serde_json::Value, key: &str) -> Option<String> {
        value.get(key).and_then(serde_json::Value::as_str).map(str::to_owned)
    }
    fn command(value: &serde_json::Value) -> Result<CmdResult, String> {
        Ok(CmdResult {
            ok: boolean(value, "ok")?,
            code: value.get("code").and_then(serde_json::Value::as_i64).and_then(|n| i32::try_from(n).ok()).ok_or_else(|| "pull-repo-envelope-observation-invalid:code".to_string())?,
            stdout: string(value, "stdout")?, stderr: string(value, "stderr")?,
        })
    }
    fn paths(value: &serde_json::Value) -> Result<Vec<String>, String> {
        serde_json::from_value(value.get("dirty_paths").cloned().unwrap_or(serde_json::Value::Null)).map_err(|error| format!("pull-repo-envelope-observation-invalid:dirty_paths:{error}"))
    }
    impl EnvelopeObservation for crate::atoms::ask::pull_repo::SourceObservation {
        fn value(&self) -> serde_json::Value {
            serde_json::json!({"dirty": self.dirty, "local_head": self.local_head, "remote_head": self.remote_head,
                "remote_url_matches": self.remote_url_matches, "destination_status": self.destination_status,
                "destination_is_git_checkout": self.destination_is_git_checkout, "dirty_paths": self.dirty_paths,
                "expected_matches": self.expected_matches, "destination_is_ancestor": self.destination_is_ancestor})
        }
        fn from_value(v: &serde_json::Value) -> Result<Self, String> {
            Ok(Self { dirty: boolean(v,"dirty")?, local_head: optional_string(v,"local_head"), remote_head: optional_string(v,"remote_head"),
                remote_url_matches: boolean(v,"remote_url_matches")?, destination_status: command(&v["destination_status"])?,
                destination_is_git_checkout: boolean(v,"destination_is_git_checkout")?, dirty_paths: paths(v)?,
                expected_matches: boolean(v,"expected_matches")?, destination_is_ancestor: boolean(v,"destination_is_ancestor")? })
        }
    }
    impl EnvelopeObservation for Vec<crate::atoms::ask::pull_repo::SourceObservation> {
        fn value(&self) -> serde_json::Value { self.iter().map(EnvelopeObservation::value).collect() }
        fn from_value(v: &serde_json::Value) -> Result<Self, String> {
            v.as_array().ok_or_else(|| "pull-repo-envelope-observation-invalid:candidates".to_string())?.iter().map(crate::atoms::ask::pull_repo::SourceObservation::from_value).collect()
        }
    }
    impl EnvelopeObservation for bool {
        fn value(&self) -> serde_json::Value { serde_json::json!(self) }
        fn from_value(v: &serde_json::Value) -> Result<Self, String> {
            v.as_bool().ok_or_else(|| "pull-repo-envelope-observation-invalid:stage".to_string())
        }
    }

    fn pull_envelope<Observed: EnvelopeObservation, Movement>(
        operation: &str, target: &std::path::Path, invocation: crate::atoms::r#do::InvocationKey, once: bool,
        mut observe: impl FnMut() -> Result<Observed, String>,
        mut compare: impl FnMut(&Observed) -> comparison::DiffDecision,
        act: impl FnOnce(crate::atoms::comparison::ActionAuthorization, &Observed) -> Result<Movement, String>,
        project: impl FnOnce(&Movement) -> serde_json::Value,
    ) -> Result<comparison::ComparisonRun<Observed, Movement>, String> {
        use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
        use crate::atoms::comparison::{ComparisonRun, DiffDecision};
        let mut envelope = AtomEnvelope::for_active_press(operation, serde_json::json!({"path": target.to_str()}), true);
        let last = RefCell::new(None);
        let movement = RefCell::new(None);
        let observe_json = || { let observed = observe()?; let value = observed.value(); *last.borrow_mut() = Some(observed); Ok(value) };
        let compare_json = |value: &serde_json::Value| Ok(match compare(&Observed::from_value(value)?) {
            DiffDecision::Empty => CompareOutcome::Current, DiffDecision::Different => CompareOutcome::Different,
        });
        let act_json = |authorization, _: &crate::atoms::r#do::InvocationKey, value: &serde_json::Value, _: &serde_json::Value, _: Option<&serde_json::Value>| {
            let result = act(authorization, &Observed::from_value(value)?)?;
            let output = project(&result); *movement.borrow_mut() = Some(result); Ok(output)
        };
        let acquire = |_: &serde_json::Value| Ok(serde_json::Value::Null);
        let preimage = |_: &serde_json::Value, _: &serde_json::Value| Ok(None);
        let rollback = |_: &crate::atoms::comparison::ActionAuthorization, _: &crate::atoms::r#do::InvocationKey, _: &serde_json::Value| Ok(());
        let module = crate::deeds::active_module_id(); let step = crate::deeds::active_step_id();
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", module.as_deref().unwrap_or(""), step.as_deref().unwrap_or(""), "pull-repo", operation, ""));
        let result = if once {
            comparison::execute_envelope_once(&mut envelope, Some(&invocation), observe_json, compare_json, acquire, preimage, act_json, rollback)
        } else {
            comparison::execute_envelope(&mut envelope, Some(&invocation), observe_json, compare_json, acquire, preimage, act_json, rollback)
        };

        match result {
            Ok(CompareOutcome::Current) => Ok(ComparisonRun::Current { observation: last.into_inner().expect("current pull observed"), decision: DiffDecision::Empty }),
            Ok(CompareOutcome::Different) => Ok(ComparisonRun::Moved { observation: last.into_inner().expect("moved pull observed"), decision: DiffDecision::Different, movement: movement.into_inner().expect("moved pull acted") }),
            Ok(other) => Err(format!("pull-repo-envelope-unexpected-outcome: {other:?}")),
            Err(_error) if envelope.movement.get("verification_error").and_then(serde_json::Value::as_str).is_some_and(|signal| signal.starts_with("envelope-act-did-not-converge:")) => Err(format!("{operation}-act-did-not-converge")),
            Err(error) => Err(error),
        }
    }
pub(crate) fn acquire_source(
    plan: &SourcePlan,
    invocation: Option<crate::atoms::r#do::InvocationKey>,
) -> SourceOutcome {
    let Some(invocation) = invocation else {
        return SourceOutcome {
            ok: false,
            changed: false,
            receipt: git_artifact::SourceReceipt {
                attempts: Vec::new(), served_index: None, resolved_commit: None,
                promotion: "invocation-key-missing".into(),
            },
        };
    };
    if !plan.destination.exists() {
        return super::source_failure(Vec::new(), &format!("pull-repo-destination-absent {}; birth places the destination", plan.destination.display()), false);
    }
    if let Some(parent) = plan.destination.parent() {
        if !parent.exists() {
            return super::source_failure(Vec::new(), &format!("source-acquire-destination-parent-absent {}; birth places the parent", parent.display()), false);
        }
    }
    let staged = RefCell::new(None::<(usize, PathBuf)>);
    let before = RefCell::new(None::<Vec<crate::atoms::ask::pull_repo::SourceObservation>>);
    let preserved_attempts = RefCell::new(Vec::<git_artifact::SourceAttemptReceipt>::new());
    let run = pull_envelope(
        "pull-repo", &plan.destination, invocation, false,
        || {
            if let Some((index, stage)) = staged.borrow().as_ref() {
                let mut observations = before.borrow().clone().unwrap_or_default();
                if let Some(observation) = crate::atoms::ask::pull_repo::observe_staged_candidate(plan, *index, stage) {
                    if observations.len() < *index { observations.resize(*index, Default::default()); }
                    observations[*index - 1] = observation;
                }
                Ok(observations)
            } else {
                let observations = crate::atoms::ask::pull_repo::observe_source_candidates(plan);
                *before.borrow_mut() = Some(observations.clone());
                Ok(observations)
            }
        },
        |observations: &Vec<_>| {
            if let Some((index, _)) = staged.borrow().as_ref() {
                compare_staged_candidate(plan, observations, *index)
            } else {
                crate::atoms::ask::pull_repo::compare_source_candidates(plan, observations)
            }
        },
        |authorization, observations| {
            let outcome = crate::atoms::r#do::pull_repo::git_acquire(
                &authorization, invocation,
                |authorization, invocation| crate::atoms::r#do::pull_repo::acquire_source(authorization, invocation, plan, observations),
            );
            preserved_attempts
                .borrow_mut()
                .extend(outcome.receipt.attempts.iter().cloned());
            if let Some((index, path)) = parse_staged_marker(&outcome.receipt.promotion) {
                *staged.borrow_mut() = Some((index, path));
            }
            Ok(outcome)
        },
        |outcome| serde_json::json!({"ok": outcome.ok, "changed": outcome.changed, "receipt": outcome.receipt}),
    );
    match run {
        Ok(comparison::ComparisonRun::Current { observation, .. }) => {
            let (index, candidate, current) =
                crate::atoms::ask::pull_repo::first_answering_source_candidate(plan, &observation)
                    .expect("Current comparison has an answering Git candidate");
            let commit = current
                .remote_head
                .clone()
                .expect("Current comparison has remote identity");
            SourceOutcome {
                ok: true,
                changed: false,
                receipt: git_artifact::SourceReceipt {
                    attempts: vec![source_attempt(
                        index,
                        candidate,
                        "already-current",
                        Some(commit.clone()),
                        false,
                        "destination-already-projects-observed-head".into(),
                    )],
                    served_index: Some(index),
                    resolved_commit: Some(commit),
                    promotion: "already-current; destination projects observed remote head; no clone, stage, or promotion".into(),
                },
            }
        }
        Ok(comparison::ComparisonRun::Moved { observation, mut movement, .. }) => {
            let Some((index, stage)) = staged.into_inner() else {
                movement.ok = false;
                movement.changed = false;
                movement.receipt.served_index = None;
                movement.receipt.resolved_commit = None;
                movement.receipt.promotion =
                    "staged acquisition outcome missing stage identity; destination unchanged".into();
                return movement;
            };
            let Some(post) = observation.get(index - 1) else {
                crate::atoms::r#do::pull_repo::discard_staged_source(&stage);
                movement.ok = false;
                movement.changed = false;
                movement.receipt.served_index = None;
                movement.receipt.resolved_commit = None;
                movement.receipt.promotion =
                    "staged source post-observation missing; stage discarded; destination unchanged".into();
                return movement;
            };
            let Some(commit) = post.local_head.clone() else {
                crate::atoms::r#do::pull_repo::discard_staged_source(&stage);
                movement.ok = false;
                movement.changed = false;
                movement.receipt.served_index = None;
                movement.receipt.resolved_commit = None;
                movement.receipt.promotion =
                    "staged source post-observation has no local commit; stage discarded; destination unchanged".into();
                return movement;
            };
            if post.dirty
                || !post.destination_is_git_checkout
                || post.remote_head.as_deref() != Some(commit.as_str())
                || !post.expected_matches
            {
                crate::atoms::r#do::pull_repo::discard_staged_source(&stage);
                movement.ok = false;
                movement.changed = false;
                movement.receipt.served_index = None;
                movement.receipt.resolved_commit = Some(commit);
                movement.receipt.promotion =
                    "staged source post-state did not converge; stage discarded; destination unchanged".into();
                return movement;
            }
            let promotion_acted = std::cell::Cell::new(false);
            let promotion = pull_envelope(
                "pull-repo-promote-staged-source", &plan.destination, invocation, true,
                || {
                    if !promotion_acted.get() && !plan.destination.exists() {
                        return Err(format!("pull-repo-destination-absent {}; birth places the destination", plan.destination.display()));
                    }
                    Ok(stage.exists())
                },
                |stage_exists| if *stage_exists { comparison::DiffDecision::Different } else { comparison::DiffDecision::Empty },
                |authorization, _| {
                    promotion_acted.set(true);
                    crate::atoms::r#do::pull_repo::promote_staged_source(&authorization, invocation, &stage, &plan.destination)
                },
                |_| serde_json::Value::Null,
            ).and_then(|run| match run {
                comparison::ComparisonRun::Moved { .. } => Ok(()),
                comparison::ComparisonRun::Current { .. } => Err("promotion-stage-absent".to_string()),
            });
            if let Err(error) = promotion {
                crate::atoms::r#do::pull_repo::discard_staged_source(&stage);
                movement.ok = false;
                movement.changed = false;
                movement.receipt.served_index = None;
                movement.receipt.resolved_commit = None;
                movement.receipt.promotion = error;
                return movement;
            }
            let promoted = crate::atoms::ask::pull_repo::observe_source_candidate(
                plan, &plan.candidates[index - 1],
            );
            if promoted.dirty
                || !promoted.destination_is_git_checkout
                || promoted.local_head.as_deref() != Some(commit.as_str())
                || promoted.remote_head.as_deref() != Some(commit.as_str())
                || !promoted.expected_matches
            {
                movement.ok = false;
                movement.changed = true;
                movement.receipt.promotion = format!(
                    "promoted but destination post-state unproved: expected={commit}; local={:?}; remote={:?}; dirty={}",
                    promoted.local_head, promoted.remote_head, promoted.dirty
                );
                movement.receipt.resolved_commit = Some(commit);
                return movement;
            }
            if let Some(attempt) = movement.receipt.attempts.iter_mut().find(|a| a.index == index) {
                attempt.disposition = if plan.candidates[index - 1].kind == SourceCandidateKind::LocalCheckout { "served-external-projected".into() } else { "served".into() };
                attempt.resolved_commit = Some(commit.clone());
                if attempt.detail.contains("destination-fetch-before-clobber")
                    || attempt.detail.contains("destination-holds-resolved-commit")
                {
                    attempt.detail = format!("{}; verified and promoted", attempt.detail);
                } else {
                    attempt.detail = "verified and promoted".into();
                }
                attempt.external_freshness = plan.candidates[index - 1].kind == SourceCandidateKind::LocalCheckout;
            }
            movement.receipt.resolved_commit = Some(commit);
            movement.receipt.promotion = if plan.candidates[index - 1].kind == SourceCandidateKind::LocalCheckout { "local-checkout-observed; external freshness authority; destination-projected".into() } else { "same-filesystem rename; no blended tree; power-loss may require selecting sibling backup".into() };
            movement
        }
        Err(error) => {
            if let Some((_, stage)) = staged.into_inner() { crate::atoms::r#do::pull_repo::discard_staged_source(&stage); }
            SourceOutcome { ok: false, changed: false, receipt: git_artifact::SourceReceipt { attempts: preserved_attempts.into_inner(), served_index: None, resolved_commit: None, promotion: error } }
        }
    }
}

fn compare_staged_candidate(
    plan: &SourcePlan,
    observations: &[crate::atoms::ask::pull_repo::SourceObservation],
    index: usize,
) -> crate::atoms::comparison::DiffDecision {
    let Some(candidate) = plan.candidates.get(index - 1) else {
        return crate::atoms::comparison::DiffDecision::Different;
    };
    let Some(observation) = observations.get(index - 1) else {
        return crate::atoms::comparison::DiffDecision::Different;
    };
    if observation.dirty
        || !observation.destination_is_git_checkout
        || observation.local_head.is_none()
        || observation.local_head != observation.remote_head
        || !observation.expected_matches
    {
        crate::atoms::comparison::DiffDecision::Different
    } else {
        let _ = candidate;
        crate::atoms::comparison::DiffDecision::Empty
    }
}

fn parse_staged_marker(promotion: &str) -> Option<(usize, PathBuf)> {
    let index = promotion.lines().find_map(|line| line.strip_prefix("staged-source-index=")?.parse().ok())?;
    let path = promotion.lines().find_map(|line| line.strip_prefix("staged-source-path=").map(PathBuf::from))?;
    Some((index, path))
}

pub(crate) fn attest_source(log: &std::path::Path, value: &SourceOutcome) -> Result<(), String> {
    crate::atoms::attest::pull_repo::write_source_receipt(
        &log.with_extension("source.json"),
        &value.receipt,
    )?;
    crate::atoms::attest::attest(
        log,
        &crate::atoms::Receipt {
            atom: "pull-repo".into(),
            ok: value.ok,
            drift: if value.ok {
                crate::atoms::Drift::Current
            } else {
                crate::atoms::Drift::File { expected_sha256: "successful-acquisition".into(), actual_sha256: None }
            },
            message: format!("authoritative receipt=pull-repo.json; changed={}", value.changed),
        },
        &[], value.changed)
}

}
