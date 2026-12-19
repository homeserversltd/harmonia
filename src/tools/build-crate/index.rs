pub(crate) use crate::atoms::ask::build_crate::IdentityMode;

use crate::atoms;
use crate::tools::comparison;
use crate::tools::comparison::ActionAuthorization;
use std::path::Path;

pub(crate) fn build(
    auth: &ActionAuthorization,
    key: &atoms::r#do::InvocationKey,
    cwd: &Path,
    environment: &[(String, String)],
    timeout_secs: u64,
    bearer: &str,
) -> Result<crate::atoms::CommandObservation, String> {
    crate::atoms::r#do::build_crate::cargo_build(
        auth,
        *key,
        cwd,
        environment,
        bearer,
        std::time::Duration::from_secs(timeout_secs),
    )
}

pub(crate) fn cargo_build(
    auth: &ActionAuthorization,
    key: &atoms::r#do::InvocationKey,
    cwd: &Path,
    environment: &[(String, String)],
    bearer: &str,
    timeout: std::time::Duration,
) -> Result<crate::atoms::CommandObservation, String> {
    crate::atoms::r#do::build_crate::cargo_build(auth, *key, cwd, environment, bearer, timeout)
}

pub(crate) fn run_build(
    cwd: &Path,
    source_build_sha: &str,
    installed_build_sha: Option<&str>,
    installed_binary: &Path,
    artifact: &Path,
    apply: bool,
    environment: &[(String, String)],
    timeout_secs: u64,
    log: &Path,
    bearer: &str,
    invocation: Option<&atoms::r#do::InvocationKey>,
) -> Result<Option<crate::atoms::CommandObservation>, String> {
    run_build_with_mode(
        cwd,
        source_build_sha,
        installed_build_sha,
        installed_binary,
        artifact,
        apply,
        environment,
        timeout_secs,
        log,
        bearer,
        invocation,
        IdentityMode::EmbeddedSourceSha,
    )
}

pub(crate) fn run_build_with_mode(
    cwd: &Path,
    source_build_sha: &str,
    installed_build_sha: Option<&str>,
    installed_binary: &Path,
    artifact: &Path,
    apply: bool,
    environment: &[(String, String)],
    timeout_secs: u64,
    log: &Path,
    bearer: &str,
    invocation: Option<&atoms::r#do::InvocationKey>,
    identity_mode: IdentityMode,
) -> Result<Option<crate::atoms::CommandObservation>, String> {
    run_build_with_mode_and_component(
        cwd,
        source_build_sha,
        installed_build_sha,
        installed_binary,
        artifact,
        apply,
        environment,
        timeout_secs,
        log,
        bearer,
        invocation,
        identity_mode,
        None,
    )
}

pub(crate) fn run_build_with_mode_for_component(
    cwd: &Path,
    source_build_sha: &str,
    installed_build_sha: Option<&str>,
    installed_binary: &Path,
    artifact: &Path,
    apply: bool,
    environment: &[(String, String)],
    timeout_secs: u64,
    log: &Path,
    bearer: &str,
    invocation: Option<&atoms::r#do::InvocationKey>,
    component: &str,
    identity_mode: IdentityMode,
) -> Result<Option<crate::atoms::CommandObservation>, String> {
    run_build_with_mode_and_component(
        cwd,
        source_build_sha,
        installed_build_sha,
        installed_binary,
        artifact,
        apply,
        environment,
        timeout_secs,
        log,
        bearer,
        invocation,
        identity_mode,
        Some(component),
    )
}

fn run_build_with_mode_and_component(
    cwd: &Path,
    source_build_sha: &str,
    installed_build_sha: Option<&str>,
    installed_binary: &Path,
    artifact: &Path,
    apply: bool,
    environment: &[(String, String)],
    timeout_secs: u64,
    log: &Path,
    bearer: &str,
    invocation: Option<&atoms::r#do::InvocationKey>,
    identity_mode: IdentityMode,
    component: Option<&str>,
) -> Result<Option<crate::atoms::CommandObservation>, String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use std::cell::RefCell;
    use std::os::unix::fs::MetadataExt;

    if apply && identity_mode == IdentityMode::RegularExecutable {
        let name = artifact.file_name().and_then(|n| n.to_str()).unwrap_or("artifact");
        for path in [artifact.to_path_buf(),
            artifact.with_file_name(format!("{name}.source-build-sha")),
            artifact.with_file_name(format!("{name}.build-environment-sha"))] {
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() => (),
                Ok(_) => return Err(format!("build-crate-non-regular-file-refused {}", path.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(format!("build-crate-path-stat-failed {}: {e}", path.display())),
            }
        }
    }
    let observe = || crate::atoms::ask::build_crate::build_identity_with_environment_and_component(
        source_build_sha, installed_build_sha, artifact, identity_mode, environment, component,
    );
    let declaration = crate::tools::declaration::get("build-crate")?.ok_or("unknown-declaration-build-crate")?;
    let before = RefCell::new(None);
    let movement = RefCell::new(None);
    let mut envelope = AtomEnvelope::for_active_press("build-crate", serde_json::json!({"artifact": artifact}), apply);
    let stamp = crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "build-crate", "build-crate", "",
    );
    let scratch = artifact.starts_with(cwd.join("target"))
        && !artifact.components().any(|part| matches!(part, std::path::Component::ParentDir));
    let outcome = declaration.execute_envelope_once(
        &mut envelope, stamp, invocation,
        || {
            let current = if movement.borrow().is_some() && identity_mode == IdentityMode::RegularExecutable {
                let name = artifact.file_name().and_then(|n| n.to_str()).unwrap_or("artifact");
                let built = cwd.join("target/release").join(name);
                std::fs::symlink_metadata(built)
                    .is_ok_and(|meta| meta.file_type().is_file() && meta.mode() & 0o111 != 0)
            } else {
                let observed = observe()?;
                let current = observed.identity_matches();
                if before.borrow().is_none() {
                    *before.borrow_mut() = Some(observed);
                }
                current
            };
            Ok(serde_json::json!({"current": current}))
        },
        |observed| Ok(if observed["current"] == true { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |auth, key, _, _, _| {
            if identity_mode == IdentityMode::RegularExecutable && !scratch && !artifact.exists() {
                return Err(format!("build-crate-artifact-absent-refused {}", artifact.display()));
            }
            let result = crate::atoms::r#do::build_crate::cargo_build(
                &auth, *key, cwd, environment, bearer, std::time::Duration::from_secs(timeout_secs),
            )?;
            let ok = result.ok;
            *movement.borrow_mut() = Some(result);
            if !ok { return Err("build-crate-act-did-not-converge".into()); }
            Ok(serde_json::Value::Null)
        },
        |_, _, _| Ok(()),
    );
    let movement = movement.into_inner();
    let before = before.into_inner();
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            if let Some(ref movement) = movement {
                let before = before.as_ref().ok_or("build-crate-before-missing")?;
                let after = observe()?;
                crate::atoms::attest::build_crate::attest(log, Some(movement), source_build_sha, installed_build_sha,
                    after.artifact_present, cwd, bearer, environment)?;
                crate::atoms::r#do::build_crate::failure(log, artifact, source_build_sha, before, &after, movement.ok)?;
            }
            return Err(error);
        }
    };
    let before = before.ok_or("build-crate-before-missing")?;
    if outcome != CompareOutcome::Different {
        crate::atoms::attest::build_crate::attest(log, None, source_build_sha, installed_build_sha,
            before.artifact_present, cwd, bearer, environment)?;
        return Ok(None);
    }
    let movement = movement.ok_or("build-crate-movement-missing")?;
    let staging = (|| -> Result<(), String> {
        if movement.ok && identity_mode == IdentityMode::RegularExecutable {
            let key = invocation.ok_or("build-crate-invocation-key-missing")?;
            let name = artifact.file_name().and_then(|n| n.to_str()).unwrap_or("artifact");
            let built = cwd.join("target/release").join(name);
            if built != artifact {
                if scratch {
                    let parent = artifact.parent().ok_or("build-crate-staged-artifact-parent-missing")?;
                    if !parent.exists() {
                        staging_atom("build-crate-parent", "make-dir", parent, key,
                            || Ok(parent.is_dir()),
                            |auth, key| crate::atoms::r#do::make_dir::create_dir_all_reporting_created(&auth, *key, parent)
                                .map(|_| ()).map_err(|(_, e)| format!("build-crate-staged-artifact-parent-create-failed: {e}")),
                        )?;
                    }
                    remove_staging_file(artifact, key)?;
                }
                let mode = std::fs::symlink_metadata(&built).map_err(|e| format!("build-crate-built-metadata-failed: {e}"))?;
                if !mode.file_type().is_file() { return Err("build-crate-built-not-regular-file".into()); }
                let plan = crate::atoms::r#do::copy_file::Plan {
                    source: built.clone(), target: artifact.to_path_buf(), mode: Some(mode.mode() & 0o7777),
                    uid: None, gid: None, no_follow: true,
                    #[cfg(feature = "test-facade")]
                    restore: None,
                };
                let copied = std::cell::Cell::new(false);
                staging_atom("build-crate-copy", "copy-file", artifact, key,
                    || {
                        if !copied.get() { return Ok(false); }
                        let target = std::fs::symlink_metadata(artifact).map_err(|e| e.to_string())?;
                        Ok(target.file_type().is_file() && target.mode() & 0o7777 == mode.mode() & 0o7777
                            && std::fs::read(&built).map_err(|e| e.to_string())? == std::fs::read(artifact).map_err(|e| e.to_string())?)
                    },
                    |auth, key| {
                        crate::atoms::r#do::copy_file::copy_into_existing_parent(&auth, *key, &plan)
                            .map_err(|e| format!("build-crate-staged-artifact-copy-failed {} -> {}: {e}", built.display(), artifact.display()))?;
                        copied.set(true);
                        Ok(())
                    },
                )?;
            }
            let owner = std::fs::symlink_metadata(artifact).map_err(|e| format!("build-crate-artifact-metadata-failed: {e}"))?;
            if !owner.file_type().is_file() { return Err("build-crate-artifact-not-regular-file".into()); }
            let environment_sha = crate::atoms::ask::build_crate::environment_sha(environment);
            for (path, value, signal) in [
                (artifact.with_file_name(format!("{name}.source-build-sha")), source_build_sha, "build-crate-source-head-stamp-write-failed"),
                (artifact.with_file_name(format!("{name}.build-environment-sha")), environment_sha.as_str(), "build-crate-environment-stamp-write-failed"),
            ] {
                let bytes = format!("{value}\n");
                if scratch { remove_staging_file(&path, key)?; }
                let written = std::cell::Cell::new(false);
                staging_atom("build-crate-stamp", "write-file", &path, key,
                    || {
                        if !written.get() { return Ok(false); }
                        let meta = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
                        Ok(meta.file_type().is_file() && meta.mode() & 0o7777 == 0o644
                            && (scratch || (meta.uid() == owner.uid() && meta.gid() == owner.gid()))
                            && std::fs::read(&path).map_err(|e| e.to_string())? == bytes.as_bytes())
                    },
                    |auth, key| {
                        crate::atoms::r#do::write_file::file_write(&auth, *key, &path, bytes.as_bytes(),
                            crate::atoms::r#do::write_file::FileWriteOptions {
                                write_bytes: true, mode: Some(0o644),
                                uid: if scratch { None } else { Some(owner.uid()) },
                                gid: if scratch { None } else { Some(owner.gid()) }, backup_to: None,
                            }).map_err(|e| format!("{signal}: {e}"))?;
                        written.set(true);
                        Ok(())
                    },
                )?;
            }
        }
        Ok(())
    })();
    let after = observe()?;
    crate::atoms::attest::build_crate::attest(log, Some(&movement), source_build_sha, installed_build_sha,
        after.artifact_present, cwd, bearer, environment)?;
    if staging.is_err() || !movement.ok || !after.identity_matches() {
        crate::atoms::r#do::build_crate::failure(log, artifact, source_build_sha, &before, &after, movement.ok)?;
        return Err(staging.err().unwrap_or_else(|| "build-crate-act-did-not-converge".into()));
    }
    Ok(Some(movement))
}

// Each envelope authorizes one named filesystem primitive; the outer shadow owns rollback.
fn staging_atom(
    transition: &str, atom: &str, path: &Path, key: &atoms::r#do::InvocationKey,
    mut current: impl FnMut() -> Result<bool, String>,
    act: impl FnOnce(ActionAuthorization, &atoms::r#do::InvocationKey) -> Result<(), String>,
) -> Result<(), String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    let mut envelope = AtomEnvelope::for_active_press(transition, serde_json::json!({"path": path}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "build-crate", atom, "",
    ));
    comparison::execute_envelope_once(&mut envelope, Some(key),
        || Ok(serde_json::json!({"current": current()?})),
        |observed| Ok(if observed["current"] == true { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |auth, key, _, _, _| { act(auth, key)?; Ok(serde_json::Value::Null) },
        |_, _, _| Ok(()),
    )?;
    if !current()? { return Err(format!("{transition}-act-did-not-converge")); }
    Ok(())
}

fn remove_staging_file(path: &Path, key: &atoms::r#do::InvocationKey) -> Result<(), String> {
    let absent = || match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(format!("build-crate-staging-stat-failed {}: {e}", path.display())),
    };
    if !absent()? {
        staging_atom("build-crate-remove", "remove-file", path, key, absent,
            |auth, key| crate::atoms::r#do::remove_file::remove_file(&auth, *key, path)
                .map_err(|e| format!("build-crate-staging-remove-failed {}: {e}", path.display())),
        )?;
    }
    Ok(())
}

pub(crate) fn run(
    cwd: &Path,
    source_build_sha: &str,
    installed_build_sha: Option<&str>,
    installed_binary: &Path,
    apply: bool,
    timeout_secs: u64,
    log: &Path,
    bearer: &str,
) -> Result<bool, String> {
    Ok(run_build(
        cwd,
        source_build_sha,
        installed_build_sha,
        installed_binary,
        installed_binary,
        apply,
        &[],
        timeout_secs,
        log,
        bearer,
        None,
    )?
    .is_none_or(|result| result.ok))
}
