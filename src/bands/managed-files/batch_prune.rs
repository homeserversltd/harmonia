use crate::atoms::r#do::ritual::SudoersSnapshotPreimage;
use crate::atoms::r#do::transaction::UpdatePlan;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::{ffi::{CStr, CString, OsStr, OsString}, fs, io::{Read, Seek, SeekFrom}, os::unix::{ffi::{OsStrExt, OsStringExt}, io::{AsRawFd, FromRawFd}}, time::{SystemTime, UNIX_EPOCH}};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub(crate) struct SudoersPruneResult {
    pub(crate) ok: bool,
    pub(crate) changed: bool,
    pub(crate) message: String,
}

#[cfg(target_os = "linux")]
struct SudoersPruneCandidate {
    name: OsString,
    display_name: String,
    device: u64,
    inode: u64,
    size: i64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    bytes: Vec<u8>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    sha256: String,
    backup_file: String,
    final_state: String,
    final_detail: Option<String>,
    opened: Option<fs::File>,
}

#[cfg(target_os = "linux")]
struct SudoersRestoreOutcome {
    index: usize,
    name: String,
    restored: bool,
    detail: String,
}

#[cfg(target_os = "linux")]
pub(crate) fn prune_unselected_sudoers<F>(
    target_root: &Path,
    selected_names: &[String],
    module_dir: &Path,
    step_id: &str,
    validator_program: &str,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    validator: &mut F,
) -> Result<SudoersPruneResult, String>
where
    F: FnMut(&str, &[&str], u64) -> crate::CmdResult,
{
    if apply && crate::atoms::os::effective_uid() != 0 {
        return Err("validated-sudoers-prune-root-required".into());
    }
    if module_dir.starts_with(target_root) {
        return Err("validated-sudoers-prune-receipt-inside-target-refused".into());
    }
    let target_dir = open_sudoers_directory(target_root)?;
    let selected = selected_names
        .iter()
        .map(|name| name.as_bytes().to_vec())
        .collect::<BTreeSet<_>>();
    let mut candidates = scan_sudoers_prune_candidates(&target_dir, target_root, &selected, apply)?;
    let planned = candidates
        .iter()
        .map(|candidate| candidate.display_name.clone())
        .collect::<Vec<_>>();
    if !apply {
        if !planned.is_empty() {
            let receipt_path = module_dir.join(format!("{step_id}-sudoers-prune-report.json"));
            crate::atoms::attest::write_json_atomic(
                &receipt_path,
                &serde_json::json!({
                    "step_id": step_id,
                    "mode": "report-only",
                    "planned_prunes": planned,
                    "planned_prune_name_bytes_hex": candidates
                        .iter()
                        .map(|candidate| bytes_hex(candidate.name.as_bytes()))
                        .collect::<Vec<_>>(),
                    "target_root": target_root.display().to_string(),
                    "target_unchanged": true,
                }),
            )
            .map_err(|error| {
                format!(
                    "validated-sudoers-prune-report-receipt-write-failed path={} {error}",
                    receipt_path.display()
                )
            })?;
        }
        return Ok(SudoersPruneResult {
            ok: true,
            changed: false,
            message: format!(
                "report-only planned-prunes={}; target-unchanged",
                if planned.is_empty() {
                    "none".to_string()
                } else {
                    planned.join(",")
                }
            ),
        });
    }
    if planned.is_empty() {
        return Ok(SudoersPruneResult {
            ok: true,
            changed: false,
            message: "applied planned-prunes=none; no-unlink; visudo-not-needed".into(),
        });
    }
    if invocation.is_none() {
        return Err("validated-sudoers-prune-invocation-required".into());
    }
    let (receipt_path, receipt_dir) = create_sudoers_prune_receipt_dir(module_dir, target_root)?;
    for (index, candidate) in candidates.iter_mut().enumerate() {
        candidate.backup_file = format!("pruned-{index:04}.bin");
        write_private_receipt_file(&receipt_dir, &receipt_path, &candidate.backup_file, &candidate.bytes, true)
            .map_err(|error| {
                format!(
                    "validated-sudoers-prune-backup-write-failed path={} receipt={} {error}",
                    target_root.join(&candidate.name).display(),
                    receipt_path.display()
                )
            })?;
        verify_private_backup(&receipt_dir, candidate).map_err(|error| {
            format!(
                "validated-sudoers-prune-backup-verify-failed path={} receipt={} {error}",
                target_root.join(&candidate.name).display(),
                receipt_path.display()
            )
        })?;
    }
    write_sudoers_prune_manifest(
        &receipt_dir,
        &receipt_path,
        target_root,
        &candidates,
        "prepared",
        None,
        &[],
    )
    .map_err(|error| {
        format!(
            "validated-sudoers-prune-receipt-write-failed receipt={} {error}",
            receipt_path.display()
        )
    })?;
    sync_directory(&receipt_dir).map_err(|error| {
        format!(
            "validated-sudoers-prune-receipt-sync-failed receipt={} {error}",
            receipt_path.display()
        )
    })?;

    let mut removed = Vec::new();
    for index in 0..candidates.len() {
        let unlink_result = {
            let candidate = &candidates[index];
            unlink_sudoers_name(invocation, &target_dir, target_root, candidate)
        };
        if let Err((error, rollback_incomplete)) = unlink_result {
            let failed_path = target_root
                .join(&candidates[index].name)
                .display()
                .to_string();
            let mut restorations = Vec::new();
            if rollback_incomplete {
                let candidate = &candidates[index];
                let outcome = if verify_sudoers_candidate_unchanged(&target_dir, candidate).is_ok() {
                    SudoersRestoreOutcome { index, name: candidate.display_name.clone(), restored: true, detail: "original-image-intact".into() }
                } else {
                    restore_sudoers_candidate(invocation, &target_dir, target_root, candidate, index)
                };
                restorations.push(outcome);
            }
            restorations.extend(restore_sudoers_candidates(invocation, &target_dir, target_root, &candidates, &removed));
            if let Err(sync_error) = sync_directory(&target_dir) {
                for restoration in &mut restorations {
                    restoration.restored = false;
                    restoration.detail = format!("{}; directory-sync-failed={sync_error}", restoration.detail);
                }
            }
            apply_sudoers_restoration_states(&mut candidates, &restorations);
            let recovery_incomplete = restorations.iter().any(|restore| !restore.restored);
            let receipt_error = write_sudoers_prune_manifest(
                &receipt_dir,
                &receipt_path,
                target_root,
                &candidates,
                if recovery_incomplete { "unlink-failed-recovery-incomplete" } else { "unlink-failed-restored" },
                None,
                &restorations,
            )
            .err();
            return Ok(SudoersPruneResult {
                ok: false,
                changed: recovery_incomplete,
                message: format!(
                    "prune-refused path={failed_path} reason={error}; {}; backup-receipt={}; receipt-finalize={}",
                    format_sudoers_restorations(&restorations),
                    receipt_path.display(),
                    receipt_error.as_deref().unwrap_or("written")
                ),
            });
        }
        removed.push(index);
        candidates[index].final_state = "removed".into();
        candidates[index].final_detail = None;
    }
    if let Err(error) = sync_directory(&target_dir) {
        let restorations = restore_sudoers_candidates(invocation, &target_dir, target_root, &candidates, &removed);
        apply_sudoers_restoration_states(&mut candidates, &restorations);
        let receipt_error = write_sudoers_prune_manifest(
            &receipt_dir,
            &receipt_path,
            target_root,
            &candidates,
            "target-sync-failed-restored",
            None,
            &restorations,
        )
        .err();
        return Ok(SudoersPruneResult {
            ok: false,
            changed: restorations.iter().any(|restore| !restore.restored),
            message: format!(
                "prune-refused after-unlink-directory-sync-failed={error}; {}; backup-receipt={}; receipt-finalize={}",
                format_sudoers_restorations(&restorations),
                receipt_path.display(),
                receipt_error.as_deref().unwrap_or("written")
            ),
        });
    }

    let validation = validator(validator_program, &["-c"], 30);
    let validation_receipt = crate::write_command_receipt(
        module_dir,
        &format!("{step_id}-unselected-prune-validation"),
        &validation,
    );
    let validation_accepted = validation.ok && validation.stderr.is_empty();
    let validation_diagnostic = if validation_receipt.is_err() {
        Some("whole-tree validation command receipt could not be written".to_string())
    } else if !validation.ok && !validation.stderr.is_empty() {
        Some(format!(
            "visudo -c rejected exit_code={} and emitted stderr diagnostics",
            validation.code
        ))
    } else if !validation.ok {
        Some(format!("visudo -c rejected exit_code={}", validation.code))
    } else if !validation.stderr.is_empty() {
        Some(format!(
            "visudo -c emitted stderr diagnostics despite exit_code={} (stderr must be empty)",
            validation.code
        ))
    } else {
        None
    };
    let validation_value = serde_json::json!({
        "attempted": true,
        "program": validator_program,
        "args": ["-c"],
        "ok": validation.ok,
        "exit_code": validation.code,
        "stderr": validation.stderr.as_str(),
        "stderr_diagnostics_present": !validation.stderr.is_empty(),
        "accepted": validation_accepted && validation_receipt.is_ok(),
        "diagnostic": validation_diagnostic.as_deref(),
        "command_receipt_written": validation_receipt.is_ok(),
        "command_receipt_error": validation_receipt.as_ref().err(),
    });
    if !validation.ok || !validation.stderr.is_empty() || validation_receipt.is_err() {
        let restorations = restore_sudoers_candidates(invocation, &target_dir, target_root, &candidates, &removed);
        apply_sudoers_restoration_states(&mut candidates, &restorations);
        let status = if validation_receipt.is_err() {
            "validation-receipt-write-failed-restored"
        } else if validation.ok && !validation.stderr.is_empty() {
            "visudo-diagnostics-rejected-restored"
        } else {
            "visudo-rejected-restored"
        };
        let manifest_error = write_sudoers_prune_manifest(
            &receipt_dir,
            &receipt_path,
            target_root,
            &candidates,
            status,
            Some(&validation_value),
            &restorations,
        )
        .err();
        let validation_reason =
            validation_diagnostic.unwrap_or_else(|| "whole-tree validation rejected".to_string());
        return Ok(SudoersPruneResult {
            ok: false,
            changed: restorations.iter().any(|restore| !restore.restored),
            message: format!(
                "prune-refused names={}; {validation_reason}; {}; backup-receipt={}; receipt-finalize={}",
                planned.join(","),
                format_sudoers_restorations(&restorations),
                receipt_path.display(),
                manifest_error.as_deref().unwrap_or("written")
            ),
        });
    }

    if let Err(error) = write_sudoers_prune_manifest(
        &receipt_dir,
        &receipt_path,
        target_root,
        &candidates,
        "visudo-passed-prunes-retained",
        Some(&validation_value),
        &[],
    ) {
        let restorations = restore_sudoers_candidates(invocation, &target_dir, target_root, &candidates, &removed);
        apply_sudoers_restoration_states(&mut candidates, &restorations);
        let recovery_receipt = write_sudoers_prune_manifest(
            &receipt_dir,
            &receipt_path,
            target_root,
            &candidates,
            "receipt-finalization-failed-restored",
            Some(&validation_value),
            &restorations,
        )
        .err();
        return Ok(SudoersPruneResult {
            ok: false,
            changed: restorations.iter().any(|restore| !restore.restored),
            message: format!(
                "prune-refused receipt-finalization-failed={error}; {}; backup-receipt={}; recovery-receipt={}",
                format_sudoers_restorations(&restorations),
                receipt_path.display(),
                recovery_receipt.as_deref().unwrap_or("written")
            ),
        });
    }

    Ok(SudoersPruneResult {
        ok: true,
        changed: true,
        message: format!(
            "pruned={}; visudo -c passed; backup-receipt={}",
            planned.join(","),
            receipt_path.display()
        ),
    })
}

#[cfg(target_os = "linux")]
fn open_sudoers_directory(path: &Path) -> Result<fs::File, String> {
    let path_c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("validated-sudoers-directory-invalid {}", path.display()))?;
    let fd = unsafe {
        libc::open(
            path_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "validated-sudoers-directory-open-failed {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let directory = unsafe { fs::File::from_raw_fd(fd) };
    let metadata = fstat_fd(directory.as_raw_fd()).map_err(|error| {
        format!(
            "validated-sudoers-directory-stat-failed {}: {error}",
            path.display()
        )
    })?;
    if !is_regular_directory(&metadata) {
        return Err(format!(
            "validated-sudoers-directory-refused {}",
            path.display()
        ));
    }
    Ok(directory)
}

#[cfg(target_os = "linux")]
fn is_regular_directory(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFDIR
}

#[cfg(target_os = "linux")]
fn read_sudoers_directory_names(
    directory: &fs::File,
    path: &Path,
) -> Result<Vec<OsString>, String> {
    let duplicate = unsafe { libc::dup(directory.as_raw_fd()) };
    if duplicate < 0 {
        return Err(format!(
            "validated-sudoers-directory-dup-failed {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(duplicate) };
        return Err(format!(
            "validated-sudoers-directory-read-open-failed {}: {error}",
            path.display()
        ));
    }
    let mut names = Vec::new();
    loop {
        unsafe { *libc::__errno_location() = 0 };
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = unsafe { *libc::__errno_location() };
            if error != 0 {
                unsafe { libc::closedir(stream) };
                return Err(format!(
                    "validated-sudoers-directory-read-failed {}: {}",
                    path.display(),
                    std::io::Error::from_raw_os_error(error)
                ));
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name.to_vec()));
        }
    }
    unsafe { libc::closedir(stream) };
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

#[cfg(target_os = "linux")]
fn fstat_fd(fd: i32) -> std::io::Result<libc::stat> {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat)
}

#[cfg(target_os = "linux")]
fn fstatat_nofollow(directory: &fs::File, name: &OsStr) -> std::io::Result<libc::stat> {
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in filename"))?;
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name_c.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat)
}

#[cfg(target_os = "linux")]
fn same_stat_version(left: &libc::stat, right: &libc::stat) -> bool {
    left.st_dev == right.st_dev
        && left.st_ino == right.st_ino
        && left.st_mode == right.st_mode
        && left.st_uid == right.st_uid
        && left.st_gid == right.st_gid
        && left.st_size == right.st_size
        && left.st_mtime == right.st_mtime
        && left.st_mtime_nsec == right.st_mtime_nsec
        && left.st_ctime == right.st_ctime
        && left.st_ctime_nsec == right.st_ctime_nsec
}

pub(crate) fn projection_sudoers_preimages(
    plan: &UpdatePlan,
    safe_modules: &BTreeSet<String>,
) -> Result<Vec<SudoersSnapshotPreimage>, String> {
    // All planned sudoers names are excluded from supplemental preimages,
    // including names owned by developer-mode modules.
    let sudoers_targets = plan
        .targets
        .iter()
        .filter(|target| target.member == "sudoers")
        .collect::<Vec<_>>();
    let sudoers_step_will_run = safe_modules.contains("sudoers")
        && (plan.member_modules.get("sudoers").is_some_and(|modules| modules.iter().any(|module| module == "sudoers"))
            || sudoers_targets.iter().any(|target| target.module == "sudoers"));
    if !sudoers_step_will_run {
        return Ok(Vec::new());
    }
    let selected_names = sudoers_targets
        .iter()
        .map(|target| {
            if target.path.parent() != Some(Path::new("/etc/sudoers.d")) {
                return Err(format!(
                    "update-set-sudoers-target-invalid {}",
                    target.path.display()
                ));
            }
            target
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .ok_or_else(|| {
                    format!(
                        "update-set-sudoers-target-invalid {}",
                        target.path.display()
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    snapshot_unselected_sudoers_preimages(Path::new("/etc/sudoers.d"), &selected_names)
}

/// Read only the unselected regular Caduceus fragments through the already
/// opened sudoers directory. The prune actuator retains its own behavior.
#[cfg(target_os = "linux")]
fn snapshot_unselected_sudoers_preimages(
    target_root: &Path,
    selected_names: &[String],
) -> Result<Vec<SudoersSnapshotPreimage>, String> {
    let directory = open_sudoers_directory(target_root)?;
    let selected = selected_names
        .iter()
        .map(|name| name.as_bytes().to_vec())
        .collect::<BTreeSet<_>>();
    let mut preimages = Vec::new();
    for name in read_sudoers_directory_names(&directory, target_root)? {
        if !name.as_bytes().starts_with(b"caduceus-") || selected.contains(name.as_bytes()) {
            continue;
        }
        let path = target_root.join(&name);
        let path_display = path.display().to_string();
        let initial = fstatat_nofollow(&directory, &name).map_err(|error| {
            format!("validated-sudoers-snapshot-observe-failed {path_display}: {error}")
        })?;
        if initial.st_mode & libc::S_IFMT != libc::S_IFREG {
            continue;
        }
        let name_c = CString::new(name.as_bytes())
            .map_err(|_| format!("validated-sudoers-snapshot-invalid-name {path_display}"))?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(format!(
                "validated-sudoers-snapshot-open-nofollow-failed {path_display}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        let opened = fstat_fd(file.as_raw_fd()).map_err(|error| {
            format!("validated-sudoers-snapshot-file-stat-failed {path_display}: {error}")
        })?;
        if opened.st_mode & libc::S_IFMT != libc::S_IFREG || !same_stat_version(&initial, &opened) {
            return Err(format!(
                "validated-sudoers-snapshot-file-changed-before-read {path_display}"
            ));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|error| {
            format!("validated-sudoers-snapshot-file-read-failed {path_display}: {error}")
        })?;
        let after_read = fstat_fd(file.as_raw_fd()).map_err(|error| {
            format!("validated-sudoers-snapshot-file-stat-failed {path_display}: {error}")
        })?;
        if !same_stat_version(&opened, &after_read) {
            return Err(format!(
                "validated-sudoers-snapshot-file-changed-during-read {path_display}"
            ));
        }
        preimages.push(SudoersSnapshotPreimage {
            path,
            bytes,
            mode: initial.st_mode as u32,
            uid: initial.st_uid as u32,
            gid: initial.st_gid as u32,
        });
    }
    Ok(preimages)
}

#[cfg(not(target_os = "linux"))]
fn snapshot_unselected_sudoers_preimages(
    _target_root: &Path,
    _selected_names: &[String],
) -> Result<Vec<SudoersSnapshotPreimage>, String> {
    Err("validated-sudoers-snapshot-unsupported-platform".into())
}

#[cfg(target_os = "linux")]
fn scan_sudoers_prune_candidates(
    directory: &fs::File,
    target_root: &Path,
    selected: &BTreeSet<Vec<u8>>,
    capture_bytes: bool,
) -> Result<Vec<SudoersPruneCandidate>, String> {
    let mut candidates = Vec::new();
    for name in read_sudoers_directory_names(directory, target_root)? {
        if !name.as_bytes().starts_with(b"caduceus-") {
            continue;
        }
        let full_path = target_root.join(&name);
        let path_display = full_path.display().to_string();
        let initial = fstatat_nofollow(directory, &name).map_err(|error| {
            format!("validated-sudoers-prune-observe-failed {path_display}: {error}")
        })?;
        if initial.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(format!(
                "validated-sudoers-prune-nonregular-refused {path_display}; no-unlinks-attempted"
            ));
        }
        if selected.contains(name.as_bytes()) {
            continue;
        }
        let (bytes, xattrs, sha256, opened) = if capture_bytes {
            let name_c = CString::new(name.as_bytes()).map_err(|_| {
                format!("validated-sudoers-prune-invalid-name-refused {path_display}")
            })?;
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "validated-sudoers-prune-open-nofollow-failed {path_display}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            let opened_stat = fstat_fd(file.as_raw_fd()).map_err(|error| {
                format!("validated-sudoers-prune-file-stat-failed {path_display}: {error}")
            })?;
            if opened_stat.st_mode & libc::S_IFMT != libc::S_IFREG
                || !same_stat_version(&initial, &opened_stat)
            {
                return Err(format!(
                    "validated-sudoers-prune-file-changed-before-backup {path_display}; no-unlinks-attempted"
                ));
            }
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(|error| {
                format!("validated-sudoers-prune-file-read-failed {path_display}: {error}")
            })?;
            let xattrs = crate::atoms::ask::list_fd_xattrs(&file).map_err(|error| {
                format!("validated-sudoers-prune-xattrs-read-failed {path_display}: {error}")
            })?;
            let after_read = fstat_fd(file.as_raw_fd()).map_err(|error| {
                format!("validated-sudoers-prune-file-stat-failed {path_display}: {error}")
            })?;
            if !same_stat_version(&opened_stat, &after_read) {
                return Err(format!(
                    "validated-sudoers-prune-file-changed-during-backup {path_display}; no-unlinks-attempted"
                ));
            }
            let sha256 = sha256_hex(&bytes);
            (bytes, xattrs, sha256, Some(file))
        } else {
            (Vec::new(), Vec::new(), String::new(), None)
        };
        candidates.push(SudoersPruneCandidate {
            name: name.clone(),
            display_name: name.to_string_lossy().into_owned(),
            device: initial.st_dev as u64,
            inode: initial.st_ino as u64,
            size: initial.st_size,
            mode: (initial.st_mode as u32) & 0o7777,
            uid: initial.st_uid as u32,
            gid: initial.st_gid as u32,
            mtime: initial.st_mtime,
            mtime_nsec: initial.st_mtime_nsec,
            ctime: initial.st_ctime,
            ctime_nsec: initial.st_ctime_nsec,
            bytes,
            xattrs,
            sha256,
            backup_file: String::new(),
            final_state: "untouched".into(),
            final_detail: None,
            opened,
        });
    }
    Ok(candidates)
}

#[cfg(target_os = "linux")]
fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(target_os = "linux")]
fn create_sudoers_prune_receipt_dir(
    module_dir: &Path,
    target_root: &Path,
) -> Result<(PathBuf, fs::File), String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("validated-sudoers-prune-receipt-clock-failed: {error}"))?
        .as_nanos();
    let receipt_path = module_dir.join(format!(".sudoers-prune-{}-{nonce}", std::process::id()));
    if receipt_path.starts_with(target_root) || target_root.starts_with(&receipt_path) {
        return Err("validated-sudoers-prune-receipt-outside-target-refused".into());
    }
    let parent = open_sudoers_directory(module_dir)?;
    let name = receipt_path.file_name().ok_or_else(|| "validated-sudoers-prune-receipt-name-invalid".to_string())?;
    let directory = crate::atoms::attest::engine_at_make_dir(&parent, name, 0o700, Some(&receipt_path)).map_err(|error| {
        format!(
            "validated-sudoers-prune-receipt-dir-create-failed {}: {error}",
            receipt_path.display()
        )
    })?;
    crate::atoms::attest::engine_fd_owner(&directory, 0, 0, Some(&receipt_path))
        .and_then(|()| crate::atoms::attest::engine_fd_mode(&directory, 0o700, Some(&receipt_path)))
        .map_err(|error| format!("validated-sudoers-prune-receipt-dir-protect-failed {}: {error}", receipt_path.display()))?;
    let stat = fstat_fd(directory.as_raw_fd()).map_err(|error| {
        format!(
            "validated-sudoers-prune-receipt-dir-stat-failed {}: {error}",
            receipt_path.display()
        )
    })?;
    if stat.st_uid != 0 || stat.st_gid != 0 || (stat.st_mode as u32) & 0o7777 != 0o700 {
        return Err(format!(
            "validated-sudoers-prune-receipt-dir-not-root-only {}",
            receipt_path.display()
        ));
    }
    Ok((receipt_path, directory))
}

#[cfg(target_os = "linux")]
fn write_private_receipt_file(
    directory: &fs::File,
    receipt_path: &Path,
    name: &str,
    bytes: &[u8],
    create_new: bool,
) -> Result<(), String> {
    let record = receipt_path.join(name);
    let file = if create_new {
        crate::atoms::attest::engine_at_create_new(directory, OsStr::new(name), 0o600, Some(&record))
    } else {
        crate::atoms::attest::engine_at_open_write(directory, OsStr::new(name))
    }.map_err(|error| format!("openat {name}: {error}"))?;
    crate::atoms::attest::engine_fd_write(&file, bytes, Some(&record))
        .map_err(|error| format!("write {name}: {error}"))?;
    crate::atoms::attest::engine_fd_owner(&file, 0, 0, Some(&record))
        .and_then(|()| crate::atoms::attest::engine_fd_mode(&file, 0o600, Some(&record)))
        .map_err(|error| format!("protect {name}: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("sync {name}: {error}"))
}

#[cfg(target_os = "linux")]
fn verify_private_backup(
    directory: &fs::File,
    candidate: &SudoersPruneCandidate,
) -> Result<(), String> {
    let name_c = CString::new(candidate.backup_file.as_str())
        .map_err(|_| "validated-sudoers-prune-backup-name-invalid".to_string())?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let mut backup = unsafe { fs::File::from_raw_fd(fd) };
    let stat = fstat_fd(backup.as_raw_fd()).map_err(|error| error.to_string())?;
    if stat.st_uid != 0
        || stat.st_gid != 0
        || (stat.st_mode as u32) & 0o7777 != 0o600
        || stat.st_mode & libc::S_IFMT != libc::S_IFREG
    {
        return Err("backup-not-root-only-regular-file".into());
    }
    let mut bytes = Vec::new();
    backup
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes != candidate.bytes || sha256_hex(&bytes) != candidate.sha256 {
        return Err("backup-bytes-or-sha256-mismatch".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sudoers_prune_manifest_value(
    receipt_path: &Path,
    target_root: &Path,
    candidates: &[SudoersPruneCandidate],
    status: &str,
    validation: Option<&serde_json::Value>,
    restorations: &[SudoersRestoreOutcome],
) -> serde_json::Value {
    let entries = candidates
        .iter()
        .map(|candidate| {
            serde_json::json!({
                "name": candidate.display_name,
                "name_bytes_hex": bytes_hex(candidate.name.as_bytes()),
                "backup_file": candidate.backup_file,
                "record_path": receipt_path.join(&candidate.backup_file).display().to_string(),
                "bytes": candidate.bytes.len(),
                "mode": candidate.mode,
                "uid": candidate.uid,
                "gid": candidate.gid,
                "xattrs_hex": candidate.xattrs.iter().map(|(name, value)| serde_json::json!({"name": bytes_hex(name), "value": bytes_hex(value)})).collect::<Vec<_>>(),
                "sha256": candidate.sha256,
                "final_state": candidate.final_state,
                "final_detail": candidate.final_detail,
            })
        })
        .collect::<Vec<_>>();
    let restore_values = restorations
        .iter()
        .map(|restore| {
            serde_json::json!({
                "name": restore.name,
                "restored": restore.restored,
                "outcome": restore.detail,
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "target_root": target_root.display().to_string(),
        "status": status,
        "entries": entries,
        "validation": validation,
        "restoration": restore_values,
    })
}

#[cfg(target_os = "linux")]
fn write_sudoers_prune_manifest(
    directory: &fs::File,
    receipt_path: &Path,
    target_root: &Path,
    candidates: &[SudoersPruneCandidate],
    status: &str,
    validation: Option<&serde_json::Value>,
    restorations: &[SudoersRestoreOutcome],
) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(&sudoers_prune_manifest_value(
        receipt_path,
        target_root,
        candidates,
        status,
        validation,
        restorations,
    ))
    .map_err(|error| format!("manifest-serialize: {error}"))?;
    bytes.push(b'\n');
    write_private_receipt_file(directory, receipt_path, "run.json", &bytes, status == "prepared")?;
    sync_directory(directory)
}

#[cfg(target_os = "linux")]
fn bytes_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(target_os = "linux")]
fn sync_directory(directory: &fs::File) -> Result<(), String> {
    crate::atoms::attest::sync_engine_dir(directory).map_err(|error| error.to_string())
}

#[cfg(target_os = "linux")]
fn verify_sudoers_candidate_unchanged(
    directory: &fs::File,
    candidate: &SudoersPruneCandidate,
) -> Result<CString, String> {
    let current = fstatat_nofollow(directory, &candidate.name).map_err(|error| {
        format!(
            "validated-sudoers-prune-recheck-failed {}: {error}",
            candidate.display_name
        )
    })?;
    let opened = candidate.opened.as_ref().ok_or_else(|| {
        format!(
            "validated-sudoers-prune-open-handle-missing {}",
            candidate.display_name
        )
    })?;
    let descriptor = fstat_fd(opened.as_raw_fd()).map_err(|error| {
        format!(
            "validated-sudoers-prune-descriptor-recheck-failed {}: {error}",
            candidate.display_name
        )
    })?;
    if current.st_mode & libc::S_IFMT != libc::S_IFREG
        || !same_candidate_stat(&current, candidate)
        || !same_candidate_stat(&descriptor, candidate)
    {
        return Err(format!(
            "validated-sudoers-prune-path-changed-before-unlink {}",
            candidate.display_name
        ));
    }
    let mut verify = opened.try_clone().map_err(|error| {
        format!(
            "validated-sudoers-prune-handle-clone-failed {}: {error}",
            candidate.display_name
        )
    })?;
    verify.seek(SeekFrom::Start(0)).map_err(|error| {
        format!(
            "validated-sudoers-prune-rewind-failed {}: {error}",
            candidate.display_name
        )
    })?;
    let mut bytes = Vec::new();
    verify.read_to_end(&mut bytes).map_err(|error| {
        format!(
            "validated-sudoers-prune-recheck-read-failed {}: {error}",
            candidate.display_name
        )
    })?;
    let after_read = fstat_fd(opened.as_raw_fd()).map_err(|error| {
        format!(
            "validated-sudoers-prune-descriptor-recheck-failed {}: {error}",
            candidate.display_name
        )
    })?;
    if bytes != candidate.bytes
        || sha256_hex(&bytes) != candidate.sha256
        || crate::atoms::ask::list_fd_xattrs(opened).map_err(|error| error.to_string())? != candidate.xattrs
        || !same_candidate_stat(&after_read, candidate)
    {
        return Err(format!(
            "validated-sudoers-prune-bytes-changed-before-unlink {}",
            candidate.display_name
        ));
    }
    CString::new(candidate.name.as_bytes()).map_err(|_| {
        format!(
            "validated-sudoers-prune-invalid-name-refused {}",
            candidate.display_name
        )
    })
}

#[cfg(target_os = "linux")]
fn same_candidate_stat(stat: &libc::stat, candidate: &SudoersPruneCandidate) -> bool {
    stat.st_dev as u64 == candidate.device
        && stat.st_ino as u64 == candidate.inode
        && stat.st_size == candidate.size
        && (stat.st_mode as u32) & 0o7777 == candidate.mode
        && stat.st_uid as u32 == candidate.uid
        && stat.st_gid as u32 == candidate.gid
        && stat.st_mtime == candidate.mtime
        && stat.st_mtime_nsec == candidate.mtime_nsec
        && stat.st_ctime == candidate.ctime
        && stat.st_ctime_nsec == candidate.ctime_nsec
}

#[cfg(target_os = "linux")]
fn unlink_sudoers_name(
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    directory: &fs::File,
    target_root: &Path,
    candidate: &SudoersPruneCandidate,
) -> Result<(), (String, bool)> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use serde_json::json;
    let record = target_root.join(&candidate.name);
    let mut envelope = AtomEnvelope::for_active_press("remove-file", json!({"path":record.display().to_string(),"path_bytes_hex":bytes_hex(record.as_os_str().as_bytes())}), true);
    let mut stamp = crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", "remove-file", "");
    stamp.touched.push(json!({"path":record.display().to_string(),"path_bytes_hex":bytes_hex(record.as_os_str().as_bytes())}));
    envelope.set_stamp_template(stamp);
    let result = crate::atoms::comparison::execute_envelope(
        &mut envelope, invocation,
        || match fstatat_nofollow(directory, &candidate.name) {
            Ok(_) => { verify_sudoers_candidate_unchanged(directory, candidate)?; Ok(json!({"present":true})) },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({"present":false})),
            Err(e) => Err(e.to_string()),
        },
        |v| Ok(if v["present"] == false { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null),
        |_, _| Ok(Some(json!({"bytes":candidate.bytes,"mode":candidate.mode,"uid":candidate.uid,"gid":candidate.gid,"xattrs":candidate.xattrs,"device":candidate.device,"inode":candidate.inode}))),
        |authorization, key, _, _, _| {
            verify_sudoers_candidate_unchanged(directory, candidate)?;
            let opened = candidate.opened.as_ref().ok_or("prune-open-handle-missing")?;
            crate::tools::files::internal_unlink_at_checked(authorization, *key, directory, &candidate.name, opened, &record)?;
            Ok(json!("removed"))
        },
        |_, key, _| {
            match fstatat_nofollow(directory, &candidate.name) {
                Ok(_) => { verify_sudoers_candidate_unchanged(directory, candidate)?; Ok(()) },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let outcome = restore_sudoers_candidate(Some(key), directory, target_root, candidate, 0);
                    if outcome.restored { Ok(()) } else { Err(outcome.detail) }
                },
                Err(e) => Err(e.to_string()),
            }
        },
    );
    match result {
        Ok(CompareOutcome::Different) => Ok(()),
        Ok(other) => Err((format!("validated-sudoers-prune-unexpected-outcome-{other:?}"), false)),
        Err(e) => {
            let incomplete = envelope.movement.get("rollback").and_then(|value| value.get("error")).is_some();
            Err((e, incomplete))
        },
    }
}

#[cfg(target_os = "linux")]
fn restore_sudoers_candidates(
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    directory: &fs::File,
    target_root: &Path,
    candidates: &[SudoersPruneCandidate],
    removed: &[usize],
) -> Vec<SudoersRestoreOutcome> {
    let mut outcomes = removed
        .iter()
        .rev()
        .map(|index| restore_sudoers_candidate(invocation, directory, target_root, &candidates[*index], *index))
        .collect::<Vec<_>>();
    if let Err(error) = sync_directory(directory) {
        for outcome in &mut outcomes {
            outcome.restored = false;
            outcome
                .detail
                .push_str(&format!("; directory-sync-failed={error}"));
        }
    }
    outcomes
}

#[cfg(target_os = "linux")]
fn restore_sudoers_candidate(
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    directory: &fs::File,
    target_root: &Path,
    candidate: &SudoersPruneCandidate,
    index: usize,
) -> SudoersRestoreOutcome {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use serde_json::json;
    use std::cell::RefCell;
    let record = target_root.join(&candidate.name);
    let created = RefCell::new(None::<fs::File>);
    let mut envelope = AtomEnvelope::for_active_press("write-file", json!({"path":record.display().to_string(),"path_bytes_hex":bytes_hex(record.as_os_str().as_bytes())}), true);
    let mut stamp = crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", "write-file", "");
    stamp.touched.push(json!({"path":record.display().to_string(),"path_bytes_hex":bytes_hex(record.as_os_str().as_bytes())}));
    envelope.set_stamp_template(stamp);
    let result = crate::atoms::comparison::execute_envelope(
        &mut envelope, invocation,
        || match fstatat_nofollow(directory, &candidate.name) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({"restored":false})),
            Err(e) => Err(e.to_string()),
            Ok(_) => {
                let borrowed = created.borrow();
                let file = borrowed.as_ref().ok_or("restore-foreign-image-refused")?;
                crate::atoms::ask::check_at_identity(directory, &candidate.name, file, &record).map_err(|e| e.to_string())?;
                let mut reader = file.try_clone().map_err(|e| e.to_string())?;
                reader.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                let mut bytes = Vec::new();
                reader.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
                let stat = fstat_fd(file.as_raw_fd()).map_err(|e| e.to_string())?;
                let exact = bytes == candidate.bytes && (stat.st_mode as u32) & 0o7777 == candidate.mode
                    && stat.st_uid as u32 == candidate.uid && stat.st_gid as u32 == candidate.gid
                    && crate::atoms::ask::list_fd_xattrs(file).map_err(|e| e.to_string())? == candidate.xattrs;
                Ok(json!({"restored":exact}))
            },
        },
        |v| Ok(if v["restored"] == true { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null),
        |_, _| Ok(Some(json!({"absent":true}))),
        |authorization, key, _, _, _| {
            match crate::tools::files::internal_restore_at_checked(authorization, *key, directory, &candidate.name, &record, &candidate.bytes, candidate.uid, candidate.gid, candidate.mode, &candidate.xattrs) {
                Ok(file) => { *created.borrow_mut() = Some(file); Ok(json!("restored")) },
                Err(e) => { *created.borrow_mut() = e.created; Err(e.error) },
            }
        },
        |_, key, _| {
            let borrowed = created.borrow();
            if let Some(file) = borrowed.as_ref() {
                cleanup_partial_restore(Some(key), directory, &candidate.name, file, &record)
            } else {
                match fstatat_nofollow(directory, &candidate.name) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    _ => Err("restore-cleanup-unowned-image".into()),
                }
            }
        },
    );
    let (restored, detail) = match result {
        Ok(CompareOutcome::Different) => (true, format!("restored-exact-bytes-mode-owner-xattrs sha256={}", candidate.sha256)),
        Ok(other) => (false, format!("restore-unexpected-outcome-{other:?}")),
        Err(error) => (false, error),
    };
    SudoersRestoreOutcome { index, name: candidate.display_name.clone(), restored, detail }
}

#[cfg(target_os = "linux")]
fn cleanup_partial_restore(
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    directory: &fs::File,
    name: &OsStr,
    opened: &fs::File,
    record: &Path,
) -> Result<(), String> {
    use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
    use serde_json::json;
    let mut envelope = AtomEnvelope::for_active_press("remove-file", json!({"path":record.display().to_string(),"path_bytes_hex":bytes_hex(record.as_os_str().as_bytes())}), true);
    let mut stamp = crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""), crate::deeds::active_step_id().as_deref().unwrap_or(""), "files", "remove-file", "");
    stamp.touched.push(json!({"path":record.display().to_string(),"path_bytes_hex":bytes_hex(record.as_os_str().as_bytes())}));
    envelope.set_stamp_template(stamp);
    let result = crate::atoms::comparison::execute_envelope(
        &mut envelope, invocation,
        || match fstatat_nofollow(directory, name) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({"present":false})),
            Err(e) => Err(e.to_string()),
            Ok(_) => {
                crate::atoms::ask::check_at_identity(directory, name, opened, record).map_err(|e| e.to_string())?;
                Ok(json!({"present":true}))
            },
        },
        |v| Ok(if v["present"] == false { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null),
        |_, _| {
            crate::atoms::ask::check_at_identity(directory, name, opened, record).map_err(|e| e.to_string())?;
            let stat = fstat_fd(opened.as_raw_fd()).map_err(|e| e.to_string())?;
            let mut reader = opened.try_clone().map_err(|e| e.to_string())?;
            reader.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            let xattrs = crate::atoms::ask::list_fd_xattrs(opened).map_err(|e| e.to_string())?;
            Ok(Some(json!({"bytes":bytes,"mode":stat.st_mode,"uid":stat.st_uid,"gid":stat.st_gid,"xattrs":xattrs,"device":stat.st_dev,"inode":stat.st_ino})))
        },
        |authorization, key, _, _, _| {
            crate::tools::files::internal_unlink_at_checked(authorization, *key, directory, name, opened, record)?;
            Ok(json!("partial-restore-removed"))
        },
        |_, _, _| Err("partial-restore-cleanup-rollback-unavailable".into()),
    );
    match result {
        Ok(CompareOutcome::Different | CompareOutcome::Current) => Ok(()),
        Ok(other) => Err(format!("partial-restore-cleanup-unexpected-{other:?}")),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "linux")]
fn apply_sudoers_restoration_states(
    candidates: &mut [SudoersPruneCandidate],
    restorations: &[SudoersRestoreOutcome],
) {
    for restoration in restorations {
        if let Some(candidate) = candidates.get_mut(restoration.index) {
            candidate.final_state = if restoration.restored {
                "restored"
            } else {
                "failed"
            }
            .into();
            candidate.final_detail = Some(restoration.detail.clone());
        }
    }
}

#[cfg(target_os = "linux")]
fn format_sudoers_restorations(restorations: &[SudoersRestoreOutcome]) -> String {
    if restorations.is_empty() {
        return "restore=not-needed".into();
    }
    restorations
        .iter()
        .map(|restore| {
            format!(
                "{}:{} ({})",
                restore.name,
                if restore.restored {
                    "restored"
                } else {
                    "restore-failed"
                },
                restore.detail
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn prune_unselected_sudoers<F>(
    _target_root: &Path,
    _selected_names: &[String],
    _module_dir: &Path,
    _step_id: &str,
    _validator_program: &str,
    _apply: bool,
    _invocation: Option<&crate::atoms::r#do::InvocationKey>,
    _validator: &mut F,
) -> Result<SudoersPruneResult, String>
where
    F: FnMut(&str, &[&str], u64) -> crate::CmdResult,
{
    Err("validated-sudoers-prune-requires-unix-dirfd".into())
}
