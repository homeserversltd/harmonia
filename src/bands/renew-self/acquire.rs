use crate::bands::release_candidates::{engine_release_source_for_candidate, probe_engine_release_candidates, ReleaseCandidateReceiptMode};
use super::*;

pub(crate) fn is_content_seat_failure(signal: &str) -> bool {
    matches!(
        signal,
        "engine-content-seat-move-failed" | "engine-content-seat-head-mismatch"
    )
}

pub(super) fn write_source_possession_receipt(
    receipt_dir: &Path,
    result: &CmdResult,
    source_dir: &Path,
    candidate: &tools::git_artifact::SourceCandidate,
    apply: bool,
) -> Result<(), String> {
    // Source authority is appliance configuration; this receipt records only the
    // resulting owner-lane operation and local destination mechanics.
    write_json(
        &receipt_dir.join("source-possession.json"),
        &json!({
            "schema": "harmonia.command_receipt.v1",
            "name": "source-possession",
            "ok": result.ok,
            "exit_code": result.code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "skipped": result.stdout.contains("skipped=true"),
            "first_missing_signal": if result.ok { "none" } else { "engine-possession-failed" },
        }),
    )?;
    write_json(
        &receipt_dir.join("source-possession-details.json"),
        &json!({
            "schema": "harmonia.source_possession.v1",
            "name": "source-possession-details",
            "ok": result.ok,
            "exit_code": result.code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "first_missing_signal": if result.ok { "none" } else { "engine-possession-failed" },
            "apply": apply,
            "source_authority": "appliance-config-sources",
            "candidate_kind": format!("{:?}", candidate.kind),
            "candidate_locator": candidate.locator,
            "destination": source_dir,
            "read_only_custody": !apply,
            "credential_selector": "validated-and-forwarded",
            "git_bearer": "owner",
        }),
    )
}

pub(super) fn write_bearer_command_receipt(
    receipt_dir: &Path,
    name: &str,
    result: &CmdResult,
    bearer: &str,
) -> Result<(), String> {
    write_json(
        &receipt_dir.join(format!("{name}.json")),
        &json!({
            "schema": "harmonia.command_receipt.v1",
            "name": name,
            "ok": result.ok,
            "exit_code": result.code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "first_missing_signal": if result.ok { "none" } else { "command-failed" },
            "bearer": bearer,
        }),
    )
}

pub(super) fn engine_source_gate_for_component(
    certificate_path: &Path,
    component: &str,
) -> Result<(String, crate::bands::source_authority::SourceResolution), String> {
    let config_path = crate::bands::source_authority::appliance_config_path();
    engine_source_gate_for_component_at(&config_path, certificate_path, component)
}

pub(super) fn engine_source_gate_for_component_at(
    config_path: &Path,
    certificate_path: &Path,
    component: &str,
) -> Result<(String, crate::bands::source_authority::SourceResolution), String> {
    let resolution_receipt = crate::bands::source_authority::resolve_source(
        crate::bands::source_authority::SourceAuthority::ApplianceConfig {
            config_path,
            profile_path: certificate_path,
        },
        component,
        "engine-plane",
        "source-acquisition",
        None,
    );
    if let Some(blocker) = resolution_receipt.blocker {
        if blocker == format!("source-component-undeclared component={component}") {
            return Err(format!(
                "appliance-config-source-absent component={component}"
            ));
        }
        return Err(blocker);
    }
    let resolution = resolution_receipt
        .resolution
        .ok_or_else(|| "engine-source-resolution-blocked".to_string())?;
    Ok((component.to_string(), resolution))
}

pub(super) fn engine_source_gate(
    certificate_path: &Path,
) -> Result<(String, crate::bands::source_authority::SourceResolution), String> {
    engine_source_gate_for_component(certificate_path, crate::COMPILED_COMPONENT)
}

pub(super) fn source_fallback_plan(
    resolution: &crate::bands::source_authority::SourceResolution,
    expected_commit: &str,
) -> crate::tools::git_artifact::SourcePlan {
    crate::bands::source_authority::bridge_acquisition_plan(
        resolution,
        engine_source_root(),
        Some(expected_commit.to_owned()),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ContentSeatObservation {
    pub(super) observed_head: Option<String>,
    pub(super) matches: bool,
    pub(super) move_ok: bool,
    pub(super) changed: bool,
}

pub(crate) fn content_prior_head() -> Option<String> {
    crate::receipts::captured_content_prior_head().flatten()
}

pub(super) fn clear_content_prior_head() {
    crate::receipts::set_content_prior_head(None);
}

pub(super) fn capture_content_prior_head(plan: &crate::tools::git_artifact::SourcePlan, preflight_dir: &Path) -> Result<(), String> {
    capture_content_prior_head_with(preflight_dir, || {
        let observed = crate::atoms::ask::pull_repo::source_head(&plan.destination, &plan.bearer);
        let head = observed
            .ok
            .then(|| observed.stdout.trim().to_owned())
            .filter(|head| crate::atoms::git_artifact::is_lower_hex_sha(head));
        if head.is_none() {
            match crate::atoms::ask::nofollow_metadata(&plan.destination.join(".git")) {
                Ok(_) => return Err("engine-content-prior-head-unobservable".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("engine-content-prior-head-check-failed: {error}")),
            }
        }
        Ok(head)
    })
}

fn capture_content_prior_head_with(
    preflight_dir: &Path,
    observe_prior: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<(), String> {
    // Outer Some marks a capture, including an absent destination head.
    let already_captured = crate::receipts::captured_content_prior_head().is_some();
    if already_captured {
        return Ok(());
    }

    if self_update_reexec_guard_active() {
        let prior = read_self_update_reexec_handoff(preflight_dir)?
            .and_then(|handoff| handoff.prior_head);
        crate::receipts::set_content_prior_head(Some(prior));
        return Ok(());
    }

    let content_seat_path = preflight_dir.join("content-seat.json");
    // A process replacement loses thread-local state; resume only this press's receipt.
    // Its absent/null prior_head is still authoritative, since rereading now could
    // mistake the acquired destination head for the pre-acquisition head.
    let previous = crate::receipts::receipt_run_id(&content_seat_path).and_then(|run_id| {
        crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::ContentSeat, &content_seat_path)
            .or_else(|| crate::atoms::ask::raw_text(&content_seat_path).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()))
            .filter(|seat| seat.get("run_id").and_then(Value::as_str) == Some(run_id.as_str()))
    });
    let prior = if let Some(seat) = previous {
        seat.get("prior_head")
            .and_then(Value::as_str)
            .filter(|head| crate::atoms::git_artifact::is_lower_hex_sha(head))
            .map(str::to_owned)
    } else {
        observe_prior()?
    };
    crate::receipts::set_content_prior_head(Some(prior));
    Ok(())
}

pub(super) fn write_content_seat_observation(
    plan: &crate::tools::git_artifact::SourcePlan,
    expected_head: &str,
    apply: bool,
    outcome: &crate::tools::git_artifact::SourceOutcome,
    preflight_dir: &Path,
) -> Result<ContentSeatObservation, String> {
    let local = crate::atoms::ask::pull_repo::source_head(&plan.destination, &plan.bearer);
    let observed_head = local
        .ok
        .then(|| local.stdout.trim().to_owned())
        .filter(|head| crate::atoms::git_artifact::is_lower_hex_sha(head));
    let matches = outcome.ok && observed_head.as_deref() == Some(expected_head);
    let signal = if !outcome.ok {
        Some("engine-content-seat-move-failed")
    } else if !matches {
        Some("engine-content-seat-head-mismatch")
    } else {
        None
    };
    crate::receipts::write_sibling_receipt(
        &preflight_dir.join("content-seat.json"),
        &json!({
            "schema": "harmonia.engine.content_seat.v1",
            "expected_head": expected_head,
            "requested_ref": plan.reference,
            "expected_commit": plan.expected_commit,
            "prior_head": content_prior_head(),
            "observed_head": observed_head,
            "matches": matches,
            "observed": true,
            "could_change": apply,
            "attempt": if apply { "acquire-exact-source-head" } else { "observe-only" },
            "attempts": outcome.receipt.attempts,
            "final": if matches { "paired" } else { "mismatch" },
            "first_missing_signal": signal,
            "promotion_allowed": signal.is_none(),
            "source_mutation": apply && outcome.changed,
            "promotion": outcome.receipt.promotion,
        }),
        crate::receipts::SiblingReceipt::ContentSeat,
    )?;
    Ok(ContentSeatObservation {
        observed_head,
        matches,
        move_ok: outcome.ok,
        changed: apply && outcome.changed,
    })
}

fn legacy_content_head(root: &Path) -> Option<String> {
    use crate::atoms::{ask::raw_text, git_artifact::is_lower_hex_sha};
    let git = root.join(".git");
    let text = raw_text(&git.join("HEAD")).ok()?;
    let head = text.trim();
    if is_lower_hex_sha(head) {
        return Some(head.to_owned());
    }
    let reference = head.strip_prefix("ref: ")?;
    if !reference.starts_with("refs/") || !reference.split('/').all(|part|
        !part.is_empty() && part != "." && part != "..") {
        return None;
    }
    if let Ok(loose) = raw_text(&git.join(reference)) {
        let loose = loose.trim();
        return is_lower_hex_sha(loose).then(|| loose.to_owned());
    }
    raw_text(&git.join("packed-refs")).ok()?.lines().find_map(|line| {
        let (head, name) = line.split_once(' ')?;
        (name == reference && is_lower_hex_sha(head)).then(|| head.to_owned())
    })
}

fn content_roots_present(root: &Path) -> bool {
    crate::atoms::ask::nofollow_metadata(root).is_ok_and(|meta| meta.is_dir())
        && ["profiles", "shared"].into_iter().all(|name|
            crate::atoms::ask::nofollow_metadata(&root.join(name)).is_ok_and(|meta| meta.is_dir()))
}

fn validate_content_listing(listing: &[u8]) -> Result<(), String> {
    let invalid = "engine-content-archive-member-refused";
    let listing = std::str::from_utf8(listing).map_err(|_| invalid)?;
    let mut entries = std::collections::BTreeSet::new();
    let mut size = 0u64;
    for line in listing.lines() {
        // GNU tar --quoting-style=escape uses backslash for both escaped
        // bytes and literal backslashes. Reject the entire escaped form;
        // only printable names that tar displayed unchanged are admitted.
        // The filename follows five --numeric-owner --full-time fields.
        let mut rest = line;
        let mut fields = [""; 5];
        for field in &mut fields {
            (*field, rest) = rest.split_once(' ').ok_or(invalid)?;
            rest = rest.trim_start_matches(' ');
        }
        let mode = fields[0].as_bytes();
        if mode.len() != 10 || !matches!(mode[0], b'-' | b'd')
            || !mode[1..].iter().all(|byte| matches!(byte, b'r' | b'w' | b'x' | b'-')) {
            return Err(invalid.into());
        }
        size = size.checked_add(fields[2].parse().map_err(|_| invalid)?).ok_or(invalid)?;
        if size > 256 * 1024 * 1024 {
            return Err("engine-content-archive-expanded-size-refused".into());
        }
        let name = if mode[0] == b'd' { rest.strip_suffix('/').unwrap_or(rest) } else { rest };
        let mut parts = name.split('/');
        if !matches!(parts.next(), Some("profiles" | "shared"))
            || parts.any(|part| part.is_empty() || part == "." || part == "..")
            || !name.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'\\' || byte == b' ')
            || (!name.contains('/') && mode[0] != b'd') || !entries.insert(name) {
            return Err(invalid.into());
        }
    }
    if !entries.contains("profiles") || !entries.contains("shared") {
        return Err("engine-content-archive-roots-missing".into());
    }
    Ok(())
}

fn replace_artifact_content_seat(root: &Path, expected_head: &str, archive: &[u8]) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::DirBuilderExt;
    use crate::atoms::attest::{scratch_remove_tree, scratch_temp_dir, scratch_write_new};

    let parent = root.parent().ok_or("engine-content-seat-parent-missing")?;
    let stage = scratch_temp_dir(parent, std::ffi::OsStr::new(".engine-content-"))
        .map_err(|err| format!("engine-content-stage-create-failed: {err}"))?;
    let result = (|| {
        let tarball = stage.join("archive.tar.gz");
        scratch_write_new(&tarball, archive, 0o600)
            .map_err(|err| format!("engine-content-archive-stage-failed: {err}"))?;
        let candidate = stage.join("content");
        std::fs::DirBuilder::new().mode(0o755).create(&candidate)
            .map_err(|err| format!("engine-content-stage-create-failed: {err}"))?;
        let archive_path = tarball.to_str().ok_or("engine-content-stage-path-invalid")?;
        let directory = candidate.to_str().ok_or("engine-content-stage-path-invalid")?;
        let tar = |args: &[&str], limit| crate::atoms::ask::capture_bounded_bytes(
            "/usr/bin/tar", args, &["TAR_OPTIONS", "GZIP", "LC_ALL", "LC_TIME", "LANG", "LANGUAGE"], limit,
        );
        let listing = tar(&["--list", "--verbose", "--gzip", "--absolute-names", "--numeric-owner",
            "--full-time", "--quoting-style=escape", "--file", archive_path], 4 * 1024 * 1024)
            .map_err(|_| "engine-content-archive-list-failed")?;
        validate_content_listing(&listing)?;
        tar(&["--extract", "--gzip", "--no-same-owner", "--no-same-permissions", "--keep-old-files",
            "--file", archive_path, "--directory", directory], 1024)
            .map_err(|_| "engine-content-archive-extract-failed")?;
        if !content_roots_present(&candidate) {
            return Err("engine-content-archive-roots-missing".to_owned());
        }
        scratch_write_new(&candidate.join(crate::bands::stage_profile::ARTIFACT_CONTENT_HEAD),
            format!("{expected_head}\n").as_bytes(), 0o644)
            .map_err(|err| format!("engine-content-marker-write-failed: {err}"))?;

        let flags = match crate::atoms::ask::nofollow_metadata(root) {
            Ok(meta) if meta.is_dir() => {
                let managed = crate::bands::stage_profile::read_artifact_content_head(root)?.is_some()
                    || legacy_content_head(root).is_some();
                if !managed {
                    let mut entries = std::fs::read_dir(root)
                        .map_err(|err| format!("engine-content-seat-read-failed: {err}"))?;
                    if entries.next().is_some() {
                        return Err("engine-content-seat-unrecognized".into());
                    }
                }
                libc::RENAME_EXCHANGE
            }
            Ok(_) => return Err("engine-content-seat-not-directory".into()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => libc::RENAME_NOREPLACE,
            Err(err) => return Err(format!("engine-content-seat-read-failed: {err}")),
        };
        let from = std::ffi::CString::new(candidate.as_os_str().as_bytes()).map_err(|_| "engine-content-stage-path-invalid")?;
        let to = std::ffi::CString::new(root.as_os_str().as_bytes()).map_err(|_| "engine-content-seat-path-invalid")?;
        // The complete directory and marker become visible in one syscall.
        // On failure the old seat stays put; after exchange it sits in stage.
        if unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), flags) } != 0 {
            return Err(format!("engine-content-seat-rename-failed: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    })();
    let cleanup = scratch_remove_tree(&stage);
    if let Err(err) = cleanup {
        eprintln!("engine-content-stage-cleanup-failed path={}: {err}", stage.display());
    }
    result
}

fn observe_or_acquire_content_seat(
    release: Option<&crate::atoms::ask::fetch_artifact::ContentRelease>,
    expected_head: &str,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    preflight_dir: &Path,
) -> Result<ContentSeatObservation, String> {
    use crate::bands::stage_profile::read_artifact_content_head;
    let root = engine_source_root();
    let marker = read_artifact_content_head(&root);
    let (mut head, mut failure) = match marker {
        Ok(head) => (head, None),
        Err(error) => (None, Some(error)),
    };
    if failure.is_none() {
        capture_content_prior_head_with(preflight_dir, || {
            Ok(head.clone().or_else(|| legacy_content_head(&root)))
        })?;
    }
    let mut matches = head.as_deref() == Some(expected_head) && content_roots_present(&root);
    let could_change = apply && !matches && failure.is_none();
    let mut changed = false;
    if could_change {
        let result = (|| {
            invocation.ok_or("engine-content-acquisition-invocation-missing")?;
            if !crate::atoms::git_artifact::is_lower_hex_sha(expected_head) {
                return Err("engine-content-release-head-invalid".into());
            }
            let archive = release.ok_or("engine-content-release-identity-missing")?.download_verified()?;
            replace_artifact_content_seat(&root, expected_head, &archive)
        })();
        match result {
            Ok(()) => {
                changed = true;
                match read_artifact_content_head(&root) {
                    Ok(observed) => {
                        head = observed;
                        matches = content_roots_present(&root) && head.as_deref() == Some(expected_head);
                    }
                    Err(error) => failure = Some(error),
                }
            }
            Err(error) => failure = Some(error),
        }
    }
    let move_ok = failure.is_none();
    let signal = if !move_ok { Some("engine-content-seat-move-failed") }
        else if !matches { Some("engine-content-seat-head-mismatch") } else { None };
    crate::receipts::write_sibling_receipt(
        &preflight_dir.join("content-seat.json"),
        &json!({
            "schema": "harmonia.engine.content_seat.v1",
            "expected_head": expected_head, "requested_ref": expected_head, "expected_commit": expected_head,
            "prior_head": content_prior_head(), "observed_head": head, "observed": true,
            "matches": matches, "could_change": could_change, "source_mutation": changed,
            "attempt": if could_change { "acquire-release-content" } else { "observe-only" },
            "final": if matches { "paired" } else { "different" },
            "first_missing_signal": signal, "detail": failure, "promotion_allowed": matches,
        }),
        crate::receipts::SiblingReceipt::ContentSeat,
    )?;
    Ok(ContentSeatObservation { observed_head: head, matches, move_ok, changed })
}

pub(super) fn ignored_engine_component(certificate_path: &Path, compiled_component: &str) -> Option<String> {
    crate::device_profile::legacy_engine_component_at(certificate_path)
        .ok()
        .flatten()
        .filter(|value| value != compiled_component)
}

pub(super) fn ignored_engine_component_receipt_line(value: Option<&str>) -> String {
    value
        .map(|value| format!("engine_component_ignored: {value}"))
        .unwrap_or_default()
}

pub(crate) fn run_engine_preflight(
    module_root: Option<&Path>,
    receipt_dir: &Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<ModuleExecution, String> {
    clear_content_prior_head();
    let preflight_dir = receipt_dir.join("engine-preflight");
    crate::atoms::attest::prepare_receipt_parent(&preflight_dir)?;
    let certificate_path = crate::device_profile::device_profile_certificate_path();
    let engine_component_ignored =
        ignored_engine_component(&certificate_path, crate::COMPILED_COMPONENT);
    let source_gate = engine_source_gate(&certificate_path);
    let component_for_receipt = source_gate
        .as_ref()
        .ok()
        .map(|(component, _)| component.clone())
        .unwrap_or_else(|| crate::COMPILED_COMPONENT.to_string());
    let (component, resolution) = match source_gate {
        Ok(resolved) => resolved,
        Err(signal) => {
            let handoff_signal = match read_self_update_reexec_handoff(&preflight_dir) {
                Ok(handoff) => handoff,
                Err(error) => {
                    let signal = format!("{signal}; engine-reexec-handoff-invalid: {error}");
                    emit_preflight_receipt(
                        module_root,
                        &preflight_dir,
                        &component_for_receipt,
                        engine_component_ignored.as_deref(),
                        None,
                        None,
                        install_bin_fingerprint(&engine_install_bin()).as_deref(),
                        false,
                        apply,
                        false,
                        &signal,
                        0,
                        None,
                        PreflightEvidence::default(),
                    )?;
                    update_engine_preflight_contract(&preflight_dir, None, None, Some(&signal))?;
                    forward_preflight_receipt(
                        false,
                        apply,
                        false,
                        &signal,
                        &component_for_receipt,
                        engine_component_ignored.as_deref(),
                    );
                    return Ok(failed_execution(&signal));
                }
            };
            emit_preflight_receipt(
                module_root,
                &preflight_dir,
                &component_for_receipt,
                engine_component_ignored.as_deref(),
                None,
                None,
                install_bin_fingerprint(&engine_install_bin()).as_deref(),
                false,
                apply,
                false,
                &signal,
                0,
                None,
                PreflightEvidence::default(),
            )?;
            if let Some(handoff) = handoff_signal.as_ref() {
                compose_self_update_reexec_receipt(&preflight_dir, handoff)?;
            }
            update_engine_preflight_contract(&preflight_dir, None, None, Some(&signal))?;
            forward_preflight_receipt(
                false,
                apply,
                handoff_signal.is_some(),
                &signal,
                &component_for_receipt,
                engine_component_ignored.as_deref(),
            );
            return Ok(ModuleExecution {
                ok: false,
                changed: handoff_signal.is_some(),
                operation_count: 0,
                first_missing_signal: Some(signal.clone()),
                failure_summary: Some(ModuleExecution::failure_summary_for_signal(&signal)),
                failure_detail: Some(format!("signal={signal}")),
                placements: Vec::new(),
                stamps: Vec::new(),
            });
        }
    };
    let mut source_head: Option<String> = None;
    let mut resolved_sha: Option<String> = None;
    let mut lane: Option<String> = None;
    let mut blocked_target: Option<String> = None;
    let mut operation_count = 1usize;
    let mut changed = false;
    let mut first_missing_signal = "none".to_string();
    let install_bin = engine_install_bin();
    let install_before = install_bin_fingerprint(&install_bin);
    let staged = staged_bin();
    let mut staged_sha = None;
    let mut staged_build_identity = None;
    let mut build = CmdResult {
        ok: false,
        code: -1,
        stdout: String::new(),
        stderr: "engine build skipped before source acquisition".to_string(),
    };
    let mut possession_command: Option<CmdResult> = None;
    let mut staged_from_artifact = false;
    let mut artifact_download = None;
    let mut release_candidate_receipts = Vec::new();
    let mut artifact_failure = None;

    match resolution.source_policy.as_str() {
        "artifact" => {
            lane = Some("artifact".into());
            let source_plan = crate::bands::source_authority::bridge_acquisition_plan(
                &resolution,
                engine_source_root(),
                None,
            );
            // A guarded child may close Current only after validating the entire
            // generation-zero handoff, including running and installed identities.
            // An invalid or unavailable handoff retains the existing guarded path.
            let guarded = self_update_reexec_guard_active();
            let handoff = if guarded {
                read_self_update_reexec_handoff(&preflight_dir).ok().flatten()
            } else {
                None
            };
            let mut observation = None;
            if !guarded || handoff.is_some() {
                if let (Some(installed), Some(candidate)) =
                    (install_before.as_deref(), source_plan.candidates.first())
                {
                    let running = running_binary_fingerprint();
                    if running.as_deref() == Some(installed) {
                        if let Ok(source) = engine_release_source_for_candidate(candidate) {
                            let stamp = crate::atoms::ask::collective_stamp::current();
                            let pin = stamp.target(&component);
                            let seen = if stamp.member_mode(&component) != "safe" || pin.is_some() {
                                crate::atoms::ask::fetch_artifact::observe_module_release_identity(
                                    source.provider.name(), &component, &source.repository,
                                    &source.api_root, "harmonia-x86_64", "harmonia-x86_64.sha256",
                                    None, pin,
                                )
                                .ok()
                                .flatten()
                            } else {
                                None
                            };
                            if let Some(seen) = seen {
                                let observed_head = seen.source_sha.clone();
                                let desired = seen.digest.clone();
                                if desired == installed {
                                    let seat = observe_or_acquire_content_seat(
                                        seen.content_release.as_ref(), &observed_head, apply, invocation, &preflight_dir,
                                    )?;
                                    operation_count += 1;
                                    // The release and content-seat reads can take time.
                                    // If the installed binary changed meanwhile, do not
                                    // publish the earlier snapshot as Current.
                                    if install_bin_fingerprint(&install_bin).as_deref() == Some(installed) {
                                        let signal = if !seat.move_ok {
                                            "engine-content-seat-move-failed"
                                        } else if !seat.matches {
                                            "engine-content-seat-head-mismatch"
                                        } else {
                                            "none"
                                        };
                                        let ok = signal == "none";
                                        emit_preflight_receipt(
                                            module_root, &preflight_dir, &component,
                                            engine_component_ignored.as_deref(), Some(&observed_head),
                                            None, Some(installed), ok, apply, seat.changed, signal,
                                            operation_count, None, PreflightEvidence::default(),
                                        )?;
                                        update_engine_preflight_contract(
                                            &preflight_dir, Some("artifact"), Some(&observed_head), None,
                                        )?;
                                        let path = preflight_dir.join("run.json");
                                        let mut receipt: Value = match crate::receipts::sibling_receipt(crate::receipts::SiblingReceipt::Preflight, &path) {
                                            Some(receipt) => receipt,
                                            None => serde_json::from_str(&crate::atoms::ask::raw_text(&path)
                                                .map_err(|e| format!("engine-preflight-receipt-read-failed: {e}"))?)
                                                .map_err(|e| format!("engine-preflight-receipt-parse-failed: {e}"))?,
                                        };
                                        receipt["observed_sha256"] = json!(installed);
                                        receipt["desired_sha256"] = json!(desired);
                                        receipt["running_sha256"] = json!(running);
                                        receipt["diff"] = json!("empty");
                                        receipt["engine_movement"] = json!("none");
                                        receipt["movement"] = json!(if seat.changed { "content-seat" } else { "none" });
                                        if ok {
                                            receipt["successor_promoted_only_after"] = json!("no-engine-change");
                                            receipt["presses_per_engine_change"] = json!(0);
                                        }
                                        crate::receipts::write_sibling_receipt(&path, &receipt, crate::receipts::SiblingReceipt::Preflight)?;
                                        let whole_press_handoff = handoff.as_ref().filter(|record| {
                                            apply && installed == record.to_sha.as_str()
                                        });
                                        if let Some(record) = whole_press_handoff {
                                            compose_self_update_reexec_receipt(&preflight_dir, record)?;
                                        }
                                        let whole_press_changed = seat.changed || whole_press_handoff.is_some();
                                        forward_preflight_receipt(
                                            ok, apply, whole_press_changed, signal, &component,
                                            engine_component_ignored.as_deref(),
                                        );
                                        return Ok(ModuleExecution {
                                            ok, changed: whole_press_changed, operation_count,
                                            first_missing_signal: (!ok).then(|| signal.to_string()),
                                            failure_summary: (!ok).then(|| ModuleExecution::failure_summary_for_signal(signal)),
                                            failure_detail: (!ok).then(|| format!("signal={signal}")),
                                            placements: Vec::new(),
                                            stamps: Vec::new(),
                                        });
                                    }
                                } else {
                                    observation = Some(seen);
                                }
                            }
                        }
                    }
                }
            }
            let probe = probe_engine_release_candidates(
                &component,
                &source_plan.candidates,
                "harmonia-x86_64",
                "harmonia-x86_64.sha256",
                None,
                None,
                ReleaseCandidateReceiptMode::Engine,
                None,
                observation.as_ref(),
            );
            release_candidate_receipts = probe.receipts;
            if let Some(download) = probe.download {
                let selected_sha = download.manifest.source_sha.clone();
                source_head = Some(selected_sha.clone());
                resolved_sha = Some(selected_sha.clone());
                let content_seat = observe_or_acquire_content_seat(
                    download.content_release.as_ref(),
                    &selected_sha,
                    apply,
                    invocation,
                    &preflight_dir,
                )?;
                operation_count += 1;
                if !content_seat.move_ok {
                    first_missing_signal = "engine-content-seat-move-failed".into();
                } else if !content_seat.matches {
                    first_missing_signal = "engine-content-seat-head-mismatch".into();
                }
                artifact_download = Some(download);
            } else if source_plan.candidates.is_empty() {
                blocked_target = Some("configured-source@newest-engine-release".into());
                first_missing_signal =
                    "engine-artifact-refused target=configured-source@newest-engine-release: source-candidates-absent"
                        .into();
                build.stderr = first_missing_signal.clone();
            } else {
                blocked_target = Some("configured-source@ordered-engine-release-candidates".into());
                let failure = EngineArtifactFailure::CandidatesExhausted {
                    candidate_count: source_plan.candidates.len(),
                };
                first_missing_signal = failure.signal();
                artifact_failure = Some(failure);
                build.stderr = first_missing_signal.clone();
            }
        }
        "developer" => {
            lane = Some("source".into());
            let safe = crate::atoms::ask::collective_stamp::current_with_fire_seal()
                .member_mode(&component) == "safe";
            let mut developer_resolution = resolution.clone();
            if !safe {
                developer_resolution.requested_ref = "main".to_owned();
            }
            let expected_commit = safe.then(|| developer_resolution.requested_ref.clone());
            let source_plan = crate::bands::source_authority::bridge_acquisition_plan(
                &developer_resolution,
                engine_source_root(),
                expected_commit.clone(),
            );
            let remote_probe = (!safe).then(|| crate::atoms::ask::pull_repo::probe_declared_remote_head(&source_plan));
            let target = format!(
                "{}@{}",
                remote_probe.as_ref().and_then(|probe| probe.locator.as_deref())
                    .or_else(|| source_plan.candidates.first().map(|candidate| candidate.locator.as_str()))
                    .unwrap_or("configured-source"),
                developer_resolution.requested_ref
            );
            let source_sha = expected_commit.or_else(|| remote_probe.and_then(|probe| probe.remote_sha))
                .filter(|sha| crate::atoms::git_artifact::is_lower_hex_sha(sha));
            if let Some(source_sha) = source_sha {
                source_head = Some(source_sha.clone());
                resolved_sha = Some(source_sha.clone());
                let pinned_plan = source_fallback_plan(&developer_resolution, &source_sha);
                capture_content_prior_head(&pinned_plan, &preflight_dir)?;
                let source = crate::bands::service_runtime::source_steps::execute_source(
                    &pinned_plan,
                    apply,
                    invocation,
                );
                let source_command = CmdResult {
                    ok: source.ok,
                    code: if source.ok { 0 } else { -1 },
                    stdout: source.receipt.promotion.clone(),
                    stderr: if source.ok { String::new() } else { source.receipt.promotion.clone() },
                };
                possession_command = Some(source_command.clone());
                let content_seat = write_content_seat_observation(
                    &pinned_plan,
                    &source_sha,
                    apply,
                    &source,
                    &preflight_dir,
                )?;
                if let Some(candidate) = pinned_plan.candidates.first() {
                    write_source_possession_receipt(
                        &preflight_dir,
                        &source_command,
                        &pinned_plan.destination,
                        candidate,
                        apply,
                    )?;
                }
                operation_count += 1;
                if !source.ok {
                    first_missing_signal = "engine-content-seat-move-failed".into();
                } else if !content_seat.matches {
                    first_missing_signal = if content_seat.observed_head.is_none() {
                        "engine-content-seat-move-failed".into()
                    } else {
                        "engine-content-seat-head-mismatch".into()
                    };
                } else {
                    changed = source.changed;
                }
            } else {
                blocked_target = Some(target.clone());
                first_missing_signal = format!("engine-source-head-unresolved target={target}");
                build.stderr = first_missing_signal.clone();
            }
        }
        policy => {
            first_missing_signal = format!("engine-source-policy-invalid policy={policy}");
            build.stderr = first_missing_signal.clone();
        }
    }

    if lane.as_deref() == Some("artifact")
        && artifact_download.is_none()
        && first_missing_signal != "none"
    {
        build.stderr = first_missing_signal.clone();
    }
    if let Some(download) = artifact_download.as_ref() {
        if apply {
            if first_missing_signal != "none" {
                build = CmdResult {
                    ok: false,
                    code: -1,
                    stdout: String::new(),
                    stderr: format!("engine-artifact-stage-skipped: {first_missing_signal}"),
                };
            } else {
                let invocation = invocation
                    .ok_or_else(|| "engine-artifact-stage-invocation-missing".to_string())?;
                if let Some(parent) = staged.parent() {
                    crate::atoms::attest::scratch_make_dir(parent)
                        .map_err(|error| format!("engine-artifact-stage-parent-failed: {error}"))?;
                }
                let target = format!(
                    "selected-engine-release@{}",
                    resolved_sha.as_deref().unwrap_or("unknown")
                );
                let placed = crate::place_file::execute(crate::place_file::PlaceFileRequest {
                    path: &staged,
                    declared_bytes: &download.bytes,
                    mode: Some(0o755),
                    ownership: crate::place_file::DeclaredOwnership {
                        uid: None,
                        gid: None,
                    },
                    backup: crate::place_file::BackupPolicy::To(
                        &preflight_dir.join("backups/prior-staged-binary"),
                    ),
                    invocation: Some(invocation),
                    pre_write_validator: None,
                });
                match placed {
                    Ok(placed) => {
                        if !placed.receipt.ok || placed.movement.changed() {
                            crate::atoms::attest::attest(
                                &preflight_dir.join("harmonia"),
                                &placed.receipt,
                                &[], placed.movement.changed())?;
                        }
                        build = CmdResult {
                            ok: placed.receipt.ok,
                            code: if placed.receipt.ok { 0 } else { -1 },
                            stdout: format!(
                                "artifact placement {} bytes={} mode=0755 changed={} backed_up={}",
                                staged.display(),
                                download.bytes.len(),
                                placed.movement.changed(),
                                placed.movement.backed_up.is_some()
                            ),
                            stderr: String::new(),
                        };
                        staged_from_artifact = placed.receipt.ok;
                        changed = placed.movement.changed();
                    }
                    Err(error) => {
                        build = CmdResult {
                            ok: false,
                            code: -1,
                            stdout: String::new(),
                            stderr: format!(
                                "engine-artifact-stage-failed target={target}: {error}"
                            ),
                        };
                        first_missing_signal = "engine-artifact-stage-failed".into();
                    }
                }
            }
        } else if first_missing_signal == "none" {
            build = CmdResult {
                ok: true,
                code: 0,
                stdout: format!(
                    "planned artifact placement {} bytes={} mode=0755",
                    staged.display(),
                    download.bytes.len()
                ),
                stderr: String::new(),
            };
        }
        write_command_receipt(&preflight_dir, "staged-build", &build)?;
    }
    if lane.as_deref() == Some("source") && first_missing_signal == "none" {
        let Some(source_head) = source_head.as_deref() else {
            first_missing_signal = "engine-source-head-absent".to_string();
            update_engine_preflight_contract(
                &preflight_dir,
                lane.as_deref(),
                None,
                blocked_target.as_deref(),
            )?;
            return Ok(failed_execution(&first_missing_signal));
        };
        let build_identity = capture_build_environment(source_head)?;
        let observation = crate::build_crate::run_build_with_mode(
            &engine_source_root(),
            source_head,
            install_before.as_deref(),
            &install_bin,
            &staged,
            apply,
            &build_identity.environment,
            crate::atoms::r#do::build_crate::DEFAULT_TIMEOUT_SECS,
            &preflight_dir.join("harmonia"),
            "owner",
            invocation,
            crate::build_crate::IdentityMode::RegularExecutable,
        )?;
        build = observation
            .map(|value| CmdResult {
                ok: value.ok,
                code: value.code.unwrap_or(-1),
                stdout: value.stdout,
                stderr: value.stderr,
            })
            .unwrap_or(CmdResult {
                ok: true,
                code: 0,
                stdout: "build-crate converged-quiet skipped=true".into(),
                stderr: String::new(),
            });
        operation_count += 1;
        write_bearer_command_receipt(&preflight_dir, "staged-build", &build, "owner")?;
        staged_build_identity = Some(build_identity);
        if !build.ok {
            first_missing_signal = "engine-staged-build-failed".to_string();
        } else if let Ok(value) = sha256_file(&staged) {
            staged_sha = Some(value);
        }
    } else if staged_from_artifact {
        staged_sha = sha256_file(&staged).ok();
        operation_count += 1;
    } else {
        write_command_receipt(&preflight_dir, "staged-build", &build)?;
        operation_count += 1;
    }

    let execution = post_stage_preflight(
        module_root,
        &preflight_dir,
        &install_bin,
        &staged,
        install_before,
        component,
        engine_component_ignored,
        source_head.clone(),
        apply,
        invocation,
        lane,
        resolved_sha.as_deref(),
        blocked_target,
        operation_count,
        changed,
        first_missing_signal,
        artifact_failure,
        staged_sha,
        staged_build_identity,
        Some(&build),
        possession_command.as_ref(),
        |plan, authorization, invocation| crate::tools::files::internal_replace_process(plan, authorization, invocation),
    )?;
    update_engine_release_candidate_receipts(&preflight_dir, &release_candidate_receipts)?;
    Ok(execution)
}
