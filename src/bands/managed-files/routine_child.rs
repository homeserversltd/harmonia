use crate::OperationOutcome;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub(crate) fn execute_routine_child(
    step_id: &str,
    tool: &str,
    requested_permutation: Option<&str>,
    args: &std::collections::BTreeMap<String, serde_json::Value>,
    manifest: &crate::tools::ladder::LadderManifest,
    receipt_dir: &std::path::Path,
    apply: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    native_release: bool,
) -> Result<
    (
        crate::OperationOutcome,
        std::collections::BTreeMap<String, serde_json::Value>,
    ),
    String,
> {
    let contract =
        crate::tools::get(tool).ok_or_else(|| format!("routine-tool-not-found-{tool}"))?;
    let permutation = requested_permutation
        .and_then(|name| contract.permutation(name))
        .or_else(|| contract.permutations.first())
        .ok_or_else(|| format!("routine-tool-no-permutation-{tool}"))?;
    crate::atoms::attest::prepare_receipt_parent(receipt_dir)?;
    if matches!(tool, "place-file" | "backfill-file" | "remove-file") {
        if args.get("no_follow").and_then(Value::as_bool) != Some(true) {
            return Err(format!("{tool}-no_follow-unsupported"));
        }
        if args.get("collision_policy").and_then(Value::as_str) != Some("refuse") {
            return Err(format!("{tool}-collision-policy-unsupported"));
        }
        if args.get("rollback_policy").and_then(Value::as_str) != Some("exact") {
            return Err(format!("{tool}-rollback-policy-unsupported"));
        }
        if !args.get("xattrs").is_some_and(Value::is_object) {
            return Err(format!("{tool}-xattrs-invalid"));
        }
        if !args
            .get("xattrs")
            .and_then(Value::as_object)
            .is_some_and(|x| x.is_empty())
        {
            return Err(format!("{tool}-xattrs-unsupported"));
        }
    }
    let name = tool.to_string();
    match tool {
        "files" if permutation.name == "managed-files" => {
            let step = crate::tools::ladder::ValidatedStep {
                step_id: "managed-files".into(),
                tool: "files".into(),
                permutation: "managed-files".into(),
                args: args.clone(),
                on_failure: crate::tools::ladder::OnFailure::Stop,
            };
            // Managed-file configuration remains proposal-only for routine children.
            let out = crate::bands::managed_files::managed_files_step(
                &step,
                manifest,
                receipt_dir,
                apply,
                invocation,
            )?;
            Ok((out, std::collections::BTreeMap::new()))
        }
        "place-file" => {
            let path_buf = args.get("path").and_then(Value::as_str).map(PathBuf::from);
            let path = path_buf.as_deref().ok_or("place-file-path-missing")?;
            let source = args.get("source_path").and_then(Value::as_str);
            let guest_promotion = args.get("guest_runtime").and_then(Value::as_bool) == Some(true)
                && permutation.name == "binary-promotion";
            let transient_stage = if guest_promotion
                || (native_release && permutation.name == "binary-promotion")
            {
                source.filter(|value| Path::new(value) != path)
                    .and_then(|value| crate::tools::fetch_artifact::TransientReleaseStage::from_artifact(Path::new(value), guest_promotion))
            } else { None };
            let declared = args.get("declared_bytes").and_then(Value::as_str);
            if source.is_some() == declared.is_some() {
                return Err("place-file-requires-exactly-one-source".into());
            }
            let bytes = if let Some(source) = source {
                crate::atoms::ask::bytes(Path::new(source)).map_err(|e| format!("place-file-source-read:{e}"))?
            } else {
                declared.unwrap().as_bytes().to_vec()
            };
            let target_class = crate::atoms::files::classify_target(path);
            if (guest_promotion || transient_stage.is_some())
                && !crate::atoms::ask::nofollow_metadata(path).is_ok_and(|meta| meta.file_type().is_file()) {
                return Err(if guest_promotion { "xenia-guest-not-installed" } else { "fetch-artifact-birth-binary-missing" }.into());
            }
            if let crate::atoms::files::TargetClass::Refused(reason) = &target_class {
                return Err(reason.clone());
            }
            if permutation.name == "binary-promotion" {
                if let Some(expected) = args.get("expected_digest").and_then(Value::as_str) {
                    let observed = crate::atoms::file_sha256(&bytes);
                    if observed != expected {
                        if !apply && source.is_some_and(|source| Path::new(source) == path) {
                            crate::write_json(
                                &receipt_dir.join(format!("{name}.json")),
                                &serde_json::json!({
                                    "schema":"harmonia.routine_tool.receipt.v1",
                                    "ok":true,
                                    "changed":false,
                                    "skipped":true,
                                    "message":"binary-promotion-planned",
                                    "prior_installed_sha256":observed,
                                    "new_installed_sha256":observed,
                                    "expected_digest":expected,
                                    "movement":{"bytes":false,"mode":false,"owner":false,"created":false,"backed_up":null}
                                }),
                            )?;
                            return Ok((
                                OperationOutcome {
                                    ok: true,
                                    changed: false,
                                    skipped: true,
                                    message: "binary-promotion-planned".into(),
                                    command: None,
                                },
                                [
                                    ("path".into(), serde_json::json!(path)),
                                    ("installed_path".into(), serde_json::json!(path)),
                                    ("changed".into(), serde_json::json!(false)),
                                    ("sha256".into(), serde_json::json!(observed)),
                                    ("prior_installed_sha256".into(), serde_json::json!(observed)),
                                    ("new_installed_sha256".into(), serde_json::json!(observed)),
                                ].into_iter().collect(),
                            ));
                        }
                        return Err("xenia-digest-drift".into());
                    }
                }
            }
            if step_id.starts_with("managed-place-")
                && permutation.name == "place"
                && matches!(target_class, crate::atoms::files::TargetClass::Config)
            {
                let relative = path
                    .strip_prefix("/")
                    .map_err(|_| "managed-place-config-proposal-target-invalid")?;
                let source_root = receipt_dir.join("proposals").join("sources");
                let proposal_source = source_root.join(relative);
                if let Some(parent) = proposal_source.parent() {
                    crate::atoms::attest::prepare_receipt_parent(parent)?;
                }
                crate::atoms::attest::write_bytes_atomic(&proposal_source, &bytes)?;
                let request = crate::atoms::files::FileConvergenceRequest {
                    prior_head: crate::bands::renew_self::content_prior_head(),
                    source_root,
                    target_root: Path::new("/").to_path_buf(),
                    files: vec![crate::atoms::files::FileSpec {
                        mode: args.get("mode").and_then(Value::as_u64).map(|v| v as u32),
                        relative_path: relative.to_path_buf(),
                    }],
                    backup_existing: false,
                    receipt_name: step_id.to_string(),
                    owner: None,
                    group: None,
                };
                let proposal =
                    crate::atoms::files::converge_files_authorized_with_interactable_policy(
                        &request,
                        receipt_dir,
                        None,
                        invocation,
                        crate::bands::managed_files::interactable_policy(manifest),
                        None,
                    )?;
                let config_state = proposal.config_state;
                let exempt = config_state
                    == Some(crate::atoms::files::ConfigConvergenceState::InteractableExempt);
                let truthful_changed = exempt && proposal.changed;
                crate::bands::config_propose::refresh_interactables_for_convergence_at_step(
                    manifest, &request, &proposal, step_id,
                )?;
                crate::write_json(
                    &receipt_dir.join(format!("{name}.json")),
                    &serde_json::json!({
                        "schema":"harmonia.routine_tool.receipt.v1",
                        "state":if exempt { "interactable-exempt" } else { "proposal" },
                        "config_state":config_state,
                        "ok":proposal.ok,
                        "changed":proposal.changed,
                        "truthful_changed":truthful_changed,
                        "ownership_changed":proposal.ownership_changed,
                        "skipped":exempt,
                        "message":if exempt { "managed-place-config-interactable-exempt" } else { "managed-place-config-proposal" },
                        "effect":proposal
                    }),
                )?;
                return Ok((
                    OperationOutcome {
                        ok: proposal.ok,
                        changed: truthful_changed,
                        skipped: exempt,
                        message: if exempt {
                            "managed-place-config-interactable-exempt".into()
                        } else {
                            "managed-place-config-proposal".into()
                        },
                        command: None,
                    },
                    [
                        ("path".into(), serde_json::json!(path)),
                        ("changed".into(), serde_json::json!(truthful_changed)),
                        (
                            "truthful_changed".into(),
                            serde_json::json!(truthful_changed),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                ));
            }
            let prior_installed_sha = crate::known_good_ledger::sha256_file(path).ok();
            // Binary promotion is content-addressed: an identical installed
            // image is already converged, even if metadata differs.
            let binary_current = if permutation.name == "binary-promotion" {
                source
                    .map(|source| {
                        crate::bands::service_runtime::binary_content_matches(
                            Path::new(source),
                            path,
                        )
                    })
                    .transpose()?
                    .unwrap_or(false)
            } else {
                false
            };
            if binary_current {
                let sha256 = crate::atoms::file_sha256(&bytes);
                crate::write_json(
                    &receipt_dir.join(format!("{name}.json")),
                    &serde_json::json!({
                        "schema":"harmonia.routine_tool.receipt.v1",
                        "ok":true,
                        "changed":false,
                        "skipped":!apply,
                        "message":"binary-promotion-current",
                        "prior_installed_sha256":prior_installed_sha,
                        "new_installed_sha256":sha256,
                        "movement":{"bytes":false,"mode":false,"owner":false,"created":false,"backed_up":null}
                    }),
                )?;
                return Ok((
                    OperationOutcome {
                        ok: true,
                        changed: false,
                        skipped: !apply,
                        message: "binary-promotion-current".into(),
                        command: None,
                    },
                    [
                        ("path".into(), serde_json::json!(path)),
                        ("installed_path".into(), serde_json::json!(path)),
                        ("changed".into(), serde_json::json!(false)),
                        ("sha256".into(), serde_json::json!(sha256)),
                    ]
                    .into_iter()
                    .collect(),
                ));
            }
            let default_backup = receipt_dir.join("backups/prior-binary");
            let desired_uid = if let Some(owner) = args.get("owner") {
                Some(crate::atoms::files::resolve_uid(
                    owner.as_str().ok_or("place-file-owner-invalid")?,
                )?)
            } else {
                args.get("uid").and_then(Value::as_u64).map(|x| x as u32)
            };
            let desired_gid = if let Some(group) = args.get("group") {
                Some(crate::atoms::files::resolve_gid(
                    group.as_str().ok_or("place-file-group-invalid")?,
                )?)
            } else {
                args.get("gid").and_then(Value::as_u64).map(|x| x as u32)
            };
            let request = crate::place_file::PlaceFileRequest {
                path,
                declared_bytes: &bytes,
                mode: args.get("mode").and_then(Value::as_u64).map(|x| x as u32),
                ownership: crate::place_file::DeclaredOwnership {
                    uid: desired_uid,
                    gid: desired_gid,
                },
                backup: if guest_promotion {
                    crate::place_file::BackupPolicy::None
                } else { args
                    .get("backup_path")
                    .and_then(Value::as_str)
                    .map(Path::new)
                    .map(crate::place_file::BackupPolicy::To)
                    .unwrap_or(crate::place_file::BackupPolicy::To(&default_backup)) },
                invocation: invocation,
                pre_write_validator: None,
            };
            let placed = if guest_promotion {
                crate::place_file::update_existing_xenia(request)?
            } else {
                crate::place_file::execute(request)?
            };
            if !placed.receipt.ok || placed.movement.changed() {
                crate::atoms::attest::attest(&receipt_dir.join("harmonia"), &placed.receipt, &[], placed.movement.changed())?;
            }
            let changed = apply && placed.movement.changed();

            let receipt = serde_json::json!({"schema":"harmonia.routine_tool.receipt.v1","ok":placed.receipt.ok,"changed":changed,"skipped":!apply,"effect":placed.receipt,"movement":{"bytes":placed.movement.bytes,"mode":placed.movement.mode,"owner":placed.movement.owner,"created":placed.movement.created,"backed_up":placed.movement.backed_up},"prior_installed_sha256":prior_installed_sha,"new_installed_sha256":crate::atoms::file_sha256(&bytes)});
            crate::write_json(
                &receipt_dir.join(format!("{name}.json")),
                &receipt,
            )?;
            Ok((
                OperationOutcome {
                    ok: true,
                    changed,
                    skipped: !apply,
                    message: "place-file".into(),
                    command: None,
                },
                [
                    ("path".into(), serde_json::json!(path)),
                    ("changed".into(), serde_json::json!(changed)),
                    (
                        "sha256".into(),
                        serde_json::json!(crate::atoms::file_sha256(&bytes)),
                    ),
                    (
                        "prior_installed_sha256".into(),
                        serde_json::json!(prior_installed_sha),
                    ),
                    (
                        "new_installed_sha256".into(),
                        serde_json::json!(crate::atoms::file_sha256(&bytes)),
                    ),
                ]
                .into_iter()
                .collect(),
            ))
        }
        "remove-file" => {
            let path = Path::new(
                args.get("path")
                    .and_then(Value::as_str)
                    .ok_or("remove-file-path-missing")?,
            );
            let root = path.parent().ok_or("remove-file-parent-missing")?;
            let name = path
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or("remove-file-name-missing")?
                .to_string();
            let out = crate::remove_file::execute(
                root,
                &[name],
                receipt_dir,
                &tool.to_string(),
                apply,
                invocation,
                args.get("no_follow")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                args.get("collision_policy")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                args.get("rollback_policy")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )?;
            Ok((
                crate::OperationOutcome {
                    ok: out.ok,
                    changed: out.changed,
                    skipped: !apply,
                    message: out.message,
                    command: None,
                },
                [
                    ("path".into(), serde_json::json!(path)),
                    ("changed".into(), serde_json::json!(out.changed)),
                ]
                .into_iter()
                .collect(),
            ))
        }
        "backfill-file" => {
            let path = Path::new(
                args.get("path")
                    .and_then(Value::as_str)
                    .ok_or("backfill-file-path-missing")?,
            );
            let bytes = args
                .get("declared_bytes")
                .and_then(Value::as_str)
                .ok_or("backfill-file-bytes-missing")?
                .as_bytes();
            let request = crate::backfill_file::BackfillFileRequest {
                path,
                declared_bytes: bytes,
                mode: args.get("mode").and_then(Value::as_u64).map(|v| v as u32),
                ownership: crate::backfill_file::DeclaredOwnership {
                    uid: args.get("uid").and_then(Value::as_u64).map(|v| v as u32),
                    gid: args.get("gid").and_then(Value::as_u64).map(|v| v as u32),
                },
                backup: crate::backfill_file::BackupPolicy::None,
                invocation,
            };
            let out = crate::backfill_file::execute(request)?;
            crate::write_json(
                &receipt_dir.join(format!("{name}.json")),
                &serde_json::json!({"schema":"harmonia.routine_tool.receipt.v1","ok":out.receipt.ok,"changed":out.movement.changed(),"skipped":!apply}),
            )?;
            Ok((
                OperationOutcome {
                    ok: out.receipt.ok,
                    changed: apply && out.movement.changed(),
                    skipped: !apply,
                    message: "backfill-file".into(),
                    command: None,
                },
                [
                    ("path".into(), serde_json::json!(path)),
                    (
                        "sha256".into(),
                        serde_json::json!(crate::atoms::file_sha256(bytes)),
                    ),
                ]
                .into_iter()
                .collect(),
            ))
        }
        _ => Err(format!("routine-tool-not-summonable-{tool}")),
    }
}
