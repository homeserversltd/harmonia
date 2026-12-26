use super::{load_register, register_path, xenia_root, RegisterSource};
use crate::tools::ladder::{LadderManifest, LadderStep, RoutineStep};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

fn string(value: &Value, path: &str) -> Result<String, String> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("xenia-register-field-missing-{path}"))
}

fn repo_segment(repo: &str) -> &str {
    repo.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(repo)
}

fn unit_name(entry: &Value, id: &str) -> Result<String, String> {
    let derived = format!("{id}.service");
    match entry.pointer("/install/unit") {
        None | Some(Value::Null) => Ok(derived),
        Some(Value::String(unit)) if unit == &derived => Ok(derived),
        Some(_) => Err("xenia-unit-name-mismatch".into()),
    }
}

const CANONICAL_XENIA_ROOT: &str = "/var/lib/xenia";

fn rebased_install_bin(id: &str, entry: &Value) -> Result<Option<String>, String> {
    let Some(raw) = install_bin(entry) else {
        return Ok(None);
    };
    let canonical_seat = Path::new(CANONICAL_XENIA_ROOT).join(id);
    let path = Path::new(&raw);
    let relative = path
        .strip_prefix(&canonical_seat)
        .map_err(|_| "xenia-install-bin-path-mismatch".to_string())?;
    if relative.as_os_str().is_empty() || relative == Path::new(".") {
        return Err("xenia-install-bin-path-mismatch".into());
    }
    Ok(Some(
        xenia_root()
            .join(id)
            .join(relative)
            .display()
            .to_string(),
    ))
}

fn discovered_endpoint(entry: &Value) -> Option<&str> {
    entry.pointer("/discovered/endpoint").and_then(Value::as_str)
}

fn health_route(entry: &Value) -> String {
    entry
        .pointer("/health/route")
        .and_then(Value::as_str)
        .filter(|route| route.starts_with('/'))
        .unwrap_or("/health")
        .to_owned()
}

fn source_kind(entry: &Value) -> Option<&str> {
    entry.pointer("/source/kind").and_then(Value::as_str)
}

fn install_bin(entry: &Value) -> Option<String> {
    entry
        .pointer("/install/bin")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|value| !value.trim().is_empty())
}

fn declaration(id: &str, entry: &Value) -> Result<LadderStep, String> {
    let release_repo = string(entry, "/source/release_repo")?;
    let _reference = string(entry, "/source/ref")?;
    let bin = rebased_install_bin(id, entry)?.ok_or("xenia-guest-not-installed")?;
    let unit = unit_name(entry, id)?;
    let owner = string(entry, "/install/owner")?;
    let binary_name = repo_segment(&release_repo).to_string();
    let args = BTreeMap::from([
        ("module_id".into(), json!("xenia")),
        ("component".into(), json!(id)),
        ("release_repo".into(), json!(release_repo)),
        ("install_bin".into(), json!(bin)),
        ("service".into(), json!(unit)),
        ("url".into(), json!(format!("xenia://{id}"))),
        ("binary_name".into(), json!(binary_name)),
        ("asset_name".into(), json!(format!("{binary_name}-x86_64"))),
        ("identity".into(), json!("embedded-sha")),
        ("source_dir".into(), json!(xenia_root().join(id))),
        ("bearer".into(), json!(owner)),
        ("op_prefix".into(), json!(format!("xenia-{id}"))),
        ("run_schema".into(), json!("harmonia.xenia.run.v1")),
        ("managed_files_schema".into(), json!("harmonia.xenia.files.v1")),
        ("xenia_entry".into(), entry.clone()),
    ]);
    Ok(LadderStep {
        step_id: format!("xenia-{id}"), tool: "service-runtime".into(),
        permutation: "converge".into(), args, steps: Vec::new(),
        on_failure: crate::tools::ladder::OnFailure::Stop, extra: BTreeMap::new(),
    })
}

fn refuse_entry(
    manifest: &mut LadderManifest,
    lowered: &mut Vec<LadderStep>,
    id: &str,
    reason: String,
) {
    let refusal = format!("xenia-plan-refused entry_id={id} reason={reason}");
    if manifest
        .plan_refusals
        .iter()
        .any(|existing| existing.starts_with(&format!("xenia-plan-refused entry_id={id} ")))
    {
        return;
    }
    manifest.plan_refusals.push(refusal);
    lowered.push(LadderStep {
        step_id: format!("xenia-refusal-{id}"),
        tool: "xenia-runtime".into(),
        permutation: "refusal".into(),
        args: BTreeMap::from([
            ("id".into(), json!(id)),
            ("reason".into(), json!(reason)),
        ]),
        steps: Vec::new(),
        on_failure: crate::tools::ladder::OnFailure::Stop,
        extra: BTreeMap::new(),
    });
}

pub(crate) fn lower_xenia_steps(
    manifest: &mut LadderManifest,
    source: Option<RegisterSource<'_>>,
) -> Result<(), String> {
    if manifest.id != "xenia" {
        return Ok(());
    }
    if manifest.isolation.as_deref() != Some("per-step") {
        return Err("xenia-isolation-must-be-per-step".into());
    }
    let register = match source {
        Some(source) => load_register(source.path, source.schema_base)?,
        None => load_register(&register_path(), None)?,
    };
    let mut entries: Vec<(String, Value)> = register.xenoi.clone().into_iter().collect();
    entries.sort_by(|(a_id, a), (b_id, b)| {
        let ap = a.get("priority").and_then(Value::as_i64).unwrap_or(100);
        let bp = b.get("priority").and_then(Value::as_i64).unwrap_or(100);
        ap.cmp(&bp).then_with(|| a_id.cmp(b_id))
    });
    if entries.is_empty() {
        manifest.module_observation = Some("register-empty".into());
    }
    let original = std::mem::take(&mut manifest.ladder);
    let mut lowered = Vec::new();
    for step in original {
        match (step.tool.as_str(), step.permutation.as_str()) {
            ("xenia", "converge") => {
                for (id, entry) in &entries {
                    if source_kind(entry) == Some("clone") {
                        refuse_entry(manifest, &mut lowered, id, "clone-road-retired".into());
                        continue;
                    }
                    if source_kind(entry) == Some("own-service") {
                        lowered.push(LadderStep {
                            step_id: format!("xenia-skip-{id}"),
                            tool: "xenia-runtime".into(),
                            permutation: "skip".into(),
                            args: BTreeMap::from([("id".into(), json!(id))]),
                            steps: Vec::new(),
                            on_failure: crate::tools::ladder::OnFailure::Stop,
                            extra: BTreeMap::new(),
                        });
                        continue;
                    }
                    if let Some(reason) = register.entry_refusals.get(id) {
                        refuse_entry(manifest, &mut lowered, id, reason.clone());
                        continue;
                    }
                    let kind = match string(entry, "/kind") {
                        Ok(kind) => kind,
                        Err(reason) => {
                            refuse_entry(manifest, &mut lowered, id, reason);
                            continue;
                        }
                    };
                    if kind == "iframe" {
                        continue;
                    }
                    if kind == "cartridge-static" {
                        refuse_entry(manifest, &mut lowered, id, "static-road-deferred".into());
                        continue;
                    }
                    if kind != "cartridge-process" {
                        refuse_entry(
                            manifest,
                            &mut lowered,
                            id,
                            "xenia-kind-unsupported".into(),
                        );
                        continue;
                    }
                    if entry.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
                        match declaration(id, entry) {
                            Ok(step) => lowered.push(step),
                            Err(reason) => refuse_entry(manifest, &mut lowered, id, reason),
                        }
                    }
                }
            }
            _ => return Err("xenia-manifest-may-only-declare-converge".into()),
        }
    }
    manifest.ladder = lowered;
    Ok(())
}

pub(crate) fn reshape_routines(manifest: &mut LadderManifest) -> Result<(), String> {
    if manifest.id != "xenia" { return Ok(()); }
    for step in manifest.ladder.iter_mut().filter(|s| s.tool == "routine") {
        let entry = step.steps.iter().find_map(|c| c.args.get("xenia_entry").cloned())
            .ok_or("xenia-lowered-entry-missing")?;
        let id = string(&entry, "/id")?;
        let owner = string(&entry, "/install/owner")?;
        let bin = rebased_install_bin(&id, &entry)?.ok_or("xenia-guest-not-installed")?;
        let unit = unit_name(&entry, &id)?;
        let seat = xenia_root().join(&id).display().to_string();
        for child in &mut step.steps {
            child.args.remove("xenia_entry");
            if matches!(child.name.as_str(), "service-restart" | "service-active" | "unit-authority-proof") {
                child.args.remove("source_reference"); child.args.remove("source_remote");
            }
            if child.name == "pull-repo" {
                child.args.insert("authority".into(), json!("xenia-entry"));
                child.args.insert("entry_id".into(), json!(id));
                child.args.insert("entry".into(), entry.clone());
                let repo = string(&entry, "/source/release_repo")?;
                child.args.insert("release_repo".into(), json!(repo));
                child.args.insert("artifact_name".into(), json!(repo_segment(&repo)));
            }
            if child.name == "build" {
                child.args.insert("expected_digest".into(), json!({"from":"pull-repo.digest"}));
                child.args.insert("release_tag".into(), json!({"from":"pull-repo.release_tag"}));
                if entry.pointer("/source/candidates").and_then(Value::as_array).is_some_and(|items| !items.is_empty()) {
                    child.args.insert("candidate_url".into(), json!({"from":"pull-repo.candidate_url"}));
                }
                child.args.insert("road".into(), json!("artifact"));
            }
            if child.name == "binary-install" {
                child.args.insert("owner".into(), json!(owner));
                child.args.insert("uid".into(), json!({"from":"seat-present.uid"}));
                child.args.insert("gid".into(), json!({"from":"seat-present.gid"}));
                child.args.insert("mode".into(), json!({"from":"seat-present.mode"}));
                child.args.insert("expected_digest".into(), json!({"from":"pull-repo.digest"}));
                child.args.insert("road".into(), json!("artifact"));
                child.args.insert("digest_supplier".into(), json!("release"));
            }
            child.args.insert("hyalos_kind".into(), json!("xenia"));
            child.args.insert("hyalos_suppress_blocked".into(), json!(true));
            child.args.insert("hyalos_correlation_id".into(), json!(id));
        }
        let pull = step.steps.iter().position(|c| c.name == "pull-repo").ok_or("xenia-pull-repo-missing")?;
        step.steps.insert(pull, RoutineStep {
            name: "seat-present".into(), tool: "xenia-runtime".into(), permutation: Some("seat-present".into()),
            args: BTreeMap::from([("id".into(), json!(id)), ("owner".into(), json!(owner)),
                ("seat".into(), json!(seat)), ("unit".into(), json!(unit)), ("bin".into(), json!(bin))]),
            extra: BTreeMap::new(),
        });
        step.steps.retain(|child| !matches!(child.name.as_str(), "service-daemon-reload" | "service-enable"));
        let restart_pos = step.steps.iter().position(|c| c.name == "service-restart").ok_or("xenia-service-restart-missing")?;
        let restart = &mut step.steps[restart_pos];
        restart.args.insert("xenia_id".into(), json!(id));
        restart.args.insert("running_source_sha".into(), json!({"from":"health-read.running_source_sha"}));
        restart.args.insert("source_sha".into(), json!({"from":"build.source_build_sha"}));
        step.steps.insert(restart_pos, RoutineStep {
            name: "health-read".into(), tool: "check-health".into(), permutation: Some("probe".into()),
            args: BTreeMap::from([
                ("url".into(), json!(format!("xenia://{id}"))),
                ("id".into(), json!(id)),
                ("endpoint".into(), discovered_endpoint(&entry).map(Value::from).unwrap_or(Value::Null)),
                ("health_route".into(), json!(health_route(&entry))),
                ("xenia_health_read".into(), json!(true)),
            ]), extra: BTreeMap::new(),
        });
        let health = step.steps.iter_mut().find(|c| c.name == "health-proof").ok_or("xenia-health-missing")?;
        health.permutation = Some("status-door".into());
        health.args = BTreeMap::from([
            ("id".into(), json!(id)), ("resolved_commit".into(), json!({"from":"build.source_build_sha"})),
            ("endpoint".into(), discovered_endpoint(&entry).map(Value::from).unwrap_or(Value::Null)),
            ("health_route".into(), json!(health_route(&entry))),
            ("restart_changed".into(), json!({"from":"service-restart.changed"})),
        ]);
        let health_pos = step.steps.iter().position(|c| c.name == "health-proof").ok_or("xenia-health-missing")?;
        step.steps.insert(health_pos + 1, RoutineStep {
            name: "observe-stamp".into(), tool: "xenia-runtime".into(), permutation: Some("observe-stamp".into()),
            args: BTreeMap::from([
                ("id".into(), json!(id)), ("source_sha".into(), json!({"from":"health-proof.running_source_sha", "default":null})),
                ("health".into(), json!({"from":"health-proof.health", "default":null})), ("endpoint".into(), json!({"from":"health-proof.endpoint", "default":null})),
                ("version".into(), json!({"from":"pull-repo.version"})),
                ("binary_changed".into(), json!({"from":"binary-install.changed"})),
                ("restart_changed".into(), json!({"from":"service-restart.changed"})),
            ]), extra: BTreeMap::new(),
        });
    }
    Ok(())
}
