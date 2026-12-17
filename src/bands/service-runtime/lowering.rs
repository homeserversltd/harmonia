use crate::tools::ladder::{LadderManifest, RoutineStep};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) fn lower_service_runtime_steps(manifest: &mut LadderManifest) -> Result<(), String> {
    lower_service_runtime_converge_steps(manifest);
    lower_service_runtime_file_steps(manifest)
}

/// Compare a built binary with its installed counterpart by content digest.
/// Missing or unreadable files are different so promotion remains authoritative.
pub(crate) fn service_runtime_material_gates(
    permutation: &str,
    binary_changed: bool,
    managed_files_changed: bool,
) -> (bool, bool) {
    match permutation {
        "daemon-reload" => (false, managed_files_changed),
        "restart" => (binary_changed || managed_files_changed, false),
        _ => (false, false),
    }
}

pub(crate) fn binary_content_matches(built: &Path, installed: &Path) -> Result<bool, String> {
    let built_bytes = std::fs::read(built).map_err(|error| {
        format!(
            "binary-promotion-built-read-failed {}: {error}",
            built.display()
        )
    })?;
    let installed_bytes = match std::fs::read(installed) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "binary-promotion-installed-read-failed {}: {error}",
                installed.display()
            ))
        }
    };
    Ok(crate::atoms::file_sha256(&built_bytes) == crate::atoms::file_sha256(&installed_bytes))
}

pub(crate) fn lower_service_runtime_converge_steps(manifest: &mut LadderManifest) {
    for step in &mut manifest.ladder {
        if step.tool != "service-runtime" || step.permutation != "converge" {
            continue;
        }
        let args = step.args.clone();
        // The guest adapter reshapes this routine and consumes its probes.
        let preserve_xenia_probes = args.contains_key("xenia_entry");
        let mut pull = BTreeMap::new();
        if let Some(v) = args.get("component") {
            pull.insert("component".into(), v.clone());
        }
        pull.insert(
            "bearer".into(),
            args.get("bearer")
                .cloned()
                .unwrap_or_else(|| Value::String("owner".into())),
        );
        pull.insert(
            "path".into(),
            args.get("source_dir")
                .cloned()
                .unwrap_or_else(|| Value::String(String::new())),
        );
        if let Some(entry) = args.get("xenia_entry") {
            pull.insert("xenia_entry".into(), entry.clone());
        }
        let native_release = args
            .get("release_repo")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.trim().is_empty());
        if native_release {
            if let Some(root) = args.get("source_dir").and_then(Value::as_str)
                .and_then(|source| crate::tools::fetch_artifact::ReleaseStagingRoot::from_source(Path::new(source))) {
                manifest.release_staging_roots.insert(step.step_id.clone(), root);
            }
        }
        let registry_fetch = args
            .get("registry_base")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.trim().is_empty());
        let release_fetch = registry_fetch || native_release;
        let stages = [
            ("pull-repo", "pull-repo", "acquire"),
            (
                "build",
                if release_fetch {
                    "fetch-artifact"
                } else {
                    "build-crate"
                },
                if release_fetch { "fetch" } else { "build" },
            ),
            ("binary-install", "place-file", "binary-promotion"),
            ("managed-files", "files", "managed-files"),
            ("service-daemon-reload", "systemd", "daemon-reload"),
            ("service-enable", "systemd", "enable"),
            ("service-restart", "systemd", "restart"),
            ("service-active", "systemd", "is-active-probe"),
            ("unit-authority-proof", "systemd", "show-assert"),
            ("health-proof", "check-health", "probe"),
            ("source-sha-record", "place-file", "source-sha-record"),
        ];

        let has_managed_files = args
            .get("managed_files")
            .and_then(Value::as_array)
            .is_some_and(|files| !files.is_empty());
        step.tool = "routine".into();
        step.permutation = "execute".into();
        step.args.clear();
        step.steps = stages
            .into_iter()
            .filter(|(name, _, _)| {
                (*name != "managed-files" || has_managed_files)
                    && (preserve_xenia_probes
                        || !matches!(*name, "service-active" | "unit-authority-proof" | "health-proof"))
                    && (*name != "source-sha-record"
                        || args
                            .get("source_sha_file")
                            .and_then(Value::as_str)
                            .is_some_and(|path| !path.is_empty()))
                    && (*name != "unit-authority-proof"
                        || args
                            .get("expected_unit_properties")
                            .and_then(Value::as_object)
                            .is_some())
            })
            .map(|(name, tool, permutation)| {
                let mut child_args = match name {
                    "pull-repo" => pull.clone(),
                    "build" if tool == "fetch-artifact" => {
                        let component = args
                            .get("component")
                            .cloned()
                            .unwrap_or(Value::String(String::new()));
                        let source_dir = args
                            .get("source_dir")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let binary_name = args
                            .get("binary_name")
                            .cloned()
                            .unwrap_or_else(|| component.clone());
                        let destination_root = if native_release {
                            "target/harmonia-release"
                        } else {
                            "target/harmonia-registry"
                        };
                        let destination = Value::String(
                            Path::new(source_dir)
                                .join(destination_root)
                                .join(binary_name.as_str().or_else(|| component.as_str()).unwrap_or(""))
                                .to_string_lossy()
                                .into_owned(),
                        );
                        let mut child = BTreeMap::from([
                            ("component".into(), component),
                            (
                                "registry_base".into(),
                                args.get("registry_base")
                                    .cloned()
                                    .unwrap_or(Value::String(String::new())),
                            ),
                            (
                                "release_repo".into(),
                                args.get("release_repo")
                                    .cloned()
                                    .unwrap_or(Value::String(String::new())),
                            ),
                            (
                                "release_tag".into(),
                                args.get("release_tag").cloned().unwrap_or_else(|| {
                                    serde_json::json!({"from":"pull-repo.resolved_commit"})
                                }),
                            ),
                            (
                                "api_root".into(),
                                args.get("api_root").cloned().unwrap_or(Value::String(
                                    "https://git.home.arpa/api/v1".into(),
                                )),
                            ),
                            (
                                "asset_name".into(),
                                args.get("asset_name").cloned().unwrap_or(Value::Null),
                            ),
                            (
                                "sidecar_name".into(),
                                args.get("sidecar_name").cloned().unwrap_or(Value::Null),
                            ),
                            (
                                "source_build_sha".into(),
                                serde_json::json!({"from":"pull-repo.resolved_commit"}),
                            ),
                            (
                                "source_dir".into(),
                                serde_json::json!({"from":"pull-repo.path"}),
                            ),
                            (
                                "identity".into(),
                                args.get("identity").cloned().unwrap_or_else(|| {
                                    Value::String(
                                        if native_release {
                                            "native-release-auto"
                                        } else {
                                            "liveness-marker"
                                        }
                                        .into(),
                                    )
                                }),
                            ),
                            ("destination".into(), destination),
                            (
                                "installed_binary".into(),
                                args.get("install_bin")
                                    .cloned()
                                    .unwrap_or(Value::String(String::new())),
                            ),
                            ("artifact_name".into(), binary_name),
                        ]);
                        child.insert(
                            "source_policy".into(),
                            serde_json::json!({"from":"pull-repo.source_policy","default":"artifact"}),
                        );
                        child.insert(
                            "source_reference".into(),
                            serde_json::json!({"from":"pull-repo.source_reference"}),
                        );
                        child
                    }
                    "build" => {
                        let mut c = args.clone();
                        c.insert("cwd".into(), serde_json::json!({"from":"pull-repo.path"}));
                        c.insert(
                            "source_build_sha".into(),
                            serde_json::json!({"from":"pull-repo.resolved_commit"}),
                        );
                        c.insert(
                            "installed_binary".into(),
                            args.get("install_bin")
                                .cloned()
                                .unwrap_or(Value::String(String::new())),
                        );
                        c.insert(
                            "artifact_name".into(),
                            args.get("binary_name")
                                .cloned()
                                .unwrap_or(Value::String(String::new())),
                        );
                        c.insert(
                            "bearer".into(),
                            args.get("bearer")
                                .cloned()
                                .unwrap_or_else(|| Value::String("owner".into())),
                        );
                        let component = args
                            .get("component")
                            .and_then(Value::as_str)
                            .unwrap_or("component");
                        let build_sha_key = format!(
                            "{}_BUILD_SHA",
                            component
                                .chars()
                                .map(|ch| if ch.is_ascii_alphanumeric() {
                                    ch.to_ascii_uppercase()
                                } else {
                                    '_'
                                })
                                .collect::<String>()
                        );
                        let source_sha_ref =
                            serde_json::json!({"from":"pull-repo.resolved_commit"});
                        let mut environment = args
                            .get("build_environment")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();
                        environment.insert(build_sha_key, source_sha_ref.clone());
                        if let Some(keys) = args.get("extra_source_sha_env").and_then(Value::as_array) {
                            for key in keys.iter().filter_map(Value::as_str).filter(|key| !key.is_empty()) {
                                environment.insert(key.to_owned(), source_sha_ref.clone());
                            }
                        }
                        c.insert("environment".into(), Value::Object(environment));
                        c
                    }
                    "managed-files" => {
                        let mut c = BTreeMap::new();
                        c.insert(
                            "files".into(),
                            args.get("managed_files")
                                .cloned()
                                .unwrap_or_else(|| Value::Array(Vec::new())),
                        );

                        c
                    }
                    "binary-install" => {
                        let mut c = args.clone();
                        c.insert(
                            "path".into(),
                            args.get("install_bin")
                                .cloned()
                                .unwrap_or(Value::String(String::new())),
                        );
                        c.insert(
                            "source_path".into(),
                            serde_json::json!({"from":"build.artifact"}),
                        );
                        c.insert("mode".into(), Value::from(493_u64));
                        c.insert("no_follow".into(), Value::Bool(true));
                        c.insert("collision_policy".into(), Value::String("refuse".into()));
                        c.insert("rollback_policy".into(), Value::String("exact".into()));
                        c.insert("xattrs".into(), Value::Object(serde_json::Map::new()));
                        c
                    }
                    "service-daemon-reload"
                    | "service-enable"
                    | "service-restart"
                    | "service-active"
                    | "unit-authority-proof" => {
                        let mut c = args.clone();
                        let managed_files_changed = if has_managed_files {
                            serde_json::json!({"from":"managed-files.truthful_changed","default":false})
                        } else {
                            Value::Bool(false)
                        };
                        for (k, r) in [
                            ("source_dir", "pull-repo.path"),
                            ("source_sha", "build.source_build_sha"),
                            ("source_reference", "pull-repo.source_reference"),
                            ("source_remote", "pull-repo.source_remote"),
                            ("source_changed", "pull-repo.changed"),
                            ("build_changed", "build.changed"),
                            ("binary_changed", "binary-install.changed"),
                        ] {
                            c.insert(k.into(), serde_json::json!({"from":r}));
                        }
                        c.insert("managed_files_changed".into(), managed_files_changed);
                        if name == "unit-authority-proof" {
                            if let Some(expected) = args.get("expected_unit_properties") {
                                c.insert("expected".into(), expected.clone());
                            }
                        }
                        c.insert(
                            "user".into(),
                            args.get("user").cloned().unwrap_or(Value::Bool(false)),
                        );
                        c
                    }
                    "source-sha-record" => {
                        let mut c = BTreeMap::new();
                        c.insert(
                            "path".into(),
                            args.get("source_sha_file")
                                .cloned()
                                .unwrap_or(Value::String(String::new())),
                        );
                        c.insert(
                            "declared_bytes".into(),
                            serde_json::json!({"from":"build.source_build_sha"}),
                        );
                        c.insert("mode".into(), Value::from(420_u64));
                        c.insert("no_follow".into(), Value::Bool(true));
                        c.insert("collision_policy".into(), Value::String("refuse".into()));
                        c.insert("rollback_policy".into(), Value::String("exact".into()));
                        c.insert("xattrs".into(), Value::Object(serde_json::Map::new()));
                        c
                    }
                    _ => {
                        let mut c = args.clone();
                        let url = args.get("url").and_then(Value::as_str).unwrap_or("");
                        let health_url =
                            if let Some(suffix) = args.get("health_path_suffix").and_then(Value::as_str).filter(|suffix| !suffix.is_empty()) {
                                let base = url.trim_end_matches('/');
                                if base.ends_with(suffix) {
                                    base.to_string()
                                } else {
                                    format!("{base}{suffix}")
                                }
                            } else {
                                url.to_string()
                            };
                        c.insert("url".into(), Value::String(health_url));
                        if let Some(v) = args.get("health_expected_contains") {
                            c.insert("expected_contains".into(), v.clone());
                        } else {
                            c.insert(
                                "expected_contains".into(),
                                serde_json::json!({"from":"build.source_build_sha"}),
                            );
                        }
                        c
                    }
                };
                if preserve_xenia_probes
                    && matches!(name, "build" | "binary-install" | "service-restart")
                {
                    child_args.insert("guest_runtime".into(), Value::Bool(true));
                }
                if name == "build"
                    && tool == "fetch-artifact"
                    && args.contains_key("profile_axis")
                {
                    child_args.insert(
                        "profile_axis".into(),
                        args.get("profile_axis")
                            .cloned()
                            .unwrap_or_else(|| {
                                Value::String(
                                    crate::atoms::ask::fetch_artifact::PROFILE_AXIS.into(),
                                )
                            }),
                    );
                    child_args.insert(
                        "profile_source".into(),
                        args.get("profile_source").cloned().unwrap_or_else(|| {
                            Value::String(
                                crate::atoms::ask::fetch_artifact::DEFAULT_PROFILE_SOURCE.into(),
                            )
                        }),
                    );
                }
                RoutineStep {
                    name: name.into(),
                    tool: tool.into(),
                    permutation: Some(permutation.into()),
                    args: child_args,
                    extra: BTreeMap::new(),
                }
            })
            .collect();
    }
}

pub(crate) fn lower_service_runtime_file_steps(manifest: &mut LadderManifest) -> Result<(), String> {
    for step in &mut manifest.ladder {
        if step.tool != "routine" || step.permutation != "execute" {
            continue;
        }
        let Some(index) = step
            .steps
            .iter()
            .position(|child| child.name == "managed-files" && child.tool == "files")
        else {
            for child in &mut step.steps {
                if matches!(
                    child.name.as_str(),
                    "service-daemon-reload"
                        | "service-enable"
                        | "service-restart"
                        | "service-active"
                ) {
                    child
                        .args
                        .insert("managed_files_changed".into(), Value::Bool(false));
                }
            }
            continue;
        };
        let original = step.steps[index].clone();

        let declarations = original
            .args
            .get("files")
            .or_else(|| original.args.get("managed_files"))
            .and_then(Value::as_array)
            .ok_or_else(|| "managed-files-declaration-array-missing".to_string())?
            .clone();
        let mut configuration = Vec::new();
        let mut replacement = Vec::new();
        for (ordinal, declaration) in declarations.into_iter().enumerate() {
            let object = declaration
                .as_object()
                .ok_or_else(|| format!("managed-file-declaration-{ordinal}-not-object"))?;
            let category = match object.get("category").and_then(Value::as_str) {
                None | Some("known-good") => "known-good",
                Some("interactable") => "interactable",
                Some(category) => {
                    return Err(format!(
                        "managed-file-declaration-{ordinal}-category-unsupported-{category}"
                    ));
                }
            };
            let known_good = category == "known-good";
            let operation = object
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("place");
            let Some(path) = object.get("path").and_then(Value::as_str) else {
                return Err(format!("managed-file-declaration-{ordinal}-path-missing"));
            };
            if path.is_empty() {
                return Err(format!("managed-file-declaration-{ordinal}-path-invalid"));
            }
            if category == "interactable" {
                let mut declaration = declaration;
                if let Some(object) = declaration.as_object_mut() {
                    object.insert("category".into(), Value::String(category.into()));
                }
                configuration.push(declaration);
                continue;
            }
            if matches!(operation, "present" | "hotfix" | "untouchable")
                || (operation == "place"
                    && !known_good
                    && matches!(
                        crate::tools::files::classify_target(Path::new(path)),
                        crate::tools::files::TargetClass::Config
                    ))
            {
                let mut declaration = declaration;
                configuration.push(declaration);
                continue;
            }
            if operation == "place" {
                if !known_good
                    && matches!(
                        crate::tools::files::classify_target(Path::new(path)),
                        crate::tools::files::TargetClass::Config
                    )
                {
                    configuration.push(declaration);
                    continue;
                }
                let mut args = BTreeMap::new();
                args.insert("path".into(), Value::String(path.into()));
                args.insert(
                    "declared_bytes".into(),
                    object
                        .get("content")
                        .cloned()
                        .unwrap_or_else(|| Value::String(String::new())),
                );
                args.insert("xattrs".into(), Value::Object(serde_json::Map::new()));
                args.insert("no_follow".into(), Value::Bool(true));
                args.insert("collision_policy".into(), Value::String("refuse".into()));
                args.insert("rollback_policy".into(), Value::String("exact".into()));
                for key in ["mode", "uid", "gid", "owner", "group"] {
                    if let Some(value) = object.get(key) {
                        args.insert(key.into(), value.clone());
                    }
                }
                replacement.push(RoutineStep {
                    name: format!("managed-place-{ordinal}"),
                    tool: "place-file".into(),
                    permutation: Some("place".into()),
                    args,
                    extra: BTreeMap::from([(
                        "canonical_atom".into(),
                        Value::String("place-file:place".into()),
                    )]),
                });
                continue;
            }
            let xattrs = object
                .get("xattrs")
                .ok_or_else(|| format!("managed-file-declaration-{ordinal}-xattrs-missing"))?;
            let no_follow = object
                .get("no_follow")
                .and_then(Value::as_bool)
                .ok_or_else(|| format!("managed-file-declaration-{ordinal}-no_follow-missing"))?;
            let collision_policy = object
                .get("collision_policy")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!("managed-file-declaration-{ordinal}-collision_policy-missing")
                })?;
            let rollback_policy = object
                .get("rollback_policy")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!("managed-file-declaration-{ordinal}-rollback_policy-missing")
                })?;
            if !no_follow {
                return Err(format!(
                    "managed-file-declaration-{ordinal}-no_follow-unsupported-false"
                ));
            }
            if collision_policy != "refuse" {
                return Err(format!("managed-file-declaration-{ordinal}-collision_policy-unsupported-{collision_policy}"));
            }
            if !xattrs.as_object().is_some_and(|object| object.is_empty()) {
                return Err(format!(
                    "managed-file-declaration-{ordinal}-xattrs-unsupported"
                ));
            }
            if rollback_policy != "exact" {
                return Err(format!("managed-file-declaration-{ordinal}-rollback_policy-unsupported-{rollback_policy}"));
            }
            let kind = operation;
            let (tool, permutation) = match kind {
                "place" => ("place-file", "place"),
                "backfill" => ("backfill-file", "backfill"),
                "remove" => ("remove-file", "remove-file"),
                "symlink" => ("files", "symlink-converge"),
                other => {
                    return Err(format!(
                        "managed-file-declaration-{ordinal}-operation-unsupported-{other}"
                    ))
                }
            };
            if matches!(
                crate::tools::files::classify_target(Path::new(path)),
                crate::tools::files::TargetClass::Config
            ) {
                configuration.push(declaration);
                continue;
            }
            let mut args = BTreeMap::new();
            args.insert("path".into(), Value::String(path.into()));
            args.insert("xattrs".into(), Value::Object(serde_json::Map::new()));
            args.insert("no_follow".into(), Value::Bool(true));
            args.insert("collision_policy".into(), Value::String("refuse".into()));
            args.insert("rollback_policy".into(), Value::String("exact".into()));
            match kind {
                "place" | "backfill" => {
                    let bytes = object
                        .get("content")
                        .or_else(|| object.get("declared_bytes"));
                    let source = object.get("source_path");
                    if kind == "backfill" && source.is_some() {
                        return Err(format!(
                            "managed-file-declaration-{ordinal}-backfill-source_path-unsupported"
                        ));
                    }
                    if bytes.is_none() == source.is_none() {
                        return Err(format!(
                            "managed-file-declaration-{ordinal}-source-tail-ambiguous"
                        ));
                    }
                    if let Some(value) = bytes {
                        args.insert("declared_bytes".into(), value.clone());
                    }
                    if let Some(value) = source {
                        args.insert("source_path".into(), value.clone());
                    }
                    for key in ["mode", "uid", "gid"] {
                        let value = object.get(key).ok_or_else(|| {
                            format!("managed-file-declaration-{ordinal}-{key}-missing")
                        })?;
                        args.insert(key.into(), value.clone());
                    }
                }
                "remove" => {}
                "symlink" => {
                    for key in [
                        "source",
                        "target",
                        "required_source_kind",
                        "conflict_policy",
                    ] {
                        let value = object.get(key).ok_or_else(|| {
                            format!("managed-file-declaration-{ordinal}-{key}-missing")
                        })?;
                        args.insert(key.into(), value.clone());
                    }
                }
                _ => unreachable!(),
            }
            replacement.push(RoutineStep {
                name: format!("managed-{kind}-{ordinal}"),
                tool: tool.into(),
                permutation: Some(permutation.into()),
                args,
                extra: BTreeMap::from([(
                    "canonical_atom".into(),
                    Value::String(format!("{tool}:{permutation}")),
                )]),
            });
        }
        step.steps.splice(index..=index, replacement);
        if !configuration.is_empty() {
            let mut proposal = original;
            proposal
                .args
                .insert("files".into(), Value::Array(configuration));
            proposal.name = "managed-files".into();
            proposal.tool = "files".into();
            proposal.permutation = Some("managed-files".into());
            // Keep the configuration-only proposal before the service epilogue;
            // it is not an executable managed-file producer for those consumers.
            let service_index = step
                .steps
                .iter()
                .position(|child| child.name == "service-daemon-reload")
                .unwrap_or(step.steps.len());
            step.steps.insert(service_index, proposal);
            for child in &mut step.steps {
                if matches!(
                    child.name.as_str(),
                    "service-daemon-reload"
                        | "service-enable"
                        | "service-restart"
                        | "service-active"
                ) {
                    child.args.insert(
                        "managed_files_changed".into(),
                        serde_json::json!({"from":"managed-files.truthful_changed"}),
                    );
                }
            }
        }
        // A stamp is valid when the exact managed-files producer is declared in
        // BackfillFiles; its changed state is carried to RestartServices consumers.
        let same_band_managed_file_producer = step.steps.iter().any(|child| {
            let managed_identity = ((child.name == "managed-files"
                || child.name.starts_with("managed-place-"))
                && child.tool == "files"
                && child.permutation.as_deref() == Some("managed-files"))
                || (child.name.starts_with("managed-place-")
                    && child.tool == "place-file"
                    && child.permutation.as_deref() == Some("place"))
                || (child.name.starts_with("managed-backfill-")
                    && child.tool == "backfill-file"
                    && child.permutation.as_deref() == Some("backfill"))
                || (child.name.starts_with("managed-remove-")
                    && child.tool == "remove-file"
                    && child.permutation.as_deref() == Some("remove-file"))
                || (child.name.starts_with("managed-symlink-")
                    && child.tool == "files"
                    && child.permutation.as_deref() == Some("symlink-converge"));
            let placement = child
                .permutation
                .as_deref()
                .and_then(|permutation| {
                    crate::tools::get(&child.tool).and_then(|tool| tool.permutation(permutation))
                })
                .and_then(|permutation| permutation.placement)
                .map(crate::tools::Placement::band);
            managed_identity && placement == Some(crate::bands::Band::BackfillFiles)
        });
        for child in &mut step.steps {
            if matches!(
                child.name.as_str(),
                "service-daemon-reload" | "service-enable" | "service-restart" | "service-active"
            ) {
                child.args.insert(
                    "managed_files_changed".into(),
                    if same_band_managed_file_producer {
                        serde_json::json!({"from":"managed-files.truthful_changed"})
                    } else {
                        Value::Bool(false)
                    },
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn finalize_installed_state_proof(
    pending: &crate::atoms::ask::beam::PendingBeamFinalization,
) -> Result<(), String> {
    crate::bands::beam::finalize_beam_after_health(
        Some(&pending.authorization),
        &pending.receipt_dir,
        &pending.door_url,
    )
}

pub(crate) fn xenia_source_sha_changed(args: &BTreeMap<String, Value>) -> bool {
    args.contains_key("xenia_id") && args.get("running_source_sha") != args.get("source_sha")
}
