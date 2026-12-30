use crate::*;
use std::path::{Path, PathBuf};
use serde_json::json;
use crate::bands::report_home::refusal::write_cli_run_refusal;

pub(crate) struct ProfileUpdatePolicy {
    pub(crate) expected: &'static str,
    pub(crate) normalize: bool,
    pub(crate) refusal_stem: &'static str,
    pub(crate) lock_path: fn() -> PathBuf,
    pub(crate) materialize_receipt: fn(&Path, &str) -> Result<PathBuf, String>,
    pub(crate) acquire_lock: fn(&Path, ReexecLockHandoff) -> Result<ConvergenceLockGuard, ConvergenceLockFailure>,
}

pub(crate) fn run_profile_update_with_policy(profile: &Profile, module_root: &Path, receipt_dir: &Path, mode: UpdateMode<'_>, policy: &ProfileUpdatePolicy) -> Result<(), String> {
    let matches = if policy.normalize {
        normalize_profile_id(&profile.id) == policy.expected && normalize_profile_id(&profile.identity) == policy.expected
    } else { profile.id == policy.expected && profile.identity == policy.expected };
    if !matches {
        let reason = format!("{} requires {}/{} profile, got {}/{}", policy.refusal_stem, policy.expected, policy.expected, profile.id, profile.identity);
        write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?;
        return Err(reason);
    }
    let suite_debt = match enforce_update_suite(profile, module_root) {
        Ok(debt) => debt,
        Err(reason) => { write_profile_update_refusal(receipt_dir, profile, mode.is_software_apply(), &reason)?; return Err(reason); }
    };
    super::transaction::rolling_update_run(profile, module_root, receipt_dir, mode, None, suite_debt,
        (policy.lock_path)(), policy.materialize_receipt, policy.acquire_lock)
}

pub(crate) fn inspect_profile_value(path: &str, members: &[(&str, &str)]) -> Result<serde_json::Value, String> {
    let mut lines = Vec::<String>::new();
    let profile_path = Path::new(path);
    let profile = load_profile(profile_path).map_err(|e| e.to_string())?;
    let module_root = default_module_root(profile_path);
    let projection = load_profile_projection(
        &profile, &module_root, &std::collections::BTreeSet::new(),
    )?;
    if let Some((id, error)) = projection.errors.iter().next() {
        return Err(format!("module-unresolved id={id} {error}"));
    }
    let module_seats = profile
        .modules
        .iter()
        .map(|module_id| {
            let module_dir =
                crate::bands::stage_profile::resolve_module_dir(&module_root, module_id)?;
            if !lawful_module_manifest_exists(&module_dir) {
                return Err(format!(
                    "module-missing id={} local_root={} shared_root={}",
                    module_id,
                    module_root.display(),
                    crate::bands::stage_profile::shared_module_root(&module_root)
                        .map(|path| path.display().to_string())
                        .unwrap_or_else(|| "none".to_string())
                ));
            }
            let seat = if projection.authority_excluded.contains(module_id) {
                "authority-excluded"
            } else if crate::bands::stage_profile::module_uses_shared_seat(
                &module_root,
                &module_dir,
            ) {
                "shared"
            } else {
                "profile"
            };
            Ok(format!("{module_id}:{seat}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let extension = crate::bands::stage_profile::profile_extends(&module_root)?;
    let excluded_module_ids =
        crate::bands::stage_profile::profile_excludes(&module_root)?;
    let plan = projection.derive_standing_update_plan(&profile, &module_root)?;
    let module_is_member = |member: &str, module_id: &str| {
        plan.member_modules
            .get(member)
            .is_some_and(|modules| modules.iter().any(|id| id.as_str() == module_id))
    };
    let pinned_module_membership = profile
        .modules
        .iter()
        .map(|module_id| {
            let classification = members.iter().find_map(|(member, label)|
                module_is_member(member, module_id).then_some(*label))
                .or_else(|| plan.gui_member.as_deref().filter(|member| module_is_member(member, module_id)).map(|_| "gui-face"))
                .unwrap_or("unpinned");
            format!("{module_id}:{classification}")
        })
        .collect::<Vec<_>>();
    lines.push(format!("schema=harmonia.profile.inspect.v1"));
    lines.push(format!("ok=true"));
    lines.push(format!("profile_id={}", profile.id));
    lines.push(format!("identity={}", profile.identity));
    lines.push(format!("module_count={}", profile.modules.len()));
    if let Some(base_id) = extension.as_deref() {
        lines.push(format!("extends={base_id}"));
        lines.push(format!("base_profile_id={base_id}"));
        lines.push(format!("union_module_count={}", profile.modules.len()));
    }
    if let Some(module_ids) = excluded_module_ids.as_ref() {
        lines.push(format!("excluded_module_ids={}", module_ids.join(",")));
    }
    if let Some(authority) = &profile.package_authority {
        lines.push(format!("package_authority={}/{}", authority.os_family, authority.package_manager));
    }
    lines.push(format!("modules={}", profile.modules.join(",")));
    lines.push(format!("module_seats={}", module_seats.join(",")));
    lines.push(format!("module_status={}", profile.modules.iter().map(|id| {
        let status = if projection.authority_excluded.contains(id) {
            "authority-excluded"
        } else {
            "resolved"
        };
        format!("{id}:{status}")
    }).collect::<Vec<_>>().join(",")));
    lines.push(format!(
        "pinned_module_membership={}",
        pinned_module_membership.join(",")
    ));
    let safe_modules = crate::bands::stage_profile::groups::read_device_module_policy()
        .map(|policy| policy.safe_modules)?;
    let census = profile.modules.iter()
        .filter(|id| !projection.outside_set(id, true) && projection.modules.contains_key(*id))
        .map(|id| {
            let targets = plan.targets.iter().filter(|target| &target.module == id && safe_modules.contains(id)).count();
            let services = plan.services.iter().filter(|service| &service.module == id && safe_modules.contains(id)).count();
            format!("{id}:{targets}/{services}")
        }).collect::<Vec<_>>();
    lines.push(format!("census={}", census.join(",")));
    Ok(diagnostic_value(lines))
}

pub(crate) fn plan_run_value(path: &str, receipt_dir: PathBuf, require_categories: bool) -> Result<serde_json::Value, String> {
    let mut lines = Vec::<String>::new();
    let profile_path = Path::new(path);
    let profile = load_profile(profile_path).map_err(|e| e.to_string())?;
    let module_root = default_module_root(profile_path);
    let profile_requires_categories = crate::atoms::ask::raw_text(Path::new(path))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| {
            value
                .get("categories_required")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(false);
    validate_profile_managed_file_categories(
        &profile,
        &module_root,
        profile_requires_categories || require_categories,
    )?;
    let observe = UpdateMode::Observe;
    crate::bands::stage_profile::reconcile_legacy_module_seats(
        &profile,
        &module_root,
        &receipt_dir,
        &observe,
    )?;
    write_plan_receipts(&profile, &module_root, &receipt_dir).map_err(|e| e.to_string())?;
    lines.push(format!("schema=harmonia.plan_run.v1"));
    lines.push(format!("ok=true"));
    lines.push(format!("profile_id={}", profile.id));
    lines.push(format!("receipt_dir={}", receipt_dir.display()));
    lines.push(format!("mutation=false"));
    Ok(diagnostic_value(lines))
}

pub(crate) fn run_certificate_update_typed(apply: bool, receipt_dir: &Path, invocation: Invocation, policy_for: fn(&Profile) -> ProfileUpdatePolicy, unavailable: fn(), before: fn(&Profile), after: fn(&Profile)) -> Result<(), String> {
    update_from_certificate_typed(apply, receipt_dir, invocation, policy_for, unavailable, before, after)
}

pub(crate) fn run_profile_typed(path: &str, receipt_dir: &Path, apply: bool, require_categories: bool,
    invocation: &Invocation, policy_for: fn(&Profile) -> Option<ProfileUpdatePolicy>, fallback_for: fn(&str) -> &'static str, reconcile: fn(&Profile)) -> Result<(), String> {
    let module_root = default_module_root(Path::new(path));
    let profile = match load_profile(Path::new(path)) {
        Ok(profile) => profile,
        Err(error) => {
            let reason = error.to_string();
            write_cli_run_refusal(
                receipt_dir,
                "run-profile",
                apply,
                None,
                &reason,
            )?;
            return Err(reason);
        }
    };
    let policy = policy_for(&profile);
    let fallback_stem = fallback_for(&profile.id);
    let mode = UpdateMode::from_apply_flag_with_invocation(
        apply,
        invocation.key(),
    );
    let profile_requires_categories = crate::atoms::ask::raw_text(Path::new(path))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| {
            value
                .get("categories_required")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(false);
    let require_categories =
        require_categories || profile_requires_categories;
    if let Err(reason) =
        validate_profile_managed_file_categories(&profile, &module_root, require_categories)
    {
        write_cli_run_refusal(
            receipt_dir,
            fallback_stem,
            mode.is_software_apply(),
            Some(&profile.id),
            &reason,
        )?;
        return Err(reason);
    }
    let _proposal_observation = crate::receipts::ProposalObservationGuard::enter();
    match policy {
        Some(policy) => {
            let _engine_lock = super::transaction::ensure_press_engine_lock(mode.is_software_apply())?;
            if mode.is_software_apply() { reconcile(&profile); }
            run_profile_update_with_policy(&profile, &module_root, receipt_dir, mode, &policy)
        }
        None => run_profile_engine(&profile, &module_root, receipt_dir, mode),
    }
}

pub(crate) fn asserted_update_typed(path: &str, receipt_dir: &Path, apply: bool, asserted: &str, invocation: &Invocation, policy: &ProfileUpdatePolicy, reconcile: fn(&Profile)) -> Result<(), String> {
    verify_asserted_profile(asserted)?;
    let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
    let module_root = default_module_root(Path::new(path));
    let mode = UpdateMode::from_apply_flag_with_invocation(apply, invocation.key());
    let _engine_lock = super::transaction::ensure_press_engine_lock(mode.is_software_apply())?;
    if mode.is_software_apply() { reconcile(&profile); }
    run_profile_update_with_policy(&profile, &module_root, receipt_dir, mode, policy)
}

pub(crate) fn run_single_module_sync_typed(path: &str, module_path: &str, receipt_dir: &Path, apply: bool, invocation: &Invocation, expected: &str, lane: &str, receipt_schema: &str) -> Result<(), String> {
    let mode = UpdateMode::from_apply_flag_with_invocation(apply, invocation.key());
    let profile = load_profile(Path::new(path)).map_err(|e| e.to_string())?;
    if profile.id != expected || profile.identity != expected {
        return Err(format!("{lane} requires {expected}/{expected} profile, got {}/{}", profile.id, profile.identity));
    }
    let module = load_module(Path::new(module_path))?;
    let module_root = default_module_root(Path::new(path));
    let harmonia_root = harmonia_root_from_module_root(&module_root);
    let run_started = std::time::Instant::now();
    let execution = execute_profile_module(&module, &module_root, receipt_dir, mode.software_authorization(),
        &harmonia_root, mode.invocation(), Some(lane))?;
    crate::bands::report_home::report_single_module_sync(&profile, &module, &execution, &module_root, receipt_dir, &mode, run_started.elapsed().as_millis(), receipt_schema)?;
    if execution.ok { Ok(()) } else {
        Err(execution.first_missing_signal.unwrap_or_else(|| format!("{lane}-failed")))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UpdateModuleArgs {
    pub(crate) profile_path: PathBuf,
    pub(crate) module_id: String,
    pub(crate) receipt_dir: Option<PathBuf>,
    pub(crate) apply: bool,
}

pub(crate) fn update_module_typed(
    parsed: UpdateModuleArgs,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    envelope_update: bool,
) -> Result<(), String> {
    let mut profile = load_profile(&parsed.profile_path).map_err(|e| e.to_string())?;
    if !profile.modules.iter().any(|id| id == &parsed.module_id) {
        return Err(format!("module-not-in-profile-spine-{}", parsed.module_id));
    }

    let policy = read_device_module_policy()?;
    profile.syzygy_declaration = policy.syzygy_declaration.clone();
    let module_root = default_module_root(&parsed.profile_path);
    let projection =
        load_profile_projection(&profile, &module_root, &std::collections::BTreeSet::new())?;
    let update_plan = projection.derive_update_plan(&profile, &module_root)?;
    if update_plan
        .member_modules
        .values()
        .any(|members| members.iter().any(|member| member == &parsed.module_id))
    {
        return Err(format!(
            "module-is-pinned-syzygy-member-{}",
            parsed.module_id
        ));
    }
    if policy.disabled_modules.contains(&parsed.module_id) {
        return Err(format!("module-disabled-{}", parsed.module_id));
    }

    let receipt_dir = parsed
        .receipt_dir
        .as_deref()
        .unwrap_or_else(|| Path::new("/var/lib/harmonia/receipts/update-module-latest"));
    let profile_receipt = json_run_stdout() || active_intent_id().is_some();
    if projection.authority_excluded.contains(&parsed.module_id) {
        return crate::bands::report_home::report_excluded_module(&profile, &parsed.module_id, receipt_dir, profile_receipt);
    }
    projection.modules.get(&parsed.module_id).ok_or_else(|| {
        projection
            .errors
            .get(&parsed.module_id)
            .cloned()
            .unwrap_or_else(|| format!("module-not-in-projection-{}", parsed.module_id))
    })?;
    crate::bands::stage_profile::resolve_module_dir(&module_root, &parsed.module_id)?;
    let mode = UpdateMode::from_apply_flag_with_invocation(parsed.apply, invocation);
    if mode.is_software_apply() {
        crate::atoms::r#do::ritual::guard_unarmed_act(mode.invocation(), &profile.id)?;
    }
    let mut intent_profile = profile.clone();
    intent_profile.modules = vec![parsed.module_id.clone()];
    let execution = crate::bands::run_single_intent_breath(
        &intent_profile,
        &module_root,
        receipt_dir,
        &mode,
        &projection,
        &policy.disabled_modules,
        None,
        None,
        None,
        &[crate::bands::Band::ManagedFiles, crate::bands::Band::ConfigPropose, crate::bands::Band::ServiceRuntime, crate::bands::Band::AurRatchet],
        true,
    )?;
    crate::bands::report_home::report_updated_module(&profile, &parsed.module_id, &execution, receipt_dir, &mode, profile_receipt, envelope_update)
}

pub(crate) fn update_from_certificate_typed(
    apply: bool, receipt_dir: &Path, invocation: crate::Invocation,
    policy_for: fn(&Profile) -> ProfileUpdatePolicy,
    unavailable: fn(), before: fn(&Profile), after: fn(&Profile),
) -> Result<(), String> {
    let context = invocation.context();
    let refused_run_id = context
        .map(|context| context.run_id.clone())
        .unwrap_or_else(crate::receipts::run_id_from_stamp);
    let _run_id_guard = crate::receipts::RunIdGuard::enter(&refused_run_id);
    let requested_receipt_dir = receipt_dir.to_path_buf();
    let write_early_refusal = |receipt: serde_json::Value,
                               reason: &str,
                               failure_label: &str,
                               _promote_latest: bool|
     -> Result<(), String> {
        persist_fixed_refusal(
            &requested_receipt_dir,
            "update",
            &receipt,
            reason,
            failure_label,
        )
    };
    let mode = UpdateMode::from_apply_flag_with_invocation(apply, invocation.key());
    let _run_lock = match enter_engine_run_lock(mode.is_software_apply(), super::renew_self::reexec_lock_handoff()) {
        Ok(guard) => guard,
        Err(EngineRunLockFailure::Busy) => {
            let reason = "run-in-progress";
            write_early_refusal(
                json!({
                    "schema": "harmonia.run_profile.v1",
                    "ok": false,
                    "mutation": mode.is_software_apply(),
                    "mode": "refused",
                    "profile_id": serde_json::Value::Null,
                    "identity": serde_json::Value::Null,
                    "identity_source": "certificate",
                    "lock_path": engine_run_lock_path(),
                    "first_missing_signal": reason,
                }),
                reason,
                "update-refusal-receipt-failed",
                false,
            )?;
            return Err(reason.to_string());
        }
        Err(EngineRunLockFailure::Unavailable(reason)) => {
            write_early_refusal(
                json!({
                    "schema": "harmonia.run_profile.v1",
                    "ok": false,
                    "mutation": mode.is_software_apply(),
                    "mode": if mode.is_software_apply() { "apply" } else { "report-only" },
                    "profile_id": serde_json::Value::Null,
                    "identity": serde_json::Value::Null,
                    "identity_source": "certificate",
                    "lock_path": engine_run_lock_path(),
                    "first_missing_signal": reason,
                }),
                &reason,
                "update-lock-receipt-failed",
                true,
            )?;
            return Err(reason);
        }
    };
    if env::var(TOOLCHAIN_HANDOFF).as_deref() != Ok("1")
        && !crate::bands::renew_self::self_update_reexec_guard_active()
    {
        schedule::reconcile_update_timer(mode.is_software_apply(), invocation.key())?;
    }
    let certificate_path = device_profile_certificate_path();
    let (profile, profile_path) = match resolve_certificate_profile() {
        Ok(resolved) => resolved,
        Err(reason) => {
            if mode.is_software_apply() { unavailable(); }
            write_early_refusal(
                json!({
                    "schema": "harmonia.run_profile.v1",
                    "ok": false,
                    "mutation": mode.is_software_apply(),
                    "mode": if mode.is_software_apply() { "apply" } else { "report-only" },
                    "profile_id": serde_json::Value::Null,
                    "identity": serde_json::Value::Null,
                    "identity_source": "certificate",
                    "first_missing_signal": reason,
                }),
                &reason,
                "device-profile-refusal-receipt-failed",
                true,
            )?;
            return Err(reason);
        }
    };
    if mode.is_software_apply() { before(&profile); }
    if let Err(reason) = crate::bands::source_authority::validate_declared_sources(&certificate_path) {
        write_early_refusal(
            json!({
                "schema": "harmonia.run_profile.v1",
                "ok": false,
                "mutation": mode.is_software_apply(),
                "mode": if mode.is_software_apply() { "apply" } else { "report-only" },
                "profile_id": profile.id,
                "identity": profile.identity,
                "identity_source": "certificate",
                "source_validation": "blocked-before-module-mutation",
                "first_missing_signal": reason,
            }),
            &reason,
            "source-validation-refusal-receipt-failed",
            true,
        )?;
        return Err(reason);
    }
    let receipt_dir = requested_receipt_dir;
    let module_root = default_module_root(&profile_path);
    let policy = policy_for(&profile);
    let lock_path = (policy.lock_path)();
    let apply = mode.is_software_apply();
    let result = enforce_update_suite(&profile, &module_root).and_then(|suite_debt| {
        super::transaction::rolling_update_run(
            &profile, &module_root, &receipt_dir, mode, context, suite_debt,
            lock_path, policy.materialize_receipt, policy.acquire_lock,
        )
    });
    if apply { after(&profile); }
    result
}

pub(crate) fn validate_profile_managed_file_categories(
    profile: &crate::Profile,
    module_root: &Path,
    required: bool,
) -> Result<(), String> {
    for module in &profile.modules {
        let path = crate::bands::stage_profile::resolve_module_dir(module_root, module)?
            .join("manifest.json");
        if path.exists() && crate::tools::ladder::is_ladder_manifest(&path) {
            let profile_index = module_root
                .parent()
                .map(|profile_root| profile_root.join("index.json"))
                .filter(|path| path.is_file());
            crate::tools::ladder::load_ladder_manifest_with_context(&path, required, profile_index.as_deref())?;
        }
    }
    Ok(())
}
