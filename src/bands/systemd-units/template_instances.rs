//! One transaction-local observation of the slot lever; no settings or history writer.
use crate::atoms::ask::backfill_file::{BackupPolicy, DeclaredOwnership};
use crate::atoms::comparison;
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use crate::atoms::r#do::InvocationKey;
use crate::tools::systemd::{observe_unit, UnitState};
use crate::OperationOutcome;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

struct Adapter<'a> {
    target: &'a str,
    payload: &'a str,
    slots: Vec<&'a str>,
    unit_prefix: &'a str,
    unit_suffix: &'a str,
}

fn adapter(args: &BTreeMap<String, Value>) -> Result<Adapter<'_>, String> {
    let required = |name: &str| {
        args.get(name).and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("template-instances-{name}-missing-or-empty"))
    };
    let target = required("template_target")?;
    let payload = required("template_payload")?;
    let unit_prefix = target
        .strip_prefix("/etc/systemd/system/")
        .and_then(|name| name.strip_suffix("@.service"))
        .filter(|name| {
            !name.is_empty()
                && !name.contains("..")
                && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        })
        .ok_or("template-instances-template_target-invalid")?;
    let unit_suffix = "service";
    if payload.contains('\0')
        || payload.split('/').any(|part| part.is_empty() || part == "." || part == "..")
        || !Path::new(payload).components().all(|part| matches!(part, Component::Normal(_)))
    {
        return Err("template-instances-template_payload-invalid".to_string());
    }
    let mut seen = BTreeSet::new();
    let slots = args.get("slots").and_then(Value::as_array)
        .filter(|slots| !slots.is_empty())
        .ok_or("template-instances-slots-missing-or-empty")?
        .iter()
        .map(|slot| {
            let slot = slot.as_str().filter(|slot| {
                !slot.is_empty()
                    && slot.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-'))
            }).ok_or_else(|| "template-instances-slots-invalid-or-empty".to_string())?;
            if !seen.insert(slot) {
                return Err("template-instances-slots-duplicate".to_string());
            }
            Ok(slot)
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(Adapter { target, payload, slots, unit_prefix, unit_suffix })
}

#[derive(Serialize)]
pub(crate) struct Instance {
    unit: String,
    desired_enabled: bool,
    observed: UnitState,
    actions: Vec<&'static str>,
}

#[derive(Serialize)]
pub(crate) struct Template {
    target: String,
    changed: bool,
    desired_sha256: String,
    mode: u32,
    uid: u32,
    gid: u32,
    #[serde(skip)]
    bytes: Vec<u8>,
}

#[derive(Serialize)]
pub(crate) struct Plan {
    status: &'static str,
    template: Option<Template>,
    manager_actions: Vec<&'static str>,
    instances: Vec<Instance>,
}

impl Plan {
    fn different(&self) -> bool {
        self.template
            .as_ref()
            .is_some_and(|template| template.changed)
            || self
                .instances
                .iter()
                .any(|instance| !instance.actions.is_empty())
    }
}

pub(crate) fn plan(module_dir: &Path, args: &BTreeMap<String, Value>) -> Result<Plan, String> {
    let adapter = adapter(args)?;
    let Some(local_ai) =
        crate::bands::stage_profile::read_device_local_ai()?.filter(|value| !value.is_null())
    else {
        return Ok(Plan {
            status: "local-ai-absent",
            template: None,
            manager_actions: Vec::new(),
            instances: Vec::new(),
        });
    };
    if !local_ai.is_object() {
        return Err("model-slots-invalid-local_ai".into());
    }
    if local_ai
        .get("schema")
        .is_some_and(|schema| schema != "appliance.local_ai.v1")
    {
        return Err("model-slots-foreign-schema".into());
    }
    let slots = local_ai.get("slots").filter(|value| !value.is_null());
    if slots.is_some_and(|value| !value.is_object()) {
        return Err("model-slots-invalid-local_ai.slots".into());
    }
    // Validate every desired slot before observing a target or acquiring a mutation capability.
    let mut desired = Vec::new();
    for slot in adapter.slots {
        let model = slots
            .and_then(|slots| slots.get(slot))
            .and_then(|slot| slot.get("model"));
        let filled = match model {
            None | Some(Value::Null) => false,
            Some(Value::String(model)) if !model.is_empty() => true,
            _ => return Err(format!("model-slots-invalid-local_ai.slots.{slot}.model")),
        };
        desired.push((format!("{}@{slot}.{}", adapter.unit_prefix, adapter.unit_suffix), filled));
    }
    let source = module_dir.join(adapter.payload);
    let metadata = crate::atoms::ask::nofollow_metadata(&source)
        .map_err(|error| format!("model-slots-template-read-failed: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("model-slots-template-not-regular".into());
    }
    let bytes = crate::atoms::ask::bytes(&source)
        .map_err(|error| format!("model-slots-template-read-failed: {error}"))?;
    let observed = crate::atoms::ask::backfill_file::probe::file(
        Path::new(adapter.target),
        &bytes,
        Some(0o644),
        DeclaredOwnership {
            uid: Some(0),
            gid: Some(0),
        },
        None,
    )?;
    if observed.existed && !observed.regular {
        return Err("model-slots-template-target-not-regular".into());
    }
    let changed = !observed.current();
    let mut instances = Vec::new();
    for (unit, filled) in desired {
        let observed = observe_unit(&unit)?;
        let mut actions = Vec::new();
        if filled {
            if !observed.enabled {
                actions.push("enable");
            }
            if !observed.active {
                actions.push("start");
            } else if changed {
                actions.push("restart");
            }
        } else {
            if observed.active {
                actions.push("stop");
            }
            if observed.enabled {
                actions.push("disable");
            }
        }
        instances.push(Instance {
            unit,
            desired_enabled: filled,
            observed,
            actions,
        });
    }
    Ok(Plan {
        status: if changed
            || instances
                .iter()
                .any(|instance| !instance.actions.is_empty())
        {
            "different"
        } else {
            "current"
        },
        template: Some(Template {
            target: adapter.target.to_owned(),
            changed,
            desired_sha256: crate::atoms::file_sha256(&bytes),
            mode: 0o644,
            uid: 0,
            gid: 0,
            bytes,
        }),
        manager_actions: if changed {
            vec!["daemon-reload"]
        } else {
            Vec::new()
        },
        instances,
    })
}

pub(crate) fn execute(
    module_dir: &Path,
    args: &BTreeMap<String, Value>,
    invocation: Option<&InvocationKey>,
) -> Result<OperationOutcome, String> {
    let plan = plan(module_dir, args)?;
    if invocation.is_none() || !plan.different() {
        let mut envelope = AtomEnvelope::for_active_press(
            "model-slots", serde_json::json!({"target": adapter(args)?.target}), false,
        );
        envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
            "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
            crate::deeds::active_step_id().as_deref().unwrap_or(""), "systemd", "model-slots", "",
        ));
        comparison::execute_envelope_once(
            &mut envelope, None,
            || Ok(serde_json::json!(plan.different())),
            |different| Ok(if different.as_bool() == Some(true) {
                CompareOutcome::Different
            } else {
                CompareOutcome::Current
            }),
            |_| Ok(Value::Null), |_, _| Ok(None),
            |_, _, _, _, _| Err("model-slots-observe-only".into()),
            |_, _, _| Ok(()),
        )?;
        return Ok(OperationOutcome {
            ok: true,
            changed: false,
            skipped: invocation.is_none(),
            message: serde_json::to_string(&plan).map_err(|error| error.to_string())?,
            command: None,
        });
    }
    let invocation = invocation.ok_or("invocation-key-missing")?;
    let mut changed = false;
    let mut template_moved = false;
    if let Some(template) = &plan.template {
        if template.changed {
            let file = crate::backfill_file::execute(crate::backfill_file::BackfillFileRequest {
                path: Path::new(&template.target),
                declared_bytes: &template.bytes,
                mode: Some(0o644),
                ownership: DeclaredOwnership {
                    uid: Some(0),
                    gid: Some(0),
                },
                backup: BackupPolicy::None,
                invocation: Some(invocation),
            })?;
            changed |= file.movement.changed();
            template_moved = file.movement.changed();
            if template_moved {
                crate::tools::systemd::run_daemon_reload_enveloped(invocation, 30)?;
            }
        }
    }
    for instance in &plan.instances {
        for action in &instance.actions {
            if *action != "restart" || template_moved {
                let (action_changed, _) = crate::tools::systemd::run_unit_action_enveloped(invocation, &instance.unit, action, 30)?;
                changed |= action_changed;
            }
        }
        let after = observe_unit(&instance.unit)?;
        if after.enabled != instance.desired_enabled || after.active != instance.desired_enabled {
            return Err(format!(
                "model-slots-instance-readback-failed:{}",
                instance.unit
            ));
        }
    }
    Ok(OperationOutcome {
        ok: true,
        changed,
        skipped: false,
        message: "model-slots-converged".into(),
        command: None,
    })
}
