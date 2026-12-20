use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::r#do::{write_file::FileWriteOptions, InvocationKey};
use crate::tools::comparison;
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use std::cell::Cell;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const SYSTEMD_ROOT: &str = "/etc/systemd/system";
const SERVICE_NAME: &str = "harmonia.service";
const TIMER_NAME: &str = "harmonia.timer";
const TIMER_FILE: &str = "/etc/systemd/system/harmonia.timer";
const SERVICE_UNIT: &str = "[Unit]
Description=Run Harmonia convergence for the selected profile
Documentation=file:/var/lib/harmonia/receipts/update-latest/run.json

[Service]
Type=oneshot
ExecStart=/bin/sh -c '/usr/bin/curl -fsS --max-time 10 --unix-socket /run/caduceus/staff.sock -X POST http://localhost/api/v1/appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now >/dev/null 2>&1 || exec /usr/local/bin/harmonia update --apply --receipt-dir /var/lib/harmonia/receipts/update-latest'
Nice=10
IOSchedulingClass=idle
";
const TIMER_TEMPLATE: &str = "[Unit]\nDescription=Run Harmonia selected-profile convergence on schedule\n\n[Timer]\nOnBootSec=2min\nOnCalendar={calendar}\nAccuracySec=30s\nPersistent=true\nUnit=harmonia.service\n\n[Install]\nWantedBy=timers.target\n";

#[cfg(any(test, feature = "test-facade"))]
fn timer_file_path() -> PathBuf {
    match env::var_os("HARMONIA_TEST_SYSTEMD_ROOT") {
        Some(root) => PathBuf::from(root).join("harmonia.timer"),
        None => PathBuf::from(TIMER_FILE),
    }
}

#[cfg(not(any(test, feature = "test-facade")))]
fn timer_file_path() -> PathBuf {
    PathBuf::from(TIMER_FILE)
}

fn cadence_receipt(
    calendar: &str,
    source: &str,
    file: &Path,
    drift: bool,
    movement: &str,
    daemon_reload: bool,
    ok: bool,
    failed_signal: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({"schema":"harmonia.timer.cadence.v1","ok":ok,"calendar":calendar,"source":source,"file":file.display().to_string(),"drift":drift,"movement":movement,"daemon_reload":daemon_reload,"arming":false,"first_missing_signal":failed_signal})
}

pub(crate) fn reconcile_update_timer(
    apply: bool,
    invocation: Option<&InvocationKey>,
) -> Result<serde_json::Value, String> {
    let cadence = crate::bands::stage_profile::groups::read_device_update_cadence()?;
    let timer_path = timer_file_path();
    let desired = TIMER_TEMPLATE
        .replace("{calendar}", &cadence.calendar)
        .into_bytes();
    let observed = crate::atoms::ask::bytes(&timer_path).ok();
    let drift = observed.as_deref() != Some(desired.as_slice());
    let service_path = timer_path.with_file_name(SERVICE_NAME);
    let observed_service = crate::atoms::ask::bytes(&service_path).ok();
    let service_drift = observed_service.is_some()
        && observed_service.as_deref() != Some(SERVICE_UNIT.as_bytes());
    let mut movement = "none";
    let mut daemon_reload = false;
    let mut needs_daemon_reload = false;
    if apply && drift {
        let invocation =
            invocation.ok_or_else(|| "harmonia-timer-cadence-invocation-missing".to_string())?;
        let result = schedule_atom(
            "harmonia-timer-cadence", "write-file", serde_json::json!({"path": timer_path}), invocation,
            || Ok(serde_json::json!({"current": crate::atoms::ask::bytes(&timer_path).ok().as_deref() == Some(desired.as_slice())})),
            |authorization, key| {
                crate::tools::files::internal_file_write(
                    &authorization,
                    *key,
                    &timer_path,
                    &desired,
                    crate::atoms::r#do::write_file::FileWriteOptions {
                        write_bytes: true,
                        mode: Some(0o644),
                        uid: None,
                        gid: None,
                        backup_to: None,
                    },
                )?;
                Ok(())
            },
        )?;
        if result == crate::atoms::envelope::CompareOutcome::Different {
            needs_daemon_reload = true;
            if crate::atoms::ask::bytes(&timer_path).ok().as_deref() != Some(desired.as_slice()) {
                let receipt = cadence_receipt(
                    &cadence.calendar,
                    cadence.source,
                    &timer_path,
                    true,
                    "write-unverified",
                    false,
                    false,
                    Some("harmonia-timer-cadence-readback-mismatch"),
                );
                forward_cadence_receipt(&receipt);
                return Err("harmonia-timer-cadence-readback-mismatch".into());
            }
            movement = "written";
        }
    }
    if apply && service_drift {
        let invocation =
            invocation.ok_or_else(|| "harmonia-service-unit-invocation-missing".to_string())?;
        let result = schedule_atom(
            "harmonia-service-unit", "write-file", serde_json::json!({"path": service_path}), invocation,
            || {
                let observed = crate::atoms::ask::bytes(&service_path)
                    .map_err(|_| "harmonia-service-unit-disappeared".to_string())?;
                Ok(serde_json::json!({"current": observed.as_slice() == SERVICE_UNIT.as_bytes()}))
            },
            |authorization, key| {
                if crate::atoms::ask::bytes(&service_path).is_err() {
                    return Err("harmonia-service-unit-disappeared".into());
                }
                crate::tools::files::internal_file_write(
                    &authorization,
                    *key,
                    &service_path,
                    SERVICE_UNIT.as_bytes(),
                    FileWriteOptions {
                        write_bytes: true,
                        mode: Some(0o644),
                        uid: None,
                        gid: None,
                        backup_to: None,
                    },
                )?;
                Ok(())
            },
        )?;
        if result == CompareOutcome::Different {
            needs_daemon_reload = true;
            if crate::atoms::ask::bytes(&service_path).ok().as_deref() != Some(SERVICE_UNIT.as_bytes()) {
                return Err("harmonia-service-unit-readback-mismatch".into());
            }
        }
    }
    if needs_daemon_reload {
        let invocation =
            invocation.ok_or_else(|| "harmonia-timer-cadence-invocation-missing".to_string())?;
        schedule_command("harmonia-timer-cadence-reload", invocation, &["daemon-reload"], true)?;
        daemon_reload = true;
    }
    let receipt = cadence_receipt(
        &cadence.calendar,
        cadence.source,
        &timer_path,
        drift,
        movement,
        daemon_reload,
        true,
        None,
    );
    if !receipt["ok"].as_bool().unwrap_or(false)
        || receipt["movement"].as_str() != Some("none")
    {
        forward_cadence_receipt(&receipt);
    }
    println!("{}", receipt);
    Ok(receipt)
}

fn forward_cadence_receipt(receipt: &serde_json::Value) {
    let calendar = receipt["calendar"].as_str().unwrap_or("unknown");
    let source = receipt["source"].as_str().unwrap_or("unknown");
    let file = receipt["file"].as_str().unwrap_or("unknown");
    let movement = receipt["movement"].as_str().unwrap_or("unknown");
    crate::hyalos::forward_receipt(
        "harmonia.timer.cadence",
        &format!("calendar={calendar} source={source} file={file} movement={movement}"),
        Some(receipt.clone()),
        receipt["ok"].as_bool(),
        None,
    );
}

struct TimerOptions {
    root: PathBuf,
    calendar: Option<String>,
    config: Option<PathBuf>,
    apply: bool,
    host: bool,
    enable: bool,
    reload: bool,
}

impl TimerOptions {
    fn parse(args: &[String], installing: bool, force_dry_run: bool) -> Result<Option<Self>, String> {
        let action = if installing { "install-timer" } else { "uninstall-timer" };
        let (mut root, mut config, mut calendar) = (None, None, None);
        let (mut apply, mut dry_run, mut enable, mut reload) = (false, false, true, true);
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg, None), |(key, value)| (key, Some(value)));
            let mut value = || {
                inline
                    .or_else(|| args.next().filter(|value| !value.starts_with('-')))
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| format!("{action}: {flag} requires a value"))
            };
            match flag {
                "--systemd-root" | "--systemd-dir" => root = Some(PathBuf::from(value()?)),
                "--config" if installing => config = Some(PathBuf::from(value()?)),
                "--calendar" if installing => calendar = Some(value()?.to_owned()),
                _ if inline.is_some() => {
                    return Err(format!("{action}: unexpected argument {arg}"));
                }
                "--apply" => apply = true,
                "--dry-run" => dry_run = true,
                "--no-enable" if installing => enable = false,
                // Installation enables the timer without starting it. Never turn
                // an existing --apply invocation into an immediate update.
                "--no-start" if installing => {}
                "--no-reload" => reload = false,
                "-h" | "--help" => return Ok(None),
                _ => return Err(format!("{action}: unexpected argument {arg}")),
            }
        }
        Self::resolve(root, calendar, config, apply, dry_run, enable, reload, action, force_dry_run).map(Some)
    }

    fn resolve(root: Option<PathBuf>, calendar: Option<String>, config: Option<PathBuf>,
        apply: bool, dry_run: bool, enable: bool, reload: bool, action: &str,
        force_dry_run: bool) -> Result<Self, String> {
        let explicit_root = root.is_some();
        let root = root
            .or_else(|| env::var_os("HARMONIA_SYSTEMD_ROOT").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(SYSTEMD_ROOT));
        if root.as_os_str().is_empty()
            || root.components().any(|part| part == Component::ParentDir)
        {
            return Err(format!("{action}: invalid systemd root {}", root.display()));
        }
        let host = is_host_systemd_root(&root)?;
        let apply = !force_dry_run && !dry_run && (apply || (explicit_root && !host));
        if host && apply && unsafe { libc::geteuid() } != 0 {
            return Err(format!("{action}: apply requires root for the host systemd directory"));
        }
        Ok(Self {
            root,
            calendar,
            config: config.or_else(|| env::var_os("HARMONIA_APPLIANCE_CONFIG").map(PathBuf::from)),
            apply,
            host,
            enable,
            reload,
        })
    }
}

/// Fields from an envelope, before the schedule's shared resolution step.
pub(crate) struct TimerRequest {
    pub root: Option<String>,
    pub calendar: Option<String>,
    pub config: Option<String>,
    pub no_enable: bool,
    pub no_reload: bool,
    pub no_start: bool,
    pub help: bool,
    pub apply: bool,
    pub dry_run: bool,
}

impl TimerRequest {
    fn resolve(self, installing: bool, force_dry_run: bool) -> Result<Option<TimerOptions>, String> {
        let action = if installing { "install-timer" } else { "uninstall-timer" };
        let value = |name: &str, value: Option<String>| -> Result<Option<String>, String> {
            value.map(|v| {
                if v.is_empty() || v.starts_with('-') {
                    Err(format!("{action}: --{name} requires a value"))
                } else { Ok(v) }
            }).transpose()
        };
        let root = value("systemd-root", self.root)?.map(PathBuf::from);
        if !installing && self.calendar.is_some() { return Err(format!("{action}: unexpected argument --calendar")); }
        let calendar = value("calendar", self.calendar)?;
        if !installing && self.config.is_some() { return Err(format!("{action}: unexpected argument --config")); }
        let config = value("config", self.config)?.map(PathBuf::from);
        if !installing && self.no_enable { return Err(format!("{action}: unexpected argument --no-enable")); }
        if !installing && self.no_start { return Err(format!("{action}: unexpected argument --no-start")); }
        if self.help { return Ok(None); }
        TimerOptions::resolve(root, calendar, config, self.apply, self.dry_run,
            !self.no_enable, !self.no_reload, action, force_dry_run).map(Some)
    }
}

fn is_host_systemd_root(root: &Path) -> Result<bool, String> {
    let host = Path::new(SYSTEMD_ROOT);
    if root == host {
        return Ok(true);
    }
    let metadata = |path: &Path| match crate::atoms::ask::metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(Some(meta)),
        Ok(_) => Err(format!("harmonia-timer-root-not-directory {}", path.display())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("harmonia-timer-root-stat-failed {}: {err}", path.display())),
    };
    // Aliases of the real systemd directory must not bypass the apply gate.
    let Some(root) = metadata(root)? else {
        return Ok(false);
    };
    Ok(metadata(host)?.is_some_and(|host| root.dev() == host.dev() && root.ino() == host.ino()))
}

fn install_calendar(options: &TimerOptions) -> Result<String, String> {
    if let Some(value) = &options.calendar {
        if !valid_calendar_shape(value) {
            return Err("harmonia-timer-invalid-calendar: expected a supported systemd calendar expression".into());
        }
        Ok(value.clone())
    } else if let Some(path) = &options.config {
        config_calendar(path)
    } else {
        Ok(crate::bands::stage_profile::groups::read_device_update_cadence()?.calendar)
    }
}

// Explicit overrides follow the same calendar shapes as device cadence.
// Keep the original expression so the rendered unit does not normalize it.
fn valid_calendar_shape(value: &str) -> bool {
    if value.trim() != value
        || !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\t')
    {
        return false;
    }
    if matches!(
        value,
        "hourly" | "daily" | "weekly" | "monthly" | "quarterly" | "yearly" | "annually"
    ) {
        return true;
    }
    if let Some(interval) = value.strip_prefix("*:") {
        let (minute, step) = interval
            .split_once('/')
            .map_or((interval, None), |(m, s)| (m, Some(s)));
        return minute.len() <= 2
            && minute.bytes().all(|b| b.is_ascii_digit())
            && minute.parse::<u8>().is_ok_and(|m| m < 60)
            && step.is_none_or(|s| {
                matches!(s.as_bytes().first(), Some(b'1'..=b'9'))
                    && s.bytes().all(|b| b.is_ascii_digit())
            });
    }
    let atom = |part: &str, letters: bool| {
        !part.is_empty()
            && part.bytes().all(|b| {
                b.is_ascii_digit()
                    || (letters && b.is_ascii_alphabetic())
                    || matches!(b, b'*' | b'.' | b',' | b'~' | b'+' | b'-')
            })
    };
    let date = |date: &str| date.split('-').count() == 3 && date.split('-').all(|p| atom(p, false));
    let time = |time: &str| {
        matches!(time.split(':').count(), 2 | 3) && time.split(':').all(|p| atom(p, false))
    };
    match value.split_whitespace().collect::<Vec<_>>().as_slice() {
        [d, t] => date(d) && time(t),
        [day, d, t] => atom(day, true) && date(d) && time(t),
        _ => false,
    }
}

fn config_calendar(path: &Path) -> Result<String, String> {
    let text = match crate::atoms::ask::raw_text(path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok("hourly".into()),
        Err(err) => return Err(format!("appliance-config-read-failed {}: {err}", path.display())),
    };
    let config: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| format!("appliance-config-parse-failed {}: {err}", path.display()))?;
    match config.get("harmonia").and_then(|entry| entry.get("update_interval")) {
        None => Ok("hourly".into()),
        Some(value) => value
            .as_str()
            .filter(|value| valid_calendar_shape(value))
            .map(str::to_owned)
            .ok_or_else(|| "invalid-config-key harmonia.update_interval: expected a systemd calendar expression".into()),
    }
}

fn unit_metadata(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match crate::atoms::ask::nofollow_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("harmonia-timer-unit-stat-failed {}: {err}", path.display())),
    }
}

fn unit_needs_write(path: &Path, desired: &[u8]) -> Result<bool, String> {
    let Some(meta) = unit_metadata(path)? else {
        return Ok(true);
    };
    if !meta.is_file() {
        return Err(format!("harmonia-timer-unit-not-regular {}", path.display()));
    }
    let observed = crate::atoms::ask::bytes(path)
        .map_err(|err| format!("harmonia-timer-unit-read-failed {}: {err}", path.display()))?;
    Ok(observed != desired)
}

struct ScheduleDiff {
    files: [bool; 2],
    timer_action: bool,
    reload: bool,
}

fn manager_state(kind: &str, unit: &str) -> Option<String> {
    crate::atoms::ask::change_unit::state(kind, unit, false, None, 30)
}

fn needs_reload(files: &[bool; 2], timer_action: bool) -> bool {
    // When allowed, let the real reload answer if the read-side state is unavailable.
    files.contains(&true)
        || timer_action
        || [TIMER_NAME, SERVICE_NAME]
            .iter()
            .any(|unit| manager_state("needs-reload", unit).as_deref() != Some("no"))
}

fn systemctl(
    authorization: &ActionAuthorization,
    invocation: &InvocationKey,
    args: &[&str],
) -> Result<(), String> {
    let result = match args {
        ["daemon-reload"] => crate::tools::systemd::internal_schedule_daemon_reload(authorization, *invocation),
        ["--no-reload", "enable", unit] => crate::tools::systemd::internal_schedule_enable(authorization, *invocation, unit),
        ["--no-reload", "disable", "--now", unit] => crate::tools::systemd::internal_schedule_disable(authorization, *invocation, unit),
        _ => Err("harmonia-timer-systemctl-operation-invalid".into()),
    }?;
    if !result.ok {
        return Err(format!(
            "harmonia-timer-systemctl-failed operation={} code={:?}: {}",
            args.join(" "),
            result.code,
            result.stderr.trim()
        ));
    }
    Ok(())
}

// One envelope owns exactly one DoFamily primitive; the observer is called
// both before and after the action by execute_envelope_once.
fn schedule_atom(
    transition: &str,
    atom: &str,
    target: serde_json::Value,
    invocation: &InvocationKey,
    observe: impl FnMut() -> Result<serde_json::Value, String>,
    act: impl FnOnce(ActionAuthorization, &InvocationKey) -> Result<(), String>,
) -> Result<CompareOutcome, String> {
    let mut envelope = AtomEnvelope::for_active_press(transition, target, true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "RenewSelf", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "", atom, "",
    ));
    comparison::execute_envelope_once(
        &mut envelope, Some(invocation), observe,
        |observed| Ok(if observed["current"] == true { CompareOutcome::Current } else { CompareOutcome::Different }),
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| { act(authorization, key)?; Ok(serde_json::Value::Null) },
        |_, _, _| Ok(()),
    )
}

fn schedule_command(
    transition: &str,
    invocation: &InvocationKey,
    args: &[&str],
    cadence: bool,
) -> Result<(), String> {
    let ran = Cell::new(false);
    let mut envelope = AtomEnvelope::for_active_press(transition, serde_json::json!({"argv": args}), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "RenewSelf", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""), "", "run-command", "",
    ));
    comparison::execute_envelope_once(
        &mut envelope, Some(invocation),
        || Ok(serde_json::json!({
            "command_succeeded": ran.get(),
            "enabled_state": if args.contains(&TIMER_NAME) { manager_state("is-enabled", TIMER_NAME) } else { None },
        })),
        |observed| {
            // A scheduled command must run even if its unit already appears enabled:
            // the file may have changed. Afterward, compare the actual unit state.
            let completed = observed["command_succeeded"] == true;
            let enabled = observed["enabled_state"].as_str();
            let current = completed && if args.contains(&"enable") {
                enabled == Some("enabled")
            } else if args.contains(&"disable") {
                enabled.is_some_and(|state| !state.starts_with("enabled"))
            } else {
                true // daemon-reload is observed by its successful command exit.
            };
            Ok(if current { CompareOutcome::Current } else { CompareOutcome::Different })
        },
        |_| Ok(serde_json::Value::Null), |_, _| Ok(None),
        |authorization, key, _, _, _| {
            if cadence {
                let result = crate::tools::systemd::internal_schedule_daemon_reload(&authorization, *key)?;
                if !result.ok {
                    return Err(format!("harmonia-timer-daemon-reload-failed code={:?}", result.code));
                }
            } else {
                systemctl(&authorization, key, args)?;
            }
            ran.set(true);
            Ok(serde_json::Value::Null)
        },
        |_, _, _| Ok(()),
    )?;
    Ok(())
}

/// A timer command's receipt payload and the legacy lines projected by its CLI wrapper.
pub(crate) struct TimerCommandOutput {
    pub payload: serde_json::Value,
}

pub(crate) struct TimerCommandFailure {
    pub signal: String,
}

pub(crate) type TimerCommandResult = Result<TimerCommandOutput, TimerCommandFailure>;

fn timer_command_output(
    action: &str,
    schema: &str,
    apply: bool,
    stdout: Vec<String>,
) -> TimerCommandOutput {
    let payload = serde_json::json!({
        "schema": schema,
        "ok": true,
        "action": action,
        "apply": apply,
        "lines": stdout,
    });
    TimerCommandOutput { payload }
}

fn timer_header_lines(apply: bool) -> Vec<String> {
    vec![
        "schema=harmonia.installer.timer_plan.v1".into(),
        "ok=true".into(),
        format!("apply={apply}"),
    ]
}

fn timer_help_lines(installing: bool) -> Vec<String> {
    let action = if installing { "install-timer" } else { "uninstall-timer" };
    let install_flags = if installing {
        " [--calendar <expr> | --config <path>] [--no-enable] [--no-start]"
    } else {
        ""
    };
    let mut lines = vec![
        format!("harmonia {action} [--systemd-root <dir>] [--apply | --dry-run] [--no-reload]{install_flags}"),
        "The host unit directory requires --apply. An explicitly selected alternate directory changes files only.".into(),
    ];
    if installing {
        lines.push("Installing never starts the timer.".into());
    }
    lines
}

fn emit_timer_lines(lines: &[String], legacy: bool) {
    if legacy {
        for line in lines { println!("{line}"); }
    }
}

pub(crate) fn install_timer_value(
    args: &[String],
    invocation: &InvocationKey,
    force_dry_run: bool,
) -> TimerCommandResult {
    install_timer_inner(TimerOptions::parse(args, true, force_dry_run), invocation, false)
}

pub(crate) fn install_timer_options(request: TimerRequest, invocation: &InvocationKey, force_dry_run: bool) -> TimerCommandResult {
    install_timer_inner(request.resolve(true, force_dry_run), invocation, false)
}

fn install_timer_inner(
    options: Result<Option<TimerOptions>, String>,
    invocation: &InvocationKey,
    legacy: bool,
) -> TimerCommandResult {
    let Some(options) = options.map_err(|signal| {
        TimerCommandFailure { signal }
    })? else {
        let stdout = timer_help_lines(true);
        emit_timer_lines(&stdout, legacy);
        return Ok(timer_command_output(
            "install-timer",
            "harmonia.installer.timer_help.v1",
            false,
            stdout,
        ));
    };
    let service = options.root.join(SERVICE_NAME);
    let timer = options.root.join(TIMER_NAME);
    let enable = options.host && options.enable;
    let reload = options.host && options.reload;
    let mut stdout = timer_header_lines(options.apply);
    stdout.push(format!("plan=install unit -> {}", service.display()));
    stdout.push(format!("plan=install unit -> {}", timer.display()));
    if enable {
        stdout.push(format!("plan=enable {TIMER_NAME}"));
    }
    if reload {
        stdout.push("plan=daemon-reload".into());
    }
    emit_timer_lines(&stdout, legacy);
    if !options.apply {
        return Ok(timer_command_output(
            "install-timer",
            "harmonia.installer.timer_plan.v1",
            false,
            stdout,
        ));
    }

    let rendered_timer = TIMER_TEMPLATE
        .replace("{calendar}", &install_calendar(&options).map_err(|signal| TimerCommandFailure {
            signal,
        })?);
    let service_bytes = SERVICE_UNIT.as_bytes();
    let timer_bytes = rendered_timer.as_bytes();
    let apply_changes = || -> Result<(), String> {
        let files = [unit_needs_write(&service, service_bytes)?, unit_needs_write(&timer, timer_bytes)?];
        let timer_action = enable
            && (files[1] || manager_state("is-enabled", TIMER_NAME).as_deref() != Some("enabled"));
        let changes = ScheduleDiff { files, timer_action, reload: reload && needs_reload(&files, timer_action) };
        if changes.files.contains(&true) && !crate::atoms::ask::exists(&options.root) {
            schedule_atom("harmonia-timer-root", "make-dir", serde_json::json!({"path": options.root}), invocation,
                || Ok(serde_json::json!({"current": crate::atoms::ask::exists(&options.root)})),
                |authorization, key| {
                    if !crate::atoms::ask::exists(&options.root) {
                        crate::tools::files::internal_create_dir_all(&authorization, *key, &options.root)
                            .map_err(|err| format!("harmonia-timer-root-create-failed {}: {err}", options.root.display()))?;
                    }
                    Ok(())
                },
            )?;
        }
        for ((path, bytes), changed) in [(&service, service_bytes), (&timer, timer_bytes)].into_iter().zip(changes.files) {
            if changed {
                schedule_atom("harmonia-timer-unit-write", "write-file", serde_json::json!({"path": path}), invocation,
                    || Ok(serde_json::json!({"current": !unit_needs_write(path, bytes)?})),
                    |authorization, key| {
                        crate::tools::files::internal_file_write(&authorization, *key, path, bytes, FileWriteOptions {
                            write_bytes: true, mode: Some(0o644), uid: None, gid: None, backup_to: None,
                        })?;
                        Ok(())
                    },
                )?;
            }
        }
        if changes.timer_action {
            schedule_command("harmonia-timer-enable", invocation, &["--no-reload", "enable", TIMER_NAME], false)?;
        }
        if changes.reload {
            schedule_command("harmonia-timer-install-reload", invocation, &["daemon-reload"], false)?;
        }
        Ok(())
    };
    apply_changes().map_err(|signal| TimerCommandFailure { signal })?;
    Ok(timer_command_output(
        "install-timer",
        "harmonia.installer.timer_plan.v1",
        true,
        stdout,
    ))
}

pub(crate) fn uninstall_timer_value(
    args: &[String],
    invocation: &InvocationKey,
    force_dry_run: bool,
) -> TimerCommandResult {
    uninstall_timer_inner(TimerOptions::parse(args, false, force_dry_run), invocation, false)
}

pub(crate) fn uninstall_timer_options(request: TimerRequest, invocation: &InvocationKey, force_dry_run: bool) -> TimerCommandResult {
    uninstall_timer_inner(request.resolve(false, force_dry_run), invocation, false)
}

fn uninstall_timer_inner(
    options: Result<Option<TimerOptions>, String>,
    invocation: &InvocationKey,
    legacy: bool,
) -> TimerCommandResult {
    let Some(options) = options.map_err(|signal| {
        TimerCommandFailure { signal }
    })? else {
        let stdout = timer_help_lines(false);
        emit_timer_lines(&stdout, legacy);
        return Ok(timer_command_output(
            "uninstall-timer",
            "harmonia.installer.timer_help.v1",
            false,
            stdout,
        ));
    };
    let timer = options.root.join(TIMER_NAME);
    let service = options.root.join(SERVICE_NAME);
    let mut stdout = timer_header_lines(options.apply);
    if options.host {
        stdout.push(format!("plan=disable --now {TIMER_NAME}"));
    }
    stdout.push(format!("plan=remove unit -> {}", timer.display()));
    stdout.push(format!("plan=remove unit -> {}", service.display()));
    if options.host && options.reload {
        stdout.push("plan=daemon-reload".into());
    }
    emit_timer_lines(&stdout, legacy);
    if !options.apply {
        return Ok(timer_command_output(
            "uninstall-timer",
            "harmonia.installer.timer_plan.v1",
            false,
            stdout,
        ));
    }
    let apply_changes = || -> Result<(), String> {
        let files = [unit_metadata(&timer)?.is_some(), unit_metadata(&service)?.is_some()];
        let timer_action = if !options.host {
            false
        } else if files[0] {
            true
        } else {
            // A removed file can still have a loaded timer in the manager.
            let state = manager_state("load-state", TIMER_NAME)
                .ok_or("harmonia-timer-load-state-unavailable")?;
            state != "not-found"
        };
        let changes = ScheduleDiff {
            files, timer_action,
            reload: options.host && options.reload && needs_reload(&files, timer_action),
        };
        if changes.timer_action {
            schedule_command("harmonia-timer-disable", invocation,
                &["--no-reload", "disable", "--now", TIMER_NAME], false)?;
        }
        for (path, remove) in [&timer, &service].into_iter().zip(changes.files) {
            if remove {
                schedule_atom("harmonia-timer-unit-remove", "remove-file", serde_json::json!({"path": path}), invocation,
                    || Ok(serde_json::json!({"current": unit_metadata(path)?.is_none()})),
                    |authorization, key| {
                        crate::tools::files::internal_remove_file(&authorization, *key, path)
                            .map_err(|err| format!("harmonia-timer-unit-remove-failed {}: {err}", path.display()))?;
                        Ok(())
                    },
                )?;
            }
        }
        if (changes.files.contains(&true) || changes.timer_action || changes.reload)
            && (unit_metadata(&timer)?.is_some() || unit_metadata(&service)?.is_some()) {
            return Err("harmonia-timer-uninstall-act-did-not-converge".into());
        }
        if changes.reload {
            schedule_command("harmonia-timer-uninstall-reload", invocation, &["daemon-reload"], false)?;
        }
        Ok(())
    };
    apply_changes().map_err(|signal| TimerCommandFailure { signal })?;
    Ok(timer_command_output(
        "uninstall-timer",
        "harmonia.installer.timer_plan.v1",
        true,
        stdout,
    ))
}

pub(crate) fn install_timer(args: &[String], invocation: &InvocationKey) -> Result<(), String> {
    install_timer_inner(TimerOptions::parse(args, true, false), invocation, true).map(|_| ()).map_err(|failure| failure.signal)
}

pub(crate) fn uninstall_timer(args: &[String], invocation: &InvocationKey) -> Result<(), String> {
    uninstall_timer_inner(TimerOptions::parse(args, false, false), invocation, true).map(|_| ()).map_err(|failure| failure.signal)
}

#[cfg(test)]
mod cadence_tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn report_only_preserves_bytes_and_emits_shape_with_named_helper_gap() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config.json");
        let systemd = root.path().join("systemd");
        fs::create_dir_all(&systemd).unwrap();
        let initial = b"old timer bytes";
        fs::write(systemd.join("harmonia.timer"), initial).unwrap();
        fs::write(&config, r#"{"harmonia":{"update_interval":"daily"}}"#).unwrap();
        env::set_var(
            crate::bands::stage_profile::groups::TEST_APPLIANCE_CONFIG_PATH_ENV,
            &config,
        );
        env::set_var("HARMONIA_TEST_SYSTEMD_ROOT", &systemd);
        assert_eq!(timer_file_path(), systemd.join("harmonia.timer"));
        env::remove_var("HARMONIA_TEST_SYSTEMD_ROOT");
        assert_eq!(timer_file_path(), PathBuf::from(TIMER_FILE));
        env::set_var("HARMONIA_TEST_SYSTEMD_ROOT", &systemd);
        let receipt = reconcile_update_timer(false, None).unwrap();
        let after = fs::read(systemd.join("harmonia.timer")).unwrap();
        assert_eq!(after, initial);
        assert_eq!(receipt["schema"], "harmonia.timer.cadence.v1");
        assert_eq!(receipt["calendar"], "daily");
        assert_eq!(receipt["source"], "declared");
        assert_eq!(
            receipt["file"],
            systemd.join("harmonia.timer").display().to_string()
        );
        assert_eq!(receipt["arming"], false);
        assert_eq!(receipt["movement"], "none");
        assert_eq!(receipt["first_missing_signal"], serde_json::Value::Null);
        env::remove_var(crate::bands::stage_profile::groups::TEST_APPLIANCE_CONFIG_PATH_ENV);
        env::remove_var("HARMONIA_TEST_SYSTEMD_ROOT");
    }
}
