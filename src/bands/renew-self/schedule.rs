use crate::atoms::comparison::ActionAuthorization;
use crate::atoms::r#do::{
    run_command,
    write_file::{file_write, FileWriteOptions},
    InvocationKey,
};
use crate::tools::comparison::{self, DiffDecision};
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
ExecStart=/usr/local/bin/harmonia update --apply --receipt-dir /var/lib/harmonia/receipts/update-latest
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
    let observed = fs::read(&timer_path).ok();
    let drift = observed.as_deref() != Some(desired.as_slice());
    let mut movement = "none";
    let mut daemon_reload = false;
    if apply && drift {
        let invocation =
            invocation.ok_or_else(|| "harmonia-timer-cadence-invocation-missing".to_string())?;
        let result = comparison::execute_once(
            "harmonia-timer-cadence",
            || Ok::<_, String>(fs::read(&timer_path).ok()),
            |current| {
                if current.as_deref() == Some(desired.as_slice()) {
                    DiffDecision::Empty
                } else {
                    DiffDecision::Different
                }
            },
            |authorization, _| {
                crate::atoms::r#do::write_file::file_write(
                    &authorization,
                    invocation,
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
                let reload = run_command::command_with_timeout(
                    &authorization,
                    invocation,
                    "/usr/bin/systemctl",
                    &["daemon-reload".into()],
                    std::time::Duration::from_secs(30),
                )?;
                if !reload.ok {
                    return Err(format!(
                        "harmonia-timer-daemon-reload-failed code={:?}",
                        reload.code
                    ));
                }
                Ok::<_, String>(())
            },
        )?;
        if matches!(result, comparison::ComparisonRun::Moved { .. }) {
            if fs::read(&timer_path).ok().as_deref() != Some(desired.as_slice()) {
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
            daemon_reload = true;
        }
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
    fn parse(args: &[String], installing: bool) -> Result<Option<Self>, String> {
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
                "-h" | "--help" => {
                    let install_flags = if installing {
                        " [--calendar <expr> | --config <path>] [--no-enable] [--no-start]"
                    } else { "" };
                    println!("harmonia {action} [--systemd-root <dir>] [--apply | --dry-run] [--no-reload]{install_flags}");
                    println!("The host unit directory requires --apply. An explicitly selected alternate directory changes files only.");
                    if installing {
                        println!("Installing never starts the timer.");
                    }
                    return Ok(None);
                }
                _ => return Err(format!("{action}: unexpected argument {arg}")),
            }
        }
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
        let apply = !dry_run && (apply || (explicit_root && !host));
        if host && apply && unsafe { libc::geteuid() } != 0 {
            return Err(format!("{action}: apply requires root for the host systemd directory"));
        }
        Ok(Some(Self {
            root,
            calendar,
            config: config.or_else(|| env::var_os("HARMONIA_APPLIANCE_CONFIG").map(PathBuf::from)),
            apply,
            host,
            enable,
            reload,
        }))
    }
}

fn is_host_systemd_root(root: &Path) -> Result<bool, String> {
    let host = Path::new(SYSTEMD_ROOT);
    if root == host {
        return Ok(true);
    }
    let metadata = |path: &Path| match fs::metadata(path) {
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
    let text = match fs::read_to_string(path) {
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
    match fs::symlink_metadata(path) {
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
    let observed = fs::read(path)
        .map_err(|err| format!("harmonia-timer-unit-read-failed {}: {err}", path.display()))?;
    Ok(observed != desired)
}

struct ScheduleDiff {
    files: [bool; 2],
    timer_action: bool,
    reload: bool,
}

impl ScheduleDiff {
    fn decision(&self) -> DiffDecision {
        if self.files.contains(&true) || self.timer_action || self.reload {
            DiffDecision::Different
        } else {
            DiffDecision::Empty
        }
    }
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
    let result = run_command::command_with_timeout(
        authorization,
        invocation,
        "/usr/bin/systemctl",
        &args.iter().map(|arg| (*arg).into()).collect::<Vec<_>>(),
        std::time::Duration::from_secs(30),
    )?;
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

fn emit_timer_plan(apply: bool) {
    println!("schema=harmonia.installer.timer_plan.v1\nok=true\napply={apply}");
}

pub(crate) fn install_timer(args: &[String], invocation: &InvocationKey) -> Result<(), String> {
    let Some(options) = TimerOptions::parse(args, true)? else {
        return Ok(());
    };
    let service = options.root.join(SERVICE_NAME);
    let timer = options.root.join(TIMER_NAME);
    let enable = options.host && options.enable;
    let reload = options.host && options.reload;
    emit_timer_plan(options.apply);
    println!(
        "plan=install unit -> {}\nplan=install unit -> {}",
        service.display(),
        timer.display()
    );
    if enable {
        println!("plan=enable {TIMER_NAME}");
    }
    if reload {
        println!("plan=daemon-reload");
    }
    if !options.apply {
        return Ok(());
    }

    let rendered_timer = TIMER_TEMPLATE.replace("{calendar}", &install_calendar(&options)?);
    let service_bytes = SERVICE_UNIT.as_bytes();
    let timer_bytes = rendered_timer.as_bytes();
    comparison::execute_mode(
        "harmonia-timer-install",
        || {
            let files = [
                unit_needs_write(&service, service_bytes)?,
                unit_needs_write(&timer, timer_bytes)?,
            ];
            // Matching bytes do not say whether the timer has been enabled.
            let timer_action = enable
                && (files[1]
                    || manager_state("is-enabled", TIMER_NAME).as_deref() != Some("enabled"));
            Ok::<_, String>(ScheduleDiff {
                files,
                timer_action,
                reload: reload && needs_reload(&files, timer_action),
            })
        },
        ScheduleDiff::decision,
        |authorization, changes| {
            if changes.files.contains(&true) {
                crate::atoms::projectio::act_make_dir(&authorization, &options.root)
                    .map_err(|err| format!("harmonia-timer-root-create-failed {}: {err}", options.root.display()))?;
            }
            for ((path, bytes), changed) in [(&service, service_bytes), (&timer, timer_bytes)]
                .into_iter()
                .zip(changes.files)
            {
                if changed {
                    file_write(
                        &authorization,
                        invocation,
                        path,
                        bytes,
                        FileWriteOptions {
                            write_bytes: true,
                            mode: Some(0o644),
                            uid: None,
                            gid: None,
                            backup_to: None,
                        },
                    )?;
                }
            }
            if changes.timer_action {
                systemctl(&authorization, invocation, &["--no-reload", "enable", TIMER_NAME])?;
            }
            if changes.reload {
                systemctl(&authorization, invocation, &["daemon-reload"])?;
            }
            Ok(())
        },
        false, // The file atom verifies its write; systemctl owns its command result.
    )?;
    Ok(())
}

pub(crate) fn uninstall_timer(args: &[String], invocation: &InvocationKey) -> Result<(), String> {
    let Some(options) = TimerOptions::parse(args, false)? else {
        return Ok(());
    };
    let timer = options.root.join(TIMER_NAME);
    let service = options.root.join(SERVICE_NAME);
    emit_timer_plan(options.apply);
    if options.host {
        println!("plan=disable --now {TIMER_NAME}");
    }
    println!(
        "plan=remove unit -> {}\nplan=remove unit -> {}",
        timer.display(),
        service.display()
    );
    if options.host && options.reload {
        println!("plan=daemon-reload");
    }
    if !options.apply {
        return Ok(());
    }
    comparison::execute_mode(
        "harmonia-timer-uninstall",
        || {
            let files = [
                unit_metadata(&timer)?.is_some(),
                unit_metadata(&service)?.is_some(),
            ];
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
            Ok::<_, String>(ScheduleDiff {
                files,
                timer_action,
                reload: options.host && options.reload && needs_reload(&files, timer_action),
            })
        },
        ScheduleDiff::decision,
        |authorization, changes| {
            if changes.timer_action {
                systemctl(
                    &authorization,
                    invocation,
                    &["--no-reload", "disable", "--now", TIMER_NAME],
                )?;
            }
            for (path, remove) in [&timer, &service].into_iter().zip(changes.files) {
                if !remove {
                    continue;
                }
                match fs::remove_file(path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(format!("harmonia-timer-unit-remove-failed {}: {err}", path.display()));
                    }
                }
            }
            if unit_metadata(&timer)?.is_some() || unit_metadata(&service)?.is_some() {
                return Err("harmonia-timer-uninstall-act-did-not-converge".into());
            }
            if changes.reload {
                systemctl(&authorization, invocation, &["daemon-reload"])?;
            }
            Ok(())
        },
        false, // File absence is checked before the final manager command.
    )?;
    Ok(())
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
