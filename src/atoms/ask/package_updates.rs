//! Bounded package-manager reads and disposable update-check index scratch.
use crate::PackageBackend;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CHECK_TIMEOUT: Duration = Duration::from_secs(45);
const PACKAGE_OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
const STDERR_OUTPUT_LIMIT: usize = 16 * 1024;

pub(crate) fn observe_installed_package(backend: PackageBackend, step_id: &str, name: &str) -> Result<(), String> {
    let (program, args) = match backend {
        PackageBackend::Pacman => (
            crate::atoms::package::pacman_program(),
            vec!["-Q".into(), "--".into(), name.to_owned()],
        ),
        PackageBackend::Apt => (
            "/usr/bin/dpkg-query".to_string(),
            vec!["-W".into(), "-f=${Status}".into(), name.to_owned()],
        ),
    };
    let result =
        crate::atoms::ask::read_only_command_with_timeout(&program, &args, CHECK_TIMEOUT);
    if !result.ok {
        let stderr = result.stderr.to_ascii_lowercase();
        if result.code == Some(1)
            && (stderr.contains("not found") || stderr.contains("no packages found matching"))
        {
            return Err(format!(
                "update-check-package-check-not-installed-{}-{}",
                step_id, name
            ));
        }
        return Err(format!(
            "update-check-package-check-query-failed-{}-{}:{}",
            step_id,
            name,
            result.stderr.trim()
        ));
    }
    if backend == PackageBackend::Apt && result.stdout.trim() != "install ok installed" {
        return Err(format!(
            "update-check-package-check-not-installed-{}-{}",
            step_id, name
        ));
    }
    if backend == PackageBackend::Pacman
        && result.stdout.trim().split_whitespace().next() != Some(name)
    {
        return Err(format!(
            "update-check-package-check-result-unrecognized-{}-{}",
            step_id, name
        ));
    }
    Ok(())
}

fn apt_config_shell_value(variable: &str, key: &str) -> Result<String, String> {
    let result = crate::atoms::ask::read_only_command_with_timeout(
        "/usr/bin/apt-config",
        &["shell".into(), variable.into(), key.into()],
        CHECK_TIMEOUT,
    );
    if !result.ok {
        return Err(format!(
            "update-check-apt-config-query-failed-{key}:{}",
            result.stderr.trim()
        ));
    }
    let mut lines = result.stdout.lines();
    let line = lines
        .next()
        .ok_or_else(|| format!("update-check-apt-config-output-malformed-{key}"))?;
    if lines.next().is_some() {
        return Err(format!("update-check-apt-config-output-malformed-{key}"));
    }
    let prefix = format!("{variable}='");
    line.strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix('\''))
        .map(str::to_owned)
        .ok_or_else(|| format!("update-check-apt-config-output-malformed-{key}"))
}

fn scratch_parent() -> Result<PathBuf, String> {
    // An arbitrary TMPDIR can point inside a Harmonia state or profile root.
    let candidate = std::fs::canonicalize(std::env::temp_dir()).map_err(|_| "update-check-index-refresh-failed")?;
    let parent = if candidate == Path::new("/tmp") || candidate == Path::new("/var/tmp") {
        candidate
    } else {
        std::fs::canonicalize("/tmp").map_err(|_| "update-check-index-refresh-failed")?
    };
    if parent != Path::new("/tmp") && parent != Path::new("/var/tmp") {
        return Err("update-check-index-refresh-failed".into());
    }
    Ok(parent)
}

pub(crate) struct AptScratch(pub(crate) PathBuf);

impl AptScratch {
    pub(crate) fn create() -> Result<Self, String> {
        let scratch = Self(crate::atoms::attest::scratch_temp_dir(
            &scratch_parent()?, std::ffi::OsStr::new("harmonia-check-"),
        ).map_err(|_| "update-check-index-refresh-failed")?);
        crate::atoms::attest::scratch_mode(&scratch.0, 0o755)
            .map_err(|_| "update-check-index-refresh-failed")?;
        let partial = scratch.0.join("partial");
        crate::atoms::attest::scratch_make_dir_new(&partial)
            .map_err(|_| "update-check-index-refresh-failed")?;
        crate::atoms::attest::scratch_mode(&partial, 0o755)
            .map_err(|_| "update-check-index-refresh-failed")?;
        Ok(scratch)
    }

    pub(crate) fn remove(&mut self) -> std::io::Result<()> {
        crate::atoms::attest::scratch_remove_tree(&self.0)?;
        self.0.clear();
        Ok(())
    }
}

impl Drop for AptScratch {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = crate::atoms::attest::scratch_remove_tree(&self.0);
        }
    }
}

// The scratch database never contains the system sync database.  Its sole
// link points at the installed package database; remove_dir_all unlinks it.
pub(crate) struct PacmanScratch(pub(crate) PathBuf);

impl PacmanScratch {
    pub(crate) fn create() -> Result<Self, String> {
        let conf = crate::atoms::package::pacman_conf_program();
        let result = crate::atoms::ask::read_only_command_with_timeout(&conf, &["DBPath".into()], CHECK_TIMEOUT);
        let db = Path::new(result.stdout.trim());
        if !result.ok || !db.is_absolute() || !db.join("local").is_dir() {
            return Err("update-check-index-refresh-failed".into());
        }
        let scratch = Self(crate::atoms::attest::scratch_temp_dir(
            &scratch_parent()?, std::ffi::OsStr::new("harmonia-check-"),
        ).map_err(|_| "update-check-index-refresh-failed")?);
        crate::atoms::attest::scratch_mode(&scratch.0, 0o755)
            .map_err(|_| "update-check-index-refresh-failed")?;
        crate::atoms::attest::scratch_symlink(&db.join("local"), &scratch.0.join("local"))
            .map_err(|_| "update-check-index-refresh-failed")?;
        Ok(scratch)
    }

    pub(crate) fn remove(&mut self) -> std::io::Result<()> {
        crate::atoms::attest::scratch_remove_tree(&self.0)?;
        self.0.clear();
        Ok(())
    }
}

impl Drop for PacmanScratch {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = crate::atoms::attest::scratch_remove_tree(&self.0);
        }
    }
}

pub(crate) fn refresh_indexes(backend: PackageBackend, scratch: Option<&Path>) -> Result<(), String> {
    use crate::atoms::ask::{capture_command, CaptureBound};
    use std::process::Command;
    let failure = || "update-check-index-refresh-failed".to_string();
    let (mut command, input) = match backend {
        PackageBackend::Apt => {
            let lists = scratch.ok_or_else(failure)?;
            let mut command = Command::new("/usr/bin/apt-get");
            command.args(["-c", "/dev/stdin", "-o", "APT::Update::Error-Mode=any", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "Dir::Log::History=/dev/null", "-o", "Dir::Log::Terminal=/dev/null", "-o", "Dir::Log::Planner=", "-o", "Debug::NoLocking=1"])
                .arg("-o").arg(format!("Dir::State::lists={}", lists.display()))
                .arg("-o").arg(format!("Dir::State::lists::partial={}", lists.join("partial").display()))
                .arg("update");
            // Clear hooks after system config without writing a configuration file.
            let input: &[u8] = b"#clear APT::Update::Pre-Invoke;\n#clear APT::Update::Post-Invoke;\n#clear APT::Update::Post-Invoke-Success;\n";
            (command, Some(input))
        }
        PackageBackend::Pacman => {
            let mut command = Command::new(crate::atoms::package::pacman_program());
            command.arg("-Sy").arg("--dbpath").arg(scratch.ok_or_else(failure)?).args(["--logfile", "/dev/null"]);
            (command, None)
        }
    };
    let output = capture_command(&mut command, input, CHECK_TIMEOUT, CaptureBound::Prefix(0), CaptureBound::Prefix(0));
    if output.status.is_ok_and(|status| status.success()) { Ok(()) } else { Err(failure()) }
}

pub(crate) fn ensure_cached_indexes(backend: PackageBackend, scratch: Option<&Path>) -> Result<Vec<String>, String> {
    match backend {
        PackageBackend::Apt => {
            let status_config = apt_config_shell_value("HARMONIA_STATUS", "Dir::State::status/f")?;
            if status_config != "/var/lib/dpkg/status" {
                return Err(format!(
                    "update-check-apt-custom-state-path-unsupported-Dir::State::status-{status_config}"
                ));
            }
            let status = std::fs::metadata(&status_config)
                .map_err(|e| format!("update-check-dpkg-installed-state-unavailable:{e}"))?;
            if !status.is_file() || status.len() == 0 {
                return Err(format!(
                    "update-check-dpkg-installed-state-unusable-{status_config}"
                ));
            }
            let root = scratch.ok_or("update-check-apt-scratch-missing")?;
            let entries = std::fs::read_dir(root).map_err(|e| {
                format!(
                    "update-check-apt-cached-index-root-unavailable-{}:{e}",
                    root.display()
                )
            })?;
            let mut usable = false;
            for entry in entries {
                let entry =
                    entry.map_err(|e| format!("update-check-apt-cached-index-read-failed:{e}"))?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let path = entry.path();
                let metadata = std::fs::symlink_metadata(&path).map_err(|e| {
                    format!(
                        "update-check-apt-cached-index-stat-failed-{}:{e}",
                        path.display()
                    )
                })?;
                if metadata.file_type().is_file()
                    && (name.contains("_Packages") || name.ends_with("Packages"))
                    && metadata.len() > 0
                {
                    usable = true;
                    break;
                }
            }
            if !usable {
                return Err(format!("update-check-apt-cached-package-index-unavailable-{}", root.display()));
            }
            return Ok(vec![root.display().to_string(), status_config]);
        }
        PackageBackend::Pacman => {
            let conf = crate::atoms::package::pacman_conf_program();
            let db = scratch.ok_or("update-check-pacman-scratch-missing")?;
            let sync = db.join("sync");
            let repo_list = crate::atoms::ask::read_only_command_with_timeout_and_limit(
                &conf,
                &["--repo-list".into()],
                CHECK_TIMEOUT,
                STDERR_OUTPUT_LIMIT,
            );
            if !repo_list.ok {
                return Err(format!(
                    "update-check-pacman-repo-list-query-failed:{}",
                    repo_list.stderr.trim()
                ));
            }
            if repo_list.stdout.len() >= STDERR_OUTPUT_LIMIT {
                return Err("update-check-pacman-repo-list-output-bound-reached".into());
            }
            let repositories = repo_list
                .stdout
                .lines()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .collect::<Vec<_>>();
            if repositories.is_empty() {
                return Err("update-check-pacman-repo-list-empty".into());
            }
            for repository in repositories {
                if repository.contains('/') || repository == "." || repository == ".." {
                    return Err(format!(
                        "update-check-pacman-repo-name-invalid-{repository}"
                    ));
                }
                let index = sync.join(format!("{repository}.db"));
                let metadata = std::fs::symlink_metadata(&index).map_err(|error| {
                    format!(
                        "update-check-pacman-cached-repo-index-unavailable-{}:{error}",
                        index.display()
                    )
                })?;
                if !metadata.file_type().is_file() || metadata.len() == 0 {
                    return Err(format!(
                        "update-check-pacman-cached-repo-index-unusable-{}",
                        index.display()
                    ));
                }
            }
            let local = db.join("local");
            let entries = std::fs::read_dir(&local).map_err(|e| {
                format!(
                    "update-check-pacman-installed-state-unavailable-{}:{e}",
                    local.display()
                )
            })?;
            if entries.into_iter().next().is_none() {
                return Err(format!(
                    "update-check-pacman-installed-state-unusable-{}",
                    local.display()
                ));
            }
            return Ok(vec![
                sync.display().to_string(),
                local.display().to_string(),
            ]);
        }
    }
}

pub(crate) fn query_pacman(db: &Path) -> Result<Vec<(String, String, String)>, String> {
    let program = crate::atoms::package::pacman_program();
    let args = vec!["-Qu".into(), "--dbpath".into(), db.to_string_lossy().into_owned(), "--logfile".into(), "/dev/null".into()];
    let result = crate::atoms::ask::read_only_command_with_timeout_and_limit(
        &program,
        &args,
        CHECK_TIMEOUT,
        PACKAGE_OUTPUT_LIMIT,
    );
    if result.stdout.len() >= PACKAGE_OUTPUT_LIMIT || result.stderr.len() >= STDERR_OUTPUT_LIMIT {
        return Err("update-check-pacman-output-bound-reached".into());
    }
    if !result.ok
        && !(result.code == Some(1) && result.stdout.is_empty() && result.stderr.is_empty())
    {
        return Err(format!(
            "update-check-pacman-index-query-failed:{}",
            result.stderr.trim()
        ));
    }
    if !result.ok {
        return Ok(Vec::new());
    }
    let mut parsed = Vec::new();
    for line in result.stdout.lines().filter(|line| !line.trim().is_empty()) {
        let (name, versions) = line
            .split_once(' ')
            .ok_or("update-check-pacman-output-malformed")?;
        let (current, candidate) = versions
            .trim()
            .split_once(" -> ")
            .ok_or("update-check-pacman-output-malformed")?;
        if name.is_empty() || current.is_empty() || candidate.is_empty() {
            return Err("update-check-pacman-output-malformed".into());
        }
        parsed.push((name.to_string(), current.to_string(), candidate.to_string()));
    }
    Ok(parsed)
}

pub(crate) fn query_pacman_ignored(db: &Path) -> Result<BTreeSet<String>, String> {
    let conf = crate::atoms::package::pacman_conf_program();
    let mut ignored = BTreeSet::new();
    for key in ["IgnorePkg", "IgnoreGroup"] {
        let args = vec![key.to_string()];
        let result = crate::atoms::ask::read_only_command_with_timeout(&conf, &args, CHECK_TIMEOUT);
        if result.stdout.len() >= STDERR_OUTPUT_LIMIT || result.stderr.len() >= STDERR_OUTPUT_LIMIT
        {
            return Err(format!(
                "update-check-pacman-config-output-bound-reached-{key}"
            ));
        }
        if !result.ok {
            return Err(format!(
                "update-check-pacman-config-query-failed-{key}:{}",
                result.stderr.trim()
            ));
        }
        for entry in result.stdout.split_whitespace() {
            if key == "IgnorePkg" {
                ignored.insert(entry.to_string());
            } else {
                let program = crate::atoms::package::pacman_program();
                let args = vec![
                    "-Sgq".into(),
                    "--dbpath".into(),
                    db.to_string_lossy().into_owned(),
                    "--logfile".into(),
                    "/dev/null".into(),
                    entry.to_string(),
                ];
                let group = crate::atoms::ask::read_only_command_with_timeout_and_limit(
                    &program,
                    &args,
                    CHECK_TIMEOUT,
                    PACKAGE_OUTPUT_LIMIT,
                );
                if group.stdout.len() >= PACKAGE_OUTPUT_LIMIT
                    || group.stderr.len() >= STDERR_OUTPUT_LIMIT
                {
                    return Err(format!(
                        "update-check-pacman-ignore-group-output-bound-reached-{entry}"
                    ));
                }
                if !group.ok {
                    return Err(format!(
                        "update-check-pacman-ignore-group-query-failed-{entry}:{}",
                        group.stderr.trim()
                    ));
                }
                ignored.extend(
                    group
                        .stdout
                        .lines()
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(str::to_string),
                );
            }
        }
    }
    Ok(ignored)
}

pub(crate) fn apt_candidate_within_ceiling(candidate: &str, ceiling: &str) -> Result<bool, String> {
    let args = vec![
        "--compare-versions".into(),
        candidate.into(),
        "le".into(),
        ceiling.into(),
    ];
    let result =
        crate::atoms::ask::read_only_command_with_timeout("/usr/bin/dpkg", &args, CHECK_TIMEOUT);
    match result.code {
        Some(0) if result.ok => Ok(true),
        Some(1) if !result.ok && result.stderr.is_empty() => Ok(false),
        _ => Err(format!(
            "update-check-package-ceiling-comparison-failed:{}",
            result.stderr.trim()
        )),
    }
}

pub(crate) fn query_kernel_purge(scratch: &Path) -> Result<Vec<String>, String> {
    let mut args = ["-s", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "Dir::Log::History=/dev/null", "-o", "Dir::Log::Terminal=/dev/null", "-o", "Dir::Log::Planner=", "autoremove"]
        .iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    args.extend(["-o".into(), format!("Dir::State::lists={}", scratch.display())]);
    let result = crate::atoms::ask::read_only_command_with_timeout_and_limit(
        "/usr/bin/apt-get", &args, CHECK_TIMEOUT, PACKAGE_OUTPUT_LIMIT,
    );
    if !result.ok || result.stdout.len() >= PACKAGE_OUTPUT_LIMIT || result.stderr.len() >= STDERR_OUTPUT_LIMIT {
        return Err(format!("update-check-kernel-purge-query-failed:{}", result.stderr));
    }
    Ok(crate::atoms::ask::kernel_purge::kernel_plan(&result.stdout))
}

pub(crate) fn query_apt(scratch: &Path) -> Result<Vec<(String, String, String)>, String> {
    let args = vec![
        "-s".into(),
        "-o".into(),
        "Debug::NoLocking=1".into(),
        "-o".into(),
        format!("Dir::State::lists={}", scratch.display()),
        "-o".into(),
        "Dir::Cache::pkgcache=".into(),
        "-o".into(),
        "Dir::Cache::srcpkgcache=".into(),
        "-o".into(),
        "Dir::Log::History=/dev/null".into(),
        "-o".into(),
        "Dir::Log::Terminal=/dev/null".into(),
        "full-upgrade".into(),
        "-o".into(),
        "Dir::Log::Planner=".into(),
    ];
    // Simulation parity with the apply full-upgrade: read refreshed scratch lists,
    // disable locking and both package caches, discard terminal output, and disable planner output.
    let result = crate::atoms::ask::read_only_command_with_timeout_and_limit(
        "/usr/bin/apt-get",
        &args,
        CHECK_TIMEOUT,
        PACKAGE_OUTPUT_LIMIT,
    );
    if result.stdout.len() >= PACKAGE_OUTPUT_LIMIT || result.stderr.len() >= STDERR_OUTPUT_LIMIT {
        return Err("update-check-apt-output-bound-reached".into());
    }
    if !result.ok {
        return Err(format!(
            "update-check-apt-cached-index-query-failed:{}",
            result.stderr.trim()
        ));
    }
    let mut parsed = Vec::new();
    let mut saw_summary = false;
    for line in result.stdout.lines() {
        if line.contains(" upgraded,") || line.trim_start().starts_with("0 upgraded") {
            saw_summary = true;
        }
        if let Some(rest) = line.strip_prefix("Remv ") {
            let name = rest
                .split_whitespace()
                .next()
                .ok_or("update-check-apt-output-malformed")?;
            parsed.push((name.to_string(), String::new(), "<removed>".to_string()));
            continue;
        }
        if let Some(rest) = line.strip_prefix("Inst ") {
            let mut fields = rest.split_whitespace();
            let name = fields.next().ok_or("update-check-apt-output-malformed")?;
            let next = fields.next().ok_or("update-check-apt-output-malformed")?;
            let current = if next.starts_with('[') {
                next.strip_prefix('[')
                    .and_then(|value| value.strip_suffix(']'))
                    .ok_or("update-check-apt-output-malformed")?
            } else {
                ""
            };
            let candidate_token = if current.is_empty() {
                // A row without an installed-version token is a proposed new
                // install, not an upgrade that `update --apply` will perform.
                if !next.starts_with('(') {
                    return Err("update-check-apt-output-malformed".into());
                }
                next
            } else {
                fields
                    .find(|value| value.starts_with('('))
                    .ok_or("update-check-apt-output-malformed")?
            };
            let candidate = candidate_token
                .trim_start_matches('(')
                .trim_end_matches(')');
            if name.is_empty() || candidate.is_empty() {
                return Err("update-check-apt-output-malformed".into());
            }
            if !current.is_empty() {
                parsed.push((name.to_string(), current.to_string(), candidate.to_string()));
            }
        }
    }
    if !saw_summary {
        return Err("update-check-apt-output-summary-missing".into());
    }
    Ok(parsed)
}
