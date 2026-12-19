use std::path::Path;

pub(crate) use probe::{ArtifactLockObservation, Observation, Verdict};

pub(crate) fn check(
    package: &str,
    lock_path: &Path,
    upstream_state: Option<&str>,
) -> Result<Observation, String> {
    probe::ratchet(package, lock_path, upstream_state, true)
}

pub(crate) mod probe {
    use crate::atoms::aur::{self, AurRatchetLock, AurUpstreamState};
    use serde::Deserialize;
    use serde_json::json;
    use std::collections::HashMap;
    use std::path::Path;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Verdict {
        Current,
        BehindPin,
        UpstreamMovedPastPin,
    }

    impl Verdict {
        pub(crate) fn as_str(self) -> &'static str {
            match self {
                Self::Current => "current",
                Self::BehindPin => "behind-pin",
                Self::UpstreamMovedPastPin => "upstream-moved-past-pin",
            }
        }
    }

    #[derive(Debug, Clone)]
    pub(crate) struct Observation {
        pub lock: AurRatchetLock,
        pub upstream: AurUpstreamState,
        pub installed_version: Option<String>,
        pub verdict: Verdict,
    }

    pub(crate) fn ratchet(
        package: &str,
        lock_path: &Path,
        upstream_state: Option<&str>,
        install_requested: bool,
    ) -> Result<Observation, String> {
        let lock = aur::read_lock(lock_path, package)?;
        aur::validate_pin_shape(&lock)?;
        if !aur::is_git_sha(&lock.pkgbuild_sha) {
            return Err("aur-pkgbuild-sha-not-hex40".into());
        }
        let upstream = aur::read_upstream_state(upstream_state, package)?;
        let installed_version = match observe_installed_package(package) {
            InstalledPackageObservation::Installed(version) => Some(version),
            InstalledPackageObservation::Absent => None,
            InstalledPackageObservation::ProbeFailed(error) => return Err(error),
        };
        let upstream_moved = upstream.pkgbuild_sha != lock.pkgbuild_sha
            || upstream.available_version != lock.pinned_version;
        let verdict = if upstream_moved {
            Verdict::UpstreamMovedPastPin
        } else if install_requested
            && installed_version.as_deref() == Some(lock.pinned_version.as_str())
        {
            Verdict::Current
        } else {
            Verdict::BehindPin
        };
        Ok(Observation {
            lock,
            upstream,
            installed_version,
            verdict,
        })
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum InstalledPackageObservation {
        Installed(String),
        Absent,
        ProbeFailed(String),
    }

    pub(crate) fn observe_installed_package(package: &str) -> InstalledPackageObservation {
        let program = crate::atoms::package::pacman_program();
        if !Path::new(&program).exists() {
            return InstalledPackageObservation::ProbeFailed(format!("aur-installed-package-probe-pacman-not-found {program}"));
        }
        let result = crate::atoms::ask::read_only_command_with_timeout(
            &program,
            &["-Q".to_string(), package.to_string()],
            std::time::Duration::from_secs(30),
        );
        if !result.ok {
            let stderr = result.stderr.to_lowercase();
            if result.code == Some(1)
                && stderr.contains(package)
                && (stderr.contains("was not found") || stderr.contains("not found"))
            {
                return InstalledPackageObservation::Absent;
            }
            return InstalledPackageObservation::ProbeFailed(format!(
                "aur-installed-package-probe-failed package={package} code={:?} stderr={}",
                result.code,
                result.stderr.trim()
            ));
        }
        let mut fields = result.stdout.split_whitespace();
        let Some(name) = fields.next() else {
            return InstalledPackageObservation::ProbeFailed(format!("aur-installed-package-probe-invalid-output package={package}"));
        };
        let Some(version) = fields.next() else {
            return InstalledPackageObservation::ProbeFailed(format!("aur-installed-package-probe-invalid-output package={package}"));
        };
        if name != package {
            return InstalledPackageObservation::ProbeFailed(format!("aur-installed-package-probe-name-mismatch package={package} observed={name}"));
        }
        InstalledPackageObservation::Installed(version.to_string())
    }

    pub(crate) fn installed_version(package: &str) -> Option<String> {
        match observe_installed_package(package) {
            InstalledPackageObservation::Installed(version) => Some(version),
            InstalledPackageObservation::Absent | InstalledPackageObservation::ProbeFailed(_) => None,
        }
    }

    #[derive(Debug, Clone)]
    pub(crate) struct ArtifactLockObservation {
        pub ok: bool,
        pub artifact_count: usize,
        pub first_missing_signal: String,
        pub artifacts: Vec<serde_json::Value>,
        pub receipt: serde_json::Value,
    }

    #[derive(Deserialize)]
    struct Lock {
        profile: String,
        artifacts: HashMap<String, Artifact>,
    }

    #[derive(Deserialize)]
    struct Artifact {
        version: String,
        path: String,
        sha256: String,
        #[serde(default)]
        policy: String,
    }

    pub(crate) fn artifact_lock(
        lock_path: &Path,
        profile: Option<&str>,
        _receipt_dir: &Path,
        apply: bool,
    ) -> Result<ArtifactLockObservation, String> {
        let lock_file = crate::atoms::ask::file(lock_path).map_err(|error| {
            format!("artifact-lock-read-failed {}: {error}", lock_path.display())
        })?;
        let lock: Lock = serde_json::from_slice(&lock_file.bytes).map_err(|error| {
            format!(
                "artifact-lock-parse-failed {}: {error}",
                lock_path.display()
            )
        })?;
        let mut entries = Vec::new();
        let mut ok = profile.map(|value| value == lock.profile).unwrap_or(true);
        let mut first_missing_signal = if ok {
            "none".to_string()
        } else {
            "artifact-lock-profile-mismatch".to_string()
        };
        for (name, artifact) in &lock.artifacts {
            let path = Path::new(&artifact.path);
            let actual = crate::atoms::ask::file_if_present(path)?.map(|file| file.sha256);
            let entry_ok = actual
                .as_deref()
                .is_some_and(|sha| sha.eq_ignore_ascii_case(&artifact.sha256));
            if !entry_ok && first_missing_signal == "none" {
                first_missing_signal = format!("pinned-artifact-{name}-drift");
            }
            ok &= entry_ok;
            let artifact_receipt = json!({
                "schema":"harmonia.artifact_lock.artifact.v1", "ok":entry_ok, "apply":apply,
                "name":name, "version":artifact.version, "path":artifact.path, "expected_sha256":artifact.sha256,
                "actual_sha256":actual, "exists":actual.is_some(), "policy":artifact.policy,
                "first_missing_signal": if entry_ok {"none"} else {first_missing_signal.as_str()}
            });
            entries.push(artifact_receipt);
        }
        let receipt = json!({
            "schema":"harmonia.artifact_lock.verify.v1", "ok":ok, "apply":apply, "mutation":false,
            "profile_id":lock.profile, "lock_path":lock_path, "artifact_count":entries.len(),
            "artifacts":entries, "first_missing_signal":first_missing_signal
        });
        Ok(ArtifactLockObservation {
            ok,
            artifact_count: entries.len(),
            first_missing_signal,
            artifacts: receipt["artifacts"].as_array().cloned().unwrap_or_default(),
            receipt,
        })
    }

    fn sanitize(value: &str) -> String {
        value
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || character == '-' {
                    character
                } else {
                    '-'
                }
            })
            .collect()
    }
}
