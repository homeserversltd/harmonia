use crate::atoms::CommandObservation;
use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub(crate) enum DebianVersionOrder {
    Less,
    Equal,
    Greater,
}
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct VersionProbeEvidence {
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timeout_secs: u64,
    pub refused: Option<String>,
}
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct DebianVersionComparison {
    pub order: DebianVersionOrder,
    pub evidence: Vec<VersionProbeEvidence>,
}
#[derive(Debug, Clone)]
pub(crate) struct VersionProbeFailure {
    pub reason: String,
    pub evidence: Vec<VersionProbeEvidence>,
}
impl fmt::Display for VersionProbeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)
    }
}
impl std::error::Error for VersionProbeFailure {}
fn evidence(
    program: &str,
    args: &[String],
    observation: Option<&CommandObservation>,
    timeout: Duration,
    refused: Option<String>,
) -> VersionProbeEvidence {
    VersionProbeEvidence {
        program: program.to_string(),
        args: args.to_vec(),
        exit_code: observation.and_then(|x| x.code),
        stdout: observation.map(|x| x.stdout.clone()).unwrap_or_default(),
        stderr: observation.map(|x| x.stderr.clone()).unwrap_or_default(),
        timeout_secs: timeout.as_secs(),
        refused,
    }
}
pub(crate) fn compare_debian_versions_with_runner<F>(
    desired: &str,
    current: &str,
    timeout: Duration,
    mut runner: F,
) -> Result<DebianVersionComparison, VersionProbeFailure>
where
    F: FnMut(&str, &[String], Duration) -> Result<CommandObservation, String>,
{
    let mut all_evidence = Vec::new();
    let predicate =
        |left: &str, right: &str, runner: &mut F, all: &mut Vec<VersionProbeEvidence>| {
            let args = vec![
                "--compare-versions".into(),
                left.into(),
                "le".into(),
                right.into(),
            ];
            let observation = match runner("/usr/bin/dpkg", &args, timeout) {
                Ok(x) => x,
                Err(error) => {
                    let reason = format!("invocation-error:{error}");
                    all.push(evidence(
                        "/usr/bin/dpkg",
                        &args,
                        None,
                        timeout,
                        Some(reason.clone()),
                    ));
                    return Err(VersionProbeFailure {
                        reason,
                        evidence: all.clone(),
                    });
                }
            };
            let refusal = if observation.stderr.contains("timed out") {
                Some("timeout".into())
            } else if !observation.stdout.is_empty() {
                Some("nonempty-stdout".into())
            } else if !observation.stderr.is_empty() {
                Some("nonempty-stderr".into())
            } else if observation.code.is_none() {
                Some("no-exit-code".into())
            } else if observation.code != Some(0) && observation.code != Some(1) {
                Some("unexpected-exit-code".into())
            } else {
                None
            };
            all.push(evidence(
                "/usr/bin/dpkg",
                &args,
                Some(&observation),
                timeout,
                refusal.clone(),
            ));
            if let Some(reason) = refusal {
                return Err(VersionProbeFailure {
                    reason,
                    evidence: all.clone(),
                });
            }
            Ok(observation.code == Some(0))
        };
    let le = predicate(desired, current, &mut runner, &mut all_evidence)?;
    let order = if !le {
        DebianVersionOrder::Greater
    } else if predicate(current, desired, &mut runner, &mut all_evidence)? {
        DebianVersionOrder::Equal
    } else {
        DebianVersionOrder::Less
    };
    Ok(DebianVersionComparison {
        order,
        evidence: all_evidence,
    })
}
