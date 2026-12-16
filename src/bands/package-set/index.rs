use crate::tools::ladder::{LadderManifest, ValidatedStep};
use crate::{OperationOutcome, PackageAuthority, PackageBackend, SoftwareApplyAuthorization};
use serde_json::Value;
use std::path::Path;

fn optional_string_arg<'a>(
    a: &'a std::collections::BTreeMap<String, Value>,
    n: &str,
) -> Option<&'a str> {
    a.get(n).and_then(Value::as_str)
}
fn string_array_arg(a: &std::collections::BTreeMap<String, Value>, n: &str) -> Vec<String> {
    a.get(n)
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn integer_arg(a: &std::collections::BTreeMap<String, Value>, n: &str, d: u64) -> u64 {
    a.get(n).and_then(Value::as_u64).unwrap_or(d)
}

pub(crate) fn execute_step(
    s: &ValidatedStep,
    m: &LadderManifest,
    d: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    pa: Option<&PackageAuthority>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let apply = auth.is_some()
        && matches!(
            (s.tool.as_str(), s.permutation.as_str()),
            ("package", "upgrade")
                | ("package", "keyring-repair")
                | ("venv", "converge")
        );
    match (s.tool.as_str(), s.permutation.as_str()) {
        ("package", p) => {
            let backend = pa
                .ok_or_else(|| "profile-package-authority-missing".to_string())?
                .backend()?;
            let packages = string_array_arg(&s.args, "packages");
            let timeout = integer_arg(&s.args, "timeout_secs", 1800);
            match p {
                "check" => crate::tools::package::package_tool_for_backend(
                    d, &s.step_id, "check", &packages, apply, backend, key.copied(),
                ),
                "upgrade" if !m.package_ceilings.is_empty() => crate::tools::package::package_tool_with_policy_for_backend_and_ceilings(
                    d, &s.step_id, "upgrade", &[], apply, None, &[], timeout, backend, key.copied(),
                    &m.package_pins, &m.package_ceilings,
                ),
                "upgrade" => crate::tools::package::package_tool_with_policy_for_backend_and_pins(
                    d, &s.step_id, "upgrade", &[], apply, None, &[], timeout, backend,
                    key.copied(), &m.package_pins,
                ),
                "keyring-repair" if backend == PackageBackend::Pacman => {
                    crate::tools::package::keyring_repair_tool(
                        d,
                        &s.step_id,
                        optional_string_arg(&s.args, "package").unwrap_or("archlinux-keyring"),
                        apply,
                        timeout,
                        &m.package_pins,
                        key.copied(),
                    )
                }
                "keyring-repair" => Err("package-keyring-repair-backend-unsupported".into()),
                other => Err(format!("package-permutation-unsupported-{other}")),
            }
        }
        ("venv", "converge") => {
            crate::tools::venv::execute_step(&s.args, d, &s.step_id, apply, key)
        }
        _ => Err(format!(
            "install-packages-unsupported-{}-{}",
            s.tool, s.permutation
        )),
    }
}
