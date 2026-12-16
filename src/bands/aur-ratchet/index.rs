use crate::tools::ladder::{LadderManifest, ValidatedStep};
use crate::{OperationOutcome, SoftwareApplyAuthorization};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn string_arg<'a>(a: &'a std::collections::BTreeMap<String, Value>, n: &str) -> &'a str {
    a.get(n).and_then(Value::as_str).unwrap_or_default()
}
fn optional_string_arg<'a>(
    a: &'a std::collections::BTreeMap<String, Value>,
    n: &str,
) -> Option<&'a str> {
    a.get(n).and_then(Value::as_str)
}
fn integer_arg(a: &std::collections::BTreeMap<String, Value>, n: &str, d: u64) -> u64 {
    a.get(n).and_then(Value::as_u64).unwrap_or(d)
}
fn resolve_path(m: &LadderManifest, p: &str) -> PathBuf {
    let p = PathBuf::from(p);
    if p.is_absolute() {
        p
    } else {
        m.base_dir.join(p)
    }
}

pub(crate) fn execute_step(
    s: &ValidatedStep,
    m: &LadderManifest,
    d: &Path,
    auth: Option<&SoftwareApplyAuthorization>,
    key: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<OperationOutcome, String> {
    let apply = auth.is_some()
        && matches!(
            (s.tool.as_str(), s.permutation.as_str()),
            ("aur", "build-pinned")
        );
    match (s.tool.as_str(), s.permutation.as_str()) {
        ("aur", p) => {
            let package = string_arg(&s.args, "package");
            match p {
                "check" => {
                    let result = crate::tools::aur::check(
                        d,
                        &s.step_id,
                        package,
                        &resolve_path(m, string_arg(&s.args, "lock")),
                        optional_string_arg(&s.args, "upstream_state"),
                    );
                    close_aur_attest_error(&result, d, &s.step_id, "check", package)?;
                    result
                }
                "build-pinned" => {
                    let result = crate::tools::aur::build_pinned(
                        d,
                        &s.step_id,
                        package,
                        &resolve_path(m, string_arg(&s.args, "lock")),
                        &PathBuf::from(string_arg(&s.args, "build_root")),
                        optional_string_arg(&s.args, "source_dir"),
                        optional_string_arg(&s.args, "builder_user"),
                        integer_arg(&s.args, "timeout_secs", 3600),
                        s.args
                            .get("install")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        apply,
                        key.copied(),
                        &m.package_pins,
                    );
                    close_aur_attest_error(&result, d, &s.step_id, "build-pinned", package)?;
                    result
                }
                other => Err(format!("aur-permutation-unsupported-{other}")),
            }
        }
        _ => Err(format!(
            "install-packages-unsupported-{}-{}",
            s.tool, s.permutation
        )),
    }
}

fn close_aur_attest_error(
    result: &Result<OperationOutcome, String>,
    receipt_dir: &Path,
    receipt_name: &str,
    operation: &str,
    package: &str,
) -> Result<(), String> {
    if let Err(error) = result {
        crate::atoms::attest::install_aur::report_failure(
            receipt_dir,
            receipt_name,
            operation,
            package,
            error,
        )?;
    }
    Ok(())
}
