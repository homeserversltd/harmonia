pub(crate) fn pinned_artifacts_command(
    action: &str,
    profile: &crate::Profile,
    lock_path: &std::path::Path,
    receipt_dir: &std::path::Path,
    args: &[String],
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<(), String> {
    crate::atoms::r#do::build_aur_pinned::aur_ops::pinned_artifacts_command(
        action,
        profile,
        lock_path,
        receipt_dir,
        args,
        invocation.copied(),
    )
}

pub(crate) fn verify_artifact_lock(
    lock_path: &std::path::Path,
    profile: Option<&str>,
    receipt_dir: &std::path::Path,
) -> Result<crate::OperationOutcome, String> {
    crate::atoms::r#do::build_aur_pinned::aur_ops::verify_artifact_lock(
        lock_path,
        profile,
        receipt_dir,
    )
}
