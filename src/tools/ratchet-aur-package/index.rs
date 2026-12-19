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
