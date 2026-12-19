//! Typed pinned-artifact observations; this module owns the named Ask facade.
pub(crate) use super::build_aur_pinned::probe::ArtifactLockObservation;
use std::path::Path;

pub(crate) fn artifact_lock(
    lock_path: &Path,
    profile: Option<&str>,
    receipt_dir: &Path,
    apply: bool,
) -> Result<ArtifactLockObservation, String> {
    super::build_aur_pinned::probe::artifact_lock(lock_path, profile, receipt_dir, apply)
}
