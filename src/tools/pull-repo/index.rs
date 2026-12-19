//! Pull-repo source acquisition tool boundary.
pub(crate) fn acquire_source(plan: &crate::atoms::git_artifact::SourcePlan, invocation: Option<&crate::atoms::r#do::InvocationKey>) -> crate::atoms::git_artifact::SourceOutcome {
    crate::atoms::r#do::pull_repo::source_orchestration::acquire_source(plan, invocation.copied())
}
pub(crate) fn observe_source(plan: &crate::atoms::git_artifact::SourcePlan) -> Option<crate::atoms::git_artifact::SourceOutcome> {
    crate::atoms::ask::pull_repo::observe_source_current(plan)
}
pub(crate) fn attest_source(log: &std::path::Path, value: &crate::atoms::git_artifact::SourceOutcome) -> Result<(), String> {
    crate::atoms::r#do::pull_repo::source_orchestration::attest_source(log, value)
}
