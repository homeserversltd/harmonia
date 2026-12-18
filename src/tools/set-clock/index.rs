//! Declaration and compatibility adapter for the set-clock atom.

pub(crate) use crate::atoms::r#do::set_clock::{run, Request};

/// Execute only a timezone setter in the caller's existing atom envelope.
pub(crate) fn authorized_timezone_command(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    program: &str,
    timezone: &str,
    timeout: std::time::Duration,
) -> Result<crate::atoms::CommandObservation, String> {
    let args = vec!["set-timezone".to_string(), timezone.to_string()];
    crate::atoms::r#do::run_command::command_with_timeout_attested(
        &authorization, invocation, program, &args, None, timeout, None, None,
    )
}

/// Execute one already-authorized clock command inside the caller's envelope.
pub(crate) fn authorized_command(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    request: &Request<'_>,
    operation: &str,
    timezone: Option<&str>,
) -> Result<crate::CmdResult, String> {
    crate::atoms::r#do::set_clock::command(authorization, invocation, request, operation, timezone)
}
