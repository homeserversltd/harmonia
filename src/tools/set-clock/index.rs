//! Declaration and compatibility adapter for the set-clock atom.

pub(crate) use crate::atoms::r#do::set_clock::{run, Request};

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
