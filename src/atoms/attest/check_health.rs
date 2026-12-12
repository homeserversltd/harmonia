// Owned attest atom for check-health
use crate::CmdResult;
use std::path::Path;


pub(crate) fn write_proof_receipt(
    dir: &Path,
    name: &str,
    result: &CmdResult,
) -> Result<(), String> {
    crate::write_command_receipt(dir, name, result)
}
