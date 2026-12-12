//! Typed receipt writer for the remove-file filesystem ask.
use crate::atoms::Receipt;
use serde_json::Value;
use std::path::Path;

pub(crate) fn write_existing(
    receipt_path: &Path,
    value: &Value,
    atom_log: &Path,
    receipt: Receipt,
) -> Result<(), String> {
    crate::atoms::attest::write_json_atomic(receipt_path, value)?;
    crate::atoms::attest::attest(atom_log, &receipt, &[], value.get("changed").and_then(Value::as_bool).unwrap_or(false))
}
