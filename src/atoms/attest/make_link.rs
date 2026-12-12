//! Typed receipt writer for the make-link filesystem ask.
use serde_json::Value;
use std::path::Path;

pub(crate) fn write_existing(receipt_path: &Path, value: &Value) -> Result<(), String> {
    crate::atoms::attest::write_json_atomic(receipt_path, value)
}
