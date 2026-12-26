//! Shared resolved-pool vocabulary and validation for Cargo and the engine.
use serde_json::Value;

pub(super) const TOUCH_SCHEMA: &str = "harmonia.touch.resolved.v1";

pub(super) fn valid_profile_id(profile: &str) -> bool {
    !profile.is_empty()
        && profile != "."
        && profile != ".."
        && !profile.contains('/')
        && !profile.contains('\\')
        && !profile.contains('\0')
}

fn has_placeholder(path: &str) -> bool {
    path.chars()
        .any(|character| matches!(character, '<' | '>' | '{' | '}' | '$'))
}

/// Normalize an absolute lexical path. A raw `..` segment is always refused.
pub(super) fn normalize_absolute(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut segments = Vec::new();
    for segment in path.split('/').skip(1) {
        if segment == ".." {
            return None;
        }
        if segment.is_empty() || segment == "." {
            continue;
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

fn normalize_pattern(pattern: &str) -> Option<String> {
    if has_placeholder(pattern) {
        return None;
    }
    let normalized = normalize_absolute(pattern)?;
    for segment in normalized
        .split('/')
        .skip(1)
        .filter(|part| !part.is_empty())
    {
        // `**` is the depth operator only when it occupies a full segment.
        if segment.contains("**") && segment != "**" {
            return None;
        }
    }
    Some(normalized)
}

fn optional_note(object: &serde_json::Map<String, Value>) -> Result<Option<&str>, &'static str> {
    match object.get("note") {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .map(Some)
            .ok_or("touch-note-not-string"),
    }
}

fn required_nullable_string(object: &serde_json::Map<String, Value>, key: &str) -> Result<(), &'static str> {
    match object.get(key) {
        Some(Value::String(_)) | Some(Value::Null) => Ok(()),
        _ => Err("touch-row-metadata-missing-or-invalid"),
    }
}

fn parse_resolved_operation(value: &Value) -> Result<(), &'static str> {
    let object = value.as_object().ok_or("touch-operation-not-object")?;
    for key in ["module", "step"] {
        required_nullable_string(object, key)?;
    }
    let kind = object.get("kind").and_then(Value::as_str)
        .ok_or("touch-operation-kind-missing-or-not-string")?;
    if !matches!(kind, "package" | "package-upgrade" | "command" | "unit") {
        return Err("touch-operation-kind-unknown");
    }
    let match_value = object.get("match").and_then(Value::as_str)
        .ok_or("touch-operation-match-missing-or-not-string")?;
    if match_value.is_empty() {
        return Err("touch-operation-match-empty");
    }
    match kind {
        "package-upgrade" if match_value != "*" => {
            return Err("touch-package-upgrade-match-must-be-star");
        }
        "command" => {
            let has_slash = match_value.contains('/');
            if (has_slash && !match_value.starts_with('/'))
                || match_value.chars().any(char::is_whitespace)
                || (has_slash && normalize_absolute(match_value).is_none())
            {
                return Err("touch-command-match-invalid");
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validate the generated or disk-supplied pool and visit the allowed paths.
pub(super) fn read_pool(
    value: &Value,
    profile: &str,
    mut visit: impl FnMut(&str, &str, String, Option<&str>),
) -> Result<(), &'static str> {
    let object = value.as_object().ok_or("touch-document-not-object")?;
    if object.get("schema").and_then(Value::as_str) != Some(TOUCH_SCHEMA) {
        return Err("touch-schema-foreign-or-missing");
    }
    let document_profile = object.get("profile").and_then(Value::as_str)
        .ok_or("touch-profile-missing-or-not-string")?;
    if document_profile != profile {
        return Err("touch-profile-mismatch");
    }
    for (field, lane) in [("interactable", "interactable"), ("hotfix", "known-good"), ("clobbered", "self")] {
        let rows = object.get(field).and_then(Value::as_array)
            .ok_or("touch-pool-missing-or-not-array")?;
        for row in rows {
            let row = row.as_object().ok_or("touch-allow-not-object")?;
            for key in ["module", "step", "tool"] {
                required_nullable_string(row, key)?;
            }
            let path = row.get("path").and_then(Value::as_str)
                .ok_or("touch-allow-path-missing-or-not-string")?;
            let pattern = normalize_pattern(path).ok_or("touch-allow-path-invalid")?;
            visit(lane, path, pattern, optional_note(row)?);
        }
    }
    object.get("operations").and_then(Value::as_array)
        .ok_or("touch-operations-missing-or-not-array")?.iter()
        .try_for_each(parse_resolved_operation)
}
