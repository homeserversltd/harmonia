//! Press-scoped Harmonia touch declarations and non-refusing collection.
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

#[path = "touch_document.rs"]
mod touch_document;
use touch_document::{normalize_absolute, read_pool, valid_profile_id};

const HOOKED: [&str; 16] = [
    "file_write",
    "atomic_write_bytes_with_ownership",
    "update_existing_xenia",
    "strike",
    "strike_if_current",
    "create_absent",
    "write_engine_state",
    "rename",
    "make-dir",
    "change-mode",
    "change-owner",
    "remove-file",
    "make-link",
    "symlink-converge",
    "remove-dir",
    "copy-file",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadState {
    Loaded,
    Absent,
    Malformed,
}

impl LoadState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Absent => "absent",
            Self::Malformed => "malformed",
        }
    }
}

#[derive(Debug, Clone)]
struct Allow {
    original: String,
    pattern: String,
    lanes: Vec<String>,
    note: Option<String>,
}

/// A loaded, absent, or malformed touch declaration.
///
/// Fields remain private so declarations are created through the loaders,
/// which validate the resolved pool and its operations before use.
#[derive(Debug, Clone)]
pub struct Declaration {
    state: LoadState,
    source: Option<String>,
    source_revision: Option<String>,
    profile: String,
    allow: Vec<Allow>,
    failure: Option<String>,
}

impl Declaration {
    fn empty(
        state: LoadState,
        source: Option<String>,
        source_revision: Option<String>,
        profile: &str,
        failure: Option<&str>,
    ) -> Self {
        Self {
            state,
            source,
            source_revision,
            profile: profile.to_owned(),
            allow: Vec::new(),
            failure: failure.map(str::to_owned),
        }
    }
}

#[derive(Debug)]
struct ParsedDocument {
    allow: Vec<Allow>,
}

#[derive(Debug)]
enum ReadDocument {
    Present(Value),
    Absent,
    Malformed(&'static str),
}

fn source_root(root: &Path) -> Option<String> {
    Some(root.display().to_string())
}

/// Return HEAD only when `root` itself is a Git working-tree root.
fn checkout_revision(root: &Path) -> Option<String> {
    let top = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !top.status.success() {
        return None;
    }
    let top_text = String::from_utf8_lossy(&top.stdout);
    let top_path = PathBuf::from(top_text.trim());
    if fs::canonicalize(root).ok()? != fs::canonicalize(top_path).ok()? {
        return None;
    }

    let head = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    if !head.status.success() {
        return None;
    }
    let revision = String::from_utf8_lossy(&head.stdout).trim().to_owned();
    if revision.is_empty() || revision.bytes().any(|byte| byte.is_ascii_whitespace()) {
        None
    } else {
        Some(revision)
    }
}

fn read_document(path: &Path) -> ReadDocument {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ReadDocument::Absent;
        }
        Err(_) => return ReadDocument::Malformed("touch-document-unreadable"),
    };
    match serde_json::from_slice(&bytes) {
        Ok(value) => ReadDocument::Present(value),
        Err(_) => ReadDocument::Malformed("touch-document-json-invalid"),
    }
}

fn parse_document(value: Value, profile: &str) -> Result<ParsedDocument, &'static str> {
    let mut allow = Vec::new();
    read_pool(&value, profile, |lane, original, pattern, note| {
        allow.push(Allow {
            original: original.to_owned(),
            pattern,
            lanes: vec![lane.to_owned()],
            note: note.map(str::to_owned),
        });
    })?;
    Ok(ParsedDocument { allow })
}

fn malformed(
    source: Option<String>,
    revision: Option<String>,
    profile: &str,
    reason: &'static str,
) -> Declaration {
    Declaration::empty(
        LoadState::Malformed,
        source,
        revision,
        profile,
        Some(reason),
    )
}

fn absent(source: Option<String>, revision: Option<String>, profile: &str) -> Declaration {
    Declaration::empty(
        LoadState::Absent,
        source,
        revision,
        profile,
        Some("touch-required-document-absent"),
    )
}

/// Load the compiled pool for the requested profile.
pub fn load_cooked(profile: &str) -> Declaration {
    let source = Some("embedded".to_owned());
    if !valid_profile_id(profile) {
        return malformed(source, None, profile, "touch-profile-id-invalid");
    }
    let raw = match crate::schema::touch_resolved_raw(profile) {
        Some(raw) => raw,
        None => return absent(source, None, profile),
    };
    let value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(_) => return malformed(source, None, profile, "touch-document-json-invalid"),
    };
    let document = match parse_document(value, profile) {
        Ok(document) => document,
        Err(reason) => return malformed(source, None, profile, reason),
    };
    Declaration {
        state: LoadState::Loaded,
        source,
        source_revision: None,
        profile: profile.to_owned(),
        allow: document.allow,
        failure: None,
    }
}

/// Load a disk pool, falling back to the compiled pool when it is absent.
pub fn load(root: &Path, profile: &str) -> Declaration {
    let source = source_root(root);
    let revision = checkout_revision(root);
    if !valid_profile_id(profile) {
        return malformed(source, revision, profile, "touch-profile-id-invalid");
    }
    let path = root.join("schema/touch/resolved").join(format!("{profile}.json"));
    let document = match read_document(&path) {
        ReadDocument::Absent => return load_cooked(profile),
        ReadDocument::Malformed(reason) => return malformed(source, revision, profile, reason),
        ReadDocument::Present(value) => match parse_document(value, profile) {
            Ok(document) => document,
            Err(reason) => return malformed(source, revision, profile, reason),
        },
    };
    Declaration {
        state: LoadState::Loaded,
        source,
        source_revision: revision,
        profile: profile.to_owned(),
        allow: document.allow,
        failure: None,
    }
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut pattern_index, mut text_index) = (0usize, 0usize);
    let mut last_star = None;
    let mut star_end = 0usize;

    while text_index < text.len() {
        if pattern.get(pattern_index) == Some(&'*') {
            last_star = Some(pattern_index);
            pattern_index += 1;
            star_end = text_index;
        } else if pattern.get(pattern_index) == text.get(text_index) {
            pattern_index += 1;
            text_index += 1;
        } else if let Some(star_index) = last_star {
            star_end += 1;
            text_index = star_end;
            pattern_index = star_index + 1;
        } else {
            return false;
        }
    }
    while pattern.get(pattern_index) == Some(&'*') {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn pattern_matches(pattern: &str, path: &str) -> bool {
    let pattern_segments: Vec<&str> = pattern
        .split('/')
        .skip(1)
        .filter(|segment| !segment.is_empty())
        .collect();
    let path_segments: Vec<&str> = path
        .split('/')
        .skip(1)
        .filter(|segment| !segment.is_empty())
        .collect();

    // NFA states represent the next pattern segment. Epsilon closure lets `**`
    // consume zero segments; its self-loop consumes any number of segments.
    let mut active = vec![false; pattern_segments.len() + 1];
    active[0] = true;
    close_double_star(&pattern_segments, &mut active);
    for path_segment in path_segments {
        let mut next = vec![false; pattern_segments.len() + 1];
        for (index, pattern_segment) in pattern_segments.iter().enumerate() {
            if !active[index] {
                continue;
            }
            if *pattern_segment == "**" {
                next[index] = true;
            } else if segment_matches(pattern_segment, path_segment) {
                next[index + 1] = true;
            }
        }
        active = next;
        close_double_star(&pattern_segments, &mut active);
    }
    active[pattern_segments.len()]
}

fn close_double_star(pattern: &[&str], states: &mut [bool]) {
    for index in 0..pattern.len() {
        if states[index] && pattern[index] == "**" {
            states[index + 1] = true;
        }
    }
}

/// Check an absolute target against the resolved pool.
pub fn check(declaration: &Declaration, path: &str) -> Value {
    let normalized = normalize_absolute(path);
    let mut matched_allow = Vec::new();
    let matched_never: Vec<String> = Vec::new();
    let mut lanes = Vec::<String>::new();
    let mut notes = Vec::<String>::new();

    if declaration.state == LoadState::Loaded {
        if let Some(normalized_path) = normalized.as_deref() {
            for rule in &declaration.allow {
                if pattern_matches(&rule.pattern, normalized_path) {
                    matched_allow.push(rule.original.clone());
                    for lane in &rule.lanes {
                        if !lanes.contains(lane) {
                            lanes.push(lane.clone());
                        }
                    }
                    if let Some(note) = &rule.note {
                        if !notes.contains(note) {
                            notes.push(note.clone());
                        }
                    }
                }
            }
        }
    }

    let allowed = declaration.state == LoadState::Loaded
        && normalized.is_some()
        && !matched_allow.is_empty();
    let decision = match declaration.state {
        LoadState::Absent => "absent",
        LoadState::Malformed => "malformed",
        LoadState::Loaded if normalized.is_none() => "invalid-path",
        LoadState::Loaded if matched_allow.is_empty() => "undeclared",
        LoadState::Loaded => "allowed",
    };

    json!({
        "schema": "harmonia.touch.check.v1",
        "path": path,
        "source": declaration.source,
        "source_revision": declaration.source_revision,
        "declaration": declaration.state.as_str(),
        "profile": declaration.profile,
        "decision": decision,
        "ok": allowed,
        "allowed": allowed,
        "declared": allowed,
        "target": path,
        "normalized": normalized,
        "matched_allow": matched_allow,
        "matched_never": matched_never,
        "lanes": lanes,
        "notes": notes,
        "failure": declaration.failure,
    })
}

#[derive(Debug)]
pub(crate) struct TouchCarrier {
    declaration: Declaration,
    press_declared: Vec<(String, &'static str)>,
    writes: Vec<Touch>,
}

#[derive(Debug)]
struct Touch {
    target: String,
    module: Option<String>,
    step: Option<String>,
    owner_accept: bool,
    explicit_lane: Option<&'static str>,
    made_directory: bool,
}

thread_local! {
    static ACTIVE_TOUCH: RefCell<Option<Rc<RefCell<TouchCarrier>>>> = const { RefCell::new(None) };
}

/// A press owns its carrier and restores any enclosing scope on exit.
pub(crate) struct TouchGuard {
    _carrier: Rc<RefCell<TouchCarrier>>,
    previous: Option<Rc<RefCell<TouchCarrier>>>,
}

impl TouchGuard {
    pub(crate) fn start() -> Self {
        let carrier = Rc::new(RefCell::new(TouchCarrier {
            declaration: Declaration::empty(LoadState::Absent, None, None, "", None),
            press_declared: Vec::new(),
            writes: Vec::new(),
        }));
        let previous = ACTIVE_TOUCH.with(|active| active.replace(Some(Rc::clone(&carrier))));
        Self { _carrier: carrier, previous }
    }
}

impl Drop for TouchGuard {
    fn drop(&mut self) {
        ACTIVE_TOUCH.with(|active| { active.replace(self.previous.take()); });
    }
}

fn active_touch() -> Option<Rc<RefCell<TouchCarrier>>> {
    ACTIVE_TOUCH.with(|active| active.borrow().clone())
}

pub fn attach(declaration: Declaration) {
    if let Some(carrier) = active_touch() {
        carrier.borrow_mut().attach(declaration);
    }
}

impl TouchCarrier {
    fn attach(&mut self, declaration: Declaration) {
        self.declaration = declaration;
    }

    fn declare_press_target(&mut self, target: String, lane: &'static str) {
        self.press_declared.push((target, lane));
    }

    fn record_write(&mut self, touch: Touch) {
        self.writes.push(touch);
    }
}

/// Declare one literal target for this press, without changing `check`.
pub(crate) fn declare_press_target(path: &Path, lane: &'static str) {
    if let Some(target) = normalize_absolute(&path.to_string_lossy()) {
        if let Some(carrier) = active_touch() {
            carrier.borrow_mut().declare_press_target(target, lane);
        }
    }
}

fn made_directory_ancestor(directory: &str, pattern: &str) -> bool {
    let head: Vec<_> = pattern.split('/').filter(|part| !part.is_empty())
        .take_while(|part| !part.contains('*')).collect();
    let parts: Vec<_> = directory.split('/').filter(|part| !part.is_empty()).collect();
    parts.len() <= head.len() && parts.iter().zip(head.iter()).all(|(a, b)| a == b)
}

fn is_within(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn intrinsic_self_target(path: &str) -> bool {
    if ["/var/lib/harmonia", "/run/harmonia"]
        .iter()
        .any(|root| is_within(path, root))
        || matches!(
            path,
            "/usr/local/bin/harmonia" | "/etc/systemd/system/harmonia.timer"
        )
    {
        return true;
    }
    let temp_root = std::env::temp_dir().to_string_lossy().into_owned();
    normalize_absolute(&temp_root).is_some_and(|root| is_within(path, &root))
}

fn lane_hint(normalized_target: Option<&str>, owner_accept: bool) -> Option<&'static str> {
    if let Some(normalized) = normalized_target {
        if intrinsic_self_target(normalized) {
            return Some("self");
        }
        if owner_accept {
            return Some("interactable");
        }
    } else if owner_accept {
        return Some("interactable");
    }
    None
}

fn record_inner(path: &Path, step: Option<&str>, owner_accept: bool, explicit_lane: Option<&'static str>, made_directory: bool) {
    let Some(carrier) = active_touch() else {
        return;
    };

    let target = path.to_string_lossy().into_owned();
    let module =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(crate::deeds::active_module_id))
            .ok()
            .flatten();
    let active_step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(crate::deeds::active_step_id))
        .ok().flatten();
    carrier.borrow_mut().record_write(Touch {
        module,
        step: step.map(str::to_owned).or(active_step),
        target,
        owner_accept,
        explicit_lane,
        made_directory,
    });
}

/// Record is deliberately non-refusing and inactive outside a press.
pub fn record(path: &Path, step: Option<&str>, owner_accept: bool) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        record_inner(path, step, owner_accept, None, false);
    }));
}

pub(crate) fn record_lane(path: &Path, lane: &'static str) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        record_inner(path, None, false, Some(lane), false);
    }));
}

pub(crate) fn record_made_directory(path: &Path, lane: &'static str) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        record_inner(path, None, false, Some(lane), true);
    }));
}

/// Return this press's touch receipt, or null before collection has started.
pub fn receipt() -> Value {
    let Some(carrier) = active_touch() else {
        return Value::Null;
    };
    let value = carrier.borrow().receipt();
    value
}

impl TouchCarrier {
fn receipt(&self) -> Value {
    let collector = self;
    let mut seen_targets: HashMap<String, usize> = HashMap::new();
    let mut undeclared: Vec<Value> = Vec::new();
    for touch in &collector.writes {
        let normalized = normalize_absolute(&touch.target);
        let key = normalized.clone().unwrap_or_else(|| touch.target.clone());
        let press_allowed = normalized.as_ref().is_some_and(|target|
            collector.press_declared.iter().any(|(declared, _lane)| target == declared));
        let directory_allowed = touch.made_directory && normalized.as_ref().is_some_and(|target| {
            collector.declaration.allow.iter().any(|row| made_directory_ancestor(target, &row.pattern))
        });
        if press_allowed || directory_allowed || check(&collector.declaration, &touch.target)
            .get("allowed").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        if let Some(&index) = seen_targets.get(&key) {
            if let Some(lane) = touch.explicit_lane {
                if undeclared[index]["lane_hint"] != "self" && undeclared[index]["explicit_lane_present"] == false {
                    undeclared[index]["lane_hint"] = json!(lane);
                    undeclared[index]["explicit_lane_present"] = json!(true);
                }
            }
            continue;
        }
        seen_targets.insert(key, undeclared.len());
        let derived = lane_hint(normalized.as_deref(), touch.owner_accept);
        let lane = if derived == Some("self") { derived } else { touch.explicit_lane.or(derived) };
        undeclared.push(json!({
            "module": touch.module,
            "step": touch.step,
            "target": touch.target,
            "lane_hint": lane,
            "explicit_lane_present": touch.explicit_lane.is_some(),
        }));
    }
    for row in &mut undeclared {
        if let Some(object) = row.as_object_mut() { object.remove("explicit_lane_present"); }
    }
    json!({
        "declaration": collector.declaration.state.as_str(),
        "source": collector.declaration.source,
        "source_revision": collector.declaration.source_revision,
        "declared_count": collector.declaration.allow.len(),
        "hooked": HOOKED,
        "undeclared": undeclared,
    })
}
}
