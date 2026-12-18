//! Feature-gated filesystem convergence facade over the atom lifecycle.
use crate::atoms::{self, comparison::DiffDecision, git_artifact};
use crate::atoms::ask::{self, FsKind, FsPreimage};
use crate::atoms::envelope::{AtomEnvelope, CompareOutcome};
use serde::Serialize;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootPrefix(PathBuf);
impl Default for RootPrefix {
    fn default() -> Self { Self(PathBuf::from("/")) }
}
impl RootPrefix {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, String> {
        let r = root.into();
        if !r.is_absolute() { return Err("root-prefix-must-be-absolute".into()); }
        Ok(Self(r))
    }
    pub fn resolve(&self, p: &Path) -> Result<PathBuf, String> {
        if !p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err(format!("absolute-path-required {}", p.display()));
        }
        if self.0 == Path::new("/") { Ok(p.to_path_buf()) }
        else { Ok(self.0.join(p.strip_prefix("/").map_err(|_| "root-prefix-strip")?)) }
    }
}
#[derive(Clone, Debug)]
pub enum FilesystemOperation {
    WriteFile { path: PathBuf, bytes: Vec<u8>, mode: Option<u32> },
    MakeDir { path: PathBuf },
    MakeLink { target: PathBuf, link: PathBuf },
    CopyFile { source: PathBuf, target: PathBuf },
    ChangeMode { path: PathBuf, mode: u32 },
    RemoveFile { path: PathBuf },
    PullRepo { repo: PathBuf, path: PathBuf, branch: String },
}
#[derive(Clone, Debug, Serialize)]
pub struct FilesystemReceipt {
    pub schema: &'static str,
    pub operation: String,
    pub ok: bool,
    pub changed: bool,
    pub write_operations: usize,
    pub facts: Value,
    pub error: Option<String>,
}
impl FilesystemReceipt {
    pub fn json(&self) -> String { serde_json::to_string(self).unwrap() }
}

// fs_preimage is no-follow. The old read/metadata operations followed a leaf
// link, so resolve it with Ask while retaining that behavior.
fn followed_image(path: &Path) -> Result<FsPreimage, String> {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        let image = ask::fs_preimage(&current)?;
        if image.kind != Some(FsKind::Symlink) { return Ok(image); }
        let target = ask::link_target(&current)?;
        current = if target.is_absolute() { target } else {
            current.parent().unwrap_or(Path::new(".")).join(target)
        };
    }
    Err("filesystem-symlink-depth-exceeded".into())
}
fn read_bytes(path: &Path) -> Option<Vec<u8>> {
    followed_image(path).ok().and_then(|image| image.bytes)
}
fn exists(path: &Path) -> bool { ask::path_kind(path).ok().flatten().is_some() }
fn envelope(name: &str, facts: &Value) -> AtomEnvelope {
    let mut envelope = AtomEnvelope::for_active_press(name, facts.clone(), true);
    envelope.set_stamp_template(crate::module_dispatch::execution_stamp(
        "", crate::deeds::active_module_id().as_deref().unwrap_or(""),
        crate::deeds::active_step_id().as_deref().unwrap_or(""),
        "filesystem", name, "",
    ));
    envelope
}
fn compare_same(observed: &Value) -> Result<CompareOutcome, String> {
    Ok(if observed.as_bool() == Some(true) { CompareOutcome::Current } else { CompareOutcome::Different })
}
fn run(
    name: &str,
    mut observe: impl FnMut() -> Result<bool, String>,
    act: impl FnOnce(&atoms::comparison::ActionAuthorization) -> Result<(), String>,
    facts: Value,
) -> Result<FilesystemReceipt, String> {
    let key = atoms::r#do::InvocationKey::for_apply();
    let outcome = atoms::comparison::execute_envelope(
        &mut envelope(name, &facts), Some(&key),
        || observe().map(Value::Bool), compare_same,
        |_| Ok(Value::Null), |_, _| Ok(None),
        |authorization, _, _, _, _| { act(&authorization)?; Ok(Value::Null) },
        |_, _, _| Ok(()),
    )?;
    let changed = outcome == CompareOutcome::Different;
    Ok(FilesystemReceipt { schema: "harmonia.filesystem-receipt.v1", operation: name.into(), ok: true,
        changed, write_operations: usize::from(changed), facts, error: None })
}

pub fn converge(root: &RootPrefix, op: &FilesystemOperation) -> Result<FilesystemReceipt, String> {
    match op {
        FilesystemOperation::WriteFile { path, bytes, mode } => {
            let p = root.resolve(path)?;
            run("write-file", || Ok(read_bytes(&p).as_deref() == Some(bytes)
                && mode.map_or(true, |m| followed_image(&p).ok().and_then(|image| image.mode) == Some(m))),
                |a| atoms::r#do::write_file::file_write(a, atoms::r#do::InvocationKey::for_apply(), &p, bytes,
                    atoms::r#do::write_file::FileWriteOptions { write_bytes: true, mode: *mode, uid: None, gid: None, backup_to: None }).map(|_| ()),
                json!({"path":p,"bytes":bytes.len(),"mode":mode}))
        }
        FilesystemOperation::MakeDir { path } => {
            let p = root.resolve(path)?;
            run("make-dir", || Ok(exists(&p)),
                |a| atoms::r#do::make_dir::create_dir_all(a, atoms::r#do::InvocationKey::for_apply(), &p), json!({"path":p}))
        }
        FilesystemOperation::MakeLink { target, link } => {
            let t = root.resolve(target)?;
            let l = root.resolve(link)?;
            run("make-link", || Ok(ask::link_target(&l).ok().as_deref() == Some(t.as_path())),
                |a| atoms::r#do::make_link::symlink(a, atoms::r#do::InvocationKey::for_apply(), &t, &l), json!({"target":t,"link":l}))
        }
        FilesystemOperation::CopyFile { source, target } => {
            let s = root.resolve(source)?;
            let t = root.resolve(target)?;
            run("copy-file", || Ok(read_bytes(&s) == read_bytes(&t)),
                |a| atoms::r#do::copy_file::copy(a, atoms::r#do::InvocationKey::for_apply(), &atoms::r#do::copy_file::Plan {
                    source: s.clone(), target: t.clone(), mode: None, uid: None, gid: None, no_follow: true, restore: None,
                }), json!({"source":s,"target":t}))
        }
        FilesystemOperation::ChangeMode { path, mode } => {
            let p = root.resolve(path)?;
            run("change-mode", || Ok(followed_image(&p).ok().and_then(|image| image.mode) == Some(*mode)),
                |a| atoms::r#do::change_mode::change(a, atoms::r#do::InvocationKey::for_apply(), &atoms::r#do::change_mode::Plan {
                    path: p.clone(), mode: Some(*mode), no_follow: true,
                }), json!({"path":p,"mode":mode}))
        }
        FilesystemOperation::RemoveFile { path } => {
            let p = root.resolve(path)?;
            run("remove-file", || Ok(!exists(&p)),
                |a| atoms::r#do::remove_file::remove_file(a, atoms::r#do::InvocationKey::for_apply(), &p), json!({"path":p,"absent":true}))
        }
        FilesystemOperation::PullRepo { repo, path, branch } => {
            let r = root.resolve(repo)?;
            let p = root.resolve(path)?;
            let q = git_artifact::Request::new(Some(r.display().to_string()), p.clone(), branch.clone(), "origin".into()).with_safe_directory(p.clone());
            let facts = json!({"repo":r,"path":p,"branch":branch});
            let key = atoms::r#do::InvocationKey::for_apply();
            let latest = RefCell::new(None);
            let movement = RefCell::new(None);
            let result = atoms::comparison::execute_envelope(
                &mut envelope("pull-repo", &facts), Some(&key),
                || {
                    let observed = atoms::ask::pull_repo::observe_request(&q);
                    let same = atoms::ask::pull_repo::compare_pull_repo(&observed) == DiffDecision::Empty;
                    *latest.borrow_mut() = Some(observed);
                    Ok(json!(same))
                }, compare_same,
                |_| Ok(Value::Null), |_, _| Ok(None),
                |authorization, key, _, _, _| {
                    let observed = latest.borrow().clone().ok_or("pull-repo-observation-missing")?;
                    let outcome = atoms::r#do::pull_repo::apply(&authorization, *key, &q, &observed);
                    let ok = outcome.ok;
                    *movement.borrow_mut() = Some(outcome);
                    if ok { Ok(Value::Null) } else { Err("pull-repo-action-failed".into()) }
                }, |_, _, _| Ok(()),
            );
            let moved = movement.into_inner();
            if let Some(movement) = moved {
                let action_error = if movement.ok { None } else if movement.command.stderr.is_empty() {
                    Some(movement.message.clone())
                } else { Some(movement.command.stderr.clone()) };
                let error = action_error.or_else(|| result.as_ref().err().cloned());
                return Ok(FilesystemReceipt { schema: "harmonia.filesystem-receipt.v1", operation: "pull-repo".into(),
                    ok: error.is_none(), changed: movement.changed, write_operations: usize::from(movement.changed), facts, error });
            }
            Ok(FilesystemReceipt { schema: "harmonia.filesystem-receipt.v1", operation: "pull-repo".into(),
                ok: result.is_ok(), changed: false, write_operations: 0, facts, error: result.err() })
        }
    }
}

/// Execute the production projection transaction against concrete member files.
pub fn apply_transaction(members: Vec<(PathBuf, String, Vec<u8>)>) -> Value {
    use crate::atoms::r#do::transaction::{apply_projection, commit_projection, project_update_set_v1, rollback_projection, seal_projection, Target, UpdatePlan};
    let plan = UpdatePlan {
        targets: members.iter().map(|(path, member, _)| Target { path: path.clone(), member: member.clone(), module: member.clone() }).collect(),
        services: Vec::new(), gui_face: None, gui_member: None, beam_convergent_count: 0,
        pinned_members: None, member_modules: std::collections::BTreeMap::new(),
    };
    let mut transaction = match seal_projection(&plan, "filesystem-convergence", "filesystem", "members",
        &members.iter().map(|(_, member, _)| member.clone()).collect()) {
        Ok(value) => value,
        Err(error) => return json!({"schema":"harmonia.transaction.v1","state":"failed","rolled_back":false,"error":error}),
    };
    for (index, (path, _, bytes)) in members.iter().enumerate() {
        let key = atoms::r#do::InvocationKey::for_apply();
        let applied = Cell::new(false);
        let result = atoms::comparison::execute_envelope(
            &mut envelope("filesystem-transaction-member", &json!({"path":path})), Some(&key),
            || {
                let same = read_bytes(path).as_deref() == Some(bytes);
                Ok(json!(applied.get() && same))
            },
            compare_same, |_| Ok(Value::Null), |_, _| Ok(None),
            |authorization, key, _, _, _| {
                atoms::r#do::write_file::file_write(&authorization, *key, path, bytes,
                    atoms::r#do::write_file::FileWriteOptions { write_bytes: true, mode: None, uid: None, gid: None, backup_to: None })?;
                apply_projection(&mut transaction, index, key)?;
                applied.set(true);
                Ok(Value::Null)
            }, |_, _, _| Ok(()),
        );
        if let Err(error) = result {
            let rollback = rollback_projection(&mut transaction, &key);
            return json!({"schema":"harmonia.transaction.v1","state":"failed","rolled_back":rollback.is_ok(),"transaction":rollback.ok(),"error":error});
        }
    }
    match commit_projection(&mut transaction) {
        Ok(receipt) => json!({"schema":"harmonia.transaction.v1","state":"committed","transaction":receipt,"update_set":project_update_set_v1(&receipt)}),
        Err(error) => json!({"schema":"harmonia.transaction.v1","state":"failed","rolled_back":false,"error":error}),
    }
}
