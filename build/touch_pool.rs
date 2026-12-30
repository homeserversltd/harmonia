use crate::touch_document::{read_pool, valid_profile_id, TOUCH_SCHEMA};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, String>;

fn read_json(path: &Path) -> Result<Value> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn array(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn resolve(value: &Value, constants: &Map<String, Value>) -> Result<Value> {
    match value {
        Value::String(s) => {
            let name = s
                .strip_prefix("$constants.")
                .or_else(|| s.strip_prefix("${").and_then(|s| s.strip_suffix('}')));
            match name {
                Some(name) => constants
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("dangling-constant-{name}")),
                None => Ok(value.clone()),
            }
        }
        Value::Array(a) => Ok(Value::Array(
            a.iter()
                .map(|v| resolve(v, constants))
                .collect::<Result<_>>()?,
        )),
        Value::Object(o) => Ok(Value::Object(
            o.iter()
                .map(|(k, v)| Ok((k.clone(), resolve(v, constants)?)))
                .collect::<Result<_>>()?,
        )),
        _ => Ok(value.clone()),
    }
}

#[path = "../src/atoms/file-target-plane.rs"]
mod file_target_plane;

// The build enforces these mandated roots even if runtime policy regresses.
const REQUIRED_CONFIG_ROOTS: &[&str] = &[
    "/etc", "/home", "/root", "$HOME", "/opt/homeserver/postgresql/current",
];

fn normalize(path: &str) -> Result<String> {
    if path.split('/').any(|p| p == "..") {
        return Err(format!("path-dotdot-refused {path}"));
    }
    if !path.starts_with('/') {
        return Err(format!("path-not-absolute {path}"));
    }
    let parts: Vec<_> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    Ok(format!("/{}", parts.join("/")))
}

fn files(root: &Path) -> Result<Vec<PathBuf>> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        for entry in entries(dir)? {
            let path = entry.path();
            let ty = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if ty.is_dir() {
                walk(root, &path, out)?;
            } else if ty.is_file() || ty.is_symlink() {
                out.push(
                    path.strip_prefix(root)
                        .map_err(|e| e.to_string())?
                        .to_path_buf(),
                );
            } else {
                return Err(format!(
                    "repo-source-not-file-or-directory {}",
                    path.display()
                ));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

// Resolve each link before following it. Checking only the final canonical path
// would miss an absolute link partway through an otherwise in-repo chain.
fn repo_path(repo: &Path, path: &Path, content: bool) -> Result<PathBuf> {
    resolve_source(repo, path, content).map(|(target, _)| target)
}

fn resolve_source(repo: &Path, path: &Path, content: bool) -> Result<(PathBuf, Vec<PathBuf>)> {
    use std::path::Component;
    fn walk(
        repo: &Path,
        at: &mut PathBuf,
        path: &Path,
        content: bool,
        links: &mut Vec<PathBuf>,
    ) -> Result<()> {
        for part in path.components() {
            match part {
                Component::CurDir => {}
                Component::ParentDir if at != repo => {
                    at.pop();
                }
                Component::Normal(part) => {
                    at.push(part);
                    let meta = fs::symlink_metadata(&*at)
                        .map_err(|e| format!("repo-source {}: {e}", at.display()))?;
                    if meta.is_symlink() {
                        links.push(at.clone());
                        if links.len() > 40 {
                            return Err(format!("repo-source-symlink-loop {}", at.display()));
                        }
                        let link =
                            fs::read_link(&*at).map_err(|e| format!("{}: {e}", at.display()))?;
                        if link.is_absolute() {
                            if content {
                                return Err(format!("absolute-content-symlink {}", at.display()));
                            }
                            let path = link
                                .strip_prefix(repo)
                                .map_err(|_| format!("repo-source-escape {}", at.display()))?;
                            *at = repo.to_path_buf();
                            walk(repo, at, path, content, links)?;
                        } else {
                            at.pop();
                            walk(repo, at, &link, content, links)?;
                        }
                    }
                }
                _ => return Err(format!("repo-source-escape {}", at.join(path).display())),
            }
        }
        Ok(())
    }
    let relative = path
        .strip_prefix(repo)
        .map_err(|_| format!("repo-source-escape {}", path.display()))?;
    let mut target = repo.to_path_buf();
    let mut links = Vec::new();
    walk(repo, &mut target, relative, content, &mut links)?;
    let canonical =
        fs::canonicalize(path).map_err(|e| format!("repo-source {}: {e}", path.display()))?;
    if canonical != target || (!canonical.is_file() && !canonical.is_dir()) {
        return Err(format!("repo-source-invalid {}", path.display()));
    }
    Ok((canonical, links))
}

fn relative(raw: &str) -> Result<&Path> {
    let path = Path::new(raw);
    if raw.is_empty() || path.is_absolute() || raw.split('/').any(|p| p == "..") {
        return Err(format!("unsafe-relative-source {raw:?}"));
    }
    Ok(path)
}

fn source_path(base: &Path, raw: &str) -> Result<Option<PathBuf>> {
    if let Some(raw) = raw.strip_prefix("${module_dir}/") {
        return Ok(Some(base.join(relative(raw)?)));
    }
    if Path::new(raw).is_absolute() {
        return Ok(None); // This input belongs to the installed host, not the checkout.
    }
    Ok(Some(base.join(relative(raw)?)))
}

#[derive(Default)]
struct Assets {
    modules: BTreeMap<PathBuf, ModuleAssets>,
    consumed: BTreeSet<PathBuf>,
}

struct ModuleAssets {
    files_root: Option<PathBuf>,
    seeds: BTreeSet<PathBuf>,
    fragments: BTreeMap<PathBuf, BTreeSet<String>>,
}

impl ModuleAssets {
    fn load(repo: &Path, dir: &Path, manifest: &Value) -> Result<Self> {
        // Unlike step arguments, this declaration names a checkout inventory.
        let files_root = manifest["files_root"]
            .as_str()
            .map(|raw| relative(raw).map(|path| dir.join(path)))
            .transpose()?;
        if let Some(path) = &files_root {
            source_dir(repo, path, false)?;
        }
        let mut seeds = BTreeSet::new();
        if let Some(declared) = manifest.get("birth_only_seeds") {
            for seed in declared.as_array().ok_or("birth-only-seeds-not-array")? {
                let raw = seed.as_str().ok_or("birth-only-seed-not-string")?;
                let root = files_root
                    .as_ref()
                    .ok_or("birth-only-seeds-require-repo-files-root")?;
                if raw.split('/').any(|p| p.is_empty() || p == ".") {
                    return Err(format!("unsafe-birth-only-seed {raw:?}"));
                }
                let path = root.join(relative(raw)?);
                let target = repo_path(repo, &path, false)?;
                let canonical_root = repo_path(repo, root, false)?;
                if !target.starts_with(&canonical_root) || !target.is_file() {
                    return Err(format!(
                        "birth-only-seed-not-file-in-files-root {}",
                        path.display()
                    ));
                }
                if !seeds.insert(path) {
                    return Err(format!("duplicate-birth-only-seed {raw}"));
                }
            }
        }
        Ok(Self {
            files_root,
            seeds,
            fragments: BTreeMap::new(),
        })
    }
}

fn source_dir(repo: &Path, path: &Path, content: bool) -> Result<PathBuf> {
    let actual = repo_path(repo, path, content)?;
    if !actual.is_dir() {
        return Err(format!("repo-source-not-directory {}", path.display()));
    }
    watch_source(repo, path);
    if actual != path {
        watch_source(repo, &actual);
    }
    Ok(actual)
}

fn watch_source(repo: &Path, path: &Path) {
    println!(
        "cargo:rerun-if-changed={}",
        path.strip_prefix(repo).unwrap_or(path).display()
    );
}

fn consume_path(repo: &Path, path: &Path, used: &mut BTreeSet<PathBuf>) -> Result<PathBuf> {
    let (target, links) = resolve_source(repo, path, true)?;
    for link in links {
        watch_source(repo, &link);
        used.insert(link);
    }
    watch_source(repo, &target);
    used.insert(path.to_path_buf());
    used.insert(target.clone());
    Ok(target)
}

fn consume_file(repo: &Path, path: &Path, used: &mut BTreeSet<PathBuf>) -> Result<()> {
    let target = consume_path(repo, path, used)?;
    if !target.is_file() {
        return Err(format!("repo-source-not-file {}", path.display()));
    }
    Ok(())
}

fn consume_tree(repo: &Path, path: &Path, used: &mut BTreeSet<PathBuf>) -> Result<()> {
    consume_tree_with(repo, path, used, |_| false)
}

fn consume_tree_with(
    repo: &Path,
    root: &Path,
    used: &mut BTreeSet<PathBuf>,
    excluded: impl Fn(&Path) -> bool,
) -> Result<()> {
    fn walk(
        repo: &Path,
        root: &Path,
        path: &Path,
        used: &mut BTreeSet<PathBuf>,
        ancestors: &mut BTreeSet<PathBuf>,
        excluded: &impl Fn(&Path) -> bool,
    ) -> Result<()> {
        let actual = consume_path(repo, path, used)?;
        if !actual.is_dir() {
            return Ok(());
        }
        if !ancestors.insert(actual.clone()) {
            return Err(format!("repo-source-directory-cycle {}", path.display()));
        }
        for child in entries(path)? {
            let child = child.path();
            let relative = child.strip_prefix(root).map_err(|e| e.to_string())?;
            if !excluded(relative) {
                walk(repo, root, &child, used, ancestors, excluded)?;
            }
        }
        ancestors.remove(&actual);
        Ok(())
    }
    source_dir(repo, root, true)?;
    walk(repo, root, root, used, &mut BTreeSet::new(), &excluded)
}

// Match the source shelf's bytewise * / ? rules against either the relative
// path or any component. Excluded payloads must not count as consumed.
fn shelf_excluded(path: &Path, patterns: &[String]) -> bool {
    fn matches(pattern: &str, value: &str) -> bool {
        let mut seen = vec![false; value.len() + 1];
        seen[0] = true;
        for token in pattern.bytes() {
            if token == b'*' {
                for i in 1..seen.len() {
                    seen[i] |= seen[i - 1];
                }
            } else {
                for (i, byte) in value.bytes().enumerate().rev() {
                    seen[i + 1] = seen[i] && (token == b'?' || token == byte);
                }
                seen[0] = false;
            }
        }
        seen[value.len()]
    }
    let path = path.to_string_lossy();
    patterns
        .iter()
        .map(String::as_str)
        .chain(["__pycache__", "*.pyc", "*.pyo"])
        .any(|pattern| {
            matches(pattern, &path) || path.split('/').any(|part| matches(pattern, part))
        })
}

fn module_file_args(
    repo: &Path,
    module_dir: &Path,
    value: &Value,
    used: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    match value {
        Value::String(raw) if raw.starts_with("${module_dir}/") => {
            let path = module_dir.join(relative(raw.trim_start_matches("${module_dir}/"))?);
            consume_file(repo, &path, used)?;
        }
        Value::Object(map) => {
            for (key, value) in map {
                if !matches!(
                    key.as_str(),
                    "source_root"
                        | "source_tree"
                        | "shelf_source"
                        | "theme_source_dir"
                        | "template_payload"
                ) {
                    module_file_args(repo, module_dir, value, used)?;
                }
            }
        }
        Value::Array(items) => {
            for value in items {
                module_file_args(repo, module_dir, value, used)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn fragment_files(repo: &Path, dir: &Path, used: &mut BTreeSet<PathBuf>) -> Result<()> {
    if !consume_path(repo, dir, used)?.is_dir() {
        return Err(format!("repo-source-not-directory {}", dir.display()));
    }
    for entry in entries(dir)? {
        let path = entry.path();
        if !repo_path(repo, &path, true)?.is_dir() {
            consume_file(repo, &path, used)?;
        }
    }
    Ok(())
}

impl Assets {
    fn finish(self, repo: &Path, profile_dirs: &[PathBuf]) -> Result<()> {
        for parent in profile_dirs
            .iter()
            .map(|p| p.join("modules"))
            .chain([repo.join("shared/modules")])
        {
            if !present(&parent)? {
                continue;
            }
            source_dir(repo, &parent, true)?;
            for entry in entries(&parent)? {
                let dir = entry.path();
                if !repo_path(repo, &dir, true)?.is_dir() || self.modules.contains_key(&dir) {
                    continue;
                }
                let manifest =
                    repo_path(repo, &dir.join("manifest.json"), true).and_then(|p| read_json(&p));
                if !manifest.is_ok_and(|m| m["metadata_only"] == true) {
                    return Err(format!(
                        "orphan-module {}",
                        dir.strip_prefix(repo).unwrap_or(&dir).display()
                    ));
                }
            }
        }
        for (dir, module) in self.modules {
            for (source, selectors) in &module.fragments {
                for entry in entries(source)? {
                    let path = entry.path();
                    if repo_path(repo, &path, true)?.is_dir()
                        && !selectors.contains(&entry.file_name().to_string_lossy().into_owned())
                    {
                        return Err(format!(
                            "unreached-compile-fragments-selector {}",
                            path.strip_prefix(repo).unwrap_or(&path).display()
                        ));
                    }
                }
            }
            let Some(root) = module.files_root else {
                continue;
            };
            let actual_root = source_dir(repo, &root, false)?;
            let mut seeds = module.seeds;
            for rel in files(&root)? {
                let path = root.join(&rel);
                repo_path(repo, &path, false)?;
                let consumed = self.consumed.contains(&path)
                    || self.consumed.contains(&actual_root.join(&rel));
                match (consumed, seeds.remove(&path)) {
                    (true, true) => {
                        return Err(format!(
                            "birth-only-seed-overlaps-step-source module={} file={}",
                            dir.strip_prefix(repo).unwrap_or(&dir).display(),
                            rel.display()
                        ))
                    }
                    (false, false) => {
                        return Err(format!(
                            "unaccounted-files-root-entry module={} file={}",
                            dir.strip_prefix(repo).unwrap_or(&dir).display(),
                            rel.display()
                        ))
                    }
                    _ => {}
                }
            }
            if let Some(path) = seeds.first() {
                return Err(format!(
                    "birth-only-seed-not-in-files-root-inventory {}",
                    path.display()
                ));
            }
        }
        Ok(())
    }
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn module_list(root: &Path, profile: &Value) -> Result<Vec<(String, bool)>> {
    let mut modules = Vec::new();
    if let Some(base) = profile.get("extends").and_then(Value::as_str) {
        let base_profile = read_json(&root.join("profiles").join(base).join("index.json"))?;
        if !base_profile["extends"].is_null() {
            return Err("profile-extends-chain-refused".into());
        }
        if base_profile.get("excludes").is_some() {
            return Err("profile-extends-exclude-without-extends".into());
        }
        let base_modules = strings(&base_profile["modules"]);
        let overlay_modules = strings(&profile["modules"]);
        let excludes: BTreeSet<_> = strings(&profile["excludes"]).into_iter().collect();
        for excluded in &excludes {
            if overlay_modules.contains(excluded) || !base_modules.contains(excluded) {
                return Err(format!("profile-extends-exclude-invalid module={excluded}"));
            }
        }
        for module in &base_modules {
            if overlay_modules.contains(module) {
                return Err(format!("profile-extends-duplicate-module module={module}"));
            }
        }
        for m in base_modules {
            if !excludes.contains(&m) {
                modules.push((m, true));
            }
        }
    } else if profile.get("excludes").is_some() {
        return Err("profile-extends-exclude-without-extends".into());
    }
    modules.extend(strings(&profile["modules"]).into_iter().map(|m| (m, false)));
    Ok(modules)
}

fn apply_profile_input(
    repo: &Path,
    consumed: &mut BTreeSet<PathBuf>,
    manifest: &mut Value,
    module_dir: &Path,
    profile: &str,
    base: Option<&str>,
) -> Result<()> {
    let Some(selector) = manifest
        .get("profile_input")
        .filter(|v| !v.is_null())
        .cloned()
    else {
        return Ok(());
    };
    let fragment = selector["fragment"]
        .as_str()
        .ok_or("profile-input-fragment-invalid")?;
    let files_root = manifest["files_root"]
        .as_str()
        .ok_or("profile-input-files-root-missing")?;
    let root =
        source_path(module_dir, files_root)?.ok_or("profile-input-files-root-not-repo-relative")?;
    let mut choices = vec![profile];
    if let Some(b) = base {
        choices.push(b);
    }
    relative(fragment)?;
    if let Some(fallback) = selector["fallback"].as_str() {
        // The fallback is a declared input even when every public profile
        // currently finds a more specific fragment first.
        consume_file(
            repo,
            &root.join(relative(fallback)?).join(fragment),
            consumed,
        )?;
        choices.push(fallback);
    }
    let mut file = None;
    for id in choices {
        let choice = root.join(relative(id)?).join(fragment);
        if present(&choice)? {
            consume_file(repo, &choice, consumed)?;
            file = Some(choice);
            break;
        }
    }
    let file = file.ok_or_else(|| format!("profile-input-fragment-missing profile={profile}"))?;
    let selected = read_json(&file)?;
    let step = manifest["ladder"]
        .as_array_mut()
        .and_then(|steps| {
            steps
                .iter_mut()
                .find(|s| s["tool"] == "service-runtime" && s["permutation"] == "converge")
        })
        .ok_or("profile-input-service-runtime-step-missing")?;
    let args = step["args"]
        .as_object_mut()
        .ok_or("profile-input-service-runtime-args-invalid")?;
    for key in ["url", "managed_files"] {
        if let Some(v) = selected.get(key) {
            args.insert(key.to_owned(), v.clone());
        }
    }
    Ok(())
}

struct Pool<'a> {
    repo: &'a Path,
    profile_id: &'a str,
    fragment_pools: &'a [String],
    assets: &'a mut ModuleAssets,
    consumed: &'a mut BTreeSet<PathBuf>,
    registry: &'a Value,
    module: &'a str,
    module_dir: &'a Path,
    constants: &'a Map<String, Value>,
    paths: Vec<Value>,
    operations: Vec<Value>,
}

impl Pool<'_> {
    fn account_sources(&mut self, tool: &str, permutation: &str, args: &Value) -> Result<()> {
        let repo = self.repo;
        let content = matches!(
            (tool, permutation),
            (
                "files",
                "converge"
                    | "directory-sync"
                    | "managed-files"
                    | "compile-fragments"
                    | "source-shelf-sweep"
                    | "validated-sudoers-converge"
            ) | ("systemd", "model-slots")
                | ("grub", "apply-theme")
        );
        let arg_path = |key: &str| -> Result<Option<PathBuf>> {
            args[key]
                .as_str()
                .map(|raw| source_path(self.module_dir, raw))
                .transpose()
                .map(Option::flatten)
        };
        let source_root = arg_path("source_root")?;
        for dir in [
            &source_root,
            &arg_path("source_tree")?,
            &arg_path("theme_source_dir")?,
        ]
        .into_iter()
        .flatten()
        {
            source_dir(repo, dir, content)?;
        }
        let used = &mut *self.consumed;
        module_file_args(repo, self.module_dir, args, used)?;
        if let Some(file) = arg_path("template_payload")? {
            consume_file(repo, &file, used)?;
        }
        for key in ["source_tree", "theme_source_dir"] {
            if let Some(dir) = arg_path(key)? {
                consume_tree(repo, &dir, used)?;
            }
        }
        if let Some(raw) = args["shelf_source"].as_str() {
            let base = if raw.starts_with("${module_dir}/") || args["source_root"].is_null() {
                Some(self.module_dir)
            } else {
                source_root.as_deref()
            };
            if let Some(path) = base
                .map(|base| source_path(base, raw))
                .transpose()?
                .flatten()
            {
                let excludes = strings(&args["launcher_exclude"]);
                consume_tree_with(repo, &path, used, |relative| {
                    shelf_excluded(relative, &excludes)
                })?;
            }
        }
        if let Some(root) = &source_root {
            for file in strings(&args["files"]) {
                consume_file(repo, &root.join(relative(&file)?), used)?;
            }
        }
        match (tool, permutation) {
            ("files", "directory-sync") if args.get("files").is_none() => {
                if let Some(root) = &source_root {
                    consume_tree(repo, root, used)?;
                }
            }
            ("files", "managed-files") if args.get("files").is_none() => {
                if let Some(raw) = args.get("source_root").and_then(Value::as_str) {
                    let root = self.module_dir.join(relative(raw)?);
                    if !self.assets.seeds.is_empty() {
                        if let Some(files_root) = &self.assets.files_root {
                            let canon = |path: &Path| path.canonicalize().map_err(|error| error.to_string());
                            let selected = canon(&root)?;
                            let files_root = canon(files_root)?;
                            if selected.starts_with(&files_root) || files_root.starts_with(&selected) {
                                return Err("managed-files-source-root-overlaps-birth-only-root".into());
                            }
                        }
                    }
                    consume_tree(repo, &root, used)?;
                } else {
                    if !self.assets.seeds.is_empty() {
                        return Err("implicit-managed-files-with-birth-only-seeds".into());
                    }
                    if let Some(root) = &self.assets.files_root {
                        consume_tree(repo, root, used)?;
                    }
                }
            }
            ("files", "compile-fragments") => {
                if let Some(root) = &source_root {
                    let reached = self.assets.fragments.entry(root.clone()).or_default();
                    for pool in self
                        .fragment_pools
                        .iter()
                        .map(String::as_str)
                        .chain(["all"])
                    {
                        reached.insert(pool.to_owned());
                        let dir = root.join(relative(pool)?);
                        if present(&dir)? {
                            fragment_files(repo, &dir, used)?;
                        }
                    }
                    reached.insert("platform".into());
                    let platform = root.join("platform");
                    if present(&platform)? {
                        consume_path(repo, &platform, used)?;
                        for os in entries(&platform)? {
                            fragment_files(repo, &os.path(), used)?;
                        }
                    }
                }
            }
            ("files", "validated-sudoers-converge") => {
                if let Some(root) = &source_root {
                    for pool in ["all", self.profile_id] {
                        let dir = root.join(pool);
                        if present(&dir)? {
                            fragment_files(repo, &dir, used)?;
                        }
                    }
                }
            }
            ("hermes-appearance", "offer") => {
                // This is the fixed asset read by the offer, not a manifest arg.
                consume_file(
                    repo,
                    &self.module_dir.join("files_root/skins/homeserver-llc.yaml"),
                    used,
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn step(&mut self, step: &Value, parent: Option<&str>) -> Result<()> {
        let name = if parent.is_some() {
            step["name"].as_str().unwrap_or("")
        } else {
            step["step_id"].as_str().unwrap_or("")
        };
        let id = parent
            .map(|p| format!("{p}/{name}"))
            .unwrap_or_else(|| name.to_string());
        self.step_inner(step, parent.is_some(), &id)
            .map_err(|e| format!("module={} step={id}: {e}", self.module))?;
        for child in array(&step["steps"]) {
            self.step(child, Some(&id))?;
        }
        Ok(())
    }

    fn step_inner(&mut self, step: &Value, child: bool, id: &str) -> Result<()> {
        let tool = step["tool"].as_str().unwrap_or("");
        let entry = array(&self.registry["entries"])
            .iter()
            .find(|e| e["name"] == tool)
            .ok_or_else(|| format!("undeclared-tool {tool}"))?;
        let permutation = step["permutation"].as_str().unwrap_or_else(|| {
            if child {
                entry["permutations"][0]["name"].as_str().unwrap_or("")
            } else {
                "execute"
            }
        });
        let perm = array(&entry["permutations"])
            .iter()
            .find(|p| p["name"] == permutation)
            .ok_or_else(|| format!("undeclared-permutation {tool}.{permutation}"))?;
        let args = resolve(&step["args"], self.constants)?;
        self.account_sources(tool, permutation, &args)?;
        let label = format!("{tool}.{permutation}");
        for rule in array(&perm["touches"]["paths"]) {
            let mut paths = Vec::new();
            if let Some(arg) = rule["arg"].as_str() {
                for p in strings(&args[arg]) {
                    if rule["tree"] == true {
                        paths.push(format!("{}/**", p.trim_end_matches('/')));
                    }
                    if rule["parent"] == true {
                        if let Some(parent) = Path::new(&p).parent().filter(|parent| {
                            !parent.as_os_str().is_empty() && *parent != Path::new("/")
                        }) {
                            let parent = parent.display().to_string();
                            if parent.contains('*') {
                                return Err(format!("touch-parent-path-must-be-exact {parent}"));
                            }
                            paths.push(parent);
                        }
                    }
                    paths.push(p);
                }
            } else if let Some(join) = rule.get("join") {
                let root = join["root_fixed"]
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| {
                        join["root"]
                            .as_str()
                            .and_then(|k| args[k].as_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| "/".into());
                let leaves = if let Some(k) = join["list"].as_str().or_else(|| join["arg"].as_str())
                {
                    strings(&args[k])
                } else {
                    strings(&join["fixed"])
                };
                for leaf in leaves {
                    paths.push(format!(
                        "{}/{}",
                        root.trim_end_matches('/'),
                        leaf.trim_start_matches('/')
                    ));
                }
            } else if let (Some(list), Some(field)) =
                (rule["list"].as_str(), rule["field"].as_str())
            {
                for item in array(&args[list]) {
                    paths.extend(strings(&item[field]));
                }
            } else if let Some(tree) = rule.get("source_tree") {
                if args.get("files").is_none() {
                    if let Some(source) = tree["source"].as_str().and_then(|k| args[k].as_str()) {
                        let Some(source_path) = source_path(self.module_dir, source)? else {
                            continue; // Host-only input; no checkout paths to declare.
                        };
                        let target = tree["root"]
                            .as_str()
                            .and_then(|k| args[k].as_str())
                            .unwrap_or("/");
                        for file in files(&source_path)? {
                            paths.push(format!(
                                "{}/{}",
                                target.trim_end_matches('/'),
                                file.display()
                            ));
                        }
                    }
                }
            } else if rule["files_root"] == true {
                if args.get("files").is_none() {
                    let explicit_root = args.get("source_root").and_then(Value::as_str)
                        .map(relative).transpose()?.map(|path| self.module_dir.join(path));
                    if let Some(root) = explicit_root.as_ref().or(self.assets.files_root.as_ref()) {
                        for file in files(root)? {
                            paths.push(format!("/{}", file.display()));
                        }
                    }
                }
            } else if let Some(fixed) = rule["fixed"].as_str() {
                if rule["when"]
                    .as_str()
                    .map(|k| !args[k].is_null())
                    .unwrap_or(true)
                {
                    paths.push(fixed.to_owned());
                }
            }
            for path in paths {
                let path = normalize(&path)?;
                self.paths
                    .push(json!({"path": path, "module": self.module, "step": id, "tool": label}));
            }
        }
        for rule in array(&perm["touches"]["operations"]) {
            let kind = rule["kind"].as_str().unwrap_or("");
            let values = if kind == "package-upgrade" {
                vec!["*".to_owned()]
            } else if let Some(arg) = rule["arg"].as_str() {
                strings(&args[arg])
            } else {
                strings(&rule["fixed"])
            };
            for value in values {
                self.operations
                    .push(json!({"kind": kind, "match": value, "module": self.module, "step": id}));
            }
        }
        Ok(())
    }
}

fn sort_rows(rows: &mut Vec<Value>, keys: &[&str]) {
    rows.sort_by(|a, b| {
        for key in keys {
            let order = a[*key].as_str().cmp(&b[*key].as_str());
            if !order.is_eq() {
                return order;
            }
        }
        a.to_string().cmp(&b.to_string())
    });
    rows.dedup();
}

fn build(
    root: &Path,
    profile_id: &str,
    registry: &Value,
    clobbered: &Value,
    assets: &mut Assets,
) -> Result<String> {
    if !valid_profile_id(profile_id) {
        return Err("touch-profile-id-invalid".into());
    }
    let profile = read_json(&root.join("profiles").join(profile_id).join("index.json"))?;
    let base = profile["extends"].as_str();
    let inherited = base
        .map(|id| read_json(&root.join("profiles").join(id).join("index.json")))
        .transpose()?;
    let profile_field = |key| {
        profile
            .get(key)
            .filter(|v| !v.is_null())
            .or_else(|| inherited.as_ref().and_then(|v| v.get(key)))
    };
    let mut fragment_pools = vec![profile_field("dotfile_pool")
        .and_then(Value::as_str)
        .unwrap_or(base.unwrap_or(profile_id))
        .to_owned()];
    if let Some(overlays) = profile_field("dotfile_overlay_pools") {
        fragment_pools.extend(strings(overlays));
    }
    let mut paths = Vec::new();
    let mut operations = Vec::new();
    for (module, from_base) in module_list(root, &profile)? {
        // The worn profile's local seat wins even for a base module.
        let local = root
            .join("profiles")
            .join(profile_id)
            .join("modules")
            .join(&module);
        let base_local =
            base.map(|id| root.join("profiles").join(id).join("modules").join(&module));
        let module_dir = if local.join("manifest.json").is_file() {
            local
        } else if from_base
            && base_local
                .as_ref()
                .is_some_and(|p| p.join("manifest.json").is_file())
        {
            base_local.unwrap()
        } else {
            root.join("shared/modules").join(&module)
        };
        let mut manifest = repo_path(root, &module_dir.join("manifest.json"), true)
            .and_then(|path| read_json(&path))
            .map_err(|e| format!("module={module} step=<load>: {e}"))?;
        if !assets.modules.contains_key(&module_dir) {
            let module_assets = ModuleAssets::load(root, &module_dir, &manifest)
                .map_err(|e| format!("module={module} step=<assets>: {e}"))?;
            assets.modules.insert(module_dir.clone(), module_assets);
        }
        apply_profile_input(
            root,
            &mut assets.consumed,
            &mut manifest,
            &module_dir,
            profile_id,
            base,
        )
        .map_err(|e| format!("module={module} step=<load>: {e}"))?;
        let mut constants = manifest["constants"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        if !manifest["login_shell"].is_null() {
            constants.insert("login_shell".into(), manifest["login_shell"].clone());
        }
        let mut pool = Pool {
            repo: root,
            profile_id,
            fragment_pools: &fragment_pools,
            assets: assets
                .modules
                .get_mut(&module_dir)
                .expect("loaded module assets"),
            consumed: &mut assets.consumed,
            registry,
            module: &module,
            module_dir: &module_dir,
            constants: &constants,
            paths: Vec::new(),
            operations: Vec::new(),
        };
        for step in array(&manifest["ladder"]) {
            pool.step(step, None)?;
        }
        paths.extend(pool.paths);
        operations.extend(pool.operations);
    }
    let mut interactable = Vec::new();
    let mut hotfix = Vec::new();
    for row in paths {
        let path = Path::new(row["path"].as_str().unwrap_or(""));
        if file_target_plane::is_config(path) {
            interactable.push(row);
        } else {
            if REQUIRED_CONFIG_ROOTS.iter().any(|root| path.starts_with(root)) {
                return Err(format!("config-plane-target-classified-software {}", path.display()));
            }
            hotfix.push(row);
        }
    }
    let mut own = Vec::new();
    for row in clobbered.as_array().ok_or("clobbered-not-array")? {
        let path = normalize(row["path"].as_str().ok_or("clobbered-path-missing")?)?;
        own.push(json!({"path":path,"module":null,"step":null,"tool":null,"note":row["note"]}));
    }
    sort_rows(&mut interactable, &["path", "module", "step"]);
    sort_rows(&mut hotfix, &["path", "module", "step"]);
    sort_rows(&mut own, &["path", "module", "step"]);
    sort_rows(&mut operations, &["kind", "match", "module", "step"]);
    let value = json!({"schema":TOUCH_SCHEMA, "profile":profile_id, "interactable":interactable, "hotfix":hotfix, "clobbered":own, "operations":operations});
    read_pool(&value, profile_id, |_, _, _, _| {})?;
    let mut raw = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
    raw.push('\n');
    Ok(raw)
}

fn entries(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    let read = || fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>();
    let mut entries = read().map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}

fn watch_tree(dir: &Path) -> Result<()> {
    // Directories also matter when profiles, manifests or payload files are added.
    println!("cargo:rerun-if-changed={}", dir.display());
    for entry in entries(dir)? {
        let path = entry.path();
        if entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .is_dir()
        {
            watch_tree(&path)?;
        } else {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    Ok(())
}

pub fn generate(registry: &Value) -> Vec<(String, String)> {
    cook(registry).unwrap_or_else(|e| panic!("resolved touch pools: {e}"))
}

fn cook(registry: &Value) -> Result<Vec<(String, String)>> {
    println!("cargo:rerun-if-changed=src/atoms/file-target-plane.rs");
    // Pin the required policy independently of the shared classifier, even
    // when a profile has no declaration beneath one of these roots.
    for root in REQUIRED_CONFIG_ROOTS {
        let root = Path::new(root);
        if !file_target_plane::is_config(root)
            || !file_target_plane::is_config(&root.join("example.conf"))
        {
            return Err(format!("config-plane-root-classified-software {}", root.display()));
        }
    }
    let profiles = Path::new("profiles");
    watch_tree(profiles)?;
    watch_tree(Path::new("shared/modules"))?;
    let schema_path = Path::new("schema/harmonia.touch.v1.json");
    println!("cargo:rerun-if-changed={}", schema_path.display());
    let schema = read_json(schema_path)?;

    let root = fs::canonicalize(".").map_err(|e| format!("repository-root: {e}"))?;
    let mut resolved = Vec::new();
    let mut assets = Assets::default();
    let mut profile_dirs = Vec::new();
    for dir in entries(&root.join(profiles))? {
        if dir.path().is_dir() {
            profile_dirs.push(dir.path());
        }
        if !dir.path().join("index.json").is_file() {
            continue;
        }
        let profile = dir
            .file_name()
            .into_string()
            .map_err(|_| "profile-name-not-utf8")?;
        let raw = build(&root, &profile, registry, &schema["clobbered"], &mut assets)
            .map_err(|e| format!("profile={profile} {e}"))?;
        resolved.push((profile, raw));
    }
    assets.finish(&root, &profile_dirs)?;
    Ok(resolved)
}
