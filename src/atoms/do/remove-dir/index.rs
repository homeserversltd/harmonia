//! Exact directory image capture/removal/restoration; symlink-safe and byte-preserving.
use crate::atoms::r#do::InvocationKey;
use crate::atoms::{Drift, Receipt};
use crate::atoms::comparison::ActionAuthorization;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

#[allow(dead_code)]
pub(crate) fn remove_tree(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_remove_tree(&authorization, path, crate::atoms::r#do::projectio::RemoveTree::Tree, false)
}

#[allow(dead_code)]
pub(crate) fn remove_empty(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_remove_tree(&authorization, path, crate::atoms::r#do::projectio::RemoveTree::Empty, false)
}

#[allow(dead_code)]
pub(crate) fn remove_scratch_tree(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_scratch_remove_tree(&authorization, path)
}

#[allow(dead_code)]
pub(crate) fn remove_scratch_dir(authorization: ActionAuthorization, invocation: InvocationKey, path: &Path) -> std::io::Result<()> {
    let _ = invocation;
    crate::atoms::r#do::projectio::act_scratch_remove_dir(&authorization, path)
}

static RESTORE_LINK_NONCE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn owner_remove_empty_at(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    witness: &crate::atoms::r#do::projectio::OwnerAcceptance,
    parent: &fs::File,
    name: &std::ffi::OsStr,
    path: &Path,
) -> Result<(), String> {
    let _ = (authorization, invocation);
    crate::atoms::r#do::projectio::act_at_unlink(witness, parent, name, true, Some(path))
        .map_err(|error| error.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Xattr {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Xattrs {
    pub supported: bool,
    pub values: Vec<Xattr>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    Directory,
    File,
    Symlink,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    pub relative: Vec<u8>,
    pub kind: Kind,
    pub bytes: Vec<u8>,
    pub link: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub xattrs: Xattrs,
    pub children: Vec<Node>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Image {
    pub root: Node,
}
fn cpath(p: &Path) -> Result<std::ffi::CString, String> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| "remove-dir-path-nul".into())
}
fn attrs(p: &Path) -> Result<Xattrs, String> {
    let c = cpath(p)?;
    let n = unsafe { libc::llistxattr(c.as_ptr(), std::ptr::null_mut(), 0) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOTSUP) || e.raw_os_error() == Some(libc::EOPNOTSUPP) {
            return Ok(Xattrs {
                supported: false,
                values: vec![],
            });
        }
        return Err(format!("remove-dir-llistxattr: {e}"));
    };
    if n == 0 {
        return Ok(Xattrs {
            supported: true,
            values: vec![],
        });
    };
    let mut b = vec![0u8; n as usize];
    let n = unsafe { libc::llistxattr(c.as_ptr(), b.as_mut_ptr() as *mut _, b.len()) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOTSUP) || e.raw_os_error() == Some(libc::EOPNOTSUPP) {
            return Ok(Xattrs {
                supported: false,
                values: vec![],
            });
        }
        return Err(format!("remove-dir-llistxattr: {e}"));
    };
    let mut out = Vec::new();
    for name in b[..n as usize].split(|v| *v == 0).filter(|v| !v.is_empty()) {
        let nc = std::ffi::CString::new(name).map_err(|_| "remove-dir-xattr-name-nul")?;
        let z = unsafe { libc::lgetxattr(c.as_ptr(), nc.as_ptr(), std::ptr::null_mut(), 0) };
        if z < 0 {
            return Err(format!(
                "remove-dir-lgetxattr: {}",
                std::io::Error::last_os_error()
            ));
        };
        let mut v = vec![0u8; z as usize];
        if z > 0
            && unsafe {
                libc::lgetxattr(c.as_ptr(), nc.as_ptr(), v.as_mut_ptr() as *mut _, v.len())
            } < 0
        {
            return Err(format!(
                "remove-dir-lgetxattr: {}",
                std::io::Error::last_os_error()
            ));
        };
        out.push(Xattr {
            name: name.to_vec(),
            value: v,
        })
    }
    Ok(Xattrs {
        supported: true,
        values: out,
    })
}
fn node(root: &Path, rel: Vec<u8>) -> Result<Node, String> {
    let p = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(std::ffi::OsString::from(std::ffi::OsString::from_vec(
            rel.clone(),
        )))
    };
    let m =
        fs::symlink_metadata(&p).map_err(|e| format!("remove-dir-stat {}: {e}", p.display()))?;
    let mode = m.mode() & 0o7777;
    let x = attrs(&p)?;
    if m.file_type().is_symlink() {
        return Ok(Node {
            relative: rel,
            kind: Kind::Symlink,
            bytes: vec![],
            link: fs::read_link(&p)
                .map_err(|e| e.to_string())?
                .into_os_string()
                .into_encoded_bytes(),
            mode,
            uid: m.uid(),
            gid: m.gid(),
            xattrs: x,
            children: vec![],
        });
    }
    if m.is_dir() {
        let mut ch = Vec::new();
        for e in fs::read_dir(&p).map_err(|e| e.to_string())? {
            let e = e.map_err(|e| e.to_string())?;
            use std::os::unix::ffi::OsStrExt;
            let mut child = rel.clone();
            if !child.is_empty() {
                child.push(b'/');
            }
            child.extend_from_slice(e.file_name().as_bytes());
            ch.push(node(root, child)?)
        }
        ch.sort_by(|a, b| a.relative.cmp(&b.relative));
        Ok(Node {
            relative: rel,
            kind: Kind::Directory,
            bytes: vec![],
            link: vec![],
            mode,
            uid: m.uid(),
            gid: m.gid(),
            xattrs: x,
            children: ch,
        })
    } else if m.is_file() {
        Ok(Node {
            relative: rel,
            kind: Kind::File,
            bytes: fs::read(&p).map_err(|e| e.to_string())?,
            link: vec![],
            mode,
            uid: m.uid(),
            gid: m.gid(),
            xattrs: x,
            children: vec![],
        })
    } else {
        Err("remove-dir-unsupported-node".into())
    }
}
pub(crate) fn capture(root: &Path) -> Result<Image, String> {
    Ok(Image {
        root: node(root, vec![])?,
    })
}
pub(crate) fn remove_authorized(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    root: &Path,
) -> Result<(), String> {
    remove(authorization, invocation, root)?;
    let _ = (authorization, invocation);
    Ok(())
}

fn remove(authorization: &ActionAuthorization, _invocation: InvocationKey, root: &Path) -> Result<(), String> {
    crate::atoms::r#do::projectio::act_remove_tree(authorization, root, crate::atoms::r#do::projectio::RemoveTree::Tree, false)
        .map_err(|e| e.to_string())
}
fn cleanup_link_stage(
    authorization: &ActionAuthorization,
    candidate: &Path,
    link: &Path,
) -> Result<(), String> {
    let metadata = match fs::symlink_metadata(candidate) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
        Ok(metadata) => metadata,
    };
    if !metadata.file_type().is_symlink()
        || fs::read_link(candidate).map_err(|e| e.to_string())? != link
    {
        return Err("remove-dir-link-stage-changed".into());
    }
    crate::atoms::r#do::projectio::act_remove(authorization, candidate, true)
        .map_err(|e| e.to_string())
}

fn restore_node(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    base: &Path,
    n: &Node,
) -> Result<(), String> {
    let p = if n.relative.is_empty() {
        base.to_path_buf()
    } else {
        base.join(std::ffi::OsString::from_vec(n.relative.clone()))
    };
    // Root kind changes are exchanged by restore() before this walk. For
    // descendants, remove only an entry that cannot be replaced by the act.
    let existing = match fs::symlink_metadata(&p) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("remove-dir-stat {}: {e}", p.display())),
    };
    let conflict = existing.as_ref().is_some_and(|m| match n.kind {
        Kind::Directory => !m.file_type().is_dir(),
        Kind::File => !m.file_type().is_file(),
        Kind::Symlink => m.file_type().is_dir(),
    });
    if conflict {
        if n.relative.is_empty() {
            return Err(format!("remove-dir-root-kind-conflict {}", p.display()));
        }
        remove(authorization, invocation, &p)?;
    }
    match n.kind {
        Kind::Directory => {
            crate::atoms::r#do::projectio::act_make_dir(authorization, &p)
                .map_err(|e| e.to_string())?;
            let mode = fs::symlink_metadata(&p)
                .map_err(|e| format!("remove-dir-stat {}: {e}", p.display()))?.mode() & 0o7777;
            if mode & 0o700 != 0o700 {
                crate::atoms::r#do::projectio::act_mode(authorization, &p, mode | 0o700)
                    .map_err(|e| e.to_string())?;
            }
            for c in &n.children {
                restore_node(authorization, invocation, base, c)?
            }
        }
        Kind::File => {
            if let Some(d) = p.parent() {
                crate::atoms::r#do::projectio::act_make_dir(authorization, d)
                    .map_err(|e| e.to_string())?
            };
            crate::atoms::r#do::projectio::act_put(
                authorization,
                &p,
                &n.bytes,
                Some(n.mode),
                Some(n.uid),
                Some(n.gid),
            )
            .map_err(|e| e.to_string())?;
        }
        Kind::Symlink => {
            if let Some(d) = p.parent() {
                crate::atoms::r#do::projectio::act_make_dir(authorization, d)
                    .map_err(|e| e.to_string())?
            };
            let link = std::path::PathBuf::from(std::ffi::OsString::from_vec(n.link.clone()));
            let parent = p.parent().unwrap_or_else(|| Path::new("."));
            let candidate = loop {
                let timestamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let nonce = RESTORE_LINK_NONCE.fetch_add(1, Ordering::Relaxed);
                let candidate = parent.join(format!(
                    ".remove-dir-restore-{}-{timestamp}-{nonce}",
                    std::process::id()
                ));
                match fs::symlink_metadata(&candidate) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Ok(_) => continue,
                    Err(e) => return Err(e.to_string()),
                }
                match crate::atoms::r#do::projectio::act_link_stage(
                    authorization,
                    &link,
                    &candidate,
                ) {
                    Ok(()) => break candidate,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => {
                        return match cleanup_link_stage(authorization, &candidate, &link) {
                            Ok(()) => Err(error.to_string()),
                            Err(cleanup) => Err(format!(
                                "{error}; remove-dir-link-stage-cleanup-failed: {cleanup}"
                            )),
                        };
                    }
                }
            };
            if let Err(error) = crate::atoms::r#do::projectio::act_link_promote(
                authorization,
                &link,
                &candidate,
                &p,
                crate::atoms::r#do::projectio::LinkPromotion::Rename,
                false,
            ) {
                return match cleanup_link_stage(authorization, &candidate, &link) {
                    Ok(()) => Err(error.to_string()),
                    Err(cleanup) => Err(format!(
                        "{error}; remove-dir-link-stage-cleanup-failed: {cleanup}"
                    )),
                };
            }
        }
    };
    Ok(())
}
fn restore_attrs(
    authorization: &ActionAuthorization,
    p: &Path,
    n: &Node,
) -> Result<(), String> {
    let current = attrs(p)?;
    if !n.xattrs.supported {
        return Ok(());
    }
    if n.xattrs.supported && !current.supported {
        return Err("remove-dir-xattr-unsupported".into());
    }
    for old in current.values {
        if !n.xattrs.values.iter().any(|x| x.name == old.name) {
            let name = std::ffi::OsString::from_vec(old.name);
            crate::atoms::r#do::projectio::act_xattr_remove(authorization, p, &name)
                .map_err(|e| e.to_string())?;
        }
    }
    for x in &n.xattrs.values {
        let name = std::ffi::OsString::from_vec(x.name.clone());
        crate::atoms::r#do::projectio::act_xattr_set(authorization, p, &name, &x.value)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn restore(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    base: &Path,
    image: &Image,
) -> Result<(), String> {
    // A different root kind cannot be unlinked first. Build the old root in
    // a private sibling and exchange it with the partial root atomically.
    let existing = match fs::symlink_metadata(base) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("remove-dir-stat {}: {e}", base.display())),
    };
    let root_conflict = existing.as_ref().is_some_and(|m| match image.root.kind {
        Kind::Directory => !m.file_type().is_dir(),
        Kind::File => !m.file_type().is_file(),
        Kind::Symlink => m.file_type().is_dir(),
    });
    if root_conflict {
        let parent = base.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let scratch = crate::atoms::r#do::projectio::act_scratch_temp_dir(
            authorization, parent, std::ffi::OsStr::new(".remove-dir-restore-"),
        ).map_err(|e| e.to_string())?;
        let staged = scratch.join("image");
        let result = restore(authorization, invocation, &staged, image).and_then(|()| {
            crate::atoms::r#do::projectio::act_exchange_back(authorization, &staged, base, false)
                .map_err(|e| e.to_string())
        });
        let cleanup = crate::atoms::r#do::projectio::act_scratch_remove_tree(authorization, &scratch)
            .map_err(|e| e.to_string());
        return match (result, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(format!("{error}; remove-dir-stage-cleanup-failed: {cleanup}")),
        };
    }
    restore_node(authorization, invocation, base, &image.root)?;
    fn prune(authorization: &ActionAuthorization, dir: &fs::File, path: &Path, n: Option<&Node>) -> Result<(), String> {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;
        let fd_path = format!("/proc/self/fd/{}", dir.as_raw_fd());
        for entry in fs::read_dir(&fd_path).map_err(|e| format!("remove-dir-read {}: {e}", path.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let child_path = path.join(&name);
            let mut relative = n.map_or_else(Vec::new, |node| node.relative.clone());
            if !relative.is_empty() { relative.push(b'/'); }
            relative.extend_from_slice(name.as_bytes());
            let child = n.and_then(|node| node.children.iter().find(|child| child.relative == relative));
            let kind = entry.file_type().map_err(|e| format!("remove-dir-stat {}: {e}", child_path.display()))?;
            if kind.is_dir() {
                if child.is_some_and(|child| child.kind != Kind::Directory) {
                    return Err(format!("remove-dir-node-changed {}", child_path.display()));
                }
                let c = std::ffi::CString::new(name.as_bytes()).map_err(|_| "remove-dir-path-nul")?;
                let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
                if fd < 0 { return Err(format!("remove-dir-open {}: {}", child_path.display(), std::io::Error::last_os_error())); }
                let opened = unsafe { fs::File::from_raw_fd(fd) };
                prune(authorization, &opened, &child_path, child)?;
                if child.is_none() {
                    crate::atoms::r#do::projectio::act_at_unlink(authorization, dir, &name, true, Some(&child_path))
                        .map_err(|e| e.to_string())?;
                }
            } else if child.is_none() {
                crate::atoms::r#do::projectio::act_at_unlink(authorization, dir, &name, false, Some(&child_path))
                    .map_err(|e| e.to_string())?;
            } else if child.is_some_and(|child| child.kind == Kind::Directory) {
                return Err(format!("remove-dir-directory-changed {}", child_path.display()));
            }
        }
        Ok(())
    }
    if image.root.kind == Kind::Directory {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = fs::OpenOptions::new().read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(base).map_err(|e| format!("remove-dir-open {}: {e}", base.display()))?;
        prune(authorization, &dir, base, Some(&image.root))?;
    }
    fn walk(authorization: &ActionAuthorization, base: &Path, n: &Node) -> Result<(), String> {
        for c in &n.children {
            walk(authorization, base, c)?
        }
        let p = if n.relative.is_empty() {
            base.to_path_buf()
        } else {
            base.join(std::ffi::OsString::from_vec(n.relative.clone()))
        };
        crate::atoms::r#do::projectio::act_owner(authorization, &p, n.uid, n.gid)
            .map_err(|e| e.to_string())?;
        restore_attrs(authorization, &p, n)?;
        if !matches!(n.kind, Kind::Symlink) {
            crate::atoms::r#do::projectio::act_mode(authorization, &p, n.mode)
                .map_err(|e| e.to_string())?
        }
        if matches!(n.kind, Kind::File | Kind::Directory) {
            crate::atoms::r#do::projectio::act_sync(authorization, &p)
                .map_err(|e| e.to_string())?
        }
        Ok(())
    }
    walk(authorization, base, &image.root)?;
    Ok(())
}

pub(crate) fn exact(a: &Image, b: &Image) -> bool {
    a == b
}

/// Replace a path with an exact image, including an absent destination.
///
/// The old image is captured before any mutation. If removal or restoration of
/// the replacement fails, a captured image is restored in place and extra
/// entries pruned. An originally absent destination is removed on failure.
/// Any rollback failure is appended without hiding the original failure.
pub(crate) fn replace_authorized(
    a: &ActionAuthorization,
    i: InvocationKey,
    root: &Path,
    replacement: &Image,
) -> Result<(), String> {
    let old = match fs::symlink_metadata(root) {
        Ok(_) => Some(capture(root)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("remove-dir-stat {}: {e}", root.display())),
    };
    let result = (|| {
        if old.is_some() {
            remove(a, i, root)?;
        }
        restore(a, i, root, replacement)
    })();
    if let Err(original) = result {
        let rollback = (|| {
            if let Some(image) = old.as_ref() {
                restore(a, i, root, image)?;
            } else {
                match fs::symlink_metadata(root) {
                    Ok(_) => remove(a, i, root)?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                    Err(e) => return Err(format!("remove-dir-stat {}: {e}", root.display())),
                }
            }
            Ok::<(), String>(())
        })();
        return match rollback {
            Ok(()) => Err(original),
            Err(rollback) => Err(format!("{original}; rollback failed: {rollback}")),
        };
    }
    let _ = (a, i);
    Ok(())
}

pub(crate) fn operate(
    a: &ActionAuthorization,
    i: InvocationKey,
    root: &Path,
    restore_image: Option<&Image>,
) -> Result<Image, String> {
    let observation = crate::atoms::ask::remove_dir::probe(root, "recursive-exact")?;
    if !observation.root.present {
        return Err("remove-dir-path-absent".into());
    }
    let image = capture(root)?;
    remove(a, i, root)?;
    if let Some(x) = restore_image {
        restore(a, i, root, x)?
    };
    let _ = (a, i);
    Ok(image)
}
