use std::ffi::{CString, OsStr};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

fn open_xenia_seat_parent(path: &Path) -> Result<(File, CString), String> {
    if !path.is_absolute() || path == Path::new("/") {
        return Err("xenia-seat-path-invalid".into());
    }
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => components.push(name),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err("xenia-seat-path-invalid".into());
            }
        }
    }
    let name = components
        .pop()
        .ok_or_else(|| "xenia-seat-path-invalid".to_string())?;
    let mut directory =
        File::open("/").map_err(|error| format!("xenia-seat-root-open-failed: {error}"))?;
    for component in components {
        let component = CString::new(component.as_bytes())
            .map_err(|_| "xenia-seat-path-invalid".to_string())?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                component.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ENOENT) => Err("xenia-seat-parent-absent".into()),
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    Err("xenia-seat-path-symlink-or-not-directory".into())
                }
                _ => Err(format!("xenia-seat-parent-open-failed: {error}")),
            };
        }
        directory = unsafe { File::from_raw_fd(fd) };
    }
    let name = CString::new(name.as_bytes()).map_err(|_| "xenia-seat-path-invalid".to_string())?;
    Ok((directory, name))
}

pub(crate) fn open_xenia_seat_directory(path: &Path) -> Result<File, String> {
    let (parent, name) = open_xenia_seat_parent(path)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOENT) => Err("seat-absent".into()),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                Err("xenia-seat-path-symlink-or-not-directory".into())
            }
            _ => Err(format!("xenia-seat-open-failed: {error}")),
        };
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn open_xenia_seat_file(directory: &File, name: &OsStr) -> Result<Option<File>, String> {
    let name_c =
        CString::new(name.as_bytes()).map_err(|_| "xenia-seat-entry-name-invalid".to_string())?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) => Err(format!(
                "xenia-seat-entry-symlink-refused {}",
                name.to_string_lossy()
            )),
            _ => Err(format!(
                "xenia-seat-entry-open-failed {}: {error}",
                name.to_string_lossy()
            )),
        };
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(|error| {
        format!(
            "xenia-seat-entry-stat-failed {}: {error}",
            name.to_string_lossy()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "xenia-seat-entry-not-regular {}",
            name.to_string_lossy()
        ));
    }
    if metadata.nlink() != 1 {
        return Err(format!(
            "xenia-seat-entry-hardlink-refused {}",
            name.to_string_lossy()
        ));
    }
    Ok(Some(file))
}
