//! Read-only libc queries; no libc-owned pointers escape this module.

use std::ffi::{CStr, CString};
use std::io;
use std::mem::MaybeUninit;
use std::ptr;

// NSS entries vary in size. Retry ERANGE without unbounded allocation.
const NSS_INITIAL_BUFFER: usize = 16 * 1024;
const NSS_MAX_BUFFER: usize = 1024 * 1024;

pub(crate) struct Account {
    pub uid: u32,
    pub gid: u32,
    pub home: Option<CString>,
}

pub(crate) fn account(name: &CStr) -> Option<Account> {
    let mut buffer = vec![0u8; NSS_INITIAL_BUFFER];
    loop {
        let mut record = MaybeUninit::<libc::passwd>::uninit();
        let mut result = ptr::null_mut();
        // SAFETY: the name is NUL-terminated and all output storage is live and writable.
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < NSS_MAX_BUFFER {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: success with a non-null result initialized the record. Copy
        // the home string while its backing buffer is still live.
        let record = unsafe { record.assume_init() };
        let home = (!record.pw_dir.is_null())
            .then(|| unsafe { CStr::from_ptr(record.pw_dir) }.to_owned());
        return Some(Account {
            uid: record.pw_uid,
            gid: record.pw_gid,
            home,
        });
    }
}

pub(crate) fn group_by_name(name: &str) -> Result<Option<u32>, std::ffi::NulError> {
    let name = CString::new(name)?;
    let mut buffer = vec![0u8; NSS_INITIAL_BUFFER];
    loop {
        let mut record = MaybeUninit::<libc::group>::uninit();
        let mut result = ptr::null_mut();
        // SAFETY: the name is NUL-terminated and the caller-owned outputs are live and writable.
        let status = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < NSS_MAX_BUFFER {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || result.is_null() {
            return Ok(None);
        }
        // SAFETY: success with a non-null result means libc initialized the record.
        return Ok(Some(unsafe { record.assume_init() }.gr_gid));
    }
}

/// Resolve a UID to its owned, lossy NSS account name.
pub(crate) fn account_by_uid(uid: u32) -> Option<String> {
    let mut buffer = vec![0u8; NSS_INITIAL_BUFFER];
    loop {
        let mut record = MaybeUninit::<libc::passwd>::uninit();
        let mut result = ptr::null_mut();
        // SAFETY: all caller-owned outputs are live and writable for the call.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < NSS_MAX_BUFFER {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: success with a non-null result means libc initialized the record.
        let record = unsafe { record.assume_init() };
        if record.pw_name.is_null() {
            return None;
        }
        // SAFETY: libc supplies a NUL-terminated name in the still-live buffer.
        let name = unsafe { CStr::from_ptr(record.pw_name) };
        return Some(name.to_string_lossy().into_owned());
    }
}

pub(crate) fn effective_uid() -> u32 {
    // SAFETY: no pointer arguments or preconditions.
    unsafe { libc::geteuid() }
}

pub(crate) fn effective_gid() -> u32 {
    // SAFETY: no pointer arguments or preconditions.
    unsafe { libc::getegid() }
}

pub(crate) fn iso8601_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let timestamp = seconds.min(i64::MAX as u64) as libc::time_t;
    utc_timestamp(timestamp).unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

pub(crate) fn utc_timestamp(seconds: libc::time_t) -> Option<String> {
    let mut utc = MaybeUninit::<libc::tm>::uninit();
    // SAFETY: the timestamp and writable output are live; a non-null result
    // means libc initialized the caller-owned output.
    if unsafe { libc::gmtime_r(&seconds, utc.as_mut_ptr()) }.is_null() {
        return None;
    }
    let utc = unsafe { utc.assume_init() };
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        i64::from(utc.tm_year) + 1900,
        utc.tm_mon + 1,
        utc.tm_mday,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec
    ))
}

pub(crate) fn list_xattr(path: &CStr, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: the path is NUL-terminated, and libc may write at most buffer.len() bytes.
    let size =
        unsafe { libc::llistxattr(path.as_ptr(), xattr_buffer(buffer).cast(), buffer.len()) };
    xattr_result(size)
}

pub(crate) fn get_xattr(path: &CStr, name: &CStr, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: both strings are NUL-terminated, and libc may write at most buffer.len() bytes.
    let size = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            xattr_buffer(buffer).cast(),
            buffer.len(),
        )
    };
    xattr_result(size)
}

// An empty buffer requests only the required size, not the bytes.
fn xattr_buffer(buffer: &mut [u8]) -> *mut u8 {
    if buffer.is_empty() {
        ptr::null_mut()
    } else {
        buffer.as_mut_ptr()
    }
}

fn xattr_result(size: libc::ssize_t) -> io::Result<usize> {
    usize::try_from(size).map_err(|_| io::Error::last_os_error())
}
