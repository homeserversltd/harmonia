//! Read the owner's gateway's stop impact directly, without launching Hermes.
use serde::{de::IgnoredAny, Deserialize};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::mem::{offset_of, size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt, net::UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ASK_BOUND: Duration = Duration::from_secs(8);
const POINTER_BOUND: u64 = 4096;
// Hermes bounds the JSON body to 512 KiB, not counting the newline.
const RESPONSE_BOUND: usize = 512 * 1024;
const REQUEST: &[u8] = b"{\"verb\":\"active-work\",\"id\":1,\"protocol\":1}\n";

pub(super) enum Hold {
    Working(usize),
    Silent,
}

/// None means absent, idle, or explicitly too old to answer this verb.
pub(super) fn active_work_hold(home: &Path, owner_uid: u32) -> Option<Hold> {
    let deadline = Instant::now() + ASK_BOUND;
    let Ok(path) = socket_path(home) else {
        // An unreadable or malformed pointer is not evidence of absence.
        return Some(Hold::Silent);
    };
    if remaining(deadline).is_err() {
        return Some(Hold::Silent);
    }
    let mut socket = match connect(&path) {
        Ok(socket) => socket,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return None;
        }
        Err(_) => return Some(Hold::Silent),
    };
    if !is_owner_peer(&socket, owner_uid) {
        return Some(Hold::Silent);
    }
    ask(&mut socket, deadline).unwrap_or(Some(Hold::Silent))
}

fn socket_path(home: &Path) -> io::Result<PathBuf> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(home.join("gateway.sock.path"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(home.join("gateway.sock")),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    file.take(POINTER_BOUND).read_to_end(&mut bytes)?;
    if bytes.len() as u64 == POINTER_BOUND {
        return Err(ErrorKind::InvalidData.into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| ErrorKind::InvalidData)?;
    let path = Path::new(text.trim());
    if !path.is_absolute() {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(path.to_owned())
}

fn connect(path: &Path) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un is plain data; the path is NUL-terminated by zeroing.
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    if bytes.contains(&0) {
        return Err(ErrorKind::InvalidData.into());
    }
    if bytes.len() >= address.sun_path.len() {
        // A long home can have neither a default socket nor a fallback pointer.
        fs::symlink_metadata(path)?;
        return Err(ErrorKind::InvalidData.into());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len = (offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // A blocking connect can wait on a full listen queue. Linux AF_UNIX
    // nonblocking connect reports that queue as EAGAIN; it is not absence.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful socket() returned a fresh owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: address covers len initialized bytes and fd is live.
    if unsafe { libc::connect(fd.as_raw_fd(), (&address as *const libc::sockaddr_un).cast(), len) }
        == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(UnixStream::from(fd))
}

fn is_owner_peer(socket: &UnixStream, owner_uid: u32) -> bool {
    // The owner controls the pointer; do not send bytes as the engine to a
    // different account's socket. Linux reports credentials of the listener.
    let mut peer: libc::ucred = unsafe { zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    rc == 0 && len as usize == size_of::<libc::ucred>() && peer.uid == owner_uid
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

fn wait_ready(socket: &UnixStream, events: libc::c_short, deadline: Instant) -> io::Result<()> {
    let mut fd = libc::pollfd {
        fd: socket.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let left = remaining(deadline)?;
        let timeout = libc::timespec {
            tv_sec: left.as_secs() as libc::time_t,
            tv_nsec: left.subsec_nanos() as libc::c_long,
        };
        // SAFETY: both arguments point to initialized data for this call.
        match unsafe { libc::ppoll(&mut fd, 1, &timeout, std::ptr::null()) } {
            0 => return Err(ErrorKind::TimedOut.into()),
            n if n > 0 => return Ok(()),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

fn ask(socket: &mut UnixStream, deadline: Instant) -> io::Result<Option<Hold>> {
    let mut request = REQUEST;
    while !request.is_empty() {
        remaining(deadline)?;
        match socket.write(request) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(count) => request = &request[count..],
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                wait_ready(socket, libc::POLLOUT, deadline)?;
            }
            Err(error) => return Err(error),
        }
    }

    // Read one complete bounded line, under the same deadline even if the
    // peer sends fragments. Neither bytes nor parse errors leave this ask.
    let mut line = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        remaining(deadline)?;
        let read = match socket.read(&mut chunk) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(count) => &chunk[..count],
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                wait_ready(socket, libc::POLLIN, deadline)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let newline = read.iter().position(|&byte| byte == b'\n');
        let body = &read[..newline.unwrap_or(read.len())];
        if line.len() + body.len() > RESPONSE_BOUND {
            return Err(ErrorKind::InvalidData.into());
        }
        line.extend_from_slice(body);
        if newline.is_some() {
            remaining(deadline)?;
            return Ok(classify(&line));
        }
    }
}

#[derive(Deserialize)]
struct Reply<'a> {
    ok: bool,
    id: Option<u64>,
    protocol: Option<u64>,
    error: Option<&'a str>,
    result: Option<ActiveWork>,
}

#[derive(Deserialize)]
struct ActiveWork {
    pid: u32,
    active_agents: usize,
    // Count entries without deserializing any user fields.
    active_work: Vec<IgnoredAny>,
}

fn classify(line: &[u8]) -> Option<Hold> {
    let Ok(reply) = serde_json::from_slice::<Reply<'_>>(line) else {
        return Some(Hold::Silent);
    };
    if reply.id.is_some_and(|id| id != 1) || reply.protocol.is_some_and(|protocol| protocol != 1) {
        return Some(Hold::Silent);
    }
    if !reply.ok
        && matches!(
            reply.error,
            Some("unknown verb: 'active-work'" | "unknown verb: active-work")
        )
    {
        return None;
    }
    // The current gateway echoes the request id. An uncorrelated success
    // cannot clear the hold, even when it claims there is no work.
    if let (true, Some(1), Some(1), Some(work)) = (reply.ok, reply.id, reply.protocol, reply.result) {
        if work.pid != 0 {
            let units = work.active_work.len();
            if units != 0 {
                return Some(Hold::Working(units));
            }
            if work.active_agents != 0 {
                return Some(Hold::Working(work.active_agents));
            }
            return None;
        }
    }
    Some(Hold::Silent)
}