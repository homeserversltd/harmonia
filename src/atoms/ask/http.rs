//! Bounded HTTPS GET transport for artifact and stamp observations.

use super::{capture_command, CaptureBound, CaptureError};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const WATCHDOG_GRACE_SECONDS: u64 = 5;
const DIAGNOSTIC_LIMIT: usize = 16 * 1024;

#[derive(Clone, Copy)]
pub(super) struct Route<'a> {
    pub resolve: &'a str,
    pub no_proxy: &'a str,
    pub ca_cert: Option<&'a Path>,
}

#[derive(Clone, Copy)]
enum Destination<'a> {
    File { path: &'a str, max_bytes: u64 },
    Memory { max_bytes: usize },
}

#[derive(Clone, Copy)]
pub(super) struct Request<'a> {
    url: &'a str,
    destination: Destination<'a>,
    connect_seconds: u64,
    seconds: u64,
    pub route: Option<Route<'a>>,
}

impl<'a> Request<'a> {
    pub(super) fn download(url: &'a str, path: &'a str, max_bytes: u64, seconds: u64) -> Self {
        Self {
            url,
            destination: Destination::File { path, max_bytes },
            connect_seconds: 15,
            seconds,
            route: None,
        }
    }

    pub(super) fn read(url: &'a str, max_bytes: usize) -> Self {
        Self {
            url,
            destination: Destination::Memory { max_bytes },
            connect_seconds: 5,
            seconds: 15,
            route: None,
        }
    }
}

pub(super) enum Error {
    InsecureUrl,
    InvalidToken,
    Capture(CaptureError),
}

pub(super) struct Response {
    pub ok: bool,
    pub code: i32,
    pub status: Option<u16>,
    pub stderr: String,
    pub body: Vec<u8>,
    pub body_truncated: bool,
}

pub(super) fn trusted_temp_root() -> io::Result<PathBuf> {
    [std::env::temp_dir(), PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
        .into_iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .find(|path| (path == Path::new("/tmp") || path == Path::new("/var/tmp")) && path.is_dir())
        .ok_or_else(|| io::Error::other("no trusted temporary root"))
}

pub(super) fn get(request: Request<'_>, token: Option<&str>) -> Result<Response, Error> {
    if !request.url.starts_with("https://") {
        return Err(Error::InsecureUrl);
    }
    if token.is_some_and(|token| token.bytes().any(|byte| byte.is_ascii_control())) {
        return Err(Error::InvalidToken);
    }
    let mut command = Command::new("/usr/bin/curl");
    command.env("TMPDIR", trusted_temp_root().map_err(|error| Error::Capture(CaptureError::Spawn(error)))?);
    command.args([
        "-q", "--silent", "--show-error", "--location", "--globoff",
        "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
        "--connect-timeout", &request.connect_seconds.to_string(),
        "--max-time", &request.seconds.to_string(),
    ]);
    // Keep the status out of the body stream. File downloads use stdout solely
    // for status, retaining the existing stderr diagnostic prefix.
    let (stdout_bound, stderr_bound) = match request.destination {
        Destination::File { path, max_bytes } => {
            command.args([
                "--fail", "--max-filesize", &max_bytes.to_string(), "--output", path,
                "--write-out", "%{http_code}",
            ]);
            (CaptureBound::Strict(3), CaptureBound::Prefix(DIAGNOSTIC_LIMIT))
        }
        Destination::Memory { max_bytes } => {
            command.args(["--max-filesize", &max_bytes.to_string(), "--write-out", "%{stderr}\n%{http_code}\n"]);
            (CaptureBound::Prefix(max_bytes), CaptureBound::Tail(5))
        }
    };
    if let Some(route) = request.route {
        command.args(["--resolve", route.resolve, "--noproxy", route.no_proxy]);
        if let Some(path) = route.ca_cert {
            command.arg("--cacert").arg(path);
        }
    }
    let input = token.map(|token| {
        // curl treats Authorization as sensitive on cross-origin redirects unless
        // explicitly told to trust the redirect. The token is never an argv word.
        command.args(["--header", "@-"]);
        format!("Authorization: token {token}\n")
    });
    command.args(["--url", request.url]);
    let output = capture_command(
        &mut command,
        input.as_deref().map(str::as_bytes),
        Duration::from_secs(request.seconds + WATCHDOG_GRACE_SECONDS),
        stdout_bound,
        stderr_bound,
    );
    let exit = output.status.map_err(Error::Capture)?;
    let (status, stderr, body) = match request.destination {
        Destination::File { .. } => {
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            let stderr = match token.filter(|token| !token.is_empty()) {
                Some(token) => diagnostic.replace(token, "[redacted]").trim().to_owned(),
                None => diagnostic.trim().to_owned(),
            };
            (http_status(&output.stdout), stderr, Vec::new())
        }
        Destination::Memory { .. } => {
            let status = match output.stderr.as_slice() {
                [b'\n', a, b, c, b'\n'] => http_status(&[*a, *b, *c]),
                _ => None,
            };
            (status, String::new(), output.stdout)
        }
    };
    Ok(Response {
        ok: exit.success(),
        code: exit.code().unwrap_or(-1),
        status,
        stderr,
        body,
        body_truncated: output.stdout_truncated,
    })
}

fn http_status(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}
