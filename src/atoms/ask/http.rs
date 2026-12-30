//! Bounded HTTPS GET transport for artifacts and read-only observations.

use super::{capture_command, CaptureBound, CaptureError};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

const WATCHDOG_GRACE_SECONDS: u64 = 5;
const REPORT_LIMIT: usize = 16 * 1024;
const ERROR_BODY_LIMIT: usize = 64 * 1024;
const SLEEP_BUDGET: Duration = Duration::from_secs(15);
const MAX_RETRIES: u8 = 2;
// Final-response headers, filelessly on a different pipe than the body.
// Put status last so a long header cannot displace it from the bounded tail.
const WRITE_OUT: &str = "%{stderr}\nretry-after:%header{retry-after}\nremaining:%header{x-ratelimit-remaining}\nreset:%header{x-ratelimit-reset}\nstatus:%{http_code}\n";

#[derive(Clone, Copy)]
pub(crate) struct Route<'a> { ca_cert: Option<&'a Path> }

impl<'a> Route<'a> {
    pub(crate) fn own_forge(ca_cert: &'a Path) -> Self {
        Self { ca_cert: std::fs::File::open(ca_cert).is_ok().then_some(ca_cert) }
    }
}

pub(crate) fn own_forge_ca_path() -> PathBuf {
    std::env::var_os("CADUCEUS_CERT_DIR").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/caduceus/certs")).join("ca.pem")
}

#[derive(Clone, Copy)]
enum Destination<'a> {
    File { path: &'a str, max_bytes: u64 },
    Memory { max_bytes: usize },
}

#[derive(Clone, Copy)]
pub(crate) struct Request<'a> {
    url: &'a str,
    destination: Destination<'a>,
    connect_seconds: u64,
    seconds: u64,
    pub route: Option<Route<'a>>,
    pub follow_redirects: bool,
}

impl<'a> Request<'a> {
    pub(super) fn download(url: &'a str, path: &'a str, max_bytes: u64, seconds: u64) -> Self {
        Self { url, destination: Destination::File { path, max_bytes }, connect_seconds: 15,
            seconds, route: None, follow_redirects: true }
    }

    pub(crate) fn read(url: &'a str, max_bytes: usize) -> Self {
        Self { url, destination: Destination::Memory { max_bytes }, connect_seconds: 5,
            seconds: 15, route: None, follow_redirects: true }
    }
}

pub(crate) enum Error {
    InsecureUrl,
    InvalidToken,
    Capture(CaptureError),
}

pub(crate) struct RateLimited { reset: Option<u64> }

impl RateLimited {
    pub(crate) fn signal(&self, url: &str) -> String {
        match self.reset {
            Some(reset) => format!("fetch-artifact-rate-limited url={url} reset={reset}"),
            None => format!("fetch-artifact-rate-limited url={url}"),
        }
    }
}

pub(crate) struct Response {
    // Process success, separate from HTTP success (e.g. a completed 404).
    pub ok: bool,
    pub code: i32,
    pub status: Option<u16>,
    pub stderr: String,
    pub body: Vec<u8>,
    pub body_truncated: bool,
    pub rate_limited: Option<RateLimited>,
    headers: Headers,
}

#[derive(Default)]
struct Headers {
    // None = absent; Some(None) = unparseable (do not guess a delay).
    retry_after: Option<Option<Duration>>,
    remaining: Option<u64>,
    reset: Option<u64>,
}

pub(super) fn trusted_temp_root() -> io::Result<PathBuf> {
    [std::env::temp_dir(), PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
        .into_iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .find(|path| (path == Path::new("/tmp") || path == Path::new("/var/tmp")) && path.is_dir())
        .ok_or_else(|| io::Error::other("no trusted temporary root"))
}

pub(crate) fn get(request: Request<'_>, token: Option<&str>) -> Result<Response, Error> {
    if !request.url.starts_with("https://") { return Err(Error::InsecureUrl); }
    if token.is_some_and(|token| token.bytes().any(|byte| byte.is_ascii_control())) {
        return Err(Error::InvalidToken);
    }
    let mut budget = SLEEP_BUDGET;
    for attempt in 0..=MAX_RETRIES {
        let result = get_once(request, token);
        if attempt == MAX_RETRIES { return result; }
        let base = 250u64 << attempt;
        let backoff = Duration::from_millis(base + RandomState::new().hash_one(attempt) % base);
        let delay = match &result {
            Ok(response) => response.retry_delay(backoff, budget),
            Err(Error::Capture(CaptureError::Timeout)) if backoff <= budget => Some(backoff),
            _ => None,
        };
        let Some(delay) = delay else { return result; };
        drop(result);
        std::thread::sleep(delay);
        budget -= delay;
    }
    unreachable!("last attempt returns")
}

impl Response {
    fn retry_delay(&self, backoff: Duration, budget: Duration) -> Option<Duration> {
        let retry_after = match self.headers.retry_after {
            Some(Some(delay)) if delay <= SLEEP_BUDGET => Some(delay),
            Some(_) => return None,
            None => None,
        };
        if self.headers.remaining == Some(0) || budget.is_zero() { return None; }
        match self.status.unwrap_or(0) {
            429 if retry_after.is_some() => (),
            500..=599 => (),
            // Transient DNS/connect/partial transfer/timeout/send/receive and
            // HTTP/2 failures, not TLS trust or local file errors.
            0 | 200..=299 if matches!(self.code, 5 | 6 | 7 | 16 | 18 | 28 | 52 | 55 | 56 | 92) => (),
            _ => return None,
        }
        let floor = retry_after.unwrap_or_default();
        (floor <= budget).then(|| floor.saturating_add(backoff).min(budget))
    }
}

fn get_once(request: Request<'_>, token: Option<&str>) -> Result<Response, Error> {
    let mut command = Command::new("/usr/bin/curl");
    command.env("TMPDIR", trusted_temp_root().map_err(|error| Error::Capture(CaptureError::Spawn(error)))?);
    command.args([
        "-q", "--silent", "--show-error", "--globoff", "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", &request.connect_seconds.to_string(), "--max-time", &request.seconds.to_string(),
        "--write-out", WRITE_OUT,
    ]);
    if request.follow_redirects && request.route.is_none() {
        command.args(["--location", "--max-redirs", "5"]);
    }
    let stdout_bound = match request.destination {
        Destination::File { path, max_bytes } => {
            command.args(["--max-filesize", &max_bytes.to_string(), "--output", path]);
            CaptureBound::Strict(0)
        }
        Destination::Memory { max_bytes } => {
            command.args(["--max-filesize", &max_bytes.to_string()]);
            CaptureBound::Prefix(max_bytes)
        }
    };
    if let Some(route) = request.route {
        command.args(["--resolve", "git.home.arpa:443:127.0.0.1", "--noproxy", "git.home.arpa"]);
        if let Some(path) = route.ca_cert { command.arg("--cacert").arg(path); }
    }
    let input = token.map(|token| {
        // curl does not forward Authorization cross-origin unless explicitly
        // trusted. The token is never an argv word.
        command.args(["--header", "@-"]);
        format!("Authorization: token {token}\n")
    });
    command.args(["--url", request.url]);
    let output = capture_command(&mut command, input.as_deref().map(str::as_bytes),
        Duration::from_secs(request.seconds + WATCHDOG_GRACE_SECONDS), stdout_bound, CaptureBound::Tail(REPORT_LIMIT));
    let (status, headers, diagnostic) = parse_report(&output.stderr);
    let mut body = output.stdout;
    if let Destination::File { path, .. } = request.destination {
        let success = output.status.as_ref().is_ok_and(|exit| exit.success())
            && status.is_some_and(|status| (200..300).contains(&status));
        if !success {
            if status.is_some_and(|status| status >= 300) {
                // Inspect only a bounded prefix; do not log an upstream body.
                if let Ok(file) = std::fs::File::open(path) {
                    let _ = file.take(ERROR_BODY_LIMIT as u64).read_to_end(&mut body);
                }
            }
            match std::fs::remove_file(path) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(Error::Capture(CaptureError::Output(error))),
            }
        }
    }
    let exit = output.status.map_err(Error::Capture)?;
    let limited = status == Some(429) || (status == Some(403) && (headers.remaining == Some(0)
        || body[..body.len().min(ERROR_BODY_LIMIT)].windows(b"rate limit".len())
            .any(|part| part.eq_ignore_ascii_case(b"rate limit"))));
    let diagnostic = String::from_utf8_lossy(diagnostic);
    let stderr = match token.filter(|token| !token.is_empty()) {
        Some(token) => diagnostic.replace(token, "[redacted]").trim().to_owned(),
        None => diagnostic.trim().to_owned(),
    };
    Ok(Response { ok: exit.success(), code: exit.code().unwrap_or(-1), status, stderr, body,
        body_truncated: output.stdout_truncated, rate_limited: limited.then_some(RateLimited { reset: headers.reset }), headers })
}

fn parse_report(bytes: &[u8]) -> (Option<u16>, Headers, &[u8]) {
    let mut fields = bytes.strip_suffix(b"\n").unwrap_or(bytes).rsplitn(5, |byte| *byte == b'\n');
    let status = fields.next().and_then(|line| line.strip_prefix(b"status:"))
        .filter(|digits| digits.len() == 3).and_then(unsigned).map(|code| code as u16);
    if status.is_none() { return (None, Headers::default(), bytes); }
    let reset = fields.next().and_then(|line| line.strip_prefix(b"reset:")).and_then(unsigned);
    let remaining = fields.next().and_then(|line| line.strip_prefix(b"remaining:")).and_then(unsigned);
    let retry_after = match fields.next().and_then(|line| line.strip_prefix(b"retry-after:")) {
        Some(b"") => None,
        Some(value) => Some(retry_after_delay(value)),
        None => Some(None), // truncated report: fail closed
    };
    (status, Headers { retry_after, remaining, reset }, fields.next().unwrap_or_default())
}

fn unsigned(bytes: &[u8]) -> Option<u64> {
    let value = std::str::from_utf8(bytes).ok()?.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
    value.parse().ok()
}

fn retry_after_delay(bytes: &[u8]) -> Option<Duration> {
    if let Some(seconds) = unsigned(bytes) { return Some(Duration::from_secs(seconds)); }
    // IMF-fixdate, for Retry-After only. X-RateLimit-Reset is diagnostic.
    let fields: Vec<_> = std::str::from_utf8(bytes).ok()?.split_ascii_whitespace().take(7).collect();
    let [weekday, day, month, year, time, "GMT"] = fields.as_slice() else { return None; };
    if !matches!(*weekday, "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat," | "Sun,")
        || day.len() != 2 || year.len() != 4 || time.len() != 8 { return None; }
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter().position(|name| name == month)? + 1;
    let date = format!("{year}-{month:02}-{day}T{time}Z");
    let (minutes, seconds, _) = super::rfc3339::order_key(&date)?;
    let (epoch, _, _) = super::rfc3339::order_key("1970-01-01T00:00:00Z")?;
    Some(Duration::from_secs(((minutes - epoch) * 60 + seconds).max(0) as u64)
        .saturating_sub(SystemTime::UNIX_EPOCH.elapsed().ok()?))
}
