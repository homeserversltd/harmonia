use crate::CmdResult;
#[cfg(any(test, feature = "test-facade"))]
use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(any(test, feature = "test-facade"))]
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use sha2::{Digest, Sha256};

const NAME: &str = "command";
pub const DEFAULT_TIMEOUT_SECS: u64 = 900;
const DEFAULT_SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const TERMINATION_GRACE_SECS: u64 = 3;
const RECEIPT_OUTPUT_LIMIT: usize = 16 * 1024;
const PROPOSAL_OBSERVATION_LIMIT: usize = 1024;

pub(crate) struct BoundedOutput {
    pub(crate) text: String,
    pub(crate) discarded: bool,
}

pub(crate) fn read_bounded_output<R: Read>(mut reader: R, limit: usize) -> BoundedOutput {
    let mut bytes = Vec::with_capacity(limit.min(4096));
    let mut chunk = [0u8; 4096];
    let mut discarded = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                let retained = count.min(limit.saturating_sub(bytes.len()));
                bytes.extend_from_slice(&chunk[..retained]);
                if retained < count {
                    discarded = true;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    BoundedOutput {
        text: String::from_utf8_lossy(&bytes).into_owned(),
        discarded,
    }
}

pub(crate) fn format_bounded_output_for_receipt(output: BoundedOutput, limit: usize) -> String {
    let mut text = output.text;
    if output.discarded {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("[output truncated after first {limit} bytes]"));
    }
    text
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub action: String,
    pub target: String,
    pub args: Vec<String>,
}

impl Request {
    pub fn new(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            target: NAME.to_string(),
            args: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ok: bool,
    pub changed: bool,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct CaptureOptions<'a> {
    pub cwd: Option<&'a str>,
    pub env: BTreeMap<String, String>,
    pub redact: BTreeSet<String>,
    pub timeout_secs: u64,
    output_limit: Option<usize>,
    bearer: Option<Bearer>,
    drop_bearer_privileges: bool,
}

#[derive(Debug, Clone)]
struct Bearer {
    uid: u32,
    gid: u32,
    name: String,
    home: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CommandBearer {
    bearer: Option<Bearer>,
    drop_privileges: bool,
    actual: String,
    explicit: bool,
    failure: Option<String>,
}

impl CommandBearer {
    pub(crate) fn actual(&self) -> &str {
        &self.actual
    }

    pub(crate) fn is_explicit(&self) -> bool {
        self.explicit
    }
}

#[cfg(any(test, feature = "test-facade"))]
#[derive(Clone)]
enum TestBearerOverride {
    #[cfg(feature = "test-facade")]
    CurrentEffectiveUser,
    Fixed(Bearer),
}

#[cfg(any(test, feature = "test-facade"))]
struct TestBearerScope {
    id: u64,
    value: TestBearerOverride,
}

#[cfg(any(test, feature = "test-facade"))]
#[derive(Default)]
struct TestBearerRegistry {
    next_scope_id: u64,
    by_thread: HashMap<thread::ThreadId, Vec<TestBearerScope>>,
}

#[cfg(any(test, feature = "test-facade"))]
static TEST_BEARER: OnceLock<Mutex<TestBearerRegistry>> = OnceLock::new();

#[cfg(any(test, feature = "test-facade"))]
pub(crate) struct TestBearerGuard {
    thread_id: thread::ThreadId,
    scope_id: u64,
}

#[cfg(any(test, feature = "test-facade"))]
impl Drop for TestBearerGuard {
    fn drop(&mut self) {
        let mut registry = TEST_BEARER
            .get_or_init(|| Mutex::new(TestBearerRegistry::default()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let remove_thread = if let Some(scopes) = registry.by_thread.get_mut(&self.thread_id) {
            if let Some(index) = scopes.iter().position(|scope| scope.id == self.scope_id) {
                scopes.remove(index);
            }
            scopes.is_empty()
        } else {
            false
        };
        if remove_thread {
            registry.by_thread.remove(&self.thread_id);
        }
    }
}

#[cfg(any(test, feature = "test-facade"))]
fn install_test_bearer_override(value: TestBearerOverride) -> TestBearerGuard {
    let thread_id = thread::current().id();
    let mut registry = TEST_BEARER
        .get_or_init(|| Mutex::new(TestBearerRegistry::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let scope_id = registry.next_scope_id;
    registry.next_scope_id = registry.next_scope_id.wrapping_add(1);
    registry
        .by_thread
        .entry(thread_id)
        .or_default()
        .push(TestBearerScope {
            id: scope_id,
            value,
        });
    TestBearerGuard {
        thread_id,
        scope_id,
    }
}

#[cfg(any(test, feature = "test-facade"))]
pub(crate) fn install_test_bearer(name: &str, uid: u32, gid: u32, home: &Path) -> TestBearerGuard {
    install_test_bearer_override(TestBearerOverride::Fixed(Bearer {
        uid,
        gid,
        name: name.to_string(),
        home: home.display().to_string(),
    }))
}

#[cfg(feature = "test-facade")]
pub(crate) fn install_test_current_effective_user() -> TestBearerGuard {
    install_test_bearer_override(TestBearerOverride::CurrentEffectiveUser)
}

#[cfg(any(test, feature = "test-facade"))]
fn current_test_bearer_override() -> Option<TestBearerOverride> {
    let thread_id = thread::current().id();
    let registry = TEST_BEARER
        .get_or_init(|| Mutex::new(TestBearerRegistry::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    registry
        .by_thread
        .get(&thread_id)
        .and_then(|scopes| scopes.last())
        .map(|scope| scope.value.clone())
}

impl<'a> CaptureOptions<'a> {
    pub fn new() -> Self {
        Self {
            cwd: None,
            env: BTreeMap::new(),
            redact: BTreeSet::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            output_limit: None,
            bearer: None,
            drop_bearer_privileges: false,
        }
    }
    pub fn cwd(mut self, cwd: Option<&'a str>) -> Self {
        self.cwd = cwd;
        self
    }
    pub fn timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }
    pub fn env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }
    pub fn redact(mut self, redact: BTreeSet<String>) -> Self {
        self.redact = redact;
        self
    }
    pub fn output_limit(mut self, output_limit: usize) -> Self {
        self.output_limit = Some(output_limit);
        self
    }

    fn bearer(mut self, bearer: Bearer) -> Self {
        self.bearer = Some(bearer);
        self.drop_bearer_privileges = true;
        self
    }

    fn command_bearer(mut self, bearer: &CommandBearer) -> Self {
        self.bearer = bearer.bearer.clone();
        self.drop_bearer_privileges = bearer.drop_privileges;
        self
    }
}



pub(crate) fn authorized_capture(
    authorization: &crate::atoms::comparison::ActionAuthorization,
    invocation: &crate::atoms::r#do::InvocationKey,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    timeout: Duration,
    attest_log: Option<&Path>,
    bearer: Option<&CommandBearer>,
) -> Result<crate::atoms::CommandObservation, String> {
    crate::atoms::r#do::run_command::command_with_timeout_attested(
        authorization,
        *invocation,
        program,
        args,
        cwd,
        timeout,
        attest_log,
        bearer,
    )
}


pub(crate) fn authorized_capture_as_bearer_with_env(
    authorization: crate::atoms::comparison::ActionAuthorization,
    invocation: crate::atoms::r#do::InvocationKey,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    bearer: &str,
    environment: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<crate::atoms::CommandObservation, String> {
    crate::atoms::r#do::run_command::command_with_timeout_as_bearer_env_attested(
        authorization, invocation, program, args, cwd, bearer, environment, timeout_secs,
    )
}

pub(crate) fn capture(program: &str, args: &[&str]) -> CmdResult {
    capture_with_options(program, args, CaptureOptions::new())
}

pub(crate) fn capture_with_timeout(program: &str, args: &[&str], timeout_secs: u64) -> CmdResult {
    capture_with_options(
        program,
        args,
        CaptureOptions::new().timeout_secs(timeout_secs),
    )
}

pub(crate) fn capture_with_cwd(program: &str, args: &[&str], cwd: Option<&str>) -> CmdResult {
    capture_with_options(program, args, CaptureOptions::new().cwd(cwd))
}

/// Execute a filesystem-writing child as the named non-root bearer when the
/// Harmonia parent is privileged.  Root is retained for the parent-side
/// service and file operations; it is never allowed to inherit Git/SSH
/// credential custody into this child.
pub(crate) fn capture_with_cwd_as_bearer(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    bearer: &str,
) -> CmdResult {
    capture_with_cwd_as_bearer_and_env(program, args, cwd, bearer, BTreeMap::new())
}

pub(crate) fn capture_with_cwd_as_bearer_and_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    bearer: &str,
    timeout_secs: u64,
) -> CmdResult {
    let bearer = match resolve_bearer_for_capture(bearer) {
        Ok(bearer) => bearer,
        Err(err) => {
            return CmdResult {
                ok: false,
                code: -1,
                stdout: String::new(),
                stderr: err,
            }
        }
    };
    let mut options = CaptureOptions::new().cwd(cwd).timeout_secs(timeout_secs);
    if let Some(bearer) = bearer {
        options = options.bearer(bearer);
    }
    capture_with_options(program, args, options)
}

/// Execute a filesystem-writing child with an explicitly scoped environment
/// after the same bearer drop used by Git. Environment assembly is harmless
/// parent-side setup; the child has not read credential material until it has
/// completed setgroups -> setgid -> setuid in `pre_exec`.
pub(crate) fn capture_with_cwd_as_bearer_and_env(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    bearer: &str,
    env: BTreeMap<String, String>,
) -> CmdResult {
    capture_with_cwd_as_bearer_and_env_and_timeout(
        program,
        args,
        cwd,
        bearer,
        env,
        DEFAULT_TIMEOUT_SECS,
    )
}

pub(crate) fn capture_with_cwd_as_bearer_and_env_and_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    bearer: &str,
    env: BTreeMap<String, String>,
    timeout_secs: u64,
) -> CmdResult {
    let bearer = match resolve_bearer_for_capture(bearer) {
        Ok(bearer) => bearer,
        Err(err) => {
            return CmdResult {
                ok: false,
                code: -1,
                stdout: String::new(),
                stderr: err,
            }
        }
    };
    let mut options = CaptureOptions::new()
        .cwd(cwd)
        .env(env)
        .timeout_secs(timeout_secs);
    if let Some(bearer) = bearer {
        options = options.bearer(bearer);
    }
    capture_with_options(program, args, options)
}

fn resolve_bearer_for_capture(bearer: &str) -> Result<Option<Bearer>, String> {
    #[cfg(feature = "test-facade")]
    if matches!(
        current_test_bearer_override(),
        Some(TestBearerOverride::CurrentEffectiveUser)
    ) {
        return Ok(None);
    }
    if unsafe { libc::geteuid() } != 0 {
        Ok(None)
    } else {
        resolve_non_root_bearer(bearer).map(Some)
    }
}

fn resolve_non_root_bearer(bearer: &str) -> Result<Bearer, String> {
    let name = std::ffi::CString::new(bearer).map_err(|_| "git-bearer-invalid-name".to_string())?;
    #[cfg(any(test, feature = "test-facade"))]
    if let Some(TestBearerOverride::Fixed(injected)) = current_test_bearer_override() {
        if injected.name != bearer {
            return Err(format!("git-bearer-unknown {bearer}"));
        }
        if injected.uid == 0 {
            return Err(format!("git-bearer-root-refused {bearer}"));
        }
        return Ok(injected);
    }
    let passwd = unsafe { libc::getpwnam(name.as_ptr()) };
    if passwd.is_null() {
        return Err(format!("git-bearer-unknown {bearer}"));
    }
    let passwd = unsafe { &*passwd };
    if passwd.pw_uid == 0 {
        return Err(format!("git-bearer-root-refused {bearer}"));
    }
    let home = unsafe { std::ffi::CStr::from_ptr(passwd.pw_dir) }
        .to_str()
        .map_err(|_| format!("git-bearer-home-invalid {bearer}"))?
        .to_string();
    Ok(Bearer {
        uid: passwd.pw_uid,
        gid: passwd.pw_gid,
        name: bearer.to_string(),
        home,
    })
}

pub(crate) fn current_command_bearer_name() -> String {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return "root".to_string();
    }
    let passwd = unsafe { libc::getpwuid(uid) };
    if passwd.is_null() {
        return format!("uid:{uid}");
    }
    unsafe { std::ffi::CStr::from_ptr((*passwd).pw_name) }
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn resolve_command_bearer(bearer: Option<&str>) -> CommandBearer {
    let ambient = current_command_bearer_name();
    let Some(name) = bearer else {
        return CommandBearer {
            bearer: None,
            drop_privileges: false,
            actual: ambient,
            explicit: false,
            failure: None,
        };
    };
    if unsafe { libc::geteuid() } == 0 {
        return match resolve_bearer_for_capture(name) {
            Ok(Some(bearer)) => CommandBearer {
                bearer: Some(bearer),
                drop_privileges: true,
                actual: name.to_string(),
                explicit: true,
                failure: None,
            },
            Ok(None) => CommandBearer {
                bearer: None,
                drop_privileges: false,
                actual: ambient,
                explicit: true,
                failure: None,
            },
            Err(error) => CommandBearer {
                bearer: None,
                drop_privileges: false,
                actual: "not-executed".to_string(),
                explicit: true,
                failure: Some(error),
            },
        };
    }
    match resolve_non_root_bearer(name) {
        Ok(resolved) if resolved.uid == unsafe { libc::geteuid() } => CommandBearer {
            bearer: Some(resolved),
            drop_privileges: false,
            actual: name.to_string(),
            explicit: true,
            failure: None,
        },
        Ok(_) => CommandBearer {
            bearer: None,
            drop_privileges: false,
            actual: "not-executed".to_string(),
            explicit: true,
            failure: Some(format!("command-bearer-other-user-refused {name}")),
        },
        Err(error) => CommandBearer {
            bearer: None,
            drop_privileges: false,
            actual: "not-executed".to_string(),
            explicit: true,
            failure: Some(error),
        },
    }
}

pub(crate) fn capture_with_command_bearer(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    timeout_secs: u64,
    bearer: &CommandBearer,
) -> CmdResult {
    capture_with_command_bearer_and_limit(
        program,
        args,
        cwd,
        timeout_secs,
        bearer,
        Some(RECEIPT_OUTPUT_LIMIT),
    )
}

pub(crate) fn capture_with_command_bearer_and_limit(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    timeout_secs: u64,
    bearer: &CommandBearer,
    output_limit: Option<usize>,
) -> CmdResult {
    if let Some(failure) = bearer.failure.as_ref() {
        return CmdResult {
            ok: false,
            code: -1,
            stdout: String::new(),
            stderr: format!("command-bearer-resolution-failed: {failure}"),
        };
    }
    let mut options = CaptureOptions::new()
        .cwd(cwd)
        .timeout_secs(timeout_secs)
        .command_bearer(bearer);
    if let Some(output_limit) = output_limit {
        options = options.output_limit(output_limit);
    }
    capture_with_options(program, args, options)
}

/// Capture bounded raw bytes for NUL-delimited Git output and native updater
/// commands. Both pipes are drained after the limit is reached, but truncated
/// captures are refused so callers can never mistake a clipped path list for a
/// complete one. The child has null stdin, a private process group, a timeout,
/// and the same explicit bearer/drop behavior as other command captures.
pub(crate) fn capture_bytes_with_command_bearer_and_env(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    bearer: &CommandBearer,
    env: BTreeMap<String, String>,
    timeout_secs: u64,
    output_limit: usize,
) -> Result<std::process::Output, String> {
    let captured = capture_bytes_with_command_bearer_and_env_policy(
        program,
        args,
        cwd,
        bearer,
        env,
        timeout_secs,
        ByteCapturePolicy::Head { limit: output_limit },
    )?;
    if let Some(error) = captured.failure {
        return Err(error);
    }
    if let Some(error) = captured.reader_error {
        return Err(error);
    }
    let status = captured
        .status
        .ok_or_else(|| "command-capture-bytes-status-missing".to_string())?;
    if captured.stdout_truncated || captured.stderr_truncated {
        return Err(format!(
            "command-capture-bytes-output-truncated-after-{output_limit}-bytes-per-stream"
        ));
    }
    Ok(std::process::Output {
        status,
        stdout: captured.stdout,
        stderr: captured.stderr,
    })
}

/// Captures the actual last bytes written by a bounded command while retaining
/// the same bearer, environment, process-group, timeout, and pipe-drain rules
/// as the strict head-capture API. Timeout and cap failures carry any tails
/// that were read before the child was stopped.
pub(crate) struct TailCapture {
    pub(crate) status: Option<std::process::ExitStatus>,
    pub(crate) stdout_tail: Vec<u8>,
    pub(crate) stderr_tail: Vec<u8>,
    pub(crate) error: Option<String>,
}

pub(crate) fn capture_bytes_with_command_bearer_and_env_tail(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    bearer: &CommandBearer,
    env: BTreeMap<String, String>,
    timeout_secs: u64,
    output_limit: usize,
    tail_limit: usize,
) -> Result<TailCapture, String> {
    let captured = capture_bytes_with_command_bearer_and_env_policy(
        program,
        args,
        cwd,
        bearer,
        env,
        timeout_secs,
        ByteCapturePolicy::Tail {
            output_limit,
            tail_limit,
        },
    )?;
    let mut failures = Vec::new();
    if let Some(error) = captured.failure {
        failures.push(error);
    }
    if let Some(error) = captured.reader_error {
        failures.push(error);
    }
    if let Some(error) = captured.stream_error {
        failures.push(error);
    }
    if captured.stdout_limit_exceeded || captured.stderr_limit_exceeded {
        failures.push(format!(
            "command-capture-bytes-output-truncated-after-{output_limit}-bytes-per-stream"
        ));
    }
    Ok(TailCapture {
        status: captured.status,
        stdout_tail: captured.stdout,
        stderr_tail: captured.stderr,
        error: (!failures.is_empty()).then(|| failures.join("; ")),
    })
}

#[derive(Clone, Copy)]
enum ByteCapturePolicy {
    Head { limit: usize },
    Tail {
        output_limit: usize,
        tail_limit: usize,
    },
}

struct RawByteCapture {
    status: Option<std::process::ExitStatus>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    stdout_limit_exceeded: bool,
    stderr_limit_exceeded: bool,
    failure: Option<String>,
    reader_error: Option<String>,
    stream_error: Option<String>,
}

fn capture_bytes_with_command_bearer_and_env_policy(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    bearer: &CommandBearer,
    env: BTreeMap<String, String>,
    timeout_secs: u64,
    policy: ByteCapturePolicy,
) -> Result<RawByteCapture, String> {
    if let Some(failure) = bearer.failure.as_ref() {
        return Err(format!("command-bearer-resolution-failed: {failure}"));
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !program.contains('/') && !env.contains_key("PATH") {
        command.env("PATH", DEFAULT_SYSTEM_PATH);
    }
    if let Some(cwd) = cwd {
        command.current_dir(Path::new(cwd));
    }
    if let Some(resolved) = bearer.bearer.as_ref() {
        command
            .env("HOME", &resolved.home)
            .env("USER", &resolved.name)
            .env("LOGNAME", &resolved.name)
            .env("XDG_CONFIG_HOME", Path::new(&resolved.home).join(".config"));
        if bearer.drop_privileges {
            let uid = resolved.uid;
            let gid = resolved.gid;
            unsafe {
                std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
                    if libc::setgroups(0, std::ptr::null()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
    }
    for (key, value) in env {
        command.env(key, value);
    }
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command
        .spawn()
        .map_err(|error| format!("command-capture-bytes-spawn-failed: {error}"))?;
    let pid = child.id() as i32;
    let stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            terminate_process_group(&mut child, pid);
            return Err("command-capture-bytes-stdout-missing".into());
        }
    };
    let stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            terminate_process_group(&mut child, pid);
            return Err("command-capture-bytes-stderr-missing".into());
        }
    };
    let stdout_reader = thread::spawn(move || read_bounded_bytes(stdout, policy));
    let stderr_reader = thread::spawn(move || read_bounded_bytes(stderr, policy));
    let timeout_secs = if timeout_secs == 0 {
        DEFAULT_TIMEOUT_SECS
    } else {
        timeout_secs
    };
    let started = Instant::now();
    let (status, failure) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (Some(status), None),
            Ok(None) if started.elapsed() >= Duration::from_secs(timeout_secs) => {
                terminate_process_group(&mut child, pid);
                break (
                    None,
                    Some(format!("command-capture-bytes-timeout-after-{timeout_secs}s")),
                );
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(error) => {
                terminate_process_group(&mut child, pid);
                let _ = child.wait();
                break (
                    None,
                    Some(format!("command-capture-bytes-wait-failed: {error}")),
                );
            }
        }
    };
    if status.is_some() {
        let drain_deadline = Instant::now() + Duration::from_millis(250);
        while (!stdout_reader.is_finished() || !stderr_reader.is_finished())
            && Instant::now() < drain_deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        if !stdout_reader.is_finished() || !stderr_reader.is_finished() {
            terminate_process_group(&mut child, pid);
        }
    }
    let (stdout, stdout_join_error) = match stdout_reader.join() {
        Ok(output) => (output, None),
        Err(_) => (
            RetainedBytes {
                bytes: Vec::new(),
                truncated: true,
                limit_exceeded: false,
                read_error: None,
            },
            Some("command-capture-bytes-stdout-reader-panicked".to_string()),
        ),
    };
    let (stderr, stderr_join_error) = match stderr_reader.join() {
        Ok(output) => (output, None),
        Err(_) => (
            RetainedBytes {
                bytes: Vec::new(),
                truncated: true,
                limit_exceeded: false,
                read_error: None,
            },
            Some("command-capture-bytes-stderr-reader-panicked".to_string()),
        ),
    };
    let stdout_truncated = stdout.truncated;
    let stderr_truncated = stderr.truncated;
    let stdout_limit_exceeded = stdout.limit_exceeded;
    let stderr_limit_exceeded = stderr.limit_exceeded;
    let stream_error = stdout.read_error.or(stderr.read_error);
    let reader_error = stdout_join_error.or(stderr_join_error);
    Ok(RawByteCapture {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        stdout_truncated,
        stderr_truncated,
        stdout_limit_exceeded,
        stderr_limit_exceeded,
        failure,
        reader_error,
        stream_error,
    })
}

struct RetainedBytes {
    bytes: Vec<u8>,
    truncated: bool,
    limit_exceeded: bool,
    read_error: Option<String>,
}

fn read_bounded_bytes<R: Read>(mut reader: R, policy: ByteCapturePolicy) -> RetainedBytes {
    let capacity = match policy {
        ByteCapturePolicy::Head { limit } => limit.min(64 * 1024),
        ByteCapturePolicy::Tail { tail_limit, .. } => tail_limit.min(64 * 1024),
    };
    let mut head = Vec::with_capacity(capacity);
    let mut tail = VecDeque::with_capacity(capacity);
    let mut chunk = [0u8; 8192];
    let mut discarded = false;
    let mut limit_exceeded = false;
    let mut read_error = None;
    let mut total_read = 0usize;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                match policy {
                    ByteCapturePolicy::Head { limit } => {
                        let retained = count.min(limit.saturating_sub(head.len()));
                        head.extend_from_slice(&chunk[..retained]);
                        discarded |= retained < count;
                        limit_exceeded |= retained < count;
                    }
                    ByteCapturePolicy::Tail {
                        output_limit,
                        tail_limit,
                    } => {
                        total_read = total_read.saturating_add(count);
                        discarded |= total_read > output_limit;
                        limit_exceeded |= total_read > output_limit;
                        if tail_limit > 0 {
                            if count >= tail_limit {
                                tail.clear();
                                tail.extend(&chunk[count - tail_limit..count]);
                            } else {
                                while tail.len() + count > tail_limit {
                                    tail.pop_front();
                                }
                                tail.extend(&chunk[..count]);
                            }
                        }
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                discarded = true;
                read_error = Some(format!("command-capture-bytes-stream-read-failed: {error}"));
                break;
            }
        }
    }
    RetainedBytes {
        bytes: match policy {
            ByteCapturePolicy::Head { .. } => head,
            ByteCapturePolicy::Tail { .. } => tail.into_iter().collect(),
        },
        truncated: discarded,
        limit_exceeded,
        read_error,
    }
}

fn terminate_process_group(child: &mut std::process::Child, pid: i32) {
    unsafe {
        libc::kill(-pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.wait();
}

pub(crate) fn user_bus_env_for_bearer(bearer: &str) -> Result<BTreeMap<String, String>, String> {
    let bearer = resolve_non_root_bearer(bearer)?;
    let runtime_dir = format!("/run/user/{}", bearer.uid);
    Ok(BTreeMap::from([
        ("XDG_RUNTIME_DIR".to_string(), runtime_dir.clone()),
        (
            "DBUS_SESSION_BUS_ADDRESS".to_string(),
            format!("unix:path={runtime_dir}/bus"),
        ),
    ]))
}

pub(crate) fn capture_with_cwd_and_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    timeout_secs: u64,
) -> CmdResult {
    capture_with_options(
        program,
        args,
        CaptureOptions::new().cwd(cwd).timeout_secs(timeout_secs),
    )
}

pub(crate) fn capture_redacted(program: &str, args: &[&str], redactions: &[String]) -> CmdResult {
    let redact = redactions
        .iter()
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    capture_with_options(program, args, CaptureOptions::new().redact(redact))
}

pub(crate) fn capture_with_options(
    program: &str,
    args: &[&str],
    mut options: CaptureOptions<'_>,
) -> CmdResult {
    // Children inherit the ambient environment as well as explicit overrides.
    // Redact both, even if an override hides an ambient value from this child.
    for (key, value) in std::env::vars().chain(options.env.clone()) {
        let key = key.to_ascii_uppercase();
        if !value.is_empty()
            && ["TOKEN", "SECRET", "PASSWORD", "PRIVATE"]
                .iter()
                .any(|marker| key.contains(marker))
        {
            options.redact.insert(value);
        }
    }
    let mut cmd = Command::new(program);
    // A probe never reads the caller's stdin: an inherited open stdin (a hand
    // press over SSH) blocks a child that waits for EOF until the timeout.
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !program.contains('/') && !options.env.contains_key("PATH") {
        cmd.env("PATH", DEFAULT_SYSTEM_PATH);
    }
    if let Some(cwd) = options.cwd {
        cmd.current_dir(Path::new(cwd));
    }
    if let Some(bearer) = options.bearer.as_ref() {
        cmd.env("HOME", &bearer.home)
            .env("USER", &bearer.name)
            .env("LOGNAME", &bearer.name)
            .env("XDG_CONFIG_HOME", Path::new(&bearer.home).join(".config"))
            .env_remove("GIT_CONFIG_GLOBAL")
            .env_remove("GIT_CONFIG_SYSTEM")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_ASKPASS")
            .env_remove("SSH_ASKPASS");
        if options.drop_bearer_privileges {
            let uid = bearer.uid;
            let gid = bearer.gid;
            unsafe {
                std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
                    if libc::setgroups(0, std::ptr::null()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
    }
    // The bearer establishes a truthful login baseline. Callers may narrowly
    // add or override it (for example, a declared toolchain environment).
    for (key, value) in &options.env {
        cmd.env(key, value);
    }
    let command_label = format!("{} {}", program, args.join(" "));
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return CmdResult {
                ok: false,
                code: -1,
                stdout: String::new(),
                stderr: redact(&format!("command-spawn-failed: {command_label}: {err}"), &options.redact),
            }
        }
    };
    let timeout_secs = if options.timeout_secs == 0 {
        DEFAULT_TIMEOUT_SECS
    } else {
        options.timeout_secs
    };
    // The limit belongs only to command receipts. Internal Git/JSON/
    // expected_stdout captures remain unbounded and keep their old trim behavior.
    let output_limit = options.output_limit;
    let stdout = child.stdout.take().map(|pipe| {
        thread::spawn(move || {
            if let Some(limit) = output_limit {
                format_bounded_output_for_receipt(read_bounded_output(pipe, limit), limit)
            } else {
                let mut pipe = pipe;
                let mut captured = String::new();
                let _ = pipe.read_to_string(&mut captured);
                captured
            }
        })
    });
    let stderr = child.stderr.take().map(|pipe| {
        thread::spawn(move || {
            if let Some(limit) = output_limit {
                format_bounded_output_for_receipt(read_bounded_output(pipe, limit), limit)
            } else {
                let mut pipe = pipe;
                let mut captured = String::new();
                let _ = pipe.read_to_string(&mut captured);
                captured
            }
        })
    });
    let read_pipes = || {
        (
            stdout
                .and_then(|reader| reader.join().ok())
                .unwrap_or_default(),
            stderr
                .and_then(|reader| reader.join().ok())
                .unwrap_or_default(),
        )
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let (stdout, stderr) = read_pipes();
                let (stdout, stderr) = if output_limit.is_some() {
                    // Bounded output is a receipt head: preserve its leading
                    // bytes instead of applying the legacy unbounded trim.
                    (
                        redact(&stdout, &options.redact),
                        redact(&stderr, &options.redact),
                    )
                } else {
                    (
                        redact(stdout.trim(), &options.redact),
                        redact(stderr.trim(), &options.redact),
                    )
                };
                return CmdResult {
                    ok: status.success(),
                    code: status.code().unwrap_or(-1),
                    stdout,
                    stderr,
                };
            }
            Ok(None) if start.elapsed() >= Duration::from_secs(timeout_secs) => {
                let termination = terminate_child(&mut child);
                let (stdout, stderr) = read_pipes();
                let signal = format!(
                    "command-timeout-after-{timeout_secs}s: {command_label}: {termination}"
                );
                let (stdout, stderr) = if output_limit.is_some() {
                    let stderr = if stderr.is_empty() {
                        signal
                    } else {
                        format!("{stderr}\n{signal}")
                    };
                    (
                        redact(&stdout, &options.redact),
                        redact(&stderr, &options.redact),
                    )
                } else {
                    let stderr = if stderr.trim().is_empty() {
                        signal
                    } else {
                        format!("{}\n{}", stderr.trim(), signal)
                    };
                    (
                        redact(stdout.trim(), &options.redact),
                        redact(&stderr, &options.redact),
                    )
                };
                return CmdResult {
                    ok: false,
                    code: -1,
                    stdout,
                    stderr,
                };
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(err) => {
                let termination = terminate_child(&mut child);
                let _ = read_pipes();
                return CmdResult {
                    ok: false,
                    code: -1,
                    stdout: String::new(),
                    stderr: redact(&format!("command-wait-failed: {command_label}: {err}: {termination}"), &options.redact),
                };
            }
        }
    }
}

fn terminate_child(child: &mut std::process::Child) -> &'static str {
    // This command primitive does not create a process group, so signal only
    // the directly spawned child rather than guessing at ownership of its
    // descendants.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let grace_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return "terminated-on-sigterm-within-grace",
            Ok(None) if grace_start.elapsed() >= Duration::from_secs(TERMINATION_GRACE_SECS) => {
                let _ = child.kill();
                let _ = child.wait();
                return "killed-after-sigterm-grace-expired";
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return "killed-after-sigterm-grace-wait-failed";
            }
        }
    }
}

fn redact(text: &str, redactions: &BTreeSet<String>) -> String {
    // Replace overlapping secrets longest-first so a short value cannot expose
    // the suffix of a longer one.
    let mut secrets: Vec<_> = redactions.iter().filter(|secret| !secret.is_empty()).collect();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.into_iter().fold(text.to_string(), |acc, secret| {
        acc.replace(secret.as_str(), "[REDACTED]")
    })
}

fn execute_command_proposal(
    step: &crate::tools::ladder::ValidatedStep,
    module_dir: &Path,
    source_module_dir: &Path,
    timeout: u64,
    requested_lane: Option<&str>,
    active_lane: Option<&str>,
    step_bearer: &CommandBearer,
) -> Result<crate::OperationOutcome, String> {
    let observation = step
        .args
        .get("observation")
        .ok_or("command-proposal-observation-missing")?;
    let observe_program = observation
        .get("program")
        .and_then(serde_json::Value::as_str)
        .ok_or("command-proposal-observation-program-missing")?;
    let observe_program = expand_module_dir(observe_program, source_module_dir);
    let observe_args = observation
        .get("args")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(|value| expand_module_dir(value, source_module_dir))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let observe_cwd = observation
        .get("cwd")
        .and_then(serde_json::Value::as_str)
        .map(|value| expand_module_dir(value, source_module_dir));
    let expected_code = observation
        .get("expected_exit_code")
        .and_then(serde_json::Value::as_i64)
        .ok_or("command-proposal-observation-exit-code-missing")? as i32;
    let expected_stdout = observation
        .get("expected_stdout")
        .and_then(serde_json::Value::as_str)
        .ok_or("command-proposal-observation-expected-stdout-missing")?;
    let observation_bearer = observation
        .get("bearer")
        .and_then(serde_json::Value::as_str)
        .map(|name| resolve_command_bearer(Some(name)))
        .unwrap_or_else(|| step_bearer.clone());
    let bearer_actual = observation_bearer.actual().to_string();
    let mut probe = if let Some(failure) = observation_bearer.failure.as_ref() {
        crate::CmdResult {
            ok: false,
            code: -1,
            stdout: String::new(),
            stderr: format!("command-proposal-observation-bearer-unavailable: {failure}"),
        }
    } else {
        capture_with_options(
            &observe_program,
            &observe_args.iter().map(String::as_str).collect::<Vec<_>>(),
            CaptureOptions::new()
                .cwd(observe_cwd.as_deref())
                .timeout_secs(timeout)
                .output_limit(PROPOSAL_OBSERVATION_LIMIT)
                .command_bearer(&observation_bearer),
        )
    };
    let output_truncated = probe
        .stdout
        .contains(&format!("[output truncated after first {PROPOSAL_OBSERVATION_LIMIT} bytes]"));
    if output_truncated {
        probe.ok = false;
        probe.stderr = "command-proposal-observation-output-truncated".to_string();
    }
    let module_id = source_module_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("command-proposal-module-id-unavailable")?;
    let observation_ok = probe.ok
        && probe.code == expected_code
        && !output_truncated;
    if !observation_ok {
        crate::interactables::retire_command_proposal(
            module_id,
            &step.step_id,
        )?;
    } else {
        crate::interactables::refresh_command_proposal(
            &crate::ledger::database_path(),
            &source_module_dir.join("manifest.json"),
            module_id,
            &step.step_id,
            &step.args,
            probe.code,
            &probe.stdout,
            expected_stdout,
        )?;
    }
    crate::receipts::write_command_receipt_with_policy_and_bearer(
        module_dir,
        &step.step_id,
        &observe_program,
        &observe_args,
        observe_cwd.as_deref(),
        &probe,
        false,
        requested_lane,
        active_lane,
        observation_bearer.failure.is_none(),
        false,
        &bearer_actual,
    )?;
    let signal = if output_truncated {
        Some("command-proposal-observation-output-truncated".to_string())
    } else if probe.code != expected_code {
        Some(format!("command-proposal-observation-failed exit_code={}", probe.code))
    } else if !probe.ok {
        Some(format!("command-proposal-observation-failed {}", probe.stderr))
    } else {
        None
    };
    Ok(crate::OperationOutcome {
        ok: signal.is_none(),
        changed: false,
        skipped: false,
        message: signal.unwrap_or_else(|| {
            if probe.stdout == expected_stdout {
                "command proposal current".to_string()
            } else {
                "command proposal offered".to_string()
            }
        }),
        command: Some(probe),
    })
}

pub(crate) fn execute_validated_step(
    step: &crate::tools::ladder::ValidatedStep,
    module_dir: &std::path::Path,
    source_module_dir: &std::path::Path,
    apply: bool,
    active_lane: Option<&str>,
    module_changed_before_step: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<crate::OperationOutcome, String> {
    execute_validated_step_inner(
        step, module_dir, source_module_dir, apply, active_lane,
        module_changed_before_step, invocation, true, None,
    )
}

pub(crate) fn execute_validated_step_without_receipt_files(
    step: &crate::tools::ladder::ValidatedStep,
    source_module_dir: &std::path::Path,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<crate::OperationOutcome, String> {
    execute_validated_step_inner(
        step, Path::new("."), source_module_dir, true, None, false,
        invocation, false, None,
    )
}

pub(crate) fn execute_validated_step_after_config_acceptance(
    step: &crate::tools::ladder::ValidatedStep,
    source_module_dir: &std::path::Path,
    active_lane: Option<&str>,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
) -> Result<(crate::OperationOutcome, serde_json::Value), String> {
    if step.tool != "command"
        || step.permutation != "act"
        || step.args.get("observation")
            .and_then(serde_json::Value::as_object)
            .and_then(|observation| observation.get("kind"))
            .and_then(serde_json::Value::as_str) != Some("module_changed_before_step")
    {
        return Err("config-acceptance-act-step-binding-invalid".into());
    }
    let mut receipt = serde_json::Value::Null;
    let outcome = execute_validated_step_inner(
        step, Path::new("."), source_module_dir, true, active_lane, true,
        invocation, false, Some(&mut receipt),
    )?;
    if receipt.is_null() {
        receipt = serde_json::json!({
            "step_id": step.step_id, "ok": outcome.ok, "changed": outcome.changed,
            "skipped": outcome.skipped, "executed": false, "message": outcome.message,
        });
    }
    Ok((outcome, receipt))
}

fn execute_validated_step_inner(
    step: &crate::tools::ladder::ValidatedStep,
    module_dir: &std::path::Path,
    source_module_dir: &std::path::Path,
    apply: bool,
    active_lane: Option<&str>,
    module_changed_before_step: bool,
    invocation: Option<&crate::atoms::r#do::InvocationKey>,
    persist_receipt_files: bool,
    receipt_reply: Option<&mut serde_json::Value>,
) -> Result<crate::OperationOutcome, String> {
    if step.permutation == "act" {
        if let Some(path) = crate::tools::routine::command_skip_if_absent(&step.args)? {
            return Ok(crate::OperationOutcome {
                ok: true,
                changed: false,
                skipped: true,
                message: format!("command-skipped-absent-path {path}"),
                command: None,
            });
        }
    }
    let program = step.args.get("program").and_then(serde_json::Value::as_str).unwrap_or("");
    let argv: Vec<String> = step.args.get("args").and_then(serde_json::Value::as_array)
        .map(|items| items.iter().filter_map(serde_json::Value::as_str).map(ToString::to_string).collect())
        .unwrap_or_default();
    let requested_lane = step.args.get("lane").and_then(serde_json::Value::as_str);
    let lane_matches = requested_lane.is_none() || requested_lane == active_lane;
    let timeout = step.args.get("timeout_secs").and_then(serde_json::Value::as_u64).unwrap_or(DEFAULT_TIMEOUT_SECS);
    let cwd = step.args.get("cwd").and_then(serde_json::Value::as_str).map(|value| expand_module_dir(value, source_module_dir));
    let step_bearer = resolve_command_bearer(step.args.get("bearer").and_then(serde_json::Value::as_str));
    let step_bearer_actual = step_bearer.actual().to_string();
    let bearer_resolved = step_bearer.failure.is_none();
    let program = expand_module_dir(program, source_module_dir);
    let argv = argv.iter().map(|value| expand_module_dir(value, source_module_dir)).collect::<Vec<_>>();
    if step.permutation == "propose" {
        return execute_command_proposal(
            step,
            module_dir,
            source_module_dir,
            timeout,
            requested_lane,
            active_lane,
            &step_bearer,
        );
    }
    let is_act = step.permutation == "act";
    let mut decision = "not-applicable";
    let mut observed_state = serde_json::Value::Null;
    let mut final_observed_state = serde_json::Value::Null;
    let mut desired_state = serde_json::Value::Null;
    let mut resolved_observation_bearer = None;
    let mut observation_bearer_actual = None;
    let mut result = if is_act {
        let observation = step.args.get("observation").ok_or("observation-missing")?;
        let mut observation_failure = None;
        let same = if observation.get("kind").and_then(serde_json::Value::as_str) == Some("module_changed_before_step") {
            observed_state = serde_json::json!({"kind":"module_changed_before_step","value":module_changed_before_step});
            desired_state = serde_json::json!({"kind":"module_changed_before_step","value":false});
            !module_changed_before_step
        } else {
        let observation_program = observation.get("program").and_then(serde_json::Value::as_str).ok_or("observation-program-missing")?;
        let observation_program = expand_module_dir(observation_program, source_module_dir);
        let observation_args: Vec<String> = observation.get("args").and_then(serde_json::Value::as_array)
            .map(|items| items.iter().filter_map(serde_json::Value::as_str).map(|value| expand_module_dir(value, source_module_dir)).collect()).unwrap_or_default();
        let expected_code = observation.get("expected_exit_code").and_then(serde_json::Value::as_i64).ok_or("observation-expected-exit-code-missing")? as i32;
        let expected_stdout = observation.get("expected_stdout").and_then(serde_json::Value::as_str);
        let observation_cwd = observation.get("cwd").and_then(serde_json::Value::as_str).map(|value| expand_module_dir(value, source_module_dir));
        let observation_bearer = observation.get("bearer").and_then(serde_json::Value::as_str)
            .map(|name| resolve_command_bearer(Some(name)))
            .unwrap_or_else(|| step_bearer.clone());
        observation_bearer_actual = Some(observation_bearer.actual().to_string());
        resolved_observation_bearer = Some(observation_bearer.clone());
        let probe = if observation_bearer.is_explicit() {
            capture_with_command_bearer(
                &observation_program,
                &observation_args.iter().map(String::as_str).collect::<Vec<_>>(),
                observation_cwd.as_deref(),
                timeout,
                &observation_bearer,
            )
        } else {
            capture_with_options(
                &observation_program,
                &observation_args.iter().map(String::as_str).collect::<Vec<_>>(),
                CaptureOptions::new().cwd(observation_cwd.as_deref()).timeout_secs(timeout),
            )
        };
        observed_state = serde_json::json!({"program":observation_program,"args":observation_args,"exit_code":probe.code,"stdout":probe.stdout,"stderr":probe.stderr});
        desired_state = serde_json::json!({"exit_code":expected_code,"stdout":expected_stdout});
        let desired_matches = probe.code >= 0
            && probe.code == expected_code
            && expected_stdout.map_or(true, |expected| probe.stdout == expected);
        if probe.code < 0 {
            observation_failure = Some(format!("command-act-observation-failed: {}", probe.stderr));
        } else if let Some(preimage) = observation.get("preimage") {
            let preimage_code = preimage.get("exit_code").and_then(serde_json::Value::as_i64);
            let preimage_stdout_sha = preimage.get("stdout_sha256").and_then(serde_json::Value::as_str);
            let observed_stdout_sha = format!("{:x}", Sha256::digest(probe.stdout.as_bytes()));
            let preimage_matches = preimage_code == Some(probe.code as i64)
                && preimage_stdout_sha == Some(observed_stdout_sha.as_str());
            if !preimage_matches {
                observation_failure = Some("command-act-preimage-stale".to_string());
            }
        }
        desired_matches
        };
        decision = if observation_failure.is_some() {
            "Blocked"
        } else if same {
            "Empty"
        } else {
            "Different"
        };
        let do_apply = apply && lane_matches;
        let attest_log = persist_receipt_files.then(|| module_dir.join("harmonia-atoms.log"));
        if let Some(failure) = observation_failure {
            (Some(crate::CmdResult {ok:false, code:-1, stdout:String::new(), stderr:failure}), false)
        } else if do_apply {
            let mut envelope = crate::atoms::envelope::AtomEnvelope::for_active_press(
                "run-command", serde_json::json!({"program": program, "args": argv}), do_apply,
            );
            let first_observation = std::cell::Cell::new(true);
            let readback = std::cell::RefCell::new(None);
            let failed_action = std::cell::RefCell::new(None);
            envelope.set_stamp_template(crate::module_dispatch::execution_stamp("", crate::deeds::active_module_id().as_deref().unwrap_or(""),
                crate::deeds::active_step_id().as_deref().unwrap_or(""), "command", "run-command", ""));
            let outcome = crate::atoms::comparison::execute_envelope_once(
                &mut envelope, invocation,
                || {
                    if first_observation.replace(false) {
                        Ok(serde_json::json!(same))
                    } else {
                        let after = observe_after_command(observation, source_module_dir, timeout, resolved_observation_bearer.as_ref())?;
                        let current = after.as_ref().map(|(_, current)| *current).unwrap_or(same);
                        *readback.borrow_mut() = after;
                        Ok(serde_json::json!(current))
                    }
                },
                |current| Ok(if current.as_bool() == Some(true) { crate::atoms::envelope::CompareOutcome::Current } else { crate::atoms::envelope::CompareOutcome::Different }),
                |_| Ok(serde_json::Value::Null),
                |_, _| Ok(None),
                |authorization, invocation, _, _, _| {
                    let result = authorized_capture(
                        &authorization,
                        invocation,
                        &program,
                        &argv,
                        cwd.as_deref(),
                        Duration::from_secs(timeout),
                        attest_log.as_deref(),
                        step_bearer.is_explicit().then_some(&step_bearer),
                    )?;
                    if !result.ok {
                        *failed_action.borrow_mut() = Some(result);
                        return Err("run-command-action-failed".into());
                    }
                    serde_json::to_value(result).map_err(|e| e.to_string())
                },
                |_, _, _| Ok(()),
            );
            if let Some(movement) = failed_action.into_inner() {
                (Some(crate::CmdResult {
                    ok: movement.ok, code: movement.code.unwrap_or(-1),
                    stdout: movement.stdout, stderr: movement.stderr,
                }), bearer_resolved)
            } else { match outcome.map_err(|error| {
                if error == "envelope-apply-requires-invocation-key" { "invocation-key-missing".to_string() } else { error }
            })? {
                crate::atoms::envelope::CompareOutcome::Current => (None, false),
                crate::atoms::envelope::CompareOutcome::Different => {
                    let movement = &envelope.movement["action"];
                    let mut moved = crate::CmdResult {
                        ok: movement["ok"].as_bool().unwrap_or(false),
                        code: movement["code"].as_i64().and_then(|v| i32::try_from(v).ok()).unwrap_or(-1),
                        stdout: movement["stdout"].as_str().unwrap_or_default().to_owned(),
                        stderr: movement["stderr"].as_str().unwrap_or_default().to_owned(),
                    };
                    if moved.ok {
                        if let Some((final_state, converged)) = readback.into_inner() {
                            final_observed_state = final_state.clone();
                            if !converged {
                                moved.ok = false;
                                if final_state.get("exit_code").and_then(serde_json::Value::as_i64).is_some_and(|code| code < 0) {
                                    moved.stderr = final_state.get("stderr").and_then(serde_json::Value::as_str).unwrap_or("command-act-observation-failed").to_string();
                                } else {
                                    moved.stderr = format!("act-did-not-converge: final observation differs after command; {}", moved.stderr);
                                }
                            }
                        }
                    }
                    (Some(moved), bearer_resolved)
                },
                other => return Err(format!("run-command-unexpected-outcome-{other:?}")),
            }}
        } else {
            (None, false)
        }
    } else {
        decision = "observation";
        let output_limit = (step.permutation == "capture").then_some(RECEIPT_OUTPUT_LIMIT);
        let probe = if step_bearer.is_explicit() {
            capture_with_command_bearer_and_limit(
                &program,
                &argv.iter().map(String::as_str).collect::<Vec<_>>(),
                cwd.as_deref(),
                timeout,
                &step_bearer,
                output_limit,
            )
        } else {
            let capture_options = CaptureOptions::new()
                .cwd(cwd.as_deref())
                .timeout_secs(timeout);
            let capture_options = if step.permutation == "capture" {
                capture_options.output_limit(RECEIPT_OUTPUT_LIMIT)
            } else {
                capture_options
            };
            capture_with_options(
                &program,
                &argv.iter().map(String::as_str).collect::<Vec<_>>(),
                capture_options,
            )
        };
        observed_state = serde_json::json!({"exit_code":probe.code,"stdout":probe.stdout,"stderr":probe.stderr});
        (Some(probe), bearer_resolved)
    };
    let command_result = result.0;
    let executed = result.1;
    let skipped = !executed && bearer_resolved;
    let advisory = !is_act && step.args.get("advisory").and_then(serde_json::Value::as_bool).unwrap_or(false);
    // A command invocation is movement attempted, not proof that the
    // commanded world changed. Do not promote an exit status to a change.
    let comparison_changed = is_act && decision == "Different";
    let changed = is_act
        && executed
        && comparison_changed
        && command_result.as_ref().is_some_and(|result| result.ok);
    if let Some(reply) = receipt_reply {
        *reply = serde_json::json!({
            "step_id": step.step_id, "program": program, "args": argv,
            "observed_state": observed_state, "desired_state": desired_state,
            "diff_decision": decision, "executed": executed, "changed": changed,
            "skipped": skipped, "final_observed_state": final_observed_state,
            "lane": requested_lane, "active_lane": active_lane, "lane_matches": lane_matches,
            "exit_code": command_result.as_ref().map(|result| result.code),
            "ok": command_result.as_ref().is_none_or(|result| result.ok),
        });
    }
    if persist_receipt_files {
        if is_act {
            crate::receipts::write_command_comparison_receipt(
                module_dir,
                &step.step_id,
                &observed_state,
                &desired_state,
                decision,
                executed,
                changed,
                &final_observed_state,
                command_result.as_ref(),
                &step_bearer_actual,
                observation_bearer_actual.as_deref(),
            )?;
        } else {
            crate::receipts::write_command_receipt_with_policy_and_bearer(
                module_dir,
                &step.step_id,
                &program,
                &argv,
                cwd.as_deref(),
                command_result.as_ref().ok_or("command-result-missing")?,
                advisory,
                requested_lane,
                active_lane,
                executed,
                skipped,
                &step_bearer_actual,
            )?;
        }
    }
    Ok(crate::OperationOutcome {
        ok: command_result.as_ref().is_none_or(|result| {
            result.ok || (!is_act && ((advisory && bearer_resolved) || skipped))
        }),
        changed,
        skipped,
        message: if is_act { format!("command act diff={decision} executed={executed}") } else if !apply { format!("command report-only probe {program}") } else { format!("command capture {program}") },
        command: command_result,
    })
}


fn observe_after_command(
    observation: &serde_json::Value,
    module_dir: &Path,
    timeout: u64,
    bearer: Option<&CommandBearer>,
) -> Result<Option<(serde_json::Value, bool)>, String> {
    if observation.get("kind").and_then(serde_json::Value::as_str) == Some("module_changed_before_step") { return Ok(None); }
    let program = observation.get("program").and_then(serde_json::Value::as_str).ok_or("observation-program-missing")?;
    let program = expand_module_dir(program, module_dir);
    let args = observation.get("args").and_then(serde_json::Value::as_array).map(|items| items.iter().filter_map(serde_json::Value::as_str).map(|value| expand_module_dir(value, module_dir)).collect::<Vec<_>>()).unwrap_or_default();
    let cwd = observation.get("cwd").and_then(serde_json::Value::as_str).map(|value| expand_module_dir(value, module_dir));
    let expected_code = observation.get("expected_exit_code").and_then(serde_json::Value::as_i64).ok_or("observation-expected-exit-code-missing")? as i32;
    let expected_stdout = observation.get("expected_stdout").and_then(serde_json::Value::as_str);
    let probe = if let Some(bearer) = bearer.filter(|bearer| bearer.is_explicit()) {
        capture_with_command_bearer(
            &program,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            cwd.as_deref(),
            timeout,
            bearer,
        )
    } else {
        capture_with_options(
            &program,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            CaptureOptions::new().cwd(cwd.as_deref()).timeout_secs(timeout),
        )
    };
    let converged = probe.code >= 0 && probe.code == expected_code && expected_stdout.map_or(true, |expected| probe.stdout == expected);
    Ok(Some((serde_json::json!({"program":program,"args":args,"exit_code":probe.code,"stdout":probe.stdout,"stderr":probe.stderr}), converged)))
}

fn expand_module_dir(value: &str, module_dir: &Path) -> String {
    value.replace("${module_dir}", &module_dir.display().to_string())
}

pub(crate) fn command_capture(program: &str, args: &[&str]) -> CmdResult {
    capture(program, args)
}

pub(crate) fn command_capture_with_cwd(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
) -> CmdResult {
    capture_with_cwd(program, args, cwd)
}

pub(crate) fn harmonia_root_from_module_root(module_root: &Path) -> PathBuf {
    module_root
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::capture_with_options;

    #[test]
    fn captures_stdout_larger_than_pipe_buffer() {
        let result = capture_with_options(
            "/usr/bin/sh",
            &["-c", "head -c 131072 /dev/zero | tr \"\\0\" x"],
            super::CaptureOptions::new(),
        );
        assert!(result.ok);
        assert_eq!(result.stdout.len(), 131072);
    }

    #[test]
    fn sleeping_child_times_out() {
        let result = capture_with_options(
            "/usr/bin/sh",
            &["-c", "sleep 2"],
            super::CaptureOptions::new().timeout_secs(1),
        );
        assert!(!result.ok);
        assert!(result.stderr.contains("command-timeout-after-1s"));
    }
}
