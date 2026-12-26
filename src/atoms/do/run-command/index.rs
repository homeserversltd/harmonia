use crate::atoms::r#do::InvocationKey;
use crate::atoms::{CommandObservation, Drift, Receipt};
use crate::atoms::comparison::ActionAuthorization;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
const OUTPUT_LIMIT: usize = 16 * 1024;

/// Exact child output retained under an independent bound for each stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawCommandOutput {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

/// Execute a keyed command while preserving the child's output bytes exactly.
/// The attestation intentionally records only the outcome, never argv or data.
pub(crate) fn command_raw_bytes_with_timeout_and_limit(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    stdin: Option<&[u8]>,
    timeout: Duration,
    limit: usize,
) -> Result<RawCommandOutput, String> {
    let output = run_raw_bytes_with_timeout_and_limit(program, args, stdin, timeout, limit);
    let _ = (authorization, invocation);
    let receipt = Receipt {
        atom: "run-command".into(),
        ok: output.ok,
        drift: Drift::Command { expected_code: 0, actual_code: output.code },
        message: format!("bounded raw command action completed={}", output.ok),
    };
    crate::atoms::attest::attest(Path::new("harmonia"), &receipt, &[], output.ok)?;
    Ok(output)
}

fn run_raw_bytes_with_timeout_and_limit(
    program: &str,
    args: &[String],
    stdin: Option<&[u8]>,
    timeout: Duration,
    limit: usize,
) -> RawCommandOutput {
    let mut command = Command::new(program);
    command.args(args);
    let mut captured = capture_command(&mut command, stdin, timeout, CaptureBound::Prefix(limit), CaptureBound::Prefix(limit));
    let mut truncated = captured.stdout_truncated || captured.stderr_truncated;
    if let Err(CaptureError::Spawn(error)) = &captured.status {
        let message = error.to_string();
        truncated |= message.len() > limit;
        captured.stderr.extend_from_slice(&message.as_bytes()[..limit.min(message.len())]);
    }
    RawCommandOutput {
        ok: captured.status.as_ref().is_ok_and(ExitStatus::success),
        code: captured.status.ok().and_then(|status| status.code()),
        stdout: captured.stdout,
        stderr: captured.stderr,
        truncated,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CaptureBound {
    Prefix(usize),
    Strict(usize),
    Tail(usize),
}

#[derive(Debug)]
pub(crate) enum CaptureError {
    Spawn(std::io::Error),
    Input(std::io::Error),
    Output(std::io::Error),
    Wait(std::io::Error),
    OutputLimit,
    Timeout,
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(error) | Self::Input(error) | Self::Output(error) | Self::Wait(error) => error.fmt(f),
            Self::OutputLimit => f.write_str("command output limit exceeded"),
            Self::Timeout => f.write_str("command timed out"),
        }
    }
}

pub(crate) struct CommandCapture {
    pub status: Result<ExitStatus, CaptureError>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// Transport plumbing shared by ask and keyed do; this does not attest or authorize.
/// One deadline spans stdin, both output pipes, and the child exit. Never reap
/// the group leader before EOF on both pipes: its PID reserves the PGID until
/// we either finish normally or signal the group. Closing our nonblocking FDs
/// after kill/wait requires no reader joins, even if a pipe holder left the group.
pub(crate) fn capture_command(
    command: &mut Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
    stdout_bound: CaptureBound,
    stderr_bound: CaptureBound,
) -> CommandCapture {
    let started = Instant::now();
    let mut stdout = CaptureStream::new(stdout_bound);
    let mut stderr = CaptureStream::new(stderr_bound);
    command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let status = match command.spawn() {
        Err(error) => Err(CaptureError::Spawn(error)),
        Ok(mut child) => {
            let result = drive_command(&mut child, stdin.unwrap_or_default(), started, timeout, &mut stdout, &mut stderr);
            match &result {
                // If someone else reaped the leader, the PID is no longer ours to signal.
                Err(CaptureError::Wait(error)) if error.raw_os_error() == Some(libc::ECHILD) => (),
                Err(_) => terminate_child_group(&mut child),
                Ok(_) => (),
            }
            result
        }
    };
    CommandCapture {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        stdout_truncated: stdout.truncated,
        stderr_truncated: stderr.truncated,
    }
}

fn drive_command(
    child: &mut Child,
    mut input: &[u8],
    started: Instant,
    timeout: Duration,
    stdout: &mut CaptureStream,
    stderr: &mut CaptureStream,
) -> Result<ExitStatus, CaptureError> {
    let mut input_pipe = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    input_pipe.as_ref().map(set_nonblocking).transpose().map_err(CaptureError::Input)?;
    stdout_pipe.as_ref().map(set_nonblocking).transpose().map_err(CaptureError::Output)?;
    stderr_pipe.as_ref().map(set_nonblocking).transpose().map_err(CaptureError::Output)?;
    loop {
        if started.elapsed() >= timeout { return Err(CaptureError::Timeout); }
        let mut progress = false;
        if let Some(pipe) = input_pipe.as_mut() {
            if !input.is_empty() {
                match pipe.write(&input[..input.len().min(4096)]) {
                    Ok(0) => return Err(CaptureError::Input(std::io::ErrorKind::WriteZero.into())),
                    Ok(count) => { input = &input[count..]; progress = true; }
                    Err(error) if retry_pipe(&error) => (),
                    Err(error) => return Err(CaptureError::Input(error)),
                }
            }
            if input.is_empty() { input_pipe.take(); }
        }
        // Advance each stream independently, even if the other is continuously busy.
        progress |= stdout.drain_chunk(&mut stdout_pipe)?;
        progress |= stderr.drain_chunk(&mut stderr_pipe)?;
        if input_pipe.is_none() && stdout_pipe.is_none() && stderr_pipe.is_none() {
            if let Some(status) = child.try_wait().map_err(CaptureError::Wait)? { return Ok(status); }
        }
        if !progress {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() { return Err(CaptureError::Timeout); }
            let mut fds = [
                poll_entry(input_pipe.as_ref(), libc::POLLOUT),
                poll_entry(stdout_pipe.as_ref(), libc::POLLIN),
                poll_entry(stderr_pipe.as_ref(), libc::POLLIN),
            ];
            // With no open pipes, only the child's exit can make progress.
            let millis = if fds.iter().all(|fd| fd.fd == -1) { 10 } else { i32::MAX };
            let millis = remaining.as_millis().max(1).min(millis as u128) as i32;
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) } < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted { return Err(CaptureError::Wait(error)); }
            }
        }
    }
}

fn poll_entry(pipe: Option<&impl AsRawFd>, events: libc::c_short) -> libc::pollfd {
    libc::pollfd { fd: pipe.map_or(-1, AsRawFd::as_raw_fd), events, revents: 0 }
}

fn set_nonblocking(pipe: &impl AsRawFd) -> std::io::Result<()> {
    let fd = pipe.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn retry_pipe(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted)
}

struct CaptureStream {
    bytes: Vec<u8>,
    bound: CaptureBound,
    truncated: bool,
}

impl CaptureStream {
    fn new(bound: CaptureBound) -> Self {
        Self { bytes: Vec::new(), bound, truncated: false }
    }

    fn drain_chunk(&mut self, pipe: &mut Option<impl Read>) -> Result<bool, CaptureError> {
        let Some(reader) = pipe.as_mut() else { return Ok(false); };
        let mut chunk = [0u8; 4096];
        let count = match reader.read(&mut chunk) {
            Ok(0) => { pipe.take(); return Ok(true); }
            Ok(count) => count,
            Err(error) if retry_pipe(&error) => return Ok(false),
            Err(error) => return Err(CaptureError::Output(error)),
        };
        match self.bound {
            CaptureBound::Prefix(limit) | CaptureBound::Strict(limit) => {
                let retained = count.min(limit.saturating_sub(self.bytes.len()));
                if retained < count {
                    if matches!(self.bound, CaptureBound::Strict(_)) { return Err(CaptureError::OutputLimit); }
                    self.truncated = true;
                }
                self.bytes.extend_from_slice(&chunk[..retained]);
            }
            CaptureBound::Tail(limit) => {
                let skip = count.saturating_sub(limit);
                let discard = self.bytes.len().saturating_sub(limit - (count - skip));
                self.truncated |= skip != 0 || discard != 0;
                self.bytes.drain(..discard);
                self.bytes.extend_from_slice(&chunk[skip..count]);
            }
        }
        Ok(true)
    }
}

fn terminate_child_group(child: &mut Child) {
    #[cfg(unix)]
    unsafe {
        let pgid = child.id() as libc::pid_t;
        let _ = libc::kill(-pgid, libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub(crate) fn command_with_timeout_in_dir(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<CommandObservation, String> {
    command_with_timeout_in_dir_env(authorization, invocation, program, args, cwd, &[], timeout)
}

pub(crate) fn command_with_timeout_in_dir_env(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    environment: &[(String, String)],
    timeout: Duration,
) -> Result<CommandObservation, String> {
    let result = run_with_timeout_in_dir_env(program, args, cwd, environment, timeout);
    attest_result(authorization, invocation, program, args, result)
}

fn attest_result(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    result: ResultData,
) -> Result<CommandObservation, String> {
    let _ = (authorization, invocation);
    let outcome = CommandObservation {
        program: program.into(),
        args: args.to_vec(),
        ok: result.ok,
        code: result.code,
        stdout: result.stdout,
        stderr: result.stderr,
    };
    attest_command(&outcome, None)?;
    Ok(outcome)
}

pub(crate) fn command_with_timeout(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<CommandObservation, String> {
    command_with_timeout_in_dir_env(authorization, invocation, program, args, None, &[], timeout)
}

pub(crate) fn command_with_env_and_timeout(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<CommandObservation, String> {
    let environment = envs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect::<Vec<_>>();
    command_with_timeout_in_dir_env(authorization, invocation, program, args, None, &environment, timeout)
}

pub(crate) fn command_with_env_and_engine_lock(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<CommandObservation, String> {
    let environment = envs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect::<Vec<_>>();
    let result = run_with_input(program, args, None, &environment, timeout, None, true);
    attest_result(authorization, invocation, program, args, result)
}

/// The public command ceremony's action entry seals its action to the run log.
pub(crate) fn command_with_timeout_attested(
    authorization: &ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    timeout: Duration,
    attest_log: Option<&Path>,
    bearer: Option<&crate::atoms::command::CommandBearer>,
) -> Result<CommandObservation, String> {
    let path_cwd = cwd.map(Path::new);
    let result = if let Some(bearer) = bearer {
        let command = crate::atoms::command::capture_with_command_bearer_and_limit(
            program,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            cwd,
            timeout.as_secs(),
            bearer,
            Some(OUTPUT_LIMIT),
        );
        ResultData {
            ok: command.ok,
            code: Some(command.code),
            stdout: command.stdout,
            stderr: command.stderr,
        }
    } else {
        run_with_timeout_in_dir_env(program, args, path_cwd, &[], timeout)
    };
    let _ = (authorization, invocation);
    let outcome = CommandObservation {
        program: program.into(), args: args.to_vec(), ok: result.ok,
        code: result.code, stdout: result.stdout, stderr: result.stderr,
    };
    attest_command(&outcome, attest_log)?;
    Ok(outcome)
}

pub(crate) fn command_with_timeout_as_bearer_env_attested(
    authorization: ActionAuthorization,
    invocation: InvocationKey,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    bearer: &str,
    environment: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<CommandObservation, String> {
    let cwd = cwd.map(|path| path.to_str().ok_or("run-command-cwd-non-utf8")).transpose()?;
    let args_ref = args.iter().map(String::as_str).collect::<Vec<_>>();
    let env = environment.iter().map(|(key, value)| ((*key).to_string(), (*value).to_string())).collect();
    let result = crate::atoms::command::capture_with_cwd_as_bearer_and_env_and_timeout(
        program, &args_ref, cwd, bearer, env, timeout_secs,
    );
    let _ = (authorization, invocation);
    let outcome = CommandObservation {
        program: program.into(), args: args.to_vec(), ok: result.ok,
        code: Some(result.code), stdout: result.stdout, stderr: result.stderr,
    };
    attest_command(&outcome, None)?;
    Ok(outcome)
}

fn attest_command(outcome: &CommandObservation, attest_log: Option<&Path>) -> Result<(), String> {
    let receipt = Receipt {
        atom: "run-command".into(),
        ok: outcome.ok,
        drift: Drift::Command { expected_code: 0, actual_code: outcome.code },
        // Never place command output, argv, or environment in the shared
        // attestation log; these can carry credentials or private data.
        message: format!("bounded command action completed={}", outcome.ok),
    };
    crate::atoms::attest::attest(attest_log.unwrap_or_else(||Path::new("harmonia")), &receipt, &[], outcome.ok)
}

pub(crate) struct ResultData {
    pub(crate) ok: bool,
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

fn run_with_timeout_in_dir_env(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    environment: &[(String, String)],
    timeout: Duration,
) -> ResultData {
    run_with_input(program, args, cwd, environment, timeout, None, false)
}

fn run_with_input(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    environment: &[(String, String)],
    timeout: Duration,
    stdin: Option<Vec<u8>>,
    carry_engine_lock: bool,
) -> ResultData {
    let mut command = Command::new(program);
    command.args(args);
    command.envs(environment.iter().map(|(key, value)| (key, value)));
    if carry_engine_lock {
        if let Err(error) = crate::carry_toolchain_lock(&mut command) {
            return ResultData { ok: false, code: None, stdout: String::new(), stderr: error };
        }
    }
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let captured = capture_command(
        &mut command, stdin.as_deref(), timeout, CaptureBound::Prefix(OUTPUT_LIMIT), CaptureBound::Prefix(OUTPUT_LIMIT),
    );
    let format_output = |bytes: &[u8], discarded| {
        let output = crate::atoms::command::BoundedOutput {
            text: String::from_utf8_lossy(bytes).into_owned(), discarded,
        };
        crate::atoms::command::format_bounded_output_for_receipt(output, OUTPUT_LIMIT)
    };
    let stdout = format_output(&captured.stdout, captured.stdout_truncated);
    let mut stderr = format_output(&captured.stderr, captured.stderr_truncated);
    if let Err(error) = &captured.status {
        if !stderr.is_empty() { stderr.push_str("; "); }
        stderr.push_str(&error.to_string());
    }
    ResultData {
        ok: captured.status.as_ref().is_ok_and(ExitStatus::success),
        code: captured.status.ok().and_then(|status| status.code()),
        stdout,
        stderr,
    }
}
