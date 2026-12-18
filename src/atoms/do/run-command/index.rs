use crate::atoms::r#do::InvocationKey;
use crate::atoms::{CommandObservation, Drift, Receipt};
use crate::atoms::comparison::ActionAuthorization;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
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
    command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return raw_command_failure(error.to_string(), limit),
    };
    let mut input_pipe = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let setup = input_pipe.as_ref().map(set_nonblocking).transpose()
        .and_then(|_| stdout_pipe.as_ref().ok_or_else(|| std::io::Error::other("stdout-pipe-absent")).and_then(set_nonblocking))
        .and_then(|_| stderr_pipe.as_ref().ok_or_else(|| std::io::Error::other("stderr-pipe-absent")).and_then(set_nonblocking));
    if let Err(error) = setup {
        terminate_child_group(&mut child);
        let status = child.wait().ok();
        return RawCommandOutput {
            ok: false,
            code: status.and_then(|status| status.code()),
            stdout: Vec::new(),
            stderr: bounded_bytes(error.to_string().into_bytes(), limit),
            truncated: error.to_string().len() > limit,
        };
    }

    let mut stdout = Vec::with_capacity(limit.min(4096));
    let mut stderr = Vec::with_capacity(limit.min(4096));
    let mut truncated = false;
    let mut input_offset = 0usize;
    let mut input_ok = true;
    let mut io_ok = true;
    let mut timed_out = false;
    let mut wait_failed = false;
    let mut status = None;
    let deadline = Instant::now().checked_add(timeout);
    let mut cleanup_deadline = None;

    loop {
        let mut progress = false;
        let mut close_input = false;
        if let (Some(bytes), Some(pipe)) = (stdin, input_pipe.as_mut()) {
            if input_offset == bytes.len() {
                close_input = true;
                progress = true;
            } else {
                let end = input_offset.saturating_add(4096).min(bytes.len());
                match pipe.write(&bytes[input_offset..end]) {
                    Ok(0) => { input_ok = false; close_input = true; progress = true; }
                    Ok(count) => {
                        input_offset += count;
                        progress = true;
                        if input_offset == bytes.len() { close_input = true; }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => { input_ok = false; close_input = true; progress = true; }
                }
            }
        }
        if close_input { input_pipe.take(); }

        let mut close_stdout = false;
        if let Some(pipe) = stdout_pipe.as_mut() {
            match read_raw_chunk(pipe, &mut stdout, limit, &mut truncated) {
                Ok((did_progress, eof)) => {
                    progress |= did_progress;
                    close_stdout = eof;
                }
                Err(()) => { io_ok = false; close_stdout = true; progress = true; }
            }
        }
        if close_stdout { stdout_pipe.take(); progress = true; }

        let mut close_stderr = false;
        if let Some(pipe) = stderr_pipe.as_mut() {
            match read_raw_chunk(pipe, &mut stderr, limit, &mut truncated) {
                Ok((did_progress, eof)) => {
                    progress |= did_progress;
                    close_stderr = eof;
                }
                Err(()) => { io_ok = false; close_stderr = true; progress = true; }
            }
        }
        if close_stderr { stderr_pipe.take(); progress = true; }

        if status.is_none() && !wait_failed {
            match child.try_wait() {
                Ok(Some(exit)) => {
                    status = Some(exit);
                    if input_pipe.is_some() {
                        if stdin.is_some_and(|bytes| input_offset < bytes.len()) { input_ok = false; }
                        input_pipe.take();
                        progress = true;
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    io_ok = false;
                    wait_failed = true;
                    terminate_child_group(&mut child);
                    status = child.wait().ok();
                    if input_pipe.is_some() {
                        input_ok = false;
                        input_pipe.take();
                    }
                    cleanup_deadline = Instant::now().checked_add(Duration::from_millis(100));
                }
            }
        }

        if status.is_some() && input_pipe.is_none() && stdout_pipe.is_none() && stderr_pipe.is_none() {
            break;
        }
        let now = Instant::now();
        if !timed_out && cleanup_deadline.is_none() && deadline.is_some_and(|at| now >= at) {
            timed_out = true;
            if input_pipe.is_some() {
                if stdin.is_some_and(|bytes| input_offset < bytes.len()) { input_ok = false; }
                input_pipe.take();
            }
            terminate_child_group(&mut child);
            if status.is_none() { status = child.wait().ok(); }
            cleanup_deadline = now.checked_add(Duration::from_millis(100));
            continue;
        }
        if cleanup_deadline.is_some_and(|at| now >= at) { break; }
        if !progress {
            let nap = deadline.filter(|at| *at > now)
                .map(|at| (at - now).min(Duration::from_millis(2)))
                .unwrap_or(Duration::from_millis(2));
            thread::sleep(nap);
        }
    }

    let code = status.as_ref().and_then(std::process::ExitStatus::code);
    RawCommandOutput {
        ok: input_ok && io_ok && !timed_out && status.as_ref().is_some_and(std::process::ExitStatus::success),
        code,
        stdout,
        stderr,
        truncated,
    }
}

fn set_nonblocking<T: std::os::fd::AsRawFd>(pipe: &T) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = pipe.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn read_raw_chunk<R: Read>(pipe: &mut R, output: &mut Vec<u8>, limit: usize, truncated: &mut bool)
    -> Result<(bool, bool), ()> {
    let mut chunk = [0u8; 4096];
    match pipe.read(&mut chunk) {
        Ok(0) => Ok((true, true)),
        Ok(count) => {
            let retained = count.min(limit.saturating_sub(output.len()));
            output.extend_from_slice(&chunk[..retained]);
            *truncated |= retained < count;
            Ok((true, false))
        }
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok((false, false)),
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok((false, false)),
        Err(_) => Err(()),
    }
}

fn terminate_child_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    unsafe {
        let _ = libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.kill();
}

fn bounded_bytes(mut bytes: Vec<u8>, limit: usize) -> Vec<u8> {
    bytes.truncate(limit);
    bytes
}

fn raw_command_failure(message: String, limit: usize) -> RawCommandOutput {
    let bytes = message.into_bytes();
    let truncated = bytes.len() > limit;
    RawCommandOutput {
        ok: false,
        code: None,
        stdout: Vec::new(),
        stderr: bounded_bytes(bytes, limit),
        truncated,
    }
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
    run_with_input(program, args, cwd, environment, timeout, None)
}

fn run_with_input(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    environment: &[(String, String)],
    timeout: Duration,
    stdin: Option<Vec<u8>>,
) -> ResultData {
    let mut command = Command::new(program);
    command.args(args);
    command.envs(environment.iter().map(|(key, value)| (key, value)));
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = match command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            return ResultData {
                ok: false,
                code: None,
                stdout: String::new(),
                stderr: error.to_string(),
            };
        }
    };
    let mut input_ok = true;
    if let Some(bytes) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            use std::os::fd::AsRawFd;
            let fd = pipe.as_raw_fd();
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            input_ok = flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0
                && pipe.write_all(&bytes).is_ok();
        } else {
            input_ok = false;
        }
    }
    let out = child
        .stdout
        .take()
        .map(|reader| thread::spawn(move || bounded(reader)));
    let err = child
        .stderr
        .take()
        .map(|reader| thread::spawn(move || bounded(reader)));
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().ok();
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(_) => break None,
        }
    };
    let stdout = out
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let mut stderr = err
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    if timed_out {
        stderr.push_str("; command timed out");
    }
    ResultData {
        ok: input_ok && status
            .as_ref()
            .is_some_and(std::process::ExitStatus::success),
        code: status.and_then(|status| status.code()),
        stdout,
        stderr,
    }
}

fn bounded(reader: impl Read) -> String {
    let output = crate::atoms::command::read_bounded_output(reader, OUTPUT_LIMIT);
    crate::atoms::command::format_bounded_output_for_receipt(output, OUTPUT_LIMIT)
}
