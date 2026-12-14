#[path = "build/touch_pool.rs"]
mod touch_pool;
#[path = "build/schema_cook.rs"]
mod schema_cook;

use std::env;
use std::io::Write;
use std::process::{Command, Stdio};

fn command_stdout(command: &str, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new(command).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }

    let mut stdout = String::from_utf8(output.stdout).ok()?.into_bytes();
    while stdout.last() == Some(&b'\n') {
        stdout.pop();
    }
    Some(stdout)
}

fn compute_build_env_sha() -> Option<String> {
    let rustc_output = command_stdout("rustc", &["-Vv"])?;
    let cargo_output = command_stdout("cargo", &["-V"])?;

    let mut input = Vec::new();
    input.extend_from_slice(&rustc_output);
    input.push(b'\n');
    input.extend_from_slice(&cargo_output);
    input.push(b'\n');
    input.extend_from_slice(b"x86_64-unknown-linux-gnu\n");

    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.wait();
        return None;
    };
    if stdin.write_all(&input).is_err() {
        let _ = child.wait();
        return None;
    }
    drop(stdin);

    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8(output.stdout).ok()?;
    let token = stdout.split_whitespace().next()?;
    if token.len() != 64
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    Some(token.to_string())
}

fn compute_rustc_version() -> String {
    let Some(output) = command_stdout("rustc", &["-Vv"]) else {
        return "unset".to_string();
    };
    let Ok(output) = String::from_utf8(output) else {
        return "unset".to_string();
    };
    let mut releases = output
        .lines()
        .filter_map(|line| line.strip_prefix("release:").map(str::trim));
    let Some(version) = releases.next() else {
        return "unset".to_string();
    };
    if releases.next().is_some()
        || version.split('.').count() != 3
        || version.split('.').any(|component| {
            component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        "unset".to_string()
    } else {
        version.to_string()
    }
}

fn valid_source_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn watch_git_path(name: &str) {
    if let Some(path) = command_stdout("git", &["rev-parse", "--git-path", name])
        .and_then(|output| String::from_utf8(output).ok())
    {
        println!("cargo:rerun-if-changed={path}");
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=HARMONIA_SOURCE_SHA");
    println!("cargo:rerun-if-env-changed=CI_COMMIT_SHA");
    watch_git_path("HEAD");
    watch_git_path("packed-refs");
    if let Some(head_ref) = command_stdout("git", &["symbolic-ref", "-q", "HEAD"])
        .and_then(|output| String::from_utf8(output).ok())
    {
        watch_git_path(&head_ref);
    }
    let sha = env::var("HARMONIA_SOURCE_SHA")
        .ok()
        .filter(|value| valid_source_sha(value))
        .or_else(|| env::var("CI_COMMIT_SHA").ok().filter(|value| valid_source_sha(value)))
        .or_else(|| {
            command_stdout("git", &["rev-parse", "HEAD"])
                .and_then(|output| String::from_utf8(output).ok())
                .filter(|value| valid_source_sha(value))
        })
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=HARMONIA_SOURCE_SHA={sha}");
    println!("cargo:rustc-env=HARMONIA_LIVENESS_MARKER=harmonia.liveness.v1{sha}");

    println!("cargo:rerun-if-env-changed=HARMONIA_COMPONENT");
    let component = env::var("HARMONIA_COMPONENT").unwrap_or_else(|_| {
        panic!(
            "HARMONIA_COMPONENT is required; lawful values are exactly harmonia or harmonia-monad"
        )
    });
    if component != "harmonia" && component != "harmonia-monad" {
        panic!("HARMONIA_COMPONENT must be exactly harmonia or harmonia-monad; got {component}");
    }
    println!("cargo:rustc-env=HARMONIA_COMPONENT={component}");
    touch_pool::generate(&component);
    schema_cook::generate();

    println!("cargo:rerun-if-env-changed=HARMONIA_BUILD_ENV_SHA");
    match env::var("HARMONIA_BUILD_ENV_SHA") {
        Ok(value) => {
            assert!(
                value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "HARMONIA_BUILD_ENV_SHA must be exactly 64 lowercase hexadecimal characters"
            );
            println!("cargo:rustc-env=HARMONIA_BUILD_ENV_SHA={value}");
        }
        Err(_) => {
            let value = compute_build_env_sha().unwrap_or_else(|| "unset".to_string());
            println!("cargo:rustc-env=HARMONIA_BUILD_ENV_SHA={value}");
        }
    }
    println!(
        "cargo:rustc-env=HARMONIA_BUILD_RUSTC_VERSION={}",
        compute_rustc_version()
    );
}
