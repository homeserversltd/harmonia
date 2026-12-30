#[path = "build/touch_pool.rs"]
mod touch_pool;
#[path = "build/schema_cook.rs"]
mod schema_cook;
#[path = "build/tool_registry.rs"]
mod tool_registry;
#[path = "src/atoms/touch_document.rs"]
mod touch_document;

use sha2::{Digest, Sha256};
use std::env;
use std::path::PathBuf;
use std::process::Command;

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
    let target = match env::var("TARGET") {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => "x86_64-unknown-linux-gnu".to_owned(),
        Err(err) => panic!("TARGET: {err}"),
    };

    let mut digest = Sha256::new();
    for field in [&rustc_output[..], &cargo_output[..], target.as_bytes()] {
        digest.update(field);
        digest.update(b"\n");
    }
    Some(format!("{:x}", digest.finalize()))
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
    println!("cargo:rerun-if-env-changed=HARMONIA_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=HARMONIA_SOURCE_SHA");
    println!("cargo:rerun-if-env-changed=CI_COMMIT_SHA");
    watch_git_path("HEAD");
    watch_git_path("packed-refs");
    if let Some(head_ref) = command_stdout("git", &["symbolic-ref", "-q", "HEAD"])
        .and_then(|output| String::from_utf8(output).ok())
    {
        watch_git_path(&head_ref);
    }
    let sha = ["HARMONIA_BUILD_SHA", "HARMONIA_SOURCE_SHA", "CI_COMMIT_SHA"]
        .into_iter()
        .find_map(|name| env::var(name).ok().filter(|value| valid_source_sha(value)))
        .or_else(|| {
            command_stdout("git", &["rev-parse", "HEAD"])
                .and_then(|output| String::from_utf8(output).ok())
                .filter(|value| valid_source_sha(value))
        })
        .unwrap_or_else(|| "unknown".to_string());
    if sha != "unknown" {
        println!("cargo:rustc-env=HARMONIA_BUILD_SHA={sha}");
    }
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
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let registry = tool_registry::generate(&out);
    let resolved = touch_pool::generate(&registry);
    schema_cook::generate(&out, &resolved);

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
