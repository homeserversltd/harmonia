use super::*;

pub(crate) const ENGINE_INSTALL_BIN: &str = "/usr/local/bin/harmonia";
pub(crate) const ENGINE_SOURCE_ROOT: &str = "/var/lib/harmonia/engine-source";

pub(crate) fn engine_source_root() -> PathBuf {
    #[cfg(feature = "test-facade")]
    if let Some(path) = env::var_os("HARMONIA_TEST_ENGINE_SOURCE_ROOT") {
        return PathBuf::from(path);
    }
    PathBuf::from(ENGINE_SOURCE_ROOT)
}

pub(super) const HARMONIA_BUILD_TARGET: &str = "x86_64-unknown-linux-gnu";
pub(super) const HARMONIA_BUILD_SHA_ENV: &str = "HARMONIA_BUILD_SHA";
pub(super) const HARMONIA_BUILD_ENV_SHA_ENV: &str = "HARMONIA_BUILD_ENV_SHA";
pub(super) const HARMONIA_COMPONENT_ENV: &str = "HARMONIA_COMPONENT";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BuildEnvironmentIdentity {
    pub(super) environment: Vec<(String, String)>,
    pub(super) env_sha: Option<String>,
}

pub(super) fn is_valid_acquired_source_head(source_sha: &str) -> bool {
    source_sha.len() == 40 && source_sha.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn trim_trailing_crlf(value: &str) -> &str {
    value.trim_end_matches(|character: char| character == '\r' || character == '\n')
}

pub(super) fn build_environment_sha(
    rustc_version: &str,
    cargo_version: &str,
    target_triple: &str,
    component: &str,
) -> String {
    let mut digest = Sha256::new();
    digest.update(rustc_version.as_bytes());
    digest.update(b"\n");
    digest.update(cargo_version.as_bytes());
    digest.update(b"\n");
    digest.update(target_triple.as_bytes());
    digest.update(b"\n");
    digest.update(component.as_bytes());
    digest.update(b"\n");
    format!("{:x}", digest.finalize())
}

pub(super) fn build_environment_for_source_head(
    source_sha: &str,
    rustc_version: &str,
    cargo_version: &str,
    target_triple: &str,
) -> BuildEnvironmentIdentity {
    if !is_valid_acquired_source_head(source_sha) {
        return BuildEnvironmentIdentity {
            environment: Vec::new(),
            env_sha: None,
        };
    }
    let env_sha = build_environment_sha(
        trim_trailing_crlf(rustc_version),
        trim_trailing_crlf(cargo_version),
        target_triple,
        crate::COMPILED_COMPONENT,
    );
    BuildEnvironmentIdentity {
        environment: vec![
            (HARMONIA_BUILD_SHA_ENV.into(), source_sha.into()),
            (HARMONIA_BUILD_ENV_SHA_ENV.into(), env_sha.clone()),
            (
                HARMONIA_COMPONENT_ENV.into(),
                crate::COMPILED_COMPONENT.into(),
            ),
        ],
        env_sha: Some(env_sha),
    }
}

pub(super) fn capture_build_environment(source_sha: &str) -> Result<BuildEnvironmentIdentity, String> {
    if !is_valid_acquired_source_head(source_sha) {
        return Ok(build_environment_for_source_head(
            source_sha,
            "",
            "",
            HARMONIA_BUILD_TARGET,
        ));
    }
    let rustc = crate::atoms::command::capture("rustc", &["-Vv"]);
    if !rustc.ok {
        return Err(format!(
            "engine-toolchain-rustc-version-failed: {}",
            rustc.stderr
        ));
    }
    let cargo = crate::atoms::command::capture("cargo", &["-V"]);
    if !cargo.ok {
        return Err(format!(
            "engine-toolchain-cargo-version-failed: {}",
            cargo.stderr
        ));
    }
    Ok(build_environment_for_source_head(
        source_sha,
        trim_trailing_crlf(&rustc.stdout),
        trim_trailing_crlf(&cargo.stdout),
        HARMONIA_BUILD_TARGET,
    ))
}

pub(crate) fn install_bin_fingerprint(path: &Path) -> Option<String> {
    sha256_file(path).ok()
}

pub(super) fn running_binary_fingerprint() -> Option<String> {
    #[cfg(feature = "test-facade")]
    if let Ok(fingerprint) = env::var("HARMONIA_TEST_ENGINE_RUNNING_SHA") {
        return Some(fingerprint);
    }
    let proc_exe = Path::new("/proc/self/exe");
    if crate::atoms::ask::metadata(proc_exe).is_ok() {
        return install_bin_fingerprint(proc_exe);
    }
    install_bin_fingerprint(&env::current_exe().ok()?)
}

pub(super) fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        crate::atoms::ask::open_read_only(path).map_err(|e| format!("sha256-open-failed {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("sha256-read-failed {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

pub(super) fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn engine_install_bin() -> PathBuf {
    #[cfg(feature = "test-facade")]
    if let Some(path) = env::var_os("HARMONIA_TEST_ENGINE_INSTALL_BIN") {
        return PathBuf::from(path);
    }
    PathBuf::from(ENGINE_INSTALL_BIN)
}

pub(crate) fn staged_bin() -> PathBuf {
    #[cfg(feature = "test-facade")]
    if let Some(path) = env::var_os("HARMONIA_TEST_ENGINE_STAGED_BIN") {
        return PathBuf::from(path);
    }
    engine_source_root().join("target/release/harmonia")
}
