use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const ROOT_PLANE_FORGEJO_CREDENTIAL: &str = "/etc/default/forgejo";
pub const ESTATE_FORGEJO_HOST: &str = "git.home.arpa";
pub const DEFAULT_FORGEJO_USERNAME: &str = "owner";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Credential {
    pub(crate) username: String,
    pub(crate) token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Present { username: String, token: String },
    Absent,
    Err(String),
}

#[derive(Clone, Copy)]
enum VaultError {
    PermissionDenied,
    Unavailable,
}

impl From<std::io::Error> for VaultError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Unavailable,
        }
    }
}

impl VaultError {
    fn outcome(self) -> Outcome {
        let signal = match self {
            Self::PermissionDenied => "forgejo-vault-permission-denied",
            Self::Unavailable => "forgejo-vault-unavailable",
        };
        Outcome::Err(signal.into())
    }
}

pub(crate) fn resolve_for_url(url: &str) -> Outcome {
    resolve_for_url_with_route(url, false)
}

pub(crate) fn resolve_for_url_with_route(url: &str, own_forge: bool) -> Outcome {
    if !own_forge {
        return resolve_for_url_at(url, Path::new(ROOT_PLANE_FORGEJO_CREDENTIAL), ESTATE_FORGEJO_HOST);
    }
    if url_host(url).as_deref() != Some(ESTATE_FORGEJO_HOST) {
        return Outcome::Absent;
    }
    match resolve_own_vault_credential() {
        Ok(Some(credential)) => Outcome::Present {
            username: credential.username,
            token: credential.token,
        },
        Ok(None) => Outcome::Absent,
        Err(error) => error.outcome(),
    }
}

pub(crate) fn resolve_for_url_at(url: &str, path: &Path, estate_host: &str) -> Outcome {
    let Some(host) = url_host(url) else {
        return Outcome::Absent;
    };
    if host != estate_host {
        return Outcome::Absent;
    }
    if path == Path::new(ROOT_PLANE_FORGEJO_CREDENTIAL) && host == ESTATE_FORGEJO_HOST {
        match resolve_vault_credential() {
            Ok(Some(credential)) => return Outcome::Present {
                username: credential.username,
                token: credential.token,
            },
            Ok(None) => {},
            Err(error) => return error.outcome(),
        }
    }
    resolve_path(path)
}

#[cfg(unix)]
struct SecretBytes(Vec<u8>);

#[cfg(unix)]
impl Drop for SecretBytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
fn quiet_command(program: &str, args: &[&str]) -> Result<(), VaultError> {
    let status = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::null())
        .stderr(Stdio::null()).status()?;
    if status.success() { Ok(()) } else { Err(VaultError::Unavailable) }
}

#[cfg(unix)]
const FORGEJO_SLOTS: [&str; 9] = [
    "forgejo_token", "forgejo_token_1", "forgejo_token_2", "forgejo_token_3",
    "forgejo_token_4", "forgejo_token_5", "forgejo_token_6", "forgejo_token_7",
    "forgejo_token_8",
];

#[cfg(unix)]
#[derive(Clone, Copy)]
enum SlotSelection {
    Selected(&'static str),
    AllRejected,
    FallbackFirst,
}

#[cfg(unix)]
static SLOT_SELECTION: OnceLock<SlotSelection> = OnceLock::new();
#[cfg(unix)]
static SELECTION_ATTEMPTS: Mutex<u8> = Mutex::new(0);
#[cfg(unix)]
const MAX_SELECTION_ATTEMPTS: u8 = 2;

#[cfg(unix)]
fn regular_file_present(path: &Path) -> Result<bool, VaultError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(VaultError::Unavailable),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn resolve_own_vault_credential() -> Result<Option<Credential>, VaultError> {
    for path in ["/vault/keyman/keyman", "/root/key/skeleton.key"] {
        if !regular_file_present(Path::new(path))? { return Ok(None); }
    }
    read_vault_credential("forgejo_token")
}

#[cfg(not(unix))]
fn resolve_own_vault_credential() -> Result<Option<Credential>, VaultError> { Ok(None) }

#[cfg(unix)]
fn resolve_vault_credential() -> Result<Option<Credential>, VaultError> {
    for path in ["/vault/keyman/keyman", "/root/key/skeleton.key"] {
        if !regular_file_present(Path::new(path))? { return Ok(None); }
    }
    let mut present = Vec::new();
    for slot in FORGEJO_SLOTS {
        let path = Path::new("/vault/.keys").join(format!("{slot}.key"));
        if regular_file_present(&path)? { present.push(slot); }
    }
    match present.len() {
        0 => return Ok(None),
        1 => return read_vault_credential(present[0]),
        _ => {},
    }

    // Serialize selection so concurrent callers cannot repeat the probe sequence.
    let mut attempts = SELECTION_ATTEMPTS.lock().map_err(|_| VaultError::Unavailable)?;
    match SLOT_SELECTION.get() {
        Some(SlotSelection::Selected(slot)) => read_vault_credential(slot),
        Some(SlotSelection::AllRejected) => Ok(None),
        Some(SlotSelection::FallbackFirst) => first_readable(&present),
        None => {
            if *attempts >= MAX_SELECTION_ATTEMPTS {
                return Err(VaultError::Unavailable);
            }
            *attempts += 1;
            let (selection, selected_credential) = match select_slot(&present) {
                Ok(selection) => selection,
                Err(SelectionError::Transient) => return Err(VaultError::Unavailable),
                Err(SelectionError::Permanent(error)) => {
                    *attempts = MAX_SELECTION_ATTEMPTS;
                    return Err(error);
                }
            };
            SLOT_SELECTION.set(selection).map_err(|_| VaultError::Unavailable)?;
            match selection {
                SlotSelection::Selected(_) => Ok(selected_credential),
                SlotSelection::AllRejected => Ok(None),
                SlotSelection::FallbackFirst => first_readable(&present),
            }
        }
    }
}

#[cfg(unix)]
fn first_readable(present: &[&'static str]) -> Result<Option<Credential>, VaultError> {
    let mut failure = VaultError::Unavailable;
    for slot in present {
        match read_vault_credential(slot) {
            Ok(Some(credential)) => return Ok(Some(credential)),
            Err(VaultError::PermissionDenied) => failure = VaultError::PermissionDenied,
            _ => {},
        }
    }
    Err(failure)
}

#[cfg(unix)]
enum SelectionError { Transient, Permanent(VaultError) }

#[cfg(unix)]
impl From<VaultError> for SelectionError {
    fn from(error: VaultError) -> Self { Self::Permanent(error) }
}

#[cfg(unix)]
impl From<std::io::Error> for SelectionError {
    fn from(error: std::io::Error) -> Self {
        use std::io::ErrorKind::*;
        match error.kind() {
            BrokenPipe | Interrupted | TimedOut | WouldBlock => Self::Transient,
            _ => Self::Permanent(error.into()),
        }
    }
}

#[cfg(unix)]
fn select_slot(present: &[&'static str]) -> Result<(SlotSelection, Option<Credential>), SelectionError> {
    for &slot in present {
        let credential = read_vault_credential(slot)?.ok_or(VaultError::Unavailable)?;
        // The probe's temporary token and curl configuration are zeroized on drop.
        let mut token = SecretBytes(credential.token.into_bytes());
        match probe_forge(&token.0)? {
            Probe::Accepted => {
                let token = String::from_utf8(std::mem::take(&mut token.0)).map_err(|_| VaultError::Unavailable)?;
                return Ok((SlotSelection::Selected(slot), Some(Credential {
                    username: credential.username, token,
                })));
            },
            Probe::Rejected => {},
            Probe::Offline => return Ok((SlotSelection::FallbackFirst, None)),
        }
    }
    Ok((SlotSelection::AllRejected, None))
}

#[cfg(unix)]
enum Probe { Accepted, Rejected, Offline }

#[cfg(unix)]
fn probe_forge(token: &[u8]) -> Result<Probe, SelectionError> {
    if token.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Err(VaultError::Unavailable.into());
    }
    let mut config = SecretBytes(Vec::with_capacity(token.len().saturating_mul(2) + 40));
    config.0.extend_from_slice(b"header = \"Authorization: token ");
    for &byte in token {
        if matches!(byte, b'\\' | b'\"') { config.0.push(b'\\'); }
        config.0.push(byte);
    }
    config.0.extend_from_slice(b"\"\n");
    let mut child = Command::new("/usr/bin/curl")
        .args(["--disable", "--silent", "--proto", "=https", "--proto-redir", "=https",
            "--connect-timeout", "3", "--max-time", "5", "--cacert",
            "/etc/ssl/certs/ca-certificates.crt", "--output", "/dev/null",
            "--write-out", "%{http_code}", "--config", "-", "--url",
            "https://git.home.arpa/api/v1/user"])
        .env_remove("CURL_CA_BUNDLE").env_remove("SSL_CERT_FILE").env_remove("SSL_CERT_DIR")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let written = child.stdin.take().ok_or(VaultError::Unavailable)?.write_all(&config.0);
    let output = child.wait_with_output()?;
    if output.stdout == b"000" {
        // A closed stdin pipe can be a side effect of an already completed
        // transport failure; keep the established Offline selection in that case.
        return Ok(Probe::Offline);
    }
    written?;
    if !output.status.success() { return Err(VaultError::Unavailable.into()); }
    match output.stdout.as_slice() {
        b"200" | b"403" => Ok(Probe::Accepted),
        b"401" => Ok(Probe::Rejected),
        b"502" | b"503" => Err(SelectionError::Transient),
        _ => Err(VaultError::Unavailable.into()),
    }
}

#[cfg(not(unix))]
fn resolve_vault_credential() -> Result<Option<Credential>, VaultError> { Ok(None) }

#[cfg(unix)]
fn read_vault_credential(service: &str) -> Result<Option<Credential>, VaultError> {
    if !FORGEJO_SLOTS.contains(&service) { return Err(VaultError::Unavailable); }
    let key_path = Path::new("/vault/.keys").join(format!("{service}.key"));
    if !regular_file_present(&key_path)? { return Ok(None); }
    quiet_command("/vault/keyman/keyman", &["export", service])?;
    let exchange_path = Path::new("/mnt/keyexchange").join(service);
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(exchange_path)?;
    if !file.metadata()?.is_file() { return Err(VaultError::Unavailable); }
    let mut bytes = SecretBytes(Vec::with_capacity(1_048_577));
    file.take(1_048_577).read_to_end(&mut bytes.0)?;
    if bytes.0.len() > 1_048_576 { return Err(VaultError::Unavailable); }
    let contents = std::str::from_utf8(&bytes.0).map_err(|_| VaultError::Unavailable)?;
    let field = |name: &str| contents.lines().find_map(|line| {
        let value = line.trim().strip_prefix(name)?.trim();
        let value = if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
            &value[1..value.len()-1]
        } else if value.starts_with('"') || value.ends_with('"') { return None; } else { value };
        (!value.is_empty()).then_some(value)
    });
    let token = field("password=").ok_or(VaultError::Unavailable)?.to_owned();
    let username = field("username=").unwrap_or(DEFAULT_FORGEJO_USERNAME).to_owned();
    Ok(Some(Credential { username, token }))
}

pub(crate) fn resolve_path(path: &Path) -> Outcome {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Outcome::Absent,
        Err(_) => return Outcome::Err("forgejo-credential-unavailable".into()),
    };
    if !metadata.is_file() {
        return Outcome::Err("forgejo-credential-not-regular-file".into());
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Outcome::Err("forgejo-credential-permissive".into());
    }
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(_) => return Outcome::Err("forgejo-credential-unreadable".into()),
    };
    parse(&contents)
}

/// Preserve the legacy token-file grammar: the first nonempty bare line is a
/// token, as is the first nonempty FORGEJO_TOKEN assignment.
pub(crate) fn read_token(path: &Path) -> Result<String, String> {
    let contents = fs::read_to_string(path)
        .map_err(|err| format!("forgejo-token-unavailable {}: {err}", path.display()))?;
    token_from_contents(&contents)
        .ok_or_else(|| format!("forgejo-token-empty {}", path.display()))
}

fn token_from_contents(contents: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let value = line.trim();
        if value.is_empty() {
            return None;
        }
        value
            .strip_prefix("FORGEJO_TOKEN=")
            .map(str::trim)
            .or((!value.contains('=')).then_some(value))
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
    })
}

pub(crate) fn credential_for_url(url: &str) -> Result<Option<Credential>, String> {
    credential_for_url_with_route(url, false)
}

pub(crate) fn credential_for_url_with_route(url: &str, own_forge: bool) -> Result<Option<Credential>, String> {
    match resolve_for_url_with_route(url, own_forge) {
        Outcome::Present { username, token } => Ok(Some(Credential { username, token })),
        Outcome::Absent => Ok(None),
        Outcome::Err(reason) => Err(reason),
    }
}

pub(crate) fn url_host(url: &str) -> Option<String> {
    let (_, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next()?.trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn parse(contents: &str) -> Outcome {
    let username = contents.lines().find_map(|line| {
        line.trim()
            .strip_prefix("FORGEJO_USERNAME=")
            .map(str::trim)
            .filter(|username| !username.is_empty())
            .map(str::to_owned)
    });
    let Some(token) = token_from_contents(contents) else {
        return Outcome::Err("forgejo-token-empty".into());
    };
    Outcome::Present {
        username: username.unwrap_or_else(|| DEFAULT_FORGEJO_USERNAME.to_owned()),
        token,
    }
}
