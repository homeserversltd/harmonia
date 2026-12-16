use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::{fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt}, io::AsRawFd};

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

pub(crate) fn resolve_for_url(url: &str) -> Outcome {
    resolve_for_url_at(url, Path::new(ROOT_PLANE_FORGEJO_CREDENTIAL), ESTATE_FORGEJO_HOST)
}

pub(crate) fn resolve_for_url_at(url: &str, path: &Path, estate_host: &str) -> Outcome {
    let Some(host) = url_host(url) else {
        return Outcome::Absent;
    };
    if host != estate_host {
        return Outcome::Absent;
    }
    if path == Path::new(ROOT_PLANE_FORGEJO_CREDENTIAL) {
        match read_vault_credential("forgejo_token") {
            Ok(Some(credential)) => return Outcome::Present {
                username: credential.username,
                token: credential.token,
            },
            Ok(None) => {},
            Err(()) => return Outcome::Err("forgejo-vault-unavailable".into()),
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
fn quiet_command(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::null())
        .stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

// Only entries inside the directory created by this invocation are touched.
#[cfg(unix)]
fn wipe_entries(dir: &Path) -> std::io::Result<()> {
    let mut failed = false;
    for entry in fs::read_dir(dir)? {
        let entry = match entry { Ok(entry) => entry, Err(_) => { failed = true; continue; } };
        let path = entry.path();
        let kind = match entry.file_type() { Ok(kind) => kind, Err(_) => { failed = true; continue; } };
        if kind.is_dir() {
            if wipe_entries(&path).is_err() { failed = true; }
            if fs::remove_dir(&path).is_err() { failed = true; }
        } else {
            if kind.is_file() {
                let wiped = (|| -> std::io::Result<()> {
                    let mut file = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)?;
                    let meta = file.metadata()?;
                    if !meta.is_file() { return Err(std::io::ErrorKind::InvalidData.into()); }
                    let mut remaining = meta.len();
                    let zeros = [0u8; 8192];
                    while remaining > 0 {
                        let n = remaining.min(zeros.len() as u64) as usize;
                        file.write_all(&zeros[..n])?;
                        remaining -= n as u64;
                    }
                    file.flush()
                })();
                if wiped.is_err() { failed = true; }
            }
            if fs::remove_file(&path).is_err() { failed = true; }
        }
    }
    if failed { Err(std::io::ErrorKind::Other.into()) } else { Ok(()) }
}

#[cfg(unix)]
struct Exchange { mounted: bool, owned: bool }

#[cfg(unix)]
impl Exchange {
    fn cleanup(&mut self) -> bool {
        if !self.owned { return true; }
        let path = Path::new("/mnt/keyexchange");
        let wiped = wipe_entries(path).is_ok();
        let unmounted = !self.mounted
            || quiet_command("/usr/bin/umount", &["/mnt/keyexchange"])
            || fs::read_to_string("/proc/self/mountinfo").map(|info| {
                !info.lines().any(|line| line.split_whitespace().nth(4) == Some("/mnt/keyexchange"))
            }).unwrap_or(false);
        if unmounted { self.mounted = false; }
        let removed = unmounted && fs::remove_dir(path).is_ok();
        if removed { self.owned = false; }
        wiped && unmounted && removed
    }
}

#[cfg(unix)]
impl Drop for Exchange {
    fn drop(&mut self) { let _ = self.cleanup(); }
}

#[cfg(unix)]
fn read_vault_credential(service: &str) -> Result<Option<Credential>, ()> {
    if service != "forgejo_token" { return Err(()); }
    for path in ["/vault/.keys/forgejo_token.key", "/vault/keyman/keyman", "/root/key/skeleton.key"] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.is_file() => {},
            _ => return Err(()),
        }
    }
    let lock = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/root/key/skeleton.key").map_err(|_| ())?;
    if !lock.metadata().map_err(|_| ())?.is_file() { return Err(()); }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 { return Err(()); }
    fs::DirBuilder::new().mode(0o700).create("/mnt/keyexchange").map_err(|_| ())?;
    let mut exchange = Exchange { mounted: false, owned: true };
    let mut result = (|| {
        // A failed mount command may still have mounted; cleanup must attempt umount.
        exchange.mounted = true;
        if !quiet_command("/usr/bin/mount", &["-t", "tmpfs", "-o", "size=1m,mode=0700", "tmpfs", "/mnt/keyexchange"]) { return Err(()); }
        if !quiet_command("/vault/keyman/keyman", &["export", "--scoped", service]) { return Err(()); }
        let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open("/mnt/keyexchange/forgejo_token").map_err(|_| ())?;
        if !file.metadata().map_err(|_| ())?.is_file() { return Err(()); }
        let mut bytes = SecretBytes(Vec::with_capacity(1_048_577));
        file.take(1_048_577).read_to_end(&mut bytes.0).map_err(|_| ())?;
        if bytes.0.len() > 1_048_576 { return Err(()); }
        let contents = std::str::from_utf8(&bytes.0).map_err(|_| ())?;
        let field = |name: &str| contents.lines().find_map(|line| {
            let value = line.trim().strip_prefix(name)?.trim();
            let value = if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
                &value[1..value.len()-1]
            } else if value.starts_with('"') || value.ends_with('"') { return None; } else { value };
            (!value.is_empty()).then_some(value)
        });
        let token = field("password=").ok_or(())?.to_owned();
        let username = field("username=").unwrap_or(DEFAULT_FORGEJO_USERNAME).to_owned();
        Ok(Some(Credential { username, token }))
    })();
    if !exchange.cleanup() {
        if let Ok(Some(credential)) = &mut result {
            for byte in unsafe { credential.token.as_bytes_mut() } {
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
        return Err(());
    }
    result
}

#[cfg(not(unix))]
fn read_vault_credential(_service: &str) -> Result<Option<Credential>, ()> { Ok(None) }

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
    match resolve_for_url(url) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::NamedTempFile;

    fn fixture(contents: &str, mode: u32) -> NamedTempFile {
        let file = NamedTempFile::new().unwrap();
        fs::write(file.path(), contents).unwrap();
        let mut permissions = fs::metadata(file.path()).unwrap().permissions();
        permissions.set_mode(mode);
        fs::set_permissions(file.path(), permissions).unwrap();
        file
    }

    #[test]
    fn forgejo_credential_contract_resolver_table_present_absent_permissive_empty_default_username() {
        let present = fixture("FORGEJO_TOKEN=secret
FORGEJO_USERNAME=builder
", 0o600);
        assert_eq!(
            resolve_for_url_at("https://git.home.arpa/api/v1", present.path(), "git.home.arpa"),
            Outcome::Present {
                username: "builder".into(),
                token: "secret".into()
            }
        );
        let absent = present.path().with_extension("absent");
        assert_eq!(
            resolve_for_url_at("https://git.home.arpa/api/v1", &absent, "git.home.arpa"),
            Outcome::Absent
        );
        assert_eq!(
            resolve_for_url_at("https://foreign.example/api/v1", present.path(), "git.home.arpa"),
            Outcome::Absent
        );
        let permissive = fixture("FORGEJO_TOKEN=secret
", 0o644);
        assert_eq!(resolve_path(permissive.path()), Outcome::Err("forgejo-credential-permissive".into()));
        let empty = fixture("FORGEJO_TOKEN=
", 0o600);
        assert_eq!(resolve_path(empty.path()), Outcome::Err("forgejo-token-empty".into()));
        let default_username = fixture("FORGEJO_TOKEN=secret
", 0o600);
        assert_eq!(resolve_path(default_username.path()), Outcome::Present { username: "owner".into(), token: "secret".into() });
        let bare_token = fixture("
  bare-secret  
", 0o600);
        assert_eq!(resolve_path(bare_token.path()), Outcome::Present { username: "owner".into(), token: "bare-secret".into() });
        assert_eq!(read_token(bare_token.path()), Ok("bare-secret".into()));
        println!("trace forgejo-credential resolver credential=present token=redacted");
        println!("trace forgejo-credential resolver credential=absent anonymous");
    }

    #[test]
    fn forgejo_credential_contract_never_accepts_foreign_host() {
        let present = fixture("FORGEJO_TOKEN=secret
", 0o600);
        assert_eq!(resolve_for_url_at("https://git.home.arpa.evil/api/v1", present.path(), "git.home.arpa"), Outcome::Absent);
        assert_eq!(url_host("https://git.home.arpa:443/api/v1").as_deref(), Some("git.home.arpa"));
    }
}
