// The Harmonia engine atoms: ask, do, compare, attest.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
pub mod aur;
pub mod command;
pub mod comparison;
pub mod declaration;
pub(crate) mod envelope;
pub mod files;
pub mod forge_credential;
pub mod git_artifact;
pub mod health;
pub mod package;
pub(crate) use r#do::projectio;
pub mod systemd;
pub(crate) mod touch;
#[path = "tree-hash.rs"]
pub(crate) mod tree_hash;
#[path = "ask/index.rs"]
pub(crate) mod ask;
#[path = "attest/index.rs"]
pub(crate) mod attest;
#[path = "do/index.rs"]
pub(crate) mod r#do;
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FileObservation {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CommandObservation {
    pub program: String,
    pub args: Vec<String>,
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnitObservation {
    pub unit: String,
    pub active: bool,
    pub enabled: bool,
    pub state: String,
    pub active_query: CommandObservation,
    pub enabled_query: CommandObservation,
    pub show_query: CommandObservation,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct HttpObservation {
    pub url: String,
    pub reachable: bool,
    pub status: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Drift {
    Current,
    File {
        expected_sha256: String,
        actual_sha256: Option<String>,
    },
    Command {
        expected_code: i32,
        actual_code: Option<i32>,
    },
    Unit {
        expected: String,
        actual: String,
    },
    Http {
        expected_status: u16,
        actual_status: Option<u16>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Receipt {
    pub atom: String,
    pub ok: bool,
    pub drift: Drift,
    pub message: String,
}
pub(crate) fn file_sha256(bytes: &[u8]) -> String {
    let mut d = Sha256::new();
    d.update(bytes);
    format!("{:x}", d.finalize())
}
pub(crate) fn ask_file(path: &Path) -> Result<FileObservation, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| format!("ask-file-open: {e}"))?
        .read_to_end(&mut bytes)
        .map_err(|e| format!("ask-file-read: {e}"))?;
    Ok(FileObservation {
        path: path.to_path_buf(),
        sha256: file_sha256(&bytes),
        bytes,
    })
}
