//! Harmonia's keyed application state. No receipt or envelope is stored here.
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata, OpenOptions};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use super::proposal_feed::{Interactable, InteractablesFeed, make_feed};
use crate::ledger::{CompletionDeed, CompletionDisposition, ConfigCustodyUpdate, ConfigNotice, ConfigProposal, RollbackNodeRow, RollbackPointerRow, RollbackPress, RollbackRows, DATABASE};
const ENTRY: &str = "harmonia.ledger.entry.v1";
const PAGE: &str = "caduceus.receipts.ledger.v1";
const PROPOSAL_IDENTITY_MIGRATION: &str = "proposal-product-identity-v1";
const PROPOSAL_DOCUMENT_MIGRATION: &str = "proposal-documents-v1";
const PROPOSAL_SCRUB_PENDING: &str = "proposal-identity-scrub-pending-v1";
const PROPOSAL_CONFIG_FK_MIGRATION: &str = "proposal-config-fk-cascade-v1";
const LOGICAL_DEED_KEY_MIGRATION: &str = "completion-deed-logical-key-v1";
const SCHEMA_VERSION: i64 = 2;
const STATE_QUARANTINE_TABLE: &str = "CREATE TABLE IF NOT EXISTS state_quarantine (
    id INTEGER PRIMARY KEY CHECK(id=1), quarantined_at INTEGER NOT NULL,
    backup_path BLOB NOT NULL, active INTEGER NOT NULL CHECK(active=1));";
const PROPOSAL_FEED: &str = "harmonia";
const PROPOSALS_TABLE: &str = "CREATE TABLE IF NOT EXISTS proposals (
    feed_id TEXT NOT NULL, id TEXT NOT NULL, module_id TEXT NOT NULL,
    kind TEXT NOT NULL, target_path TEXT, reference_source_path TEXT,
    live_sha TEXT, reference_sha TEXT, silenced INTEGER NOT NULL,
    has_run INTEGER NOT NULL, PRIMARY KEY(feed_id,id));";
const CONFIG_PROPOSALS_TABLE: &str = "CREATE TABLE IF NOT EXISTS proposal_config (
    feed_id TEXT NOT NULL, id TEXT NOT NULL, config_state TEXT NOT NULL,
    source BLOB NOT NULL, PRIMARY KEY(feed_id,id),
    FOREIGN KEY(feed_id,id) REFERENCES proposals(feed_id,id) ON DELETE CASCADE);";

fn database_error(error: rusqlite::Error) -> String {
    format!("harmonia-state-database-failed: {error}")
}

fn missing_schema(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::SqliteFailure(code, Some(message))
        if code.extended_code == rusqlite::ffi::SQLITE_ERROR
            && (message.starts_with("no such table: ") || message.starts_with("no such column: ")))
}

fn enable_foreign_keys(connection: &Connection) -> Result<(), String> {
    connection.pragma_update(None, "foreign_keys", "ON").map_err(database_error)?;
    let enabled: bool = connection.pragma_query_value(None, "foreign_keys", |row| row.get(0))
        .map_err(database_error)?;
    if enabled { Ok(()) } else { Err("harmonia-state-foreign-keys-disabled".into()) }
}

fn enable_wal(connection: &Connection) -> Result<(), String> {
    let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .map_err(database_error)?;
    if mode.eq_ignore_ascii_case("wal") { Ok(()) }
    else { Err(format!("harmonia-state-wal-unavailable mode={mode}")) }
}

fn persist_wal_files(connection: &Connection) -> Result<(), String> {
    // SQLite documents that this setting keeps both -wal and -shm after the
    // last close; read-only clients need those files when they cannot create
    // directory entries. It cannot repair missing or unreadable sidecars.
    let mut enabled = 1i32;
    // The live connection owns the handle throughout these synchronous calls.
    let handle = unsafe { connection.handle() };
    let result = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            handle,
            b"main\0".as_ptr().cast(),
            rusqlite::ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&mut enabled as *mut i32).cast(),
        )
    };
    if result != rusqlite::ffi::SQLITE_OK || enabled != 1 {
        let detail = unsafe {
            let message = rusqlite::ffi::sqlite3_errmsg(handle);
            if message.is_null() { "SQLite returned no error detail".to_owned() }
            else { std::ffi::CStr::from_ptr(message).to_string_lossy().into_owned() }
        };
        return Err(format!("harmonia-state-wal-persist-failed code={result} enabled={enabled}: {detail}"));
    }
    Ok(())
}

fn public_wal_sidecar_modes(database: &Path) -> Result<(), String> {
    for suffix in ["-wal", "-shm"] {
        let mut name = database.as_os_str().to_owned();
        name.push(suffix);
        let path = PathBuf::from(name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => public_mode(&path, 0o644)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(format!("harmonia-state-sidecar-observe-failed: {error}")),
        }
    }
    Ok(())
}

pub(crate) fn database_path() -> PathBuf {
    std::env::var_os("HARMONIA_STATE_DATABASE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DATABASE))
}

fn is_cantopen(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::SqliteFailure(code, _)
        if code.code == rusqlite::ErrorCode::CannotOpen)
}

fn database_uri(database: &Path, read_only: bool, protect_shm: bool) -> Result<String, String> {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    let absolute = std::path::absolute(database)
        .map_err(|error| format!("harmonia-state-path-failed: {error}"))?;
    let mut uri = String::from("file:");
    for byte in absolute.as_os_str().as_bytes().iter().copied() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~') {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").map_err(|error| error.to_string())?;
        }
    }
    // Only pass readonly_shm=1 when -shm already exists: SQLite's Unix VFS
    // returns SQLITE_CANTOPEN when -shm is absent under readonly_shm=1.
    // Never use immutable=1, which would bypass concurrent WAL changes.
    uri.push_str(if read_only { "?mode=ro" } else { "?mode=rw" });
    if protect_shm { uri.push_str("&readonly_shm=1"); }
    Ok(uri)
}

fn open_reader_connection(database: &Path, protect_shm: bool) -> Result<Result<Option<Connection>, rusqlite::Error>, String> {
    let uri = database_uri(database, true, protect_shm)?;
    let connection = match Connection::open_with_flags(
        uri, OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_URI,
    ) {
        Ok(connection) => connection,
        Err(error) => return Ok(Err(error)),
    };
    if let Err(error) = connection.busy_timeout(Duration::from_secs(5)) { return Ok(Err(error)); }
    if let Err(error) = connection.pragma_update(None, "foreign_keys", "ON") { return Ok(Err(error)); }
    let enabled: bool = match connection.pragma_query_value(None, "foreign_keys", |row| row.get(0)) {
        Ok(enabled) => enabled,
        Err(error) => return Ok(Err(error)),
    };
    if !enabled { return Err("harmonia-state-foreign-keys-disabled".into()); }
    // An incomplete store is absence, not a failed convergence run.
    for query in [
        "SELECT ledger_sequence,run_id,module_id,profile_id,module_version,ok,changed,operation_count,first_missing_signal,recorded_at,receipt_ref,profile_identity,step,error FROM ledger LIMIT 0",
        "SELECT feed_id,id,module_id,kind,target_path,reference_source_path,live_sha,reference_sha,silenced,has_run FROM proposals LIMIT 0",
        "SELECT id FROM migrations LIMIT 0",
    ] {
        match connection.prepare(query) {
            Ok(_) => (),
            Err(error) if missing_schema(&error) => return Ok(Ok(None)),
            Err(error) => return Ok(Err(error)),
        }
    }
    Ok(Ok(Some(connection)))
}

pub(crate) fn reader() -> Result<Option<Connection>, String> {
    let database = database_path();
    match crate::atoms::ask::path_kind(&database) {
        Ok(None) => return Ok(None),
        Err(error) => return Err(format!("harmonia-state-observe-failed: {error}")),
        Ok(Some(crate::atoms::ask::PathKind::RegularFile)) => {}
        Ok(Some(_)) => return Err("harmonia-state-not-regular".into()),
    }
    let shm_exists = database_identity(&suffixed(&database, "-shm"))?.is_some();
    if shm_exists {
        match open_reader_connection(&database, true)? {
            Ok(connection) => return Ok(connection),
            Err(error) if is_cantopen(&error) => {}
            Err(error) => return Err(database_error(error)),
        }
    }
    let connection = open_reader_connection(&database, false)?.map_err(database_error)?;
    let _ = public_wal_sidecar_modes(&database);
    Ok(connection)
}

fn public_mode(path: &Path, mode: u32) -> Result<(), String> {
    crate::atoms::attest::ensure_engine_mode_if_needed(path, mode)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DatabaseIdentity {
    device: u64,
    inode: u64,
}

impl DatabaseIdentity {
    fn from_metadata(metadata: &Metadata) -> Result<Self, String> {
        if !metadata.is_file() { return Err("harmonia-state-not-regular".into()); }
        Ok(Self { device: metadata.dev(), inode: metadata.ino() })
    }
}

struct InitializedDatabase {
    identity: DatabaseIdentity,
    // Keep the inode from being recycled while this cache entry exists. An
    // O_PATH descriptor does not participate in SQLite's POSIX file locks.
    _pin: File,
}

fn database_identity(path: &Path) -> Result<Option<DatabaseIdentity>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => DatabaseIdentity::from_metadata(&metadata).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("harmonia-state-observe-failed: {error}")),
    }
}

static INITIALIZED: Mutex<BTreeMap<PathBuf, InitializedDatabase>> = Mutex::new(BTreeMap::new());

pub(crate) fn writer() -> Result<Connection, String> {

    let database = database_path();
    let parent = database.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    // Preserve the public-mode refusal even though the directory helper now
    // refuses a symlink before public_mode is reached.
    if matches!(crate::atoms::ask::path_kind(parent), Ok(Some(crate::atoms::ask::PathKind::Symlink))) {
        return Err("harmonia-state-symlink-refused".into());
    }
    crate::atoms::attest::ensure_engine_dir(parent).map_err(|error| format!("harmonia-state-parent-failed: {error}"))?;
    public_mode(parent, 0o755)?;
    // Serialize the first open and migration, not callers' write transactions.
    let mut initialized = INITIALIZED.lock().map_err(|_| "harmonia-state-init-lock-poisoned")?;
    let before = database_identity(&database)?;
    if before.is_none() && latest_quarantine_backup(&database)?.is_some() {
        return Err("harmonia-state-quarantine-incomplete: apply required".into());
    }
    // Forget a missing or replaced file before opening, even if open fails.
    if initialized.get(&database).is_some_and(|entry| Some(entry.identity) != before) {
        initialized.remove(&database);
    }
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    if before.is_none() { flags |= OpenFlags::SQLITE_OPEN_CREATE; }
    let mut connection = Connection::open_with_flags(&database, flags).map_err(database_error)?;
    connection.busy_timeout(Duration::from_secs(5)).map_err(database_error)?;
    enable_foreign_keys(&connection)?;
    connection.pragma_update(None, "secure_delete", "ON").map_err(database_error)?;
    public_mode(&database, 0o644)?;
    let identity = database_identity(&database)?.ok_or("harmonia-state-missing-after-open")?;
    if before.is_some_and(|before| before != identity) {
        return Err("harmonia-state-replaced-during-open".into());
    }
    let needs_init = !initialized.contains_key(&database);
    let pin = if needs_init {
        let pin = OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(&database).map_err(|error| format!("harmonia-state-pin-failed: {error}"))?;
        let pinned = pin.metadata().map_err(|error| format!("harmonia-state-pin-stat-failed: {error}"))?;
        if DatabaseIdentity::from_metadata(&pinned)? != identity {
            return Err("harmonia-state-replaced-during-open".into());
        }
        Some(pin)
    } else { None };
    enable_wal(&connection)?;
    persist_wal_files(&connection)?;
    public_wal_sidecar_modes(&database)?;
    if let Some(pin) = pin {
        initialize_schema(&mut connection)?;
        if database_identity(&database)? != Some(identity) {
            return Err("harmonia-state-replaced-during-init".into());
        }
        initialized.insert(database.clone(), InitializedDatabase { identity, _pin: pin });
    }
    public_wal_sidecar_modes(&database)?;
    Ok(connection)
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn quarantine_parent(database: &Path) -> &Path {
    database.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}

// The backup itself witnesses an interrupted quarantine if the canonical name
// is absent. Never let an ordinary writer create an unheld store in that gap.
fn latest_quarantine_backup(database: &Path) -> Result<Option<(u64, PathBuf)>, String> {
    let Some(name) = database.file_name() else { return Err("harmonia-state-path-failed".into()); };
    let mut prefix = name.as_bytes().to_vec();
    prefix.extend(b".corrupt.");
    let entries = match std::fs::read_dir(quarantine_parent(database)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(quarantine_error(error)),
    };
    let mut latest = None;
    for entry in entries {
        let entry = entry.map_err(quarantine_error)?;
        let name = entry.file_name();
        let Some(stamp) = name.as_bytes().strip_prefix(prefix.as_slice())
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.parse::<u64>().ok()) else { continue; };
        if &name.as_bytes()[prefix.len()..] != stamp.to_string().as_bytes() { continue; }
        if !entry.file_type().map_err(quarantine_error)?.is_file() {
            return Err("harmonia-state-quarantine-backup-not-regular".into());
        }
        if latest.as_ref().is_none_or(|(previous, _)| stamp > *previous) {
            latest = Some((stamp, entry.path()));
        }
    }
    Ok(latest)
}

fn quarantine_error(error: impl std::fmt::Display) -> String {
    format!("harmonia-state-quarantine-failed: {error}")
}

fn rename_without_replacing(from: &Path, to: &Path) -> Result<(), String> {
    let from = std::ffi::CString::new(from.as_os_str().as_bytes()).map_err(quarantine_error)?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes()).map_err(quarantine_error)?;
    // Quarantine never overwrites an earlier preimage, including a collision
    // with another quarantine in the same second.
    if unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
        return Err(quarantine_error(std::io::Error::last_os_error()));
    }
    Ok(())
}

// Keep the typed SQLite result until the repair decision. In particular, check
// user_version before WAL enable or schema inspection can fail on a newer DB.
fn probe_state(uri: &str) -> rusqlite::Result<i64> {
    // A writable SQLite connection can truncate/rebuild the existing shm
    // during its first query. Protect existing sidecars via readonly_shm and
    // no close checkpoint, but let SQLite open a new WAL when none exists.
    let connection = Connection::open_with_flags(uri,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_URI)?;
    if connection.is_readonly(rusqlite::DatabaseName::Main)? {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY), None,
        ));
    }
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version <= SCHEMA_VERSION {
        connection.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))?;
        connection.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
    }
    Ok(version)
}

/// Apply only, under the engine-run lock, before reading rollback rows.
pub(crate) fn quarantine_corrupt_state_if_needed() -> Result<Option<PathBuf>, String> {
    let database = database_path();
    let parent = quarantine_parent(&database);
    if matches!(crate::atoms::ask::path_kind(parent), Ok(Some(crate::atoms::ask::PathKind::Symlink))) {
        return Err("harmonia-state-symlink-refused".into());
    }
    let mut initialized = INITIALIZED.lock().map_err(|_| "harmonia-state-init-lock-poisoned")?;
    let identity = database_identity(&database)?;
    let observe_sidecars = || {
        let mut sidecars = Vec::new();
        for (live, saved) in [("-wal", ".wal"), ("-shm", ".shm")] {
            let path = suffixed(&database, live);
            if let Some(identity) = database_identity(&path)? {
                sidecars.push((path, saved, identity));
            }
        }
        Ok::<_, String>(sidecars)
    };
    let mut sidecars = observe_sidecars()?;
    let (stamp, backup) = if let Some(identity) = identity {
        let has_shm = sidecars.iter().any(|(_, suffix, _)| *suffix == ".shm");
        let probe = match probe_state(&database_uri(&database, false, has_shm)?) {
            Err(error) if has_shm && is_cantopen(&error) => probe_state(&database_uri(&database, false, false)?),
            result => result,
        };
        match probe {
            Ok(version) if version > SCHEMA_VERSION => return Err(format!("harmonia-state-schema-newer version={version}")),
            Ok(_) => {
                if !has_shm { let _ = public_wal_sidecar_modes(&database); }
                return Ok(None);
            }
            Err(rusqlite::Error::SqliteFailure(code, _)) if matches!(code.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {},
            Err(error) => return Err(database_error(error)),
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(quarantine_error)?.as_secs();
        if latest_quarantine_backup(&database)?.is_some_and(|(previous, _)| previous >= stamp) {
            return Err("harmonia-state-quarantine-timestamp-not-newer".into());
        }
        let backup = suffixed(&database, &format!(".corrupt.{stamp}"));
        for suffix in ["", ".wal", ".shm"] {
            if database_identity(&suffixed(&backup, suffix))?.is_some() {
                return Err("harmonia-state-quarantine-backup-exists".into());
            }
        }
        if database_identity(&database)? != Some(identity) {
            return Err("harmonia-state-replaced-during-probe".into());
        }
        for (path, _, identity) in &sidecars {
            if database_identity(path)? != Some(*identity) {
                return Err("harmonia-state-sidecar-replaced-during-probe".into());
            }
        }
        sidecars = observe_sidecars()?;
        rename_without_replacing(&database, &backup)?;
        // Persist the restart witness before moving either sidecar. An absent
        // live name plus this backup is resumable without a second state file.
        crate::atoms::attest::sync_engine_dir(parent).map_err(quarantine_error)?;
        (stamp, backup)
    } else {
        let Some(backup) = latest_quarantine_backup(&database)? else { return Ok(None); };
        backup
    };
    initialized.remove(&database);
    for (path, suffix, identity) in sidecars {
        if database_identity(&path)? != Some(identity) {
            return Err("harmonia-state-sidecar-replaced-during-probe".into());
        }
        rename_without_replacing(&path, &suffixed(&backup, suffix))?;
    }
    for suffix in ["-wal", "-shm"] {
        if database_identity(&suffixed(&database, suffix))?.is_some() {
            return Err("harmonia-state-sidecar-reappeared-during-quarantine".into());
        }
    }
    crate::atoms::attest::sync_engine_dir(parent).map_err(quarantine_error)?;

    // Publish only a complete SQLite database with an already committed hold.
    // A crash before publication leaves the canonical name absent, not unheld.
    let stage = suffixed(&backup, &format!(".fresh-{}", std::process::id()));
    let file = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(&stage).map_err(quarantine_error)?;
    let result = (|| {
        let mut connection = Connection::open_with_flags(&stage,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(database_error)?;
        enable_foreign_keys(&connection)?;
        initialize_schema(&mut connection)?;
        connection.execute("INSERT INTO state_quarantine(id,quarantined_at,backup_path,active) VALUES(1,?1,?2,1)",
            params![stamp, backup.as_os_str().as_bytes()]).map_err(database_error)?;
        connection.close().map_err(|(_, error)| database_error(error))?;
        public_mode(&stage, 0o644)?;
        file.sync_all().map_err(quarantine_error)?;
        rename_without_replacing(&stage, &database)?;
        crate::atoms::attest::sync_engine_dir(parent).map_err(quarantine_error)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&stage);
    }
    result?;
    eprintln!("harmonia-state-db-quarantined path={} backup={}", database.display(), backup.display());
    Ok(Some(backup))
}

pub(crate) fn has_active_quarantine_hold() -> Result<bool, String> {
    let Some(connection) = reader()? else {
        return if latest_quarantine_backup(&database_path())?.is_some() {
            Err("harmonia-state-quarantine-incomplete: apply required".into())
        } else { Ok(false) };
    };
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(database_error)?;
    if version > SCHEMA_VERSION { return Err(format!("harmonia-state-schema-newer version={version}")); }
    if !table_has_column(&connection, "state_quarantine", "active")? { return Ok(false); }
    connection.query_row("SELECT EXISTS(SELECT 1 FROM state_quarantine WHERE id=1 AND active=1)", [], |row| row.get(0))
        .map_err(database_error)
}

pub(crate) fn clear_quarantine_hold() -> Result<(), String> {
    if has_active_quarantine_hold()? {
        writer()?.execute("DELETE FROM state_quarantine WHERE id=1 AND active=1", []).map_err(database_error)?;
    }
    Ok(())
}

fn migration_recorded(connection: &Connection, id: &str) -> Result<bool, String> {
    match connection.query_row("SELECT EXISTS(SELECT 1 FROM migrations WHERE id=?1)", [id], |row| row.get(0)) {
        Err(error) if missing_schema(&error) => Ok(false),
        result => result.map_err(database_error),
    }
}

fn schema_current(connection: &Connection) -> Result<bool, String> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(database_error)?;
    if version > SCHEMA_VERSION { return Err(format!("harmonia-state-schema-newer version={version}")); }
    if version != SCHEMA_VERSION
        || !migration_recorded(connection, PROPOSAL_IDENTITY_MIGRATION)?
        || !migration_recorded(connection, PROPOSAL_DOCUMENT_MIGRATION)?
        || !migration_recorded(connection, PROPOSAL_CONFIG_FK_MIGRATION)?
        || !migration_recorded(connection, LOGICAL_DEED_KEY_MIGRATION)? {
        return Ok(false);
    }
    if !proposal_config_foreign_key_current(connection)? || proposal_config_has_orphans(connection)? {
        return Ok(false);
    }
    Ok(table_has_column(connection, "interactable_completion_deeds", "logical_key")?
        && table_has_column(connection, "state_quarantine", "active")?)
}

fn table_has_column(connection: &Connection, table: &str, column: &str) -> Result<bool, String> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
        params![table,column], |row| row.get(0),
    ).map_err(database_error)
}

fn proposal_config_foreign_key_current(connection: &Connection) -> Result<bool, String> {
    let mut query = connection.prepare("PRAGMA foreign_key_list(proposal_config)").map_err(database_error)?;
    let rows = query.query_map([], |row| Ok((
        row.get::<_,i64>(0)?, row.get::<_,i64>(1)?, row.get::<_,String>(2)?,
        row.get::<_,String>(3)?, row.get::<_,String>(4)?, row.get::<_,String>(6)?,
    ))).map_err(database_error)?.collect::<Result<Vec<_>,_>>().map_err(database_error)?;
    if rows.len() != 2 || rows[0].0 != rows[1].0 { return Ok(false); }
    let mut pairs = BTreeSet::new();
    for (_, sequence, table, from, to, on_delete) in rows {
        if table != "proposals" || !on_delete.eq_ignore_ascii_case("CASCADE") { return Ok(false); }
        pairs.insert((sequence,from,to));
    }
    Ok(pairs == BTreeSet::from([
        (0,"feed_id".to_owned(),"feed_id".to_owned()),
        (1,"id".to_owned(),"id".to_owned()),
    ]))
}

fn proposal_config_has_orphans(connection: &Connection) -> Result<bool, String> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM proposal_config WHERE NOT EXISTS(
            SELECT 1 FROM proposals WHERE proposals.feed_id=proposal_config.feed_id
              AND proposals.id=proposal_config.id))",
        [], |row| row.get(0),
    ).map_err(database_error)
}

fn migrate_proposal_config_foreign_key(connection: &Connection) -> Result<(), String> {
    connection.execute(
        "DELETE FROM proposal_config WHERE NOT EXISTS(
            SELECT 1 FROM proposals WHERE proposals.feed_id=proposal_config.feed_id
              AND proposals.id=proposal_config.id)", [],
    ).map_err(database_error)?;
    if !proposal_config_foreign_key_current(connection)? {
        connection.execute_batch(
            "ALTER TABLE proposal_config RENAME TO proposal_config_legacy;
             CREATE TABLE proposal_config (
                feed_id TEXT NOT NULL, id TEXT NOT NULL, config_state TEXT NOT NULL,
                source BLOB NOT NULL, PRIMARY KEY(feed_id,id),
                FOREIGN KEY(feed_id,id) REFERENCES proposals(feed_id,id) ON DELETE CASCADE);
             INSERT INTO proposal_config(feed_id,id,config_state,source)
                SELECT feed_id,id,config_state,source FROM proposal_config_legacy;
             DROP TABLE proposal_config_legacy;",
        ).map_err(database_error)?;
    }
    connection.execute("INSERT OR IGNORE INTO migrations(id) VALUES(?1)", [PROPOSAL_CONFIG_FK_MIGRATION])
        .map_err(database_error)?;
    Ok(())
}

fn migrate_logical_deed_key(connection: &Connection) -> Result<(), String> {
    if !table_has_column(connection, "interactable_completion_deeds", "logical_key")? {
        connection.execute("ALTER TABLE interactable_completion_deeds ADD COLUMN logical_key TEXT", [])
            .map_err(database_error)?;
    }
    connection.execute_batch(
        "CREATE INDEX IF NOT EXISTS completion_deed_logical_key
         ON interactable_completion_deeds(logical_key) WHERE logical_key IS NOT NULL;",
    ).map_err(database_error)?;
    connection.execute("INSERT OR IGNORE INTO migrations(id) VALUES(?1)", [LOGICAL_DEED_KEY_MIGRATION])
        .map_err(database_error)?;
    Ok(())
}

fn initialize_schema(connection: &mut Connection) -> Result<(), String> {
    if schema_current(connection)? { return scrub_if_pending(connection); }
    // The entire schema becomes visible in one transaction.
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database_error)?;
    if schema_current(&transaction)? {
        drop(transaction);
        return scrub_if_pending(connection);
    }
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS ledger (
            ledger_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL, module_id TEXT NOT NULL, profile_id TEXT,
            module_version TEXT, ok INTEGER, changed INTEGER, operation_count INTEGER,
            first_missing_signal TEXT, recorded_at TEXT,
            receipt_ref TEXT NOT NULL, profile_identity TEXT NOT NULL, step TEXT, error TEXT,
            UNIQUE (run_id, module_id)
         );
         CREATE INDEX IF NOT EXISTS ledger_module ON ledger(module_id, recorded_at DESC);
         CREATE INDEX IF NOT EXISTS ledger_receipt ON ledger(receipt_ref);
         CREATE TABLE IF NOT EXISTS migrations (id TEXT PRIMARY KEY);
         CREATE TABLE IF NOT EXISTS interactable_completion_deeds (
            id TEXT PRIMARY KEY NOT NULL,
            kind TEXT NOT NULL,
            disposition TEXT NOT NULL CHECK(disposition IN ('applied','already-true','superseded')),
            changed INTEGER NOT NULL CHECK(changed IN (0,1) AND (disposition='applied' OR changed=0)),
            resolved_at TEXT NOT NULL,
            logical_key TEXT
         );
         DROP TABLE IF EXISTS deed_outbox;"
    ).map_err(database_error)?;
    transaction.execute_batch(PROPOSALS_TABLE).map_err(database_error)?;
    transaction.execute_batch(CONFIG_PROPOSALS_TABLE).map_err(database_error)?;
    migrate_proposal_config_foreign_key(&transaction)?;
    migrate_logical_deed_key(&transaction)?;
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS config_ancestors (
            target_path BLOB PRIMARY KEY NOT NULL, module_id TEXT NOT NULL, blob_oid TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS config_notices (
            target_path BLOB NOT NULL UNIQUE, module_id TEXT NOT NULL,
            live_sha TEXT NOT NULL CHECK(length(live_sha)=64),
            nearest_ref_sha TEXT NOT NULL CHECK(length(nearest_ref_sha)=64),
            nearest_reference TEXT NOT NULL, score REAL NOT NULL, threshold REAL NOT NULL,
            reason TEXT NOT NULL CHECK(reason IN ('refused-unrecognized','ancestor-unnamed')),
            PRIMARY KEY(target_path,live_sha,nearest_ref_sha)
         );"
    ).map_err(database_error)?;
    let migrate_documents = !migration_recorded(&transaction, PROPOSAL_DOCUMENT_MIGRATION)?;
    let collisions = if migrate_documents { quarantine_colliding_rows(&transaction)? } else { BTreeSet::new() };
    if migrate_proposal_identity(&transaction)? {
        transaction.execute("INSERT INTO migrations(id) VALUES(?1), (?2)",
            [PROPOSAL_IDENTITY_MIGRATION, PROPOSAL_SCRUB_PENDING]).map_err(database_error)?;
    }
    if migrate_documents {
        migrate_proposal_documents(&transaction)?;
    }
    initialize_rollback_schema(&transaction)?;
    transaction.execute_batch(STATE_QUARANTINE_TABLE).map_err(database_error)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(database_error)?;
    transaction.commit().map_err(database_error)?;
    if !collisions.is_empty() {
        eprintln!("harmonia-state-legacy-proposals-quarantined row_ids={}", collisions.len());
    }
    scrub_if_pending(connection)
}

fn scrub_if_pending(connection: &Connection) -> Result<(), String> {
    if !migration_recorded(connection, PROPOSAL_SCRUB_PENDING)? { return Ok(()); }
    // Old free pages can predate secure_delete. Keep a retry marker, but do
    // not hold schema completion or a writer behind offline maintenance.
    connection.busy_timeout(Duration::ZERO).map_err(database_error)?;
    let scrub = (|| {
        connection.execute_batch("VACUUM").map_err(database_error)?;
        let mode: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(database_error)?;
        if mode.eq_ignore_ascii_case("wal") {
            let busy: i64 = connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
                .map_err(database_error)?;
            if busy != 0 { return Err("harmonia-state-checkpoint-busy".into()); }
        }
        connection.execute("DELETE FROM migrations WHERE id=?1", [PROPOSAL_SCRUB_PENDING])
            .map_err(database_error)?;
        Ok::<_, String>(())
    })();
    connection.busy_timeout(Duration::from_secs(5)).map_err(database_error)?;
    if let Err(error) = scrub { eprintln!("harmonia-state-scrub-deferred: {error}"); }
    Ok(())
}

fn quarantine_colliding_rows(connection: &Connection) -> Result<BTreeSet<String>, String> {
    // Never pair a proposal from one legacy feed with the source of another.
    let mut query = connection.prepare(
        "SELECT id FROM (SELECT feed_id,id FROM proposals UNION SELECT feed_id,id FROM proposal_config)
         GROUP BY id HAVING COUNT(*)>1",
    ).map_err(database_error)?;
    let collisions: BTreeSet<String> = query.query_map([], |row| row.get(0)).map_err(database_error)?
        .collect::<Result<_, _>>().map_err(database_error)?;
    for id in &collisions {
        connection.execute("DELETE FROM proposal_config WHERE id=?1", [id]).map_err(database_error)?;
        connection.execute("DELETE FROM proposals WHERE id=?1", [id]).map_err(database_error)?;
    }
    Ok(collisions)
}

fn move_proposal_feed(connection: &Connection, old: &str) -> Result<(), String> {
    connection.execute(
        "INSERT INTO proposals(feed_id,id,module_id,kind,target_path,reference_source_path,live_sha,reference_sha,silenced,has_run,document,position)
         SELECT ?1,id,module_id,kind,target_path,reference_source_path,live_sha,reference_sha,silenced,has_run,document,position
         FROM proposals WHERE feed_id=?2",
        params![PROPOSAL_FEED,old],
    ).map_err(database_error)?;
    connection.execute(
        "INSERT INTO proposal_config(feed_id,id,config_state,source)
         SELECT ?1,id,config_state,source FROM proposal_config WHERE feed_id=?2",
        params![PROPOSAL_FEED,old],
    ).map_err(database_error)?;
    connection.execute("DELETE FROM proposal_config WHERE feed_id=?1", [old]).map_err(database_error)?;
    connection.execute("DELETE FROM proposals WHERE feed_id=?1", [old]).map_err(database_error)?;
    Ok(())
}

fn normalize_proposal_feed_ids(connection: &Connection) -> Result<(), String> {
    let old_feeds = {
        let mut query = connection.prepare(
            "SELECT feed_id FROM (SELECT feed_id FROM proposals UNION SELECT feed_id FROM proposal_config)
             WHERE feed_id<>?1 ORDER BY feed_id",
        ).map_err(database_error)?;
        let rows = query.query_map([PROPOSAL_FEED], |row| row.get::<_,String>(0)).map_err(database_error)?;
        rows.collect::<Result<Vec<_>,_>>().map_err(database_error)?
    };
    for old in old_feeds { move_proposal_feed(connection, &old)?; }
    Ok(())
}

fn migrate_proposal_documents(connection: &Connection) -> Result<(), String> {
    let has_document: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('proposals') WHERE name='document')",
        [], |row| row.get(0),
    ).map_err(database_error)?;
    if !has_document {
        connection.execute("ALTER TABLE proposals ADD COLUMN document TEXT", []).map_err(database_error)?;
    }
    let has_position: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('proposals') WHERE name='position')",
        [], |row| row.get(0),
    ).map_err(database_error)?;
    if !has_position {
        connection.execute("ALTER TABLE proposals ADD COLUMN position INTEGER", []).map_err(database_error)?;
    }
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS appearance_adoption (
             module_id TEXT NOT NULL, home TEXT NOT NULL, PRIMARY KEY(module_id,home));
         CREATE TABLE IF NOT EXISTS appearance_completion (
             module_id TEXT PRIMARY KEY, id TEXT NOT NULL, ok INTEGER NOT NULL);"
    ).map_err(database_error)?;
    normalize_proposal_feed_ids(connection)?;
    connection.execute("INSERT INTO migrations(id) VALUES(?1)", [PROPOSAL_DOCUMENT_MIGRATION]).map_err(database_error)?;
    Ok(())
}

pub(crate) fn record_appearance_facts(connection: &Connection, receipt: &Value) -> Result<(), String> {
    if receipt.get("schema").and_then(Value::as_str) != Some("harmonia.interactables.hermes_appearance.receipt.v1") {
        return Ok(());
    }
    let Some(module) = receipt.get("module_id").and_then(Value::as_str) else { return Ok(()); };
    let id = receipt.get("id").and_then(Value::as_str).unwrap_or_default();
    let homes = receipt.get("homes").and_then(Value::as_array);
    if let Some(homes) = homes {
        for home in homes.iter().filter(|home| home.get("ok").and_then(Value::as_bool) == Some(true)) {
            if let Some(path) = home.get("home").and_then(Value::as_str) {
                connection.execute("INSERT OR IGNORE INTO appearance_adoption(module_id,home) VALUES(?1,?2)", params![module,path])
                    .map_err(database_error)?;
            }
        }
    }
    let success = receipt.get("ok").and_then(Value::as_bool) == Some(true)
        && receipt.get("kind").and_then(Value::as_str) == Some("hermes-appearance")
        && homes.is_some_and(|homes| !homes.is_empty() && homes.iter().all(|home| home.get("ok").and_then(Value::as_bool) == Some(true)));
    connection.execute(
        "INSERT INTO appearance_completion(module_id,id,ok) VALUES(?1,?2,?3)
         ON CONFLICT(module_id) DO UPDATE SET id=excluded.id,ok=excluded.ok
         WHERE (id,ok) IS NOT (excluded.id,excluded.ok)",
        params![module,id,success],
    ).map_err(database_error)?;
    Ok(())
}

fn proposal_feed_id(path: &Path) -> String {
    format!("harmonia-feed-{:x}", Sha256::digest(path.as_os_str().as_bytes()))
}

fn stored_reference(item: &Interactable) -> Option<String> {
    item.reference_source_path.as_ref().map(|path| path.to_string_lossy().into_owned())
}

/// Move caller locations to opaque product keys once. Both halves of each
/// pending proposal move in one transaction; source bytes stay available.
fn migrate_proposal_identity(connection: &Connection) -> Result<bool, String> {
    let complete: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM migrations WHERE id=?1)", [PROPOSAL_IDENTITY_MIGRATION], |row| row.get(0),
    ).map_err(database_error)?;
    if complete { return Ok(false); }
    let mut after: Option<String> = None;
    loop {
        let next: Option<String> = connection.query_row(
            "SELECT feed_id FROM (SELECT feed_id FROM proposals UNION SELECT feed_id FROM proposal_config)
             WHERE (?1 IS NULL OR feed_id>?1) ORDER BY feed_id LIMIT 1",
            [&after], |row| row.get(0),
        ).optional().map_err(database_error)?;
        let Some(old) = next else { break; };
        if old != PROPOSAL_FEED && !old.starts_with("harmonia-feed-") {
            let new = proposal_feed_id(Path::new(&old));
            connection.execute(
                "INSERT INTO proposals(feed_id,id,module_id,kind,target_path,reference_source_path,live_sha,reference_sha,silenced,has_run) SELECT ?1,id,module_id,kind,target_path,reference_source_path,live_sha,reference_sha,silenced,has_run FROM proposals WHERE feed_id=?2",
                params![new,old],
            ).map_err(database_error)?;
            connection.execute(
                "INSERT INTO proposal_config SELECT ?1,id,config_state,source FROM proposal_config WHERE feed_id=?2",
                params![new,old],
            ).map_err(database_error)?;
            connection.execute("DELETE FROM proposal_config WHERE feed_id=?1", [&old]).map_err(database_error)?;
            connection.execute("DELETE FROM proposals WHERE feed_id=?1", [&old]).map_err(database_error)?;
        }
        after = Some(old);
    }
    connection.execute(
        "UPDATE proposals SET reference_source_path='/var/lib/harmonia/proposal-sources/' || id || '.source' WHERE reference_source_path IS NOT NULL",
        [],
    ).map_err(database_error)?;
    connection.execute(
        "UPDATE proposal_config SET config_state=json_remove(json_set(config_state,
         '$.reference','/var/lib/harmonia/proposal-sources/' || id || '.source',
         '$.reference_id','/var/lib/harmonia/proposal-sources/' || id || '.source'),'$.run_id')",
        [],
    ).map_err(database_error)?;
    Ok(true)
}

struct LedgerSeats {
    entry: Option<crate::atoms::ask::mint_seats::Seat>,
    page: Option<crate::atoms::ask::mint_seats::Seat>,
}

fn seats() -> Result<&'static LedgerSeats, String> {
    static SEATS: OnceLock<Result<LedgerSeats, String>> = OnceLock::new();
    SEATS.get_or_init(|| {
        Ok(LedgerSeats {
            entry: crate::atoms::ask::mint_seats::Seat::load_if_present(ENTRY)?,
            page: crate::atoms::ask::mint_seats::Seat::load_if_present(PAGE)?,
        })
    }).as_ref().map_err(Clone::clone)
}

fn unreported_absences(seats: &LedgerSeats, observed: Option<&Connection>) -> Result<Vec<&'static str>, String> {
    let mut absent = Vec::new();
    for (id, loaded) in [(ENTRY, &seats.entry), (PAGE, &seats.page)] {
        if loaded.is_some() { continue; }
        let reported = match observed {
            Some(connection) => connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM migrations WHERE id=?1)",
                [format!("schema-seat-absent:{id}")], |row| row.get::<_, bool>(0),
            ).map_err(database_error)?,
            None => false,
        };
        if !reported { absent.push(id); }
    }
    Ok(absent)
}

/// Failure state is not a transcript. Scrub a credential-bearing suffix rather
/// than guessing where its value ends, then truncate only at a UTF-8 boundary.
fn redacted_failure_text(value: &str) -> String {
    bounded_redacted(value, 4096)
}

fn bounded_redacted(value: &str, limit: usize) -> String {
    let lower = value.to_ascii_lowercase();
    let sensitive = ["password", "passwd", "secret", "token", "authorization", "bearer ",
        "credential", "api_key", "apikey", "access_key", "private_key", "private key",
        "connection_string", "pin=", "pin:", "\"pin\"", "://", "-----begin", "sk-", "ghp_", "glpat-", "eyj",
        "stderr=", "stdout=", "\n", "\r"]
        .iter().filter_map(|marker| lower.find(marker)).min();
    let mut redacted = match sensitive {
        Some(index) => format!("{}[REDACTED]", &value[..index]),
        None => value.to_owned(),
    };
    let mut end = redacted.len().min(limit);
    while !redacted.is_char_boundary(end) { end -= 1; }
    redacted.truncate(end);
    redacted
}

/// Keep only the newest material outcome for each module. A quiet success keeps
/// that outcome, not a new run-id/timestamp row; repeated identical failures do too.
pub(crate) fn record(
    profile: &crate::Profile, run_id: &str, entries: &[crate::receipts::ProfileLedgerEntry<'_>],
) -> Result<(), String> {
    if entries.is_empty() { return Ok(()); }
    let mut connection = writer()?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database_error)?;
    let mut changes = Vec::new();
    let profile_identity = bounded_redacted(&profile.identity, 96);
    for entry in entries {
        let first_missing_signal = redacted_failure_text(entry.first_missing_signal);
        let error = (!entry.ok).then(|| redacted_failure_text(entry.error.unwrap_or(entry.first_missing_signal)));
        let failed_step = (!entry.ok).then_some(entry.step).flatten().map(|value| bounded_redacted(value, 128));
        let module_version = entry.module_version.map(|value| bounded_redacted(value, 96));
        let prior: Option<(Option<String>, Option<String>, Option<bool>, Option<i64>, Option<String>, Option<String>, Option<String>, Option<String>)> =
            transaction.query_row(
                    "SELECT profile_id,module_version,ok,operation_count,first_missing_signal,profile_identity,step,error
                     FROM ledger WHERE module_id=?1 ORDER BY ledger_sequence DESC LIMIT 1",
                    [entry.module_id],
                    |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?)),
                ).optional().map_err(database_error)?;
        let same_state = prior.as_ref().is_some_and(|prior| {
            prior.0.as_deref() == Some(profile.id.as_str())
                && prior.1 == module_version
                && prior.2 == Some(entry.ok)
                && prior.3 == i64::try_from(entry.operation_count).ok()
                && prior.4.as_deref() == Some(first_missing_signal.as_str())
                && prior.5.as_deref() == Some(profile_identity.as_str())
                && prior.6 == failed_step
                && prior.7 == error
        });
        // A first all-current observation is not a deed. Recovery from a failed
        // outcome is a state transition, even when no software bytes moved.
        if !entry.changed && (same_state || (entry.ok && prior.is_none())) { continue; }
        let receipt_ref = crate::atoms::ask::canonicalize_path(entry.receipt_dir)
            .map_err(|error| format!("ledger-receipt-reference-observe-failed: {error}"))?;
        let receipt_ref = receipt_ref.to_str().ok_or("ledger-receipt-reference-not-utf8")?;
        let row = json!({
            "schema": ENTRY, "run_id": run_id, "module_id": entry.module_id,
            "profile_id": profile.id, "module_version": module_version,
            "ok": entry.ok, "changed": entry.changed, "operation_count": entry.operation_count,
            "first_missing_signal": first_missing_signal,
            "recorded_at": crate::atoms::os::iso8601_now(),
            "receipt_ref": receipt_ref, "profile_identity": profile_identity,
            "step": failed_step, "error": error,
        });
        changes.push(row);
    }
    // Equality and timestamps above are serialized; quiet presses ask no door.
    if changes.is_empty() { return Ok(()); }
    let seats = seats()?;
    let absent = unreported_absences(seats, Some(&transaction))?;
    let mut newly_absent = Vec::new();
    let mut outcome_deeds = Vec::new();
    for id in absent {
        if transaction.execute("INSERT OR IGNORE INTO migrations(id) VALUES(?1)",
            [format!("schema-seat-absent:{id}")]).map_err(database_error)? > 0 {
            newly_absent.push(id);
        }
    }
    for mut row in changes {
        transaction.execute("DELETE FROM ledger WHERE module_id=?1 AND run_id<>?2",
            params![row["module_id"].as_str(),row["run_id"].as_str()]).map_err(database_error)?;
        let sequence: i64 = transaction.query_row(
            "INSERT INTO ledger(run_id,module_id,profile_id,module_version,ok,changed,operation_count,first_missing_signal,recorded_at,receipt_ref,profile_identity,step,error)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(run_id,module_id) DO UPDATE SET profile_id=excluded.profile_id,
               module_version=excluded.module_version,ok=excluded.ok,changed=excluded.changed,
               operation_count=excluded.operation_count,first_missing_signal=excluded.first_missing_signal,
               recorded_at=excluded.recorded_at,receipt_ref=excluded.receipt_ref,
               profile_identity=excluded.profile_identity,step=excluded.step,error=excluded.error
             RETURNING ledger_sequence",
            params![row["run_id"].as_str(),row["module_id"].as_str(),row["profile_id"].as_str(),
                row["module_version"].as_str(),row["ok"].as_bool(),row["changed"].as_bool(),
                row["operation_count"].as_i64(),row["first_missing_signal"].as_str(),row["recorded_at"].as_str(),
                row["receipt_ref"].as_str(),row["profile_identity"].as_str(),row["step"].as_str(),row["error"].as_str()],
            |row| row.get(0),
        ).map_err(database_error)?;
        row["ledger_sequence"] = json!(sequence);
        if let Some(seat) = &seats.entry { seat.validate_ruyi(&row)?; }
        if row["ok"] == false || row["changed"] == false {
            outcome_deeds.push((row["module_id"].as_str().unwrap_or_default().to_owned(),
                row["ok"].as_bool().unwrap_or(false), row["first_missing_signal"].as_str().unwrap_or("module-failed").to_owned()));
        }
    }
    transaction.commit().map_err(database_error)?;
    for (module, ok, signal) in outcome_deeds {
        let _ = crate::deeds::record("module-outcome", &module, ok, true, None,
            Some(run_id), Some(&module), Some(&signal), None);
    }
    if !newly_absent.is_empty() {
        let _ = crate::deeds::record("schema-seat-absent", &newly_absent.join(":"), true, true,
            None, Some(run_id), None, Some("primitive-field-presence"), Some(newly_absent.len() as u64));
    }
    Ok(())
}

pub(crate) fn ledger_value(module: Option<&str>, mut page: u64, per_page: u64) -> Result<Value, String> {
    if page == 0 || per_page == 0 { return Err("ledger-page-value-invalid".into()); }
    let per_page = per_page.min(25);
    let seats = seats()?;
    let connection = reader()?;
    let total: u64 = match connection.as_ref() {
        Some(connection) => connection.query_row(
            "SELECT count(*) FROM ledger WHERE (?1 IS NULL OR module_id=?1)", [module], |row| row.get(0),
        ).map_err(database_error)?,
        None => 0,
    };
    let total_pages = total.div_ceil(per_page).max(1);
    page = page.min(total_pages);
    let offset = (page-1)*per_page;
    let mut entries = Vec::new();
    if let Some(connection) = connection.as_ref() {
        let mut query = connection.prepare(
            "SELECT run_id,module_id,profile_id,module_version,ok,changed,operation_count,first_missing_signal,recorded_at,receipt_ref,ledger_sequence,profile_identity,step,error
             FROM ledger WHERE (?1 IS NULL OR module_id=?1)
             ORDER BY recorded_at DESC,run_id DESC,module_id ASC LIMIT ?2 OFFSET ?3",
        ).map_err(database_error)?;
        let mut rows = query.query(params![module,per_page,offset]).map_err(database_error)?;
        while let Some(row) = rows.next().map_err(database_error)? {
            let entry = json!({
                "schema": ENTRY, "run_id": row.get::<_,Option<String>>(0).map_err(database_error)?,
                "module_id": row.get::<_,Option<String>>(1).map_err(database_error)?,
                "profile_id": row.get::<_,Option<String>>(2).map_err(database_error)?,
                "module_version": row.get::<_,Option<String>>(3).map_err(database_error)?,
                "ok": row.get::<_,Option<bool>>(4).map_err(database_error)?,
                "changed": row.get::<_,Option<bool>>(5).map_err(database_error)?,
                "operation_count": row.get::<_,Option<i64>>(6).map_err(database_error)?,
                "first_missing_signal": row.get::<_,Option<String>>(7).map_err(database_error)?,
                "recorded_at": row.get::<_,Option<String>>(8).map_err(database_error)?,
                "receipt_ref": row.get::<_,Option<String>>(9).map_err(database_error)?,
                "ledger_sequence": row.get::<_,Option<i64>>(10).map_err(database_error)?,
                "profile_identity": row.get::<_,Option<String>>(11).map_err(database_error)?,
                "step": row.get::<_,Option<String>>(12).map_err(database_error)?,
                "error": row.get::<_,Option<String>>(13).map_err(database_error)?,
            });
            if let Some(seat) = &seats.entry { seat.validate_ruyi(&entry)?; }
            entries.push(json!({"ordinal": total-offset-entries.len() as u64,"entry": entry}));
        }
    }
    let page = json!({"schema":PAGE,"ledgerPath":Value::Null,"module":module,
        "page":page,"perPage":per_page,"totalEntries":total,"totalPages":total_pages,
        "entries":entries,"ok":true,
        "first_missing_signal": if total == 0 { Value::String("caduceus-ledger-empty".into()) } else { Value::Null }});
    if let Some(seat) = &seats.page { seat.validate_ruyi(&page)?; }
    Ok(page)
}

fn config_reader() -> Result<Option<Connection>, String> {
    let Some(connection) = reader()? else { return Ok(None); };
    let present: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='proposal_config')",
        [], |row| row.get(0),
    ).map_err(database_error)?;
    Ok(present.then_some(connection))
}

/// Reads can consume a pending proposal before its producer next writes and
/// migrates the store. They never create or repair persistent state.
pub(crate) fn config_state(path: &Path, id: &str) -> Result<Option<Value>, String> {
    let Some(connection) = config_reader()? else { return Ok(None); };
    let state: Option<String> = connection.query_row(
        "SELECT config_state FROM proposal_config WHERE (feed_id=?1 OR feed_id=?3) AND id=?2 ORDER BY feed_id=?1 DESC LIMIT 1",
        params![PROPOSAL_FEED.to_owned(),id,path.to_string_lossy()], |row| row.get(0),
    ).optional().map_err(database_error)?;
    state.map(|state| serde_json::from_str(&state).map_err(|error| error.to_string())).transpose()
}

pub(crate) fn proposal_source(path: &Path, id: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(connection) = config_reader()? else { return Ok(None); };
    connection.query_row(
        "SELECT source FROM proposal_config WHERE (feed_id=?1 OR feed_id=?3) AND id=?2 ORDER BY feed_id=?1 DESC LIMIT 1",
        params![PROPOSAL_FEED.to_owned(),id,path.to_string_lossy()], |row| row.get(0),
    ).optional().map_err(database_error)
}

pub(crate) fn proposal_backing_on(connection: &Connection, path: &Path, id: &str) -> Result<Option<(String, Vec<u8>)>, String> {
    connection.query_row(
        "SELECT config_state,source FROM proposal_config WHERE (feed_id=?1 OR feed_id=?3) AND id=?2 ORDER BY feed_id=?1 DESC LIMIT 1",
        params![PROPOSAL_FEED,id,path.to_string_lossy()], |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(database_error)
}

pub(crate) fn has_proposal_source_on(connection: &Connection, id: &str) -> Result<bool, String> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM proposal_config WHERE feed_id=?1 AND id=?2)",
        params![PROPOSAL_FEED,id], |row| row.get(0),
    ).map_err(database_error)
}

fn upsert_config_row(connection: &Connection, feed_id: &str, proposal: &ConfigProposal) -> Result<(), String> {
    connection.execute(
        "INSERT INTO proposal_config(feed_id,id,config_state,source) VALUES(?1,?2,?3,?4)
         ON CONFLICT(feed_id,id) DO UPDATE SET config_state=excluded.config_state,source=excluded.source
         WHERE (config_state,source) IS NOT (excluded.config_state,excluded.source)",
        params![feed_id,proposal.id,proposal.state.to_string(),proposal.source],
    ).map_err(database_error)?;
    Ok(())
}

fn project_proposal_rows(connection: &Connection, feed_id: &str, feed: &InteractablesFeed) -> Result<(), String> {
    for (position, item) in feed.interactables.iter().enumerate() {
        upsert_proposal_row(connection, feed_id, item)?;
        set_proposal_position(connection, feed_id, &item.id, position)?;
    }
    // Keyset walk: no whole-store load or body replay, even during repair.
    let mut after: Option<String> = None;
    loop {
        let next: Option<String> = connection.query_row(
            "SELECT id FROM proposals WHERE feed_id=?1 AND document IS NOT NULL AND (?2 IS NULL OR id>?2) ORDER BY id LIMIT 1",
            params![feed_id,after], |row| row.get(0)).optional().map_err(database_error)?;
        let Some(id) = next else { break; };
        if !feed.interactables.iter().any(|item| item.id==id) {
            // Both parts of the proposal resolve with its identity, under the
            // caller's single transaction; a crash cannot leave either behind.
            connection.execute("DELETE FROM proposal_config WHERE feed_id=?1 AND id=?2", params![feed_id,id]).map_err(database_error)?;
            connection.execute("DELETE FROM proposals WHERE feed_id=?1 AND id=?2", params![feed_id,id]).map_err(database_error)?;
        }
        after = Some(id);
    }
    Ok(())
}

fn set_proposal_position(connection: &Connection, feed_id: &str, id: &str, position: usize) -> Result<(), String> {
    connection.execute(
        "UPDATE proposals SET position=?1 WHERE feed_id=?2 AND id=?3 AND position IS NOT ?1",
        params![position as i64,feed_id,id],
    ).map_err(database_error)?;
    Ok(())
}

fn upsert_proposal_row(connection: &Connection, feed_id: &str, item: &Interactable) -> Result<(), String> {
    let written = connection.execute(
        "INSERT INTO proposals(feed_id,id,module_id,kind,target_path,reference_source_path,live_sha,reference_sha,silenced,has_run,document)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
         ON CONFLICT(feed_id,id) DO UPDATE SET module_id=excluded.module_id,kind=excluded.kind,
          target_path=excluded.target_path,reference_source_path=excluded.reference_source_path,
          live_sha=excluded.live_sha,reference_sha=excluded.reference_sha,silenced=excluded.silenced,has_run=excluded.has_run,document=excluded.document
         WHERE (module_id,kind,target_path,reference_source_path,live_sha,reference_sha,silenced,has_run,document)
           IS NOT (excluded.module_id,excluded.kind,excluded.target_path,excluded.reference_source_path,
                   excluded.live_sha,excluded.reference_sha,excluded.silenced,excluded.has_run,excluded.document)",
        params![feed_id,item.id,item.module_id,item.kind,item.target_path.as_ref().map(|p|p.to_string_lossy()),
            stored_reference(item),item.live_sha,item.reference_sha,item.silenced,item.has_run,
            serde_json::to_string(item).map_err(|error| error.to_string())?],
    ).map_err(database_error)?;
    if written != 0 && feed_id == PROPOSAL_FEED {
        // A fresh offer and invalidation of the old Yes share one transaction.
        connection.execute("DELETE FROM interactable_completion_deeds WHERE id=?1", [&item.id])
            .map_err(database_error)?;
        if item.kind == "hermes-appearance" {
            connection.execute("DELETE FROM appearance_completion WHERE module_id=?1 AND id=?2",
                params![item.module_id,item.id]).map_err(database_error)?;
        }
    }
    Ok(())
}

pub(crate) fn load_completion_deed_on(connection: &Connection, id: &str) -> Result<Option<CompletionDeed>, String> {
    let row: Option<(String, String, bool, String)> = connection.query_row(
        "SELECT kind,disposition,changed,resolved_at FROM interactable_completion_deeds WHERE id=?1",
        [id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(database_error)?;
    let Some((kind, disposition, changed, resolved_at)) = row else { return Ok(None); };
    let disposition = match disposition.as_str() {
        "applied" => CompletionDisposition::Applied,
        "already-true" => CompletionDisposition::AlreadyTrue,
        "superseded" => CompletionDisposition::Superseded,
        _ => return Err("interactable-completion-disposition-invalid".into()),
    };
    Ok(Some(CompletionDeed { id: id.into(), kind, disposition, changed, resolved_at }))
}

fn key_json(value: Value) -> Result<String, String> {
    serde_json::to_string(&value).map_err(|error| format!("interactable-completion-logical-key-serialize-failed: {error}"))
}

fn dns_record_type(record: &str) -> Option<String> {
    let record = record.strip_prefix("local-data:").unwrap_or(record).trim().trim_matches('"');
    let fields = record.split_whitespace().collect::<Vec<_>>();
    (fields.len() >= 4 && fields[1].eq_ignore_ascii_case("IN"))
        .then(|| fields[2].to_ascii_uppercase())
}

fn pending_logical_key(
    kind: &str, module_id: &str, target_path: Option<&str>, document: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(document) = document else { return Ok(None); };
    let document: Value = serde_json::from_str(document)
        .map_err(|error| format!("interactable-document-invalid: {error}"))?;
    let evidence = document.get("evidence");
    // Interactable's extension fields are serialized inline, not under `extra`.
    if let Some(marker) = document.get("json_key_proposal") {
        let key = marker.get("key").and_then(Value::as_str)
            .ok_or("interactable-completion-json-key-identity-invalid")?;
        let target = target_path.ok_or("interactable-completion-json-key-target-absent")?;
        return key_json(json!(["json-key",target,key])).map(Some);
    }
    for marker_name in ["staff_proposal", "command_proposal", "command"] {
        if let Some(step) = document.get(marker_name)
            .and_then(|value| value.get("step_id")).and_then(Value::as_str) {
            return key_json(json!(["module-step",kind,module_id,step])).map(Some);
        }
    }
    if kind == "dns-record" {
        let record = evidence.and_then(|value| value.get("record")).and_then(Value::as_str);
        let owner = evidence.and_then(|value| value.get("canonical_name")).and_then(Value::as_str)
            .or_else(|| evidence.and_then(|value| value.get("hostname")).and_then(Value::as_str));
        let rr_type = evidence.and_then(|value| value.get("record_type")).and_then(Value::as_str)
            .map(str::to_ascii_uppercase).or_else(|| record.and_then(dns_record_type));
        if let (Some(owner), Some(rr_type)) = (owner, rr_type) {
            let config_target = target_path.or_else(|| evidence.and_then(|value| value.get("target_path")).and_then(Value::as_str))
                .or_else(|| evidence.and_then(|value| value.get("target")).and_then(Value::as_str))
                .or(Some(crate::bands::config_propose::dns_record::TARGET));
            let normalized_owner = if owner == "." { "." } else { owner.trim_end_matches('.') };
            return key_json(json!(["dns-record",normalized_owner.to_ascii_lowercase(),rr_type,config_target]))
                .map(Some);
        }
    }
    if kind == "toolchain-ratchet" {
        let component = evidence.and_then(|value| value.get("component")).and_then(Value::as_str)
            .or_else(|| evidence.and_then(|value| value.pointer("/witness/component")).and_then(Value::as_str));
        let lane = evidence.and_then(|value| value.get("lane")).and_then(Value::as_str);
        if let (Some(component), Some(lane)) = (component, lane) {
            return key_json(json!(["ratchet",module_id,component,lane])).map(Some);
        }
    }
    if kind == "hermes-appearance" {
        let skin = evidence.and_then(|value| value.get("skin_name")).and_then(Value::as_str);
        let homes = evidence.and_then(|value| value.get("homes")).and_then(Value::as_array)
            .map(|homes| homes.iter().filter_map(|home| home.get("home").and_then(Value::as_str))
                .map(str::to_owned).collect::<BTreeSet<_>>());
        if let (Some(skin), Some(homes)) = (skin, homes) {
            if !homes.is_empty() {
                return key_json(json!(["appearance",module_id,skin,homes])).map(Some);
            }
        }
    }
    if let Some(target) = target_path {
        return key_json(json!(["file",kind,target])).map(Some);
    }
    let step = evidence.and_then(|value| value.get("step_id")).and_then(Value::as_str);
    if matches!(kind, "staff" | "command") {
        if let Some(step) = step { return key_json(json!(["module-step",kind,module_id,step])).map(Some); }
    }
    Ok(None)
}

/// The caller owns the proposal transaction. No command or reply Value crosses
/// this boundary; only the settled proposal identity and proven disposition do.
pub(crate) fn complete_proposal_on(
    connection: &Connection, id: &str, kind: &str, disposition: CompletionDisposition, changed: bool,
) -> Result<bool, String> {
    // Bound the escaped identity bytes as well as the typed SQLite row.
    if serde_json::to_vec(&(id, kind)).map_err(|error| error.to_string())?.len() > 512 {
        return Err("interactable-completion-identity-too-long".into());
    }
    let pending: Option<(String,String,Option<String>,Option<String>)> = connection.query_row(
        "SELECT kind,module_id,target_path,document FROM proposals WHERE feed_id=?1 AND id=?2",
        params![PROPOSAL_FEED,id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(database_error)?;
    let Some((pending_kind,module_id,target_path,document)) = pending else { return Ok(false); };
    if pending_kind != kind { return Ok(false); }
    let logical_key = pending_logical_key(kind,&module_id,target_path.as_deref(),document.as_deref())?;
    if !remove_proposal_on(connection, id)? { return Ok(false); }
    if let Some(logical_key) = logical_key.as_deref() {
        connection.execute(
            "UPDATE interactable_completion_deeds SET disposition='superseded',changed=0
             WHERE logical_key=?1 AND id<>?2 AND disposition<>'superseded'",
            params![logical_key,id],
        ).map_err(database_error)?;
    }
    connection.execute(
        "INSERT INTO interactable_completion_deeds(id,kind,disposition,changed,resolved_at,logical_key)
         VALUES(?1,?2,?3,?4,strftime('%Y-%m-%dT%H:%M:%fZ','now'),?5)",
        params![id,kind,disposition.as_str(),changed,logical_key],
    ).map_err(database_error)?;
    Ok(true)
}

pub(crate) fn load_proposals_on(connection: &Connection) -> Result<InteractablesFeed, String> {
    let has_document: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('proposals') WHERE name='document')",
        [], |row| row.get(0),
    ).map_err(database_error)?;
    if !has_document { return Ok(make_feed(Vec::new())); }
    let mut query = connection.prepare(
        "SELECT document,silenced,has_run FROM proposals WHERE feed_id=?1 AND document IS NOT NULL ORDER BY position IS NULL,position,rowid"
    ).map_err(database_error)?;
    let mut rows = query.query([PROPOSAL_FEED]).map_err(database_error)?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().map_err(database_error)? {
        let document: String = row.get(0).map_err(database_error)?;
        let mut item: Interactable = serde_json::from_str(&document)
            .map_err(|error| format!("interactable-document-invalid: {error}"))?;
        item.silenced = row.get(1).map_err(database_error)?;
        item.has_run = row.get(2).map_err(database_error)?;
        items.push(item);
    }
    Ok(make_feed(items))
}

pub(crate) fn load_proposal_on(connection: &Connection, id: &str) -> Result<Option<Interactable>, String> {
    let has_document: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('proposals') WHERE name='document')",
        [], |row| row.get(0),
    ).map_err(database_error)?;
    if !has_document { return Ok(None); }
    let row: Option<(String, bool, bool)> = connection.query_row(
        "SELECT document,silenced,has_run FROM proposals WHERE feed_id=?1 AND id=?2 AND document IS NOT NULL AND kind!='engine-replacement'",
        params![PROPOSAL_FEED,id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional().map_err(database_error)?;
    row.map(|(document, silenced, has_run)| {
        let mut item: Interactable = serde_json::from_str(&document)
            .map_err(|error| format!("interactable-document-invalid: {error}"))?;
        item.silenced = silenced;
        item.has_run = has_run;
        Ok(item)
    }).transpose()
}

pub(crate) fn load_proposal(id: &str) -> Result<Option<Interactable>, String> {
    match reader()? {
        Some(connection) => load_proposal_on(&connection, id),
        None => Ok(None),
    }
}

pub(crate) fn set_proposal_silence_on(connection: &Connection, item: &Interactable) -> Result<(), String> {
    let document = serde_json::to_string(item).map_err(|error| error.to_string())?;
    connection.execute("UPDATE proposals SET silenced=?1, document=?2 WHERE feed_id=?3 AND id=?4 AND document IS NOT NULL",
        params![item.silenced,document,PROPOSAL_FEED,item.id]).map_err(database_error)?;
    // A declared feed seat validates the composed full feed before commit.
    if let Some(seat) = crate::atoms::ask::mint_seats::feed_if_present()? {
        let feed = load_proposals_on(connection)?;
        seat.validate_ruyi(&serde_json::to_value(feed).map_err(|error| error.to_string())?)?;
    }
    Ok(())
}

pub(crate) fn remove_proposal_on(connection: &Connection, id: &str) -> Result<bool, String> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM proposals WHERE feed_id=?1 AND id=?2 AND document IS NOT NULL)",
        params![PROPOSAL_FEED,id], |row| row.get(0),
    ).map_err(database_error)?;
    if exists {
        connection.execute("DELETE FROM proposal_config WHERE feed_id=?1 AND id=?2", params![PROPOSAL_FEED,id]).map_err(database_error)?;
        connection.execute("DELETE FROM proposals WHERE feed_id=?1 AND id=?2", params![PROPOSAL_FEED,id]).map_err(database_error)?;
    }
    Ok(exists)
}

pub(crate) fn validate_proposals_on(connection: &Connection) -> Result<(), String> {
    if let Some(seat) = crate::atoms::ask::mint_seats::feed_if_present()? {
        let feed = load_proposals_on(connection)?;
        seat.validate_ruyi(&serde_json::to_value(feed).map_err(|error| error.to_string())?)?;
    }
    Ok(())
}

pub(crate) fn has_proposal_kind(kind: &str) -> Result<bool, String> {
    let Some(connection) = reader()? else { return Ok(false); };
    let has_document: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('proposals') WHERE name='document')",
        [], |row| row.get(0),
    ).map_err(database_error)?;
    if !has_document { return Ok(false); }
    connection.query_row("SELECT EXISTS(SELECT 1 FROM proposals WHERE feed_id=?1 AND kind=?2 AND document IS NOT NULL)",
        params![PROPOSAL_FEED,kind], |row| row.get(0)).map_err(database_error)
}

fn config_table_exists(connection: &Connection, table: &str) -> Result<bool, String> {
    connection.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [table], |row| row.get(0)).map_err(database_error)
}

pub(crate) fn config_ancestor(target: &Path, module: &str) -> Result<Option<String>, String> {
    let Some(connection) = reader()? else { return Ok(None); };
    if !config_table_exists(&connection, "config_ancestors")? { return Ok(None); }
    connection.query_row(
        "SELECT blob_oid FROM config_ancestors WHERE target_path=?1 AND module_id=?2",
        params![target.as_os_str().as_bytes(), module], |row| row.get(0),
    ).optional().map_err(database_error)
}

pub(crate) fn put_config_ancestor_on(connection: &Connection, target: &Path, module: &str, oid: &str) -> Result<(), String> {
    connection.execute(
        "INSERT INTO config_ancestors(target_path,module_id,blob_oid) VALUES(?1,?2,?3)
         ON CONFLICT(target_path) DO UPDATE SET module_id=excluded.module_id,blob_oid=excluded.blob_oid
         WHERE module_id IS NOT excluded.module_id OR blob_oid IS NOT excluded.blob_oid",
        params![target.as_os_str().as_bytes(), module, oid],
    ).map_err(database_error)?;
    Ok(())
}

pub(crate) fn clear_config_custody_on(connection: &Connection, target: &Path, module: &str) -> Result<(), String> {
    let key = params![target.as_os_str().as_bytes(), module];
    connection.execute("DELETE FROM config_ancestors WHERE target_path=?1 AND module_id=?2", key).map_err(database_error)?;
    connection.execute("DELETE FROM config_notices WHERE target_path=?1 AND module_id=?2", key).map_err(database_error)?;
    Ok(())
}

pub(crate) fn update_config_custody_on(connection: &Connection, update: &ConfigCustodyUpdate) -> Result<(), String> {
    let target = &update.target_path;
    let module = &update.module_id;
    if update.absent { return clear_config_custody_on(connection, target, module); }
    if let Some(oid) = &update.ancestor_oid { put_config_ancestor_on(connection, target, module, oid)?; }
    let key = target.as_os_str().as_bytes();
    if let Some(notice) = &update.notice {
        connection.execute(
            "INSERT INTO config_notices(target_path,module_id,live_sha,nearest_ref_sha,nearest_reference,score,threshold,reason)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(target_path) DO UPDATE SET module_id=excluded.module_id,live_sha=excluded.live_sha,
                nearest_ref_sha=excluded.nearest_ref_sha,nearest_reference=excluded.nearest_reference,
                score=excluded.score,threshold=excluded.threshold,reason=excluded.reason
             WHERE module_id IS NOT excluded.module_id OR live_sha IS NOT excluded.live_sha
                OR nearest_ref_sha IS NOT excluded.nearest_ref_sha OR nearest_reference IS NOT excluded.nearest_reference
                OR score IS NOT excluded.score OR threshold IS NOT excluded.threshold OR reason IS NOT excluded.reason",
            params![key,module,notice.live_sha,notice.nearest_ref_sha,notice.nearest_reference,notice.score,notice.threshold,notice.reason],
        ).map_err(database_error)?;
    } else {
        connection.execute("DELETE FROM config_notices WHERE target_path=?1 AND module_id=?2", params![key,module])
            .map_err(database_error)?;
    }
    Ok(())
}

pub(crate) fn config_custody_surfaces_on(connection: &Connection) -> Result<Vec<(PathBuf, String)>, String> {
    let mut query = connection.prepare("SELECT target_path,module_id FROM config_ancestors
        UNION SELECT target_path,module_id FROM config_notices").map_err(database_error)?;
    let rows = query.query_map([], |row| {
        let path: Vec<u8> = row.get(0)?;
        Ok((PathBuf::from(std::ffi::OsString::from_vec(path)), row.get(1)?))
    }).map_err(database_error)?;
    rows.collect::<Result<_,_>>().map_err(database_error)
}

pub(crate) fn load_config_notices_on(connection: &Connection) -> Result<Vec<ConfigNotice>, String> {
    // Before the first new writer, read the old database without migrating it.
    if !config_table_exists(connection, "config_notices")? { return Ok(Vec::new()); }
    let mut query = connection.prepare("SELECT target_path,live_sha,nearest_ref_sha,nearest_reference,score,threshold,reason
        FROM config_notices ORDER BY target_path").map_err(database_error)?;
    let rows = query.query_map([], |row| {
        let path: Vec<u8> = row.get(0)?;
        Ok(ConfigNotice {
            target_path: PathBuf::from(std::ffi::OsString::from_vec(path)),
            live_sha: row.get(1)?, nearest_ref_sha: row.get(2)?, nearest_reference: row.get(3)?,
            score: row.get(4)?, threshold: row.get(5)?, reason: row.get(6)?,
        })
    }).map_err(database_error)?;
    rows.collect::<Result<_,_>>().map_err(database_error)
}

pub(crate) fn load_proposals() -> Result<InteractablesFeed, String> {
    match reader()? {
        Some(connection) => load_proposals_on(&connection),
        None => Ok(make_feed(Vec::new())),
    }
}

fn rollback_table_exists(connection: &Connection, table: &str) -> Result<bool, String> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [table], |row| row.get(0),
    ).map_err(database_error)
}

fn rollback_has_building_column(connection: &Connection) -> Result<bool, String> {
    connection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('rollback_root') WHERE name='building')",
        [], |row| row.get(0)).map_err(database_error)
}

fn rollback_has_pending_pointer_column(connection: &Connection) -> Result<bool, String> {
    connection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('rollback_pointer') WHERE name='pending_to_run_id')",
        [], |row| row.get(0)).map_err(database_error)
}

fn rollback_has_service_identity(connection: &Connection) -> Result<bool, String> {
    connection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('rollback_service') WHERE name='main_pid')",
        [], |row| row.get(0)).map_err(database_error)
}

fn rollback_insert_roots(connection: &Connection, run_id: &str, rows: &RollbackRows, building: bool) -> Result<(), String> {
    let mut insert_root = connection.prepare("INSERT INTO rollback_root(run_id,path,member,building) VALUES (?1,?2,?3,?4)").map_err(database_error)?;
    for (path, member) in &rows.roots {
        insert_root.execute(params![run_id,path,member,building]).map_err(database_error)?;
    }
    let mut insert_node = connection.prepare("INSERT INTO rollback_node(run_id,path,kind,mode,uid,gid,sha256,link) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)").map_err(database_error)?;
    for node in &rows.nodes {
        insert_node.execute(params![run_id,node.path,node.kind,node.mode,node.uid,node.gid,node.sha256,node.link]).map_err(database_error)?;
    }
    Ok(())
}

fn initialize_rollback_schema(connection: &Connection) -> Result<(), String> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS rollback_press (run_id TEXT PRIMARY KEY, pid INTEGER NOT NULL, start_ticks INTEGER, state TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS rollback_root (run_id TEXT NOT NULL, path BLOB NOT NULL, member TEXT NOT NULL, building INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(run_id,path));
        CREATE TABLE IF NOT EXISTS rollback_node (run_id TEXT NOT NULL, path BLOB NOT NULL, kind INTEGER NOT NULL, mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL, sha256 BLOB, link BLOB, PRIMARY KEY(run_id,path));
        CREATE TABLE IF NOT EXISTS rollback_service (run_id TEXT NOT NULL, name TEXT NOT NULL, user INTEGER NOT NULL, target_user TEXT, enabled INTEGER NOT NULL, active INTEGER NOT NULL, main_pid INTEGER, exec_main_start_timestamp_monotonic INTEGER);
        CREATE TABLE IF NOT EXISTS rollback_pointer (run_id TEXT NOT NULL, integration_root BLOB NOT NULL, surface TEXT NOT NULL, from_run_id TEXT, to_run_id TEXT NOT NULL, pending_to_run_id TEXT, PRIMARY KEY(run_id,integration_root,surface));"
    ).map_err(database_error)?;
    if !rollback_has_building_column(connection)? {
        connection.execute_batch("ALTER TABLE rollback_root ADD COLUMN building INTEGER NOT NULL DEFAULT 0;").map_err(database_error)?;
    }
    if !rollback_has_pending_pointer_column(connection)? {
        connection.execute_batch("ALTER TABLE rollback_pointer ADD COLUMN pending_to_run_id TEXT;").map_err(database_error)?;
    }
    if !rollback_has_service_identity(connection)? {
        connection.execute_batch("ALTER TABLE rollback_service ADD COLUMN main_pid INTEGER;
            ALTER TABLE rollback_service ADD COLUMN exec_main_start_timestamp_monotonic INTEGER;").map_err(database_error)?;
    }
    Ok(())
}

pub(crate) fn rollback_begin(run_id: &str, rows: &RollbackRows, services: &[crate::atoms::ask::change_unit::ServiceStateSnapshot]) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        let present: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM rollback_press)", [], |row| row.get(0)).map_err(database_error)?;
        if present { return Err("rollback-shadow-record-present".into()); }
        // With no press, these can only be orphaned rows. Leave the table pages and schema in place.
        for table in ["rollback_root", "rollback_node", "rollback_service", "rollback_pointer"] {
            connection.execute(&format!("DELETE FROM {table} WHERE EXISTS(SELECT 1 FROM {table})"), []).map_err(database_error)?;
        }
        connection.execute("INSERT INTO rollback_press(run_id,pid,start_ticks,state) VALUES (?1,?2,?3,'building')",
            params![run_id, std::process::id(), crate::atoms::attest::convergence_receipts::current_process_start_ticks()]).map_err(database_error)?;
        rollback_insert_roots(connection, run_id, rows, false)?;
        for service in services {
            connection.execute("INSERT INTO rollback_service(run_id,name,user,target_user,enabled,active,main_pid,exec_main_start_timestamp_monotonic) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![run_id,service.name,service.user,service.target_user,service.enabled,service.active,service.main_pid,service.exec_main_start_timestamp_monotonic]).map_err(database_error)?;
        }
        Ok(())
    })
}

pub(crate) fn rollback_append_roots(run_id: &str, rows: &RollbackRows) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        let held: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM rollback_press WHERE run_id=?1 AND state='held')",
            [run_id], |row| row.get(0)).map_err(database_error)?;
        if !held { return Err("harmonia-state-database-failed: rollback press not held".into()); }
        // Never demote the press: a kill during this build still owes the earlier roots.
        rollback_insert_roots(connection, run_id, rows, true)
    })
}

pub(crate) fn rollback_hold_appended_roots(run_id: &str, rows: &RollbackRows) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        let mut hold = connection.prepare("UPDATE rollback_root SET building=0 WHERE run_id=?1 AND path=?2 AND building=1").map_err(database_error)?;
        for (path, _) in &rows.roots {
            if hold.execute(params![run_id,path]).map_err(database_error)? != 1 {
                return Err("harmonia-state-database-failed: rollback building root absent".into());
            }
        }
        Ok(())
    })
}

pub(crate) fn rollback_abort_appended_roots(run_id: &str, rows: &RollbackRows) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        let mut remove_root = connection.prepare("DELETE FROM rollback_root WHERE run_id=?1 AND path=?2 AND building=1").map_err(database_error)?;
        for (path, _) in &rows.roots {
            if remove_root.execute(params![run_id,path]).map_err(database_error)? != 1 {
                return Err("harmonia-state-database-failed: rollback building root absent".into());
            }
        }
        let mut remove_node = connection.prepare("DELETE FROM rollback_node WHERE run_id=?1 AND path=?2").map_err(database_error)?;
        for node in &rows.nodes {
            remove_node.execute(params![run_id,node.path]).map_err(database_error)?;
        }
        Ok(())
    })
}

pub(crate) fn rollback_mark(run_id: &str, state: &str) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        let changed = connection.execute("UPDATE rollback_press SET state=?1 WHERE run_id=?2", params![state,run_id]).map_err(database_error)?;
        if changed != 1 { return Err("harmonia-state-database-failed: rollback press row absent".into()); }
        Ok(())
    })
}

pub(crate) fn rollback_begin_pointer_move(
    run_id: &str,
    integration_root: &Path,
    surface: &str,
    from_run_id: Option<&str>,
    to_run_id: &str,
) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        // The legacy NOT NULL column uses the empty string only for an initially
        // absent pointer; valid rung identities are never empty.
        let changed = connection.execute(
            "INSERT INTO rollback_pointer(run_id,integration_root,surface,from_run_id,to_run_id,pending_to_run_id)
             SELECT ?1,?2,?3,?4,COALESCE(?4,''),?5 WHERE EXISTS(SELECT 1 FROM rollback_press WHERE run_id=?1 AND state='held')
             ON CONFLICT(run_id,integration_root,surface) DO UPDATE SET pending_to_run_id=excluded.pending_to_run_id
             WHERE rollback_pointer.pending_to_run_id IS NULL AND rollback_pointer.to_run_id IS COALESCE(?4,'')",
            params![run_id,integration_root.as_os_str().as_bytes(),surface,from_run_id,to_run_id],
        ).map_err(database_error)?;
        if changed != 1 { return Err("harmonia-state-database-failed: rollback press not held or pointer journal conflict".into()); }
        Ok(())
    })
}

pub(crate) fn rollback_commit_pointer_move(run_id: &str, integration_root: &Path, surface: &str, to_run_id: &str) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        let changed = connection.execute(
            "UPDATE rollback_pointer SET to_run_id=?4,pending_to_run_id=NULL
             WHERE run_id=?1 AND integration_root=?2 AND surface=?3 AND pending_to_run_id=?4
             AND EXISTS(SELECT 1 FROM rollback_press WHERE run_id=?1 AND state='held')",
            params![run_id,integration_root.as_os_str().as_bytes(),surface,to_run_id],
        ).map_err(database_error)?;
        if changed != 1 { return Err("harmonia-state-database-failed: rollback pointer pending target absent".into()); }
        Ok(())
    })
}

pub(crate) fn rollback_delete(run_id: &str) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        rollback_delete_on(connection, run_id)?;
        Ok(())
    })
}

fn rollback_delete_on(connection: &Connection, run_id: &str) -> Result<(), String> {
    for table in ["rollback_node", "rollback_service", "rollback_pointer", "rollback_root", "rollback_press"] {
        if rollback_table_exists(connection, table)? {
            connection.execute(&format!("DELETE FROM {table} WHERE run_id=?1"), [run_id]).map_err(database_error)?;
        }
    }
    Ok(())
}

pub(crate) fn rollback_takeover(observed: &RollbackPress) -> Result<Option<bool>, String> {
    with_proposal_transaction(|connection| {
        let same: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM rollback_press WHERE run_id=?1 AND pid=?2 AND start_ticks IS ?3 AND state='held')", params![observed.run_id,observed.pid,observed.start_ticks], |r| r.get(0)).map_err(database_error)?;
        if !same { return Ok(None); }
        let mut recoverable = false;
        for table in ["rollback_node", "rollback_service", "rollback_pointer"] {
            if rollback_table_exists(connection, table)? && connection.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE run_id=?1)"),
                [&observed.run_id], |row| row.get(0),
            ).map_err(database_error)? {
                recoverable = true;
                break;
            }
        }
        if !recoverable { return Ok(Some(false)); }
        connection.execute("UPDATE rollback_press SET pid=?1,start_ticks=?2 WHERE run_id=?3", params![std::process::id(),crate::atoms::attest::convergence_receipts::current_process_start_ticks(),observed.run_id]).map_err(database_error)?;
        Ok(Some(true))
    })
}

pub(crate) fn rollback_rows(run_id: &str) -> Result<(
    RollbackRows,
    Vec<crate::atoms::ask::change_unit::ServiceStateSnapshot>,
    Vec<RollbackPointerRow>,
), String> {
    let connection = reader()?.ok_or_else(|| "rollback database absent".to_string())?;
    let mut query = connection.prepare("SELECT path,member FROM rollback_root WHERE run_id=?1").map_err(database_error)?;
    let roots = query.query_map([run_id], |r| Ok((r.get(0)?, r.get(1)?))).map_err(database_error)?.collect::<Result<Vec<_>,_>>().map_err(database_error)?;
    let mut query = connection.prepare("SELECT path,kind,mode,uid,gid,sha256,link FROM rollback_node WHERE run_id=?1").map_err(database_error)?;
    let nodes = query.query_map([run_id], |r| Ok(RollbackNodeRow { path:r.get(0)?,kind:r.get(1)?,mode:r.get(2)?,uid:r.get(3)?,gid:r.get(4)?,sha256:r.get(5)?,link:r.get(6)? })).map_err(database_error)?.collect::<Result<Vec<_>,_>>().map_err(database_error)?;
    // An older held press is recovered before the additive writer migration.
    let service_sql = if rollback_has_service_identity(&connection)? {
        "SELECT name,user,target_user,enabled,active,main_pid,exec_main_start_timestamp_monotonic FROM rollback_service WHERE run_id=?1"
    } else {
        "SELECT name,user,target_user,enabled,active,NULL,NULL FROM rollback_service WHERE run_id=?1"
    };
    let mut query = connection.prepare(service_sql).map_err(database_error)?;
    let services = query.query_map([run_id], |r| Ok(crate::atoms::ask::change_unit::ServiceStateSnapshot {
        name: r.get(0)?, user: r.get(1)?, target_user: r.get(2)?, enabled: r.get(3)?, active: r.get(4)?,
        main_pid: r.get(5)?, exec_main_start_timestamp_monotonic: r.get(6)?, needs_reload: false,
    })).map_err(database_error)?.collect::<Result<Vec<_>,_>>().map_err(database_error)?;
    let pointers = if rollback_table_exists(&connection, "rollback_pointer")? {
        // A dead press from an older engine must be readable before migration.
        let sql = if rollback_has_pending_pointer_column(&connection)? {
            "SELECT integration_root,surface,from_run_id,to_run_id,pending_to_run_id FROM rollback_pointer WHERE run_id=?1"
        } else {
            "SELECT integration_root,surface,from_run_id,to_run_id,NULL FROM rollback_pointer WHERE run_id=?1"
        };
        let mut query = connection.prepare(sql).map_err(database_error)?;
        let rows = query.query_map([run_id], |row| Ok(RollbackPointerRow {
            integration_root: PathBuf::from(std::ffi::OsString::from_vec(row.get(0)?)),
            surface: row.get(1)?,
            from_run_id: row.get(2)?,
            to_run_id: row.get::<_, Option<String>>(3)?.filter(|value| !value.is_empty()),
            pending_to_run_id: row.get(4)?,
        })).map_err(database_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(database_error)?
    } else {
        Vec::new()
    };
    Ok((RollbackRows { roots, nodes }, services, pointers))
}

pub(crate) fn rollback_clear_dead(
    observed: &RollbackPress, remove: impl FnOnce(&[PathBuf]) -> Result<(), String>,
) -> Result<(), String> {
    with_proposal_transaction(|connection| {
        let still_clearable: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM rollback_press WHERE run_id=?1 AND pid=?2 AND start_ticks IS ?3 AND state=?4 AND state IN ('building','closing'))",
            params![observed.run_id, observed.pid, observed.start_ticks, observed.state], |row| row.get(0),
        ).map_err(database_error)?;
        if !still_clearable { return Ok(()); }
        let mut query = connection.prepare("SELECT path FROM rollback_root WHERE run_id=?1 ORDER BY path").map_err(database_error)?;
        let roots = query.query_map([&observed.run_id], |row| row.get::<_,Vec<u8>>(0)).map_err(database_error)?
            .map(|path| path.map(|bytes| PathBuf::from(std::ffi::OsString::from_vec(bytes))))
            .collect::<Result<Vec<_>,_>>().map_err(database_error)?;
        drop(query);
        remove(&roots)?;
        rollback_delete_on(connection, &observed.run_id)?;
        Ok(())
    })
}

pub(crate) fn rollback_read() -> Result<Option<RollbackPress>, String> {
    let Some(connection) = reader()? else { return Ok(None); };
    let exists: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='rollback_press')", [], |row| row.get(0)).map_err(database_error)?;
    if !exists { return Ok(None); }
    connection.prepare("SELECT run_id,pid,start_ticks,state FROM rollback_press LIMIT 0").map_err(database_error)?;
    let row: Option<(String,u32,Option<u64>,String)> = connection.query_row(
        "SELECT run_id,pid,start_ticks,state FROM rollback_press LIMIT 1", [],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(database_error)?;
    let Some((run_id,pid,start_ticks,state)) = row else { return Ok(None); };
    // A press held by the older engine has no per-root building phase.
    let sql = if rollback_has_building_column(&connection)? {
        "SELECT path,building FROM rollback_root WHERE run_id=?1 ORDER BY path"
    } else {
        "SELECT path,0 FROM rollback_root WHERE run_id=?1 ORDER BY path"
    };
    let mut query = connection.prepare(sql).map_err(database_error)?;
    let mut roots = Vec::new();
    let mut building_roots = Vec::new();
    for row in query.query_map([&run_id], |row| Ok((row.get::<_,Vec<u8>>(0)?, row.get::<_,bool>(1)?))).map_err(database_error)? {
        let (bytes, building) = row.map_err(database_error)?;
        let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
        if building { building_roots.push(path.clone()); }
        roots.push(path);
    }
    Ok(Some(RollbackPress { run_id,pid,start_ticks,state,roots,building_roots }))
}

pub(crate) fn with_proposal_transaction<T>(operation: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
    let mut connection = writer()?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database_error)?;
    let result = operation(&transaction)?;
    transaction.commit().map_err(database_error)?;
    Ok(result)
}

pub(crate) fn save_proposals_on(
    connection: &Connection, feed: &InteractablesFeed, config: &[ConfigProposal],
) -> Result<(), String> {
    let mut visible = feed.clone();
    visible.receipts.clear();
    visible.extra.clear();
    for item in &mut visible.interactables {
        let flags: Option<(bool, bool)> = connection.query_row(
            "SELECT silenced,has_run FROM proposals WHERE feed_id=?1 AND id=?2 AND document IS NULL",
            params![PROPOSAL_FEED,item.id], |row| Ok((row.get(0)?,row.get(1)?)),
        ).optional().map_err(database_error)?;
        if let Some((silenced, has_run)) = flags {
            item.silenced = silenced;
            item.has_run = has_run;
        }
    }
    if let Some(seat) = crate::atoms::ask::mint_seats::feed_if_present()? {
        seat.validate_ruyi(&serde_json::to_value(&visible).map_err(|error| error.to_string())?)?;
    }
    project_proposal_rows(connection, PROPOSAL_FEED, &visible)?;
    for proposal in config.iter().filter(|proposal| visible.interactables.iter().any(|item| item.id == proposal.id && !item.has_run)) {
        upsert_config_row(connection, PROPOSAL_FEED, proposal)?;
    }
    for receipt in &feed.receipts { record_appearance_facts(connection, receipt)?; }
    Ok(())
}

pub(crate) fn retire_unmatched_ruyi_on(connection: &Connection) -> Result<(), String> {
    connection.execute(
        "DELETE FROM proposal_config WHERE feed_id=?1 AND id IN \
         (SELECT id FROM proposals WHERE feed_id=?1 AND document IS NULL AND \
          kind IN ('ruyi-bump','dns-record','toolchain-ratchet','household-trust-renew'))",
        [PROPOSAL_FEED],
    ).map_err(database_error)?;
    connection.execute(
        "DELETE FROM proposals WHERE feed_id=?1 AND document IS NULL AND \
         kind IN ('ruyi-bump','dns-record','toolchain-ratchet','household-trust-renew')",
        [PROPOSAL_FEED],
    ).map_err(database_error)?;
    Ok(())
}

pub(crate) fn retire_unseen_documents_on(
    connection: &Connection, active: &std::collections::BTreeSet<String>,
    observed: &std::collections::BTreeSet<String>,
    recognized: &std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let mut after: Option<String> = None;
    loop {
        let next: Option<(String,String,String)> = connection.query_row(
            "SELECT id,module_id,kind FROM proposals WHERE feed_id=?1 AND document IS NULL AND (?2 IS NULL OR id>?2) \
             ORDER BY id LIMIT 1", params![PROPOSAL_FEED,after], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        ).optional().map_err(database_error)?;
        let Some((id, module, kind)) = next else { break; };
        let independently_observed = matches!(kind.as_str(), "ruyi-bump" | "dns-record" | "toolchain-ratchet" | "household-trust-renew");
        if !active.contains(&module) || kind == "engine-replacement"
            || (!independently_observed && observed.contains(&module) && !recognized.contains(&id)) {
            connection.execute("DELETE FROM proposal_config WHERE feed_id=?1 AND id=?2", params![PROPOSAL_FEED,id]).map_err(database_error)?;
            connection.execute("DELETE FROM proposals WHERE feed_id=?1 AND id=?2 AND document IS NULL", params![PROPOSAL_FEED,id]).map_err(database_error)?;
        }
        after = Some(id);
    }
    Ok(())
}

pub(crate) fn adopted_homes_on(connection: &Connection, module: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let mut query = connection.prepare("SELECT home FROM appearance_adoption WHERE module_id=?1").map_err(database_error)?;
    let homes = query.query_map([module], |row| row.get(0)).map_err(database_error)?
        .collect::<Result<_,_>>().map_err(database_error)?;
    Ok(homes)
}

pub(crate) fn adopted_homes(module: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let Some(connection) = reader()? else { return Ok(Default::default()); };
    if connection.prepare("SELECT home FROM appearance_adoption LIMIT 0").is_err() { return Ok(Default::default()); }
    adopted_homes_on(&connection, module)
}

pub(crate) fn appearance_completed(module: &str, id: &str) -> Result<bool, String> {
    let Some(connection) = reader()? else { return Ok(false); };
    if connection.prepare("SELECT id FROM appearance_completion LIMIT 0").is_err() { return Ok(false); }
    connection.query_row("SELECT EXISTS(SELECT 1 FROM appearance_completion WHERE module_id=?1 AND id=?2 AND ok=1)",
        params![module,id], |row| row.get(0)).map_err(database_error)
}
