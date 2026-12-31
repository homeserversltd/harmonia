//! Local, engine-maintained Ruyi state.
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "ruyi/dns.rs"]
mod dns;
#[path = "ruyi/registrant.rs"]
pub(crate) mod registrant;
use dns::{resolve_ipv4, DnsLookup};
pub(crate) use registrant::read_perspective;

// Identity of this running engine, not a checkout, receipt, or release lookup.
pub(crate) const HARMONIA_BUILD_SHA: Option<&str> = option_env!("HARMONIA_BUILD_SHA");
const HARMONIA_BUILD_RUSTC_VERSION: Option<&str> = option_env!("HARMONIA_BUILD_RUSTC_VERSION");
pub(crate) const ROW_SCHEMA: &str = "caduceus.ruyi.v1";
const DEFAULT_RUYI_PATH: &str = "/etc/appliance/ruyi.json";
const RUYI_PATH_ENV: &str = "HARMONIA_RUYI_PATH";

pub(crate) fn canonical_name(hostname: &str) -> String {
    if hostname == "home" {
        "home.arpa".into()
    } else {
        format!("{hostname}.home.arpa")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LastUpdate {
    pub run_id: String,
    pub converged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RuyiRow {
    pub schema: String,
    pub mac: String,
    pub hostname: String,
    pub canonical_name: String,
    pub ipv4: String,
    pub profile: String,
    pub gui_face: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caduceus_port: Option<u16>,
    #[serde(default, deserialize_with = "nullable_string")]
    pub caduceus_sha: String,
    #[serde(default, deserialize_with = "nullable_string")]
    pub env_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harmonia_rustc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_installed: Option<String>,
    pub harmonia_sha: String,
    pub syzygy_sha: Option<String>,
    #[serde(default)]
    pub stamp_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_identity: Option<serde_json::Value>,
    pub last_seen: u64,
    pub last_update: LastUpdate,
}

/// Resolve the local Ruyi state path. Tests may override it with
/// `HARMONIA_RUYI_PATH` without changing the production default.
pub(crate) fn ruyi_path() -> PathBuf {
    env::var_os(RUYI_PATH_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_RUYI_PATH))
}

fn nullable_string<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

pub(crate) fn compiled_rustc_version() -> Option<String> {
    HARMONIA_BUILD_RUSTC_VERSION
        .filter(|version| *version != "unset")
        .map(str::to_owned)
}

pub(crate) fn installed_rustc_version() -> Option<String> {
    let rustc = crate::atoms::command::capture("rustc", &["-Vv"]);
    if !rustc.ok {
        return None;
    }
    rustc.stdout.lines().find_map(|line| {
        line.strip_prefix("release:")
            .map(str::trim)
            .filter(|release| !release.is_empty())
            .map(str::to_owned)
    })
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

pub(crate) fn valid_mac(value: &str) -> bool {
    let octets: Vec<_> = value.split(':').collect();
    octets.len() == 6
        && octets.iter().all(|octet| {
            octet.len() == 2
                && octet
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(crate) fn valid_run_id(value: &str) -> bool {
    value.strip_prefix("run-").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// Validate the Ruyi row's schema, appliance identity, and exact digest shapes.
pub(crate) fn validate_row(row: &RuyiRow) -> Result<(), String> {
    if row.schema != ROW_SCHEMA {
        return Err("ruyi-schema-invalid".into());
    }
    if !valid_mac(&row.mac) {
        return Err("ruyi-mac-invalid".into());
    }
    if !valid_name(&row.hostname) {
        return Err("ruyi-hostname-invalid".into());
    }
    if row.canonical_name != canonical_name(&row.hostname) || !valid_name(&row.canonical_name) {
        return Err("ruyi-canonical-name-invalid".into());
    }
    if row.ipv4.parse::<Ipv4Addr>().is_err() {
        return Err("ruyi-ipv4-invalid".into());
    }
    if !valid_name(&row.profile) {
        return Err("ruyi-profile-invalid".into());
    }
    if row
        .gui_face
        .as_deref()
        .is_some_and(|face| !matches!(face, "Hyprland" | "Sway" | "Arcadia" | "Coronatio" | "Noesis"))
    {
        return Err("ruyi-gui-face-invalid".into());
    }
    if row.caduceus_port == Some(0) {
        return Err("ruyi-caduceus-port-invalid".into());
    }
    if (!row.caduceus_sha.is_empty() || row.syzygy_sha.is_some())
        && !valid_hex(&row.caduceus_sha, 40)
    {
        return Err("ruyi-caduceus-sha-invalid".into());
    }
    if (!row.env_sha.is_empty() || row.syzygy_sha.is_some()) && !valid_hex(&row.env_sha, 64) {
        return Err("ruyi-env-sha-invalid".into());
    }
    if !valid_hex(&row.harmonia_sha, 40) {
        return Err("ruyi-harmonia-sha-invalid".into());
    }
    if row
        .syzygy_sha
        .as_deref()
        .is_some_and(|sha| !valid_hex(sha, 64))
    {
        return Err("ruyi-syzygy-sha-invalid".into());
    }
    if row
        .stamp_sha
        .as_deref()
        .is_some_and(|sha| !valid_hex(sha, 64))
    {
        return Err("ruyi-stamp-sha-invalid".into());
    }
    if !valid_run_id(&row.last_update.run_id) {
        return Err("ruyi-last-update-run-id-invalid".into());
    }
    Ok(())
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalIdentity {
    pub mac: String,
    pub hostname: String,
    pub ipv4: String,
    pub first_missing_signal: Option<String>,
}

fn address_interfaces(stdout: &str, ipv4: Ipv4Addr) -> Vec<String> {
    let mut interfaces = Vec::new();
    for line in stdout.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let Some(interface) = fields.get(1) else {
            continue;
        };
        let Some(address) = fields
            .windows(2)
            .find_map(|pair| (pair[0] == "inet").then_some(pair[1]))
            .and_then(|value| value.split('/').next())
            .and_then(|value| value.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        let interface = interface.split('@').next().unwrap_or(interface).to_owned();
        if address == ipv4 && !interfaces.contains(&interface) {
            interfaces.push(interface);
        }
    }
    interfaces
}

fn dns_local_ipv4(dns_answers: &[Ipv4Addr], addresses: &str) -> Result<Option<Ipv4Addr>, String> {
    // A local resolver can answer from /etc/hosts; loopback is not a LAN A record.
    let mut answers = dns_answers
        .iter()
        .copied()
        .filter(|ipv4| !ipv4.is_loopback())
        .collect::<Vec<_>>();
    if answers.is_empty() {
        return Ok(None);
    }
    answers.sort_unstable();
    answers.dedup();
    let local = answers
        .into_iter()
        .filter(|ipv4| address_interfaces(addresses, *ipv4).len() == 1)
        .collect::<Vec<_>>();
    match local.as_slice() {
        [ipv4] => Ok(Some(*ipv4)),
        [] => Err("ruyi-local-dns-ipv4-not-local".into()),
        _ => Err("ruyi-local-dns-ipv4-ambiguous".into()),
    }
}

fn identity_for_ipv4(
    hostname: &str,
    ipv4: Ipv4Addr,
    addresses: &str,
    first_missing_signal: Option<&str>,
) -> Result<LocalIdentity, String> {
    let interfaces = address_interfaces(addresses, ipv4);
    let [interface] = interfaces.as_slice() else {
        return Err(if interfaces.is_empty() {
            "ruyi-local-ipv4-not-local"
        } else {
            "ruyi-local-ipv4-ambiguous"
        }
        .into());
    };
    let mac = fs::read_to_string(Path::new("/sys/class/net").join(interface).join("address"))
        .map_err(|_| "ruyi-local-mac-absent".to_string())?
        .trim()
        .to_ascii_lowercase();
    if !valid_mac(&mac) || mac == "00:00:00:00:00:00" {
        return Err("ruyi-local-mac-absent".into());
    }
    Ok(LocalIdentity {
        mac,
        hostname: hostname.into(),
        ipv4: ipv4.to_string(),
        first_missing_signal: first_missing_signal.map(str::to_owned),
    })
}

fn route_identity(hostname: &str, route: &str, addresses: &str) -> Result<LocalIdentity, String> {
    let fields = route.split_whitespace().collect::<Vec<_>>();
    let interface = fields
        .windows(2)
        .find_map(|pair| (pair[0] == "dev").then_some(pair[1]))
        .ok_or_else(|| "ruyi-local-route-answer-invalid".to_string())?;
    let ipv4 = fields
        .windows(2)
        .find_map(|pair| (pair[0] == "src").then_some(pair[1]))
        .and_then(|value| value.parse::<Ipv4Addr>().ok())
        .ok_or_else(|| "ruyi-local-route-answer-invalid".to_string())?;
    if address_interfaces(addresses, ipv4).as_slice() != [interface] {
        return Err("ruyi-local-route-interface-mismatch".into());
    }
    identity_for_ipv4(
        hostname,
        ipv4,
        addresses,
        Some("ruyi-local-dns-a-absent-route-identity"),
    )
}


/// Observe the local appliance identity using only bounded, read-only probes.
pub(crate) fn local_identity() -> Result<LocalIdentity, String> {
    let hostname = fs::read_to_string("/etc/hostname")
        .map_err(|_| "ruyi-local-hostname-read-failed".to_string())?
        .trim()
        .to_ascii_lowercase();
    if !valid_name(&hostname) {
        return Err("ruyi-local-hostname-invalid".into());
    }

    let addresses = crate::atoms::ask::read_only_command_with_timeout(
        "/usr/bin/ip",
        &[
            "-4".into(),
            "-o".into(),
            "addr".into(),
            "show".into(),
            "scope".into(),
            "global".into(),
        ],
        Duration::from_secs(2),
    );
    if !addresses.ok {
        return Err("ruyi-local-ipv4-command-failed".into());
    }
    let dns_answers = match resolve_ipv4(canonical_name(&hostname))? {
        DnsLookup::Absent => Vec::new(),
        DnsLookup::Answers(answers) => answers,
    };
    if let Some(ipv4) = dns_local_ipv4(&dns_answers, &addresses.stdout)? {
        return identity_for_ipv4(&hostname, ipv4, &addresses.stdout, None);
    }

    if let Ok(gateway) = registrant::default_gateway() {
        let route = crate::atoms::ask::read_only_command_with_timeout(
            "/usr/bin/ip",
            &[
                "-4".into(),
                "route".into(),
                "get".into(),
                gateway.to_string(),
            ],
            Duration::from_secs(2),
        );
        if !route.ok {
            return Err("ruyi-local-route-command-failed".into());
        }
        return route_identity(&hostname, &route.stdout, &addresses.stdout);
    }

    let seat = crate::atoms::ask::read_only_command_with_timeout(
        "/usr/bin/curl",
        &crate::atoms::ask::caduceus_door::staff_curl_args("/api/v1/ruyi", vec![
            "-fsS".into(), "--max-time".into(), "3".into(),
        ]),
        Duration::from_secs(4),
    );
    if !seat.ok {
        return Err("ruyi-local-caduceus-seat-command-failed".into());
    }
    let seat: serde_json::Value = serde_json::from_str(&seat.stdout)
        .map_err(|_| "ruyi-local-caduceus-seat-malformed".to_string())?;
    if seat
        .pointer("/seat/hostname")
        .and_then(serde_json::Value::as_str)
        != Some(hostname.as_str())
    {
        return Err("ruyi-local-caduceus-seat-hostname-mismatch".into());
    }
    let ipv4 = seat
        .pointer("/seat/ipv4")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<Ipv4Addr>().ok())
        .ok_or_else(|| "ruyi-local-caduceus-seat-ipv4-invalid".to_string())?;
    identity_for_ipv4(
        &hostname,
        ipv4,
        &addresses.stdout,
        Some("ruyi-local-dns-a-default-gateway-absent-seat-identity"),
    )
}

pub(crate) fn merge_fields(raw: &mut serde_json::Value, current: serde_json::Value) {
    match (raw, current) {
        (serde_json::Value::Object(raw), serde_json::Value::Object(current)) => {
            for (name, value) in current {
                merge_fields(raw.entry(name).or_insert(serde_json::Value::Null), value);
            }
        }
        (raw, current) => *raw = current,
    }
}
