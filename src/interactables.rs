use serde_json::Value;
#[cfg(any(test, feature = "test-facade"))]
use std::env;
use std::path::Path;
#[cfg(any(test, feature = "test-facade"))]
use std::path::PathBuf;

pub(crate) const FEED_SCHEMA: &str = "harmonia.config_proposals.feed.v1";
pub(crate) const LEGACY_FEED_SCHEMA: &str = "harmonia.interactables.feed.v1";
const HOUSEHOLD_TRUST_RENEW_RECEIPT: &str =
    "harmonia.interactables.household_trust_renew.receipt.v1";
pub(crate) mod homeserver_clock_utc {
    use super::{ActionOutcome, Interactable};
    use crate::bands::config_propose::clock_policy::ClockPolicy;
    use std::path::Path;

    pub(crate) const INTERACTABLE_ID: &str = "homeserver-clock-utc";
    const POLICY: ClockPolicy = ClockPolicy {
        interactable_id: INTERACTABLE_ID,
        marker_field: "homeserver_clock_utc",
        module_id: "household-time",
        profile_id: "homeserver",
        desired_timezone: "UTC",
        accepted_timezones: &["UTC", "Etc/UTC"],
        command_path: "/usr/bin/timedatectl",
        command_env: "HARMONIA_CLOCK_TIMEDATECTL",
        command_label: "timedatectl",
        already_current_label: "already-utc",
        readback_not_desired_signal: "timedatectl-readback-not-utc",
        observation_limit: 512,
        timeout_secs: 15,
        kind: "hard-stamp",
        signal_prefix: "homeserver-clock-utc-",
        module_authority_error: "homeserver-clock-utc-module-authority-absent household-time",
        refused_signal: "homeserver-clock-utc-refused",
        args_error: "interactable reconcile accepts no profile or other arguments",
        reconcile_could_change: "offer or remove the HomeServer UTC timezone interactable",
        run_could_change: "set this body's timezone to UTC using timedatectl",
        name: |observed| format!("Set this HomeServer timezone from {observed} to UTC"),
        description: |observed| format!("This HomeServer reports timezone {observed}. Press to set this body to UTC."),
        show_only_if: "profile=homeserver;timezone!=UTC;timezone!=Etc/UTC",
        completion_check: "timezone=UTC-or-Etc/UTC",
    };
    pub(crate) fn proposal_eligible_for_profile(profile: &crate::Profile) -> bool { POLICY.proposal_eligible_for_profile(profile) }
    pub(crate) fn is_generated_proposal(item: &Interactable) -> bool { POLICY.is_generated_proposal(item) }
    pub(crate) fn reconcile_for_update(profile: &crate::Profile) { POLICY.reconcile_for_update(profile) }
    #[allow(dead_code)]
    pub(crate) fn reconcile_from_certificate(args: &[String]) -> Result<(), String> { POLICY.reconcile_from_certificate(args) }
    pub(crate) fn reconcile_from_certificate_value(args: &[String]) -> ActionOutcome { POLICY.reconcile_from_certificate_value(args) }
    #[allow(dead_code)]
    pub(crate) fn run(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> Result<(), String> { POLICY.run(path, item, invocation) }
    pub(crate) fn run_value(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> ActionOutcome { POLICY.run_value(path, item, invocation) }
}
pub(crate) mod household_zone {
    use super::{ActionOutcome, Interactable};
    use crate::bands::config_propose::zone_policy::{self, ZonePolicy};
    use std::path::Path;

    pub(crate) const INTERACTABLE_ID: &str = "household-zone-resolve";
    pub(crate) const SET_INTERACTABLE_ID: &str = "household-zone-set";
    const POLICY: ZonePolicy = ZonePolicy {
        resolve_id: INTERACTABLE_ID,
        set_id: SET_INTERACTABLE_ID,
        module_id: "household-time",
        tool_id: "household-time",
        marker: "household_zone_role",
        evidence_zone_key: "household_zone",
        resolve_product: "homeserver",
        resolve_authority_error: "household-zone-homeserver-authority-required",
        follower_authority_error: "household-zone-face-authority-required",
        follower_products: &["hometv", "homesi", "homeconsole"],
        kind: "household-zone",
        mode_path: "/etc/appliance/config.json",
        target_path: "/etc/localtime",
        zoneinfo_path: "/usr/share/zoneinfo",
        command_env: "HARMONIA_CLOCK_CADUCEUS",
        command_path: "/usr/local/bin/caduceus",
        observe_args: &["time", "state"],
        mode_section: "time",
        mode_key: "zone_mode",
        follow_value: "follow",
        signal_prefix: "household-zone-",
        parse_utc: crate::tools::household_time::parse_utc,
        validate_timezone: crate::tools::household_time::validate_timezone,
        fresh_timezone: crate::tools::household_time::fresh_timezone,
        resolve_name: "Refresh the household timezone",
        resolve_description: "The household timezone observation is absent or stale. Press to refresh it.",
        resolve_diff: "household timezone fact: stale -> refreshed",
        resolve_condition: "profile=homeserver;household-zone=stale",
        resolve_completion: "household-zone=fresh",
        set_name: "Use the household timezone",
        set_description: "Set this device's timezone from the HomeServer.",
        set_condition: "household-zone=follow-and-different",
        set_completion: "household-zone=equal",
        backend: "caduceus",
        watch_operation: "watch-and-set",
        set_operation: "set-timezone",
        resolve_operation: "resolve",
    };

    pub(crate) fn proposal_eligible_for_certificate() -> bool {
        zone_policy::proposal_eligible_for_certificate(&POLICY)
    }
    pub(crate) fn set_proposal_eligible_for_certificate() -> bool {
        zone_policy::set_proposal_eligible_for_certificate(&POLICY)
    }
    pub(crate) fn is_generated_proposal(item: &Interactable) -> bool {
        zone_policy::is_generated_proposal(&POLICY, item)
    }
    pub(crate) fn is_generated_set_proposal(item: &Interactable) -> bool {
        zone_policy::is_generated_set_proposal(&POLICY, item)
    }
    pub(crate) fn reconcile_for_update(profile: &crate::Profile) {
        zone_policy::reconcile_for_update(&POLICY, profile)
    }
    pub(crate) fn reconcile_unavailable_profile() {
        zone_policy::reconcile_unavailable_profile(&POLICY)
    }
    pub(crate) fn require_follow_mode() -> Result<(), String> {
        zone_policy::require_follow_mode(&POLICY)
    }
    pub(crate) fn run_value(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> ActionOutcome {
        zone_policy::run_value(&POLICY, path, item, invocation)
    }
    pub(crate) fn run_set_value(path: &Path, item: &Interactable, invocation: Option<&crate::Invocation>) -> ActionOutcome {
        zone_policy::run_set_value(&POLICY, path, item, invocation)
    }
}
pub(crate) use crate::bands::config_propose::json_key;
pub(crate) use crate::bands::config_propose::accept::{retire_command_proposal, refresh_command_proposal};

pub(crate) fn is_ruyi_born_kind(kind: &str) -> bool {
    matches!(
        kind,
        "ruyi-bump" | "dns-record" | "toolchain-ratchet" | "household-trust-renew"
    )
}

pub(crate) struct OperatorHand(());

pub(crate) fn operator_hand() -> OperatorHand {
    OperatorHand(())
}

pub(crate) use crate::bands::config_propose::catalog::{ActionOutcome, DriftSummary, Interactable, InteractablesFeed, RecognitionCandidate, RecognitionResult, normalized_line_score, recognize_against_known_goods, make_feed, load_feed, load_feed_raw, ruyi_born_proposals, pending_config_proposal_count, interactable_command, list_value, silence_value, inspect_value, run_value};

pub(crate) const CATALOG_POLICY: crate::bands::config_propose::catalog::CatalogPolicy = crate::bands::config_propose::catalog::CatalogPolicy {
    silence_schema: "harmonia.interactables.silence.receipt.v1",
    stamp_author: "harmonia",
    touch_receipt_dir: "/var/lib/harmonia/receipts/interactable-latest",
};

pub(crate) fn reconcile_for_profile_run(profile: &crate::Profile) {
    homeserver_clock_utc::reconcile_for_update(profile);
    household_zone::reconcile_for_update(profile);
}

pub(crate) fn reconcile_value(args: &[String]) -> ActionOutcome {
    let clock = homeserver_clock_utc::reconcile_from_certificate_value(args);
    if args.is_empty() {
        match crate::device_profile::resolve_certificate_profile() {
            Ok((profile, _)) => household_zone::reconcile_for_update(&profile),
            Err(_) => household_zone::reconcile_unavailable_profile(),
        }
    }
    clock
}

pub(crate) fn has_current_completion(feed: &InteractablesFeed, id: &str) -> Result<bool, String> {
    crate::bands::config_propose::hermes_appearance::has_current_successful_completion(feed, id)
}

pub(crate) fn dispatch_item(path: &Path, feed: &mut InteractablesFeed, position: usize, item: &Interactable, invocation: Option<&crate::Invocation>) -> Result<ActionOutcome, String> {
        if item.id == homeserver_clock_utc::INTERACTABLE_ID {
            return Ok(homeserver_clock_utc::run_value(path, item, invocation));
        }
        if item.id == household_zone::INTERACTABLE_ID {
            return Ok(household_zone::run_value(path, item, invocation));
        }
        if item.id == household_zone::SET_INTERACTABLE_ID {
            return Ok(household_zone::run_set_value(path, item, invocation));
        }
        match item.kind.as_str() {
            "ruyi-bump" => return run_ruyi_bump(path, feed, position, item),
            "household-trust-renew" => return run_household_trust_renew(path, item),
            "hermes-appearance" => return Ok(crate::bands::config_propose::hermes_appearance::run_interactable_value(path, item, invocation.and_then(crate::Invocation::key))),
            "toolchain-ratchet" => {
                let policy = crate::bands::config_propose::toolchain_ratchet::ToolchainRatchetPolicy {
                    rustup_bin: "/usr/local/bin/rustup", rustup_probe_bin: "/opt/cargo/bin/rustup",
                    rustc_bin: "/usr/local/bin/rustc", comparator_bin: "rustc",
                    rustup_home: "/opt/rustup", cargo_home: "/opt/cargo",
                    rustup_home_key: "RUSTUP_HOME", cargo_home_key: "CARGO_HOME",
                    shim_dir: Path::new("/usr/local/bin"), shim_names: &["rustc", "cargo", "rustup"],
                    handoff_env_key: "HARMONIA_TOOLCHAIN_RATCHET_HANDOFF",
                    apply_receipt_dir: Path::new("/var/lib/harmonia/receipts/toolchain-ratchet-latest"),
                    module_id: "rust-build-toolchain",
                    manifest_name: "manifest.json", run_receipt_name: "run.json",
                };
                return crate::bands::config_propose::toolchain_ratchet::run_toolchain_ratchet(
                    &policy, path, feed, position, item, invocation)
            }
            "dns-record" => {
                let default_target = Path::new("/etc/unbound/unbound.conf");
                #[cfg(any(test, feature = "test-facade"))]
                let target = env::var_os("HARMONIA_INTERACTABLE_CONFIG_ROOT")
                    .map(|root| PathBuf::from(root).join("etc/unbound/unbound.conf"))
                    .unwrap_or_else(|| default_target.to_path_buf());
                #[cfg(not(any(test, feature = "test-facade")))]
                let target = default_target.to_path_buf();
                #[cfg(any(test, feature = "test-facade"))]
                let check_program = env::var("HARMONIA_UNBOUND_CHECKCONF")
                    .unwrap_or_else(|_| "/usr/sbin/unbound-checkconf".into());
                #[cfg(not(any(test, feature = "test-facade")))]
                let check_program = "/usr/sbin/unbound-checkconf".to_string();
                return crate::bands::config_propose::dns_record::run_dns_record(
                    path,
                    feed,
                    position,
                    item,
                    invocation.and_then(crate::Invocation::key),
                    &target,
                    "unbound.service",
                    &check_program,
                    "unbound.conf",
                )
            }
            "hard-stamp" => {}
            _ => return Err(format!("interactable-kind-unsupported {}", item.kind)),
        }
        if item.extra.get("validated_symlink").is_some_and(|value| !value.is_null())
            || crate::ledger::config_state(path, &item.id)?.as_ref()
                .and_then(|state| state.get("validated_symlink"))
                .is_some_and(|value| !value.is_null())
        {
            return crate::bands::config_propose::accept::run_validated_symlink_proposal(path, &item.id, invocation);
        }
        if item.extra.contains_key("command_proposal") {
            return crate::bands::config_propose::accept::run_command_proposal(path, item, invocation);
        }
        crate::bands::config_propose::accept::run_file_config_proposal(path, &item.id, invocation)
}

pub(crate) fn rust_package_manager_lane(profile: &crate::Profile) -> Option<&'static str> {
    match profile.package_authority.as_ref().map(|authority| {
        (authority.os_family.as_str(), authority.package_manager.as_str())
    }) {
        Some(("arch", "pacman")) => Some("pacman"),
        Some(("ubuntu", "apt")) => Some("apt"),
        _ => None,
    }
}

pub(crate) fn parse_toolchain_version(value: &str) -> Option<[u64; 3]> {
    let components = value.split('.').collect::<Vec<_>>();
    if components.len() != 3
        || components.iter().any(|component| {
            component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return None;
    }
    Some([
        components[0].parse().ok()?,
        components[1].parse().ok()?,
        components[2].parse().ok()?,
    ])
}

use crate::bands::config_propose::workflow::Policy;
const RUYI_POLICY: Policy = Policy {
    primary_member: "sbin",
    secondary_member: "keyman",
    primary_sha_field: "caduceus_sha",
    module_absent: "ruyi-caduceus-module-absent",
    toolchain_module: "rust-build-toolchain",
    toolchain_home: "/opt/rustup",
    toolchain_lane: "rustup",
    toolchain_plan: "rustup-climb",
    first_package_lane: "pacman",
    first_package_plan: "pacman-evidence",
    second_package_lane: "apt",
    second_package_plan: "apt-evidence",
    peer_id_prefix: "ruyi-bump-",
    trust_kind: "household-trust-renew",
    seat_unavailable: "household-trust-renew-receipt-seat-unavailable",
    seat_undeclared: "ruyi-seat-undeclared",
    delete_route_prefix: "/api/v1/ruyi/",
    delete_refused: "ruyi-bump-seat-refused",
    peer_kind: "ruyi-bump",
    primary_label: "caduceus",
    compiler: "rustc",
    version_pointer: "/release_flag/rustc_version",
    toolchain_name: "Ratchet this body's Rust toolchain",
    trust_name: "Renew household trust",
    trust_script: "harmonia interactable run household-trust-renew",
    trust_refused: "household-trust-renew-refused",
    gateway_absent: "household-trust-renew-gateway-seat-absent",
    gateway_invalid_ip: "household-trust-renew-gateway-ipv4-invalid",
    gateway_port_key: "caduceus_port",
    gateway_invalid_port: "household-trust-renew-gateway-port-absent",
    peer_mac_absent: "ruyi-bump-mac-absent",
    peer_hostname_absent: "ruyi-bump-hostname-absent",
    faces: &["arcadia", "coronatio", "noesis"],
    born_kind: is_ruyi_born_kind,
    base_url: crate::atoms::ask::caduceus_door::base_url,
    bump_schema: crate::atoms::ask::mint_seats::RUYI_BUMP_RECEIPT,
    validate_bump: |receipt| {
        if let Ok(seat) = &crate::atoms::ask::mint_seats::interactables_at_start().ruyi_bump_receipt {
            seat.validate(receipt)?;
        }
        Ok(())
    },
    receipt_schema: HOUSEHOLD_TRUST_RENEW_RECEIPT,
    module: |profile| profile.caduceus_module_id(),
    dns_module: |profile| profile.dns_module_id(),
    package_lane: rust_package_manager_lane,
    port: crate::bands::stage_profile::read_device_caduceus_seat_port,
    perspective: crate::atoms::ask::ruyi::read_perspective,
    routed_host: crate::atoms::ask::ruyi::registrant::routed_host,
    post: crate::atoms::ask::ruyi::registrant::post_household_trust_fetch,
    delete: crate::atoms::ask::beam::delete,
    script: |id| format!("harmonia interactable run {id}"),
    peer_description: |hostname, mac, wears, newest, terms, last_event_age, compare_peer_sbin, compare_peer_keyman, compare_peer_face| format!(
        "For {hostname} {mac}, the worn terms are (caduceus={}, sbin={}, keyman={}, face={}), the newest terms are (caduceus={}, sbin={}, keyman={}, face={}), the compared-term states are (caduceus={}, sbin={}, keyman={}, face={}), and the last-event age is {last_event_age}.",
        wears[0].unwrap_or("unknown"), wears[1].unwrap_or("not-compared"),
        if compare_peer_keyman { wears[2].unwrap_or("unknown") } else { "not-compared" }, wears[3].unwrap_or("not-compared"),
        newest[0].unwrap_or("unknown"), if compare_peer_sbin { newest[1].unwrap_or("unknown") } else { "not-compared" },
        if compare_peer_keyman { newest[2].unwrap_or("unknown") } else { "not-compared" },
        if compare_peer_face { newest[3].unwrap_or("unknown") } else { "not-compared" }, terms[0], terms[1], terms[2], terms[3]),
    toolchain_description: |installed_version, watermark_version, component, source_sha| format!("Installed rustc {installed_version} is below release watermark {watermark_version} ({component} {source_sha})."),
    dns_description: |hostname| format!("Add the validated home.arpa address for {hostname} to Unbound."),
    trust_description: |recorded, served| format!("The household CA changed from {recorded} to {served}. Press to renew this appliance's trust."),
};

pub(crate) fn reconcile_ruyi(profile: &crate::Profile, self_row: &Value, roster: &Value, staves: &[Value], is_gateway: bool) -> Result<Vec<String>, String> {
    reconcile_ruyi_with_household_trust(profile, self_row, roster, staves, is_gateway, None)
}
pub(crate) fn reconcile_ruyi_with_household_trust(profile: &crate::Profile, self_row: &Value, roster: &Value, staves: &[Value], is_gateway: bool, household_trust_renewal: Option<&Value>) -> Result<Vec<String>, String> {
    crate::bands::config_propose::workflow::reconcile(&RUYI_POLICY, profile, self_row, roster, staves, is_gateway, household_trust_renewal)
}
fn run_ruyi_bump(path: &Path, feed: &mut InteractablesFeed, position: usize, item: &Interactable) -> Result<ActionOutcome, String> {
    crate::bands::config_propose::workflow::run_bump(&RUYI_POLICY, path, feed, position, item)
}
fn run_household_trust_renew(path: &Path, item: &Interactable) -> Result<ActionOutcome, String> {
    crate::bands::config_propose::workflow::run_trust(&RUYI_POLICY, path, item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs};
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    static INTERACTABLES_ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    #[test]
    fn recognition_wall_uses_known_good_line_denominator() {
        assert_eq!(normalized_line_score(" a \n\n b\n", "a\nb\nc\n"), 2.0 / 3.0);
        assert_eq!(normalized_line_score("one", "two"), 0.0);
        assert_eq!(normalized_line_score("\n \n", ""), 0.0);
    }

    #[test]
    fn recognition_uses_maximum_known_good_and_reference_id_tie_break() {
        let candidates = [
            RecognitionCandidate {
                reference_id: "zeta",
                bytes: b"a\nb\n",
            },
            RecognitionCandidate {
                reference_id: "alpha",
                bytes: b"a\nb\n",
            },
            RecognitionCandidate {
                reference_id: "middle",
                bytes: b"unrelated\n",
            },
        ];
        let result = recognize_against_known_goods(b"a\nb\n", &candidates).unwrap();
        assert_eq!(result.score, 1.0);
        assert_eq!(result.reference_id, "alpha");
    }

    #[test]
    fn fixture_recognition_cases_straddle_wall() {
        let reference = include_str!("../tests/fixtures/harmonia/known-good.conf");
        let above = include_str!("../tests/fixtures/harmonia/live-above-wall.conf");
        let below = include_str!("../tests/fixtures/harmonia/live-below-wall.conf");
        assert!(normalized_line_score(above, reference) >= 0.33);
        assert!(normalized_line_score(below, reference) < 0.33);
    }

    fn fixture(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "harmonia-interactable-accept-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn sentinel_interactable() -> Interactable {
        Interactable {
            id: "test-sentinel".into(),
            module_id: "test".into(),
            name: "test sentinel".into(),
            description: String::new(),
            kind: "test-sentinel".into(),
            target_path: None,
            reference_source_path: None,
            drift: DriftSummary {
                content: false,
                mode: false,
                ownership: false,
            },
            created_at: "100".into(),
            refreshed_at: "100".into(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: None,
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: String::new(),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: serde_json::json!({}),
            extra: serde_json::Map::new(),
        }
    }

    fn item(root: &std::path::Path) -> Interactable {
        Interactable {
            id: "config-proposal-accept-regression".into(),
            module_id: "regression".into(),
            name: "config proposal acceptance".into(),
            description: String::new(),
            kind: "hard-stamp".into(),
            target_path: Some(root.join("config_deploy:interactable/target.conf")),
            reference_source_path: Some(root.join("source.conf")),
            drift: DriftSummary {
                content: true,
                mode: false,
                ownership: false,
            },
            created_at: "0".into(),
            refreshed_at: "0".into(),
            available_at: None,
            silenced: false,
            silenced_at: None,
            has_run: false,
            mode: Some(0o644),
            owner: None,
            group: None,
            source_sha: None,
            target_sha: None,
            commits_behind: None,
            live_sha: None,
            reference_sha: None,
            recognition_score: None,
            diff: None,
            script: String::new(),
            show_only_if: String::new(),
            completion_check: String::new(),
            evidence: serde_json::Value::Null,
            extra: serde_json::Map::new(),
        }
    }

    #[test]
    fn toolchain_version_parser_accepts_only_three_decimal_components() {
        assert_eq!(parse_toolchain_version("1.82.0"), Some([1, 82, 0]));
        for value in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.3-nightly",
            "1..3",
            "1.2.x",
            "18446744073709551616.0.0",
        ] {
            assert_eq!(parse_toolchain_version(value), None, "{value}");
        }
    }

}
