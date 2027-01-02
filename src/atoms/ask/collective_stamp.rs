//! Offline reader for the public Wukong Staff collective stamp.
//! Network observations are optional evidence: failures never gate the legacy path.
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::collections::BTreeMap;
use super::http;
use std::sync::OnceLock;

const MEMBERS: [&str; 9] = [
    "harmonia",
    "caduceus",
    "sbin",
    "coronatio",
    "documentation",
    "keyman",
    "noesis",
    "hermes-agent",
    "rebis",
];
// Frozen pre-retirement order for legacy fire seals and historical member names.
const HISTORICAL_MEMBERS_10: [&str; 10] = [
    "harmonia",
    "caduceus",
    "sbin",
    "coronatio",
    "arcadia",
    "documentation",
    "keyman",
    "noesis",
    "hermes-agent",
    "rebis",
];
const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;
const MAX_STAMP_BYTES: usize = 16 * 1024;
const MAX_KEY_LINE_BYTES: usize = 4096;
const MAX_SEAL_BUNDLE_BYTES: usize = 2 * (MAX_STAMP_BYTES + MAX_KEY_LINE_BYTES) + 4;
const MAX_CANDIDATES: usize = 32;
const MAX_KEY_CANDIDATES: usize = 32;
const MAX_RELEASE_PAGES: usize = 5;
const RELEASES_PER_PAGE: usize = 50;

#[derive(Clone, Debug, Default)]
pub(crate) struct FireSealObservation {
    pub(crate) profile: String,
    pub(crate) status: String,
    pub(crate) band: Option<String>,
    pub(crate) licensee: Option<String>,
    pub(crate) issued: Option<String>,
    pub(crate) source: Option<String>,
    pub(crate) signal: String,
    pub(crate) terms: std::collections::BTreeMap<String, String>,
    legacy: bool,
    evidence: Option<String>,
}

impl FireSealObservation {
    pub(crate) fn as_json(&self) -> Value {
        json!({
            "profile": self.profile,
            "status": self.status,
            "band": self.band,
            "licensee": self.licensee,
            "issued": self.issued,
            "source": self.source,
            "signal": self.signal,
            "reason": if self.signal == "none" { Value::Null } else { json!(self.signal) },
        })
    }

}

#[derive(Clone, Debug, Default)]
pub(crate) struct StampObservation {
    pub(crate) declared: bool,
    pub(crate) verdict: Option<String>,
    pub(crate) signal: String,
    pub(crate) stamp_sha: Option<String>,
    pub(crate) stamp_source: Option<String>,
    pub(crate) key_id: Option<String>,
    pub(crate) terms: std::collections::BTreeMap<String, String>,
    pub(crate) declared_members: Vec<String>,
    pub(crate) safe_modules: Vec<String>,
    list_unreadable: Option<&'static str>,
    pub(crate) attempts: Vec<Value>,
    pub(crate) fire_seal: Option<FireSealObservation>,
    pinned_stamp: bool,
}

impl StampObservation {
    pub(crate) fn list_unreadable(&self) -> Option<&'static str> {
        self.list_unreadable
    }

    pub(crate) fn malformed_safe_modules(&self) -> Option<&'static str> {
        self.list_unreadable().filter(|cause| {
            matches!(*cause, "safe-modules-not-a-list" | "appliance-config-malformed")
        })
    }

    pub(crate) fn has_safe_member(&self) -> bool {
        self.declared_members.iter().any(|member| self.member_mode(member) == "safe")
    }

    pub(crate) fn member_mode(&self, member: &str) -> &'static str {
        if member != "hermes-agent" && self.safe_modules.iter().any(|name| name == member) {
            "safe"
        } else {
            "developer"
        }
    }

    pub(crate) fn stamp_target(&self, member: &str) -> Option<&str> {
        if self.pinned_stamp {
            return self.pinned_target(member);
        }
        if member == "hermes-agent"
            || self.member_mode(member) != "safe"
            || self.verdict.as_deref() != Some("VALID")
            || !self
                .declared_members
                .iter()
                .any(|declared| declared == member)
        {
            return None;
        }
        self.terms.get(member).map(String::as_str)
    }

    pub(crate) fn is_pinned_stamp(&self) -> bool {
        self.pinned_stamp
    }

    pub(crate) fn pinned_target(&self, member: &str) -> Option<&str> {
        if self.pinned_stamp && self.declared_members.iter().any(|declared| declared == member) {
            self.terms.get(member).map(String::as_str)
        } else {
            None
        }
    }

    pub(crate) fn target(&self, member: &str) -> Option<&str> {
        if self.pinned_stamp || self.fire_seal.is_none() {
            self.stamp_target(member)
        } else {
            self.seal_target(member)
        }
    }

    pub(crate) fn seal_target(&self, member: &str) -> Option<&str> {
        let seal = self.fire_seal.as_ref()?;
        if member == "hermes-agent"
            || self.member_mode(member) != "safe"
            || seal.status != "VALID"
            || !self
                .declared_members
                .iter()
                .any(|declared| declared == member)
        {
            return None;
        }
        seal.terms.get(member).map(String::as_str)
    }

    pub(crate) fn as_json(&self) -> Value {
        let source_declaration = if self.signal == "wukong-staff-config-unreachable"
            || self.signal == "wukong-staff-config-malformed"
        {
            "unknown"
        } else if self.declared {
            "declared"
        } else if self.signal == "wukong-staff-source-undeclared" {
            "undeclared"
        } else {
            "unknown"
        };
        let disposition = self.verdict.as_deref().unwrap_or(if self.declared {
            "UNAVAILABLE"
        } else if self.signal == "wukong-staff-source-undeclared" {
            "UNDECLARED"
        } else {
            "UNAVAILABLE"
        });
        let mut value = json!({
            "declared": self.declared,
            "verdict": self.verdict,
            "signal": self.signal,
            "stamp_sha": self.stamp_sha,
            "stamp_source": self.stamp_source.as_deref().map(safe_source_label),
            "key_id": self.key_id,
            "terms": self.terms,
            "foreign_members": self.terms.keys().filter(|name| !is_known_member(name.as_str())).collect::<Vec<_>>(),
            "declared_members": self.declared_members,
            "candidate_attempts": self.attempts,
            "observed": {
                "source_declaration": source_declaration,
                "stamp_source": self.stamp_source.as_deref().map(safe_source_label),
                "key_id": self.key_id,
                "verdict": self.verdict,
                "signal": self.signal,
            },
            "could_change": false,
            "attempt": {
                "operation": "read-and-verify-collective-stamp",
                "performed": true,
                "candidate_attempts": self.attempts.len(),
            },
            "final_state": {
                "disposition": disposition,
                "selected_target": self.verdict.as_deref() == Some("VALID"),
            },
        });
        if let Some(fire_seal) = self.fire_seal.as_ref() {
            value["wukong_fire_seal"] = fire_seal.as_json();
            if fire_seal.status == "VALID" {
                let mut members = std::collections::BTreeMap::new();
                for member in self.declared_members.iter().filter(|member| *member != "hermes-agent") {
                    let seal_sha = fire_seal.terms.get(member);
                    let stamp_sha = self.terms.get(member);
                    let behind = seal_sha.is_some() && stamp_sha.is_some() && seal_sha != stamp_sha;
                    members.insert(member.clone(), json!({
                        "seal_sha": seal_sha,
                        "stamp_sha": stamp_sha,
                        "seal_behind_stamp": behind,
                    }));
                }
                let drifted_count = members.values()
                    .filter(|member| member.get("seal_behind_stamp").and_then(Value::as_bool) == Some(true))
                    .count();
                value["seal_vs_stamp_drift"] = json!({"drifted_count": drifted_count, "members": members});
            }
        }
        value
    }
}

struct CachedSourceObservation {
    stamp: StampObservation,
    own_profile: Option<String>,
    verified_candidates: Vec<(bool, FetchedStamp)>,
    unbound_candidates: Vec<(bool, UnboundFireSeal)>,
    deferred_external: Vec<StampCandidate>,
    fire_seal: OnceLock<FireSealObservation>,
    cache_key_sets: Vec<KeyCandidates>,
    seal_discovery_unknown: bool,
}

struct StampCandidate {
    locator: String,
    key_candidates: KeyCandidates,
}

#[derive(Clone, PartialEq)]
struct KeyCandidates {
    pinned: bool,
    lines: Vec<String>,
}

static OBSERVATION: OnceLock<CachedSourceObservation> = OnceLock::new();
static PINNED_STAMP: OnceLock<StampObservation> = OnceLock::new();

pub(crate) fn active_pinned_stamp() -> Option<&'static StampObservation> {
    PINNED_STAMP.get()
}

/// Admit a press-supplied line before any update observation. Inline keys are
/// authoritative when declared; otherwise only declared key locators are read.
pub(crate) fn set_pinned_stamp_line(line: &str) -> Result<(), String> {
    if line.len() > MAX_STAMP_BYTES || line.contains(['\r', '\n']) {
        return Err("pinned-stamp-invalid".into());
    }
    let parsed = parse_collective_stamp(line.as_bytes()).map_err(|_| "pinned-stamp-invalid")?;
    let path = crate::atoms::ask::device_config::appliance_config_path();
    let config = crate::atoms::ask::device_config::read_device_config_at(&path)
        .ok().flatten().ok_or("pinned-stamp-config-unreadable")?;
    let source = config.pointer("/sources/wukong-staff")
        .ok_or("pinned-stamp-signature-invalid")?;
    let inline_keys = key_values(source)
        .flat_map(inline_candidate_strings)
        .take(MAX_KEY_CANDIDATES)
        .collect::<Vec<_>>();
    let verified = if inline_keys.is_empty() {
        let mut locators = key_values(source)
            .flat_map(locator_candidate_strings)
            .take(MAX_KEY_CANDIDATES)
            .collect::<Vec<_>>();
        // Preserve declaration order within each tier, trying the house first.
        locators.sort_by_key(|locator| !is_house_locator(locator));
        locators.iter().any(|locator| {
            read_key_candidate(locator)
                .is_ok_and(|key| verify_key_line(&parsed, &key).is_ok())
        })
    } else {
        inline_keys.iter().any(|key| verify_key_line(&parsed, key).is_ok())
    };
    if !verified {
        return Err("pinned-stamp-signature-invalid".into());
    }
    let declared_members = syzygy_members(&config)
        .filter(|members| !members.is_empty())
        .and_then(|members| members.iter().map(|member| {
            member.as_str().filter(|member| safe_repo_segment(member)).map(str::to_owned)
        }).collect::<Option<Vec<_>>>())
        .ok_or("pinned-stamp-members-invalid")?;
    let safe_modules = match config.pointer("/harmonia/safe_modules") {
        Some(Value::Array(modules)) => modules.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        Some(_) => return Err("safe-modules-not-a-list".into()),
        None => Vec::new(),
    };
    PINNED_STAMP.set(StampObservation {
        declared: true,
        verdict: Some("VALID".into()),
        signal: "none".into(),
        stamp_sha: Some(parsed.stamp_sha),
        key_id: Some(parsed.key_id),
        terms: parsed.terms,
        declared_members,
        safe_modules,
        pinned_stamp: true,
        ..StampObservation::default()
    }).map_err(|_| "pinned-stamp-already-set".into())
}

fn source_observation() -> &'static CachedSourceObservation {
    OBSERVATION.get_or_init(|| {
        let own_profile = crate::device_profile::own_sold_profile();
        let mut verified_candidates = Vec::new();
        let mut unbound_candidates = Vec::new();
        let mut deferred_external = Vec::new();
        let mut cache_key_sets = Vec::new();
        let mut seal_discovery_unknown = false;
        let stamp = observe_uncached(
            own_profile.as_deref(),
            &mut verified_candidates,
            &mut unbound_candidates,
            &mut deferred_external,
            &mut cache_key_sets,
            &mut seal_discovery_unknown,
        );
        CachedSourceObservation {
            stamp,
            own_profile,
            verified_candidates,
            unbound_candidates,
            deferred_external,
            fire_seal: OnceLock::new(),
            cache_key_sets,
            seal_discovery_unknown,
        }
    })
}

/// All public observation/target consumers share the same immutable own-profile observation; specula kernel resolves no seal.
pub(crate) fn current() -> StampObservation {
    current_with_fire_seal()
}

/// Resolve the sold profile's fire seal independently of collective stamp selection.
pub(crate) fn current_with_fire_seal() -> StampObservation {
    if let Some(pinned) = PINNED_STAMP.get() {
        return pinned.clone();
    }
    let cached = source_observation();
    let mut observation = cached.stamp.clone();
    if let Some(profile) = cached.own_profile.as_deref() {
        observation.fire_seal = Some(
            cached
                .fire_seal
                .get_or_init(|| observe_candidate_fire_seals(cached, profile))
                .clone(),
        );
    }
    observation
}

fn keep_better_fire_seal(best: &mut Option<FireSealObservation>, seen: FireSealObservation) {
    fn rank(seal: &FireSealObservation) -> (u8, Option<(i64, i64, &str)>) {
        if seal.status == "VALID" {
            (4, seal.issued.as_deref().and_then(super::rfc3339::order_key))
        } else {
            (failure_rank(&seal.status), None)
        }
    }
    if best.as_ref().is_none_or(|current| rank(&seen) > rank(current)) {
        *best = Some(seen);
    }
}

fn observe_candidate_fire_seals(
    cached: &CachedSourceObservation,
    profile: &str,
) -> FireSealObservation {
    let mut best = cached.seal_discovery_unknown.then(|| fire_seal_failure(
        profile, None, "UNKNOWN", "wukong-fire-seal-source-unknown",
    ));
    for (_, candidate) in cached.verified_candidates.iter().take_while(|(house, _)| *house) {
        keep_better_fire_seal(&mut best, observe_bound_candidate(candidate, profile));
    }
    for (_, candidate) in cached.unbound_candidates.iter().filter(|(house, _)| *house) {
        keep_better_fire_seal(&mut best, candidate.observe(profile));
    }
    if let Some(seal) = best.take_if(|seal| seal.status == "VALID") {
        return cache_live_fire_seal(seal);
    }

    // The collective stamp and its receipts are already fixed; only the seal
    // can benefit from these external reads. Do not retry a visited mirror.
    for (_, candidate) in cached.verified_candidates.iter().skip_while(|(house, _)| *house) {
        keep_better_fire_seal(&mut best, observe_bound_candidate(candidate, profile));
    }
    for (_, candidate) in cached.unbound_candidates.iter().filter(|(house, _)| !*house) {
        keep_better_fire_seal(&mut best, candidate.observe(profile));
    }
    for candidate in &cached.deferred_external {
        let mut unbound = None;
        match fetch_candidate_stamp(
            &candidate.locator,
            &candidate.key_candidates,
            &mut None,
            Some((profile, &mut unbound)),
        ) {
            Ok(fetched) => {
                keep_better_fire_seal(&mut best, observe_bound_candidate(&fetched, profile));
            }
            Err(failure) => {
                if let Some(candidate) = unbound {
                    keep_better_fire_seal(&mut best, candidate.observe(profile));
                } else if failure.signal == "wukong-staff-release-list-malformed"
                    || failure.signal == "wukong-staff-source-candidate-invalid"
                {
                    keep_better_fire_seal(&mut best, fire_seal_failure(
                        profile, Some(&candidate.locator), "UNKNOWN", "wukong-fire-seal-source-unknown",
                    ));
                }
            }
        }
    }
    let live = best.unwrap_or_else(|| unavailable_fire_seal(profile, "wukong-fire-stamp-unavailable", None));
    match live.status.as_str() {
        "VALID" => cache_live_fire_seal(live),
        "UNAVAILABLE" if !cached.cache_key_sets.is_empty() => {
            observe_cached_fire_seal(profile, &cached.cache_key_sets).unwrap_or(live)
        }
        _ => live,
    }
}

pub(crate) fn target_sha(member: &str) -> Option<String> {
    current_with_fire_seal().target(member).map(str::to_owned)
}

fn observe_uncached(
    profile: Option<&str>,
    verified_candidates: &mut Vec<(bool, FetchedStamp)>,
    unbound_candidates: &mut Vec<(bool, UnboundFireSeal)>,
    deferred_external: &mut Vec<StampCandidate>,
    cache_key_sets: &mut Vec<KeyCandidates>,
    seal_discovery_unknown: &mut bool,
) -> StampObservation {
    let config_path = crate::atoms::ask::device_config::appliance_config_path();
    let config_bytes = match std::fs::read(&config_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return StampObservation {
                signal: "wukong-staff-source-undeclared".into(),
                list_unreadable: Some("appliance-config-absent"),
                ..StampObservation::default()
            }
        }
        Err(_) => {
            let mut observation = unavailable("wukong-staff-config-unreachable");
            observation.list_unreadable = Some("appliance-config-unreachable");
            return observation;
        }
    };
    let config: Value = match serde_json::from_slice(&config_bytes) {
        Ok(config) => config,
        Err(_) => {
            let mut observation = unavailable("wukong-staff-config-malformed");
            observation.list_unreadable = Some("appliance-config-malformed");
            return observation;
        }
    };
    let members = declared_members(&config);
    let safe_value = config.get("harmonia").and_then(|harmonia| harmonia.get("safe_modules"));
    let list_unreadable = if safe_value.is_some_and(|value| !value.is_array()) {
        Some("safe-modules-not-a-list")
    } else if members.is_empty() {
        Some("syzygy-members-undeclared")
    } else {
        None
    };
    let safe_modules = safe_value
        .and_then(Value::as_array)
        .map(|modules| modules.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default();
    let source = config
        .get("sources")
        .and_then(|sources| sources.get("wukong-staff"));
    let Some(source) = source else {
        return StampObservation {
            signal: "wukong-staff-source-undeclared".into(),
            declared_members: members,
            safe_modules,
            list_unreadable,
            ..StampObservation::default()
        };
    };

    let mut candidates = Vec::new();
    if let Some(configured) = source.get("candidates") {
        expand_candidates(configured, &mut candidates);
    }
    let key_candidates = source
        .get("key_line")
        .into_iter()
        .chain(source.get("key_line_candidates"))
        .flat_map(candidate_strings)
        .take(MAX_KEY_CANDIDATES)
        .collect::<Vec<_>>();
    // Find pins before the legacy candidate cap: remote entries must never
    // crowd a declared inline trust anchor out of the authorization set.
    let source_inline_keys = source
        .get("key_line")
        .into_iter()
        .chain(source.get("key_line_candidates"))
        .flat_map(inline_candidate_strings)
        .take(MAX_KEY_CANDIDATES)
        .collect::<Vec<_>>();
    let pinned = !source_inline_keys.is_empty() || candidates.iter().any(|candidate| {
        key_values(candidate).flat_map(inline_candidate_strings).next().is_some()
    });
    let source_locators = key_values(source).flat_map(locator_candidate_strings)
        .take(MAX_KEY_CANDIDATES).collect::<Vec<_>>();
    let candidate_keys = |candidate| {
        stamp_candidate_keys(candidate, &source_inline_keys,
            if pinned { &source_locators } else { &key_candidates }, pinned)
    };
    *seal_discovery_unknown = candidates.is_empty();
    for candidate in &candidates {
        if configured_locator(candidate).and_then(safe_locator).is_some() {
            let keys = candidate_keys(candidate);
            if !cache_key_sets.contains(&keys) {
                cache_key_sets.push(keys);
            }
        }
    }
    let mut observation = StampObservation {
        declared: true,
        signal: if candidates.is_empty() {
            "wukong-staff-source-candidates-invalid".into()
        } else {
            "wukong-staff-stamp-absent".into()
        },
        declared_members: members,
        safe_modules,
        list_unreadable,
        ..StampObservation::default()
    };
    let mut selected: Option<(usize, usize)> = None;
    let mut best_failure = None;
    let mut record_failure = |index, failure: CandidateFailure| {
        // Priority and ties match the old walk in declaration order.
        let rank = (failure_rank(&failure.verdict), std::cmp::Reverse(index));
        if best_failure.as_ref().is_none_or(|(current, _)| rank > *current) {
            best_failure = Some((rank, failure));
        }
    };
    let mut attempts = vec![None; candidates.len()];
    let mut walk = candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            let house = configured_locator(candidate).is_some_and(is_house_locator);
            (index, candidate, house)
        })
        .collect::<Vec<_>>();
    // Stable within each tier; keep original indices for receipts and failure ties.
    walk.sort_by_key(|&(_, _, house)| !house);
    let mut walk = walk.into_iter();
    *seal_discovery_unknown |= walk.as_slice().iter().any(|(_, candidate, _)| candidate_locator(candidate).is_none());
    while let Some((index, candidate, house)) = walk.next() {
        if !house && selected.is_some() {
            deferred_external.extend(
                std::iter::once(candidate)
                    .chain(walk.map(|(_, candidate, _)| candidate))
                    .filter_map(|candidate| {
                        Some(StampCandidate {
                            locator: candidate_locator(candidate)?,
                            key_candidates: candidate_keys(candidate),
                        })
                    }),
            );
            break;
        }
        let locator = candidate_locator(candidate);
        let mut receipt = json!({
            "candidate_index": index + 1,
            "candidate_locator": locator.as_deref().map(safe_source_label),
            "observed": {"configured": true},
            "could_change": false,
            "attempt": {"operation":"inspect-newest-verified-release-stamp"},
            "final_state": {"disposition":"unavailable"},
        });
        let Some(locator) = locator else {
            let failure = CandidateFailure {
                verdict: "UNKNOWN".into(),
                signal: "wukong-staff-source-candidate-invalid".into(),
                selected_release: "unknown".into(),
                http_status: None,
            };
            receipt["final_state"] = json!({
                "disposition":"unknown",
                "verdict":failure.verdict,
                "signal":failure.signal,
            });
            record_failure(index, failure);
            attempts[index] = Some(receipt);
            continue;
        };

        let configured_key_candidates = candidate_keys(candidate);
        let mut release_pages_read = None;
        let mut unbound = None;
        match fetch_candidate_stamp(
            &locator,
            &configured_key_candidates,
            &mut release_pages_read,
            profile.map(|profile| (profile, &mut unbound)),
        ) {
            Ok(fetched) => {
                let parsed = &fetched.parsed;
                receipt["key_attempts"] = json!(fetched.key_attempts);
                receipt["final_state"] = json!({
                    "disposition":"verified",
                    "verdict":"VALID",
                    "stamp_sha":parsed.stamp_sha,
                    "selected_release":fetched.selected_release,
                    "stamp_source":safe_source_label(&fetched.stamp_source),
                    "key_id":parsed.key_id,
                });
                // A legacy verified line with an unparseable time remains a floor,
                // not a reason to prefer it over a dated line or to go outside.
                if selected.as_ref().is_none_or(|(_, current)| {
                    super::rfc3339::order_key(&parsed.issued)
                        > super::rfc3339::order_key(&verified_candidates[*current].1.parsed.issued)
                }) {
                    selected = Some((index, verified_candidates.len()));
                }
                verified_candidates.push((house, fetched));
            }
            Err(failure) => {
                if let Some(candidate) = unbound {
                    unbound_candidates.push((house, candidate));
                } else if matches!(failure.signal.as_str(),
                    "wukong-staff-release-list-malformed" | "wukong-staff-source-candidate-invalid" | "wukong-staff-local-file-invalid")
                {
                    *seal_discovery_unknown = true;
                }
                let disposition = failure.verdict.to_ascii_lowercase();
                receipt["final_state"] = json!({
                    "disposition":disposition,
                    "verdict":failure.verdict,
                    "signal":failure.signal,
                    "selected_release":failure.selected_release,
                    "http_status":failure.http_status,
                });
                record_failure(index, failure);
            }
        }
        if let Some(count) = release_pages_read {
            receipt["release_pages_read"] = json!(count);
        }
        attempts[index] = Some(receipt);
    }

    if let Some((index, selected_candidate)) = selected {
        let fetched = &verified_candidates[selected_candidate].1;
        observation.signal = "none".into();
        observation.verdict = Some("VALID".into());
        observation.stamp_sha = Some(fetched.parsed.stamp_sha.clone());
        observation.key_id = Some(fetched.parsed.key_id.clone());
        observation.terms = fetched.parsed.terms.clone();
        observation.stamp_source = Some(fetched.stamp_source.clone());
        if let Some(receipt) = &mut attempts[index] {
            receipt["final_state"]["disposition"] = json!("selected");
        }
    } else if let Some((_, failure)) = best_failure {
        observation.signal = failure.signal;
        observation.verdict = Some(failure.verdict);
    }
    verified_candidates.sort_by(|(left_house, left), (right_house, right)| {
        right_house.cmp(left_house).then_with(|| {
            super::rfc3339::order_key(&right.parsed.issued)
                .cmp(&super::rfc3339::order_key(&left.parsed.issued))
        })
    });
    observation.attempts = attempts.into_iter().flatten().collect();
    observation
}

fn key_values(value: &Value) -> impl Iterator<Item = &Value> {
    value.get("key_line").into_iter().chain(value.get("key_line_candidates"))
}

fn stamp_candidate_keys(
    candidate: &Value,
    source_inline_keys: &[String],
    key_candidates: &[String],
    pinned: bool,
) -> KeyCandidates {
    // One candidate cannot reopen bare-key mode when another declares a pin.
    // Candidate-local pins still authorize only their own candidate.
    let lines = if pinned {
        source_inline_keys.iter().cloned()
            .chain(key_values(candidate).flat_map(inline_candidate_strings))
            .take(MAX_KEY_CANDIDATES)
            .chain(key_values(candidate).flat_map(locator_candidate_strings)
                .chain(key_candidates.iter().cloned()).take(MAX_KEY_CANDIDATES))
            .collect()
    } else {
        key_values(candidate).flat_map(candidate_strings)
            .chain(key_candidates.iter().cloned()).take(MAX_KEY_CANDIDATES).collect()
    };
    KeyCandidates { pinned, lines }
}

fn unavailable(signal: &str) -> StampObservation {
    StampObservation {
        declared: true,
        signal: signal.into(),
        ..StampObservation::default()
    }
}

fn is_known_member(member: &str) -> bool {
    MEMBERS.contains(&member) || HISTORICAL_MEMBERS_10.contains(&member)
}

fn syzygy_members(config: &Value) -> Option<&Vec<Value>> {
    config.get("syzygy")
        .filter(|value| value.get("schema").and_then(Value::as_str) == Some("appliance.syzygy.v1"))
        .and_then(|value| value.get("members"))
        .and_then(Value::as_array)
}

fn declared_members(config: &Value) -> Vec<String> {
    let Some(members) = syzygy_members(config) else {
        return Vec::new();
    };
    members
        .iter()
        .filter_map(Value::as_str)
        .filter(|member| is_known_member(member))
        .map(str::to_owned)
        .collect()
}

fn expand_candidates(value: &Value, output: &mut Vec<Value>) {
    if output.len() >= MAX_CANDIDATES {
        return;
    }
    match value {
        Value::Array(values) => {
            for value in values {
                expand_candidates(value, output);
                if output.len() >= MAX_CANDIDATES {
                    break;
                }
            }
        }
        Value::Object(object) if object.contains_key("candidates") => {
            if let Some(candidates) = object.get("candidates") {
                expand_candidates(candidates, output);
            }
        }
        Value::String(_) | Value::Object(_) => output.push(value.clone()),
        _ => {}
    }
}

fn configured_locator(candidate: &Value) -> Option<&str> {
    candidate.as_str().or_else(|| {
        ["url", "base_url", "release_url", "file_url", "locator"]
            .iter()
            .find_map(|name| candidate.get(*name).and_then(Value::as_str))
    })
}

fn is_house_locator(locator: &str) -> bool {
    locator.trim().starts_with("file://")
        || crate::atoms::forge_credential::url_host(locator)
            .is_some_and(|host| host == "home.arpa" || host.ends_with(".home.arpa"))
}

fn candidate_locator(candidate: &Value) -> Option<String> {
    configured_locator(candidate).and_then(safe_locator)
}

fn key_candidate_locator(candidate: &Value) -> Option<String> {
    let url = candidate.as_str().or_else(|| {
        ["url", "base_url", "release_url", "file_url", "locator"]
            .iter()
            .find_map(|name| candidate.get(*name).and_then(Value::as_str))
    })?;
    safe_locator(url)
}




fn safe_locator(locator: &str) -> Option<String> {
    let locator = locator.trim();
    safe_https_url(locator)
        .or_else(|| local_file_url_path(locator).map(|_| locator.to_owned()))
}

fn local_file_url_path(locator: &str) -> Option<std::path::PathBuf> {
    let path = locator.strip_prefix("file://")?;
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.bytes().any(|byte| {
            byte.is_ascii_control() || matches!(byte, b'%' | b'?' | b'#' | b'\\')
        })
    {
        return None;
    }
    let path = std::path::PathBuf::from(path);
    if !path.is_absolute()
        || path.components().any(|component| {
            !matches!(component, std::path::Component::RootDir | std::path::Component::Normal(_))
        })
        || path.file_name().is_none()
    {
        return None;
    }
    Some(path)
}

fn safe_https_url(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || url.bytes().any(|byte| byte.is_ascii_control())
        || url.contains(['\\', '#'])
    {
        return None;
    }
    Some(url.to_owned())
}

fn candidate_strings(value: &Value) -> Vec<String> {
    candidate_strings_matching(value, |_| true, true)
}

fn inline_candidate_strings(value: &Value) -> Vec<String> {
    candidate_strings_matching(value, is_inline_key, false)
}

fn locator_candidate_strings(value: &Value) -> Vec<String> {
    candidate_strings_matching(value, |candidate| safe_locator(candidate).is_some(), true)
}

fn is_inline_key(candidate: &str) -> bool {
    trim_extraction_padding(candidate.as_bytes()).is_some_and(|line| line.starts_with("MGLA-KEY1|"))
}

fn candidate_strings_matching(value: &Value, matches: fn(&str) -> bool, locators: bool) -> Vec<String> {
    fn collect(value: &Value, output: &mut Vec<String>, matches: fn(&str) -> bool, locators: bool) {
        if output.len() >= MAX_KEY_CANDIDATES {
            return;
        }
        match value {
            Value::String(text) if matches(text) => output.push(text.clone()),
            Value::Array(values) => {
                for value in values {
                    collect(value, output, matches, locators);
                    if output.len() >= MAX_KEY_CANDIDATES {
                        break;
                    }
                }
            }
            Value::Object(object) if object.contains_key("candidates") => {
                if let Some(candidates) = object.get("candidates") {
                    collect(candidates, output, matches, locators);
                }
            }
            Value::Object(object) => {
                if let Some(line) = object.get("line").or_else(|| object.get("key_line")) {
                    collect(line, output, matches, locators);
                } else if locators {
                    if let Some(locator) = key_candidate_locator(value) {
                        output.push(locator);
                    }
                }
            }
            _ => {}
        }
    }
    let mut output = Vec::new();
    collect(value, &mut output, matches, locators);
    output
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    oversized: bool,
}

fn request(url: &str, max_bytes: usize) -> Result<HttpResponse, String> {
    let url =
        safe_https_url(url).ok_or_else(|| "wukong-staff-source-candidate-invalid".to_string())?;
    let credential = match crate::atoms::forge_credential::resolve_for_url(&url) {
        crate::atoms::forge_credential::Outcome::Present { token, .. } => Some(token),
        crate::atoms::forge_credential::Outcome::Absent => None,
        crate::atoms::forge_credential::Outcome::Err(reason) => {
            let signal = if reason == "forgejo-vault-permission-denied" {
                "wukong-staff-forge-credential-permission-denied"
            } else {
                "wukong-staff-forge-credential-unavailable"
            };
            return Err(signal.into());
        }
    };
    let response = http::get(http::Request::read(&url, max_bytes), credential.as_deref())
        .map_err(|error| match error {
            http::Error::InvalidToken => "wukong-staff-forge-credential-invalid",
            http::Error::InsecureUrl => "wukong-staff-source-candidate-invalid",
            http::Error::Capture(_) => "wukong-staff-stamp-unreachable",
        })?;
    // A curl filesize refusal is a bounded HTTP response, not a dial failure.
    let oversized = response.code == 63 && response.status.is_some_and(|status| status != 0);
    if !response.ok && !oversized {
        return Err("wukong-staff-stamp-unreachable".into());
    }
    Ok(HttpResponse {
        status: response.status.ok_or("wukong-staff-stamp-http-status-invalid")?,
        body: response.body,
        oversized: oversized || response.body_truncated,
    })
}

fn validate_local_path_components(path: &std::path::Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("wukong-staff-local-file-invalid".into());
    }
    let mut current = std::path::PathBuf::from("/");
    let components = path.components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        match component {
            std::path::Component::RootDir => continue,
            std::path::Component::Normal(name) => current.push(name),
            _ => return Err("wukong-staff-local-file-invalid".into()),
        }
        let metadata = std::fs::symlink_metadata(&current)
            .map_err(|_| "wukong-staff-local-file-unavailable".to_string())?;
        if metadata.file_type().is_symlink()
            || (index + 1 < components.len() && !metadata.is_dir())
        {
            return Err("wukong-staff-local-file-invalid".into());
        }
    }
    Ok(())
}

fn read_locator(locator: &str, max_bytes: usize) -> Result<HttpResponse, String> {
    if let Some(path) = local_file_url_path(locator) {
        validate_local_path_components(&path)?;
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|_| "wukong-staff-local-file-unavailable".to_string())?;
        if !metadata.file_type().is_file() {
            return Err("wukong-staff-local-file-invalid".into());
        }
        #[cfg(unix)]
        let file = crate::atoms::attest::open_nofollow_read(&path)
            .map_err(|_| "wukong-staff-local-file-unavailable".to_string())?;
        #[cfg(not(unix))]
        let mut file = std::fs::File::open(&path)
            .map_err(|_| "wukong-staff-local-file-unavailable".to_string())?;
        if !file
            .metadata()
            .map_err(|_| "wukong-staff-local-file-unavailable".to_string())?
            .is_file()
        {
            return Err("wukong-staff-local-file-invalid".into());
        }
        let mut body = Vec::with_capacity(max_bytes.min(MAX_HTTP_BODY));
        file.take(max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut body)
            .map_err(|_| "wukong-staff-local-file-unavailable".to_string())?;
        let oversized = body.len() > max_bytes;
        body.truncate(max_bytes);
        return Ok(HttpResponse {
            status: 200,
            body,
            oversized,
        });
    }
    request(locator, max_bytes)
}

struct FetchedStamp {
    parsed: ParsedStamp,
    stamp_source: String,
    selected_release: String,
    key_attempts: Vec<Value>,
    key_candidates: KeyCandidates,
    stamp_rotation: Option<String>,
    fire_assets: BTreeMap<String, FireAsset>,
    mirror_base: MirrorBase,
}

#[derive(Clone)]
enum MirrorBase {
    HttpsFile(String),
    LocalRoot(std::path::PathBuf),
    Forgejo {
        authority: String,
        repo_path: String,
        commit: String,
    },
}

struct FireAsset {
    locator: String,
    mirror_base: MirrorBase,
    key_assets: BTreeMap<String, String>,
}

struct UnboundFireSeal {
    asset: FireAsset,
    key_candidates: KeyCandidates,
}

impl UnboundFireSeal {
    fn observe(&self, profile: &str) -> FireSealObservation {
        observe_fire_seal(
            &self.asset, &self.key_candidates, None, profile,
        )
    }
}

struct CandidateFailure {
    verdict: String,
    signal: String,
    selected_release: String,
    http_status: Option<u16>,
}

fn failure_rank(verdict: &str) -> u8 {
    match verdict {
        "INVALID" => 3,
        "UNKNOWN" => 2,
        _ => 1,
    }
}

impl MirrorBase {
    fn sibling_fire_seal(&self, profile: &str) -> Option<FireAsset> {
        let locator = match self {
            Self::HttpsFile(stamp_url) => https_sibling(stamp_url, &format!("fire-{profile}.mgla"))?,
            Self::LocalRoot(root) => local_file_url(&root.join("fire").join(profile).join("latest.mgla")),
            Self::Forgejo { .. } => return None,
        };
        Some(FireAsset { locator, mirror_base: self.clone(), key_assets: BTreeMap::new() })
    }
}

fn unavailable_fire_seal(
    profile: &str,
    signal: &str,
    source: Option<String>,
) -> FireSealObservation {
    FireSealObservation {
        profile: profile.to_owned(),
        status: "UNAVAILABLE".into(),
        source: source.map(|locator| safe_source_label(&locator)),
        signal: signal.to_owned(),
        ..FireSealObservation::default()

    }
}

fn fire_seal_failure(profile: &str, source: Option<&str>, status: &str, signal: &str) -> FireSealObservation {
    FireSealObservation {
        profile: profile.to_owned(),
        source: source.map(str::to_owned),
        status: status.to_owned(),
        signal: signal.to_owned(),
        ..FireSealObservation::default()
    }
}

fn observe_bound_candidate(fetched: &FetchedStamp, profile: &str) -> FireSealObservation {
    let sibling;
    let asset = match &fetched.mirror_base {
        MirrorBase::Forgejo { .. } => fetched.fire_assets.get(&format!("fire-{profile}.mgla")),
        mirror => {
            sibling = mirror.sibling_fire_seal(profile);
            sibling.as_ref()
        }
    };
    let Some(asset) = asset else {
        return unavailable_fire_seal(profile, "wukong-fire-seal-absent", Some(fetched.stamp_source.clone()));
    };
    observe_fire_seal(asset, &fetched.key_candidates,
        Some((&fetched.parsed, fetched.stamp_rotation.as_deref())), profile)
}

fn observe_fire_seal(
    asset: &FireAsset,
    key_candidates: &KeyCandidates,
    parent: Option<(&ParsedStamp, Option<&str>)>,
    profile: &str,
) -> FireSealObservation {
    let source = safe_source_label(&asset.locator);
    let response = match read_locator(&asset.locator, MAX_STAMP_BYTES) {
        Ok(response) => response,
        Err(signal) if signal == "wukong-staff-local-file-invalid" => return fire_seal_failure(
            profile, Some(&source), "UNKNOWN", "wukong-fire-seal-source-unknown",
        ),
        Err(_) => return unavailable_fire_seal(profile, "wukong-fire-seal-unreachable", Some(source)),
    };
    if response.oversized {
        return fire_seal_failure(profile, Some(&source), "INVALID", "wukong-fire-seal-response-oversized");
    }
    if !(200..300).contains(&response.status) {
        let signal = if response.status == 404 { "wukong-fire-seal-absent" } else { "wukong-fire-seal-unreachable" };
        return unavailable_fire_seal(profile, signal, Some(source));
    }
    let mut rotation = None;
    let mut observation = verify_fire_seal(&response.body, profile, &source, parent.map(|(stamp, _)| stamp), |stamp| {
        let release_key = key_candidates.pinned.then(|| asset.key_assets.get(&stamp.key_id)).flatten();
        let verified = verify_parsed_stamp(stamp, key_candidates,
            release_key.map(String::as_str), &asset.mirror_base)?;
        rotation = verified.rotation;
        Ok(())
    });
    if observation.status == "VALID" {
        let line = trim_extraction_padding(&response.body).expect("verified seal line");
        let mut bundle = format!("{line}\n");
        if let Some(cert) = rotation.as_deref() {
            bundle.push_str(cert);
            bundle.push('\n');
        }
        if observation.legacy {
            let (stamp, cert) = parent.expect("verified legacy parent");
            if let Some(cert) = cert.filter(|cert| Some(*cert) != rotation.as_deref()) {
                bundle.push_str(cert);
                bundle.push('\n');
            }
            bundle.push_str(&stamp.line);
            bundle.push('\n');
        }
        observation.evidence = Some(bundle);
    }
    observation
}

fn verify_fire_seal(
    bytes: &[u8],
    profile: &str,
    source: &str,
    parent: Option<&ParsedStamp>,
    verify: impl FnOnce(&ParsedStamp) -> Result<(), CandidateFailure>,
) -> FireSealObservation {
    let (parsed, grant) = match parse_mgla(bytes) {
        Ok(parsed) => parsed,
        Err((status, signal)) => return fire_seal_failure(profile, Some(source), &status, &signal),
    };
    let legacy = matches!(parsed.ordered_terms.len(), 8 | 9)
        && parsed.ordered_terms.iter().zip(HISTORICAL_MEMBERS_10)
            .all(|((name, value), member)| name == member && lower_hex(value, 40));
    let release_terms = if legacy { Some(parsed.ordered_terms.as_slice()) }
        else { valid_e2_fire_terms(&parsed.ordered_terms) };
    let Some(release_terms) = release_terms else {
        return fire_seal_failure(profile, Some(source), "INVALID", "wukong-staff-stamp-terms-invalid");
    };
    let mut observation = FireSealObservation {
        profile: profile.to_owned(),
        band: Some(parsed.stamp_sha.clone()),
        licensee: Some(parsed.licensee.clone()),
        issued: Some(parsed.issued.clone()),
        source: Some(source.to_owned()),
        ..FireSealObservation::default()
    };
    let (status, signal) = if parsed.product != format!("wukong-fire-{profile}") {
        ("INVALID", "wukong-fire-product-invalid".to_owned())
    } else if !legacy && parsed.stamp_sha != format!("{:x}", Sha256::digest(grant.as_bytes())) {
        ("INVALID", "wukong-fire-band-mismatch".to_owned())
    } else if let Err(failure) = verify(&parsed) {
        observation.status = failure.verdict;
        observation.signal = failure.signal;
        return observation;
    } else if legacy && parent.is_none() {
        ("UNAVAILABLE", "wukong-fire-stamp-unavailable".to_owned())
    } else if legacy && parent.is_some_and(|stamp| stamp.stamp_sha != parsed.stamp_sha) {
        ("INVALID", format!("wukong-fire-band-mismatch {profile} fire_band={}", parsed.stamp_sha))
    } else {
        observation.terms = release_terms.iter().cloned().collect();
        observation.legacy = legacy;
        ("VALID", "none".to_owned())
    };
    observation.status = status.to_owned();
    observation.signal = signal;
    observation
}

fn fire_seal_cache_path(profile: &str) -> Option<PathBuf> {
    if !matches!(profile, "homeserver" | "homesi" | "hometv") {
        return None;
    }
    let root = std::env::var_os("HARMONIA_STATE_DIR").map(PathBuf::from)
        .or_else(|| crate::atoms::attest::ledger_store::database_path().parent().map(Path::to_path_buf))?;
    root.is_absolute().then(|| root.join("fire-seal-cache").join(format!("{profile}.mgla")))
}

fn read_seal_bundle(path: &Path) -> std::io::Result<Vec<u8>> {
    validate_local_path_components(path).map_err(std::io::Error::other)?;
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("fire seal cache is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_SEAL_BUNDLE_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn cache_live_fire_seal(mut seal: FireSealObservation) -> FireSealObservation {
    if let (Some(bundle), Some(path)) = (seal.evidence.take(), fire_seal_cache_path(&seal.profile)) {
        if !read_seal_bundle(&path).is_ok_and(|bytes| bytes == bundle.as_bytes()) {
            let write = || -> std::io::Result<()> {
                let dir = path.parent().expect("cache parent");
                crate::atoms::attest::ensure_engine_dir(dir)?;
                crate::atoms::attest::put_engine_file_owned(&path, bundle.as_bytes(), 0o644,
                    crate::atoms::os::effective_uid(), crate::atoms::os::effective_gid())
            };
            let _ = write();
        }
    }
    seal
}

fn observe_cached_fire_seal(profile: &str, key_sets: &[KeyCandidates]) -> Option<FireSealObservation> {
    let path = fire_seal_cache_path(profile)?;
    let bytes = read_seal_bundle(&path).ok()?;
    let source = format!("cache:{}", path.display());
    let invalid = |signal| fire_seal_failure(profile, Some(&source), "INVALID", signal);
    let parse = || -> Option<_> {
        if bytes.len() > MAX_SEAL_BUNDLE_BYTES { return None; }
        let mut lines = std::str::from_utf8(&bytes).ok()?.split_terminator('\n');
        let seal = lines.next()?;
        if seal.len() > MAX_STAMP_BYTES || !seal.starts_with("MGLA1|")
            || trim_extraction_padding(seal.as_bytes()) != Some(seal) { return None; }
        let mut certs = Vec::new();
        let mut parent = None;
        for line in lines {
            if parent.is_some() || trim_extraction_padding(line.as_bytes()) != Some(line) { return None; }
            if line.starts_with("MGLA-KEY-ROTATE1|") && line.len() <= MAX_KEY_LINE_BYTES
                && certs.len() < 2 && !certs.contains(&line)
            {
                certs.push(line);
            } else if line.starts_with("MGLA1|") && line.len() <= MAX_STAMP_BYTES {
                parent = Some(parse_collective_stamp(line.as_bytes()).ok()?);
            } else {
                return None;
            }
        }
        Some((seal, certs, parent))
    };
    let Some((seal, certs, parent)) = parse() else {
        return Some(invalid("wukong-fire-cache-bundle-invalid"));
    };
    let mut failure = invalid("wukong-fire-cache-trust-unproved");
    // Both artifacts must verify under a single configured candidate's trust policy.
    for candidates in key_sets {
        let pins = inline_pins(&candidates.lines);
        let Ok(rotations) = certs.iter().map(|cert| verify_rotation(cert, &pins)).collect::<Result<Vec<_>, _>>() else {
            failure = invalid("wukong-staff-key-rotation-invalid");
            continue;
        };
        let verify = |stamp: &ParsedStamp| {
            if let Some(keys) = pins.get(&stamp.key_id) {
                keys.iter().any(|key| signature_valid(stamp, key))
            } else if candidates.pinned {
                rotations.iter().any(|(id, key)| verify_signer(stamp, id, key).is_ok())
            } else {
                // Legacy unpinned configurations can re-use an available,
                // explicitly configured key locator, never a key from disk cache.
                candidates.lines.iter().any(|candidate| read_key_candidate(candidate)
                    .is_ok_and(|line| verify_key_line(stamp, &line).is_ok()))
            }
        };
        if parent.as_ref().is_some_and(|stamp| !verify(stamp)) {
            failure = invalid("wukong-fire-cache-parent-signature-invalid");
            continue;
        }
        let checked = verify_fire_seal(seal.as_bytes(), profile, &source, parent.as_ref(), |stamp| {
            if verify(stamp) { Ok(()) }
            else { Err(key_failure("INVALID", "wukong-fire-cache-signature-unproved")) }
        });
        if checked.status == "VALID" {
            if !checked.legacy && parent.is_some() {
                return Some(invalid("wukong-fire-cache-unexpected-parent"));
            }
            return Some(checked);
        }
        failure = if checked.status == "UNAVAILABLE" { invalid("wukong-fire-cache-parent-missing") }
            else { checked };
    }
    Some(failure)
}

fn valid_e2_fire_terms(terms: &[(String, String)]) -> Option<&[(String, String)]> {
    // Role comes from position, not the shape of a value (HomeSI has a SHA-valued suffix).
    let debian = terms.iter().position(|(name, _)| name == "debian")?;
    let (release, os_and_floating) = terms.split_at(debian);
    let ((_, os), floating) = os_and_floating.split_first()?;
    (!release.is_empty()
        && release.iter().all(|(_, value)| lower_hex(value, 40))
        && valid_debian_term(os)
        && floating.iter().all(|(name, value)| name != "debian" && valid_fire_version(value)))
        .then_some(release)
}

fn valid_debian_term(value: &str) -> bool {
    let mut parts = value.split('+');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(version), Some(count), Some(packages), None) => {
            valid_fire_version(version)
                && count.bytes().all(|byte| byte.is_ascii_digit())
                && !count.trim_start_matches('0').is_empty()
                && lower_hex(packages, 64)
        }
        _ => false,
    }
}

fn valid_fire_version(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'|' | b',' | b'='))
}

pub(crate) fn safe_source_label(locator: &str) -> String {
    locator
        .split(['?', '#'])
        .next()
        .unwrap_or(locator)
        .to_owned()
}

fn local_file_url(path: &std::path::Path) -> String {
    format!("file://{}", path.display())
}

fn https_stamp_root(path: &str) -> String {
    let root = path
        .strip_suffix("/stamps/latest.mgla")
        .unwrap_or_else(|| path.rsplit_once('/').map(|(parent, _)| parent).unwrap_or_default())
        .trim_matches('/');
    if root.is_empty() {
        String::new()
    } else {
        format!("/{root}")
    }
}

fn https_sibling(locator: &str, filename: &str) -> Option<String> {
    let locator = safe_https_url(locator)?;
    let rest = locator.strip_prefix("https://")?;
    let (authority, path_and_query) = rest.split_once('/')?;
    let path = path_and_query.split(['?', '#']).next()?;
    if path.rsplit('/').next()? != "latest.mgla" {
        return None;
    }
    let parent = path.rsplit_once('/').map(|(parent, _)| parent).unwrap_or_default();
    Some(if parent.is_empty() {
        format!("https://{authority}/{filename}")
    } else {
        format!("https://{authority}/{parent}/{filename}")
    })
}

fn fetch_candidate_stamp(
    locator: &str,
    configured_key_candidates: &KeyCandidates,
    release_pages_read: &mut Option<usize>,
    seal_fallback: Option<(&str, &mut Option<UnboundFireSeal>)>,
) -> Result<FetchedStamp, CandidateFailure> {
    if let Some((api, authority, repo_path)) = release_endpoint(locator) {
        return fetch_release_stamp(
            &api, &authority, &repo_path, configured_key_candidates, release_pages_read, seal_fallback,
        );
    }
    let safe_locator = safe_locator(locator).ok_or_else(|| CandidateFailure {
        verdict: "UNKNOWN".into(),
        signal: "wukong-staff-source-candidate-invalid".into(),
        selected_release: "unknown".into(),
        http_status: None,
    })?;
    let local_path = local_file_url_path(&safe_locator);
    let (stamp_locator, mirror_base, selected_release): (String, MirrorBase, String) =
        if let Some(path) = local_path.as_ref() {
            validate_local_path_components(path).map_err(|signal| CandidateFailure {
                verdict: if signal == "wukong-staff-local-file-invalid" { "UNKNOWN" } else { "UNAVAILABLE" }.into(),
                signal,
                selected_release: "local-file".into(),
                http_status: None,
            })?;
            let metadata = std::fs::symlink_metadata(path).map_err(|_| CandidateFailure {
                verdict: "UNAVAILABLE".into(),
                signal: "wukong-staff-stamp-unreachable".into(),
                selected_release: "local-file".into(),
                http_status: None,
            })?;
            if !metadata.is_dir() {
                return Err(CandidateFailure {
                    verdict: "UNKNOWN".into(),
                    signal: "wukong-staff-local-file-invalid".into(),
                    selected_release: "local-file".into(),
                    http_status: None,
                });
            }
            (
                local_file_url(&path.join("stamps").join("latest.mgla")),
                MirrorBase::LocalRoot(path.clone()),
                "local-file".into(),
            )
        } else {
            if !is_file_url(&safe_locator) {
                return Err(CandidateFailure {
                    verdict: "UNKNOWN".into(),
                    signal: "wukong-staff-source-candidate-invalid".into(),
                    selected_release: "unknown".into(),
                    http_status: None,
                });
            }
            (
                safe_locator.clone(),
                MirrorBase::HttpsFile(safe_locator.clone()),
                "plain-https-file".into(),
            )
        };
    if let Some((profile, fallback)) = seal_fallback {
        *fallback = mirror_base.sibling_fire_seal(profile).map(|asset| UnboundFireSeal {
            asset,
            key_candidates: configured_key_candidates.clone(),
        });
    }
    let response = read_locator(&stamp_locator, MAX_STAMP_BYTES).map_err(|_| CandidateFailure {
        verdict: "UNAVAILABLE".into(),
        signal: "wukong-staff-stamp-unreachable".into(),
        selected_release: selected_release.clone(),
        http_status: None,
    })?;
    if !(200..300).contains(&response.status) {
        return Err(CandidateFailure {
            verdict: "UNAVAILABLE".into(),
            signal: "wukong-staff-stamp-http-unavailable".into(),
            selected_release,
            http_status: Some(response.status),
        });
    }
    if response.oversized {
        return Err(CandidateFailure {
            verdict: "INVALID".into(),
            signal: "wukong-staff-stamp-response-oversized".into(),
            selected_release,
            http_status: None,
        });
    }
    let parsed = parse_collective_stamp(&response.body).map_err(|(verdict, signal)| CandidateFailure {
        verdict,
        signal,
        selected_release: selected_release.clone(),
        http_status: None,
    })?;
    let verified = verify_parsed_stamp(
        &parsed,
        configured_key_candidates,
        None,
        &mirror_base,
    )
    .map_err(|failure| CandidateFailure {
        selected_release: selected_release.clone(),
        ..failure
    })?;
    Ok(FetchedStamp {
        parsed,
        stamp_source: stamp_locator,
        selected_release,
        key_attempts: verified.attempts,
        stamp_rotation: verified.rotation,
        key_candidates: configured_key_candidates.clone(),
        fire_assets: BTreeMap::new(),
        mirror_base,
    })
}

fn fetch_release_stamp(
    api: &str,
    authority: &str,
    repo_path: &str,
    configured_key_candidates: &KeyCandidates,
    release_pages_read: &mut Option<usize>,
    seal_fallback: Option<(&str, &mut Option<UnboundFireSeal>)>,
) -> Result<FetchedStamp, CandidateFailure> {
    let mut releases = Vec::<Value>::new();
    *release_pages_read = Some(0);
    for page_number in 1..=MAX_RELEASE_PAGES {
        let url = format!("{api}?limit={RELEASES_PER_PAGE}&page={page_number}");
        let response = request(&url, MAX_HTTP_BODY).map_err(|reason| CandidateFailure {
            verdict: "UNAVAILABLE".into(),
            signal: reason,
            selected_release: "release-listing".into(),
            http_status: None,
        })?;
        *release_pages_read = Some(page_number);
        if response.oversized {
            return Err(CandidateFailure {
                verdict: "UNAVAILABLE".into(),
                signal: "wukong-staff-release-list-oversized".into(),
                selected_release: "release-listing".into(),
                http_status: None,
            });
        }
        if !(200..300).contains(&response.status) {
            return Err(CandidateFailure {
                verdict: "UNAVAILABLE".into(),
                signal: "wukong-staff-release-list-unavailable".into(),
                selected_release: "release-listing".into(),
                http_status: Some(response.status),
            });
        }
        let page: Vec<Value> = serde_json::from_slice(&response.body).map_err(|_| CandidateFailure {
            verdict: "UNKNOWN".into(),
            signal: "wukong-staff-release-list-malformed".into(),
            selected_release: "release-listing".into(),
            http_status: None,
        })?;
        let count = page.len();
        releases.extend(page);
        if count < RELEASES_PER_PAGE
            || releases.iter().any(|release| {
                eligible_release(release).is_some() && stamp_asset(release).is_some()
            })
        {
            break;
        }
    }
    releases.retain(|release| eligible_release(release).is_some());
    releases.sort_by(|left, right| {
        published_at(right)
            .cmp(published_at(left))
            .then_with(|| release_tag(right).cmp(&release_tag(left)))
    });
    if releases.is_empty() {
        return Err(CandidateFailure {
            verdict: "UNAVAILABLE".into(),
            signal: "wukong-staff-stamp-absent".into(),
            selected_release: "no-eligible-release".into(),
            http_status: None,
        });
    }

    let mut last_failure = CandidateFailure {
        verdict: "UNAVAILABLE".into(),
        signal: "wukong-staff-stamp-absent".into(),
        selected_release: "no-release-stamp".into(),
        http_status: None,
    };
    for (release_index, release) in releases.iter().enumerate() {
        let selected_release = release_tag(release).unwrap_or("unknown-tag").to_owned();
        let commit = eligible_release(release).unwrap_or_default().to_owned();
        let Some(stamp_asset) = stamp_asset(release) else {
            last_failure = CandidateFailure {
                verdict: "UNAVAILABLE".into(),
                signal: "wukong-staff-stamp-absent".into(),
                selected_release,
                http_status: None,
            };
            continue;
        };
        let Some(stamp_url) = release_asset_url(stamp_asset) else {
            last_failure = CandidateFailure {
                verdict: "UNAVAILABLE".into(),
                signal: "wukong-staff-stamp-asset-url-missing".into(),
                selected_release,
                http_status: None,
            };
            continue;
        };
        let response = match request(&stamp_url, MAX_STAMP_BYTES) {
            Ok(response) => response,
            Err(signal) => {
                last_failure = CandidateFailure {
                    verdict: "UNAVAILABLE".into(),
                    signal,
                    selected_release,
                    http_status: None,
                };
                continue;
            }
        };
        if response.oversized {
            last_failure = CandidateFailure {
                verdict: "INVALID".into(),
                signal: "wukong-staff-stamp-response-oversized".into(),
                selected_release,
                http_status: None,
            };
            continue;
        }
        if !(200..300).contains(&response.status) {
            last_failure = CandidateFailure {
                verdict: "UNAVAILABLE".into(),
                signal: "wukong-staff-stamp-http-unavailable".into(),
                selected_release,
                http_status: Some(response.status),
            };
            continue;
        }
        let parsed = match parse_collective_stamp(&response.body) {
            Ok(parsed) => parsed,
            Err((verdict, signal)) => {
                last_failure = CandidateFailure {
                    verdict,
                    signal,
                    selected_release,
                    http_status: None,
                };
                continue;
            }
        };
        let keys = release_key_assets(release);
        let mirror_base = MirrorBase::Forgejo {
            authority: authority.to_owned(),
            repo_path: repo_path.to_owned(),
            commit,
        };
        let verified = match verify_parsed_stamp(
            &parsed,
            configured_key_candidates,
            keys.get(&parsed.key_id).map(String::as_str),
            &mirror_base,
        ) {
            Ok(attempts) => attempts,
            Err(failure) => {
                last_failure = CandidateFailure {
                    selected_release,
                    ..failure
                };
                continue;
            }
        };
        // The eligible listing is newest first. Fill missing profile assets
        // from older releases without replacing a newer locator.
        let mut fire_assets = BTreeMap::new();
        if let Some((profile, _)) = seal_fallback.as_ref() {
            let name = format!("fire-{profile}.mgla");
            if let Some(asset) = releases[release_index..].iter()
                .find_map(|release| release_fire_asset(release, &name, authority, repo_path))
            {
                fire_assets.insert(name, asset);
            }
        }
        return Ok(FetchedStamp {
            parsed,
            stamp_source: stamp_url,
            selected_release,
            key_attempts: verified.attempts,
            stamp_rotation: verified.rotation,
            key_candidates: configured_key_candidates.clone(),
            fire_assets,
            mirror_base,
        });
    }
    // Use the listed seal asset even when none of this candidate's stamps verify.
    // Its mirror key, if needed, comes from the commit that advertised the seal.
    if let Some((profile, fallback)) = seal_fallback {
        let name = format!("fire-{profile}.mgla");
        *fallback = releases.iter()
            .find_map(|release| release_fire_asset(release, &name, authority, repo_path))
            .map(|asset| UnboundFireSeal { asset, key_candidates: configured_key_candidates.clone() });
    }
    Err(last_failure)
}

fn release_key_assets(release: &Value) -> BTreeMap<String, String> {
    release.get("assets").and_then(Value::as_array).into_iter().flatten().filter_map(|asset| {
        let key_id = asset.get("name")?.as_str()?.strip_prefix("keys/")?.strip_suffix(".txt")?;
        lower_hex(key_id, 16).then_some(())?;
        Some((key_id.to_owned(), release_asset_url(asset)?))
    }).collect()
}

fn release_fire_asset(release: &Value, name: &str, authority: &str, repo_path: &str) -> Option<FireAsset> {
    let locator = release.get("assets")?.as_array()?.iter().find_map(|asset| {
        (asset.get("name")?.as_str()? == name).then(|| release_asset_url(asset)).flatten()
    })?;
    Some(FireAsset {
        locator,
        mirror_base: MirrorBase::Forgejo {
            authority: authority.to_owned(),
            repo_path: repo_path.to_owned(),
            commit: eligible_release(release)?.to_owned(),
        },
        key_assets: release_key_assets(release),
    })
}

struct VerifiedKeys {
    attempts: Vec<Value>,
    rotation: Option<String>,
}

fn key_failure(verdict: &str, signal: &str) -> CandidateFailure {
    CandidateFailure { verdict: verdict.into(), signal: signal.into(), selected_release: "stamp".into(), http_status: None }
}

fn verify_parsed_stamp(
    parsed: &ParsedStamp,
    configured_key_candidates: &KeyCandidates,
    release_key_asset: Option<&str>,
    mirror_base: &MirrorBase,
) -> Result<VerifiedKeys, CandidateFailure> {
    let pinned = configured_key_candidates.pinned;
    let pins = inline_pins(&configured_key_candidates.lines);
    let mut attempts = Vec::new();
    if pinned {
        // A directly pinned signer is authoritative; a bad signature may not be retried under a successor.
        if let Some(keys) = pins.get(&parsed.key_id) {
            if !keys.iter().any(|key| signature_valid(parsed, key)) {
                return Err(key_failure("INVALID", "wukong-staff-signature-invalid"));
            }
            attempts.push(json!({"source":"declared-key-line", "disposition":"verified"}));
            return Ok(VerifiedKeys { attempts, rotation: None });
        }
        if pins.is_empty() {
            return Err(key_failure("UNKNOWN", "wukong-staff-key-line-foreign"));
        }
        attempts.push(json!({"source":"declared-key-line", "disposition":"unknown", "signal":"wukong-staff-key-id-unavailable"}));
    }
    let mirror = mirror_base_key_url(mirror_base, &parsed.key_id);
    let inputs = release_key_asset.into_iter().map(|url| (url, "release-key-asset"))
        .chain(configured_key_candidates.lines.iter().filter(|key| !pinned || !is_inline_key(key))
            .map(|key| (key.as_str(), "declared-key-line")))
        .chain(mirror.as_deref().map(|url| (url, "source-mirror-key")));
    let mut seen = std::collections::BTreeSet::new();
    let mut best = key_failure("UNAVAILABLE", "wukong-staff-key-line-unavailable");
    for (candidate, kind) in inputs.filter(|(candidate, _)| seen.insert(*candidate)).take(MAX_KEY_CANDIDATES + 2) {
        let result = match read_key_candidate(candidate) {
            Ok(line) if pinned && !line.starts_with("MGLA-KEY-ROTATE1|") => {
                Err(key_failure("UNKNOWN", "wukong-staff-key-rotation-required"))
            }
            Ok(line) if pinned => verify_rotation(&line, &pins).and_then(|(id, key)| {
                verify_signer(parsed, &id, &key)?;
                Ok(Some(line))
            }),
            Ok(line) => verify_key_line(parsed, &line).map(|()| None),
            Err(KeyReadFailure::Unavailable(signal)) => Err(key_failure("UNAVAILABLE", &signal)),
            Err(KeyReadFailure::Unknown(signal)) => Err(key_failure("UNKNOWN", &signal)),
        };
        match result {
            Ok(rotation) => {
                attempts.push(json!({"source":kind, "disposition":"verified"}));
                return Ok(VerifiedKeys { attempts, rotation });
            }
            Err(failure) => {
                attempts.push(json!({"source":kind, "disposition":failure.verdict.to_ascii_lowercase(), "signal":failure.signal}));
                if failure_rank(&failure.verdict) >= failure_rank(&best.verdict) {
                    best = failure;
                }
            }
        }
    }
    Err(best)
}

fn mirror_base_key_url(mirror_base: &MirrorBase, key_id: &str) -> Option<String> {
    if !lower_hex(key_id, 16) {
        return None;
    }
    match mirror_base {
        MirrorBase::HttpsFile(stamp_url) => {
            let rest = stamp_url.strip_prefix("https://")?;
            let (authority, path) = rest.split_once('/')?;
            let path = path.split(['?', '#']).next()?;
            let root = https_stamp_root(path);
            Some(format!("https://{authority}{root}/keys/{key_id}.txt"))
        }
        MirrorBase::LocalRoot(root) => {
            Some(local_file_url(&root.join("keys").join(format!("{key_id}.txt"))))
        }
        MirrorBase::Forgejo {
            authority,
            repo_path,
            commit,
        } => Some(format!(
            "https://{authority}/{repo_path}/raw/commit/{commit}/keys/{key_id}.txt"
        )),
    }
}

fn stamp_asset(release: &Value) -> Option<&Value> {
    release.get("assets").and_then(Value::as_array)?.iter().find(|asset| {
        asset.get("name").and_then(Value::as_str) == Some("stamp.mgla")
    })
}

fn release_asset_url(asset: &Value) -> Option<String> {
    asset
        .get("browser_download_url")
        .or_else(|| asset.get("url"))
        .and_then(Value::as_str)
        .and_then(safe_https_url)
}

fn eligible_release(release: &Value) -> Option<&str> {
    if release.get("draft").and_then(Value::as_bool) != Some(false)
        || published_at(release).is_empty()
    {
        return None;
    }
    let tag = release_tag(release)?;
    tag.strip_prefix("sha-")
        .filter(|commit| lower_hex(commit, 40))
}

fn release_tag(release: &Value) -> Option<&str> {
    release.get("tag_name").and_then(Value::as_str)
}

fn published_at(release: &Value) -> &str {
    release
        .get("published_at")
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn release_endpoint(locator: &str) -> Option<(String, String, String)> {
    let rest = locator.strip_prefix("https://")?;
    let (authority, path_and_query) = rest.split_once('/')?;
    let path = path_and_query.split(['?', '#']).next()?;
    let api_marker = "/api/v1/repos/";
    if let Some(index) = path.find(api_marker) {
        let prefix = &path[..index];
        let repo_and_suffix = &path[index + api_marker.len()..];
        let parts = repo_and_suffix.split('/').collect::<Vec<_>>();
        if parts.len() != 2 && !(parts.len() == 3 && parts[2] == "releases") {
            return None;
        }
        if !safe_repo_segment(parts[0]) || !safe_repo_segment(parts[1]) {
            return None;
        }
        let repo_name = parts[1].trim_end_matches(".git");
        let repo_path = format!("{}/{repo_name}", parts[0]);
        let api = format!("https://{authority}{prefix}/api/v1/repos/{repo_path}/releases");
        return Some((api, authority.to_owned(), repo_path));
    }

    let host = crate::atoms::forge_credential::url_host(locator)?;
    let clean_path = path.trim_end_matches('/');
    let parts = clean_path.split('/').collect::<Vec<_>>();
    if host != crate::atoms::forge_credential::ESTATE_FORGEJO_HOST || parts.len() != 2 {
        return None;
    }
    if !safe_repo_segment(parts[0]) || !safe_repo_segment(parts[1]) {
        return None;
    }
    let repo_name = parts[1].trim_end_matches(".git");
    let repo_path = format!("{}/{repo_name}", parts[0]);
    let api = format!("https://{authority}/api/v1/repos/{repo_path}/releases");
    Some((api, authority.to_owned(), repo_path))
}

fn safe_repo_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn is_file_url(locator: &str) -> bool {
    let Some(rest) = locator.strip_prefix("https://") else {
        return false;
    };
    let Some((_, path_and_query)) = rest.split_once('/') else {
        return false;
    };
    let path = path_and_query.split(['?', '#']).next().unwrap_or_default();
    !path.is_empty()
        && !path.ends_with('/')
        && path.rsplit('/').next().is_some_and(|name| !name.is_empty())
}

fn trim_extraction_padding(bytes: &[u8]) -> Option<&str> {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && (bytes[start].is_ascii_whitespace() || bytes[start] == 0) {
        start += 1;
    }
    while end > start && (bytes[end - 1].is_ascii_whitespace() || bytes[end - 1] == 0) {
        end -= 1;
    }
    std::str::from_utf8(&bytes[start..end]).ok()
}

fn parse_collective_stamp(bytes: &[u8]) -> Result<ParsedStamp, (String, String)> {
    let (parsed, _) = parse_mgla(bytes)?;
    if parsed.product != "wukong-staff"
        || parsed.ordered_terms.iter().any(|(name, value)| {
            matches!(name.as_str(), "debian" | "yarr") || !lower_hex(value, 40)
        })
    {
        return Err(("INVALID".into(), "wukong-staff-stamp-terms-invalid".into()));
    }
    let concatenated = parsed.ordered_terms
        .iter()
        .map(|(_, sha)| sha.as_str())
        .collect::<String>();
    let expected_band = format!("{:x}", Sha256::digest(concatenated.as_bytes()));
    if parsed.stamp_sha != expected_band {
        return Err(("INVALID".into(), "wukong-staff-stamp-band-invalid".into()));
    }
    Ok(parsed)
}

struct ParsedStamp {
    line: String,
    body: String,
    signature: Signature,
    key_id: String,
    stamp_sha: String,
    terms: std::collections::BTreeMap<String, String>,
    ordered_terms: Vec<(String, String)>,
    licensee: String,
    issued: String,
    product: String,
}

fn parse_mgla(bytes: &[u8]) -> Result<(ParsedStamp, &str), (String, String)> {
    let line = trim_extraction_padding(bytes)
        .ok_or_else(|| ("INVALID".into(), "wukong-staff-stamp-encoding-invalid".into()))?;
    if !line.starts_with("MGLA1|") {
        if line.starts_with("MGLA") {
            return Err(("UNKNOWN".into(), "wukong-staff-stamp-unknown".into()));
        }
        return Err(("INVALID".into(), "wukong-staff-stamp-invalid".into()));
    }
    let Some((body, encoded_signature)) = line.rsplit_once("|sig=") else {
        return Err(("INVALID".into(), "wukong-staff-stamp-invalid".into()));
    };
    if body
        .as_bytes()
        .last()
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        return Err(("INVALID".into(), "wukong-staff-stamp-invalid".into()));
    }
    let names = [
        "product", "band", "licensee", "grant", "issued", "expiry", "key",
    ];
    let fields = body.split('|').collect::<Vec<_>>();
    if fields.len() != names.len() + 1 || fields[0] != "MGLA1" {
        return Err(("INVALID".into(), "wukong-staff-stamp-invalid".into()));
    }
    let mut values = std::collections::BTreeMap::new();
    for (field, expected) in fields.iter().skip(1).zip(names) {
        let Some((name, value)) = field.split_once('=') else {
            return Err(("INVALID".into(), "wukong-staff-stamp-invalid".into()));
        };
        if name != expected
            || value.is_empty()
            || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        {
            return Err(("INVALID".into(), "wukong-staff-stamp-invalid".into()));
        }
        values.insert(name, value);
    }
    let grant = values.get("grant").copied().unwrap_or_default();

    let key_id = values.get("key").copied().unwrap_or_default();
    if !lower_hex(key_id, 16) {
        return Err(("INVALID".into(), "wukong-staff-key-id-invalid".into()));
    }
    let signature_bytes = decode_base64url(encoded_signature)
        .filter(|bytes| bytes.len() == 64)
        .ok_or_else(|| ("INVALID".into(), "wukong-staff-signature-invalid".into()))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| ("INVALID".into(), "wukong-staff-signature-invalid".into()))?;

    let mut terms = std::collections::BTreeMap::new();
    let mut ordered_terms = Vec::new();
    for item in grant.split(',') {
        let Some((name, value)) = item.split_once(':') else {
            return Err(("INVALID".into(), "wukong-staff-stamp-terms-invalid".into()));
        };
        if !safe_repo_segment(name) || terms.contains_key(name) {
            return Err(("INVALID".into(), "wukong-staff-stamp-terms-invalid".into()));
        }
        terms.insert(name.to_owned(), value.to_owned());
        ordered_terms.push((name.to_owned(), value.to_owned()));
    }
    if values.get("expiry").copied() != Some("never") {
        return Err(("INVALID".into(), "wukong-staff-stamp-terms-invalid".into()));
    }
    Ok((
        ParsedStamp {
            line: line.to_owned(),
            body: body.to_owned(),
            signature,
            key_id: key_id.to_owned(),
            stamp_sha: values.get("band").copied().unwrap_or_default().to_owned(),
            terms,
            ordered_terms,
            licensee: values.get("licensee").copied().unwrap_or_default().to_owned(),
            issued: values.get("issued").copied().unwrap_or_default().to_owned(),
            product: values.get("product").copied().unwrap_or_default().to_owned(),
        },
        grant,
    ))
}

type InlinePins = BTreeMap<String, Vec<VerifyingKey>>;

fn inline_pins(candidates: &[String]) -> InlinePins {
    let mut pins = InlinePins::new();
    for (id, bytes) in candidates.iter().filter(|line| is_inline_key(line)).filter_map(|line| parse_key_line(line).ok()) {
        if let Ok(key) = VerifyingKey::from_bytes(&bytes) {
            pins.entry(id).or_default().push(key);
        }
    }
    pins
}

fn signature_valid(stamp: &ParsedStamp, key: &VerifyingKey) -> bool {
    key.verify_strict(stamp.body.as_bytes(), &stamp.signature).is_ok()
}

fn verify_signer(stamp: &ParsedStamp, id: &str, key: &VerifyingKey) -> Result<(), CandidateFailure> {
    if stamp.key_id != id {
        return Err(key_failure("UNKNOWN", "wukong-staff-key-id-unavailable"));
    }
    if !signature_valid(stamp, key) {
        return Err(key_failure("INVALID", "wukong-staff-signature-invalid"));
    }
    Ok(())
}

fn verify_key_line(stamp: &ParsedStamp, line: &str) -> Result<(), CandidateFailure> {
    let foreign = || key_failure("UNKNOWN", "wukong-staff-key-line-foreign");
    let (id, bytes) = parse_key_line(line).map_err(|_| foreign())?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| foreign())?;
    verify_signer(stamp, &id, &key)
}

fn verify_rotation(line: &str, pins: &InlinePins) -> Result<(String, VerifyingKey), CandidateFailure> {
    let invalid = || key_failure("INVALID", "wukong-staff-key-rotation-invalid");
    let (body, encoded_signature) = line.rsplit_once('|').ok_or_else(invalid)?;
    let fields: Vec<_> = body.split('|').collect();
    let ["MGLA-KEY-ROTATE1", from, to, public, issued, key] = fields.as_slice() else { return Err(invalid()); };
    let from = from.strip_prefix("from=").ok_or_else(invalid)?;
    let to = to.strip_prefix("to=").ok_or_else(invalid)?;
    let public = public.strip_prefix("ed25519=").ok_or_else(invalid)?;
    let issued = issued.strip_prefix("issued=").ok_or_else(invalid)?;
    if key.strip_prefix("key=") != Some(from) || !lower_hex(from, 16) || !lower_hex(to, 16)
        || super::rfc3339::order_key(issued).is_none()
    {
        return Err(invalid());
    }
    let bytes: [u8; 32] = decode_base64url(public).ok_or_else(invalid)?.try_into().map_err(|_| invalid())?;
    if &format!("{:x}", Sha256::digest(bytes))[..16] != to {
        return Err(invalid());
    }
    let successor = VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
    let signature = Signature::from_slice(&decode_base64url(encoded_signature).ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    if !pins.get(from).is_some_and(|anchors| anchors.iter().any(|anchor| anchor.verify_strict(body.as_bytes(), &signature).is_ok())) {
        return Err(invalid());
    }
    Ok((to.to_owned(), successor))
}

enum KeyReadFailure {
    Unavailable(String),
    Unknown(String),
}

fn read_key_candidate(candidate: &str) -> Result<String, KeyReadFailure> {
    if let Some(line) = trim_extraction_padding(candidate.as_bytes()) {
        if line.starts_with("MGLA-KEY1|") {
            return Ok(line.to_owned());
        }
    }
    let locator = safe_locator(candidate)
        .ok_or_else(|| KeyReadFailure::Unknown("wukong-staff-key-candidate-foreign".into()))?;
    if let Some(path) = local_file_url_path(&locator) {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(KeyReadFailure::Unknown("wukong-staff-key-line-absent".into()));
            }
            Err(_) => {
                return Err(KeyReadFailure::Unavailable(
                    "wukong-staff-key-line-unavailable".into(),
                ));
            }
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(KeyReadFailure::Unknown("wukong-staff-key-line-foreign".into()));
            }
            Ok(_) => {}
        }
    }
    let response = match read_locator(&locator, MAX_KEY_LINE_BYTES) {
        Ok(response) => response,
        Err(_) => {
            return Err(KeyReadFailure::Unavailable(
                "wukong-staff-key-line-unavailable".into(),
            ));
        }
    };
    if response.oversized {
        return Err(KeyReadFailure::Unavailable(
            "wukong-staff-key-line-oversized".into(),
        ));
    }
    if response.status == 404 {
        return Err(KeyReadFailure::Unknown("wukong-staff-key-line-absent".into()));
    }
    if !(200..300).contains(&response.status) {
        return Err(KeyReadFailure::Unavailable(
            "wukong-staff-key-line-unavailable".into(),
        ));
    }
    let line = trim_extraction_padding(&response.body)
        .ok_or_else(|| KeyReadFailure::Unknown("wukong-staff-key-line-foreign".into()))?;
    if line.is_empty() {
        return Err(KeyReadFailure::Unknown("wukong-staff-key-line-foreign".into()));
    }
    Ok(line.to_owned())
}

fn parse_key_line(line: &str) -> Result<(String, [u8; 32]), ()> {
    let line = trim_extraction_padding(line.as_bytes()).ok_or(())?;
    let fields = line.split('|').collect::<Vec<_>>();
    if fields.len() != 3 || fields[0] != "MGLA-KEY1" {
        return Err(());
    }
    let key_id = fields[1].strip_prefix("key=").ok_or(())?;
    let encoded = fields[2].strip_prefix("pub=").ok_or(())?;
    if !lower_hex(key_id, 16) {
        return Err(());
    }
    let public = decode_base64url(encoded).ok_or(())?;
    let public: [u8; 32] = public.try_into().map_err(|_| ())?;
    let derived = format!("{:x}", Sha256::digest(public));
    if &derived[..16] != key_id {
        return Err(());
    }
    Ok((key_id.to_owned(), public))
}

fn decode_base64url(value: &str) -> Option<Vec<u8>> {
    if value.is_empty()
        || value.contains('=')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    let padded = format!("{}{}", value, "=".repeat((4 - value.len() % 4) % 4));
    base64::engine::general_purpose::URL_SAFE
        .decode(padded)
        .ok()
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
