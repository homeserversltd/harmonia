//! Startup-loaded public seats. This module is a reader, not a schema copy.
use serde_json::Value;
use std::sync::OnceLock;
use std::time::Duration;

pub(crate) const RELEASE_FLAG: &str = "estate.release-flag.v1";
pub(crate) const UPDATE_SET: &str = "harmonia.update-set.v1";
pub(crate) const SOURCE_RESOLUTION: &str = "harmonia.engine.source_resolution.v1";
pub(crate) const XENIA: &str = "appliance.xenia.v1";

#[derive(Debug, Clone)]
pub(crate) struct Seat {
    id: &'static str,
    raw: Value,
}

/// Ask the named registry first. A malformed or refused reply leaves the old
/// schema door to the caller; admission of the returned seat remains its own.
fn named_declaration(id: &str, base: &str) -> Option<Value> {
    let body = serde_json::json!({"id": id}).to_string();
    let observed = super::read_only_command_with_timeout_and_limit(
        "/usr/bin/curl",
        &[
            "-sS".into(), "--max-time".into(), "3".into(),
            "--header".into(), "Content-Type: application/json".into(),
            "--data".into(), body,
            "--write-out".into(), "\nharmonia-schema-http-status:%{http_code}".into(),
            format!("{base}/api/v1/appliance/caduceus-schema-registry/read-one-schema-seat-by-its-id"),
        ],
        Duration::from_secs(4),
        super::DOOR_REPLY_LIMIT,
    );
    if !observed.ok {
        return None;
    }
    let (body, status) = observed.stdout.rsplit_once("harmonia-schema-http-status:")?;
    if !(200..300).contains(&status.trim().parse::<u16>().ok()?) {
        return None;
    }
    let answer: Value = serde_json::from_str(body).ok()?;
    if answer.get("ok").and_then(Value::as_bool) != Some(true)
        || answer.get("id").and_then(Value::as_str) != Some(id)
    {
        return None;
    }
    let seat = answer.get("seat")?;
    seat.as_object()?;
    Some(seat.clone())
}

impl Seat {
    /// Shared transport/JSON primitive; each reader owns its admission policy.
    fn load_declaration(id: &'static str, base: Option<&str>) -> Result<Value, String> {
        if let Some(raw) = crate::schema::seat(id) {
            return Ok(raw.clone());
        }
        let base = base.ok_or_else(|| format!("schema-seat-unreachable {id}"))?;
        if let Some(raw) = named_declaration(id, base) {
            return Ok(raw);
        }
        let url = format!("{base}/api/v1/schema/{id}");
        let observed = super::read_only_command_with_timeout_and_limit(
            "/usr/bin/curl",
            &["-fsS".into(), "--max-time".into(), "3".into(), url],
            Duration::from_secs(4),
            super::DOOR_REPLY_LIMIT,
        );
        if !observed.ok {
            return Err(format!("schema-seat-unreachable {id}"));
        }
        let raw: Value = serde_json::from_str(&observed.stdout).map_err(|_| {
            format!("schema-seat-desync {id}: invalid seat JSON; reload through Make Modern")
        })?;
        Ok(raw)
    }

    pub(crate) fn load(id: &'static str, base: &str) -> Result<Self, String> {
        Self::load_optional(id, Some(base))
    }

    pub(crate) fn load_optional(id: &'static str, base: Option<&str>) -> Result<Self, String> {
        Self::from_declaration(id, Self::load_declaration(id, base)?)
    }

    /// Reporting must work without a running control plane. Only a served
    /// declaration that actually names a foreign ID is a refusal.
    pub(crate) fn load_if_present(id: &'static str, base: Option<&str>) -> Result<Option<Self>, String> {
        if let Some(raw) = crate::schema::seat(id) {
            return Ok(Some(Self { id, raw: raw.clone() }));
        }
        let Some(base) = base else { return Ok(None); };
        if let Some(raw) = named_declaration(id, base) {
            return match raw.get("schema").and_then(Value::as_str) {
                Some(declared) if declared != id => Err(format!("schema-seat-desync {id}: foreign schema {declared}; reload through Make Modern")),
                Some(_) => Ok(Some(Self { id, raw })),
                None => Ok(None),
            };
        }
        let observed = super::read_only_command_with_timeout_and_limit(
            "/usr/bin/curl",
            &["-sS".into(), "--max-time".into(), "3".into(),
                "--write-out".into(), "\nharmonia-schema-http-status:%{http_code}".into(),
                format!("{base}/api/v1/schema/{id}")],
            Duration::from_secs(4),
            super::DOOR_REPLY_LIMIT,
        );
        if !observed.ok {
            return Ok(None);
        }
        let Some((body, status)) = observed.stdout.rsplit_once("harmonia-schema-http-status:") else {
            return Ok(None);
        };
        match status.trim() {
            "200" => {
                let Ok(raw) = serde_json::from_str::<Value>(body) else { return Ok(None); };
                match raw.get("schema").and_then(Value::as_str) {
                    Some(declared) if declared != id => Err(format!("schema-seat-desync {id}: foreign schema {declared}; reload through Make Modern")),
                    Some(_) => Ok(Some(Self { id, raw })),
                    None => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    fn from_declaration(id: &'static str, raw: Value) -> Result<Self, String> {
        if raw.get("schema").and_then(Value::as_str) != Some(id) {
            return Err(format!(
                "schema-seat-desync {id}: foreign schema {}; reload through Make Modern",
                raw.get("schema").unwrap_or(&Value::Null)
            ));
        }
        if !raw
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|fields| fields.iter().all(|field| field.as_str().is_some()))
        {
            return Err(format!("schema-seat-desync {id}: missing frozen kernel declaration; reload through Make Modern"));
        }
        Ok(Self { id, raw })
    }

    /// Ruyi keeps usable declarations even when they declare no kernel.
    /// Only an explicitly foreign seat ID is a refusal, not unavailability.
    pub(crate) fn load_ruyi(id: &'static str, base: Option<&str>) -> Result<Self, String> {
        let raw = Self::load_declaration(id, base)
            .map_err(|_| "ruyi-schema-seat-unreachable".to_string())?;
        match raw.get("schema").and_then(Value::as_str) {
            Some(declared) if declared != id => {
                return Err(format!("ruyi-schema-seat-foreign expected={id} got={declared}"));
            }
            Some(_) => {}
            None => return Err("ruyi-schema-seat-unreachable".into()),
        }
        Ok(Self { id, raw })
    }

    /// Read present fields through the retained declaration without imposing
    /// its required list. Unknown envelope fields remain in the raw value.
    pub(crate) fn validate_ruyi(&self, envelope: &Value) -> Result<(), String> {
        if envelope.get("schema").filter(|value| !value.is_null())
            .is_some_and(|value| value.as_str() != Some(self.id))
        {
            return Err(format!("schema-foreign {}", self.id));
        }
        self.validate_kernel(&self.raw, envelope, self.id, false)
    }

    pub(crate) fn validate_compatible(
        &self,
        envelope: &Value,
        compatible_ids: &[&str],
    ) -> Result<(), String> {
        let declared = envelope.get("schema").and_then(Value::as_str);
        if declared != Some(self.id) && !compatible_ids.iter().any(|id| Some(*id) == declared) {
            return Err(format!("schema-foreign {}", self.id));
        }
        self.validate_kernel(&self.raw, envelope, self.id, true)
    }

    /// Only the loaded seat names the frozen kernel. Additive fields are not
    /// projected away and schema-version equality is deliberately not a gate.
    pub(crate) fn validate(&self, envelope: &Value) -> Result<(), String> {
        if envelope.get("schema").and_then(Value::as_str) != Some(self.id) {
            return Err(format!("schema-foreign {}", self.id));
        }
        self.validate_kernel(&self.raw, envelope, self.id, true)
    }

    fn validate_kernel(
        &self,
        declaration: &Value,
        value: &Value,
        path: &str,
        strict: bool,
    ) -> Result<(), String> {
        if let Some(required) = declaration.get("required").and_then(Value::as_array).filter(|_| strict) {
            for name in required.iter().filter_map(Value::as_str) {
                let missing = match value.get(name) {
                    None => true,
                    Some(Value::Null) => declaration
                        .get("fields")
                        .and_then(Value::as_object)
                        .and_then(|fields| fields.get(name))
                        .and_then(|field| field.get("nullable"))
                        .and_then(Value::as_bool)
                        != Some(true),
                    Some(_) => false,
                };
                if missing {
                    return Err(format!(
                        "schema-frozen-kernel-missing {} {path}.{name}",
                        self.id
                    ));
                }
            }
        }
        if let Some(name) = declaration.get("type_ref").and_then(Value::as_str) {
            let declared_type = self
                .raw
                .get("types")
                .and_then(|types| types.get(name));
            return match declared_type {
                Some(declared_type) => self.validate_kernel(declared_type, value, path, strict),
                None if !strict => Ok(()),
                None => Err(format!("schema-seat-desync {}: missing type {name}", self.id)),
            };
        }
        if let Some(fields) = declaration.get("fields").and_then(Value::as_object) {
            for (name, child) in fields {
                if let Some(present) = value.get(name).filter(|value| !value.is_null()) {
                    self.validate_kernel(child, present, &format!("{path}.{name}"), strict)?;
                }
            }
        }
        if let (Some(items), Some(values)) = (declaration.get("items"), value.as_array()) {
            for (index, item) in values.iter().enumerate() {
                self.validate_kernel(items, item, &format!("{path}[{index}]"), strict)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn from_test_declaration(id: &'static str, raw: Value) -> Self {
        Self { id, raw }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn seat(nullable: bool) -> Seat {
        Seat {
            id: "test.ruyi.v1",
            raw: json!({
                "schema": "test.ruyi.v1",
                "required": ["self"],
                "fields": {"self": {"nullable": nullable}}
            }),
        }
    }

    #[test]
    fn strict_required_nullable_self_null_passes() {
        let seat = seat(true);
        assert!(seat
            .validate(&json!({"schema": "test.ruyi.v1", "self": null}))
            .is_ok());
    }

    #[test]
    fn strict_required_field_absent_still_fails() {
        let seat = seat(true);
        let error = seat
            .validate(&json!({"schema": "test.ruyi.v1"}))
            .unwrap_err();
        assert!(error.contains("schema-frozen-kernel-missing"));
    }

    #[test]
    fn strict_foreign_schema_id_still_fails() {
        let seat = seat(true);
        assert_eq!(
            seat.validate(&json!({"schema": "foreign.ruyi.v1", "self": null})),
            Err("schema-foreign test.ruyi.v1".into())
        );
    }
}

pub(crate) const INTERACTABLE_FEED: &str = "harmonia.config_proposals.feed.v1";
pub(crate) fn feed_if_present() -> Result<&'static Option<Seat>, String> {
    static FEED: OnceLock<Result<Option<Seat>, String>> = OnceLock::new();
    FEED.get_or_init(|| if crate::schema::seat(INTERACTABLE_FEED).is_some() {
        Seat::load_if_present(INTERACTABLE_FEED, None)
    } else { match super::caduceus_door::base_url() {
        Ok(base) => Seat::load_if_present(INTERACTABLE_FEED, Some(base)),
        Err(_) => Ok(None),
    }}).as_ref().map_err(Clone::clone)
}
pub(crate) const RUYI_BUMP_RECEIPT: &str = "harmonia.interactables.ruyi_bump.receipt.v1";
pub(crate) const DNS_RECORD_RECEIPT: &str = "harmonia.interactables.dns_record.receipt.v1";
pub(crate) const HERMES_APPEARANCE_RECEIPT: &str = "harmonia.interactables.hermes_appearance.receipt.v1";
#[derive(Debug)]
pub(crate) struct InteractableSeats {
    pub(crate) feed: Result<Seat, String>,
    pub(crate) ruyi_bump_receipt: Result<Seat, String>,
    pub(crate) dns_record_receipt: Result<Seat, String>,
    pub(crate) hermes_appearance_receipt: Result<Seat, String>,
}

static INTERACTABLE_SEATS: OnceLock<InteractableSeats> = OnceLock::new();

pub(crate) fn interactables_at_start() -> &'static InteractableSeats {
    INTERACTABLE_SEATS.get_or_init(|| InteractableSeats {
        feed: load_with_local_first(INTERACTABLE_FEED),
        ruyi_bump_receipt: load_with_local_first(RUYI_BUMP_RECEIPT),
        dns_record_receipt: load_with_local_first(DNS_RECORD_RECEIPT),
        hermes_appearance_receipt: load_with_local_first(HERMES_APPEARANCE_RECEIPT),
    })
}

pub(crate) fn emit_interactable_seat_signals() {
    let seats = interactables_at_start();
    for (id, seat) in [
        (INTERACTABLE_FEED, &seats.feed),
        (RUYI_BUMP_RECEIPT, &seats.ruyi_bump_receipt),
        (DNS_RECORD_RECEIPT, &seats.dns_record_receipt),
        (HERMES_APPEARANCE_RECEIPT, &seats.hermes_appearance_receipt),
    ] {
        if seat.is_err() {
            eprintln!("schema-seat-unreachable {id}");
        }
    }
}

#[derive(Debug)]
pub(crate) struct MintSeats {
    pub(crate) release_flag: Result<Seat, String>,
    pub(crate) update_set: Result<Seat, String>,
}

static SEATS: OnceLock<MintSeats> = OnceLock::new();
static SOURCE_RESOLUTION_SEAT: OnceLock<Seat> = OnceLock::new();
static XENIA_SEAT: OnceLock<Seat> = OnceLock::new();

fn load_with_local_first(id: &'static str) -> Result<Seat, String> {
    if let Some(raw) = crate::schema::seat(id) {
        return Seat::from_declaration(id, raw.clone());
    }
    let base = super::caduceus_door::base_url()?;
    Seat::load(id, base)
}

fn retryable_seat(cell: &'static OnceLock<Seat>, id: &'static str) -> Result<Seat, String> {
    if let Some(seat) = cell.get() {
        return Ok(seat.clone());
    }
    let loaded = load_with_local_first(id)?;
    let _ = cell.set(loaded.clone());
    Ok(cell.get().cloned().unwrap_or(loaded))
}

pub(crate) fn source_resolution() -> Result<Seat, String> {
    retryable_seat(&SOURCE_RESOLUTION_SEAT, SOURCE_RESOLUTION)
}

pub(crate) fn xenia() -> Result<Seat, String> {
    retryable_seat(&XENIA_SEAT, XENIA)
}

/// Called at update-run start. Existing release/update seat behavior remains
/// process-retained. Source/Xenia seats are attempted at startup, retain only
/// successful loads, and retry lazily after startup failures.
pub(crate) fn at_start() -> &'static MintSeats {
    SEATS.get_or_init(|| {
        let release_flag = load_with_local_first(RELEASE_FLAG);
        let update_set = load_with_local_first(UPDATE_SET);
        if let Ok(seat) = load_with_local_first(SOURCE_RESOLUTION) {
            let _ = SOURCE_RESOLUTION_SEAT.set(seat);
        }
        if let Ok(seat) = load_with_local_first(XENIA) {
            let _ = XENIA_SEAT.set(seat);
        }
        MintSeats { release_flag, update_set }
    })
}

impl MintSeats {
    pub(crate) fn signal(&self) -> Option<&str> {
        self.release_flag
            .as_ref()
            .err()
            .or(self.update_set.as_ref().err())
            .map(String::as_str)
    }
}
