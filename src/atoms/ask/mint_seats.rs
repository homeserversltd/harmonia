//! Startup-loaded public seats. This module is a reader, not a schema copy.
use serde_json::Value;
use std::sync::OnceLock;

pub(crate) const RELEASE_FLAG: &str = "estate.release-flag.v1";
pub(crate) const UPDATE_SET: &str = "harmonia.update-set.v1";
pub(crate) const SOURCE_RESOLUTION: &str = "harmonia.engine.source_resolution.v1";
pub(crate) const XENIA: &str = "appliance.xenia.v1";

#[derive(Debug, Clone)]
pub(crate) struct Seat {
    id: &'static str,
    raw: Value,
}

impl Seat {
    fn load_declaration(id: &'static str, _base: Option<&str>) -> Result<Value, String> {
        crate::schema::seat(id)
            .cloned()
            .ok_or_else(|| format!("schema-seat-unreachable {id}"))
    }

    pub(crate) fn load(id: &'static str, base: &str) -> Result<Self, String> {
        Self::load_optional(id, Some(base))
    }

    pub(crate) fn load_optional(id: &'static str, base: Option<&str>) -> Result<Self, String> {
        Self::from_declaration(id, Self::load_declaration(id, base)?)
    }

    /// Optional reporting seats may be absent from the cooked registry.
    pub(crate) fn load_if_present(id: &'static str, _base: Option<&str>) -> Result<Option<Self>, String> {
        Ok(crate::schema::seat(id).map(|raw| Self { id, raw: raw.clone() }))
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
                        .is_none_or(|field| {
                            let allows_null = field.get("nullable").and_then(Value::as_bool)
                                == Some(true)
                                || match field.get("type") {
                                    Some(Value::String(kind)) => kind == "null",
                                    Some(Value::Array(kinds)) => {
                                        kinds.iter().any(|kind| kind.as_str() == Some("null"))
                                    }
                                    _ => false,
                                };
                            !allows_null
                        }),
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

}


pub(crate) const INTERACTABLE_FEED: &str = "harmonia.config_proposals.feed.v1";
pub(crate) fn feed_if_present() -> Result<&'static Option<Seat>, String> {
    static FEED: OnceLock<Result<Option<Seat>, String>> = OnceLock::new();
    FEED.get_or_init(|| Seat::load_if_present(INTERACTABLE_FEED, None))
        .as_ref().map_err(Clone::clone)
}
pub(crate) const RUYI_BUMP_RECEIPT: &str = "harmonia.interactables.ruyi_bump.receipt.v1";
pub(crate) const DNS_RECORD_RECEIPT: &str = "harmonia.interactables.dns_record.receipt.v1";
pub(crate) const HERMES_APPEARANCE_RECEIPT: &str = "harmonia.interactables.hermes_appearance.receipt.v1";
#[derive(Debug)]
pub(crate) struct InteractableSeats {
    pub(crate) ruyi_bump_receipt: Result<Seat, String>,
    pub(crate) dns_record_receipt: Result<Seat, String>,
    pub(crate) hermes_appearance_receipt: Result<Seat, String>,
}

static INTERACTABLE_SEATS: OnceLock<InteractableSeats> = OnceLock::new();

pub(crate) fn interactables_at_start() -> &'static InteractableSeats {
    INTERACTABLE_SEATS.get_or_init(|| InteractableSeats {
        ruyi_bump_receipt: load_local(RUYI_BUMP_RECEIPT),
        dns_record_receipt: load_local(DNS_RECORD_RECEIPT),
        hermes_appearance_receipt: load_local(HERMES_APPEARANCE_RECEIPT),
    })
}

#[derive(Debug)]
pub(crate) struct MintSeats {
    pub(crate) release_flag: Result<Seat, String>,
    pub(crate) update_set: Result<Seat, String>,
}

static SEATS: OnceLock<MintSeats> = OnceLock::new();
static SOURCE_RESOLUTION_SEAT: OnceLock<Seat> = OnceLock::new();
static XENIA_SEAT: OnceLock<Seat> = OnceLock::new();

fn load_local(id: &'static str) -> Result<Seat, String> {
    Seat::load_optional(id, None)
}

fn retryable_seat(cell: &'static OnceLock<Seat>, id: &'static str) -> Result<Seat, String> {
    if let Some(seat) = cell.get() {
        return Ok(seat.clone());
    }
    let loaded = load_local(id)?;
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
        let release_flag = load_local(RELEASE_FLAG);
        let update_set = load_local(UPDATE_SET);
        if let Ok(seat) = load_local(SOURCE_RESOLUTION) {
            let _ = SOURCE_RESOLUTION_SEAT.set(seat);
        }
        if let Ok(seat) = load_local(XENIA) {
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
