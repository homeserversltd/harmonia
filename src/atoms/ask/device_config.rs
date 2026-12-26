//! Appliance configuration input, independent of profile policy.
use std::io;
use std::path::{Path, PathBuf};

const APPLIANCE_CONFIG_PATH: &str = "/etc/appliance/config.json";

pub(crate) fn appliance_config_path() -> PathBuf {
    PathBuf::from(APPLIANCE_CONFIG_PATH)
}

pub(crate) fn read_device_config_at(path: &Path) -> Result<Option<serde_json::Value>, String> {
    let text = match crate::atoms::ask::raw_text(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "appliance-config-read-failed {}: {err}",
                path.display()
            ))
        }
    };
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|err| format!("appliance-config-parse-failed {}: {err}", path.display()))
}

/// The gateway roster port is a separate, integer device declaration.
pub(crate) fn read_device_caduceus_seat_port() -> Result<Option<u16>, String> {
    Ok(
        read_device_config_at(&appliance_config_path())?.and_then(|config| {
            let port = config.get("caduceus")?.get("seat_port")?.as_u64()?;
            u16::try_from(port).ok().filter(|port| *port != 0)
        }),
    )
}

/// Read the optional door declaration independently of module/syzygy policy.
/// Missing or ill-typed binds are an observation for door consumers, not a
/// module-selection failure.
pub(crate) fn read_device_caduceus_bind() -> Result<Option<String>, String> {
    Ok(
        read_device_config_at(&appliance_config_path())?.and_then(|config| {
            config
                .get("caduceus")?
                .get("bind")?
                .as_str()
                .map(str::to_owned)
        }),
    )
}

/// Leave service-entry interpretation to the Ruyi registrant; malformed
/// declarations must not become an engine configuration refusal.
pub(crate) fn read_device_ruyi_service_inputs() -> Result<
    (Option<serde_json::Value>, Option<serde_json::Value>), String,
> {
    let config = read_device_config_at(&appliance_config_path())?;
    Ok((
        config.as_ref().and_then(|config| config.get("services").cloned()),
        config.as_ref().and_then(|config| config.get("local_ai").cloned()),
    ))
}
