//! One process-start observation of the appliance's Caduceus door.
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::OnceLock;

pub(crate) fn staff_socket_path() -> PathBuf {
    std::env::var_os("CADUCEUS_STAFF_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/caduceus/staff.sock"))
}

/// Curl's local transport is selected explicitly; localhost is only the HTTP authority.
pub(crate) fn staff_curl_args(path: &str, args: Vec<String>) -> Vec<String> {
    let mut local = vec!["-q".into(), "--noproxy".into(), "*".into(),
        "--unix-socket".into(), staff_socket_path().to_string_lossy().into_owned()];
    local.extend(args);
    local.push(format!("http://localhost{path}"));
    local
}

/// Keep the transport choice through observation and authorized movement.
pub(crate) enum StaffTarget {
    Local(String),
    Tcp(String),
}

impl StaffTarget {
    pub(crate) fn url(&self) -> String {
        match self {
            Self::Local(path) => format!("http://localhost{path}"),
            Self::Tcp(url) => url.clone(),
        }
    }

    pub(crate) fn curl_args(&self, args: Vec<String>) -> Vec<String> {
        match self {
            Self::Local(path) => staff_curl_args(path, args),
            Self::Tcp(url) => {
                let mut tcp = vec!["-q".into(), "--noproxy".into(), "*".into()];
                tcp.extend(args);
                tcp.push(url.clone());
                tcp
            }
        }
    }

    pub(crate) fn append(self, suffix: &str) -> Self {
        match self {
            Self::Local(path) => Self::Local(path + suffix),
            Self::Tcp(url) => Self::Tcp(url + suffix),
        }
    }
}

pub(crate) const UNDECLARED: &str = "caduceus-bind-undeclared";
static BASE: OnceLock<Result<String, &'static str>> = OnceLock::new();

/// Retain the declared TCP address for bind consumers and listener readiness.
pub(crate) fn base_url() -> Result<&'static str, &'static str> {
    BASE.get_or_init(|| {
        let bind = crate::atoms::ask::device_config::read_device_caduceus_bind()
            .map_err(|_| UNDECLARED)?
            .ok_or(UNDECLARED)?;
        resolve_bind(&bind)
    })
    .as_deref()
    .map_err(|signal| *signal)
}

/// Accept a host:port declaration, never a URL or an environment fallback.
pub(crate) fn resolve_bind(bind: &str) -> Result<String, &'static str> {
    let (host, port) = bind.rsplit_once(':').ok_or(UNDECLARED)?;
    if port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|port| port != 0)
    {
        return Err(UNDECLARED);
    }
    let address = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(IpAddr::V6(ip.parse::<Ipv6Addr>().map_err(|_| UNDECLARED)?))
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        if !ip.is_ipv4() {
            return Err(UNDECLARED); // IPv6 authorities must be bracketed.
        }
        Some(ip)
    } else {
        let name = host.strip_suffix('.').unwrap_or(host);
        if name.is_empty()
            || name.len() > 253
            || name
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
            || !name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(UNDECLARED);
        }
        None
    };
    let host = if address.is_some_and(|ip| ip.is_unspecified()) {
        "127.0.0.1"
    } else {
        host
    };
    Ok(format!("http://{host}:{port}"))
}
