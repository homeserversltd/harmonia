//! Pure path rules shared by runtime file dispatch and the build-time touch map.

use std::path::Path;

const CONFIG_ROOTS: &[&str] = &[
    "/etc",
    "/home",
    "/root",
    "$HOME",
    "/opt/homeserver/postgresql/current",
];

pub(crate) fn is_config(path: &Path) -> bool {
    CONFIG_ROOTS.iter().any(|root| path.starts_with(root))
        || path.to_string_lossy().contains("config_deploy:interactable")
}
