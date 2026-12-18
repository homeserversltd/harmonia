use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Profile {
    pub(crate) id: String,
    pub(crate) identity: String,
    #[serde(default)]
    pub(crate) dotfile_pool: Option<String>,
    #[serde(default)]
    pub(crate) dotfile_overlay_pools: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) package_authority: Option<PackageAuthority>,
    #[serde(default)]
    pub(crate) modules: Vec<String>,
    /// Raw declarations preserve future additive fields across engine hops.
    #[serde(default)]
    pub(crate) hotfixes: Vec<serde_json::Value>,
    #[serde(skip)]
    pub(crate) syzygy_declaration: Option<SyzygyDeclaration>,
}

impl Profile {
    pub(crate) fn caduceus_module_id(&self) -> Option<&str> {
        self.modules
            .iter()
            .find(|module| module.as_str() == "caduceus")
            .or_else(|| {
                self.modules
                    .iter()
                    .find(|module| module.contains("caduceus"))
            })
            .map(String::as_str)
    }

    pub(crate) fn dns_module_id(&self) -> Option<&str> {
        self.modules
            .iter()
            .find(|module| matches!(module.as_str(), "dns" | "unbound" | "firewall"))
            .map(String::as_str)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct SyzygyDeclaration {
    pub schema: String,
    pub members: Vec<String>,
    pub gui_face: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct PackageAuthority {
    pub(crate) os_family: String,
    pub(crate) package_manager: String,
    #[serde(skip)]
    pub(crate) selected_profile_index: Option<PathBuf>,
}

impl PackageAuthority {
    pub(crate) fn backend(&self) -> Result<PackageBackend, String> {
        match (self.os_family.as_str(), self.package_manager.as_str()) {
            ("arch", "pacman") => Ok(PackageBackend::Pacman),
            ("ubuntu", "apt") => Ok(PackageBackend::Apt),
            ("debian", "apt") => Ok(PackageBackend::Apt),
            (os_family, package_manager) => Err(format!(
                "profile-package-authority-unsupported-os_family={os_family}-package_manager={package_manager}"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageBackend {
    Pacman,
    Apt,
}

impl PackageBackend {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pacman => "pacman",
            Self::Apt => "apt",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ManagedFileManifest {
    pub(crate) path: String,
    pub(crate) content: String,
    #[serde(default)]
    pub(crate) mode: Option<u32>,
    #[serde(default)]
    pub(crate) category: Option<String>,
    #[serde(default)]
    pub(crate) legacy_transition_note: Option<String>,
}


#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct TemplateFileManifest {
    pub(crate) source: String,
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) mode: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ModuleManifest {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) command: Option<String>,
    #[serde(default)]
    pub(crate) args: Vec<String>,
    #[serde(default)]
    pub(crate) cwd: Option<String>,
    #[serde(default)]
    pub(crate) service: Option<String>,
    #[serde(default)]
    pub(crate) install_bin: Option<String>,
    #[serde(default)]
    pub(crate) url: Option<String>,
    #[serde(default)]
    pub(crate) expected_contains: Option<String>,
    #[serde(default)]
    pub(crate) repo: Option<String>,
    #[serde(default)]
    pub(crate) path: Option<String>,
    #[serde(default)]
    pub(crate) branch: Option<String>,
    #[serde(default)]
    pub(crate) remote: Option<String>,
    #[serde(default)]
    pub(crate) lock: Option<String>,
    #[serde(default)]
    pub(crate) source_dir: Option<String>,
    #[serde(default)]
    pub(crate) install_profile: Option<String>,
    #[serde(default)]
    pub(crate) target_dir: Option<String>,
    #[serde(default)]
    pub(crate) packages: Vec<String>,
    #[serde(default)]
    pub(crate) package_conflict_policy: Option<String>,
    #[serde(default)]
    pub(crate) package_conflict_paths: Vec<String>,
    #[serde(default)]
    pub(crate) expected_files: Vec<String>,
    #[serde(default)]
    pub(crate) binaries: Vec<String>,
    #[serde(default)]
    pub(crate) services: Vec<String>,
    #[serde(default)]
    pub(crate) user_services: Vec<String>,
    #[serde(default)]
    pub(crate) groups: Vec<String>,
    #[serde(default)]
    pub(crate) managed_files: Vec<ManagedFileManifest>,

    #[serde(default)]
    pub(crate) template_files: Vec<TemplateFileManifest>,
    #[serde(default)]
    pub(crate) variables: HashMap<String, String>,
    #[serde(default)]
    pub(crate) optional: bool,
    #[serde(default)]
    pub(crate) optional_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CmdResult {
    pub(crate) ok: bool,
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct PinnedArtifactsLock {
    pub(crate) schema: String,
    pub(crate) profile: String,
    pub(crate) artifacts: HashMap<String, PinnedArtifact>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct PinnedArtifact {
    pub(crate) version: String,
    pub(crate) path: String,
    pub(crate) sha256: String,
    #[serde(default = "known_good_policy")]
    pub(crate) policy: String,
    #[serde(default)]
    pub(crate) source: Option<String>,
}

fn known_good_policy() -> String {
    "known-good".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PinnedArtifactStatus {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) path: String,
    pub(crate) expected_sha256: String,
    pub(crate) actual_sha256: Option<String>,
    pub(crate) exists: bool,
    pub(crate) ok: bool,
    pub(crate) policy: String,
}

#[derive(Debug, Clone)]
pub(crate) struct OperationOutcome {
    pub(crate) ok: bool,
    pub(crate) changed: bool,
    pub(crate) skipped: bool,
    pub(crate) message: String,
    pub(crate) command: Option<CmdResult>,
}
