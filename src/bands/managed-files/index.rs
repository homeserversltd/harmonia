// Managed-files band: compatibility exports and shared vocabulary.
use crate::atoms;
use crate::atoms::command;
use crate::tools::ladder::{LadderManifest, ProjectedRoutineChild};
use crate::tools::routine::ValidatedStep;
use crate::OperationOutcome;

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "test-facade")]
pub(crate) mod filesystem_facade;

mod dispatch;
mod make_symlink;
mod fragments;
mod config_plane;
mod sudoers_step;
pub(crate) mod batch_prune;
pub(crate) mod grub_theme;
pub(crate) mod routine_child;

pub(crate) use dispatch::*;
pub(crate) use fragments::*;
pub(crate) use config_plane::*;
pub(crate) use batch_prune::{
    snapshot_unselected_sudoers_preimages, SudoersSnapshotPreimage,
};
use fragments::absent_config_offer_persisted;
use dispatch::{optional_string_arg, string_arg, string_array_arg};
pub(crate) use sudoers_step::files_validated_sudoers_converge_step;
