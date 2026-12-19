use super::{fs_preimage, parent_identity, FsPreimage, ParentIdentity};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observation {
    pub path: PathBuf,
    pub preimage: FsPreimage,
    pub parent: ParentIdentity,
    pub intended_bytes: Vec<u8>,
    pub intended_mode: Option<u32>,
    pub intended_uid: Option<u32>,
    pub intended_gid: Option<u32>,
    pub intended_xattrs: Vec<super::XattrObservation>,
}

pub(crate) fn probe(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    xattrs: Vec<super::XattrObservation>,
) -> Result<Observation, String> {
    Ok(Observation {
        path: path.into(),
        preimage: fs_preimage(path)?,
        parent: parent_identity(path)?,
        intended_bytes: bytes.into(),
        intended_mode: mode,
        intended_uid: uid,
        intended_gid: gid,
        intended_xattrs: xattrs,
    })
}
