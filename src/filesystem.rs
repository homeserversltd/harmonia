//! Feature-gated public filesystem convergence facade.
pub use crate::bands::managed_files::filesystem_facade::{
    apply_transaction, converge, FilesystemOperation, FilesystemReceipt, RootPrefix,
};
