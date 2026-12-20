//! Slice ranking, benign vetoes, file linkage, and the project context handed to the
//! auditors.

mod context;
mod linking;
mod manifest;
mod reputation;
mod vendor;

pub use context::{build_project_context, ProjectContext};
pub use linking::{apply_benign_vetoes, finding_linked_to_slice, rank_slices_for_audit};
#[cfg(test)]
pub(crate) use reputation::registry_reputation_note;
#[cfg(test)]
pub(crate) use vendor::vendor_binding_note;
pub use vendor::{all_hosts_bind_to_declared, declared_vendor_url};
