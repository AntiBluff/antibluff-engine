mod advisory;
mod cache;
mod osv_client;
mod postprocess;
mod scanner;
mod targets;
mod types;

#[cfg(test)]
mod tests;

pub use advisory::{
    advisory_covers_every_version, build_finding_from_osv_doc, extract_fixed_versions,
    parse_osv_severity,
};
pub use scanner::CveScanner;
pub use targets::{collect_query_targets, is_concrete_version};
pub use types::{
    targets_confirmed, BoxFuture, CveRepository, CveRepositoryLookup, PackageQueryTarget,
    CVE_CACHE_SECS,
};
