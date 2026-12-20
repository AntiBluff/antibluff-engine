use antibluff_core::Finding;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;

/// How long a CVE answer, including "this package has no advisories", may be reused.
pub const CVE_CACHE_SECS: u64 = 30 * 60;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageQueryTarget {
    pub pkg_name: String,
    pub version: String,
    pub osv_ecosystem: String,
    pub origin_file: Option<String>,
    pub is_direct: bool,
    /// True when this target was produced by probing a package name against an ecosystem it does
    /// not actually belong to (e.g. a Homebrew formula name queried against the npm/PyPI/crates
    /// namespaces). A name collision there can surface a real upstream CVE, but it must never be
    /// allowed to raise a *malicious package* (`MAL-*`) verdict: a malicious npm package that
    /// happens to share a name with a C library formula says nothing about that formula.
    #[serde(default)]
    pub cross_ecosystem_probe: bool,
}

#[derive(Debug, Default)]
pub struct CveRepositoryLookup {
    pub findings: Vec<Finding>,
    pub unresolved_targets: Vec<PackageQueryTarget>,
}

/// Pluggable local repository (e.g. PostgreSQL mirror) for known CVEs and malicious advisories.
pub trait CveRepository: Send + Sync + std::fmt::Debug {
    fn lookup_targets<'a>(
        &'a self,
        targets: &'a [PackageQueryTarget],
    ) -> BoxFuture<'a, Result<CveRepositoryLookup>>;

    fn upsert_osv_advisory<'a>(
        &'a self,
        vuln_id: &'a str,
        doc: &'a Value,
    ) -> BoxFuture<'a, Result<()>>;

    /// Record that these packages were just queried, including a query that returned no advisories.
    /// The default does nothing; the service mirror uses it as the 30-minute watermark.
    fn mark_packages_checked<'a>(
        &'a self,
        _targets: &'a [PackageQueryTarget],
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Packages whose OSV query succeeded. A failed query is left out so it is not cached.
#[must_use]
pub fn targets_confirmed<'a, T>(targets: &'a [T], confirmed: &[bool]) -> Vec<&'a T> {
    targets
        .iter()
        .zip(confirmed.iter())
        .filter(|(_, ok)| **ok)
        .map(|(target, _)| target)
        .collect()
}
