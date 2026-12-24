use crate::advisory::{advisory_covers_every_version, build_finding_from_osv_doc};
use crate::osv_client::OsvClient;
use crate::postprocess::{
    deduplicate_osv_alias_findings, downgrade_declared_dep_mal_for_non_installing_ecosystems,
    osv_incomplete_finding,
};
use crate::targets::{
    collect_query_targets, is_concrete_version, range_dependencies, MAX_RANGE_DEPENDENCIES,
};
use crate::types::{targets_confirmed, CveRepository, PackageQueryTarget};
use antibluff_core::{ExtractedArtifact, Finding, TargetSpec};
use anyhow::Result;
use futures::future::join_all;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct CveScanner {
    osv: OsvClient,
    repository: Option<Arc<dyn CveRepository>>,
    online_osv_fallback: bool,
}

impl Default for CveScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl CveScanner {
    #[must_use]
    pub fn new() -> Self {
        Self {
            osv: OsvClient::new(),
            repository: None,
            online_osv_fallback: true,
        }
    }

    #[must_use]
    pub fn with_repository(repo: Arc<dyn CveRepository>) -> Self {
        let mut s = Self::new();
        s.repository = Some(repo);
        s
    }

    pub fn set_repository(&mut self, repo: Arc<dyn CveRepository>) {
        self.repository = Some(repo);
    }

    pub fn set_online_osv_fallback(&mut self, enabled: bool) {
        self.online_osv_fallback = enabled;
    }

    /// Pre-warm the in-memory OSV query cache for a batch of targets using
    /// `/v1/querybatch` (100 targets per HTTP request).
    ///
    /// Returns the number of unique pinned package targets confirmed by OSV.
    /// Subsequent per-artifact `scan_artifact` calls on the same `CveScanner`
    /// instance hit the warm cache directly instead of issuing 1-item requests.
    pub async fn prewarm_targets(&self, specs: &[TargetSpec]) -> usize {
        if !self.online_osv_fallback || specs.is_empty() {
            return 0;
        }
        let targets = extract_prewarm_targets(specs);
        if targets.is_empty() {
            return 0;
        }
        let (_id_lists, confirmed) = self.osv.osv_ids_for_targets(&targets).await;
        confirmed.into_iter().filter(|ok| *ok).count()
    }

    pub async fn scan_artifact(&self, artifact: &ExtractedArtifact) -> Result<Vec<Finding>> {
        let targets = collect_query_targets(artifact);
        let mut findings = if targets.is_empty() {
            Vec::new()
        } else {
            self.scan_targets(&targets).await?
        };
        if self.online_osv_fallback {
            findings.extend(self.scan_range_dependencies(artifact).await);
        }
        // A MAL advisory against a manifest-DECLARED dependency of an ecosystem whose
        // installer never resolves declared dependencies cannot execute on the consumer's
        // machine; downgrade it to Medium context while keeping bundled/fingerprinted
        // libraries and installing ecosystems at full strength.
        downgrade_declared_dep_mal_for_non_installing_ecosystems(
            &mut findings,
            artifact.target.ecosystem,
        );
        Ok(findings)
    }

    /// Dependencies declared with a range (`^1.2.0`, `>=2`): there is no version to look up,
    /// so the lookup above skips them, and that is how most dependencies are declared. One
    /// thing can be said without a version: the package is malware in every version. Such an
    /// advisory has an open range starting at `0`. An advisory about single compromised
    /// releases of a real package lists those versions; it says nothing about a range.
    async fn scan_range_dependencies(&self, artifact: &ExtractedArtifact) -> Vec<Finding> {
        let mut seen = HashSet::new();
        let names: Vec<(String, &'static str)> = range_dependencies(artifact)
            .into_iter()
            .filter(|key| seen.insert(key.clone()))
            .take(MAX_RANGE_DEPENDENCIES)
            .collect();
        let mut findings = Vec::new();
        for chunk in names.chunks(100) {
            let Some(lists) = self.osv.osv_ids_for_range_chunk(chunk).await else {
                continue;
            };
            for ((name, eco), ids) in chunk.iter().zip(lists) {
                for id in ids.iter().filter(|id| id.starts_with("MAL-")) {
                    let Some(doc) = self.osv.fetch_osv_doc(id).await else {
                        continue;
                    };
                    if !advisory_covers_every_version(&doc, name, eco) {
                        continue;
                    }
                    let target = PackageQueryTarget {
                        pkg_name: name.clone(),
                        version: "any version".to_string(),
                        osv_ecosystem: (*eco).to_string(),
                        origin_file: Some("manifest/dependencies".to_string()),
                        is_direct: false,
                        cross_ecosystem_probe: false,
                    };
                    findings.extend(build_finding_from_osv_doc(id, &doc, &target));
                }
            }
        }
        findings
    }

    pub async fn scan_targets(&self, targets: &[PackageQueryTarget]) -> Result<Vec<Finding>> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }

        let mut findings = Vec::new();
        let mut seen_rule_pkg = HashSet::new();

        let remaining_targets: Vec<PackageQueryTarget> = if let Some(ref repo) = self.repository {
            match repo.lookup_targets(targets).await {
                Ok(lookup) => {
                    for f in lookup.findings {
                        if seen_rule_pkg.insert(finding_dedup_key(&f)) {
                            findings.push(f);
                        }
                    }
                    lookup.unresolved_targets
                }
                Err(e) => {
                    tracing::warn!(
                        "Local CVE repository lookup failed, falling back to OSV: {}",
                        e
                    );
                    targets.to_vec()
                }
            }
        } else {
            targets.to_vec()
        };

        if remaining_targets.is_empty() || !self.online_osv_fallback {
            return Ok(deduplicate_osv_alias_findings(findings));
        }

        let (id_lists, confirmed) = self.osv.osv_ids_for_targets(&remaining_targets).await;
        if confirmed.iter().any(|ok| !ok) {
            // Do not fail open silently: make the incomplete coverage visible in the report. This
            // diagnostic is emitted at Low/Low and is excluded from scoring, so it never changes a
            // verdict — it only tells the user the malicious-advisory / CVE check did not fully run.
            findings.push(osv_incomplete_finding(
                "One or more OSV.dev queries failed (network, HTTP, or parse error), so the \
                 malicious-advisory and known-CVE check may be incomplete for this artifact. \
                 The verdict was computed without the missing advisory data.",
            ));
        }
        let mut jobs: Vec<(usize, String)> = Vec::new();
        for (idx, ids) in id_lists.iter().enumerate() {
            for id in ids {
                jobs.push((idx, id.clone()));
            }
        }
        let mut docs: Vec<Option<Value>> = Vec::with_capacity(jobs.len());
        for window in jobs.chunks(8) {
            let fetched = join_all(window.iter().map(|(_, id)| self.osv.fetch_osv_doc(id))).await;
            docs.extend(fetched);
        }
        let mut doc_failed: HashSet<usize> = HashSet::new();
        for ((target_idx, vuln_id), doc) in jobs.into_iter().zip(docs) {
            let Some(doc) = doc else {
                doc_failed.insert(target_idx);
                continue;
            };
            if let Some(ref repo) = self.repository {
                if let Err(e) = repo.upsert_osv_advisory(&vuln_id, &doc).await {
                    tracing::warn!(
                        "Failed to cache OSV advisory {} into repository: {}",
                        vuln_id,
                        e
                    );
                }
            }
            let Some(target_item) = remaining_targets.get(target_idx) else {
                continue;
            };
            let Some(finding) = build_finding_from_osv_doc(&vuln_id, &doc, target_item) else {
                continue;
            };
            if seen_rule_pkg.insert(finding_dedup_key(&finding)) {
                findings.push(finding);
            }
        }

        if !doc_failed.is_empty()
            && !findings
                .iter()
                .any(|finding| finding.rule_id == "OSV-SCAN-INCOMPLETE-001")
        {
            findings.push(osv_incomplete_finding(
                "One or more OSV.dev advisory documents could not be fetched, so the \
                 malicious-advisory and known-CVE check may be incomplete for this artifact. \
                 The verdict was computed without the missing advisory data.",
            ));
        }

        // Stamp only queries that fully succeeded, including a query that returned no ids.
        // A failed batch or a missing advisory document is left unstamped so the next scan retries.
        if let Some(ref repo) = self.repository {
            let stamp: Vec<bool> = confirmed
                .iter()
                .enumerate()
                .map(|(idx, ok)| *ok && !doc_failed.contains(&idx))
                .collect();
            let to_mark: Vec<PackageQueryTarget> = targets_confirmed(&remaining_targets, &stamp)
                .into_iter()
                .cloned()
                .collect();
            if !to_mark.is_empty() {
                if let Err(e) = repo.mark_packages_checked(&to_mark).await {
                    tracing::warn!("Failed to record CVE check time: {}", e);
                }
            }
        }

        Ok(deduplicate_osv_alias_findings(findings))
    }
}

fn finding_dedup_key(finding: &Finding) -> String {
    format!(
        "{}:{}",
        finding.rule_id,
        finding.evidence_snippet.as_deref().unwrap_or("")
    )
}

/// Extract deduplicated OSV query targets from a batch of [`TargetSpec`]s that
/// have an OSV-covered ecosystem and a concrete pinned version.
pub(crate) fn extract_prewarm_targets(specs: &[TargetSpec]) -> Vec<PackageQueryTarget> {
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for spec in specs {
        if spec.local_path.is_some() {
            continue;
        }
        let Some(eco_str) = spec.ecosystem.osv_name() else {
            continue;
        };
        let Some(version) = spec.version.as_deref() else {
            continue;
        };
        if !is_concrete_version(version) {
            continue;
        }
        let key = format!("{eco_str}:{}:{version}", spec.name);
        if seen.insert(key) {
            targets.push(PackageQueryTarget {
                pkg_name: spec.name.clone(),
                version: version.to_string(),
                osv_ecosystem: eco_str.to_string(),
                origin_file: None,
                is_direct: true,
                cross_ecosystem_probe: false,
            });
        }
    }
    targets
}
