use crate::cache::TimedCache;
use crate::types::{PackageQueryTarget, CVE_CACHE_SECS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL: &str = "https://api.osv.dev/v1/vulns";

#[derive(Debug, Serialize, Deserialize)]
struct OsvBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResult>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OsvBatchResult {
    #[serde(default)]
    vulns: Vec<OsvMinimalVuln>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OsvMinimalVuln {
    id: String,
}

#[derive(Debug, Clone)]
pub(crate) struct OsvClient {
    client: reqwest::Client,
    /// Full OSV advisory documents, keyed by vuln id. Kept for [`CVE_CACHE_SECS`] so an updated
    /// affected range is not served for longer than the query cache.
    vuln_docs: Arc<TimedCache<Value>>,
    /// `ecosystem\nname\nversion` -> vuln ids, including an empty list. [`CVE_CACHE_SECS`], so a
    /// newly published advisory is picked up on the next rescan after that window.
    query_ids: Arc<TimedCache<Vec<String>>>,
}

impl OsvClient {
    #[must_use]
    pub(crate) fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent("antibluff-scanner/0.1.0")
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        let ttl = Duration::from_secs(CVE_CACHE_SECS);
        Self {
            client,
            vuln_docs: Arc::new(TimedCache::new(ttl, 32_768)),
            query_ids: Arc::new(TimedCache::new(ttl, 32_768)),
        }
    }

    fn query_cache_key(target: &PackageQueryTarget) -> String {
        format!(
            "{}\n{}\n{}",
            target.osv_ecosystem, target.pkg_name, target.version
        )
    }

    /// Vuln ids per target, in input order, and whether that target's query succeeded.
    /// A failed batch is not cached and is marked unconfirmed, so callers do not treat a
    /// network error as "no advisories". An empty id list from a successful query is confirmed.
    pub(crate) async fn osv_ids_for_targets(
        &self,
        targets: &[PackageQueryTarget],
    ) -> (Vec<Vec<String>>, Vec<bool>) {
        let mut id_lists: Vec<Option<Vec<String>>> = targets
            .iter()
            .map(|target| self.query_ids.get(&Self::query_cache_key(target)))
            .collect();
        let mut confirmed: Vec<bool> = id_lists.iter().map(Option::is_some).collect();
        let missing: Vec<usize> = id_lists
            .iter()
            .enumerate()
            .filter_map(|(idx, ids)| ids.is_none().then_some(idx))
            .collect();
        for chunk in missing.chunks(100) {
            let queries: Vec<Value> = chunk
                .iter()
                .filter_map(|idx| targets.get(*idx))
                .map(|t| {
                    json!({
                        "package": {
                            "name": t.pkg_name,
                            "ecosystem": t.osv_ecosystem
                        },
                        "version": t.version
                    })
                })
                .collect();
            let resp = match self
                .client
                .post(OSV_QUERYBATCH_URL)
                .json(&json!({ "queries": queries }))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    tracing::warn!("OSV querybatch returned HTTP {}", r.status());
                    continue;
                }
                Err(e) => {
                    tracing::warn!("OSV querybatch network error: {}", e);
                    continue;
                }
            };
            let batch_data: OsvBatchResponse = match resp.json().await {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("Failed to deserialize OSV batch response: {}", e);
                    continue;
                }
            };
            for (idx, res) in chunk.iter().zip(batch_data.results) {
                let ids: Vec<String> = res.vulns.into_iter().map(|v| v.id).collect();
                if let Some(target) = targets.get(*idx) {
                    self.query_ids
                        .insert(Self::query_cache_key(target), ids.clone());
                }
                if let Some(slot) = id_lists.get_mut(*idx) {
                    *slot = Some(ids);
                }
                if let Some(flag) = confirmed.get_mut(*idx) {
                    *flag = true;
                }
            }
        }
        let lists = id_lists
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect();
        (lists, confirmed)
    }

    /// Look up version-less (range) dependencies in one batch of up to 100 entries.
    pub(crate) async fn osv_ids_for_range_chunk(
        &self,
        chunk: &[(String, &'static str)],
    ) -> Option<Vec<Vec<String>>> {
        let mut lists: Vec<Option<Vec<String>>> = chunk
            .iter()
            .map(|(name, eco)| self.query_ids.get(&format!("{eco}\n{name}\n*")))
            .collect();
        if lists.iter().any(Option::is_none) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|(name, eco)| json!({ "package": { "name": name, "ecosystem": eco } }))
                .collect();
            let batch: Option<OsvBatchResponse> = match self
                .client
                .post(OSV_QUERYBATCH_URL)
                .json(&json!({ "queries": queries }))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => resp.json().await.ok(),
                _ => None,
            };
            let Some(batch) = batch else {
                tracing::warn!("OSV lookup of range dependencies failed; skipped");
                return None;
            };
            for (slot, ((name, eco), result)) in
                lists.iter_mut().zip(chunk.iter().zip(batch.results))
            {
                let ids: Vec<String> = result.vulns.into_iter().map(|v| v.id).collect();
                self.query_ids
                    .insert(format!("{eco}\n{name}\n*"), ids.clone());
                *slot = Some(ids);
            }
        }
        Some(lists.into_iter().map(Option::unwrap_or_default).collect())
    }

    pub(crate) async fn fetch_osv_doc(&self, vuln_id: &str) -> Option<Value> {
        if let Some(doc) = self.vuln_docs.get(vuln_id) {
            return Some(doc);
        }
        let url = format!("{OSV_VULN_URL}/{vuln_id}");
        let resp = self.client.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let doc: Value = resp.json().await.ok()?;
        self.vuln_docs.insert(vuln_id.to_string(), doc.clone());
        Some(doc)
    }
}
