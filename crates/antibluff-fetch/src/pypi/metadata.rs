use super::spec::select_best_wheel;
use crate::ArtifactFetcher;
use serde_json::{Number, Value};
use std::collections::BTreeMap;

/// Provenance metadata the PyPI JSON API carries for one release: author fields, upload
/// time, PEP 740 attestation flag, release history, the previous release and the established
/// release. Shared by the download path and the metadata-only lookup (`registry_meta`), so
/// an on-device scan answers the same provenance questions a registry scan answers.
///
/// `doc` is the per-version document (`info` + `urls`) or the project document (which also
/// carries `releases`); `urls` are the scanned release's files from either shape. When `doc`
/// has no `releases` map, one extra request fetches the project-level document; failures
/// there are non-fatal, as in the download path.
pub(crate) async fn pypi_registry_metadata(
    fetcher: &ArtifactFetcher,
    pkg_name: &str,
    doc: &Value,
    urls: Vec<Value>,
    resolved_version: &str,
) -> BTreeMap<String, Value> {
    let mut metadata = BTreeMap::new();
    if let Some(info) = doc.get("info") {
        if let Some(author) = info.get("author") {
            metadata.insert("author".to_string(), author.clone());
        }
        if let Some(author_email) = info.get("author_email") {
            metadata.insert("author_email".to_string(), author_email.clone());
        }
        if let Some(home_page) = info.get("home_page") {
            metadata.insert("home_page".to_string(), home_page.clone());
        }
    }
    // Upload time of this release = earliest file upload; PyPI attestations (PEP 740) appear as
    // a non-null `provenance` on each uploaded file.
    if let Some(uploaded) = urls
        .iter()
        .filter_map(|u| u.get("upload_time_iso_8601").and_then(Value::as_str))
        .min()
    {
        metadata.insert(
            "published_at".to_string(),
            Value::String(uploaded.to_string()),
        );
    }
    let attested = urls
        .iter()
        .any(|u| u.get("provenance").is_some_and(|p| !p.is_null()));
    metadata.insert("provenance_attested".to_string(), Value::Bool(attested));

    // Release history. The per-version endpoint omits `releases`, so fall back to one extra
    // request for the project-level document; failures here are non-fatal.
    let fetched_project_doc = if doc.get("releases").is_some() {
        None
    } else {
        let project_url = format!("https://pypi.org/pypi/{}/json", pkg_name);
        match fetcher
            .client()
            .get(&project_url)
            .header("Accept", "application/json")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r.json::<Value>().await.ok(),
            _ => None,
        }
    };
    let releases_source = if doc.get("releases").is_some() {
        Some(doc)
    } else {
        fetched_project_doc.as_ref()
    };
    if let Some(releases) = releases_source
        .and_then(|d| d.get("releases"))
        .and_then(Value::as_object)
    {
        insert_release_history_metadata(releases, resolved_version, &mut metadata);
    }
    metadata
}

fn pick_release_download_url(files: &[Value]) -> Option<&str> {
    let pick = select_best_wheel(files).or_else(|| {
        files
            .iter()
            .find(|u| u.get("packagetype").and_then(Value::as_str) == Some("sdist"))
    });
    pick.and_then(|p| p.get("url")).and_then(Value::as_str)
}

fn insert_release_history_metadata(
    releases: &serde_json::Map<String, Value>,
    resolved_version: &str,
    metadata: &mut BTreeMap<String, Value>,
) {
    let mut timeline: Vec<(&str, &str, &[Value])> = releases
        .iter()
        .filter_map(|(ver, files)| {
            let files = files.as_array()?;
            let first = files
                .iter()
                .filter_map(|f| f.get("upload_time_iso_8601").and_then(Value::as_str))
                .min()?;
            Some((first, ver.as_str(), files.as_slice()))
        })
        .collect();
    timeline.sort_by(|a, b| a.0.cmp(b.0));

    if let Some(&(first_ts, _, _)) = timeline.first() {
        metadata.insert(
            "first_published_at".to_string(),
            Value::String(first_ts.to_string()),
        );
    }
    metadata.insert(
        "version_count".to_string(),
        Value::Number(Number::from(timeline.len() as u64)),
    );
    let current_ts = timeline
        .iter()
        .find(|(_, v, _)| *v == resolved_version)
        .map(|(ts, _, _)| *ts);
    let prev_pick = crate::previous_release(
        resolved_version,
        current_ts,
        timeline.iter().map(|(ts, v, _)| (*v, Some(*ts))),
    );
    if let Some(prev_ver) = prev_pick {
        if let Some(&(prev_ts, prev_ver, prev_files)) =
            timeline.iter().find(|(_, v, _)| *v == prev_ver)
        {
            metadata.insert(
                "previous_version".to_string(),
                Value::String(prev_ver.to_string()),
            );
            metadata.insert(
                "previous_published_at".to_string(),
                Value::String(prev_ts.to_string()),
            );
            if let Some(u) = pick_release_download_url(prev_files) {
                metadata.insert(
                    "previous_download_url".to_string(),
                    Value::String(u.to_string()),
                );
            }
        }
    }
    // The established release, when it is not the previous one (see `established_release`).
    let cutoff = crate::established_cutoff();
    let established = crate::established_release(
        resolved_version,
        current_ts,
        &cutoff,
        timeline.iter().map(|(ts, v, _)| (*v, Some(*ts))),
    );
    if let Some(&(est_ts, est_ver, est_files)) = established
        .filter(|v| Some(*v) != prev_pick)
        .and_then(|est| timeline.iter().find(|(_, v, _)| *v == est))
    {
        if let Some(u) = pick_release_download_url(est_files) {
            metadata.insert(
                "established_version".to_string(),
                Value::String(est_ver.to_string()),
            );
            metadata.insert(
                "established_published_at".to_string(),
                Value::String(est_ts.to_string()),
            );
            metadata.insert(
                "established_download_url".to_string(),
                Value::String(u.to_string()),
            );
        }
    }
}
