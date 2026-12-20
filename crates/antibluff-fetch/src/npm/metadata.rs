use anyhow::{Context, Result};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

/// Provenance metadata the npm registry document carries for one release: scripts,
/// maintainers, publisher, publish times, attestation flag, version history, the previous
/// release's manifest facts, and the established release. Shared by the tarball path and the
/// metadata-only lookup (`registry_meta`), so an on-device scan answers the same provenance
/// questions a registry scan answers.
pub(crate) fn npm_registry_metadata(
    doc: &Value,
    resolved_version: &str,
    requested_version: Option<&str>,
) -> Result<BTreeMap<String, Value>> {
    let version_obj = doc
        .get("versions")
        .and_then(|v| v.get(resolved_version))
        .with_context(|| {
            format!(
                "Version '{}' not found in npm registry for '{}'",
                resolved_version,
                doc.get("name").and_then(Value::as_str).unwrap_or("?")
            )
        })?;

    let mut metadata = BTreeMap::new();
    if let Some(requested) = requested_version.filter(|requested| *requested != resolved_version) {
        tracing::info!(
            "npm: requested '{}' resolved to published version {}",
            requested,
            resolved_version
        );
        metadata.insert(
            "requested_version".to_string(),
            Value::String(requested.to_string()),
        );
    }
    if let Some(scripts) = version_obj.get("scripts") {
        metadata.insert("npm_scripts".to_string(), scripts.clone());
    }
    if let Some(maintainers) = version_obj.get("maintainers") {
        metadata.insert("maintainers".to_string(), maintainers.clone());
    }
    if let Some(published_at) = doc.get("time").and_then(|t| t.get(resolved_version)) {
        metadata.insert("published_at".to_string(), published_at.clone());
    }
    if let Some(dist) = version_obj.get("dist") {
        if let Some(integrity) = dist.get("integrity") {
            metadata.insert("integrity".to_string(), integrity.clone());
        }
        // Per-release content facts the hollow guard consults (`manifests/hollow.rs`): a release
        // the registry itself says ships real bytes and files is not a placeholder, whatever a
        // throttled or partial fetch left on disk. `dist.unpackedSize` and `dist.fileCount` are
        // npm's own recorded facts about this version's tarball.
        if let Some(unpacked) = dist.get("unpackedSize").and_then(Value::as_u64) {
            metadata.insert(
                "dist_unpacked_size".to_string(),
                Value::Number(Number::from(unpacked)),
            );
        }
        if let Some(file_count) = dist.get("fileCount").and_then(Value::as_u64) {
            metadata.insert(
                "dist_file_count".to_string(),
                Value::Number(Number::from(file_count)),
            );
        }
    }
    if let Some(publisher) = version_obj.get("_npmUser").and_then(|u| u.get("name")) {
        metadata.insert("publisher".to_string(), publisher.clone());
    }
    // npm provenance attestations (Sigstore bundle published from a CI workflow) show up as
    // `dist.attestations`; their presence proves the tarball was built by the declared repo's CI
    // rather than uploaded with a bare token.
    let attested = version_obj
        .get("dist")
        .and_then(|d| d.get("attestations"))
        .is_some_and(|a| !a.is_null());
    metadata.insert("provenance_attested".to_string(), Value::Bool(attested));

    if let Some(time_map) = doc.get("time").and_then(|t| t.as_object()) {
        insert_release_history_metadata(doc, time_map, resolved_version, &mut metadata);
    }

    Ok(metadata)
}

fn insert_release_history_metadata(
    doc: &Value,
    time_map: &Map<String, Value>,
    resolved_version: &str,
    metadata: &mut BTreeMap<String, Value>,
) {
    if let Some(created) = time_map.get("created") {
        metadata.insert("first_published_at".to_string(), created.clone());
    }
    // Release history ordered by publish time (the `versions` object is not reliably ordered).
    let mut timeline: Vec<(&str, &str)> = time_map
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "created" | "modified"))
        .filter_map(|(k, v)| v.as_str().map(|ts| (ts, k.as_str())))
        .collect();
    timeline.sort();
    metadata.insert(
        "version_count".to_string(),
        Value::Number(Number::from(timeline.len() as u64)),
    );
    let current_ts = time_map.get(resolved_version).and_then(Value::as_str);
    let prev_pick = crate::previous_release(
        resolved_version,
        current_ts,
        timeline.iter().map(|(ts, v)| (*v, Some(*ts))),
    );
    if let Some(prev_ver) = prev_pick {
        insert_previous_metadata(doc, time_map, prev_ver, metadata);
    }
    // The established release, when it is not the previous one (see `established_release`).
    let cutoff = crate::established_cutoff();
    let established = crate::established_release(
        resolved_version,
        current_ts,
        &cutoff,
        timeline.iter().map(|(ts, v)| (*v, Some(*ts))),
    );
    if let Some(est_ver) = established.filter(|v| Some(*v) != prev_pick) {
        insert_established_metadata(doc, time_map, est_ver, metadata);
    }
}

fn insert_previous_metadata(
    doc: &Value,
    time_map: &Map<String, Value>,
    prev_ver: &str,
    metadata: &mut BTreeMap<String, Value>,
) {
    let prev_ts = time_map.get(prev_ver).and_then(Value::as_str).unwrap_or("");
    metadata.insert(
        "previous_version".to_string(),
        Value::String(prev_ver.to_string()),
    );
    metadata.insert(
        "previous_published_at".to_string(),
        Value::String(prev_ts.to_string()),
    );
    let Some(prev_obj) = doc.get("versions").and_then(|v| v.get(prev_ver)) else {
        return;
    };
    if let Some(prev_deps) = prev_obj.get("dependencies") {
        metadata.insert("previous_dependencies".to_string(), prev_deps.clone());
    }
    if let Some(prev_optional) = prev_obj.get("optionalDependencies") {
        metadata.insert(
            "previous_optional_dependencies".to_string(),
            prev_optional.clone(),
        );
    }
    metadata.insert(
        "previous_scripts".to_string(),
        prev_obj
            .get("scripts")
            .cloned()
            .unwrap_or_else(|| Value::Object(Default::default())),
    );
    if let Some(prev_maint) = prev_obj.get("maintainers") {
        metadata.insert("previous_maintainers".to_string(), prev_maint.clone());
    }
    if let Some(prev_pub) = prev_obj.get("_npmUser").and_then(|u| u.get("name")) {
        metadata.insert("previous_publisher".to_string(), prev_pub.clone());
    }
    if let Some(dist) = prev_obj.get("dist") {
        if let Some(prev_tarball) = dist.get("tarball") {
            metadata.insert("previous_download_url".to_string(), prev_tarball.clone());
        }
        if let Some(prev_integrity) = dist.get("integrity") {
            metadata.insert("previous_integrity".to_string(), prev_integrity.clone());
        }
    }
}

fn insert_established_metadata(
    doc: &Value,
    time_map: &Map<String, Value>,
    est_ver: &str,
    metadata: &mut BTreeMap<String, Value>,
) {
    let Some(est_dist) = doc
        .get("versions")
        .and_then(|v| v.get(est_ver))
        .and_then(|o| o.get("dist"))
    else {
        return;
    };
    let Some(tarball) = est_dist.get("tarball") else {
        return;
    };
    metadata.insert(
        "established_version".to_string(),
        Value::String(est_ver.to_string()),
    );
    if let Some(ts) = time_map.get(est_ver) {
        metadata.insert("established_published_at".to_string(), ts.clone());
    }
    metadata.insert("established_download_url".to_string(), tarball.clone());
    if let Some(integrity) = est_dist.get("integrity") {
        metadata.insert("established_integrity".to_string(), integrity.clone());
    }
}
