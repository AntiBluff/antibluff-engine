use antibluff_core::{
    CveQueryTarget, Ecosystem, ExtractedArtifact, Finding, ScanProgressCallback,
    ScanProgressUpdate, ScanStage, TargetSpec,
};
use antibluff_fetch::ArtifactFetcher;
use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

pub(crate) fn emit_progress(
    on_progress: Option<&ScanProgressCallback>,
    stage: ScanStage,
    progress_pct: u8,
    message: String,
    current_item: Option<String>,
    partial_findings_count: usize,
) {
    if let Some(cb) = on_progress {
        cb(ScanProgressUpdate {
            stage,
            progress_pct,
            message,
            current_item,
            partial_findings_count,
        });
    }
}

/// A registry package that unpacks to nothing is a fetch/extraction failure (cache race,
/// truncated download, unsupported container), not a hollow package. Scoring it would
/// record a verdict for code we never saw; surface it as an error so the caller can
/// retry instead.
pub(crate) fn ensure_registry_deliverables(
    spec: &TargetSpec,
    artifact: &ExtractedArtifact,
    target_label: &str,
) -> Result<()> {
    if spec.local_path.is_some() {
        return Ok(());
    }
    let has_deliverable = artifact.files.iter().any(|f| {
        let name = f
            .relative_path
            .rsplit('/')
            .next()
            .unwrap_or(&f.relative_path);
        !(name.starts_with("package_info-") && name.ends_with(".json"))
            && name != ".antibluff_complete"
    });
    if !has_deliverable {
        anyhow::bail!(
            "{} fetched from the registry but unpacked to zero files (archive sha256 {}); scan is inconclusive, retry with --force-refresh",
            target_label,
            artifact.archive_sha256
        );
    }
    Ok(())
}

/// On-device targets keep the provenance stage alive with a metadata-only lookup: the
/// registry's document for this exact release (publish times, version history,
/// maintainers, per-release scripts) — a few KB of JSON, never the artifact, with every
/// download URL stripped so no previous/established tarball is fetched either. Offline
/// or unknown to the registry, the scan proceeds purely on-device, as local targets
/// always have.
pub(crate) async fn enrich_local_registry_metadata(
    fetcher: &ArtifactFetcher,
    spec: &TargetSpec,
    artifact: &mut ExtractedArtifact,
    timings: &mut BTreeMap<String, u64>,
) {
    let meta_started = Instant::now();
    let meta_ecosystem = if spec.ecosystem == Ecosystem::LocalPath {
        infer_registry_ecosystem_from_artifact(artifact).unwrap_or(spec.ecosystem)
    } else {
        spec.ecosystem
    };
    if let Some(metadata) = fetcher
        .fetch_registry_metadata(
            meta_ecosystem,
            &artifact.resolved_name,
            &artifact.resolved_version,
        )
        .await
    {
        artifact.metadata.extend(metadata);
    }
    let registry_metadata_ms = meta_started.elapsed().as_millis() as u64;
    if registry_metadata_ms > 0 {
        timings.insert("registry_metadata_ms".to_string(), registry_metadata_ms);
    }
}

/// Stamp `file_kind` from the signature-classified artifact inventory so downstream
/// scoring, curated-channel de-escalation, and Jev overruling never have to guess
/// whether an extensionless path is a native binary or a script.
pub(crate) fn stamp_finding_file_kinds(findings: &mut [Finding], artifact: &ExtractedArtifact) {
    if !findings
        .iter()
        .any(|f| f.file_kind.is_none() && f.file_path.is_some())
    {
        return;
    }
    let kinds_by_path: HashMap<&str, antibluff_core::FileKind> = artifact
        .files
        .iter()
        .map(|f| (f.relative_path.as_str(), f.kind))
        .collect();
    for finding in findings {
        if finding.file_kind.is_some() {
            continue;
        }
        let Some(path) = finding.file_path.as_deref() else {
            continue;
        };
        if let Some(&kind) = kinds_by_path.get(path) {
            finding.file_kind = Some(kind);
        }
    }
}

pub(crate) fn stored_cve_targets(artifact: &ExtractedArtifact) -> Vec<CveQueryTarget> {
    antibluff_cve::collect_query_targets(artifact)
        .into_iter()
        .map(|target| CveQueryTarget {
            pkg_name: target.pkg_name,
            version: target.version,
            osv_ecosystem: target.osv_ecosystem,
            origin_file: target.origin_file,
            is_direct: target.is_direct,
            cross_ecosystem_probe: target.cross_ecosystem_probe,
        })
        .collect()
}

/// Infer the registry ecosystem (`Npm` or `PyPi`) from an unpacked local archive's manifests
/// so metadata-only provenance lookups run on `.tgz`, `.tar.gz`, and `.zip` local scans just
/// as they do on `.whl` and prefixed on-device paths.
fn infer_registry_ecosystem_from_artifact(artifact: &ExtractedArtifact) -> Option<Ecosystem> {
    if artifact.resolved_name.is_empty()
        || artifact.resolved_version.is_empty()
        || artifact.resolved_version == "unknown"
        || artifact.resolved_version == "local"
    {
        return None;
    }
    let is_vsix = artifact
        .files
        .iter()
        .any(|f| f.relative_path == "extension.vsixmanifest" || f.relative_path == ".vsixmanifest");
    if is_vsix {
        return None;
    }
    let has_pypi_meta = artifact.files.iter().any(|f| {
        let fname = f
            .relative_path
            .rsplit('/')
            .next()
            .unwrap_or(&f.relative_path);
        fname == "PKG-INFO"
            || (fname == "METADATA" && f.relative_path.contains(".dist-info/"))
            || fname == "pyproject.toml"
    });
    if has_pypi_meta {
        return Some(Ecosystem::PyPi);
    }
    let has_npm_pkg_json = artifact.files.iter().any(|f| {
        !f.relative_path.starts_with("node_modules/")
            && !f.relative_path.contains("/node_modules/")
            && (f.relative_path == "package.json" || f.relative_path.ends_with("/package.json"))
    });
    if has_npm_pkg_json {
        return Some(Ecosystem::Npm);
    }
    let has_setup_py = artifact
        .files
        .iter()
        .any(|f| f.relative_path == "setup.py" || f.relative_path.ends_with("/setup.py"));
    if has_setup_py {
        return Some(Ecosystem::PyPi);
    }
    None
}
