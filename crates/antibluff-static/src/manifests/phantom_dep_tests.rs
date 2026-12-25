use super::*;
use antibluff_core::{Ecosystem, ExtractedArtifact, FileKind, Severity, TargetSpec};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static ARTIFACT_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

mod delegation_and_csp;
mod dropper_and_hollow;
mod extraction_guard;
mod identity_and_hooks;
mod install_anomalies;
mod phantom_injection;

fn write_artifact(name: &str, version: &str, files: &[(&str, &str)]) -> ExtractedArtifact {
    let seq = ARTIFACT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "antibluff-phantom-{}-{}-{}",
        std::process::id(),
        seq,
        sha2_hex(&format!("{name}{version}{}", files.len()))
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut out_files = Vec::new();
    for (rel, body) in files {
        let abs = dir.join(rel);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        fs::write(&abs, body).unwrap();
        let kind = if rel.ends_with(".js") {
            FileKind::JavaScript
        } else {
            FileKind::Other
        };
        out_files.push(antibluff_core::ArtifactFile {
            relative_path: rel.to_string(),
            absolute_path: abs,
            size_bytes: body.len() as u64,
            sha256: "x".into(),
            kind,
        });
    }
    ExtractedArtifact {
        target: TargetSpec {
            raw_input: format!("npm:{name}@{version}"),
            ecosystem: Ecosystem::Npm,
            name: name.to_string(),
            version: Some(version.to_string()),
            source_url: None,
            local_path: None,
        },
        resolved_name: name.to_string(),
        resolved_version: version.to_string(),
        download_urls: vec![],
        archive_sha256: "x".into(),
        extract_dir: dir,
        files: out_files,
        dependencies: vec![],
        metadata: BTreeMap::new(),
    }
}

fn sha2_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s.as_bytes()))[..12].to_string()
}

fn pinfo(current: &str, prev: &str, prev_deps: &[&str]) -> String {
    let prev_obj: serde_json::Map<String, Value> = prev_deps
        .iter()
        .map(|d| (d.to_string(), Value::String("^1.0.0".into())))
        .collect();
    serde_json::json!({
        "versions": {
            prev: { "dependencies": prev_obj },
            current: { "dependencies": {} }
        }
    })
    .to_string()
}

fn install_findings(artifact: &ExtractedArtifact) -> Vec<(String, Severity, String)> {
    analyze_npm_install_anomalies(artifact)
        .findings
        .into_iter()
        .map(|f| (f.rule_id, f.severity, f.title))
        .collect()
}

fn newly_injected(out: &ManifestAnalysisOutput) -> Vec<String> {
    out.findings
        .iter()
        .filter(|f| f.title.starts_with("Newly Injected"))
        .map(|f| f.title.clone())
        .collect()
}

fn identity_mismatches(art: &ExtractedArtifact) -> Vec<String> {
    analyze_hollow_or_stealer_package(art)
        .findings
        .into_iter()
        .filter(|f| f.title.starts_with("Cloned Package Identity Mismatch"))
        .filter_map(|f| f.file_path)
        .collect()
}

fn cover_artifact(
    pkg: &str,
    dep: &str,
    code_bytes: usize,
    age_days: i64,
    hook: bool,
) -> ExtractedArtifact {
    let reference_now = chrono::DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
        .expect("fixed RFC 3339 reference timestamp")
        .with_timezone(&chrono::Utc);
    let version = format!(
        "1.0.4-{}",
        &sha2_hex(&format!("{dep}-{code_bytes}-{age_days}-{hook}"))[..8]
    );
    let manifest = if hook {
        format!(
            r#"{{"name":"{pkg}","version":"{version}","dependencies":{{"{dep}":"^1.0.0"}},"scripts":{{"postinstall":"echo ok"}}}}"#
        )
    } else {
        format!(r#"{{"name":"{pkg}","version":"{version}","dependencies":{{"{dep}":"^1.0.0"}}}}"#)
    };
    let padding = "// real-looking library body padding line to exceed the stub size gate.\n";
    let code = format!(
        "module.exports = function render(s) {{ return s.trim(); }};\n{}",
        padding.repeat(code_bytes / padding.len() + 1)
    );
    let mut art = write_artifact(
        pkg,
        &version,
        &[
            ("package/package.json", &manifest),
            ("package/lib/index.js", &code),
        ],
    );
    art.metadata.insert(
        "first_published_at".to_string(),
        Value::String((reference_now - chrono::Duration::days(age_days * 2)).to_rfc3339()),
    );
    art.metadata.insert(
        "published_at".to_string(),
        Value::String((reference_now - chrono::Duration::days(age_days)).to_rfc3339()),
    );
    art
}
