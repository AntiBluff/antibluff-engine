//! Zero-day entrypoint fallback slicing so Stage 4 LLM auditing is never starved by novel APIs.

use crate::slicing::{
    extract_head_hotspot_tail_sample, has_acting_capability_marker, score_code_capability_density,
};
use crate::{deobfuscate, StaticScanOutput};
use antibluff_core::{ArtifactFile, ExtractedArtifact, FileKind, Severity, SuspiciousSlice};
use std::collections::BTreeSet;
use std::fs;

/// Zero-Day Entrypoint Fallback Slicing:
/// If a compact package (<= 15 non-metadata files) produced 0 code-level suspicious slices in Stage 2
/// OR only emitted top-level execution findings without Critical severity, automatically slice its primary
/// code entrypoint(s) + manifest/dependency context (`package.json` or Python `METADATA`/`PKG-INFO`/`requires.txt`)
/// so Stage 4 (the LLM Semantic Zero-Day Auditor) is never starved by novel APIs, companion scripts, or cross-file trojans.
pub(crate) fn append_entrypoint_fallback_slices(
    artifact: &ExtractedArtifact,
    combined: &mut StaticScanOutput,
) {
    let has_code_slice = combined
        .suspicious_slices
        .iter()
        .any(|s| s.language != "json" || s.code.contains("// Referenced lifecycle hook script"));
    let has_critical_finding = combined
        .findings
        .iter()
        .any(|f| f.severity == Severity::Critical);
    let non_meta_count = artifact
        .files
        .iter()
        .filter(|f| {
            !f.relative_path.contains("package_info-")
                && !f.relative_path.contains("/sources/")
                && !f.relative_path.ends_with(".map")
                && !f.relative_path.ends_with(".d.ts")
        })
        .count();

    let allow_entrypoint_fallback = if combined.trusted_provider.is_some()
        && combined.findings.is_empty()
        && combined.suspicious_slices.is_empty()
    {
        false
    } else {
        !combined.findings.is_empty()
            || !combined.suspicious_slices.is_empty()
            || non_meta_count <= 15
    };

    if !allow_entrypoint_fallback || (has_code_slice && has_critical_finding) {
        return;
    }

    let existing_sliced: BTreeSet<String> = combined
        .suspicious_slices
        .iter()
        .filter(|s| s.code.contains("// Manifest (") && s.code.len() >= 600)
        .map(|s| s.file_path.clone())
        .collect();

    let manifest_file_and_text = artifact
        .files
        .iter()
        .find(|f| {
            (f.relative_path.ends_with("package.json")
                || f.relative_path.ends_with("METADATA")
                || f.relative_path.ends_with("PKG-INFO")
                || f.relative_path.ends_with("requires.txt"))
                && !f.relative_path.contains("/node_modules/")
                && !f.relative_path.contains("/sources/")
        })
        .and_then(|f| {
            fs::read_to_string(&f.absolute_path)
                .ok()
                .map(|s| (f.relative_path.clone(), s))
        });

    let declared_entry_suffixes = manifest_file_and_text
        .as_ref()
        .map(|(mpath, mraw)| extract_declared_entry_suffixes(mpath, mraw))
        .unwrap_or_default();

    let manifest_context =
        manifest_file_and_text.map(|(path, s)| (path, s.chars().take(1500).collect::<String>()));

    let mut fallback_slices: Vec<(usize, SuspiciousSlice)> = Vec::new();
    let no_existing_slices = combined.suspicious_slices.is_empty();

    for f in &artifact.files {
        let lower = f.relative_path.to_ascii_lowercase();
        if lower.contains("/sources/")
            || lower.contains("package_info-")
            || lower.contains("/node_modules/")
            || lower.ends_with(".d.ts")
            || lower.ends_with(".map")
            || existing_sliced.contains(&f.relative_path)
        {
            continue;
        }
        let is_declared_main_or_bin = declared_entry_suffixes
            .iter()
            .any(|suf| lower.ends_with(suf));
        if !is_entrypoint_candidate(
            f,
            &lower,
            non_meta_count,
            is_declared_main_or_bin,
            no_existing_slices,
        ) {
            continue;
        }
        let Ok(raw_bytes) = fs::read(&f.absolute_path) else {
            continue;
        };
        let Some(norm) = deobfuscate::normalize_source_bytes(&f.relative_path, &raw_bytes) else {
            continue;
        };
        let code = norm.text;
        if code.trim().is_empty() {
            continue;
        }
        let cap_score = score_code_capability_density(&code, is_declared_main_or_bin);
        if non_meta_count > 15 && cap_score < 2 {
            continue;
        }
        // An entrypoint that cannot act — no call-shaped network or execution primitive, no
        // credential path — cannot carry out an attack no matter what its data tables name.
        if !has_acting_capability_marker(&code.to_ascii_lowercase()) {
            continue;
        }
        let mut sample = extract_head_hotspot_tail_sample(&code, 5000);
        if let Some((ref mpath, ref mtext)) = manifest_context {
            sample = format!(
                "// Manifest ({}):\n{}\n\n// {}:\n{}",
                mpath, mtext, f.relative_path, sample
            );
        }
        fallback_slices.push((
            cap_score,
            SuspiciousSlice {
                id: format!("entrypoint-fallback-{}", f.relative_path),
                file_path: f.relative_path.clone(),
                language: format!("{:?}", f.kind),
                trigger_reason: "Primary package entrypoint fallback audit for zero-day behavior"
                    .to_string(),
                sources: vec!["package_entrypoint".to_string()],
                sinks: vec!["entrypoint_audit".to_string()],
                start_line: 1,
                end_line: code.lines().count().max(1),
                code: sample,
            },
        ));
    }

    // Rank fallback slices by capability hotspot density descending so the most capability-rich
    // file is always audited first by Stage 4 LLM (preventing tiny boilerplate files from crowding it out).
    fallback_slices.sort_by_key(|a| std::cmp::Reverse(a.0));
    let max_fallback = if non_meta_count > 15 { 3 } else { 6 };
    for (_score, sl) in fallback_slices.into_iter().take(max_fallback) {
        combined.suspicious_slices.push(sl);
    }
}

fn extract_declared_entry_suffixes(mpath: &str, mraw: &str) -> Vec<String> {
    let mut suffixes = Vec::new();
    if !mpath.ends_with("package.json") {
        return suffixes;
    }
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(mraw.trim_start_matches('\u{feff}'))
    else {
        return suffixes;
    };
    let mut push_clean = |raw: &str| {
        let clean = raw.trim().trim_start_matches("./").trim_start_matches('/');
        if !clean.is_empty() {
            suffixes.push(clean.to_ascii_lowercase());
        }
    };
    if let Some(m) = doc.get("main").and_then(|v| v.as_str()) {
        push_clean(m);
    }
    match doc.get("bin") {
        Some(serde_json::Value::String(bs)) => push_clean(bs),
        Some(serde_json::Value::Object(bobj)) => {
            for v in bobj.values() {
                if let Some(bs) = v.as_str() {
                    push_clean(bs);
                }
            }
        }
        _ => {}
    }
    suffixes
}

fn is_entrypoint_candidate(
    file: &ArtifactFile,
    lower: &str,
    non_meta_count: usize,
    is_declared_main_or_bin: bool,
    no_existing_slices: bool,
) -> bool {
    let is_code_kind = matches!(
        file.kind,
        FileKind::JavaScript
            | FileKind::TypeScript
            | FileKind::Python
            | FileKind::Lua
            | FileKind::Shell
    );
    if non_meta_count <= 15 {
        is_declared_main_or_bin
            || lower.ends_with("setup.py")
            || lower.ends_with("__init__.py")
            || lower.ends_with("__main__.py")
            || lower.ends_with("main.py")
            || lower.ends_with("index.js")
            || lower.ends_with("index.cjs")
            || lower.ends_with("index.mjs")
            || lower.ends_with("server.mjs")
            || lower.ends_with("index.ts")
            || lower.ends_with("postinstall.js")
            || lower.ends_with("postinstall.mjs")
            || lower.ends_with("preinstall.js")
            || lower.ends_with("install.js")
            || lower.ends_with("install.bat")
            || lower.ends_with("install.ps1")
            || lower.ends_with("index.html")
            || (is_code_kind && file.size_bytes <= 16_384)
    } else {
        // For larger packages (> 15 files) with 0 code slices, inspect declared main/bin entrypoints
        // or compact code files (<= 64 KB) that combine multiple distinct runtime capabilities
        no_existing_slices
            && is_code_kind
            && file.size_bytes <= 65_536
            && (is_declared_main_or_bin
                || (!lower.contains("/test/")
                    && !antibluff_core::classify_file_role(&file.relative_path, file.kind, true)
                        .is_non_delivery()))
    }
}
