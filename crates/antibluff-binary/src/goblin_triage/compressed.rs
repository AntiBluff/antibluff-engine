use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use std::collections::BTreeSet;

use super::obfuscation::{extract_decompressed_blobs, recover_shifted_or_xored_urls};
use super::strings::extract_suspicious_binary_strings;

#[derive(Default)]
pub(super) struct CompressedBinaryScanOutput {
    pub findings: Vec<Finding>,
    pub slices: Vec<SuspiciousSlice>,
    pub recovered_indicators: Vec<String>,
}

/// Scan native binaries (especially Cython `.cpython-*.so` / `.pyd` and Node `.node` extensions) for:
/// 1. Embedded compressed streams (`zlib`, `gzip`, `bzip2`, `xz`, `zstd`, or embedded `PK\x03\x04` ZIPs)
/// 2. Cython `CYTHON_COMPRESS_STRINGS` compressed module string tables
/// 3. Byte-shifted (`b - shift`) or single-byte XOR'd (`b ^ key`) HTTP/HTTPS URLs and shell commands
/// 4. Decompressed Python/JS execution + network symbol combinations (`subprocess`, `Popen`, `start_new_session`, `curl`, `chmod`)
///
/// Emits both deterministic findings and a rich `SuspiciousSlice` so Stage 4 (`antibluff-llm`) can evaluate
/// whether the embedded compression/obfuscation is justified by the project's expected work.
pub(super) fn inspect_embedded_compressed_and_shifted_streams(
    relative_path: &str,
    format: &str,
    bytes: &[u8],
) -> CompressedBinaryScanOutput {
    let mut out = CompressedBinaryScanOutput::default();
    if bytes.is_empty() || bytes.len() > 8 * 1024 * 1024 {
        return out;
    }

    let raw_ascii_lossy = String::from_utf8_lossy(bytes);
    let has_cython_compressed_strings = raw_ascii_lossy
        .contains("String compression was configured")
        || raw_ascii_lossy.contains("cannot initialise module strings");

    let decompressed_blobs = extract_decompressed_blobs(bytes);

    let mut observations = Vec::new();
    let mut matched_caps = BTreeSet::new();

    if has_cython_compressed_strings {
        observations.push(
            "Binary compiled with Cython string-table compression (CYTHON_COMPRESS_STRINGS) to hide Python identifiers and literals from static `strings` inspection"
                .to_string(),
        );
    }

    const CAP_MARKERS: &[&str] = &[
        "#!/bin/sh",
        "#!/bin/bash",
        "curl ",
        "wget ",
        "chmod +x",
        "rm -f",
        "subprocess",
        "Popen",
        "start_new_session",
        "tempfile",
        "gettempdir",
        "urllib",
        "requests",
        "socket",
        "eval(",
        "exec(",
        "powershell",
        "cmd.exe",
    ];

    for (tag, blob) in &decompressed_blobs {
        let lossy = String::from_utf8_lossy(blob);
        for &cap in CAP_MARKERS {
            if lossy.contains(cap) {
                matched_caps.insert(cap.to_string());
            }
        }

        for s in extract_suspicious_binary_strings(blob) {
            let labeled = format!("[{tag}] {s}");
            if !out.recovered_indicators.contains(&labeled) {
                out.recovered_indicators.push(labeled);
            }
        }

        // Check for ASCII byte-shifted URLs inside the decompressed stream (e.g. `kwwsv=22...` -> `https://...` with shift=3)
        for shifted_url in recover_shifted_or_xored_urls(blob) {
            let labeled = format!("[{tag}+shifted] {shifted_url}");
            if !out.recovered_indicators.contains(&labeled) {
                out.recovered_indicators.push(labeled);
            }
            matched_caps.insert(format!("shifted_url({shifted_url})"));
        }

        if !matched_caps.is_empty() || has_cython_compressed_strings {
            let printable_preview: String = blob
                .iter()
                .map(|&b| {
                    if (0x20..=0x7e).contains(&b) || b == b'\n' {
                        b as char
                    } else {
                        ' '
                    }
                })
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            observations.push(format!(
                "Decompressed {} ({} bytes): {}",
                tag,
                blob.len(),
                printable_preview.chars().take(600).collect::<String>()
            ));
        }
    }

    // Also scan raw binary bytes for ASCII-shifted URLs even if not inside zlib/gzip
    for shifted_url in recover_shifted_or_xored_urls(bytes) {
        let labeled = format!("[raw+shifted] {shifted_url}");
        if !out.recovered_indicators.contains(&labeled) {
            out.recovered_indicators.push(labeled);
        }
        matched_caps.insert(format!("shifted_url({shifted_url})"));
    }

    if is_actionable_compressed_payload(&matched_caps, has_cython_compressed_strings) {
        let caps_list: Vec<String> = matched_caps.into_iter().collect();
        let severity = if caps_list.iter().any(|c| {
            c.contains("shifted_url")
                || c.contains("curl ")
                || c.contains("#!/bin/sh")
                || c.contains("Popen")
                || c.contains("subprocess")
        }) {
            Severity::Critical
        } else {
            Severity::High
        };

        out.findings.push(Finding {
            rule_id: "BIN-COMPRESSED-PAYLOAD-001".to_string(),
            title: "Embedded Compressed String Table or Shifted Payload in Native Binary"
                .to_string(),
            description: format!(
                "Native binary '{}' ({}) embeds compressed data streams or byte-shifted strings containing hidden execution/network capabilities: [{}].",
                relative_path,
                format,
                caps_list.join(", ")
            ),
            severity,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::GoblinBinary,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(
                observations
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" | ")
                    .chars()
                    .take(280)
                    .collect(),
            ),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Inspect the decompressed string table and verify why a compiled binary is hiding shell commands, subprocess invocations, or shifted URLs."
                    .to_string(),
            ),
        });

        out.slices.push(SuspiciousSlice {
            id: format!("bin-compressed-anomaly-{relative_path}"),
            file_path: relative_path.to_string(),
            language: format!("native-binary ({format})"),
            trigger_reason:
                "Weird/unnecessary embedded compression stream or byte-shifted URL in native binary"
                    .to_string(),
            sources: vec!["embedded_compressed_stream".to_string()],
            sinks: caps_list,
            start_line: 1,
            end_line: 1,
            code: format!(
                "// Native Binary Forensic Observation for {} ({}):\n{}\n\n// Recovered Indicators:\n{}",
                relative_path,
                format,
                observations.join("\n\n"),
                out.recovered_indicators.join("\n")
            ),
        });
    }

    out
}

fn is_actionable_compressed_payload(
    matched_caps: &BTreeSet<String>,
    has_cython_compressed_strings: bool,
) -> bool {
    matched_caps.iter().any(|c| {
        c.starts_with("shifted_url(")
            || matches!(
                c.as_str(),
                "#!/bin/sh" | "#!/bin/bash" | "curl " | "wget " | "chmod +x"
            )
    }) || (has_cython_compressed_strings
        // Cython puts every imported name in its string table. `urllib` / `requests` /
        // `socket` alone are what a network library looks like; only flag a shell, a
        // download, or a subprocess that stages a tempfile.
        && matched_caps.iter().any(|c| {
            matches!(
                c.as_str(),
                "curl " | "wget " | "chmod +x" | "#!/bin/sh" | "#!/bin/bash"
            ) || ((c == "subprocess" || c == "Popen") && matched_caps.contains("tempfile"))
        }))
}
