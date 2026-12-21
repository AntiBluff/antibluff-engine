mod compressed;
mod findings;
mod imports;
mod obfuscation;
mod parser;
mod strings;

use antibluff_core::{BinaryAnalysisSummary, Finding, SuspiciousSlice};
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoblinTriageResult {
    pub summary: BinaryAnalysisSummary,
    pub findings: Vec<Finding>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
    pub should_escalate_to_ghidra: bool,
}

pub fn triage_binary(relative_path: &str, bytes: &[u8]) -> Result<GoblinTriageResult> {
    let parsed = parser::parse_binary(bytes)?;
    let classified = imports::classify_imports(&parsed.imports);

    let mut suspicious_strings = strings::extract_suspicious_binary_strings(bytes);
    let mut findings = Vec::new();
    let mut suspicious_slices = Vec::new();

    // Detect extension-masquerading native binaries (e.g., Windows PE DLL `num2words/_build.py` disguised with `.py` extension)
    findings::append_masquerade_finding(relative_path, &parsed, bytes.len(), &mut findings);

    // Flag ad-hoc signed Mach-O binaries and packaged JS/Python runtimes (pkg, Node SEA, Bun, PyInstaller)
    findings::append_macho_signature_finding(relative_path, &parsed, &mut findings);
    findings::append_packaged_runtime_finding(relative_path, bytes, &mut findings);

    // Inspect embedded compressed streams (Zlib / Gzip / Cython CYTHON_COMPRESS_STRINGS / Bzip2 / XZ / Zstd / ZIP overlays)
    // and byte-shifted / XOR-encoded URLs inside native binaries (.so, .pyd, .node, .dll, .dylib, ELF/PE/Mach-O).
    let mut compressed_out = compressed::inspect_embedded_compressed_and_shifted_streams(
        relative_path,
        &parsed.format,
        bytes,
    );
    for s in compressed_out.recovered_indicators {
        if !suspicious_strings.contains(&s) {
            suspicious_strings.push(s);
        }
    }
    findings.append(&mut compressed_out.findings);
    suspicious_slices.append(&mut compressed_out.slices);

    let is_shared_lib = findings::is_standard_shared_lib(relative_path);
    let has_high_risk_strings = suspicious_strings
        .iter()
        .any(|s| strings::is_high_risk_binary_string_for(s, is_shared_lib));

    findings::append_structural_and_string_findings(
        relative_path,
        &parsed,
        &classified,
        &suspicious_strings,
        is_shared_lib,
        has_high_risk_strings,
        &mut findings,
    );

    let should_escalate_to_ghidra = findings
        .iter()
        .any(|f| f.severity >= antibluff_core::Severity::Medium)
        || (classified.has_exec_import && classified.has_net_import)
        || parsed.has_rwx_segments
        || has_high_risk_strings;

    // Guarantee that any binary finding emits a forensic `SuspiciousSlice` so Stage 4 (`antibluff-llm`)
    // can evaluate the binary's imports, strings, and section entropy against the package's expected work.
    if !findings.is_empty() && suspicious_slices.is_empty() {
        suspicious_slices.push(build_fallback_forensic_slice(
            relative_path,
            &parsed,
            bytes.len(),
            &classified.suspicious_imports,
            &suspicious_strings,
            &findings,
        ));
    }

    Ok(GoblinTriageResult {
        summary: BinaryAnalysisSummary {
            relative_path: relative_path.to_string(),
            format: parsed.format,
            architectures: parsed.architectures,
            is_stripped: parsed.is_stripped,
            has_rwx_segments: parsed.has_rwx_segments,
            max_section_entropy: parsed.max_section_entropy,
            suspicious_imports: classified.suspicious_imports,
            suspicious_strings,
            ghidra_analyzed: false,
            ghidra_functions_total: 0,
            ghidra_sink_functions: Vec::new(),
        },
        findings,
        suspicious_slices,
        should_escalate_to_ghidra,
    })
}

fn build_fallback_forensic_slice(
    relative_path: &str,
    parsed: &parser::ParsedBinary,
    byte_len: usize,
    suspicious_imports: &[String],
    suspicious_strings: &[String],
    findings: &[Finding],
) -> SuspiciousSlice {
    let primary_titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    SuspiciousSlice {
        id: format!("bin-triage-{relative_path}"),
        file_path: relative_path.to_string(),
        language: "binary-forensics".to_string(),
        trigger_reason: primary_titles.join("; "),
        sources: suspicious_imports.to_vec(),
        sinks: suspicious_strings.iter().take(8).cloned().collect(),
        start_line: 1,
        end_line: 1,
        code: format!(
            "// Native Binary Forensics Summary for '{}':\n// Format: {} (arch={:?}, stripped={}, rwx={}, max_entropy={:.2}, size={} bytes)\n// Suspicious Imports ({}): {:?}\n// Suspicious Embedded Strings ({}): {:?}",
            relative_path,
            parsed.format,
            parsed.architectures,
            parsed.is_stripped,
            parsed.has_rwx_segments,
            parsed.max_section_entropy,
            byte_len,
            suspicious_imports.len(),
            suspicious_imports,
            suspicious_strings.len(),
            suspicious_strings.iter().take(15).collect::<Vec<_>>()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::findings::detect_packaged_runtime;

    #[test]
    fn detects_packaged_runtime_markers() {
        assert_eq!(
            detect_packaged_runtime(b"header PAYLOAD_POSITION /snapshot/app/index.js tail"),
            Some("Node.js pkg (V8 bytecode)")
        );
        assert_eq!(
            detect_packaged_runtime(b"__TEXT NODE_SEA_BLOB data"),
            Some("Node.js SEA")
        );
        assert_eq!(
            detect_packaged_runtime(b"binary ---- Bun! ---- payload"),
            Some("Bun standalone")
        );
        assert_eq!(detect_packaged_runtime(b"plain native binary"), None);
    }
}
