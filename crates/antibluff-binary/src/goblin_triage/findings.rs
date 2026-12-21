use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

use super::imports::ClassifiedImports;
use super::parser::ParsedBinary;

pub(super) fn is_standard_shared_lib(relative_path: &str) -> bool {
    let lower = relative_path.to_ascii_lowercase();
    lower.ends_with(".pyd")
        || lower.ends_with(".so")
        || lower.contains(".so.")
        || lower.ends_with(".dll")
        || lower.ends_with(".dylib")
        || lower.ends_with(".node")
}

pub(super) fn append_masquerade_finding(
    relative_path: &str,
    parsed: &ParsedBinary,
    byte_len: usize,
    findings: &mut Vec<Finding>,
) {
    if parsed.format == "UnknownBinary" {
        return;
    }
    let lower_rel = relative_path.to_ascii_lowercase();
    let masqueraded_ext = [
        ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".sh", ".json", ".txt", ".md", ".yml", ".yaml",
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".html",
    ]
    .iter()
    .find(|&&ext| lower_rel.ends_with(ext));

    if let Some(&ext) = masqueraded_ext {
        findings.push(Finding {
            rule_id: "BIN-MASQUERADE-EXT-001".to_string(),
            title: format!(
                "Native {} Binary Disguised with '{}' Source/Text Extension",
                parsed.format, ext
            ),
            description: format!(
                "File '{}' is a compiled native {} binary ({} bytes) masquerading under a `{}` file extension to evade static code inspection.",
                relative_path, parsed.format, byte_len, ext
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::GoblinBinary,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(format!(
                "{} ({}, {} bytes, arch={:?})",
                relative_path, parsed.format, byte_len, parsed.architectures
            )),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Quarantine packages that disguise compiled native executables or DLLs under script or asset file extensions."
                    .to_string(),
            ),
        });
    }
}

pub(super) fn append_structural_and_string_findings(
    relative_path: &str,
    parsed: &ParsedBinary,
    imports: &ClassifiedImports,
    suspicious_strings: &[String],
    is_shared_lib: bool,
    has_high_risk_strings: bool,
    findings: &mut Vec<Finding>,
) {
    if parsed.has_rwx_segments {
        findings.push(Finding {
            rule_id: "BIN-RWX-001".to_string(),
            title: "Writable and Executable (RWX) Memory Segment in Native Binary".to_string(),
            description: format!(
                "Binary '{}' ({}) contains a segment with simultaneous Read, Write, and Execute permissions, commonly associated with shellcode stubs or self-modifying packers.",
                relative_path, parsed.format
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::GoblinBinary,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(format!("Format: {}, RWX segment detected", parsed.format)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Decompile the binary with Ghidra and inspect the RWX section contents."
                    .to_string(),
            ),
        });
    }

    if parsed.max_section_entropy > 7.35 {
        let in_standard_section = is_standard_section_name(&parsed.max_entropy_section_name);
        let (severity, confidence) = if !in_standard_section {
            (Severity::High, Confidence::High)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        if !in_standard_section || has_high_risk_strings {
            findings.push(Finding {
                rule_id: "BIN-PACKED-001".to_string(),
                title: "High-Entropy Encrypted or Packed Native Binary Section".to_string(),
                description: format!(
                    "Binary '{}' contains a section ('{}') with Shannon entropy {:.2} bits/byte (> 7.35), indicating compressed or encrypted payload data.",
                    relative_path, parsed.max_entropy_section_name, parsed.max_section_entropy
                ),
                severity,
                confidence,
                category: ThreatCategory::BackdoorObfuscation,
                engine: DetectionEngine::GoblinBinary,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: None,
                end_line: None,
                evidence_snippet: Some(format!(
                    "Max section entropy: {:.2} in '{}'",
                    parsed.max_section_entropy, parsed.max_entropy_section_name
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: None,
            });
        }
    }

    if imports.has_exec_import
        && imports.has_net_import
        && (!is_shared_lib || has_high_risk_strings)
    {
        let (severity, confidence) = if has_high_risk_strings {
            (Severity::High, Confidence::Medium)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        findings.push(Finding {
            rule_id: "BIN-CAP-EXEC-NET-001".to_string(),
            title: "Native Binary Combines Network Socket/HTTP and Command Execution Imports"
                .to_string(),
            description: format!(
                "Binary '{}' imports both network communication primitives and process execution APIs ({}), enabling potential C2/reverse-shell behavior.",
                relative_path,
                imports.suspicious_imports.join(", ")
            ),
            severity,
            confidence,
            category: ThreatCategory::SuspiciousBinaryCapability,
            engine: DetectionEngine::GoblinBinary,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(format!(
                "Suspicious imports: {}",
                imports.suspicious_imports.join(", ")
            )),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string()],
            remediation: Some(
                "Review the Ghidra decompiled sink call-chains to verify whether remote input reaches process execution."
                    .to_string(),
            ),
        });
    }

    if !suspicious_strings.is_empty() && has_high_risk_strings {
        findings.push(Finding {
            rule_id: "BIN-STR-001".to_string(),
            title: "Suspicious Embedded Strings in Native Binary".to_string(),
            description: format!(
                "Extracted {} suspicious embedded string(s) (URLs, shell paths, or credential paths) from binary '{}'.",
                suspicious_strings.len(),
                relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::SuspiciousBinaryCapability,
            engine: DetectionEngine::GoblinBinary,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: Some(
                suspicious_strings
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
            cve_ids: vec![],
            cwe_ids: vec![],
            remediation: None,
        });
    }
}

pub(super) fn append_macho_signature_finding(
    relative_path: &str,
    parsed: &ParsedBinary,
    findings: &mut Vec<Finding>,
) {
    if !parsed.is_adhoc_signed {
        return;
    }
    findings.push(Finding {
        rule_id: "BIN-CODESIGN-ADHOC-001".to_string(),
        title: "Ad-hoc Signed Mach-O Binary (No Developer ID / Team Identifier)".to_string(),
        description: format!(
            "Mach-O binary '{}' carries only an ad-hoc code signature (`CS_ADHOC`) with no Apple Developer ID or Team Identifier, so Gatekeeper cannot verify publisher provenance or notarization.",
            relative_path
        ),
        severity: Severity::Low,
        confidence: Confidence::High,
        category: ThreatCategory::SuspiciousBinaryCapability,
        engine: DetectionEngine::GoblinBinary,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: Some(format!("{} (Mach-O, CS_ADHOC=true)", relative_path)),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-347".to_string()],
        remediation: Some(
            "Verify the binary's SHA-256 against an official release or obtain a Developer ID signed & notarized build."
                .to_string(),
        ),
    });
}

pub(super) fn append_packaged_runtime_finding(
    relative_path: &str,
    bytes: &[u8],
    findings: &mut Vec<Finding>,
) {
    let runtime = detect_packaged_runtime(bytes);
    let Some(runtime_name) = runtime else {
        return;
    };
    findings.push(Finding {
        rule_id: "BIN-PACKAGED-RUNTIME-001".to_string(),
        title: format!("Packaged {} Application Runtime Detected", runtime_name),
        description: format!(
            "Native binary '{}' embeds a {} runtime payload. Application logic resides in the embedded bytecode/bundle rather than native machine code, so standard Mach-O/ELF import triage and Ghidra decompilation primarily inspect the runtime itself.",
            relative_path, runtime_name
        ),
        severity: Severity::Low,
        confidence: Confidence::High,
        category: ThreatCategory::SuspiciousBinaryCapability,
        engine: DetectionEngine::GoblinBinary,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: Some(format!("runtime={}", runtime_name)),
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: Some(
            "Inspect the embedded application bytecode, constant pool, or snapshot payload directly rather than relying solely on native binary triage."
                .to_string(),
        ),
    });
}

pub(super) fn detect_packaged_runtime(bytes: &[u8]) -> Option<&'static str> {
    if contains_bytes(bytes, b"NODE_SEA_BLOB") {
        Some("Node.js SEA")
    } else if contains_bytes(bytes, b"PAYLOAD_POSITION") && contains_bytes(bytes, b"/snapshot/") {
        Some("Node.js pkg (V8 bytecode)")
    } else if contains_bytes(bytes, b"/__bun") || contains_bytes(bytes, b"---- Bun! ----") {
        Some("Bun standalone")
    } else if contains_bytes(bytes, b"MEI\x0c\x0b\x0a\x0b\x0e")
        && contains_bytes(bytes, b"PyInstaller")
    {
        Some("PyInstaller")
    } else {
        None
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn is_standard_section_name(section_name: &str) -> bool {
    let n = section_name.trim_start_matches('\0');
    let n = n.split(':').next_back().unwrap_or(n);
    let lower = n.to_ascii_lowercase();
    let known_packer_marker = [
        "vmp",
        "mpress",
        "upx",
        "aspack",
        "themida",
        "petite",
        "pecompact",
        "nspack",
        "armadillo",
    ]
    .iter()
    .any(|m| lower.contains(m));
    let numeric_section = n.starts_with('/') && n[1..].chars().all(|c| c.is_ascii_digit());
    (n.is_empty()
        || ((n.starts_with('.') || n.starts_with("__") || n.starts_with('_'))
            && !known_packer_marker))
        && !numeric_section
}
