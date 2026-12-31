//! Static evidence-class mapping and hard-compromise invariant checks.

use super::EvidenceClass;
use crate::models::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

/// Whether a finding is a deterministic hard compromise indicator that justifies a malicious
/// verdict on its own (independent of any other evidence).
#[must_use]
pub fn is_hard_invariant(f: &Finding) -> bool {
    if f.confidence == Confidence::Low {
        return false;
    }
    let rid = f.rule_id.as_str();
    if rid.starts_with("OSV-MAL-") || f.category == ThreatCategory::MaliciousAdvisory {
        // A malicious advisory against a *declared or bundled dependency* is strong corroborating
        // evidence, but does not on its own prove the scanned package is malware — and that
        // dependency version may not even be installed. Treat it as a strong finding (which yields
        // SUSPICIOUS), not a conclusive hard invariant that forces MALICIOUS on the parent.
        if f.title.contains("(bundled/declared dependency)") {
            return false;
        }
        return true;
    }
    match rid {
        // A signature is conclusive where it was emitted at full grade. In a test, a CI script
        // or a vendored tree the static stage caps it at Medium: code the installer never runs
        // does not decide the verdict by itself.
        "YARA-REV-001" | "YARA-MINER-001" | "DEOBF-STEGO-001" => f.severity >= Severity::High,
        // Bidi controls isolated in a string literal / i18n helper are emitted at High (not hard)
        "DEOBF-TROJAN-001" => f.severity == Severity::Critical,
        // Zero-width spoofing is emitted at Critical; other identity mismatches are soft
        "MANIFEST-IDENTITY-MISMATCH-001" => f.severity == Severity::Critical,
        // Phantom dependencies (including "newly injected since previous release") are strong
        // evidence but never conclusive alone: legitimate packages routinely declare helpers,
        // sibling packages or misplaced devDependencies that shipped code never imports.
        // Decoded payloads are hard only when the decoder itself judged the payload a command/C2 (Critical)
        "DEOBF-B64-001" | "DEOBF-HEX-001" | "DEOBF-CHARCODE-001" | "DEOBF-ROT-AES-001" => {
            f.severity == Severity::Critical
        }
        _ => false,
    }
}

/// Paths whose extension names a compiled native artifact rather than source text.
/// Extensionless paths (`bin/ngrok`, `bin/my-cli`) return `false` — whether an extensionless
/// file is a native binary or a script is determined by its file signature (`FileKind`), not
/// guessed from the lack of an extension.
#[must_use]
pub fn is_probably_native_binary_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        // dotfiles like `.bashrc` are text
        return false;
    }
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "so"
            | "dylib"
            | "node"
            | "bin"
            | "o"
            | "a"
            | "pyd"
            | "wasm"
            | "elf"
            | "out"
            | "sys"
            | "ocx"
            | "com"
    )
}

/// Whether `f` targets a native binary, preferring the file-signature-derived `FileKind`
/// when present and falling back to explicit binary extensions when `file_kind` is absent.
#[must_use]
pub fn is_native_binary_finding(f: &Finding) -> bool {
    if let Some(kind) = f.file_kind {
        return kind.is_native_binary();
    }
    f.file_path
        .as_deref()
        .is_some_and(is_probably_native_binary_path)
}

/// Map a finding to its evidence class from its rule id / category.
#[must_use]
pub fn evidence_class(f: &Finding) -> EvidenceClass {
    if f.category == ThreatCategory::KnownCve || f.category == ThreatCategory::ZeroDayVulnerability
    {
        return EvidenceClass::Vulnerability;
    }
    if f.rule_id.starts_with("OSV-MAL-") || f.category == ThreatCategory::MaliciousAdvisory {
        return EvidenceClass::MaliciousAdvisory;
    }
    if is_hard_invariant(f) {
        return EvidenceClass::HardInvariant;
    }
    let rid = f.rule_id.as_str();
    if f.engine == DetectionEngine::LlmSemanticAuditor || rid.starts_with("LLM-AUDIT-") {
        return EvidenceClass::LlmVerified;
    }
    if rid.starts_with("BIN-") || rid.starts_with("GHIDRA-") {
        return EvidenceClass::BinaryCapability;
    }
    // A YARA string hit inside a native executable (`bin/ngrok`, `ccmake`, `*.exe`) describes
    // what the binary *can* do, exactly like an import-table capability; it must not count as a
    // second, independent class of evidence next to BIN-* findings from the same file.
    if f.engine == DetectionEngine::YaraSignature && is_native_binary_finding(f) {
        return EvidenceClass::BinaryCapability;
    }
    if rid.starts_with("MANIFEST-EXT-")
        || rid.starts_with("MANIFEST-FIGMA-")
        || rid.starts_with("MANIFEST-OBSIDIAN-")
    {
        return EvidenceClass::ExtensionPermission;
    }
    if rid.starts_with("PROVENANCE-") {
        return EvidenceClass::Provenance;
    }
    // Oh My Zsh plugin source rules: sourced into every interactive shell, so classify by the
    // behaviour they describe rather than as manifest anomalies.
    if rid.starts_with("OMZ-") {
        return match f.category {
            ThreatCategory::CredentialExfiltration => EvidenceClass::CredentialExfiltration,
            ThreatCategory::BackdoorObfuscation => EvidenceClass::Obfuscation,
            _ => EvidenceClass::CodeExecution,
        };
    }
    if rid.starts_with("COMFYUI-") {
        return match rid {
            "COMFYUI-SECRET-LEAK-001" | "COMFYUI-NODE-WEB-EXFIL-001" => {
                EvidenceClass::CredentialExfiltration
            }
            "COMFYUI-CUSTOM-NODE-RISK-001"
            | "COMFYUI-UNSAFE-DESER-001"
            | "COMFYUI-NODE-ENV-MUTATION-001" => EvidenceClass::ManifestAnomaly,
            _ => EvidenceClass::CodeExecution,
        };
    }
    match rid {
        "MANIFEST-CLAUDE-HOOK-001" => match f.category {
            ThreatCategory::DangerousPermission => EvidenceClass::ManifestAnomaly,
            _ => EvidenceClass::InstallHook,
        },
        "MANIFEST-NPM-HOOK-001"
        | "MANIFEST-PYPI-PTH-001"
        | "AST-INSTALL-EXEC-001"
        | "AST-TOPLEVEL-EXEC-001" => EvidenceClass::InstallHook,
        "AST-TAINT-EXFIL-001" | "AST-PARAM-EXFIL-001" | "YARA-CRED-001" | "YARA-EXFIL-001" => {
            EvidenceClass::CredentialExfiltration
        }
        "AST-TAINT-RCE-001"
        | "AST-DYNAMIC-IMPORT-001"
        | "AST-PROTOTYPE-POLLUTION-001"
        | "YARA-C2-001"
        | "YARA-PERSIST-001" => EvidenceClass::CodeExecution,
        _ if rid.starts_with("DEOBF-") => EvidenceClass::Obfuscation,
        _ if rid.starts_with("MANIFEST-") => EvidenceClass::ManifestAnomaly,
        _ if rid.starts_with("YARA-") => EvidenceClass::CodeExecution,
        _ if rid.starts_with("AST-") => match f.category {
            ThreatCategory::CredentialExfiltration => EvidenceClass::CredentialExfiltration,
            ThreatCategory::InstallHookExecution => EvidenceClass::InstallHook,
            ThreatCategory::BackdoorObfuscation => EvidenceClass::Obfuscation,
            _ => EvidenceClass::CodeExecution,
        },
        _ => EvidenceClass::Other,
    }
}
