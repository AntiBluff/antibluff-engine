//! Reviewed distribution channels.
//!
//! A homebrew-core formula is reviewed by Homebrew's maintainers and its bottle is built by
//! Homebrew's CI. When the fetcher itself took the formula from Homebrew's repository and the
//! bottle from Homebrew's registry, and the bottle matched the checksum in Homebrew's API, the
//! heuristic findings on it describe what a system tool is able to do (run commands, open
//! sockets, pack data), not a compromise. They are kept in the report at LOW confidence.
//!
//! Still at full strength: advisories, hard compromise indicators in text files, and whatever
//! the audit stage finds, which reads the formula and the bottle's scripts as for any package.

use antibluff_core::{
    is_hard_invariant, is_native_binary_finding, Confidence, DetectionEngine, Ecosystem,
    ExtractedArtifact, Finding, TargetSpec, HOMEBREW_CORE_VERIFIED_KEY,
};

const MARKER: &str = "[homebrew-core: de-escalated";

/// Whether the fetcher vouches that this artifact is an official homebrew-core formula. The
/// flag is set only by the Homebrew fetcher; an artifact scanned from a local path never
/// qualifies, whatever its files claim.
pub(crate) fn is_verified_homebrew_core(spec: &TargetSpec, artifact: &ExtractedArtifact) -> bool {
    spec.local_path.is_none()
        && spec.ecosystem == Ecosystem::Homebrew
        && artifact.target.ecosystem == Ecosystem::Homebrew
        && artifact.target.local_path.is_none()
        && artifact
            .metadata
            .get(HOMEBREW_CORE_VERIFIED_KEY)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
}

fn is_heuristic(finding: &Finding) -> bool {
    matches!(
        finding.engine,
        DetectionEngine::YaraSignature
            | DetectionEngine::Deobfuscator
            | DetectionEngine::AstTaint
            | DetectionEngine::ManifestAudit
            | DetectionEngine::GoblinBinary
            | DetectionEngine::GhidraDecompiler
    )
}

/// Lower heuristic findings to LOW confidence. Returns how many were lowered.
pub(crate) fn deescalate_homebrew_core(findings: &mut [Finding]) -> usize {
    deescalate(
        findings,
        MARKER,
        "official homebrew-core formula, bottle checksum verified",
    )
}

fn deescalate(findings: &mut [Finding], marker: &str, reason: &str) -> usize {
    let mut lowered = 0;
    for finding in findings.iter_mut() {
        if !is_heuristic(finding) || finding.confidence == Confidence::Low {
            continue;
        }
        let in_native_binary = is_native_binary_finding(finding);
        if is_hard_invariant(finding) && !in_native_binary {
            continue;
        }
        finding.confidence = Confidence::Low;
        if !finding.description.contains(marker) {
            finding.description = format!(
                "{} {} to Low: {}]",
                finding.description.trim_end(),
                marker,
                reason
            );
        }
        lowered += 1;
    }
    lowered
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_core::{Severity, ThreatCategory};
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn finding(rule: &str, engine: DetectionEngine, severity: Severity, file: &str) -> Finding {
        Finding {
            rule_id: rule.into(),
            title: "t".into(),
            description: "d".into(),
            severity,
            confidence: Confidence::High,
            category: ThreatCategory::RemoteControlC2,
            engine,
            file_path: Some(file.into()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: None,
            cve_ids: vec![],
            cwe_ids: vec![],
            remediation: None,
        }
    }

    fn brew(local: bool, verified: Option<bool>) -> (TargetSpec, ExtractedArtifact) {
        let spec = TargetSpec {
            raw_input: "brew:wget".into(),
            ecosystem: Ecosystem::Homebrew,
            name: "wget".into(),
            version: None,
            source_url: None,
            local_path: local.then(|| PathBuf::from("/tmp/wget")),
        };
        let mut metadata = BTreeMap::new();
        if let Some(flag) = verified {
            metadata.insert(HOMEBREW_CORE_VERIFIED_KEY.to_string(), Value::Bool(flag));
        }
        let artifact = ExtractedArtifact {
            target: spec.clone(),
            resolved_name: "wget".into(),
            resolved_version: "1".into(),
            download_urls: vec![],
            archive_sha256: String::new(),
            extract_dir: PathBuf::from("/tmp/wget"),
            files: vec![],
            dependencies: vec![],
            metadata,
        };
        (spec, artifact)
    }

    #[test]
    fn only_a_fetcher_verified_registry_formula_qualifies() {
        let (spec, artifact) = brew(false, Some(true));
        assert!(is_verified_homebrew_core(&spec, &artifact));
        let (spec, artifact) = brew(false, Some(false));
        assert!(!is_verified_homebrew_core(&spec, &artifact));
        let (spec, artifact) = brew(false, None);
        assert!(!is_verified_homebrew_core(&spec, &artifact));
        // A local folder that carries the flag is still a local folder.
        let (spec, artifact) = brew(true, Some(true));
        assert!(!is_verified_homebrew_core(&spec, &artifact));
    }

    #[test]
    fn heuristics_are_lowered_and_advisories_and_hard_indicators_are_not() {
        let mut findings = vec![
            finding(
                "BIN-STR-001",
                DetectionEngine::GoblinBinary,
                Severity::High,
                "bottle/wget/1/bin/wget",
            ),
            finding(
                "AST-INSTALL-EXEC-001",
                DetectionEngine::AstTaint,
                Severity::High,
                "formula/wget.rb",
            ),
            finding(
                "OSV-OSV-2022-1",
                DetectionEngine::OsvCve,
                Severity::High,
                "formula/wget.rb",
            ),
            finding(
                "YARA-REV-001",
                DetectionEngine::YaraSignature,
                Severity::Critical,
                "bottle/wget/1/share/x.sh",
            ),
            {
                let mut f = finding(
                    "YARA-REV-001",
                    DetectionEngine::YaraSignature,
                    Severity::Critical,
                    "bottle/wget/1/bin/wget",
                );
                f.file_kind = Some(antibluff_core::FileKind::NativeElf);
                f
            },
            finding(
                "JEV-AUDIT-REVERSE_SHELL",
                DetectionEngine::LlmSemanticAuditor,
                Severity::High,
                "formula/wget.rb",
            ),
        ];
        assert_eq!(deescalate_homebrew_core(&mut findings), 3);
        let confidence: Vec<Confidence> = findings.iter().map(|f| f.confidence).collect();
        assert_eq!(
            confidence,
            vec![
                Confidence::Low,
                Confidence::Low,
                Confidence::High,
                Confidence::High,
                Confidence::Low,
                Confidence::High,
            ]
        );
        assert!(findings[0].description.contains(MARKER));
        // Lowering twice changes nothing.
        assert_eq!(deescalate_homebrew_core(&mut findings), 0);
    }
}
