use crate::postprocess::downgrade_declared_dep_mal_for_non_installing_ecosystems;
use crate::{advisory_covers_every_version, targets_confirmed};
use antibluff_core::{Confidence, DetectionEngine, Ecosystem, Finding, Severity, ThreatCategory};
use serde_json::json;

mod range_dependency_tests {
    use super::*;

    #[test]
    fn only_an_open_range_from_zero_covers_every_version() {
        let whole = json!({ "affected": [{
            "package": { "name": "bip40", "ecosystem": "npm" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }] }],
            "versions": ["1.0.0"]
        }]});
        assert!(advisory_covers_every_version(&whole, "bip40", "npm"));
        assert!(!advisory_covers_every_version(&whole, "bip39", "npm"));
        assert!(!advisory_covers_every_version(&whole, "bip40", "PyPI"));

        // Single compromised releases of a real package: versions, no range.
        let releases = json!({ "affected": [{
            "package": { "name": "chalk", "ecosystem": "npm" },
            "ranges": [],
            "versions": ["5.6.1"]
        }]});
        assert!(!advisory_covers_every_version(&releases, "chalk", "npm"));

        // A range that ends is about some versions.
        let fixed = json!({ "affected": [{
            "package": { "name": "left", "ecosystem": "npm" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }]
        }]});
        assert!(!advisory_covers_every_version(&fixed, "left", "npm"));
        let later = json!({ "affected": [{
            "package": { "name": "left", "ecosystem": "npm" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "3.1.0" }] }]
        }]});
        assert!(!advisory_covers_every_version(&later, "left", "npm"));
    }

    #[test]
    fn a_failed_query_is_not_cached_and_an_empty_success_is() {
        let names = ["left-pad", "ms"];
        // The first query returned no advisories. The second failed.
        let stamp = targets_confirmed(&names, &[true, false]);
        assert_eq!(stamp, vec![&"left-pad"]);
        assert!(targets_confirmed(&names, &[false, false]).is_empty());
    }
}

mod declared_dep_tests {
    use super::*;

    fn mal_finding(ecosystem: Ecosystem) -> Vec<Finding> {
        let mut findings = vec![Finding {
            rule_id: "OSV-MAL-2025-21003".to_string(),
            title: "MAL-2025-21003 in fs@0.0.1-security (bundled/declared dependency)".to_string(),
            description: "Malicious code in fs (npm)".to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::MaliciousAdvisory,
            engine: DetectionEngine::OsvCve,
            file_path: Some("manifest/dependencies".to_string()),
            file_kind: None,
            start_line: None,
            end_line: None,
            evidence_snippet: None,
            cve_ids: vec![],
            cwe_ids: vec![],
            remediation: None,
        }];
        downgrade_declared_dep_mal_for_non_installing_ecosystems(&mut findings, ecosystem);
        findings
    }

    #[test]
    fn vsix_declared_mal_dep_is_context_not_a_block() {
        let f = &mal_finding(Ecosystem::VscodeExtension)[0];
        assert_eq!(
            f.severity,
            Severity::Medium,
            "vsix never installs declared deps"
        );
        assert_eq!(f.confidence, Confidence::Medium);
        assert!(f
            .description
            .contains("does not resolve declared dependencies"));
    }

    #[test]
    fn npm_declared_mal_dep_keeps_full_strength() {
        let f = &mal_finding(Ecosystem::Npm)[0];
        assert_eq!(
            f.severity,
            Severity::Critical,
            "`npm install` executes declared deps"
        );
        assert_eq!(f.confidence, Confidence::High);
    }

    #[test]
    fn bundled_mal_dep_is_untouched_even_for_vsix() {
        // A fingerprinted/bundled library (actually shipped inside the artifact) keeps
        // full strength in every ecosystem: those files do run.
        let mut findings = mal_finding(Ecosystem::VscodeExtension);
        findings[0].severity = Severity::Critical;
        findings[0].confidence = Confidence::High;
        findings[0].file_path = Some("node_modules/fs/index.js".to_string());
        downgrade_declared_dep_mal_for_non_installing_ecosystems(
            &mut findings,
            Ecosystem::VscodeExtension,
        );
        assert_eq!(findings[0].severity, Severity::Critical);
    }
}

mod prewarm_tests {
    use crate::scanner::extract_prewarm_targets;
    use antibluff_core::TargetSpec;

    #[test]
    fn extracts_deduplicated_pinned_osv_targets_and_skips_unversioned_or_non_osv() {
        let specs = vec![
            TargetSpec::parse("npm:lodash@4.17.21").unwrap(),
            TargetSpec::parse("npm:lodash@4.17.21").unwrap(),
            TargetSpec::parse("pypi:requests==2.32.3").unwrap(),
            TargetSpec::parse("npm:express").unwrap(),
            TargetSpec::parse("vscode:ms-vscode.cpptools@1.35.6").unwrap(),
            TargetSpec::parse("obsidian:dataview@0.5.67").unwrap(),
            TargetSpec::parse("insomnia:insomnia-plugin-default-headers@3.6.0").unwrap(),
        ];

        let targets = extract_prewarm_targets(&specs);
        assert_eq!(targets.len(), 3);
        assert_eq!(targets[0].osv_ecosystem, "npm");
        assert_eq!(targets[0].pkg_name, "lodash");
        assert_eq!(targets[0].version, "4.17.21");
        assert_eq!(targets[1].osv_ecosystem, "PyPI");
        assert_eq!(targets[1].pkg_name, "requests");
        assert_eq!(targets[1].version, "2.32.3");
        assert_eq!(targets[2].osv_ecosystem, "npm");
        assert_eq!(targets[2].pkg_name, "insomnia-plugin-default-headers");
        assert_eq!(targets[2].version, "3.6.0");
    }
}
