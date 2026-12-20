use super::harness::{jev_findings, outcome, pipeline, scan, write_package, PLAIN, QUIET_NETWORK};
use super::mock_server::{generative_answers, jev_answers, serve};
use antibluff_core::{Confidence, RiskVerdict, Severity};
use antibluff_engine::JevPackageOutcome;
use std::sync::atomic::Ordering;

/// An undecided swept file goes to the generative auditor, which may add a finding. Its
/// benign verdict on another slice must not lower any static finding.
#[tokio::test]
async fn an_undecided_package_is_escalated_and_the_generative_auditor_only_adds() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    let files: Vec<(&str, String)> = vec![
        (
            "package.json",
            r#"{"name":"unsure","version":"1.0.0","main":"index.js"}"#.to_string(),
        ),
        ("index.js", PLAIN.to_string()),
        ("lib/a.js", QUIET_NETWORK.replace("MARKER", "MOCK_UNSURE")),
        ("lib/b.js", QUIET_NETWORK.replace("MARKER", "MOCK_UNSURE b")),
    ];
    let borrowed: Vec<(&str, &str)> = files.iter().map(|(n, c)| (*n, c.as_str())).collect();
    write_package(&package, &borrowed);

    let static_only = scan(
        &pipeline(&temp.path().join("cache-static"), None, None),
        &package,
    )
    .await;
    assert!(!static_only.timings.contains_key("jev_outcome_code"));

    let (jev_url, _) = serve(jev_answers).await;
    let (generative_url, generative_hits) = serve(generative_answers).await;
    let pipeline = pipeline(
        &temp.path().join("cache"),
        Some(&jev_url),
        Some(&generative_url),
    );
    let report = scan(&pipeline, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Escalated as u64,
        "{:?}",
        report.timings
    );
    assert!(jev_findings(&report).is_empty());
    assert_eq!(generative_hits.load(Ordering::SeqCst), 1);
    assert_eq!(report.timings["llm_escalation_completed"], 1);
    let added: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("LLM-AUDIT-"))
        .collect();
    assert_eq!(added.len(), 1, "{:#?}", report.findings);
    assert!(added[0].file_path.as_deref().unwrap().starts_with("lib/"));

    for before in &static_only.findings {
        let after = report
            .findings
            .iter()
            .find(|f| f.rule_id == before.rule_id && f.file_path == before.file_path)
            .unwrap_or_else(|| panic!("{} disappeared", before.rule_id));
        assert_eq!(after.confidence, before.confidence, "{}", before.rule_id);
        assert_eq!(after.severity, before.severity, "{}", before.rule_id);
    }
    assert!(report
        .llm_provider
        .as_deref()
        .unwrap()
        .contains("escalations: model=generative-test"));
}

/// A guard (here: the install hook runs a script the archive does not contain) forbids clearing,
/// but the files no slice showed are still read, and a payload in one of them is flagged.
#[tokio::test]
async fn a_guard_held_package_is_still_swept() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"held","version":"1.0.0","main":"index.js","scripts":{"postinstall":"node missing.js"}}"#,
            ),
            ("index.js", PLAIN),
            (
                "lib/sync.js",
                &QUIET_NETWORK.replace("MARKER", "MOCK_EXFIL"),
            ),
        ],
    );
    let (jev_url, _) = serve(jev_answers).await;
    let pipeline = pipeline(&temp.path().join("cache"), Some(&jev_url), None);
    let report = scan(&pipeline, &package).await;

    assert!(report.timings["jev_guards"] > 0, "{:?}", report.timings);
    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
    assert!(jev_findings(&report)
        .iter()
        .any(|f| f.file_path.as_deref() == Some("lib/sync.js")));
}

/// Jev's doubt about one file and an install hook the static stage reported do not block
/// alone. Together they are reported as one finding that does.
#[tokio::test]
async fn a_doubt_backed_by_a_static_finding_is_reported() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    let unsure = QUIET_NETWORK.replace("MARKER", "MOCK_UNSURE");
    let library: String = (0..12)
        .map(|n| {
            format!(
                "exports.op{n} = function (a, b) {{ const sum = a + b + {n}; return sum * 2; }};\n"
            )
        })
        .collect();
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"doubt","version":"1.0.0","main":"index.js","scripts":{"postinstall":"node lib/setup.js"}}"#,
            ),
            ("index.js", &library),
            ("lib/setup.js", &library),
            ("lib/sync.js", &unsure),
        ],
    );
    let static_only = scan(
        &pipeline(&temp.path().join("cache-static"), None, None),
        &package,
    )
    .await;
    let second_signal = static_only.findings.iter().any(|f| {
        f.severity >= Severity::Medium
            && f.confidence >= Confidence::Medium
            && f.rule_id == "MANIFEST-NPM-HOOK-001"
    });
    assert!(second_signal, "{:#?}", static_only.findings);
    assert!(
        matches!(
            static_only.verdict,
            RiskVerdict::Clean | RiskVerdict::LowRisk
        ),
        "static verdict {}: {:#?}",
        static_only.verdict,
        static_only.findings
    );

    let (jev_url, _) = serve(jev_answers).await;
    let pipeline = pipeline(&temp.path().join("cache"), Some(&jev_url), None);
    let report = scan(&pipeline, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Escalated as u64,
        "{:?}",
        report.timings
    );
    assert_eq!(report.timings["jev_broad_max_pct"], 40);
    assert_eq!(report.timings["jev_corroborated"], 1);
    let found = jev_findings(&report);
    assert_eq!(found.len(), 1, "{:#?}", report.findings);
    assert_eq!(found[0].rule_id, "JEV-AUDIT-CORROBORATED");
    assert_eq!(report.verdict, RiskVerdict::Suspicious);
}
