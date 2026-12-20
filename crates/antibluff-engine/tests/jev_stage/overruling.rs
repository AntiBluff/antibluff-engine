use super::harness::{outcome, pipeline, pipeline_with, scan, write_package, PLAIN};
use super::mock_server::{jev_answers, serve};
use antibluff_core::{Confidence, RiskVerdict, ScanReport, Severity};
use antibluff_engine::JevPackageOutcome;
use serde_json::json;
use std::sync::atomic::Ordering;

/// A pattern rule fires on a file. Jev reads that file and every other one in full and sees
/// nothing: the finding is lowered and no longer blocks. The package still goes to the
/// generative auditor. With the switch off, the static verdict stands.
#[tokio::test]
async fn a_heuristic_finding_on_code_jev_judged_benign_is_overruled() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    let updater = "const https = require('https');\nconst cp = require('child_process');\n\
        module.exports = function update(url) {\n  https.get(url, (res) => {\n    let body = '';\n\
            res.on('data', (chunk) => { body += chunk; });\n\
            res.on('end', () => { cp.exec(Buffer.from(body, 'base64').toString()); });\n  });\n};\n";
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"updater","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            ("lib/update.js", updater),
        ],
    );
    let static_only = scan(
        &pipeline(&temp.path().join("cache-static"), None, None),
        &package,
    )
    .await;
    let flagged = |report: &ScanReport| -> Vec<(String, Confidence)> {
        report
            .findings
            .iter()
            .filter(|f| {
                f.file_path.as_deref() == Some("lib/update.js") && f.severity >= Severity::High
            })
            .map(|f| (f.rule_id.clone(), f.confidence))
            .collect()
    };
    assert!(
        matches!(
            static_only.verdict,
            RiskVerdict::Suspicious | RiskVerdict::MaliciousOrCritical
        ),
        "static verdict {}: {:#?}",
        static_only.verdict,
        static_only.findings
    );
    assert!(flagged(&static_only)
        .iter()
        .any(|(_, c)| *c >= Confidence::Medium));

    let (jev_url, _) = serve(jev_answers).await;
    let (generative_url, generative_hits) = serve(|_| {
        (200, json!({ "choices": [{ "message": { "role": "assistant", "content": "{\"verdicts\":[]}" } }] }))
    })
    .await;
    let overruling = pipeline(
        &temp.path().join("cache"),
        Some(&jev_url),
        Some(&generative_url),
    );
    let report = scan(&overruling, &package).await;

    assert!(
        report.timings["jev_static_overruled"] >= 1,
        "{:?}",
        report.timings
    );
    assert!(
        flagged(&report).iter().all(|(_, c)| *c == Confidence::Low),
        "{:#?}",
        report.findings
    );
    assert!(
        matches!(report.verdict, RiskVerdict::Clean | RiskVerdict::LowRisk),
        "verdict {}: {:#?}",
        report.verdict,
        report.findings
    );
    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Escalated as u64,
        "{:?}",
        report.timings
    );
    assert_eq!(generative_hits.load(Ordering::SeqCst), 1);
    assert!(report.findings.iter().any(
        |f| f.file_path.as_deref() == Some("lib/update.js") && f.description.contains("[jev:")
    ));

    let standing = pipeline_with(&temp.path().join("cache-off"), Some(&jev_url), None, false);
    let report = scan(&standing, &package).await;
    assert_eq!(report.timings["jev_static_overruled"], 0);
    assert_eq!(flagged(&report), flagged(&static_only));
    assert_eq!(report.verdict, static_only.verdict);
}

/// One file Jev is unsure about is enough: nothing is overruled anywhere in the package.
#[tokio::test]
async fn nothing_is_overruled_when_jev_is_unsure_about_any_file() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    let updater = "// MOCK_UNSURE\nconst https = require('https');\nconst cp = require('child_process');\n\
        module.exports = function update(url) {\n  https.get(url, (res) => {\n    let body = '';\n\
            res.on('data', (chunk) => { body += chunk; });\n\
            res.on('end', () => { cp.exec(Buffer.from(body, 'base64').toString()); });\n  });\n};\n";
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"updater","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            ("lib/update.js", updater),
        ],
    );
    let static_only = scan(
        &pipeline(&temp.path().join("cache-static"), None, None),
        &package,
    )
    .await;
    let (jev_url, _) = serve(jev_answers).await;
    let report = scan(
        &pipeline(&temp.path().join("cache"), Some(&jev_url), None),
        &package,
    )
    .await;
    assert_eq!(
        report.timings["jev_static_overruled"], 0,
        "{:?}",
        report.timings
    );
    assert_eq!(report.verdict, static_only.verdict);
}
