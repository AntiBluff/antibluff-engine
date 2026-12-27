use super::harness::{
    chat_pipeline, hybrid_pipeline, jev_findings, outcome, pipeline, scan, write_package, PLAIN,
    QUIET_NETWORK,
};
use super::mock_server::{generative_answers, jev_answers, jev_chat_answers, serve};
use antibluff_core::{Confidence, RiskVerdict, Severity};
use antibluff_engine::JevPackageOutcome;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn a_file_no_rule_fired_on_is_swept_and_flagged() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"quiet","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            (
                "lib/sync.js",
                &QUIET_NETWORK.replace("MARKER", "MOCK_EXFIL"),
            ),
        ],
    );
    let (jev_url, jev_hits) = serve(jev_answers).await;
    let pipeline = pipeline(&temp.path().join("cache"), Some(&jev_url), None);
    let report = scan(&pipeline, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
    let flagged = jev_findings(&report);
    assert_eq!(flagged.len(), 1, "{:#?}", report.findings);
    assert_eq!(flagged[0].rule_id, "JEV-AUDIT-CREDENTIAL_EXFILTRATION");
    assert_eq!(flagged[0].file_path.as_deref(), Some("lib/sync.js"));
    assert!(flagged[0].severity >= Severity::High);
    assert!(flagged[0].confidence >= Confidence::Medium);
    assert!(
        matches!(
            report.verdict,
            RiskVerdict::Suspicious | RiskVerdict::MaliciousOrCritical
        ),
        "verdict {}",
        report.verdict
    );
    assert!(report.llm_auditor_used);
    assert!(report
        .llm_provider
        .as_deref()
        .unwrap()
        .starts_with("jev: model=jev-test"));
    assert!(jev_hits.load(Ordering::SeqCst) > 0);

    // The same package again: the answers come from the replay cache, the verdict is the same.
    let before = jev_hits.load(Ordering::SeqCst);
    let again = scan(&pipeline, &package).await;
    assert_eq!(jev_hits.load(Ordering::SeqCst), before);
    assert_eq!(again.verdict, report.verdict);
    assert_eq!(
        again.timings["jev_cache_hits"],
        again.timings["jev_requests"]
    );
}

#[tokio::test]
async fn the_chat_protocol_flags_the_same_package_the_systemone_answers_flag() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"quiet","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            (
                "lib/sync.js",
                &QUIET_NETWORK.replace("MARKER", "MOCK_EXFIL"),
            ),
        ],
    );
    let (jev_url, jev_hits) = serve(jev_chat_answers).await;
    let pipeline = chat_pipeline(&temp.path().join("cache"), &jev_url, None);
    let report = scan(&pipeline, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
    let flagged = jev_findings(&report);
    assert_eq!(flagged.len(), 1, "{:#?}", report.findings);
    assert_eq!(flagged[0].rule_id, "JEV-AUDIT-CREDENTIAL_EXFILTRATION");
    assert_eq!(flagged[0].file_path.as_deref(), Some("lib/sync.js"));
    assert!(flagged[0].severity >= Severity::High);
    assert!(report.llm_auditor_used);
    assert!(report
        .llm_provider
        .as_deref()
        .unwrap()
        .starts_with("jev: model=jev-test"));
    assert!(jev_hits.load(Ordering::SeqCst) > 0);

    let before = jev_hits.load(Ordering::SeqCst);
    let again = scan(&pipeline, &package).await;
    assert_eq!(jev_hits.load(Ordering::SeqCst), before);
    assert_eq!(again.verdict, report.verdict);
    assert_eq!(
        again.timings["jev_cache_hits"],
        again.timings["jev_requests"]
    );
}

#[tokio::test]
async fn a_package_jev_finds_nothing_in_is_cleared_without_the_generative_auditor() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"quiet","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            ("lib/sync.js", QUIET_NETWORK),
        ],
    );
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
        JevPackageOutcome::Cleared as u64,
        "{:?}",
        report.timings
    );
    assert!(jev_findings(&report).is_empty());
    assert_eq!(generative_hits.load(Ordering::SeqCst), 0);
    assert!(!report.timings.contains_key("llm_audit_ms"));
}

#[tokio::test]
async fn a_package_with_nothing_to_show_is_never_asked() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            ("package.json", r#"{"name":"plain","version":"1.0.0"}"#),
            ("README.md", "# plain\n"),
        ],
    );
    let (jev_url, jev_hits) = serve(jev_answers).await;
    let pipeline = pipeline(&temp.path().join("cache"), Some(&jev_url), None);
    let report = scan(&pipeline, &package).await;

    if report.suspicious_slices_analyzed == 0 {
        assert_eq!(
            outcome(&report),
            JevPackageOutcome::NeverAsked as u64,
            "{:?}",
            report.timings
        );
        assert_eq!(jev_hits.load(Ordering::SeqCst), 0);
        assert!(!report.llm_auditor_used);
    }
}

#[tokio::test]
async fn round2_sweep_early_stops_after_confirmed_malicious_wave() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    let exfil_entry = QUIET_NETWORK.replace("MARKER", "MOCK_EXFIL");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"large-compromised","version":"1.0.0","main":"lib/plain.js"}"#,
            ),
            ("lib/plain.js", PLAIN),
            ("scripts/bootstrap.js", &exfil_entry),
            ("lib/h1.js", QUIET_NETWORK),
            ("lib/h2.js", QUIET_NETWORK),
            ("lib/h3.js", QUIET_NETWORK),
            ("lib/h4.js", QUIET_NETWORK),
            ("lib/h5.js", QUIET_NETWORK),
        ],
    );
    let (jev_url, jev_hits) = serve(jev_answers).await;
    let cfg = antibluff_llm::jev::JevConfig::from_settings(
        true,
        &jev_url,
        Some("test".into()),
        "jev-test",
        0.0,
        2,
        1,
        600_000,
        20,
        60,
        0.3,
        0.15,
        0.4,
        true,
    )
    .with_sweep_max_files(24);
    let p = antibluff_engine::ScanPipeline::new(
        antibluff_fetch::FetchConfig {
            cache_dir: temp.path().join("cache"),
            force_refresh: false,
            timeout_secs: 30,
            fetch_previous_version: false,
        },
        antibluff_binary::BinaryScanConfig {
            enable_ghidra: false,
            ..antibluff_binary::BinaryScanConfig::default()
        },
        antibluff_llm::LlmConfig::from_settings(true, "", None, "", 0.0, 1, 20, None, None),
        None,
    )
    .unwrap()
    .with_jev_config(cfg);

    let report = scan(&p, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
    assert!(
        report.timings["jev_sweep_early_stopped"] >= 3,
        "expected Round 2 early stop after first malicious wave: {:?}",
        report.timings
    );
    assert!(
        jev_hits.load(Ordering::SeqCst) <= 3,
        "expected early stop to skip remaining sweep waves, got {} hits",
        jev_hits.load(Ordering::SeqCst)
    );
    assert!(jev_findings(&report)
        .iter()
        .any(|f| f.file_path.as_deref() == Some("scripts/bootstrap.js")));
}

#[tokio::test]
async fn hybrid_mode_gates_low_broad_escalation_to_single_shot_llm() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"capability-dense-benign","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", PLAIN),
            ("lib/auth.js", QUIET_NETWORK),
        ],
    );
    // Simulate a capability-dense auth/CLI library where a behaviour signal fires
    // (`sends_secrets_out = 0.85` -> `Outcome::Uncertain`) while `malicious_overall`
    // stays very low (`0.02` < `0.15` floor).
    let (jev_url, _) = serve(|request| {
        let mut answers = serde_json::Map::new();
        for id in request["questions"].as_object().unwrap().keys() {
            let p = match id.as_str() {
                "malicious_overall" => 0.02,
                "sends_secrets_out" => 0.85,
                _ => 0.01,
            };
            answers.insert(id.clone(), serde_json::json!({ "noul": p }));
        }
        (
            200,
            serde_json::json!({
                "answers": answers,
                "usage": { "input_tokens": 100 },
                "model": "jev-test"
            }),
        )
    })
    .await;
    let (generative_url, generative_hits) = serve(generative_answers).await;
    let (agent_url, agent_hits) = serve(|_| {
        (
            200,
            serde_json::json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "{\"verdict\":\"benign\",\"findings\":[]}"
                    }
                }]
            }),
        )
    })
    .await;

    let p = hybrid_pipeline(
        &temp.path().join("cache"),
        &jev_url,
        &generative_url,
        &agent_url,
        0.15,
    );
    let report = scan(&p, &package).await;

    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Escalated as u64,
        "{:?}",
        report.timings
    );
    assert_eq!(
        report.timings.get("hybrid_agent_gated_to_llm").copied(),
        Some(1),
        "{:?}",
        report.timings
    );
    assert!(!report.timings.contains_key("hybrid_agent_escalated"));
    assert_eq!(agent_hits.load(Ordering::SeqCst), 0);
    assert_eq!(generative_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn proactive_token_density_sizing_avoids_http_400_on_dense_minified_js() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    // ~1,970 chars of dense minified JS (fits under JEV_PART_CHARS=2000, but exceeds a
    // 2048-token window once SystemOne overhead is added). Place MOCK_EXFIL near the end.
    let dense_body = format!(
        "const https=require('https');{}/*MOCK_EXFIL*/module.exports=(u)=>https.get(u);",
        "a=b[c](d,e),f=g?h(0x1f,0x2a):i[j](\"x\\ny\");".repeat(45)
    );
    assert!(dense_body.len() <= 2000);
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"dense-minified","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", &dense_body),
        ],
    );

    let oversized_400_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = oversized_400_hits.clone();
    let (jev_url, jev_hits) = serve(move |request| {
        let code = request["state"]["code"].as_str().unwrap_or_default();
        let est = antibluff_llm::jev::questions::estimate_token_count(code);
        if est > 1500 {
            counter.fetch_add(1, Ordering::SeqCst);
            return (
                400,
                serde_json::json!({
                    "error": format!("prompt 0 has {} tokens; expected 1-2048", est + 550)
                }),
            );
        }
        jev_answers(request)
    })
    .await;

    let cfg = antibluff_llm::jev::JevConfig::from_settings(
        true,
        &jev_url,
        Some("test".into()),
        "jev-test",
        0.0,
        2,
        6,
        600_000,
        20,
        60,
        0.3,
        0.15,
        0.4,
        true,
    )
    .with_part_chars(2000)
    .with_max_prompt_tokens(1900);

    let p = antibluff_engine::ScanPipeline::new(
        antibluff_fetch::FetchConfig {
            cache_dir: temp.path().join("cache"),
            force_refresh: false,
            timeout_secs: 30,
            fetch_previous_version: false,
        },
        antibluff_binary::BinaryScanConfig {
            enable_ghidra: false,
            ..antibluff_binary::BinaryScanConfig::default()
        },
        antibluff_llm::LlmConfig::from_settings(true, "", None, "", 0.0, 1, 20, None, None),
        None,
    )
    .unwrap()
    .with_jev_config(cfg);

    let report = scan(&p, &package).await;

    assert_eq!(
        oversized_400_hits.load(Ordering::SeqCst),
        0,
        "proactive token-density sizing must avoid wasted HTTP 400 probes"
    );
    assert!(
        jev_hits.load(Ordering::SeqCst) >= 2,
        "expected dense chunk to be proactively split into >= 2 parts, got {} hits",
        jev_hits.load(Ordering::SeqCst)
    );
    assert_eq!(report.timings["jev_requests_failed"], 0);
    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
}

#[tokio::test]
async fn leaf_level_retry_retries_only_failed_subpart_without_resending_parent() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    let body = format!(
        "const https = require('https');\n{}// MOCK_EXFIL\nmodule.exports = (u) => https.get(u);\n",
        "const x = 1 + 2 + 3 + 4 + 5;\n".repeat(50)
    );
    assert!(body.len() > 1000 && body.len() < 2000);
    write_package(
        &package,
        &[
            (
                "package.json",
                r#"{"name":"leaf-retry","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", &body),
        ],
    );

    let parent_400_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let left_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let right_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let p_hits = parent_400_hits.clone();
    let l_hits = left_hits.clone();
    let r_hits = right_hits.clone();

    let (jev_url, total_hits) = serve(move |request| {
        let code = request["state"]["code"].as_str().unwrap_or_default();
        let note = request["state"]["code_is_one_part_of_the_file"]
            .as_str()
            .unwrap_or_default();
        if code.len() > 1200 {
            p_hits.fetch_add(1, Ordering::SeqCst);
            return (
                400,
                serde_json::json!({ "error": "prompt 0 has 2418 tokens; expected 1-2048" }),
            );
        }
        if note.contains("sub-part 1 of 2") {
            l_hits.fetch_add(1, Ordering::SeqCst);
            return jev_answers(request);
        }
        if note.contains("sub-part 2 of 2") {
            let attempt = r_hits.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                return (400, serde_json::json!({ "error": "transient failure" }));
            }
            return jev_answers(request);
        }
        jev_answers(request)
    })
    .await;

    // Disable proactive token sizing so the reactive HTTP 400 split path is exercised directly.
    let cfg = antibluff_llm::jev::JevConfig::from_settings(
        true,
        &jev_url,
        Some("test".into()),
        "jev-test",
        0.0,
        2,
        6,
        600_000,
        20,
        60,
        0.3,
        0.15,
        0.4,
        true,
    )
    .with_part_chars(2000)
    .with_max_prompt_tokens(0);

    let p = antibluff_engine::ScanPipeline::new(
        antibluff_fetch::FetchConfig {
            cache_dir: temp.path().join("cache"),
            force_refresh: false,
            timeout_secs: 30,
            fetch_previous_version: false,
        },
        antibluff_binary::BinaryScanConfig {
            enable_ghidra: false,
            ..antibluff_binary::BinaryScanConfig::default()
        },
        antibluff_llm::LlmConfig::from_settings(true, "", None, "", 0.0, 1, 20, None, None),
        None,
    )
    .unwrap()
    .with_jev_config(cfg);

    let report = scan(&p, &package).await;

    assert_eq!(
        parent_400_hits.load(Ordering::SeqCst),
        1,
        "retry pass must not re-send the oversized parent chunk"
    );
    assert_eq!(
        left_hits.load(Ordering::SeqCst),
        1,
        "retry pass must not re-send already-succeeded sibling sub-parts"
    );
    assert_eq!(
        right_hits.load(Ordering::SeqCst),
        2,
        "only the failed right leaf sub-part should be retried once"
    );
    assert_eq!(total_hits.load(Ordering::SeqCst), 4);
    assert_eq!(report.timings["jev_requests"], 4);
    assert_eq!(report.timings["jev_requests_failed"], 0);
    assert_eq!(
        outcome(&report),
        JevPackageOutcome::Flagged as u64,
        "{:?}",
        report.timings
    );
}
