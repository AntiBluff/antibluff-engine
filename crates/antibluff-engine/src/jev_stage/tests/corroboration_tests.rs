use super::*;

#[test]
fn a_code_finding_backs_a_doubt_above_its_threshold_only() {
    let unit = unit();
    let prior = [taint()];
    let (signal, finding) = corroborate(doubt(&unit, 0.42, 0.1), &prior, &[], DEFAULT).unwrap();
    assert_eq!(signal, SecondSignal::StaticFinding);
    assert_eq!(finding.rule_id, "JEV-AUDIT-CORROBORATED");
    assert_eq!(
        (finding.severity, finding.confidence),
        (Severity::High, Confidence::Medium)
    );
    assert_eq!(finding.file_path.as_deref(), Some("lib/a.js"));
    assert!(finding.description.contains("AST-TAINT-RCE-001"));
    // The finding alone makes the package SUSPICIOUS, not more.
    let mut all = prior.to_vec();
    all.push(finding);
    assert_eq!(
        ScanReport::compute_score_and_verdict(&all).1,
        RiskVerdict::Suspicious
    );

    assert!(corroborate(doubt(&unit, 0.3, 0.9), &prior, &[], DEFAULT).is_none());
    assert!(corroborate(NOTHING_ANSWERED, &prior, &[], DEFAULT).is_none());
}

#[test]
fn a_manifest_finding_needs_less_doubt() {
    let unit = unit();
    let prior = [hook(Confidence::Medium)];
    assert!(corroborate(doubt(&unit, 0.2, 0.0), &prior, &[], DEFAULT).is_some());
    assert!(corroborate(doubt(&unit, 0.15, 0.0), &prior, &[], DEFAULT).is_none());
    assert!(corroborate(NOTHING_ANSWERED, &prior, &[], DEFAULT).is_none());
    // An install-time finding the taint engine made in code is a code finding.
    let in_code = finding(
        "AST-INSTALL-EXEC-001",
        DetectionEngine::AstTaint,
        Severity::Medium,
        Confidence::Medium,
    );
    assert!(corroborate(
        doubt(&unit, 0.2, 0.0),
        std::slice::from_ref(&in_code),
        &[],
        DEFAULT
    )
    .is_none());
    assert!(corroborate(doubt(&unit, 0.31, 0.0), &[in_code], &[], DEFAULT).is_some());
}

#[test]
fn a_lowered_or_unrelated_static_finding_is_not_a_second_signal() {
    let unit = unit();
    let strong = doubt(&unit, 0.6, 0.6);
    assert!(corroborate(strong, &[hook(Confidence::Low)], &[], DEFAULT).is_none());
    let mut role_capped = hook(Confidence::Medium);
    role_capped
        .description
        .push_str(antibluff_static::ast_taint::ROLE_CAPPED_MARK);
    assert!(corroborate(strong, &[role_capped], &[], DEFAULT).is_none());
    let low = finding(
        "MANIFEST-NPM-HOOK-001",
        DetectionEngine::ManifestAudit,
        Severity::Low,
        Confidence::High,
    );
    assert!(corroborate(strong, &[low], &[], DEFAULT).is_none());
    let provenance = finding(
        "PROVENANCE-NEW-PKG-001",
        DetectionEngine::ManifestAudit,
        Severity::Medium,
        Confidence::High,
    );
    assert!(corroborate(strong, &[provenance], &[], DEFAULT).is_none());
    let permission = finding(
        "MANIFEST-EXT-COOKIES-001",
        DetectionEngine::ManifestAudit,
        Severity::High,
        Confidence::High,
    );
    assert!(corroborate(strong, &[permission], &[], DEFAULT).is_none());
}

#[test]
fn a_vulnerability_is_never_a_second_signal() {
    let unit = unit();
    let vulnerability = [llm(
        "LLM-AUDIT-ZERO_DAY_VULNERABILITY",
        Severity::High,
        Confidence::High,
    )];
    assert!(corroborate(doubt(&unit, 0.69, 0.95), &[], &vulnerability, DEFAULT).is_none());
    assert!(corroborate(NOTHING_ANSWERED, &[], &vulnerability, DEFAULT).is_none());
    let (signal, _) =
        corroborate(doubt(&unit, 0.45, 0.0), &[taint()], &vulnerability, DEFAULT).unwrap();
    assert_eq!(signal, SecondSignal::StaticFinding);
    let minor = [llm(
        "LLM-AUDIT-BACKDOOR_OBFUSCATION",
        Severity::Low,
        Confidence::High,
    )];
    assert!(corroborate(doubt(&unit, 0.6, 0.9), &[], &minor, DEFAULT).is_none());
}

#[test]
fn malicious_behaviour_the_generative_auditor_reports_needs_no_further_doubt() {
    let unit = unit();
    let behaviour = [llm(
        "LLM-AUDIT-BACKDOOR_OBFUSCATION",
        Severity::Medium,
        Confidence::Medium,
    )];
    assert!(corroborate(doubt(&unit, 0.05, 0.0), &[], &behaviour, DEFAULT).is_some());
    assert!(corroborate(NOTHING_ANSWERED, &[], &behaviour, DEFAULT).is_some());
    let unsure = [llm(
        "LLM-AUDIT-BACKDOOR_OBFUSCATION",
        Severity::Medium,
        Confidence::Low,
    )];
    assert!(corroborate(doubt(&unit, 0.2, 0.0), &[], &unsure, DEFAULT).is_none());
    assert!(corroborate(doubt(&unit, 0.45, 0.0), &[], &unsure, DEFAULT).is_some());
    assert!(corroborate(doubt(&unit, 0.3, 0.6), &[], &unsure, DEFAULT).is_some());
    assert!(corroborate(doubt(&unit, 0.4, 0.59), &[], &unsure, DEFAULT).is_none());
    assert!(corroborate(doubt(&unit, 0.27, 0.9), &[], &unsure, DEFAULT).is_none());
}

#[test]
fn thresholds_of_one_turn_the_rule_off() {
    let unit = unit();
    let off = Thresholds {
        static_above: 1.0,
        manifest_above: 1.0,
        llm_above: 1.0,
    };
    let unsure = [llm(
        "LLM-AUDIT-BACKDOOR_OBFUSCATION",
        Severity::High,
        Confidence::Low,
    )];
    let prior = [hook(Confidence::High), taint()];
    assert!(corroborate(doubt(&unit, 0.69, 0.95), &prior, &unsure, off).is_none());
}

#[test]
fn the_strongest_doubt_is_the_highest_broad_answer_over_both_rounds() {
    let verdict = |broad: Option<f64>| UnitVerdict {
        outcome: Outcome::Uncertain,
        parts: 1,
        parts_sent: 1,
        failed_requests: 0,
        max_broad: broad,
        max_behaviour: None,
        suspect_code: None,
    };
    let mut swept = unit();
    swept.file_path = "lib/b.js".into();
    let round1 = (vec![unit()], vec![verdict(Some(0.2))]);
    let round2 = (
        vec![unit(), swept],
        vec![verdict(None), verdict(Some(0.45))],
    );
    let rounds = [
        (round1.0.as_slice(), round1.1.as_slice()),
        (round2.0.as_slice(), round2.1.as_slice()),
    ];
    let (broad, unit) = strongest_doubt(&rounds, &HashSet::new()).unwrap();
    assert_eq!(broad, 0.45);
    assert_eq!(unit.file_path, "lib/b.js");
    let (broad, unit) = strongest_doubt(&rounds, &HashSet::from(["lib/b.js"])).unwrap();
    assert_eq!(broad, 0.2);
    assert_eq!(unit.file_path, "lib/a.js");
    assert!(strongest_doubt(&[(round1.0.as_slice(), &[verdict(None)])], &HashSet::new()).is_none());
}

#[test]
fn a_file_is_settled_when_all_that_matters_on_it_is_long_standing() {
    let on = |path: &str, confidence: Confidence, long_standing: bool| {
        let mut f = finding(
            "BIN-CAP-EXEC-NET-001",
            DetectionEngine::GoblinBinary,
            Severity::High,
            confidence,
        );
        f.file_path = Some(path.into());
        if long_standing {
            f.description = format!(
                "x {}1.2.0 (published >30 days ago)]",
                antibluff_static::provenance::LONG_STANDING_MARK
            );
        }
        f
    };
    let findings = [
        on("bin/a.node", Confidence::Low, true),
        on("bin/b.node", Confidence::Low, true),
        on("bin/b.node", Confidence::Medium, false),
        on("bin/c.node", Confidence::High, false),
    ];
    assert_eq!(
        long_standing_files(&findings),
        HashSet::from(["bin/a.node"])
    );
}

#[test]
fn a_native_build_hook_does_not_back_a_doubt() {
    let unit = unit();
    let mut build = hook(Confidence::High);
    build.title = format!(
        "npm 'install' Lifecycle Hook Execution{}",
        antibluff_static::manifests::NATIVE_BUILD_HOOK_SUFFIX
    );
    assert!(corroborate(doubt(&unit, 0.45, 0.0), &[build], &[], DEFAULT).is_none());
    assert!(corroborate(
        doubt(&unit, 0.45, 0.0),
        &[hook(Confidence::High)],
        &[],
        DEFAULT
    )
    .is_some());
}
