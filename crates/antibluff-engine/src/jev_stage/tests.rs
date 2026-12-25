use super::*;

mod corroboration_tests;
mod credentials_tests;
mod overrule_tests;

fn finding(
    rule: &str,
    engine: DetectionEngine,
    severity: Severity,
    confidence: Confidence,
) -> Finding {
    Finding {
        rule_id: rule.into(),
        title: "t".into(),
        description: String::new(),
        severity,
        confidence,
        category: if rule.contains("ZERO_DAY") {
            ThreatCategory::ZeroDayVulnerability
        } else {
            ThreatCategory::InstallHookExecution
        },
        engine,
        file_path: Some("package.json".into()),
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: None,
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: None,
    }
}

fn unit() -> AuditUnit {
    AuditUnit {
        id: "u".into(),
        file_path: "lib/a.js".into(),
        language: "javascript".into(),
        start_line: 1,
        end_line: 9,
        trigger_reason: String::new(),
        sources: vec![],
        sinks: vec![],
        code: String::new(),
        code_truncated: false,
        strong_static_linked: false,
        swept: false,
    }
}

fn hook(confidence: Confidence) -> Finding {
    finding(
        "MANIFEST-NPM-HOOK-001",
        DetectionEngine::ManifestAudit,
        Severity::Medium,
        confidence,
    )
}

fn taint() -> Finding {
    finding(
        "AST-TAINT-RCE-001",
        DetectionEngine::AstTaint,
        Severity::Medium,
        Confidence::Medium,
    )
}

fn llm(rule: &str, severity: Severity, confidence: Confidence) -> Finding {
    finding(
        rule,
        DetectionEngine::LlmSemanticAuditor,
        severity,
        confidence,
    )
}

const DEFAULT: Thresholds = Thresholds {
    static_above: 0.3,
    manifest_above: 0.15,
    llm_above: 0.4,
};

fn doubt(unit: &AuditUnit, broad: f64, behaviour: f64) -> Doubt<'_> {
    Doubt {
        broad: Some((broad, unit)),
        behaviour,
    }
}

const NOTHING_ANSWERED: Doubt<'static> = Doubt {
    broad: None,
    behaviour: 0.0,
};

#[test]
fn hybrid_escalation_gate_routes_low_broad_to_llm_and_preserves_mid_band_and_trusted_flags() {
    use super::finalize::should_hybrid_escalate_to_agent;

    // Low broad score with single-shot LLM enabled and all units answered gates down to LLM.
    assert_eq!(
        should_hybrid_escalate_to_agent(
            true,
            true,
            JevPackageOutcome::Escalated,
            None,
            false,
            Some(0.02),
            false,
            0.15,
        ),
        (false, true)
    );

    // Mid-band broad score at or above the floor still escalates to the multi-turn agent.
    assert_eq!(
        should_hybrid_escalate_to_agent(
            true,
            true,
            JevPackageOutcome::Escalated,
            None,
            false,
            Some(0.22),
            false,
            0.15,
        ),
        (true, false)
    );

    // Floor disabled (0.0) keeps unconditional agent escalation.
    assert_eq!(
        should_hybrid_escalate_to_agent(
            true,
            true,
            JevPackageOutcome::Escalated,
            None,
            false,
            Some(0.01),
            false,
            0.0,
        ),
        (true, false)
    );

    // Unanswered units or missing broad score never gate down.
    assert_eq!(
        should_hybrid_escalate_to_agent(
            true,
            true,
            JevPackageOutcome::Escalated,
            None,
            false,
            Some(0.01),
            true,
            0.15,
        ),
        (true, false)
    );
    assert_eq!(
        should_hybrid_escalate_to_agent(
            true,
            true,
            JevPackageOutcome::Escalated,
            None,
            false,
            None,
            false,
            0.15,
        ),
        (true, false)
    );

    // Without single-shot LLM fallback enabled, stay on the agent path.
    assert_eq!(
        should_hybrid_escalate_to_agent(
            true,
            false,
            JevPackageOutcome::Escalated,
            None,
            false,
            Some(0.01),
            false,
            0.15,
        ),
        (true, false)
    );

    // Trusted-provider Jev flags without static blocking still escalate to the agent.
    assert_eq!(
        should_hybrid_escalate_to_agent(
            true,
            true,
            JevPackageOutcome::Flagged,
            Some("YES (verified)"),
            false,
            Some(0.95),
            false,
            0.15,
        ),
        (true, false)
    );
}
