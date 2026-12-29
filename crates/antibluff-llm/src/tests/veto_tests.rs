use super::{finding, slice};
use crate::auditor::{normalize_chat_completions_url, verdicts_to_outcome, LlmSliceVerdict};
use crate::{apply_benign_vetoes, rank_slices_for_audit, LlmAuditOutcome, SliceVerdictSummary};
use antibluff_core::{Confidence, Severity, SuspiciousSlice, TokenSpend};

#[test]
fn sarvam_v2_base_url_gains_chat_completions() {
    assert_eq!(
        normalize_chat_completions_url("https://api.sarvam.ai/v2"),
        "https://api.sarvam.ai/v2/chat/completions"
    );
    assert_eq!(
        normalize_chat_completions_url("https://api.openai.com/v1/"),
        "https://api.openai.com/v1/chat/completions"
    );
    assert_eq!(
        normalize_chat_completions_url("https://api.sarvam.ai/v2/chat/completions"),
        "https://api.sarvam.ai/v2/chat/completions"
    );
}

#[test]
fn every_versioned_compat_endpoint_gains_chat_completions() {
    assert_eq!(
        normalize_chat_completions_url("https://openrouter.ai/api/v1"),
        "https://openrouter.ai/api/v1/chat/completions"
    );
    assert_eq!(
        normalize_chat_completions_url("https://provider.test/v3"),
        "https://provider.test/v3/chat/completions"
    );
    assert_eq!(
        normalize_chat_completions_url("https://generativelanguage.googleapis.com/v1beta/openai/"),
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    );
    assert_eq!(
        normalize_chat_completions_url("https://proxy.test/llm/gateway"),
        "https://proxy.test/llm/gateway"
    );
}

#[test]
fn ranks_by_linked_severity_then_exact_tier() {
    let slices = vec![
        slice("s0", "a.js", 1, 10, true),
        slice("s1", "b.js", 1, 10, false),
        slice("s2", "c.js", 1, 10, true),
    ];
    let findings = vec![
        finding("AST-TAINT-EXFIL-001", "c.js", 5, 6, Severity::Critical),
        finding("AST-TAINT-EXFIL-001", "a.js", 5, 6, Severity::Medium),
        finding("AST-TAINT-EXFIL-001", "b.js", 5, 6, Severity::Medium),
    ];
    let ranked = rank_slices_for_audit(&slices, &findings, 2);
    assert_eq!(ranked[0].id, "s2");
    assert_eq!(ranked[1].id, "s1");
}

#[test]
fn benign_verdict_downgrades_linked_heuristic_but_not_hard_invariant() {
    let slices = vec![slice("s0", "a.js", 1, 10, false)];
    let mut findings = vec![
        finding("AST-TAINT-EXFIL-001", "a.js", 3, 4, Severity::Critical),
        finding("YARA-REV-001", "a.js", 3, 4, Severity::Critical),
        finding("AST-TAINT-EXFIL-001", "other.js", 3, 4, Severity::Critical),
    ];
    let outcome = LlmAuditOutcome {
        findings: vec![],
        slice_verdicts: vec![SliceVerdictSummary {
            slice_id: "s0".into(),
            slice_file_path: "a.js".into(),
            is_malicious_or_vulnerable: false,
            classification: "benign".into(),
            confidence: Confidence::High,
        }],
        completed: true,
        usage: TokenSpend::default(),
        last_error: None,
    };
    let n = apply_benign_vetoes(&mut findings, &slices, &outcome, Confidence::Medium);
    assert_eq!(n, 1);
    assert_eq!(findings[0].confidence, Confidence::Low);
    assert_eq!(findings[1].confidence, Confidence::High);
    assert_eq!(findings[2].confidence, Confidence::High);
}

#[test]
fn benign_verdict_on_hook_script_vetoes_the_manifest_hook_finding() {
    let slices = vec![slice(
        "s0",
        "package/prisma-client/scripts/postinstall.js",
        1,
        40,
        false,
    )];
    let mut hook = finding(
        "MANIFEST-NPM-HOOK-001",
        "package/prisma-client/package.json",
        5,
        5,
        Severity::Medium,
    );
    hook.description = "Package defines an automatic 'postinstall' script that executes during `npm install`: `node scripts/postinstall.js`".into();
    let mut other_hook = finding(
        "MANIFEST-NPM-HOOK-001",
        "package/package.json",
        5,
        5,
        Severity::Medium,
    );
    other_hook.description = "Package defines an automatic 'install' script that executes during `npm install`: `node scripts/install-entry.js`".into();
    let mut findings = vec![hook, other_hook];
    let outcome = LlmAuditOutcome {
        findings: vec![],
        slice_verdicts: vec![SliceVerdictSummary {
            slice_id: "s0".into(),
            slice_file_path: "package/prisma-client/scripts/postinstall.js".into(),
            is_malicious_or_vulnerable: false,
            classification: "benign".into(),
            confidence: Confidence::High,
        }],
        completed: true,
        usage: TokenSpend::default(),
        last_error: None,
    };
    let n = apply_benign_vetoes(&mut findings, &slices, &outcome, Confidence::Medium);
    assert_eq!(n, 1, "only the hook whose script was reviewed is vetoed");
    assert_eq!(findings[0].confidence, Confidence::Low);
    assert_eq!(findings[1].confidence, Confidence::High);
}

#[test]
fn manifest_slice_llm_findings_are_capped_at_medium() {
    let slices = [
        slice("s0", "package/package.json", 1, 30, false),
        slice("s1", "package/lib/net.js", 1, 30, false),
    ];
    let verdicts: Vec<LlmSliceVerdict> = serde_json::from_str(
        r#"[
          {"slice_index":0,"is_malicious_or_vulnerable":true,"classification":"backdoor_obfuscation",
           "severity":"HIGH","confidence":"HIGH","title":"Typosquatted dep","explanation":"micro-ftch mimics fetch"},
          {"slice_index":1,"is_malicious_or_vulnerable":true,"classification":"credential_exfiltration",
           "severity":"HIGH","confidence":"HIGH","title":"Token POST","explanation":"posts ~/.npmrc"}
        ]"#,
    )
    .unwrap();
    let refs: Vec<&SuspiciousSlice> = slices.iter().collect();
    let out = verdicts_to_outcome(verdicts, &refs);
    assert_eq!(out.findings.len(), 2);
    assert_eq!(
        out.findings[0].severity,
        Severity::Medium,
        "manifest slice is context only"
    );
    assert_eq!(
        out.findings[0].confidence,
        Confidence::High,
        "confidence is left as reported"
    );
    assert!(out.findings[0].description.contains("Severity capped"));
    assert_eq!(
        out.findings[1].severity,
        Severity::High,
        "code slices keep the auditor's grade"
    );
}

#[test]
fn low_confidence_benign_verdict_is_ignored() {
    let slices = vec![slice("s0", "a.js", 1, 10, false)];
    let mut findings = vec![finding(
        "AST-TAINT-EXFIL-001",
        "a.js",
        3,
        4,
        Severity::Critical,
    )];
    let outcome = LlmAuditOutcome {
        findings: vec![],
        slice_verdicts: vec![SliceVerdictSummary {
            slice_id: "s0".into(),
            slice_file_path: "a.js".into(),
            is_malicious_or_vulnerable: false,
            classification: "benign".into(),
            confidence: Confidence::Low,
        }],
        completed: true,
        usage: TokenSpend::default(),
        last_error: None,
    };
    assert_eq!(
        apply_benign_vetoes(&mut findings, &slices, &outcome, Confidence::Medium),
        0
    );
}
