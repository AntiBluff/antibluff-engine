mod context;
mod thresholds;
mod verdicts;

use super::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

fn finding(
    rule_id: &str,
    title: &str,
    sev: Severity,
    conf: Confidence,
    cat: ThreatCategory,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        description: String::new(),
        severity: sev,
        confidence: conf,
        category: cat,
        engine: DetectionEngine::AstTaint,
        file_path: Some("a.js".to_string()),
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: None,
        cve_ids: vec![],
        cwe_ids: vec![],
        remediation: None,
    }
}

fn at(mut f: Finding, path: &str, start: usize, end: usize, engine: DetectionEngine) -> Finding {
    f.file_path = Some(path.to_string());
    f.start_line = Some(start);
    f.end_line = Some(end);
    f.engine = engine;
    f
}
