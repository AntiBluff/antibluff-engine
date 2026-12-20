//! AST-structural detection of dynamic `Function` constructor loaders and concealed payloads.

use super::{
    collect_dynamic_function_invocations, truncate_snippet, AstAnalysisOutput,
    CJS_GLOBAL_PARAM_NAMES,
};
use antibluff_core::{Confidence, DetectionEngine, FileKind, Finding, Severity, ThreatCategory};
use tree_sitter::Node;

pub(super) fn detect_dynamic_function_loaders(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
    root: Node<'_>,
    src_bytes: &[u8],
    is_test_or_example: bool,
    out: &mut AstAnalysisOutput,
) {
    if is_test_or_example || !matches!(kind, FileKind::JavaScript | FileKind::TypeScript) {
        return;
    }

    let mut invocations = Vec::new();
    collect_dynamic_function_invocations(root, src_bytes, &mut invocations);
    let mut emitted_loaders = 0usize;
    for inv in &invocations {
        let loader_globals = inv.params_are_string_literals
            && inv
                .param_literals
                .iter()
                .any(|p| CJS_GLOBAL_PARAM_NAMES.contains(&p.as_str()));
        let concealed_payload = inv.params_are_string_literals
            && inv.body_is_literal
            && inv.body_chars >= 2048
            && inv.body_escapes >= 32
            && !inv.body_starts_like_source;
        if !(loader_globals || concealed_payload) {
            continue;
        }
        let visible_source_body =
            inv.body_is_literal && inv.body_starts_like_source && inv.body_escapes < 32;
        let sandboxed_module_idiom =
            loader_globals && !concealed_payload && (!inv.body_is_literal || visible_source_body);
        if emitted_loaders >= 2 {
            break;
        }
        emitted_loaders += 1;
        let (title, description, category) = if sandboxed_module_idiom {
            (
                "Sandboxed Module Evaluation Idiom: Function Constructor with CommonJS/Node Globals and Non-Concealed Body".to_string(),
                format!(
                    "Script '{}' constructs a Function whose parameters name CommonJS/Node globals [{}] and whose body is not concealed: it is a local variable or a visible source literal, the documented sandboxed-module idiom used by module wrappers and snapshot populators. Reported as context; the concealed-payload loader shape (a body that does not read as source) keeps the Critical grade.",
                    relative_path,
                    inv.param_literals.join(", ")
                ),
                ThreatCategory::InstallHookExecution,
            )
        } else if loader_globals {
            (
                "Dynamically Constructed Function with Injected CommonJS/Node Globals".to_string(),
                format!(
                    "Script '{}' constructs a Function at runtime whose parameters are string literals naming CommonJS/Node globals [{}], injecting them into the executed body — the signature of a multi-stage decoded/fetched payload loader. Detected structurally, so formatting, quoting, and parameter naming cannot evade it.",
                    relative_path,
                    inv.param_literals.join(", ")
                ),
                ThreatCategory::RemoteControlC2,
            )
        } else {
            (
                "Function Constructor Executing an Escape-Encoded Concealed Payload".to_string(),
                format!(
                    "Script '{}' constructs a Function whose body is a string literal of {} characters dominated by {} escape sequences — code concealed inside an encoded string-table payload rather than shipped as source.",
                    relative_path, inv.body_chars, inv.body_escapes
                ),
                ThreatCategory::BackdoorObfuscation,
            )
        };
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title,
            description,
            severity: if sandboxed_module_idiom {
                Severity::Medium
            } else {
                Severity::Critical
            },
            confidence: if sandboxed_module_idiom {
                Confidence::Medium
            } else {
                Confidence::High
            },
            category,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(inv.start_line),
            end_line: Some(inv.end_line),
            evidence_snippet: Some(truncate_snippet(source_code, 240)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-94".to_string(), "CWE-506".to_string()],
            remediation: Some(
                "Decode and inspect the constructed function body before trusting this package."
                    .to_string(),
            ),
        });
    }
}
