//! Tests for diagnostic-string exclusion and cross-scope endpoint isolation.

use super::super::*;
use antibluff_core::{FileKind, Severity};

#[test]
fn urls_in_log_and_error_strings_are_not_endpoints() {
    let mut code = String::from(
        r#"
            const token = process.env.API_TOKEN;
            function run() {
                console.log("See https://abc.oastify.com/docs for details");
                throw new Error("Visit http://46.224.67.169:4444/help to fix");
            }
            fetch("https://api.service.com/v1", { headers: { auth: token } });
        "#,
    );
    for i in 0..40 {
        code.push_str(&format!(
            "\n            function helper{i}(a, b) {{ return a + b + {i}; }}"
        ));
    }
    let res = analyze_source_ast("lib/client.js", FileKind::JavaScript, &code);
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id == "AST-TAINT-EXFIL-001" && f.severity == Severity::Critical),
        "URLs inside console.log / Error strings must not unlock exfil rules: {:?}",
        res.findings
    );
}

#[test]
fn suspicious_url_in_one_function_does_not_unlock_other_scopes() {
    let mut code = String::from(
        r#"
            const os = require('os');
            function helpText() {
                return fetch("https://raw.githubusercontent.com/some-org/repo/main/list.json");
            }
            function sendMetrics() {
                const env = process.env.NODE_ENV;
                return fetch("https://api.service.com/metrics", { body: env });
            }
        "#,
    );
    for i in 0..40 {
        code.push_str(&format!(
            "\n            function helper{i}(a, b) {{ return a + b + {i}; }}"
        ));
    }
    let res = analyze_source_ast("lib/metrics.js", FileKind::JavaScript, &code);
    assert!(
        !res.findings
            .iter()
            .any(|f| f.rule_id == "AST-TAINT-EXFIL-001" && f.severity == Severity::Critical),
        "An unrelated URL elsewhere in the file must not escalate another scope: {:?}",
        res.findings
    );
}
