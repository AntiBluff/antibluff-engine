//! Diagnostic-call detection so URLs in logs/errors are not treated as endpoints.

use tree_sitter::Node;

/// Callee names whose string arguments are user-facing diagnostics (log lines, error messages,
/// warnings, help text). URLs inside them are documentation, not endpoints.
pub(crate) fn is_diagnostic_callee(callee: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    let last = c.rsplit('.').next().unwrap_or(&c);
    c == "print"
        || c == "println"
        || c == "eprintln"
        || c.starts_with("console.")
        || c.starts_with("logger")
        || c.starts_with("logging.")
        || c.starts_with("log.")
        || c == "warnings.warn"
        || c == "sys.stderr.write"
        || c == "sys.stdout.write"
        || c == "click.echo"
        || c == "click.secho"
        || c.ends_with(".logger")
        || matches!(
            last,
            "warn" | "warning" | "error" | "info" | "debug" | "trace" | "fatal" | "log"
        )
        || last.ends_with("error")
        || last.ends_with("exception")
        || last.ends_with("warning")
}

/// Whether a call node is itself a diagnostic call (`console.log(...)`, `logger.info(...)`,
/// `new Error(...)`, `raise ValueError(...)`).
pub(crate) fn call_is_diagnostic(node: Node<'_>, src: &[u8]) -> bool {
    let kind = node.kind();
    if !matches!(kind, "call_expression" | "call" | "new_expression") {
        return false;
    }
    let callee = node
        .child_by_field_name("function")
        .or_else(|| node.child_by_field_name("constructor"))
        .or_else(|| node.child(0));
    callee
        .and_then(|c| c.utf8_text(src).ok())
        .is_some_and(is_diagnostic_callee)
}

/// Whether a string literal node is an argument of a diagnostic call or a `throw`/`raise`.
pub(crate) fn string_in_diagnostic_context(node: Node<'_>, src: &[u8]) -> bool {
    let mut cur = node.parent();
    let mut depth = 0;
    while let Some(p) = cur {
        if depth > 6 {
            return false;
        }
        match p.kind() {
            "throw_statement" | "raise_statement" => return true,
            "call_expression" | "call" | "new_expression" => return call_is_diagnostic(p, src),
            "arguments"
            | "argument_list"
            | "template_string"
            | "template_substitution"
            | "string"
            | "string_content"
            | "interpolation"
            | "concatenated_string"
            | "binary_expression"
            | "binary_operator"
            | "parenthesized_expression"
            | "keyword_argument"
            | "conditional_expression"
            | "ternary_expression" => {}
            _ => return false,
        }
        cur = p.parent();
        depth += 1;
    }
    false
}
