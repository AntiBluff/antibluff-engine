//! Structural detection of dynamic `Function` constructor invocations.

use tree_sitter::Node;

/// One dynamically-constructed function invocation found in the AST:
/// `new Function(...)`, `Function(...)`, or `Function.constructor(...)`.
/// Collected structurally, so it is immune to formatting (newlines/spaces), quoting style,
/// and parameter naming — the exact evasions that defeat raw substring checks.
pub(crate) struct DynamicFunctionInvocation {
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) param_literals: Vec<String>,
    pub(crate) params_are_string_literals: bool,
    pub(crate) body_is_literal: bool,
    pub(crate) body_chars: usize,
    pub(crate) body_escapes: usize,
    pub(crate) body_starts_like_source: bool,
}

/// CommonJS / Node globals that a constructed loader injects as parameter names.
pub(crate) const CJS_GLOBAL_PARAM_NAMES: &[&str] = &[
    "require",
    "module",
    "exports",
    "process",
    "global",
    "globalThis",
    "__dirname",
    "__filename",
    "Buffer",
];

pub(crate) fn is_function_constructor_callee(callee: Node<'_>, src: &[u8]) -> bool {
    let mut c = callee;
    while c.kind() == "parenthesized_expression" {
        let Some(inner) = c.child(0) else {
            return false;
        };
        c = inner;
    }
    match c.kind() {
        "identifier" => c.utf8_text(src).is_ok_and(|t| t == "Function"),
        "member_expression" | "subscript_expression" => {
            let prop_is_constructor = c
                .child_by_field_name("property")
                .and_then(|p| p.utf8_text(src).ok())
                .is_some_and(|p| {
                    p == "constructor" || p == "\"constructor\"" || p == "'constructor'"
                });
            let obj_text = c
                .child_by_field_name("object")
                .and_then(|o| o.utf8_text(src).ok())
                .unwrap_or_default();
            prop_is_constructor && obj_text.contains("Function")
        }
        _ => false,
    }
}

/// Count `\uXXXX` / `\xXX` escape tokens that encode an **ASCII-range** character
/// (`< 0x80`). Obfuscated Function bodies escape plain ASCII keywords and identifiers to
/// defeat pattern matching; minifiers and i18n literals escape only non-ASCII characters
/// and count zero here.
pub(crate) fn count_backslash_escapes(text: &str) -> usize {
    let b = text.as_bytes();
    let hex_val = |bytes: &[u8]| -> Option<u32> {
        let mut v: u32 = 0;
        for &c in bytes {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            v = v * 16 + d as u32;
        }
        Some(v)
    };
    let mut n = 0usize;
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b'\\' && (b[i + 1] == b'u' || b[i + 1] == b'x') {
            let is_concealing_ascii_escape = if b[i + 1] == b'u' && i + 6 <= b.len() {
                hex_val(&b[i + 2..i + 6]).is_some_and(|v| v < 0x80)
            } else if b[i + 1] == b'x' && i + 4 <= b.len() {
                hex_val(&b[i + 2..i + 4]).is_some_and(|v| v < 0x80)
            } else {
                false
            };
            if is_concealing_ascii_escape {
                n += 1;
            }
            i += if b[i + 1] == b'u' { 6 } else { 4 };
        } else {
            i += 1;
        }
    }
    n
}

pub(crate) fn collect_dynamic_function_invocations(
    node: Node<'_>,
    src: &[u8],
    out: &mut Vec<DynamicFunctionInvocation>,
) {
    let kind = node.kind();
    if matches!(kind, "call_expression" | "call" | "new_expression") {
        let callee = node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("constructor"))
            .or_else(|| node.child(0));
        if let Some(c) = callee {
            if is_function_constructor_callee(c, src) {
                if let Some(args) = node.child_by_field_name("arguments") {
                    // `arguments` includes anonymous `(`, `,`, `)` tokens; named children
                    // are exactly the argument expressions, in order.
                    let arg_nodes: Vec<Node<'_>> = args.named_children(&mut args.walk()).collect();
                    if arg_nodes.len() >= 2 {
                        let body = arg_nodes[arg_nodes.len() - 1];
                        let params = &arg_nodes[..arg_nodes.len() - 1];
                        let mut param_literals = Vec::new();
                        let mut params_are_string_literals = true;
                        for p in params {
                            if matches!(p.kind(), "string" | "template_string") {
                                if let Ok(t) = p.utf8_text(src) {
                                    param_literals.push(
                                        t.trim_start_matches(['"', '\'', '`'])
                                            .trim_end_matches(['"', '\'', '`'])
                                            .to_string(),
                                    );
                                }
                            } else {
                                params_are_string_literals = false;
                            }
                        }
                        let body_is_literal = matches!(body.kind(), "string" | "template_string");
                        let body_text = body.utf8_text(src).unwrap_or("");
                        let body_escapes = if body_is_literal {
                            count_backslash_escapes(body_text)
                        } else {
                            0
                        };
                        let body_inner = body_text
                            .trim_start_matches(['"', '\'', '`'])
                            .trim_end_matches(['"', '\'', '`']);
                        // `trim_start_matches` strips every leading quote/backtick, so a
                        // `'use strict'` / `"use strict"` prologue reaches this point with
                        // its quotes already removed — accept the bare form too.
                        let body_starts_like_source = body_inner.starts_with('{')
                            || body_inner.starts_with('\n')
                            || body_inner.starts_with("\\n")
                            || body_inner.starts_with("/*!")
                            || body_inner.starts_with("__webpack")
                            || body_inner.starts_with("var ")
                            || body_inner.starts_with("const ")
                            || body_inner.starts_with("let ")
                            || body_inner.starts_with("function")
                            || body_inner.starts_with("use strict")
                            || body_inner.starts_with("\"use strict\"")
                            || body_inner.starts_with("'use strict'");
                        out.push(DynamicFunctionInvocation {
                            start_line: node.start_position().row + 1,
                            end_line: node.end_position().row + 1,
                            param_literals,
                            params_are_string_literals,
                            body_is_literal,
                            body_chars: body_text.len(),
                            body_escapes,
                            body_starts_like_source,
                        });
                    }
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_dynamic_function_invocations(child, src, out);
    }
}
