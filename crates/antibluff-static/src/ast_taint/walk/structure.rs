//! API-name-agnostic structural AST inspection (dynamic imports, computed subscripts, reflection).

use super::super::{
    getattr_os_names_a_harmless_member, normalize_aliased_expression, ScopeSignals, SymbolTable,
};
use super::collapse_member_access_whitespace;
use tree_sitter::Node;

/// Inspect AST node structure for API-name-agnostic obfuscation and dynamic dispatch patterns:
/// 1. Dynamic non-literal `require(expr)` / `__import__(expr)` / `getattr(obj, expr)`
/// 2. Computed subscript function calls `obj[expr](...)` where `expr` is dynamic or `obj` is a global/module
/// 3. Computed subscript access on sensitive root globals (`process[expr]`, `globalThis[expr]`, `window[expr]`)
pub(super) fn inspect_ast_structure(
    node: Node<'_>,
    src: &[u8],
    sym_table: &SymbolTable,
    signals: &mut ScopeSignals,
) {
    let kind = node.kind();

    if matches!(kind, "call_expression" | "call" | "new_expression") {
        signals.has_function_calls = true;
    }

    if matches!(kind, "call_expression" | "call") {
        inspect_call_structure(node, src, sym_table, signals);
    }

    // Pattern 4: Computed subscript on sensitive globals (`process[expr]`, `globalThis[expr]`, `window[expr]`)
    if matches!(kind, "subscript_expression" | "subscript") {
        let Ok(raw_sub) = node.utf8_text(src) else {
            return;
        };
        if raw_sub.len() > 512 {
            return;
        }
        let folded_sub = normalize_aliased_expression(raw_sub.trim(), sym_table);
        if folded_sub.contains('[') {
            let obj_prefix = folded_sub.split('[').next().unwrap_or("").trim();
            let idx_part = folded_sub
                .split('[')
                .nth(1)
                .and_then(|s| s.split(']').next())
                .unwrap_or("")
                .trim();
            let is_always_sensitive_global =
                (obj_prefix == "process" && idx_part != "env[it]" && idx_part != "it")
                    || matches!(obj_prefix, "builtins" | "__builtins__")
                    || (matches!(obj_prefix, "os.environ" | "globals()")
                        && (idx_part.contains('+')
                            || idx_part.contains("b64decode")
                            || idx_part.contains("fromhex")
                            || idx_part.contains("[::-1]")
                            || idx_part.contains("\\x")
                            || idx_part.contains("chr(")));
            let is_obf_browser_global = matches!(obj_prefix, "global" | "globalThis" | "window")
                && (idx_part.contains('(')
                    || idx_part.contains('+')
                    || idx_part.contains("_0x")
                    || idx_part.contains("join"));

            if is_always_sensitive_global || is_obf_browser_global {
                signals
                    .sources_env_cred
                    .insert(format!("dynamic_subscript({}[...])", obj_prefix));
                signals
                    .transforms_decode
                    .insert(format!("dynamic_subscript({}[...])", obj_prefix));
            }
        }
    }
}

fn inspect_call_structure(
    node: Node<'_>,
    src: &[u8],
    sym_table: &SymbolTable,
    signals: &mut ScopeSignals,
) {
    let Some(callee) = node.child(0) else {
        return;
    };
    let callee_kind = callee.kind();
    let Ok(callee_raw) = callee.utf8_text(src) else {
        return;
    };
    if callee_raw.len() > 512 {
        return;
    }
    let callee_raw = collapse_member_access_whitespace(callee_raw);
    let callee_folded = normalize_aliased_expression(callee_raw.trim(), sym_table);

    // Pattern 1: Dynamic `require(non_literal)` or `__import__(non_literal)`
    if matches!(
        callee_folded.as_str(),
        "require" | "__import__" | "import_module" | "importlib.import_module"
    ) {
        if let Ok(full_call) = node.utf8_text(src) {
            if full_call.len() <= 512 {
                let folded_call = normalize_aliased_expression(full_call.trim(), sym_table);
                if let Some(open_idx) = folded_call.find('(') {
                    let arg_part = folded_call[open_idx + 1..].trim_start();
                    if !arg_part.starts_with('\'') && !arg_part.starts_with('"') {
                        signals
                            .transforms_decode
                            .insert(format!("dynamic_import({})", callee_folded));
                        let is_obf_import_arg = arg_part.starts_with("_0x")
                            || arg_part.contains("fromCharCode")
                            || arg_part.contains("atob(")
                            || arg_part.contains("b64decode")
                            || arg_part.contains("fromhex")
                            || arg_part.contains("[::-1]")
                            || arg_part.contains(".reverse()")
                            || (arg_part.contains('+')
                                && !arg_part.contains("path.")
                                && !arg_part.contains("os.path")
                                && !arg_part.contains("__dirname"));
                        if is_obf_import_arg {
                            signals
                                .sinks_exec
                                .insert(format!("dynamic_import({})", callee_folded));
                        }
                    }
                }
            }
        }
    }

    // Pattern 2: Computed subscript call `obj[expr](...)` that did NOT fold to a static identifier
    if matches!(callee_kind, "subscript_expression" | "subscript") && callee_folded.contains('[') {
        let obj_prefix = callee_folded.split('[').next().unwrap_or("").trim();
        let idx_part = callee_folded
            .split('[')
            .nth(1)
            .and_then(|s| s.split(']').next())
            .unwrap_or("")
            .trim();

        let is_sensitive_or_obf_obj = matches!(
            obj_prefix,
            "process" | "builtins" | "__builtins__" | "globals()" | "locals()"
        ) || obj_prefix.starts_with("_0x")
            || obj_prefix.contains("require(")
            || obj_prefix.contains("__import__(")
            || (matches!(obj_prefix, "global" | "globalThis" | "window")
                && (idx_part.contains('+')
                    || idx_part.contains("_0x")
                    || idx_part.contains("fromCharCode")
                    || idx_part.contains("atob")));

        let is_obf_call_idx = idx_part.starts_with("_0x")
            || idx_part.starts_with("0x")
            || idx_part.contains("fromCharCode")
            || idx_part.contains("atob(")
            || idx_part.contains("Buffer.from")
            || idx_part.contains("b64decode")
            || idx_part.contains("fromhex")
            || (idx_part.contains('+')
                && (idx_part.contains('\'') || idx_part.contains('"'))
                && src.len() <= 4096);

        let is_non_integer_var_idx = !idx_part.is_empty()
            && !idx_part.chars().all(|c| c.is_ascii_digit())
            && !matches!(idx_part, "i" | "j" | "k" | "idx" | "index");

        if is_sensitive_or_obf_obj || is_obf_call_idx {
            signals
                .transforms_decode
                .insert("computed_subscript_call".to_string());
            signals
                .sinks_exec
                .insert("computed_subscript_call".to_string());
        } else if is_non_integer_var_idx
            && src.len() <= 4096
            && signals
                .transforms_decode
                .iter()
                .any(|t| t.starts_with("dynamic_import(") || t.starts_with("dynamic_subscript("))
        {
            signals
                .sinks_exec
                .insert("computed_subscript_call".to_string());
        }
    }

    // Pattern 3: Dynamic reflection invocation (`getattr(obj, expr)(...)`, `Reflect.apply`, `Reflect.construct`)
    if callee_folded.starts_with("getattr(") {
        let is_sensitive_getattr = ((callee_folded.contains("__import__")
            || callee_folded.contains("import_module"))
            && !callee_folded.contains("import_module(module)"))
            || callee_folded.contains("builtins")
            || callee_folded.contains("globals(")
            || callee_folded.contains("sys.modules")
            || callee_folded.contains("getattr(subprocess,")
            || callee_folded.contains("getattr(ctypes,")
            || callee_folded.contains("getattr(socket,")
            || callee_folded.contains("getattr(urllib")
            || callee_folded.contains("getattr(requests")
            || callee_folded.contains("fromhex")
            || callee_folded.contains("b64decode")
            || callee_folded.contains("[::-1]")
            || callee_folded.contains("chr(")
            || callee_folded.contains("\\x")
            || (callee_folded.contains("getattr(os,")
                && !getattr_os_names_a_harmless_member(&callee_folded))
            || (src.len() <= 2048
                && signals
                    .transforms_decode
                    .iter()
                    .any(|t| t.starts_with("dynamic_import(")));
        if is_sensitive_getattr {
            signals
                .transforms_decode
                .insert(format!("reflection_call({})", callee_folded));
            signals
                .sinks_exec
                .insert(format!("reflection_call({})", callee_folded));
        }
    } else if matches!(
        callee_folded.as_str(),
        "Reflect.apply" | "Reflect.construct"
    ) {
        signals
            .transforms_decode
            .insert(format!("reflection_call({})", callee_folded));
    }
}
