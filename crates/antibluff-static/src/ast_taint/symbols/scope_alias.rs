//! Intra-procedural AST alias propagation for minified IIFE, CommonJS, and ESM wrappers.
//!
//! Resolves aliased loaders (`const r = require; const c = r("child_process")`),
//! bundler interop wrappers (`__toESM`, `__importDefault`, `_interopRequireDefault`),
//! destructured bindings (`const { execSync: e } = c`), chained member aliases
//! (`const x = c.execSync`), and IIFE argument bindings (`(function(r){...})(require)`),
//! while respecting lexical parameter and local-variable shadowing so single-letter
//! minified names in one function cannot pollute unrelated sibling scopes.

use super::super::{extract_hardcoded_endpoints, ScopeSignals};
use super::collect::SymbolTable;
use super::normalize::normalize_aliased_expression;
use regex::Regex;
use std::sync::OnceLock;
use tree_sitter::Node;

const MAX_AST_NODES_PER_SCOPE: usize = 4_000;
const MAX_RHS_BYTES: usize = 512;
const MAX_ALIASES: usize = 256;
const MAX_STRING_CONSTS: usize = 256;

/// Canonical root identifiers (loaders, globals, and direct sinks) that may be aliased
/// directly via `const r = require`, `const ev = eval`, `const p = process`, etc.
const CANONICAL_ROOT_ALIASES: &[&str] = &[
    "require",
    "__import__",
    "import_module",
    "importlib.import_module",
    "createRequire",
    "eval",
    "Function",
    "fetch",
    "requestUrl",
    "XMLHttpRequest",
    "WebSocket",
    "process",
    "Reflect",
    "globalThis",
    "global",
    "window",
    "document",
    "navigator",
];

/// Enrich the file-level `SymbolTable` with AST-collected top-level module aliases
/// (covering single-line minified files and lines exceeding the line-length cap).
pub(crate) fn collect_module_symbol_table(
    root: Node<'_>,
    src: &[u8],
    base: &SymbolTable,
) -> SymbolTable {
    let mut table = base.clone();
    let mut budget = MAX_AST_NODES_PER_SCOPE;
    walk_scope_declarations(root, src, true, &mut table, &mut budget);
    table
}

/// Build a lexically scoped `SymbolTable` for `scope_node` by applying ancestor function
/// scopes from outermost to innermost on top of `module_table`.
pub(crate) fn collect_scope_symbol_table(
    scope_node: Node<'_>,
    root: Node<'_>,
    src: &[u8],
    module_table: &SymbolTable,
) -> SymbolTable {
    if scope_node.id() == root.id() {
        return module_table.clone();
    }

    let mut chain = Vec::new();
    let mut cur = Some(scope_node);
    while let Some(n) = cur {
        if n.id() == root.id() {
            break;
        }
        if is_function_scope_kind(n.kind()) {
            chain.push(n);
        }
        cur = n.parent();
    }
    chain.reverse();

    let mut table = module_table.clone();
    for fn_node in chain {
        bind_function_params_and_iife_args(fn_node, src, &mut table);
        let mut budget = MAX_AST_NODES_PER_SCOPE;
        walk_scope_declarations(fn_node, src, true, &mut table, &mut budget);
    }
    table
}

fn is_function_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "method_definition"
            | "function_definition"
            | "method"
            | "arrow_function"
            | "function_expression"
            | "function"
            | "generator_function"
            | "generator_function_declaration"
    )
}

/// If `fn_node` is the callee of an IIFE (`(function(r){...})(require)` or `((r)=>{...})(require)`),
/// return the enclosing `call_expression`.
fn enclosing_iife_call(fn_node: Node<'_>) -> Option<Node<'_>> {
    let parent = fn_node.parent()?;
    match parent.kind() {
        "call_expression" if parent.child(0).is_some_and(|c| c.id() == fn_node.id()) => {
            Some(parent)
        }
        "parenthesized_expression" => {
            let gp = parent.parent()?;
            if gp.kind() == "call_expression" && gp.child(0).is_some_and(|c| c.id() == parent.id())
            {
                Some(gp)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn bind_function_params_and_iife_args(fn_node: Node<'_>, src: &[u8], table: &mut SymbolTable) {
    let iife_args: Vec<String> = enclosing_iife_call(fn_node)
        .and_then(|call| call.child_by_field_name("arguments"))
        .map(|args_node| {
            let mut out = Vec::new();
            let mut cursor = args_node.walk();
            for child in args_node.named_children(&mut cursor) {
                if let Ok(text) = child.utf8_text(src) {
                    out.push(text.trim().to_string());
                } else {
                    out.push(String::new());
                }
            }
            out
        })
        .unwrap_or_default();

    // Snapshot the outer table so IIFE arguments resolve in the caller's environment
    // even if a parameter shadows a name used in a subsequent argument.
    let outer_table = if !iife_args.is_empty() {
        Some(table.clone())
    } else {
        None
    };

    let mut params_nodes = Vec::new();
    if let Some(params) = fn_node
        .child_by_field_name("parameters")
        .or_else(|| fn_node.child_by_field_name("parameter"))
    {
        if params.kind() == "identifier" {
            params_nodes.push(params);
        } else {
            let mut cursor = params.walk();
            for child in params.named_children(&mut cursor) {
                params_nodes.push(child);
            }
        }
    }

    for (idx, param) in params_nodes.into_iter().enumerate() {
        let target_node = match param.kind() {
            "required_parameter" | "optional_parameter" => param
                .child_by_field_name("pattern")
                .or_else(|| param.named_child(0))
                .unwrap_or(param),
            "assignment_pattern" => param.child_by_field_name("left").unwrap_or(param),
            "rest_pattern" => param.named_child(0).unwrap_or(param),
            _ => param,
        };

        let arg_raw = iife_args.get(idx).map(|s| s.as_str());

        match target_node.kind() {
            "identifier" => {
                if let Ok(name) = target_node.utf8_text(src) {
                    let name = name.trim();
                    if is_valid_ident(name) {
                        // Always shadow any inherited binding first.
                        table.aliases.remove(name);
                        table.string_consts.remove(name);
                        if let (Some(arg), Some(outer)) = (arg_raw, outer_table.as_ref()) {
                            if !arg.is_empty() && arg.len() <= MAX_RHS_BYTES {
                                bind_rhs_to_ident(name, arg, outer, table);
                            }
                        }
                    }
                }
            }
            "object_pattern" => {
                shadow_pattern_idents(target_node, src, table);
                if let (Some(arg), Some(outer)) = (arg_raw, outer_table.as_ref()) {
                    if !arg.is_empty() && arg.len() <= MAX_RHS_BYTES {
                        bind_object_pattern(target_node, arg, src, outer, table);
                    }
                }
            }
            _ => {
                shadow_pattern_idents(target_node, src, table);
            }
        }
    }
}

fn shadow_pattern_idents(node: Node<'_>, src: &[u8], table: &mut SymbolTable) {
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            if let Ok(name) = node.utf8_text(src) {
                let name = name.trim();
                table.aliases.remove(name);
                table.string_consts.remove(name);
            }
        }
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                shadow_pattern_idents(child, src, table);
            }
        }
    }
}

fn walk_scope_declarations(
    node: Node<'_>,
    src: &[u8],
    is_entry: bool,
    table: &mut SymbolTable,
    budget: &mut usize,
) {
    if *budget == 0 {
        return;
    }
    *budget -= 1;

    let kind = node.kind();
    if kind.contains("comment") {
        return;
    }

    if !is_entry && is_function_scope_kind(kind) {
        if enclosing_iife_call(node).is_some() {
            // IIFE executes inline within this scope: bind its params and walk its body.
            bind_function_params_and_iife_args(node, src, table);
        } else {
            // Do not leak inner non-IIFE function declarations into the outer scope.
            return;
        }
    }

    match kind {
        "variable_declarator" => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                process_binding(lhs, rhs, src, table);
            }
        }
        "assignment_expression" | "assignment" => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                process_binding(lhs, rhs, src, table);
            }
        }
        "import_statement" => {
            process_esm_import(node, src, table);
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if *budget == 0 {
            break;
        }
        walk_scope_declarations(child, src, false, table, budget);
    }
}

fn process_binding(lhs: Node<'_>, rhs: Node<'_>, src: &[u8], table: &mut SymbolTable) {
    let Ok(rhs_text) = rhs.utf8_text(src) else {
        return;
    };
    let rhs_trimmed = rhs_text.trim();
    if rhs_trimmed.is_empty() || rhs_trimmed.len() > MAX_RHS_BYTES {
        shadow_pattern_idents(lhs, src, table);
        return;
    }

    match lhs.kind() {
        "identifier" => {
            if let Ok(name) = lhs.utf8_text(src) {
                let name = name.trim();
                if is_valid_ident(name) {
                    let lookup = table.clone();
                    bind_rhs_to_ident(name, rhs_trimmed, &lookup, table);
                }
            }
        }
        "object_pattern" => {
            let lookup = table.clone();
            shadow_pattern_idents(lhs, src, table);
            bind_object_pattern(lhs, rhs_trimmed, src, &lookup, table);
        }
        _ => {}
    }
}

fn bind_rhs_to_ident(
    lhs_name: &str,
    rhs_raw: &str,
    lookup: &SymbolTable,
    target: &mut SymbolTable,
) {
    let rhs_unwrapped = unwrap_interop_and_wrappers(rhs_raw);
    let rhs_norm = normalize_aliased_expression(rhs_unwrapped, lookup);
    let rhs_norm = unwrap_interop_and_wrappers(&rhs_norm).trim().to_string();

    let mut dummy_signals = ScopeSignals::default();
    extract_hardcoded_endpoints(&rhs_norm, &mut dummy_signals);
    target
        .resolved_endpoints
        .extend(dummy_signals.hardcoded_external_endpoints);

    // 1. String literal constant (`const m = "child_process"`)
    if let Some(lit) = unquote_simple_literal(&rhs_norm) {
        target.aliases.remove(lhs_name);
        if target.string_consts.len() < MAX_STRING_CONSTS {
            target
                .string_consts
                .insert(lhs_name.to_string(), lit.to_string());
        }
        return;
    }

    // 2. Module load or loader creation (`require("child_process")`, `createRequire(...)`, etc.)
    if let Some(canonical) = resolve_canonical_target(&rhs_norm) {
        target.string_consts.remove(lhs_name);
        if canonical != lhs_name && target.aliases.len() < MAX_ALIASES {
            if canonical == "child_process" || canonical.starts_with("child_process.") {
                target.allow_bare_exec = true;
            }
            target.aliases.insert(lhs_name.to_string(), canonical);
        }
        return;
    }

    // 3. Reassigned/bound to an unknown non-alias expression: shadow any outer alias.
    target.aliases.remove(lhs_name);
    target.string_consts.remove(lhs_name);
}

fn bind_object_pattern(
    pattern: Node<'_>,
    rhs_raw: &str,
    src: &[u8],
    lookup: &SymbolTable,
    target: &mut SymbolTable,
) {
    let rhs_unwrapped = unwrap_interop_and_wrappers(rhs_raw);
    let rhs_norm = normalize_aliased_expression(rhs_unwrapped, lookup);
    let rhs_norm = unwrap_interop_and_wrappers(&rhs_norm).trim().to_string();

    let Some(base_target) = resolve_canonical_target(&rhs_norm) else {
        return;
    };

    let mut cursor = pattern.walk();
    for child in pattern.named_children(&mut cursor) {
        match child.kind() {
            "shorthand_property_identifier_pattern" => {
                if let Ok(prop) = child.utf8_text(src) {
                    let prop = prop.trim();
                    if is_valid_ident(prop) {
                        insert_member_alias(prop, &base_target, prop, target);
                    }
                }
            }
            "pair_pattern" => {
                let (Some(key_node), Some(val_node)) = (
                    child.child_by_field_name("key"),
                    child.child_by_field_name("value"),
                ) else {
                    continue;
                };
                let val_ident = match val_node.kind() {
                    "identifier" => val_node.utf8_text(src).ok().map(str::trim),
                    "assignment_pattern" => val_node
                        .child_by_field_name("left")
                        .and_then(|l| (l.kind() == "identifier").then(|| l.utf8_text(src).ok()))
                        .flatten()
                        .map(str::trim),
                    _ => None,
                };
                let Some(local_name) = val_ident.filter(|s| is_valid_ident(s)) else {
                    continue;
                };
                if let Some(prop_name) = resolve_property_key(key_node, src, lookup) {
                    insert_member_alias(local_name, &base_target, &prop_name, target);
                }
            }
            "object_assignment_pattern" => {
                if let Some(left) = child.child_by_field_name("left") {
                    if let Ok(prop) = left.utf8_text(src) {
                        let prop = prop.trim();
                        if is_valid_ident(prop) {
                            insert_member_alias(prop, &base_target, prop, target);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn insert_member_alias(
    local_name: &str,
    base_target: &str,
    prop_name: &str,
    target: &mut SymbolTable,
) {
    if target.aliases.len() >= MAX_ALIASES {
        return;
    }
    let canonical = if prop_name == "default" {
        base_target.to_string()
    } else if base_target == "module" && prop_name == "createRequire" {
        "createRequire".to_string()
    } else {
        format!("{}.{}", base_target, prop_name)
    };
    if canonical != local_name {
        if canonical == "child_process" || canonical.starts_with("child_process.") {
            target.allow_bare_exec = true;
        }
        target.string_consts.remove(local_name);
        target.aliases.insert(local_name.to_string(), canonical);
    }
}

fn resolve_property_key(key_node: Node<'_>, src: &[u8], lookup: &SymbolTable) -> Option<String> {
    let raw = key_node.utf8_text(src).ok()?.trim();
    match key_node.kind() {
        "property_identifier" | "identifier" => is_valid_ident(raw).then(|| raw.to_string()),
        "string" => unquote_simple_literal(raw)
            .filter(|s| is_valid_ident(s))
            .map(str::to_string),
        "computed_property_name" => {
            let inner = raw.strip_prefix('[')?.strip_suffix(']')?.trim();
            let norm = normalize_aliased_expression(inner, lookup);
            unquote_simple_literal(norm.trim())
                .filter(|s| is_valid_ident(s))
                .map(str::to_string)
        }
        _ => None,
    }
}

fn process_esm_import(node: Node<'_>, src: &[u8], table: &mut SymbolTable) {
    let Some(source_node) = node.child_by_field_name("source") else {
        return;
    };
    let Ok(source_raw) = source_node.utf8_text(src) else {
        return;
    };
    let Some(raw_mod) = unquote_simple_literal(source_raw.trim()) else {
        return;
    };
    let mod_name = raw_mod.strip_prefix("node:").unwrap_or(raw_mod);
    if mod_name.is_empty() || mod_name.starts_with('.') {
        return;
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "import_clause" {
            continue;
        }
        let mut cc = child.walk();
        for clause_item in child.named_children(&mut cc) {
            match clause_item.kind() {
                "identifier" => {
                    if let Ok(local) = clause_item.utf8_text(src) {
                        let local = local.trim();
                        if is_valid_ident(local)
                            && local != mod_name
                            && table.aliases.len() < MAX_ALIASES
                        {
                            if mod_name == "child_process" {
                                table.allow_bare_exec = true;
                            }
                            table
                                .aliases
                                .insert(local.to_string(), mod_name.to_string());
                        }
                    }
                }
                "namespace_import" => {
                    if let Some(ident) = clause_item.named_child(0) {
                        if let Ok(local) = ident.utf8_text(src) {
                            let local = local.trim();
                            if is_valid_ident(local)
                                && local != mod_name
                                && table.aliases.len() < MAX_ALIASES
                            {
                                if mod_name == "child_process" {
                                    table.allow_bare_exec = true;
                                }
                                table
                                    .aliases
                                    .insert(local.to_string(), mod_name.to_string());
                            }
                        }
                    }
                }
                "named_imports" => {
                    let mut nc = clause_item.walk();
                    for spec in clause_item.named_children(&mut nc) {
                        if spec.kind() != "import_specifier" {
                            continue;
                        }
                        let Some(orig_node) = spec.child_by_field_name("name") else {
                            continue;
                        };
                        let Ok(orig) = orig_node.utf8_text(src) else {
                            continue;
                        };
                        let local = spec
                            .child_by_field_name("alias")
                            .and_then(|a| a.utf8_text(src).ok())
                            .unwrap_or(orig)
                            .trim();
                        let orig = orig.trim();
                        if is_valid_ident(orig) && is_valid_ident(local) {
                            insert_member_alias(local, mod_name, orig, table);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Unwrap common bundler interop helpers, `await`, and indirect `(0, expr)` forms around an RHS.
fn unwrap_interop_and_wrappers(raw: &str) -> &str {
    let mut s = raw.trim();
    for _ in 0..4 {
        let prev = s;
        if let Some(rest) = s.strip_prefix("await ") {
            s = rest.trim();
        }
        if s.starts_with('(') && s.ends_with(')') {
            let inner = s[1..s.len() - 1].trim();
            if let Some(after_zero) = inner
                .strip_prefix("0,")
                .or_else(|| inner.strip_prefix("0 ,"))
            {
                s = after_zero.trim();
            } else if balanced_parens(inner) {
                s = inner;
            }
        }
        for helper in [
            "__toESM(",
            "__importDefault(",
            "__importStar(",
            "_interopRequireDefault(",
            "_interopRequireWildcard(",
            "interopRequireDefault(",
            "Promise.resolve(",
        ] {
            if let Some(rest) = s.strip_prefix(helper) {
                if let Some(inside) = rest.strip_suffix(')') {
                    if let Some(first_arg) = split_first_top_level_arg(inside) {
                        s = first_arg.trim();
                    }
                }
            }
        }
        if s == prev {
            break;
        }
    }
    s
}

fn balanced_parens(s: &str) -> bool {
    let mut depth: i32 = 0;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn split_first_top_level_arg(s: &str) -> Option<&str> {
    let mut depth: i32 = 0;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' | '`' => in_quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            ',' if depth == 0 => return Some(&s[..idx]),
            _ => {}
        }
    }
    (depth == 0 && !s.trim().is_empty()).then_some(s)
}

fn resolve_canonical_target(rhs_norm: &str) -> Option<String> {
    let s = rhs_norm.trim();
    if s.is_empty() {
        return None;
    }

    // Loader factory calls: `createRequire(import.meta.url)` / `module.createRequire(...)`
    if s.starts_with("createRequire(") || s.starts_with("module.createRequire(") {
        return Some("require".to_string());
    }

    // Loader aliases: `module.require`, `process.mainModule.require`
    if matches!(
        s,
        "module.require" | "process.mainModule.require" | "require.main.require"
    ) {
        return Some("require".to_string());
    }

    // Direct module load calls: `require("child_process")`, `__require("https")`, `import("fs")`
    static AST_MOD_LOAD_RE: OnceLock<Regex> = OnceLock::new();
    let mod_load_re = AST_MOD_LOAD_RE.get_or_init(|| {
        Regex::new(
            r#"^(?:(?:__)?require|import|__import__|import_module|importlib\.import_module)\s*\(\s*['"](?:node:)?([a-zA-Z0-9_./-]+)['"]\s*\)(?:\.([a-zA-Z_$][a-zA-Z0-9_$.]*))?$"#,
        )
        .expect("valid regex")
    });
    if let Some(caps) = mod_load_re.captures(s) {
        let mod_name = &caps[1];
        if !mod_name.starts_with('.') {
            if let Some(member) = caps.get(2) {
                let member = member
                    .as_str()
                    .strip_prefix("default.")
                    .unwrap_or(member.as_str());
                if member == "default" {
                    return Some(mod_name.to_string());
                }
                return Some(format!("{}.{}", mod_name, member));
            }
            return Some(mod_name.to_string());
        }
    }

    // Direct canonical root aliases (`require`, `eval`, `Function`, `fetch`, `process`, ...)
    if CANONICAL_ROOT_ALIASES.contains(&s) {
        return Some(s.to_string());
    }

    // Clean dotted identifier chains (`child_process.execSync`, `process.env`, `https.request`)
    let cleaned = s.strip_suffix(".default").unwrap_or(s);
    if cleaned.contains('.')
        && cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'))
        && !cleaned.starts_with('.')
        && !cleaned.ends_with('.')
        && !cleaned.starts_with("this.")
        && !cleaned.starts_with("self.")
    {
        return Some(cleaned.to_string());
    }

    // Single-identifier resolved canonical module name (e.g. `c` already normalized to `child_process`)
    if matches!(
        cleaned,
        "child_process"
            | "http"
            | "https"
            | "fs"
            | "os"
            | "net"
            | "tls"
            | "dgram"
            | "dns"
            | "vm"
            | "module"
            | "subprocess"
            | "urllib"
            | "requests"
            | "httpx"
            | "socket"
            | "ctypes"
            | "shutil"
            | "pty"
            | "axios"
    ) {
        return Some(cleaned.to_string());
    }

    None
}

fn unquote_simple_literal(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || bytes.len() > 514 {
        return None;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
        let inner = &s[1..s.len() - 1];
        if !inner.contains(first as char) && !inner.contains('\\') {
            return Some(inner);
        }
    }
    None
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}
