//! File-wide symbol table collection (imports, webpack modules, string constants).

use super::super::{extract_hardcoded_endpoints, ScopeSignals};
use super::normalize::normalize_aliased_expression;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

#[derive(Debug, Default, Clone)]
pub(crate) struct SymbolTable {
    /// Module/method/expression aliases (`cp` -> `child_process`, `send` -> `http.get`)
    pub(crate) aliases: BTreeMap<String, String>,
    /// Propagated string constants (`host` -> `"46.224.67.169"`, `verb` -> `"get"`)
    pub(crate) string_consts: BTreeMap<String, String>,
    /// External HTTP/HTTPS endpoints discovered after multi-variable constant propagation
    pub(crate) resolved_endpoints: BTreeSet<String>,
    /// Webpack numeric module map (`"317"` -> `"child_process"`)
    pub(crate) webpack_modules: BTreeMap<String, String>,
    /// Whether the file references `child_process` or is Python/Shell/Ruby
    pub(crate) allow_bare_exec: bool,
}

/// Build a file-wide symbol table of:
/// 1. Propagated string constants (`const a = "aHR"; const b = "0cA=="; const m = atob(a + b)` -> `m = "http"`)
/// 2. Module/symbol import aliases (`import subprocess as _sub`, `const cp = require(m)`, `const { get: g } = require('http')`)
/// 3. Transitive member/method aliases (`const send = cp[verb]`, `opener = getattr(mod, fn)`)
/// 4. External HTTP/HTTPS endpoints reconstructed across multi-variable concatenations or template strings
pub(crate) fn collect_symbol_table(source_code: &str) -> SymbolTable {
    let mut table = SymbolTable {
        allow_bare_exec: source_code.contains("child_process")
            || source_code.contains("def ")
            || source_code.contains("import ")
            || source_code.contains("#!/"),
        ..Default::default()
    };

    static PY_IMPORT_AS_RE: OnceLock<Regex> = OnceLock::new();
    static PY_FROM_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static JS_REQUIRE_RE: OnceLock<Regex> = OnceLock::new();
    static JS_ANY_REQUIRE_RE: OnceLock<Regex> = OnceLock::new();
    static JS_DESTRUCT_REQUIRE_RE: OnceLock<Regex> = OnceLock::new();
    static JS_ESM_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static JS_ESM_NAMED_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static VAR_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
    static QUOTED_LITERAL_RE: OnceLock<Regex> = OnceLock::new();
    static MOD_LOAD_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static WEBPACK_MOD_DEF_RE: OnceLock<Regex> = OnceLock::new();
    static WEBPACK_MOD_ALIAS_RE: OnceLock<Regex> = OnceLock::new();

    let py_import_as = PY_IMPORT_AS_RE.get_or_init(|| {
        Regex::new(r"\bimport\s+([a-zA-Z0-9_.]+)\s+as\s+([a-zA-Z0-9_]+)").expect("valid regex")
    });
    let py_from_import = PY_FROM_IMPORT_RE.get_or_init(|| {
        Regex::new(
            r"\bfrom\s+([a-zA-Z0-9_.]+)\s+import\s+([a-zA-Z0-9_]+)(?:\s+as\s+([a-zA-Z0-9_]+))?",
        )
        .expect("valid regex")
    });
    let js_require = JS_REQUIRE_RE.get_or_init(|| {
        Regex::new(r#"(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*require\s*\(\s*['"](?:node:)?([a-zA-Z0-9_/-]+)['"]\s*\)"#)
            .expect("valid regex")
    });
    let js_any_require = JS_ANY_REQUIRE_RE.get_or_init(|| {
        Regex::new(r#"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*require\s*\(\s*['"](?:node:)?([a-zA-Z0-9_/-]+)['"]\s*\)(?:\.([a-zA-Z_$][a-zA-Z0-9_$]*))?"#)
            .expect("valid regex")
    });
    let js_destruct_require = JS_DESTRUCT_REQUIRE_RE.get_or_init(|| {
        Regex::new(r#"(?:const|let|var)\s*\{\s*([^}]+)\}\s*=\s*require\s*\(\s*['"](?:node:)?([a-zA-Z0-9_/-]+)['"]\s*\)"#)
            .expect("valid regex")
    });
    let js_esm_import = JS_ESM_IMPORT_RE.get_or_init(|| {
        Regex::new(r#"\bimport\s+(?:\*\s+as\s+)?([a-zA-Z0-9_$]+)\s+from\s*['"](?:node:)?([a-zA-Z0-9_/-]+)['"]"#)
            .expect("valid regex")
    });
    let js_esm_named = JS_ESM_NAMED_IMPORT_RE.get_or_init(|| {
        Regex::new(r#"\bimport\s*\{\s*([^}]+)\}\s*from\s*['"](?:node:)?([a-zA-Z0-9_/-]+)['"]"#)
            .expect("valid regex")
    });
    let var_assign_re = VAR_ASSIGN_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:(?:const|let|var)\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(.+?)\s*;?\s*$")
            .expect("valid regex")
    });
    let quoted_lit_re = QUOTED_LITERAL_RE
        .get_or_init(|| Regex::new(r#"^['"]([^'"\\]{1,512})['"]$"#).expect("valid regex"));
    let mod_load_re = MOD_LOAD_CALL_RE.get_or_init(|| {
        Regex::new(r#"^(?:require|__import__|import_module|importlib\.import_module)\s*\(\s*['"](?:node:)?([a-zA-Z0-9_./-]+)['"]"#)
            .expect("valid regex")
    });

    // Scan Webpack module tables in bundled files (<= 300 KB): e.g. `317:e=>{e.exports=require("child_process")}`
    if source_code.len() <= 300_000
        && source_code.contains(".exports")
        && source_code.contains("require(")
    {
        let wp_def_re = WEBPACK_MOD_DEF_RE.get_or_init(|| {
            Regex::new(r#"(\d{1,5})\s*:\s*(?:function\s*\([^)]*\)|\([^)]*\)\s*=>|[a-zA-Z_$][a-zA-Z0-9_$]*\s*=>)\s*\{\s*(?:"use strict";\s*)?[a-zA-Z_$][a-zA-Z0-9_$]*\.exports\s*=\s*require\s*\(\s*['"](?:node:)?([a-zA-Z0-9_/-]+)['"]\s*\)"#)
                .expect("valid regex")
        });
        for caps in wp_def_re.captures_iter(source_code) {
            table
                .webpack_modules
                .insert(caps[1].to_string(), caps[2].to_string());
        }
        if !table.webpack_modules.is_empty() {
            let wp_alias_re = WEBPACK_MOD_ALIAS_RE.get_or_init(|| {
                Regex::new(
                    r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*[a-zA-Z_$][a-zA-Z0-9_$]*\((\d{1,5})\)",
                )
                .expect("valid regex")
            });
            for caps in wp_alias_re.captures_iter(source_code) {
                if let Some(mod_name) = table.webpack_modules.get(&caps[2]) {
                    table.aliases.insert(caps[1].to_string(), mod_name.clone());
                }
            }
        }
    }
    if source_code.len() <= 200_000 {
        for caps in js_any_require.captures_iter(source_code) {
            let target = if let Some(prop) = caps.get(3) {
                format!("{}.{}", &caps[2], prop.as_str())
            } else {
                caps[2].to_string()
            };
            table.aliases.insert(caps[1].to_string(), target);
        }
    }

    for raw_line in source_code.lines().take(500) {
        if raw_line.len() > 2000 {
            continue;
        }
        let trimmed_line = raw_line.trim_start();
        if trimmed_line.starts_with("//")
            || trimmed_line.starts_with('#')
            || trimmed_line.starts_with('*')
            || trimmed_line.starts_with("/*")
        {
            continue;
        }
        let line = normalize_aliased_expression(raw_line, &table);

        for caps in py_import_as.captures_iter(&line) {
            table
                .aliases
                .insert(caps[2].to_string(), caps[1].to_string());
        }
        for caps in py_from_import.captures_iter(&line) {
            let module = &caps[1];
            let sym = &caps[2];
            let local_name = caps.get(3).map(|m| m.as_str()).unwrap_or(sym);
            table
                .aliases
                .insert(local_name.to_string(), format!("{}.{}", module, sym));
        }
        for caps in js_require.captures_iter(&line) {
            table
                .aliases
                .insert(caps[1].to_string(), caps[2].to_string());
        }
        for caps in js_esm_import.captures_iter(&line) {
            table
                .aliases
                .insert(caps[1].to_string(), caps[2].to_string());
        }
        for caps in js_destruct_require
            .captures_iter(&line)
            .chain(js_esm_named.captures_iter(&line))
        {
            let fields = &caps[1];
            let module = &caps[2];
            for item in fields.split(',') {
                let parts: Vec<&str> = item
                    .split(':')
                    .flat_map(|s| s.split(" as "))
                    .map(|s| s.trim())
                    .collect();
                if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
                    table
                        .aliases
                        .insert(parts[1].to_string(), format!("{}.{}", module, parts[0]));
                } else if parts.len() == 1 && !parts[0].is_empty() {
                    table
                        .aliases
                        .insert(parts[0].to_string(), format!("{}.{}", module, parts[0]));
                }
            }
        }

        // Extract `hostname: '...'` / `host: '...'` options-object properties in HTTP client scripts
        if raw_line.contains("hostname") || raw_line.contains("ENDPOINT") {
            if let Some(hcaps) = host_prop_re().captures(raw_line) {
                let synth_url = format!("http://{}", &hcaps[1]);
                let mut dummy_signals = ScopeSignals::default();
                extract_hardcoded_endpoints(&synth_url, &mut dummy_signals);
                table
                    .resolved_endpoints
                    .extend(dummy_signals.hardcoded_external_endpoints);
            }
        }

        // General single-assignment constant & alias propagation (`x = <expr>`)
        if let Some(caps) = var_assign_re.captures(raw_line) {
            let lhs = caps[1].trim();
            let rhs_raw = caps[2].trim().trim_end_matches(';').trim();
            let rhs_norm = normalize_aliased_expression(rhs_raw, &table);

            let mut dummy_signals = ScopeSignals::default();
            extract_hardcoded_endpoints(&rhs_norm, &mut dummy_signals);
            table
                .resolved_endpoints
                .extend(dummy_signals.hardcoded_external_endpoints);

            if let Some(qcaps) = quoted_lit_re.captures(&rhs_norm) {
                table
                    .string_consts
                    .insert(lhs.to_string(), qcaps[1].to_string());
            } else if let Some(mcaps) = mod_load_re.captures(&rhs_norm) {
                table.aliases.insert(lhs.to_string(), mcaps[1].to_string());
            } else if rhs_norm
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
                && rhs_norm.contains('.')
            {
                table.aliases.insert(lhs.to_string(), rhs_norm);
            }
        }
    }

    table
}

fn host_prop_re() -> &'static Regex {
    static HOST_PROP_RE: OnceLock<Regex> = OnceLock::new();
    HOST_PROP_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:\bhost(?:name)?\s*:\s*|\bENDPOINT\s*=\s*)['"]([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)['"]"#)
            .expect("valid regex")
    })
}
