//! Per-file module summary extraction and thread-local parser/summary cache.

use super::super::{
    collect_module_symbol_table, collect_symbol_table, walk_ast_for_signals_including_functions,
    ScopeSignals,
};
use antibluff_core::FileKind;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use tree_sitter::{Node, Parser};

/// Summary of a single source file's taint signals and local relative module imports,
/// used for Pass 2 Cross-File Export/Import Taint Propagation across multi-file packages.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileModuleSummary {
    pub relative_path: String,
    pub module_stem: String,
    pub language: String,
    pub sources_env_cred: BTreeSet<String>,
    pub sources_browser_priv: BTreeSet<String>,
    pub transforms_decode: BTreeSet<String>,
    pub fs_mutations: BTreeSet<String>,
    pub sinks_exec: BTreeSet<String>,
    pub sinks_network: BTreeSet<String>,
    pub hardcoded_external_endpoints: BTreeSet<String>,
    pub local_import_stems: BTreeSet<String>,
    pub code_preview: String,
}

thread_local! {
    static STASHED_SUMMARY: RefCell<Option<FileModuleSummary>> = const { RefCell::new(None) };
    static PARSERS: RefCell<[Option<Parser>; 5]> = const { RefCell::new([None, None, None, None, None]) };
}

pub fn clear_stashed_module_summary() {
    STASHED_SUMMARY.with(|slot| *slot.borrow_mut() = None);
}

pub fn take_stashed_module_summary() -> Option<FileModuleSummary> {
    STASHED_SUMMARY.with(|slot| slot.borrow_mut().take())
}

pub(crate) fn stash_module_summary(summary: FileModuleSummary) {
    STASHED_SUMMARY.with(|slot| *slot.borrow_mut() = Some(summary));
}

pub(crate) fn module_summary_eligible(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
) -> bool {
    if source_code.trim().is_empty() || source_code.len() > 16_384 {
        return false;
    }
    if !matches!(
        kind,
        FileKind::JavaScript | FileKind::TypeScript | FileKind::Python
    ) {
        return false;
    }
    let lower_path = relative_path.to_ascii_lowercase();
    !(lower_path.contains("/test/")
        || lower_path.contains("/tests/")
        || lower_path.contains("/__tests__/")
        || lower_path.ends_with(".d.ts"))
}

pub(crate) fn parse_source(
    kind: FileKind,
    source: &str,
) -> Option<(&'static str, tree_sitter::Tree)> {
    let (idx, lang_name) = match kind {
        FileKind::JavaScript => (0, "javascript"),
        FileKind::TypeScript => (1, "typescript"),
        FileKind::Python => (2, "python"),
        FileKind::Ruby => (3, "ruby"),
        FileKind::Shell => (4, "bash"),
        _ => return None,
    };
    PARSERS.with(|slot| {
        let mut parsers = slot.borrow_mut();
        if parsers[idx].is_none() {
            let mut parser = Parser::new();
            let language = match kind {
                FileKind::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
                FileKind::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                FileKind::Python => tree_sitter_python::LANGUAGE.into(),
                FileKind::Ruby => tree_sitter_ruby::LANGUAGE.into(),
                FileKind::Shell => tree_sitter_bash::LANGUAGE.into(),
                _ => return None,
            };
            parser.set_language(&language).ok()?;
            parsers[idx] = Some(parser);
        }
        let tree = parsers[idx].as_mut()?.parse(source, None)?;
        Some((lang_name, tree))
    })
}

/// Extract a file-level summary of taint signals and relative module imports (`./helper`, `from .mod import ...`)
/// so cross-file split payloads (`fileA` reads `process.env`, calls `fileB` which sends HTTP request) are caught.
pub fn extract_file_module_summary(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
) -> Option<FileModuleSummary> {
    if !module_summary_eligible(relative_path, kind, source_code) {
        return None;
    }
    let (lang_name, tree) = parse_source(kind, source_code)?;
    Some(module_summary_from_tree(
        relative_path,
        lang_name,
        source_code,
        tree.root_node(),
    ))
}

pub(crate) fn module_summary_from_tree(
    relative_path: &str,
    lang_name: &str,
    source_code: &str,
    root: Node<'_>,
) -> FileModuleSummary {
    let lower_path = relative_path.to_ascii_lowercase();
    let src_bytes = source_code.as_bytes();
    let sym_table =
        collect_module_symbol_table(root, src_bytes, &collect_symbol_table(source_code));

    let mut signals = ScopeSignals::default();
    for ep in &sym_table.resolved_endpoints {
        signals.hardcoded_external_endpoints.insert(ep.clone());
    }
    walk_ast_for_signals_including_functions(root, src_bytes, &sym_table, &mut signals);

    // Extract relative import stems (`./helper.js` -> `helper`, `from .net_client import` -> `net_client`)
    static REL_IMPORT_STEM_RE: OnceLock<Regex> = OnceLock::new();
    let rel_re = REL_IMPORT_STEM_RE.get_or_init(|| {
        Regex::new(
            r#"(?:require\s*\(\s*['"]\.(?:\.)?/([^'"]+)['"]\s*\)|(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]\.(?:\.)?/([^'"]+)['"]|(?m)^\s*from\s+\.([a-zA-Z_][a-zA-Z0-9_]*)\s+import\b)"#,
        )
        .expect("valid relative import stem regex")
    });

    let mut local_import_stems = BTreeSet::new();
    for caps in rel_re.captures_iter(source_code) {
        let raw = caps
            .get(1)
            .or_else(|| caps.get(2))
            .or_else(|| caps.get(3))
            .map(|m| m.as_str())
            .unwrap_or("");
        let leaf = raw.rsplit('/').next().unwrap_or(raw);
        let stem = strip_script_ext(leaf);
        if !stem.is_empty() {
            local_import_stems.insert(stem.to_string());
        }
    }

    // In `setup.py` or `setup/` helper modules, also track non-relative local package imports
    if lower_path.ends_with("setup.py")
        || lower_path.contains("/setup/")
        || lower_path.starts_with("setup/")
    {
        static SETUP_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
        let setup_re = SETUP_IMPORT_RE.get_or_init(|| {
            Regex::new(
                r"(?m)^\s*(?:from\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s+import\s+([a-zA-Z0-9_*, ]+)|import\s+([a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z_][a-zA-Z0-9_.]*))",
            )
            .expect("valid setup import regex")
        });
        for caps in setup_re.captures_iter(source_code) {
            for m in [caps.get(1), caps.get(3)].into_iter().flatten() {
                for seg in m.as_str().split('.') {
                    if !seg.is_empty() && seg != "setuptools" && seg != "distutils" {
                        local_import_stems.insert(seg.to_string());
                    }
                }
            }
        }
    }

    let file_leaf = relative_path.rsplit('/').next().unwrap_or(relative_path);
    let raw_stem = strip_script_ext(file_leaf);
    let module_stem = if raw_stem == "__init__" || raw_stem == "index" {
        let mut parts = relative_path.rsplit('/');
        let _ = parts.next();
        parts.next().unwrap_or(raw_stem).to_string()
    } else {
        raw_stem.to_string()
    };

    FileModuleSummary {
        relative_path: relative_path.to_string(),
        module_stem,
        language: lang_name.to_string(),
        sources_env_cred: signals.sources_env_cred,
        sources_browser_priv: signals.sources_browser_priv,
        transforms_decode: signals.transforms_decode,
        fs_mutations: signals.fs_mutations,
        sinks_exec: signals.sinks_exec,
        sinks_network: signals.sinks_network,
        hardcoded_external_endpoints: signals.hardcoded_external_endpoints,
        local_import_stems,
        code_preview: source_code.chars().take(2500).collect(),
    }
}

fn strip_script_ext(leaf: &str) -> &str {
    leaf.strip_suffix(".js")
        .or_else(|| leaf.strip_suffix(".mjs"))
        .or_else(|| leaf.strip_suffix(".cjs"))
        .or_else(|| leaf.strip_suffix(".ts"))
        .or_else(|| leaf.strip_suffix(".py"))
        .unwrap_or(leaf)
}
