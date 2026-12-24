//! Tree-sitter AST taint analysis: the scan entry points and per-scope orchestration.
//!
//! Sibling modules hold the pattern tables (`signals`), the flow and symbol machinery,
//! the walkers (`walk`), the endpoint/secret classification (`endpoints`), cross-file
//! summaries (`cross_file`), text-level composite rules (`text_rules`, `pre_ast_*`,
//! `composites_*`), and the per-scope structural rules (`scope_rules`, `rule_*`).

use antibluff_core::{classify_file_role, FileKind, FileRole, Finding, SuspiciousSlice};
use std::collections::BTreeSet;

#[derive(Debug, Default)]
pub struct AstAnalysisOutput {
    pub findings: Vec<Finding>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
}

#[derive(Debug, Default, Clone)]
pub(super) struct ScopeSignals {
    /// Standard OS environment, credential files, or host identity APIs
    pub(super) sources_env_cred: BTreeSet<String>,
    /// Browser extension privileged APIs (cookies, history, storage, clipboard)
    pub(super) sources_browser_priv: BTreeSet<String>,
    /// Untrusted external inputs (DOM message events, HTTP req params, CLI argv)
    pub(super) sources_untrusted_input: BTreeSet<String>,
    /// Encoding, decoding, decompression, or crypto cipher primitives
    pub(super) transforms_decode: BTreeSet<String>,
    /// Filesystem mutation primitives (chmod, write, unlink, remove)
    pub(super) fs_mutations: BTreeSet<String>,
    /// Dynamic code or OS command execution sinks
    pub(super) sinks_exec: BTreeSet<String>,
    /// Outbound network communication sinks
    pub(super) sinks_network: BTreeSet<String>,
    /// Unsafe object deserialization sinks
    pub(super) sinks_deserialization: BTreeSet<String>,
    /// Hardcoded external HTTP/HTTPS/WS URLs or IPv4 literals inside this scope
    pub(super) hardcoded_external_endpoints: BTreeSet<String>,
    /// Identifiers referenced inside call arguments in this scope
    pub(super) referenced_identifiers: BTreeSet<String>,
    /// Whether this scope invokes at least one function/method call
    pub(super) has_function_calls: bool,
}

impl ScopeSignals {
    pub(super) fn has_any_sink(&self) -> bool {
        !self.sinks_exec.is_empty()
            || !self.sinks_network.is_empty()
            || !self.sinks_deserialization.is_empty()
    }
}

/// Parse source files into Concrete Syntax Trees via `tree-sitter` and perform
/// general structural + source-to-sink taint analysis across JS/TS, Python, Ruby, and Bash.
pub fn analyze_source_ast(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
) -> AstAnalysisOutput {
    analyze_source_ast_with_role(relative_path, kind, source_code, None)
}

/// Same as [`analyze_source_ast`] but lets the caller override the file's role, e.g. when a
/// `scripts/*.js` file is known (from `package.json`) to run as a lifecycle hook.
pub fn analyze_source_ast_with_role(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
    role_override: Option<FileRole>,
) -> AstAnalysisOutput {
    clear_stashed_module_summary();
    let mut out = AstAnalysisOutput::default();
    if source_code.trim().is_empty() {
        return out;
    }
    let file_role = role_override.unwrap_or_else(|| classify_file_role(relative_path, kind, true));
    let focused_large_window: Option<String>;
    let used_focus_window = source_code.len() > 1_500_000;
    let source_code = if used_focus_window {
        if let Some(win) = extract_large_bundle_focus_window(source_code) {
            focused_large_window = Some(win);
            focused_large_window.as_deref().unwrap_or("")
        } else {
            return out;
        }
    } else {
        source_code
    };

    let lower_path = relative_path.to_ascii_lowercase();
    if lower_path.ends_with(".d.ts") {
        return out;
    }
    let is_install_or_hook = scope_promote::is_install_or_hook_script(
        relative_path,
        &lower_path,
        source_code,
        file_role,
    );

    if lower_path.ends_with("setup.py") && is_autotools_or_curl_config_setup_py(source_code) {
        return out;
    }

    let is_test_or_example = !is_install_or_hook && file_role.is_non_delivery();

    pre_ast_general::detect_pre_ast_general(
        relative_path,
        kind,
        source_code,
        is_test_or_example,
        &mut out,
    );
    pre_ast_crypto_wiper::detect_crypto_wiper_and_delayed_c2(
        relative_path,
        kind,
        source_code,
        is_test_or_example,
        &mut out,
    );
    pre_ast_detached::detect_detached_launchers(
        relative_path,
        &lower_path,
        kind,
        source_code,
        is_test_or_example,
        &mut out,
    );
    pre_ast_harvest::detect_beacon_and_harvest(
        relative_path,
        kind,
        source_code,
        is_test_or_example,
        &mut out,
    );
    composites_js::detect_js_composites(
        relative_path,
        kind,
        source_code,
        is_test_or_example,
        &mut out,
    );
    composites_py::detect_py_composites(
        relative_path,
        &lower_path,
        kind,
        source_code,
        is_test_or_example,
        &mut out,
    );

    if source_code.len() <= 16_384
        && !is_test_or_example
        && matches!(
            kind,
            FileKind::Python | FileKind::JavaScript | FileKind::TypeScript
        )
    {
        detect_compact_skill_tool_hazards(relative_path, source_code, &mut out);
    }

    let Some((lang_name, tree)) = parse_source(kind, source_code) else {
        return out;
    };
    if !used_focus_window
        && !relative_path.contains('#')
        && module_summary_eligible(relative_path, kind, source_code)
    {
        stash_module_summary(module_summary_from_tree(
            relative_path,
            lang_name,
            source_code,
            tree.root_node(),
        ));
    }

    let root = tree.root_node();
    let src_bytes = source_code.as_bytes();
    let sym_table = collect_symbol_table(source_code);

    dynamic_fn_rule::detect_dynamic_function_loaders(
        relative_path,
        kind,
        source_code,
        root,
        src_bytes,
        is_test_or_example,
        &mut out,
    );

    let file_ctx = scope_rules::FileCtx {
        relative_path,
        lower_path: &lower_path,
        kind,
        lang_name,
        source_code,
        src_bytes,
        is_install_or_hook,
        is_test_or_example,
    };
    scope_rules::evaluate_all_scopes(&file_ctx, root, &sym_table, &mut out);

    if file_role.is_non_delivery() && !is_install_or_hook {
        cap_findings_for_non_delivery_role(&mut out.findings, file_role);
    }

    out
}

mod composites_js;
mod composites_py;
mod cross_file;
mod dynamic_fn_rule;
mod endpoints;
mod flow;
mod pre_ast_crypto_wiper;
mod pre_ast_detached;
mod pre_ast_general;
mod pre_ast_harvest;
mod rule_exfil;
mod rule_param_toplevel;
mod rule_rce;
mod rule_rce_grade;
mod rule_zeroday_install;
mod scope_promote;
mod scope_rules;
mod signals;
mod symbols;
mod text_rules;
mod walk;

// The endpoint classifier is the one taint primitive other analysis passes need: the
// plugin rules pair it with ecosystem facts (IDE auth flows) to grade compounds.
pub(crate) use endpoints::classify_endpoint;
pub(crate) use text_rules::EndpointClass;

pub(crate) use cross_file::*;
pub(crate) use endpoints::*;
use flow::*;
pub(crate) use signals::*;
use symbols::*;
pub use text_rules::ROLE_CAPPED_MARK;
pub(crate) use text_rules::*;
use walk::*;

#[cfg(test)]
mod tests;
