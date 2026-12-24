//! Structural Rule 2 (eligibility): Decode/Crypto Transform, Network I/O, or FS Mutation -> Exec Sink.

use super::rule_rce_grade::grade_and_emit_rce;
use super::scope_rules::ScopeCtx;
use super::{
    has_argument_level_flow, is_address_lookup, is_dist_or_bundle_path, is_host_fingerprint_source,
    AstAnalysisOutput, DECODE_SOURCE_PATTERNS, NETWORK_SINK_PATTERNS,
};

pub(super) fn evaluate_rce_rule(ctx: &ScopeCtx<'_>, out: &mut AstAnalysisOutput) -> bool {
    let f = ctx.file;
    let signals = ctx.signals;

    let has_rce_env_source = (f.is_install_or_hook
        && signals
            .sources_env_cred
            .iter()
            .any(|s| !is_host_fingerprint_source(s)))
        || signals.sources_env_cred.iter().any(|s| {
            (s.starts_with("dynamic_subscript(")
                && (f.is_install_or_hook
                    || f.source_code.len() <= 4096
                    || ctx.has_suspicious_endpoint))
                || (s == "process.env.PRIVATE_KEY" && f.source_code.len() <= 45_000)
                || ((s.contains(".ssh")
                    || s.contains(".aws")
                    || s.contains(".npmrc")
                    || s.contains(".pypirc")
                    || s.contains("/etc/passwd")
                    || s.contains("/etc/shadow")
                    || s.contains("SecItemCopyMatching")
                    || s == "os.userInfo(")
                    && (f.is_install_or_hook
                        || ctx.has_suspicious_endpoint
                        || f.source_code.len() <= 4096))
        });

    let has_rce_fs_source = !signals.fs_mutations.is_empty()
        && (f.is_install_or_hook
            || (f.source_code.len() <= 16_384
                && (!signals.transforms_decode.is_empty()
                    || ctx.has_suspicious_endpoint
                    || f.source_code.contains("Startup")
                    || f.source_code.contains("schtasks")
                    || (f.source_code.contains(" ^ ") && f.source_code.contains("shell=True")))));

    let has_traced_net_to_code_exec = if ctx.aggregated_whole_file
        || f.source_code.len() > 262_144
        || signals.sinks_network.is_empty()
        || !signals.sinks_exec.iter().any(|s| {
            matches!(s.as_str(), "eval(" | "new Function(" | "Function(")
                || s.starts_with("vm.runIn")
        }) {
        false
    } else {
        let dropper_source_pats: Vec<&str> = DECODE_SOURCE_PATTERNS
            .iter()
            .chain(NETWORK_SINK_PATTERNS.iter())
            .copied()
            .collect();
        has_argument_level_flow(
            ctx.scope_node,
            f.src_bytes,
            ctx.sym_table,
            &dropper_source_pats,
            &[
                "eval(",
                "new Function(",
                "Function(",
                "vm.runInNewContext",
                "vm.runInThisContext",
                "vm.runInContext",
                "vm.Script(",
            ],
        )
    };

    let has_real_net_for_rce = signals.sinks_network.iter().any(|s| {
        !s.starts_with("vector_sim:")
            && !s.starts_with("external_endpoint(")
            && !is_address_lookup(s)
            && *s != "location.href"
            && ((*s != "socket.socket("
                && *s != ".connect(("
                && *s != "net.createConnection"
                && *s != "fetch(")
                || f.is_install_or_hook
                || ctx.has_suspicious_endpoint
                || has_traced_net_to_code_exec)
    });

    let filtered_rce_sinks: Vec<String> = signals
        .sinks_exec
        .iter()
        .filter(|s| {
            if matches!(
                s.as_str(),
                "__import__(" | "ctypes.windll" | "ctypes.WinDLL" | "ctypes.cdll" | "ctypes.CDLL"
            ) {
                f.is_install_or_hook || ctx.has_suspicious_endpoint || f.source_code.len() <= 1024
            } else if s.starts_with("createElement(") {
                f.is_install_or_hook
                    || (ctx.has_suspicious_endpoint
                        && !f.lower_path.contains("/vendor/")
                        && !f.lower_path.contains("/third-party/"))
                    || f.source_code.len() <= 1024
                    || (f.relative_path.contains("#inline_script_")
                        && f.source_code.len() <= 4096
                        && !signals.hardcoded_external_endpoints.is_empty())
            } else {
                true
            }
        })
        .cloned()
        .collect();

    let has_dynamic_eval_or_obf_sink = filtered_rce_sinks.iter().any(|s| {
        matches!(
            s.as_str(),
            "eval("
                | "exec("
                | "new Function("
                | "Function("
                | "._compile("
                | "computed_subscript_call"
        ) || s.starts_with("vm.runIn")
            || s.starts_with("reflection_call(")
            || s.starts_with("dynamic_import(")
            || s.contains("executeScript")
    });

    let has_rce_decode = signals.transforms_decode.iter().any(|t| {
        if t == "fromCharCode" {
            f.is_install_or_hook || ctx.has_suspicious_endpoint
        } else if t.starts_with("dynamic_import(") {
            f.is_install_or_hook
                || ctx.has_suspicious_endpoint
                || filtered_rce_sinks
                    .iter()
                    .any(|s| s == "computed_subscript_call")
                || (f.source_code.len() <= 2048
                    && !filtered_rce_sinks.iter().all(|s| s.starts_with("vm.runIn")))
        } else if matches!(
            t.as_str(),
            "threading.Thread" | "base64" | "gzip.decompress" | "zlib.decompress"
        ) || t.starts_with("vector_sim:")
            || t.starts_with("createElement(")
            || t.starts_with("dynamic_subscript(")
        {
            f.is_install_or_hook || ctx.has_suspicious_endpoint || f.source_code.len() <= 2048
        } else {
            true
        }
    });

    let has_distinct_rce_pair = signals
        .transforms_decode
        .iter()
        .chain(signals.sinks_network.iter())
        .chain(signals.fs_mutations.iter())
        .chain(signals.sources_env_cred.iter())
        .chain(signals.hardcoded_external_endpoints.iter())
        .any(|src| {
            filtered_rce_sinks.iter().any(|snk| {
                snk != src
                    && !(src.starts_with("dynamic_import(") && snk == "__import__(")
                    && !(src == "__import__(" && snk.starts_with("dynamic_import("))
                    && !(src.starts_with("dynamic_subscript(globalThis[")
                        && snk == "computed_subscript_call"
                        && f.source_code.len() > 2048)
            })
        });

    let is_compact_non_bundle_fn_scope = !ctx.aggregated_whole_file
        && !is_dist_or_bundle_path(f.relative_path)
        && ctx.end_line.saturating_sub(ctx.start_line) <= 120;
    let allow_rce_in_scope = f.is_install_or_hook
        || ctx.has_suspicious_endpoint
        || f.source_code.len() <= 8192
        || (has_rce_env_source && f.source_code.len() <= 45_000)
        || (has_dynamic_eval_or_obf_sink
            && (f.source_code.len() <= 24_576 || is_compact_non_bundle_fn_scope));

    if !((has_rce_decode
        || (has_real_net_for_rce
            && (f.is_install_or_hook
                || ctx.has_suspicious_endpoint
                || f.source_code.len() <= 8192))
        || has_rce_fs_source
        || has_rce_env_source
        || (ctx.has_suspicious_endpoint && f.source_code.len() <= 65_536))
        && !filtered_rce_sinks.is_empty()
        && has_distinct_rce_pair
        && !f.is_test_or_example
        && allow_rce_in_scope)
    {
        return false;
    }

    // Standard browser-extension MV3 content scripts inject a packaged helper script via
    // `document.createElement("script")` with `.src = chrome.runtime.getURL("<literal>")`.
    // When there is no decode/network/fs/suspicious-endpoint signal and no other exec sink,
    // this is a benign extension bridge, not remote code execution.
    if is_safe_extension_local_script_injection(ctx, &filtered_rce_sinks, has_real_net_for_rce) {
        return false;
    }

    grade_and_emit_rce(ctx, filtered_rce_sinks, has_real_net_for_rce, out)
}

fn is_safe_extension_local_script_injection(
    ctx: &ScopeCtx<'_>,
    filtered_rce_sinks: &[String],
    has_real_net_for_rce: bool,
) -> bool {
    let f = ctx.file;
    if f.is_install_or_hook || ctx.has_suspicious_endpoint || has_real_net_for_rce {
        return false;
    }
    let only_create_script = filtered_rce_sinks
        .iter()
        .all(|s| s.starts_with("createElement(\"script") || s.starts_with("createElement('script"));
    if !only_create_script {
        return false;
    }
    let has_other_decode = ctx
        .signals
        .transforms_decode
        .iter()
        .any(|t| !t.starts_with("createElement(") && !t.starts_with("vector_sim:"));
    if has_other_decode || !ctx.signals.fs_mutations.is_empty() {
        return false;
    }
    let src = f.source_code;
    (src.contains("chrome.runtime.getURL(") || src.contains("browser.runtime.getURL("))
        && !src.contains("eval(")
        && !src.contains("new Function(")
        && !src.contains("http://")
        && !src.contains("https://")
}
