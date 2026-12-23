//! Tier 1 exact expression classifier (sources, transforms, fs mutations, sinks).

use super::super::{
    contains_api_token, is_attribute_shadowed_call, is_webpack_static_module_eval,
    secret_env_var_reads, ScopeSignals, BROWSER_PRIV_SOURCE_PATTERNS, ENV_CRED_SOURCE_PATTERNS,
    EXEC_SINK_PATTERNS, NETWORK_SINK_PATTERNS,
};
use super::concept_match::classify_ast_expression_by_word_vectors;

const UNTRUSTED_INPUT_PATTERNS: &[&str] = &[
    "onMessage.addListener",
    "onMessageExternal.addListener",
    "addEventListener(\"message\"",
    "addEventListener('message'",
    "CommandHandler(",
    "MessageHandler(",
    "CallbackQueryHandler(",
    "update.effective_message",
    "location.search",
    "location.hash",
    "req.query",
    "req.body",
    "req.params",
    "request.args",
    "request.form",
    "request.json",
];

const TRANSFORM_PATTERNS: &[&str] = &[
    "base64",
    "Buffer.from",
    "b64decode",
    "z85decode",
    "b85decode",
    "a85decode",
    "b32decode",
    "atob(",
    "fromCharCode",
    "zlib.decompress",
    "gzip.decompress",
    "lzma.decompress",
    "bz2.decompress",
    "marshal.loads",
    "createDecipheriv",
    "threading.Thread",
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "xattr -cr",
    "xattr -d",
    "createElement(\"script\"",
    "createElement('script'",
];

const FS_MUTATION_PATTERNS: &[&str] = &[
    "os.chmod",
    "fs.chmod",
    "fs.chmodSync",
    "chmodSync(",
    "os.remove",
    "os.unlink",
    "fs.unlink",
    "fs.unlinkSync",
    "unlinkSync(",
    "fs.rmSync",
    "rmSync(",
    "fs.symlink",
    "fs.symlinkSync",
    "symlinkSync(",
    "fs.renameSync",
    "renameSync(",
    "fs.writeFileSync",
    "writeFileSync(",
    "fs.writeFile(",
    ".write_text(",
    ".write_bytes(",
    "shutil.rmtree",
];

const DESERIALIZATION_PATTERNS: &[&str] = &[
    "pickle.loads",
    "pickle.load",
    "torch.load(",
    "marshal.loads",
    "yaml.load(",
    "yaml.unsafe_load",
    "jsonpickle.decode",
    "Marshal.load",
    "YAML.load",
];

pub(crate) fn classify_ast_expression(
    expr: &str,
    allow_bare_exec: bool,
    signals: &mut ScopeSignals,
) {
    let mut matched_exact_source = false;
    let mut matched_exact_sink = false;
    let mut matched_exact_fs = false;
    let mut matched_exact_decode = false;

    // 1. Standard OS Environment, Credential Files, & Host Recon APIs (Tier 1 Exact Match)
    for pat in ENV_CRED_SOURCE_PATTERNS {
        if contains_api_token(expr, pat) {
            signals.sources_env_cred.insert((*pat).to_string());
            matched_exact_source = true;
        }
    }
    if matched_exact_source {
        for name in secret_env_var_reads(expr) {
            signals
                .sources_env_cred
                .insert(format!("secret_env({})", name));
        }
    }

    // 2. Browser Extension & DOM Fingerprinting Privileged Sources
    for pat in BROWSER_PRIV_SOURCE_PATTERNS {
        if expr.contains(pat) {
            signals.sources_browser_priv.insert((*pat).to_string());
            matched_exact_source = true;
        }
    }

    // 3. Untrusted Input / Message / URL Query Sources (for Zero-Day Detection)
    for pat in UNTRUSTED_INPUT_PATTERNS {
        if expr.contains(pat) {
            signals.sources_untrusted_input.insert((*pat).to_string());
        }
    }

    // Interactive CLI credential prompt (`input("...password...")`)
    if expr.contains("input(") {
        let lower_expr = expr.to_ascii_lowercase();
        if lower_expr.contains("password")
            || lower_expr.contains("mnemonic")
            || lower_expr.contains("private key")
        {
            signals
                .sources_env_cred
                .insert("interactive_credential_prompt(input)".to_string());
            matched_exact_source = true;
        }
    }

    if expr.contains("session.post(") && !expr.contains("self.session.post(") {
        signals.sinks_network.insert("session.post(".to_string());
        matched_exact_sink = true;
    }

    // 4. Decoding / Decompression / Crypto / Thread-Flood / Sandbox-Bypass Transforms
    for pat in TRANSFORM_PATTERNS {
        if expr.contains(pat) {
            signals.transforms_decode.insert((*pat).to_string());
            matched_exact_decode = true;
        }
    }

    // 5. Filesystem Staging / Permission / Deletion / Symlink Mutations
    for pat in FS_MUTATION_PATTERNS {
        if expr.contains(pat) {
            signals.fs_mutations.insert((*pat).to_string());
            matched_exact_fs = true;
        }
    }

    // 6. Execution Sinks
    for pat in EXEC_SINK_PATTERNS {
        if expr.contains(pat) {
            if *pat == "eval(" && is_webpack_static_module_eval(expr) {
                continue;
            }
            signals.sinks_exec.insert((*pat).to_string());
            matched_exact_sink = true;
        }
    }
    if allow_bare_exec
        && (expr.starts_with("exec(")
            || expr.contains(" exec(")
            || expr.contains(";exec(")
            || expr.contains("\nexec("))
    {
        signals.sinks_exec.insert("exec(".to_string());
        matched_exact_sink = true;
    }
    if !allow_bare_exec && (expr.starts_with("Function(") || expr.contains(" Function(")) {
        signals.sinks_exec.insert("Function(".to_string());
        matched_exact_sink = true;
    }

    // 7. Network Exfiltration / C2 / Redirect Sinks
    for pat in NETWORK_SINK_PATTERNS {
        if expr.contains(pat) {
            let attribute_shadowed = matches!(
                *pat,
                "requests.post" | "requests.get" | "httpx.post" | "httpx.get"
            ) && is_attribute_shadowed_call(expr, pat);
            if !attribute_shadowed {
                signals.sinks_network.insert((*pat).to_string());
                matched_exact_sink = true;
            }
        }
    }
    if expr.starts_with("request(") {
        signals.sinks_network.insert("request(".to_string());
        matched_exact_sink = true;
    }
    let is_exec_context = EXEC_SINK_PATTERNS.iter().any(|p| expr.contains(p))
        || expr.contains("exec(")
        || expr.contains(".run(")
        || expr.contains(".call(")
        || expr.contains("check_output(");
    if is_exec_context {
        for pat in &["curl ", "\"curl\"", "'curl'", "wget ", "\"wget\"", "'wget'"] {
            if expr.contains(pat) {
                signals.sinks_network.insert((*pat).to_string());
                matched_exact_sink = true;
            }
        }
    }

    // 8. Unsafe Deserialization Sinks
    for pat in DESERIALIZATION_PATTERNS {
        if expr.contains(pat) {
            signals.sinks_deserialization.insert((*pat).to_string());
            matched_exact_sink = true;
        }
    }

    // 9. Tier 2: Semantic Word-Vector / Subword Cosine Similarity Matcher
    if expr.contains('(')
        && (!matched_exact_source
            || !matched_exact_sink
            || !matched_exact_fs
            || !matched_exact_decode)
    {
        classify_ast_expression_by_word_vectors(
            expr,
            matched_exact_source,
            matched_exact_sink,
            matched_exact_fs,
            matched_exact_decode,
            signals,
        );
    }
}
