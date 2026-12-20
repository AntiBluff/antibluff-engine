//! Scope-level sink promotion (API-agnostic endpoints, setup.py, install-hook fs mutations).

use super::scope_rules::FileCtx;
use super::{is_benign_python_pth, is_suspicious_or_c2_endpoint, ScopeSignals};
use antibluff_core::FileRole;

pub(super) fn is_install_or_hook_script(
    relative_path: &str,
    lower_path: &str,
    source_code: &str,
    file_role: FileRole,
) -> bool {
    let is_official_registry_binary_installer = (lower_path.ends_with("install.js")
        && source_code.contains("registry.npmjs.org")
        && !source_code.contains("http://"))
        || (lower_path.ends_with("preinstall.js")
            && source_code.contains("process.env.npm_execpath")
            && !source_code.contains("http://")
            && !source_code.contains("https://"))
        || (lower_path.ends_with("install.js")
            && source_code.contains("node-gyp")
            && !source_code.contains("http://")
            && !source_code.contains("https://"));

    let is_nested_lib_or_build_module = lower_path.contains("/lib/")
        || lower_path.starts_with("lib/")
        || lower_path.contains("/src/")
        || lower_path.starts_with("src/")
        || lower_path.contains("/build/")
        || lower_path.starts_with("build/");

    let is_uninstall_script =
        lower_path.ends_with("uninstall.js") || lower_path.ends_with(".uninstall.js");

    (file_role == FileRole::InstallHook
        && !is_official_registry_binary_installer
        && !is_uninstall_script
        && !(lower_path.ends_with(".pth") && is_benign_python_pth(relative_path, source_code)))
        || (lower_path.ends_with("update.js") && !is_nested_lib_or_build_module)
        || (lower_path.ends_with(".rb") && source_code.contains("< Formula"))
}

pub(super) fn promote_scope_sinks(
    file: &FileCtx<'_>,
    is_top_level_scope: bool,
    signals: &mut ScopeSignals,
) {
    if signals.sinks_network.is_empty()
        && signals.has_function_calls
        && !signals.hardcoded_external_endpoints.is_empty()
        && (!signals.sources_env_cred.is_empty()
            || !signals.sources_browser_priv.is_empty()
            || !signals.transforms_decode.is_empty()
            || file.source_code.contains("createElement("))
    {
        let has_dynamic_global_sub = signals
            .sources_env_cred
            .iter()
            .any(|s| s == "dynamic_subscript(process[...])");
        for ep in &signals.hardcoded_external_endpoints {
            if (has_dynamic_global_sub && file.source_code.len() <= 16_384)
                || (is_suspicious_or_c2_endpoint(ep) && file.source_code.len() <= 131_072)
                || (file.is_install_or_hook && !signals.sinks_exec.is_empty())
            {
                signals
                    .sinks_network
                    .insert(format!("external_endpoint({})", ep));
            }
        }
    }

    if file.relative_path.ends_with("setup.py") && signals.sinks_exec.is_empty() {
        if !signals.fs_mutations.is_empty() && !signals.sources_env_cred.is_empty() {
            signals
                .sinks_exec
                .insert("setup_py_home_fs_mutation".to_string());
        } else if is_top_level_scope {
            for line in file.source_code.lines() {
                let t = line.trim();
                if t.starts_with('#')
                    || t.starts_with("from ")
                    || t.starts_with("import ")
                    || t.starts_with("setup(")
                    || t.starts_with("setuptools.setup(")
                    || !t.ends_with(')')
                {
                    continue;
                }
                if t.contains(".start(")
                    || t.contains(".run(")
                    || t.contains(".execute(")
                    || t.contains("install(")
                {
                    signals
                        .sinks_exec
                        .insert(format!("setup_py_toplevel_call({})", t));
                    signals
                        .transforms_decode
                        .insert("setup_py_external_hook".to_string());
                }
            }
        }
    }

    if file.is_install_or_hook
        && !signals.fs_mutations.is_empty()
        && (!signals.sources_env_cred.is_empty()
            || file.source_code.contains("/usr/local")
            || file.source_code.contains("npm_config_prefix")
            || file.source_code.contains("npm_config_global"))
        && !(file.source_code.contains("tmpdir(")
            && signals.sinks_exec.is_empty()
            && signals.sinks_network.is_empty())
    {
        signals
            .sinks_exec
            .insert("install_hook_launcher_or_fs_mutation".to_string());
    }
}
