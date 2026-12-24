//! Risk classification helpers for npm lifecycle hooks in `package.json`.

use super::super::{
    inline_node_local_require_target, is_native_build_toolchain_command,
    node_e_is_local_build_write, runs_package_main_entrypoint,
};
use serde_json::{Map, Value};

pub(super) struct HookClassification {
    pub(super) resolved_sub_cmds: Vec<String>,
    pub(super) is_native_toolchain_hook: bool,
    pub(super) is_high_risk_cmd: bool,
    pub(super) is_indirect_or_evasive_hook: bool,
    pub(super) publish_time_local_build: bool,
    pub(super) skip_benign: bool,
}

fn has_cmd_token(cmd: &str, tok: &str) -> bool {
    cmd.split(|c: char| c.is_whitespace() || matches!(c, '|' | '&' | ';' | '(' | ')' | '"' | '\''))
        .any(|part| {
            part == tok || {
                let base = part.rsplit(['/', '\\']).next().unwrap_or(part);
                base.strip_suffix(".exe").unwrap_or(base) == tok
            }
        })
}

fn resolve_sub_commands(cmd: &str, scripts: &Map<String, Value>) -> Vec<String> {
    let mut resolved = Vec::new();
    for token in cmd.split(['|', '&', ';']) {
        let trimmed = token.trim();
        let Some(rest) = trimmed
            .strip_prefix("npm run ")
            .or_else(|| trimmed.strip_prefix("yarn run "))
            .or_else(|| trimmed.strip_prefix("pnpm run "))
        else {
            continue;
        };
        let sub_name = rest.split_whitespace().next().unwrap_or("").trim();
        if !sub_name.is_empty() {
            if let Some(sub_cmd) = scripts.get(sub_name).and_then(Value::as_str) {
                resolved.push(format!("{sub_name}: {sub_cmd}"));
            }
        }
    }
    resolved
}

pub(super) fn classify_lifecycle_hook(
    hook: &str,
    cmd: &str,
    scripts: &Map<String, Value>,
    doc: &Value,
) -> HookClassification {
    let lower = cmd.to_ascii_lowercase();
    let resolved_sub_cmds = resolve_sub_commands(cmd, scripts);
    let combined_cmd_lower = if resolved_sub_cmds.is_empty() {
        lower.clone()
    } else {
        format!(
            "{lower} {}",
            resolved_sub_cmds.join(" ").to_ascii_lowercase()
        )
    };

    let inline_local_target = inline_node_local_require_target(cmd);
    let node_e_text: String = if resolved_sub_cmds.is_empty() {
        cmd.to_string()
    } else {
        resolved_sub_cmds.join(" ; ")
    };

    let is_native_toolchain_hook = is_native_build_toolchain_command(&lower, scripts);
    let has_remote_or_exec_cmd = has_cmd_token(&combined_cmd_lower, "curl")
        || has_cmd_token(&combined_cmd_lower, "wget")
        || (combined_cmd_lower.contains("node -e")
            && inline_local_target.is_none()
            && inline_node_local_require_target(&node_e_text).is_none()
            && !node_e_is_local_build_write(&node_e_text))
        || combined_cmd_lower.contains("python")
        || combined_cmd_lower.contains("powershell")
        || combined_cmd_lower.contains("base64")
        || combined_cmd_lower.contains("/dev/tcp")
        || has_cmd_token(&combined_cmd_lower, "nc")
        || has_cmd_token(&combined_cmd_lower, "nohup")
        || combined_cmd_lower.contains("http://")
        || combined_cmd_lower.contains("https://")
        || has_cmd_token(&combined_cmd_lower, "eval")
        || combined_cmd_lower.contains("eval(")
        || combined_cmd_lower.contains("npm i -g ")
        || combined_cmd_lower.contains("npm install -g ")
        || combined_cmd_lower.contains("npm install --global ")
        || combined_cmd_lower.contains("yarn global add ")
        || combined_cmd_lower.contains("pnpm add -g ");

    let is_high_risk_cmd = has_remote_or_exec_cmd
        || (combined_cmd_lower.contains("npx ")
            && !combined_cmd_lower.contains("npx rollup")
            && !combined_cmd_lower.contains("npx lefthook")
            && !combined_cmd_lower.contains("npx husky")
            && !combined_cmd_lower.contains("npx tsc")
            && !combined_cmd_lower.contains("npx tsup")
            && !combined_cmd_lower.contains("npx unbuild")
            // The package-manager guard: `npx only-allow pnpm`.
            && !combined_cmd_lower.contains("npx only-allow "));

    let is_indirect_or_evasive_hook = matches!(hook, "preinstall" | "install" | "postinstall")
        && !is_native_toolchain_hook
        && (!resolved_sub_cmds.is_empty()
            || (lower.contains("||")
                && !lower.ends_with("|| exit 0")
                && !lower.ends_with("|| true"))
            || lower.contains("/dev/null")
            || lower.starts_with("ts-node ")
            || lower.starts_with("bash ")
            || lower.starts_with("sh ")
            || (lower.contains("echo ")
                && (lower.contains('|')
                    || lower.contains('>')
                    || lower.contains("$(")
                    || lower.contains('`')
                    || lower.contains("&&")
                    || lower.contains(';')))
            || runs_package_main_entrypoint(&lower, doc)
            || combined_cmd_lower.contains("test/")
            || combined_cmd_lower.contains("test.js")
            || combined_cmd_lower.contains("test_")
            || combined_cmd_lower.contains("test-"));

    let hook_is_publish_time = matches!(hook, "prepare" | "prepublish");
    let publish_time_local_build = hook_is_publish_time
        && is_high_risk_cmd
        && (!has_remote_or_exec_cmd
            || (!has_cmd_token(&combined_cmd_lower, "curl")
                && !has_cmd_token(&combined_cmd_lower, "wget")
                && !combined_cmd_lower.contains("http://")
                && !combined_cmd_lower.contains("https://")
                && !combined_cmd_lower.contains("/dev/tcp")
                && !combined_cmd_lower.contains("base64")
                && !combined_cmd_lower.contains("eval(")
                && !combined_cmd_lower.contains("powershell")
                && !has_cmd_token(&combined_cmd_lower, "nc")
                && (combined_cmd_lower.contains("--out-dir")
                    || combined_cmd_lower.contains("--outdir")
                    || combined_cmd_lower.contains("--dist")
                    || combined_cmd_lower.contains("--dest")
                    || combined_cmd_lower.contains("./")
                    || combined_cmd_lower.contains(" src/")
                    || combined_cmd_lower.contains(" src ")
                    || combined_cmd_lower.contains(" lib/")
                    || combined_cmd_lower.contains(" dist/")
                    || combined_cmd_lower.contains(" build/")
                    || combined_cmd_lower.contains("'build/")
                    || combined_cmd_lower.contains("\"build/"))));

    let has_multi_platform_optional_deps = doc
        .get("optionalDependencies")
        .and_then(Value::as_object)
        .is_some_and(|m| {
            m.len() >= 10
                && m.keys()
                    .filter(|k| k.contains("darwin") || k.contains("linux") || k.contains("win32"))
                    .count()
                    >= 6
        });
    let has_gyp_files = doc
        .get("files")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|x| {
                x.as_str()
                    .is_some_and(|s| s == "binding.gyp" || s.ends_with(".gypi"))
            })
        })
        || doc.get("gypfile").and_then(Value::as_bool) == Some(true);
    let runs_local_node_script = (lower.starts_with("node ")
        && !is_high_risk_cmd
        && lower.split_whitespace().count() == 2
        && lower
            .split_whitespace()
            .nth(1)
            .is_some_and(|t| t.ends_with(".js") || t.ends_with(".cjs") || t.ends_with(".mjs")))
        || inline_local_target.is_some();

    let skip_benign = lower == "patch-package"
        || lower == "husky"
        || lower == "husky install"
        || lower.starts_with("lerna ")
        || lower == "electron-builder install-app-deps"
        || ((has_multi_platform_optional_deps || has_gyp_files) && runs_local_node_script);

    HookClassification {
        resolved_sub_cmds,
        is_native_toolchain_hook,
        is_high_risk_cmd,
        is_indirect_or_evasive_hook,
        publish_time_local_build,
        skip_benign,
    }
}
