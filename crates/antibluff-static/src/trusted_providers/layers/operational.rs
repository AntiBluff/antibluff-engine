//! Layer 2 operational safety checks for verified-provider scripts and install hooks.

use crate::trusted_providers::catalogs::VerifiedProviderMatch;
use crate::trusted_providers::verify::{extract_http_urls, url_belongs_to_provider};
use antibluff_core::{ExtractedArtifact, FileKind};
use std::fs;

const SENSITIVE_CRED_MARKERS: &[&str] = &[
    ".npmrc",
    ".pypirc",
    ".ssh/",
    ".aws/credentials",
    ".kube/config",
    "id_rsa",
    "id_ed25519",
    "NPM_TOKEN",
    "GITHUB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "PRIVATE_KEY",
    "/etc/shadow",
    "Login Data",
    "Cookies",
];

/// Layer 2: Verify that a specific script file either makes zero outbound network calls and
/// accesses zero sensitive credential stores, or only contacts URLs belonging to the provider's
/// `trusted_domains` / `verified_repo_orgs` without touching credentials or `eval`/`new Function`.
pub(super) fn is_script_file_operationally_safe(
    relative_path: &str,
    artifact: &ExtractedArtifact,
    verified: &VerifiedProviderMatch,
) -> bool {
    let clean_rel = relative_path.split('#').next().unwrap_or(relative_path);
    let Some(file) = artifact
        .files
        .iter()
        .find(|f| f.relative_path == clean_rel || f.relative_path.ends_with(clean_rel))
    else {
        return false;
    };

    let Ok(text) = fs::read_to_string(&file.absolute_path) else {
        return false;
    };

    is_script_text_operationally_safe(&text, artifact, verified)
}

pub(super) fn verify_all_lifecycle_hook_scripts(
    artifact: &ExtractedArtifact,
    verified: &VerifiedProviderMatch,
) -> bool {
    let hook_referenced = crate::collect_lifecycle_hook_script_paths(artifact);
    for file in &artifact.files {
        let lower = file.relative_path.to_ascii_lowercase();
        if lower.contains("/node_modules/")
            || lower.starts_with("node_modules/")
            || lower.contains("/sources/")
            || lower.starts_with("sources/")
        {
            continue;
        }
        let role = antibluff_core::classify_file_role(&file.relative_path, file.kind, true);
        if matches!(
            role,
            antibluff_core::FileRole::TestOrFixture
                | antibluff_core::FileRole::DocumentationOrExample
        ) {
            continue;
        }
        let fname = lower.rsplit('/').next().unwrap_or(&lower);
        let is_hook_or_installer = matches!(
            role,
            antibluff_core::FileRole::InstallHook | antibluff_core::FileRole::DevOrReleaseTooling
        ) || hook_referenced.contains(&file.relative_path)
            || fname.contains("install")
            || fname.contains("configure");

        if is_hook_or_installer
            && matches!(
                file.kind,
                FileKind::JavaScript
                    | FileKind::TypeScript
                    | FileKind::Python
                    | FileKind::Ruby
                    | FileKind::Shell
            )
        {
            if let Ok(text) = fs::read_to_string(&file.absolute_path) {
                if !is_script_text_operationally_safe(&text, artifact, verified) {
                    return false;
                }
            }
        }
    }
    true
}

fn is_script_text_operationally_safe(
    text: &str,
    artifact: &ExtractedArtifact,
    verified: &VerifiedProviderMatch,
) -> bool {
    if SENSITIVE_CRED_MARKERS.iter().any(|m| text.contains(m)) {
        return false;
    }

    let spawns_process = text.contains("child_process")
        || text.contains("execSync(")
        || text.contains("execFileSync(")
        || text.contains("spawnSync(")
        || text.contains(".exec(")
        || text.contains(".spawn(")
        || text.contains("os.system")
        || text.contains("subprocess.")
        || text.contains("Runtime.getRuntime");
    let invokes_shell_interpreter = text.contains("/bin/sh")
        || text.contains("/bin/bash")
        || text.contains("bash -c")
        || text.contains("sh -c")
        || text.contains("cmd.exe")
        || text.contains("/c ")
        || text.contains("powershell")
        || text.contains("pwsh");
    if spawns_process && invokes_shell_interpreter {
        return false;
    }

    let has_active_net_api = text.contains("https.get")
        || text.contains("https.request")
        || text.contains("http.get")
        || text.contains("http.request")
        || text.contains("fetch(")
        || text.contains("axios.")
        || text.contains("urllib.request")
        || text.contains("requests.get")
        || text.contains("requests.post")
        || text.contains("curl ")
        || text.contains("wget ");

    if has_active_net_api {
        if text.contains("eval(") || text.contains("new Function(") {
            return false;
        }
        let mut urls = extract_http_urls(text);
        if urls.is_empty() && (text.contains("package.json") || text.contains("binURL")) {
            if let Some(pkg_file) = artifact.files.iter().find(|f| {
                f.relative_path.ends_with("package.json")
                    && !f.relative_path.contains("/node_modules/")
                    && !f.relative_path.starts_with("node_modules/")
            }) {
                if let Ok(pkg_raw) = fs::read_to_string(&pkg_file.absolute_path) {
                    urls = extract_http_urls(&pkg_raw);
                }
            }
        }
        if urls.is_empty() {
            return false;
        }
        for u in &urls {
            if !url_belongs_to_provider(u, verified) {
                return false;
            }
        }
    }

    true
}
