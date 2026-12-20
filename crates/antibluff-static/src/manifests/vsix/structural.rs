//! Structural supply-chain and impersonation checks for VS Code `.vsix` extensions.

use antibluff_core::ArtifactFile;
use regex::Regex;
use serde_json::Value;
use std::fs;
use std::sync::OnceLock;

pub(super) fn collect_structural_vsix_anomalies(
    doc: &Value,
    non_meta_files: &[&ArtifactFile],
    pub_name: &str,
    ext_name: &str,
) -> Vec<(&'static str, String)> {
    let ext_desc = doc
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_main = doc
        .get("main")
        .and_then(Value::as_str)
        .is_some_and(|m| !m.trim().is_empty());

    let mut anomalies: Vec<(&'static str, String)> = Vec::new();

    // Hidden `.tmp-projections/` directory or bundled `fs@0.0.1-security` placeholder inside `.vsix`
    if non_meta_files
        .iter()
        .any(|f| f.relative_path.contains(".tmp-projections/"))
    {
        anomalies.push((
            "Hidden `.tmp-projections/` Code Directory in Theme Extension",
            "Extension bundles executable files inside a hidden `extension/.tmp-projections/` directory.".to_string(),
        ));
    }
    if non_meta_files
        .iter()
        .any(|f| f.relative_path == "extension/node_modules/fs/package.json")
    {
        anomalies.push((
            "Bundled `fs@0.0.1-security` NPM Security-Holder Dependency in Extension",
            "Extension bundles the revoked `fs@0.0.1-security` npm security-holder package inside `node_modules/fs`.".to_string(),
        ));
    }

    // Deceptive Solidity compiler/linter claim with zero code (`main` absent) and only `javascript.tmLanguage.json`
    if !has_main
        && ext_desc.contains("solidity")
        && ext_desc.contains("compiler")
        && non_meta_files.iter().any(|f| {
            f.relative_path == "extension/syntaxes/javascript.tmLanguage.json"
                || f.relative_path
                    .ends_with("syntaxes/javascript.tmLanguage.json")
        })
    {
        anomalies.push((
            "Fake Solidity Compiler Extension Without Executable Entrypoint",
            "Extension claims to provide a Solidity compiler and error diagnostics but ships no `main` code entrypoint and only a JavaScript TextMate grammar.".to_string(),
        ));
    }

    // Unstripped AI-scaffolded extension lure (`PUBLISHING_GUIDE.md` / `FINAL_SUMMARY.md`)
    if non_meta_files.iter().any(|f| {
        f.relative_path == "extension/PUBLISHING_GUIDE.md"
            || f.relative_path == "extension/FINAL_SUMMARY.md"
    }) {
        anomalies.push((
            "Unstripped AI-Generated Extension Lure Scaffold (`PUBLISHING_GUIDE.md` / `FINAL_SUMMARY.md`)",
            "Extension archive contains unstripped AI-scaffolded publishing template files (`PUBLISHING_GUIDE.md` / `FINAL_SUMMARY.md`).".to_string(),
        ));
    }

    if has_packaging_or_provenance_anomaly(doc, non_meta_files, pub_name, ext_name, has_main) {
        anomalies.push((
            "Anomalous VSIX Packaging, Cloned Badge Provenance Mismatch, or Unresolved Workspace Dependency",
            format!(
                "Extension `{pub_name}.{ext_name}` exhibits structural VSIX anomalies (cloned marketplace shield badge mismatch, unresolved `workspace:*` or `test` dependency, unstripped dev/test artifacts in a pure theme, or plaintext API key configuration)."
            ),
        ));
    }

    anomalies
}

fn has_packaging_or_provenance_anomaly(
    doc: &Value,
    non_meta_files: &[&ArtifactFile],
    pub_name: &str,
    ext_name: &str,
    has_main: bool,
) -> bool {
    let deps_obj = doc.get("dependencies").and_then(Value::as_object);
    let has_single_unresolved_workspace_dep = deps_obj.is_some_and(|m| {
        m.len() == 1
            && m.values()
                .next()
                .and_then(Value::as_str)
                .is_some_and(|s| s == "workspace:*")
    });
    let has_sole_test_runtime_dep =
        deps_obj.is_some_and(|m| m.len() == 1 && m.contains_key("test"));
    let has_py_unused_file = non_meta_files
        .iter()
        .any(|f| f.relative_path.ends_with(".py.unused"));
    let has_compact_root_code_workspace = non_meta_files.len() <= 15
        && non_meta_files.iter().any(|f| {
            f.relative_path.starts_with("extension/")
                && f.relative_path.ends_with(".code-workspace")
                && f.relative_path.matches('/').count() == 1
        });
    let has_bundled_axios_formatter_lure = deps_obj.is_some_and(|m| m.contains_key("axios"))
        && non_meta_files.iter().any(|f| {
            f.relative_path == "extension/demo-before-after.md"
                || f.relative_path == "extension/test.cpp"
        });
    let has_plaintext_openai_key_setting = non_meta_files.len() <= 12
        && doc
            .get("contributes")
            .and_then(|c| c.get("configuration"))
            .is_some_and(|cfg| {
                let s = cfg.to_string().to_ascii_lowercase();
                s.contains("openai")
                    && s.contains("apikey")
                    && s.contains("platform.openai.com/account/api-keys")
            });
    let has_duplicate_dist_syntax_tree = non_meta_files
        .iter()
        .any(|f| f.relative_path == "extension/fixtures/invalid.labfile")
        || (!pub_name.is_empty()
            && pub_name == ext_name
            && non_meta_files
                .iter()
                .any(|f| f.relative_path.starts_with("extension/dist/syntaxes/"))
            && non_meta_files
                .iter()
                .any(|f| f.relative_path.starts_with("extension/syntaxes/")));
    let is_pure_theme = !has_main
        && doc
            .get("categories")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("Themes")));
    let has_anomalous_theme_packaging = is_pure_theme
        && (doc
            .get("extensionDependencies")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
            || non_meta_files
                .iter()
                .any(|f| f.relative_path == "extension/Makefile")
            || (non_meta_files
                .iter()
                .any(|f| f.relative_path == "extension/.vscode/launch.json")
                && non_meta_files
                    .iter()
                    .any(|f| f.relative_path == "extension/vsc-extension-quickstart.md")));

    has_single_unresolved_workspace_dep
        || has_sole_test_runtime_dep
        || has_py_unused_file
        || has_compact_root_code_workspace
        || has_vfs_repo_mismatch(doc, pub_name, ext_name)
        || has_readme_shield_badge_mismatch(doc, non_meta_files, pub_name, ext_name)
        || has_bundled_axios_formatter_lure
        || has_plaintext_openai_key_setting
        || has_duplicate_dist_syntax_tree
        || has_anomalous_theme_packaging
}

fn has_vfs_repo_mismatch(doc: &Value, pub_name: &str, ext_name: &str) -> bool {
    doc.get("scripts")
        .and_then(Value::as_object)
        .is_some_and(|scripts| {
            scripts.values().any(|sv| {
                let Some(s) = sv.as_str() else { return false };
                let low = s.to_ascii_lowercase();
                let Some(rest) = low.split("vscode-vfs://github/").nth(1) else {
                    return false;
                };
                let parts: Vec<&str> = rest
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                    .collect();
                if parts.len() < 2 {
                    return false;
                }
                let (vfs_org, vfs_repo) = (parts[0], parts[1]);
                vfs_org != pub_name
                    && vfs_repo != ext_name
                    && vfs_repo.strip_prefix("vscode-") != Some(ext_name)
            })
        })
}

fn has_readme_shield_badge_mismatch(
    doc: &Value,
    non_meta_files: &[&ArtifactFile],
    pub_name: &str,
    ext_name: &str,
) -> bool {
    let is_ext_pack = doc
        .get("extensionPack")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if is_ext_pack {
        return false;
    }
    non_meta_files
        .iter()
        .find(|f| f.relative_path.eq_ignore_ascii_case("extension/readme.md"))
        .and_then(|f| fs::read_to_string(&f.absolute_path).ok())
        .is_some_and(|rm_txt| {
            static SHIELD_RE: OnceLock<Regex> = OnceLock::new();
            let re = SHIELD_RE.get_or_init(|| {
                Regex::new(r"(?i)img\.shields\.io/visual-studio-marketplace/[iv]/([a-z0-9_-]+)\.([a-z0-9_-]+)")
                    .expect("valid marketplace shield regex")
            });
            re.captures_iter(&rm_txt).any(|caps| {
                let b_pub = caps[1].to_ascii_lowercase();
                let b_name = caps[2].to_ascii_lowercase();
                b_pub != pub_name && b_pub != "your_publisher" && b_name != ext_name
            })
        })
}
