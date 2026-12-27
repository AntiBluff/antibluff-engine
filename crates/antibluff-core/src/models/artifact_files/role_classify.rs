//! File role classification logic (`classify_file_role`).

use super::matchers::{
    is_ci_or_repo_config_path, is_doc_dir, is_test_dir, is_test_filename, is_test_or_doc_dir,
    is_tooling_path, is_vendored_path,
};
use super::{FileKind, FileRole};

/// Classify a file's canonical role within a package.
/// `has_primary_runtime_code` indicates whether the package contains deliverable runtime code outside `test/`/`doc/`/`examples/`,
/// ensuring a tiny malicious package whose sole module is named `test/hello.py` is still treated as `RuntimeCode`.
#[must_use]
pub fn classify_file_role(
    relative_path: &str,
    kind: FileKind,
    has_primary_runtime_code: bool,
) -> FileRole {
    let base_path = relative_path.split('#').next().unwrap_or(relative_path);
    let lower = base_path.replace('\\', "/").to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);

    // 1. Install-time or startup hooks
    if !is_test_or_doc_dir(&lower) && is_install_hook(&lower, fname) {
        return FileRole::InstallHook;
    }

    // 2. Package metadata & manifests
    if is_package_metadata(kind, fname) {
        return FileRole::PackageMetadata;
    }

    // 3. Documentation, Sphinx static assets, and examples
    if !is_ai_skill_doc(&lower, fname)
        && (is_doc_filename(fname) || (has_primary_runtime_code && is_doc_dir(&lower)))
    {
        return FileRole::DocumentationOrExample;
    }

    // 3b. CI / repository tooling configuration is never executed by package consumers.
    if is_ci_or_repo_config_path(&lower, fname) {
        return FileRole::DevOrReleaseTooling;
    }

    // 4. Unit tests, vendored code, and repo tooling (only when primary runtime code exists outside test paths)
    if has_primary_runtime_code {
        if is_test_filename(fname) || is_test_dir(&lower) {
            return FileRole::TestOrFixture;
        }
        if is_vendored_path(&lower) {
            return FileRole::VendoredDependency;
        }
        if is_tooling_path(base_path, &lower, fname) {
            return FileRole::DevOrReleaseTooling;
        }
    }

    // 5. Native binaries
    if kind.is_native_binary() {
        return FileRole::NativeBinary;
    }

    // 6. Deliverable runtime code
    if matches!(
        kind,
        FileKind::JavaScript
            | FileKind::TypeScript
            | FileKind::Python
            | FileKind::Ruby
            | FileKind::Lua
            | FileKind::Shell
    ) || fname.ends_with(".vim")
        || fname.ends_with(".html")
        || fname.ends_with(".htm")
        // A root-level notebook is deliverable content, exactly like an HTML entrypoint:
        // its code cells are what the reader (or the agent) is told to run. Notebooks in
        // docs/examples are still classified non-delivery by section 3 above.
        || fname.ends_with(".ipynb")
    {
        return FileRole::RuntimeCode;
    }

    FileRole::OtherData
}

fn is_install_hook(lower: &str, fname: &str) -> bool {
    let is_nested_lib_or_src = lower.contains("/lib/")
        || lower.starts_with("lib/")
        || lower.contains("/src/")
        || lower.starts_with("src/")
        || lower.contains("/build/")
        || lower.starts_with("build/");

    (fname == "setup.py" && !lower.ends_with("_setup.py"))
        || fname.ends_with(".pth")
        || fname.contains("preinstall")
        || fname.contains("postinstall")
        || (matches!(
            fname,
            "install.js"
                | "install.mjs"
                | "install.cjs"
                | "install.sh"
                | "install.bat"
                | "install.ps1"
        ) && !is_nested_lib_or_src)
}

fn is_package_metadata(kind: FileKind, fname: &str) -> bool {
    kind == FileKind::ManifestJson
        || matches!(
            fname,
            "package.json"
                | "manifest.json"
                | "metadata"
                | "pkg-info"
                | "pyproject.toml"
                | "setup.cfg"
                | "entry_points.txt"
                | "top_level.txt"
                | "requires.txt"
                | "requirements.txt"
                | "record"
                | "wheel"
        )
}

fn is_ai_skill_doc(lower: &str, fname: &str) -> bool {
    fname == "skill.md"
        || fname == "agent.md"
        || fname == "claude.md"
        || (fname.ends_with(".md")
            && (lower.contains("/rules/")
                || lower.starts_with("rules/")
                || lower.contains("/references/")
                || lower.contains("/resources/")
                || (!is_doc_dir(lower)
                    && (lower.contains("/agents/")
                        || lower.starts_with("agents/")
                        || lower.contains("/commands/")
                        || lower.starts_with("commands/")))))
}

fn is_doc_filename(fname: &str) -> bool {
    fname.ends_with(".md")
        || fname.ends_with(".markdown")
        || fname.ends_with(".rst")
        || fname.ends_with(".1")
        || matches!(fname, "license" | "changelog" | "authors" | "notice")
}
