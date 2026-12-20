//! Dependency discovery from unpacked manifest files (`package.json`, `requirements.txt`).

use super::{followed_file_metadata, normalized_rel_path};
use antibluff_core::{DependencySpec, Ecosystem};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

const AUX_CONTAINS: [&str; 11] = [
    "/doc/",
    "/docs/",
    "/test/",
    "/tests/",
    "/__tests__/",
    "/examples/",
    "/example/",
    "/samples/",
    "/benchmarks/",
    "/sources/",
    "/node_modules/",
];

const AUX_PREFIXES: [&str; 7] = [
    "doc/",
    "docs/",
    "test/",
    "tests/",
    "examples/",
    "sources/",
    "node_modules/",
];

/// Extract declared dependencies from `package.json`, `requirements.txt`, or `METADATA` inside `root_dir`.
pub fn discover_dependencies(root_dir: &Path, default_ecosystem: Ecosystem) -> Vec<DependencySpec> {
    let mut deps = Vec::new();
    let has_wheel_subdir = root_dir.join("wheel").is_dir();

    for entry in WalkDir::new(root_dir)
        .max_depth(4)
        .into_iter()
        .filter_map(Result::ok)
    {
        // File symlinks are read through — a symlinked `package.json` still declares the
        // package's dependencies (the Homebrew layout); directory links stay unfollowed.
        if followed_file_metadata(&entry).is_none() {
            continue;
        }
        let rel_lower = normalized_rel_path(entry.path(), root_dir).to_ascii_lowercase();

        // Skip non-runtime auxiliary directories (docs, tests, examples, sub-node_modules, upstream reference copies)
        if is_auxiliary_path(&rel_lower) {
            continue;
        }

        // When a PyPI wheel is present alongside an sdist, runtime dependencies come from the wheel/PyPI metadata,
        // not from sdist development/tox `requirements.txt` files.
        if has_wheel_subdir && rel_lower.starts_with("sdist/") {
            continue;
        }

        let file_name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if file_name == "package.json" {
            parse_package_json_deps(entry.path(), &mut deps);
        } else if file_name == "requirements.txt" {
            parse_requirements_txt_deps(entry.path(), &mut deps);
        }
    }

    let _ = default_ecosystem;
    deps
}

fn is_auxiliary_path(rel_lower: &str) -> bool {
    AUX_CONTAINS.iter().any(|p| rel_lower.contains(p))
        || AUX_PREFIXES.iter().any(|p| rel_lower.starts_with(p))
}

fn parse_package_json_deps(path: &Path, deps: &mut Vec<DependencySpec>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
        return;
    };
    for field in ["dependencies", "optionalDependencies"] {
        if let Some(obj) = json.get(field).and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(ver) = v.as_str() {
                    deps.push(DependencySpec {
                        name: k.clone(),
                        version_req: clean_npm_version(ver),
                        ecosystem: Ecosystem::Npm,
                        is_dev: false,
                    });
                }
            }
        }
    }
}

fn parse_requirements_txt_deps(path: &Path, deps: &mut Vec<DependencySpec>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if let Some((pkg, ver)) = trimmed.split_once("==") {
            deps.push(DependencySpec {
                name: pkg.trim().to_string(),
                version_req: ver.trim().to_string(),
                ecosystem: Ecosystem::PyPi,
                is_dev: false,
            });
        }
    }
}

fn clean_npm_version(ver: &str) -> String {
    ver.trim()
        .trim_start_matches('^')
        .trim_start_matches('~')
        .trim_start_matches(">=")
        .trim_start_matches('=')
        .trim()
        .to_string()
}
