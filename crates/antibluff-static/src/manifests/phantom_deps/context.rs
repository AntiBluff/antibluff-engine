//! Context collection, previous-release dependency lookup, and package age helpers for phantom-dep analysis.

use super::super::{
    extract_imported_npm_packages, is_runtime_helper_dep, select_previous_version,
    DepReferenceContext,
};
use antibluff_core::{ExtractedArtifact, FileKind};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fs;

pub(super) struct PhantomScanContext {
    pub(super) prev_dep_names: Option<BTreeSet<String>>,
    pub(super) prev_version_label: String,
    pub(super) combined_code: String,
    pub(super) imported_npm_pkgs: BTreeSet<String>,
    pub(super) doc_and_field_refs: String,
    pub(super) manifest_transform_refs: String,
    pub(super) has_native_build_descriptor: bool,
    pub(super) referenced_non_type_deps: usize,
    pub(super) total_non_type_deps: usize,
    pub(super) unreferenced_deps: Vec<(String, String)>,
}

impl PhantomScanContext {
    pub(super) fn dep_ref_context<'a>(
        &'a self,
        pkg_name: &'a str,
        pkg_scope: Option<&'a str>,
    ) -> DepReferenceContext<'a> {
        DepReferenceContext {
            combined_code: &self.combined_code,
            imported_npm_pkgs: &self.imported_npm_pkgs,
            manifest_transform_refs: &self.manifest_transform_refs,
            doc_and_field_refs: &self.doc_and_field_refs,
            pkg_name,
            pkg_scope,
            has_native_build_descriptor: self.has_native_build_descriptor,
        }
    }
}

pub(super) fn build_scan_context(
    artifact: &ExtractedArtifact,
    pkg_doc: &Value,
    curr_deps: &Map<String, Value>,
    pkg_name_str: &str,
    pkg_scope: Option<&str>,
    pkg_version: &str,
) -> PhantomScanContext {
    let (prev_dep_names, prev_version_label) = load_previous_dep_names(artifact, pkg_version);

    let mut combined_code = String::new();
    for file in &artifact.files {
        if file.relative_path.contains("/node_modules/") {
            continue;
        }
        if (matches!(file.kind, FileKind::JavaScript | FileKind::TypeScript)
            || file.relative_path.ends_with(".json"))
            && !file.relative_path.ends_with("package.json")
            && !file.relative_path.contains("package_info-")
        {
            if let Ok(code) = fs::read_to_string(&file.absolute_path) {
                combined_code.push_str(&code);
                combined_code.push('\n');
            }
        }
    }

    // Native-addon build descriptors reference build-time dependencies by name
    // (`<!(node -p "require('node-addon-api').include")`), so they count as code references.
    let has_native_build_descriptor = artifact.files.iter().any(|f| {
        let rel = f.relative_path.as_str();
        !rel.contains("/node_modules/")
            && (rel.ends_with("binding.gyp")
                || rel.ends_with(".gypi")
                || rel.ends_with("CMakeLists.txt"))
    }) || pkg_doc.get("gypfile").and_then(Value::as_bool)
        == Some(true);

    for file in &artifact.files {
        let rel = file.relative_path.as_str();
        if !rel.contains("/node_modules/")
            && (rel.ends_with("binding.gyp") || rel.ends_with(".gypi"))
        {
            if let Ok(code) = fs::read_to_string(&file.absolute_path) {
                combined_code.push_str(&code);
                combined_code.push('\n');
            }
        }
    }
    let imported_npm_pkgs = extract_imported_npm_packages(&combined_code);

    // Prose and manifest fields that legitimately name a dependency without `require()`-ing it.
    let mut doc_and_field_refs = String::new();
    for file in &artifact.files {
        if file.relative_path.contains("/node_modules/") || file.size_bytes > 512 * 1024 {
            continue;
        }
        let lower = file.relative_path.to_ascii_lowercase();
        let fname = lower.rsplit('/').next().unwrap_or(&lower);
        if fname.starts_with("readme")
            || fname.starts_with("changelog")
            || fname.starts_with("history")
        {
            if let Ok(txt) = fs::read_to_string(&file.absolute_path) {
                doc_and_field_refs.push_str(&txt);
                doc_and_field_refs.push('\n');
            }
        }
    }
    for key in [
        "peerDependencies",
        "optionalDependencies",
        "exports",
        "browser",
        "bin",
        "imports",
    ] {
        if let Some(v) = pkg_doc.get(key) {
            doc_and_field_refs.push_str(&v.to_string());
            doc_and_field_refs.push('\n');
        }
    }

    // Check if dependencies are referenced in bundler/transform/script fields of package.json
    let mut manifest_transform_refs = String::new();
    for key in [
        "browserify",
        "babel",
        "scripts",
        "eslintConfig",
        "prettier",
        "browserslist",
    ] {
        if let Some(v) = pkg_doc.get(key) {
            manifest_transform_refs.push_str(&v.to_string());
            manifest_transform_refs.push('\n');
        }
    }

    let dep_ctx = DepReferenceContext {
        combined_code: &combined_code,
        imported_npm_pkgs: &imported_npm_pkgs,
        manifest_transform_refs: &manifest_transform_refs,
        doc_and_field_refs: &doc_and_field_refs,
        pkg_name: pkg_name_str,
        pkg_scope,
        has_native_build_descriptor,
    };

    let mut referenced_non_type_deps = 0usize;
    let mut total_non_type_deps = 0usize;
    let mut unreferenced_deps = Vec::new();
    for (dep_name, dep_ver_val) in curr_deps {
        if is_runtime_helper_dep(dep_name) {
            continue;
        }
        total_non_type_deps += 1;
        let dep_ver = dep_ver_val.as_str().unwrap_or("*").to_string();
        if dep_ctx.is_referenced_or_exempt(dep_name) {
            referenced_non_type_deps += 1;
        } else {
            unreferenced_deps.push((dep_name.clone(), dep_ver));
        }
    }

    PhantomScanContext {
        prev_dep_names,
        prev_version_label,
        combined_code,
        imported_npm_pkgs,
        doc_and_field_refs,
        manifest_transform_refs,
        has_native_build_descriptor,
        referenced_non_type_deps,
        total_non_type_deps,
        unreferenced_deps,
    }
}

fn load_previous_dep_names(
    artifact: &ExtractedArtifact,
    pkg_version: &str,
) -> (Option<BTreeSet<String>>, String) {
    let mut prev_version_label = String::from("previous release");
    if let Some(obj) = artifact
        .metadata
        .get("previous_dependencies")
        .and_then(Value::as_object)
    {
        if let Some(pv) = artifact
            .metadata
            .get("previous_version")
            .and_then(Value::as_str)
        {
            prev_version_label = pv.to_string();
        }
        return (Some(obj.keys().cloned().collect()), prev_version_label);
    }

    let Some(pinfo_file) = artifact
        .files
        .iter()
        .find(|f| f.relative_path.contains("package_info-") && f.relative_path.ends_with(".json"))
    else {
        return (None, prev_version_label);
    };
    let Ok(pinfo_text) = fs::read_to_string(&pinfo_file.absolute_path) else {
        return (None, prev_version_label);
    };
    let Ok(pinfo_doc) = serde_json::from_str::<Value>(&pinfo_text) else {
        return (None, prev_version_label);
    };
    let Some(versions_map) = pinfo_doc.get("versions").and_then(Value::as_object) else {
        return (None, prev_version_label);
    };
    // Registry `versions` objects are in publish order, which interleaves backport lines.
    // Compare against the highest release strictly below this one on the same major line.
    let Some(prev_ver) = select_previous_version(versions_map.keys(), pkg_version) else {
        return (None, prev_version_label);
    };
    prev_version_label = prev_ver.clone();
    let set = versions_map
        .get(prev_ver)
        .and_then(|v| v.get("dependencies"))
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    (Some(set), prev_version_label)
}
