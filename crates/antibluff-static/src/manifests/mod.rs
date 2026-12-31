//! Manifest-level analysis: package.json hooks/dependencies, extension manifests, and
//! shared manifest helpers. Ecosystem-specific analyses live in sibling modules.

use antibluff_core::{Finding, SuspiciousSlice};
use std::collections::BTreeSet;

#[derive(Debug, Default)]
pub struct ManifestAnalysisOutput {
    pub findings: Vec<Finding>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
}

pub(super) fn find_line_number(text: &str, needle: &str) -> Option<usize> {
    text.lines()
        .enumerate()
        .find(|(_, line)| line.contains(needle))
        .map(|(idx, _)| idx + 1)
}

/// Standard native-addon toolchain packages are consumed by node-gyp / the install script,
/// not by `require()` in library code.
pub(super) const NATIVE_BUILD_TOOLCHAIN_DEPS: &[&str] = &[
    "node-addon-api",
    "nan",
    "bindings",
    "node-gyp",
    "node-gyp-build",
    "node-gyp-build-optional-packages",
    "prebuild-install",
    "prebuildify",
    "node-pre-gyp",
    "@mapbox/node-pre-gyp",
    "cmake-js",
];

/// Type packages and transpiler runtime helpers are injected by the build tool (or inlined by
/// the bundler) and are routinely declared without any literal import in shipped code.
pub(super) fn is_runtime_helper_dep(dep_name: &str) -> bool {
    dep_name.starts_with("@types/")
        || matches!(
            dep_name,
            "tslib"
                | "@babel/runtime"
                | "@babel/runtime-corejs2"
                | "@babel/runtime-corejs3"
                | "@swc/helpers"
                | "regenerator-runtime"
                | "core-js"
                | "core-js-pure"
                | "reflect-metadata"
                | "whatwg-fetch"
                | "typescript"
        )
}

/// Everything needed to decide whether a declared dependency is referenced by (or exempt for)
/// this package. Shared by the "unreferenced" and "newly injected" phantom-dependency checks so
/// both apply exactly the same exemptions.
pub(super) struct DepReferenceContext<'a> {
    combined_code: &'a str,
    imported_npm_pkgs: &'a BTreeSet<String>,
    manifest_transform_refs: &'a str,
    doc_and_field_refs: &'a str,
    pkg_name: &'a str,
    pkg_scope: Option<&'a str>,
    has_native_build_descriptor: bool,
}

impl DepReferenceContext<'_> {
    fn is_referenced_or_exempt(&self, dep_name: &str) -> bool {
        // Sibling packages in the same `@scope/` (`@babel/*` inside `@babel/*`) or official
        // umbrella subpackages (`d3` -> `d3-*`).
        let is_same_scope_or_umbrella = self
            .pkg_scope
            .is_some_and(|sc| dep_name.starts_with(&format!("{}/", sc)))
            || (!self.pkg_name.is_empty() && dep_name.starts_with(&format!("{}-", self.pkg_name)));
        let is_native_toolchain_dep =
            self.has_native_build_descriptor && NATIVE_BUILD_TOOLCHAIN_DEPS.contains(&dep_name);
        self.imported_npm_pkgs.contains(dep_name)
            || self.combined_code.contains(dep_name)
            || self.manifest_transform_refs.contains(dep_name)
            || self.doc_and_field_refs.contains(dep_name)
            || is_same_scope_or_umbrella
            || is_native_toolchain_dep
    }
}

/// Minimal semver parse: `(major, minor, patch, prerelease)` where `prerelease` is `None` for a
/// release and `Some(n)` for a pre-release (`n` = its trailing numeric identifier, or 0).
/// Accepts a leading `v`; build metadata is ignored. Returns `None` for non-numeric components
/// (`latest`, `1.x`).
pub(super) fn parse_simple_semver(v: &str) -> Option<(u64, u64, u64, Option<u64>)> {
    let v = v.trim().trim_start_matches('v');
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => {
            let p = p.split('+').next().unwrap_or(p);
            let n = p
                .rsplit('.')
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            (c, Some(n))
        }
        None => (v, None),
    };
    let core = core.split('+').next().unwrap_or(core);
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

/// The release the current one should be diffed against: the highest version strictly lower
/// than `current` on the same major line. Stable releases are preferred; pre-releases are used
/// when `current` is itself a pre-release or when the major line has no stable release below
/// `current` yet (`1.0.0-beta.25` is the real predecessor of a first stable `1.0.1`). Returns
/// `None` when `current` is the first release of its major line.
pub(super) fn select_previous_version<'a, I>(versions: I, current: &str) -> Option<&'a String>
where
    I: IntoIterator<Item = &'a String>,
{
    let cur = parse_simple_semver(current)?;
    let cur_major = cur.0;
    let cur_is_pre = cur.3.is_some();
    // Order pre-releases below the release they precede: `(.., is_release, pre_number)`.
    let rank = |(ma, mi, pa, pre): (u64, u64, u64, Option<u64>)| {
        (ma, mi, pa, pre.is_none(), pre.unwrap_or(0))
    };
    let cur_rank = rank(cur);
    let lower_same_major: Vec<_> = versions
        .into_iter()
        .filter_map(|v| parse_simple_semver(v).map(|p| (p, v)))
        .filter(|((ma, _, _, _), v)| *ma == cur_major && v.as_str() != current)
        .map(|(p, v)| (rank(p), v))
        .filter(|(r, _)| *r < cur_rank)
        .collect();
    let stable = lower_same_major
        .iter()
        .filter(|(r, _)| r.3)
        .max_by_key(|(r, _)| *r)
        .map(|(_, v)| *v);
    if !cur_is_pre {
        if let Some(v) = stable {
            return Some(v);
        }
    }
    lower_same_major
        .iter()
        .max_by_key(|(r, _)| *r)
        .map(|(_, v)| *v)
}

mod extension_manifest;
mod hollow;
mod homebrew;
mod identity;
mod imports_verification;
mod npm_deps;
mod npm_hooks;
mod package_json;
mod phantom_deps;
mod pyc;
mod python_pth;
mod vsix;

pub(crate) use extension_manifest::*;
pub(crate) use hollow::*;
pub(crate) use homebrew::*;
pub(crate) use identity::*;
use imports_verification::*;
pub(crate) use npm_deps::*;
pub use npm_deps::{analyze_npm_install_anomalies, npm_install_anomalies};
pub(crate) use npm_hooks::*;
pub use npm_hooks::{is_native_build_toolchain_command, NATIVE_BUILD_HOOK_SUFFIX};
pub(crate) use package_json::*;
pub(crate) use phantom_deps::*;
use pyc::*;
pub(crate) use python_pth::*;
use vsix::*;

#[cfg(test)]
mod suffix_squat_tests;

#[cfg(test)]
mod phantom_dep_tests;
