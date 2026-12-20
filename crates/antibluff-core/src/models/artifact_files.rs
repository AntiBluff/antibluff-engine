//! File kinds, delivery roles, artifact file inventories, and role classification.

mod matchers;
mod role_classify;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use super::{Ecosystem, TargetSpec};

pub use matchers::is_ci_or_repo_config_path;
pub use role_classify::classify_file_role;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    JavaScript,
    TypeScript,
    Python,
    Ruby,
    Lua,
    Shell,
    ManifestJson,
    NativeMachO,
    NativeElf,
    NativePe,
    WebAssembly,
    Archive,
    TextOrConfig,
    Other,
}

impl FileKind {
    /// True for compiled native/WASM binary formats (determined by magic-byte file signature or
    /// native binary extension).
    #[must_use]
    pub fn is_native_binary(self) -> bool {
        matches!(
            self,
            FileKind::NativeMachO
                | FileKind::NativeElf
                | FileKind::NativePe
                | FileKind::WebAssembly
        )
    }
}

/// Canonical execution/structural role of a file inside a package archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    /// Install-time or interpreter-startup hook (`setup.py`, `.pth`, `preinstall`/`postinstall`, Homebrew formula)
    InstallHook,
    /// Deliverable runtime library module or CLI script
    RuntimeCode,
    /// Native Mach-O, ELF, PE, or WebAssembly binary
    NativeBinary,
    /// Package manifest or metadata (`package.json`, `METADATA`, `PKG-INFO`, `pyproject.toml`, `entry_points.txt`)
    PackageMetadata,
    /// Unit test or test fixture (`tests/`, `__tests__/`, `test_*.py`, `*.spec.js`, `conftest.py`)
    TestOrFixture,
    /// Documentation, Sphinx theme asset, or example tutorial (`doc/`, `docs/`, `_static/`, `_templates/`, `examples/`, `.md`, `.rst`)
    DocumentationOrExample,
    /// Repository-only release/maintenance/codegen script not part of the deliverable runtime module tree
    DevOrReleaseTooling,
    /// Vendored third-party code or package-manager cache shipped inside the artifact
    VendoredDependency,
    /// Non-executable data/config file
    OtherData,
}

impl FileRole {
    /// Roles whose code is not executed by consumers of the package at install or import time.
    /// Findings in these files are capped at Medium severity and Medium confidence
    /// (`cap_findings_for_non_delivery_role`), so they are never strong.
    #[must_use]
    pub fn is_non_delivery(self) -> bool {
        matches!(
            self,
            FileRole::TestOrFixture
                | FileRole::DocumentationOrExample
                | FileRole::DevOrReleaseTooling
                | FileRole::VendoredDependency
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactFile {
    pub relative_path: String,
    pub absolute_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub kind: FileKind,
}

impl ArtifactFile {
    #[must_use]
    pub fn role(&self, has_primary_runtime_code: bool) -> FileRole {
        classify_file_role(&self.relative_path, self.kind, has_primary_runtime_code)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencySpec {
    pub name: String,
    pub version_req: String,
    pub ecosystem: Ecosystem,
    pub is_dev: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedArtifact {
    pub target: TargetSpec,
    pub resolved_name: String,
    pub resolved_version: String,
    pub download_urls: Vec<String>,
    pub archive_sha256: String,
    pub extract_dir: PathBuf,
    pub files: Vec<ArtifactFile>,
    pub dependencies: Vec<DependencySpec>,
    pub metadata: BTreeMap<String, serde_json::Value>,
}
