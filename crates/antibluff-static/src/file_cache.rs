//! Per-file static-analysis results, keyed by content hash plus the path-derived inputs that
//! change findings (relative path, kind, lifecycle-hook role) and the static rules version.

use crate::ast_taint::FileModuleSummary;
use crate::yara_engine;
use antibluff_core::{FileKind, Finding, ResultCache, SuspiciousSlice};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Bump when per-file static logic changes in a way the embedded YARA text does not capture.
pub const STATIC_LOGIC_EPOCH: &str = "21";

#[derive(Serialize, Deserialize)]
pub struct StoredFileStatic {
    pub findings: Vec<Finding>,
    pub suspicious_slices: Vec<SuspiciousSlice>,
    pub module_summary: Option<FileModuleSummary>,
}

pub struct FileResultCache {
    inner: ResultCache,
}

impl FileResultCache {
    pub fn open(path: &Path) -> Self {
        Self {
            inner: ResultCache::open(path, 8192),
        }
    }

    pub fn get(&self, key: &str) -> Option<StoredFileStatic> {
        self.inner.get_json(key)
    }

    pub fn insert(&self, key: &str, stored: &StoredFileStatic) {
        self.inner.insert_json(key, stored);
    }
}

pub fn static_rules_version(extra_yara: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(yara_engine::embedded_yara_source().as_bytes());
    hasher.update([0xff]);
    hasher.update(STATIC_LOGIC_EPOCH.as_bytes());
    hasher.update([0xff]);
    hasher.update(extra_yara.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn file_cache_key(
    content_sha: &str,
    relative_path: &str,
    kind: FileKind,
    hook: bool,
    html_delivery: bool,
    rules_version: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content_sha.as_bytes());
    hasher.update([0]);
    hasher.update(relative_path.as_bytes());
    hasher.update([0]);
    hasher.update(format!("{kind:?}").as_bytes());
    hasher.update([0]);
    hasher.update(if hook { b"1" } else { b"0" });
    hasher.update([0]);
    hasher.update(if html_delivery { b"1" } else { b"0" });
    hasher.update([0]);
    hasher.update(rules_version.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn is_content_sha(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
