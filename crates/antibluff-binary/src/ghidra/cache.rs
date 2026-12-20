use antibluff_core::GhidraDecompiledFunction;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::ANTIBLUFF_DECOMPILE_JAVA;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedGhidraScript {
    pub total_functions: usize,
    pub sink_functions: Vec<GhidraDecompiledFunction>,
}

#[derive(Serialize, Deserialize)]
struct GhidraDiskCache {
    script_epoch: String,
    total_functions: usize,
    sink_functions: Vec<GhidraDecompiledFunction>,
}

pub fn ghidra_script_epoch() -> String {
    static EPOCH: OnceLock<String> = OnceLock::new();
    EPOCH
        .get_or_init(|| hex::encode(Sha256::digest(ANTIBLUFF_DECOMPILE_JAVA.as_bytes())))
        .clone()
}

pub fn ghidra_cache_path(cache_dir: &Path, content_sha: &str) -> PathBuf {
    let epoch = ghidra_script_epoch();
    let epoch_prefix = &epoch[..epoch.len().min(16)];
    cache_dir.join(format!("ghidra_{content_sha}_{epoch_prefix}.json"))
}

pub fn read_ghidra_cache(path: &Path) -> Option<CachedGhidraScript> {
    let raw = fs::read(path).ok()?;
    let parsed: GhidraDiskCache = serde_json::from_slice(&raw).ok()?;
    if parsed.script_epoch != ghidra_script_epoch() {
        return None;
    }
    Some(CachedGhidraScript {
        total_functions: parsed.total_functions,
        sink_functions: parsed.sink_functions,
    })
}

pub fn write_ghidra_cache(
    path: &Path,
    total_functions: usize,
    sink_functions: &[GhidraDecompiledFunction],
) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = GhidraDiskCache {
        script_epoch: ghidra_script_epoch(),
        total_functions,
        sink_functions: sink_functions.to_vec(),
    };
    if let Ok(bytes) = serde_json::to_vec(&body) {
        let _ = fs::write(path, bytes);
    }
}
