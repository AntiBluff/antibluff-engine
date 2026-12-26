mod cache;
mod discovery;
mod findings;
mod runner;

#[cfg(test)]
mod tests;

pub(crate) const ANTIBLUFF_DECOMPILE_JAVA: &str =
    include_str!("../scripts/AntiBluffDecompile.java");

pub use cache::{
    ghidra_cache_path, ghidra_script_epoch, read_ghidra_cache, write_ghidra_cache,
    CachedGhidraScript,
};
pub use discovery::{
    discover_ghidra_environment, parse_jvm_version_output, probe_ghidra_readiness,
    probe_jvm_version, GhidraEnvironment, GhidraReadiness, JvmVersionInfo, MIN_SUPPORTED_JDK_MAJOR,
};
pub use findings::{build_ghidra_findings, is_runtime_wrapper_function};
pub use runner::{run_ghidra_headless, GhidraAnalysisOutput};
