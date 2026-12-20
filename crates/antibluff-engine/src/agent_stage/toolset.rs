//! `ArtifactToolset`: safe, inventory-gated tool dispatch for the agentic auditor.

use super::tool_defs::base_tool_definitions;
use antibluff_core::{
    ArtifactFile, Ecosystem, ExtractedArtifact, FileKind, Finding, SuspiciousSlice,
};
use antibluff_llm::{AgentReportedFinding, AgentSkills, AgentToolset};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;

/// The tools the agentic auditor drives. Owns clones of everything it needs (the
/// artifact, the shared static analyzer, the binary config and Ghidra environment),
/// so one instance is created per referred package and wrapped in an `Arc`.
pub(crate) struct ArtifactToolset {
    pub(super) ecosystem: Ecosystem,
    pub(super) artifact: ExtractedArtifact,
    pub(super) static_findings: Vec<Finding>,
    pub(super) suspicious_slices: Vec<SuspiciousSlice>,
    pub(super) static_analyzer: antibluff_static::StaticAnalyzer,
    pub(super) cache_dir: PathBuf,
    pub(super) ghidra_env: Option<antibluff_binary::ghidra::GhidraEnvironment>,
    pub(super) binary_config: antibluff_binary::BinaryScanConfig,
    /// Ghidra runs spent by this package's tool calls (the existing
    /// `max_ghidra_binaries` budget applies to agent-requested runs too).
    pub(super) ghidra_runs: AtomicUsize,
    /// The user-authored detection skills this scan carries, resolved against
    /// the in-memory catalog only — `load_skill` never touches the disk.
    pub(super) skills: AgentSkills,
    /// `load_skill` calls spent by this package's audit.
    pub(super) skill_loads: AtomicUsize,
}

const BASE_TOOL_NAMES: &[&str] = &[
    "list_files",
    "read_file",
    "search_files",
    "read_manifest",
    "decode_payload",
    "yara_scan",
    "binary_triage",
    "binary_strings",
    "ghidra_decompile",
    "get_static_details",
    "extract_network_and_exec_ioc",
    "inspect_startup_hooks",
    "trace_imports_and_calls",
    "inspect_dependencies",
    "rank_bundle_closures",
];

/// Construction parameters for [`ArtifactToolset`].
pub(crate) struct ArtifactToolsetParams {
    pub(crate) ecosystem: Ecosystem,
    pub(crate) artifact: ExtractedArtifact,
    pub(crate) static_findings: Vec<Finding>,
    pub(crate) suspicious_slices: Vec<SuspiciousSlice>,
    pub(crate) static_analyzer: antibluff_static::StaticAnalyzer,
    pub(crate) cache_dir: PathBuf,
    pub(crate) ghidra_env: Option<antibluff_binary::ghidra::GhidraEnvironment>,
    pub(crate) binary_config: antibluff_binary::BinaryScanConfig,
    pub(crate) skills: AgentSkills,
}

impl ArtifactToolset {
    pub(crate) fn new(params: ArtifactToolsetParams) -> Self {
        Self {
            ecosystem: params.ecosystem,
            artifact: params.artifact,
            static_findings: params.static_findings,
            suspicious_slices: params.suspicious_slices,
            static_analyzer: params.static_analyzer,
            cache_dir: params.cache_dir,
            ghidra_env: params.ghidra_env,
            binary_config: params.binary_config,
            ghidra_runs: AtomicUsize::new(0),
            skills: params.skills,
            skill_loads: AtomicUsize::new(0),
        }
    }

    /// Read a text file from disk and normalize obfuscated encodings when applicable.
    pub(super) fn read_normalized_text(file: &ArtifactFile) -> Result<String, String> {
        let bytes = std::fs::read(&file.absolute_path)
            .map_err(|e| format!("read failed for `{}`: {e}", file.relative_path))?;
        Ok(
            match antibluff_static::deobfuscate::normalize_source_bytes(&file.relative_path, &bytes)
            {
                Some(normalized) => normalized.text,
                None => String::from_utf8_lossy(&bytes).into_owned(),
            },
        )
    }

    /// Resolve a model-supplied path through the inventory: no blind joins, no
    /// traversal, no absolute paths.
    pub(super) fn resolve_file(&self, path: &str) -> Result<&ArtifactFile, String> {
        let trimmed = path.trim().trim_start_matches("./");
        if trimmed.is_empty() {
            return Err("no path given; call `list_files` for the exact paths".to_string());
        }
        if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains("..") {
            return Err(format!(
                "`{trimmed}` is not an artifact-relative path; use a path from `list_files`"
            ));
        }
        self.artifact
            .files
            .iter()
            .find(|f| f.relative_path == trimmed)
            .ok_or_else(|| {
                format!(
                    "`{trimmed}` is not in the artifact inventory; call `list_files` for exact paths"
                )
            })
    }

    pub(super) fn is_binary_kind(kind: FileKind) -> bool {
        matches!(
            kind,
            FileKind::NativeMachO
                | FileKind::NativeElf
                | FileKind::NativePe
                | FileKind::WebAssembly
                | FileKind::Archive
        )
    }
}

impl AgentToolset for ArtifactToolset {
    fn tool_definitions(&self) -> Value {
        let mut definitions = base_tool_definitions();
        // The skills catalog is opt-in per scan: a scan without skills keeps
        // the exact tool list the calibration was measured with.
        if !self.skills.is_empty() {
            if let Some(array) = definitions.as_array_mut() {
                array.push(AgentSkills::load_skill_tool_definition());
            }
        }
        definitions
    }

    fn execute(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "list_files" => self.tool_list_files(args),
            "read_file" => self.tool_read_file(args),
            "search_files" => self.tool_search_files(args),
            "read_manifest" => self.tool_read_manifest(args),
            "decode_payload" => self.tool_decode_payload(args),
            "yara_scan" => self.tool_yara_scan(args),
            "binary_triage" => self.tool_binary_triage(args),
            "binary_strings" => self.tool_binary_strings(args),
            "ghidra_decompile" => self.tool_ghidra_decompile(args),
            "get_static_details" => self.tool_get_static_details(args),
            "extract_network_and_exec_ioc" => self.tool_extract_network_and_exec_ioc(args),
            "inspect_startup_hooks" => self.tool_inspect_startup_hooks(args),
            "trace_imports_and_calls" => self.tool_trace_imports_and_calls(args),
            "inspect_dependencies" => self.tool_inspect_dependencies(args),
            "rank_bundle_closures" => self.tool_rank_bundle_closures(args),
            "load_skill" => self.tool_load_skill(args),
            other => {
                let mut tools = BASE_TOOL_NAMES.join(", ");
                if !self.skills.is_empty() {
                    tools.push_str(", load_skill");
                }
                tools.push_str(", finish");
                Err(format!(
                    "unknown tool `{other}`; the available tools are {tools}"
                ))
            }
        }
    }

    fn required_investigation_paths(&self) -> Vec<String> {
        self.compute_required_investigation_paths()
    }

    fn verify_reported_finding(&self, finding: &AgentReportedFinding) -> Result<(), String> {
        self.check_reported_finding(finding)
    }

    fn extract_code_window(
        &self,
        path: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Option<String> {
        self.read_code_window(path, start_line, end_line)
    }

    fn read_top_manifest_excerpt(&self) -> Option<String> {
        self.read_manifest_for_disprover()
    }
}
