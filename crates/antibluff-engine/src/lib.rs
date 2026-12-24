use antibluff_binary::{BinaryAnalyzer, BinaryScanConfig};
use antibluff_core::{ScanOptions, ScanProgressCallback, ScanReport, TargetSpec};
use antibluff_cve::{CveRepository, CveScanner};
use antibluff_fetch::{ArtifactFetcher, FetchConfig};
use antibluff_llm::agent::{AgentAuditor, AgentConfig};
use antibluff_llm::jev::{JevAuditor, JevConfig};
use antibluff_llm::{LlmAuditor, LlmConfig};
use antibluff_static::StaticAnalyzer;
use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

mod agent_stage;
pub mod batch;
mod curated;
mod deterministic_stages;
mod jev_inputs;
mod jev_stage;
mod pipeline;
mod pipeline_helpers;
mod provenance_stage;
mod referenced_comfyui;
mod semantic_stage;

pub use batch::{BatchConfig, BatchOutcome, BatchStatus, BatchSummary, BatchTarget, ReportCache};
pub use jev_stage::JevPackageOutcome;

/// Identifier of the detection logic in this build: the crate version plus a hash of the
/// detection sources (see `build.rs`). Services key their result caches on it, so a change to
/// detection code or rules invalidates previously computed verdicts.
pub const ENGINE_VERSION: &str =
    concat!(env!("CARGO_PKG_VERSION"), "+", env!("ANTIBLUFF_BUILD_ID"));

pub struct ScanPipeline {
    pub fetcher: ArtifactFetcher,
    pub cve_scanner: CveScanner,
    pub static_analyzer: StaticAnalyzer,
    pub binary_analyzer: BinaryAnalyzer,
    pub llm_auditor: LlmAuditor,
    /// The Jev auditor. When it is enabled it runs Stage 4 and `llm_auditor` only reads the
    /// packages Jev could not decide; when it is not, `llm_auditor` runs Stage 4 alone.
    pub jev_auditor: JevAuditor,
    /// The agentic auditor (`--auditor agent`). When it is enabled it runs Stage 4
    /// alone: every package the referral gate selects gets a tool-driven deep audit,
    /// and neither Jev nor the slice generative auditor is asked.
    pub agent_auditor: AgentAuditor,
    /// sha256 of the detection skills this pipeline carries (empty = none).
    /// Callers that cache results key on it: skills change the finding set —
    /// guidance moves agent verdicts, payloads move the Jev stage, rules move
    /// static analysis — so a cached report from another skills epoch is stale.
    skills_digest: String,
    pub(crate) binary_analyzer_config: BinaryScanConfig,
}

impl ScanPipeline {
    pub fn new(
        fetch_cfg: FetchConfig,
        binary_cfg: BinaryScanConfig,
        llm_cfg: LlmConfig,
        cve_repo: Option<Arc<dyn CveRepository>>,
    ) -> Result<Self> {
        let cache_dir = fetch_cfg.cache_dir.clone();
        let fetcher = ArtifactFetcher::new(fetch_cfg)?;
        let cve_scanner = match cve_repo {
            Some(repo) => CveScanner::with_repository(repo),
            None => CveScanner::new(),
        };
        let static_analyzer = StaticAnalyzer::with_cache_dir(&cache_dir);
        let binary_analyzer_config = binary_cfg.clone();
        let binary_analyzer = BinaryAnalyzer::with_cache_dir(binary_cfg, &cache_dir);
        // Built from the environment so callers that predate the Jev auditor need no change.
        // A caller that turned the audit stage off turned it off for both auditors.
        let jev_auditor = JevAuditor::with_cache_dir(
            JevConfig::from_env_or_flags(llm_cfg.disabled_by_caller, None),
            &cache_dir,
        );
        // The agentic auditor enables only when the resolved auditor mode is `agent`
        // (`--auditor agent` or ANTIBLUFF_AUDITOR=agent) and a key or loopback endpoint
        // exists; `--no-llm` disables it the same way it disables the other modes.
        let agent_auditor = AgentAuditor::with_cache_dir(
            AgentConfig::from_env_or_flags(llm_cfg.disabled_by_caller, None),
            &cache_dir,
        );
        let llm_auditor = LlmAuditor::with_cache_dir(llm_cfg, &cache_dir);

        Ok(Self {
            fetcher,
            cve_scanner,
            static_analyzer,
            binary_analyzer,
            llm_auditor,
            jev_auditor,
            agent_auditor,
            skills_digest: String::new(),
            binary_analyzer_config,
        })
    }

    /// Replace the Jev configuration taken from the environment (the CLI's `--auditor` flag).
    #[must_use]
    pub fn with_jev_config(mut self, config: JevConfig) -> Self {
        self.jev_auditor = JevAuditor::with_cache_dir(config, &self.fetcher.config().cache_dir);
        self
    }

    /// Replace the agentic-auditor configuration taken from the environment (the
    /// CLI's `--auditor agent` flag).
    #[must_use]
    pub fn with_agent_config(mut self, config: AgentConfig) -> Self {
        self.agent_auditor = AgentAuditor::with_cache_dir(config, &self.fetcher.config().cache_dir);
        self
    }

    /// Attach the user-authored detection skills (see `antibluff-skills` and
    /// `docs/07-detection-skills.md`), on top of the configurations already set.
    /// Call this last, after `with_jev_config` / `with_agent_config`.
    #[must_use]
    pub fn with_skills(mut self, catalog: &antibluff_skills::SkillCatalog) -> Self {
        let cache_dir = self.fetcher.config().cache_dir.clone();
        let mut agent_config = self.agent_auditor.config().clone();
        agent_config.skills = catalog.agent_skills();
        self.agent_auditor = AgentAuditor::with_cache_dir(agent_config, &cache_dir);
        let mut jev_config = self.jev_auditor.config().clone();
        let merged = catalog.merged_overrides(
            &jev_config.question_overrides,
            &jev_config.question_arrangement,
            &jev_config.context,
        );
        jev_config.question_overrides = merged.questions;
        jev_config.question_arrangement = merged.arrangement;
        jev_config.context = merged.context;
        self.jev_auditor = JevAuditor::with_cache_dir(jev_config, &cache_dir);
        for skill in catalog.skills.values() {
            for rule_file in &skill.payloads.yara_rule_files {
                match self.static_analyzer.load_yara_file(rule_file) {
                    Ok(count) => tracing::info!(
                        "loaded {} YARA rule(s) from skill `{}` ({})",
                        count,
                        skill.id,
                        rule_file.display()
                    ),
                    Err(error) => tracing::warn!(
                        "skill `{}` rule file {} was skipped: {error:#}",
                        skill.id,
                        rule_file.display()
                    ),
                }
            }
        }
        self.skills_digest = catalog.digest.clone();
        self
    }

    /// Directory used by this pipeline for artifact extracts and `redb` caches.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.fetcher.config().cache_dir
    }

    /// sha256 of the detection skills this pipeline carries; empty when none.
    /// Key any result cache on it (see [`Self::with_skills`]).
    pub fn skills_digest(&self) -> &str {
        &self.skills_digest
    }

    /// Which auditor runs Stage 4: `hybrid`, `agent`, `jev`, `openai`, or `none`.
    pub fn auditor_mode(&self) -> &'static str {
        if self.jev_auditor.is_enabled() && self.agent_auditor.is_enabled() {
            "hybrid"
        } else if self.agent_auditor.is_enabled() {
            "agent"
        } else if self.jev_auditor.is_enabled() {
            "jev"
        } else if self.llm_auditor.is_enabled() {
            "openai"
        } else {
            "none"
        }
    }

    /// The models Stage 4 can call, for the report.
    pub(crate) fn auditor_description(&self) -> Option<String> {
        if self.jev_auditor.is_enabled() && self.agent_auditor.is_enabled() {
            let jev = self
                .jev_auditor
                .config()
                .provider_description()
                .unwrap_or_default();
            let agent = self
                .agent_auditor
                .config()
                .provider_description()
                .unwrap_or_default();
            return Some(format!("hybrid: jev ({jev}) -> {agent}"));
        }
        if self.agent_auditor.is_enabled() {
            return self.agent_auditor.config().provider_description();
        }
        let generative = self.llm_auditor.config().provider_description();
        match self.jev_auditor.config().provider_description() {
            None => generative,
            Some(jev) => Some(match generative {
                Some(generative) => format!("jev: {jev}; escalations: {generative}"),
                None => format!("jev: {jev}; escalations: none"),
            }),
        }
    }

    pub fn load_yara_file(&mut self, path: &Path) -> Result<usize> {
        self.static_analyzer.load_yara_file(path)
    }

    pub async fn execute(&self, spec: &TargetSpec, options: &ScanOptions) -> Result<ScanReport> {
        self.execute_with_progress(spec, options, None).await
    }

    pub async fn execute_with_progress(
        &self,
        spec: &TargetSpec,
        options: &ScanOptions,
        on_progress: Option<&ScanProgressCallback>,
    ) -> Result<ScanReport> {
        self.run_pipeline(spec, options, on_progress).await
    }
}
