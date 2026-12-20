//! [`AgentAuditor`] entry point, replay caching, prompt epoch hashing, and trace output.

use super::compaction::{derive_fence_nonce, fenced_system_prompt};
use super::config::AgentConfig;
use super::gates::ensure_finish_tool;
use super::types::{
    render_agent_user_message, AgentAuditOutcome, AgentContext, AgentToolset, AgentVerdict,
    CachedOutcome,
};
use crate::prompts::{non_blank, DEFAULT_AGENT_SYSTEM_PROMPT};
use antibluff_core::{ResultCache, TokenSpend};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const REPLAY_CACHE_CAPACITY: usize = 512;

pub struct AgentAuditor {
    pub config: AgentConfig,
    pub(super) http: reqwest::Client,
    replay: Arc<Mutex<ResultCache>>,
}

/// The replay-epoch input: the system prompt plus the tool definitions, plus
/// — when detection skills are loaded — their catalog digest.
pub(super) fn prompt_epoch(
    system_prompt: &str,
    tool_definitions: &Value,
    skills_digest: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(system_prompt.as_bytes());
    hasher.update(tool_definitions.to_string().as_bytes());
    if !skills_digest.is_empty() {
        hasher.update(skills_digest.as_bytes());
    }
    hex::encode(hasher.finalize())
}

impl AgentAuditor {
    pub fn with_cache_dir(config: AgentConfig, cache_dir: &Path) -> Self {
        let http = match reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .build()
        {
            Ok(client) => client,
            Err(err) => {
                tracing::warn!("agentic HTTP client builder failed (using default): {err}");
                reqwest::Client::default()
            }
        };
        let replay = ResultCache::open(cache_dir.join("agent-replay.redb"), REPLAY_CACHE_CAPACITY);
        Self {
            config,
            http,
            replay: Arc::new(Mutex::new(replay)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    /// Run one package's agentic audit: replay-cache lookup, then the tool loop.
    pub async fn audit_package(
        &self,
        toolset: Arc<dyn AgentToolset>,
        context: &AgentContext,
    ) -> AgentAuditOutcome {
        let base_system_prompt = non_blank(self.config.system_prompt.as_ref())
            .unwrap_or(DEFAULT_AGENT_SYSTEM_PROMPT)
            .to_string();
        let tool_definitions = ensure_finish_tool(toolset.tool_definitions());
        let user_message = render_agent_user_message(context);
        let replay_key =
            self.compute_replay_key(&base_system_prompt, &tool_definitions, &user_message);

        if let Some(cached) = self.lookup_cached_outcome(&replay_key).await {
            return cached;
        }

        let fence_nonce = derive_fence_nonce(&replay_key);
        let system_prompt = fenced_system_prompt(&base_system_prompt, &fence_nonce);
        let mut outcome = self
            .run_tool_loop(
                Arc::clone(&toolset),
                system_prompt,
                tool_definitions,
                user_message,
                &fence_nonce,
            )
            .await;

        if self.config.enable_disprover
            && !context.has_hard_invariant
            && outcome.verdict == Some(AgentVerdict::Flagged)
            && !outcome.findings.is_empty()
        {
            let (disproved, spend) = self
                .disprove_flagged_findings(Arc::clone(&toolset), context, &mut outcome.findings)
                .await;
            outcome.findings_disproved = disproved;
            outcome.usage += spend;
        }

        // Only cache decisive verdicts (`Cleared` / `Flagged`) so transient API/timeout
        // failures or uncertain audits never poison future scans of the same package.
        if matches!(
            outcome.verdict,
            Some(AgentVerdict::Cleared | AgentVerdict::Flagged)
        ) {
            self.store_cached_outcome(replay_key, &outcome).await;
        }
        write_agent_trace(context, &outcome).await;
        outcome
    }

    fn compute_replay_key(
        &self,
        base_system_prompt: &str,
        tool_definitions: &Value,
        user_message: &str,
    ) -> String {
        let epoch = prompt_epoch(
            base_system_prompt,
            tool_definitions,
            &self.config.skills.digest,
        );
        let mut hasher = Sha256::new();
        hasher.update(self.config.model.as_bytes());
        hasher.update(epoch.as_bytes());
        hasher.update(user_message.as_bytes());
        hasher.update(if self.config.enable_disprover {
            b"disprover:1"
        } else {
            b"disprover:0"
        });
        hex::encode(hasher.finalize())
    }

    async fn lookup_cached_outcome(&self, replay_key: &str) -> Option<AgentAuditOutcome> {
        let replay = Arc::clone(&self.replay);
        let key = replay_key.to_string();
        let cached = tokio::task::spawn_blocking(move || {
            replay
                .lock()
                .ok()
                .and_then(|cache| cache.get_json::<CachedOutcome>(&key))
        })
        .await
        .ok()
        .flatten()?;
        Some(AgentAuditOutcome {
            verdict: cached.verdict,
            findings: cached.findings,
            summary: cached.summary,
            investigated_files: cached.investigated_files,
            tool_calls: cached.tool_calls,
            rounds: cached.rounds,
            usage: TokenSpend::default(),
            from_cache: true,
            trace_calls: cached.trace_calls,
            termination_reason: cached.termination_reason,
            findings_disproved: cached.findings_disproved,
        })
    }

    async fn store_cached_outcome(&self, replay_key: String, outcome: &AgentAuditOutcome) {
        let replay = Arc::clone(&self.replay);
        let entry = CachedOutcome {
            verdict: outcome.verdict,
            findings: outcome.findings.clone(),
            summary: outcome.summary.clone(),
            investigated_files: outcome.investigated_files.clone(),
            tool_calls: outcome.tool_calls,
            rounds: outcome.rounds,
            trace_calls: outcome.trace_calls.clone(),
            termination_reason: outcome.termination_reason.clone(),
            findings_disproved: outcome.findings_disproved,
        };
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(cache) = replay.lock() {
                cache.insert_json(&replay_key, &entry);
            }
        })
        .await;
    }
}

/// Measurement aid: with `ANTIBLUFF_AGENT_TRACE=<file>` every audited package atomically
/// appends one JSON line with the outcome and its shape. Nothing reads it back.
async fn write_agent_trace(context: &AgentContext, outcome: &AgentAuditOutcome) {
    let Ok(path) = std::env::var("ANTIBLUFF_AGENT_TRACE") else {
        return;
    };
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    let record = json!({
        "package": format!("{}@{}", context.package_name, context.package_version),
        "ecosystem": context.ecosystem,
        "verdict": outcome
            .verdict
            .map(|v| match v {
                AgentVerdict::Cleared => "cleared",
                AgentVerdict::Uncertain => "uncertain",
                AgentVerdict::Flagged => "flagged",
            })
            .unwrap_or("incomplete"),
        "rounds": outcome.rounds,
        "tool_calls": outcome.tool_calls,
        "findings": outcome.findings.len(),
        "findings_disproved": outcome.findings_disproved,
        "investigated_files": outcome.investigated_files.len(),
        "termination_reason": outcome.termination_reason,
        "trace_calls": outcome.trace_calls,
        "summary": outcome.summary,
        "from_cache": outcome.from_cache,
    });
    let line = format!("{record}\n");
    if let Ok(mut file) = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(trimmed)
        .await
    {
        let _ = file.write_all(line.as_bytes()).await;
    }
}
