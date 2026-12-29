//! Client state, replay cache wrappers, rate-limit pause, and auth-rejection blocking.

use super::super::decide::Answers;
use super::config::JevConfig;
use antibluff_core::ResultCache;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// How long requests are refused locally after the API rejects the key or reports no credit.
const BLOCK_AFTER_REJECTION: Duration = Duration::from_secs(60);

/// Calibration aid: with `ANTIBLUFF_JEV_DUMP_DIR` set, every request that
/// actually goes to the API (replay misses) is written to `<dir>/<key>.json`.
pub(super) fn dump_request(replay_key: &str, outgoing: &[u8]) {
    if let Ok(dir) = std::env::var("ANTIBLUFF_JEV_DUMP_DIR") {
        let path = Path::new(&dir).join(format!("{replay_key}.json"));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(path, outgoing);
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct CachedAnswer {
    pub(super) answers: BTreeMap<String, f64>,
    pub(super) input_tokens: u64,
    #[serde(default)]
    pub(super) output_tokens: u64,
}

pub(crate) struct Answered {
    pub answers: Answers,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub from_cache: bool,
}

pub(crate) struct JevClient {
    pub config: JevConfig,
    pub(super) http: reqwest::Client,
    pub(super) permits: Semaphore,
    /// Set when the API throttles one request: every request waits.
    pause_until: Mutex<Option<Instant>>,
    /// Set when the API rejects the key or reports no credit.
    blocked: Mutex<Option<(Instant, String)>>,
    pub(super) replay: Mutex<ResultCache>,
}

impl JevClient {
    pub fn new(config: JevConfig, cache_dir: &Path) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .build()
            .unwrap_or_default();
        Self {
            permits: Semaphore::new(config.concurrency.max(1)),
            http,
            pause_until: Mutex::new(None),
            blocked: Mutex::new(None),
            replay: Mutex::new(ResultCache::open(cache_dir.join("jev-replay.redb"), 4096)),
            config,
        }
    }

    pub fn set_cache_dir(&self, dir: &Path) {
        let mut guard = self.replay.lock().unwrap_or_else(|e| e.into_inner());
        *guard = ResultCache::open(dir.join("jev-replay.redb"), 4096);
    }

    pub(super) fn blocked_reason(&self) -> Option<String> {
        let mut guard = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some((until, reason)) if Instant::now() < *until => Some(reason.clone()),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    pub(super) fn block(&self, reason: &str) {
        let mut guard = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((Instant::now() + BLOCK_AFTER_REJECTION, reason.to_string()));
    }

    pub(super) fn clear_block(&self) {
        let mut guard = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    pub(super) fn pause_all(&self, wait: Duration) {
        let until = Instant::now() + wait;
        let mut guard = self.pause_until.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none_or(|current| current < until) {
            *guard = Some(until);
        }
    }

    pub(super) async fn wait_if_paused(&self) {
        loop {
            let until = *self.pause_until.lock().unwrap_or_else(|e| e.into_inner());
            match until {
                Some(until) if Instant::now() < until => tokio::time::sleep_until(until).await,
                _ => return,
            }
        }
    }
}
