use anyhow::Result;
use std::time::Duration;

/// Send a request with bounded retries for the registries' transient answers — HTTP 429 rate
/// limits and 5xx server errors — honouring `Retry-After` when the registry sends it. A
/// network send error retries too; every other status is returned untouched so the caller
/// keeps its own handling (a 404 stays "unknown package", never a retry). Three attempts
/// with exponential backoff capped at 4 seconds: a batch audit must stall briefly, never
/// hang — the overall request timeout above is still the hard ceiling.
///
/// The Nov-2026 full-inventory audit (9,745 targets in a day) was throttled by npm with no
/// retry anywhere, and the partial artifacts those failed fetches left behind were graded
/// as hollow placeholder packages. This is the fetch-side half of that fix; the manifest
/// guard that refuses to grade an established release as hollow is the other.
pub(crate) async fn send_with_retry(builder: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    const ATTEMPTS: u32 = 3;
    let mut delay = Duration::from_millis(250);
    let mut last: Option<anyhow::Error> = None;

    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            tokio::time::sleep(delay).await;
        }
        let Some(clone) = builder.try_clone() else {
            anyhow::bail!("request body is not retryable");
        };
        match clone.send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() || (status.as_u16() != 429 && !status.is_server_error()) {
                    return Ok(resp);
                }
                // Transient: 429 or 5xx. `Retry-After` (seconds) overrides the backoff, capped.
                delay = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| delay.saturating_mul(4))
                    .min(Duration::from_secs(4));
                tracing::warn!(
                    "HTTP {} on attempt {}/{}; retrying in {:?}",
                    status,
                    attempt,
                    ATTEMPTS,
                    delay
                );
                last = Some(anyhow::anyhow!("HTTP {}", status));
            }
            Err(err) => {
                tracing::warn!("network error on attempt {}/{}: {}", attempt, ATTEMPTS, err);
                last = Some(err.into());
            }
        }
    }

    match last {
        Some(err) => Err(err.context("request failed after retries")),
        None => Err(anyhow::anyhow!("request failed after retries")),
    }
}

pub(crate) fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    let stall = Duration::from_secs(timeout_secs.max(1));
    let total_secs = std::env::var("ANTIBLUFF_FETCH_TOTAL_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(1800)
        .max(timeout_secs);
    let client = reqwest::Client::builder()
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36")
        .connect_timeout(stall)
        .read_timeout(stall)
        .timeout(Duration::from_secs(total_secs))
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()?;
    Ok(client)
}
