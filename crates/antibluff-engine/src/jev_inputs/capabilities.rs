//! Capability detection and scoring for unsliced code files considered by the Jev sweep.

mod tables;

use tables::CAPABILITIES;

pub(crate) fn capabilities_of_lower(lower: &str) -> Vec<&'static str> {
    CAPABILITIES
        .iter()
        .filter(|(_, needles)| needles.iter().any(|n| lower.contains(n)))
        .map(|(name, _)| *name)
        .collect()
}

/// Delegate to the shared acting-capability marker set so the sweep and the
/// entrypoint-fallback path agree on what "can act" means.
pub(super) fn has_acting_capability_marker(lower_text: &str) -> bool {
    antibluff_static::slicing::has_acting_capability_marker(lower_text)
}

/// Combinations an attack needs score higher than a lone capability.
pub(crate) fn capability_score(caps: &[&str]) -> usize {
    let has = |c: &str| caps.contains(&c);
    let mut score = caps.len();
    if has("network") && (has("secrets") || has("host_details")) {
        score += 3;
    }
    if has("execution") && (has("network") || has("decoding")) {
        score += 3;
    }
    if has("persistence") {
        score += 2;
    }
    score
}
