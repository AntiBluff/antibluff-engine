//! What the Jev audit is shown, beyond what the static stage already produced.
//!
//! - Slices with the sampled file put back whole. The static engine keeps only a head, one
//!   hotspot window and a tail of a long file; Jev judges the file in parts instead.
//! - Package guards: facts that forbid clearing a package whatever Jev answers.
//! - The sweep: code files no slice showed, for the second round.

pub(crate) mod capabilities;
mod sweep;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub use sweep::sweep_units;
pub use sweep::sweep_units_with_limit;

use antibluff_core::{Confidence, ExtractedArtifact, Finding, Severity, SuspiciousSlice};
use antibluff_llm::jev::AuditUnit;
use std::collections::BTreeSet;
use std::fs;

/// Marker the static engine leaves where it dropped the middle of a file from a slice.
const SAMPLED_MARK: &str = "// ... [truncated] ...";
/// Largest file that is put back whole. Bigger ones keep the sampled view and stay undecided.
const FULL_FILE_MAX_BYTES: usize = 1_500_000;

/// HIGH or CRITICAL, and not lowered to LOW confidence by the static stage: the same line the
/// scorer draws for a finding that can block on its own.
pub(crate) fn is_strong(finding: &Finding) -> bool {
    finding.severity >= Severity::High && finding.confidence >= Confidence::Medium
}

/// Rebuild a sampled slice's code with the whole file in place of the sample, keeping whatever
/// preceded it (the manifest excerpt or the hook command). The engine samples three ways:
/// an entrypoint (head, hotspot, tail of 5,000 characters), a lifecycle-hook script (3,500),
/// and a packed file (first and last 2,000).
///
/// `Ok(None)` when the slice was not sampled. `Err(why)` when it was but the file could not be
/// put back; such a slice keeps its sampled code and is treated as truncated.
fn restore_full_file(
    slice: &SuspiciousSlice,
    artifact: &ExtractedArtifact,
) -> Result<Option<String>, String> {
    if !slice.code.contains(SAMPLED_MARK) {
        return Ok(None);
    }
    let read_full = |relative_path: &str| -> Result<String, String> {
        let file = artifact
            .files
            .iter()
            .find(|f| f.relative_path == relative_path)
            .ok_or_else(|| format!("{relative_path} is not in the artifact's file list"))?;
        if file.size_bytes > FULL_FILE_MAX_BYTES as u64 {
            return Err(format!("{relative_path} is {} bytes", file.size_bytes));
        }
        let bytes = fs::read(&file.absolute_path).map_err(|e| format!("{relative_path}: {e}"))?;
        if bytes.len() > FULL_FILE_MAX_BYTES {
            return Err(format!("{relative_path} is {} bytes", bytes.len()));
        }
        antibluff_static::deobfuscate::normalize_source_bytes(relative_path, &bytes)
            .map(|n| n.text)
            .ok_or_else(|| format!("{relative_path} could not be decoded"))
    };

    const HOOK_HEADER: &str = "// Referenced lifecycle hook script (";
    if slice.id.starts_with("entrypoint-fallback-") {
        let full = read_full(&slice.file_path)?;
        let header = format!("\n\n// {}:\n", slice.file_path);
        return Ok(Some(match slice.code.find(&header) {
            Some(i) => format!("{}{}", &slice.code[..i + header.len()], full),
            None => full,
        }));
    }
    if slice.id.starts_with("deobf-packed-") {
        // Same whitespace collapsing the engine applies before it samples a packed file.
        let full = read_full(&slice.file_path)?;
        return Ok(Some(
            antibluff_static::deobfuscate::collapse_horizontal_whitespace(&full),
        ));
    }
    if slice.code.contains(HOOK_HEADER) {
        // The engine appends up to two sections of the form
        // "\n\n// Referenced lifecycle hook script (<path>):\n<sample>". Each sampled one is
        // replaced by its whole file; the text before the first section is kept as it is.
        let mut pieces = slice.code.split(HOOK_HEADER);
        let mut out = pieces.next().unwrap_or_default().to_string();
        for piece in pieces {
            out.push_str(HOOK_HEADER);
            match piece.find("):\n") {
                Some(end) if piece[end..].contains(SAMPLED_MARK) => {
                    let full = read_full(&piece[..end])?;
                    out.push_str(&piece[..end + 3]);
                    out.push_str(&full);
                    out.push_str("\n\n");
                }
                _ => out.push_str(piece),
            }
        }
        return Ok(Some(out.trim_end().to_string()));
    }
    Err(format!(
        "slice {} is sampled in a way the audit does not know",
        slice.id
    ))
}

/// A slice as Jev is asked about it: whole file where it was sampled, and whether a strong
/// static finding is linked to it (which forbids clearing it).
pub fn slice_unit(
    slice: &SuspiciousSlice,
    prior: &[Finding],
    artifact: &ExtractedArtifact,
) -> AuditUnit {
    let restored = restore_full_file(slice, artifact).unwrap_or_else(|why| {
        tracing::debug!("slice {} left sampled: {}", slice.id, why);
        None
    });
    let code = restored.unwrap_or_else(|| slice.code.clone());
    AuditUnit {
        id: slice.id.clone(),
        file_path: slice.file_path.clone(),
        language: slice.language.clone(),
        start_line: slice.start_line,
        end_line: slice.end_line,
        trigger_reason: slice.trigger_reason.clone(),
        sources: slice.sources.clone(),
        sinks: slice.sinks.clone(),
        code_truncated: code.contains(SAMPLED_MARK),
        code,
        strong_static_linked: prior
            .iter()
            .any(|f| is_strong(f) && antibluff_llm::finding_linked_to_slice(f, slice)),
        swept: false,
    }
}

/// Facts about an npm manifest that reading the package's code cannot reveal, because the
/// code that matters is not in the archive: an install hook that runs a missing or empty
/// script, a dependency fetched from a git repository or a URL. See
/// [`antibluff_static::manifests::npm_install_anomalies`].
pub fn manifest_anomalies(artifact: &ExtractedArtifact) -> Vec<(&'static str, String)> {
    antibluff_static::manifests::npm_install_anomalies(artifact)
        .into_iter()
        .map(|anomaly| (anomaly.kind, anomaly.detail))
        .collect()
}

/// Facts about the whole package that stop Jev from clearing it, whatever it answers. A guard
/// never flags; it only withholds the clearance.
pub fn package_guards(prior: &[Finding], artifact: &ExtractedArtifact) -> Vec<&'static str> {
    let mut guards = Vec::new();
    if prior.iter().any(is_strong) {
        guards.push("strong_static_finding_in_package");
    }
    let kinds: BTreeSet<&'static str> = manifest_anomalies(artifact)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    guards.extend(kinds);
    guards
}
