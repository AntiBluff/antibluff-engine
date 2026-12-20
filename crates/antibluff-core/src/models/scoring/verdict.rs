//! Deterministic risk score, verdict computation, and report equivalence fingerprinting.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::context::evidence_class_in_context;
use super::evidence::is_hard_invariant;
use super::EvidenceClass;
use crate::models::{Confidence, Finding, RiskVerdict, ScanReport, Severity};

impl ScanReport {
    /// Report identity used to prove two scans found the same things. Drops fields that are
    /// allowed to change between equivalent runs: the clock (`scanned_at`), stage timings,
    /// resource usage, and whether a service cache served the row.
    #[must_use]
    pub fn equivalence_fingerprint(&self) -> serde_json::Value {
        let mut value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(obj) = value.as_object_mut() {
            obj.remove("scanned_at");
            obj.remove("timings");
            obj.remove("usage");
            obj.remove("cache_hit");
        }
        value
    }

    /// Deterministic risk score (0..=100) and verdict.
    ///
    /// Rules:
    /// - Identical `(rule_id, title)` findings are counted once; after that, each `rule_id`
    ///   contributes fully for its two highest-scoring instances and 25% for the rest, so a single
    ///   pattern repeated across many files cannot saturate the score.
    /// - Pure vulnerability findings (known CVEs, zero-day candidates) are capped at 30 unless a
    ///   High-confidence strong behavioural finding or a hard invariant is present, since they
    ///   describe bugs rather than supply-chain compromise. Advisories against bundled or
    ///   declared dependencies (`manifest/dependencies`) count at half weight.
    /// - `MALICIOUS_OR_CRITICAL` requires a hard invariant, or strong findings
    ///   (severity >= High, confidence >= Medium) from at least two distinct evidence classes.
    /// - `SUSPICIOUS` for any High-confidence strong finding, or a confident behavioural score
    ///   >= 35 (so two Medium-confidence strong findings, or one Critical/Medium, still block,
    ///   > while a single co-occurrence-only or role-capped High/Medium finding does not).
    #[must_use]
    pub fn compute_score_and_verdict(findings: &[Finding]) -> (u32, RiskVerdict) {
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        let mut per_rule_points: BTreeMap<&str, Vec<(u32, bool)>> = BTreeMap::new();
        let mut cve_total: u32 = 0;
        let mut has_hard_invariant = false;
        let mut strong_classes: BTreeSet<EvidenceClass> = BTreeSet::new();
        let mut has_confident_strong_finding = false;

        for f in findings {
            if !seen.insert((f.rule_id.as_str(), f.title.as_str())) {
                continue;
            }
            // Pure diagnostics (e.g. "OSV coverage was incomplete") are informational report
            // markers, not evidence; they must never contribute to score or verdict. The
            // extraction-completeness marker is the same kind of health note: the right
            // response is a re-scan, not a grade.
            if matches!(
                f.rule_id.as_str(),
                "OSV-SCAN-INCOMPLETE-001"
                    | "AGENT-AUDIT-INCOMPLETE-001"
                    | "MANIFEST-EXTRACT-INCOMPLETE-001"
            ) {
                continue;
            }
            let mult = match f.confidence {
                Confidence::High => 100,
                Confidence::Medium => 75,
                Confidence::Low => 40,
            };
            let mut pts = (f.severity.weight() * mult) / 100;
            let class = evidence_class_in_context(f, findings);

            if class == EvidenceClass::Vulnerability {
                let is_transitive = f
                    .file_path
                    .as_deref()
                    .is_some_and(|p| p.starts_with("manifest/dependencies"))
                    || f.title.contains("(bundled/declared dependency)");
                if is_transitive {
                    pts /= 2;
                }
                cve_total = cve_total.saturating_add(pts);
                continue;
            }

            per_rule_points
                .entry(f.rule_id.as_str())
                .or_default()
                .push((pts, f.confidence >= Confidence::Medium));

            if is_hard_invariant(f) {
                has_hard_invariant = true;
            }
            let is_strong = f.severity >= Severity::High && f.confidence >= Confidence::Medium;
            if is_strong {
                strong_classes.insert(class);
                if f.confidence >= Confidence::High {
                    has_confident_strong_finding = true;
                }
            }
        }

        // Total score counts everything; the verdict threshold only counts findings that still
        // carry Medium+ confidence (Low confidence = heuristic vetoed by the semantic auditor).
        let mut behavioral_total: u32 = 0;
        let mut confident_total: u32 = 0;
        for pts in per_rule_points.values_mut() {
            pts.sort_unstable_by_key(|a| Reverse(a.0));
            for (idx, (p, confident)) in pts.iter().enumerate() {
                let contribution = if idx < 2 { *p } else { *p / 4 };
                behavioral_total = behavioral_total.saturating_add(contribution);
                // The verdict gate (`confident_total`) counts only the top two findings per rule.
                // A single rule firing many times — e.g. one Ghidra sink rule matching every libc
                // wrapper in a binary (`wget`, `flow-bin`) — must not by itself accumulate across
                // the SUSPICIOUS threshold. Cross-rule accumulation is preserved because every
                // distinct rule still contributes its top two findings.
                if *confident && idx < 2 {
                    confident_total = confident_total.saturating_add(contribution);
                }
            }
        }

        // Known vulnerabilities only carry their full weight once the package shows confident
        // malicious behaviour; a lone Medium-confidence co-occurrence must not turn a
        // vulnerable-but-genuine framework release into a blocking verdict.
        let effective_cve_score = if has_hard_invariant || has_confident_strong_finding {
            cve_total
        } else {
            cve_total.min(30)
        };

        let mut score = behavioral_total
            .saturating_add(effective_cve_score)
            .min(100);
        // One strong finding (>= High / >= Medium) is enough for review. Requiring High
        // confidence here was benchmarked and cost 5-15 points of malicious recall per cohort
        // (most real malware trips exactly one co-occurrence rule in hand-written code), so the
        // precision work happens upstream instead: co-occurrence in build artifacts and
        // anything in non-delivery files is emitted at Medium and never reaches this branch.
        let verdict = if has_hard_invariant || strong_classes.len() >= 2 {
            RiskVerdict::MaliciousOrCritical
        } else if !strong_classes.is_empty() || confident_total >= 35 {
            RiskVerdict::Suspicious
        } else if confident_total > 0 || effective_cve_score > 0 {
            // A Medium finding, or a vulnerability that is not itself malware, is context.
            // It is not a block. Low confidence was already a veto: it must not become a
            // "Low risk" issue, or a clean package looks broken.
            RiskVerdict::LowRisk
        } else {
            score = 0;
            RiskVerdict::Clean
        };
        // Keep the number inside the verdict band so a LOW_RISK report never shows a 70+ score.
        if verdict == RiskVerdict::LowRisk {
            score = score.min(34);
        }

        (score, verdict)
    }
}
