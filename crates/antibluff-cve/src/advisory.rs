use crate::types::PackageQueryTarget;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use serde_json::Value;

/// Whether an advisory says every version of `name` is affected: an entry for that package
/// with a range that starts at `0` and never ends.
#[must_use]
pub fn advisory_covers_every_version(doc: &Value, name: &str, osv_ecosystem: &str) -> bool {
    let Some(affected) = doc.get("affected").and_then(Value::as_array) else {
        return false;
    };
    affected.iter().any(|entry| {
        let package = entry.get("package");
        let field = |key: &str| package.and_then(|p| p.get(key)).and_then(Value::as_str);
        let same_package = field("name").is_some_and(|n| n.eq_ignore_ascii_case(name))
            && field("ecosystem").is_some_and(|e| e.eq_ignore_ascii_case(osv_ecosystem));
        same_package
            && entry
                .get("ranges")
                .and_then(Value::as_array)
                .is_some_and(|ranges| {
                    ranges.iter().any(|range| {
                        let events: Vec<&serde_json::Map<String, Value>> = range
                            .get("events")
                            .and_then(Value::as_array)
                            .map(|events| events.iter().filter_map(Value::as_object).collect())
                            .unwrap_or_default();
                        !events.is_empty()
                            && events.iter().all(|event| {
                                event.len() == 1
                                    && event.get("introduced").and_then(Value::as_str) == Some("0")
                            })
                    })
                })
    })
}

/// Convert an OSV JSON vulnerability document into a `Finding` for a given `PackageQueryTarget`.
#[must_use]
pub fn build_finding_from_osv_doc(
    vuln_id: &str,
    doc: &Value,
    target: &PackageQueryTarget,
) -> Option<Finding> {
    let summary = doc
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("Known vulnerability reported in OSV database");
    let details = doc
        .get("details")
        .and_then(Value::as_str)
        .unwrap_or(summary);

    let mut aliases: Vec<String> = vec![vuln_id.to_string()];
    if let Some(arr) = doc.get("aliases").and_then(Value::as_array) {
        for a in arr {
            if let Some(s) = a.as_str() {
                if !aliases.iter().any(|existing| existing == s) {
                    aliases.push(s.to_string());
                }
            }
        }
    }

    let mut cwe_ids = Vec::new();
    if let Some(cwes) = doc
        .get("database_specific")
        .and_then(|d| d.get("cwe_ids"))
        .and_then(Value::as_array)
    {
        for c in cwes {
            if let Some(s) = c.as_str() {
                cwe_ids.push(s.to_string());
            }
        }
    }

    let is_malicious_advisory =
        vuln_id.starts_with("MAL-") || aliases.iter().any(|a| a.starts_with("MAL-"));

    // A malicious-package advisory surfaced only by a cross-ecosystem name-collision probe (a
    // Homebrew formula name matched against npm/PyPI/crates) is not evidence about the formula;
    // suppress it entirely. Genuine upstream CVEs from the same probe are still reported.
    if is_malicious_advisory && target.cross_ecosystem_probe {
        return None;
    }

    let severity = if is_malicious_advisory {
        Severity::Critical
    } else {
        parse_osv_severity(doc)
    };

    let category = if is_malicious_advisory {
        ThreatCategory::MaliciousAdvisory
    } else {
        ThreatCategory::KnownCve
    };

    let fixed_in = extract_fixed_versions(doc);
    let remediation = if is_malicious_advisory && target.is_direct {
        Some(format!(
            "IMMEDIATE ACTION REQUIRED: {}@{} is a confirmed malicious package ({}). Remove immediately and rotate all credentials.",
            target.pkg_name, target.version, vuln_id
        ))
    } else if is_malicious_advisory {
        Some(format!(
            "A declared/bundled dependency, {}@{}, is a confirmed malicious package ({}). Verify whether this version is actually installed; if so, remove it and rotate any exposed credentials. This does not by itself mean the scanned package is malicious.",
            target.pkg_name, target.version, vuln_id
        ))
    } else if !fixed_in.is_empty() {
        Some(format!(
            "Upgrade {} from {} to patched version(s): {}",
            target.pkg_name,
            target.version,
            fixed_in.join(", ")
        ))
    } else {
        Some(format!(
            "Review advisory {} for {}@{}",
            vuln_id, target.pkg_name, target.version
        ))
    };

    let scope_label = if target.is_direct {
        "direct target"
    } else {
        "bundled/declared dependency"
    };

    Some(Finding {
        rule_id: format!("OSV-{vuln_id}"),
        title: format!(
            "{vuln_id} in {}@{} ({scope_label})",
            target.pkg_name, target.version
        ),
        description: format!("{summary} — {}", truncate_chars(details, 420)),
        severity,
        confidence: Confidence::High,
        category,
        engine: DetectionEngine::OsvCve,
        file_path: target.origin_file.clone(),
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: Some(format!(
            "Package: {}@{} (ecosystem: {}), Advisory: {} (aliases: {})",
            target.pkg_name,
            target.version,
            target.osv_ecosystem,
            vuln_id,
            aliases.join(", ")
        )),
        cve_ids: aliases,
        cwe_ids,
        remediation,
    })
}

#[must_use]
pub fn parse_osv_severity(doc: &Value) -> Severity {
    if let Some(db_sev) = doc
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(Value::as_str)
    {
        match db_sev.to_ascii_uppercase().as_str() {
            "CRITICAL" => return Severity::Critical,
            "HIGH" => return Severity::High,
            "MODERATE" | "MEDIUM" => return Severity::Medium,
            "LOW" => return Severity::Low,
            _ => {}
        }
    }
    Severity::High
}

#[must_use]
pub fn extract_fixed_versions(doc: &Value) -> Vec<String> {
    let mut fixed = Vec::new();
    let Some(affected) = doc.get("affected").and_then(Value::as_array) else {
        return fixed;
    };
    for item in affected {
        let Some(ranges) = item.get("ranges").and_then(Value::as_array) else {
            continue;
        };
        for r in ranges {
            let Some(events) = r.get("events").and_then(Value::as_array) else {
                continue;
            };
            for ev in events {
                if let Some(f) = ev.get("fixed").and_then(Value::as_str) {
                    if !fixed.iter().any(|existing| existing == f) {
                        fixed.push(f.to_string());
                    }
                }
            }
        }
    }
    fixed
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let single_line = s.lines().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= max_chars {
        single_line
    } else {
        let truncated: String = single_line.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}
