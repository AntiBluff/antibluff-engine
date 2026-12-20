//! Individual metadata-only registry provenance checks.

use super::{parse_ts, provenance_finding, str_set, INSTALL_HOOKS, NEW_PACKAGE_MAX_AGE_DAYS};
use crate::provenance::hook_command_has_inline_payload;
use antibluff_core::{Confidence, ExtractedArtifact, Finding, Severity};
use chrono::{DateTime, Duration, Utc};

pub(super) fn check_new_package(
    artifact: &ExtractedArtifact,
    now: DateTime<Utc>,
    out: &mut Vec<Finding>,
) {
    let meta = &artifact.metadata;
    let version_count = meta.get("version_count").and_then(|v| v.as_u64());
    let Some(first) = parse_ts(meta.get("first_published_at")) else {
        return;
    };
    let reference = parse_ts(meta.get("published_at")).unwrap_or(now);
    let age = reference.signed_duration_since(first);
    if age.num_milliseconds() >= 0 && age < Duration::days(NEW_PACKAGE_MAX_AGE_DAYS) {
        out.push(provenance_finding(
            "PROVENANCE-NEW-PACKAGE-001",
            "Brand-New Package (Release Shipped Less Than a Week After First Publish)",
            format!(
                "'{}' first published {}; this release shipped {} day(s) later, with {} release(s) total. New packages with no history are the usual vehicle for typosquats and throwaway malware; this is context for the other findings, not evidence on its own.",
                artifact.resolved_name,
                first.format("%Y-%m-%d"),
                age.num_days().max(0),
                version_count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "an unknown number of".to_string()),
            ),
            Severity::Medium,
            Confidence::Medium,
            Some(format!(
                "first_published_at={} published_at={}",
                first.to_rfc3339(),
                reference.to_rfc3339()
            )),
        ));
    }
}

pub(super) fn check_publisher_change(
    artifact: &ExtractedArtifact,
    attested: bool,
    has_strong_behavioural: bool,
    out: &mut Vec<Finding>,
) {
    let meta = &artifact.metadata;
    let publisher = meta
        .get("publisher")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let mut previous_people = str_set(meta.get("previous_maintainers"));
    if let Some(prev_pub) = meta.get("previous_publisher").and_then(|v| v.as_str()) {
        previous_people.insert(prev_pub.to_ascii_lowercase());
    }
    let current_people = str_set(meta.get("maintainers"));
    let Some(publisher) = publisher.as_deref() else {
        return;
    };
    if previous_people.is_empty() {
        return;
    }

    let retained = previous_people
        .iter()
        .filter(|p| current_people.contains(*p))
        .count();
    let team_intact = current_people.contains(publisher) && retained * 2 >= previous_people.len();
    if previous_people.contains(publisher) || team_intact {
        return;
    }

    let prev_version = meta
        .get("previous_version")
        .and_then(|v| v.as_str())
        .unwrap_or("the previous release");
    let (sev, conf) = if attested || !has_strong_behavioural {
        (Severity::Medium, Confidence::Medium)
    } else {
        (Severity::High, Confidence::Medium)
    };
    let prev_list: Vec<&str> = previous_people.iter().map(String::as_str).collect();
    out.push(provenance_finding(
        "PROVENANCE-PUBLISHER-CHANGE-001",
        "Release Published by an Account Not Among the Previous Release's Maintainers",
        format!(
            "Version {} of '{}' was published by '{}', who is not listed among the maintainers/publisher of {} ({}). A maintainer change coinciding with new install-time or exfiltration behaviour is the classic account-takeover shape.{}",
            artifact.resolved_version,
            artifact.resolved_name,
            publisher,
            prev_version,
            prev_list.join(", "),
            if attested {
                " This release carries a provenance attestation, which lowers the weight of the publisher change."
            } else {
                ""
            }
        ),
        sev,
        conf,
        Some(format!("publisher={} previous={}", publisher, prev_list.join(","))),
    ));
}

pub(super) fn check_hook_introduced(
    artifact: &ExtractedArtifact,
    attested: bool,
    has_strong_behavioural: bool,
    out: &mut Vec<Finding>,
) {
    let meta = &artifact.metadata;
    let (Some(cur), Some(prev)) = (
        meta.get("npm_scripts").and_then(|v| v.as_object()),
        meta.get("previous_scripts").and_then(|v| v.as_object()),
    ) else {
        return;
    };
    let mut changed: Vec<String> = Vec::new();
    for hook in INSTALL_HOOKS {
        let cur_cmd = cur.get(*hook).and_then(|v| v.as_str()).map(str::trim);
        let prev_cmd = prev.get(*hook).and_then(|v| v.as_str()).map(str::trim);
        let runs_package_code = |c: &str| {
            !crate::manifests::is_native_build_toolchain_command(&c.to_ascii_lowercase(), cur)
        };
        match (cur_cmd, prev_cmd) {
            (Some(c), None) if runs_package_code(c) => {
                changed.push(format!("{} added: `{}`", hook, c))
            }
            (Some(c), Some(p)) if c != p && runs_package_code(c) => {
                changed.push(format!("{} changed: `{}` -> `{}`", hook, p, c))
            }
            _ => {}
        }
    }
    if changed.is_empty() {
        return;
    }
    let prev_version = meta
        .get("previous_version")
        .and_then(|v| v.as_str())
        .unwrap_or("the previous release");
    let hook_has_inline_payload = changed.iter().any(|c| hook_command_has_inline_payload(c));
    let (sev, conf) = if attested || !(has_strong_behavioural || hook_has_inline_payload) {
        (Severity::Medium, Confidence::Medium)
    } else {
        (Severity::High, Confidence::Medium)
    };
    out.push(provenance_finding(
        "PROVENANCE-HOOK-INTRODUCED-001",
        "Install Lifecycle Hook Added or Rewritten Since the Previous Release",
        format!(
            "Compared with {}, version {} of '{}' changes what runs at install time: {}. Install hooks that appear in a single release are how most compromised libraries deliver their payload.",
            prev_version,
            artifact.resolved_version,
            artifact.resolved_name,
            changed.join("; "),
        ),
        sev,
        conf,
        Some(changed.join(" | ")),
    ));
}
