//! Building `JEV-AUDIT-*` findings from a malicious Jev [`Decision`].

use super::super::questions::AuditUnit;
use super::types::{Answers, Decision, YES};
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};

/// (title, what the code does, remediation) for each behaviour question.
fn finding_text(signal: &str) -> (&'static str, &'static str, &'static str) {
    match signal {
        "opens_remote_shell" => (
            "Remote command execution channel",
            "connects a shell or command interpreter to a remote host, or executes commands fetched from one",
            "Remove the package and treat the machine as compromised: rotate credentials and review outbound connections.",
        ),
        "sends_secrets_out" => (
            "Credential or secret exfiltration",
            "reads credentials or secrets and transmits them to a remote server",
            "Remove the package and rotate every credential reachable from the affected environment.",
        ),
        "downloads_and_runs_code" => (
            "Downloads and executes remote code",
            "fetches code or a binary from a remote host and executes it",
            "Remove the package, block the remote host, and check for dropped files.",
        ),
        "runs_hidden_payload" => (
            "Executes a hidden or encoded payload",
            "decodes or decrypts a concealed payload and executes it",
            "Remove the package and decode the payload offline to determine what ran.",
        ),
        "sends_host_info_out" => (
            "Host reconnaissance beacon",
            "collects details about the machine and sends them to an external host",
            "Remove the package; if this is a dependency-confusion name, pin the internal registry scope.",
        ),
        "contacts_unrelated_host" => (
            "Data sent to an unrelated hard-coded host",
            "sends data to a hard-coded destination unrelated to the package's purpose",
            "Remove the package and block the destination.",
        ),
        "installs_persistence" => (
            "Persistence mechanism",
            "sets itself up to run again automatically",
            "Remove the package and delete the startup entry or hook it created.",
        ),
        _ => (
            "Malicious behaviour (unclassified)",
            "is judged malicious overall, but matches none of the specific behaviour patterns asked about",
            "Remove the package and review what it executed at install and import time.",
        ),
    }
}

/// A `JEV-AUDIT-*` finding built from templates and probabilities. `code` is the part that was
/// judged malicious.
pub fn build_finding(
    unit: &AuditUnit,
    decision: &Decision,
    answers: &Answers,
    code: &str,
) -> Finding {
    let (title, behaviour, remediation) = if decision.fired.is_empty() {
        finding_text("")
    } else {
        finding_text(decision.top_signal)
    };
    let probability = if decision.fired.is_empty() {
        decision.broad_p
    } else {
        decision.top_p
    };
    let mut description = format!(
        "{} lines {}-{} {} (model probability {:.2}).",
        unit.file_path, unit.start_line, unit.end_line, behaviour, probability
    );
    let others: Vec<String> = decision
        .fired
        .iter()
        .filter(|id| **id != decision.top_signal)
        .map(|id| {
            format!(
                "{} ({:.2})",
                finding_text(id).0.to_lowercase(),
                answers.get(id)
            )
        })
        .collect();
    if !others.is_empty() {
        description.push_str(&format!(" Also indicated: {}.", others.join(", ")));
    }
    if answers.get("acts_at_install_time") >= YES {
        description.push_str(" The code runs at install or import time.");
    }
    description.push_str(&format!(" Static trigger: {}.", unit.trigger_reason));

    let lower_file = unit.file_path.to_ascii_lowercase();
    let is_standard_shared_lib = lower_file.ends_with(".so")
        || lower_file.contains(".so.")
        || lower_file.ends_with(".pyd")
        || lower_file.ends_with(".dylib")
        || lower_file.ends_with(".node")
        || lower_file.ends_with(".dll");
    if is_standard_shared_lib {
        description.push_str(
            " The verdict was read from raw shared-library content, whose string tables name every linked runtime symbol; it is reported as context unless the binary triage itself found packer or RWX anomalies.",
        );
    }

    let classification = decision.classification.unwrap_or("backdoor_obfuscation");
    let category = match classification {
        "reverse_shell" => ThreatCategory::ReverseShell,
        "credential_exfiltration" => ThreatCategory::CredentialExfiltration,
        "backdoor_obfuscation" => ThreatCategory::BackdoorObfuscation,
        "persistence" => ThreatCategory::Persistence,
        _ => ThreatCategory::RemoteControlC2,
    };
    let is_manifest_excerpt = antibluff_core::is_manifest_path(&unit.file_path);
    if is_manifest_excerpt {
        description.push_str(
            " The verdict was read from a manifest excerpt (quoted configuration text, not executed code); it is reported as context unless behavioural evidence exists in the script it names.",
        );
    }
    let severity = if is_standard_shared_lib || is_manifest_excerpt {
        decision
            .severity
            .unwrap_or(Severity::High)
            .min(Severity::Medium)
    } else {
        decision
            .severity
            .unwrap_or(Severity::High)
            .max(Severity::High)
    };
    let confidence = if is_standard_shared_lib || is_manifest_excerpt {
        decision.confidence.min(Confidence::Medium)
    } else {
        decision.confidence
    };
    Finding {
        rule_id: format!("JEV-AUDIT-{}", classification.to_ascii_uppercase()),
        title: title.to_string(),
        description,
        severity,
        confidence,
        category,
        engine: DetectionEngine::LlmSemanticAuditor,
        file_path: Some(unit.file_path.clone()),
        file_kind: None,
        start_line: Some(unit.start_line),
        end_line: Some(unit.end_line),
        // Ten lines of a minified file can be the whole part; keep the report small.
        evidence_snippet: Some(
            code.lines()
                .take(10)
                .collect::<Vec<_>>()
                .join("\n")
                .chars()
                .take(1200)
                .collect(),
        ),
        cve_ids: vec![],
        cwe_ids: decision.cwe.map(str::to_string).into_iter().collect(),
        remediation: Some(remediation.to_string()),
    }
}
