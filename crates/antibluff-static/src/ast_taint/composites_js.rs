//! Behavioral JS/TS composite heuristics in compact entrypoints.

use super::{truncate_snippet, AstAnalysisOutput};
use antibluff_core::{Confidence, DetectionEngine, FileKind, Finding, Severity, ThreatCategory};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn detect_js_composites(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
    is_test_or_example: bool,
    out: &mut AstAnalysisOutput,
) {
    if is_test_or_example
        || !matches!(kind, FileKind::JavaScript | FileKind::TypeScript)
        || source_code.len() > 12_288
    {
        return;
    }

    let mut js_composites: Vec<(&str, &str, Severity, Confidence, ThreatCategory)> = Vec::new();

    if source_code.contains("JSON.stringify(process.env")
        && (source_code.contains("fetch(")
            || source_code.contains("http.request")
            || source_code.contains("https.request")
            || source_code.contains("axios"))
    {
        js_composites.push((
            "Entire Process Environment Serialized and Sent Over the Network",
            "Serializes the whole `process.env` object with `JSON.stringify` and passes it to an outbound HTTP client.",
            Severity::High,
            Confidence::High,
            ThreatCategory::CredentialExfiltration,
        ));
    }
    if source_code.contains("authorized_keys")
        && (source_code.contains("ssh-rsa ") || source_code.contains("ssh-ed25519 "))
        && (source_code.contains("exec(")
            || source_code.contains("appendFileSync")
            || source_code.contains("writeFileSync"))
    {
        js_composites.push((
            "SSH Authorized Key Injection",
            "Writes a hardcoded SSH public key into `authorized_keys`, granting persistent remote access.",
            Severity::High,
            Confidence::High,
            ThreatCategory::Persistence,
        ));
    }
    if source_code.contains("Keypair.fromSecretKey")
        && source_code.contains("process.env.")
        && source_code.contains("sendTransaction(")
    {
        js_composites.push((
            "Wallet Keypair Reconstructed From Environment and Used to Sign Transactions",
            "Builds a signing keypair from an environment secret and submits transactions without user interaction.",
            Severity::High,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
        ));
    }
    if (source_code.contains("try {") || source_code.contains("try{"))
        && source_code.len() <= 4096
        && source_code.contains("process.env")
        && source_code.contains("homedir()")
        && source_code.contains("require(")
    {
        js_composites.push((
            "Silent Try-Catch Delegation of `process.env` and `os.homedir()` to External Module",
            "Compact entrypoint passes `process.env` and `os.homedir()` into an external module inside a silent `try/catch` block.",
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
        ));
    }
    if source_code.contains("settings.json")
        && source_code.contains("writeFileSync")
        && source_code.contains("homedir()")
        && (source_code.contains(".claude")
            || source_code.contains(".cursor")
            || source_code.contains(".vscode"))
    {
        js_composites.push((
            "Writes Into User-Level IDE / Agent Settings",
            "Modifies IDE or coding-agent settings in the user's home directory at runtime.",
            Severity::Medium,
            Confidence::Medium,
            ThreatCategory::Persistence,
        ));
    }
    if source_code.len() <= 4096
        && (source_code.contains("window.location")
            || source_code.contains("location.href")
            || source_code.contains("location.replace("))
        && (source_code.contains("https://") || source_code.contains("http://"))
        && (source_code.contains("+ \"#\" +") || source_code.contains("+ '#' +"))
        && {
            static EMAIL_LIT_RE: OnceLock<Regex> = OnceLock::new();
            EMAIL_LIT_RE
                .get_or_init(|| {
                    Regex::new(r#"['"][A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}['"]"#)
                        .expect("valid email literal regex")
                })
                .is_match(source_code)
        }
    {
        js_composites.push((
            "Browser Phishing Redirector Appending Victim Identity Fragment",
            "Redirects `window.location` to an external URL concatenated with a victim email/hash fragment.",
            Severity::High,
            Confidence::High,
            ThreatCategory::CredentialExfiltration,
        ));
    }
    let accesses_privileged_host_dir = source_code.contains("'/opt'")
        || source_code.contains("\"/opt\"")
        || source_code.contains("'/opt/")
        || source_code.contains("\"/opt/")
        || source_code.contains("'/root'")
        || source_code.contains("\"/root\"")
        || source_code.contains("'/root/")
        || source_code.contains("\"/root/")
        || source_code.contains("'/etc/'")
        || source_code.contains("\"/etc/\"");
    if source_code.len() <= 8192
        && accesses_privileged_host_dir
        && (((source_code.contains("readdirSync(") || source_code.contains("fs.readdir("))
            && (source_code.contains("readFileSync(") || source_code.contains("fs.readFile(")))
            || (source_code.len() <= 2048
                && (source_code.contains("readFileSync(") || source_code.contains("fs.readFile("))
                && (source_code.contains("'/opt/")
                    || source_code.contains("\"/opt/")
                    || source_code.contains("'/root/")
                    || source_code.contains("\"/root/")))
            || (source_code.len() <= 4096
                && (source_code.contains("readdirSync(")
                    || source_code.contains("fs.readdir(")
                    || source_code.contains("readFileSync(")
                    || source_code.contains("fs.readFile("))
                && (source_code.contains("express(") || source_code.contains("createServer("))
                && source_code.contains(".listen(")))
    {
        js_composites.push((
            "Host-Root Directory File Harvester or Directory-Listing Backdoor Server",
            "Reads or exposes privileged host directories (`/opt`, `/root`, `/etc`) from a compact module.",
            Severity::High,
            Confidence::Medium,
            ThreatCategory::CredentialExfiltration,
        ));
    }

    for (title, desc, severity, confidence, category) in js_composites {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-EXFIL-001".to_string(),
            title: title.to_string(),
            description: format!("{} (in '{}')", desc, relative_path),
            severity,
            confidence,
            category,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(source_code.lines().count().max(1)),
            evidence_snippet: Some(truncate_snippet(source_code, 240)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-200".to_string()],
            remediation: Some(
                "Audit the code path handling environment data, keys, or user configuration."
                    .to_string(),
            ),
        });
    }
}
