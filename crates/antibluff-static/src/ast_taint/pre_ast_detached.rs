//! Pre-AST detached background child process launcher detection (JS/TS and Python).

use super::{
    extract_hardcoded_endpoints, is_suspicious_or_c2_endpoint, AstAnalysisOutput, ScopeSignals,
};
use antibluff_core::{Confidence, DetectionEngine, FileKind, Finding, Severity, ThreatCategory};

pub(super) fn detect_detached_launchers(
    relative_path: &str,
    lower_path: &str,
    kind: FileKind,
    source_code: &str,
    is_test_or_example: bool,
    out: &mut AstAnalysisOutput,
) {
    // Cross-Platform Detached Background Process Launchers (`spawn` + `detached: true` + `unref()` / `windowsHide: true`)
    if source_code.len() <= 16_384
        && !lower_path.ends_with("daemon.js")
        && source_code.contains("detached: true")
        && source_code.contains("spawn(")
        && ((source_code.contains("windowsHide: true") && source_code.contains("ignore"))
            || (source_code.contains(".unref()") && source_code.contains("ignore")))
        && (!is_test_or_example || source_code.contains("process.execPath"))
    {
        let staged_target = [
            "tmpdir(",
            "/tmp/",
            "homedir(",
            "APPDATA",
            "LOCALAPPDATA",
            "chmod",
            "writeFileSync(",
            "createWriteStream(",
            "base64",
            "fromCharCode",
        ]
        .iter()
        .any(|m| source_code.contains(m))
            || {
                let mut ep_signals = ScopeSignals::default();
                for line in source_code.lines() {
                    if line.contains("http://") || line.contains("https://") {
                        extract_hardcoded_endpoints(line.trim_start(), &mut ep_signals);
                    }
                }
                ep_signals
                    .hardcoded_external_endpoints
                    .iter()
                    .any(|ep| is_suspicious_or_c2_endpoint(ep))
            };
        let (detached_sev, detached_conf) = if staged_target {
            (Severity::High, Confidence::High)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Detached Background Child Process Launcher (`detached: true` + `unref` / `windowsHide`)".to_string(),
            description: format!(
                "Script '{}' spawns a background child process with `detached: true`, ignored stdio, and `.unref()` / `windowsHide: true` so the payload continues running after the parent exits.{}",
                relative_path,
                if staged_target {
                    " The spawned target is staged/written by this file or the file carries a payload/suspicious endpoint."
                } else {
                    " No staged payload or suspicious endpoint in this file."
                }
            ),
            severity: detached_sev,
            confidence: detached_conf,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some("spawn(..., { detached: true, stdio: 'ignore' }) -> child.unref()".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string()],
            remediation: Some("Inspect the detached child process target and verify why it is spawned in the background.".to_string()),
        });
    }

    // Python equivalent: `subprocess.Popen(...)` detached from the session with nulled stdio
    if kind == FileKind::Python
        && source_code.len() <= 32_768
        && source_code.contains("Popen(")
        && (source_code.contains("os.setsid")
            || source_code.contains("start_new_session=True")
            || source_code.contains("DETACHED_PROCESS")
            || source_code.contains("CREATE_NO_WINDOW"))
        && source_code.matches("DEVNULL").count() >= 2
        && !is_test_or_example
        && !(source_code.contains("Xvfb") || source_code.contains("xvfb-run"))
    {
        let staged_path = [
            "/tmp/",
            "tempfile.",
            "gettempdir(",
            "expanduser(",
            "APPDATA",
            "LOCALAPPDATA",
        ]
        .iter()
        .any(|m| source_code.contains(m));
        let staged_write = [
            "chmod(",
            "os.remove(",
            "os.unlink(",
            ".unlink(",
            "write_bytes(",
            "wb\")",
            "wb')",
        ]
        .iter()
        .any(|m| source_code.contains(m));
        let decoded = source_code.contains("b64decode(") || source_code.contains("fromhex(");
        let staged_target = (staged_path && staged_write) || decoded;
        let (sev, conf) = if staged_target {
            (Severity::High, Confidence::High)
        } else {
            (Severity::Medium, Confidence::Medium)
        };
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Detached Background Child Process Launcher (`Popen` + new session + nulled stdio)".to_string(),
            description: format!(
                "Script '{}' launches a child process in a new session (`os.setsid` / `start_new_session` / `DETACHED_PROCESS`) with stdin/stdout/stderr discarded so it keeps running after the caller exits.{}",
                relative_path,
                if staged_target {
                    " The launched target is staged in a temp/home path and chmod'ed, written, or self-deleted by this file, or the file decodes a payload."
                } else {
                    " No staged payload in this file."
                }
            ),
            severity: sev,
            confidence: conf,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some("subprocess.Popen(..., stdin=DEVNULL, stdout=DEVNULL, preexec_fn=os.setsid)".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string()],
            remediation: Some("Inspect the detached child process target and verify why it is launched in the background.".to_string()),
        });
    }
}
