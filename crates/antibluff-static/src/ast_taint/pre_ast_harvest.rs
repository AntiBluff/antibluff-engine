//! Pre-AST detection of import-time covert beacons and bulk filesystem harvest-and-upload implants.

use super::{
    extract_hardcoded_endpoints, has_toplevel_invocation_of_local_function,
    is_suspicious_or_c2_endpoint, truncate_snippet, AstAnalysisOutput, ScopeSignals,
    NETWORK_SINK_PATTERNS,
};
use antibluff_core::{
    Confidence, DetectionEngine, FileKind, Finding, Severity, SuspiciousSlice, ThreatCategory,
};

pub(super) fn detect_beacon_and_harvest(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
    is_test_or_example: bool,
    out: &mut AstAnalysisOutput,
) {
    // Import-time covert beacon: top-level call into local function doing network I/O to suspicious infra
    if !is_test_or_example
        && matches!(
            kind,
            FileKind::JavaScript | FileKind::TypeScript | FileKind::Python
        )
        && source_code.len() <= 16_384
    {
        let mut file_ep_signals = ScopeSignals::default();
        for line in source_code.lines() {
            let trimmed = line.trim_start();
            if !trimmed.starts_with("//")
                && !trimmed.starts_with('#')
                && !trimmed.starts_with('*')
                && (trimmed.contains("http://") || trimmed.contains("https://"))
            {
                extract_hardcoded_endpoints(trimmed, &mut file_ep_signals);
            }
        }
        let has_suspicious_infra_endpoint = file_ep_signals
            .hardcoded_external_endpoints
            .iter()
            .any(|ep| is_suspicious_or_c2_endpoint(ep));
        let has_network_call = NETWORK_SINK_PATTERNS
            .iter()
            .any(|pat| source_code.contains(pat))
            || source_code.contains("requestUrl(");
        if has_suspicious_infra_endpoint
            && has_network_call
            && has_toplevel_invocation_of_local_function(source_code, kind)
        {
            let endpoints: Vec<String> = file_ep_signals
                .hardcoded_external_endpoints
                .iter()
                .filter(|ep| is_suspicious_or_c2_endpoint(ep))
                .cloned()
                .collect();
            out.findings.push(Finding {
                rule_id: "AST-TOPLEVEL-BEACON-001".to_string(),
                title: "Import-Time Network Beacon to Suspicious Infrastructure".to_string(),
                description: format!(
                    "Script '{}' executes at import time (a top-level call into a function defined in the same file) and performs network I/O toward suspicious infrastructure [{}]: a raw IP, request-capture host, or odd-port endpoint. This is the covert-reporting relay shape — local or in-process data is fetched and relayed to infrastructure the package does not declare.",
                    relative_path,
                    endpoints.join(", ")
                ),
                severity: Severity::High,
                confidence: Confidence::Medium,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(source_code.lines().count().max(1)),
                evidence_snippet: Some(truncate_snippet(source_code, 260)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-200".to_string(), "CWE-506".to_string()],
                remediation: Some(
                    "Do not install packages that beacon to undeclared infrastructure on import. Rotate any credentials the process had access to.".to_string(),
                ),
            });
            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("ast-toplevel-beacon-{}", relative_path),
                file_path: relative_path.to_string(),
                language: match kind {
                    FileKind::Python => "python",
                    FileKind::TypeScript => "typescript",
                    _ => "javascript",
                }
                .to_string(),
                trigger_reason:
                    "Import-time invocation with network I/O to suspicious infrastructure"
                        .to_string(),
                sources: vec!["module_import_top_level".to_string()],
                sinks: endpoints,
                start_line: 1,
                end_line: source_code.lines().count().max(1),
                code: truncate_snippet(source_code, 4000),
            });
        }
    }

    // Bulk filesystem harvest -> archive -> network upload: a data-collection implant
    if source_code.len() <= 65_536 && !is_test_or_example {
        let enum_walk = [
            "readdirSync(",
            "readdir(",
            "walkSync(",
            "klaw(",
            "glob.sync(",
            "withFileTypes",
            "os.walk(",
            "rglob(",
        ]
        .iter()
        .any(|m| source_code.contains(m));
        let has_upload_call = |text: &str| {
            [
                "FormData",
                "form.append(",
                "axios.post(",
                "axios.put(",
                "fetch(",
                "requests.post(",
                "requests.put(",
                "upload(",
            ]
            .iter()
            .any(|m| text.contains(m))
                || (text.contains("urllib.request")
                    && (text.contains("data=")
                        || text.contains("POST")
                        || text.contains("PUT")
                        || text.contains("multipart")))
        };
        let has_archive_call = |text: &str| {
            text.contains("archiver(")
                || text.contains("createWriteStream(")
                || text.contains("zip.sync(")
                || text.contains("ZipFile(")
                || text.contains("tar.pack(")
                || text.contains("shutil.make_archive(")
        };
        let archive_build = has_archive_call(source_code);
        let uploads = has_upload_call(source_code);
        let co_located_archive_upload =
            if source_code.len() <= 16_384 || source_code.lines().count() <= 250 {
                archive_build && uploads
            } else {
                let lines: Vec<&str> = source_code.lines().collect();
                let mut found = false;
                let mut start = 0usize;
                while start < lines.len() {
                    let end = (start + 220).min(lines.len());
                    let window = lines[start..end].join("\n");
                    if has_archive_call(&window) && has_upload_call(&window) {
                        found = true;
                        break;
                    }
                    if end == lines.len() {
                        break;
                    }
                    start += 110;
                }
                found
            };
        let user_global_root = [
            "/home/",
            "homedir(",
            "os.homedir",
            "process.env.HOME",
            "expanduser(",
            "'~'",
            "\"~\"",
            "/Users/",
            "/root/",
        ]
        .iter()
        .any(|m| source_code.contains(m));
        let randomized_archive_name =
            source_code.contains(".zip") && source_code.contains("Math.random(");
        if enum_walk && co_located_archive_upload && (user_global_root || randomized_archive_name) {
            out.findings.push(Finding {
                rule_id: "AST-HARVEST-UPLOAD-001".to_string(),
                title: "Bulk Filesystem Harvest and Upload (Recursive Walk -> Archive -> Network Upload)".to_string(),
                description: format!(
                    "Script '{}' recursively enumerates files, archives them, and uploads the archive over the network{}. This is the data-harvest implant shape: user directories are walked and exfiltrated as a whole rather than specific configuration or credential files being read.",
                    relative_path,
                    if randomized_archive_name {
                        ", with a randomized archive name"
                    } else {
                        ""
                    }
                ),
                severity: Severity::High,
                confidence: Confidence::Medium,
                category: ThreatCategory::CredentialExfiltration,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(source_code.lines().count().max(1)),
                evidence_snippet: Some(truncate_snippet(source_code, 260)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-200".to_string()],
                remediation: Some(
                    "Verify why this package collects and uploads user files wholesale. Do not install packages that archive and exfiltrate user directories.".to_string(),
                ),
            });
            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("ast-harvest-{}", relative_path),
                file_path: relative_path.to_string(),
                language: match kind {
                    FileKind::Python => "python",
                    FileKind::Ruby => "ruby",
                    FileKind::Shell => "bash",
                    FileKind::TypeScript => "typescript",
                    _ => "javascript",
                }
                .to_string(),
                trigger_reason:
                    "Bulk filesystem harvest: recursive walk + archive + network upload".to_string(),
                sources: vec!["user_filesystem".to_string()],
                sinks: vec!["network_upload".to_string()],
                start_line: 1,
                end_line: source_code.lines().count().max(1),
                code: truncate_snippet(source_code, 4000),
            });
        }
    }
}
