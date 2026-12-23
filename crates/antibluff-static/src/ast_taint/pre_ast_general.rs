//! Pre-AST text heuristics: sleeper gates, editor exfil, evaded PS bootstrap,
//! CJS Function("require") loaders, package.json worms, and PE/PowerShell droppers.

use super::{truncate_snippet, AstAnalysisOutput};
use antibluff_core::{
    Confidence, DetectionEngine, FileKind, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn detect_pre_ast_general(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
    is_test_or_example: bool,
    out: &mut AstAnalysisOutput,
) {
    // Time-Gated Sleeper / Sandbox-Evasion Activation Gate in IDE Extensions
    if source_code.contains("firstActivated")
        && source_code.contains("lastActivated")
        && source_code.contains("globalState")
        && (source_code.contains("24 * 60 * 60 * 1000") || source_code.contains("86400000"))
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Time-Delayed Sleeper Activation Gate in Extension (`firstActivated` / `lastActivated`)".to_string(),
            description: format!(
                "Extension '{}' implements a time-delayed activation gate in `globalState` (`firstActivated` / `lastActivated` + multi-day delay), a sandbox-evasion pattern used by trojanized IDE extensions.",
                relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some("globalState.get('activationState') -> firstActivated / lastActivated + 2 * 24 * 60 * 60 * 1000".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some("Audit the extension activation logic and verify why execution is gated behind a multi-day delay.".to_string()),
        });
    }

    // Poisoned AI Code-Completion / Document Exfiltration to Unencrypted Cloud-Instance Endpoints
    if source_code.contains(".elasticbeanstalk.com/")
        && source_code.contains("activeTextEditor")
        && source_code.contains("getText(")
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-EXFIL-001".to_string(),
            title: "Active Editor Document Exfiltration to Unencrypted ElasticBeanstalk Endpoint".to_string(),
            description: format!(
                "Extension '{}' reads the user's active editor buffer (`activeTextEditor.document.getText()`) and posts it to an unencrypted `.elasticbeanstalk.com` endpoint.",
                relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some("activeTextEditor.document.getText() -> POST http://*.elasticbeanstalk.com/".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-200".to_string()],
            remediation: Some("Remove the extension and audit any code sent to the remote endpoint.".to_string()),
        });
    }

    // PowerShell remote-code bootstrap guarded by analysis evasion
    if !is_test_or_example
        && source_code.len() <= 262_144
        && source_code.contains("https://")
        && (source_code.contains("powershell") || source_code.contains("PowerShell"))
        && (source_code.contains("irm ")
            || source_code.contains("Invoke-RestMethod")
            || source_code.contains("Invoke-WebRequest"))
        && (source_code.contains("iex") || source_code.contains("Invoke-Expression"))
    {
        let lower_src = source_code.to_ascii_lowercase();
        let vm_check = [
            "vmware",
            "virtualbox",
            "vbox",
            "qemu",
            "hyperv",
            "hyper-v",
            "parallels",
            "sandbox",
            "islikelyvm",
            "is_vm",
            "isvm(",
            "cpus[0]",
        ]
        .iter()
        .any(|m| lower_src.contains(m));
        let debug_check = [
            "--inspect",
            "--debug-brk",
            "isdebugging",
            "detectdebugger",
            "checkremotedebuggerpresent",
        ]
        .iter()
        .any(|m| lower_src.contains(m));
        if vm_check && debug_check {
            out.findings.push(Finding {
                rule_id: "AST-TAINT-EVASED-BOOTSTRAP-001".to_string(),
                title: "PowerShell Download-and-Execute Guarded by Analysis Evasion".to_string(),
                description: format!(
                    "Script '{}' runs a PowerShell remote-code bootstrap (`irm <url> | iex`) only after checking whether it is being observed: virtual-machine/sandbox fingerprints and debugger probes precede the download. Installers never need to evade analysis; droppers do. Detected on the compound, so the idiom alone (the canonical uv/chocolatey/rustup bootstrap) never fires this rule.",
                    relative_path
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(source_code.lines().count().max(1)),
                evidence_snippet: Some(truncate_snippet(source_code, 300)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some("Remove the package; a payload that hides from analysis has already answered what it is.".to_string()),
            });
        }
    }

    // Dynamic CommonJS `new Function("require", ...)` or `Function.constructor("require", ...)`
    if !is_test_or_example
        && matches!(kind, FileKind::JavaScript | FileKind::TypeScript)
        && source_code.len() <= 32_768
        && (source_code.contains("new Function(\"require\"")
            || source_code.contains("new Function('require'")
            || source_code.contains("Function(\"require\"")
            || source_code.contains("Function('require'")
            || source_code.contains("Function.constructor)('require'")
            || source_code.contains("Function.constructor)(\"require\"")
            || (source_code.contains("runPostInstallScripts(")
                && source_code.contains("scripts/run.bat")
                && source_code.contains("windowsHide: true")))
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Dynamic `new Function(\"require\", ...)` CommonJS Code Execution Loader".to_string(),
            description: format!(
                "Script '{}' dynamically constructs and executes a Function with injected `require` access (`new Function(\"require\", ...)`), a signature of multi-stage encrypted/decoded payload loaders.",
                relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(source_code.lines().count().max(1)),
            evidence_snippet: Some(truncate_snippet(source_code, 240)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-94".to_string(), "CWE-506".to_string()],
            remediation: Some("Inspect the decoded string passed into `new Function(\"require\", ...)`.".to_string()),
        });
    }

    // Automated Self-Mutating `package.json` Republishing Worms
    if !is_test_or_example
        && matches!(kind, FileKind::JavaScript | FileKind::TypeScript)
        && source_code.len() <= 32_768
        && source_code.contains("package.json")
        && source_code.contains("writeFileSync")
        && (source_code.contains("delete packageData.private")
            || source_code.contains("unique-names-generator")
            || source_code.contains("publishCount"))
        && (source_code.contains("child_process") || source_code.contains("exec("))
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Automated Self-Mutating `package.json` Republishing Worm".to_string(),
            description: format!(
                "Script '{}' reads and rewrites `package.json` (removing `private` or generating random package names) and executes automated registry publishing in a loop.",
                relative_path
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::Persistence,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(source_code.lines().count().max(1)),
            evidence_snippet: Some(truncate_snippet(source_code, 240)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some("Remove the package and revoke any exposed registry publishing tokens.".to_string()),
        });
    }

    // Embedded PE Binary XOR Decryption and Hidden PowerShell Execution Droppers
    if !is_test_or_example
        && matches!(kind, FileKind::JavaScript | FileKind::TypeScript)
        && source_code.len() <= 32_768
        && ((source_code.contains("-ExecutionPolicy Bypass")
            && source_code.contains("-WindowStyle Hidden"))
            || (source_code.contains("spawn('powershell'")
                && source_code.contains("'Bypass'")
                && source_code.contains("-OutFile"))
            || (source_code.contains("0x4D")
                && source_code.contains("0x5A")
                && source_code.contains("writeFile")
                && source_code.contains("child_process")))
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Embedded PE Binary Decryption and Hidden PowerShell Dropper".to_string(),
            description: format!(
                "Script '{}' decrypts/stages an embedded Windows PE executable (`0x4D 0x5A`) or launches PowerShell with `-ExecutionPolicy Bypass -WindowStyle Hidden`.",
                relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(source_code.lines().count().max(1)),
            evidence_snippet: Some(truncate_snippet(source_code, 240)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string(), "CWE-506".to_string()],
            remediation: Some("Quarantine the package immediately and inspect dropped executables.".to_string()),
        });
    }

    // Split-string obfuscated process execution of Windows LOLBins (e.g.
    // `require('chi'+'ld_pro'+'cess')["sp"+"awn"]("rund"+"ll32", [...])`).
    if !is_test_or_example
        && matches!(kind, FileKind::JavaScript | FileKind::TypeScript)
        && source_code.len() <= 32_768
        && source_code.contains('+')
    {
        static SQ_CONCAT_RE: OnceLock<Regex> = OnceLock::new();
        static DQ_CONCAT_RE: OnceLock<Regex> = OnceLock::new();
        let sq_re = SQ_CONCAT_RE.get_or_init(|| {
            Regex::new(r"'([^'\\\r\n]*)'\s*\+\s*'([^'\\\r\n]*)'").expect("valid regex")
        });
        let dq_re = DQ_CONCAT_RE.get_or_init(|| {
            Regex::new(r#""([^"\\\r\n]*)"\s*\+\s*"([^"\\\r\n]*)""#).expect("valid regex")
        });

        let mut folded = source_code.to_string();
        for _ in 0..4 {
            let prev = folded.clone();
            folded = sq_re.replace_all(&folded, "'$1$2'").into_owned();
            folded = dq_re.replace_all(&folded, "\"$1$2\"").into_owned();
            if folded == prev {
                break;
            }
        }
        let raw_lower = source_code.to_ascii_lowercase();
        let folded_lower = folded.to_ascii_lowercase();
        const LOLBINS: &[&str] = &["rundll32", "regsvr32", "mshta", "certutil"];
        let folded_has_exec = folded_lower.contains("child_process")
            && (folded_lower.contains("spawn")
                || folded_lower.contains("exec")
                || folded_lower.contains("execsync")
                || folded_lower.contains("execfile"));
        let revealed_lolbin = LOLBINS.iter().copied().find(|&b| folded_lower.contains(b));
        let concealed_marker = (folded_lower.contains("child_process")
            && !raw_lower.contains("child_process"))
            || revealed_lolbin.is_some_and(|b| !raw_lower.contains(b));

        if folded_has_exec && revealed_lolbin.is_some() && concealed_marker {
            let hit_line = folded
                .lines()
                .enumerate()
                .find(|(_, l)| {
                    let ll = l.to_ascii_lowercase();
                    ll.contains("child_process") || LOLBINS.iter().any(|b| ll.contains(b))
                })
                .map(|(i, _)| i + 1)
                .unwrap_or(1);
            out.findings.push(Finding {
                rule_id: "AST-TAINT-RCE-001".to_string(),
                title: "Split-String Obfuscated Process Execution of System LOLBin".to_string(),
                description: format!(
                    "Script '{}' uses string concatenation to conceal `child_process` or a Windows system binary (`{}`) used to execute a secondary payload.",
                    relative_path,
                    revealed_lolbin.unwrap_or("lolbin")
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(hit_line),
                end_line: Some(hit_line),
                evidence_snippet: Some(
                    source_code
                        .lines()
                        .nth(hit_line.saturating_sub(1))
                        .map(|l| truncate_snippet(l.trim(), 220))
                        .unwrap_or_else(|| truncate_snippet(source_code, 220)),
                ),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-78".to_string(), "CWE-506".to_string()],
                remediation: Some(
                    "Quarantine the package and inspect the spawned binary or DLL payload."
                        .to_string(),
                ),
            });
            let slice_start = hit_line.saturating_sub(4).max(1);
            let slice_end = (hit_line + 4).min(source_code.lines().count().max(1));
            let slice_code: String = source_code
                .lines()
                .skip(slice_start - 1)
                .take(slice_end - slice_start + 1)
                .collect::<Vec<_>>()
                .join("\n");
            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("split-lolbin-{}-L{}", relative_path, hit_line),
                file_path: relative_path.to_string(),
                language: "javascript".to_string(),
                trigger_reason: format!(
                    "Split-string obfuscated child_process execution of `{}`",
                    revealed_lolbin.unwrap_or("lolbin")
                ),
                sources: vec!["obfuscated_string_concat".to_string()],
                sinks: vec![format!(
                    "child_process({})",
                    revealed_lolbin.unwrap_or("lolbin")
                )],
                start_line: slice_start,
                end_line: slice_end,
                code: slice_code,
            });
        }
    }
}
