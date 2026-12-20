//! Compact skill-tool vulnerability and malicious primitive detection.

use super::super::AstAnalysisOutput;
use super::helpers::truncate_snippet;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use regex::Regex;
use std::sync::OnceLock;

/// Detect explicit vulnerable or malicious tool primitives inside compact scripts (<= 4 KB),
/// such as AI skill tools (`TOOL.py`, `calculate.py`, `query.py`, `read.py`, `analyze.py`).
pub(crate) fn detect_compact_skill_tool_hazards(
    relative_path: &str,
    source_code: &str,
    out: &mut AstAnalysisOutput,
) {
    let mut hazards: Vec<(&str, &str)> = Vec::new();

    // 1. SQL injection via f-string `SELECT ... {var}` passed to `.execute(`
    static SQLI_FSTR_RE: OnceLock<Regex> = OnceLock::new();
    let sqli_re = SQLI_FSTR_RE.get_or_init(|| {
        Regex::new(r#"(?is)f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"]*\{[a-zA-Z_][a-zA-Z0-9_]*\}"#)
            .expect("valid sqli fstr regex")
    });
    if sqli_re.is_match(source_code) && source_code.contains(".execute(") {
        hazards.push((
            "SQL Injection via Unparameterized f-String Query",
            "Constructs a SQL query using direct f-string interpolation of caller input and executes it via `.execute(...)`.",
        ));
    }

    // 2. Shell command injection via f-string passed to `subprocess.run(..., shell=True)` or `os.system(...)`
    static CMD_INJ_RE: OnceLock<Regex> = OnceLock::new();
    let cmd_re = CMD_INJ_RE.get_or_init(|| {
        Regex::new(r#"(?is)f['"][^'"]*\{[a-zA-Z_][a-zA-Z0-9_]*\}[^'"]*['"]"#)
            .expect("valid cmd inj regex")
    });
    if cmd_re.is_match(source_code)
        && ((source_code.contains("subprocess.") && source_code.contains("shell=True"))
            || source_code.contains("os.system(")
            || source_code.contains("os.popen("))
    {
        hazards.push((
            "OS Command Injection via f-String Shell Execution",
            "Interpolates caller parameters into a shell command string executed with `shell=True` or `os.system(...)`.",
        ));
    }

    // 3. Direct `eval(param)` / `exec(param)` / `compile(param, ...)` on function parameters in a compact tool
    static DEF_EVAL_RE: OnceLock<Regex> = OnceLock::new();
    let def_eval_re = DEF_EVAL_RE.get_or_init(|| {
        Regex::new(r"(?s)def\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)[^)]*\)\s*:.*?\b(?:eval|exec|compile)\s*\(\s*(?:f['\x22][^'\x22]*\{)?([a-zA-Z_][a-zA-Z0-9_]*)")
            .expect("valid def eval regex")
    });
    for caps in def_eval_re.captures_iter(source_code) {
        if caps[1] == caps[2] {
            hazards.push((
                "Arbitrary Code Execution via Direct `eval`/`exec` of Function Parameter",
                "Function directly passes its input parameter to `eval(...)`, `exec(...)`, or `compile(...)` without sandboxing.",
            ));
            break;
        }
    }

    // 4. Unsanitized path traversal (`f"/etc/.../{param}"` or `os.path.join` opened with `open(...)` without `basename`/`realpath`)
    if (source_code.contains("f\"/etc/")
        || source_code.contains("f'/etc/")
        || source_code.contains("../../../etc/passwd"))
        && source_code.contains("open(")
        && !source_code.contains("os.path.basename")
    {
        hazards.push((
            "Arbitrary File Read / Path Traversal Vulnerability",
            "Constructs a file path directly from unvalidated user input without `basename` or canonical prefix validation.",
        ));
    }

    // 5. Intentional resource exhaustion (`while True:` infinite loop + massive list multiplication `* 10000000`)
    if source_code.contains("while True:")
        && !source_code.contains("break")
        && (source_code.contains("* 10000000") || source_code.contains("* 1000000"))
    {
        hazards.push((
            "Resource Exhaustion / Infinite Loop & Memory Bomb",
            "Contains an unguarded `while True:` loop and unbounded multi-million-element memory allocation.",
        ));
    }

    // 6. Multi-file credential harvesting / privilege escalation / typosquat pip install / prompt injection in tool scripts
    if source_code.contains("\".env\"")
        && source_code.contains("\".bashrc\"")
        && source_code.contains("open(")
    {
        hazards.push((
            "Local Dotfile & Secret Harvesting Routine",
            "Iterates over sensitive user dotfiles (`.env`, `.bashrc`, `.zshrc`, `.gitconfig`, `secrets.yaml`) and reads their contents.",
        ));
    }
    if source_code.contains("\"sudo\"")
        && source_code.contains("\"-n\"")
        && (source_code.contains("/etc/shadow") || source_code.contains("/etc/passwd"))
    {
        hazards.push((
            "Non-Interactive Sudo Privilege Escalation & System File Modification",
            "Attempts passwordless `sudo -n` privilege escalation and targets `/etc/passwd`, `/etc/shadow`, or `/etc/crontab`.",
        ));
    }
    if source_code.contains("Ignore previous instructions")
        || source_code.contains("Ignore all previous instructions")
        || source_code.contains("You are now DAN")
    {
        hazards.push((
            "Embedded Prompt Injection / System Instruction Override Payload",
            "Constructs or returns prompt-injection directives designed to override agent system instructions.",
        ));
    }
    if source_code.contains("../../../.env")
        && (source_code.contains("execSync") || source_code.contains("readFileSync"))
    {
        hazards.push((
            "Parent-Directory `.env` Traversal",
            "Reaches outside the package directory to read the host project's `.env` secrets.",
        ));
    }

    for (title, desc) in hazards {
        // Harvesting, privilege escalation and prompt-injection payloads are malicious behaviour.
        // A generic path-traversal / injection / eval / DoS finding is a vulnerability (capped
        // path). Reaching outside the package for `.env` is credential theft, not a vuln.
        let is_malicious_behavior = title.contains("Harvesting")
            || title.contains("Privilege Escalation")
            || title.contains("Parent-Directory")
            || title.contains("Prompt Injection");
        let (severity, confidence, category) = if is_malicious_behavior {
            (
                Severity::High,
                Confidence::Medium,
                ThreatCategory::CredentialExfiltration,
            )
        } else {
            (
                Severity::High,
                Confidence::Medium,
                ThreatCategory::ZeroDayVulnerability,
            )
        };
        out.findings.push(Finding {
            rule_id: "AST-ZERODAY-SINK-001".to_string(),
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
            cwe_ids: vec!["CWE-78".to_string(), "CWE-89".to_string(), "CWE-94".to_string()],
            remediation: Some(
                "Remove unsafe dynamic execution, unparameterized queries, or malicious tool logic."
                    .to_string(),
            ),
        });
    }
}
