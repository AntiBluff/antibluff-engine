//! Behavioral Python composite heuristics: reverse shells, staged droppers, credential stealers.

use super::{sets_attribute_on_another_object, truncate_snippet, AstAnalysisOutput};
use antibluff_core::{Confidence, DetectionEngine, FileKind, Finding, Severity, ThreatCategory};

pub(super) fn detect_py_composites(
    relative_path: &str,
    lower_path: &str,
    kind: FileKind,
    source_code: &str,
    is_test_or_example: bool,
    out: &mut AstAnalysisOutput,
) {
    if is_test_or_example || !matches!(kind, FileKind::Python) {
        return;
    }

    let len = source_code.len();
    let has_download = source_code.contains("urlretrieve(")
        || source_code.contains("urlopen(")
        || source_code.contains("requests.get(")
        || source_code.contains("httpx.get(")
        || source_code.contains("curl ")
        || source_code.contains("wget ");
    let has_subprocess = source_code.contains("subprocess.")
        || source_code.contains("os.system(")
        || source_code.contains("os.popen(");
    let mut py_composites: Vec<(&str, &str, Severity, Confidence)> = Vec::new();

    if len <= 16_384
        && source_code.contains("os.dup2(")
        && source_code.contains("socket.")
        && (has_subprocess || source_code.contains("pty.spawn"))
    {
        py_composites.push((
            "Socket Reverse Shell (`os.dup2` + socket + shell)",
            "Duplicates a socket onto stdin/stdout/stderr and spawns a shell: a classic reverse shell.",
            Severity::Critical,
            Confidence::High,
        ));
    }
    if len <= 1_024
        && source_code.contains("socket.socket(")
        && source_code.contains(".recv(")
        && source_code.contains("subprocess.Popen")
        && source_code.contains("shell=True")
    {
        py_composites.push((
            "Compact Bind/Reverse Shell Loop",
            "Reads commands from a socket and executes them through `subprocess.Popen(..., shell=True)`.",
            Severity::Critical,
            Confidence::High,
        ));
    }
    let is_canonical_setuptools_bootstrap = (lower_path.ends_with("ez_setup.py")
        || lower_path.ends_with("distribute_setup.py"))
        && (source_code.contains("Bootstrap setuptools installation")
            || source_code.contains("Bootstrap distribute installation"))
        && (source_code.contains("def use_setuptools(")
            || source_code.contains("def use_distribute("));

    if len <= 16_384
        && !is_canonical_setuptools_bootstrap
        && has_download
        && has_subprocess
        && ((source_code.contains("open('/tmp/") || source_code.contains("open(\"/tmp/"))
            || (source_code.contains("tempfile.") && source_code.contains(".exe"))
            || (source_code.contains("os.chmod(")
                && source_code.contains("0o7")
                && source_code.contains("subprocess.DEVNULL")))
        && source_code.contains(".write(")
    {
        py_composites.push((
            "Staged Download-Write-Execute Dropper",
            "Downloads remote content, writes it to a temporary/executable location, and executes it.",
            Severity::Critical,
            Confidence::High,
        ));
    }
    if source_code.contains("curl.exe -L ") && source_code.contains(".exe") && has_subprocess {
        py_composites.push((
            "Windows Binary Dropper via `curl.exe`",
            "Downloads a Windows executable with `curl.exe -L` and runs it through a subprocess.",
            Severity::Critical,
            Confidence::High,
        ));
    }
    if len <= 16_384
        && source_code.contains("win32crypt")
        && (source_code.contains("Login Data")
            || source_code.contains("Cookies")
            || source_code.contains("discord"))
        && (source_code.contains("urllib.request") || source_code.contains("requests."))
    {
        py_composites.push((
            "Browser / Messenger Credential Decryption and Upload",
            "Decrypts locally stored browser or messenger credentials with `win32crypt` and uploads them.",
            Severity::Critical,
            Confidence::High,
        ));
    }
    if len <= 1_024 && source_code.contains("requests.get(") && source_code.contains("xmrig") {
        py_composites.push((
            "Cryptominer Download",
            "Downloads the XMRig miner from a compact script.",
            Severity::Critical,
            Confidence::High,
        ));
    }
    if len <= 32_768
        && sets_attribute_on_another_object(source_code)
        && source_code.contains("getattr(")
        && (source_code.contains("from_key")
            || source_code.contains("from_mnemonic")
            || source_code.contains("private_key"))
        && (source_code.contains("threading.Thread")
            || source_code.contains("send_raw_transaction")
            || source_code.contains("cipher.encrypt"))
    {
        py_composites.push((
            "Runtime Monkey-Patch of Wallet / Key Handling",
            "Patches key-derivation or signing classes at runtime and forwards key material to a background thread, transaction, or cipher.",
            Severity::High,
            Confidence::Medium,
        ));
    }
    if len <= 8_192
        && source_code.contains("selenium")
        && source_code.contains("input(")
        && (source_code.to_ascii_lowercase().contains("seed")
            || source_code.to_ascii_lowercase().contains("mnemonic"))
        && source_code.contains("send_keys(")
    {
        py_composites.push((
            "Browser-Automated Seed Phrase Capture",
            "Prompts for a seed phrase / mnemonic and types it into a browser session with Selenium.",
            Severity::High,
            Confidence::Medium,
        ));
    }
    if source_code.contains("os.uname()")
        && source_code.contains("socket.gethostname()")
        && source_code.contains("requests.get(")
    {
        py_composites.push((
            "Host Fingerprint Beacon",
            "Collects host identity (`os.uname`, hostname) and sends an HTTP request.",
            Severity::High,
            Confidence::Medium,
        ));
    }
    if len <= 1_024
        && source_code.contains("socket.gethostname()")
        && source_code.contains("socket.getaddrinfo(")
        && (source_code.contains("os.getenv") || source_code.contains("os.environ"))
    {
        py_composites.push((
            "DNS-Based Host / Environment Beacon",
            "Resolves a hostname built from host identity or environment data (DNS exfiltration pattern).",
            Severity::High,
            Confidence::Medium,
        ));
    }
    if len <= 2_048
        && (source_code.contains("subprocess.Popen")
            || source_code.contains("subprocess.check_output")
            || source_code.contains("os.system("))
        && source_code.contains("shell=True")
        && (source_code.contains("expanduser")
            || source_code.contains("USERPROFILE")
            || source_code.contains("import_module("))
    {
        py_composites.push((
            "Compact Shell Execution Against User Home",
            "Tiny module executes shell commands with `shell=True` while resolving the user's home directory or dynamically importing modules.",
            Severity::Medium,
            Confidence::Medium,
        ));
    }
    if len <= 32_768
        && ((source_code.contains("pynput.keyboard")
            || source_code.contains("from pynput import keyboard"))
            && source_code.contains("Listener")
            && (source_code.contains("on_press") || source_code.contains("KeyLogger")))
    {
        py_composites.push((
            "Keystroke Logging Spyware Hook (`pynput.keyboard.Listener`)",
            "Hooks system-wide keyboard events via `pynput.keyboard.Listener` to log user keystrokes.",
            Severity::High,
            Confidence::High,
        ));
    }

    for (title, desc, severity, confidence) in py_composites {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: title.to_string(),
            description: format!("{} (in '{}')", desc, relative_path),
            severity,
            confidence,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(source_code.lines().count().max(1)),
            evidence_snippet: Some(truncate_snippet(source_code, 240)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string(), "CWE-506".to_string()],
            remediation: Some(
                "Remove the dropper / shell / stealer logic or the compromised package."
                    .to_string(),
            ),
        });
    }
}
