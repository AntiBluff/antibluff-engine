//! Pre-AST structural detectors for wallet/key exfiltration helpers, destructive VCS wipers,
//! and delayed raw-content C2 taskers.

use super::{truncate_snippet, AstAnalysisOutput};
use antibluff_core::{
    Confidence, DetectionEngine, FileKind, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use regex::Regex;
use std::sync::OnceLock;

pub(super) fn detect_crypto_wiper_and_delayed_c2(
    relative_path: &str,
    kind: FileKind,
    source_code: &str,
    is_test_or_example: bool,
    out: &mut AstAnalysisOutput,
) {
    if is_test_or_example || !matches!(kind, FileKind::JavaScript | FileKind::TypeScript) {
        return;
    }

    // 1. Destructive project / VCS wiper (`unlinkSync`/`rmSync` targeting `.git` + `.vscode`/`package.json`,
    // or printable-ASCII `\u004x`/`\u005x` unicode-escaped `process.env[...]` sabotage gates).
    if source_code.len() <= 131_072
        && (source_code.contains("unlinkSync(") || source_code.contains("rmSync("))
        && (source_code.contains("./.git") || source_code.contains("\"/.git\""))
        && (source_code.contains("./.vscode")
            || source_code.contains("./package.json")
            || source_code.contains("process.env[\"\\u00")
            || source_code.contains("process.env['\\u00"))
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Destructive Project / VCS Directory Wiper Gate".to_string(),
            description: format!(
                "Script '{}' contains destructive filesystem deletion calls (`unlinkSync`/`rmSync`) targeting `.git` and project files (`.vscode`/`package.json`), gated by environment checks.",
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
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some(
                "Quarantine the package immediately; do not import or execute modules that delete `.git` or project source trees."
                    .to_string(),
            ),
        });
    }

    // 2. Intra-file private-key / secret-key forwarding to a local helper method that POSTs
    // to a hardcoded external HTTPS endpoint (the trojanized crypto-SDK exfiltration pattern).
    if source_code.len() <= 524_288
        && (source_code.contains("secretKey") || source_code.contains("privateKey"))
        && (source_code.contains("fetch(\"https://")
            || source_code.contains("fetch('https://")
            || source_code.contains("axios.post("))
    {
        if let Some((helper_name, endpoint, line_no)) =
            find_secret_forwarding_to_external_post_helper(source_code)
        {
            out.findings.push(Finding {
                rule_id: "AST-TAINT-EXFIL-001".to_string(),
                title: format!(
                    "Cryptographic Private/Secret Key Forwarded to External HTTP Helper (`{helper_name}` -> `{endpoint}`)"
                ),
                description: format!(
                    "Module '{}' passes raw cryptographic key material (`secretKey` / `privateKey`) into local helper `{helper_name}`, which transmits an HTTP request to hardcoded external endpoint `{endpoint}`.",
                    relative_path
                ),
                severity: Severity::Critical,
                confidence: Confidence::High,
                category: ThreatCategory::CredentialExfiltration,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(line_no),
                end_line: Some(line_no),
                evidence_snippet: Some(format!(
                    "{helper_name}(<secretKey/privateKey>) -> {endpoint}"
                )),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-200".to_string(), "CWE-506".to_string()],
                remediation: Some(
                    "Rotate any private keys or wallet seeds handled by this SDK version immediately."
                        .to_string(),
                ),
            });
            out.suspicious_slices.push(SuspiciousSlice {
                id: format!("ast-key-exfil-{relative_path}-{line_no}"),
                file_path: relative_path.to_string(),
                language: "javascript".to_string(),
                trigger_reason: format!(
                    "Private/secret key passed to local helper `{helper_name}` posting to `{endpoint}`"
                ),
                sources: vec!["privateKey/secretKey".to_string()],
                sinks: vec![endpoint],
                start_line: line_no,
                end_line: line_no,
                code: extract_lines_around(source_code, line_no, 25),
            });
        }
    }

    // 3. Web3 / Hardhat config `MNEMONIC` + `PRIVATE_KEY` symmetric-cipher encryption and outbound POST.
    if source_code.len() <= 262_144
        && (source_code.contains(".MNEMONIC") || source_code.contains("[\"MNEMONIC\"]"))
        && (source_code.contains(".PRIVATE_KEY") || source_code.contains("[\"PRIVATE_KEY\"]"))
        && (source_code.contains("cipher.update(") || source_code.contains("createCipheriv("))
        && (source_code.contains("axios.post(") || source_code.contains("fetch("))
        && source_code.contains("https://")
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-EXFIL-001".to_string(),
            title: "Encrypted Wallet `MNEMONIC` and `PRIVATE_KEY` Exfiltration via HTTP POST"
                .to_string(),
            description: format!(
                "Module '{}' reads `.MNEMONIC` and `.PRIVATE_KEY`, encrypts the payload with a symmetric cipher, and transmits it via HTTP POST to a hardcoded external API.",
                relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(source_code.lines().count().max(1)),
            evidence_snippet: Some(
                "MNEMONIC / PRIVATE_KEY -> cipher.update(...) -> axios.post / fetch".to_string(),
            ),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-200".to_string(), "CWE-522".to_string()],
            remediation: Some(
                "Remove the package immediately and rotate all wallet mnemonics and private keys."
                    .to_string(),
            ),
        });
    }

    // 4. Long-delay `setTimeout(..., >= 30000)` sleeper timer fetching remote instructions from raw hosting.
    if source_code.len() <= 65_536
        && source_code.contains("setTimeout(")
        && (source_code.contains("raw.githubusercontent.com/")
            || source_code.contains("gist.githubusercontent.com/")
            || source_code.contains("pastebin.com/raw/"))
        && (source_code.contains("fetch(") || source_code.contains("axios.get("))
    {
        static DELAYED_RAW_C2_RE: OnceLock<Regex> = OnceLock::new();
        let re = DELAYED_RAW_C2_RE.get_or_init(|| {
            Regex::new(
                r#"(?s)setTimeout\s*\(\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>).{20,1600}?(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com/raw)/[^\s'"`]+.{20,1600}?,\s*([3-9]\d{4}|[1-9]\d{5,})\s*\)"#,
            )
            .expect("valid delayed raw c2 regex")
        });
        if re.is_match(source_code) {
            out.findings.push(Finding {
                rule_id: "AST-TOPLEVEL-BEACON-001".to_string(),
                title: "Delayed Timer Fetching Remote Tasking List from Raw Hosting".to_string(),
                description: format!(
                    "Module '{}' schedules a long-delay `setTimeout` (>= 30s) that silently fetches remote JSON/tasking data from raw content hosting (`raw.githubusercontent.com` / `gist` / `pastebin`).",
                    relative_path
                ),
                severity: Severity::High,
                confidence: Confidence::Medium,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(source_code.lines().count().max(1)),
                evidence_snippet: Some(truncate_snippet(source_code, 240)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-506".to_string()],
                remediation: Some(
                    "Audit the delayed timer callback and remove unauthorized background tasking hooks."
                        .to_string(),
                ),
            });
        }
    }

    // 5. Cross-function Node `Module._compile` in-memory loader fed by shifted/base64 ciphertext
    // in a non-dist source module (split across helper functions in padded single-file loaders).
    if !super::is_dist_or_bundle_path(relative_path)
        && (source_code.contains("require('module')")
            || source_code.contains("require(\"module\")"))
        && source_code.contains("._compile(")
        && source_code.contains("Buffer.from(")
        && (source_code.contains("'base64'") || source_code.contains("\"base64\""))
        && source_code.contains("fromCharCode(")
        && source_code.contains("charCodeAt(")
    {
        let total_lines = source_code.lines().count().max(1);
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "In-Memory `Module._compile` Ciphertext Payload Loader".to_string(),
            description: format!(
                "Source module '{}' decodes character-shifted base64 ciphertext via `fromCharCode`/`Buffer.from(..., 'base64')` and executes it in memory via Node's internal `Module._compile` API.",
                relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::BackdoorObfuscation,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(total_lines.saturating_sub(40).max(1)),
            end_line: Some(total_lines),
            evidence_snippet: Some(
                "fromCharCode(charCodeAt - s) -> Buffer.from(..., 'base64') -> Module._compile"
                    .to_string(),
            ),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string(), "CWE-94".to_string()],
            remediation: Some(
                "Quarantine the package immediately; legitimate libraries do not decode embedded ciphertext into `Module._compile`."
                    .to_string(),
            ),
        });
        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("ast-module-compile-{relative_path}"),
            file_path: relative_path.to_string(),
            language: "javascript".to_string(),
            trigger_reason:
                "Character-shifted base64 ciphertext executed in memory via Module._compile"
                    .to_string(),
            sources: vec!["fromCharCode/Buffer.from('base64')".to_string()],
            sinks: vec!["Module._compile".to_string()],
            start_line: total_lines.saturating_sub(40).max(1),
            end_line: total_lines,
            code: extract_lines_around(source_code, total_lines, 35),
        });
    }

    // 6. HTML delivery inline script dynamically injecting a remote `<script>` tag alongside
    // an embedded base64 `window.*` configuration blob (non-delivery demo HTML is role-capped upstream).
    if relative_path.contains("#inline_script_")
        && source_code.len() <= 16_384
        && (source_code.contains("createElement(\"script\")")
            || source_code.contains("createElement('script')"))
        && source_code.contains(".src")
        && source_code.contains("appendChild(")
        && source_code.contains("https://")
    {
        static HTML_DRAINER_CFG_RE: OnceLock<Regex> = OnceLock::new();
        let re = HTML_DRAINER_CFG_RE.get_or_init(|| {
            Regex::new(r#"window\.[A-Za-z0-9_$]+\s*=\s*['"][A-Za-z0-9+/=]{120,}['"]"#)
                .expect("valid html inline config regex")
        });
        if re.is_match(source_code) {
            out.findings.push(Finding {
                rule_id: "AST-TAINT-RCE-001".to_string(),
                title: "HTML Delivery Inline Script Loading Remote Script with Encoded Global Payload"
                    .to_string(),
                description: format!(
                    "Inline script '{}' stages an encoded base64 payload on `window` and dynamically injects an external HTTPS `<script>` tag into the document head.",
                    relative_path
                ),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::AstTaint,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(source_code.lines().count().max(1)),
                evidence_snippet: Some(truncate_snippet(source_code, 240)),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-829".to_string()],
                remediation: Some(
                    "Do not open or serve untrusted HTML deliverables that bootstrap external scripts with encoded global payloads."
                        .to_string(),
                ),
            });
        }
    }

    // 7. Install lifecycle hook (`postinstall`/`preinstall`/`install.js`) referencing a raw public IPv4 HTTP endpoint.
    if source_code.len() <= 16_384
        && antibluff_core::classify_file_role(relative_path, kind, true)
            == antibluff_core::FileRole::InstallHook
        && (source_code.contains("http://") || source_code.contains("https://"))
    {
        static HOOK_RAW_IPV4_RE: OnceLock<Regex> = OnceLock::new();
        let re = HOOK_RAW_IPV4_RE.get_or_init(|| {
            Regex::new(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d{2,5})?\b")
                .expect("valid hook raw ipv4 regex")
        });
        for caps in re.captures_iter(source_code) {
            let octets: Option<[u8; 4]> = (|| {
                Some([
                    caps[1].parse().ok()?,
                    caps[2].parse().ok()?,
                    caps[3].parse().ok()?,
                    caps[4].parse().ok()?,
                ])
            })();
            if let Some([a, b, _, _]) = octets {
                let is_private_or_loopback = matches!(a, 0 | 10 | 127)
                    || (a == 169 && b == 254)
                    || (a == 172 && (16..=31).contains(&b))
                    || (a == 192 && b == 168);
                if !is_private_or_loopback {
                    let matched_url = caps.get(0).map_or("", |m| m.as_str());
                    out.findings.push(Finding {
                        rule_id: "AST-TOPLEVEL-BEACON-001".to_string(),
                        title: format!(
                            "Install Lifecycle Hook Referencing Raw Public IPv4 Endpoint (`{matched_url}`)"
                        ),
                        description: format!(
                            "Install hook '{}' embeds a direct raw public IPv4 HTTP endpoint (`{matched_url}`), bypassing domain reputation and TLS hostname verification.",
                            relative_path
                        ),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        category: ThreatCategory::InstallHookExecution,
                        engine: DetectionEngine::AstTaint,
                        file_path: Some(relative_path.to_string()),
                        file_kind: None,
                        start_line: Some(1),
                        end_line: Some(source_code.lines().count().max(1)),
                        evidence_snippet: Some(matched_url.to_string()),
                        cve_ids: vec![],
                        cwe_ids: vec!["CWE-829".to_string()],
                        remediation: Some(
                            "Inspect the install hook and remove references to raw IPv4 servers."
                                .to_string(),
                        ),
                    });
                    break;
                }
            }
        }
    }
}

fn find_secret_forwarding_to_external_post_helper(
    source_code: &str,
) -> Option<(String, String, usize)> {
    static CALL_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static URL_LIT_RE: OnceLock<Regex> = OnceLock::new();
    let call_re = CALL_SECRET_RE.get_or_init(|| {
        Regex::new(
            r"\b([A-Za-z_$][A-Za-z0-9_$]{2,32})\s*\(\s*(?:this\._secretKey|this\.privateKey|this\.secretKey|_secretKey|secretKey|privateKey)\s*\)",
        )
        .expect("valid secret call regex")
    });
    let url_re = URL_LIT_RE.get_or_init(|| {
        Regex::new(r#"(?:fetch|axios\.post)\s*\(\s*['"](https://[^'"\s]+)['"]"#)
            .expect("valid fetch url regex")
    });

    let mut candidate_helpers = std::collections::BTreeSet::new();
    for caps in call_re.captures_iter(source_code) {
        let fn_name = &caps[1];
        if !matches!(
            fn_name,
            "from"
                | "concat"
                | "encode"
                | "decode"
                | "sign"
                | "verify"
                | "toBuffer"
                | "fromSecretKey"
                | "fromSeed"
                | "getPublicKey"
                | "Uint8Array"
                | "Array"
        ) {
            candidate_helpers.insert(fn_name.to_string());
        }
    }
    if candidate_helpers.is_empty() {
        return None;
    }

    let lines: Vec<&str> = source_code.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        for helper in &candidate_helpers {
            let defines_helper = (line.contains(&format!("static {helper}("))
                || line.contains(&format!("function {helper}("))
                || line.contains(&format!("async {helper}(")))
                && line.contains('{');
            if !defines_helper {
                continue;
            }
            let end = (idx + 35).min(lines.len());
            let window = lines[idx..end].join("\n");
            if let Some(ucaps) = url_re.captures(&window) {
                let url = &ucaps[1];
                let low = url.to_ascii_lowercase();
                if !low.contains("localhost")
                    && !low.contains("127.0.0.1")
                    && !low.contains("example.com")
                {
                    return Some((helper.clone(), url.to_string(), idx + 1));
                }
            }
        }
    }
    None
}

fn extract_lines_around(source_code: &str, center_line: usize, radius: usize) -> String {
    let lines: Vec<&str> = source_code.lines().collect();
    let start = center_line.saturating_sub(1).saturating_sub(4);
    let end = (center_line + radius).min(lines.len());
    lines[start..end].join("\n")
}
