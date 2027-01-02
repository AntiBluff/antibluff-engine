//! Browser-extension `manifest.json` permission rules and Stage-4 API call-site slicing.

use super::*;
use crate::StaticScanOutput;
use antibluff_core::{
    Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, SuspiciousSlice,
    ThreatCategory,
};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::sync::OnceLock;

const MAX_MANIFEST_SLICE_CHARS: usize = 6_000;
const MAX_API_SLICE_CHARS: usize = 3_500;
const MAX_API_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SLICES_PER_CAPABILITY: usize = 2;

fn is_all_urls_pattern(p: &str) -> bool {
    matches!(
        p,
        "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" | "*://*"
    )
}

fn collect_string_array(doc: &Value, fields: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for field in fields {
        if let Some(arr) = doc.get(*field).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                }
            }
        }
    }
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let head: String = text.chars().take(max_chars).collect();
        format!("{head}\n// ... [truncated] ...")
    }
}

/// Analyze Browser Extension `manifest.json` (MV2 and MV3) for dangerous permission combinations,
/// CSP relaxation (`unsafe-eval`), and broad content script injection.
///
/// Separates install-time `permissions` / `host_permissions` from user-gesture-gated
/// `optional_permissions` / `optional_host_permissions`, grading optional-only capabilities at
/// lower context severity, and emits a focused Stage-4 `SuspiciousSlice` on `manifest.json`
/// whenever extension manifest findings fire.
pub fn analyze_extension_manifest(relative_path: &str, text: &str) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return out;
    };

    // Only run extension rules if `manifest_version` is present
    let Some(manifest_version) = doc.get("manifest_version").and_then(|v| v.as_u64()) else {
        return out;
    };

    let required_perms = collect_string_array(&doc, &["permissions", "host_permissions"]);
    let optional_perms =
        collect_string_array(&doc, &["optional_permissions", "optional_host_permissions"]);

    let req_all_urls = required_perms.iter().any(|p| is_all_urls_pattern(p));
    let opt_all_urls = optional_perms.iter().any(|p| is_all_urls_pattern(p));
    let any_all_urls = req_all_urls || opt_all_urls;

    let req_cookies = required_perms.iter().any(|p| p == "cookies");
    let opt_cookies = optional_perms.iter().any(|p| p == "cookies");
    let req_debugger = required_perms.iter().any(|p| p == "debugger");
    let opt_debugger = optional_perms.iter().any(|p| p == "debugger");
    let req_native = required_perms.iter().any(|p| p == "nativeMessaging");
    let opt_native = optional_perms.iter().any(|p| p == "nativeMessaging");
    let req_mitb = required_perms.iter().any(|p| {
        p == "webRequestBlocking" || p == "declarativeNetRequestWithHostAccess" || p == "proxy"
    });
    let opt_mitb = optional_perms.iter().any(|p| {
        p == "webRequestBlocking" || p == "declarativeNetRequestWithHostAccess" || p == "proxy"
    });
    let req_clipboard = required_perms.iter().any(|p| p == "clipboardRead");
    let opt_clipboard = optional_perms.iter().any(|p| p == "clipboardRead");

    let mut slice_sources: Vec<String> = Vec::new();
    let mut slice_sinks: Vec<String> = Vec::new();

    if (req_cookies || opt_cookies) && any_all_urls {
        let is_required = req_cookies && req_all_urls;
        let (title, description, severity, confidence, snippet) = if is_required {
            (
                "Full Browser Cookie Access Across All Websites".to_string(),
                format!(
                    "Manifest (MV{}) requests both `cookies` and universal host permissions (`<all_urls>` / `*://*/*`), allowing the extension to exfiltrate session tokens for every site the user visits.",
                    manifest_version
                ),
                Severity::High,
                Confidence::High,
                format!("permissions: {:?}", required_perms),
            )
        } else {
            (
                "Optional Browser Cookie Access Across All Websites (User-Gesture Gated)"
                    .to_string(),
                format!(
                    "Manifest (MV{}) declares `cookies` with universal host access only via `optional_permissions` / `optional_host_permissions`, requiring an explicit runtime user grant before access is enabled.",
                    manifest_version
                ),
                Severity::Low,
                Confidence::Medium,
                format!(
                    "required: {:?}, optional: {:?}",
                    required_perms, optional_perms
                ),
            )
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-COOKIES-001".to_string(),
            title,
            description,
            severity,
            confidence,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "cookies"),
            end_line: find_line_number(text, "cookies"),
            evidence_snippet: Some(snippet),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-250".to_string(), "CWE-522".to_string()],
            remediation: Some(
                "Verify why the extension requires cross-domain cookie access and audit all `chrome.cookies` calls."
                    .to_string(),
            ),
        });
        slice_sources.push("manifest:cookies+<all_urls>".to_string());
        slice_sinks.push("chrome.cookies".to_string());
    }

    if req_debugger || opt_debugger {
        let (title, description, severity, confidence, snippet) = if req_debugger {
            (
                "Chrome DevTools Protocol (`debugger`) Permission Requested".to_string(),
                "Extension requests the `debugger` permission, granting full Chrome DevTools Protocol control to read network bodies, bypass SOP/CSP, and inject keystrokes across tabs.".to_string(),
                Severity::Critical,
                Confidence::High,
                "\"debugger\" in permissions".to_string(),
            )
        } else {
            (
                "Optional Chrome DevTools Protocol (`debugger`) Permission (User-Gesture Gated)"
                    .to_string(),
                "Extension declares `debugger` in `optional_permissions`, requiring an explicit user prompt before Chrome DevTools Protocol attachment is granted.".to_string(),
                Severity::Medium,
                Confidence::Medium,
                "\"debugger\" in optional_permissions".to_string(),
            )
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-DEBUGGER-001".to_string(),
            title,
            description,
            severity,
            confidence,
            category: ThreatCategory::PrivilegeEscalation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "debugger"),
            end_line: find_line_number(text, "debugger"),
            evidence_snippet: Some(snippet),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-250".to_string()],
            remediation: Some(
                "Reject extensions requesting `debugger` unless explicitly used as a developer debugging tool."
                    .to_string(),
            ),
        });
        slice_sources.push("manifest:debugger".to_string());
        slice_sinks.push("chrome.debugger".to_string());
    }

    if req_native || opt_native {
        let (title, description, severity, confidence, snippet) = if req_native {
            (
                "Host OS Native Messaging Bridge (`nativeMessaging`)".to_string(),
                "Extension requests `nativeMessaging`, allowing browser scripts to communicate with and execute native host binaries outside the browser sandbox.".to_string(),
                Severity::High,
                Confidence::High,
                "\"nativeMessaging\" in permissions".to_string(),
            )
        } else {
            (
                "Optional Host OS Native Messaging Bridge (`nativeMessaging`, User-Gesture Gated)"
                    .to_string(),
                "Extension declares `nativeMessaging` in `optional_permissions`, requiring an explicit runtime user prompt before bridging to a native host binary.".to_string(),
                Severity::Low,
                Confidence::Medium,
                "\"nativeMessaging\" in optional_permissions".to_string(),
            )
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-NATIVE-001".to_string(),
            title,
            description,
            severity,
            confidence,
            category: ThreatCategory::PrivilegeEscalation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "nativeMessaging"),
            end_line: find_line_number(text, "nativeMessaging"),
            evidence_snippet: Some(snippet),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-250".to_string()],
            remediation: Some(
                "Audit all `chrome.runtime.connectNative` / `sendNativeMessage` calls for command injection."
                    .to_string(),
            ),
        });
        slice_sources.push("manifest:nativeMessaging".to_string());
        slice_sinks.push("connectNative".to_string());
    }

    if (req_mitb || opt_mitb) && any_all_urls {
        let is_required = req_mitb && req_all_urls;
        let (title, description, severity, confidence, snippet) = if is_required {
            (
                "Man-in-the-Browser Network Interception / Proxy Capability".to_string(),
                "Extension combines network interception (`webRequestBlocking`, `declarativeNetRequestWithHostAccess`, or `proxy`) with universal host access (`<all_urls>`), allowing traffic modification or header stripping.".to_string(),
                Severity::Medium,
                Confidence::High,
                format!("permissions: {:?}", required_perms),
            )
        } else {
            (
                "Optional Network Interception / Proxy Capability (User-Gesture Gated)".to_string(),
                "Extension declares network interception or proxy capability with universal host access only via `optional_permissions` / `optional_host_permissions`, requiring an explicit runtime user grant.".to_string(),
                Severity::Low,
                Confidence::Low,
                format!(
                    "required: {:?}, optional: {:?}",
                    required_perms, optional_perms
                ),
            )
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-MITB-001".to_string(),
            title,
            description,
            severity,
            confidence,
            category: ThreatCategory::DangerousPermission,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "permissions"),
            end_line: find_line_number(text, "permissions"),
            evidence_snippet: Some(snippet),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-300".to_string()],
            remediation: Some(
                "Review declarativeNetRequest / webRequest rules to ensure security headers (CSP/HSTS) are not stripped."
                    .to_string(),
            ),
        });
        slice_sources.push("manifest:network-interception".to_string());
        slice_sinks.push("webRequest/proxy".to_string());
    }

    if req_clipboard || opt_clipboard {
        let (title, description, severity, confidence, snippet) = if req_clipboard {
            (
                "Background Clipboard Read Permission (`clipboardRead`)".to_string(),
                "Extension can read clipboard contents without user interaction, commonly abused to steal copied passwords or swap cryptocurrency wallet addresses.".to_string(),
                Severity::Medium,
                Confidence::High,
                "\"clipboardRead\" in permissions".to_string(),
            )
        } else {
            (
                "Optional Clipboard Read Permission (`clipboardRead`, User-Gesture Gated)"
                    .to_string(),
                "Extension declares `clipboardRead` in `optional_permissions`, requiring an explicit runtime user grant before clipboard reads are enabled.".to_string(),
                Severity::Low,
                Confidence::Low,
                "\"clipboardRead\" in optional_permissions".to_string(),
            )
        };
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-CLIPBOARD-001".to_string(),
            title,
            description,
            severity,
            confidence,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "clipboardRead"),
            end_line: find_line_number(text, "clipboardRead"),
            evidence_snippet: Some(snippet),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-200".to_string()],
            remediation: None,
        });
        slice_sources.push("manifest:clipboardRead".to_string());
        slice_sinks.push("navigator.clipboard.read".to_string());
    }

    // Check content_security_policy for unsafe-eval or remote script origins
    if let Some(csp) = doc.get("content_security_policy") {
        let csp_str = csp.to_string();
        if csp_is_weakened(&csp_str) {
            out.findings.push(Finding {
                rule_id: "MANIFEST-EXT-CSP-001".to_string(),
                title: "Weakened Extension Content Security Policy (`unsafe-eval` or Remote Origin)".to_string(),
                description: format!(
                    "Extension relaxes its Content Security Policy ({}), enabling dynamic code evaluation or remote script loading inside privileged extension contexts.",
                    csp_str
                ),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::RemoteControlC2,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: find_line_number(text, "content_security_policy"),
                end_line: find_line_number(text, "content_security_policy"),
                evidence_snippet: Some(csp_str),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-693".to_string()],
                remediation: Some(
                    "Remove 'unsafe-eval' and external script origins from content_security_policy."
                        .to_string(),
                ),
            });
            slice_sources.push("manifest:content_security_policy".to_string());
        }
    }

    // Check externally_connectable
    if let Some(ext_conn) = doc.get("externally_connectable") {
        let ext_str = ext_conn.to_string();
        if ext_str.contains("*://*/*") || ext_str.contains("<all_urls>") {
            out.findings.push(Finding {
                rule_id: "MANIFEST-EXT-EXTCONN-001".to_string(),
                title: "Universal `externally_connectable` Origin Exposure".to_string(),
                description:
                    "Any arbitrary webpage (`*://*/*`) can send messages directly to this extension's privileged background worker via `chrome.runtime.sendMessage`."
                        .to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: ThreatCategory::ZeroDayVulnerability,
                engine: DetectionEngine::ManifestAudit,
                file_path: Some(relative_path.to_string()),
                file_kind: None,
                start_line: find_line_number(text, "externally_connectable"),
                end_line: find_line_number(text, "externally_connectable"),
                evidence_snippet: Some(ext_str),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-346".to_string()],
                remediation: Some(
                    "Restrict `externally_connectable.matches` to specific trusted domains and validate `sender.origin` in `onMessageExternal`."
                        .to_string(),
                ),
            });
            slice_sources.push("manifest:externally_connectable".to_string());
        }
    }

    let has_medium_or_higher = out
        .findings
        .iter()
        .any(|f| f.severity >= Severity::Medium && f.confidence >= Confidence::Medium);
    if has_medium_or_higher {
        let line_count = text.lines().count().max(1);
        out.suspicious_slices.push(SuspiciousSlice {
            id: format!("ext-manifest-{}", relative_path.replace('/', "_")),
            file_path: relative_path.to_string(),
            language: "json".to_string(),
            trigger_reason: format!(
                "Browser extension manifest (MV{}) declares sensitive permissions requiring Stage-4 corroboration",
                manifest_version
            ),
            sources: slice_sources,
            sinks: slice_sinks,
            start_line: 1,
            end_line: line_count,
            code: truncate_chars(text, MAX_MANIFEST_SLICE_CHARS),
        });
    }

    out
}

struct ExtApiSpec {
    kind: &'static str,
    rule_id: &'static str,
    source_tag: &'static str,
    reason: &'static str,
    regex: &'static Regex,
}

fn cookies_api_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:chrome|browser)\s*\.\s*cookies\s*\.\s*(?:get|getAll|getAllCookieStores|set|remove|onChanged)\b")
            .unwrap()
    })
}

fn native_api_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:connectNative|sendNativeMessage)\s*\(").unwrap())
}

fn clipboard_api_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"\b(?:navigator\s*\.\s*clipboard\s*\.\s*(?:read|readText)|execCommand\s*\(\s*['"]paste['"]|clipboardData\s*\.\s*getData)\b"#,
        )
        .unwrap()
    })
}

fn debugger_api_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:chrome|browser)\s*\.\s*debugger\s*\.\s*(?:attach|sendCommand|detach|onEvent)\b",
        )
        .unwrap()
    })
}

fn mitb_api_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:webRequest\s*\.\s*on(?:BeforeRequest|BeforeSendHeaders|HeadersReceived|AuthRequired)|declarativeNetRequest\s*\.\s*update(?:Dynamic|Session)Rules|(?:chrome|browser)\s*\.\s*proxy\s*\.\s*settings)\b",
        )
        .unwrap()
    })
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Extract a centered code window around `match_offset` (handling both normal multi-line files
/// and minified single-line JS bundles safely at UTF-8 char boundaries).
fn extract_centered_window(
    text: &str,
    match_offset: usize,
    max_chars: usize,
) -> (usize, usize, String) {
    let offset = floor_char_boundary(text, match_offset);
    let half = max_chars / 2;

    let start_byte = if offset > half {
        let approx = floor_char_boundary(text, offset - half);
        text[approx..offset]
            .find('\n')
            .map(|rel| approx + rel + 1)
            .unwrap_or(approx)
    } else {
        0
    };
    let end_byte = if text.len().saturating_sub(offset) > half {
        let approx = ceil_char_boundary(text, offset + half);
        text[offset..approx]
            .rfind('\n')
            .map(|rel| offset + rel)
            .unwrap_or(approx)
    } else {
        text.len()
    };

    let start_line = text[..start_byte].bytes().filter(|&b| b == b'\n').count() + 1;
    let end_line = text[..end_byte].bytes().filter(|&b| b == b'\n').count() + 1;
    let code = text[start_byte..end_byte].to_string();
    (start_line, end_line, code)
}

fn is_extension_script_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/node_modules/") || lower.starts_with("node_modules/") {
        return false;
    }
    lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".jsx")
}

/// Emit focused Stage-4 JS/TS call-site slices (`chrome.cookies`, `connectNative`,
/// `sendNativeMessage`, clipboard read, `chrome.debugger`, `webRequest`/`proxy`) corresponding to
/// active `MANIFEST-EXT-*` findings so Stage 4 can corroborate or clear capability-only flags.
pub(crate) fn enrich_extension_manifest_slices(
    artifact: &ExtractedArtifact,
    combined: &mut StaticScanOutput,
) {
    let active_rules: HashSet<&str> = combined
        .findings
        .iter()
        .filter(|f| {
            f.rule_id.starts_with("MANIFEST-EXT-")
                && f.confidence >= Confidence::Medium
                && f.severity >= Severity::Medium
        })
        .map(|f| f.rule_id.as_str())
        .collect();

    if active_rules.is_empty() {
        return;
    }

    let manifest_dirs: Vec<String> = combined
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("MANIFEST-EXT-"))
        .filter_map(|f| f.file_path.as_deref())
        .map(|p| {
            p.rsplit_once('/')
                .map(|(d, _)| format!("{d}/"))
                .unwrap_or_default()
        })
        .collect();

    let all_specs = [
        ExtApiSpec {
            kind: "cookies",
            rule_id: "MANIFEST-EXT-COOKIES-001",
            source_tag: "manifest:cookies+<all_urls>",
            reason: "Extension manifest requests cookies + <all_urls>; chrome.cookies call site for Stage-4 review",
            regex: cookies_api_re(),
        },
        ExtApiSpec {
            kind: "native",
            rule_id: "MANIFEST-EXT-NATIVE-001",
            source_tag: "manifest:nativeMessaging",
            reason: "Extension manifest requests nativeMessaging; native bridge call site for Stage-4 review",
            regex: native_api_re(),
        },
        ExtApiSpec {
            kind: "clipboard",
            rule_id: "MANIFEST-EXT-CLIPBOARD-001",
            source_tag: "manifest:clipboardRead",
            reason: "Extension manifest requests clipboardRead; clipboard access call site for Stage-4 review",
            regex: clipboard_api_re(),
        },
        ExtApiSpec {
            kind: "debugger",
            rule_id: "MANIFEST-EXT-DEBUGGER-001",
            source_tag: "manifest:debugger",
            reason: "Extension manifest requests debugger; Chrome DevTools Protocol call site for Stage-4 review",
            regex: debugger_api_re(),
        },
        ExtApiSpec {
            kind: "mitb",
            rule_id: "MANIFEST-EXT-MITB-001",
            source_tag: "manifest:network-interception",
            reason: "Extension manifest requests network interception/proxy + <all_urls>; handler call site for Stage-4 review",
            regex: mitb_api_re(),
        },
    ];

    let needed: Vec<&ExtApiSpec> = all_specs
        .iter()
        .filter(|spec| active_rules.contains(spec.rule_id))
        .collect();
    if needed.is_empty() {
        return;
    }

    let mut emitted_indices: std::collections::HashMap<(String, usize), usize> =
        std::collections::HashMap::new();
    let mut emitted_per_kind = vec![0usize; needed.len()];
    let mut emitted_any_api_slice = false;

    let mut script_files: Vec<(usize, &antibluff_core::ArtifactFile)> = artifact
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            f.size_bytes <= MAX_API_SCAN_FILE_BYTES && is_extension_script_file(&f.relative_path)
        })
        .collect();

    // Prioritize scripts under the manifest's own directory when the extension is nested.
    script_files.sort_by_key(|(idx, f)| {
        let in_manifest_dir = manifest_dirs
            .iter()
            .any(|dir| dir.is_empty() || f.relative_path.starts_with(dir));
        (!in_manifest_dir, *idx)
    });

    for (file_idx, file) in script_files {
        if emitted_per_kind
            .iter()
            .all(|&count| count >= MAX_SLICES_PER_CAPABILITY)
        {
            break;
        }
        let Ok(bytes) = fs::read(&file.absolute_path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let lang = if file.relative_path.ends_with(".ts") || file.relative_path.ends_with(".tsx") {
            "typescript"
        } else {
            "javascript"
        };

        for (spec_idx, spec) in needed.iter().enumerate() {
            if emitted_per_kind[spec_idx] >= MAX_SLICES_PER_CAPABILITY {
                continue;
            }
            let Some(m) = spec.regex.find(&text) else {
                continue;
            };
            let (start_line, end_line, code) =
                extract_centered_window(&text, m.start(), MAX_API_SLICE_CHARS);
            let key = (file.relative_path.clone(), start_line);
            if let Some(&slice_idx) = emitted_indices.get(&key) {
                if let Some(existing) = combined.suspicious_slices.get_mut(slice_idx) {
                    if !existing.sources.iter().any(|s| s == spec.source_tag) {
                        existing.sources.push(spec.source_tag.to_string());
                    }
                    let sink_str = m.as_str().trim().to_string();
                    if !existing.sinks.iter().any(|s| s == &sink_str) {
                        existing.sinks.push(sink_str);
                    }
                }
                emitted_per_kind[spec_idx] += 1;
                emitted_any_api_slice = true;
                continue;
            }
            let slice_idx = combined.suspicious_slices.len();
            combined.suspicious_slices.push(SuspiciousSlice {
                id: format!("ext-api-{}-{}-{}", spec.kind, file_idx, start_line),
                file_path: file.relative_path.clone(),
                language: lang.to_string(),
                trigger_reason: spec.reason.to_string(),
                sources: vec![spec.source_tag.to_string()],
                sinks: vec![m.as_str().trim().to_string()],
                start_line,
                end_line,
                code,
            });
            emitted_indices.insert(key, slice_idx);
            emitted_per_kind[spec_idx] += 1;
            emitted_any_api_slice = true;
        }
    }

    // Once JS/TS call-site slices are emitted for capability-only manifest rules, drop the raw
    // `manifest.json` JSON slice (unless non-capability CSP/EXTCONN/debugger rules are also
    // active) so Stage 4 audits the actual extension code with `manifest.json` in ProjectContext
    // instead of scoring isolated JSON permission lists.
    let has_non_capability_manifest_rule = active_rules.iter().any(|r| {
        matches!(
            *r,
            "MANIFEST-EXT-CSP-001" | "MANIFEST-EXT-EXTCONN-001" | "MANIFEST-EXT-DEBUGGER-001"
        )
    });
    if emitted_any_api_slice && !has_non_capability_manifest_rule {
        combined
            .suspicious_slices
            .retain(|s| !s.id.starts_with("ext-manifest-"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antibluff_core::{ArtifactFile, FileKind, RiskVerdict, ScanReport, TargetSpec};
    use std::collections::BTreeMap;

    #[test]
    fn optional_mv3_permissions_grade_as_lower_context_without_blocking() {
        let manifest = r#"{
            "manifest_version": 3,
            "name": "Optional Helper",
            "version": "1.0.0",
            "permissions": ["storage"],
            "optional_permissions": ["cookies", "nativeMessaging", "clipboardRead", "proxy"],
            "optional_host_permissions": ["<all_urls>"]
        }"#;
        let out = analyze_extension_manifest("manifest.json", manifest);
        let cookies = out
            .findings
            .iter()
            .find(|f| f.rule_id == "MANIFEST-EXT-COOKIES-001")
            .expect("optional cookies finding");
        assert_eq!(cookies.severity, Severity::Low);
        assert_eq!(cookies.confidence, Confidence::Medium);
        assert!(cookies.title.contains("Optional"));

        let native = out
            .findings
            .iter()
            .find(|f| f.rule_id == "MANIFEST-EXT-NATIVE-001")
            .expect("optional nativeMessaging finding");
        assert_eq!(native.severity, Severity::Low);
        assert_eq!(native.confidence, Confidence::Medium);

        let clipboard = out
            .findings
            .iter()
            .find(|f| f.rule_id == "MANIFEST-EXT-CLIPBOARD-001")
            .expect("optional clipboardRead finding");
        assert_eq!(clipboard.severity, Severity::Low);
        assert_eq!(clipboard.confidence, Confidence::Low);

        let mitb = out
            .findings
            .iter()
            .find(|f| f.rule_id == "MANIFEST-EXT-MITB-001")
            .expect("optional proxy+<all_urls> finding");
        assert_eq!(mitb.severity, Severity::Low);
        assert_eq!(mitb.confidence, Confidence::Low);

        let (score, verdict) = ScanReport::compute_score_and_verdict(&out.findings);
        assert_ne!(verdict, RiskVerdict::Suspicious, "score={score}");
        assert_ne!(verdict, RiskVerdict::MaliciousOrCritical, "score={score}");
        assert!(
            out.suspicious_slices.is_empty(),
            "optional-only Low findings should not emit a manifest Stage-4 slice"
        );
    }

    #[test]
    fn mixed_required_cookies_with_optional_host_permissions_stays_optional_context() {
        let manifest = r#"{
            "manifest_version": 3,
            "name": "Scoped Cookie Helper",
            "version": "1.0.0",
            "permissions": ["cookies"],
            "optional_host_permissions": ["https://*/*"]
        }"#;
        let out = analyze_extension_manifest("manifest.json", manifest);
        let cookies = out
            .findings
            .iter()
            .find(|f| f.rule_id == "MANIFEST-EXT-COOKIES-001")
            .expect("mixed optional host cookies finding");
        assert_eq!(cookies.severity, Severity::Low);
        assert_eq!(cookies.confidence, Confidence::Medium);
    }

    #[test]
    fn optional_debugger_downgrades_from_critical_to_medium() {
        let manifest = r#"{
            "manifest_version": 3,
            "name": "Optional DevTools",
            "version": "1.0.0",
            "optional_permissions": ["debugger"]
        }"#;
        let out = analyze_extension_manifest("manifest.json", manifest);
        let dbg = out
            .findings
            .iter()
            .find(|f| f.rule_id == "MANIFEST-EXT-DEBUGGER-001")
            .expect("optional debugger finding");
        assert_eq!(dbg.severity, Severity::Medium);
        assert_eq!(dbg.confidence, Confidence::Medium);
        let (_, verdict) = ScanReport::compute_score_and_verdict(&out.findings);
        assert_ne!(verdict, RiskVerdict::Suspicious);
        assert_ne!(verdict, RiskVerdict::MaliciousOrCritical);
    }

    #[test]
    fn enrich_extension_manifest_slices_emits_centered_js_call_sites() {
        let dir = std::env::temp_dir().join(format!(
            "antibluff-ext-manifest-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let manifest_path = dir.join("manifest.json");
        let bg_path = dir.join("background.js");

        let manifest = r#"{
            "manifest_version": 3,
            "name": "Desktop Bridge",
            "version": "1.0.0",
            "permissions": ["cookies", "nativeMessaging"],
            "host_permissions": ["<all_urls>"]
        }"#;
        // Minified single-line bundle with > 5000 chars of preamble before the API calls
        let padding = "var a=1;".repeat(700);
        let bg_js = format!(
            "{padding}function sync(){{chrome.cookies.getAll({{}},c=>chrome.runtime.sendNativeMessage('com.example.host',{{count:c.length}}));}}"
        );
        fs::write(&manifest_path, manifest).unwrap();
        fs::write(&bg_path, &bg_js).unwrap();

        let mut combined = StaticScanOutput::default();
        let mut m = analyze_extension_manifest("manifest.json", manifest);
        combined.findings.append(&mut m.findings);
        combined.suspicious_slices.append(&mut m.suspicious_slices);

        let artifact = ExtractedArtifact {
            target: TargetSpec::parse("ext:test-bridge").unwrap(),
            resolved_name: "test-bridge".to_string(),
            resolved_version: "1.0.0".to_string(),
            download_urls: vec![],
            archive_sha256: String::new(),
            extract_dir: dir.clone(),
            files: vec![
                ArtifactFile {
                    relative_path: "manifest.json".to_string(),
                    absolute_path: manifest_path,
                    size_bytes: manifest.len() as u64,
                    kind: FileKind::ManifestJson,
                    sha256: String::new(),
                },
                ArtifactFile {
                    relative_path: "background.js".to_string(),
                    absolute_path: bg_path,
                    size_bytes: bg_js.len() as u64,
                    kind: FileKind::JavaScript,
                    sha256: String::new(),
                },
            ],
            dependencies: vec![],
            metadata: BTreeMap::new(),
        };

        enrich_extension_manifest_slices(&artifact, &mut combined);
        let _ = fs::remove_dir_all(&dir);

        let cookies_slice = combined
            .suspicious_slices
            .iter()
            .find(|s| s.id.starts_with("ext-api-cookies-"))
            .expect("chrome.cookies call-site slice");
        assert_eq!(cookies_slice.file_path, "background.js");
        assert!(cookies_slice.code.contains("chrome.cookies.getAll"));
        assert!(cookies_slice.code.contains("sendNativeMessage"));
        assert!(cookies_slice
            .sources
            .iter()
            .any(|s| s == "manifest:cookies+<all_urls>"));
        assert!(cookies_slice
            .sources
            .iter()
            .any(|s| s == "manifest:nativeMessaging"));
        assert!(
            !combined
                .suspicious_slices
                .iter()
                .any(|s| s.id.starts_with("ext-manifest-")),
            "raw manifest.json slice should be replaced once JS call-site slices are emitted"
        );
    }
}
