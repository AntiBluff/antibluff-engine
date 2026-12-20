//! Browser-extension `manifest.json` permission rules.

use super::*;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use serde_json::Value;

/// Analyze Browser Extension `manifest.json` (MV2 and MV3) for dangerous permission combinations,
/// CSP relaxation (`unsafe-eval`), and broad content script injection.
pub fn analyze_extension_manifest(relative_path: &str, text: &str) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return out;
    };

    // Only run extension rules if `manifest_version` is present
    let Some(manifest_version) = doc.get("manifest_version").and_then(|v| v.as_u64()) else {
        return out;
    };

    let mut permissions: Vec<String> = Vec::new();
    for field in &["permissions", "optional_permissions", "host_permissions"] {
        if let Some(arr) = doc.get(*field).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    permissions.push(s.to_string());
                }
            }
        }
    }

    let has_all_urls = permissions.iter().any(|p| {
        p == "<all_urls>"
            || p == "*://*/*"
            || p == "http://*/*"
            || p == "https://*/*"
            || p == "*://*"
    });

    let has_cookies = permissions.iter().any(|p| p == "cookies");
    let has_debugger = permissions.iter().any(|p| p == "debugger");
    let has_native_messaging = permissions.iter().any(|p| p == "nativeMessaging");
    let has_web_request_blocking = permissions
        .iter()
        .any(|p| p == "webRequestBlocking" || p == "declarativeNetRequestWithHostAccess");
    let has_proxy = permissions.iter().any(|p| p == "proxy");
    let has_clipboard_read = permissions.iter().any(|p| p == "clipboardRead");

    if has_cookies && has_all_urls {
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-COOKIES-001".to_string(),
            title: "Full Browser Cookie Access Across All Websites".to_string(),
            description: format!(
                "Manifest (MV{}) requests both `cookies` and universal host permissions (`<all_urls>` / `*://*/*`), allowing the extension to exfiltrate session tokens for every site the user visits.",
                manifest_version
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "cookies"),
            end_line: find_line_number(text, "cookies"),
            evidence_snippet: Some(format!("permissions: {:?}", permissions)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-250".to_string(), "CWE-522".to_string()],
            remediation: Some(
                "Verify why the extension requires cross-domain cookie access and audit all `chrome.cookies` calls."
                    .to_string(),
            ),
        });
    }

    if has_debugger {
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-DEBUGGER-001".to_string(),
            title: "Chrome DevTools Protocol (`debugger`) Permission Requested".to_string(),
            description:
                "Extension requests the `debugger` permission, granting full Chrome DevTools Protocol control to read network bodies, bypass SOP/CSP, and inject keystrokes across tabs."
                    .to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::PrivilegeEscalation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "debugger"),
            end_line: find_line_number(text, "debugger"),
            evidence_snippet: Some("\"debugger\" in permissions".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-250".to_string()],
            remediation: Some(
                "Reject extensions requesting `debugger` unless explicitly used as a developer debugging tool."
                    .to_string(),
            ),
        });
    }

    if has_native_messaging {
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-NATIVE-001".to_string(),
            title: "Host OS Native Messaging Bridge (`nativeMessaging`)".to_string(),
            description:
                "Extension requests `nativeMessaging`, allowing browser scripts to communicate with and execute native host binaries outside the browser sandbox."
                    .to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: ThreatCategory::PrivilegeEscalation,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "nativeMessaging"),
            end_line: find_line_number(text, "nativeMessaging"),
            evidence_snippet: Some("\"nativeMessaging\" in permissions".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-250".to_string()],
            remediation: Some(
                "Audit all `chrome.runtime.connectNative` / `sendNativeMessage` calls for command injection."
                    .to_string(),
            ),
        });
    }

    if (has_web_request_blocking || has_proxy) && has_all_urls {
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-MITB-001".to_string(),
            title: "Man-in-the-Browser Network Interception / Proxy Capability".to_string(),
            description:
                "Extension combines network interception (`webRequestBlocking`, `declarativeNetRequestWithHostAccess`, or `proxy`) with universal host access (`<all_urls>`), allowing traffic modification or header stripping."
                    .to_string(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            category: ThreatCategory::DangerousPermission,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "permissions"),
            end_line: find_line_number(text, "permissions"),
            evidence_snippet: Some(format!("permissions: {:?}", permissions)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-300".to_string()],
            remediation: Some(
                "Review declarativeNetRequest / webRequest rules to ensure security headers (CSP/HSTS) are not stripped."
                    .to_string(),
            ),
        });
    }

    if has_clipboard_read {
        out.findings.push(Finding {
            rule_id: "MANIFEST-EXT-CLIPBOARD-001".to_string(),
            title: "Background Clipboard Read Permission (`clipboardRead`)".to_string(),
            description:
                "Extension can read clipboard contents without user interaction, commonly abused to steal copied passwords or swap cryptocurrency wallet addresses."
                    .to_string(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: find_line_number(text, "clipboardRead"),
            end_line: find_line_number(text, "clipboardRead"),
            evidence_snippet: Some("\"clipboardRead\" in permissions".to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-200".to_string()],
            remediation: None,
        });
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
        }
    }

    out
}
