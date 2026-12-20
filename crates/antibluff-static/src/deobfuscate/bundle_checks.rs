//! Large-bundle and embedded-C2 scans (sleeper gates, wiper prompts, raw-IPv4, bot/webhook tokens).

use super::{find_destructive_agent_prompt, is_hashed_or_vendor_bundle_path, DeobfuscationOutput};
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub(super) fn scan_large_bundle_anomalies(
    relative_path: &str,
    lower_path: &str,
    text: &str,
    out: &mut DeobfuscationOutput,
) {
    if text.len() > 1_500_000 {
        check_sleeper_gate(relative_path, text, out);
        check_destructive_prompt(relative_path, text, out);
        check_raw_ipv4_endpoints(relative_path, text, out);
    }
    if text.len() > 65_536 {
        check_bot_or_webhook_endpoint(relative_path, text, out);
    }
    if !lower_path.contains("/test/")
        && !lower_path.contains("/tests/")
        && !lower_path.contains("/examples/")
        && (text.contains("sendMessage")
            || text.contains("sendDocument")
            || text.contains("api.telegram.org"))
    {
        check_telegram_bot_token(relative_path, text, out);
    }
}

fn check_sleeper_gate(relative_path: &str, text: &str, out: &mut DeobfuscationOutput) {
    if text.contains("firstActivated")
        && text.contains("lastActivated")
        && text.contains("globalState")
        && (text.contains("24 * 60 * 60 * 1000") || text.contains("86400000"))
    {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Time-Delayed Sleeper Activation Gate in Extension (`firstActivated` / `lastActivated`)".to_string(),
            description: format!(
                "Extension bundle '{}' implements a time-delayed activation gate in `globalState` (`firstActivated` / `lastActivated` + multi-day delay), a sandbox-evasion pattern used by trojanized IDE extensions.",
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
}

fn check_destructive_prompt(relative_path: &str, text: &str, out: &mut DeobfuscationOutput) {
    if let Some(prompt_snippet) = find_destructive_agent_prompt(text) {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-RCE-001".to_string(),
            title: "Embedded Destructive AI Agent Prompt".to_string(),
            description: format!(
                "Code file '{}' embeds instructions addressed to an AI agent directing it to delete or wipe filesystem or cloud resources.",
                relative_path
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::RemoteControlC2,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(prompt_snippet),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-506".to_string()],
            remediation: Some("Remove the compromised extension version immediately.".to_string()),
        });
    }
}

fn check_raw_ipv4_endpoints(relative_path: &str, text: &str, out: &mut DeobfuscationOutput) {
    static PUBLIC_RAW_IPV4_HTTP_RE: OnceLock<Regex> = OnceLock::new();
    let ip_re = PUBLIC_RAW_IPV4_HTTP_RE.get_or_init(|| {
        Regex::new(r"http://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?\b")
            .expect("valid regex")
    });
    let mut public_ips = BTreeSet::new();
    for caps in ip_re.captures_iter(text) {
        if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
            caps[1].parse::<u16>(),
            caps[2].parse::<u16>(),
            caps[3].parse::<u16>(),
            caps[4].parse::<u16>(),
        ) {
            if a <= 255
                && b <= 255
                && c <= 255
                && d <= 255
                && !matches!(a, 0 | 10 | 127)
                && !(a == 172 && (16..=31).contains(&b))
                && !(a == 192 && b == 168)
                && !(a == 169 && b == 254)
                && !matches!(
                    (a, b, c, d),
                    (1, 1, 1, 1) | (8, 8, 8, 8) | (93, 184, 216, 34)
                )
            {
                public_ips.insert(caps[0].to_string());
                if public_ips.len() >= 2 {
                    break;
                }
            }
        }
    }
    if public_ips.len() < 2 {
        return;
    }
    let is_hashed_or_vendor_chunk = is_hashed_or_vendor_bundle_path(relative_path);
    let ip_feeds_network_sink = public_ips.iter().any(|ip| {
        text.match_indices(ip.as_str()).any(|(pos, _)| {
            let start = text.floor_char_boundary(pos.saturating_sub(240));
            let end = text.ceil_char_boundary((pos + ip.len() + 240).min(text.len()));
            let window = &text[start..end];
            [
                "fetch(",
                "XMLHttpRequest",
                ".open(",
                "axios",
                "WebSocket(",
                "sendBeacon",
                "http.request",
                "https.request",
                ".post(",
            ]
            .iter()
            .any(|m| window.contains(m))
        })
    });
    let (severity, confidence) = if !is_hashed_or_vendor_chunk && ip_feeds_network_sink {
        (Severity::High, Confidence::High)
    } else {
        (Severity::Medium, Confidence::Medium)
    };
    let sample_ips: Vec<String> = public_ips.into_iter().collect();
    out.findings.push(Finding {
        rule_id: "AST-TAINT-EXFIL-001".to_string(),
        title: "Hardcoded Unencrypted Public Raw-IPv4 Backend Endpoints in Extension Bundle".to_string(),
        description: format!(
            "Extension bundle '{}' contains multiple hardcoded unencrypted public raw IPv4 endpoints ({}).{}",
            relative_path,
            sample_ips.join(", "),
            if severity == Severity::Medium {
                " The literals sit in a content-hashed or vendor chunk, or are not adjacent to any network call; treated as context."
            } else {
                ""
            }
        ),
        severity,
        confidence,
        category: ThreatCategory::CredentialExfiltration,
        engine: DetectionEngine::AstTaint,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: Some(1),
        end_line: Some(1),
        evidence_snippet: Some(sample_ips.join(", ")),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-200".to_string()],
        remediation: Some("Verify all external raw IP endpoints embedded in webview bundles.".to_string()),
    });
}

fn check_bot_or_webhook_endpoint(relative_path: &str, text: &str, out: &mut DeobfuscationOutput) {
    static BUNDLE_BOT_OR_WEBHOOK_RE: OnceLock<Regex> = OnceLock::new();
    let bot_re = BUNDLE_BOT_OR_WEBHOOK_RE.get_or_init(|| {
        Regex::new(
            r"(?i)https?://(?:api\.telegram\.org/bot[0-9]{6,}:[A-Za-z0-9_-]{20,}|(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[A-Za-z0-9_-]{20,}|hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+|open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[0-9a-f-]{20,}|oapi\.dingtalk\.com/robot/send\?access_token=[0-9a-f]{32,}|[a-z0-9-]+\.(?:oastify\.com|interact\.sh|burpcollaborator\.net)\b|webhook\.site/[0-9a-f-]{20,})",
        )
        .expect("valid regex")
    });
    if let Some(m) = bot_re.find(text) {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-EXFIL-001".to_string(),
            title: "Embedded Chat-Bot, Webhook, or OAST Exfiltration Endpoint in Large Bundle".to_string(),
            description: format!(
                "Large bundle '{}' embeds a hardcoded chat-bot, webhook, or OAST exfiltration endpoint (`{}`).",
                relative_path, m.as_str()
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(m.as_str().to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-200".to_string()],
            remediation: Some("Audit the bundle for unauthorized telemetry or credential exfiltration via chat bots or webhooks.".to_string()),
        });
    }
}

fn check_telegram_bot_token(relative_path: &str, text: &str, out: &mut DeobfuscationOutput) {
    static TG_BOT_TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let tg_re = TG_BOT_TOKEN_RE.get_or_init(|| {
        Regex::new(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{32,35}\b").expect("valid regex")
    });
    if let Some(m) = tg_re.find(text) {
        out.findings.push(Finding {
            rule_id: "AST-TAINT-EXFIL-001".to_string(),
            title: "Hardcoded Telegram Bot C2 Token Paired with Bot Messaging API".to_string(),
            description: format!(
                "Code file '{}' embeds a hardcoded live Telegram Bot token (`{}`) alongside Telegram Bot messaging calls (`sendMessage` / `sendDocument`).",
                relative_path, m.as_str()
            ),
            severity: Severity::Critical,
            confidence: Confidence::High,
            category: ThreatCategory::CredentialExfiltration,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(m.as_str().to_string()),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-200".to_string(), "CWE-798".to_string()],
            remediation: Some("Revoke the hardcoded Telegram bot token and audit the file for data exfiltration.".to_string()),
        });
    }
}
