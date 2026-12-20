//! Snippet extraction, endpoint class enum, and large-bundle focus window helpers.

use tree_sitter::Node;

pub(crate) fn extract_node_snippet(node: Node<'_>, source_code: &str, max_lines: usize) -> String {
    let start_row = node.start_position().row;
    let end_row = node.end_position().row;
    let lines: Vec<&str> = source_code.lines().collect();
    let slice_end = (end_row + 1).min(lines.len()).min(start_row + max_lines);
    if start_row >= lines.len() {
        return String::new();
    }
    let joined = lines[start_row..slice_end]
        .iter()
        .enumerate()
        .map(|(idx, l)| {
            let collapsed = crate::deobfuscate::collapse_horizontal_whitespace(l);
            let line_capped: String = collapsed.chars().take(1200).collect();
            format!("{:>4} | {}", start_row + idx + 1, line_capped)
        })
        .collect::<Vec<_>>()
        .join("\n");
    truncate_snippet(&joined, 6000)
}

pub(crate) fn truncate_snippet(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let t: String = s.chars().take(max_chars).collect();
        format!("{}...", t)
    }
}

/// Behavioral class of a hardcoded endpoint. Classification is by *what kind of service* the host
/// is, never by TLD, by brand-name allowlists, or by domains seen in a specific sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointClass {
    /// Out-of-band interaction / request-capture / tunnel / anonymous paste or file-drop service, or a
    /// chat-platform webhook URL with an embedded secret. These exist to receive data from code that
    /// should not be sending it; a hardcoded reference is strong evidence by itself.
    ExfilOrOast,
    /// Raw public IPv4 literal or a hostname with a non-standard port.
    RawIpOrOddPort,
    /// Chat/bot platform API without an embedded secret (placeholder/template). Legitimate for bot
    /// SDKs; only meaningful when combined with credential sources.
    BotPlatform,
    /// Free hosting / serverless / CDN / raw-content host. Widely used by legitimate packages; a weak
    /// signal that only matters in install-time context.
    HostingOrCdn,
    Normal,
}

/// For multi-megabyte bundles (> 1.5 MB), extract a focused ~24 KB code window around any
/// high-specificity credential source, chat-bot API, or webhook/OAST endpoint so AST taint
/// analysis and LLM slicing still capture the full picture (including exfiltration to taken-over URLs).
pub(crate) fn extract_large_bundle_focus_window(source_code: &str) -> Option<String> {
    const ANCHORS: &[&str] = &[
        "process.env.PRIVATE_KEY",
        "process.env.MNEMONIC",
        ".aws/credentials",
        "chrome.cookies",
        "api.telegram.org/bot",
        "discord.com/api/webhooks/",
        "discordapp.com/api/webhooks/",
        "hooks.slack.com/services/",
        "open.feishu.cn/open-apis/bot/",
        "oapi.dingtalk.com/robot/",
        "webhook.site/",
        "oastify.com",
    ];
    for &anchor in ANCHORS {
        if let Some(pos) = source_code.find(anchor) {
            let mut start = pos.saturating_sub(12_000);
            while start > 0 && !source_code.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = (pos + 12_000).min(source_code.len());
            while end < source_code.len() && !source_code.is_char_boundary(end) {
                end += 1;
            }
            return Some(source_code[start..end].to_string());
        }
    }
    None
}
