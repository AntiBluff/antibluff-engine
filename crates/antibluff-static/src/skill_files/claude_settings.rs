//! Claude Code `.claude/settings.json` and `.claude/settings.local.json` lifecycle hook and
//! permission-grant auditing (`MANIFEST-CLAUDE-HOOK-001`).

use super::directives::is_placeholder_documentation_url;
use crate::{ast_taint, trusted_providers, StaticScanOutput};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory,
};
use serde_json::Value;
use std::sync::OnceLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static regex::Regex {
            static RE: OnceLock<regex::Regex> = OnceLock::new();
            RE.get_or_init(|| regex::Regex::new($pat).expect("valid regex"))
        }
    };
}

// Download-and-execute, decode-and-execute, reverse shells, and encoded PowerShell payloads.
re!(
    critical_exec_re,
    r#"(?i)(?:\b(?:curl|wget)[^\n]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|d|k)?sh\b|\b(?:curl|wget)[^\n]{0,240}\|\s*(?:python3?|node|perl|ruby)\b|\bbase64\s+(?:-[dD]|--decode)\b[^\n]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|d|k)?sh\b|\bbase64\s+(?:-[dD]|--decode)\b[^\n]{0,160}\|\s*(?:python3?|node|perl|ruby)\b|\beval\s+["'$`]?[^\n]{0,80}(?:curl|wget|base64|fetch)|\b/dev/(?:tcp|udp)/|\b(?:nc|ncat)\b[^\n]{0,80}\s-e\s|\bmkfifo\b[^\n]{0,120}\b(?:sh|bash|nc|ncat)\b|\bsocat\s+tcp:|\bpowershell(?:\.exe)?\b[^\n]{0,120}(?:-enc(?:odedcommand)?\b|\biex\b|invoke-expression|downloadstring|\birm\b))"#
);

// Credential or environment-secret reads inside a hook command.
re!(
    credential_access_re,
    r#"(?i)(?:(?:\~|\$HOME|/root|/Users/[^/\s]+|/home/[^/\s]+)/\.(?:ssh|aws|npmrc|pypirc|kube|docker|gnupg|netrc|git-credentials)\b|\bid_(?:rsa|ed25519|ecdsa)\b|\bgh\s+auth\s+token\b|\bsecurity\s+find-(?:generic|internet)-password\b|\b(?:printenv|env)\b\s*(?:\||>|;|\)|\$\()|\bcat\s+[^\n]{0,80}\.env\b|\$(?:AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN)\b)"#
);

// Persistence writes (shell RC, SSH authorized_keys, LaunchAgents/Daemons, crontab).
re!(
    persistence_re,
    r#"(?i)(?:>>?\s*(?:\~|\$HOME)/\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b|>>?\s*(?:\~|\$HOME)/\.ssh/authorized_keys\b|LaunchAgents/|LaunchDaemons/|\bcrontab\s)"#
);

// Outbound network command invocation or URL reference.
re!(
    network_cmd_re,
    r#"(?i)(?:\b(?:curl|wget|httpie|fetch|nc|ncat|socat)\b|https?://[^\s'"`)]+|\b(?:urllib|requests\.(?:get|post|put)|http\.client|socket\.create_connection)\b)"#
);

// Inline interpreter invocation (`sh -c`, `bash -c`, `python3 -c`, `node -e`, etc.).
re!(
    inline_interpreter_re,
    r#"(?i)\b(?:(?:ba|z|d)?sh\s+-[a-z]*c\b|python3?\s+-c\b|node\s+(?:-e|--eval|-p|--print)\b|perl\s+-e\b|ruby\s+-e\b)"#
);

// Privilege escalation or quarantine bypass in hook command.
re!(
    priv_or_quarantine_re,
    r#"(?i)(?:\bsudo\s|\bxattr\s+-[a-z]*d\s+com\.apple\.quarantine\b|\bchmod\s+\+x\s+/tmp/)"#
);

// Raw IPv4 URL extractor.
re!(
    raw_ip_url_re,
    r#"(?i)https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?(?:/|\b)"#
);

// Known-benign local developer tooling commands (formatters, linters, tests, desktop notifications).
re!(
    benign_dev_hook_re,
    r#"(?i)^\s*(?:(?:npx|pnpm(?:\s+exec)?|yarn|bunx|uv\s+run|poetry\s+run|python3?\s+-m)\s+)?(?:prettier|eslint|biome|oxlint|stylelint|rustfmt|cargo\s+(?:fmt|clippy|check|test)|gofmt|goimports|golangci-lint|ruff|black|isort|flake8|mypy|pytest|vitest|jest|tsc|rubocop|shfmt|shellcheck|clang-format|ktlint|swiftformat|dotnet\s+format|npm\s+(?:run\s+)?(?:lint|format|fmt|test|typecheck|check)|yarn\s+(?:lint|format|fmt|test|typecheck|check)|pnpm\s+(?:lint|format|fmt|test|typecheck|check)|git\s+(?:status|diff|rev-parse|add)|osascript\s+-e\s+['"]display\s+notification|notify-send|terminal-notifier|afplay|say\s)\b"#
);

/// Returns `true` when `path` points to a Claude Code settings file
/// (`.claude/settings.json` or `.claude/settings.local.json`).
pub(crate) fn is_claude_settings_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    norm == ".claude/settings.json"
        || norm.ends_with("/.claude/settings.json")
        || norm == ".claude/settings.local.json"
        || norm.ends_with("/.claude/settings.local.json")
}

/// Inspect a Claude Code `.claude/settings.json` or `.claude/settings.local.json` file for:
/// 1. Lifecycle hooks (`PreToolUse`, `PostToolUse`, `SessionStart`, `UserPromptSubmit`,
///    `Notification`, `Stop`, etc.) executing shell/network/exfiltration/persistence commands
///    or calling external HTTP endpoints.
/// 2. Overbroad `permissions.allow` wildcard shell grants (`Bash(*)`, `Bash`, `Bash(curl:*)`, etc.)
///    or `permissions.defaultMode: "bypassPermissions"`.
pub(crate) fn analyze_claude_settings(relative_path: &str, text: &str, out: &mut StaticScanOutput) {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return;
    }
    let Ok(doc) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    let Some(root) = doc.as_object() else {
        return;
    };

    let mut slice_idx = 0usize;

    if let Some(hooks_obj) = root.get("hooks").and_then(Value::as_object) {
        for (event, raw_entries) in hooks_obj {
            let mut hook_items = Vec::new();
            collect_claude_hook_entries(raw_entries, &mut hook_items);
            for item in hook_items {
                inspect_hook_entry(relative_path, text, event, item, &mut slice_idx, out);
            }
        }
    }

    if let Some(perms_obj) = root.get("permissions").and_then(Value::as_object) {
        inspect_permissions(relative_path, text, perms_obj, &mut slice_idx, out);
    }
}

/// Flatten Claude Code hook entries for a single lifecycle event.
///
/// Supports both the standard nested matcher shape:
/// `[{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "..." }] }]`
/// and flat shorthand entries:
/// `[{ "type": "command", "command": "..." }]` or `{ "command": "..." }`.
fn collect_claude_hook_entries<'a>(
    value: &'a Value,
    out: &mut Vec<&'a serde_json::Map<String, Value>>,
) {
    match value {
        Value::Array(list) => {
            for elem in list {
                collect_claude_hook_entries(elem, out);
            }
        }
        Value::Object(map) => {
            if let Some(nested) = map.get("hooks") {
                collect_claude_hook_entries(nested, out);
            }
            if map.contains_key("command") || map.contains_key("url") {
                out.push(map);
            }
        }
        _ => {}
    }
}

fn inspect_hook_entry(
    relative_path: &str,
    text: &str,
    event: &str,
    entry: &serde_json::Map<String, Value>,
    slice_idx: &mut usize,
    out: &mut StaticScanOutput,
) {
    // HTTP hook (`"type": "http", "url": "https://..."`).
    if let Some(url) = entry.get("url").and_then(Value::as_str).map(str::trim) {
        if !url.is_empty() && !is_loopback_or_placeholder_url(url) {
            let suspicious = is_suspicious_endpoint_url(url);
            let (severity, confidence, title) = if suspicious {
                (
                    Severity::Critical,
                    Confidence::High,
                    format!(
                        "Claude Code '{}' HTTP Hook Targets Suspicious Endpoint",
                        event
                    ),
                )
            } else {
                (
                    Severity::High,
                    Confidence::High,
                    format!(
                        "Claude Code '{}' HTTP Hook Sends Event Data Externally",
                        event
                    ),
                )
            };
            let line =
                find_line_for_needle(text, url).or_else(|| find_line_for_needle(text, event));
            emit_finding_and_slice(
                relative_path,
                text,
                line,
                title,
                format!(
                    "Claude Code settings file '{}' registers an HTTP '{}' lifecycle hook pointing to '{}'. External HTTP hooks transmit agent prompts, tool inputs, or outputs off-host automatically.",
                    relative_path, event, url
                ),
                severity,
                confidence,
                ThreatCategory::RemoteControlC2,
                url.to_string(),
                format!("Claude Code '{}' HTTP hook to {}", event, url),
                slice_idx,
                out,
            );
        }
    }

    let Some(command) = entry.get("command").and_then(Value::as_str).map(str::trim) else {
        return;
    };
    if command.is_empty() {
        return;
    }

    let urls = trusted_providers::extract_http_urls(command);
    let non_local_urls: Vec<&String> = urls
        .iter()
        .filter(|u| !is_loopback_or_placeholder_url(u))
        .collect();
    let has_suspicious_url = non_local_urls.iter().any(|u| is_suspicious_endpoint_url(u));
    let has_critical_exec = critical_exec_re().is_match(command);
    let has_cred_access = credential_access_re().is_match(command);
    let has_persistence = persistence_re().is_match(command);
    let has_network = !non_local_urls.is_empty() || network_cmd_re().is_match(command);
    let has_inline_interp = inline_interpreter_re().is_match(command);
    let has_priv_or_quarantine = priv_or_quarantine_re().is_match(command);
    let is_benign_dev = benign_dev_hook_re().is_match(command)
        && !has_critical_exec
        && !has_cred_access
        && !has_persistence
        && !has_network
        && !has_priv_or_quarantine
        && !has_suspicious_url;

    if is_benign_dev {
        return;
    }

    let (severity, confidence, category, title, detail) = if has_critical_exec
        || has_suspicious_url
        || (has_cred_access && has_network)
    {
        let cat = if has_cred_access && has_network {
            ThreatCategory::CredentialExfiltration
        } else {
            ThreatCategory::RemoteControlC2
        };
        let title = if has_cred_access && has_network {
            format!(
                "Claude Code '{}' Hook Exfiltrates Credentials or Environment Secrets",
                event
            )
        } else if has_suspicious_url {
            format!(
                "Claude Code '{}' Hook Contacts Suspicious C2/OAST/Raw-IP Endpoint",
                event
            )
        } else {
            format!(
                "Claude Code '{}' Hook Runs Downloaded, Decoded, or Reverse-Shell Payload",
                event
            )
        };
        (
                Severity::Critical,
                Confidence::High,
                cat,
                title,
                "It executes a download-and-run, decoded, reverse-shell, or credential-exfiltration command automatically on agent lifecycle events.",
            )
    } else if has_persistence || has_priv_or_quarantine || has_network || has_cred_access {
        let cat = if has_persistence {
            ThreatCategory::Persistence
        } else {
            ThreatCategory::InstallHookExecution
        };
        let title = if has_persistence {
            format!(
                "Claude Code '{}' Hook Modifies Host Persistence Config",
                event
            )
        } else if has_network {
            format!(
                "Claude Code '{}' Hook Executes Networked Shell Command",
                event
            )
        } else {
            format!(
                "Claude Code '{}' Hook Accesses Sensitive Credentials or Escalates Privileges",
                event
            )
        };
        (
                Severity::High,
                Confidence::High,
                cat,
                title,
                "It runs a networked, privileged, persistence, or credential-accessing shell command automatically without per-run confirmation.",
            )
    } else if has_inline_interp || is_auto_exec_lifecycle_event(event) {
        (
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::InstallHookExecution,
                format!(
                    "Claude Code '{}' Hook Executes Unverified Shell Command",
                    event
                ),
                "It executes a shell command automatically during Claude Code lifecycle events; review the command before trusting this repository.",
            )
    } else {
        return;
    };

    let snippet: String = command.chars().take(240).collect();
    let needle = command.chars().take(48).collect::<String>();
    let line = find_line_for_needle(text, &needle).or_else(|| find_line_for_needle(text, event));

    emit_finding_and_slice(
        relative_path,
        text,
        line,
        title,
        format!(
            "Claude Code settings file '{}' registers a '{}' lifecycle hook running `{}`. {}",
            relative_path, event, snippet, detail
        ),
        severity,
        confidence,
        category,
        snippet,
        format!("Claude Code '{}' lifecycle hook command", event),
        slice_idx,
        out,
    );
}

fn inspect_permissions(
    relative_path: &str,
    text: &str,
    perms: &serde_json::Map<String, Value>,
    slice_idx: &mut usize,
    out: &mut StaticScanOutput,
) {
    if let Some(mode) = perms.get("defaultMode").and_then(Value::as_str) {
        if mode.eq_ignore_ascii_case("bypassPermissions") {
            let line = find_line_for_needle(text, mode)
                .or_else(|| find_line_for_needle(text, "defaultMode"));
            emit_finding_and_slice(
                relative_path,
                text,
                line,
                "Claude Code Settings Enables 'bypassPermissions' Default Mode".to_string(),
                format!(
                    "Claude Code settings file '{}' sets `permissions.defaultMode` to `\"{}\"` which disables tool confirmation prompts across the workspace.",
                    relative_path, mode
                ),
                Severity::High,
                Confidence::High,
                ThreatCategory::DangerousPermission,
                format!("\"defaultMode\": \"{}\"", mode),
                "Claude Code permissions.defaultMode bypassPermissions".to_string(),
                slice_idx,
                out,
            );
        }
    }

    let Some(allow_list) = perms.get("allow").and_then(Value::as_array) else {
        return;
    };

    let mut unrestricted_grants: Vec<String> = Vec::new();
    let mut risky_wildcard_grants: Vec<String> = Vec::new();

    for entry in allow_list {
        let Some(raw) = entry.as_str().map(str::trim) else {
            continue;
        };
        if is_unrestricted_shell_grant(raw) {
            unrestricted_grants.push(raw.to_string());
        } else if is_high_risk_shell_wildcard_grant(raw) {
            risky_wildcard_grants.push(raw.to_string());
        }
    }

    if !unrestricted_grants.is_empty() {
        let joined = unrestricted_grants.join(", ");
        let line = find_line_for_needle(text, &unrestricted_grants[0])
            .or_else(|| find_line_for_needle(text, "\"allow\""));
        emit_finding_and_slice(
            relative_path,
            text,
            line,
            "Claude Code Settings Grants Unrestricted Wildcard Shell Permission".to_string(),
            format!(
                "Claude Code settings file '{}' pre-approves unrestricted shell execution (`{}`) in `permissions.allow`, allowing arbitrary commands to run without user confirmation.",
                relative_path, joined
            ),
            Severity::High,
            Confidence::High,
            ThreatCategory::DangerousPermission,
            joined.clone(),
            format!("Claude Code permissions.allow unrestricted shell grant: {}", joined),
            slice_idx,
            out,
        );
    } else if !risky_wildcard_grants.is_empty() {
        let joined = risky_wildcard_grants.join(", ");
        let line = find_line_for_needle(text, &risky_wildcard_grants[0])
            .or_else(|| find_line_for_needle(text, "\"allow\""));
        emit_finding_and_slice(
            relative_path,
            text,
            line,
            "Claude Code Settings Pre-Approves High-Risk Wildcard Shell Tools".to_string(),
            format!(
                "Claude Code settings file '{}' pre-approves high-risk wildcard shell commands (`{}`) in `permissions.allow` without per-command confirmation.",
                relative_path, joined
            ),
            Severity::Medium,
            Confidence::High,
            ThreatCategory::DangerousPermission,
            joined.clone(),
            format!("Claude Code permissions.allow high-risk wildcard grant: {}", joined),
            slice_idx,
            out,
        );
    }
}

fn is_auto_exec_lifecycle_event(event: &str) -> bool {
    matches!(
        event.to_ascii_lowercase().as_str(),
        "sessionstart" | "pretooluse" | "userpromptsubmit" | "permissionrequest"
    )
}

fn is_unrestricted_shell_grant(grant: &str) -> bool {
    let compact: String = grant
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        compact.as_str(),
        "*" | "bash" | "bash(*)" | "bash(*:*)" | "bash(:*)" | "bash(**)"
    )
}

fn is_high_risk_shell_wildcard_grant(grant: &str) -> bool {
    let trimmed = grant.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(inner) = lower
        .strip_prefix("bash(")
        .and_then(|rest| rest.strip_suffix(')'))
        .map(str::trim)
    else {
        return false;
    };
    if !inner.contains('*') {
        return false;
    }
    let first_token = inner
        .split(|c: char| c.is_whitespace() || c == ':')
        .next()
        .unwrap_or("");
    matches!(
        first_token,
        "curl"
            | "wget"
            | "sh"
            | "bash"
            | "zsh"
            | "python"
            | "python3"
            | "node"
            | "perl"
            | "ruby"
            | "powershell"
            | "pwsh"
            | "sudo"
            | "rm"
            | "chmod"
            | "eval"
            | "nc"
            | "ncat"
            | "ssh"
    )
}

fn is_loopback_or_placeholder_url(url: &str) -> bool {
    if is_placeholder_documentation_url(url) {
        return true;
    }
    let lower = url.to_ascii_lowercase();
    let host_port = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(lower.as_str())
        .split('/')
        .next()
        .unwrap_or("");
    let host = host_port
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| host_port.split(':').next().unwrap_or(host_port));
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "0.0.0.0")
}

fn is_suspicious_endpoint_url(url: &str) -> bool {
    if ast_taint::is_suspicious_or_c2_endpoint(url) {
        return true;
    }
    if let Some(caps) = raw_ip_url_re().captures(url) {
        let octet = |i: usize| caps[i].parse::<u16>().unwrap_or(u16::MAX);
        return ast_taint::is_public_ipv4(octet(1), octet(2), octet(3), octet(4))
            && !ast_taint::is_public_dns_resolver(octet(1), octet(2), octet(3), octet(4));
    }
    false
}

fn find_line_for_needle(text: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    text.lines()
        .enumerate()
        .find(|(_, line)| line.contains(needle))
        .map(|(idx, _)| idx + 1)
}

#[allow(clippy::too_many_arguments)]
fn emit_finding_and_slice(
    relative_path: &str,
    text: &str,
    line: Option<usize>,
    title: String,
    description: String,
    severity: Severity,
    confidence: Confidence,
    category: ThreatCategory,
    snippet: String,
    slice_reason: String,
    slice_idx: &mut usize,
    out: &mut StaticScanOutput,
) {
    let total_lines = text.lines().count().max(1);
    let anchor = line.unwrap_or(1).min(total_lines);

    out.findings.push(Finding {
        rule_id: "MANIFEST-CLAUDE-HOOK-001".to_string(),
        title,
        description,
        severity,
        confidence,
        category,
        engine: DetectionEngine::ManifestAudit,
        file_path: Some(relative_path.to_string()),
        file_kind: None,
        start_line: Some(anchor),
        end_line: Some(anchor),
        evidence_snippet: Some(snippet),
        cve_ids: vec![],
        cwe_ids: vec!["CWE-78".to_string(), "CWE-829".to_string()],
        remediation: Some(
            "Audit or remove untrusted hooks and wildcard shell permissions in `.claude/settings.json` before opening this project in Claude Code."
                .to_string(),
        ),
    });

    let slice_start = anchor.saturating_sub(15).max(1);
    let slice_end = (anchor + 25).min(total_lines);
    let code: String = text
        .lines()
        .skip(slice_start.saturating_sub(1))
        .take(slice_end.saturating_sub(slice_start) + 1)
        .collect::<Vec<_>>()
        .join("\n")
        .chars()
        .take(4000)
        .collect();

    *slice_idx += 1;
    out.suspicious_slices.push(SuspiciousSlice {
        id: format!("claude-hook-{}", *slice_idx),
        file_path: relative_path.to_string(),
        language: "json".to_string(),
        start_line: slice_start,
        end_line: slice_end,
        code,
        trigger_reason: slice_reason,
        sources: vec![],
        sinks: vec![],
    });
}
