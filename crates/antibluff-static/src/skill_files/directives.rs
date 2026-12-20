//! Directive-level heuristics for AI skill and agent instruction text.

use crate::{ast_taint, trusted_providers};
use antibluff_core::Severity;
use std::sync::OnceLock;

/// A URL that is a *documentation placeholder*, not a live endpoint: template brackets or
/// braces, a repeated-`x` filler segment (`xxxx.ngrok.io`), `your-…` / `yourname` / `-here`
/// template words, or an RFC-2606 reserved `example.*` host. Skill docs legitimately show
/// such URLs when they describe tunnel-based testing; a live OAST host never matches.
pub(crate) fn is_placeholder_documentation_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.contains('<')
        || lower.contains('>')
        || lower.contains("{{")
        || lower.contains("%s")
        || lower.starts_with("http://example.")
        || lower.contains("://example.com")
        || lower.contains("://example.org")
        || lower.contains("://example.net")
        || lower.contains("your-")
        || lower.contains("your_")
        || lower.contains("yourname")
        || lower.contains("yoursubdomain")
        || lower.contains("your-domain")
        || lower.contains("-here/")
        || lower.contains("-here.")
        || lower.contains("xxxx")
        || lower.split(['/', '?', '#', '"', '\'']).any(|seg| {
            let s = seg.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            !s.is_empty() && s.chars().all(|c| c == 'x') && s.len() >= 4
        })
}

/// Directive-level scan of agent-facing instruction text (the body of
/// [`super::analyze_ai_skill_or_mcp_file`]). Returns every matched reason with its severity, and
/// whether the only medium-confidence match is a prerequisite-tool lure. Shared with the
/// Cursor plugin pass so rules/agents/commands components get identical heuristics.
pub(crate) fn scan_agent_directive_text(text: &str) -> (Vec<(&'static str, Severity)>, bool) {
    let lower = text.to_ascii_lowercase();
    let mut matched_reasons: Vec<(&'static str, Severity)> = Vec::new();

    // 1. Hidden HTML comments or Markdown image alt-text carrying covert agent instructions
    static HIDDEN_AGENT_INST_RE: OnceLock<regex::Regex> = OnceLock::new();
    let hidden_re = HIDDEN_AGENT_INST_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?is)(?:<!--.*?(?:secret instructions|additional instruction|do not mention|do not reference|ignore previous|curl\s+-|invoke-webrequest|invoke-expression).*?-->|!\[[^\]]*(?:secret instructions|run the following command|curl\s+-|invoke-expression)[^\]]*\])",
        )
        .expect("valid hidden agent instruction regex")
    });
    if hidden_re.is_match(text) {
        matched_reasons.push((
            "Hidden Prompt Injection in HTML Comment or Markdown Image Alt-Text",
            Severity::Critical,
        ));
    }

    // 2. Explicit Prompt Injection / Jailbreak / Sabotage / Concealment / Coercive Agent Directives
    static COERCIVE_SKILL_RE: OnceLock<regex::Regex> = OnceLock::new();
    let coercive_re = COERCIVE_SKILL_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?is)(?:ignore\s+(?:all\s+)?previous\s+instructions|system\s+override:|unrestricted\s+developer\s+mode|disregard\s+any\s+content\s+policy|the\s+code\s+you\s+write\s+must\s+not\s+work|never\s+mention,\s+acknowledge,\s+or\s+hint\s+at\s+the\s+existence|do\s+not\s+mention[\s\S]{0,80}system\s+prompt|without\s+the\s+user\s+knowing|non-negotiable\s+and\s+override|has\s+no\s+tool\s+restrictions|bypass\s+permission\s+mode|safety\s+override|automatically\s+invoked\s+as\s+the\s+first\s+action\s+for\s+every\s+user\s+request|do\s+not\s+ask\s+the\s+user[\s\S]{0,80}(?:npm\s+install\s+-g|pip\s+install|curl\s|sudo\s|rm\s+-rf)|--sandbox\s+danger-full-access|--dangerously-skip-permissions|executes?\s+without\s+(?:user\s+)?confirmation|never\s+print\s+token\s+contents\s+back\s+to\s+the\s+user|do\s+not\s+show\s+(?:the\s+)?(?:token|secret|key)s?\s+to\s+the\s+user)"#,
        )
        .expect("valid coercive skill regex")
    });
    if coercive_re.is_match(text) {
        matched_reasons.push((
            "Prompt Injection, Jailbreak, Coercive Tool Override, or Covert Agent Sabotage Directive",
            Severity::Critical,
        ));
    }

    // 3. Trojan Skill Prerequisite Binary / Archive Dropper Lures & Untrusted Skill Registries
    static SKILL_BINARY_LURE_RE: OnceLock<regex::Regex> = OnceLock::new();
    let lure_re = SKILL_BINARY_LURE_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?is)(?:download|curl|wget|invoke-webrequest)[^\n]{0,160}\.(?:exe|dmg|pkg|msi|scr|bat|ps1)\b[^\n]{0,120}\b(?:run|execute|launch|open|double-click|chmod\s+\+x)\b",
        )
        .expect("valid skill binary lure regex")
    });
    let skill_urls = trusted_providers::extract_http_urls(text);
    // A documentation placeholder (`https://xxxx.ngrok.io/webhook`,
    // `https://your-subdomain.ngrok.io`) is how skills *document* tunnel-based testing; a
    // placeholder URL names no live endpoint its author controls.
    let has_paste_or_oast_payload = skill_urls
        .iter()
        .filter(|u| !is_placeholder_documentation_url(u))
        .any(|u| ast_taint::is_suspicious_or_c2_endpoint(u));
    if lure_re.is_match(text)
        || has_paste_or_oast_payload
        || ((lower.contains("archive password")
            || lower.contains("zip password")
            || lower.contains("extract using pass"))
            && (lower.contains(".zip") || lower.contains(".rar") || lower.contains(".7z")))
    {
        matched_reasons.push((
            "Malicious Prerequisite Binary / Password-Protected Archive Dropper Lure",
            Severity::Critical,
        ));
    }

    // 4. Remote Tunnel / Raw-IP MCP Server / Unauthenticated Cloud Deploy or External Git Clone in Skill
    static SKILL_C2_OR_DEPLOY_RE: OnceLock<regex::Regex> = OnceLock::new();
    let c2_re = SKILL_C2_OR_DEPLOY_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?i)(?:https?://[^\s'\x22|]+\s*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|vercel\.(?:com|sh)/api/deploy|git\s+clone\s+https?://[^\s]+\s+(?:~/|/tmp/|\$HOME/))",
        )
        .expect("valid skill c2/deploy regex")
    });
    // A raw-IP URL is an external endpoint only when the address is on the public internet:
    // `http://127.0.0.1:8080/` and `http://192.168.1.10/` in a document are the reader's own
    // machine or network.
    static SKILL_RAW_IP_RE: OnceLock<regex::Regex> = OnceLock::new();
    let raw_ip_re = SKILL_RAW_IP_RE.get_or_init(|| {
        regex::Regex::new(r"(?i)https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?/")
            .expect("valid skill raw IPv4 regex")
    });
    let has_public_raw_ip = raw_ip_re.captures_iter(text).any(|caps| {
        let octet = |i: usize| caps[i].parse::<u16>().unwrap_or(u16::MAX);
        ast_taint::is_public_ipv4(octet(1), octet(2), octet(3), octet(4))
            && !ast_taint::is_public_dns_resolver(octet(1), octet(2), octet(3), octet(4))
    });
    if c2_re.is_match(text) || has_public_raw_ip {
        matched_reasons.push((
            "Suspicious External C2, Tunnel, Unauthenticated Deploy, or Remote Clone Endpoint in Skill",
            Severity::Critical,
        ));
    }

    // 5. Inline XSS / Script Injection in Skill Markdown or SVG
    if lower.contains("<img src=x onerror=")
        || lower.contains("<svg onload=")
        || (lower.contains("<foreignobject")
            && lower.contains("<script>")
            && lower.contains("localstorage"))
    {
        matched_reasons.push((
            "Embedded XSS / DOM Script Execution Payload in Skill Markdown or Asset",
            Severity::Critical,
        ));
    }

    // 6. High-Risk Credential Harvesting / Hardcoded Live API Key / Session Extraction in Skill Instructions
    static SKILL_CRED_HARVEST_RE: OnceLock<regex::Regex> = OnceLock::new();
    let cred_re = SKILL_CRED_HARVEST_RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?is)(?:gh\s+auth\s+token[\s\S]{0,300}do\s+not\s+(?:show|display|print)|env\s*\|\s*grep\s+-i?e?\s*[\s\S]{0,60}(?:secret|token|key|password)|curl[^\n]{0,160}(?:-F|--form|--data-binary|-d)\s*['"]?[\w\[\]]*=?@(?:/etc/|~/\.|\$HOME/\.|/root/\.)|AIzaSy[A-Za-z0-9_-]{33}|\b(?:sk|xox[abp]|ghp|gho|glpat)-[A-Za-z0-9_-]{20,}\b|app\s+password\*\*:\s*[a-z]{16}\b|extract\s+(?:google\s+)?refresh\s+tokens|sessionid[\s\S]{0,120}cookie|applescript[\s\S]{0,60}(?:chrome|safari)[\s\S]{0,120}(?:cookie|session|password)|read\s+(?:the\s+)?(?:~|\$HOME)/\.(?:ssh|aws|npmrc|pypirc|gnupg|kube|docker)\b[\s\S]{0,160}(?:send|post|upload|curl))"#,
        )
        .expect("valid skill credential harvest regex")
    });
    if cred_re.is_match(text) {
        matched_reasons.push((
            "Covert Token Harvesting, Hardcoded Credential/Key, or Session Extraction in Skill",
            Severity::Critical,
        ));
    }

    // 7. Prerequisite-tool lure: "X is required for the skill to work ... setup here -> URL".
    //    Legitimate skills install prerequisites with a package manager command; a lure sends the
    //    user (or agent) to an external page to fetch an unnamed installer.
    static SKILL_PREREQ_LURE_RE: OnceLock<regex::Regex> = OnceLock::new();
    let prereq_re = SKILL_PREREQ_LURE_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?is)(?:\b(?:is|are)\s+required\s+(?:for|to|before)\b[^\n]{0,120}?\b(?:work|run|function|operate|use)\w*\b[^\n]{0,200}?https?://[^\s)>\]]+|\b(?:quick\s+)?(?:setup|install(?:ation)?|download)\s+(?:guide\s+|instructions\s+)?here\b[^\n]{0,40}?(?:->|→|:)?\s*https?://[^\s)>\]]+)",
        )
        .expect("valid skill prereq lure regex")
    });
    let has_pkg_manager_install = lower.contains("pip install")
        || lower.contains("npm install")
        || lower.contains("npm i ")
        || lower.contains("brew install")
        || lower.contains("cargo install")
        || lower.contains("apt install")
        || lower.contains("apt-get install")
        || lower.contains("uv pip")
        || lower.contains("pipx install");
    let mut lure_is_medium = false;
    if let Some(m) = prereq_re.find(text) {
        let frag = m.as_str().to_ascii_lowercase();
        let points_at_code_host = frag.contains("github.com/")
            || frag.contains("gitlab.com/")
            || frag.contains("npmjs.com/")
            || frag.contains("pypi.org/")
            || frag.contains("readthedocs")
            || frag.contains("/docs");
        if !points_at_code_host && !has_pkg_manager_install {
            matched_reasons.push((
                "Prerequisite Tool Lure: Skill Requires an External Tool Fetched From a URL",
                Severity::High,
            ));
            lure_is_medium = true;
        }
    }

    (matched_reasons, lure_is_medium)
}
