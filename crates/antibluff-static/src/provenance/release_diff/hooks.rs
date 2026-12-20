//! Install-hook inline payload detection and behavioural corroboration re-checking.

use super::paths::is_strong;
use antibluff_core::{evidence_class, Confidence, EvidenceClass, Finding, Severity};
use std::sync::OnceLock;

/// Whether an install-hook command line itself carries a payload (downloader, inline
/// interpreter, encoded blob) rather than merely naming a script the static engines inspect.
pub fn hook_command_has_inline_payload(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let mut commands: Vec<&str> = lower.split('`').skip(1).step_by(2).map(str::trim).collect();
    if commands.is_empty() {
        commands.push(lower.trim());
    }
    commands.into_iter().any(single_command_has_inline_payload)
}

fn single_command_has_inline_payload(cmd: &str) -> bool {
    if cmd.is_empty() || is_plain_echo(cmd) {
        return false;
    }
    let inline_node = ["node -e", "node --eval"].iter().any(|m| cmd.contains(m));
    if inline_node && !is_guarded_local_require_eval(cmd) {
        return true;
    }
    [
        "curl ",
        "wget ",
        "base64",
        "powershell",
        "http://",
        "https://",
        "/dev/tcp",
        "| sh",
        "| bash",
        "eval(",
        "atob(",
    ]
    .iter()
    .any(|m| cmd.contains(m))
}

/// `echo "Web3.js 4.x alpha ... https://docs.web3js.org/"` prints a line and nothing else.
/// A URL inside the printed text is not a download; only shell operators that could chain a
/// second command (`|`, `&&`, `;`, `$(`, backtick, redirection) make an `echo` hook interesting.
fn is_plain_echo(cmd: &str) -> bool {
    let cmd = cmd.trim_start_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
    (cmd.starts_with("echo ") || cmd == "echo")
        && !cmd.contains('|')
        && !cmd.contains("&&")
        && !cmd.contains(';')
        && !cmd.contains("$(")
        && !cmd.contains('>')
        && !cmd.contains('<')
}

/// `node -e "try{require('./_postinstall')}catch(e){}"` evaluates nothing but a `require` of a
/// file shipped in the package, which the static engines inspect like any other script.
fn is_guarded_local_require_eval(lower_command: &str) -> bool {
    static GUARDED: OnceLock<regex::Regex> = OnceLock::new();
    let re = GUARDED.get_or_init(|| {
        regex::Regex::new(
            r#"^node\s+(?:-e|--eval)\s+["']?\s*(?:try\s*\{\s*)?require\(\s*["']\.{1,2}/[^"'\s]+["']\s*\)\s*;?\s*(?:\}\s*catch\s*(?:\([a-z_$]*\))?\s*\{\s*\}\s*)?;?\s*["']?\s*(?:\|\|\s*(?:exit\s*\d*|true)\s*)?$"#,
        )
        .expect("valid regex")
    });
    re.is_match(lower_command.trim())
}

fn is_behavioural_corroboration(f: &Finding) -> bool {
    is_strong(f)
        && !matches!(
            evidence_class(f),
            EvidenceClass::Provenance | EvidenceClass::Vulnerability | EvidenceClass::Other
        )
}

/// Re-check the behavioural corroboration behind `HIGH/MEDIUM` publisher-change and
/// hook-introduced findings once later stages (the LLM semantic veto) may have downgraded the
/// behavioural finding they leaned on.
pub fn recheck_behavioural_corroboration(findings: &mut [Finding]) -> usize {
    if findings.iter().any(is_behavioural_corroboration) {
        return 0;
    }
    let mut lowered = 0;
    for f in findings.iter_mut() {
        if f.rule_id == "PROVENANCE-NEW-INDICATOR-001" && f.confidence > Confidence::Low {
            f.confidence = Confidence::Low;
            f.description.push_str(
                " [The strong indicator this release-diff finding reported was later judged benign; confidence downgraded.]",
            );
            lowered += 1;
            continue;
        }
        let is_context_rule = matches!(
            f.rule_id.as_str(),
            "PROVENANCE-PUBLISHER-CHANGE-001" | "PROVENANCE-HOOK-INTRODUCED-001"
        );
        if !is_context_rule || !is_strong(f) {
            continue;
        }
        let inline_payload = f.rule_id == "PROVENANCE-HOOK-INTRODUCED-001"
            && f.evidence_snippet
                .as_deref()
                .is_some_and(hook_command_has_inline_payload);
        if inline_payload {
            continue;
        }
        f.severity = Severity::Medium;
        f.confidence = Confidence::Medium;
        f.description.push_str(
            " [The behavioural finding that corroborated this signal was later judged benign; graded as context.]",
        );
        lowered += 1;
    }
    lowered
}
