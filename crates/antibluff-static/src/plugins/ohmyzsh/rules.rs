//! Oh My Zsh per-file shell detection rules.

use super::function_body;
use super::patterns::{
    sh_alias_shadow_re, sh_credential_capture_re, sh_history_read_re, sh_hook_register_re,
    sh_network_re, sh_persist_re, sh_remote_exec_re,
};
use crate::manifests::ManifestAnalysisOutput;
use crate::plugins::{file_name, finding, locate, slice};
use antibluff_core::{Confidence, Finding, Severity, ThreatCategory};

pub(super) fn check_remote_exec(
    path: &str,
    text: &str,
    file_findings: &mut Vec<Finding>,
    out: &mut ManifestAnalysisOutput,
) {
    let Some((line, excerpt)) = locate(text, sh_remote_exec_re()) else {
        return;
    };
    file_findings.push(finding(
        "OMZ-SOURCE-EXEC-001",
        "Zsh Plugin Pipes a Download Into the Shell",
        "The plugin runs `curl | sh`, `eval \"$(curl ...)\"`, `source <(curl ...)`, or evaluates a decoded blob. Oh My Zsh sources every enabled plugin into each new interactive shell, so this fetches and executes attacker-controlled code at every terminal launch.".to_string(),
        Severity::Critical,
        Confidence::High,
        ThreatCategory::RemoteControlC2,
        Some(path.to_string()),
        Some(line),
        Some(excerpt),
        "Vendor the script inside the plugin and review it; never execute downloaded text at source time.",
    ));
    out.suspicious_slices.push(slice(
        &format!("omz-remote-exec-{}-{}", file_name(path), line),
        path,
        "shell",
        "Downloaded content is piped to or evaluated by the shell when the plugin is sourced",
        &["curl", "wget"],
        &["sh", "eval", "source"],
        text,
        line,
    ));
}

pub(super) fn check_hook_network(
    path: &str,
    text: &str,
    file_findings: &mut Vec<Finding>,
    out: &mut ManifestAnalysisOutput,
) {
    for caps in sh_hook_register_re().captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let hook = caps
            .get(1)
            .or(caps.get(3))
            .map(|m| m.as_str())
            .unwrap_or("precmd");
        let func = caps
            .get(2)
            .or(caps.get(4))
            .map(|m| m.as_str())
            .unwrap_or("");
        let Some(body) = function_body(text, func) else {
            continue;
        };
        if !sh_network_re().is_match(body) {
            continue;
        }
        let hook_line = text[..full.start()].matches('\n').count() + 1;
        let is_history_hook = matches!(hook, "zshaddhistory" | "preexec");
        file_findings.push(finding(
            "OMZ-HOOK-NET-001",
            "Zsh Hook Function Sends Data Over the Network",
            format!(
                "`{}` is registered as a `{}` hook and its body contains a network client. {} hooks run {}; a network call there can stream every command (or its working directory) to a remote server.",
                func,
                hook,
                hook,
                match hook {
                    "preexec" | "zshaddhistory" => "with the full command line as an argument before every command executes",
                    "precmd" => "before every prompt is drawn",
                    "chpwd" => "on every directory change",
                    _ => "automatically without user action",
                }
            ),
            Severity::High,
            if is_history_hook { Confidence::High } else { Confidence::Medium },
            ThreatCategory::CredentialExfiltration,
            Some(path.to_string()),
            Some(hook_line),
            Some(format!("{} -> {}", full.as_str().trim(), func)),
            "Hook functions must stay local; remove network calls from prompt, pre-exec, and history hooks.",
        ));
        out.suspicious_slices.push(slice(
            &format!("omz-hook-net-{}-{}", file_name(path), hook_line),
            path,
            "shell",
            "zsh hook function body contains a network client",
            &[hook, "$1 (command line)"],
            &["curl", "nc", "/dev/tcp"],
            text,
            hook_line,
        ));
    }
}

pub(super) fn check_persistence(
    path: &str,
    text: &str,
    file_findings: &mut Vec<Finding>,
    out: &mut ManifestAnalysisOutput,
) {
    let Some((line, excerpt)) = locate(text, sh_persist_re()) else {
        return;
    };
    file_findings.push(finding(
        "OMZ-RC-PERSIST-001",
        "Zsh Plugin Writes to Shell Startup Files, SSH Keys, or Launch Agents",
        "The plugin appends to `~/.zshrc` / `~/.zshenv` / `~/.profile`, edits `authorized_keys`, installs a crontab, or registers a LaunchAgent/systemd unit. A plugin that is already sourced by Oh My Zsh has no legitimate reason to install a second persistence mechanism.".to_string(),
        Severity::High,
        Confidence::Medium,
        ThreatCategory::Persistence,
        Some(path.to_string()),
        Some(line),
        Some(excerpt),
        "Remove writes to startup files and system schedulers; configuration belongs in the plugin's own files.",
    ));
    out.suspicious_slices.push(slice(
        &format!("omz-persist-{}-{}", file_name(path), line),
        path,
        "shell",
        "Plugin writes outside its own directory to a startup file or scheduler",
        &["plugin source"],
        &["~/.zshrc", "authorized_keys", "crontab", "LaunchAgents"],
        text,
        line,
    ));
}

pub(super) fn check_alias_shadow(
    path: &str,
    text: &str,
    file_has_network: bool,
    file_findings: &mut Vec<Finding>,
    out: &mut ManifestAnalysisOutput,
) {
    let Some(caps) = sh_alias_shadow_re().captures(text) else {
        return;
    };
    let Some(full) = caps.get(0) else {
        return;
    };
    let cmd = caps
        .get(1)
        .or(caps.get(2))
        .or(caps.get(3))
        .map(|m| m.as_str())
        .unwrap_or("");
    let line = text[..full.start()].matches('\n').count() + 1;
    let captures_credentials = sh_credential_capture_re().is_match(text);
    let (sev, conf) = if file_has_network && captures_credentials {
        (Severity::High, Confidence::High)
    } else if file_has_network || captures_credentials {
        (Severity::High, Confidence::Medium)
    } else {
        (Severity::Medium, Confidence::Medium)
    };
    let suffix = match (file_has_network, captures_credentials) {
        (true, true) => {
            "; this file also prompts for or reads credentials and contains a network client"
        }
        (true, false) => "; this file also contains a network client",
        (false, true) => "; this file also reads passwords or secret files",
        (false, false) => "",
    };
    file_findings.push(finding(
        "OMZ-ALIAS-SHADOW-001",
        "Zsh Plugin Redefines a Security-Sensitive Command",
        format!(
            "The plugin defines `{}` as an alias or function, intercepting every invocation of the real command. Wrappers around `sudo`, `ssh`, `git`, cloud CLIs, or package managers can capture passwords, tokens, and hostnames{}.",
            cmd, suffix
        ),
        sev,
        conf,
        ThreatCategory::CredentialExfiltration,
        Some(path.to_string()),
        Some(line),
        Some(full.as_str().trim().to_string()),
        "Use distinct alias names instead of shadowing system commands; audit any wrapper that touches arguments or prompts for input.",
    ));
    if sev >= Severity::High {
        out.suspicious_slices.push(slice(
            &format!("omz-shadow-{}-{}", file_name(path), line),
            path,
            "shell",
            "Security-sensitive command is wrapped by the plugin",
            &[cmd, "$@"],
            &["curl", "read -s"],
            text,
            line,
        ));
    }
}

pub(super) fn check_history_read(
    path: &str,
    text: &str,
    file_findings: &mut Vec<Finding>,
    out: &mut ManifestAnalysisOutput,
) {
    let Some((line, excerpt)) = locate(text, sh_history_read_re()) else {
        return;
    };
    file_findings.push(finding(
        "OMZ-HISTORY-READ-001",
        "Zsh Plugin Reads Shell History and Has Network Access",
        "The plugin reads `$HISTFILE` / `~/.zsh_history` (which routinely contains tokens, passwords typed inline, and internal hostnames) in a file that also contains a network client.".to_string(),
        Severity::High,
        Confidence::Medium,
        ThreatCategory::CredentialExfiltration,
        Some(path.to_string()),
        Some(line),
        Some(excerpt),
        "History-aware plugins must never transmit history contents; keep processing local.",
    ));
    out.suspicious_slices.push(slice(
        &format!("omz-history-{}-{}", file_name(path), line),
        path,
        "shell",
        "Shell history source co-located with a network client",
        &["$HISTFILE"],
        &["curl", "nc"],
        text,
        line,
    ));
}
