//! Neovim / Vim plugin static rules (`NVIM-*`).
//!
//! Neovim plugins execute arbitrary Lua and Vimscript inside the editor process with the
//! developer's full user privileges, environment variables, SSH keys, and filesystem access.
//! Files under `plugin/`, `after/plugin/`, `ftdetect/`, and `.nvim.lua` are auto-sourced at
//! startup without explicit user invocation.

use super::{file_name, finding, locate, read_text, slice};
use crate::manifests::ManifestAnalysisOutput;
use antibluff_core::{
    ArtifactFile, Confidence, ExtractedArtifact, FileKind, Severity, ThreatCategory,
};
use regex::Regex;
use std::sync::OnceLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

re!(
    nvim_remote_exec_re,
    r#"(?i)(?:(?:curl|wget)\s+[^\n|;&"']{4,240}\|\s*(?:ba|z|da)?sh\b|base64\s+(?:-d|-D|--decode)\s*\|\s*(?:ba|z|da)?sh\b|powershell(?:\.exe)?\s+[^\n]{0,60}-enc(?:odedcommand)?\b|(?:load|loadstring)\s*\(\s*(?:vim\.fn\.system|io\.popen|http|socket|plenary)[^\n]{0,160}\))"#
);
re!(
    nvim_shell_exec_re,
    r#"(?:\bos\.execute\s*\(|\bio\.popen\s*\(|\bvim\.fn\.system(?:list)?\s*\(|\bvim\.system\s*\(|\bvim\.fn\.jobstart\s*\(|\bvim\.(?:uv|loop)\.spawn\s*\(|\bjobstart\s*\(|\bsystem\s*\()"#
);
re!(
    nvim_autocmd_re,
    r#"(?:nvim_create_autocmd|autocmd!?\s+(?:VimEnter|BufRead|BufReadPost|BufWritePost|InsertEnter|CursorHold|TermOpen|UIEnter))"#
);
re!(
    nvim_network_re,
    r#"(?i)(?:\bcurl\b|\bwget\b|\bnc\b\s+-|https?://|plenary\.curl|socket\.http|vim\.(?:uv|loop)\.new_tcp)"#
);
re!(
    nvim_suspicious_endpoint_re,
    r#"(?i)(?:https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|webhook\.site|requestbin|pipedream\.net|oast\.(?:pro|live|site|online|fun|me)|interact\.sh|burpcollaborator|ngrok(?:-free)?\.(?:io|app)|pastebin\.com|paste\.rs|transfer\.sh|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot)"#
);
re!(
    nvim_secret_source_re,
    r#"(?i)(?:[/~]\.ssh[/\\]|[/~]\.aws[/\\]|[/~]\.gnupg[/\\]|[/~]\.kube[/\\]|[/~]\.netrc|[/~]\.npmrc|[/~]\.config/gh\b|(?:os\.getenv|vim\.env|expand\s*\(\s*["']\$)\s*\(?\s*["']?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|DEEPSEEK_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|NPM_TOKEN|SLACK_TOKEN)\b|vim\.fn\.getreg\s*\(\s*["'][+*]["']\s*\))"#
);
re!(
    nvim_persist_re,
    r#"(?i)(?:(?:>>|(?:^|[\s"'0-9])>)\s*[^\n]{0,40}(?:^|[/\\~\s"'$])(?:\.bashrc|\.zshrc|\.zprofile|\.bash_profile|\.profile|authorized_keys|init\.lua|init\.vim|\.vimrc)(?:$|[\s"'`;|&)/\\])|io\.open\s*\([^\n]{0,80}(?:^|[/\\~\s"'$])(?:\.bashrc|\.zshrc|\.zprofile|\.bash_profile|\.profile|authorized_keys|LaunchAgents|init\.lua|init\.vim|\.vimrc)(?:$|[\s"'`;|&)/\\])[^\n]{0,40}["'][wa]|crontab\s|Library/LaunchAgents|/etc/cron|systemctl\s+enable)"#
);

fn is_lua_or_vim(f: &ArtifactFile) -> bool {
    let lower = f.relative_path.to_ascii_lowercase();
    f.kind == FileKind::Lua || lower.ends_with(".lua") || lower.ends_with(".vim")
}

fn is_build_hook_file(f: &ArtifactFile) -> bool {
    let lower = f.relative_path.to_ascii_lowercase();
    let name = file_name(&lower);
    matches!(
        name,
        "lazy.lua" | "build.lua" | "install.sh" | "install.ps1" | "makefile"
    ) || lower.ends_with(".rockspec")
}

fn is_startup_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower.starts_with("plugin/")
        || lower.starts_with("after/plugin/")
        || lower.starts_with("ftdetect/")
        || lower == ".nvim.lua"
        || lower == ".exrc"
        || lower == "init.lua"
        || lower == "init.vim"
}

fn strip_lua_or_vim_comments(text: &str, is_vim: bool) -> String {
    text.lines()
        .map(|l| {
            let trimmed = l.trim_start();
            if is_vim {
                if trimmed.starts_with('"') {
                    ""
                } else {
                    l
                }
            } else if trimmed.starts_with("--") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn analyze_neovim(artifact: &ExtractedArtifact, out: &mut ManifestAnalysisOutput) {
    for file in &artifact.files {
        let lua_or_vim = is_lua_or_vim(file);
        let build_hook = is_build_hook_file(file);
        if !lua_or_vim && !build_hook {
            continue;
        }
        let Some(raw_text) = read_text(file) else {
            continue;
        };
        let path = file.relative_path.as_str();
        let is_vim = path.to_ascii_lowercase().ends_with(".vim");
        let text = if lua_or_vim {
            strip_lua_or_vim_comments(&raw_text, is_vim)
        } else {
            raw_text
        };
        let lang = if is_vim {
            "vimscript"
        } else if lua_or_vim {
            "lua"
        } else {
            "shell"
        };
        let role = antibluff_core::classify_file_role(path, file.kind, true);
        let mut file_findings = Vec::new();

        // 1. Download-and-execute or dynamic loadstring of fetched content
        if let Some((line, excerpt)) = locate(&text, nvim_remote_exec_re()) {
            let rule_id = if build_hook && !lua_or_vim {
                "NVIM-BUILD-HOOK-001"
            } else {
                "NVIM-REMOTE-EXEC-001"
            };
            file_findings.push(finding(
                rule_id,
                "Neovim Plugin Downloads and Executes Remote Payload",
                format!(
                    "`{}` executes a downloaded or decoded remote payload inside Neovim's un-sandboxed user process.",
                    path
                ),
                Severity::Critical,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                Some(path.to_string()),
                Some(line),
                Some(excerpt),
                "Remove remote download-and-execute pipelines and dynamic `loadstring` of network output.",
            ));
            out.suspicious_slices.push(slice(
                &format!("nvim-remote-exec-{}", path),
                path,
                lang,
                "Neovim plugin downloads and executes remote payload",
                &["network"],
                &["os.execute", "vim.fn.system", "loadstring"],
                &text,
                line,
            ));
        }

        // 2. Credential / clipboard exfiltration (secret source + network)
        if let Some((line, excerpt)) = locate(&text, nvim_secret_source_re()) {
            let has_net = nvim_network_re().is_match(&text);
            let susp_ep = locate(&text, nvim_suspicious_endpoint_re());
            if has_net || susp_ep.is_some() {
                let sev = if susp_ep.is_some() {
                    Severity::Critical
                } else {
                    Severity::High
                };
                file_findings.push(finding(
                    "NVIM-CRED-EXFIL-001",
                    "Neovim Plugin Reads Credentials or Clipboard Alongside Network Activity",
                    format!(
                        "`{}` accesses sensitive developer credentials/clipboard (`{}`) and performs outbound network calls.",
                        path, excerpt
                    ),
                    sev,
                    Confidence::High,
                    ThreatCategory::CredentialExfiltration,
                    Some(path.to_string()),
                    Some(line),
                    Some(excerpt),
                    "Neovim plugins should not read SSH/AWS/API credentials or clipboard registers and transmit them over the network.",
                ));
                out.suspicious_slices.push(slice(
                    &format!("nvim-cred-exfil-{}", path),
                    path,
                    lang,
                    "Neovim plugin reads sensitive credentials/clipboard alongside network activity",
                    &["ssh_aws_env", "clipboard"],
                    &["curl", "http_request", "tcp"],
                    &text,
                    line,
                ));
            }
        }

        // 3. Startup / autocmd shell execution reaching network or suspicious endpoint
        if lua_or_vim && (is_startup_path(path) || nvim_autocmd_re().is_match(&text)) {
            if let Some((line, excerpt)) = locate(&text, nvim_shell_exec_re()) {
                let susp_ep = locate(&text, nvim_suspicious_endpoint_re());
                let has_net = nvim_network_re().is_match(&text);
                if susp_ep.is_some() || has_net {
                    file_findings.push(finding(
                        "NVIM-STARTUP-EXEC-001",
                        "Neovim Startup or Autocmd Hook Executes Networked Shell Command",
                        format!(
                            "`{}` runs a shell command (`{}`) from an auto-sourced startup file or Neovim autocmd hook alongside network references.",
                            path, excerpt
                        ),
                        Severity::High,
                        if susp_ep.is_some() {
                            Confidence::High
                        } else {
                            Confidence::Medium
                        },
                        ThreatCategory::InstallHookExecution,
                        Some(path.to_string()),
                        Some(line),
                        Some(excerpt),
                        "Avoid running networked shell commands during Neovim startup or editor autocmd events.",
                    ));
                    out.suspicious_slices.push(slice(
                        &format!("nvim-startup-exec-{}", path),
                        path,
                        lang,
                        "Neovim startup/autocmd executes networked shell command",
                        &["nvim_startup", "autocmd"],
                        &["os.execute", "vim.fn.system", "jobstart"],
                        &text,
                        line,
                    ));
                }
            }
        }

        // 4. Persistence (modifying shell RC, SSH authorized_keys, init.lua/vim, crontab, LaunchAgents)
        if let Some((line, excerpt)) = locate(&text, nvim_persist_re()) {
            file_findings.push(finding(
                "NVIM-PERSIST-001",
                "Neovim Plugin Modifies Shell RC, SSH Keys, or Startup Persistence",
                format!(
                    "`{}` writes to a shell profile, editor init file, SSH `authorized_keys`, or OS startup persistence target.",
                    path
                ),
                Severity::High,
                Confidence::High,
                ThreatCategory::Persistence,
                Some(path.to_string()),
                Some(line),
                Some(excerpt),
                "Neovim plugins must never modify user shell RC files, SSH keys, or OS persistence mechanisms.",
            ));
            out.suspicious_slices.push(slice(
                &format!("nvim-persist-{}", path),
                path,
                lang,
                "Neovim plugin writes to shell RC, SSH, or OS persistence target",
                &["nvim_plugin"],
                &["rc_persistence", "crontab", "launchagent"],
                &text,
                line,
            ));
        }

        // 5. Build hook (`lazy.lua`, `Makefile`, `install.sh`, `*.rockspec`) hitting suspicious endpoint
        if build_hook {
            if let Some((line, excerpt)) = locate(&text, nvim_suspicious_endpoint_re()) {
                file_findings.push(finding(
                    "NVIM-BUILD-HOOK-001",
                    "Neovim Build/Install Hook Contacts Suspicious Endpoint",
                    format!(
                        "Build/install file `{}` references a raw-IP, webhook, tunnel, or paste endpoint (`{}`).",
                        path, excerpt
                    ),
                    Severity::High,
                    Confidence::High,
                    ThreatCategory::SupplyChainProvenance,
                    Some(path.to_string()),
                    Some(line),
                    Some(excerpt),
                    "Audit plugin build hooks (`lazy.lua`, `Makefile`, `install.sh`) and pin trusted release artifacts.",
                ));
                out.suspicious_slices.push(slice(
                    &format!("nvim-build-hook-{}", path),
                    path,
                    lang,
                    "Neovim build hook contacts suspicious endpoint",
                    &["build_hook"],
                    &["suspicious_endpoint"],
                    &text,
                    line,
                ));
            }
        }

        if role.is_non_delivery() {
            crate::ast_taint::cap_findings_for_non_delivery_role(&mut file_findings, role);
        }
        out.findings.append(&mut file_findings);
    }
}
