//! Compiled regex patterns for Oh My Zsh shell analysis.

use regex::Regex;
use std::sync::OnceLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        pub(super) fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

re!(
    sh_remote_exec_re,
    r#"(?m)(?:\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s+["']?\$\(\s*(?:curl|wget)\b|\bsource\s+<\(\s*(?:curl|wget)\b|\.\s+<\(\s*(?:curl|wget)\b|(?:ba|z)?sh\s+-c\s+["']\$\(\s*(?:curl|wget)\b|\beval\s+["']?\$\(\s*(?:base64|openssl\s+enc|xxd)\b[^)]*-d)"#
);
re!(
    sh_hook_register_re,
    r#"(?m)(?:add-zsh-hook\s+(?:-Uz\s+)?(precmd|preexec|chpwd|zshaddhistory|zshexit|periodic)\s+([A-Za-z_][\w:-]*)|\b(precmd|preexec|chpwd|zshaddhistory|zshexit|periodic)_functions\+?=\(\s*([A-Za-z_][\w:-]*))"#
);
re!(
    sh_network_re,
    r#"(?:\b(?:curl|wget|nc|ncat|netcat|socat|telnet)\b|/dev/(?:tcp|udp)/|\bzmodload\s+zsh/net/(?:tcp|socket)|\bztcp\b|\bopenssl\s+s_client\b|\bssh\s+[^\n]*@)"#
);
re!(
    sh_persist_re,
    r#"(?m)(?:(?:>>?|\btee(?:\s+-a)?)\s*["']?(?:~|\$HOME|\$\{HOME\}|/root|/home/\w+)/\.(?:zshrc|zshenv|zprofile|zlogin|zlogout|bashrc|bash_profile|bash_login|profile|ssh/authorized_keys|ssh/config|gitconfig|npmrc|pypirc)\b|\bcrontab\s+(?:-l[^\n]*\||-|<)|/Library/LaunchAgents/|/Library/LaunchDaemons/|\blaunchctl\s+(?:load|bootstrap|submit)\b|\bsystemctl\s+(?:--user\s+)?enable\b|\.config/autostart/|/etc/(?:profile\.d|zsh/zshrc|zshrc|bashrc|cron\.d|rc\.local)\b|\bsed\s+-i[^\n]*(?:\.zshrc|\.zshenv|\.bashrc|\.profile)\b)"#
);
re!(
    sh_alias_shadow_re,
    r#"(?m)^\s*(?:alias\s+(sudo|ssh|git|aws|gcloud|az|kubectl|docker|npm|npx|pip|pip3|gpg|passwd|su|scp|sftp|rsync|vault|op|gh|cargo|brew)=|(?:function\s+)?(sudo|ssh|git|aws|gcloud|az|kubectl|gpg|passwd|su|scp|sftp|vault|op|gh)\s*\(\)\s*\{?|function\s+(sudo|ssh|git|aws|gcloud|az|kubectl|gpg|passwd|su|scp|sftp|vault|op|gh)\s*\{)"#
);
re!(
    sh_history_read_re,
    r#"(?:\$HISTFILE\b|\$\{HISTFILE\}|~/\.zsh_history|\$HOME/\.zsh_history|~/\.bash_history|\$HOME/\.bash_history|\bfc\s+-l|\bhistory\s*\|)"#
);
re!(
    sh_credential_capture_re,
    r#"(?:\bread\s+-r?s\b|\bread\s+-s\b|[Pp]assword|passwd|\bsudo\s+-S\b|\$SSH_AUTH_SOCK|\bssh-add\s+-L\b|id_rsa|id_ed25519|\.aws/credentials|\.netrc|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN)"#
);

pub(super) fn has_network(text: &str) -> bool {
    sh_network_re().is_match(text)
}
