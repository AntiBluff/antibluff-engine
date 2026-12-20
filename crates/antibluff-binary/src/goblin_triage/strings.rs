use regex::Regex;
use std::sync::OnceLock;

pub(super) fn extract_suspicious_binary_strings(bytes: &[u8]) -> Vec<String> {
    let mut high_risk = Vec::new();
    let mut general = Vec::new();
    let mut record = |s: &str| {
        if !is_interesting_binary_string(s) {
            return;
        }
        let owned = s.to_string();
        if is_high_risk_binary_string_for(s, false) {
            if high_risk.len() < 25 && !high_risk.contains(&owned) {
                high_risk.push(owned);
            }
        } else if general.len() < 25 && !general.contains(&owned) && !high_risk.contains(&owned) {
            general.push(owned);
        }
    };

    // 1. Single-byte ASCII runs (>= 7 printable characters)
    let mut current = Vec::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            current.push(b);
        } else {
            flush_string_run(&mut current, &mut record);
        }
    }
    flush_string_run(&mut current, &mut record);

    // 2. UTF-16LE ASCII-range wide strings (Windows PE `wchar_t` literals and .NET `#US` user strings)
    for offset in [0usize, 1usize] {
        current.clear();
        let mut i = offset;
        while i + 1 < bytes.len() {
            let lo = bytes[i];
            let hi = bytes[i + 1];
            if (0x20..=0x7e).contains(&lo) && hi == 0x00 {
                current.push(lo);
            } else {
                flush_string_run(&mut current, &mut record);
            }
            i += 2;
        }
        flush_string_run(&mut current, &mut record);
    }

    for s in general {
        if high_risk.len() >= 25 {
            break;
        }
        if !high_risk.contains(&s) {
            high_risk.push(s);
        }
    }
    high_risk
}

fn flush_string_run(current: &mut Vec<u8>, record: &mut impl FnMut(&str)) {
    if current.len() >= 7 {
        if let Ok(s) = std::str::from_utf8(current) {
            record(s);
        }
    }
    current.clear();
}

/// High-risk string judgment, aware of whether the string was read from a standard shared
/// library (`.so`/`.pyd`/`.dylib`/`.dll`/`.node`) rather than a standalone executable.
///
/// Cloud-vendor SDK constants are capability context in a shared library, not evidence: every
/// cloud SDK binary (boto3, awscrt, smithy-rs, Cython modules wrapping them) embeds the
/// instance-metadata endpoints (`http://169.254.169.254`, `http://169.254.170.2`) and reads
/// `~/.aws/credentials` — those constants describe how the SDK talks to its own cloud, not
/// how a thief reaches someone's credentials. The boto marker suppression below covers only
/// the Python SDK; this generalizes it to every vendor SDK build. A standalone executable
/// reading the same paths is still graded as before, and C2-class strings (OAST hosts,
/// webhooks, external raw IPs, keychain/ssh paths) remain high-risk in both contexts.
pub(super) fn is_high_risk_binary_string_for(s: &str, shared_lib: bool) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    if lower.starts_with('[') && lower.contains("shifted]") {
        return true;
    }
    const HIGH_RISK: &[&str] = &[
        "/dev/tcp/",
        ".ssh/id_",
        "library/launchagents",
        "library/keychains",
        "ld_preload",
        "dyld_insert_libraries",
        "base64 -d",
        "powershell -executionpolicy bypass",
        "curl -",
        "wget -",
        ".oast",
        "webhook.site",
        "discord.com/api/webhooks",
        "api.telegram.org/bot",
        "ngrok",
        "trycloudflare.com",
    ];
    if HIGH_RISK.iter().any(|p| lower.contains(p)) {
        return true;
    }
    if lower.contains(".aws/credentials") {
        // The Python SDK carries `aws_shared_credentials_file`; other vendor SDKs
        // (smithy-rs, Cython-wrapped clients) do not, but they all legitimately read the
        // AWS config file. In a shared library the path alone is never evidence.
        if shared_lib {
            return false;
        }
        if !lower.contains("aws_shared_credentials_file") {
            return true;
        }
    }
    static RAW_IP_URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(ip_re) = RAW_IP_URL_RE
        .get_or_init(|| Regex::new(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})").ok())
        .as_ref()
    else {
        return false;
    };
    for caps in ip_re.captures_iter(&lower) {
        let octets = (
            caps[1].parse::<u8>(),
            caps[2].parse::<u8>(),
            caps[3].parse::<u8>(),
            caps[4].parse::<u8>(),
        );
        let (Ok(a), Ok(b), Ok(c), Ok(d)) = octets else {
            continue;
        };
        let ip = std::net::Ipv4Addr::new(a, b, c, d);
        // Loopback (`127.0.0.1`), unspecified (`0.0.0.0`), and RFC1918 private addresses are
        // local IPC endpoints, never external C2 servers. Link-local (`169.254.*`, cloud IMDS)
        // is context-only in shared libraries (`shared_lib == true`) and graded in executables.
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_private()
            || (shared_lib && ip.is_link_local())
        {
            continue;
        }
        return true;
    }
    false
}

fn is_interesting_binary_string(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.contains("apple.com")
        || trimmed.contains("digicert.com")
        || trimmed.contains("verisign.com")
        || trimmed.contains("homebrew")
    {
        return false;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        static URL_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(url_re) = URL_RE
            .get_or_init(|| Regex::new(r"^https?://[^\s/$.?#].[^\s]*$").ok())
            .as_ref()
        {
            if url_re.is_match(trimmed) {
                return true;
            }
        }
    }
    const PATTERNS: &[&str] = &[
        "/bin/sh",
        "/bin/bash",
        "/bin/zsh",
        "/dev/tcp/",
        "cmd.exe",
        "powershell",
        ".ssh/id_",
        ".aws/credentials",
        "Library/LaunchAgents",
        "Library/Keychains",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "base64 -d",
        "curl -",
        "wget -",
    ];
    PATTERNS.iter().any(|p| trimmed.contains(p))
}

#[cfg(test)]
mod tests {
    use super::is_high_risk_binary_string_for;

    #[test]
    fn cloud_sdk_constants_are_context_only_in_shared_libraries() {
        // Every vendor cloud SDK embeds these; a shared-library string table quoting them
        // describes how the SDK talks to its own cloud.
        for s in [
            "~/.aws/config~/.aws/credentialsC:\\Users\\runneradmin\\.cargo\\registry",
            "http://169.254.169.254http://[fd00:ec2::254]",
            "https://oauth2.googleapis.com/tokeninfohttp://169.254.170.2",
        ] {
            assert!(
                !is_high_risk_binary_string_for(s, true),
                "shared-lib string graded high-risk: {s}"
            );
        }
        // A standalone executable reading the same paths is still graded as before.
        assert!(is_high_risk_binary_string_for(
            "~/.aws/config~/.aws/credentials",
            false
        ));
        assert!(is_high_risk_binary_string_for(
            "http://169.254.169.254/latest/meta-data",
            false
        ));
        // The boto marker suppression keeps its old meaning for executables.
        assert!(!is_high_risk_binary_string_for(
            ".aws/credentialsaws_shared_credentials_file",
            false
        ));
    }

    #[test]
    fn c2_class_strings_stay_high_risk_in_shared_libraries() {
        for s in [
            "https://webhook.site/0f8fad5b-d9cb-469f-a165-70867728950e",
            "https://abcxyz.oast.pro/collect",
            "http://45.33.32.156/stage2.sh",
            "/Users/x/Library/Keychains/login.keychain",
            ".ssh/id_rsa",
        ] {
            assert!(
                is_high_risk_binary_string_for(s, true),
                "C2-class string not graded high-risk in a shared lib: {s}"
            );
        }
    }
}
