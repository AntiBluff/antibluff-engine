//! Acting capability marker detection for fallback slice filtering.

use std::sync::OnceLock;

const NETWORK_CALLS: &[&str] = &[
    "http.request",
    "https.request",
    "http.get",
    "https.get",
    "fetch(",
    "axios",
    "websocket",
    "xmlhttprequest",
    "urllib",
    "requests.",
    "import requests",
    "httpx",
    "aiohttp",
    "socket.",
    "import socket",
    "require('http",
    "require(\"http",
    "require('https",
    "require(\"https",
    "require('net')",
    "require(\"net\")",
    "require('dns')",
    "require(\"dns\")",
    "from 'http",
    "from \"http",
    "from 'https",
    "from \"https",
    "from 'net'",
    "from 'dns",
    "node:http",
    "node:https",
    "node:net",
    "node:dns",
    "import http",
    "import https",
    "net.connect",
    "nodemailer",
    "smtplib",
    "curl ",
    "wget ",
    "invoke-webrequest",
    "invoke-restmethod",
    "downloadstring",
    "/dev/tcp",
    "nc -",
    "ftp://",
    "window.location",
    "document.location",
    "location.href",
    "location.replace(",
    "location.assign(",
];

const EXEC_CALLS: &[&str] = &[
    "child_process",
    "exec(",
    "execsync",
    "execfile",
    "spawn(",
    "spawnsync",
    "eval(",
    "new function",
    "function.constructor",
    "vm.runin",
    "subprocess",
    "os.system",
    "os.exec",
    "popen",
    "powershell",
    "cmd.exe",
    "cmd /c",
    "/bin/sh",
    "/bin/bash",
    "bash -c",
    "sh -c",
    "shell=true",
    "iex ",
    "invoke-expression",
    "pty.spawn",
    "node -e",
    "python -c",
    "osascript",
    "__import__",
    "ctypes",
    "compile(",
];

const CRED_PATHS: &[&str] = &[
    ".ssh/",
    ".aws/credentials",
    "aws_secret_access_key",
    "aws_access_key_id",
    "id_rsa",
    "id_ed25519",
    ".npmrc",
    ".git-credentials",
    ".docker/config",
    "keychain",
    "wallet.dat",
    "metamask",
    "seed phrase",
    "mnemonic",
    "kubeconfig",
    "cookies",
    "leveldb",
    "login data",
    "privatekey",
    "private_key",
    "private key",
];

/// Whether lower-cased code text carries a marker that can actually *act* — a
/// call-shaped network or execution primitive, a module import of a networking/exec
/// runtime, or a well-formed credential-file path. Ranking needles are bare words,
/// and bare words match data content: a public-suffix data table contains `ngrok.io`
/// and `.aws` entries because describing those domains is its purpose, and a hostname
/// list is not network capability. A file with no acting marker cannot run, fetch, or
/// read anything, so it is not worth an auditor's reading — a real payload that trips
/// no static rule still needs at least one call or import to do its work.
pub fn has_acting_capability_marker(lower_text: &str) -> bool {
    // A scheme'd URL whose host is a **public raw IPv4** address is an acting marker in
    // itself: image/pixel beacons (`new Image().src='http://<ip>:8899/…?d='`) and
    // fetch-POST exfil channels to bare IPs carry no call-shaped primitive, but the
    // endpoint is live and reachable. Data tables (public-suffix lists, host
    // blocklists) describe domains and bare hostnames, never scheme'd raw-IP URLs.
    static RAW_IP_URL_RE: OnceLock<regex::Regex> = OnceLock::new();
    let raw_ip_re = RAW_IP_URL_RE.get_or_init(|| {
        regex::Regex::new(r"(?i)https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?/")
            .expect("valid raw IPv4 URL regex")
    });
    let has_public_raw_ip_url = raw_ip_re.captures_iter(lower_text).any(|caps| {
        let octet = |i: usize| caps[i].parse::<u16>().unwrap_or(u16::MAX);
        crate::ast_taint::is_public_ipv4(octet(1), octet(2), octet(3), octet(4))
    });
    let has_external_iframe_load = (lower_text.contains("https://")
        || lower_text.contains("http://"))
        && (lower_text.contains("createelement('iframe")
            || lower_text.contains("createelement(\"iframe")
            || lower_text.contains("<iframe"));
    lower_text.contains(".aws/")
        || has_public_raw_ip_url
        || has_external_iframe_load
        || NETWORK_CALLS.iter().any(|n| lower_text.contains(n))
        || EXEC_CALLS.iter().any(|n| lower_text.contains(n))
        || CRED_PATHS.iter().any(|n| lower_text.contains(n))
}
