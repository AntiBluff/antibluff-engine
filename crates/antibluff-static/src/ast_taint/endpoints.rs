//! Endpoint classification (OAST/raw-IP/hosting) and secret-bearing source text.

mod lists;
mod secrets;

use super::EndpointClass;
use regex::Regex;
use std::sync::OnceLock;

pub(super) use lists::{
    BOT_PLATFORM_PATHS, COMMON_DEV_PORTS, HOSTING_OR_CDN_HOSTS, OAST_OR_EXFIL_HOSTS,
};
pub(crate) use secrets::is_sensitive_payload_source_text;
pub(super) use secrets::{
    env_secret_vendor_namespaces, is_high_specificity_cred_source, secret_env_var_reads,
    secret_name_bound_to_endpoint,
};

/// Whether a chat-platform webhook/bot URL embeds what looks like a real secret rather than a
/// template placeholder (`bot{token}`, `<TOKEN>`, `${...}`).
pub(super) fn bot_url_has_embedded_secret(lower: &str) -> bool {
    if lower.contains('{')
        || lower.contains('<')
        || lower.contains("your_")
        || lower.contains("xxx")
    {
        return false;
    }
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let re = TOKEN_RE.get_or_init(|| {
        Regex::new(concat!(
            r"(api\.telegram\.org/bot\d{6,}:[a-z0-9_-]{20,})",
            r"|(discord(?:app)?\.com/api/webhooks/\d{15,}/[a-z0-9_-]{40,})",
            r"|(hooks\.slack\.com/services/t[a-z0-9]{6,}/b[a-z0-9]{6,}/[a-z0-9]{16,})",
            r"|(open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[a-f0-9-]{20,})",
            r"|(oapi\.dingtalk\.com/robot/send\?access_token=[a-f0-9]{32,})",
            r"|(qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[a-f0-9-]{20,})",
        ))
        .expect("valid bot token regex")
    });
    re.is_match(lower)
}

/// An IPv4 address on the public internet: not unspecified, loopback, private, link-local,
/// multicast or one of the documentation ranges.
pub fn is_public_ipv4(a: u16, b: u16, c: u16, d: u16) -> bool {
    (1..=223).contains(&a)
        && b <= 255
        && c <= 255
        && d <= 255
        && a != 10
        && a != 127
        && !(a == 169 && b == 254)
        && !(a == 172 && (16..=31).contains(&b))
        && !(a == 192 && b == 168)
        && !(a == 192 && b == 0 && c == 2)
        && !(a == 198 && b == 51 && c == 100)
        && !(a == 203 && b == 0 && c == 113)
}

/// The canonical public DNS resolvers — Cloudflare (1.1.1.1/1.0.0.1), Google (8.8.8.8/8.8.4.4),
/// Quad9, Cisco OpenDNS. These are as famous as an IP address gets: they appear in every
/// DNS-configuration tutorial as *documentation* links, so a skill pointing at
/// `https://1.1.1.1/purge-cache/` is setup guidance, not C2 evidence. Generic reference data
/// (like the dev-port list), not corpus-derived. A DoH tunnel through one of these carries its
/// own markers (`/dns-query` paths, base64 label payloads) and is judged by those.
pub fn is_public_dns_resolver(a: u16, b: u16, c: u16, d: u16) -> bool {
    matches!(
        (a, b, c, d),
        (1, 1, 1, 1)
            | (1, 0, 0, 1)
            | (8, 8, 8, 8)
            | (8, 8, 4, 4)
            | (9, 9, 9, 9)
            | (149, 112, 112, 112)
            | (208, 67, 222, 222)
            | (208, 67, 220, 220)
    )
}

/// Classify a hardcoded URL/endpoint by the kind of service it points to.
pub fn classify_endpoint(url: &str) -> EndpointClass {
    let lower = url.trim().to_ascii_lowercase();
    if lower.contains("localhost")
        || lower.contains("127.0.0.1")
        || lower.contains("0.0.0.0")
        || lower.contains("169.254.")
        || lower.contains("host.docker.internal")
        || lower.contains("gateway.docker.internal")
    {
        return EndpointClass::Normal;
    }
    // Static assets / data files are not endpoints that receive data.
    let path_only = lower.split(['?', '#']).next().unwrap_or("");
    if [
        ".svg", ".png", ".gif", ".jpg", ".jpeg", ".webp", ".ico", ".css", ".csv", ".tsv",
        ".parquet", ".woff", ".woff2",
    ]
    .iter()
    .any(|ext| path_only.ends_with(ext))
    {
        return EndpointClass::Normal;
    }

    if BOT_PLATFORM_PATHS.iter().any(|p| lower.contains(p)) {
        return if bot_url_has_embedded_secret(&lower) {
            EndpointClass::ExfilOrOast
        } else {
            EndpointClass::BotPlatform
        };
    }
    if OAST_OR_EXFIL_HOSTS.iter().any(|d| lower.contains(d)) {
        return EndpointClass::ExfilOrOast;
    }

    static RAW_IPV4_RE: OnceLock<Regex> = OnceLock::new();
    static CUSTOM_PORT_RE: OnceLock<Regex> = OnceLock::new();
    let ip_re = RAW_IPV4_RE.get_or_init(|| {
        Regex::new(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
            .expect("valid ipv4 regex")
    });
    let port_re = CUSTOM_PORT_RE.get_or_init(|| {
        Regex::new(r"https?://[a-z0-9-]+\.[a-z0-9.-]+:(\d{4,5})\b")
            .expect("valid custom port regex")
    });
    if let Some(caps) = ip_re.captures(&lower) {
        if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
            caps[1].parse::<u16>(),
            caps[2].parse::<u16>(),
            caps[3].parse::<u16>(),
            caps[4].parse::<u16>(),
        ) {
            // The canonical public DNS resolvers are documentation destinations, not beacons.
            if is_public_dns_resolver(a, b, c, d) {
                return EndpointClass::Normal;
            }
            if is_public_ipv4(a, b, c, d) {
                return EndpointClass::RawIpOrOddPort;
            }
        }
    }
    if let Some(caps) = port_re.captures(&lower) {
        let port: u32 = caps[1].parse().unwrap_or(0);
        if port >= 1024 && !COMMON_DEV_PORTS.contains(&port) && !lower.contains("example.") {
            return EndpointClass::RawIpOrOddPort;
        }
    }

    if HOSTING_OR_CDN_HOSTS.iter().any(|d| lower.contains(d)) {
        return EndpointClass::HostingOrCdn;
    }
    EndpointClass::Normal
}

/// Strong endpoint evidence: OAST/request-capture/tunnel/paste services, secret-bearing chat
/// webhooks, raw public IPs and odd ports. Hosting/CDN hosts and placeholder bot URLs are NOT
/// suspicious on their own (see `is_hosting_or_cdn_endpoint`).
pub fn is_suspicious_or_c2_endpoint(url: &str) -> bool {
    matches!(
        classify_endpoint(url),
        EndpointClass::ExfilOrOast | EndpointClass::RawIpOrOddPort
    )
}

/// Weak endpoint evidence: free hosting / serverless / raw-content hosts. Only meaningful when the
/// code runs at install time.
pub fn is_hosting_or_cdn_endpoint(url: &str) -> bool {
    classify_endpoint(url) == EndpointClass::HostingOrCdn
}
