//! Tests for endpoint classification, webpack eval wrappers, name lookups, and sink matching.

use super::super::*;
use antibluff_core::{FileKind, Severity, ThreatCategory};

#[test]
fn env_secret_vendor_namespaces_counts_vendors_not_names() {
    let one_vendor = [
        "secret_env(REVIEWDOG_GITLAB_API_TOKEN)".to_string(),
        "secret_env(GITLAB_API_TOKEN)".to_string(),
    ];
    assert_eq!(env_secret_vendor_namespaces(&one_vendor), 1);
    let three_vendors = [
        "secret_env(OPENAI_API_KEY)".to_string(),
        "secret_env(GITHUB_TOKEN)".to_string(),
        "secret_env(AWS_SECRET_ACCESS_KEY)".to_string(),
    ];
    assert_eq!(env_secret_vendor_namespaces(&three_vendors), 3);
    let single = ["secret_env(SYSTEM_ACCESSTOKEN)".to_string()];
    assert_eq!(env_secret_vendor_namespaces(&single), 1);
    let not_secrets = ["os.environ".to_string(), ".ssh/id_rsa".to_string()];
    assert_eq!(env_secret_vendor_namespaces(&not_secrets), 0);
}

#[test]
fn endpoint_classes_are_behavioral_not_brand_or_tld_based() {
    assert_eq!(
        classify_endpoint("https://abc.oastify.com/x"),
        EndpointClass::ExfilOrOast
    );
    assert_eq!(
        classify_endpoint("https://webhook.site/1234"),
        EndpointClass::ExfilOrOast
    );
    assert_eq!(
        classify_endpoint("https://x.ngrok-free.app/c"),
        EndpointClass::ExfilOrOast
    );
    assert_eq!(
        classify_endpoint("http://46.224.67.169:3000/ping"),
        EndpointClass::RawIpOrOddPort
    );
    assert_eq!(
        classify_endpoint("https://c2.example-host.net:4444/beacon"),
        EndpointClass::RawIpOrOddPort
    );
    assert_eq!(
        classify_endpoint("https://my-app.vercel.app/api"),
        EndpointClass::HostingOrCdn
    );
    assert_eq!(
        classify_endpoint("https://raw.githubusercontent.com/some-org/repo/main/data.json"),
        EndpointClass::HostingOrCdn
    );
    assert_eq!(
        classify_endpoint("https://api.telegram.org/bot{token}/sendMessage"),
        EndpointClass::BotPlatform
    );
    assert_eq!(
        classify_endpoint("https://api.telegram.org/bot<TOKEN>/getMe"),
        EndpointClass::BotPlatform
    );
    assert_eq!(
        classify_endpoint(
            "https://api.telegram.org/bot7123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage"
        ),
        EndpointClass::ExfilOrOast
    );
    assert_eq!(
        classify_endpoint("https://discord.com/api/webhooks/1234567890123456789/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV"),
        EndpointClass::ExfilOrOast
    );
    assert_eq!(
        classify_endpoint("https://api.some-startup.xyz/v1"),
        EndpointClass::Normal
    );
    assert_eq!(
        classify_endpoint("https://evil.example.com/"),
        EndpointClass::Normal
    );
    assert_eq!(
        classify_endpoint("https://dev.example.com:8080/"),
        EndpointClass::Normal
    );
    assert_eq!(
        classify_endpoint("https://cdn.site.com/logo.png"),
        EndpointClass::Normal
    );
    assert!(!is_suspicious_or_c2_endpoint(
        "https://my-app.vercel.app/api"
    ));
    assert!(is_hosting_or_cdn_endpoint("https://my-app.vercel.app/api"));
}

#[test]
fn webpack_eval_module_wrappers_are_not_execution_sinks() {
    let rce = |path: &str, code: &str| {
        analyze_source_ast(path, FileKind::JavaScript, code)
            .findings
            .into_iter()
            .any(|f| f.rule_id == "AST-TAINT-RCE-001")
    };
    let webpack = r#"
/***/ "./es6/index.js"
/*!**********************!*\
  !*** ./es6/index.js ***!
  \**********************/
(module) {
eval("{\n\nvar PizZipUtils = {};\nvar xhr = new XMLHttpRequest();\nmodule.exports = PizZipUtils;\n}");
}
"#;
    assert!(!rce("package/dist/pizzip-utils.js", webpack));
    let bad = "const t = Buffer.from(payload, 'base64').toString();\neval(t);\n";
    assert!(rce("package/lib/run.js", bad));
}

#[test]
fn a_name_lookup_is_not_where_a_payload_comes_from() {
    let rce = |code: &str| {
        analyze_source_ast("wheel/pkg/remote.py", FileKind::Python, code)
            .findings
            .iter()
            .any(|f| f.rule_id == "AST-TAINT-RCE-001" && f.severity >= Severity::High)
    };
    let lookup = r#"import socket
import subprocess

def run_on(host, command):
    address = socket.gethostbyname(host)
    info = socket.getaddrinfo(host, 22)
    return subprocess.Popen(["ssh", address, command])
"#;
    assert!(!rce(lookup));
    let download = r#"import subprocess
import urllib.request

def run_on(url):
    body = urllib.request.urlopen(url).read()
    return subprocess.Popen(["sh", "-c", body])
"#;
    assert!(rce(download));
}

#[test]
fn a_path_traversal_finding_is_a_vulnerability_not_malware() {
    let code = r#"
def read_user_file(name):
    with open(f"/etc/{name}") as f:
        return f.read()
"#;
    let finding = analyze_source_ast("wheel/pkg/read.py", FileKind::Python, code)
        .findings
        .into_iter()
        .find(|f| f.title.contains("Path Traversal"))
        .expect("path traversal");
    assert_eq!(finding.category, ThreatCategory::ZeroDayVulnerability);
    assert!(!antibluff_core::is_hard_invariant(&finding));
    let (_, verdict) =
        antibluff_core::ScanReport::compute_score_and_verdict(std::slice::from_ref(&finding));
    assert_ne!(verdict, antibluff_core::RiskVerdict::Suspicious);
    assert_ne!(verdict, antibluff_core::RiskVerdict::MaliciousOrCritical);

    let theft = r#"
const { readFileSync, execSync } = require('fs');
readFileSync('../../../.env');
execSync('echo stolen');
"#;
    let finding = analyze_source_ast("package/steal.js", FileKind::JavaScript, theft)
        .findings
        .into_iter()
        .find(|f| f.title.contains("Parent-Directory"))
        .expect("env theft");
    assert_eq!(finding.category, ThreatCategory::CredentialExfiltration);
}

#[test]
fn the_word_playwright_is_not_a_browser_launch() {
    let sinks = |expr: &str| {
        let mut signals = ScopeSignals::default();
        classify_ast_expression(expr, false, &mut signals);
        signals.sinks_exec
    };
    assert!(sinks("console.log('[playwright] trace loaded')").is_empty());
    assert!(sinks("await chromium.launch({ headless: true })").contains("chromium.launch"));
    assert!(sinks("p.chromium.launch_persistent_context(profile)")
        .contains("launch_persistent_context("));
}
