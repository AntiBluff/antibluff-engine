use super::*;
use antibluff_core::{Confidence, GhidraDecompiledFunction, Severity};

fn func(name: &str, sinks: &[&str], body: &str) -> GhidraDecompiledFunction {
    GhidraDecompiledFunction {
        name: name.into(),
        address: "0x1000".into(),
        size: 64,
        matched_sinks: sinks.iter().map(|s| s.to_string()).collect(),
        callers: vec![],
        callees: vec![],
        decompiled_c: body.into(),
    }
}

#[test]
fn single_primitive_functions_are_not_strong_even_if_binary_has_both() {
    // A Go binary: one trampoline does kevent/socket, another does execve. Previously the
    // binary-wide exec && net fallback made every such function Critical.
    let fns = vec![
        func(
            "runtime.kevent_trampoline",
            &["socket"],
            "void f(void) { socket(); }",
        ),
        func(
            "syscall.libc_execve_trampoline",
            &["execve"],
            "void g(void) { execve(); }",
        ),
        func(
            "watchmanConnect",
            &["connect"],
            "int watchmanConnect(void) { return connect(fd, addr, len); }",
        ),
    ];
    let (findings, slices) = build_ghidra_findings("package/bin/esbuild", &fns);
    assert_eq!(slices.len(), 3);
    // wrappers emit nothing; watchmanConnect is Medium context only
    assert_eq!(
        findings.len(),
        1,
        "{:?}",
        findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].confidence, Confidence::Medium);
    let (_, verdict) = antibluff_core::ScanReport::compute_score_and_verdict(&findings);
    assert_eq!(verdict, antibluff_core::RiskVerdict::LowRisk);
}

#[test]
fn exec_net_grades_require_shell_evidence_for_critical() {
    let fns = vec![
        // exec + net + an actual shell in the body => Critical C2/backdoor.
        func(
            "beacon",
            &["connect", "popen"],
            "void beacon(void) { connect(); popen(\"/bin/sh -c payload\"); }",
        ),
        // exec + net but only a URL / no shell => Medium context, never blocking (the `w3m`
        // `_openURL` and `@parcel/watcher` false-positive class).
        func(
            "openURL",
            &["posix_spawn", "connect"],
            "void openURL(char *u) { connect(fd); posix_spawn(browser, 0, 0, 0, av, ev); /* https://example.com */ }",
        ),
        // exec + shell string, no network => High.
        func(
            "run",
            &["system"],
            "void run(void) { system(\"/bin/sh -c ...\"); }",
        ),
        // credential access => High.
        func(
            "keys",
            &["SecItemCopyMatching"],
            "void keys(void) { SecItemCopyMatching(q, &r); }",
        ),
    ];
    let (findings, _) = build_ghidra_findings("package/bin/x", &fns);
    assert_eq!(findings.len(), 4);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].confidence, Confidence::High);
    assert_eq!(findings[1].severity, Severity::Medium);
    assert_eq!(findings[1].confidence, Confidence::Medium);
    assert_eq!(findings[2].severity, Severity::High);
    assert_eq!(findings[3].severity, Severity::High);
}

#[test]
fn parse_wrapper_java_home_extracts_homebrew_openjdk25() {
    let wrapper = r#"#!/bin/bash
JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}" exec "/opt/homebrew/Cellar/ghidra/12.2/libexec/ghidraRun" "$@"
"#;
    assert_eq!(
        discovery::parse_wrapper_java_home(wrapper).as_deref(),
        Some(std::path::Path::new(
            "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home"
        ))
    );
    assert_eq!(
        discovery::parse_wrapper_java_home("JAVA_HOME=\"/usr/lib/jvm/java-25\"").as_deref(),
        Some(std::path::Path::new("/usr/lib/jvm/java-25"))
    );
    assert_eq!(discovery::parse_wrapper_java_home("exec ghidraRun"), None);
}

#[test]
fn parse_openjdk_major_version_orders_newest_first() {
    assert_eq!(
        discovery::parse_openjdk_major_version("openjdk@25"),
        Some(25)
    );
    assert_eq!(
        discovery::parse_openjdk_major_version("openjdk@21"),
        Some(21)
    );
    assert_eq!(
        discovery::parse_openjdk_major_version("openjdk@17.0.1"),
        Some(17)
    );
    assert_eq!(discovery::parse_openjdk_major_version("openjdk"), None);
    assert_eq!(discovery::parse_openjdk_major_version("python@3.12"), None);
}

#[test]
fn ghidra_workspace_dir_has_no_leading_dot_component() {
    let ws = runner::create_ghidra_workspace().unwrap();
    let leaf = ws
        .path()
        .file_name()
        .and_then(|n| n.to_str())
        .expect("workspace leaf name");
    assert!(
        !leaf.starts_with('.'),
        "Ghidra 12.2 ProjectLocator rejects dot-prefixed path components, got '{leaf}'"
    );
}
