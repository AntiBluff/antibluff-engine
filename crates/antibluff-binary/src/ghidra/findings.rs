use antibluff_core::{
    Confidence, DetectionEngine, Finding, GhidraDecompiledFunction, Severity, SuspiciousSlice,
    ThreatCategory,
};

fn sink_is_exec(s: &str) -> bool {
    s.contains("system")
        || s.contains("popen")
        || s.contains("exec")
        || s.contains("posix_spawn")
        || s.contains("CreateProcess")
        || s.contains("ShellExecute")
        || s.contains("WinExec")
}

fn sink_is_net(s: &str) -> bool {
    s.contains("socket")
        || s.contains("connect")
        || s.contains("curl")
        || s.contains("recv")
        || s.contains("send")
        || s.contains("InternetOpen")
        || s.contains("HttpSendRequest")
        || s.contains("WSAStartup")
}

fn sink_is_cred_or_anti(s: &str) -> bool {
    s.contains("SecItemCopyMatching")
        || s.contains("SecKeychain")
        || s.contains("AuthorizationExecuteWithPrivileges")
        || s.contains("ptrace")
}

/// Language-runtime and C-runtime wrappers (`runtime.kevent_trampoline`, `syscall.libc_lstat_trampoline`,
/// `___crtMessageBoxW`, `__NMSG_WRITE`, `_H5PL_load`) are the libc/syscall boundary of every Go,
/// Rust, or MSVC binary. They name the capability of the runtime, not of the package.
pub fn is_runtime_wrapper_function(name: &str) -> bool {
    let n = name.trim();
    n.starts_with("runtime.")
        || n.starts_with("runtime/")
        || n.starts_with("syscall.")
        || n.starts_with("syscall/")
        || n.starts_with("internal/")
        || n.starts_with("vendor/golang.org/")
        || n.starts_with("_cgo_")
        || n.starts_with("__crt")
        || n.starts_with("___crt")
        || n.starts_with("__NMSG")
        || n.starts_with("__scrt")
        || n.starts_with("_H5PL_")
        || n.starts_with("std::")
        || n.starts_with("core::")
        || n.starts_with("alloc::")
        || n.ends_with("_trampoline")
        || n.ends_with("_trampoline_addr")
}

/// Turn decompiled sink functions into `GHIDRA-SINK-001` findings and LLM slices.
///
/// A finding is emitted only for compositional risk inside a single function: exec + network
/// sinks together (Critical), credential/keychain/anti-debug access, or an exec sink whose body
/// carries shell / C2 strings (High). A function that merely reaches one sink while some other
/// function in the binary reaches another is ordinary library structure (watcher sockets, Go
/// runtime trampolines) and is queued for the LLM at Medium only.
pub fn build_ghidra_findings(
    relative_path: &str,
    sink_functions: &[GhidraDecompiledFunction],
) -> (Vec<Finding>, Vec<SuspiciousSlice>) {
    let mut findings = Vec::new();
    let mut slices = Vec::new();

    for func in sink_functions {
        if func.decompiled_c.trim().is_empty() {
            continue;
        }

        let func_has_exec = func.matched_sinks.iter().any(|s| sink_is_exec(s));
        let func_has_net = func.matched_sinks.iter().any(|s| sink_is_net(s));
        let func_has_cred_or_anti = func.matched_sinks.iter().any(|s| sink_is_cred_or_anti(s));
        // A shell interpreter or reverse-shell device in the decompiled body is hard evidence of
        // command execution. A plain `http://`/`https://` URL is NOT: benign browsers (`w3m`),
        // downloaders and IPC clients embed URLs while legitimately combining process and socket
        // APIs. Requiring shell/reverse-shell evidence for the Critical C2 grade — rather than mere
        // exec+net symbol co-occurrence — removes that false-positive class.
        let c_body_has_shell = func.decompiled_c.contains("/bin/sh")
            || func.decompiled_c.contains("/bin/bash")
            || func.decompiled_c.contains("cmd.exe")
            || func.decompiled_c.contains("powershell")
            || func.decompiled_c.contains("/dev/tcp/");
        let is_wrapper = is_runtime_wrapper_function(&func.name);

        let is_exec_and_net = func_has_exec && func_has_net;
        let is_shell_exec = func_has_exec && c_body_has_shell;
        // exec + network + an actual shell/reverse-shell body: the classic C2 / backdoor shape.
        let is_c2_backdoor = is_exec_and_net && c_body_has_shell;

        // Runtime/libc wrappers only ever hold one primitive; treat them as capability context.
        let (severity, confidence, category, emit) = if is_wrapper && !is_shell_exec {
            (
                Severity::Medium,
                Confidence::Low,
                ThreatCategory::SuspiciousBinaryCapability,
                false,
            )
        } else if is_c2_backdoor {
            (
                Severity::Critical,
                Confidence::High,
                ThreatCategory::RemoteControlC2,
                true,
            )
        } else if func_has_cred_or_anti || is_shell_exec {
            (
                Severity::High,
                Confidence::High,
                ThreatCategory::SuspiciousBinaryCapability,
                true,
            )
        } else if is_exec_and_net {
            // Process + network capability in one function, but no shell / reverse-shell evidence.
            // Strong context for the semantic auditor, never a blocking signal on its own.
            (
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::SuspiciousBinaryCapability,
                true,
            )
        } else if func_has_exec || func_has_net {
            // Single-primitive function: context for the auditor, never a blocking signal.
            (
                Severity::Medium,
                Confidence::Medium,
                ThreatCategory::SuspiciousBinaryCapability,
                true,
            )
        } else {
            (
                Severity::Low,
                Confidence::Low,
                ThreatCategory::SuspiciousBinaryCapability,
                false,
            )
        };

        let line_count = func.decompiled_c.lines().count().max(1);

        if emit {
            findings.push(Finding {
                rule_id: "GHIDRA-SINK-001".to_string(),
                title: format!(
                    "Ghidra Decompiled Function '{}' @ {} Invokes Sensitive Sink(s)",
                    func.name, func.address
                ),
                description: format!(
                    "Ghidra headless decompilation of '{}' identified function `{}` ({}) connected to capability sink(s): [{}]. Callers: [{}].{}",
                    relative_path,
                    func.name,
                    func.address,
                    func.matched_sinks.join(", "),
                    func.callers.join(", "),
                    if severity == Severity::Medium {
                        " The function reaches a single primitive; this describes a capability of the binary, not a compromise."
                    } else {
                        ""
                    }
                ),
                severity,
                confidence,
                category,
                engine: DetectionEngine::GhidraDecompiler,
                file_path: Some(format!("{}::{}@{}", relative_path, func.name, func.address)),
                file_kind: None,
                start_line: Some(1),
                end_line: Some(line_count),
                evidence_snippet: Some(
                    func.decompiled_c
                        .lines()
                        .take(18)
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                cve_ids: vec![],
                cwe_ids: vec!["CWE-78".to_string()],
                remediation: Some(
                    "Audit the decompiled pseudo-C function body to verify whether command or network arguments are attacker-controlled or hardcoded backdoors."
                        .to_string(),
                ),
            });
        }

        // Queue decompiled pseudo-C function for Stage 4 LLM Zero-Day & Behavioral Audit
        slices.push(SuspiciousSlice {
            id: format!("ghidra-{}-{}-{}", relative_path, func.name, func.address),
            file_path: format!("{} ({} @ {})", relative_path, func.name, func.address),
            language: "c (ghidra-decompiled)".to_string(),
            trigger_reason: format!(
                "Ghidra decompiled binary function matching sinks: {}",
                func.matched_sinks.join(", ")
            ),
            sources: func.callers.clone(),
            sinks: func.matched_sinks.clone(),
            start_line: 1,
            end_line: line_count,
            code: func.decompiled_c.clone(),
        });
    }

    (findings, slices)
}
