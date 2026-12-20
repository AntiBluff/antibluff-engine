use std::collections::BTreeSet;

const SUSPICIOUS_EXEC_IMPORTS: &[&str] = &[
    "system",
    "_system",
    "popen",
    "_popen",
    "execve",
    "_execve",
    "execl",
    "execvp",
    "posix_spawn",
    "_posix_spawn",
    "posix_spawnp",
    "CreateProcessA",
    "CreateProcessW",
    "ShellExecuteA",
    "ShellExecuteW",
    "WinExec",
];

const SUSPICIOUS_NET_IMPORTS: &[&str] = &[
    "socket",
    "_socket",
    "connect",
    "_connect",
    "sendto",
    "recv",
    "getaddrinfo",
    "curl_easy_init",
    "curl_easy_perform",
    "curl_easy_setopt",
    "InternetOpenA",
    "HttpSendRequestA",
    "WSAStartup",
];

const SUSPICIOUS_INJECT_ANTI_IMPORTS: &[&str] = &[
    "dlopen",
    "_dlopen",
    "dlsym",
    "_dlsym",
    "ptrace",
    "_ptrace",
    "mprotect",
    "_mprotect",
    "VirtualAlloc",
    "VirtualProtect",
    "SecItemCopyMatching",
    "_SecItemCopyMatching",
    "SecKeychainFindGenericPassword",
    "AuthorizationExecuteWithPrivileges",
];

pub(super) struct ClassifiedImports {
    pub suspicious_imports: Vec<String>,
    pub has_exec_import: bool,
    pub has_net_import: bool,
}

pub(super) fn classify_imports(imports: &BTreeSet<String>) -> ClassifiedImports {
    let mut suspicious_imports = Vec::new();
    let mut has_exec_import = false;
    let mut has_net_import = false;

    for imp in imports {
        let clean = imp.trim_start_matches('_');
        if matches_import_list(SUSPICIOUS_EXEC_IMPORTS, clean) {
            has_exec_import = true;
            suspicious_imports.push(imp.clone());
        } else if matches_import_list(SUSPICIOUS_NET_IMPORTS, clean) {
            has_net_import = true;
            suspicious_imports.push(imp.clone());
        } else if matches_import_list(SUSPICIOUS_INJECT_ANTI_IMPORTS, clean) {
            suspicious_imports.push(imp.clone());
        }
    }

    ClassifiedImports {
        suspicious_imports,
        has_exec_import,
        has_net_import,
    }
}

fn matches_import_list(list: &[&str], clean: &str) -> bool {
    list.iter().any(|s| s.trim_start_matches('_') == clean)
}
