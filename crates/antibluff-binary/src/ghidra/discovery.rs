use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Minimum JVM major version required to run modern Ghidra headless builds.
pub const MIN_SUPPORTED_JDK_MAJOR: u32 = 17;

#[derive(Debug, Clone)]
pub struct GhidraEnvironment {
    pub analyze_headless_path: PathBuf,
    pub java_home: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JvmVersionInfo {
    pub version: String,
    pub major: u32,
    pub raw_line: String,
}

#[derive(Debug, Clone)]
pub struct GhidraReadiness {
    pub analyze_headless_path: Option<PathBuf>,
    pub java_home: Option<PathBuf>,
    pub java_binary: Option<PathBuf>,
    pub jvm_version: Option<JvmVersionInfo>,
    pub jvm_error: Option<String>,
    pub ready: bool,
}

/// Probe Stage-3 Ghidra headless and JDK readiness for diagnostics (`antibluff doctor`).
pub fn probe_ghidra_readiness() -> GhidraReadiness {
    let env = discover_ghidra_environment();
    let analyze_headless_path = env.as_ref().map(|e| e.analyze_headless_path.clone());
    let java_home = env
        .as_ref()
        .and_then(|e| e.java_home.clone())
        .or_else(discover_java_home);

    let (java_binary, jvm_probe) = probe_jvm_version(java_home.as_deref());
    let (jvm_version, jvm_error) = match jvm_probe {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err)),
    };

    let ready = analyze_headless_path.is_some()
        && jvm_version
            .as_ref()
            .is_some_and(|v| v.major >= MIN_SUPPORTED_JDK_MAJOR);

    GhidraReadiness {
        analyze_headless_path,
        java_home,
        java_binary,
        jvm_version,
        jvm_error,
        ready,
    }
}

/// Probe the JVM version using `{java_home}/bin/java` when provided, or `java` on `PATH`.
pub fn probe_jvm_version(
    java_home: Option<&Path>,
) -> (Option<PathBuf>, Result<JvmVersionInfo, String>) {
    let java_bin = match java_home {
        Some(home) => {
            let candidate = home.join("bin/java");
            if candidate.exists() {
                candidate
            } else {
                return (
                    Some(candidate.clone()),
                    Err(format!("Java binary not found at {}", candidate.display())),
                );
            }
        }
        None => PathBuf::from("java"),
    };

    let output = Command::new(&java_bin)
        .arg("-version")
        .stdin(Stdio::null())
        .output();

    match output {
        Ok(out) => {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
            if !out.status.success() {
                let first = combined
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .unwrap_or("java -version exited with non-zero status");
                return (Some(java_bin), Err(first.to_string()));
            }
            match parse_jvm_version_output(&combined) {
                Some(info) => (Some(java_bin), Ok(info)),
                None => (
                    Some(java_bin),
                    Err("Could not parse JVM version from `java -version` output".to_string()),
                ),
            }
        }
        Err(err) => (
            Some(java_bin),
            Err(format!("Failed to execute `java -version`: {}", err)),
        ),
    }
}

/// Parse `java -version` stderr/stdout output into structured version metadata.
pub fn parse_jvm_version_output(output: &str) -> Option<JvmVersionInfo> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if !lower.contains("version") {
            continue;
        }
        let Some(start) = line.find('"') else {
            continue;
        };
        let rest = &line[start + 1..];
        let Some(end) = rest.find('"') else {
            continue;
        };
        let version = rest[..end].trim();
        if version.is_empty() {
            continue;
        }
        let major = parse_jvm_major(version)?;
        return Some(JvmVersionInfo {
            version: version.to_string(),
            major,
            raw_line: line.to_string(),
        });
    }
    None
}

fn parse_jvm_major(version: &str) -> Option<u32> {
    let mut parts = version.split(['.', '_', '-', '+']);
    let first: u32 = parts.next()?.parse().ok()?;
    if first == 1 {
        parts.next()?.parse().ok()
    } else {
        Some(first)
    }
}

/// Automatically discover the local Ghidra `analyzeHeadless` script and required `JAVA_HOME`.
pub fn discover_ghidra_environment() -> Option<GhidraEnvironment> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(explicit) = std::env::var("ANTIBLUFF_GHIDRA_HEADLESS") {
        candidates.push(PathBuf::from(explicit));
    }
    if let Ok(install_dir) = std::env::var("GHIDRA_INSTALL_DIR") {
        let base = PathBuf::from(install_dir);
        candidates.push(base.join("support/analyzeHeadless"));
        candidates.push(base.join("libexec/support/analyzeHeadless"));
    }

    // Check `/opt/homebrew/bin/ghidraRun` wrapper script if present
    let ghidra_run = PathBuf::from("/opt/homebrew/bin/ghidraRun");
    if ghidra_run.exists() {
        if let Ok(wrapper) = fs::read_to_string(&ghidra_run) {
            for token in wrapper.split('"') {
                if token.ends_with("/ghidraRun") {
                    if let Some(p) = PathBuf::from(token)
                        .parent()
                        .map(|p| p.join("support/analyzeHeadless"))
                    {
                        candidates.push(p);
                    }
                }
            }
        }
    }

    // Standard Homebrew Cellar & Caskroom paths on macOS
    for root in [
        "/opt/homebrew/Cellar/ghidra",
        "/usr/local/Cellar/ghidra",
        "/opt/homebrew/Caskroom/ghidra",
    ] {
        let root_path = Path::new(root);
        if let Ok(entries) = fs::read_dir(root_path) {
            for entry in entries.flatten() {
                let p = entry.path();
                candidates.push(p.join("libexec/support/analyzeHeadless"));
                if let Ok(sub_entries) = fs::read_dir(&p) {
                    for sub in sub_entries.flatten() {
                        candidates.push(sub.path().join("support/analyzeHeadless"));
                    }
                }
            }
        }
    }

    // Check PATH via `which analyzeHeadless`
    if let Ok(out) = Command::new("which").arg("analyzeHeadless").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed));
            }
        }
    }

    let analyze_headless_path = candidates.into_iter().find(|p| p.exists())?;
    let java_home = discover_java_home();

    Some(GhidraEnvironment {
        analyze_headless_path,
        java_home,
    })
}

fn discover_java_home() -> Option<PathBuf> {
    if let Ok(jh) = std::env::var("JAVA_HOME") {
        let p = PathBuf::from(jh);
        if p.exists() {
            return Some(p);
        }
    }

    // Check Homebrew's `ghidraRun` wrapper script for its pinned JAVA_HOME
    for wrapper_path in ["/opt/homebrew/bin/ghidraRun", "/usr/local/bin/ghidraRun"] {
        if let Ok(wrapper) = fs::read_to_string(wrapper_path) {
            if let Some(p) = parse_wrapper_java_home(&wrapper) {
                if p.exists() {
                    return Some(p);
                }
            }
        }
    }

    // Scan Homebrew versioned OpenJDK formulae newest-first (e.g., openjdk@25, openjdk@21)
    let mut versioned: Vec<(u32, PathBuf)> = Vec::new();
    for opt_root in ["/opt/homebrew/opt", "/usr/local/opt"] {
        if let Ok(entries) = fs::read_dir(opt_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if let Some(ver_str) = name_str.strip_prefix("openjdk@") {
                    if let Ok(major) = ver_str.parse::<u32>() {
                        let home = entry.path().join("libexec/openjdk.jdk/Contents/Home");
                        if home.exists() {
                            versioned.push((major, home));
                        }
                    }
                }
            }
        }
    }
    versioned.sort_by_key(|a| std::cmp::Reverse(a.0));
    if let Some((_, home)) = versioned.into_iter().next() {
        return Some(home);
    }

    for candidate in [
        "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
        "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
        "/usr/local/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home",
        "/usr/local/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
    ] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn parse_wrapper_java_home(wrapper: &str) -> Option<PathBuf> {
    for line in wrapper.lines() {
        if let Some(idx) = line.find("JAVA_HOME=") {
            let value = &line[idx + "JAVA_HOME=".len()..];
            let trimmed = if let Some(rest) = value.strip_prefix('"') {
                rest.split('"').next().unwrap_or("")
            } else if let Some(rest) = value.strip_prefix('\'') {
                rest.split('\'').next().unwrap_or("")
            } else {
                value.split_whitespace().next().unwrap_or("")
            };
            if !trimmed.is_empty() && !trimmed.contains('$') {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    None
}
