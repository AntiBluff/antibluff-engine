use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct GhidraEnvironment {
    pub analyze_headless_path: PathBuf,
    pub java_home: Option<PathBuf>,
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

    // Check Homebrew `ghidraRun` wrapper scripts if present
    for ghidra_run in [
        Path::new("/opt/homebrew/bin/ghidraRun"),
        Path::new("/usr/local/bin/ghidraRun"),
    ] {
        if ghidra_run.exists() {
            if let Ok(wrapper) = fs::read_to_string(ghidra_run) {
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
        if is_valid_java_home(&p) {
            return Some(p);
        }
    }

    // Prefer the exact JDK wired into Homebrew's `ghidraRun` wrapper (e.g. openjdk@25 for Ghidra 12.2+).
    for wrapper_path in [
        Path::new("/opt/homebrew/bin/ghidraRun"),
        Path::new("/usr/local/bin/ghidraRun"),
    ] {
        if let Ok(contents) = fs::read_to_string(wrapper_path) {
            if let Some(p) = parse_wrapper_java_home(&contents) {
                if is_valid_java_home(&p) {
                    return Some(p);
                }
            }
        }
    }

    // Scan Homebrew `opt` directories for versioned `openjdk@<N>` (newest major version first),
    // then unversioned `openjdk`.
    for opt_root in ["/opt/homebrew/opt", "/usr/local/opt"] {
        if let Some(found) = discover_homebrew_openjdk(Path::new(opt_root)) {
            return Some(found);
        }
    }

    // Scan standard macOS JVM installations (newest directory name first).
    if let Ok(entries) = fs::read_dir("/Library/Java/JavaVirtualMachines") {
        let mut homes: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("Contents/Home"))
            .filter(|p| is_valid_java_home(p))
            .collect();
        homes.sort();
        if let Some(newest) = homes.pop() {
            return Some(newest);
        }
    }

    // Fallback to macOS `/usr/libexec/java_home` if present.
    if Path::new("/usr/libexec/java_home").exists() {
        if let Ok(out) = Command::new("/usr/libexec/java_home").output() {
            if out.status.success() {
                let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let p = PathBuf::from(trimmed);
                if is_valid_java_home(&p) {
                    return Some(p);
                }
            }
        }
    }

    None
}

fn is_valid_java_home(path: &Path) -> bool {
    path.join("bin/java").is_file() || path.join("bin/java.exe").is_file()
}

fn discover_homebrew_openjdk(opt_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(opt_root).ok()?;
    let mut versioned: Vec<(u32, PathBuf)> = Vec::new();
    let mut unversioned: Vec<PathBuf> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "openjdk" {
            unversioned.push(entry.path());
        } else if let Some(major) = parse_openjdk_major_version(&name) {
            versioned.push((major, entry.path()));
        }
    }

    versioned.sort_by_key(|a| std::cmp::Reverse(a.0));

    for (_, base) in versioned {
        for candidate in [base.join("libexec/openjdk.jdk/Contents/Home"), base] {
            if is_valid_java_home(&candidate) {
                return Some(candidate);
            }
        }
    }
    for base in unversioned {
        for candidate in [base.join("libexec/openjdk.jdk/Contents/Home"), base] {
            if is_valid_java_home(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Extract a default `JAVA_HOME` path from a Homebrew `ghidraRun` wrapper script, e.g.:
/// `JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}"`
pub(crate) fn parse_wrapper_java_home(wrapper_contents: &str) -> Option<PathBuf> {
    for line in wrapper_contents.lines() {
        let Some(idx) = line.find("JAVA_HOME=") else {
            continue;
        };
        let rest = &line[idx + "JAVA_HOME=".len()..];
        let raw_val = if let Some(after_quote) = rest.strip_prefix('"') {
            after_quote.split('"').next().unwrap_or("")
        } else if let Some(after_quote) = rest.strip_prefix('\'') {
            after_quote.split('\'').next().unwrap_or("")
        } else {
            rest.split_whitespace().next().unwrap_or("")
        };
        let expanded = raw_val
            .strip_prefix("${JAVA_HOME:-")
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(raw_val)
            .trim();
        if !expanded.is_empty() && !expanded.contains('$') {
            return Some(PathBuf::from(expanded));
        }
    }
    None
}

/// Parse the major JDK version from a Homebrew opt directory name like `openjdk@25` or `openjdk@21`.
pub(crate) fn parse_openjdk_major_version(dir_name: &str) -> Option<u32> {
    let ver = dir_name.strip_prefix("openjdk@")?;
    let major = ver.split('.').next()?;
    major.parse::<u32>().ok()
}
