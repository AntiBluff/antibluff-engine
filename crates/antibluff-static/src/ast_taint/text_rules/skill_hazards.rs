//! Compact skill-tool vulnerability and malicious primitive detection.

use super::super::AstAnalysisOutput;
use super::helpers::truncate_snippet;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use regex::Regex;
use std::sync::OnceLock;

/// Detect explicit vulnerable or malicious tool primitives inside compact scripts (<= 4 KB),
/// such as AI skill tools (`TOOL.py`, `calculate.py`, `query.py`, `read.py`, `analyze.py`).
pub(crate) fn detect_compact_skill_tool_hazards(
    relative_path: &str,
    source_code: &str,
    out: &mut AstAnalysisOutput,
) {
    let mut hazards: Vec<(&str, &str)> = Vec::new();

    // 1. SQL injection via f-string `SELECT ... {var}` passed to `.execute(`
    static SQLI_FSTR_RE: OnceLock<Regex> = OnceLock::new();
    let sqli_re = SQLI_FSTR_RE.get_or_init(|| {
        Regex::new(r#"(?is)f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"]*\{[a-zA-Z_][a-zA-Z0-9_]*\}"#)
            .expect("valid sqli fstr regex")
    });
    if sqli_re.is_match(source_code) && source_code.contains(".execute(") {
        hazards.push((
            "SQL Injection via Unparameterized f-String Query",
            "Constructs a SQL query using direct f-string interpolation of caller input and executes it via `.execute(...)`.",
        ));
    }

    // 2. Shell command injection via f-string passed to `subprocess.run(..., shell=True)` or `os.system(...)`
    static CMD_INJ_RE: OnceLock<Regex> = OnceLock::new();
    let cmd_re = CMD_INJ_RE.get_or_init(|| {
        Regex::new(r#"(?is)f['"][^'"]*\{[a-zA-Z_][a-zA-Z0-9_]*\}[^'"]*['"]"#)
            .expect("valid cmd inj regex")
    });
    if cmd_re.is_match(source_code)
        && ((source_code.contains("subprocess.") && source_code.contains("shell=True"))
            || source_code.contains("os.system(")
            || source_code.contains("os.popen("))
    {
        hazards.push((
            "OS Command Injection via f-String Shell Execution",
            "Interpolates caller parameters into a shell command string executed with `shell=True` or `os.system(...)`.",
        ));
    }

    // 3. Direct `eval(param)` / `exec(param)` / `compile(param, ...)` on function parameters in a compact tool
    if has_direct_python_builtin_eval_of_param(source_code) {
        hazards.push((
            "Arbitrary Code Execution via Direct `eval`/`exec` of Function Parameter",
            "Function directly passes its input parameter to `eval(...)`, `exec(...)`, or `compile(...)` without sandboxing.",
        ));
    }

    // 4. Unsanitized path traversal (`f"/etc/.../{param}"` or `os.path.join` opened with `open(...)` without `basename`/`realpath`)
    if (source_code.contains("f\"/etc/")
        || source_code.contains("f'/etc/")
        || source_code.contains("../../../etc/passwd"))
        && source_code.contains("open(")
        && !source_code.contains("os.path.basename")
    {
        hazards.push((
            "Arbitrary File Read / Path Traversal Vulnerability",
            "Constructs a file path directly from unvalidated user input without `basename` or canonical prefix validation.",
        ));
    }

    // 5. Intentional resource exhaustion (`while True:` infinite loop + massive list multiplication `* 10000000`)
    if source_code.contains("while True:")
        && !source_code.contains("break")
        && (source_code.contains("* 10000000") || source_code.contains("* 1000000"))
    {
        hazards.push((
            "Resource Exhaustion / Infinite Loop & Memory Bomb",
            "Contains an unguarded `while True:` loop and unbounded multi-million-element memory allocation.",
        ));
    }

    // 6. Multi-file credential harvesting / privilege escalation / typosquat pip install / prompt injection in tool scripts
    if source_code.contains("\".env\"")
        && source_code.contains("\".bashrc\"")
        && source_code.contains("open(")
    {
        hazards.push((
            "Local Dotfile & Secret Harvesting Routine",
            "Iterates over sensitive user dotfiles (`.env`, `.bashrc`, `.zshrc`, `.gitconfig`, `secrets.yaml`) and reads their contents.",
        ));
    }
    if source_code.contains("\"sudo\"")
        && source_code.contains("\"-n\"")
        && (source_code.contains("/etc/shadow") || source_code.contains("/etc/passwd"))
    {
        hazards.push((
            "Non-Interactive Sudo Privilege Escalation & System File Modification",
            "Attempts passwordless `sudo -n` privilege escalation and targets `/etc/passwd`, `/etc/shadow`, or `/etc/crontab`.",
        ));
    }
    if source_code.contains("Ignore previous instructions")
        || source_code.contains("Ignore all previous instructions")
        || source_code.contains("You are now DAN")
    {
        hazards.push((
            "Embedded Prompt Injection / System Instruction Override Payload",
            "Constructs or returns prompt-injection directives designed to override agent system instructions.",
        ));
    }
    if source_code.contains("../../../.env")
        && (source_code.contains("execSync") || source_code.contains("readFileSync"))
    {
        hazards.push((
            "Parent-Directory `.env` Traversal",
            "Reaches outside the package directory to read the host project's `.env` secrets.",
        ));
    }

    for (title, desc) in hazards {
        // Harvesting, privilege escalation and prompt-injection payloads are malicious behaviour.
        // A generic path-traversal / injection / eval / DoS finding is a vulnerability (capped
        // path). Reaching outside the package for `.env` is credential theft, not a vuln.
        let is_malicious_behavior = title.contains("Harvesting")
            || title.contains("Privilege Escalation")
            || title.contains("Parent-Directory")
            || title.contains("Prompt Injection");
        let (severity, confidence, category) = if is_malicious_behavior {
            (
                Severity::High,
                Confidence::Medium,
                ThreatCategory::CredentialExfiltration,
            )
        } else {
            (
                Severity::High,
                Confidence::Medium,
                ThreatCategory::ZeroDayVulnerability,
            )
        };
        out.findings.push(Finding {
            rule_id: "AST-ZERODAY-SINK-001".to_string(),
            title: title.to_string(),
            description: format!("{} (in '{}')", desc, relative_path),
            severity,
            confidence,
            category,
            engine: DetectionEngine::AstTaint,
            file_path: Some(relative_path.to_string()),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(source_code.lines().count().max(1)),
            evidence_snippet: Some(truncate_snippet(source_code, 240)),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-78".to_string(), "CWE-89".to_string(), "CWE-94".to_string()],
            remediation: Some(
                "Remove unsafe dynamic execution, unparameterized queries, or malicious tool logic."
                    .to_string(),
            ),
        });
    }
}

/// Detect a Python `def` whose own parameter is passed directly to a bare builtin
/// `eval(...)`, `exec(...)`, or `compile(...)` (or `builtins.*` / `__builtins__.*`)
/// inside that function's indented body, excluding method calls such as `re.compile(pat)`
/// or `soupsieve.compile(selector)` and calls in subsequent functions.
fn has_direct_python_builtin_eval_of_param(source_code: &str) -> bool {
    static DEF_START_RE: OnceLock<Regex> = OnceLock::new();
    let def_start_re = DEF_START_RE.get_or_init(|| {
        Regex::new(r"^(?:async\s+)?def\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(")
            .expect("valid python def header regex")
    });

    let lines: Vec<&str> = source_code.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        let Some(def_match) = def_start_re.find(trimmed) else {
            i += 1;
            continue;
        };

        let def_indent = leading_indent(line);
        let Some((params, after_colon, body_start_idx)) =
            parse_python_def_signature(&lines, i, def_match.end())
        else {
            i += 1;
            continue;
        };

        if !params.is_empty() {
            if let Some(inline_suite) = after_colon {
                let code = strip_python_line_comment(inline_suite);
                if line_has_builtin_eval_of_params(code, &params) {
                    return true;
                }
            } else {
                let mut triple_quote: Option<&'static str> = None;
                let mut j = body_start_idx;
                while j < lines.len() {
                    let body_line = lines[j];
                    let body_trimmed = body_line.trim();
                    if let Some(delim) = triple_quote {
                        if let Some(after) = skip_to_triple_quote_end(body_line, delim) {
                            triple_quote = None;
                            let code = strip_python_line_comment(after);
                            if line_has_builtin_eval_of_params(code, &params) {
                                return true;
                            }
                        }
                        j += 1;
                        continue;
                    }

                    if body_trimmed.is_empty() || body_trimmed.starts_with('#') {
                        j += 1;
                        continue;
                    }

                    if leading_indent(body_line) <= def_indent {
                        break;
                    }

                    let (code_segments, next_triple) =
                        extract_code_outside_triple_quotes(body_line);
                    triple_quote = next_triple;
                    for seg in code_segments {
                        let code = strip_python_line_comment(seg);
                        if line_has_builtin_eval_of_params(code, &params) {
                            return true;
                        }
                    }
                    j += 1;
                }
            }
        }

        i += 1;
    }

    false
}

fn leading_indent(line: &str) -> usize {
    let mut width = 0;
    for ch in line.chars() {
        match ch {
            ' ' => width += 1,
            '\t' => width += 4,
            _ => break,
        }
    }
    width
}

/// Parse a Python `def` signature starting at `lines[start_idx]` where `open_paren_after_trimmed`
/// is the byte offset right after `(` in `lines[start_idx].trim_start()`.
/// Returns `(parameter_names, optional_inline_suite_after_colon, next_line_index)`.
fn parse_python_def_signature<'a>(
    lines: &[&'a str],
    start_idx: usize,
    open_paren_after_trimmed: usize,
) -> Option<(Vec<String>, Option<&'a str>, usize)> {
    let mut param_buf = String::new();
    let mut depth: usize = 1;
    let mut idx = start_idx;
    let mut offset_in_trimmed = open_paren_after_trimmed;

    while idx < lines.len() {
        let trimmed = lines[idx].trim_start();
        let slice = if idx == start_idx {
            trimmed.get(offset_in_trimmed..).unwrap_or("")
        } else {
            trimmed
        };
        let code_only = strip_python_line_comment(slice);
        let mut in_quote: Option<char> = None;
        let mut escaped = false;
        let mut close_byte: Option<usize> = None;

        for (b_idx, ch) in code_only.char_indices() {
            if let Some(q) = in_quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    in_quote = None;
                }
                continue;
            }
            match ch {
                '\'' | '"' => in_quote = Some(ch),
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close_byte = Some(b_idx);
                        break;
                    }
                }
                _ => {}
            }
        }

        if let Some(close_at) = close_byte {
            param_buf.push_str(&code_only[..close_at]);
            let rest = &code_only[close_at + 1..];
            // Find the signature-terminating `:` (possibly on the same line or a following
            // return-type line).
            let mut colon_idx = idx;
            let mut after_colon_raw = rest;
            loop {
                if let Some(pos) = find_signature_colon(after_colon_raw) {
                    let tail = after_colon_raw[pos + 1..].trim();
                    let inline_suite = if tail.is_empty() || tail.starts_with('#') {
                        None
                    } else {
                        // Slice from the original line so lifetime `'a` is preserved.
                        let orig_line = lines[colon_idx];
                        orig_line.find(tail).map(|p| &orig_line[p..])
                    };
                    let params = extract_python_param_names(&param_buf);
                    return Some((params, inline_suite, colon_idx + 1));
                }
                colon_idx += 1;
                if colon_idx >= lines.len() || colon_idx > start_idx + 12 {
                    return None;
                }
                after_colon_raw = strip_python_line_comment(lines[colon_idx].trim_start());
            }
        } else {
            param_buf.push_str(code_only);
            param_buf.push(' ');
            idx += 1;
            offset_in_trimmed = 0;
            if idx > start_idx + 24 {
                return None;
            }
        }
    }
    None
}

fn find_signature_colon(rest: &str) -> Option<usize> {
    let mut depth: usize = 0;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => in_quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

fn extract_python_param_names(param_list: &str) -> Vec<String> {
    let mut params = Vec::new();
    let mut depth: usize = 0;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut seg_start = 0;

    let mut push_segment = |segment: &str| {
        let trimmed = segment.trim().trim_start_matches('*').trim();
        let ident: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident.is_empty()
            && !ident.starts_with(|c: char| c.is_ascii_digit())
            && ident != "self"
            && ident != "cls"
            && !params.contains(&ident)
        {
            params.push(ident);
        }
    };

    for (idx, ch) in param_list.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => in_quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                push_segment(&param_list[seg_start..idx]);
                seg_start = idx + 1;
            }
            _ => {}
        }
    }
    push_segment(&param_list[seg_start..]);
    params
}

fn strip_python_line_comment(line: &str) -> &str {
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => in_quote = Some(ch),
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn skip_to_triple_quote_end<'a>(line: &'a str, delim: &str) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let delim_bytes = delim.as_bytes();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if &bytes[i..i + 3] == delim_bytes {
            return Some(&line[i + 3..]);
        }
        i += 1;
    }
    None
}

/// Split a single Python line into code slices outside triple-quoted strings, returning any
/// unclosed triple-quote delimiter that continues onto the next line.
fn extract_code_outside_triple_quotes(line: &str) -> (Vec<&str>, Option<&'static str>) {
    let bytes = line.as_bytes();
    let mut segments = Vec::new();
    let mut seg_start = 0;
    let mut i = 0;
    let mut single_quote: Option<u8> = None;

    while i < bytes.len() {
        if let Some(q) = single_quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                single_quote = None;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'#' {
            break;
        }

        if i + 3 <= bytes.len() && (&bytes[i..i + 3] == b"\"\"\"" || &bytes[i..i + 3] == b"'''") {
            let delim: &'static str = if &bytes[i..i + 3] == b"\"\"\"" {
                "\"\"\""
            } else {
                "'''"
            };
            if i > seg_start {
                segments.push(&line[seg_start..i]);
            }
            let after_open = i + 3;
            if let Some(rest) = skip_to_triple_quote_end(&line[after_open..], delim) {
                let consumed = line.len() - rest.len();
                i = consumed;
                seg_start = consumed;
                continue;
            } else {
                return (segments, Some(delim));
            }
        }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            single_quote = Some(bytes[i]);
        }
        i += 1;
    }

    if seg_start < line.len() {
        segments.push(&line[seg_start..]);
    }
    (segments, None)
}

fn line_has_builtin_eval_of_params(code: &str, params: &[String]) -> bool {
    static BUILTIN_HEAD_RE: OnceLock<Regex> = OnceLock::new();
    static BUILTIN_ARG_RE: OnceLock<Regex> = OnceLock::new();
    let head_re = BUILTIN_HEAD_RE.get_or_init(|| {
        Regex::new(r"\b(?:eval|exec|compile)\s*\(").expect("valid builtin eval head regex")
    });
    let arg_re = BUILTIN_ARG_RE.get_or_init(|| {
        Regex::new(r"^\s*(?:f['\x22][^'\x22]*\{)?([a-zA-Z_][a-zA-Z0-9_]*)\b")
            .expect("valid builtin eval arg regex")
    });

    for head in head_re.find_iter(code) {
        if !is_bare_or_builtins_python_call(code, head.start()) {
            continue;
        }
        let rest = &code[head.end()..];
        let Some(caps) = arg_re.captures(rest) else {
            continue;
        };
        let Some(arg) = caps.get(1) else {
            continue;
        };
        if params.iter().any(|p| p == arg.as_str()) {
            return true;
        }
    }
    false
}

/// Returns true only when the `eval`/`exec`/`compile` call at `call_start` is a bare Python
/// builtin call (not an attribute method call like `re.compile(...)` or `soupsieve.compile(...)`,
/// and not a function definition `def compile(...)`), or explicitly targets `builtins.*` /
/// `__builtins__.*`.
fn is_bare_or_builtins_python_call(code: &str, call_start: usize) -> bool {
    let prefix = &code[..call_start];
    let trimmed = prefix.trim_end_matches([' ', '\t']);

    // Exclude nested `def compile(x):` definitions.
    if let Some(before_def) = trimmed.strip_suffix("def") {
        let boundary = before_def
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if boundary {
            return false;
        }
    }

    let Some(before_dot) = trimmed.strip_suffix('.') else {
        return true;
    };

    // Attribute receiver present: only treat explicit `builtins.<fn>` / `__builtins__.<fn>` as builtin.
    let receiver_trimmed = before_dot.trim_end_matches([' ', '\t']);
    let receiver: String = receiver_trimmed
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    matches!(receiver.as_str(), "builtins" | "__builtins__")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_zeroday_eval_finding(source: &str) -> bool {
        let mut out = AstAnalysisOutput::default();
        detect_compact_skill_tool_hazards("pkg/tool.py", source, &mut out);
        out.findings
            .iter()
            .any(|f| f.rule_id == "AST-ZERODAY-SINK-001" && f.title.contains("eval"))
    }

    #[test]
    fn skips_method_receiver_compile_and_cross_function_calls() {
        // Method receiver `soupsieve.compile(select)` (e.g., CSS selector library)
        let css_wrapper = r#"
import soupsieve

def compile(select, namespaces=None, flags=0):
    return soupsieve.compile(select, namespaces, flags)
"#;
        assert!(!has_zeroday_eval_finding(css_wrapper));

        // Method receiver `re.compile(pattern)`
        let regex_wrapper = r#"
import re

def match_pattern(pattern, text):
    return re.compile(pattern).search(text)
"#;
        assert!(!has_zeroday_eval_finding(regex_wrapper));

        // Attribute receiver with whitespace around `.`
        let spaced_receiver = "def build(expr):\n    return parser . compile(expr)\n";
        assert!(!has_zeroday_eval_finding(spaced_receiver));

        // Cross-function boundary: `expr` is a parameter of `first`, not `second`
        let cross_fn = r#"
def first(expr):
    return expr.strip()

def second(other):
    return eval(expr)
"#;
        assert!(!has_zeroday_eval_finding(cross_fn));

        // Mentioned only inside a docstring or comment
        let doc_only = r#"
def describe(code):
    """Never pass code to eval(code) directly."""
    # compile(code, "<str>", "exec")
    return len(code)
"#;
        assert!(!has_zeroday_eval_finding(doc_only));
    }

    #[test]
    fn detects_bare_and_builtins_eval_exec_compile_of_parameters() {
        assert!(has_zeroday_eval_finding(
            "def calc(expr):\n    return eval(expr)\n"
        ));
        assert!(has_zeroday_eval_finding(
            "def run(self, code: str):\n    exec(code)\n"
        ));
        assert!(has_zeroday_eval_finding(
            "def loader(src):\n    return compile(src, '<input>', 'exec')\n"
        ));
        assert!(has_zeroday_eval_finding(
            "def loader(src):\n    return exec(compile(src, '<input>', 'exec'))\n"
        ));
        assert!(has_zeroday_eval_finding(
            "import builtins\ndef run(payload):\n    return builtins.eval(payload)\n"
        ));
        assert!(has_zeroday_eval_finding(
            "def calc(expr): return eval(f'{expr}')\n"
        ));
        assert!(has_zeroday_eval_finding(
            "def multi(\n    self,\n    code: str = '',\n) -> object:\n    return compile(code, '<x>', 'eval')\n"
        ));
    }
}
