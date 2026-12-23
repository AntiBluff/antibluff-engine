//! Check whether all execution-sink calls in a scope run fixed literal commands.

use tree_sitter::Node;

const EXEC_CALLEES: &[&str] = &[
    "exec",
    "execSync",
    "execFileSync",
    "execFile",
    "spawn",
    "spawnSync",
    "spawnFileSync",
    "system",
    "popen",
    "Popen",
    "check_output",
];

const UNSAFE_COMMAND_MARKERS: &[&str] = &[
    "curl",
    "wget",
    "http://",
    "https://",
    "base64",
    "eval",
    "| sh",
    "|sh",
    "| bash",
    "|bash",
    "/dev/tcp",
    "powershell",
    "invoke-expression",
    "chmod +x",
    "bash -c",
    "sh -c",
    "python -c",
    "node -e",
    "rundll32",
    "regsvr32",
    "mshta",
    "certutil",
    "wscript",
    "cscript",
];

fn collect_concat_literal_text(node: Node<'_>, src: &[u8], out: &mut String) {
    match node.kind() {
        "string" | "string_content" => {
            let raw = node.utf8_text(src).unwrap_or("");
            let trimmed = raw.trim_matches(|c| c == '\'' || c == '"');
            out.push_str(&trimmed.to_ascii_lowercase());
        }
        "binary_expression" | "parenthesized_expression" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_concat_literal_text(child, src, out);
            }
        }
        _ => {
            // Non-literal boundary (e.g. identifier) separates adjacent literal segments.
            out.push(' ');
        }
    }
}

fn literal_is_safe(arg: Node<'_>, src: &[u8]) -> bool {
    let kind = arg.kind();
    let text = arg.utf8_text(src).unwrap_or("").to_ascii_lowercase();
    if kind == "string" || kind == "string_content" {
        return !UNSAFE_COMMAND_MARKERS.iter().any(|m| text.contains(m));
    }
    if kind == "template_string" {
        let has_interp = arg
            .children(&mut arg.walk())
            .any(|c| matches!(c.kind(), "interpolation" | "template_substitution"));
        if has_interp {
            return false;
        }
        return !UNSAFE_COMMAND_MARKERS.iter().any(|m| text.contains(m));
    }
    // `subprocess.run(['lsof', ...])`: a literal array of strings is still fixed.
    if kind == "list" || kind == "array" {
        return arg
            .named_children(&mut arg.walk())
            .all(|el| literal_is_safe(el, src));
    }
    // A parenthesized expression is as safe as its inner content.
    if kind == "parenthesized_expression" {
        return arg
            .child(0)
            .is_some_and(|inner| literal_is_safe(inner, src));
    }
    // A concatenation of safe string literals and plain identifiers —
    // `'ps -o command -p ' + processId + ' | sed -n 2p'` — has a fixed command
    // structure: only a local value interpolates into it. The unsafe-marker check
    // applies to every literal part, so `'curl ' + host + ' | sh'` stays dynamic.
    if kind == "binary_expression" {
        let op_is_plus = arg
            .child_by_field_name("operator")
            .and_then(|op| op.utf8_text(src).ok())
            .is_some_and(|op| op == "+");
        if !op_is_plus {
            return false;
        }
        let mut folded = String::new();
        collect_concat_literal_text(arg, src, &mut folded);
        if UNSAFE_COMMAND_MARKERS.iter().any(|m| folded.contains(m)) {
            return false;
        }
        let mut cursor = arg.walk();
        return arg
            .named_children(&mut cursor)
            .all(|part| match part.kind() {
                "string" | "string_content" => {
                    let ptext = part.utf8_text(src).unwrap_or("").to_ascii_lowercase();
                    !UNSAFE_COMMAND_MARKERS.iter().any(|m| ptext.contains(m))
                }
                "identifier" => true,
                "binary_expression" | "parenthesized_expression" => literal_is_safe(part, src),
                _ => false,
            });
    }
    false
}

/// Every execution-sink call in this scope runs a **fixed literal command** that itself
/// carries no network / decoder / shell-pipe content — `execFileSync('lsof', ['-i:' + port])`,
/// `exec('git --version')`. Such a call cannot vary at runtime and does not itself reach
/// out, so it is not a dynamic command-execution channel; the co-occurrence rule treats
/// it as tooling shape rather than an execution sink.
/// Returns `None` when the scope contains no execution-sink call at all.
pub(crate) fn exec_calls_all_fixed_literal_commands(node: Node<'_>, src: &[u8]) -> Option<bool> {
    let is_exec_call = |n: Node<'_>| -> bool {
        if !matches!(n.kind(), "call_expression" | "call") {
            return false;
        }
        n.child_by_field_name("function")
            .and_then(|c| c.utf8_text(src).ok())
            .is_some_and(|name| {
                let bare = name.rsplit('.').next().unwrap_or(name);
                let bare = bare
                    .trim_start_matches('&')
                    .trim_start_matches("os.")
                    .trim_start_matches("subprocess.");
                EXEC_CALLEES.contains(&bare)
            })
    };

    fn walk(
        n: Node<'_>,
        src: &[u8],
        is_exec_call: &dyn Fn(Node<'_>) -> bool,
        found: &mut bool,
        all_fixed: &mut bool,
    ) {
        if is_exec_call(n) {
            *found = true;
            let args: Vec<Node<'_>> = n
                .child_by_field_name("arguments")
                .map(|a| a.named_children(&mut a.walk()).collect())
                .unwrap_or_default();
            let first_is_fixed = args
                .first()
                .copied()
                .is_some_and(|arg| literal_is_safe(arg, src));
            if !first_is_fixed {
                *all_fixed = false;
            }
        }
        let mut cursor = n.walk();
        for child in n.children(&mut cursor) {
            walk(child, src, is_exec_call, found, all_fixed);
        }
    }

    let mut found = false;
    let mut all_fixed = true;
    walk(node, src, &is_exec_call, &mut found, &mut all_fixed);
    found.then_some(all_fixed)
}
