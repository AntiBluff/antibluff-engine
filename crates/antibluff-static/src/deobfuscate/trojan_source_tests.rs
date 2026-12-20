use super::*;
use antibluff_core::Severity;

fn trojan_findings(path: &str, src: &str) -> Vec<Finding> {
    analyze_and_deobfuscate(path, src)
        .findings
        .into_iter()
        .filter(|f| f.rule_id == "DEOBF-TROJAN-001")
        .collect()
}

#[test]
fn isolated_literal_rtl_helper_is_not_a_hard_invariant() {
    let src = "export const debug = {\n  reverse: (str: string) => `\u{202e}${str}`,\n};\n";
    let f = trojan_findings("package/src/core/i18n/debug.ts", src);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::High);
    assert!(!antibluff_core::is_hard_invariant(&f[0]));
    // Same literal shape outside an i18n path is still downgraded by the literal check alone.
    let f = trojan_findings(
        "package/lib/format.js",
        "const r = (s) => '\u{202e}' + s;\n",
    );
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::High);
    assert!(bidi_control_is_isolated_string_literal(
        "const r = (s) => '\u{202e}' + s;"
    ));
}

#[test]
fn hashed_vendor_chunk_paths_are_recognised() {
    assert!(is_hashed_or_vendor_bundle_path(
        "7829.c69d7d0d6e853408727a.js"
    ));
    assert!(is_hashed_or_vendor_bundle_path(
        "vendor-d2eb5610.003c8cc610cb2f281fa8.js"
    ));
    assert!(is_hashed_or_vendor_bundle_path("scripts/chunk-A1B2C3.js"));
    assert!(!is_hashed_or_vendor_bundle_path("background.js"));
    assert!(!is_hashed_or_vendor_bundle_path("scripts/contentscript.js"));
}

#[test]
fn classic_comment_reordering_stays_critical() {
    // CVE-2021-42574 shape: control chars reorder a comment so `// Check if admin` hides code.
    let src = "if (accessLevel != \"user\u{202e} \u{2066}// Check if admin\u{2069} \u{2066}\") {\n";
    let f = trojan_findings("package/lib/auth.js", src);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Critical);
    assert!(antibluff_core::is_hard_invariant(&f[0]));
    assert!(!bidi_control_is_isolated_string_literal(
        "x = 1; \u{202e}// hidden"
    ));
}
