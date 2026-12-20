use super::*;

#[test]
fn dense_escape_table_with_exec_sink_is_flagged_even_in_dist() {
    // js-confuser-style string-table payload: LOW raw entropy (plain ASCII hex escapes),
    // placed under dist/ so the minified/bundle exemption disables the entropy branch.
    // Each literal carries a single escape (the real string-table decoder shape), so
    // the consecutive-run structural markers do not fire either — the escape density
    // must still expose it.
    let mut code = String::from("Function(\"kxQ9vZ\", \"var t=[");
    for i in 0..90 {
        code.push_str(&format!(
            "\"\\u006{d}\",0x{i:x},\"\\u006{d2}\",0x{i:x},",
            d = (i % 8) + 1,
            d2 = ((i + 3) % 8) + 1,
            i = i
        ));
    }
    code.push_str("];function d(i){return t[i];}eval(d(0));\");");

    let out = analyze_and_deobfuscate("package/dist/load.cjs", &code);
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id == "DEOBF-ENTROPY-001" && f.title.contains("Escape-Encoded")),
        "Expected DEOBF-ENTROPY-001 escape-table finding in dist/, got: {:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn ordinary_code_with_a_few_escapes_is_not_flagged() {
    let code = r#"
        const name = "\u00e9tude";
        const icon = "\u2605 starred";
        function greet(who) { return icon + " " + who + "\x21"; }
        module.exports = { greet, name };
    "#;
    let out = analyze_and_deobfuscate("package/lib/greet.js", code);
    assert!(
        !out.findings
            .iter()
            .any(|f| f.title.contains("Escape-Encoded")),
        "A handful of legitimate escapes must not trip the density rule, got: {:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn minified_i18n_bundle_escapes_are_not_concealment() {
    // Minifiers emit `\uXXXX` escapes for every non-ASCII character; a legit bundle
    // with symbol-heavy string tables can exceed any raw escape-density floor. Only
    // escapes encoding ASCII-range characters count as concealment.
    let mut code = String::from("var symbols = \"");
    for _ in 0..300 {
        for ch in "éàüµ°≈Ω∑√∞§¶†•…‰€£¥©®™".chars() {
            code.push_str(&format!("\\u{:04x}", ch as u32));
        }
    }
    code.push_str(
        "\";\nfunction fmt(s) { return String.fromCharCode(115); }\nmodule.exports = fmt;",
    );
    let out = analyze_and_deobfuscate("package/dist/browser/fmt.js", &code);
    assert!(
        !out.findings
            .iter()
            .any(|f| f.title.contains("Escape-Encoded")),
        "Non-ASCII escapes from minified/i18n content must not count as concealment, got: {:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}
