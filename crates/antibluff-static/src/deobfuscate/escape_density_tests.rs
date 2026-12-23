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

#[test]
fn zero_width_escape_identifier_obfuscator_is_flagged_as_critical() {
    // js-confuser invisible-identifier mode: repeated `\u200C` escapes attached to keywords
    // inside `Function(...)`, keeping raw Shannon entropy low and ASCII escape counts at zero.
    let code = concat!(
        r#"Function("of\u200C","var throw\u200C\u200C\u200C\u200C,"#,
        r#"do\u200C\u200C\u200C\u200C,case\u200C\u200C\u200C\u200C,"#,
        r#"void\u200C\u200C\u200C\u200C;return void\u200C\u200C\u200C\u200C;")"#,
        r#"({get"void\u200C\u200C\u200C\u200C"(){return require}});"#,
    );
    let out = analyze_and_deobfuscate("package/index.js", code);
    let hit = out
        .findings
        .iter()
        .find(|f| f.rule_id == "DEOBF-ENTROPY-001" && f.title.contains("Zero-Width"));
    assert!(
        hit.is_some(),
        "Expected Critical DEOBF-ENTROPY-001 for zero-width escape obfuscator, got: {:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert_eq!(hit.unwrap().severity, antibluff_core::Severity::Critical);
    assert!(
        out.suspicious_slices
            .iter()
            .any(|s| s.code.contains("/*[zw]*/")),
        "Expected zero-width runs to be collapsed in suspicious slice preview"
    );
}

#[test]
fn raw_zero_width_stego_flags_while_emoji_and_persian_do_not() {
    let benign = concat!(
        "const family = \"\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\";\n",
        "const persian = \"\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}\";\n",
        "const re = /[\\u200b-\\u200d\\ufeff]/g;\n",
    );
    let benign_out = analyze_and_deobfuscate("package/lib/i18n.js", benign);
    assert!(
        !benign_out
            .findings
            .iter()
            .any(|f| f.rule_id == "DEOBF-STEGO-001" || f.title.contains("Zero-Width")),
        "Emoji ZWJ, Persian ZWNJ, and single regex ranges must not trigger: {:?}",
        benign_out
            .findings
            .iter()
            .map(|f| &f.title)
            .collect::<Vec<_>>()
    );

    let stego = "const payload = \"\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\";\n";
    let stego_out = analyze_and_deobfuscate("package/lib/hidden.js", stego);
    assert!(
        stego_out
            .findings
            .iter()
            .any(|f| f.rule_id == "DEOBF-STEGO-001"
                && f.severity == antibluff_core::Severity::Critical),
        "Contiguous raw zero-width payload must trigger Critical DEOBF-STEGO-001, got: {:?}",
        stego_out
            .findings
            .iter()
            .map(|f| &f.title)
            .collect::<Vec<_>>()
    );
}
