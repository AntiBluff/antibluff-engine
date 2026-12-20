use super::*;

/// `xlsx-enhanced@0.20.0` put a 3-byte char across byte 8192; `&text[..8192]` panicked
/// and the whole scan failed. Every window/head slice must land on a char boundary.
#[test]
fn multibyte_chars_at_window_edges_do_not_panic() {
    let mut src = String::from("var a = String.fromCharCode(1) ; x%26 ");
    while src.len() < 8191 {
        src.push('a');
    }
    src.push('◯'); // bytes 8191..8194
    src.push_str("\n[40,106,98,46,99,111,109,47,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120]");
    let _ = analyze_and_deobfuscate("package/dist/index.js", &src);

    // Raw-IPv4 window: the IP sits right after a run of multi-byte chars.
    let mut ip_src = String::new();
    for _ in 0..200 {
        ip_src.push('◯');
    }
    ip_src.push_str("fetch('http://45.33.32.156/x'); ");
    for _ in 0..200 {
        ip_src.push('◯');
    }
    ip_src.push_str("fetch('http://8.8.4.4/y');");
    while ip_src.len() < 1_600_000 {
        ip_src.push_str("◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯◯\n");
    }
    let _ = analyze_and_deobfuscate("package/dist/bundle.js", &ip_src);
}
