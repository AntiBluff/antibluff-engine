use super::*;

#[test]
fn self_decoding_octal_dispatch_vm_is_detected() {
    // Illusion-style packer: a string literal fed to eval whose code references its own
    // function via `.toString()` and drives a computed octal dispatch table.
    let octal_switch = "case (0o203410-67316): state=(0o400052%65548);break;case (0o400071%65548): state=(0o201700-0o101ed);break;case (0o3004d%0o200017): state=(0o400102%0x10011);break;case (0o200776-0o101ed): state=(0o400070%65555);break;case (0o203401-0o67316): state=(0o400123%0x10021);break;";
    let mut code = String::from(
        "let q1z;!function(){const args=Array.prototype.slice.call(arguments);return eval(\"(function VmDecoder(payload){",
    );
    code.push_str("const decoded=unfold(payload, steal(VmDecoder.toString()));let inner=eval(decoded);return inner.apply(null,args);}catch(e){");
    code.push_str(octal_switch);
    code.push_str("}})\");}();");
    let out = analyze_and_deobfuscate("package/lib/protect.js", &code);
    assert!(
        out.findings
            .iter()
            .any(|f| f.rule_id == "DEOBF-ENTROPY-001"),
        "Expected obfuscator detection for self-decoding octal-dispatch eval VM, got: {:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn debug_tostring_with_normal_octals_is_not_detected() {
    // Legitimate debugging prints a function source; file-permission-style octals are
    // short and sparse. The conjunction (self-reference + dense long-octal dispatch)
    // must not fire.
    let code = r#"
        function render(cfg) { return JSON.stringify(cfg); }
        const perms = 0o644;
        const dirPerms = 0o755;
        const saved = render.toString();
        function debugRender() { console.log(saved); }
        module.exports = { debugRender, perms, dirPerms };
    "#;
    let out = analyze_and_deobfuscate("package/lib/debug.js", code);
    assert!(
        !out.findings
            .iter()
            .any(|f| f.rule_id == "DEOBF-ENTROPY-001"),
        "Debug toString + sparse short octals must not trip the VM marker, got: {:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}
