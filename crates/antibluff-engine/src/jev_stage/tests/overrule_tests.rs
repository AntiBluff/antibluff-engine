use super::*;

#[test]
fn only_heuristic_findings_about_text_files_can_be_overruled() {
    let code = |rule: &str, engine: DetectionEngine, path: &str| {
        let mut f = finding(rule, engine, Severity::High, Confidence::Medium);
        f.file_path = Some(path.into());
        f
    };
    assert!(is_overrulable(&code(
        "AST-TAINT-RCE-001",
        DetectionEngine::AstTaint,
        "lib/a.js"
    )));
    assert!(is_overrulable(&code(
        "DEOBF-ENTROPY-001",
        DetectionEngine::Deobfuscator,
        "lib/a.js"
    )));
    // What the manifest says, what a binary can do, what a model found: not Jev's to lower.
    assert!(!is_overrulable(&code(
        "MANIFEST-NPM-HOOK-001",
        DetectionEngine::ManifestAudit,
        "package.json"
    )));
    // Code-level DangerousPermission manifest findings on JS/TS bundles (with a linked
    // SuspiciousSlice for Jev to read) CAN be overruled when Jev finds the slice quiet,
    // while pure manifest JSON permissions and non-DangerousPermission JS manifest rules cannot.
    let mut obs_node = code(
        "MANIFEST-OBSIDIAN-DESKTOP-NODE-001",
        DetectionEngine::ManifestAudit,
        "main.js",
    );
    obs_node.category = ThreatCategory::DangerousPermission;
    assert!(is_overrulable(&obs_node));

    let mut figma_perm = code(
        "MANIFEST-FIGMA-PERMISSIONS-001",
        DetectionEngine::ManifestAudit,
        "manifest.json",
    );
    figma_perm.category = ThreatCategory::DangerousPermission;
    assert!(!is_overrulable(&figma_perm));

    let mut obs_remote = code(
        "MANIFEST-OBSIDIAN-REMOTE-MAIN-001",
        DetectionEngine::ManifestAudit,
        "main.js",
    );
    obs_remote.category = ThreatCategory::RemoteControlC2;
    assert!(!is_overrulable(&obs_remote));
    assert!(!is_overrulable(&code(
        "BIN-PACKED-001",
        DetectionEngine::GoblinBinary,
        "bin/tool.node"
    )));
    // A YARA finding on an extensionless script (no binary signature) CAN be overruled,
    // whereas a YARA finding on a file with a native binary signature CANNOT.
    assert!(is_overrulable(&code(
        "YARA-C2-001",
        DetectionEngine::YaraSignature,
        "bin/tool"
    )));
    let mut bin_yara = code("YARA-C2-001", DetectionEngine::YaraSignature, "bin/tool");
    bin_yara.file_kind = Some(antibluff_core::FileKind::NativeElf);
    assert!(!is_overrulable(&bin_yara));
    let mut high_exfil = code(
        "YARA-EXFIL-001",
        DetectionEngine::YaraSignature,
        "src/upi.js",
    );
    high_exfil.confidence = Confidence::High;
    assert!(!is_overrulable(&high_exfil));
    assert!(!is_overrulable(&code(
        "LLM-AUDIT-BACKDOOR_OBFUSCATION",
        DetectionEngine::LlmSemanticAuditor,
        "lib/a.js"
    )));
    assert!(!is_overrulable(&code(
        "YARA-REV-001",
        DetectionEngine::YaraSignature,
        "lib/a.js"
    )));
    let mut launcher = code("AST-TAINT-RCE-001", DetectionEngine::AstTaint, "bin/run.js");
    launcher.description =
        "AST scope combines file staging [xattr -cr] with execution [.spawn(]".into();
    assert!(!is_overrulable(&launcher));
    let mut lowered = code("AST-TAINT-RCE-001", DetectionEngine::AstTaint, "lib/a.js");
    lowered.confidence = Confidence::Low;
    assert!(!is_overrulable(&lowered));
    let mut minor = code("AST-TAINT-RCE-001", DetectionEngine::AstTaint, "lib/a.js");
    minor.severity = Severity::Low;
    assert!(!is_overrulable(&minor));
}

#[test]
fn a_unit_is_quiet_only_when_read_in_full_and_answered_low() {
    let verdict = |broad: Option<f64>, behaviour: Option<f64>| UnitVerdict {
        outcome: Outcome::Uncertain,
        parts: 2,
        parts_sent: 2,
        failed_requests: 0,
        max_broad: broad,
        max_behaviour: behaviour,
        suspect_code: None,
    };
    let whole = unit();
    assert!(is_quiet(&whole, &verdict(Some(0.15), Some(0.69))));
    assert!(is_quiet(&whole, &verdict(Some(0.02), None)));
    assert!(!is_quiet(&whole, &verdict(Some(0.16), Some(0.0))));
    assert!(!is_quiet(&whole, &verdict(Some(0.02), Some(0.7))));
    assert!(!is_quiet(&whole, &verdict(None, None)));

    let mut cut = unit();
    cut.code_truncated = true;
    assert!(!is_quiet(&cut, &verdict(Some(0.02), None)));
    let mut unsent = verdict(Some(0.02), None);
    unsent.parts_sent = 1;
    assert!(!is_quiet(&whole, &unsent));
    let mut failed = verdict(Some(0.02), None);
    failed.failed_requests = 1;
    assert!(!is_quiet(&whole, &failed));
}

#[test]
fn a_finding_is_overruled_by_what_jev_says_about_its_own_code() {
    let verdict = |broad: f64, behaviour: f64| UnitVerdict {
        outcome: Outcome::Uncertain,
        parts: 1,
        parts_sent: 1,
        failed_requests: 0,
        max_broad: Some(broad),
        max_behaviour: Some(behaviour),
        suspect_code: None,
    };
    let slice = |path: &str| SuspiciousSlice {
        id: path.into(),
        file_path: path.into(),
        language: "python".into(),
        trigger_reason: String::new(),
        sources: Vec::new(),
        sinks: Vec::new(),
        start_line: 1,
        end_line: 40,
        code: String::new(),
    };
    let on = |path: &str| {
        let mut f = finding(
            "AST-TAINT-RCE-001",
            DetectionEngine::AstTaint,
            Severity::High,
            Confidence::Medium,
        );
        f.file_path = Some(path.into());
        f.start_line = Some(3);
        f.end_line = Some(9);
        f
    };
    let findings = [on("pkg/update.py"), on("pkg/cli.py"), on("pkg/unread.py")];
    let slices = [slice("pkg/update.py"), slice("pkg/cli.py")];
    let units = [unit(), unit()];
    let round = |verdicts: Vec<UnitVerdict>| RoundResult {
        verdicts,
        ..RoundResult::default()
    };

    let round1 = round(vec![verdict(0.05, 0.2), verdict(0.08, 0.9)]);
    assert!(round_is_undoubted(&units, &round1));
    assert_eq!(
        overruled_findings(
            &findings,
            &slices,
            &units,
            &round1,
            &[],
            &RoundResult::default()
        ),
        vec![0]
    );

    assert!(!round_is_undoubted(
        &units,
        &round(vec![verdict(0.05, 0.2), verdict(0.16, 0.0)])
    ));

    let mut again = unit();
    again.file_path = "pkg/update.py".into();
    again.swept = true;
    let round2 = round(vec![verdict(0.1, 0.8)]);
    assert!(overruled_findings(&findings, &slices, &units, &round1, &[again], &round2).is_empty());
}

#[test]
fn capability_only_extension_manifest_rules_are_overrulable_when_linked_slices_clear() {
    let ext_finding = |rule: &str, severity: Severity, confidence: Confidence| {
        let mut f = finding(rule, DetectionEngine::ManifestAudit, severity, confidence);
        f.file_path = Some("manifest.json".into());
        f.start_line = Some(4);
        f.end_line = Some(4);
        f
    };

    // Capability-only MANIFEST-EXT-* rules are overrulable; CSP, externally_connectable, and
    // debugger remain non-overrulable.
    assert!(is_overrulable(&ext_finding(
        "MANIFEST-EXT-COOKIES-001",
        Severity::High,
        Confidence::High
    )));
    assert!(is_overrulable(&ext_finding(
        "MANIFEST-EXT-NATIVE-001",
        Severity::High,
        Confidence::High
    )));
    assert!(is_overrulable(&ext_finding(
        "MANIFEST-EXT-CLIPBOARD-001",
        Severity::Medium,
        Confidence::High
    )));
    assert!(is_overrulable(&ext_finding(
        "MANIFEST-EXT-MITB-001",
        Severity::Medium,
        Confidence::High
    )));
    assert!(!is_overrulable(&ext_finding(
        "MANIFEST-EXT-DEBUGGER-001",
        Severity::Critical,
        Confidence::High
    )));
    assert!(!is_overrulable(&ext_finding(
        "MANIFEST-EXT-CSP-001",
        Severity::High,
        Confidence::High
    )));
    assert!(!is_overrulable(&ext_finding(
        "MANIFEST-EXT-EXTCONN-001",
        Severity::High,
        Confidence::High
    )));

    let verdict = |broad: f64, behaviour: f64| UnitVerdict {
        outcome: Outcome::Uncertain,
        parts: 1,
        parts_sent: 1,
        failed_requests: 0,
        max_broad: Some(broad),
        max_behaviour: Some(behaviour),
        suspect_code: None,
    };
    let manifest_slice = SuspiciousSlice {
        id: "ext-manifest-manifest.json".into(),
        file_path: "manifest.json".into(),
        language: "json".into(),
        trigger_reason: String::new(),
        sources: Vec::new(),
        sinks: Vec::new(),
        start_line: 1,
        end_line: 10,
        code: String::new(),
    };
    let api_slice = SuspiciousSlice {
        id: "ext-api-cookies-1-12".into(),
        file_path: "background.js".into(),
        language: "javascript".into(),
        trigger_reason: String::new(),
        sources: Vec::new(),
        sinks: Vec::new(),
        start_line: 1,
        end_line: 30,
        code: String::new(),
    };
    let mut u_manifest = unit();
    u_manifest.id = manifest_slice.id.clone();
    u_manifest.file_path = "manifest.json".into();
    let mut u_api = unit();
    u_api.id = api_slice.id.clone();
    u_api.file_path = "background.js".into();

    let findings = [ext_finding(
        "MANIFEST-EXT-COOKIES-001",
        Severity::High,
        Confidence::High,
    )];
    let slices = [manifest_slice, api_slice];
    let units = [u_manifest, u_api];

    // Benign: both manifest.json and background.js chrome.cookies call site are quiet.
    let quiet_round = RoundResult {
        verdicts: vec![verdict(0.02, 0.1), verdict(0.03, 0.2)],
        ..RoundResult::default()
    };
    assert_eq!(
        overruled_findings(
            &findings,
            &slices,
            &units,
            &quiet_round,
            &[],
            &RoundResult::default()
        ),
        vec![0]
    );

    // Benign with behaviour trigger (e.g. chrome.cookies triggers behaviour=0.85 while broad=0.04):
    // single-model overruled_findings holds, but two-model consensus_overruled_findings clears it
    // once the generative auditor clears the uncertain slice.
    let behaviour_round = RoundResult {
        verdicts: vec![verdict(0.02, 0.1), verdict(0.04, 0.85)],
        ..RoundResult::default()
    };
    assert!(overruled_findings(
        &findings,
        &slices,
        &units,
        &behaviour_round,
        &[],
        &RoundResult::default()
    )
    .is_empty());
    assert_eq!(
        consensus_overruled_findings(
            &findings,
            &slices,
            &units,
            &behaviour_round,
            &["ext-api-cookies-1-12".to_string()]
        ),
        vec![0]
    );

    // Malicious: manifest.json is quiet, but background.js chrome.cookies call site has high doubt
    // -> finding MUST NOT be overruled by either single-model or consensus path.
    let malicious_round = RoundResult {
        verdicts: vec![verdict(0.02, 0.1), verdict(0.85, 0.95)],
        ..RoundResult::default()
    };
    assert!(overruled_findings(
        &findings,
        &slices,
        &units,
        &malicious_round,
        &[],
        &RoundResult::default()
    )
    .is_empty());
    assert!(consensus_overruled_findings(
        &findings,
        &slices,
        &units,
        &malicious_round,
        &["ext-api-cookies-1-12".to_string()]
    )
    .is_empty());
}
