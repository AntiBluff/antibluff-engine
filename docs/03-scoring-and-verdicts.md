# Scoring & Verdicts

`ScanReport::compute_score_and_verdict` (`antibluff-core/src/models/scoring/verdict.rs`) maps a slice of `Finding`s to a deterministic `(risk_score: 0..=100, RiskVerdict)`.

## 1. Per-Finding Points

$$\text{points} = \left\lfloor \frac{\text{severity\_weight} \times \text{confidence\_multiplier}}{100} \right\rfloor$$

| Severity | Weight | SARIF Level | | Confidence | Multiplier |
|---|---:|---|---|---|---:|
| `CRITICAL` | 60 | `error` | | `HIGH` | 100% |
| `HIGH` | 35 | `error` | | `MEDIUM` | 75% |
| `MEDIUM` | 18 | `warning` | | `LOW` | 40% |
| `LOW` | 8 | `note` | | | |
| `INFO` | 2 | `note` | | | |

## 2. Computation Steps

1. **Deduplication:** Findings are deduplicated by `(rule_id, title)`.
2. **Diagnostic skip:** Pure health markers never score or affect verdicts: `OSV-SCAN-INCOMPLETE-001`, `AGENT-AUDIT-INCOMPLETE-001`, `MANIFEST-EXTRACT-INCOMPLETE-001`.
3. **Vulnerability bucket (`EvidenceClass::Vulnerability`):**
   - Findings with `file_path` starting with `manifest/dependencies` or title containing `(bundled/declared dependency)` count at **50% weight** (`pts / 2`).
   - Summed into `cve_total`.
   - `effective_cve_score = cve_total` if a hard invariant or a `High`-confidence strong finding exists; otherwise **capped at `30`**. (Bugs alone cannot produce a blocking malware verdict.)
4. **Behavioral bucket (per-rule diminishing returns):**
   - Grouped by `rule_id` and sorted descending by points.
   - Top **2** instances contribute **100%** to `behavioral_total`; all additional instances contribute **25%** (`p / 4`).
   - `confident_total` sums only those findings among each rule's overall top 2 highest-scoring instances (`idx < 2`) that also have `confidence >= Medium`. (`Low`-confidence findings never contribute to `confident_total`, though a high-point `Low`-confidence instance can still occupy a top-2 slot.)
5. **Strong findings:** A non-vulnerability finding with `severity >= High && confidence >= Medium` adds its `EvidenceClass` to `strong_classes`. If `confidence == High`, it also sets `has_confident_strong_finding`.
6. **Final score:** `score = (behavioral_total + effective_cve_score).min(100)`.

## 3. Evidence Classes (13)

`EvidenceClass` prevents one repeated heuristic from corroborating itself:

| Class | Sources |
|---|---|
| `Vulnerability` | `KnownCve`, `ZeroDayVulnerability` |
| `MaliciousAdvisory` | `OSV-MAL-*`, `ThreatCategory::MaliciousAdvisory` |
| `HardInvariant` | Any non-`Vulnerability`, non-`MaliciousAdvisory` finding passing `is_hard_invariant` |
| `InstallHook` | `MANIFEST-NPM-HOOK-001`, `MANIFEST-CLAUDE-HOOK-001` (lifecycle hooks), `MANIFEST-PYPI-PTH-001`, `AST-INSTALL-EXEC-001`, `AST-TOPLEVEL-EXEC-001` |
| `Obfuscation` | `DEOBF-*` (non-hard) |
| `CredentialExfiltration` | `AST-TAINT-EXFIL-001`, `AST-PARAM-EXFIL-001`, `YARA-CRED-001`, `YARA-EXFIL-001`, `COMFYUI-SECRET-LEAK-001`, `COMFYUI-NODE-WEB-EXFIL-001` |
| `CodeExecution` | `AST-TAINT-RCE-001`, `AST-DYNAMIC-IMPORT-001`, `AST-PROTOTYPE-POLLUTION-001`, `YARA-C2-001`, `YARA-PERSIST-001`, other `YARA-*`, `COMFYUI-PATH-TRAVERSAL-001`/`CODE-EXEC-NODE`/`REMOTE-URL`/`XSS-INJECTION`/`NODE-*`, and non-exfil/non-obfuscation/non-hook `AST-*`/`OMZ-*` (`AST-*`/`OMZ-*` with `CredentialExfiltration`, `BackdoorObfuscation`, or `AST-*` `InstallHookExecution` map to their respective classes) |
| `BinaryCapability` | `BIN-*`, `GHIDRA-*`, and YARA hits inside native binaries |
| `ManifestAnomaly` | Other `MANIFEST-*` rules, `COMFYUI-CUSTOM-NODE-RISK-001`, `COMFYUI-UNSAFE-DESER-001`, `COMFYUI-NODE-ENV-MUTATION-001`, and LLM findings on manifest paths |
| `ExtensionPermission` | `MANIFEST-EXT-*`, `MANIFEST-OBSIDIAN-*`, `MANIFEST-FIGMA-*` |
| `LlmVerified` | `LlmSemanticAuditor` / `LLM-AUDIT-*` at `Confidence::High` on code (or non-overlapping) |
| `Provenance` | `PROVENANCE-*` |
| `Other` | Fallback (including `NVIM-*` plugin rules, which currently fall through to `Other`) |

**Contextual class rules (`evidence_class_in_context`):**
- YARA hits inside native binaries collapse into `BinaryCapability` so they do not act as a second class alongside `BIN-*`/`GHIDRA-*`.
- LLM findings on manifest files map to `ManifestAnomaly`.
- LLM findings below `High` confidence that overlap a static finding (same file & line range) inherit the static finding's class, preventing self-corroboration.

## 4. Verdict Bands

| Verdict | Condition | Score Behavior |
|---|---|---|
| `MALICIOUS_OR_CRITICAL` | `has_hard_invariant` **OR** `strong_classes.len() >= 2` | `0..=100` (unbounded within cap) |
| `SUSPICIOUS` | `!strong_classes.is_empty()` **OR** `confident_total >= 35` | `0..=100` |
| `LOW_RISK` | `confident_total > 0` **OR** `effective_cve_score > 0` | Capped at **`34`** |
| `CLEAN` | Otherwise (including when all findings are `Low` confidence) | Forced to **`0`** |

In evaluation and blocking integrations, `SUSPICIOUS` and `MALICIOUS_OR_CRITICAL` are treated as **blocked**.

### Hard Invariants (`is_hard_invariant`)
Require `confidence != Low` and force `MALICIOUS_OR_CRITICAL` alone:
- `OSV-MAL-*` / `MaliciousAdvisory` on the target package itself (excludes `(bundled/declared dependency)`).
- `YARA-REV-001`, `YARA-MINER-001`, `DEOBF-STEGO-001` at `severity >= High`.
- `DEOBF-TROJAN-001`, `MANIFEST-IDENTITY-MISMATCH-001`, `DEOBF-B64-001`, `DEOBF-HEX-001`, `DEOBF-CHARCODE-001`, `DEOBF-ROT-AES-001` at `severity == Critical`.

## 5. Calibrated De-escalations

AntiBluff **never deletes** findings during de-escalation; it caps or lowers `confidence` (typically to `Low`, appending an explanatory tag) so analysts keep full audit visibility while `CLEAN`/`LOW_RISK` verdicts stay accurate:

- **Non-delivery file roles** (`TestOrFixture`, `DocumentationOrExample`, `DevOrReleaseTooling`, `VendoredDependency`): capped at `Medium/Medium`.
- **Trusted providers (Layer 2):** Operational AST/hook/permission findings lowered to `Low` when Layer-1 hard gate is clean.
- **Provenance maturity:** Long-standing unchanged findings (`>= 30d`, `>= 3` versions) have their confidence lowered to `Low`, except `CredentialExfiltration` findings which are tagged (`UNCHANGED_CREDENTIAL_MARK`) and deferred to Stage 4 Jev; established placeholders and verified year-old releases (requiring no `PROVENANCE-PUBLISHER-CHANGE-001`) lower eligible non-hard findings to `Low` while preserving install hooks and credential exfiltration.
- **Verified Homebrew Core:** Heuristic engine findings lowered to `Low`; advisories, LLM/Jev, and non-binary hard invariants preserved.
- **Stage 4 overrides:** Jev static overruling, LLM benign vetoes, and Agent `Cleared` verdicts lower eligible heuristic findings to `Low`. Hard invariants, advisories, and CVEs are never cleared; `ZeroDayVulnerability`, structural shape rules (`MANIFEST-HOLLOW-PKG-001`, `MANIFEST-IDENTITY-MISMATCH-001`, `MANIFEST-NPM-PHANTOM-DEP-001`, `MANIFEST-NPM-URLDEP-001`, `MANIFEST-OPAQUE-ENTRYPOINT-001`), and `High`/`Critical` findings on unreadable large files (`> 16 MiB` text / `> 64 MiB` binary) are protected from clearing in agent mode (Jev `is_overrulable` filters by engine/rule, and standalone LLM `apply_benign_vetoes` skips only `OsvCve`, `LlmSemanticAuditor`, and hard invariants).

## 6. Report Identity & SARIF

- **Equivalence fingerprint (`ScanReport::equivalence_fingerprint`):** Drops `scanned_at`, `timings`, `usage`, and `cache_hit` so two scans can be compared byte-for-byte in `antibluff bench-corpus compare`.
- **SARIF v2.1.0 (`antibluff-core::sarif::to_sarif` / `to_sarif_runs`):** Emits a SARIF 2.1.0 document (one `run` per scanned `ScanReport`) with deduplicated `rules` (including `defaultConfiguration.level`, `help`, `security-severity`, `precision`, and normalized `external/cwe/cwe-*` tags), `results` with `ruleIndex`, normalized physical file/line locations, optional snippets, deterministic `partialFingerprints.primaryLocationLineHash`, `automationDetails`, `invocations`, and run/result `properties` carrying target metadata, verdict, `confidence`, `cve_ids`, `cwe_ids`, and `remediation`.
