# Stage 4 — LLM Audit (`jev` & `openai`)

Stage 4 runs the semantic auditor selected by `--auditor` / `ANTIBLUFF_AUDITOR` (`jev`, `openai`, `agent`, or `hybrid`; disable Stage 4 with `--no-llm`). Runtime priority order is: **`hybrid`** (Jev screening → Agent escalation) → **`agent`** → **`jev`** (default when keyed or configured on loopback with `JEV_PROTOCOL=openai`) → **`openai`** (requires non-empty slices) → **`none`** (when `--no-llm` or no credentials/loopback endpoint configured). For `agent` and `hybrid` modes, see [06-agent-auditor.md](06-agent-auditor.md).

## 1. Jev Mode (`antibluff-llm::jev`, `antibluff-engine::jev_stage`)

**Jev** queries **Sarvam TypeSafe System One** (`JEV_PROTOCOL=systemone`, default; `JEV_BASE_URL=https://api.sarvam.ai/v2/systemone`, `JEV_MODEL=sarvam-prism`), a probability-only classifier that returns calibrated yes/no probabilities (`{"answers": {id: {"noul": p}}}`) without free-form text. It also supports an OpenAI-compatible chat adapter (`JEV_PROTOCOL=openai`, plus aliases `openai-chat`, `chat`, `chat-completions`; default `JEV_BASE_URL=https://api.openai.com/v1` with `/chat/completions` auto-appended, `JEV_TEMPERATURE=0.0` auto-retried without `temperature` on HTTP 400, uncalibrated self-reported probabilities). Auth key precedence is `JEV_API_KEY` → `SARVAM_API_KEY` → `OPENAI_API_KEY` (only under `JEV_PROTOCOL=openai`); `JEV_PROTOCOL=openai` also allows keyless operation on loopback URLs (`localhost`, `127.0.0.1`, `::1`), whereas `systemone` always requires an API key.

### 11 Built-in Questions (`jev/questions.rs`)
- **7 malicious behaviors:** `opens_remote_shell`, `sends_secrets_out`, `downloads_and_runs_code`, `runs_hidden_payload`, `sends_host_info_out`, `contacts_unrelated_host`, `installs_persistence`.
- **2 context signals:** `acts_at_install_time`, `unrelated_to_declared_purpose`.
- **1 weakness (logged, unused in verdict):** `unsafe_input_to_sink`.
- **1 broad verdict (`BROAD`):** `malicious_overall`.

Questions can be reordered, disabled, reworded, or extended via `JevQuestionArrangement` / `JevQuestionOverrides` (or user skills `questions.json`).

### Chunking & Two-Round Execution
- **Chunking:** Units split at `6,000` chars with `300`-char overlap (max `100` parts; larger files send first 50 + last 50 and mark truncated).
- **Round 1 (Slices):** Audits top `JEV_MAX_SLICES` (falls back to `LLM_MAX_SLICES` / `ANTIBLUFF_LLM_MAX_SLICES`, default `6`) ranked slices. Full file contents (`<= 1.5 MB`) are restored for truncated entrypoint, packed, and lifecycle-hook slices.
- **Round 2 (Sweep):** Runs if `JEV_SWEEP_BUDGET_CHARS > 0` (default `600,000`), Round 1 did not flag `Malicious`, and either Round 1 was `Benign` (without guards) or the package is not already blocked by static findings (after tentatively lowering `unchanged_credentials` when `round1_unalarmed`) or is `round1_undoubted`. Audits unsliced non-empty code files (`<= 1.5 MB`, excluding `.d.ts`/`.d.mts`/`.d.cts`/`.map`, already `>= 90%` shown, vendored `node_modules/` unless strong-linked, or files lacking capability markers), ranked `strong_static_linked` first, then capability score across 7 signal groups, breaking ties by smaller size.

### Decision Cuts (`jev/decide.rs`)
Thresholds: `YES = 0.7`, `CLEAR = 0.15`, `FLAG_FLOOR = 0.5`.

| Unit Outcome | Condition | Finding Emitted |
|---|---|---|
| **Malicious** | `broad >= 0.7` **OR** (`any behavior >= 0.7 && broad > 0.5`) | `JEV-AUDIT-<CLASSIFICATION>` (max 12/round). Strength `>= 0.9` → `High` conf; else `Medium`. Shared libs (`.so`/`.pyd`/`.dylib`/`.node`/`.dll`) & manifests capped at `Medium/Medium`. |
| **Benign** | `broad <= 0.15 && fired.is_empty() && !strong_static_linked && !truncated` | None |
| **Uncertain** | Everything else (including failed requests) | None (eligible for escalation / corroboration) |

### Package Outcomes (`timings["jev_outcome_code"]`)
`NeverAsked (0)`, `Cleared (1)`, `Escalated (2)`, `Flagged (3)`.

Package guards forbid `Cleared` if any strong non-CVE static finding or npm install anomaly (missing/empty hook target, out-of-registry dep) exists.

### Escalation, Corroboration & Overruling
1. **Escalation (`Escalated` + `LlmAuditor` enabled):** Calls `LlmAuditor::audit_slices_add_only` with `all_slices` plus `Uncertain` swept files (full if `<= 16,000` bytes, else `2,000`-byte head + suspect chunk unless the file starts with the suspect chunk), prioritizing `Uncertain` units (`preferred`). Skips standalone `apply_benign_vetoes`, though two-model consensus overruling below can still lower `Medium`-confidence heuristic findings when escalation returns 0 findings and Jev is undoubted.
2. **Corroboration (`JEV-AUDIT-CORROBORATED`, `High/Medium`, CWE-506):** Fires on `Escalated` packages (not already blocking) when Jev doubt on non-long-standing files agrees with a second signal:
   - *Generative LLM:* a non-CVE/non-ZeroDay generative LLM finding with `severity >= Medium` where either `conf >= Medium`, OR (`conf == Low` and `broad > JEV_CORROBORATE_LLM_ABOVE` (`0.4`) or `behavior >= 0.6 && broad >= 0.3`).
   - *Static finding:* `>= Medium` sev/conf (excluding native build hooks and `ROLE_CAPPED_MARK`), requiring `broad > JEV_CORROBORATE_MANIFEST_ABOVE` (`0.45`) for manifest hooks/anomalies or `broad > JEV_CORROBORATE_STATIC_ABOVE` (`0.45`) for code/binary findings. Verified trusted publishers raise both floors to `0.6`.
3. **Static overruling (`JEV_OVERRULE_STATIC=1`, default on):** Lowers eligible heuristic findings (`AstTaint`, `Deobfuscator`, `YaraSignature`; never hard invariants, `xattr`/quarantine, High `YARA-EXFIL-001`, OAST/worm/phishing AST rules, or native binaries) to `Low` when all Round-1 and Round-2 units are undoubted (`!truncated && failed == 0 && max_broad <= 0.15`) and linked units have `max_behavior < 0.7`. Consensus overruling also lowers `Medium`-confidence findings when Jev is undoubted and the escalation LLM returns 0 findings.
4. **Unchanged credentials:** When `JEV_OVERRULE_STATIC` is enabled, lowers non-hard `UNCHANGED_CREDENTIAL_MARK` findings whose slice/file was read in Round 1 or Round 2 to `Low` when both rounds have `failed == 0 && max_broad <= 0.3`.
5. **Post-caps:** Verified trusted publishers without strong static findings lower Round-1/Round-2 `JEV-AUDIT-*` flags to `Low` (`JEV-AUDIT-CORROBORATED` is not lowered here and instead uses the `0.6` trusted corroboration floor). Model findings on vendored `node_modules/` without strong static on the same file lower to `Low`. `CredentialExfiltration` findings cap at `Medium/Medium` when all contacted hosts bind to the package's declared vendor apex.

### Resilience & Caching
- `Semaphore(JEV_CONCURRENCY)` (default `8`), per-request timeout `JEV_TIMEOUT_SECS` (default `90s`), per-round deadline `JEV_ROUND_TIMEOUT_SECS` (default `300s`), up to 6 total attempts (5 retries) on `429/529/500/502/503/504` with exponential backoff (`1s–30s`) and global `Retry-After` pause; 60s circuit breaker on `401/402/403`; 1 round-level retry pass for failed jobs (with a fresh round deadline).
- Replay cache: `jev-replay.redb` (4,096 cap, SHA-256 of wire bytes).
- Debug hooks: `ANTIBLUFF_JEV_TRACE` (single JSONL file path where each audited package appends one JSON line) and `ANTIBLUFF_JEV_DUMP_DIR` (raw request bodies).

## 2. Generative Auditor (`openai` mode, `antibluff-llm::auditor`)

OpenAI-compatible batched slice auditor (default: Sarvam `https://api.sarvam.ai/v2`, `/chat/completions` auto-appended on `/v1`..`/v4`, `/v1beta/openai`, `/openai`; `deepseekv4.1-flash-1017`, `LLM_TEMPERATURE=0.0`, `LLM_TIMEOUT_SECS=120`). Auth reads only `SARVAM_API_KEY` or `--llm-key` (never `OPENAI_API_KEY`), with keyless operation allowed when `LLM_BASE_URL` contains `localhost` or `127.0.0.1`. `LLM_REASONING_EFFORT` (default `none`) and `LLM_MAX_TOKENS` (default `8192`) are sent only on Sarvam URLs (`*sarvam.ai*`) and omitted on non-Sarvam endpoints.

- Ranks slices by `(linked finding severity desc, exact-tier vs vector_sim, discovery order)`, caps each slice at `6,000` chars, and sends up to `LLM_MAX_SLICES` (default `6`) with project context (ecosystem trust model, inferred project type, registry reputation note, and vendor-binding note).
- Emits `LLM-AUDIT-<CLASSIFICATION>` (manifest slices capped at `Medium` severity).
- In standalone `openai` mode, applies `apply_benign_vetoes` (`min_confidence = Medium`) to downgrade heuristic findings on benign slices to `Low` (never touches `OsvCve`, `LlmSemanticAuditor`, or hard invariants), then re-checks provenance corroboration.
- Replay cache: `llm-replay.redb` (256 cap, keyed by SHA-256 of the serialized JSON request body). Up to 4 HTTP attempts in standalone mode (3 outer batch attempts × up to 4 inner HTTP attempts = up to 12 in add-only escalation).

## 3. Parity Harness (`crates/antibluff-llm/tests/jev_parity.rs`)

Pins Stage-4 Jev behavior against fixtures (`jev_decide.json`, `jev_parts.json`, `jev_request_single.json`, `jev_request_part.json`) for byte-exact wire requests, chunking boundaries, and decision-table cuts.
