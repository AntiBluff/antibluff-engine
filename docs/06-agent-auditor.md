# Stage 4 `agent` Mode — Agentic Deep Auditor

`agent` mode (`--auditor agent` / `ANTIBLUFF_AUDITOR=agent`) replaces Jev with a high-recall, tool-calling LLM auditor (`antibluff-llm::agent` + `antibluff-engine::agent_stage`) that inspects artifacts directly before adjudicating. `hybrid` mode (`--auditor hybrid` / `ANTIBLUFF_AUDITOR=hybrid`, requiring both Jev and Agent configured or else falling back to a single auditor) routes through Jev Rounds 1–2 (skipping `agent_referral` / `agent_capability_referral`) and escalates to `AgentAuditor` when `JevPackageOutcome::Escalated` (uncertain units, round-1 guards, or sweep failure) OR `JevPackageOutcome::Flagged` on a verified trusted provider whose static findings do not independently reach `SUSPICIOUS`/`MALICIOUS_OR_CRITICAL`. Hybrid escalation attaches up to `20` per-unit Jev score rows, sets `timings["hybrid_agent_escalated"] = 1`, and replaces both generative LLM escalation and `JEV-AUDIT-CORROBORATED`.

## Pipeline Position & Referral Gates

Runs at Stage 4 after Stages 0–3b and curated-channel de-escalation:
- **Static-finding referral (`agent_referral`):** Fires whenever **at least one** finding has `category != KnownCve`.
- **Non-scoring capability / purpose-mismatch referral (`agent_capability_referral`):** For zero-finding, **unverified-publisher** packages (`trusted_provider == None`), scans non-vendored source files (`<= 2 MiB`, excluding `.d.ts`/`.map`/tests) via `jev_inputs::capabilities` and refers (up to `8` pointers) when any file hits **`capability_score >= 5`** (e.g., `execution + decoding`, `execution + network`, `network + secrets/host_details`) or exhibits a **purpose-vs-capability mismatch** (pure-computation/validator/parser/UI package carrying `execution`, `persistence`, or covert `network` combos). Adds zero static risk score; verified trusted providers and pure-utility zero-finding packages still short-circuit (`agent_referral = 0`, zero LLM calls).

## Read-Only Toolset (`ArtifactToolset`)

All tools execute via `spawn_blocking` and resolve paths strictly through `artifact.files` inventory (blocking absolute paths, `..`, and blind joins).

| Tool | Purpose & Caps |
|---|---|
| `list_files` | Lists artifact files (cap `400` rows) |
| `read_file` | Reads text/code with encoding normalization (errors on `> 400` lines; truncates at `8,000` chars; supports `start_line`/`end_line` and `char_offset` for minified bundles; refuses binary kinds or `> 8 MiB`) |
| `search_files` | Regex search across files (cap `50` matches; skips files `> 16 MiB` and reports `skipped_large_files`; match-centered previews for minified lines; optional `include_binary`) |
| `read_manifest` | Reads auto-detected top-level manifest (cap `6,000` chars; refuses `> 8 MiB`) |
| `decode_payload` | Runs `deobfuscate::analyze_and_deobfuscate` on inline text or file `<= 2 MiB` (decoded cap `2,000` chars) |
| `yara_scan` | Re-runs embedded + skill YARA rules on one file (`<= 16 MiB`) |
| `binary_triage` | Runs `goblin_triage::triage_binary` on a native binary (`<= 64 MiB`) |
| `binary_strings` | Extracts ASCII strings (`<= 64 MiB`, `min_len >= 4`, default `5`, cap `80`, optional regex filter) |
| `ghidra_decompile` | Runs cached headless Ghidra on native binary `<= 16 MiB` (respects `max_ghidra_binaries` & `ghidra_timeout_secs`; up to 6 sink functions × 2k chars C) |
| `get_static_details` | Returns non-`KnownCve` static findings (cap `30`; `description` `600` chars, `evidence_snippet` `400` chars; optional `file_path`/`rule_id` filters) and extracted slices (cap `12`: `sources`, `sinks`, `trigger_reason`, `code_preview` `1,200` chars) |
| `extract_network_and_exec_ioc` | Scans non-vendored text files (`<= 16 MiB`, reporting `skipped_large_files`), deduplicates hosts, anomaly-ranks suspicious/webhook/raw-IP/non-vendor URLs first (cap `500` URLs / `200` raw IPs), and checks `all_urls_bind_to_declared_vendor` |
| `inspect_startup_hooks` | Lists npm lifecycle scripts, Python `.pth` auto-exec hooks & `setup.py` `cmdclass`, and VS Code `activationEvents` |
| `trace_imports_and_calls` | Lists imports/requires in a text source file (`<= 16 MiB`, refuses binaries) and up to `20` referencing files (skips `referenced_by` for `index`/`__init__`) |
| `inspect_dependencies` | Lists up to `100` declared dependencies, flagging circular self-deps, non-registry URL/git specs, and platform-binary companions |
| `rank_bundle_closures` | Scans 100% of a large JS/TS bundle (`<= 16 MiB`, never skipping `node_modules`/vendored modules) in `8,000`-char windows (`7,000` step), ranks closures by behavioral risk, and returns `top_k` (default `8`, clamped `1..=12`) excerpts (`1,600` chars) with `char_offset` |
| `load_skill` | Loads a user detection skill `SKILL.md` from memory (only advertised when skills are loaded; cap `5` calls/package) |

The `finish` tool schema is registered automatically in `tools`, and `tool_choice` is forced to `finish` when the tool-call budget or final round is reached (falling back to `"auto"` if an endpoint rejects forced `tool_choice`). Batched read-only tool calls in a single turn execute concurrently via `join_all`. Every successful tool output is wrapped in a per-run nonce fence (`<UNTRUSTED_ARTIFACT_DATA_<nonce>>...</UNTRUSTED_ARTIFACT_DATA_<nonce>>`) for data/instruction isolation.

## Verification Gates, Compaction & Fresh-Context Disprover

- **Pre-finish `Cleared` coverage gate:** When `High`/`Critical` clearable static finding paths exist (up to `6` required paths), rejects a `Cleared` verdict once with corrective feedback if any required path was not inspected or zero tool calls were spent; on a second failure, degrades to incomplete (`verdict = None`, `agent_outcome_code = 2`, static findings stand, `AGENT-AUDIT-CORROBORATED` does not fire).
- **Pre-finish `Flagged` grounding gate:** Verifies that every reported `file_path` resolves in `artifact.files` and quoted `evidence` matches lines in that file (or its decoded payload for files `<= 2 MiB`; binary files check `file_path` only). Rejects once on hallucinated paths/quotes (sharing a single per-package `gate_retried` budget with the `Cleared` gate while round/tool budgets remain; bypassed on prose `parse_finish_from_text` completions), then drops ungrounded findings; if all reported findings fail grounding, degrades to incomplete (`verdict = None`, `agent_outcome_code = 2`, static findings stand, `AGENT-AUDIT-INCOMPLETE-001` appended).
- **1-turn fresh-context Disprover (`AGENT_DISPROVER=1`, default on; `0`/`false`/`off`/`no` disables):** On `Flagged` verdicts without a hard static invariant, runs a stateless verifier with zero prosecutor chat history, showing only package metadata, manifest excerpt, and harness-extracted code windows. Disproved findings drop to `Low` confidence (`timings["agent_findings_disproved"]`).
- **Deterministic context compaction (`AGENT_CONTEXT_CHAR_BUDGET`, default `48000` UTF-8 bytes, min `8000`):** Pins the system prompt, referral summary, and last 4 messages verbatim while compacting older `role: "tool"` outputs `> 600` bytes into deterministic stubs.

## Budgets, Retries & Determinism

- **Budgets:** `AGENT_MAX_ROUNDS` (`16` assistant turns), `AGENT_MAX_TOOL_CALLS` (`24` tool executions), `AGENT_TIMEOUT_SECS` (`120s`/request), `AGENT_TOTAL_TIMEOUT_SECS` (`600s` wall clock). Exhausting tool calls returns a budget-exhausted message prompting `finish`.
- **Retries:** Up to `3` attempts on `429/500/502/503/504`. On HTTP 400 mentioning `temperature`, drops the field; on 400 mentioning `reasoning_effort`, retries with `"none"`; on 400 mentioning `tool_choice`, retries with `"auto"`.
- **Replay cache:** `agent-replay.redb` (cap `512`), keyed by `SHA-256(model || prompt_epoch(system_prompt, tool_definitions, skills_digest) || user_message || disprover_flag)`. Only decisive verdicts (`Cleared` / `Flagged`) are cached so transient API/timeout failures or `Uncertain` outcomes never poison replays.
- **Accounting & tracing:** Records `ScanUsage.agent` (`ModelUsage`: requests, input/output tokens). Set `ANTIBLUFF_AGENT_TRACE=<file>` to atomically append one JSONL trace per uncached (live) audited package (including `termination_reason`, `findings_disproved`, and per-call `trace_calls`; replay-cache hits return early before writing a trace).

## Verdict Merge (Full Adjudicator)

| Agent Verdict | Effect on Findings |
|---|---|
| **`Flagged` (3)** | Appends `AGENT-AUDIT-<CLASSIFICATION>` findings (`REVERSE_SHELL`, `CREDENTIAL_EXFILTRATION`, `REMOTE_CONTROL_C2` [default], `BACKDOOR_OBFUSCATION`, `PERSISTENCE`; floored to `High..=Critical` / `Medium..=High`, except shared libs & manifests capped at `Medium/Medium`). Applies context caps: vendored `node_modules/` without strong static on the same file → `Low`; vendor-bound `CredentialExfiltration` → `Medium/Medium`. |
| **`Cleared` (1)** | Lowers clearable heuristic and `PROVENANCE-*` findings to `Low` (`AGENT_CLEARED_MARK`), then re-checks provenance corroboration. **Never clears:** `KnownCve`, `MaliciousAdvisory`, `ZeroDayVulnerability`, `is_hard_invariant`, `MANIFEST-HOLLOW-PKG-001`, `MANIFEST-IDENTITY-MISMATCH-001`, `MANIFEST-NPM-PHANTOM-DEP-001`, `MANIFEST-NPM-URLDEP-001`, `MANIFEST-OPAQUE-ENTRYPOINT-001`, or `High`/`Critical` findings on files exceeding tool inspection caps (`> 16 MiB` text / `> 64 MiB` binary). |
| **`Uncertain` / error (2)** | Keeps all static findings unchanged and appends non-scoring `AGENT-AUDIT-INCOMPLETE-001` (`Low/Low`). When the model explicitly calls `finish("uncertain")` (not on API error/timeout) on an **unverified** package with `>= Medium`/`>= Medium` non-provenance static findings and no existing blocking finding, appends `AGENT-AUDIT-CORROBORATED` (`High`/`Medium`, `CWE-506`). |

## Configuration

Works with any OpenAI-compatible chat-completions endpoint supporting tool calling (OpenAI, OpenRouter, Sarvam, local Ollama on loopback with no key).

| Variable | Fallback / Default |
|---|---|
| `ANTIBLUFF_AUDITOR` | `agent` or `hybrid` (or pass `--auditor agent` / `--auditor hybrid`) |
| `AGENT_BASE_URL` | `ANTIBLUFF_AGENT_BASE_URL` → `LLM_BASE_URL` → `ANTIBLUFF_LLM_BASE_URL` → `https://api.openai.com/v1` |
| `AGENT_API_KEY` | `ANTIBLUFF_AGENT_API_KEY` → `OPENAI_API_KEY` → `SARVAM_API_KEY` (unneeded on loopback) |
| `AGENT_MODEL` | `LLM_MODEL` → `gpt-4o` |
| `AGENT_TEMPERATURE` | `LLM_TEMPERATURE` → `0.0` (valid `0..=2`; out-of-range env values fall back to `0.0`) |
| `AGENT_REASONING_EFFORT` | `LLM_REASONING_EFFORT` → omitted (set `default` to explicitly omit when `LLM_REASONING_EFFORT` is set; `none` recommended for reasoning models; `max_tokens=8192` on Sarvam URLs) |
| `AGENT_MAX_ROUNDS` / `AGENT_MAX_TOOL_CALLS` | `16` / `24` |
| `AGENT_DISPROVER` / `AGENT_CONTEXT_CHAR_BUDGET` | `true` (`0`/`false`/`off`/`no` disables) / `48000` bytes (min `8000`) |
| `AGENT_TIMEOUT_SECS` / `AGENT_TOTAL_TIMEOUT_SECS` | `LLM_TIMEOUT_SECS` → `120` / `600` |
| `ANTIBLUFF_AGENT_TRACE` | Unset (off) |
