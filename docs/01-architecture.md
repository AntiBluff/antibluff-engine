# Architecture

AntiBluff runs a deterministic multi-stage pipeline orchestrated by `antibluff-engine::ScanPipeline`.

## Stage-by-Stage Execution

### Stage 0 — Fetch & Unpack (`antibluff-fetch`)
- Resolves registry targets, URLs, or local files/directories into an `ExtractedArtifact`.
- **Registry downloaders:** npm (integrity-indexed), PyPI (prefers wheels over sdist), Homebrew (formula + SHA-256-verified GHCR bottle, or cask metadata), Chrome/Edge/Firefox extensions (strips CRX2/CRX3 headers), VS Code (VS Marketplace → Open VSX → Cursor gallery fallback), Cursor (GitHub/GitLab/Bitbucket tarballs), Raycast (`raycast/extensions` store monorepo or third-party GitHub repos), Neovim (GitHub/GitLab/Bitbucket tarballs), Obsidian (community registry cached 6h or GitHub repo), Oh My Zsh (`ohmyzsh/ohmyzsh` or third-party repo), Insomnia (npm wrapper), Figma (manifest-only API), ComfyUI (`api.comfy.org` registry slugs, GitHub custom-node repos, and direct workflow `.json`/`.png`/archive URLs).
- **ComfyUI referenced targets:** After scanning a ComfyUI workflow/artifact, `ScanPipeline` resolves and runs full Stages 0–4 on referenced custom-node repositories (`cnr_id`/`aux_id`) and sub-workflow URLs/paths (1 hop deep), merging findings, binaries, slices, and `ModelUsage` into the parent report.
- **Safe unpacking:** Rejects path traversal (`..`, root/prefix components), skips symlinks/hardlinks/devices, enforces per-file (128 MB) and per-archive (512 MB) quotas. Supports password-protected ZIPs via `ANTIBLUFF_ZIP_PASSWORD` (default `infected`) plus passwords harvested from package scripts. For local single-file archive targets (`fetch_local`), recursively unpacks nested `.zip`/`.whl`/`.tgz`/`.tar.gz` and disguised ZIP archives up to depth 2.
- **Classification & inventory:** Identifies `FileKind` via magic bytes first (Mach-O, ELF, PE, WASM, archives — including comment-cloaked archives at offsets `1..=8`), then filename/extension, then shebang/syntax heuristics. Inventories files (following file symlinks, never directory symlinks) and discovers declared dependencies (`package.json`, `requirements.txt`).
- **Fail-closed guard:** Remote registry targets yielding 0 deliverable files bail as inconclusive.
- **On-device metadata lookup:** For local paths when `enable_registry_metadata` and `enable_static` are on, infers npm/PyPI identity from manifests and fetches registry metadata only (no tarballs).

### Stages 1 & 2 — CVE & Static Analysis (Parallel)
`ScanPipeline` runs Stage 1 (`tokio::spawn`) and Stage 2 (`tokio::task::spawn_blocking`) concurrently, then merges findings in deterministic order (CVE first, then static).
- **Stage 1 (`antibluff-cve`):** Queries local `CveRepository` mirror first, falling back to OSV.dev (`querybatch` in chunks of 100 + `vulns/<id>` at concurrency 8). Scans direct targets, concrete declared dependencies, non-concrete range dependencies for open-ended `MAL-*` advisories (up to 400), fingerprinted embedded JS libraries, and Homebrew cross-ecosystem CVE probes.
- **Stage 2 (`antibluff-static`):** Parallel per-file analysis via `rayon` (largest files first, merged in archive order) running YARA on raw bytes, encoding normalization, deobfuscation/steganography, and Tree-sitter AST taint, followed by cross-file taint, manifest audits, plugin analyzers, AI skill-file checks, 2-layer trusted-provider de-escalation, and artifact-level entrypoint fallback slicing.

### Stage 3 — Native Binary Reversing (`antibluff-binary`)
- Runs `goblin` structural/import/string/entropy/compressed-payload triage on `NativeMachO`, `NativeElf`, and `NativePe` files (skipping nested `node_modules/` binaries when non-`node_modules` code exists, `sdist/` when `wheel/` exists, Python `.dylibs/`/`.libs/`, tests, `.o` files, and duplicate SHA-256s).
- Conditionally escalates up to `max_ghidra_binaries` files (`<= 16 MB`) to headless Ghidra (`analyzeHeadless` + `AntiBluffDecompile.java`) when triage flags a finding, combined exec+net imports, RWX segments, or high-risk strings.

### Stage 3b — Provenance & Release Diff
Runs when `enable_static` is enabled:
1. Evaluates registry metadata (`PROVENANCE-NEW-PACKAGE-001`, `PROVENANCE-PUBLISHER-CHANGE-001`, `PROVENANCE-HOOK-INTRODUCED-001`).
2. If any strong finding (`>= High` severity, `>= Medium` confidence) exists, fetches the **previous** release, runs static + triage-only binary analysis, and diffs files to flag newly introduced indicators or suppress long-standing ones.
3. If strong findings remain, fetches an **established** release (`>= 30 days` old, distinct from previous) to suppress unchanged long-standing findings.
4. Unless publisher changed, applies established-placeholder and verified-year-old-release de-escalations, then re-checks provenance corroboration.

### FileKind Stamping & Curated Channel De-escalation
- Stamps `finding.file_kind` from the artifact inventory where missing.
- For remote `Homebrew` targets with `homebrew_core_verified = true` (official formula fetched + GHCR bottle SHA-256 verified when present, or official Homebrew cask `.rb` fetched), lowers heuristic findings (YARA, deobfuscator, AST, manifest, Goblin, Ghidra) to `Confidence::Low`. Advisories, LLM/Jev findings, and non-native-binary hard invariants stay untouched.

### Stage 4 — Semantic Audit (`antibluff-llm`)
Priority order:
1. **`hybrid`** — Runs when `--auditor hybrid` / `ANTIBLUFF_AUDITOR=hybrid` (both Jev and Agent enabled). Runs Jev first for fast screening and escalates uncertain/mid-band packages (or trusted-provider Jev flags without static corroboration) to `AgentAuditor` with Jev's per-unit probability scores attached (see [06-agent-auditor.md](06-agent-auditor.md)).
2. **`agent`** — Runs when `--auditor agent` / `ANTIBLUFF_AUDITOR=agent` and either a non-CVE finding exists or an unverified zero-finding package triggers the non-scoring capability/purpose-mismatch referral gate (see [06-agent-auditor.md](06-agent-auditor.md)).
3. **`jev`** — Default when `SARVAM_API_KEY` / `JEV_API_KEY` (or OpenAI chat key/loopback) is set. Two-round Jev + optional add-only LLM escalation + corroboration/overruling (see [04-llm-audit.md](04-llm-audit.md)).
4. **`openai`** — Batched generative slice auditor with benign veto support (see [04-llm-audit.md](04-llm-audit.md)).
5. **`none`** — Skipped (`--no-llm` or no credentials configured).

### Finalization
Sorts findings by severity descending, computes deterministic `(risk_score, verdict)` via `ScanReport::compute_score_and_verdict`, and attaches stage `timings` and `usage` (`cpu_ms` via `getrusage`, `wall_ms`, and per-model token counts).

## Versioning, Caching & Determinism

- **`ENGINE_VERSION`:** `antibluff-engine/build.rs` hashes workspace `Cargo.toml` plus every crate except `antibluff-cli` (excluding dotfiles and top-level `tests/`, `benches/`, `examples/`, and `target/` directories; inline test files under `src/` are still hashed), producing `0.1.0+src.<16-hex>`.
- **Skills digest:** `ScanPipeline::skills_digest()` exposes the SHA-256 of loaded user skills for outer report cache keying.
- **On-disk caches** (under `ANTIBLUFF_CACHE_DIR`, default `<os_cache_dir>/antibluff/artifacts`):

| Cache | Backing Store | Capacity / Key |
|---|---|---|
| Extracted artifacts | Directory + `.antibluff_complete` + `.antibluff_inventory.json` | Integrity/SHA-256 indexed; inventory validated by count, size, mtime |
| Static per-file | `file-static.redb` (`ResultCache`) | 8,192 mem cap; keyed by `(content_sha, path, kind, is_hook, is_html_delivery, rules_version)` (`STATIC_LOGIC_EPOCH = "20"`) |
| Binary triage | `binary-triage.redb` (`ResultCache`) | 2,048 mem cap; keyed by `("goblin-v1", content_sha, path)` |
| Ghidra decompile | `ghidra_<sha>_<script_sha16>.json` | Keyed by binary SHA-256 + `AntiBluffDecompile.java` hash |
| Jev replay | `jev-replay.redb` | 4,096 mem cap; keyed by SHA-256 of wire request bytes |
| LLM replay | `llm-replay.redb` | 256 mem cap; keyed by request hash |
| Agent replay | `agent-replay.redb` | 512 mem cap; keyed by `(model, prompt_epoch, user_message, disprover_flag)`; only decisive `Cleared`/`Flagged` verdicts cached |
| OSV CVE/vulns | In-memory `TimedCache` | 8,192 entries each, 30-min TTL (`CVE_CACHE_SECS = 1800`); errors never cached |
| Obsidian registry | `index/obsidian_community.json` | 6-hour TTL, serves stale on non-2xx HTTP response |

`ResultCache` uses a process-global `redb` handle map. If another process holds the file lock, it degrades to memory-only without deleting the DB. Corrupted DBs are automatically recreated.

## Limits & Quotas

- **Archives:** 128 MB max single file, 512 MB max total unpacked bytes; local single-file archive targets unpack nested/disguised archives to depth 2.
- **HTTP fetch:** Max 10 redirects globally; npm and on-device registry metadata fetches use `send_with_retry` (up to 3 attempts on 429/5xx/network error; exponential backoff 250ms–4s on 429/5xx honoring `Retry-After`, 250ms delay on network errors), Homebrew GHCR bottles use 3 Range-resume attempts (2s sleep), and other fetchers do not retry.
- **Static & Binary:** AST full parse skipped >1.5 MB (uses 24 KB focus window); cross-file taint runs on 2–150 files (`<= 16 KB` each); Ghidra caps binaries at `<= 16 MB`, max 2 binaries/pkg, 25s (+15s wall grace), max 12 functions/binary.
- **OSV:** Batch size 100, concurrency 8, 30s timeout, max 400 range dependencies.
- **Stage 4:** Slice cap 6,000 chars; Jev chunks at 6,000 chars (300 overlap, max 100 parts); Agent caps at 16 rounds / 24 tool calls / 600s wall clock.

## Configuration Reference (Environment Variables)

| Category | Variable | Default | Purpose |
|---|---|---|---|
| **Fetch / Cache** | `ANTIBLUFF_CACHE_DIR` | `<os_cache>/antibluff/artifacts` | Cache root for extracts & `.redb` stores |
| | `ANTIBLUFF_FETCH_TIMEOUT_SECS` | `90` | Connect & read-stall timeout |
| | `ANTIBLUFF_FETCH_TOTAL_TIMEOUT_SECS` | `1800` | Total ceiling per download |
| | `ANTIBLUFF_FETCH_PREVIOUS` | `1` | Fetch previous/established releases (`0/false/no/off` disables) |
| | `ANTIBLUFF_ZIP_PASSWORD` | `infected` | Primary password for encrypted ZIPs |
| | `GITHUB_TOKEN` | — | Lifts GitHub API rate limit (OMZ, Cursor, Obsidian, Raycast, Neovim) |
| **Static / Rules** | `ANTIBLUFF_TRUSTED_PROVIDERS_DIR` | — | Override embedded trusted-provider JSON catalogs |
| | `ANTIBLUFF_SKILLS_DIR` | — | Directory of user detection skills |
| **Binary / Ghidra** | `ANTIBLUFF_GHIDRA_HEADLESS` | auto-discovered | Path to `analyzeHeadless` |
| | `GHIDRA_INSTALL_DIR` | auto-discovered | Ghidra install root |
| | `JAVA_HOME` | auto-discovered | JDK 21+ for Ghidra 11/12 |
| | `ANTIBLUFF_MAX_GHIDRA_BINARIES` | `2` | Max binaries decompiled per package |
| | `ANTIBLUFF_GHIDRA_TIMEOUT_SECS` | `25` | Per-binary Ghidra timeout |
| **Stage 4 Mode** | `ANTIBLUFF_AUDITOR` | `jev` (if keyed) | `jev`, `openai`, `agent`, or `hybrid` |
| **Jev** | `JEV_PROTOCOL` | `systemone` | `systemone` (Sarvam Prism) or `openai` (chat adapter) |
| | `JEV_BASE_URL` | `https://api.sarvam.ai/v2/systemone` | Endpoint (`https://api.openai.com/v1` for `openai` protocol) |
| | `JEV_API_KEY` / `SARVAM_API_KEY` / `OPENAI_API_KEY` | — | Auth key (`OPENAI_API_KEY` & keyless loopback apply only with `JEV_PROTOCOL=openai`) |
| | `JEV_MODEL` / `JEV_TEMPERATURE` | `sarvam-prism` / `0.0` | Decision model & temperature |
| | `JEV_CONCURRENCY` | `8` | In-flight Jev requests per process |
| | `JEV_MAX_SLICES` / `JEV_SWEEP_BUDGET_CHARS` | `LLM_MAX_SLICES` → `6` / `600000` | Round-1 slices & Round-2 sweep char budget (`0` = off) |
| | `JEV_TIMEOUT_SECS` / `JEV_ROUND_TIMEOUT_SECS` | `90` / `300` | Per-request and per-round timeouts |
| | `JEV_CORROBORATE_{STATIC,MANIFEST,LLM}_ABOVE` | `0.45` / `0.45` / `0.4` | Broad-score thresholds for corroboration (`1` disables) |
| | `JEV_OVERRULE_STATIC` | `1` | Allow Jev to lower cleared heuristic findings to `Low` |
| | `ANTIBLUFF_JEV_TRACE` / `ANTIBLUFF_JEV_DUMP_DIR` | — | Per-package JSONL trace / raw request dump dir |
| **Generative LLM** | `LLM_BASE_URL` / `LLM_MODEL` | `https://api.sarvam.ai/v2` / `deepseekv4.1-flash-1017` | Chat completions endpoint & model (fallback aliases: `ANTIBLUFF_LLM_*`) |
| | `SARVAM_API_KEY` | — | Auth key (or `--llm-key`; `localhost`/`127.0.0.1` allows keyless) |
| | `LLM_TEMPERATURE` / `LLM_MAX_SLICES` / `LLM_TIMEOUT_SECS` | `0.0` / `6` / `120` | Sampling, slice cap, request timeout |
| | `LLM_REASONING_EFFORT` / `LLM_MAX_TOKENS` | `none` / `8192` | Sarvam-only (`*sarvam.ai*`) reasoning effort & output token budget |
| **Agent** | `AGENT_BASE_URL` / `AGENT_API_KEY` / `AGENT_MODEL` | `ANTIBLUFF_AGENT_*` → `LLM_*` / `OPENAI_API_KEY` / `SARVAM_API_KEY` / `gpt-4o` | Tool-calling endpoint, key, model (loopback allows keyless) |
| | `AGENT_TEMPERATURE` | `LLM_TEMPERATURE` → `0.0` | Sampling temperature (`0..=2`; out-of-range falls back to `0.0`) |
| | `AGENT_MAX_ROUNDS` / `AGENT_MAX_TOOL_CALLS` | `16` / `24` | Per-package turn & tool budgets |
| | `AGENT_DISPROVER` / `AGENT_CONTEXT_CHAR_BUDGET` | `true` / `48000` | Fresh-context disprover toggle (`0`/`false`/`off`/`no` disables) / compaction budget (min `8000` bytes) |
| | `AGENT_TIMEOUT_SECS` / `AGENT_TOTAL_TIMEOUT_SECS` | `LLM_TIMEOUT_SECS` → `120` / `600` | Per-request & total loop timeouts |
| | `AGENT_REASONING_EFFORT` / `ANTIBLUFF_AGENT_TRACE` | `LLM_REASONING_EFFORT` → omitted (`default` forces omit) / — | Reasoning effort override / atomic JSONL trace file (uncached runs) |
| **Logging** | `RUST_LOG` | `warn` | Tracing filter (`error`, `warn`, `info`, `debug`, `trace`) |

Fallback aliases also read by config loaders: `ANTIBLUFF_LLM_BASE_URL`, `ANTIBLUFF_LLM_MODEL`, `ANTIBLUFF_LLM_TEMPERATURE`, `ANTIBLUFF_LLM_MAX_SLICES`, `ANTIBLUFF_LLM_TIMEOUT_SECS`, `ANTIBLUFF_AGENT_BASE_URL`, and `ANTIBLUFF_AGENT_API_KEY`.
