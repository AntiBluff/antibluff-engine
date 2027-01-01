# AntiBluff

AntiBluff is a Rust supply-chain security scanner for packages, plugins, extensions, and local artifacts. It combines OSV advisories, static analysis, binary reversing, provenance diffing, and optional LLM/agentic auditing into a deterministic risk score (`0–100`) and verdict.

## Supported Ecosystems (14)

| Ecosystem | Target Prefix / Examples | Notes |
|---|---|---|
| npm | `npm:express@4.19.2`, `npmjs.com` URL | Supports exact versions, dist-tags, semver ranges |
| PyPI | `pypi:requests==2.31.0`, `pip:...`, `.whl` | Prefers wheels (`bdist_wheel`), falls back to sdist |
| Homebrew | `brew:tree`, `homebrew:jq` | Fetches formula + verified GHCR bottle, or cask metadata |
| Browser Extension | `ext:<id\|url>`, `extension:...`, `crx:...`, `.crx`, `.xpi` | Chrome Web Store, Edge Add-ons, Firefox AMO, direct URL |
| VS Code / VSIX | `vscode:<pub>.<name>[@ver]`, `vsix:...`, `vs:...`, `visualstudio:...`, `openvsx:...`, `.vsix` | Fallback chain: VS Marketplace → Open VSX → Cursor gallery |
| Cursor Plugin | `cursor:<owner>/<repo>[@ref]`, local folder | GitHub, GitLab, or Bitbucket plugin repositories |
| Raycast Extension | `raycast:<name\|owner/repo>`, `raycast.com/<author>/<name>` | Official `raycast/extensions` store monorepo or third-party repos |
| Neovim Plugin | `nvim:<owner>/<repo>[@ref]`, `neovim:...`, local folder | GitHub, GitLab, or Bitbucket plugin repositories |
| Obsidian Plugin | `obsidian:<id\|owner/repo>`, local folder | Community registry lookup or direct GitHub repo |
| Oh My Zsh | `omz:<plugin\|theme/<name>\|owner/repo>`, `ohmyzsh:...`, `oh-my-zsh:...`, `.plugin.zsh`, `.zsh-theme` | Built-in `ohmyzsh/ohmyzsh` plugins/themes or third-party repos |
| Insomnia Plugin | `insomnia:<pkg>[@ver]` | npm-backed plugin with `package.json.insomnia` checks |
| Figma Plugin | `figma:<id\|url>`, local folder | Remote fetch is manifest-only (`code_available = false`) |
| ComfyUI | `comfyui:<slug\|url\|owner/repo>`, `comfy:...`, `.json`, `.png`, local folder | Workflows, PNG metadata chunks, & custom nodes; also scans referenced packs/sub-workflows (1 hop) |
| Local Path | `./path/to/dir`, `./pkg.tgz`, `./ext.vsix` | Auto-sniffs plugin/package type; prefix + abs/`~` path forces ecosystem rules |

## Pipeline at a Glance

```text
Target ─▶ Stage 0: Fetch & Unpack (antibluff-fetch)
              ├─▶ Stage 1: OSV CVE & MAL-* Lookup (antibluff-cve)  [parallel]
              └─▶ Stage 2: Static Analysis (antibluff-static)      [parallel]
          ─▶ Stage 3: Native Binary Triage & Ghidra (antibluff-binary)
          ─▶ Stage 3b: Registry Provenance & Release Diff
          ─▶ Curated Channel De-escalation (verified Homebrew Core)
          ─▶ Stage 4: Semantic Audit — hybrid | agent | jev | openai (antibluff-llm)
          ─▶ Deterministic Scoring & Verdict (antibluff-core)
```

## Quickstart

```bash
# Build release binary
cargo build --release

# Verify local toolchain (YARA, Tree-sitter, Ghidra, Java, LLM config)
./target/release/antibluff doctor

# Scan targets (terminal output by default)
./target/release/antibluff scan npm:express@4.19.2 pypi:requests==2.31.0

# Static-only offline scan to JSON or SARIF
./target/release/antibluff scan ./my-pkg --no-osv --no-llm --no-ghidra -f json -o report.json
./target/release/antibluff scan ./my-pkg -f sarif -o report.sarif
```

`antibluff` auto-loads `./.env` (if present) before parsing flags, populating only unset environment variables. Use `--env-file <PATH>` to load another file.

## CLI Reference

### Global Flags

- `--env-file <PATH>` — Load environment variables from a custom `.env` file.
- `-v, --verbose` — Set default log filter to `info` (default: `warn`; overridden by `RUST_LOG`). Logs write to `stderr`.

### Subcommands

| Command | Purpose |
|---|---|
| `antibluff scan <TARGETS...>` | Scan one or more targets. |
| `antibluff doctor` | Check `.env`, cache dir, YARA rules, Tree-sitter grammars, Ghidra/Java, and Stage-4 configs. |
| `antibluff rules` | List all compiled YARA rules and built-in static/binary/provenance rules. |
| `antibluff bench-corpus run --targets-file <FILE> -o <OUT>` | Scan a target list and write an equivalence fingerprint JSON (`--osv`, `--llm`, `--ghidra`, `--force-refresh` all off by default). |
| `antibluff bench-corpus compare <LEFT> <RIGHT>` | Diff two fingerprint JSON files; exits non-zero on mismatch. |

### `scan` Flags

- `-f, --format <terminal|json|sarif>` — Output format (default `terminal`). `sarif` emits a SARIF 2.1.0 document with one run per target; `json` emits an object for 1 target or an array for multiple.
- `-o, --output <PATH>` — Write report to file (in `terminal` mode, writes pretty JSON array).
- `--fail-on <low|suspicious|malicious>` — Exit with code `3` if any scanned target reaches or exceeds the specified verdict threshold (reports are still written before exiting).
- `--baseline <PATH>` — Load known finding fingerprints from a prior JSON `ScanReport` (single or array) or SARIF 2.1.0 report, suppressing matching findings from `--fail-on` gating while recording them in JSON/SARIF `suppressions`.
- `--no-osv`, `--no-llm`, `--no-ghidra`, `--no-registry-metadata` — Disable individual stages or metadata lookups.
- `--ghidra-timeout <SECS>` (`ANTIBLUFF_GHIDRA_TIMEOUT_SECS`, default `25`), `--max-ghidra-binaries <N>` (`ANTIBLUFF_MAX_GHIDRA_BINARIES`, default `2`).
- `--auditor <jev|openai|agent|hybrid>` — Select Stage-4 auditor (overrides `ANTIBLUFF_AUDITOR`).
- `--llm-url`, `--llm-key`, `--llm-model`, `--llm-temp` — Per-run LLM overrides.
- `--yara-rules <PATH>` — Load an external `.yar` file.
- `--skills-dir <PATH>` (`ANTIBLUFF_SKILLS_DIR`), `--skills-off <ID>` (repeatable) — Load/disable user detection skills.
- `--force-refresh` — Bypass download and extraction caches.

> **Exit code note:** Without `--fail-on`, `antibluff scan` exits `0` on successful scan completion regardless of verdict (`CLEAN` through `MALICIOUS_OR_CRITICAL`). With `--fail-on <low|suspicious|malicious>`, it exits `3` when any scanned target meets or exceeds the threshold. It exits `1` on runtime errors and `2` on CLI argument errors.

## Workspace Layout

| Crate | Responsibility |
|---|---|
| `antibluff-core` | Domain models, target parser, file/role classifier, scoring engine, `ResultCache`, SARIF, CPU timing |
| `antibluff-fetch` | Multi-ecosystem downloaders, safe unpacking, magic-byte classification, inventory, version ordering |
| `antibluff-cve` | OSV.dev + pluggable `CveRepository` mirror, range `MAL-*` scans, JS library fingerprinting |
| `antibluff-static` | Parallel static engine: YARA, deobfuscation, Tree-sitter AST taint, manifests, plugins, provenance, trusted providers |
| `antibluff-binary` | `goblin` binary triage and conditional headless Ghidra decompilation |
| `antibluff-llm` | Stage-4 clients (`JevAuditor`, `LlmAuditor`, `AgentAuditor`), prompts, slice ranking & context |
| `antibluff-skills` | Forgiving read-only loader for user detection skills and catalog SHA-256 digest |
| `antibluff-engine` | `ScanPipeline` orchestration, build-ID hashing, curated de-escalation, Stage-4 integration |
| `antibluff-cli` | `antibluff` binary (`scan`, `doctor`, `rules`, `bench-corpus`) |

## Documentation Index

1. [01-architecture.md](01-architecture.md) — Pipeline stages, caching, limits, and full environment configuration.
2. [02-detection-rules.md](02-detection-rules.md) — Complete catalog of static, plugin, provenance, binary, and CVE detectors.
3. [03-scoring-and-verdicts.md](03-scoring-and-verdicts.md) — Scoring math, evidence classes, hard invariants, de-escalations, and SARIF.
4. [04-llm-audit.md](04-llm-audit.md) — Stage 4 `jev` (Sarvam Prism / OpenAI chat) and `openai` generative auditors.
5. [05-evaluation.md](05-evaluation.md) — Evaluation harness, cohorts, verified metrics, and anti-overfitting rules.
6. [06-agent-auditor.md](06-agent-auditor.md) — Stage 4 `agent` & `hybrid` modes: referral gates, 15 read-only tools (+ `load_skill`/`finish`), verification gates, disprover, compaction, budgets, and verdict merge.
7. [07-detection-skills.md](07-detection-skills.md) — User-authored detection skills format, security model, and API.
8. [08-claim-verification-process.md](08-claim-verification-process.md) — Bidirectional Doc→Code Claim-Ledger and Code→Doc Completeness verification workflow for keeping docs synced with live code and eval artifacts.
