# Documentation Verification Workflow (Bidirectional Claim-Ledger & Completeness Process)

To prevent documentation drift, hallucinated claims, stale benchmark figures, and undocumented features, every documentation or architecture update in AntiBluff follows a five-step **Bidirectional Verification Workflow**.

## 1. Doc → Code Claim-Ledger Extraction (Accuracy Check)
- Read every target documentation file (`README.md`, `docs/*.md`, `.env.example`) **line by line**.
- Extract every concrete factual claim — numeric constants, file/byte/char caps, CLI subcommands and flags, env vars & defaults, rule IDs, severity/confidence rules, verdict thresholds, cache keys/TTLs, Stage-4 tool limits, and benchmark numbers — into a structured Claim Ledger:
  `Claim ID | Kind (ILL_REPORTED / AMBIGUOUS / STALE_LINK) | Doc File:Line | Exact Claim | Live Code File:Line | Actual Behavior`
- Never infer current behavior from git commit messages, PR descriptions, or memory; only live source files on disk (`crates/`, `.env.example`, `Cargo.toml`, `eval100/`) count as ground truth.

## 2. Code → Doc Completeness Audit (Nothing-Missing Check)
Run an inverted audit starting strictly from the live codebase to catch undocumented behaviors:
- **Environment variables:** Enumerate every `std::env::var` and Clap `env = "..."` in production code under `crates/` and verify every variable and fallback alias is documented in `docs/01-architecture.md` (and common knobs in `.env.example`).
- **CLI surface:** Compare `crates/antibluff-cli/src/cli.rs` against `docs/README.md` (`scan`, `doctor`, `rules`, `bench-corpus`, global flags, defaults, exit codes).
- **Ecosystems & prefixes:** Compare `crates/antibluff-core/src/models/target/` and `crates/antibluff-fetch/` against the Supported Ecosystems table in `docs/README.md`.
- **Detectors, rules, & scoring classes:** Enumerate rule IDs across `antibluff-static`, `antibluff-binary`, `antibluff-cve`, `antibluff-engine`, and `antibluff-llm`, verifying each rule family is documented in `docs/02-detection-rules.md` / `docs/04-llm-audit.md` / `docs/06-agent-auditor.md` and mapped accurately in `docs/03-scoring-and-verdicts.md`.
- **Stage-4 tools, caches, & invariants:** Verify every tool in `ArtifactToolset`, every `.redb`/disk/memory cache, and every ordering/ownership invariant (e.g., `ScanPipeline::with_skills`).
- **Links & paths:** Confirm every relative markdown link and cited source path resolves on disk.

## 3. Evaluation & Benchmark Integrity Check
- Every benchmark row in `docs/05-evaluation.md` MUST cite the exact `eval100/results/<run_id>/summary.json` (or `eval100/vscode_baseline/*.json`) artifact on disk. Never mix latency from one run with confusion counts from another.
- Inspect `jev_outcomes`, `agent_outcomes`, `rows.jsonl`, and `logs/*.log` — not just `confusion` — to confirm Stage 4 actually executed (no HTTP 402/401/timeout fallthrough masquerading as a working `Full (Jev)` or `Full (Hybrid)` run) and disclose any missing-report fetch errors scored as `TN`.

## 4. Independent Verifier Separation
- Both Doc → Code and Code → Doc passes MUST be executed by **independent read-only verifier agents** in fresh context windows, partitioned into disjoint scopes (e.g., Arch/CLI/README, Detection Rules, Scoring & LLM, Agent & Skills, Evaluation Artifacts, and Code → Doc Completeness).
- The author agent that wrote the code or docs never self-certifies the ledger.

## 5. Zero-Fail Fix Gate & Re-Verification
- Every verified `ILL_REPORTED`, `MISSING`, `STALE_LINK`, or `AMBIGUOUS` finding must be resolved — either by updating the docs to match live code or fixing a real bug in code.
- Re-run an independent read-only verification pass across every modified doc file/section to confirm zero remaining mismatches before committing. If any Rust source code was also modified, run `cargo clippy --workspace --tests -- -D warnings` and `cargo test --workspace`.
