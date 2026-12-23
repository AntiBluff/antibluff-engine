# Evaluation

AntiBluff is evaluated strictly on report verdicts (`BLOCKED = {SUSPICIOUS, MALICIOUS_OR_CRITICAL}`) with zero per-target overrides or answer keys.

## Harness & Tools

- **`eval100/run_eval.py`:** Runs `target/release/antibluff` in parallel (`--jobs N`, default `4`; always passes `--no-ghidra`), shards `ANTIBLUFF_CACHE_DIR` across workers (`--workers`, default `6`) to avoid `redb` lock contention, supports `--targets <path>` (default `eval100/targets.jsonl`), `--auditor {jev,openai,agent,hybrid}` (default `jev`), `--run-id <id>`, `--timeout <sec>` (default `600`), `--env-file <path>`, `--out-root <dir>`, `--no-llm`, and `--skip-scan`, and writes `reports/`, `rows.jsonl` (15 per-stage buckets across `static_stages` + `pipeline_stages`, plus per-row Jev/Agent token counts), `runs.jsonl`, and `summary.json` (TP/TN/FP/FN, recall, FPR, 9 `static_stage_hits` buckets, and aggregate Agent token usage).
- **`eval100/final500/analyze.py` & `eval100/fresh1000/analyze.py`:** Print confusion matrices, per-cohort breakdowns, summed per-stage timings, per-target total scan time percentiles (`min`/`p50`/`p90`/`p99`/`max`), and FP/FN lists (pass the target run directory argument; default path is `eval100/results/fresh500_full`).
- **`eval100/fresh1000/probe.py`:** Replays dumped Jev requests (`ANTIBLUFF_JEV_DUMP_DIR`) against the Jev API under controlled context variants to measure score sensitivity. Auxiliary cohort scripts include `eval100/run_cmp.sh`, `eval100/select_targets.py`, and `eval100/fresh1000/facts.py`.
- **`antibluff bench-corpus`:** Runs deterministic scans (`--osv`, `--llm`, `--ghidra`, and `--force-refresh` off by default; `enable_registry_metadata` stays `true` and gracefully falls back when offline) and diffs `equivalence_fingerprint` JSONs for regression gating.
- **[`AntiBluff/antibluff-benchmarks`](https://github.com/AntiBluff/antibluff-benchmarks):** Public reproducible 3,251-package GuardDog-parity benchmark suite (`1,251` clustered DataDog malicious archives evaluated blind with `--no-osv --no-registry-metadata` + `2,000` top `npm` and `PyPI` packages) enforcing 100% loopback local Stage-4 AI (`JEV_PROTOCOL=systemone` on local Ollama `tev1` + local `llama-server` `Qwen4-35B-A3B-Q8_0`, with configurable `JEV_PART_CHARS`, `JEV_MAX_PARTS`, automatic midpoint sub-splitting on HTTP 400 token-window overflows, and `LLM_REASONING_EFFORT` / `LLM_MAX_TOKENS` support across OpenAI-compatible local servers).

## Cohorts & Verified Results

Tracked cohorts live in `eval100/final500/` (500 targets) and `eval100/fresh1000/` (1,000 targets); local benchmark suites add `eval100`, `eval500{,b,c}`, `holdout200` (100 targets in `holdout200.jsonl`), `fresh500`, `live1000`, `blind_holdout1000{,_v2,_v3}`, `mech_nm`, `vscode_baseline`, and `fieldreplay`.

| Cohort | Composition | Mode | Recall | FPR | Notes |
|---|---|---|---:|---:|---|
| [`antibluff-benchmarks`](https://github.com/AntiBluff/antibluff-benchmarks) | 1,251 DataDog mal (`1,240` non-empty) / 2,000 top benign (`npm` + `PyPI`) | Full (100% Local `tev1` + `Qwen4-35B-A3B`, blind mal) | 99.19% | 0.20% | TP 1,230 / FN 10 / TN 1,995 / FP 4 (`compromised_lib` 453/454 = 99.78%; `npm` benign 1,000/1,000 = 0.00% FPR; F1 99.43%, MCC 0.9909) |
| `eval100` | 50 mal / 50 benign (npm + PyPI) | Static | 100.0% | 0.0% | Exact regression gate (TP 50 / TN 50) |
| `eval500` | 250 mal / 250 benign | Full (Jev) | 99.2% | 1.6% | TP 248 / FN 2 / TN 246 / FP 4 (`post_pfixb_eval500`) |
| `eval500b` | 250 mal / 250 benign | Full (Jev) | 99.2% | 1.2% | TP 248 / FN 2 / TN 247 / FP 3 (`post_pfix_eval500b`; includes 1 benign fetch error scored as TN) |
| `eval500c` | 250 mal / 250 benign | Full (Jev) | 98.8% | 3.2% | TP 247 / FN 3 / TN 242 / FP 8 (`post_pfix_eval500c`; includes 1 benign fetch error scored as TN) |
| `fresh500` | 250 mal / 250 benign (out-of-sample) | Full (Jev) | 99.6% | 0.8% | TP 249 / FN 1 / TN 248 / FP 2 (`post_pfix_fresh500`: p50 6.1s) |
| `fresh500` | 250 mal / 250 benign (out-of-sample) | Full (Agent) | 97.2% | 0.0% | TP 243 / FN 7 / TN 250 / FP 0 (`fresh500_agent_v3`: 13.5m @ 8 jobs; F1 98.6%) |
| `fresh500` | 250 mal / 250 benign (out-of-sample) | Full (Hybrid — degraded Jev) | 98.4% | 0.0% | TP 246 / FN 4 / TN 250 / FP 0 (`fresh500_hybrid_v1`: 13.5m @ 8 jobs; F1 99.2%; **caveat:** Jev hit HTTP 402 on 413/414 targets, 0 cleared / 0 flagged by Jev, so all 414 fell through to Agent) |
| `final500` | 250 mal / 250 benign (disjoint unseen) | Full (Agent) | 98.0% | 0.4% | TP 245 / FN 5 / TN 249 / FP 1 (`final500_agent_v1`: 13.2m @ 8 jobs; p50 12.7s; F1 98.8%) |
| `fresh1000` | 500 mal / 500 benign (disjoint validation) | Full (Jev) | 98.4% | 3.8% | TP 492 / FN 8 / TN 481 / FP 19 (`fresh1000_full`: p50 6.7s, 1 benign fetch error as TN; `fieldfix_fresh1000_seq`: TP 492 / FP 20, 4.0% FPR, 2 benign fetch errors as TN) |
| `vscode_baseline` | 121 mal + 1 compromised / 320 clean | Static / Full | 96.7% / 99.2% | 1.25% / 2.81% | Recall on 121 mal (Full: TP 120 / FN 1 / TN 311 / FP 9); 1 compromised (`amazon-q-vscode@1.84.0`) caught `1/1` in both modes (`121/122` total positives in Full) |
| `mech_nm` | 773 real installed `node_modules` | Static-effective (Stage 4 failed) | — | 1.42% | Benign FP corpus (`fieldfix_mech_nm`: TN 762 / FP 11; **caveat:** Jev + LLM returned HTTP 402 on all 414 escalated packages, so verdicts are effectively static-only) |

Stage 4 accounts for ~86–92% of total scan time on full runs (up to ~96% on Jev-heavy runs); static analysis is ~2–4.5%.

## Anti-Overfitting Rules

1. **Structural fixes only:** Rules target general mechanisms (escape density, archive masquerading, AST structure, provenance diffs), never eval package names, hashes, or paths.
2. **Payload-string audits:** Engine string literals are audited against malicious-sample token vocabularies and cohort target lists to verify zero per-sample fingerprints.
3. **Locked decision cuts:** `crates/antibluff-llm/tests/jev_parity.rs` pins Stage-4 cuts and wire payloads so thresholds are not tuned to a cohort.
4. **Verified trusted-provider governance:** New catalog entries require two-attribute public proof (publisher identity + repo org/domain), never "eval said benign".

## Known Limitations

- **Jev mid-band variance (`0.5–0.8`):** Dominant source of remaining FPs (especially on capability-dense CLIs, debug adapters, and cloud SDKs) and FN wobble; model-side conditioning workstream rather than static suppression.
- **Minified sink aliasing:** Heavy minifier aliasing can obscure Tier-1 AST sink names (partially mitigated by YARA, deobfuscation, and Stage 4).
- **Ghidra Layer-1 gate:** The trusted-provider Layer-1 `BIN-*` gate has no severity floor, so Ghidra re-triage on complex legitimate native binaries can raise FPR if enabled corpus-wide.

## Reproducing

```bash
# Offline deterministic corpus fingerprint & diff
antibluff bench-corpus run --targets-file targets.txt -o baseline.json
antibluff bench-corpus compare baseline.json candidate.json

# Full or static-only eval100 harness (note: run_eval.py always passes --no-ghidra)
python3 eval100/run_eval.py --jobs 6 --auditor jev
python3 eval100/run_eval.py --no-llm
python3 eval100/run_eval.py --skip-scan --run-id <existing_run_id>
```
