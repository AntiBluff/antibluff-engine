# AntiBluff 10K+ Benign & DataDog Malicious Evaluation Suite

Reproducible dataset generator and resumable parallel evaluation harness measuring AntiBluff's **false-positive rate (FPR)** across **10,500+ verified legitimate packages** (stratified across 9 ecosystems) and **recall** across **DataDog's clustered malicious software packages dataset** (`compromised_lib` + `malicious_intent`).

## Dataset Stratification (`>= 10,500` Benign Targets)

| Ecosystem | Target Prefix | Target Count | Primary Source |
|---|---|---:|---|
| npm | `npm:<name>` | 4,600 | `ecosyste.ms` downloads ranking (fallback: `api.npms.io`) |
| PyPI | `pypi:<name>` | 4,100 | `hugovk/top-pypi-packages` (30-day downloads) |
| VS Code | `vscode:<pub>.<ext>` | 600 | Visual Studio Marketplace API (install count) |
| Obsidian | `obsidian:<id>` | 400 | `obsidianmd/obsidian-releases` (`community-plugins.json` + stats) |
| Homebrew | `brew:<formula>` | 400 | `formulae.brew.sh` 365-day install analytics |
| Raycast | `raycast:<ext>` | 100 | `raycast/extensions` official monorepo |
| Neovim | `nvim:<owner>/<repo>` | 100 | GitHub `topic:neovim-plugin` (sorted by stars) |
| Oh My Zsh | `omz:<plugin>` | 100 | `ohmyzsh/ohmyzsh` built-in plugins |
| ComfyUI | `comfyui:<owner>/<repo>` | 100 | `ltdrdata/ComfyUI-Manager` custom node list |
| **Total** | | **10,500** | Cross-filtered against DataDog + OSV `MAL-*` |

## Anti-Contamination Cross-Filtering

Before writing `benign_manifest.jsonl`, every candidate package is cross-filtered against:
1. **DataDog `guarddog/evals/cluster_index.json`** (`9,839` fingerprinted malicious packages) with PEP-503 normalization for PyPI and case-folding for npm.
2. **DataDog `guarddog/evals/recall_samples.json`** (`1,251` clustered malicious samples).
3. **OSV.dev Batch Advisory API (`MAL-*`)** for npm and PyPI candidates, excluding any package with a known `MAL-*` malware advisory.

## Local-Only Model Policy & Safety

- **Zero cloud APIs:** `run_unified_eval.py` enforces loopback-only Stage-4 endpoints (`JEV_PROTOCOL=systemone` on `127.0.0.1:11434/v1/systemone` with `tev1`, and local OpenAI-compatible LLM on `127.0.0.1:1337/v1`) and refuses non-empty `OPENAI_API_KEY` or `api.openai.com`.
- **Zero code execution on malicious samples:** DataDog malicious ZIPs (`pwd=infected`) are extracted with strict symlink, path-traversal, file-count, and byte-size guards into an ephemeral temporary directory, scanned statically/semantically via `antibluff scan`, and deleted immediately after each scan.

## Usage

```bash
# 1. Build >= 10,500 benign manifest + DataDog malicious manifest
python3 evals/benign10k/build_dataset.py \
  --guarddog-evals ../guarddog/evals \
  --out-dir evals/benign10k/manifests

# 2. Run a stratified smoke test with local tev1 + local Qwen4-35B-A3B
python3 evals/benign10k/run_unified_eval.py \
  --mode both \
  --stratified-sample 20 \
  --malicious-limit 10 \
  --jobs 4 \
  --auditor jev \
  --env-file ../dev/local-models.env

# 3. Run full resumable evaluation (resumes automatically on the same --run-id)
python3 evals/benign10k/run_unified_eval.py \
  --mode both \
  --run-id full_local_v1 \
  --jobs 6 \
  --auditor jev \
  --env-file ../dev/local-models.env

# 4. Run offline unit tests
python3 -m unittest discover -s evals/benign10k -p "test_*.py" -v
```
