<p align="center">
  <img src="assets/logo.svg" alt="AntiBluff Logo" width="120" />
</p>

<h1 align="center">AntiBluff Engine</h1>

<p align="center">
  <strong>High-speed, multi-stage Rust supply-chain security scanner for packages, extensions, binaries, and AI skills.</strong>
</p>

<p align="center">
  <a href="https://github.com/AntiBluff/antibluff-engine/actions/workflows/ci.yml"><img src="https://github.com/AntiBluff/antibluff-engine/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/AntiBluff/antibluff-engine/releases/latest"><img src="https://img.shields.io/github/v/release/AntiBluff/antibluff-engine?color=00c853&label=release" alt="Latest Release" /></a>
  <a href="https://github.com/AntiBluff/antibluff-desktop-app"><img src="https://img.shields.io/badge/Desktop%20App-AntiBluff-2563eb" alt="Desktop App" /></a>
  <a href="https://github.com/AntiBluff/antibluff-benchmarks"><img src="https://img.shields.io/badge/Benchmarks-99.19%25%20Recall%20%7C%200.20%25%20FPR-16a34a" alt="Verified Benchmarks" /></a>
  <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey" alt="Platforms" />
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="License" />
</p>

---

**AntiBluff Engine** is the modular Rust supply-chain threat-detection engine powering both the `antibluff` CLI and the [AntiBluff Desktop App](https://github.com/AntiBluff/antibluff-desktop-app). It fetches, unpacks, and inspects software artifacts across package registries, IDE/browser extensions, native binaries, and AI agent skills through a deterministic multi-stage security pipeline.

## Multi-Stage Detection Pipeline

```text
Target Spec (npm / PyPI / Homebrew / Extension / URL / Local Path)
   │
   ├──► Stage 0: Fetch & Safe Unpack (`antibluff-fetch`)
   │      • Magic-byte classification, path-traversal & symlink guards, CRX3/wheel/tar/zip unpacking
   │
   ├──► Stage 1: Advisory & Provenance Intelligence (`antibluff-cve`)
   │      • OSV / CVE lookup, CVSS scoring, registry metadata, trusted-provider catalog
   │
   ├──► Stage 2: Deep Static Analysis (`antibluff-static` + `antibluff-skills`)
   │      • Tree-sitter AST taint analysis (JS, TS, TSX, Python, Bash, Ruby)
   │      • Built-in & custom YARA rules, deobfuscation, BiDi Trojan Source & manifest/install-hook audits
   │      • Detection Skills (`~/.antibluff/skills/`)
   │
   ├──► Stage 3: Native Binary & WebAssembly Triage (`antibluff-binary`)
   │      • ELF, Mach-O, PE, and Wasm inspection + optional headless Ghidra decompilation
   │
   └──► Stage 4: Optional AI Security Auditor (`antibluff-llm`)
          • Scoped LLM verification for suspicious slices and obfuscated payloads
   │
   ▼
Verdict (`CLEAN` | `LOW_RISK` | `SUSPICIOUS` | `MALICIOUS_OR_CRITICAL`) + Risk Score + SARIF / JSON / Terminal Report
```

## Verified Benchmark Results (100% Local AI)

Full manifests, SHA-256 checksums, sanitized per-package JSONL reports, and step-by-step replication scripts are published in [`AntiBluff/antibluff-benchmarks`](https://github.com/AntiBluff/antibluff-benchmarks).

Evaluated across **3,251 real-world packages** (`1,251` clustered DataDog malicious samples evaluated **blind** with `--no-osv --no-registry-metadata`, plus `2,000` top `npm` and `PyPI` packages by download volume) running **100% local on-device Stage-4 AI models** (`tev1` via Ollama + `Qwen4-35B-A3B-Q8_0` via `llama-server`, zero cloud API calls):

| Metric | Result | Notes |
|---|---:|---|
| **Blind Malicious Recall** | **99.19%** (`1,230 / 1,240`) | `11` zero-file dataset ZIPs excluded per DataDog GuardDog methodology |
| **Compromised Library Recall (`compromised_lib`)** | **99.78%** (`453 / 454`) | Trojanized / backdoored upstream releases |
| **Benign False-Positive Rate** | **0.20%** (`4 / 1,999`) | **0.00%** FPR on top `1,000` `npm` (`0 / 1,000`); **0.40%** FPR on top `PyPI` (`4 / 999`) |
| **Specificity / Precision / F1 / MCC** | **99.80%** / **99.68%** / **99.43%** / **0.9909** | `2,588` packages audited locally (`24,513` `tev1` requests, `421` `Qwen4-35B-A3B` escalations) |

## Workspace Crates

| Crate | Purpose |
|---|---|
| `antibluff-core` | Core domain types, target specs, scoring, verdicts, SARIF output, and result cache |
| `antibluff-fetch` | Safe HTTP fetching, archive unpacking, and magic-byte classification |
| `antibluff-cve` | OSV / CVE advisory queries and version matching |
| `antibluff-static` | Tree-sitter AST taint, YARA rules, deobfuscation, manifest & plugin analyzers |
| `antibluff-binary` | ELF / Mach-O / PE / Wasm triage and headless Ghidra integration |
| `antibluff-skills` | Custom detection skills loader (`~/.antibluff/skills/`) |
| `antibluff-llm` | Optional Stage-4 LLM & Jev semantic security auditor |
| `antibluff-engine` | Multi-stage pipeline orchestrator and provenance checks |
| `antibluff-cli` | `antibluff` command-line binary |

## Quick Start

### Download Prebuilt Binary

Download the latest macOS, Linux, or Windows binary from [GitHub Releases](https://github.com/AntiBluff/antibluff-engine/releases/latest) (all releases include `.sha256` and `SHA256SUMS.txt`).

### Build from Source

```bash
git clone https://github.com/AntiBluff/antibluff-engine.git
cd antibluff-engine

cargo build --release -p antibluff-cli
./target/release/antibluff --version
```

### Usage Examples

```bash
# Scan an npm or PyPI package
antibluff scan npm:lodash
antibluff scan pypi:requests

# Scan a local project or archive with SARIF output
antibluff scan ./my-package --format sarif --output report.sarif

# Run all workspace tests
cargo test --workspace
```

## Automated Releases & Desktop Integration

Every push to `main` runs the cross-platform CI matrix (`macOS`, `Linux`, `Windows`), auto-increments the semantic version tag (`vX.Y.Z`), builds native binaries with SHA-256 checksums, and publishes a GitHub Release. When `CROSS_REPO_DISPATCH_TOKEN` is configured, publishing an engine release automatically triggers a synchronized release on [`AntiBluff/antibluff-desktop-app`](https://github.com/AntiBluff/antibluff-desktop-app).

## License

MIT
