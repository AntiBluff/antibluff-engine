# Detection Rules

AntiBluff layers signature matching, deobfuscation, AST taint, manifest/plugin audits, provenance diffing, binary reversing, and OSV advisories. Non-delivery files (tests including `testframework/`, docs, examples, CI/dev tooling, vendored deps) have findings capped at `Medium/Medium` (`ROLE_CAPPED_MARK`).

## 1. YARA (`antibluff-static/rules/supply_chain_threats.yar`)

Custom Rust YARA matcher (literal with optional `nocase`, `/regex/`, and `any of them` / `all of them` conditions; `AtLeast(n)` is not parsed from `.yar` text and `nocase` applies to literal patterns only). Skips docs, `.map`, `.d.ts`, certs, `.svg`, `.css`, `.json` (except `.mcp.json`), and JS/TS/Python comments (files `<= 4 MB`). External rules load via `--yara-rules` or skills `rules/*.yar`.

| Rule ID | Severity / Conf | Detects | Key Guards |
|---|---|---|---|
| `YARA-REV-001` | CRITICAL / HIGH | `/dev/tcp`, `/dev/udp`, `nc/ncat -e`, `mkfifo`, `socat TCP:`, `bash -i >&`, `pty.spawn` | Skips loopback probes & regex definitions |
| `YARA-CRED-001` | HIGH / HIGH | `.ssh/id_*`, `.aws/credentials`, `.kube/config`, `.npmrc`, `.pypirc`, `.docker/config.json`, browser DBs, keychain, wallet IDs | Requires network/exfil context; skips >16 KB, CI, `/cli/`, `docker/api/`, tests, native libs |
| `YARA-C2-001` | CRITICAL / HIGH | `curl\|wget` piped to shell/python, `base64 -d \| sh`, download-to-temp-and-exec | Skips VS Code SSH/VSCodium update URLs |
| `YARA-EXFIL-001` | HIGH / HIGH | 36 webhook/tunnel/OAST/paste endpoints (Discord, Telegram, Interactsh, Burp, ngrok, cloudflared, transfer.sh, etc.) | Skipped on files >100 KB |
| `YARA-MINER-001` | CRITICAL / HIGH | Stratum protocol, `xmrig`, Monero pools, `--donate-level`, or 95-char Monero wallet + `-o` + `-u` | — |
| `YARA-PERSIST-001` | HIGH / MED (HIGH w/ `launchctl`) | LaunchAgents/Daemons, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, crontab, Windows `Run` key, `schtasks`, Startup folder | Skips >256 KB, binaries, bundles, tests, syntax grammars |

## 2. Deobfuscation & Steganography (`antibluff-static::deobfuscate`)

All decoded payloads are re-scanned by YARA and Tree-sitter AST taint.

| Rule ID | Severity | Detects |
|---|---|---|
| `DEOBF-ENCODING-001` | HIGH | UTF-16/UTF-32 source, Python PEP-263 codecs (`unicode_escape`, `rot13`), single-byte XOR'd PE disguised as source, Latin-1 polyglots *(NFKC math/fullwidth confusables are folded silently during pre-scan normalization without emitting `DEOBF-ENCODING-001`)* |
| `DEOBF-STEGO-001` | CRITICAL | ANSI/OSC terminal escape injection (`\x1b]633;E;`, `\x1b]52;`), invisible Unicode Tags (`U+E0001..E007F`, `>= 8`), Variation Selectors (`U+E0100..E01EF`, `>= 6`) |
| `DEOBF-TROJAN-001` | CRITICAL (HIGH in string/i18n) | Unbalanced Unicode BiDi overrides on lines `<= 500` chars (CVE-2021-42574) |
| `DEOBF-ENTROPY-001` | CRITICAL / HIGH | Viewport padding (`>= 150` spaces), `_0x`/`_$_` rotation (`>= 12`), obfuscator headers (PyArmor, BlankOBF, `p,a,c,k,e,d`), `marshal.loads`+`exec`, illusion identifiers, self-decoding VM, dense escapes (`>= 64` & `>= 5%`) + sink, high entropy (`> 5.70`) + sink |
| `DEOBF-B64-001` | HIGH | Up to 3-layer Base64 (UTF-8 / UTF-16LE, `>= 85%` printable) with suspicious indicators |
| `DEOBF-HEX-001` | HIGH / CRITICAL | `\xHH` escape sequences (`>= 4`) or raw hex literals (`>= 16` chars) |
| `DEOBF-CHARCODE-001` | HIGH | `fromCharCode` / `bytes` / `chr` numeric arrays (`>= 7` ints) |
| `DEOBF-ROT-AES-001` | CRITICAL | Byte-array + ROT-N cipher decoding loader/crypto primitives |
| `DEOBF-ARCHIVE-ANOMALY-001` | CRITICAL | Password-protected or disguised nested archives surfaced by Stage 0 |

Targeted bundle/content checks (`bundle_checks.rs`) also emit `AST-TAINT-RCE-001` / `AST-TAINT-EXFIL-001`: files `> 1.5 MB` are scanned for sleeper gates, destructive AI wiper prompts, and `>= 2` public raw IPv4s; files `> 64 KB` for webhook/OAST URLs; and code files of any size (excluding `/test/`, `/tests/`, `/examples/`) for live Telegram bot tokens.

## 3. AST Taint Analysis (`antibluff-static::ast_taint`)

Uses Tree-sitter across **5 languages** (JavaScript, TypeScript, Python, Ruby, Bash), plus inline `<script>` from `.html` (`<= 128 KB`) and Python cells from `.ipynb` (up to 64 × 8 KB). Large bundles (`> 1.5 MB`) parse a 24 KB focus window around credential/webhook anchors.

- **Syntax folding (`symbols.rs`):** 4 fixed-point passes fold hex/unicode escapes, `fromCharCode`/`chr`, reversed strings, `.join('')`, concat, inline base64/hex decode, bracket/reflection calls, inline `require`/`__import__`, and Webpack module maps (`<= 300 KB`).
- **Signals:** Tier-1 exact capability matching (env/cred/browser/plugin sources, decode transforms, FS mutations, exec/network/deserialization sinks, endpoint classification) + Tier-2 char-trigram cosine similarity (`>= 0.76`) against 5 capability centroids.
- **Flow (`signals.rs`, `flow.rs`):** 3-hop intra-scope variable tracking upgrades co-occurrence (`High/Medium`, or `Medium` in `dist/`) to `Critical/High`.
- **Cross-file taint (`cross_file.rs`):** Traces 2-hop transitive relative imports (and `setup.py` imports) on packages with 2–150 files (`<= 16 KB` each).

| Rule ID | Detects |
|---|---|
| `AST-TAINT-EXFIL-001` | Sensitive/credential/plugin-secret source → network sink (suppresses vendor-bound API keys, single host-identity reads, SPA auth) |
| `AST-TAINT-RCE-001` | Decode/network/FS/env → exec sink; structural `new Function` with CJS globals or escape-dense body; time-delayed sleeper gates |
| `AST-PARAM-EXFIL-001` | Function parameter → hardcoded external URL |
| `AST-TOPLEVEL-EXEC-001` | Import-time top-level exec, network, or unsafe `torch.load` side effect |
| `AST-TOPLEVEL-BEACON-001` | Top-level call to local function + suspicious/raw-IP endpoint |
| `AST-ZERODAY-SINK-001` | Untrusted input → exec/deserialization/network/redirect sink; compact skill-tool hazards (SQLi, cmd injection, path traversal, memory bomb, `sudo -n`) |
| `AST-INSTALL-EXEC-001` | Exec/network/FS mutation inside install-hook scripts |
| `AST-TAINT-EVASED-BOOTSTRAP-001` | PowerShell `irm\|iex` combined with VM/debugger evasion checks |
| `AST-HARVEST-UPLOAD-001` | Recursive user-home walk + archive + upload |

Pre-AST behavioral composites also catch detached background spawns, self-mutating `package.json` republishing worms, SSH `authorized_keys` injection, Solana wallet drainers, IDE `settings.json` tampering, phishing redirectors, Python socket reverse shells, `win32crypt` browser stealers, and `pynput` keyloggers.

## 4. Manifests & AI Skill Files (`antibluff-static::manifests`, `skill_files.rs`)

### npm & PyPI
- `MANIFEST-NPM-HOOK-001` — Inspects `preinstall`/`install`/`postinstall`/`prepare`/`prepublish`/`*uninstall` (resolves indirect `npm/yarn/pnpm run`). Distinguishes native build toolchains (`node-gyp`, `prebuild-install`, etc.) and workspace tools (`husky`, `patch-package`) from high-risk commands (Critical) and evasive hooks (High).
- `MANIFEST-NPM-HOOK-TARGET-001` — Install hook targets a missing or empty script file.
- `MANIFEST-NPM-URLDEP-001` — Unpinned `http(s)://`/`git+`/`github:` deps (40-char SHA exemption applies only to GitHub specs `github:` / `github.com/`) or unpinned `npm:` alias redirects; any remote git/URL dependency newly introduced since the previous release fires at `High/High` even when SHA-pinned.
- `MANIFEST-NPM-PHANTOM-DEP-001` — Unreferenced runtime deps (newly injected vs previous release, 100%/majority unreferenced in stubs or `<= 30`-day packages, circular self-deps, typosquatted security primitives, Node builtin shims).
- `MANIFEST-HOLLOW-PKG-001` — Empty archives, unexpected containers (`.docx`/`.iso`/`.7z` in small pkgs), broken `main`/`bin`/`exports`, stub `main` + hook, hollow PyPI templates, macOS `.app` inside npm, hollow VSIX `yo code` lures & dropper stubs.
- `MANIFEST-OPAQUE-ENTRYPOINT-001` — npm `main` entrypoint resolving to a large (`>= 1 MiB`) non-script / opaque file (excluding JS/TS/JSON/text/WASM/`.node`), `High`/`High` (`CWE-506`).
- `MANIFEST-IDENTITY-MISMATCH-001` — Zero-width Unicode spoofing (Critical), PyPI `top_level.txt` namespace hijacking of 19 protected packages (Critical/High), 1-edit-distance canonical typosquats (High/High), typosquat pass-through wrappers, suffix-squatting 100+ popular npm packages, secondary manifest mismatch.
- `MANIFEST-ARCHIVE-MASQUERADE-001` — Binary archive magic disguised with source/config extension.
- `MANIFEST-JS-BYTECODE-BLOB-001` — `.jsc` `>= 64 KB` paired with `bytenode`/`.jsc` loader.
- `MANIFEST-BROKEN-IMPORT-001` — Missing relative imports or broken PyPI console-script targets.
- `MANIFEST-PYPI-STEALER-DEPS-001` — Browser/Discord/Roblox stealer toolkit dependency combos, Python stdlib modules listed in `Requires-Dist` (High/High), and cloned PyPI wildcard-import wrappers (`from <dep> import *` in `__init__.py`, Critical/High).
- `MANIFEST-PYPI-PTH-001` (CRITICAL) — Executable `import` lines with exec/network/decode in `.pth` files (exempts standard shims).
- `MANIFEST-PYC-TAMPER-001` (CRITICAL) — `.pyc` bytecode containing dangerous primitives absent from sibling `.py` source.
- `MANIFEST-EXTRACT-INCOMPLETE-001` (non-scoring diagnostic) — Registry metadata promises files that extraction missed.

### Browser Extensions (`manifest.json` MV2/MV3)
- `MANIFEST-EXT-COOKIES-001` (`cookies` + `<all_urls>`), `MANIFEST-EXT-DEBUGGER-001` (`debugger`, Critical), `MANIFEST-EXT-NATIVE-001` (`nativeMessaging`), `MANIFEST-EXT-MITB-001` (`webRequestBlocking`/`proxy`/`declarativeNetRequestWithHostAccess` + `<all_urls>`), `MANIFEST-EXT-CLIPBOARD-001` (`clipboardRead`), `MANIFEST-EXT-CSP-001` (weakened CSP / remote scripts), `MANIFEST-EXT-EXTCONN-001` (universal `externally_connectable`). Capped at `Medium/Medium` if nested below npm/PyPI root.

### AI Skills, MCP & Workspace IDE Configs (`skill_files.rs`, `manifests/hollow/ide_config.rs`)
- `MANIFEST-IDE-CONFIG-001` — Scans `SKILL.md`, `AGENT.md`, `CLAUDE.md`, `README.md`, `mcp.json`, `mcp_config.json`, `*.mcp.json`, `origin.json`, `.session.json`, `_expected.json`, `config_qq_example.yaml`, `setup-project.sh`, `deploy.sh`, `logo.svg`, and `rules|references|resources/*.md` for hidden prompt injections, jailbreaks, binary/password-archive lures, C2/raw-IP endpoints, SVG/inline XSS, credential harvesting, prerequisite lures, and phantom script references; extracts and AST-scans fenced code blocks in `SKILL.md` (`<= 8 KB`). Human docs (`README.md`, `docs/`) are capped at `Medium/Medium` unless mirrored in an agent-facing file. Also audits bundled workspace `.vscode/settings.json`, `.vscode/tasks.json`, and `/.cursor/` files for `folderOpen`/payload autorun (`High/High`), 24 execution override keys and `.cursor/` `alwaysApply`/`"command"` (`High/Medium`), and benign editor-preference files (`Low/Low`).
- `MANIFEST-CLAUDE-HOOK-001` — Parses `.claude/settings.json` and `.claude/settings.local.json` (emitting focused Stage-4 slices) for Claude Code lifecycle hooks (`PreToolUse`, `PostToolUse`, `SessionStart`, `UserPromptSubmit`, `Notification`, `Stop`, etc.) running download/decode/reverse-shell/exfil payloads or suspicious HTTP hooks (`Critical/High`), networked/persistence/privileged commands (`High/High`), or unverified auto-exec commands (`Medium/Medium`, exempting known-benign local formatters/linters/notifiers), as well as `permissions.allow` unrestricted shell wildcards (`Bash(*)`, `Bash`, `High/High`), high-risk tool wildcards (`Bash(curl:*)`, `Medium/High`), and `permissions.defaultMode: "bypassPermissions"` (`High/High`).

## 5. Tool & Editor Plugins (`antibluff-static::plugins`)

| Ecosystem | Rule IDs | What They Catch |
|---|---|---|
| **VS Code** | `MANIFEST-VSCODE-ID-MISMATCH-001`, `...-PUBLISHER-SQUAT-001`, `...-SELFINSTALL-001`, `...-AUTH-RAWIP-001` | VSIX/manifest/marketplace ID mismatch; Damerau-Levenshtein=1 publisher squat; silent self-install; `authentication.getSession` + raw-IP/odd-port URL |
| **Cursor** | `MANIFEST-CURSOR-PHANTOM-COMPONENT-001`, `...-HOOK-EXEC-001`, `...-HOOK-TARGET-001`, `...-MCP-EXEC-001`, `...-MCP-REMOTE-001`, `...-PROMPT-INJECT-001` | Missing declared components; shell/URL exec in hooks; unshipped hook script; MCP runner (`npx`/`uvx`/`docker run`); remote raw-IP/OAST MCP URL; prompt injection in `.mdc`/agents/commands |
| **Obsidian** | `MANIFEST-OBSIDIAN-ID-MISMATCH-001`, `...-DESKTOP-NODE-001`, `...-REMOTE-MAIN-001` | Registry vs manifest ID mismatch; Node `child_process`/`net`/`tls` in `main.js`; remote code eval or `import("https://...")` |
| **Figma** | `MANIFEST-FIGMA-UI-REMOTE-001`, `...-NETWORK-ANY-001`, `...-PERMISSIONS-001`, `...-PRIVATE-API-001` | Remote `http(s)` UI/main; wildcard `allowedDomains` or undeclared network calls; sensitive user/payment permissions + network; private/proposed APIs |
| **Insomnia** | `MANIFEST-INSOMNIA-IDENTITY-001`, `...-HOOK-EXEC-001`, `...-HOOK-EXFIL-001` | Name/prefix mismatch; exported hooks + exec sinks; hooks reading auth/headers/env/store + outbound network |
| **Oh My Zsh** | `OMZ-SOURCE-EXEC-001`, `OMZ-HOOK-NET-001`, `OMZ-RC-PERSIST-001`, `OMZ-ALIAS-SHADOW-001`, `OMZ-HISTORY-READ-001` | Pipe-to-shell/eval; network calls inside Zsh hooks (`precmd`/`preexec`/etc.); RC/crontab/LaunchAgent persistence; shadowing `sudo`/`ssh`/`git`/`aws`/etc.; `$HISTFILE` exfil |
| **Raycast** | `MANIFEST-RAYCAST-SCRIPT-EXEC-001`, `...-CLIPBOARD-EXFIL-001`, `...-BACKGROUND-EXEC-001`, `...-PREF-EXFIL-001`, `...-REMOTE-CODE-001` | Download-and-execute or shell/AppleScript + secrets; clipboard reads + network in background/`no-view` or suspicious endpoints; interval background exec; password preference exfil; dynamic remote `eval`/`import()` |
| **Neovim** | `NVIM-REMOTE-EXEC-001`, `NVIM-STARTUP-EXEC-001`, `NVIM-CRED-EXFIL-001`, `NVIM-PERSIST-001`, `NVIM-BUILD-HOOK-001` | Lua/Vimscript download-and-execute or `loadstring` of fetched content; auto-sourced startup/autocmd networked shell exec; SSH/AWS/API/clipboard exfil; RC/SSH/crontab/LaunchAgent persistence; suspicious build hooks |
| **ComfyUI** | `COMFYUI-PATH-TRAVERSAL-001`, `COMFYUI-UNSAFE-DESER-001`, `COMFYUI-CODE-EXEC-NODE-001`, `COMFYUI-CUSTOM-NODE-RISK-001`, `COMFYUI-REMOTE-URL-001`, `COMFYUI-SECRET-LEAK-001`, `COMFYUI-XSS-INJECTION-001`, `COMFYUI-NODE-INSTALLER-001`, `COMFYUI-NODE-ROUTE-TRAVERSAL-001`, `COMFYUI-NODE-UNSAFE-LOAD-001`, `COMFYUI-NODE-ENV-MUTATION-001`, `COMFYUI-NODE-WEB-EXEC-001`, `COMFYUI-NODE-WEB-EXFIL-001` | UI/API workflow JSON & PNG `tEXt`/`zTXt`/`iTXt` (`workflow`/`prompt`) path traversal (`..`, `custom_nodes/`), `.pkl`/legacy checkpoint deserialization, Python/shell exec nodes, known-malicious/vulnerable/third-party custom node packs (`cnr_id`/`aux_id`) plus 1-hop referenced pack/sub-workflow scanning, OAST/raw-IP/script URLs, embedded API/private keys, XSS/prompt-injection; custom node `install.py`/runtime `pip`, unvalidated `PromptServer` routes, unsafe `torch.load`, global `sys.path`/`sys.modules` mutations and core module monkey-patching; `WEB_DIRECTORY` frontend JS remote `<script>`/`import()`/`eval` execution and `localStorage`/cookie/API-key exfiltration to external origins |

## 6. Provenance, Release Diff & Trusted Providers

### Provenance (`antibluff-static::provenance`)
- `PROVENANCE-NEW-PACKAGE-001` — Release shipped `< 7 days` after first publish.
- `PROVENANCE-PUBLISHER-CHANGE-001` — npm publisher absent from previous maintainers (`< 50%` team retained).
- `PROVENANCE-HOOK-INTRODUCED-001` — Install hook added or rewritten since previous release.
- `PROVENANCE-NEW-INDICATOR-001` — Strong finding in a file added/modified since previous release (`High/High` if surgical and unattested).
- **Long-standing & maturity suppression:** Identical non-credential findings present in a `>= 30`-day reference release (`>= 3` versions) on a byte-identical file (or rebuilt/sibling-platform `BinaryCapability` matches) have their **confidence** lowered to `Low` (`LONG_STANDING_MARK`, preserving `severity`). Unchanged credential findings are tagged (`UNCHANGED_CREDENTIAL_MARK`) for Jev. Established placeholders and verified year-old releases (without publisher change) similarly lower eligible findings' confidence to `Low`.

### Trusted Providers (`antibluff-static::trusted_providers`)
5 embedded JSON catalogs (`npm`, `pypi`, `browser_extensions`, `ide_extensions`, `homebrew_and_skills`; overridable via `ANTIBLUFF_TRUSTED_PROVIDERS_DIR`). Requires **two-attribute verification** (identity + canonical GitHub/GitLab/Bitbucket org, domain, or store ID).
- **Layer 1 (Hard Compromise Gate):** Blocks any relaxation if `DEOBF-*`, `YARA-*`, `>= High` `BIN-*`/`GHIDRA-*` (at `>= Medium` confidence), unattested registry provenance takeover signals (`PROVENANCE-PUBLISHER-CHANGE-001`, `PROVENANCE-HOOK-INTRODUCED-001`, or `High/High` `PROVENANCE-NEW-INDICATOR-001`), `AST-TAINT-EXFIL-001`, `AST-ZERODAY-SINK-001`, `>= High` `AST-PARAM-EXFIL-001`, Critical hook, `.pth`/`.pyc` tamper, `MANIFEST-PYPI-STEALER-DEPS-001`, `MANIFEST-NPM-PHANTOM-DEP-001` (excluding titles starting with `Newly Injected` / `Circular Self-Referential` or containing `Unreferenced` — so delegated trojan/typosquat security-primitive findings block, while `"Unreferenced Node Core Shims"` does not), `Critical` `MANIFEST-IDENTITY-MISMATCH-001`, hollow/broken/URL-dep/IDE-config, suspicious URL, or wiper-prompt/republishing-worm/detached-spawn/embedded-PE/silent-catch-credential titles are present. If Stage 3 (native binary analysis) or Stage 3b (registry provenance) trips Layer 1 after Stage 2, prior Layer-2 de-escalations are retroactively restored to their original confidence and Stage 4 withholds trusted-publisher flag lowering on provenance takeovers.
- **Layer 2 (Operational De-escalation):** Never deletes findings and preserves all code/evidence LLM slices (stripping only soft `manifest-identity-sign-*` slices). Browser-extension permission findings (`MANIFEST-EXT-DEBUGGER/COOKIES/ALLURLS/NATIVE-001`) and Low/Medium capability-only `BIN-*`/`GHIDRA-*` triage signals lower `confidence` to `Low` directly after Layer 1 passes; operational AST findings and `MANIFEST-NPM-HOOK-001` lower `confidence` to `Low` (preserving `severity`) only if scripts touch zero credential markers, spawn no shell, and contact only verified domains.

## 7. Native Binaries & Ghidra (`antibluff-binary`)

Skips binaries under `node_modules/` (when non-`node_modules` files exist), `sdist/` (when `wheel/` exists), `/.dylibs/`, `/.libs/`, `/test/`, `/tests/`, `.o` files, and duplicate SHA-256 hashes. Headless Ghidra (`analyzeHeadless` + `AntiBluffDecompile.java`) escalates when Goblin emits any finding, combined exec+net imports, RWX segments, or high-risk strings, capped at `max_ghidra_binaries` (default `2`) per artifact, `<= 16 MiB` binary size, `25s` timeout, and `12` decompiled functions per binary.

| Engine | Rule ID | Detects |
|---|---|---|
| **Goblin** | `BIN-MASQUERADE-EXT-001` (CRIT) | Native binary disguised with script/text/image extension |
| | `BIN-COMPRESSED-PAYLOAD-001` (CRIT/HIGH) | Embedded zlib/gzip stream, Cython compressed string table, or byte-shifted/XOR'd URL with actionable payload |
| | `BIN-RWX-001` (HIGH) | Executable + writable segment/section |
| | `BIN-PACKED-001` (HIGH/MED) | Section entropy `> 7.35` (packer sections like UPX/VMP or standard section + high-risk strings) |
| | `BIN-CAP-EXEC-NET-001` (HIGH/MED) | Combined exec + network imports (suppressed for standard shared libs without high-risk strings) |
| | `BIN-STR-001` (HIGH) | High-risk ASCII/UTF-16LE strings (C2, OAST, external raw IPs, SSH, Keychain; suppresses cloud-SDK constants in shared libs) |
| **Ghidra** | `GHIDRA-SINK-001` (CRIT/HIGH/MED) | Decompiled pseudo-C reaching dangerous exec/net/keychain/anti-debug sinks (up to 2 call-graph hops; skips runtime/CRT wrappers unless shell-exec) |

## 8. CVE & Malicious Advisories (`antibluff-cve`)

- `OSV-MAL-*` — `CRITICAL` (`MaliciousAdvisory`). Downgraded to `Medium/Medium` on `manifest/dependencies` for non-installing ecosystems (VSIX, browser extensions, Obsidian, OMZ, Cursor, Figma, Raycast, Neovim).
- `OSV-<id>` — `KnownCve` mapped from OSV `database_specific.severity` (default `High`), with alias deduplication across `GHSA-*`/`PYSEC-*`/`CVE-*`.
- `OSV-SCAN-INCOMPLETE-001` — Non-scoring diagnostic emitted if any OSV batch or advisory fetch fails.
- **Range-dependency `MAL-*` scanning:** Queries up to `400` non-dev range dependencies (in chunks of 100) and emits `OSV-MAL-*` only when an advisory covers every version (`introduced: "0"` with no fix event).
- **Bundled JS library fingerprinting:** Inspects non-test/non-doc JS filenames (10 libraries: `jquery`, `lodash`, `underscore`, `moment`, `handlebars`, `mustache`, `marked`, `dompurify`, `axios`, `crypto-js`) and first-2 KB header banners (4 libraries: `jquery`, `lodash`, `handlebars`, `dompurify`) against OSV `npm`.
- **Homebrew cross-ecosystem CVE probes:** Queries `OSS-Fuzz`, `PyPI`, `crates.io`, `Go`, and `npm` for non-`"stable"` Homebrew formula versions, suppressing `MAL-*` advisories on cross-ecosystem probes to avoid name-collision false positives.

## 9. Stage-4 Slice Gating (`slicing.rs`, `fallback_slicing.rs`, `analyzer.rs`)

Hook slices (`analyzer.rs`) include up to 2 referenced scripts (3,500-char head/hotspot/tail sample). When a package has no code slice or no `Critical` finding (bypassed for clean verified trusted providers with 0 findings and 0 slices), entrypoint fallback slicing (`fallback_slicing.rs`) picks up to 6 files (`<= 15` non-meta files) or 3 files (`> 15` non-meta files, requiring at least one existing finding, zero existing slices, `size_bytes <= 64 KB`, and `cap_score >= 2` — clean `> 15`-file packages with 0 findings and 0 slices are always skipped) gated by `has_acting_capability_marker`, sampling `5,000` chars (40% head, 20% hotspot window, 40% tail) plus up to `1,500` chars of manifest header context.
