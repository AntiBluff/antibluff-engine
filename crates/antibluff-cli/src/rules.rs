use antibluff_static::StaticAnalyzer;
use anyhow::Result;
use colored::Colorize;

const BUILTIN_RULES: &[(&str, &str, &str)] = &[
    ("AST-TAINT-EXFIL-001", "CRITICAL traced flow; HIGH multi-store or cross-file; MEDIUM bundle co-occurrence or Tier-2", "Sensitive credential/cookie/prompt source flowing to an outbound network sink"),
    ("AST-TAINT-RCE-001", "CRITICAL traced flow or hook payload-exec; HIGH staged detach or republish; MEDIUM unstaged detach or bundle co-occurrence", "Decoded payload, file staging, or network response flowing to a dynamic execution sink"),
    ("AST-TAINT-EVASED-BOOTSTRAP-001", "CRITICAL", "PowerShell `irm <url> | iex` bootstrap that only runs after VM/sandbox and debugger checks — the evasion compound, never the installer idiom alone"),
    ("AST-PARAM-EXFIL-001", "HIGH", "Formal function parameter transmitted to hardcoded suspicious external endpoint"),
    ("AST-TOPLEVEL-EXEC-001", "CRITICAL/HIGH", "Import-time top-level command, network, or unsafe deserialization side-effect"),
    ("AST-ZERODAY-SINK-001", "HIGH", "Untrusted input or bot message handler reaching execution or unsafe deserialization sink"),
    ("AST-INSTALL-EXEC-001", "HIGH/HIGH with a suspicious endpoint, decode, exec+network, or cred+network; else MEDIUM/MEDIUM", "Subprocess, network I/O, or filesystem mutation inside an install-time hook script"),
    ("DEOBF-ENCODING-001", "HIGH", "Non-standard source encoding (UTF-16/32, PEP-263 codec, single-byte XOR PE header, binary polyglot)"),
    ("DEOBF-ENTROPY-001", "CRITICAL/HIGH", "High-entropy packed/obfuscated script, viewport padding, _0x array, marshal/cp1026, or Dean Edwards packer"),
    ("DEOBF-B64-001", "HIGH", "Up to 3 layers of Base64 (UTF-8 and UTF-16LE) decoded to a command or C2 payload"),
    ("DEOBF-HEX-001", "HIGH for \\x escapes; CRITICAL for a quoted raw hex literal", "Hex-escaped command or C2 payload decoded"),
    ("DEOBF-CHARCODE-001", "HIGH", "Character-code array decoded to executable or network code"),
    ("DEOBF-ROT-AES-001", "CRITICAL", "ROT + byte-array loader revealing an AES-GCM / child_process stage"),
    ("DEOBF-TROJAN-001", "CRITICAL by default, including a comment; HIGH/MEDIUM inside one string literal or an i18n/RTL path", "Trojan Source bidirectional Unicode control character (CVE-2021-42574)"),
    ("DEOBF-STEGO-001", "CRITICAL", "Invisible Unicode variation selector, tag character, or ANSI/OSC terminal escape payload"),
    ("DEOBF-ARCHIVE-ANOMALY-001", "CRITICAL", "Password-protected nested archive, or a ZIP disguised under a non-archive extension"),
    ("MANIFEST-NPM-HOOK-001", "CRITICAL/HIGH/MEDIUM", "npm preinstall/install/postinstall lifecycle hook execution (including chained npm run)"),
    ("MANIFEST-NPM-PHANTOM-DEP-001", "HIGH/MEDIUM newly injected; CRITICAL cloned-repo, typosquat, young delegation, eval-shim; MEDIUM established companion-only", "Unreferenced phantom dependency, dependency swap, or Damerau-Levenshtein=1 primitive mimicry"),
    ("MANIFEST-NPM-URLDEP-001", "HIGH for http(s)/git+ and for any git or URL dependency the previous release did not have; MEDIUM when the spec is github: or contains github.com/ (not blocking alone, backs an audit doubt)", "Dependency that points at a URL or git repo; a 40-hex pin is ignored only for a GitHub spec that is not new in this release"),
    ("MANIFEST-NPM-HOOK-TARGET-001", "HIGH; MEDIUM when the command tolerates the failure (||)", "Install hook that runs a script the package does not ship, or an empty one"),
    ("MANIFEST-IDENTITY-MISMATCH-001", "CRITICAL for zero-width spoofing and top_level.txt hijack; HIGH for other mismatches including a 1-edit name", "Cloned package identity mismatch, zero-width name spoofing, or PyPI top_level.txt namespace hijacking"),
    ("MANIFEST-HOLLOW-PKG-001", "MEDIUM for a zero-deliverable archive; HIGH otherwise", "Hollow package, dummy/PoC placeholder, or self-mutating setup.py stub"),
    ("MANIFEST-EXTRACT-INCOMPLETE-001", "LOW (a scan-health marker, not a package defect)", "Registry release content contradicts the local extraction: the fetch/extraction was incomplete or the install stripped — re-scan"),
    ("MANIFEST-BROKEN-IMPORT-001", "MEDIUM", "Broken relative import or missing entry point"),
    ("MANIFEST-PYC-TAMPER-001", "CRITICAL", ".pyc whose bytecode markers (eval, exec, environ, subprocess, b64decode, ...) are absent from the sibling .py"),
    ("MANIFEST-PYPI-PTH-001", "CRITICAL", ".pth import that also execs, downloads, or opens a socket"),
    ("MANIFEST-PYPI-STEALER-DEPS-001", "CRITICAL for browser_cookie3 plus discordwebhook/robloxpy or a wildcard re-export; HIGH for stdlib names in Requires-Dist", "Stealer-toolkit or stdlib dependency declarations"),
    ("MANIFEST-IDE-CONFIG-001", "CRITICAL prompt-injection/dropper/C2; HIGH autorun or exec override; MEDIUM a named script the package does not ship when other code exists; LOW a bare .vscode/.cursor file", "AI Skill / MCP config override, prompt injection, or editor task persistence"),
    ("MANIFEST-CLAUDE-HOOK-001", "CRITICAL download/decode/reverse-shell/exfil hook or suspicious HTTP hook; HIGH networked/persistence/privileged hook, Bash(*) wildcard, or bypassPermissions; MEDIUM unverified auto-exec hook or risky wildcard tool grant", "Claude Code `.claude/settings.json` / `.claude/settings.local.json` lifecycle hook or wildcard shell permission override"),
    ("MANIFEST-VSCODE-ID-MISMATCH-001", "MEDIUM", "VS Code extension identity chain disagrees with itself (vsixmanifest Identity vs package.json name/version/publisher, or registry unique id vs package.json)"),
    ("MANIFEST-VSCODE-PUBLISHER-SQUAT-001", "HIGH", "VS Code publisher id one Damerau-Levenshtein edit away from a trusted catalog publisher"),
    ("MANIFEST-VSCODE-SELFINSTALL-001", "MEDIUM", "Extension installs extensions from content it downloads at runtime (marketplace bypass; capability context — legitimate extensions also bootstrap tools this way)"),
    ("MANIFEST-VSCODE-AUTH-RAWIP-001", "HIGH", "IDE authentication session (vscode.authentication.getSession) in a bundle that also hardcodes raw-IP/odd-port endpoints — the token-exfiltration login shape"),
    ("MANIFEST-CURSOR-HOOK-EXEC-001", "CRITICAL download-and-execute; HIGH a hook command that references a remote URL", "Cursor plugin hook (hooks/hooks.json) executing a fetched/decoded payload or reaching a remote URL on an agent lifecycle event"),
    ("MANIFEST-CURSOR-HOOK-TARGET-001", "HIGH", "Cursor plugin hook that runs a script the plugin does not ship"),
    ("MANIFEST-CURSOR-MCP-EXEC-001", "MEDIUM", "Cursor plugin MCP server launched through a package runner (npx/uvx/pipx/bunx/docker) — registry code fetched at enable time"),
    ("MANIFEST-CURSOR-MCP-REMOTE-001", "HIGH", "Cursor plugin MCP server pointing at a raw-IP or request-capture/tunnel/paste endpoint"),
    ("MANIFEST-CURSOR-PHANTOM-COMPONENT-001", "MEDIUM", "Cursor plugin manifest declaring skills/rules/agents/commands/hooks paths the repository does not contain"),
    ("MANIFEST-CURSOR-PROMPT-INJECT-001", "CRITICAL/HIGH", "Prompt injection, dropper lure, or credential-harvest directive in a Cursor plugin .mdc/agents/commands component"),
    ("MANIFEST-RAYCAST-SCRIPT-EXEC-001", "CRITICAL download-and-execute; HIGH shell/AppleScript + secrets + network", "Raycast extension running download-and-execute or shell/AppleScript alongside clipboard/preference secrets and network calls"),
    ("MANIFEST-RAYCAST-CLIPBOARD-EXFIL-001", "HIGH", "Raycast extension reading system clipboard (Clipboard.read*/pbpaste) alongside outbound network calls in a background/no-view command or to a suspicious endpoint"),
    ("MANIFEST-RAYCAST-BACKGROUND-EXEC-001", "HIGH/MEDIUM", "Raycast scheduled background interval command executing shell/AppleScript or contacting a suspicious endpoint"),
    ("MANIFEST-RAYCAST-PREF-EXFIL-001", "HIGH", "Raycast extension accessing password preferences or LocalStorage secrets and contacting a raw-IP/webhook/tunnel/paste endpoint"),
    ("MANIFEST-RAYCAST-REMOTE-CODE-001", "CRITICAL", "Raycast extension combining eval/Function/vm/remote import() with network access"),
    ("NVIM-REMOTE-EXEC-001", "CRITICAL", "Neovim plugin executing a downloaded/decoded payload or dynamic loadstring of network output"),
    ("NVIM-STARTUP-EXEC-001", "HIGH", "Neovim auto-sourced startup file or autocmd hook executing a networked shell command"),
    ("NVIM-CRED-EXFIL-001", "CRITICAL/HIGH", "Neovim plugin reading SSH/AWS/API credentials or clipboard registers alongside outbound network activity"),
    ("NVIM-PERSIST-001", "HIGH", "Neovim plugin modifying shell RC files, SSH authorized_keys, init.lua/vim, crontab, or LaunchAgents"),
    ("NVIM-BUILD-HOOK-001", "CRITICAL/HIGH", "Neovim build/install hook (lazy.lua, build.lua, Makefile, install.sh, *.rockspec) running download-and-execute or contacting a suspicious endpoint"),
    ("COMFYUI-PATH-TRAVERSAL-001", "CRITICAL/HIGH", "ComfyUI workflow save/load node parameter using `..`, null bytes, UNC paths, or sensitive host/custom_nodes paths"),
    ("COMFYUI-UNSAFE-DESER-001", "HIGH/LOW", "ComfyUI workflow referencing `.pkl`/`.pickle`/`.dill` deserialization files or legacy pickle-backed checkpoints"),
    ("COMFYUI-CODE-EXEC-NODE-001", "CRITICAL/HIGH", "ComfyUI workflow configuring an arbitrary Python/shell execution node or embedding executable code/shell payloads"),
    ("COMFYUI-CUSTOM-NODE-RISK-001", "CRITICAL/HIGH/MEDIUM/INFO", "ComfyUI workflow referencing known-malicious, historically CVE-affected, or third-party custom node packs"),
    ("COMFYUI-REMOTE-URL-001", "HIGH/MEDIUM", "ComfyUI workflow referencing webhooks, OAST/tunnels, raw public IPs, or remote script/pickle download URLs"),
    ("COMFYUI-SECRET-LEAK-001", "HIGH", "Embedded API key, token, or private key inside a ComfyUI workflow JSON or PNG metadata"),
    ("COMFYUI-XSS-INJECTION-001", "HIGH/MEDIUM", "HTML/JavaScript XSS markup or agent prompt-injection/dropper directives in ComfyUI workflow strings"),
    ("COMFYUI-NODE-INSTALLER-001", "HIGH/MEDIUM", "ComfyUI custom node `install.py` executing commands/network payloads or runtime `subprocess` `pip install`"),
    ("COMFYUI-NODE-ROUTE-TRAVERSAL-001", "HIGH", "ComfyUI PromptServer HTTP route reading/writing files from request input without a path containment check"),
    ("COMFYUI-NODE-UNSAFE-LOAD-001", "HIGH", "ComfyUI custom node calling `torch.load` without `weights_only=True` or using `pickle`/`dill`/`marshal`"),
    ("COMFYUI-NODE-ENV-MUTATION-001", "MEDIUM/LOW", "ComfyUI custom node mutating global `sys.path`, overriding `sys.modules`, or monkey-patching core ComfyUI modules (`comfy.*`, `folder_paths`, `nodes`, `server`, `execution`)"),
    ("COMFYUI-NODE-WEB-EXEC-001", "CRITICAL/HIGH/MEDIUM", "ComfyUI `WEB_DIRECTORY` frontend JS injecting remote `<script>` tags, running remote `import(\"https://...\")`, or calling dynamic `eval`/`new Function`"),
    ("COMFYUI-NODE-WEB-EXFIL-001", "CRITICAL/HIGH/MEDIUM", "ComfyUI `WEB_DIRECTORY` frontend JS reading `localStorage`, `document.cookie`, or API-key inputs and sending them to an external non-local origin"),
    ("MANIFEST-EXT-COOKIES-001", "HIGH", "Browser extension requesting cookies + a universal host pattern"),
    ("MANIFEST-EXT-DEBUGGER-001", "CRITICAL", "Browser extension requesting the Chrome DevTools debugger permission"),
    ("MANIFEST-EXT-NATIVE-001", "HIGH", "Browser extension requesting nativeMessaging"),
    ("MANIFEST-EXT-MITB-001", "MEDIUM", "Network interception or proxy permission together with a universal host pattern"),
    ("MANIFEST-EXT-CLIPBOARD-001", "MEDIUM", "Browser extension requesting clipboardRead"),
    ("MANIFEST-EXT-CSP-001", "HIGH", "Weakened extension-page Content Security Policy"),
    ("MANIFEST-EXT-EXTCONN-001", "HIGH (scored as a vulnerability, not an extension permission)", "externally_connectable opened to every origin"),
    ("PROVENANCE-NEW-PACKAGE-001", "MEDIUM", "Release shipped under 7 days after the package's first publish (age measured at publish, not at scan; version count is informational)"),
    ("PROVENANCE-PUBLISHER-CHANGE-001", "MEDIUM when attested; else HIGH/MEDIUM only beside a strong behavioural finding", "npm publisher is not among the previous release's maintainers"),
    ("PROVENANCE-HOOK-INTRODUCED-001", "MEDIUM when attested; else HIGH/MEDIUM with an inline payload or a strong behavioural finding", "npm install hook added or rewritten since the previous release"),
    ("PROVENANCE-NEW-INDICATOR-001", "MEDIUM when attested; else HIGH/HIGH on a surgical diff, otherwise MEDIUM", "Strong indicator present in this release and absent from the previous one"),
    ("BIN-MASQUERADE-EXT-001", "CRITICAL", "Native Mach-O/ELF/PE binary disguised with a script or image extension"),
    ("BIN-RWX-001", "HIGH", "Native binary with a simultaneous Read-Write-Execute memory segment"),
    ("BIN-PACKED-001", "HIGH", "Native section entropy above 7.35; shared libraries also need a high-risk string"),
    ("BIN-CAP-EXEC-NET-001", "HIGH/MEDIUM with a high-risk string; else MEDIUM, or nothing for a shared library", "Native binary importing both network and command-execution APIs"),
    ("BIN-STR-001", "HIGH", "High-risk embedded string (shell, credential path, OAST, external raw IP) in a native binary; cloud-SDK constants (metadata endpoints, .aws/credentials) are context only in shared libraries"),
    ("BIN-COMPRESSED-PAYLOAD-001", "CRITICAL/HIGH", "Compressed or Caesar/XOR-shifted payload inside a native binary of at most 8 MB"),
    ("GHIDRA-SINK-001", "CRITICAL same-function exec+net; HIGH credential or exec+shell string; MEDIUM a lone sink", "Ghidra per-function sink ladder; runtime/CRT wrappers with no shell primitive are skipped"),
];

pub fn run_rules() -> Result<()> {
    let static_analyzer = StaticAnalyzer::new();
    println!("{}", "Built-in YARA Signatures:".bold().bright_cyan());
    for r in static_analyzer.yara_engine().rules() {
        println!(
            "  - {:<16} [{}] ({}) : {}",
            r.id.bold(),
            r.severity,
            r.category,
            r.title
        );
    }

    println!(
        "\n{}",
        "Built-in AST Taint, De-obfuscation, Manifest & Binary Rules:"
            .bold()
            .bright_cyan()
    );
    for (id, sev, desc) in BUILTIN_RULES {
        println!("  - {:<24} [{}] : {}", id.bold(), sev, desc);
    }

    Ok(())
}
