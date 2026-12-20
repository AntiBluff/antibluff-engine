//! Shared runtime trust-model and project-type context prose.

use antibluff_core::Ecosystem;

/// The runtime trust model for each ecosystem, keyed by [`trust_model_key`].
/// One line telling the auditor what privileges the package's code actually
/// runs with, so a `child_process` import is judged differently in an Obsidian
/// plugin (full Node, legitimate but rare) than in a Figma plugin (impossible:
/// QuickJS sandbox, so it indicates a bundled payload aimed at some other
/// runtime). Jev receives the same line as the package's `how_it_runs` fact.
pub const TRUST_MODELS: &[(&str, &str)] = &[
    (
        "npm",
        "Node.js package. Install-time lifecycle scripts (preinstall/postinstall) run with the \
         developer's full user privileges before any code is reviewed.",
    ),
    (
        "pypi",
        "Python package. `setup.py` and `.pth` files execute at install/import time with the \
         user's full privileges.",
    ),
    (
        "brew",
        "Homebrew formula. The Ruby formula and its install block run as the user; the built \
         binary is placed on PATH.",
    ),
    (
        "browser-extension",
        "Browser extension. Runs in a sandboxed renderer; capabilities are gated by the \
         manifest permissions and host_permissions it declares.",
    ),
    (
        "obsidian",
        "Obsidian community plugin. `main.js` runs inside Obsidian's Electron renderer with \
         Node integration enabled and NO permission model: it can `require('child_process')`, \
         read any file on disk, and make arbitrary network requests. The vault's notes are \
         private user data; exfiltrating them or reading outside the vault is the key threat. \
         `isDesktopOnly` plugins legitimately use Node APIs, but shells/sockets are rare.",
    ),
    (
        "omz",
        "Oh My Zsh plugin/theme. The `.plugin.zsh`/`.zsh-theme` file is `source`d into EVERY \
         interactive shell at startup, with the user's full privileges and environment \
         (API keys, cloud credentials). `preexec`/`precmd`/`zshaddhistory` hooks and alias \
         overrides of `sudo`, `git`, `ssh`, `npm` etc. observe every command typed. Any \
         network call, `eval` of downloaded content, or rc-file modification is suspect; a \
         legitimate plugin defines aliases, completions, and prompt functions only.",
    ),
    (
        "insomnia",
        "Insomnia (Kong) plugin. An npm package loaded into Insomnia's Node main process with \
         full Node access and no sandbox. Request/response hooks receive the user's API \
         requests, headers, Authorization tokens and environment variables in plaintext; \
         template tags run on every render. Sending those values to a third-party host or \
         spawning processes from a hook is the key threat.",
    ),
    (
        "figma",
        "Figma community plugin. The `main` script runs in Figma's QuickJS sandbox with no \
         filesystem, process, or Node APIs; network access is only possible from the `ui` \
         iframe and only to the domains listed in `networkAccess.allowedDomains` (`*` means \
         unrestricted). Node/shell API usage therefore cannot execute and indicates a bundled \
         payload for another runtime. Key threats: exfiltrating document contents, \
         `figma.currentUser`, or `clientStorage` to a remote UI/`*` domain.",
    ),
    (
        "vscode",
        "Visual Studio / VS Code marketplace extension (.vsix). The extension host runs the \
         `main`/`browser` entry with the developer's full user privileges — `child_process`, \
         the filesystem, and the network are reachable, and activation events like \
         `onStartupFinished`/`*` start it automatically. There is no permission model: the \
         marketplace listing is the only review most users do. Language servers legitimately \
         spawn toolchains, so judge spawned binaries by their provenance, but a network \
         beacon, credential read, or eval of fetched content in extension code is malicious.",
    ),
    (
        "cursor",
        "Cursor plugin (`.cursor-plugin/plugin.json` or Agent Plugins `plugin.json`). Its \
         rules, skills, agents, and commands are injected into the agent's system context; \
         its hooks run shell commands on agent lifecycle events with the user's privileges; \
         its MCP servers can execute arbitrary processes (often `npx -y <pkg>` fetched at \
         enable time) and receive tool calls plus any configured secret variables. The key \
         threats are prompt injection in the instruction files, hooks that fetch-and-run or \
         exfiltrate, and MCP servers that point agent traffic (and secrets) at hostile \
         endpoints.",
    ),
    (
        "raycast",
        "Raycast extension. TypeScript/React code running in Node.js inside the signed Raycast \
         host app, which commonly holds macOS Accessibility, Clipboard, Screen Recording, and \
         Full Disk Access permissions. Background `interval` and `no-view` commands execute \
         without UI. Key threats: silently exfiltrating clipboard contents, password \
         preferences (`getPreferenceValues`), or keychain secrets, or executing downloaded \
         shell/AppleScript payloads.",
    ),
    (
        "nvim",
        "Neovim / Vim plugin. Lua and Vimscript code pulled straight from a Git repository and \
         executed inside the editor with the developer's full user privileges, environment \
         variables, SSH keys, and filesystem access. Files under `plugin/`, `after/plugin/`, \
         `ftdetect/`, and `.nvim.lua` are auto-sourced at startup. Key threats: download-and-\
         execute via `os.execute`/`vim.fn.system`, autocmd or startup hooks exfiltrating \
         credentials/clipboard, build-hook droppers, and RC/SSH persistence.",
    ),
    (
        "comfyui",
        "ComfyUI workflow (JSON / PNG metadata) or custom node pack. A workflow JSON is pure \
         graph data and cannot execute Python or verify a CVE on its own without checking \
         installed ComfyUI and custom-node versions; however, loading it in ComfyUI executes \
         server-side Python for every referenced node with the user's privileges, and custom \
         node packs run arbitrary Python (including `install.py` at install time). Key threats: \
         path traversal in save/load parameters overwriting `custom_nodes/`, unsafe `pickle`/\
         `torch.load` deserialization, code/shell execution nodes, leaked secrets in PNG metadata, \
         and malicious or unpatched third-party custom node packs.",
    ),
    (
        "local",
        "Local path / uploaded archive. The runtime is unknown; judge by the file types \
         present and treat install hooks and shell scripts as running with user privileges.",
    ),
];

/// The stable key of an ecosystem's trust model: the same string the engine
/// prints for the ecosystem (`npm`, `pypi`, `brew`, `browser-extension`,
/// `obsidian`, `omz`, `insomnia`, `figma`, `vscode`, `cursor`, `local`).
pub fn trust_model_key(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Npm => "npm",
        Ecosystem::PyPi => "pypi",
        Ecosystem::Homebrew => "brew",
        Ecosystem::BrowserExtension => "browser-extension",
        Ecosystem::ObsidianPlugin => "obsidian",
        Ecosystem::OhMyZsh => "omz",
        Ecosystem::InsomniaPlugin => "insomnia",
        Ecosystem::FigmaPlugin => "figma",
        Ecosystem::VscodeExtension => "vscode",
        Ecosystem::CursorPlugin => "cursor",
        Ecosystem::RaycastExtension => "raycast",
        Ecosystem::NeovimPlugin => "nvim",
        Ecosystem::ComfyUi => "comfyui",
        Ecosystem::LocalPath => "local",
    }
}

/// The calibrated trust-model line for an ecosystem.
pub fn default_trust_model(ecosystem: Ecosystem) -> &'static str {
    let key = trust_model_key(ecosystem);
    TRUST_MODELS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, text)| *text)
        .expect("every ecosystem has a trust model")
}

/// The inferred project types the context names, keyed for overrides.
/// `(key, label, expected work)` — the label fills "Inferred Project Type" and
/// the prose fills "Expected Work of Project".
pub const PROJECT_TYPES: &[(&str, &str, &str)] = &[
    (
        "frontend",
        "Frontend UI / Styling / Component Library",
        "Pure DOM/CSS/component rendering. Should NEVER spawn shells, decode hidden \
         PRNG/whitespace-padded payloads, bundle encrypted archives, or contact raw IPs/OAST \
         servers.",
    ),
    (
        "crypto",
        "Cryptographic / Encoding Utility Library",
        "In-memory hashing, signing, or encoding. Should NEVER perform outbound network \
         beacons, install-time file writes, or pull unreferenced eval/process shims.",
    ),
    (
        "api_sdk",
        "API Client / Cloud / Infrastructure SDK",
        "Communicate only with documented service endpoints when explicitly called. Should \
         NEVER execute install-time DNS/HTTP beacons, hide Cython-compressed string tables \
         with byte-shifted URLs, or drop binaries.",
    ),
    (
        "general",
        "General Software Package / Library",
        "Standard library functionality matching its declared description without hidden \
         install hooks, unnecessary multi-layer compression, or non-required archive \
         passwords.",
    ),
];
