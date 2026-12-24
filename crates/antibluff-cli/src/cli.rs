use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "antibluff",
    version,
    about = "Scalable multi-ecosystem supply-chain reverse engineering & zero-day/CVE threat scanner (npm, PyPI, Homebrew, Browser Extensions, Obsidian, Oh My Zsh, Insomnia, Figma, VS Code/Visual Studio extensions, Cursor plugins, Raycast extensions, Neovim plugins, ComfyUI workflows)"
)]
pub struct Cli {
    /// Optional path to a `.env` file (defaults to `.env` in current working directory if present)
    #[arg(long, global = true)]
    pub env_file: Option<PathBuf>,

    /// Enable verbose debug logging
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Fetch, unpack, reverse, and scan one or more targets (npm:, pypi:, brew:, ext:, obsidian:, omz:, insomnia:, figma:, vscode:, cursor:, comfyui:, URL, or local path)
    Scan(ScanArgs),

    /// Scan many targets in parallel inside one process with shared caches and batched OSV queries
    ScanBatch(ScanBatchArgs),

    /// Verify local reverse-engineering toolchain (Ghidra Headless, Java, Tree-sitter, YARA, LLM config)
    Doctor,

    /// List built-in YARA, AST taint, Manifest, and Binary/Ghidra detection rules
    Rules,

    /// Scan a fixture list and write a findings fingerprint, or diff two fingerprints
    BenchCorpus {
        #[command(subcommand)]
        action: BenchAction,
    },
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Target(s) to scan, e.g. `npm:express@4.19.2`, `pypi:requests==2.31.0`, `brew:tree`, `ext:<chrome-store-url>`,
    /// `obsidian:dataview`, `omz:git` / `omz:zsh-users/zsh-autosuggestions`, `insomnia:insomnia-plugin-xdebug`,
    /// `figma:<plugin-id>` (manifest only), `vscode:ms-vscode.cpptools@1.35.6` / `vsix:redhat.java`
    /// (Visual Studio Marketplace, Open VSX and Cursor gallery fallbacks, or a
    /// marketplace/open-vsx.org URL),
    /// `cursor:anysphere/my-plugin@v1.2.0` (a Cursor/Agent-Plugins Git repository),
    /// `comfyui:./workflow.json` / `comfyui:<owner>/<repo>` (ComfyUI workflow JSON, PNG metadata, or custom node pack),
    /// or a local plugin folder / `.vsix` / `.zsh-theme` file
    #[arg(required = true)]
    pub targets: Vec<String>,

    /// Output format: terminal, json, or sarif
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional file path to save the report (JSON or SARIF)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    #[command(flatten)]
    pub common: CommonScanFlags,
}

#[derive(Args, Debug)]
pub struct ScanBatchArgs {
    /// Path to a JSONL file (objects with `"target"`, `"spec"`, or `"package"` field) or a plain-text file (one target per line; blank lines and `#` comments ignored)
    #[arg(long)]
    pub targets: PathBuf,

    /// Maximum number of targets to scan concurrently in-process
    #[arg(short, long, default_value_t = 4)]
    pub jobs: usize,

    /// Optional output JSONL file path (streams one JSON object per completed target; defaults to stdout)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Resume an interrupted batch by skipping targets already marked `"status": "ok"` in `--output`
    #[arg(long)]
    pub resume: bool,

    /// Optional per-target wall-clock timeout in seconds
    #[arg(long)]
    pub timeout: Option<u64>,

    /// Override the on-disk cache directory for artifacts and redb caches
    #[arg(long, env = "ANTIBLUFF_CACHE_DIR")]
    pub cache_dir: Option<PathBuf>,

    /// Number of redb shards for the shared batch report cache (1 = single report-cache.redb file)
    #[arg(long, default_value_t = 1)]
    pub cache_shards: usize,

    /// Disable package-level report caching (stage-level caches still apply)
    #[arg(long)]
    pub no_report_cache: bool,

    /// Disable upfront OSV `/v1/querybatch` pre-warming for pinned targets
    #[arg(long)]
    pub no_osv_prewarm: bool,

    /// Optional JSON file path to write the aggregate batch summary
    #[arg(long)]
    pub summary_output: Option<PathBuf>,

    #[command(flatten)]
    pub common: CommonScanFlags,
}

#[derive(Args, Debug, Clone)]
pub struct CommonScanFlags {
    /// Disable Ghidra headless binary decompilation (Goblin fast triage still runs)
    #[arg(long)]
    pub no_ghidra: bool,

    /// Maximum seconds per binary for Ghidra headless analysis
    #[arg(long, env = "ANTIBLUFF_GHIDRA_TIMEOUT_SECS", default_value_t = 25)]
    pub ghidra_timeout: u64,

    /// Maximum number of native binaries per package to decompile with Ghidra
    #[arg(long, env = "ANTIBLUFF_MAX_GHIDRA_BINARIES", default_value_t = 2)]
    pub max_ghidra_binaries: usize,

    /// Disable online OSV.dev CVE & MAL-* advisory queries
    #[arg(long)]
    pub no_osv: bool,

    /// Disable the metadata-only registry lookup for on-device targets (provenance
    /// signals then rely purely on what is on disk)
    #[arg(long)]
    pub no_registry_metadata: bool,

    /// Disable Stage 4 (the Jev audit and the LLM semantic audit)
    #[arg(long)]
    pub no_llm: bool,

    /// Stage 4 auditor: `jev` (Jev decides, the LLM only reads what Jev could not decide),
    /// `openai` (the LLM audits alone), `agent` (a tool-using LLM deep-audits every
    /// package with even one non-CVE finding: it reads files, searches, decodes payloads,
    /// and reverse-engineers binaries itself), or `hybrid` (Jev screens first and escalates
    /// uncertain/mid-band packages to the tool-using agent). Overrides ANTIBLUFF_AUDITOR.
    /// Default: `jev` when SARVAM_API_KEY is set. Otherwise the generative auditor runs alone.
    #[arg(long, value_parser = ["jev", "openai", "agent", "hybrid"])]
    pub auditor: Option<String>,

    /// OpenAI-compatible LLM API endpoint URL (overrides LLM_BASE_URL)
    #[arg(long)]
    pub llm_url: Option<String>,

    /// Generative auditor API key (overrides LLM_API_KEY and SARVAM_API_KEY)
    #[arg(long)]
    pub llm_key: Option<String>,

    /// LLM model identifier (overrides LLM_MODEL)
    #[arg(long)]
    pub llm_model: Option<String>,

    /// LLM sampling temperature (overrides LLM_TEMPERATURE)
    #[arg(long)]
    pub llm_temp: Option<f64>,

    /// Additional external YARA (.yar) rules file to load
    #[arg(long)]
    pub yara_rules: Option<PathBuf>,

    /// Load user-authored detection skills from this directory: one folder
    /// per skill (SKILL.md guidance the agentic auditor consults via its
    /// `load_skill` tool, optional questions.json / context.json payloads,
    /// optional rules/*.yar static rules). See docs/07-detection-skills.md.
    /// Overrides ANTIBLUFF_SKILLS_DIR.
    #[arg(long, env = "ANTIBLUFF_SKILLS_DIR")]
    pub skills_dir: Option<PathBuf>,

    /// Disable one detection skill by folder id (repeatable)
    #[arg(long)]
    pub skills_off: Vec<String>,

    /// Force re-downloading and re-extracting cached packages
    #[arg(long)]
    pub force_refresh: bool,
}

#[derive(Subcommand, Debug)]
pub enum BenchAction {
    /// Scan each target in a file (one per line) and write an equivalence fingerprint
    Run {
        /// Text file of targets (`npm:`, `pypi:`, `obsidian:`, `omz:`, `insomnia:`, `figma:`, `vscode:`, `cursor:`, or a local path). Blank lines and `#` comments are ignored.
        #[arg(long)]
        targets_file: PathBuf,

        /// Where to write the fingerprint JSON
        #[arg(short, long)]
        output: PathBuf,

        /// Query OSV for known CVEs (off by default so a local corpus stays offline)
        #[arg(long)]
        osv: bool,

        /// Run the LLM auditor (off by default; responses are not deterministic)
        #[arg(long)]
        llm: bool,

        /// Run Ghidra on native binaries (off by default)
        #[arg(long)]
        ghidra: bool,

        /// Ignore extract and per-file caches
        #[arg(long)]
        force_refresh: bool,
    },

    /// Exit non-zero when two fingerprint files differ
    Compare { left: PathBuf, right: PathBuf },
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Debug)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}
