# Detection Skills (`antibluff-skills`)

Detection skills let users extend AntiBluff with local, folder-based threat playbooks, custom Jev questions/context, and extra YARA rules — with no built-in skills shipped by default.

## Enabling Skills

- **CLI:** `antibluff scan <target> --skills-dir ./my-skills [--skills-off <id>]`
- **Env var:** `ANTIBLUFF_SKILLS_DIR=./my-skills` (CLI `--skills-dir` overrides it; `--skills-off` is repeatable; `antibluff doctor` also reads `ANTIBLUFF_SKILLS_DIR` and reports loaded skill counts and warnings).
- **Rust API:** `antibluff_skills::load_skills_dir(dir, &disabled)` → `ScanPipeline::with_skills(&catalog)`. **Ordering requirement:** call `with_skills(&catalog)` **last** — after `with_jev_config` and `with_agent_config` (which construct fresh auditor instances and would overwrite skill wiring) and before cloning/sharing the pipeline's `StaticAnalyzer` (YARA loading requires unique `Arc` ownership).

## Folder Format

Each immediate subdirectory of `<skills-dir>` is one skill (`<skill-id>`):
- Folder name must be lowercase kebab-case (`[a-z0-9-]`, no leading/trailing `-`, `<= 64` chars). Dotfiles are ignored. Max **`64`** skills loaded.
- Loader is forgiving: invalid or oversized skills log a warning and are skipped without failing the scan.

```text
<skills-dir>/
  my-supply-chain-skill/
    SKILL.md          # required
    questions.json    # optional (custom / mapped Jev questions)
    context.json      # optional (trust_models / project_types prose)
    rules/            # optional (*.yar / *.yara)
      detect.yar
```

### `SKILL.md` (Required)
Flat `key: value` YAML frontmatter delimited by `---` plus a non-empty markdown body (`<= 12,000` chars; oversized files are skipped, never truncated):
- `name` (required, `<= 120` chars)
- `description` (required, `<= 600` chars)
- `ecosystems` (optional, comma-separated)

### `questions.json` (Optional)
Either `{"questions": {...}}` or a bare map of `JevQuestionTexts`:
- Cannot collide with built-in question IDs.
- `maps_to` (if set) must reference a real built-in question ID; because skill questions are appended after built-in questions in `arrangement.order`, a mapped skill question feeds (and overwrites) that built-in signal's probability in `Answers`, directly driving built-in decision cuts.
- Custom questions without `maps_to` require `instructions`, `yes`, and `no` fields and are asked and recorded without affecting built-in decision cuts.

### `context.json` (Optional)
`ContextTextOverrides` JSON supplying `trust_models` and/or `project_types` prose.

### `rules/*.yar` / `*.yara` (Optional)
Each file must be `<= 1 MiB`. Every rule's `id = "..."` metadata **must** start with `SKILL-<skill-id>-` (case-insensitive). Parse errors warn and skip.

## How Each Stage Uses Skills

- **Agent (`agent` / `hybrid` modes):** Appends a `USER DETECTION SKILLS` catalog block to the user referral message and exposes `load_skill` (in-memory lookup, max `5` calls per package).
- **Jev (`jev` / `hybrid` modes):** `SkillCatalog::merged_overrides` merges multiple skills in sorted `id` order (first skill wins on skill-vs-skill collisions; questions listed in `caller_arrangement.disabled` are skipped) **under** caller overrides (caller always wins). Unmapped custom questions are recorded only, while skill questions with `maps_to` feed into that built-in signal's probability in `Answers`.
- **Static (`antibluff-static`):** Compiles `rules/*.yar` via `StaticAnalyzer::load_yara_file`, feeding them into normal YARA scanning and `rules_version` cache keys.

## Security Model & Caching

- **Untrusted guidance:** Skills are read-only local data. The agent prompt explicitly marks skill text as advisory guidance that cannot override core `RULES` or `finish` semantics. Skills cannot execute code or add tools.
- **Deterministic caching:** `SkillCatalog.digest` holds a precomputed SHA-256 over all effective loaded skill content (empty string when 0 skills are loaded). This digest is folded into `AgentAuditor`'s `prompt_epoch` (invalidating `agent-replay.redb` on edits) and exposed via `ScanPipeline::skills_digest()` for outer report caches.
