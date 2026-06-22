# ghidra-skills

Ghidra reverse engineering framework with AI-oriented CLI integration and Skills marketplace support.

## Project Structure

- `Ghidra/` — Ghidra source code (Java, Gradle)
- `cli/` — AI-oriented CLI (`ghidra-ai-cli`) and Java bridge
  - `java/` — GhidraAiCli.java headless GhidraScript
  - `bin/` — Shell launcher script
- `.claude/skills/` — Claude Code skill definitions
- `CC11001100-ghidra-skills-ghidra-ai-cli/` — LobeHub Skills marketplace format
- `Dockerfile` — Containerized execution environment

## Building

```bash
# No build step needed — Java script runs via Ghidra's analyzeHeadless
# For Docker:
docker compose build
```

## Using ghidra-ai-cli CLI

```bash
# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Analyze a binary
ghidra-ai-cli --project myproject summary
ghidra-ai-cli --project myproject decompile main
```

## Docker Usage

```bash
docker compose up ghidra-ai-cli
docker compose exec ghidra-ai-cli ghidra-ai-cli --project myproject summary
```

## Skills Marketplace

This repository supports two skill marketplace formats:

- **Claude Code**: `.claude/skills/ghidra-ai-cli/SKILL.md`
- **LobeHub**: `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md`

## Key Files

| File | Purpose |
|------|---------|
| `cli/java/GhidraAiCli.java` | Headless GhidraScript with all CLI commands |
| `cli/bin/ghidra-ai-cli` | Shell launcher for analyzeHeadless |
| `.claude/skills/ghidra-ai-cli/SKILL.md` | Claude Code skill definition |
| `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md` | LobeHub marketplace skill |
| `CC11001100-ghidra-skills-ghidra-ai-cli/manifest.json` | LobeHub skill manifest |