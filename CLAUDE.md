# AI-ghidra

Ghidra reverse engineering framework with AI-oriented CLI integration and Skills marketplace support.

## Project Structure

- `Ghidra/` — Ghidra source code (Java, Gradle)
- `cli/` — AI-oriented CLI (`ghidra-ai`) and Java bridge
  - `bridge/` — GhidraCliBridge.java TCP bridge
  - `src/` — Node.js CLI source (TypeScript)
  - `test/` — Unit tests (vitest)
- `.claude/skills/` — Claude Code skill definitions
- `CC11001100-AI-ghidra-ghidra-ai/` — LobeHub Skills marketplace format
- `Dockerfile` — Containerized execution environment

## Building

```bash
# Build CLI only
cd cli && npm install && npm run build

# Build with Docker
docker compose build
```

## Using ghidra-ai CLI

```bash
# Install globally
npm install -g ghidra-ai

# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Analyze a binary
ghidra-ai --project myproject summary
ghidra-ai --project myproject decompile main
```

## Docker Usage

```bash
docker compose up ghidra-ai
docker compose exec ghidra-ai ghidra-ai --project myproject summary
```

## Skills Marketplace

This repository supports two skill marketplace formats:

- **Claude Code**: `.claude/skills/ghidra-ai/SKILL.md`
- **LobeHub**: `CC11001100-AI-ghidra-ghidra-ai/skill.md`

## Testing

```bash
cd cli && npm test
```

## Key Files

| File | Purpose |
|------|---------|
| `cli/bridge/GhidraCliBridge.java` | TCP bridge running in Ghidra JVM |
| `cli/src/index.ts` | CLI entry point |
| `cli/src/bridge.ts` | Bridge client (TCP connection management) |
| `cli/src/commands.ts` | Command handlers |
| `cli/src/config.ts` | Configuration constants |
| `.claude/skills/ghidra-ai/SKILL.md` | Claude Code skill definition |
| `CC11001100-AI-ghidra-ghidra-ai/skill.md` | LobeHub marketplace skill |
| `CC11001100-AI-ghidra-ghidra-ai/manifest.json` | LobeHub skill manifest |
