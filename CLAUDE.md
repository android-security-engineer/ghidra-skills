# AI-ghidra

Ghidra reverse engineering framework with AI-oriented CLI integration.

## Project Structure

- `Ghidra/` — Ghidra source code (Java, Gradle)
- `cli/` — AI-oriented CLI (`ghidra-ai`) and Java bridge
  - `bridge/` — GhidraCliBridge.java TCP bridge
  - `src/` — Node.js CLI source (TypeScript)
- `.claude/skills/` — Claude Code skill definitions
- `CC11001100-AI-ghidra-ghidra-ai/` — LobeHub Skills marketplace format

## Building

```bash
# Build Ghidra (full)
./gradlew buildGhidra

# Build CLI only
cd cli && npm install && npm run build
```

## Using ghidra-ai CLI

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
ghidra-ai --project myproject summary
ghidra-ai --project myproject decompile main
```

## Key Files

| File | Purpose |
|------|---------|
| `cli/bridge/GhidraCliBridge.java` | TCP bridge running in Ghidra JVM |
| `cli/src/index.ts` | CLI entry point |
| `cli/src/bridge.ts` | Bridge client (TCP connection management) |
| `cli/src/commands.ts` | Command handlers |
| `.claude/skills/ghidra-ai/SKILL.md` | Claude Code skill definition |
| `CC11001100-AI-ghidra-ghidra-ai/skill.md` | LobeHub marketplace skill |