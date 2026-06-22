---
name: ghidra-ai-cli
description: >
    AI-oriented CLI for Ghidra reverse engineering. Use this skill when you need:
    binary analysis, decompilation, disassembly, function inspection, cross-reference
    analysis, string search, memory layout, import/export analysis, type system
    management, and call graph generation.
author: CC11001100
version: 1.0.0
category: reverse-engineering
tags:
  - ghidra
  - reverse-engineering
  - binary-analysis
  - decompiler
  - security
  - malware-analysis
homepage: https://github.com/android-security-engineer/ghidra-skills
repository: https://github.com/android-security-engineer/ghidra-skills
---

# Ghidra AI-CLI

AI-oriented command-line interface for the Ghidra reverse engineering framework. Import binaries, analyze functions, decompile code, trace cross-references, and explore memory — all from the terminal with JSON output designed for AI agent consumption.

> **Prerequisites:** Ghidra 11.0+ installed with `GHIDRA_INSTALL_DIR` environment variable set, Java 17+.

## Quick Start

```bash
# Set Ghidra installation path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Get program summary
ghidra-ai-cli --project myproject summary

# List functions
ghidra-ai-cli --project myproject functions --limit 50

# Decompile a function
ghidra-ai-cli --project myproject decompile main

# Find cross-references
ghidra-ai-cli --project myproject xref-to 0x401000
```

## Docker Usage

```bash
docker compose up ghidra-ai-cli
docker compose exec ghidra-ai-cli ghidra-ai-cli --project myproject summary
```

## Architecture

```
AI Agent ──► ghidra-ai-cli (Bash) ──► analyzeHeadless ──► GhidraAiCli.java (Ghidra JVM)
```

The CLI runs as a headless GhidraScript via `analyzeHeadless -postScript`. This provides:
- **Direct API access** — Java calls Ghidra API directly, no TCP bridge
- **No network layer** — Zero serialization overhead
- **Simple deployment** — No Node.js, no bridge management

## Command Reference

See [references/commands.md](references/commands.md) for complete command documentation.

## Analysis Workflows

See [references/workflows.md](references/workflows.md) for step-by-step analysis patterns.

## Headless Architecture

See [references/bridge.md](references/bridge.md) for technical details on the headless GhidraScript architecture.

## Output Formats

| Flag | Effect |
|------|--------|
| `--format json` | Compact JSON (default, best for AI agents) |
| `--format pretty` | Pretty-printed JSON |
| `--format compact` | Single-line JSON |

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `GHIDRA_INSTALL_DIR` | Yes | Path to Ghidra installation |
| `GHIDRA_PROJECT_DIR` | No | Base directory for projects (default: cwd) |
