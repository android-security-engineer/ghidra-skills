---
name: ghidra-ai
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
homepage: https://github.com/CC11001100/AI-ghidra
repository: https://github.com/CC11001100/AI-ghidra
---

# Ghidra AI-CLI

AI-oriented command-line interface for the Ghidra reverse engineering framework. Import binaries, analyze functions, decompile code, trace cross-references, and explore memory — all from the terminal with JSON output designed for AI agent consumption.

> **Prerequisites:** Ghidra 11.0+ installed with `GHIDRA_INSTALL_DIR` environment variable set, Java 21+, and Node.js 20+.

## Quick Start

```bash
# Set Ghidra installation path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Get program summary
ghidra-ai --project myproject summary

# List functions
ghidra-ai --project myproject functions --limit 50

# Decompile a function
ghidra-ai --project myproject decompile main

# Find cross-references
ghidra-ai --project myproject xref-to 0x401000
```

## Docker Usage

```bash
docker compose up ghidra-ai
docker compose exec ghidra-ai ghidra-ai --project myproject summary
```

## Architecture

```
AI Agent ──► ghidra-ai CLI (Node.js) ──TCP──► GhidraCliBridge.java (Ghidra JVM)
```

The CLI connects to a Java bridge running inside Ghidra's headless JVM. This provides:
- **Fast queries** — No JVM startup overhead per command
- **Auto-start** — Bridge starts automatically when needed
- **Per-project isolation** — Each project gets its own bridge process

## Command Reference

See [references/commands.md](references/commands.md) for complete command documentation.

## Analysis Workflows

See [references/workflows.md](references/workflows.md) for step-by-step analysis patterns.

## Bridge Architecture

See [references/bridge.md](references/bridge.md) for technical details on the TCP bridge protocol.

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
