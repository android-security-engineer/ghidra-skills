---
name: ghidra-ai-cli
version: 1.0.0
description: >
    Use ghidra-ai-cli for reverse engineering tasks: binary analysis, decompilation,
    function inspection, cross-reference analysis, pattern discovery, and type system
    management. Activate when the user requests:
    - Binary analysis or reverse engineering
    - Decompilation or disassembly
    - Function listing, inspection, or renaming
    - Cross-reference or call graph analysis
    - String or byte pattern searches
    - Memory layout analysis
    - Ghidra project management
    - Type management (structs, enums, typedefs)
    - Import/export analysis
tags: [reverse-engineering, ghidra, binary-analysis, decompiler, security, malware-analysis]
---

# ghidra-ai-cli Agent Reference

AI-oriented CLI for Ghidra reverse engineering. Binary name: `ghidra-ai-cli`.

## Architecture

```
ghidra-ai-cli (Bash) ──► analyzeHeadless ──► GhidraAiCli.java (GhidraScript in Ghidra JVM)
```

- **Direct API access**: Java GhidraScript calls Ghidra API directly, no network layer
- Each command runs as a headless `analyzeHeadless -postScript` invocation
- Per-command JVM startup (~10-30s) — no persistent bridge needed
- JSON output to stdout, compatible with AI agent consumption

## Prerequisites

- **Ghidra 11.0+** installed with `GHIDRA_INSTALL_DIR` set
- **Java 17+** (required by Ghidra)

## Quick Start

```bash
# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Import and analyze a binary (first run auto-starts bridge)
ghidra-ai-cli --project myproject decompile main

# List functions
ghidra-ai-cli --project myproject functions --limit 50

# Get program summary
ghidra-ai-cli --project myproject summary
```

## Command Reference

### Program Overview

```bash
ghidra-ai-cli --project P summary              # Program summary (name, language, entry, counts)
```

### Function Operations

```bash
ghidra-ai-cli --project P functions             # List all functions
ghidra-ai-cli --project P functions --limit 50  # Limit results
ghidra-ai-cli --project P functions --offset 10 # Pagination
ghidra-ai-cli --project P decompile main        # Decompile function by name
ghidra-ai-cli --project P decompile 0x401000    # Decompile function by address
ghidra-ai-cli --project P disasm 0x401000        # Disassemble at address
ghidra-ai-cli --project P disasm 0x401000 --count 50  # More instructions
```

### String & Symbol Analysis

```bash
ghidra-ai-cli --project P strings               # List defined strings
ghidra-ai-cli --project P strings --limit 200   # More results
ghidra-ai-cli --project P symbols               # List symbols
```

### Cross-References

```bash
ghidra-ai-cli --project P xref-to 0x401000      # References TO address
ghidra-ai-cli --project P xref-from 0x401000    # References FROM address
```

### Call Graph

```bash
ghidra-ai-cli --project P callers main          # Who calls main?
ghidra-ai-cli --project P callees main          # What does main call?
```

### Memory Analysis

```bash
ghidra-ai-cli --project P mem-map               # Memory block layout
ghidra-ai-cli --project P mem-read 0x401000      # Read 256 bytes
ghidra-ai-cli --project P mem-read 0x401000 --size 1024  # Read 1024 bytes
```

### Import/Export Analysis

```bash
ghidra-ai-cli --project P imports               # List imports
ghidra-ai-cli --project P exports               # List exports
```

### Type System

```bash
ghidra-ai-cli --project P types                 # List data types
ghidra-ai-cli --project P type MyStruct         # Get type details
```

### Comments

```bash
ghidra-ai-cli --project P comments              # List all comments
```

## Output Formats

| Flag | Effect |
|------|--------|
| `--format json` | Compact JSON (default) |
| `--format pretty` | Pretty-printed JSON |
| `--format compact` | Single-line JSON |

## Agent Best Practices

### 1. Summary-First Pattern

Always start with summary to understand the binary:

```bash
ghidra-ai-cli --project P summary
```

### 2. Count-Aware Fetching

Use `--limit` to avoid overwhelming context:

```bash
ghidra-ai-cli --project P functions --limit 30
```

### 3. Targeted Decompilation

Decompile specific functions, not everything:

```bash
ghidra-ai-cli --project P decompile suspicious_func
```

### 4. Trace Data Flow with Xrefs

```bash
ghidra-ai-cli --project P xref-to 0x401000
ghidra-ai-cli --project P callers suspicious_func
```

## Analysis Workflow

```bash
# 1. Overview
ghidra-ai-cli --project analysis summary

# 2. List named functions
ghidra-ai-cli --project analysis functions --limit 50

# 3. Find interesting strings
ghidra-ai-cli --project analysis strings --limit 100

# 4. Decompile target
ghidra-ai-cli --project analysis decompile main

# 5. Trace references
ghidra-ai-cli --project analysis xref-to 0x401000
ghidra-ai-cli --project analysis callers main

# 6. Check memory layout
ghidra-ai-cli --project analysis mem-map
```

## Docker Usage

```bash
docker compose up ghidra-ai-cli
docker compose exec ghidra-ai-cli ghidra-ai-cli --project myproject summary
```

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `GHIDRA_INSTALL_DIR` | Ghidra installation path (required) |
| `GHIDRA_PROJECT_DIR` | Base directory for projects |

## File Locations

| File | Purpose |
|------|---------|
| `cli/java/GhidraAiCli.java` | Headless GhidraScript with all CLI commands |
| `cli/bin/ghidra-ai-cli` | Shell launcher for analyzeHeadless |

## Error Recovery

| Problem | Fix |
|---------|-----|
| "GHIDRA_INSTALL_DIR not set" | Set env var or use `--ghidra-dir` |
| "analyzeHeadless not found" | Verify Ghidra installation path |
| Slow first command | Normal — JVM startup takes 10-30s |
| Function not found | Use exact name or `0x` address format |
