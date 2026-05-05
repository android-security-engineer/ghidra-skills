---
name: ghidra-ai
version: 1.0.0
description: >
    Use ghidra-ai for reverse engineering tasks: binary analysis, decompilation,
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

# ghidra-ai Agent Reference

AI-oriented CLI for Ghidra reverse engineering. Binary name: `ghidra-ai`.

## Architecture

```
CLI (Node.js/Commander) ──TCP──► GhidraCliBridge.java (GhidraScript in Ghidra JVM)
```

- **Direct bridge**: CLI connects to a Java bridge running inside Ghidra's headless JVM
- One bridge per project, keyed by `~/.local/share/ghidra-ai/bridge-{hash}.port`
- Commands **auto-start** the bridge if not running
- Sequential command processing (Ghidra API is not thread-safe)

## Prerequisites

- **Ghidra 11.0+** installed with `GHIDRA_INSTALL_DIR` set
- **Java 21+** (required by Ghidra)
- **Node.js 20+** (for CLI)

## Quick Start

```bash
# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Import and analyze a binary (first run auto-starts bridge)
ghidra-ai --project myproject decompile main

# List functions
ghidra-ai --project myproject functions --limit 50

# Get program summary
ghidra-ai --project myproject summary
```

## Command Reference

### Program Overview

```bash
ghidra-ai --project P summary              # Program summary (name, language, entry, counts)
```

### Function Operations

```bash
ghidra-ai --project P functions             # List all functions
ghidra-ai --project P functions --limit 50  # Limit results
ghidra-ai --project P functions --offset 10 # Pagination
ghidra-ai --project P decompile main        # Decompile function by name
ghidra-ai --project P decompile 0x401000    # Decompile function by address
ghidra-ai --project P disasm 0x401000        # Disassemble at address
ghidra-ai --project P disasm 0x401000 --count 50  # More instructions
```

### String & Symbol Analysis

```bash
ghidra-ai --project P strings               # List defined strings
ghidra-ai --project P strings --limit 200   # More results
ghidra-ai --project P symbols               # List symbols
```

### Cross-References

```bash
ghidra-ai --project P xref-to 0x401000      # References TO address
ghidra-ai --project P xref-from 0x401000    # References FROM address
```

### Call Graph

```bash
ghidra-ai --project P callers main          # Who calls main?
ghidra-ai --project P callees main          # What does main call?
```

### Memory Analysis

```bash
ghidra-ai --project P mem-map               # Memory block layout
ghidra-ai --project P mem-read 0x401000      # Read 256 bytes
ghidra-ai --project P mem-read 0x401000 --size 1024  # Read 1024 bytes
```

### Import/Export Analysis

```bash
ghidra-ai --project P imports               # List imports
ghidra-ai --project P exports               # List exports
```

### Type System

```bash
ghidra-ai --project P types                 # List data types
ghidra-ai --project P type MyStruct         # Get type details
```

### Comments

```bash
ghidra-ai --project P comments              # List all comments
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
ghidra-ai --project P summary
```

### 2. Count-Aware Fetching

Use `--limit` to avoid overwhelming context:

```bash
ghidra-ai --project P functions --limit 30
```

### 3. Targeted Decompilation

Decompile specific functions, not everything:

```bash
ghidra-ai --project P decompile suspicious_func
```

### 4. Trace Data Flow with Xrefs

```bash
ghidra-ai --project P xref-to 0x401000
ghidra-ai --project P callers suspicious_func
```

## Analysis Workflow

```bash
# 1. Overview
ghidra-ai --project analysis summary

# 2. List named functions
ghidra-ai --project analysis functions --limit 50

# 3. Find interesting strings
ghidra-ai --project analysis strings --limit 100

# 4. Decompile target
ghidra-ai --project analysis decompile main

# 5. Trace references
ghidra-ai --project analysis xref-to 0x401000
ghidra-ai --project analysis callers main

# 6. Check memory layout
ghidra-ai --project analysis mem-map
```

## Docker Usage

```bash
docker compose up ghidra-ai
docker compose exec ghidra-ai ghidra-ai --project myproject summary
```

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `GHIDRA_INSTALL_DIR` | Ghidra installation path (required) |
| `GHIDRA_PROJECT_DIR` | Base directory for projects |

## File Locations

| File | Purpose |
|------|---------|
| `~/.local/share/ghidra-ai/bridge-*.port` | TCP port for running bridge |
| `~/.local/share/ghidra-ai/bridge-*.pid` | Bridge process PID |

## Error Recovery

| Problem | Fix |
|---------|-----|
| "GHIDRA_INSTALL_DIR not set" | Set env var or use `--ghidra-dir` |
| "Bridge not responding" | Kill stale processes, retry (auto-starts) |
| "analyzeHeadless not found" | Verify Ghidra installation path |
| Function not found | Use exact name or `0x` address format |