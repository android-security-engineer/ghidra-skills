# ghidra-ai

AI-oriented CLI for Ghidra reverse engineering.

## Install

```bash
cd cli && npm install && npm run build
npm link  # makes ghidra-ai available globally
```

## Prerequisites

- Ghidra 11.0+ with `GHIDRA_INSTALL_DIR` set
- Java 21+
- Node.js 20+

## Usage

```bash
# Program summary
ghidra-ai --project myproject summary

# List functions
ghidra-ai --project myproject functions --limit 50

# Decompile
ghidra-ai --project myproject decompile main

# Cross-references
ghidra-ai --project myproject xref-to 0x401000

# Memory map
ghidra-ai --project myproject mem-map
```

## Architecture

```
ghidra-ai CLI ──TCP──► GhidraCliBridge.java (GhidraScript in analyzeHeadless)
```

The CLI auto-starts the Java bridge when needed. Each project gets its own bridge process.