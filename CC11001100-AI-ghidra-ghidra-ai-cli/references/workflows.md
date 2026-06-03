# Analysis Workflows

## Initial Reconnaissance

```bash
# 1. Get program overview
ghidra-ai-cli --project analysis summary

# 2. List named functions (skip auto-generated FUN_ names)
ghidra-ai-cli --project analysis functions --limit 50

# 3. Find interesting strings
ghidra-ai-cli --project analysis strings --limit 100

# 4. Check imports for suspicious APIs
ghidra-ai-cli --project analysis imports
```

## Deep Dive on a Function

```bash
# 1. Decompile the function
ghidra-ai-cli --project analysis decompile suspicious_func

# 2. Find who calls it
ghidra-ai-cli --project analysis callers suspicious_func

# 3. Find what it calls
ghidra-ai-cli --project analysis callees suspicious_func

# 4. Check cross-references to its address
ghidra-ai-cli --project analysis xref-to 0x401000
```

## Memory Forensics

```bash
# 1. Get memory map
ghidra-ai-cli --project analysis mem-map

# 2. Read specific memory regions
ghidra-ai-cli --project analysis mem-read 0x401000 --size 512

# 3. Check for interesting strings in data sections
ghidra-ai-cli --project analysis strings --limit 200
```

## Type System Analysis

```bash
# 1. List all types
ghidra-ai-cli --project analysis types

# 2. Get details of a specific struct
ghidra-ai-cli --project analysis type MyStruct
```
