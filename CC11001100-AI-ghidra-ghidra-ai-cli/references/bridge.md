# Headless Architecture

## Overview

The Ghidra AI-CLI uses a headless GhidraScript pattern:

```
ghidra-ai-cli (Bash) ──► analyzeHeadless ──► GhidraAiCli.java (GhidraScript)
```

## How It Works

1. User runs `ghidra-ai-cli --project P <command> [args]`
2. Shell launcher parses global options (`--project`, `--program`, `--format`, etc.)
3. Launcher invokes `analyzeHeadless` with `GhidraAiCli.java` as a `-postScript`
4. GhidraAiCli receives command + args as script arguments
5. Java code calls Ghidra API directly, builds JSON response
6. JSON output is printed to stdout
7. Shell launcher proxies stdout to the terminal

## Command Mapping

| CLI Command | Java Method | Parameters | Description |
|-------------|-------------|------------|-------------|
| `summary` | `handleSummary()` | none | Program summary |
| `functions` | `handleFunctionList()` | `limit`, `offset` | List functions |
| `decompile` | `handleDecompile()` | `target` | Decompile function |
| `disasm` | `handleDisassemble()` | `target`, `count` | Disassemble instructions |
| `strings` | `handleStringsList()` | `limit` | List defined strings |
| `symbols` | `handleSymbolList()` | none | List symbols |
| `xref-to` | `handleXrefTo()` | `address` | References to address |
| `xref-from` | `handleXrefFrom()` | `address` | References from address |
| `mem-map` | `handleMemoryMap()` | none | Memory block layout |
| `mem-read` | `handleMemoryRead()` | `address`, `size` | Read raw memory |
| `imports` | `handleImportsList()` | none | List imports |
| `exports` | `handleExportsList()` | none | List exports |
| `types` | `handleTypeList()` | none | List data types |
| `type` | `handleTypeGet()` | `name` | Get type details |
| `comments` | `handleCommentList()` | none | List comments |
| `callers` | `handleGraphCallers()` | `function` | Caller graph |
| `callees` | `handleGraphCallees()` | `function` | Callee graph |

## Output Format

All commands output JSON to stdout. Format controlled by `--format`:

```json
{"status":"ok","data":{"name":"example","language":"x86:LE:32:default"}}
```

Error responses:

```json
{"status":"error","code":"not_found","message":"No function at: 0x999999"}
```

## Performance Notes

- Each command launches a fresh `analyzeHeadless` process (~10-30s JVM startup)
- For interactive use, this overhead is acceptable since AI agents typically make one query at a time
- Future optimization: a persistent mode could be added that keeps the JVM running
