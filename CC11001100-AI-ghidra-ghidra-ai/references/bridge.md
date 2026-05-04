# Bridge Architecture

## Overview

The Ghidra AI-CLI uses a TCP bridge pattern:

```
ghidra-ai CLI ──TCP (localhost)──► GhidraCliBridge.java (GhidraScript)
```

## How It Works

1. CLI checks for an existing bridge port file at `~/.local/share/ghidra-ai/bridge-{hash}.port`
2. If no bridge is running, CLI launches `analyzeHeadless` with `GhidraCliBridge.java` as a post-script
3. Bridge binds a dynamic TCP port on `127.0.0.1` and writes the port number to the port file
4. CLI reads the port file and connects via TCP
5. Commands are sent as JSON lines, responses are JSON lines
6. Bridge stays running until CLI sends `shutdown` or the process is killed

## Wire Protocol

### Request Format

Each command is a single JSON line terminated by newline:

```json
{"action": "decompile", "target": "main"}
```

### Response Format

Each response is a single JSON line:

```json
{"status": "ok", "data": {"function": "main", "decompiledC": "void main() {...}"}}
```

Error responses:

```json
{"status": "error", "code": "not_found", "message": "No function at: 0x999999"}
```

## Supported Actions

| Action | Parameters | Description |
|--------|-----------|-------------|
| `ping` | none | Health check, returns `pong` |
| `shutdown` | none | Graceful shutdown |
| `summary` | none | Program summary |
| `function_list` | `limit`, `offset` | List functions |
| `decompile` | `target` | Decompile function |
| `disassemble` | `target`, `count` | Disassemble instructions |
| `strings_list` | `limit` | List defined strings |
| `symbol_list` | none | List symbols |
| `xref_to` | `address` | References to address |
| `xref_from` | `address` | References from address |
| `memory_map` | none | Memory block layout |
| `memory_read` | `address`, `size` | Read raw memory |
| `imports_list` | none | List imports |
| `exports_list` | none | List exports |
| `type_list` | none | List data types |
| `type_get` | `name` | Get type details |
| `comment_list` | none | List comments |
| `graph_callers` | `function` | Caller graph |
| `graph_callees` | `function` | Callee graph |

## Process Management

- Port file: `~/.local/share/ghidra-ai/bridge-{project_hash}.port`
- PID file: `~/.local/share/ghidra-ai/bridge-{project_hash}.pid`
- Auto-cleanup on CLI exit or `shutdown` command
- Stale port files are detected via ping before reuse