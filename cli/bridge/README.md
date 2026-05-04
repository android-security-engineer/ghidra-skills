# Ghidra AI-CLI Bridge

TCP socket server running inside Ghidra's JVM via `analyzeHeadless`.

## Architecture

```
CLI (Node.js) ──TCP──► GhidraCliBridge.java (GhidraScript in Ghidra JVM)
```

## How It Works

1. CLI starts `analyzeHeadless` with `GhidraCliBridge.java` as a post-script
2. Bridge binds a dynamic TCP port on localhost and writes it to a port file
3. CLI reads the port file and connects via TCP
4. Commands are sent as JSON lines, responses are JSON lines
5. Bridge stays running until CLI sends `shutdown` or the process is killed

## Wire Protocol

Each command is a single JSON line:
```json
{"action": "decompile", "target": "main"}
```

Response is a single JSON line:
```json
{"status": "ok", "data": {"function": "main", "decompiledC": "..."}}
```

## Supported Actions

| Action | Parameters | Description |
|--------|-----------|-------------|
| `ping` | none | Health check |
| `shutdown` | none | Graceful shutdown |
| `summary` | none | Program summary |
| `function_list` | `limit`, `offset` | List functions |
| `decompile` | `target` | Decompile function |
| `disassemble` | `target`, `count` | Disassemble at address |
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
| `graph_callers` | `function` | Who calls this function |
| `graph_callees` | `function` | What this function calls |