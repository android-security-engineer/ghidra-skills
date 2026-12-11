# Vendored: mrphrazer/ghidra-headless-mcp

**Source:** https://github.com/mrphrazer/ghidra-headless-mcp
**License:** Apache-2.0 (see LICENSE)
**Purpose:** Capability reference — a Python-based Ghidra MCP server with 212 tool
methods for headless binary analysis. We mine it for Ghidra API patterns and
re-implement capabilities against our own TCP/JSON protocol. We do NOT call its
code or import it.

## Relationship to our project

- **Different artifact and protocol:** mrphrazer uses HTTP + MCP over JSON-RPC,
  while our CLI speaks TCP line-JSON. We only reference the Ghidra API patterns
  from `backend.py` and re-implement them in `CliCommandCore.java`.
- **No code reuse:** All implementations are original, adapted to our protocol.
- **Modifications:** If any file in this directory is modified, the change must
  be clearly marked per Apache-2.0 Section 4(d).

## Key areas of interest

- 212 backend methods covering analysis, decompiler, type system, references,
  equates, sessions, source mapping, relocations, and patching
- Richer parameter sets for existing capabilities (e.g., structured search,
  decompiler overrides, type tracing)
- Unique capabilities: CFG basic blocks/edges, call path finding, constant
  search, pcode search, struct fill from decompiler, bitfield support

**Absorbed into our bridge:** all headless-feasible unique capabilities are now re-implemented in
`cli/bridge/CliCommandCore.java` against our TCP/JSON protocol (no code reuse). CFG/callgraph/paths,
constant/pcode search, struct fill/bitfield were absorbed across Phases 9–13. Phase 14 added the
last batch found by a name+semantic re-audit: `decomp_ast`/`decomp_tokens`/`decomp_high_function_summary`
(structured decompiler Clang AST / HighFunction summary), equate CRUD (`list_equates`/
`delete_equate`/`clear_equates_range` — we previously had only `set_equate`), and external-manager
write ops (`create_external_library`/`set_external_library_path`/`create_external_location`/
`create_external_function`/`list_external_entrypoints`/`add_external_entrypoint`/
`remove_external_entrypoint` — we previously had only list/get/rename). Phase 14b added the async
analysis lifecycle: `task_analysis_update`/`task_status`/`task_result`/`task_cancel` (background
`ExecutorService` + `ConcurrentHashMap` task table + cancellable `TaskMonitorAdapter`; only
meaningful in server/session mode). Phase 14e absorbed `eval_code` as the `run_script` action
(operations `run_named`/`run_inline`): the headless core builds a `GhidraState` and drives
`GhidraScript.execute(state, ScriptControls)`, capturing stdout/stderr. mrphrazer's Python
`eval` returns an expression value; Java `run()` is void, so inline Java returns stdout + `ran:true`
(the exec-mode equivalent). `.java` always works; `.py` works when PyGhidra/Jython is installed
(runtime-discovered provider — absence is a clean `no_provider` error, not a compile dependency).

**Phase 14h — residual capabilities re-audit (source_map / relocation / tag_stats / reference_create):** a
post-14g sweep of mrphrazer's `backend.py` (214 public methods) against our live `dispatch`
table found four capability surfaces we had not wired (not naming-differences):
`source_map_*` → `source_map` action (`program.getSourceFileManager()`:
`list`/`list_files`/`add`/`remove`/`remove_file`); `relocation_*` → `relocation` action
(`program.getRelocationTable()`: `list`/`at`/`add`); `tag_stats` → `tag_stats` action
(`FunctionTagManager.getAllFunctionTags()` → per-tag function counts); and
`reference_create_external`/`reference_create_register`/`reference_create_stack` → unified
`reference_create` action (`ReferenceManager.addExternalReference`/`addRegisterReference`/
`addStackReference`; the memory case was already covered by `add_memory_reference`). All pure
Program-API / headless-reachable.

**With `eval_code` (Phase 14e) + `source_map`/`relocation`/`tag_stats`/`reference_create`
(Phase 14h) now absorbed,
this directory is a fully-absorbed reference — 100% of its headless-feasible unique capabilities
are ported. It is a cleanup candidate (like `lauriewired`/`13bm` were in Phase 14a). No residuals
remain.**
