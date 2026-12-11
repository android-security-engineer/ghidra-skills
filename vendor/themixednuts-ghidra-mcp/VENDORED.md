# Vendored: themixednuts/GhidraMCP

**Source:** https://github.com/themixednuts/GhidraMCP
**License:** Apache-2.0 (see LICENSE)
**Purpose:** Capability reference — a Java Ghidra MCP plugin with 13 tool categories
including a full debugger integration, version tracking (cross-binary matching),
RTTI/vtable analysis, and batch operations. We mine it for Ghidra API patterns
and re-implement capabilities against our own TCP/JSON protocol. We do NOT call
its code or import it.

## Relationship to our project

- **Different artifact and protocol:** themixednuts uses MCP over JSON-RPC,
  while our CLI speaks TCP line-JSON. We only reference the Ghidra API patterns
  from the Java source and re-implement them in `CliCommandCore.java`.
- **No code reuse:** All implementations are original, adapted to our protocol.
- **Modifications:** If any file in this directory is modified, the change must
  be clearly marked per Apache-2.0 Section 4(d).

## Key areas of interest

- **Debugger integration** (~60 operations): Trace RMI lifecycle, target control,
  breakpoints, registers, watches, emulation, typed memory mapping
- **Version tracking**: Cross-binary function matching with VT sessions and match resolution
- **RTTI/vtable analysis**: C++ RTTI structure recovery and vtable application
- **Batch operations**: Bulk mutations with transaction management
- **Project management**: Domain file/folder operations, program lifecycle
- **Analyze tool**: Custom tag support, analysis level control

**Absorbed into our bridge (Phase 13, 7 actions):** rtti_analysis, demangle, apply_vtable,
memory_map_data_type, inspect_references, undo_redo, version_tracking. Re-implemented in
`cli/bridge/CliCommandCore.java` against our TCP/JSON protocol — no code reuse.

**Version tracking — fully absorbed across two phases:** Phase 13 added read-only inspection
(`list_sessions` / `session_info`). Phase 14c extended the same `version_tracking` action with the
12 mutation/list operations from `VTOperationsTool.java`: match status (`accept` / `reject` /
`clear`), bulk by thresholds (`accept_bulk` / `reject_bulk`), match listing (`list_matches`),
correlators (`list_correlators` / `run_correlator`), and markup (`list_markup` / `apply_markup` /
`apply_all_markup` / `unapply_markup`). VT writes use a `VTSessionDB` session-scoped transaction
(`startTransaction`/`endTransaction`, commit gated on result status), then `session.save()` — not
the program transaction.

**Phase 14g — debugger (absorbed via proxy):** the debugger integration (~60 ops, originally
deferred as a live-target backend dependency) is now absorbed as the `debugger` action in
`cli/bridge/CliCommandCore.java`. We do **not** implement a TraceRmi backend — we **proxy** over
JDK `HttpURLConnection` to an external debugger HTTP service the user runs
(`GHIDRA_DEBUGGER_URL`, default `http://127.0.0.1:8099`). 23 semantic operations cover bethington's
REST surface; the larger themixednuts op set is reachable through the `proxy` operation, which
forwards an arbitrary `method`/`path`/body. The legitimate headless absorption path for a
live-target capability is to forward to the external service that owns the target session.

**Phase 14h — residual capabilities re-audit (PE header + namespace conversion):** a post-14g
sweep of themixednuts's `@GhidraMcpTool` classes against our live `dispatch` table found two
capability surfaces we had not wired (not naming-differences):
`get_pe_optional_header` → `pe_optional_header` action (enumerates `program.getOptionsNames()`
and returns every option tree whose name contains `pe`/`optional`/`header` — robust, no
hardcoded tree/key names); `convertToClass`/`convertToNamespace` → `symbol_convert` action
(`SymbolTable.convertNamespaceToClass` for `convert_to_class`;
`convert_to_namespace` *creates* the namespace via `SymbolTable.createNameSpace` because Ghidra
exposes no `convertClassToNamespace` — the caller migrates members). All pure Program-API /
headless-reachable.

**Status: 100% absorbed.** No themixednuts residual remains (VT read Phase 13 + mutation Phase 14c,
debugger Phase 14g, PE header + namespace conversion Phase 14h). A token-level re-audit scanning
`ACTION = "foo"` / `"foo".equals(` / `case "foo":` dispatch patterns surfaced 18 candidate
"uncovered" tokens, but all were false positives — data-type names (`boolean`/`float`/`hex`/
`integer`/`object`/`void`/`ascii`/`string`/`array`/`null`), parameter values (`all`/`both`/`auto`/
`prompt`/`patch`), generic words (`action`/`apply_action`/`break_access`/`resource`/
`troubleshooting`/`usage`), and test-fixture labels (`batch_created_label_one` etc.) — none are
real themixednuts top-level actions.
