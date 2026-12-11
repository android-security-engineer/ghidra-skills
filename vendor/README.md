# vendor/ — third-party Ghidra-MCP capability references

This repo's primary mode is **headless**: `cli/` drives `GhidraCliBridge.java` over TCP with
no GUI, for unattended/batch AI analysis. That covers the project's core use case.

`vendor/` holds upstream Ghidra-MCP projects copied **verbatim** (all Apache 2.0). They serve
two purposes: (1) an optional **GUI mode** for when a human reverse engineer is working in the
Ghidra GUI and wants an AI assistant on the *same currently-open program* (live, undoable), and
(2) a **capability reference** we mine for Ghidra API patterns when porting features into our own
headless bridge (see `../docs/capability-porting-plan.md`).

## Contents

Three upstream Ghidra-MCP projects are currently vendored verbatim (Apache 2.0) as capability
references for selective porting into our bridge. **None is driven by our `ghidra-ai-cli`** — they
speak HTTP+MCP or JSON-RPC, not our TCP/JSON. They are capability references; porting means
re-implementing behavior against our protocol, not calling their code. Two earlier references
(`lauriewired/GhidraMCP`, `13bm/GhidraMCP`) were 100% absorbed and removed in Phase 14a — their
absorbed capabilities are documented in `../docs/capability-porting-plan.md`.

- **`bethington-ghidra-mcp/`** — [bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp)
  @ `5b669c5`. The mature, full-feature project (251 endpoints): GUI **and** headless hosts, batch
  ops, analysis/security tools (crypto/IOC/malware detection), P-code emulation, a `debugger/*`
  set, and Ghidra-Server version-control integration. **Coverage: core capability 100% absorbed;
  project-level version control + repository browsing absorbed in Phase 14d** (`version_control`
  action, 10 operations — file_vc_info/file_info/list_files/checkout/checkin/undo/add/version-history/
  checkouts/terminate; these are DomainFile/RepositoryAdapter calls that work on local projects too,
  no Ghidra Server spawned). **Phase 14f absorbed the `server_*` admin subset** (`ghidra_server`
  action, 12 operations — connect/disconnect/status/list+create repositories/server-side file
  browsing/version history/checkouts/terminate/list+set users; connects to a remote Ghidra Server
  the user runs via ClientUtil, never spawns one). **Phase 14g absorbed `debugger/*`** (`debugger`
  action, 23 semantic ops + `proxy` — proxies over JDK `HttpURLConnection` to an external debugger
  HTTP service the user runs via `GHIDRA_DEBUGGER_URL`, default bethington's own `python -m
  debugger` on :8099; we do not implement a TraceRmi backend, only forward to the service that owns
  the live target). **Phase 14h absorbed project lifecycle + analyzer + batch docs + project
  CRUD + 8 debugger ops** (`version_control` +5 ops: project_info/create_folder/delete_file/
  move_file/move_folder; `configure_analyzer`; `batch_variable_types`; `batch_apply_documentation`;
  new `project_management` action list/create/delete `.gpr` on disk; `ghidra_server
  terminate_all_checkouts`; `debugger` +8 ops: step_out/dynamic_to_static/static_to_dynamic/
  resume/interrupt/traces/launch/launch_offers, semantic-op count 23→31). **Phase 14i absorbed the
  final 6 endpoints** Phase 14h had set aside: `host_lifecycle` action (headless
  open_project/close_project/load_program_from_project/exit_ghidra — secondary-project lifecycle via
  `GhidraProject.openProject`, never replaces the bound program) + GUI-only `running_tools`/
  `launch_codebrowser` (`ToolManager.getRunningTools` / `ToolServices.launchDefaultTool`).
  **Status: 100% absorbed, no exclusions** — every bethington endpoint is wired. See
  `bethington-ghidra-mcp/VENDORED.md`.
- **`mrphrazer-ghidra-headless-mcp/`** — [mrphrazer/ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp)
  @ latest. A Python-based headless MCP server with 212 backend methods covering analysis,
  decompiler, type system, CFG, references, equates, sessions, source mapping, relocations,
  and patching. **Coverage: 100% of headless-feasible unique capabilities absorbed** (Phase 14 added
  `decomp_ast`/`decomp_tokens`/`decomp_high_function_summary`, equate CRUD, external write ops;
  Phase 14b added the `task_*` async-analysis lifecycle; Phase 14e absorbed `eval_code` as the
  `run_script` action — headless `GhidraState` + `GhidraScript.execute`, .java always, .py when
  PyGhidra/Jython installed; Phase 14h absorbed `source_map_*`/`relocation_*`/`tag_stats`/
  `reference_create_*` as `source_map`/`relocation`/`tag_stats`/`reference_create` actions). No residuals remain — fully-absorbed reference,
  cleanup candidate. See `mrphrazer-ghidra-headless-mcp/VENDORED.md`.
- **`themixednuts-ghidra-mcp/`** — [themixednuts/GhidraMCP](https://github.com/themixednuts/GhidraMCP)
  @ latest. A Java Ghidra MCP plugin with 13 tool categories including full **debugger
  integration** (~60 operations), **version tracking** (cross-binary matching), **RTTI/vtable
  analysis**, batch operations, and project management. **Coverage: 100% of headless-feasible
  unique capabilities absorbed.** RTTI, demangle, vtable, typed memory map, reference inspection,
  undo/redo, and version tracking were absorbed across Phases 13 + 14c — VT is now fully absorbed
  (read-only inspection in Phase 13; match status/bulk/correlator/markup mutation in Phase 14c via
  `VTSessionDB` session transactions). **Phase 14g absorbed the debugger** (same `debugger` action
  as bethington — the larger ~60-op surface is reachable via the `proxy` operation, which forwards
  an arbitrary `method`/`path`/body to the external debugger service). **Phase 14h absorbed the
  PE optional-header + namespace-conversion residuals** (`pe_optional_header`;
  `symbol_convert` convert_to_class/convert_to_namespace). **Status: 100% absorbed** —
  no themixednuts residual remains. See `themixednuts-ghidra-mcp/VENDORED.md`.

> **Note:** `bethington-ghidra-mcp/` also ships a *headless* mode (`com.xebyte.headless.*`), so
> these are not GUI-only — hence the neutral `vendor/` name rather than `gui-plugin/`. Our own
> future GUI plugin (a thin `ProgramPlugin` reusing our TCP/JSON handlers) would live separately
> under `plugin/`, not here.

## How GUI mode differs from our headless bridge

| | Headless bridge (`cli/`) | GUI plugin (`vendor/`) |
|---|---|---|
| Host | `analyzeHeadless` JVM, no display | Inside the running Ghidra **GUI** |
| Target program | imported via `--project` | the one **open in the GUI** (`getCurrentProgram()`) |
| Wire protocol | TCP, line-delimited JSON (`{action,...}`) | **HTTP + MCP** |
| Driven by | our TS CLI (`ghidra-ai-cli`) | an MCP client (Claude Desktop, etc.) via the Python bridge |
| Write threading | own per-op transaction (see bridge) | `SwingUtilities.invokeAndWait` onto the UI thread |
| Persistence | our `autoSave` / `save` to project file | the GUI (user save / autosave) |

> **Note:** the two modes do **not** share a protocol. The vendored GUI plugin speaks HTTP/MCP
> and is *not* driven by `ghidra-ai-cli`. It is used as-is with an MCP client. Unifying them
> behind our single TCP/JSON protocol (a thin `ProgramPlugin` reusing our handlers) remains a
> possible future refactor.

## Build & install a vendored GUI plugin

The vendored Java GUI plugins are standard Maven-built Ghidra extensions (requires
`GHIDRA_INSTALL_DIR`). For example, `bethington-ghidra-mcp` ships a GUI host:

```bash
cd vendor/bethington-ghidra-mcp
# follow that project's own README.md (Maven build → extension .zip)
mvn clean package -DskipTests
# then in Ghidra: File ▸ Install Extensions ▸ add the built .zip, restart, enable the plugin
```

See `bethington-ghidra-mcp/README.md` for the upstream's authoritative build/usage steps.

> Note: these vendored plugins speak HTTP+MCP and are used with an MCP client (Claude Desktop,
> etc.) — they are **not** driven by our `ghidra-ai-cli`. To drive the running Ghidra GUI from our
> CLI, use our own `plugin/` extension under `--gui` mode instead (see `../plugin/README.md`).
