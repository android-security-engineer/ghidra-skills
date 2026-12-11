# Vendored: bethington/ghidra-mcp

**Verbatim vendored copy** of an upstream third-party project, imported so this repo holds the
full capability surface of a mature Ghidra MCP implementation (251 endpoints) for reference and
selective porting.

| | |
|---|---|
| Upstream | https://github.com/bethington/ghidra-mcp |
| Commit | `5b669c5cbca10d489b282afd69d0ee2eccd64c2b` |
| Retrieved | 2026-06-24 |
| License | Apache License 2.0 (see `LICENSE` and `NOTICE` in this directory) |
| Author | bethington and contributors |

## Attribution (Apache-2.0 §4)

Unmodified third-party code; copyright remains with the original authors. `LICENSE` and `NOTICE`
are preserved verbatim. If you modify any file here, mark the change with a prominent notice per
Apache-2.0 §4(b) and keep original copyright/license notices intact.

Excluded from the copy: `.git/`, runtime `logs/`, build-output `lib/`, `.vscode/`.

## What it is (and how it differs from our bridge)

A Ghidra MCP server shipping **two hosts** for the same REST/MCP API surface:

- **GUI plugin** — `com.xebyte.GhidraMCPPlugin` (`extends Plugin`), embeds an HTTP server in the
  running Ghidra GUI; operates on the currently-open program (writes on the Swing EDT).
- **Headless** — `com.xebyte.headless.GhidraMCPHeadlessServer` (`implements GhidraLaunchable`),
  same API without the GUI; writes via `DirectThreadingStrategy` (per-op `startTransaction`/
  `endTransaction` + `flushEvents`). This headless model is the closest analogue to our
  `cli/bridge/GhidraCliBridge.java`, and is where our per-write transaction handling was adapted from.

Protocol is **HTTP + MCP** (Python bridge `bridge_mcp_ghidra.py`) — *not* our TCP/JSON, so this
is not driven by `ghidra-ai-cli`. It is vendored as a capability reference; ports into our bridge
re-implement the behavior against our protocol rather than calling this code.

Capability categories (per `tests/endpoints.json`): listing, getter, rename, search, decompile,
comment, xref, datatype, analysis, program, project, server (version control), script, utility,
emulation, plus a `debugger/*` set. See `../../` capability-gap notes for what is/ isn't ported.

## Absorbed into our bridge

**Core capability 100% absorbed** across Phases 9–13 (listing, getters, rename, search, decompile,
comments, xref, datatypes, analysis, program/project lifecycle, emulation, scripting, utilities).

**Phase 14d — project-level version control (1 action, 10 operations):** the version-control subset
of bethington's `server_*` endpoints does **not** require a Ghidra Server backend — it operates on
`DomainFile`/`ProjectData`/`RepositoryAdapter` directly. Re-implemented as the `version_control`
action in `cli/bridge/CliCommandCore.java` against our TCP/JSON protocol (no code reuse):
`file_vc_info`, `file_info` (absorbs `/server/repository/file`), `list_files` (absorbs
`/server/repository/files` + `list_repositories`, which only returns the current project name in
GUI mode), `checkout_file`, `checkin_file`, `undo_checkout`, `add_to_version_control`,
`get_version_history`, `get_checkouts`, `terminate_checkout`. bethington's `connect_server`/
`disconnect_server` are no-ops on its own GUI plugin (it uses the open project directly) — we have
no analogue, the project is already bound. Works on local non-shared projects (server-side queries
return null) and shared projects alike.

**Phase 14f — Ghidra Server management (1 action, 12 operations):** the `server_*` admin subset
that truly requires a connected Ghidra Server is now absorbed as the `ghidra_server` action in
`cli/bridge/CliCommandCore.java`. We do NOT spawn a server — we connect to one the user runs via
`ClientUtil.getRepositoryServer(host, port)` → `RepositoryServerAdapter` (the same headless path
bethington's `GhidraServerManager.java` uses). Operations: `connect`/`disconnect`/`status`/
`list_repositories`/`create_repository`/`list_repository_files`/`get_repository_file`/
`get_version_history`/`get_checkouts`/`terminate_checkout`/`list_server_users`/
`set_user_permissions`. A headless `ClientAuthenticator` (private inner class of the core) supplies
user/password without GUI interaction. The connection + repo adapters are cached on the core for
the JVM lifetime.

**Phase 14g — debugger (1 action, 23 semantic ops + `proxy`):** the `debugger/*` subset (~17 Java +
22 Python bridge tools) is now absorbed as the `debugger` action in
`cli/bridge/CliCommandCore.java`. We do **not** implement a TraceRmi backend — we **proxy** over
JDK `HttpURLConnection` to an external debugger HTTP service the user runs
(`GHIDRA_DEBUGGER_URL`, default `http://127.0.0.1:8099` — bethington's own `python -m debugger`,
which owns the live target and speaks TraceRmi internally). 23 semantic operations map to
bethington's REST paths; a `proxy` operation forwards an arbitrary `method`/`path`/body for the
broader themixednuts surface. The service's JSON reply is forwarded verbatim; a `ConnectException`
becomes a `debugger_not_running` error. The legitimate headless absorption path for a live-target
capability is to forward to the external service that owns the target session — we do not re-host
the target inside the bridge.

**Phase 14h — residual capabilities re-audit (project lifecycle + analyzer + batch docs):** a
post-14g sweep of bethington's `endpoints.json` (251) against our live `dispatch` table found a
last set of capabilities we had not wired (not naming-differences):
`createFolder`/`deleteFile`/`moveFile`/`moveFolder`/`getProjectInfo` (their GUI path uses
`PluginTool.getProject()`; the headless path via `project.getProjectData()` +
`DomainFile`/`DomainFolder` is what we use) → 5 new `version_control` operations
(`project_info`/`create_folder`/`delete_file`/`move_file`/`move_folder`); `configureAnalyzer` →
`configure_analyzer` action (`program.getOptions(Program.ANALYSIS_PROPERTIES)`); the batch form
of `setVariables` → `batch_variable_types`; `applyFunctionDocumentation` →
`batch_apply_documentation`. Plus the recursive `GhidraServerManager.terminateCheckoutsRecursive`
→ `ghidra_server terminate_all_checkouts` operation. All pure Program-API / headless-reachable.

**Phase 14h (cont.) — debugger gap closure + project CRUD:** a deeper sweep found 8 more
debugger REST paths missing from the Phase 14g semantic-op set — `step_out`, `dynamic_to_static`,
`static_to_dynamic`, `resume`, `interrupt`, `traces`, `launch`, `launch_offers` — now proxied
via the `debugger` action (semantic-op count 23 → 31). The sweep also found the headless project
CRUD endpoints `/list_projects`/`/create_project`/`/delete_project` (HeadlessProgramProvider
path — pure file-system + `ProjectLocator`) → new `project_management` action
(`list`/`create`/`delete`). `open_project`/`close_project`/`load_program_from_project` are NOT
absorbed: the bridge binds one program per JVM; switching the active project is a host-level
concern (restart with a different `--project`).

**Phase 14i — host + GUI tool lifecycle (final absorption):** the absolute "absorb ALL"
directive re-surfaced six endpoints Phase 14h had set aside as "host-level / GUI-only":
`/exit_ghidra`, `/open_project`, `/close_project`, `/load_program_from_project`,
`/tool/running_tools`, `/tool/launch_codebrowser`. Inspecting bethington's *headless* server
proved the first four are not GUI-only — they use `GhidraProject.openProject(dir,name,restore=true)`
+ `project.close()` + `System.exit(0)` (HeadlessProgramProvider path). They are now the
`host_lifecycle` action (status/open_project/close_project/load_program_from_project/exit_ghidra):
a *secondary* project opened without replacing the bridge's bound `--project`; `load_program_from_project`
returns a read-only `getImmutableDomainObject` snapshot of another binary's metadata. The two
genuinely-GUI ops are now GUI-only actions: `running_tools` (`ToolManager.getRunningTools`) and
`launch_codebrowser` (`ToolServices.launchDefaultTool` or reuse an existing CodeBrowser's
`ProgramManager`).

**Status: 100% absorbed with no exclusions.** Every bethington endpoint is wired (core
capabilities Phases 9–13, `server_*` Phase 14f, `debugger/*` Phase 14g + 8 ops Phase 14h,
project-lifecycle/analyzer/batch-docs/project-CRUD Phase 14h, host + GUI tool lifecycle
Phase 14i). The "deliberately-unabsorbed" list from Phase 14h is now empty.

