---
name: ghidra-ai-cli
description: >
    AI-oriented CLI for Ghidra reverse engineering. Use this skill when you need:
    binary analysis, decompilation, disassembly, function inspection, cross-reference
    analysis, string search, memory layout, import/export analysis, type system
    management, call graph generation, persistent server mode, or multi-APK
    session-isolated analysis.
author: CC11001100
version: 2.0.0
category: reverse-engineering
tags:
  - ghidra
  - reverse-engineering
  - binary-analysis
  - decompiler
  - security
  - malware-analysis
homepage: https://github.com/android-security-engineer/ghidra-skills
repository: https://github.com/android-security-engineer/ghidra-skills
---

# Ghidra AI-CLI

AI-oriented command-line interface for the Ghidra reverse engineering framework. Import binaries, analyze functions, decompile code, trace cross-references, rename functions, add comments, define types, search patterns, and explore memory — all from the terminal with JSON output designed for AI agent consumption.

> **Prerequisites:** Ghidra 11.0+ installed with `GHIDRA_INSTALL_DIR` environment variable set, Java 17+.

## Installation

Install the prebuilt package from GitHub Releases (no build from source):

```bash
# CLI (all headless modes) — installs the latest release globally via npm
curl -fsSL https://raw.githubusercontent.com/android-security-engineer/ghidra-skills/master/scripts/install.sh | bash

# Also install the GUI plugin for headed mode
GHIDRA_INSTALL_DIR=/opt/ghidra INSTALL_PLUGIN=1 bash install.sh

# Pin a version
GHIDRA_AI_VERSION=v2.1.0 bash install.sh
```

Each release publishes two assets: `ghidra-ai-cli-<version>.tgz` (the CLI) and
`ghidra_<gver>_..._plugin.zip` (the GUI extension for headed mode). The
installer downloads the CLI tarball and `npm install -g`s it, and — when
`GHIDRA_INSTALL_DIR` is set — unzips the plugin into `$GHIDRA_INSTALL_DIR/Ghidra/Extensions`.

## Quick Start

```bash
# Set Ghidra installation path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# One-shot mode
ghidra-ai-cli --project myproject summary
ghidra-ai-cli --project myproject decompile main

# Server mode (persistent JVM, fast commands)
ghidra-ai-cli --project myproject server start
ghidra-ai-cli --server 127.0.0.1:PORT --project myproject summary

# Multi-APK session mode
ghidra-ai-cli session create --name app1 --binary /path/to/app1.apk
ghidra-ai-cli --session app1 decompile main

# GUI (headed) mode — connect to GhidraAiGuiPlugin running in Ghidra GUI
ghidra-ai-cli --gui --project myproject summary
ghidra-ai-cli --gui --project myproject current-address
ghidra-ai-cli --gui --project myproject goto 0x00401000
```

## Docker Usage

```bash
docker compose up ghidra-ai-cli
docker compose exec ghidra-ai-cli ghidra-ai-cli --project myproject summary
```

## Architecture

```
# Managed mode (default, per-command JVM)
AI Agent ──► ghidra-ai-cli ──TCP──► GhidraCliBridge.java (per-command Ghidra JVM)

# Server mode (persistent)
AI Agent ──► ghidra-ai-cli ──TCP──► GhidraCliBridge.java (persistent Ghidra JVM)

# Multi-APK mode (isolated sessions)
AI Agent ──► ghidra-ai-cli ──TCP──► Bridge JVM per session

# Optional no-TCP one-shot (opt-in: --oneshot-script)
AI Agent ──► ghidra-ai-cli ──► analyzeHeadless ──► GhidraAiCli.java (Ghidra JVM)

# GUI (headed) mode — connects to running Ghidra GUI extension
AI Agent ──► ghidra-ai-cli --gui ──TCP──► GhidraAiGuiPlugin.java (ProgramPlugin in Ghidra GUI)
```

The TCP bridge and the one-shot host both delegate to the same `CliCommandCore.java`,
so every command behaves identically regardless of mode. `CliCommandCore` implements
266 shared actions. In GUI mode, the plugin also delegates shared actions to
`CliCommandCore` and adds 27 GUI-only actions (cursor, selection, navigation,
program lifecycle, project management, scripting, function documentation,
archive ingest, prompt policy, inline scripts) that
require a live CodeBrowser.

## Command Reference

See [references/commands.md](references/commands.md) for complete command documentation.

### New Commands (Phase 9)

| Command | Description |
|---------|-------------|
| `dataflow <target>` | Analyze dataflow for a function |
| `language-metadata` | Get program language metadata |
| `find-by-string <query>` | Find functions referencing a string (--limit) |
| `rename-external <old_label> <new_label>` | Rename an external location (--library) |
| `set-var-storage <function> <variable> <storage>` | Set variable storage |
| `batch-rename-components <function> <renames>` | Batch rename function components |
| `search-by-tag <tag>` | Search functions by tag (--limit) |
| `search-functions-advanced` | Enhanced function search (--name, --tag, --return-type, --limit) |
| `full-call-graph` | Full program call graph (--limit) |
| `api-chains <api>` | Find callers of an API (--limit) |
| `audit-global <address>` | Audit a global variable |
| `audit-globals <target>` | Audit globals in a function |
| `fn-call-graph <target>` | Function call graph (callers+callees) |
| `embed-field <name> <field_name> <field_type>` | Embed struct field (--offset) |
| `recreate-struct <address> <name> <size>` | Create struct from data |
| `data-by-xrefs` | List data items by xref count (--limit, --min-refs) |
| `analyze-region <address>` | Analyze memory region for structure/patterns (--length) |
| `struct-field-usage <name>` | Analyze struct field access patterns |
| `classify-data <address>` | Classify data at address (string/pointer/array/struct) |
| `find-undocumented <query>` | Find undocumented functions referencing a string |
| `bulk-hashes <targets>` | Batch function body hashes (JSON array) |
| `bulk-xrefs <addresses>` | Batch cross-references (JSON array) |
| `resolve-duplicate-type <name>` | Resolve duplicate data type (--strategy) |
| `set-global <address>` | Set global variable (--data-type, --value, --name) |
| `emulate-batch <targets>` | Batch emulate functions (JSON array) |
| `find-thunks` | Find thunk (jump-stub/trampoline) functions |
| `find-vtables` | Find C++ vtable candidates |
| `find-switch-tables` | Find switch/jump table patterns |
| `crypto-imports` | Identify crypto library imports by name |

### New Commands (Phase 13 — 13bm + themixednuts absorption)

| Command | Description |
|---------|-------------|
| `binary-info [--kind pe\|elf]` | Binary metadata: format, image base, processor, sections, entry points |
| `detect-security-mitigations` | Detect NX/ASLR/PIE/canary/FORTIFY/RELRO + score |
| `find-dynamic-api` | Find GetProcAddress/dlsym/LoadLibrary calls + resolved names |
| `find-format-string-vulns` | Find non-literal format-string calls (confidence-ranked) |
| `find-rop-gadgets [--max-length] [--types]` | Find ret/jmp-reg/call-reg ROP gadgets |
| `identify-user-input` | Find scanf/read/recv/ReadFile calls + callers |
| `detect-cff <function>` | Detect OLLVM-style control-flow flattening |
| `mark-coverage <addresses...> [--bookmark-type]` | Mark covered code with bookmarks |
| `set-mem-perms <address> [--read/--write/--execute/--volatile]` | Set memory block permissions |
| `set-namespace <address> <namespace> [--type] [--structure]` | Move a function into a namespace |
| `rtti-analysis <address> [--from-vtable]` | Analyze Microsoft RTTI structure (PE only) |
| `demangle <symbol>` | Demangle a C++ mangled symbol |
| `apply-vtable <address> [--max-slots]` | Walk/define a function-pointer vtable |
| `map-data-type <address> <data-type> [--max-fields]` | Apply a data type, return field values |
| `inspect-refs <address>` | Combined references-to/from view |
| `undo-redo [undo\|redo\|history]` | Undo/redo program changes or list history |
| `version-tracking <op> [--session] [--source-address] [--destination-address] [--correlator] [--min-similarity] [--min-confidence] [--status] [--match-type] [--limit] [--markup-types] [--apply-action]` | VT full lifecycle: `list_sessions`\|`session_info`\|`accept`\|`reject`\|`clear`\|`accept_bulk`\|`reject_bulk`\|`list_matches`\|`list_correlators`\|`run_correlator`\|`list_markup`\|`apply_markup`\|`apply_all_markup`\|`unapply_markup` |

### New Commands (Phase 14 — mrphrazer unique capabilities)

| Command | Description |
|---------|-------------|
| `decomp-ast <target>` | Structured decompiler Clang AST tree for a function |
| `decomp-tokens <target>` | Decompiler C-code token markup tree |
| `decomp-high-summary <target>` | HighFunction summary: local/global symbols, blocks, jump tables |
| `list-equates [--name] [--address] [--operand-index]` | List equates, optionally filtered |
| `delete-equate <name> [--address] [--operand-index]` | Delete an equate or one address reference |
| `clear-equates-range <start> [--end] [--length]` | Remove all equate references in a range |
| `create-external-library <name>` | Create an external library symbol |
| `set-external-library-path <name> <path>` | Set the filesystem path of an external library |
| `create-external-location <library> [--label] [--address]` | Create an external location |
| `create-external-function <library> <name> [--address]` | Create an external function |
| `list-external-entrypoints` | List external entry point addresses |
| `add-external-entrypoint <address>` | Add an external entry point |
| `remove-external-entrypoint <address>` | Remove an external entry point |

### New Commands (Phase 14b — async analysis tasks)

Submit background auto-analysis and poll for completion. Server/session mode only (managed mode
exits per command — no time to poll).

| Command | Description |
|---------|-------------|
| `task-analysis-update [--force]` | Submit a background analysis job; returns `task_id` |
| `task-status <task_id>` | Poll task status (queued/running/cancelling/completed/failed/cancelled) |
| `task-result <task_id>` | Fetch the result of a terminal task |
| `task-cancel <task_id>` | Request cancellation of a running task |

### New Commands (Phase 14d — project-level version control)

Ghidra DomainFile checkin/checkout lifecycle. Works on local projects (server-side queries return
null) and shared projects alike — no external Ghidra Server is spawned by the CLI.

| Command | Description |
|---------|-------------|
| `version-control file_vc_info --path <p>` | File VC status (versioned/checked-out/hijacked/version/shared) |
| `version-control file_info --path <p>` | Full file record (content_type/version/latest_version/checkout_status + shared) |
| `version-control list_files [--folder <p>]` | Browse a project folder (files with VC metadata + sub-folders) |
| `version-control checkout_file --path <p> [--exclusive]` | Check out a file |
| `version-control checkin_file --path <p> [--comment] [--keep-checked-out]` | Check in a checked-out file |
| `version-control undo_checkout --path <p> [--keep-copy]` | Undo a checkout without committing |
| `version-control add_to_version_control --path <p> [--comment]` | Put a file under version control |
| `version-control get_version_history --path <p>` | Version history for a file |
| `version-control get_checkouts [--folder <p>]` | Active checkouts (recursive, local + server-side) |
| `version-control terminate_checkout --path <p>` | Terminate server-side checkouts (shared projects) |

### New Commands (Phase 14e — headless script execution, requires GHIDRA_AI_ALLOW_SCRIPTS=1)

| Command | Description |
|---------|-------------|
| `script run --name <n>` | Run a named Ghidra script already on the script source path |
| `script eval --code <c> [--lang java\|py]` | Run inline code (java wrapped in a GhidraScript skeleton; py needs PyGhidra/Jython) |

`script` drives the `run_script` action headlessly — builds a `GhidraState` from the bound
program/project and runs the compiled script via `GhidraScript.execute`, capturing stdout/stderr.
Arbitrary code execution in the Ghidra JVM — gated by `GHIDRA_AI_ALLOW_SCRIPTS=1`, never on by
default.

### New Commands (Phase 14f — Ghidra Server management, connect to a remote server)

| Command | Description |
|---------|-------------|
| `ghidra-server connect [--host] [--port] [--user] [--password]` | Connect to a remote Ghidra Server (falls back to `GHIDRA_SERVER_*` env vars) |
| `ghidra-server disconnect` / `status` | Drop / report the server connection |
| `ghidra-server list_repositories` / `create_repository --name <n>` | List / create repositories on the server |
| `ghidra-server list_repository_files --repository <r> [--path <p>]` | Browse server-side repository folders/files |
| `ghidra-server get_version_history --repository <r> --path <p>` | Server-side version history for a file |
| `ghidra-server get_checkouts --repository <r> --path <p>` | Active server-side checkouts for a file |
| `ghidra-server terminate_checkout --repository <r> --path <p> --checkout-id <id>` | Forcibly terminate a checkout |
| `ghidra-server list_server_users` | List all users on the server (admin) |
| `ghidra-server set_user_permissions --repository <r> --target-user <u> --access-level <0-3>` | Set a user's access level (0=no_access,1=readonly,2=read_write,3=admin) |

`ghidra-server` connects to a remote Ghidra Server the user runs (never spawns one) via
`ClientUtil.getRepositoryServer`. The connection + repo adapters are cached for the JVM lifetime.

### New Commands (Phase 14g — debugger, proxy to an external service)

| Command | Description |
|---------|-------------|
| `debugger attach --target <t>` | Attach to a live target via the external debugger service |
| `debugger detach` / `status` | Detach / report the debugger session |
| `debugger modules` / `registers` | List loaded modules / read registers |
| `debugger set_breakpoint --field k=v ...` | Set a breakpoint (body fields, e.g. `ghidra_address`/`module`/`type`) |
| `debugger remove_breakpoint --breakpoint-id <id>` | Remove a breakpoint |
| `debugger list_breakpoints` | List breakpoints |
| `debugger continue` (`go`) | Continue execution |
| `debugger step_into [--count <n>]` / `step_over [--count <n>]` | Single-step (into/over) |
| `debugger read_memory --field k=v ...` | Read memory (body fields: `address`, `size`) |
| `debugger stack_trace [--depth <n>]` | Read the stack trace |
| `debugger read_args --field k=v ...` | Read function arguments |
| `debugger trace_function --field k=v ...` / `trace_stop --field trace_id=` / `trace_log --field trace_id= [--field last_n=]` / `trace_list` | Function tracing |
| `debugger watch_memory --field k=v ...` / `watch_stop --field watch_id=` / `watch_log --field watch_id= [--field last_n=]` | Memory watchpoints |
| `debugger resolve_ordinal --field dll= --field ordinal=` | Resolve an export by ordinal |
| `debugger sync_modules` | Sync the module list back to Ghidra |
| `debugger proxy --method <m> --path <p> [--field k=v ...]` | Generic forward for the broader themixednuts debugger surface |

`debugger` does **not** implement a debugger backend. It forwards over JDK `HttpURLConnection`
to an external debugger HTTP service the user runs (`GHIDRA_DEBUGGER_URL`, default
`http://127.0.0.1:8099` — bethington's `python -m debugger`, or any TraceRmi-to-HTTP bridge).
That service owns the live target and speaks Ghidra's TraceRmi internally; the service's JSON
reply is forwarded verbatim. 30 semantic operations map to bethington's REST paths; `proxy`
forwards an arbitrary `method`/`path`/body. If the service isn't running you get a
`debugger_not_running` error.

### New Commands (Phase 14h — residual vendor capabilities + project lifecycle)

A residual-vendor sweep (Phases 14h + 14i) added ten shared actions plus five `version-control` operations:

```bash
# Project lifecycle (version-control operations) — folder/file CRUD + project info
ghidra-ai-cli --project P version-control project_info
ghidra-ai-cli --project P version-control create_folder --name subdir --parent-path /parent
ghidra-ai-cli --project P version-control delete_file --path /prog.gpr
ghidra-ai-cli --project P version-control move_file --path /a/prog.gpr --dest-path /b
ghidra-ai-cli --project P version-control move_folder --path /a/sub --dest-path /b

# Source map entries (mrphrazer source_map_*)
ghidra-ai-cli --project P source-map [list|list_files|add|remove|remove_file]
# Relocation table (mrphrazer relocation_*)
ghidra-ai-cli --project P relocation [list|at|add] --address 0x401000
# Function-tag statistics (mrphrazer tag_stats)
ghidra-ai-cli --project P tag-stats
# PE optional-header fields (themixednuts get_pe_optional_header)
ghidra-ai-cli --project P pe-optional-header
# Namespace <-> class conversion (themixednuts)
ghidra-ai-cli --project P symbol-convert [convert_to_class|convert_to_namespace] --name MyNs
# Analyzer enable/disable (bethington configureAnalyzer)
ghidra-ai-cli --project P configure-analyzer [list|enable|disable] --name "Decompiler Switch Analysis"
# Batch variable typing + batch apply documentation (bethington)
ghidra-ai-cli --project P batch-variable-types --function main --field buf=char[32] --field len=int
ghidra-ai-cli --project P batch-apply-documentation 0x401000 --name do_thing --plate-comment "entry" --signature "int do_thing(char*,int)"

# Unified reference creation — memory/stack/register/external (mrphrazer reference_create_*)
ghidra-ai-cli --project P reference-create memory 0x401000 --to 0x402000 --type CALL
ghidra-ai-cli --project P reference-create stack 0x401000 --stack-offset 0x8 --type READ
ghidra-ai-cli --project P reference-create register 0x401000 --register RAX
ghidra-ai-cli --project P reference-create external 0x401000 --library kernel32.dll --label ExitProcess --external-address 0x0
```

`symbol_convert convert_to_namespace` *creates* the namespace (Ghidra has no
`convertClassToNamespace`). `batch-variable-types` and `batch-apply-documentation` each run in a
single transaction. `ghidra_server` also gained `terminate_all_checkouts` (recursive).

```bash
# Project management (list/create/delete .gpr on disk) — bethington headless
ghidra-ai-cli --project P project-management list --search-dir /home/me
ghidra-ai-cli --project P project-management create --parent-dir /tmp --name myproj
ghidra-ai-cli --project P project-management delete --path /tmp/myproj.gpr
```

`project-management` only lists/creates/deletes `.gpr` files on disk. To open a *secondary*
project and inspect programs from it without restarting the JVM, use `host-lifecycle`:

```bash
# Host / secondary-project lifecycle — bethington open_project / load_program_from_project / exit_ghidra
ghidra-ai-cli --project P host-lifecycle open_project --path /tmp/other.gpr
ghidra-ai-cli --project P host-lifecycle load_program_from_project --path /sub/prog   # read-only snapshot
ghidra-ai-cli --project P host-lifecycle close_project
ghidra-ai-cli --project P host-lifecycle exit_ghidra   # force-exit JVM (vs shutdown which saves first)
```

`open_project` opens a secondary `GhidraProject` without replacing the bound `--project`;
`load_program_from_project` returns a read-only snapshot of another binary's metadata. In GUI
mode, `running-tools` and `launch-codebrowser [path]` expose the bethington `/tool/*` lifecycle.

## Analysis Workflows

See [references/workflows.md](references/workflows.md) for step-by-step analysis patterns.

## Headless Architecture

See [references/bridge.md](references/bridge.md) for technical details on the headless GhidraScript architecture.

## Connection Modes

| Mode | Flag | Latency | Use Case |
|------|------|---------|----------|
| One-shot | (default) | ~10-30s/cmd | Single commands |
| Server | `--server host:port` | <1s/cmd | Iterative analysis |
| Session | `--session <id>` | <1s/cmd | Multi-APK isolation |
| GUI (headed) | `--gui [host:port]` | <1s/cmd | Interactive analysis with cursor/navigation |

## Output Formats

| Flag | Effect |
|------|--------|
| `--format json` | Compact JSON (default, best for AI agents) |
| `--format pretty` | Pretty-printed JSON |
| `--format compact` | Single-line JSON |

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `GHIDRA_INSTALL_DIR` | Yes | Path to Ghidra installation |
| `GHIDRA_PROJECT_DIR` | No | Base directory for projects (default: cwd) |
| `GHIDRA_AI_SERVER_HOST` | No | Default server host |
| `GHIDRA_AI_SERVER_PORT` | No | Default server port |
