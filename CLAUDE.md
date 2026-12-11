# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Upstream Ghidra (the full `Ghidra/`, `GhidraBuild/`, `GPL/` Gradle source tree) plus a custom
**`cli/`** layer — `ghidra-ai-cli`, an AI-oriented CLI that drives Ghidra headlessly over a
JSON-line TCP protocol — a **`plugin/`** Ghidra GUI extension that exposes the same TCP/JSON
protocol inside the CodeBrowser (headed mode), and two Skills-marketplace packagings of that CLI.
Almost all work in this repo happens in `cli/` and `plugin/`; the Ghidra source tree is vendored
upstream and rarely touched.

There is also a **`vendor/`** directory holding third-party Ghidra-MCP projects copied
*verbatim* (all Apache 2.0) as **capability references** —
[bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp),
[mrphrazer/ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp), and
[themixednuts/GhidraMCP](https://github.com/themixednuts/GhidraMCP). They are a **different artifact
and protocol** from `cli/` — GUI/headless MCP hosts exposing HTTP + MCP, **not** driven by our TS
CLI (which speaks TCP/JSON). We mine them for Ghidra API patterns and re-implement capabilities
against our own protocol (see `docs/capability-porting-plan.md`); we do not call their code.
Treat `vendor/` as vendored: don't refactor in place; if changed, mark modifications per Apache-2.0
(see each subdir's `VENDORED.md`). See `vendor/README.md` for how the modes relate.
(`lauriewired/GhidraMCP` and `13bm/GhidraMCP` were also vendored but 100% absorbed and removed in
Phase 14a — see `docs/capability-porting-plan.md`.)

## Build / test / run

The repo root is an **npm workspace** wrapping `cli/`. Run these from the root:

```bash
npm install            # installs the cli workspace
npm run build          # tsc -> cli/dist/  (alias for: npm run build -w cli)
npm test               # vitest run        (alias for: npm test -w cli)
npm run cli -- ...     # run from TS source via tsx (no build needed)
```

Inside `cli/` directly: `npm run build` (tsc), `npm test` (vitest), `npm run dev` (tsx on `src/index.ts`).

Run a single test file / case:
```bash
cd cli && npx vitest run test/commands.test.ts
cd cli && npx vitest run -t "name of the test"
```

Building Ghidra itself (only if you actually change the Java source under `Ghidra/`) uses Gradle:
`./gradlew buildGhidra`. This is unnecessary for CLI work.

TypeScript is **Node16 modules**: source imports use explicit `.js` suffixes (e.g. `./bridge.js`)
even though the files are `.ts`, and `__dirname` is available. Keep both conventions when adding files.

## Architecture

Three layers, connected by a line-delimited JSON protocol over a localhost TCP socket:

```
ghidra-ai-cli (TS, Commander)  ──TCP JSON lines──►  GhidraCliBridge.java  (GhidraScript inside Ghidra's JVM)
                                                     └─ delegates each {action} to CliCommandCore.java
```

Or, in **headed (GUI) mode**:

```
ghidra-ai-cli (TS, Commander)  ──TCP JSON lines──►  GhidraAiGuiPlugin.java  (ProgramPlugin inside Ghidra GUI)
                                                     ├─ GUI-only actions (25) — handled directly
                                                     └─ shared actions (266) — delegated to CliCommandCore.java
```

1. **TS CLI** (`cli/src/`) parses args, obtains a `BridgeClient`, and translates each subcommand
   into a single `{action, ...}` JSON request. `cli/src/commands.ts` is the *only* place that knows
   the wire actions — every command function sends one action and prints the JSON reply.
2. **GhidraCliBridge.java** (`cli/bridge/`) runs as a `-postScript` under `analyzeHeadless`. It binds
   a TCP port, writes the port number to a port file (how the CLI discovers it), then serves
   `{action}` requests against the loaded program until it receives `{"action":"shutdown"}` or is killed.
   The full action set is documented in `cli/bridge/README.md` — that file is the source of truth for
   the protocol; keep it, `commands.ts`, and `index.ts` in sync when adding a command.

**Connection modes** — headless modes spawn `GhidraCliBridge.java`; GUI mode connects to the plugin.
They differ in lifetime and where state files live (`cli/src/index.ts` `getBridge()` selects between them by flag):

| Mode | Flag | Lifetime | State location |
|------|------|----------|----------------|
| **GUI (headed)** | `--gui [host:port]` | Connects to running Ghidra GUI (no JVM) | `~/.local/share/ghidra-ai-cli/gui.port` |
| Managed (default) | none | JVM started then stopped **per command** (slow) | `~/.local/share/ghidra-ai-cli/bridge-<hash>.port` |
| Server | `server start` / `--server host:port` | Persistent JVM, sub-second commands | `<projectDir>/.ghidra-ai-server-<project>.json` + `.bridge-<project>.port` + `.log` |
| Session | `session create` / `--session <id>` | One persistent JVM per APK, fully isolated | `~/.local/share/ghidra-ai-cli/sessions/<id>/` (`session.json`, `bridge.port`, `bridge.log`) |

`getBridge()` order: `--gui` → `--session` → `--server host:port` → **auto-detect a running server for `--project`** → managed one-shot.
So once `server start` has run, plain `--project foo <cmd>` transparently reuses that server (no flag needed).
`server start`/`session create` **daemonize** (detached process group, stdio → `.log`, `unref()`), so the start
command returns immediately; the bridge keeps running. Shutdown is graceful: the CLI sends `{action:"shutdown"}`
over TCP (lets analyzeHeadless save the project) before falling back to signalling the process group.

Liveness for server/session is verified by `process.kill(pid, 0)`; stale state files are auto-removed.
`--project` is a **required global option** on every invocation, including `server`/`session` subcommands.

### Gotchas

- **`cli/bridge/GhidraAiCli.java` is an optional no-TCP one-shot path, not dead code.** By default
  the TS layer (managed, server, and session modes) always launches `GhidraCliBridge.java` over TCP.
  Only when `--oneshot-script` (or `GHIDRA_AI_ONESHOT_SCRIPT=1`) is set does `getBridge()` return an
  `OneshotClient` that runs `GhidraAiCli.java` per command instead. Both Java hosts delegate to the
  shared **`cli/bridge/CliCommandCore.java`**, so they can't drift in action coverage or behaviour.
- **All three Java files live in `cli/bridge/`** (`GhidraCliBridge.java`, `GhidraAiCli.java`,
  `CliCommandCore.java`). They share one directory because Ghidra's default-package cross-file
  `import` requires every collaborating source under the same `-scriptPath`.
- The three TS modes share launch logic via **`cli/src/launch.ts`** (`resolveGhidraDir`,
  `findAnalyzeHeadless`, `waitForPortFile`, `spawnHeadless`, script-path resolvers). Each module still
  builds its **own** `analyzeHeadless` argument list and port-file path (lifetime differs); change the
  shared helper in `launch.ts`, but keep the per-mode arg/state differences in each module.
- `analyzeHeadless` is located by `findAnalyzeHeadless()` in `launch.ts`, probing
  `<ghidraDir>/support/analyzeHeadless` then a `Ghidra/RuntimeScripts/Linux/support/analyzeHeadless`
  fallback. `GHIDRA_INSTALL_DIR` must be set (or pass `--ghidra-dir`).

### Headed mode (plugin/)

- **`plugin/` is our own Ghidra GUI extension**, distinct from `vendor/` (third-party references).
  It contains `GhidraAiGuiPlugin.java` (a `ProgramPlugin` that runs a TCP server inside the GUI)
  and a **named-package twin** of `CliCommandCore.java`.
- **The twin is generated, never hand-edited.** `cli/bridge/sync-gui-core.mjs` reads the headless
  original (`cli/bridge/CliCommandCore.java`, default package) and writes the twin with a
  `package com.androidsecurityengineer.ghidraai;` line. The parity test
  (`cli/test/gui-core-parity.test.ts`) enforces they stay identical (modulo the package line).
  This is necessary because Java forbids named-package classes from importing default-package types.
- **GUI-only handlers live in the plugin**, not in `CliCommandCore` (which must stay GUI-free so
  the headless build still compiles). The plugin's dispatch intercepts 27 GUI-only actions
  (cursor/selection/navigation, program lifecycle, project management, scripting, function
  documentation, archive ingest, prompt policy, inline scripts) and delegates the rest to `core.dispatch()`.
- **All dispatch runs on the Swing EDT** via `SwingUtilities.invokeAndWait`. The plugin writes a
  port file to `~/.local/share/ghidra-ai-cli/gui.port` for CLI auto-discovery.
- **Build** uses Ghidra's `support/buildExtension.gradle` (see `plugin/build.gradle` and
  `GhidraBuild/Skeleton/buildTemplate.gradle`). Requires `GHIDRA_INSTALL_DIR` set.

## Skills marketplace (two formats, keep in sync)

The same CLI capability is published in two packagings; edits to usage/commands should land in both:

- **Claude Code**: `.claude/skills/ghidra-ai-cli/SKILL.md`
- **LobeHub**: `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md` + `manifest.json`

There is also a second Claude Code skill, **`.claude/skills/ghidra-ai-install/SKILL.md`**,
that documents installing the prebuilt package from GitHub Releases (the LobeHub packaging
folds the same content into an "Installation" section of its `skill.md`).

## Distribution: CI/CD + install

- **`scripts/install.sh`** — the installer users run (`curl … | bash`). Pulls the latest (or
  `GHIDRA_AI_VERSION`-pinned) release from `android-security-engineer/ghidra-skills`, `npm i -g`s
  the CLI `.tgz`, and — when `GHIDRA_INSTALL_DIR` is set / `INSTALL_PLUGIN=1` — unzips the GUI
  plugin into `$GHIDRA_INSTALL_DIR/Ghidra/Extensions`. No jq dependency (greps the API JSON).
- **`.github/workflows/ci.yml`** — on push/PR touching `cli/`/`plugin/`: `npm build` + `npm test`,
  asserts the GUI core twin is in sync, and runs Java static checks (brace balance, headless core
  is GUI-free).
- **`.github/workflows/release.yml`** — on tag `v*` (or manual dispatch): packs the CLI
  (`npm pack`, version aligned to the tag), downloads+caches Ghidra to compile the **plugin
  extension zip** (`gradle buildExtension`, `defaultTasks 'buildExtension'`, min Gradle 8.5), and
  publishes both assets + `install.sh` to a GitHub Release. `install.sh` matches assets by name
  pattern (`ghidra-ai-cli-*.tgz`, `*_plugin.zip`), so the date-stamped plugin zip name is fine.

## Docker

```bash
docker compose build
docker compose up ghidra-ai-cli                 # one-off command runner
docker compose up ghidra-ai-server              # persistent bridge on port 18473
docker compose exec ghidra-ai-cli ghidra-ai-cli --project myproject summary
```

`config.ts` defines the default server port `18473`, which `docker-compose.yml` exposes (range 18473–18480).

## Key files

| File | Purpose |
|------|---------|
| `cli/src/index.ts` | Commander entry point; defines every subcommand and `getBridge()` mode selection |
| `cli/src/commands.ts` | Maps each subcommand to one bridge `{action}` request (the wire vocabulary) |
| `cli/src/bridge.ts` | `BridgeClient` (TCP client + managed JVM) and `OneshotClient` (no-TCP one-shot) |
| `cli/src/gui.ts` | `GuiClient` — TCP-only client for the GUI plugin (no JVM launch) |
| `cli/src/launch.ts` | Shared analyzeHeadless launch helpers used by all three TS modes |
| `cli/src/server.ts` | Persistent server lifecycle (start/stop/status, server state file) |
| `cli/src/session.ts` | Multi-APK sessions — one isolated bridge JVM per binary |
| `cli/src/config.ts` | Env-driven defaults (`GHIDRA_INSTALL_DIR`, ports, timeouts) |
| `cli/bridge/GhidraCliBridge.java` | Persistent in-JVM TCP host (slim socket loop over `CliCommandCore`) |
| `cli/bridge/CliCommandCore.java` | Shared command core — every `{action}` handler; both Java hosts delegate here |
| `cli/bridge/GhidraAiCli.java` | Optional no-TCP one-shot host (opt-in `--oneshot-script`); delegates to `CliCommandCore` |
| `cli/bridge/sync-gui-core.mjs` | Generates the named-package twin of `CliCommandCore.java` for the GUI plugin |
| `cli/bridge/README.md` | Authoritative wire-protocol / action reference |
| `plugin/build.gradle` | Ghidra extension build (apply `buildExtension.gradle`) |
| `plugin/extension.properties` | Extension metadata (name, description, author, version) |
| `plugin/src/.../GhidraAiGuiPlugin.java` | GUI host: `ProgramPlugin` + TCP server + EDT dispatch + 27 GUI-only handlers |
| `plugin/src/.../CliCommandCore.java` | Named-package twin of headless core (generated — do not edit) |
