/**
 * launch.ts — shared helpers for launching `analyzeHeadless`.
 *
 * Extracted from bridge.ts / server.ts / session.ts so all three modes resolve
 * the Ghidra install dir, locate `analyzeHeadless`, find the bridge script, poll
 * the port file, and spawn the JVM the *same* way. Each caller still builds its
 * own argument list and state-file paths — the lifetime differences (managed
 * one-shot vs detached daemon) are intrinsic and stay with the caller.
 */

import { spawn, ChildProcess } from "child_process";
import * as fs from "fs";
import * as path from "path";

/** Inputs that may carry an explicit Ghidra dir, in priority order. */
export interface GhidraDirOpts {
  /** Explicit path from a flag (`--ghidra-dir` / `--ghidra-path`). */
  ghidraPath?: string;
  /** Path from loaded config (`config.ghidraInstallDir`). */
  ghidraInstallDir?: string;
}

/**
 * Resolve the Ghidra install directory.
 * Priority: explicit flag → config → `GHIDRA_INSTALL_DIR` env. One error message
 * for all three modes (previously session.ts skipped config and only read env).
 */
export function resolveGhidraDir(opts?: GhidraDirOpts): string {
  const dir =
    (opts?.ghidraPath && opts.ghidraPath.length > 0 ? opts.ghidraPath : undefined) ||
    (opts?.ghidraInstallDir && opts.ghidraInstallDir.length > 0 ? opts.ghidraInstallDir : undefined) ||
    process.env.GHIDRA_INSTALL_DIR;
  if (!dir) {
    throw new Error(
      "GHIDRA_INSTALL_DIR not set. Use --ghidra-dir/--ghidra-path or set GHIDRA_INSTALL_DIR env."
    );
  }
  return dir;
}

/**
 * Locate the `analyzeHeadless` launcher under a Ghidra install dir.
 * Probes `support/` then the `RuntimeScripts/Linux/support/` fallback (the
 * fallback previously existed only in bridge.ts).
 */
export function findAnalyzeHeadless(ghidraDir: string): string {
  const candidates = [
    path.join(ghidraDir, "support", "analyzeHeadless"),
    path.join(ghidraDir, "Ghidra", "RuntimeScripts", "Linux", "support", "analyzeHeadless"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("analyzeHeadless not found in " + ghidraDir);
}

/** Directory holding the Java scripts (bridge + core + one-shot), for `-scriptPath`. */
export function bridgeScriptDir(): string {
  return path.resolve(path.join(__dirname, "..", "bridge"));
}

/** Absolute path to the persistent TCP bridge GhidraScript. */
export function resolveBridgeScriptPath(): string {
  return path.join(bridgeScriptDir(), "GhidraCliBridge.java");
}

/** Absolute path to the one-shot (no-TCP) GhidraScript. */
export function resolveOneshotScriptPath(): string {
  return path.join(bridgeScriptDir(), "GhidraAiCli.java");
}

export interface WaitForPortFileOpts {
  timeoutMs?: number;
  pollMs?: number;
  /** Optional liveness check; the port is only accepted when this resolves true. */
  verify?: (port: number) => Promise<boolean>;
}

/**
 * Poll a port file until it contains a positive port (and optionally passes a
 * liveness check). Resolves with the port, or rejects on timeout.
 */
export async function waitForPortFile(
  portFile: string,
  opts?: WaitForPortFileOpts
): Promise<number> {
  const timeoutMs = opts?.timeoutMs ?? 120_000;
  const pollMs = opts?.pollMs ?? 500;
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (fs.existsSync(portFile)) {
      try {
        const port = parseInt(fs.readFileSync(portFile, "utf8").trim(), 10);
        if (port > 0 && (!opts?.verify || (await opts.verify(port)))) {
          return port;
        }
      } catch {
        /* file mid-write or unreadable — retry */
      }
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  throw new Error(`Bridge failed to start within ${timeoutMs / 1000}s`);
}

export interface SpawnHeadlessOpts {
  /** Detach into its own process group and unref() (daemon: server/session). */
  detached?: boolean;
  /** If set, redirect stdio (append) to this log file. */
  logPath?: string;
  /** Pipe stdio instead of inheriting (managed mode keeps logs off the CLI's stdout). */
  pipe?: boolean;
  env?: NodeJS.ProcessEnv;
}

/**
 * Spawn `analyzeHeadless` with the right stdio/detach semantics for the caller.
 * - daemon modes pass `{detached:true, logPath}` → own process group, stdio→log, unref()
 * - managed mode passes `{pipe:true, env}` → piped stdio kept off the CLI's stdout
 */
export function spawnHeadless(
  analyzeHeadless: string,
  args: string[],
  opts?: SpawnHeadlessOpts
): ChildProcess {
  if (opts?.logPath) {
    const logFd = fs.openSync(opts.logPath, "a");
    const child = spawn(analyzeHeadless, args, {
      stdio: ["ignore", logFd, logFd],
      detached: opts.detached ?? false,
      env: opts.env,
    });
    if (opts.detached) child.unref();
    fs.closeSync(logFd); // child holds its own dup of the fd
    return child;
  }
  return spawn(analyzeHeadless, args, {
    stdio: opts?.pipe ? ["pipe", "pipe", "pipe"] : "inherit",
    detached: opts?.detached ?? false,
    env: opts?.env,
  });
}
