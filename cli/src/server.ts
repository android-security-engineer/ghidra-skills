/**
 * ghidra-ai-cli Server Mode
 *
 * Manages a persistent GhidraCliBridge TCP server so that CLI commands
 * can be executed without restarting the JVM each time.
 */

import { BridgeClient } from "./bridge.js";
import { loadConfig } from "./config.js";
import {
  resolveGhidraDir,
  findAnalyzeHeadless,
  resolveBridgeScriptPath,
  bridgeScriptDir,
  waitForPortFile,
  spawnHeadless,
} from "./launch.js";
import * as fs from "fs";
import * as path from "path";
const SERVER_START_TIMEOUT_MS = 120_000; // 2 minutes for the JVM + auto-analysis to come up

export interface ServerInfo {
  pid: number;
  port: number;
  project: string;
  startedAt: string;
  logPath?: string;
}

/** Read the last N lines of a log file (best-effort, for diagnostics). */
function readLogTail(logPath: string, lines = 40): string {
  try {
    const content = fs.readFileSync(logPath, "utf8");
    return content.split("\n").slice(-lines).join("\n");
  } catch {
    return "(no log output)";
  }
}

/** Path to the server info file (PID, port, etc.) */
function serverInfoPath(project: string): string {
  const cfg = loadConfig();
  const dir = cfg.projectDir || process.cwd();
  return path.join(dir, `.ghidra-ai-server-${project}.json`);
}

/** Read server info from disk, or null if not running */
export function readServerInfo(project: string): ServerInfo | null {
  const p = serverInfoPath(project);
  if (!fs.existsSync(p)) return null;
  try {
    const data = JSON.parse(fs.readFileSync(p, "utf8"));
    // Check if process is actually alive
    try {
      process.kill(data.pid, 0);
      return data as ServerInfo;
    } catch {
      // Process dead, clean up stale file
      fs.unlinkSync(p);
      return null;
    }
  } catch {
    return null;
  }
}

/** Write server info to disk */
function writeServerInfo(project: string, info: ServerInfo): void {
  fs.writeFileSync(serverInfoPath(project), JSON.stringify(info, null, 2));
}

/** Remove server info file */
function removeServerInfo(project: string): void {
  const p = serverInfoPath(project);
  if (fs.existsSync(p)) fs.unlinkSync(p);
}

/**
 * Start the GhidraCliBridge server.
 * Spawns analyzeHeadless with the bridge script and waits for it to be ready.
 */
export async function startServer(opts: {
  project: string;
  port?: number;
  binary?: string;
  program?: string;
  ghidraPath?: string;
  projectDir?: string;
}): Promise<ServerInfo> {
  const cfg = loadConfig();
  const ghidraDir = resolveGhidraDir({ ghidraPath: opts.ghidraPath, ghidraInstallDir: cfg.ghidraInstallDir });

  const port = opts.port || 0; // 0 = auto-assign
  const projectDir = opts.projectDir || cfg.projectDir || process.cwd();

  // Check if server already running
  const existing = readServerInfo(opts.project);
  if (existing) {
    throw new Error(`Server already running for project "${opts.project}" on port ${existing.port} (PID ${existing.pid})`);
  }

  // Build analyzeHeadless command
  const analyzeHeadless = findAnalyzeHeadless(ghidraDir);
  const bridgeScript = resolveBridgeScriptPath();
  const portFilePath = path.join(projectDir, `.bridge-${opts.project}.port`);

  // Remove any stale port file from a previous (crashed/killed) server first.
  // Without this, waitForPortFile below — which has no `verify` callback — would
  // see the old port, return it immediately, and we'd try to connect to a dead
  // bridge, surfacing as a confusing "connect ECONNREFUSED <oldPort>".
  try { fs.unlinkSync(portFilePath); } catch { /* not present — fine */ }

  const args = [
    projectDir,
    opts.project,
  ];

  if (opts.binary) {
    // -import brings a new program into the project; headless establishes program
    // context for the post-script from the imported binary.
    args.push("-import", opts.binary);
  } else {
    // Opening an EXISTING project (no -import). analyzeHeadless needs -process to
    // establish a program context for the post-script, else the bridge script loads
    // with a null program and OSGi bundle instantiation fails ("The class could not
    // be found"). -noanalysis avoids re-running auto-analysis each start. Mirrors
    // the managed-mode fix (see cli/src/bridge.ts managed start). Must come BEFORE
    // -postScript so headless parses it as a top-level flag, not a script argument.
    // The program name inside a Ghidra project is NOT the project name — it's the
    // imported binary's name under "/" (e.g. "/hello"). Without an explicit
    // --program, use "*" to process every program in the project (single-program
    // projects — the common case — bind the bridge to that one program).
    args.push("-process", opts.program || "*", "-noanalysis");
  }

  args.push(
    "-postScript",
    bridgeScript,
    portFilePath,
    port > 0 ? String(port) : "0",
    "-scriptPath", bridgeScriptDir(),
  );

  const logPath = path.join(projectDir, `.ghidra-ai-server-${opts.project}.log`);
  console.error(`[server] Starting GhidraCliBridge (logs: ${logPath})`);

  // Detach the JVM into its own process group with stdio redirected to a log file,
  // then unref() so this CLI process can exit while the bridge keeps running. Piping
  // stdio here instead would keep the Node event loop alive and hang `server start`.
  const child = spawnHeadless(analyzeHeadless, args, { detached: true, logPath });

  // Wait for bridge to be ready by polling the port file. The verify callback
  // pings the port so we never accept a stale/echoed port number — only one
  // that actually answers a TCP ping is the bridge we just started.
  let serverPort = 0;
  try {
    serverPort = await waitForPortFile(portFilePath, {
      timeoutMs: SERVER_START_TIMEOUT_MS,
      verify: async (p) => {
        // Confirm the port actually answers a ping (not a stale/echoed number).
        const probe = new BridgeClient();
        try {
          await probe.connect("127.0.0.1", p);
          return true;
        } catch {
          return false;
        } finally {
          probe.close();
        }
      },
    });
  } catch {
    try { if (child.pid) process.kill(-child.pid, "SIGKILL"); } catch { /* group gone */ }
    throw new Error(
      `Bridge failed to start within ${SERVER_START_TIMEOUT_MS / 1000}s. Log tail:\n${readLogTail(logPath)}`
    );
  }

  // Verify connection works
  const client = new BridgeClient();
  try {
    await client.connect("127.0.0.1", serverPort);
    const result = await client.sendCommand({ action: "summary" });
    if (result.status !== "ok") {
      throw new Error(`Bridge health check failed: ${JSON.stringify(result)}`);
    }
  } finally {
    client.close();
  }

  const info: ServerInfo = {
    pid: child.pid!,
    port: serverPort,
    project: opts.project,
    startedAt: new Date().toISOString(),
    logPath,
  };

  writeServerInfo(opts.project, info);
  console.error(`[server] Bridge ready on port ${serverPort} (PID ${info.pid})`);
  return info;
}

/**
 * Stop a running bridge server.
 */
export async function stopServer(project: string): Promise<void> {
  const info = readServerInfo(project);
  if (!info) {
    throw new Error(`No server running for project "${project}"`);
  }

  // Prefer a graceful TCP shutdown so the bridge can dispose the decompiler and
  // let analyzeHeadless save the project (write-ops like renames/comments persist).
  try {
    const client = new BridgeClient();
    await client.connect("127.0.0.1", info.port);
    await client.sendCommand({ action: "shutdown" });
    client.close();
    await new Promise((r) => setTimeout(r, 2000));
  } catch {
    // Bridge unreachable — fall through to signals.
  }

  // The bridge runs as its own process group leader (spawned detached), so signal
  // the whole group to also catch the JVM under the analyzeHeadless launcher script.
  try {
    process.kill(info.pid, 0); // still alive?
    try { process.kill(-info.pid, "SIGTERM"); } catch { process.kill(info.pid, "SIGTERM"); }
    await new Promise((r) => setTimeout(r, 2000));
    try {
      process.kill(info.pid, 0);
      try { process.kill(-info.pid, "SIGKILL"); } catch { process.kill(info.pid, "SIGKILL"); }
    } catch {
      // already dead, good
    }
  } catch {
    // already gone after graceful shutdown
  }

  removeServerInfo(project);
  console.error(`[server] Stopped bridge for project "${project}"`);
}

/**
 * Get status of a running server.
 */
export function serverStatus(project: string): ServerInfo | null {
  return readServerInfo(project);
}

/**
 * Get a BridgeClient connected to a running server.
 * Throws if no server is running for the project.
 */
export async function connectToServer(project: string): Promise<BridgeClient> {
  const info = readServerInfo(project);
  if (!info) {
    throw new Error(`No server running for project "${project}". Start one with: ghidra-ai-cli server start --project ${project}`);
  }
  const client = new BridgeClient();
  await client.connect("127.0.0.1", info.port);
  return client;
}
