/**
 * Bridge Pool — Manages multiple GhidraCliBridge connections.
 *
 * Each session (APK) has its own bridge JVM process, providing full isolation.
 */

import { BridgeClient } from "./bridge.js";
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
import * as os from "os";

const SESSION_DIR = path.join(os.homedir(), ".local", "share", "ghidra-ai-cli", "sessions");

export interface SessionInfo {
  sessionId: string;
  project: string;
  port: number;
  pid: number;
  binary?: string;
  startedAt: string;
}

/** Get the session directory */
function sessionDir(sessionId: string): string {
  return path.join(SESSION_DIR, sessionId);
}

/** Get the session info file path */
function sessionInfoPath(sessionId: string): string {
  return path.join(sessionDir(sessionId), "session.json");
}

/** Read session info from disk */
export function readSessionInfo(sessionId: string): SessionInfo | null {
  const p = sessionInfoPath(sessionId);
  if (!fs.existsSync(p)) return null;
  try {
    const data = JSON.parse(fs.readFileSync(p, "utf8")) as SessionInfo;
    // Check if process is actually alive
    try {
      process.kill(data.pid, 0);
      return data;
    } catch {
      // Process dead, clean up stale session
      try { fs.rmSync(sessionDir(sessionId), { recursive: true }); } catch {}
      return null;
    }
  } catch {
    return null;
  }
}

/** Write session info to disk */
function writeSessionInfo(sessionId: string, info: SessionInfo): void {
  const dir = sessionDir(sessionId);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(sessionInfoPath(sessionId), JSON.stringify(info, null, 2));
}

/** List all active sessions */
export function listSessions(): SessionInfo[] {
  if (!fs.existsSync(SESSION_DIR)) return [];
  const sessions: SessionInfo[] = [];
  for (const entry of fs.readdirSync(SESSION_DIR)) {
    const info = readSessionInfo(entry);
    if (info) sessions.push(info);
  }
  return sessions;
}

/**
 * Create a new session — imports a binary and starts a dedicated bridge JVM.
 */
export async function createSession(opts: {
  sessionId: string;
  binary: string;
  ghidraPath?: string;
  projectDir?: string;
}): Promise<SessionInfo> {
  const cfg = { projectDir: opts.projectDir || process.cwd() };
  // Unified dir resolution (flag → config → env) — same helper/error as server.ts;
  // previously session.ts only checked the flag and env, skipping config.
  const ghidraDir = resolveGhidraDir({ ghidraPath: opts.ghidraPath });

  // Check if session already exists
  const existing = readSessionInfo(opts.sessionId);
  if (existing) {
    throw new Error(`Session "${opts.sessionId}" already running on port ${existing.port} (PID ${existing.pid})`);
  }

  const sessionId = opts.sessionId;
  const projectDir = path.join(cfg.projectDir, sessionId);
  fs.mkdirSync(projectDir, { recursive: true });

  // Launch bridge for this session. The session dir holds the port file and
  // bridge.log, and must exist before spawnHeadless() opens the log for stdio
  // (writeSessionInfo() also creates it, but that only runs after the spawn).
  fs.mkdirSync(sessionDir(sessionId), { recursive: true });
  const analyzeHeadless = findAnalyzeHeadless(ghidraDir);
  const bridgeScript = resolveBridgeScriptPath();
  const portFilePath = path.join(sessionDir(sessionId), "bridge.port");

  const args = [
    projectDir,
    sessionId,
    "-import", opts.binary,
    "-postScript",
    bridgeScript,
    portFilePath,
    "0", // auto-assign port
    "-scriptPath", bridgeScriptDir(),
  ];

  const logPath = path.join(sessionDir(sessionId), "bridge.log");
  console.error(`[session] Starting bridge for "${sessionId}" (logs: ${logPath})`);

  // Detach into its own process group with stdio redirected to a log file, then
  // unref() so the `session create` CLI process can exit while the bridge keeps
  // running. Piping stdio would keep the Node event loop alive and hang the command.
  const maxWait = 120_000;
  const child = spawnHeadless(analyzeHeadless, args, { detached: true, logPath });

  // Wait for bridge to be ready
  let port = 0;
  try {
    port = await waitForPortFile(portFilePath, { timeoutMs: maxWait });
  } catch {
    try { if (child.pid) process.kill(-child.pid, "SIGKILL"); } catch { /* group gone */ }
    let tail = "(no log output)";
    try { tail = fs.readFileSync(logPath, "utf8").split("\n").slice(-40).join("\n"); } catch {}
    throw new Error(`Bridge for session "${sessionId}" failed to start within ${maxWait / 1000}s. Log tail:\n${tail}`);
  }

  const info: SessionInfo = {
    sessionId,
    project: sessionId,
    port,
    pid: child.pid!,
    binary: opts.binary,
    startedAt: new Date().toISOString(),
  };

  writeSessionInfo(sessionId, info);
  console.error(`[session] "${sessionId}" ready on port ${port} (PID ${info.pid})`);
  return info;
}

/**
 * Close a session — gracefully shuts down the bridge and cleans up.
 */
export async function closeSession(sessionId: string): Promise<void> {
  const info = readSessionInfo(sessionId);
  if (!info) {
    throw new Error(`No active session "${sessionId}"`);
  }

  // Try graceful shutdown via TCP
  try {
    const client = new BridgeClient();
    await client.connect("127.0.0.1", info.port);
    await client.sendCommand({ action: "shutdown" });
    client.close();
    await new Promise((r) => setTimeout(r, 2000));
  } catch {
    // Bridge may not respond, force kill
  }

  try {
    process.kill(info.pid, "SIGTERM");
    await new Promise((r) => setTimeout(r, 1000));
    try { process.kill(info.pid, 0); } catch { /* dead */ }
    try { process.kill(info.pid, "SIGKILL"); } catch { /* already dead */ }
  } catch {
    // already dead
  }

  // Clean up session dir
  try { fs.rmSync(sessionDir(sessionId), { recursive: true }); } catch {}
  console.error(`[session] Closed "${sessionId}"`);
}

/**
 * Get a BridgeClient connected to a session's bridge.
 */
export async function connectToSession(sessionId: string): Promise<BridgeClient> {
  const info = readSessionInfo(sessionId);
  if (!info) {
    throw new Error(`No active session "${sessionId}". Create one with: ghidra-ai-cli session create --name ${sessionId} --binary <path>`);
  }
  const client = new BridgeClient();
  await client.connect("127.0.0.1", info.port);
  return client;
}
