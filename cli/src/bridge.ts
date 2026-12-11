import * as net from "net";
import * as fs from "fs";
import * as path from "path";
import * as os from "os";
import { ChildProcess } from "child_process";
import {
  resolveGhidraDir,
  findAnalyzeHeadless,
  resolveBridgeScriptPath,
  resolveOneshotScriptPath,
  bridgeScriptDir,
  waitForPortFile,
  spawnHeadless,
} from "./launch.js";

const BRIDGE_DIR = path.join(os.homedir(), ".local", "share", "ghidra-ai-cli");

export interface BridgeConfig {
  ghidraInstallDir: string;
  projectDir: string;
  projectName: string;
  programName?: string;
}

/**
 * BridgeClient — TCP client for communicating with GhidraCliBridge.
 *
 * Two usage modes:
 * 1. Managed mode: pass BridgeConfig → auto-starts/stops the bridge JVM
 * 2. External mode: call connect(host, port) → connects to an already-running bridge
 */
export class BridgeClient {
  private socket: net.Socket | null = null;
  private bridgeProcess: ChildProcess | null = null;
  private port: number = 0;
  private host: string = "127.0.0.1";
  protected config: BridgeConfig | null = null;

  constructor(config?: BridgeConfig) {
    this.config = config || null;
  }

  /** Connect to an already-running bridge at the given host:port */
  async connect(host: string, port: number): Promise<void> {
    this.host = host;
    this.port = port;
    await this.ping();
  }

  /** Start a managed bridge (launches analyzeHeadless) */
  async start(): Promise<void> {
    if (!this.config) throw new Error("No BridgeConfig provided for managed mode");

    const portFile = this.getPortFilePath();
    if (fs.existsSync(portFile)) {
      const existingPort = parseInt(fs.readFileSync(portFile, "utf-8").trim(), 10);
      if (await this.pingAt(existingPort)) {
        this.port = existingPort;
        return;
      }
    }
    await this.launchBridge();
  }

  /** Stop the managed bridge (or just disconnect if in external mode) */
  async stop(): Promise<void> {
    if (this.bridgeProcess) {
      try {
        await this.sendCommand({ action: "shutdown" });
      } catch {
        // Bridge may already be down
      }
      this.bridgeProcess.kill();
      this.bridgeProcess = null;
      this.cleanupPortFiles();
    }
    this.port = 0;
  }

  /** Close the connection without shutting down the bridge server */
  close(): void {
    this.port = 0;
    this.host = "127.0.0.1";
  }

  async sendCommand(cmd: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!this.port) throw new Error("Bridge not connected");
    return this.sendCommandTo(this.host, this.port, cmd);
  }

  /** Check if connected */
  isConnected(): boolean {
    return this.port > 0;
  }

  /** Get the port number */
  getPort(): number {
    return this.port;
  }

  /** Get the host */
  getHost(): string {
    return this.host;
  }

  private async ping(): Promise<void> {
    const result = await this.sendCommand({ action: "ping" });
    if (result.status !== "ok") {
      throw new Error(`Bridge ping failed: ${JSON.stringify(result)}`);
    }
  }

  private async pingAt(port: number): Promise<boolean> {
    try {
      const result = await this.sendCommandTo("127.0.0.1", port, { action: "ping" });
      return result.status === "ok";
    } catch {
      return false;
    }
  }

  private sendCommandTo(
    host: string,
    port: number,
    cmd: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection(port, host, () => {
        socket.write(JSON.stringify(cmd) + "\n");
      });
      // The 30s guard timer must be cleared once we settle. An un-cleared
      // setTimeout keeps Node's event loop alive (up to 30s), so in modes with
      // no child process to reap (--server / --gui / auto-detected server) the
      // CLI would print its reply and then HANG until the timer fired. Track the
      // handle and clear it on every resolution path.
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error("Bridge timeout (30s)"));
      }, 30000);
      let data = "";
      socket.on("data", (chunk) => {
        data += chunk.toString();
        const newline = data.indexOf("\n");
        if (newline !== -1) {
          clearTimeout(timer);
          try {
            resolve(JSON.parse(data.substring(0, newline)));
          } catch {
            reject(new Error(`Invalid JSON from bridge: ${data}`));
          } finally {
            socket.destroy();
          }
        }
      });
      socket.on("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  private async launchBridge(): Promise<void> {
    if (!this.config) throw new Error("No BridgeConfig");

    const portFile = this.getPortFilePath();
    fs.mkdirSync(BRIDGE_DIR, { recursive: true });

    const scriptPath = resolveBridgeScriptPath();
    const ghidraDir = resolveGhidraDir({ ghidraInstallDir: this.config.ghidraInstallDir });
    const headless = findAnalyzeHeadless(ghidraDir);

    // Managed mode opens an EXISTING project (no -import) and drives a pre-imported
    // program. analyzeHeadless requires either -import or -process to establish a
    // program context; with neither it runs post-scripts with a null program and
    // NPEs in HeadlessAnalyzer before our bridge ever binds its port (the classic
    // "Bridge failed to start within 120s"). So select the pre-imported program with
    // -process. -noanalysis skips re-running auto-analysis on every command (analysis
    // already ran at import time; re-running it would be slow and mutate the DB).
    // `-scriptPath` lets analyzeHeadless compile sibling sources (e.g. CliCommandCore)
    // alongside the bridge script; it must terminate the -postScript argument list.
    // Select the pre-imported program with -process. When --program is not given, use "*"
    // to process the (single) program in the project — mirroring server/session launch.
    // Without -process, analyzeHeadless runs post-scripts with a null program and NPEs in
    // HeadlessAnalyzer before the bridge binds its port ("Bridge failed to start within 120s").
    // -noanalysis skips re-running auto-analysis on every command (analysis already ran at
    // import time; re-running it would be slow and mutate the DB).
    // analyzeHeadless takes (<projectDir>, <projectName>) as its first two positional args —
    // projectDir is the folder containing <projectName>.gpr, NOT projectDir/projectName.
    // `-scriptPath` lets analyzeHeadless compile sibling sources (e.g. CliCommandCore)
    // alongside the bridge script; it must terminate the -postScript argument list.
    const programToProcess = this.config.programName || "*";
    const args = [
      this.config.projectDir,
      this.config.projectName,
      "-process",
      programToProcess,
      "-noanalysis",
      "-postScript",
      scriptPath,
      portFile,
      "-scriptPath",
      bridgeScriptDir(),
    ];

    this.bridgeProcess = spawnHeadless(headless, args, {
      pipe: true,
      env: { ...process.env, GHIDRA_INSTALL_DIR: ghidraDir },
    });

    this.port = await waitForPortFile(portFile, { verify: (p) => this.pingAt(p) });
  }

  private getPortFilePath(): string {
    if (!this.config) throw new Error("No BridgeConfig");
    const hash = this.hashProject(this.config.projectName);
    return path.join(BRIDGE_DIR, `bridge-${hash}.port`);
  }

  private hashProject(name: string): string {
    let h = 0;
    for (let i = 0; i < name.length; i++) {
      h = ((h << 5) - h + name.charCodeAt(i)) | 0;
    }
    return Math.abs(h).toString(16);
  }

  private cleanupPortFiles(): void {
    if (!this.config) return;
    const portFile = this.getPortFilePath();
    const pidFile = portFile.replace(/\.port$/, ".pid");
    try { fs.unlinkSync(portFile); } catch {}
    try { fs.unlinkSync(pidFile); } catch {}
  }
}

/** Marker the one-shot GhidraAiCli.java host prefixes onto its single JSON reply line. */
const ONESHOT_JSON_MARKER = "__GHIDRA_AI_JSON__";

/**
 * OneshotClient — a no-TCP BridgeClient.
 *
 * Instead of launching a persistent bridge and talking over a socket, each
 * sendCommand() runs `analyzeHeadless ... -postScript GhidraAiCli.java '<json>'`
 * once and parses the marked JSON line from stdout. GhidraAiCli delegates to the
 * same CliCommandCore as the TCP bridge, so every action is available and behaves
 * identically. It honours the BridgeClient interface (sendCommand/start/stop/close)
 * so commands.ts needs no changes; start()/stop() are no-ops (no daemon to manage).
 */
export class OneshotClient extends BridgeClient {
  constructor(config: BridgeConfig) {
    super(config);
  }

  /** No persistent JVM to launch. */
  override async start(): Promise<void> {
    /* no-op: each command spawns its own one-shot analyzeHeadless */
  }

  /** Nothing persistent to tear down. */
  override async stop(): Promise<void> {
    /* no-op */
  }

  override close(): void {
    /* no-op */
  }

  override isConnected(): boolean {
    return true;
  }

  override async sendCommand(
    cmd: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    if (!this.config) throw new Error("No BridgeConfig for one-shot mode");
    const ghidraDir = resolveGhidraDir({ ghidraInstallDir: this.config.ghidraInstallDir });
    const headless = findAnalyzeHeadless(ghidraDir);
    const scriptPath = resolveOneshotScriptPath();
    // analyzeHeadless (<projectDir>, <projectName>) positional args + -process to establish
    // program context (mirrors managed/server launch). Without -process the one-shot script
    // runs with a null program.
    const args = [
      this.config.projectDir,
      this.config.projectName,
      "-process",
      this.config.programName || "*",
      "-noanalysis",
      "-postScript",
      scriptPath,
      JSON.stringify(cmd),
      "-scriptPath",
      bridgeScriptDir(),
    ];

    return new Promise((resolve, reject) => {
      const child = spawnHeadless(headless, args, {
        pipe: true,
        env: { ...process.env, GHIDRA_INSTALL_DIR: ghidraDir },
      });
      let out = "";
      let err = "";
      child.stdout?.on("data", (d) => (out += d.toString()));
      child.stderr?.on("data", (d) => (err += d.toString()));
      child.on("error", reject);
      child.on("close", (code) => {
        const idx = out.lastIndexOf(ONESHOT_JSON_MARKER);
        if (idx === -1) {
          reject(
            new Error(
              `One-shot host produced no ${ONESHOT_JSON_MARKER} line (exit ${code}).\n` +
                `stdout tail:\n${out.slice(-2000)}\nstderr tail:\n${err.slice(-1000)}`
            )
          );
          return;
        }
        const line = out.slice(idx + ONESHOT_JSON_MARKER.length).split("\n")[0].trim();
        try {
          resolve(JSON.parse(line));
        } catch {
          reject(new Error(`One-shot host emitted invalid JSON: ${line}`));
        }
      });
    });
  }
}
