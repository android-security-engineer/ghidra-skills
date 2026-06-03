import * as net from "net";
import * as fs from "fs";
import * as path from "path";
import * as os from "os";
import { spawn, ChildProcess } from "child_process";

const BRIDGE_DIR = path.join(os.homedir(), ".local", "share", "ghidra-ai-cli");

export interface BridgeConfig {
  ghidraInstallDir: string;
  projectDir: string;
  projectName: string;
  programName?: string;
}

export class BridgeClient {
  private socket: net.Socket | null = null;
  private bridgeProcess: ChildProcess | null = null;
  private port: number = 0;

  constructor(private config: BridgeConfig) {}

  async start(): Promise<void> {
    const portFile = this.getPortFilePath();
    if (fs.existsSync(portFile)) {
      const existingPort = parseInt(fs.readFileSync(portFile, "utf-8").trim(), 10);
      if (await this.ping(existingPort)) {
        this.port = existingPort;
        return;
      }
    }
    await this.launchBridge();
  }

  async stop(): Promise<void> {
    if (this.port) {
      try {
        await this.sendCommand({ action: "shutdown" });
      } catch {
        // Bridge may already be down
      }
    }
    if (this.bridgeProcess) {
      this.bridgeProcess.kill();
      this.bridgeProcess = null;
    }
    this.cleanupPortFiles();
  }

  async sendCommand(cmd: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!this.port) throw new Error("Bridge not connected");
    return new Promise((resolve, reject) => {
      const socket = net.createConnection(this.port, "127.0.0.1", () => {
        socket.write(JSON.stringify(cmd) + "\n");
      });
      let data = "";
      socket.on("data", (chunk) => {
        data += chunk.toString();
        const newline = data.indexOf("\n");
        if (newline !== -1) {
          try {
            resolve(JSON.parse(data.substring(0, newline)));
          } catch (e) {
            reject(new Error(`Invalid JSON from bridge: ${data}`));
          } finally {
            socket.destroy();
          }
        }
      });
      socket.on("error", reject);
      setTimeout(() => {
        socket.destroy();
        reject(new Error("Bridge timeout (30s)"));
      }, 30000);
    });
  }

  private async launchBridge(): Promise<void> {
    const portFile = this.getPortFilePath();
    fs.mkdirSync(BRIDGE_DIR, { recursive: true });

    const scriptPath = path.resolve(
      path.join(__dirname, "..", "bridge", "GhidraCliBridge.java")
    );
    const headless = this.findAnalyzeHeadless();
    const projectPath = path.join(this.config.projectDir, this.config.projectName);

    const args = [
      headless,
      projectPath,
      this.config.programName || "temp",
      "-postScript",
      scriptPath,
      portFile,
    ];

    this.bridgeProcess = spawn(args[0], args.slice(1), {
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        GHIDRA_INSTALL_DIR: this.config.ghidraInstallDir,
      },
    });

    await this.waitForBridge(portFile);
  }

  private async waitForBridge(portFile: string): Promise<void> {
    const maxWait = 120000;
    const interval = 500;
    let elapsed = 0;
    while (elapsed < maxWait) {
      if (fs.existsSync(portFile)) {
        const port = parseInt(fs.readFileSync(portFile, "utf-8").trim(), 10);
        if (port > 0 && (await this.ping(port))) {
          this.port = port;
          return;
        }
      }
      await new Promise((r) => setTimeout(r, interval));
      elapsed += interval;
    }
    throw new Error("Bridge failed to start within " + maxWait / 1000 + "s");
  }

  private async ping(port: number): Promise<boolean> {
    try {
      const result = await this.sendCommandTo(port, { action: "ping" });
      return result.status === "ok";
    } catch {
      return false;
    }
  }

  private async sendCommandTo(
    port: number,
    cmd: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection(port, "127.0.0.1", () => {
        socket.write(JSON.stringify(cmd) + "\n");
      });
      let data = "";
      socket.on("data", (chunk) => {
        data += chunk.toString();
        const newline = data.indexOf("\n");
        if (newline !== -1) {
          try {
            resolve(JSON.parse(data.substring(0, newline)));
          } catch {
            reject(new Error("Invalid JSON"));
          } finally {
            socket.destroy();
          }
        }
      });
      socket.on("error", reject);
      setTimeout(() => {
        socket.destroy();
        reject(new Error("Timeout"));
      }, 5000);
    });
  }

  private findAnalyzeHeadless(): string {
    const ghidraDir = this.config.ghidraInstallDir;
    if (!ghidraDir) throw new Error("GHIDRA_INSTALL_DIR not set");
    const candidates = [
      path.join(ghidraDir, "support", "analyzeHeadless"),
      path.join(ghidraDir, "Ghidra", "RuntimeScripts", "Linux", "support", "analyzeHeadless"),
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
    throw new Error("analyzeHeadless not found in " + ghidraDir);
  }

  private getPortFilePath(): string {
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
    const portFile = this.getPortFilePath();
    const pidFile = portFile.replace(/\.port$/, ".pid");
    try { fs.unlinkSync(portFile); } catch {}
    try { fs.unlinkSync(pidFile); } catch {}
  }
}