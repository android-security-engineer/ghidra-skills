/**
 * GuiClient — TCP client for the GhidraAiGuiPlugin (headed mode).
 *
 * Unlike BridgeClient, this client NEVER launches a JVM. It only connects
 * to a GUI extension that is already running inside Ghidra's CodeBrowser.
 * The same `sendCommand` interface as BridgeClient means commands.ts works
 * unchanged for all 91 shared actions. GUI-only actions are also sent the
 * same way — the plugin handles them directly instead of delegating to core.
 */

import * as net from "net";
import * as fs from "fs";
import * as path from "path";
import * as os from "os";
import { BridgeClient } from "./bridge.js";

const GUI_PORT_FILE = path.join(
  os.homedir(),
  ".local",
  "share",
  "ghidra-ai-cli",
  "gui.port"
);

const DEFAULT_GUI_PORT = 18500;
const DEFAULT_GUI_HOST = "127.0.0.1";

export interface GuiClientOptions {
  host?: string;
  port?: number;
}

/**
 * GuiClient — thin TCP client that connects to the GUI plugin.
 * Extends BridgeClient to satisfy the `sendCommand` interface that
 * commands.ts expects, but overrides start/stop to be no-ops (no JVM).
 */
export class GuiClient extends BridgeClient {
  private guiHost: string;
  private guiPort: number;

  constructor(opts?: GuiClientOptions) {
    super(); // no BridgeConfig — we never launch a JVM
    this.guiHost = opts?.host || DEFAULT_GUI_HOST;
    this.guiPort = opts?.port || 0; // 0 means "read from port file"
  }

  /** Connect to the running GUI plugin. */
  override async start(): Promise<void> {
    const port = this.guiPort || this.readPortFile();
    if (!port) {
      throw new Error(
        "No GUI plugin port found. Is the Ghidra AI-CLI extension running?\n" +
          `Expected port file at: ${GUI_PORT_FILE}\n` +
          "Or specify --gui host:port explicitly."
      );
    }
    this.guiPort = port;
    await this.connect(this.guiHost, port);
  }

  /** Just disconnect — never shuts down the GUI plugin. */
  override async stop(): Promise<void> {
    this.close();
  }

  override close(): void {
    // Reset internal state but do NOT send shutdown to the GUI plugin.
    // The GUI plugin's lifecycle is managed by Ghidra, not by us.
    super.close();
  }

  override isConnected(): boolean {
    return this.guiPort > 0;
  }

  private readPortFile(): number {
    try {
      const content = fs.readFileSync(GUI_PORT_FILE, "utf-8").trim();
      const port = parseInt(content, 10);
      if (isNaN(port) || port <= 0) return 0;
      return port;
    } catch {
      return 0;
    }
  }
}

/**
 * Connect to the GUI plugin — convenience wrapper for CLI usage.
 * Accepts an optional "host:port" string (from --gui flag) or falls
 * back to auto-discovery via the port file.
 */
export async function connectToGui(
  hostPort?: string
): Promise<GuiClient> {
  let host: string | undefined;
  let port: number | undefined;

  if (hostPort) {
    const colonIdx = hostPort.lastIndexOf(":");
    if (colonIdx === -1) {
      // Just a port number
      port = parseInt(hostPort, 10);
    } else {
      host = hostPort.substring(0, colonIdx);
      port = parseInt(hostPort.substring(colonIdx + 1), 10);
    }
  }

  const client = new GuiClient({ host, port });
  await client.start();
  return client;
}
