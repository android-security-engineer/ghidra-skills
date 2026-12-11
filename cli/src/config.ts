export const DEFAULT_HOST = '127.0.0.1';
export const DEFAULT_PORT = 18473;
export const DEFAULT_GUI_PORT = 18500;
export const CONNECTION_TIMEOUT = 30000;
export const REQUEST_TIMEOUT = 120000;
export const BRIDGE_SCRIPT = 'GhidraCliBridge.java';

export interface Config {
  ghidraInstallDir: string;
  projectDir: string;
  serverHost?: string;
  serverPort?: number;
}

export function loadConfig(): Config {
  return {
    ghidraInstallDir: process.env.GHIDRA_INSTALL_DIR || '',
    projectDir: process.env.GHIDRA_PROJECT_DIR || process.cwd(),
    serverHost: process.env.GHIDRA_AI_SERVER_HOST,
    serverPort: process.env.GHIDRA_AI_SERVER_PORT
      ? parseInt(process.env.GHIDRA_AI_SERVER_PORT, 10)
      : undefined,
  };
}

export function getGhidraInstallDir(): string {
  const dir = process.env.GHIDRA_INSTALL_DIR;
  if (!dir) {
    throw new Error(
      'GHIDRA_INSTALL_DIR environment variable is not set. ' +
      'Set it to your Ghidra installation directory.'
    );
  }
  return dir;
}
