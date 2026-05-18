export const DEFAULT_HOST = '127.0.0.1';
export const DEFAULT_PORT = 18473;
export const CONNECTION_TIMEOUT = 30000;
export const REQUEST_TIMEOUT = 120000;
export const BRIDGE_SCRIPT = 'GhidraCliBridge.java';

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
