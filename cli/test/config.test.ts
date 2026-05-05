import { describe, test, expect } from 'vitest';
import { DEFAULT_HOST, DEFAULT_PORT, CONNECTION_TIMEOUT, REQUEST_TIMEOUT, BRIDGE_SCRIPT, getGhidraInstallDir } from '../src/config';

describe('CLI Config', () => {
  test('DEFAULT_HOST is localhost', () => {
    expect(DEFAULT_HOST).toBe('127.0.0.1');
  });

  test('DEFAULT_PORT is 18473', () => {
    expect(DEFAULT_PORT).toBe(18473);
  });

  test('CONNECTION_TIMEOUT is 30 seconds', () => {
    expect(CONNECTION_TIMEOUT).toBe(30000);
  });

  test('REQUEST_TIMEOUT is 120 seconds', () => {
    expect(REQUEST_TIMEOUT).toBe(120000);
  });

  test('BRIDGE_SCRIPT points to Java file', () => {
    expect(BRIDGE_SCRIPT).toBe('GhidraCliBridge.java');
  });

  test('getGhidraInstallDir throws when env not set', () => {
    const original = process.env.GHIDRA_INSTALL_DIR;
    delete process.env.GHIDRA_INSTALL_DIR;
    expect(() => getGhidraInstallDir()).toThrow('GHIDRA_INSTALL_DIR');
    process.env.GHIDRA_INSTALL_DIR = original;
  });

  test('getGhidraInstallDir returns env value when set', () => {
    const original = process.env.GHIDRA_INSTALL_DIR;
    process.env.GHIDRA_INSTALL_DIR = '/opt/ghidra';
    expect(getGhidraInstallDir()).toBe('/opt/ghidra');
    process.env.GHIDRA_INSTALL_DIR = original;
  });
});
