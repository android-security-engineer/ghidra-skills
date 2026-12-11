import { describe, test, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  resolveGhidraDir,
  findAnalyzeHeadless,
  waitForPortFile,
} from '../src/launch.js';

describe('resolveGhidraDir', () => {
  const ENV_KEY = 'GHIDRA_INSTALL_DIR';
  let savedEnv: string | undefined;

  beforeEach(() => {
    savedEnv = process.env[ENV_KEY];
    delete process.env[ENV_KEY];
  });
  afterEach(() => {
    if (savedEnv === undefined) delete process.env[ENV_KEY];
    else process.env[ENV_KEY] = savedEnv;
  });

  test('prefers explicit flag (ghidraPath) over config and env', () => {
    process.env[ENV_KEY] = '/env/ghidra';
    expect(
      resolveGhidraDir({ ghidraPath: '/flag/ghidra', ghidraInstallDir: '/cfg/ghidra' })
    ).toBe('/flag/ghidra');
  });

  test('falls back to config (ghidraInstallDir) when no flag', () => {
    process.env[ENV_KEY] = '/env/ghidra';
    expect(resolveGhidraDir({ ghidraInstallDir: '/cfg/ghidra' })).toBe('/cfg/ghidra');
  });

  test('falls back to GHIDRA_INSTALL_DIR env when no flag/config', () => {
    process.env[ENV_KEY] = '/env/ghidra';
    expect(resolveGhidraDir({})).toBe('/env/ghidra');
    expect(resolveGhidraDir()).toBe('/env/ghidra');
  });

  test('treats empty strings as absent (does not pick empty flag/config)', () => {
    process.env[ENV_KEY] = '/env/ghidra';
    expect(resolveGhidraDir({ ghidraPath: '', ghidraInstallDir: '' })).toBe('/env/ghidra');
  });

  test('throws a single shared error when nothing is set', () => {
    expect(() => resolveGhidraDir({})).toThrow(/GHIDRA_INSTALL_DIR not set/);
  });
});

describe('findAnalyzeHeadless', () => {
  let tmp: string;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'launch-test-'));
  });
  afterEach(() => {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  });

  test('finds support/analyzeHeadless first', () => {
    const dir = path.join(tmp, 'support');
    fs.mkdirSync(dir, { recursive: true });
    const exe = path.join(dir, 'analyzeHeadless');
    fs.writeFileSync(exe, '#!/bin/sh\n');
    expect(findAnalyzeHeadless(tmp)).toBe(exe);
  });

  test('falls back to RuntimeScripts/Linux/support when support/ is absent', () => {
    const dir = path.join(tmp, 'Ghidra', 'RuntimeScripts', 'Linux', 'support');
    fs.mkdirSync(dir, { recursive: true });
    const exe = path.join(dir, 'analyzeHeadless');
    fs.writeFileSync(exe, '#!/bin/sh\n');
    expect(findAnalyzeHeadless(tmp)).toBe(exe);
  });

  test('prefers support/ over the RuntimeScripts fallback when both exist', () => {
    const primaryDir = path.join(tmp, 'support');
    const fallbackDir = path.join(tmp, 'Ghidra', 'RuntimeScripts', 'Linux', 'support');
    fs.mkdirSync(primaryDir, { recursive: true });
    fs.mkdirSync(fallbackDir, { recursive: true });
    const primary = path.join(primaryDir, 'analyzeHeadless');
    fs.writeFileSync(primary, '#!/bin/sh\n');
    fs.writeFileSync(path.join(fallbackDir, 'analyzeHeadless'), '#!/bin/sh\n');
    expect(findAnalyzeHeadless(tmp)).toBe(primary);
  });

  test('throws when no launcher exists anywhere', () => {
    expect(() => findAnalyzeHeadless(tmp)).toThrow(/analyzeHeadless not found/);
  });
});

describe('waitForPortFile', () => {
  let tmp: string;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'portfile-test-'));
  });
  afterEach(() => {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  });

  test('resolves with the port once the file holds a positive value', async () => {
    const pf = path.join(tmp, 'bridge.port');
    fs.writeFileSync(pf, '5000\n');
    await expect(waitForPortFile(pf, { timeoutMs: 1000, pollMs: 10 })).resolves.toBe(5000);
  });

  test('rejects on timeout when the file never appears', async () => {
    const pf = path.join(tmp, 'never.port');
    await expect(
      waitForPortFile(pf, { timeoutMs: 80, pollMs: 10 })
    ).rejects.toThrow(/failed to start/);
  });

  test('rejects on timeout when the port stays non-positive (0)', async () => {
    const pf = path.join(tmp, 'zero.port');
    fs.writeFileSync(pf, '0\n');
    await expect(
      waitForPortFile(pf, { timeoutMs: 80, pollMs: 10 })
    ).rejects.toThrow(/failed to start/);
  });

  test('only accepts the port when verify() resolves true', async () => {
    const pf = path.join(tmp, 'verify.port');
    fs.writeFileSync(pf, '6000\n');
    const seen: number[] = [];
    let calls = 0;
    const verify = async (port: number) => {
      seen.push(port);
      return ++calls >= 2;
    };
    await expect(
      waitForPortFile(pf, { timeoutMs: 1000, pollMs: 10, verify })
    ).resolves.toBe(6000);
    expect(seen).toEqual([6000, 6000]);
  });
});
