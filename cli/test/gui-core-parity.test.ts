import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { execSync } from 'node:child_process';

const root = resolve(__dirname, '..', '..');
const headlessCore = resolve(root, 'cli', 'bridge', 'CliCommandCore.java');
const guiCore = resolve(
  root,
  'plugin',
  'src',
  'main',
  'java',
  'com',
  'androidsecurityengineer',
  'ghidraai',
  'CliCommandCore.java',
);

const PACKAGE_LINE = 'package com.androidsecurityengineer.ghidraai;';

describe('GUI Core Parity', () => {
  beforeAll(() => {
    // Run the sync script to ensure the twin is up-to-date
    execSync('node cli/bridge/sync-gui-core.mjs', { cwd: root, stdio: 'pipe' });
  });

  it('gui twin exists', () => {
    const content = readFileSync(guiCore, 'utf8');
    expect(content.length).toBeGreaterThan(0);
  });

  it('gui twin has the package declaration', () => {
    const content = readFileSync(guiCore, 'utf8');
    expect(content).toContain(PACKAGE_LINE);
  });

  it('gui twin matches headless original except for the package line', () => {
    const headless = readFileSync(headlessCore, 'utf8');
    const gui = readFileSync(guiCore, 'utf8');

    // Remove package line and surrounding blank lines from gui version
    // so we can compare against headless directly
    const guiWithoutPackage = gui
      .split('\n')
      .filter((line) => line.trim() !== PACKAGE_LINE)
      // Also remove the blank lines the sync script adds around the package line
      .join('\n')
      // Normalize consecutive blank lines that may result from removal
      .replace(/\n{3,}/g, '\n\n');

    // headless original should not have any package line
    expect(headless).not.toContain('package ');

    // After removing the package line, content should be identical
    // (allowing for the blank-line normalization from removal)
    const headlessLines = headless.trimEnd().split('\n');
    const guiLines = guiWithoutPackage.trimEnd().split('\n');

    // Filter out empty-only lines for comparison (the sync script may add/remove
    // blank lines around the package declaration)
    const normalize = (lines: string[]) => lines.filter((l) => l.trim() !== '');
    expect(normalize(guiLines)).toEqual(normalize(headlessLines));
  });

  it('gui core has no GUI imports (keeps headless-compile-safe)', () => {
    const gui = readFileSync(guiCore, 'utf8');
    // These are GUI-only packages that would fail in a headless compile.
    // Note: ghidra.app.plugin.assembler / .core.analysis are headless APIs, NOT GUI.
    const guiOnlyImports = [
      'import docking.',
      'import javax.swing.',
      'import java.awt.',
    ];
    for (const bad of guiOnlyImports) {
      expect(gui, `should NOT contain ${bad}`).not.toContain(bad);
    }
    // ProgramPlugin itself is a GUI class — make sure core doesn't reference it
    expect(gui).not.toContain('extends ProgramPlugin');
    expect(gui).not.toContain('import ghidra.app.plugin.ProgramPlugin');
  });

  it('sync script is idempotent', () => {
    // Run twice and compare output
    execSync('node cli/bridge/sync-gui-core.mjs', { cwd: root, stdio: 'pipe' });
    const first = readFileSync(guiCore, 'utf8');
    execSync('node cli/bridge/sync-gui-core.mjs', { cwd: root, stdio: 'pipe' });
    const second = readFileSync(guiCore, 'utf8');
    expect(second).toEqual(first);
  });
});
