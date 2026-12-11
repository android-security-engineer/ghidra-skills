#!/usr/bin/env node
// sync-gui-core.mjs — Generate the named-package twin of CliCommandCore.java
//
// Reads the headless original (cli/bridge/CliCommandCore.java, default package)
// and writes a copy with a `package com.androidsecurityengineer.ghidraai;` line
// inserted after the header comment block, to:
//   plugin/src/main/java/com/androidsecurityengineer/ghidraai/CliCommandCore.java
//
// The twin is identical to the original except for that one package line.
// Do NOT edit the twin by hand — always re-run this script after changing the
// headless original, and the parity test (gui-core-parity.test.ts) will catch
// any drift.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..', '..');

const srcPath = resolve(root, 'cli', 'bridge', 'CliCommandCore.java');
const dstDir = resolve(root, 'plugin', 'src', 'main', 'java', 'com', 'androidsecurityengineer', 'ghidraai');
const dstPath = resolve(dstDir, 'CliCommandCore.java');

const PACKAGE_LINE = 'package com.androidsecurityengineer.ghidraai;\n';

const original = readFileSync(srcPath, 'utf8');

// Find where the header comment block ends (first non-comment, non-blank line
// that is NOT a package/import statement). We insert the package line right
// after the header comment, before the imports.
const lines = original.split('\n');
let insertIdx = 0;
let inBlockComment = false;

for (let i = 0; i < lines.length; i++) {
  const line = lines[i];
  if (inBlockComment) {
    if (line.includes('*/')) {
      inBlockComment = false;
      insertIdx = i + 1;
    }
    continue;
  }
  if (line.startsWith('/*')) {
    inBlockComment = true;
    if (line.includes('*/')) {
      inBlockComment = false;
      insertIdx = i + 1;
    }
    continue;
  }
  if (line.startsWith('//') || line.trim() === '') {
    insertIdx = i + 1;
    continue;
  }
  // First real code line — stop
  break;
}

// Skip any blank lines between header and imports to keep tidy
while (insertIdx < lines.length && lines[insertIdx].trim() === '') {
  insertIdx++;
}

const twin = [
  ...lines.slice(0, insertIdx),
  '',  // blank line before package
  PACKAGE_LINE.trimEnd(),
  '',  // blank line after package
  ...lines.slice(insertIdx),
].join('\n');

mkdirSync(dstDir, { recursive: true });
writeFileSync(dstPath, twin, 'utf8');

console.log(`Generated: ${dstPath}`);
console.log(`Original:  ${srcPath}`);
console.log(`Lines:     original=${lines.length} twin=${twin.split('\n').length} (delta=+3: blank+package+blank)`);
