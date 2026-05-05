import { describe, test, expect } from 'vitest';
import { Command } from 'commander';

function createProgram(): Command {
  const program = new Command();
  program
    .name('ghidra-ai')
    .description('AI-oriented CLI for Ghidra reverse engineering')
    .version('1.0.0')
    .requiredOption('--project <name>', 'Ghidra project name')
    .option('--program <name>', 'Program name within project')
    .option('--ghidra-dir <path>', 'Ghidra install dir', '')
    .option('--format <fmt>', 'Output format: json | pretty | compact', 'json');

  program.command('summary').description('Program summary');
  program.command('functions').description('List functions');
  program.command('decompile <target>').description('Decompile function');
  program.command('disasm <target>').description('Disassemble at address');
  program.command('strings').description('List defined strings');
  program.command('symbols').description('List symbols');
  program.command('xref-to <address>').description('Cross-references to address');
  program.command('xref-from <address>').description('Cross-references from address');
  program.command('mem-map').description('Memory block layout');
  program.command('imports').description('List imports');
  program.command('exports').description('List exports');
  program.command('types').description('List data types');
  program.command('callers <function>').description('Who calls this function');
  program.command('callees <function>').description('What this function calls');

  return program;
}

describe('CLI Commands', () => {
  test('program name is ghidra-ai', () => {
    const program = createProgram();
    expect(program.name()).toBe('ghidra-ai');
  });

  test('--project is required', () => {
    const program = createProgram();
    program.exitOverride();
    expect(() => program.parse(['node', 'ghidra-ai', 'summary'])).toThrow();
  });

  test('valid command with --project parses', () => {
    const program = createProgram();
    program.exitOverride();
    program.parse(['node', 'ghidra-ai', '--project', 'test', 'summary']);
    const opts = program.opts();
    expect(opts.project).toBe('test');
  });

  test('default format is json', () => {
    const program = createProgram();
    program.exitOverride();
    program.parse(['node', 'ghidra-ai', '--project', 'test', 'summary']);
    const opts = program.opts();
    expect(opts.format).toBe('json');
  });

  test('format option accepts pretty', () => {
    const program = createProgram();
    program.exitOverride();
    program.parse(['node', 'ghidra-ai', '--project', 'test', '--format', 'pretty', 'summary']);
    const opts = program.opts();
    expect(opts.format).toBe('pretty');
  });
});
