#!/usr/bin/env node
import { Command } from "commander";
import { BridgeClient, BridgeConfig } from "./bridge.js";
import * as cmds from "./commands.js";

const program = new Command();
program
  .name("ghidra-ai-cli")
  .description("AI-oriented CLI for Ghidra reverse engineering")
  .version("0.1.0")
  .requiredOption("--project <name>", "Ghidra project name")
  .option("--program <name>", "Program name within project")
  .option("--ghidra-dir <path>", "Ghidra install dir", process.env.GHIDRA_INSTALL_DIR || "")
  .option("--project-dir <path>", "Project directory", process.cwd())
  .option("--format <fmt>", "Output format: json | pretty | compact", "json");

async function getBridge(opts: any): Promise<BridgeClient> {
  const config: BridgeConfig = {
    ghidraInstallDir: opts.ghidraDir,
    projectDir: opts.projectDir,
    projectName: opts.project,
    programName: opts.program,
  };
  const bridge = new BridgeClient(config);
  await bridge.start();
  return bridge;
}

program
  .command("summary")
  .description("Program summary")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSummary(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("functions")
  .description("List functions")
  .option("--limit <n>", "Max results", "100")
  .option("--offset <n>", "Skip first N", "0")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdFunctionList(bridge, {
        limit: parseInt(cmdOpts.limit, 10),
        offset: parseInt(cmdOpts.offset, 10),
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("decompile <target>")
  .description("Decompile function by name or address")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompile(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("disasm <target>")
  .description("Disassemble at address")
  .option("--count <n>", "Number of instructions", "20")
  .action(async (target, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdDisassemble(bridge, target, {
        count: parseInt(cmdOpts.count, 10),
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("strings")
  .description("List defined strings")
  .option("--limit <n>", "Max results", "100")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdStrings(bridge, {
        limit: parseInt(cmdOpts.limit, 10),
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("symbols")
  .description("List symbols")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSymbols(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("xref-to <address>")
  .description("Cross-references to address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdXrefTo(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("xref-from <address>")
  .description("Cross-references from address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdXrefFrom(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("mem-map")
  .description("Memory block layout")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdMemoryMap(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("mem-read <address>")
  .description("Read raw memory")
  .option("--size <n>", "Bytes to read", "256")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdMemoryRead(bridge, address, {
        size: parseInt(cmdOpts.size, 10),
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("imports")
  .description("List imports")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdImports(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("exports")
  .description("List exports")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdExports(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("types")
  .description("List data types")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypes(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("type <name>")
  .description("Get type details")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeGet(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("comments")
  .description("List comments")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdComments(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("callers <function>")
  .description("Who calls this function")
  .action(async (func) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGraphCallers(bridge, func, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("callees <function>")
  .description("What this function calls")
  .action(async (func) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGraphCallees(bridge, func, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program.parse();