#!/usr/bin/env node
import { Command } from "commander";
import { BridgeClient, BridgeConfig, OneshotClient } from "./bridge.js";
import * as cmds from "./commands.js";
import { startServer, stopServer, serverStatus, connectToServer } from "./server.js";
import { createSession, closeSession, listSessions, connectToSession, readSessionInfo } from "./session.js";
import { connectToGui } from "./gui.js";

const program = new Command();
program
  .name("ghidra-ai-cli")
  .description("AI-oriented CLI for Ghidra reverse engineering")
  .version("0.2.0")
  .requiredOption("--project <name>", "Ghidra project name")
  .option("--program <name>", "Program name within project")
  .option("--ghidra-dir <path>", "Ghidra install dir", process.env.GHIDRA_INSTALL_DIR || "")
  .option("--project-dir <path>", "Project directory", process.cwd())
  .option("--server <host:port>", "Connect to running bridge server (skip JVM startup)")
  .option("--session <id>", "Use a named session for multi-APK isolation")
  .option("--gui [host:port]", "Connect to GUI plugin running in Ghidra CodeBrowser (no JVM startup)")
  .option("--oneshot-script", "Run each command via a no-TCP one-shot GhidraAiCli.java host (managed mode only)")
  .option("--format <fmt>", "Output format: json | pretty | compact", "json");

// Subcommands register their own options (e.g. --host, --target-user) on the subcommand, not on
// `program`. Inside a subcommand .action(), `program.opts()` only returns the program-level
// options (--project, --format, --server, ...) and NOT the subcommand's own options. Commander
// passes the subcommand's parsed options as the LAST argument to the action callback. This helper
// merges the two so an action body reading opts.<subcmd-option> actually sees a value.
function mergeOpts(programOpts: any, subcmdOptions: any): any {
  return { ...programOpts, ...subcmdOptions };
}

async function getBridge(opts: any): Promise<BridgeClient> {
  // If --gui specified, connect to the GUI plugin (highest priority)
  if (opts.gui !== undefined) {
    // opts.gui is true (flag only) or a string "host:port"
    const hostPort = typeof opts.gui === "string" ? opts.gui : undefined;
    return connectToGui(hostPort);
  }
  // If --session specified, connect to session's bridge
  if (opts.session) {
    return connectToSession(opts.session);
  }
  // If --server specified, connect to existing bridge
  if (opts.server) {
    const [host, portStr] = opts.server.split(":");
    const port = parseInt(portStr, 10);
    const bridge = new BridgeClient();
    await bridge.connect(host, port);
    return bridge;
  }
  // Otherwise, auto-detect a persistent server already running for this project
  // (started via `server start`). Reusing it gives sub-second commands and avoids
  // booting a throwaway JVM. The returned client has no managed process, so the
  // per-command bridge.stop() in each action only disconnects — it won't kill the server.
  try {
    const bridge = await connectToServer(opts.project);
    console.error(`[ghidra-ai-cli] using running server for project "${opts.project}"`);
    return bridge;
  } catch {
    // No server running — fall through to a managed one-shot bridge.
  }
  // Otherwise, start managed bridge
  const config: BridgeConfig = {
    ghidraInstallDir: opts.ghidraDir,
    projectDir: opts.projectDir,
    projectName: opts.project,
    programName: opts.program,
  };
  // Optional no-TCP fast path: --oneshot-script (or GHIDRA_AI_ONESHOT_SCRIPT=1) runs each
  // command via a single `analyzeHeadless -postScript GhidraAiCli.java` instead of a managed
  // TCP bridge. Both hosts delegate to the same CliCommandCore, so behaviour and action
  // coverage match. start()/stop() on the returned client are no-ops.
  if (opts.oneshotScript || process.env.GHIDRA_AI_ONESHOT_SCRIPT === "1") {
    return new OneshotClient(config);
  }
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

// --- Write Operations ---

program
  .command("rename <target> <new_name>")
  .description("Rename a function")
  .action(async (target, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionRename(bridge, target, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-comment <address> <type> <text>")
  .description("Set a comment at address (type: plate|pre|eol|post)")
  .action(async (address, commentType, text) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCommentSet(bridge, address, commentType, text, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("remove-comment <address> <type>")
  .description("Remove a comment at address (type: plate|pre|eol|post)")
  .action(async (address, commentType) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCommentRemove(bridge, address, commentType, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("define-struct <name>")
  .description("Create a struct type")
  .option("--fields <json>", 'JSON array of fields, e.g. \'[{"name":"x","type":"int"},{"name":"y","type":"float"}]\'')
  .action(async (name, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      let fields: Array<{ name: string; type: string; offset?: number }> = [];
      if (cmdOpts.fields) {
        fields = JSON.parse(cmdOpts.fields);
      }
      await cmds.cmdTypeCreateStruct(bridge, name, fields, { format: opts.format });
    } finally { await bridge.stop(); }
  });

program
  .command("define-enum <name>")
  .description("Create an enum type")
  .option("--values <json>", 'JSON array of values, e.g. \'[{"name":"RED","value":0},{"name":"GREEN","value":1}]\'')
  .action(async (name, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      let values: Array<{ name: string; value: number }> = [];
      if (cmdOpts.values) {
        values = JSON.parse(cmdOpts.values);
      }
      await cmds.cmdTypeCreateEnum(bridge, name, values, { format: opts.format });
    } finally { await bridge.stop(); }
  });

program
  .command("define-typedef <name> <base_type>")
  .description("Create a typedef")
  .action(async (name, baseType) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeCreateTypedef(bridge, name, baseType, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("define-data <address> <data_type>")
  .description("Define data at address with given type")
  .action(async (address, dataType) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDataDefine(bridge, address, dataType, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("search-functions <query>")
  .description("Search functions by name substring")
  .option("--limit <n>", "Max results", "100")
  .option("--case-sensitive", "Case-sensitive match", false)
  .action(async (query, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdFunctionSearch(bridge, query, {
        limit: parseInt(cmdOpts.limit, 10),
        caseSensitive: !!cmdOpts.caseSensitive,
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("variables <function>")
  .description("List a function's parameters and local variables")
  .action(async (func) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionVariables(bridge, func, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-prototype <target> <prototype>")
  .description('Set a function signature, e.g. "int main(int argc, char **argv)"')
  .action(async (target, prototype) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionSetPrototype(bridge, target, prototype, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("rename-variable <function> <old_name> <new_name>")
  .description("Rename a local variable or parameter inside a function")
  .action(async (func, oldName, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdVariableRename(bridge, func, oldName, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("create-label <address> <name>")
  .description("Create a label at an address")
  .action(async (address, name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdLabelCreate(bridge, address, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("rename-label <address> <old_name> <new_name>")
  .description("Rename a label at an address")
  .action(async (address, oldName, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdLabelRename(bridge, address, oldName, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("delete-label <address> <name>")
  .description("Delete a label at an address")
  .action(async (address, name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdLabelDelete(bridge, address, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("rename-data <address> <new_name>")
  .description("Rename (or label) the data symbol at an address")
  .action(async (address, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDataRename(bridge, address, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("struct-add-field <name> <field_name> <field_type>")
  .description("Append (or insert at --offset) a field to an existing struct")
  .option("--offset <n>", "Byte offset to insert at (default: append)")
  .action(async (name, fieldName, fieldType, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdStructAddField(bridge, name, fieldName, fieldType, {
        offset: cmdOpts.offset !== undefined ? parseInt(cmdOpts.offset, 10) : undefined,
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("save")
  .description("Persist pending edits to the project file (write ops auto-save by default)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSave(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Enumeration / listing reads ---

program
  .command("pcode <function>")
  .description("Dump a function's decompiler P-code operations")
  .option("--limit <n>", "Max ops", "1000")
  .action(async (func, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionPcode(bridge, func, { limit: parseInt(cmdOpts.limit, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("namespaces")
  .description("List non-global namespaces")
  .option("--limit <n>", "Max results", "200")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListNamespaces(bridge, { limit: parseInt(cmdOpts.limit, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("classes")
  .description("List class namespaces")
  .option("--limit <n>", "Max results", "200")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListClasses(bridge, { limit: parseInt(cmdOpts.limit, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("globals")
  .description("List global data symbols")
  .option("--limit <n>", "Max results", "200")
  .option("--filter <substr>", "Filter by name substring")
  .option("--type-filter <f>", "Filter by type: all, defined, undefined", "all")
  .option("--min-xrefs <n>", "Minimum cross-reference count", "0")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListGlobals(bridge, { limit: parseInt(cmdOpts.limit, 10), filter: cmdOpts.filter, typeFilter: cmdOpts.typeFilter, minXrefs: parseInt(cmdOpts.minXrefs, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("data-items")
  .description("List defined data items")
  .option("--limit <n>", "Max results", "200")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListDataItems(bridge, { limit: parseInt(cmdOpts.limit, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("struct-layout <name>")
  .description("Show a struct's field layout")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStructLayout(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("type-size <name>")
  .description("Show a data type's size and alignment")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeSize(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("enum-values <name>")
  .description("List an enum's name/value pairs")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdEnumValues(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("metadata")
  .description("Program metadata (format, hashes, language, image base)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdMetadata(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("entry-points")
  .description("List external entry points")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdEntryPoints(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("function-count")
  .description("Number of defined functions")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionCount(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("bookmarks")
  .description("List bookmarks")
  .option("--limit <n>", "Max results", "200")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBookmarkList(bridge, { limit: parseInt(cmdOpts.limit, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Security analysis ---

program
  .command("detect-crypto")
  .description("Scan memory for well-known cryptographic constants")
  .option("--limit <n>", "Max hits", "500")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDetectCryptoConstants(bridge, { limit: parseInt(cmdOpts.limit, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("detect-malware")
  .description("Flag imported APIs that indicate malware behaviors, grouped by category")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDetectMalwareBehaviors(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("anti-analysis")
  .description("Find anti-debug / anti-VM / timing-based anti-analysis indicators")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindAntiAnalysis(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("extract-iocs")
  .description("Extract IOCs (URLs, IPs, emails, paths, registry keys) from strings with context")
  .option("--limit <n>", "Max IOCs", "1000")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdExtractIocs(bridge, { limit: parseInt(cmdOpts.limit, 10), format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Write: variable typing / function attrs / struct & type edits ---

program
  .command("set-variable-type <function> <variable> <type>")
  .description("Set a local/parameter variable's data type")
  .action(async (func, variable, type) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdVariableSetType(bridge, func, variable, type, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-no-return <target>")
  .description("Mark a function non-returning (use --returning to clear)")
  .option("--returning", "Clear the no-return flag instead", false)
  .action(async (target, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionSetNoReturn(bridge, target, { noReturn: !cmdOpts.returning, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("rename-or-label <address> <new_name>")
  .description("Rename the function at an address, or create a label if none")
  .action(async (address, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRenameOrLabel(bridge, address, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("struct-modify-field <name> <field_name>")
  .description("Change a struct field's type and/or name (field by name or 'offset:N')")
  .option("--new-type <type>", "New field type")
  .option("--new-name <name>", "New field name")
  .action(async (name, fieldName, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStructModifyField(bridge, name, fieldName, { newType: cmdOpts.newType, newName: cmdOpts.newName, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("struct-remove-field <name> <field_name>")
  .description("Remove a struct field (by name or 'offset:N')")
  .action(async (name, fieldName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStructRemoveField(bridge, name, fieldName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("struct-resize <name> <new_size>")
  .description("Set a struct's total length in bytes")
  .action(async (name, newSize) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStructResize(bridge, name, parseInt(newSize, 10), { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("define-union <name>")
  .description("Create a union type from a JSON fields array")
  .requiredOption("--fields <json>", 'JSON array, e.g. [{"name":"a","type":"int"}]')
  .action(async (name, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeCreateUnion(bridge, name, JSON.parse(cmdOpts.fields), { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("define-array <base_type> <length>")
  .description("Create an array data type")
  .action(async (baseType, length) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeCreateArray(bridge, baseType, parseInt(length, 10), { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("define-pointer <base_type>")
  .description("Create a pointer data type")
  .action(async (baseType) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeCreatePointer(bridge, baseType, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("delete-type <name>")
  .description("Delete a data type")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeDelete(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("apply-type <address> <type_name>")
  .description("Apply a data type at an address (clears existing by default)")
  .option("--no-clear", "Do not clear existing code/data first")
  .action(async (address, typeName, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeApply(bridge, address, typeName, { clearExisting: cmdOpts.clear, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-bookmark <address>")
  .description("Create or update a Note bookmark at an address")
  .option("--category <c>", "Bookmark category", "Note")
  .option("--comment <text>", "Bookmark comment", "")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBookmarkSet(bridge, address, { category: cmdOpts.category, comment: cmdOpts.comment, format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Analysis lifecycle ---

program
  .command("analyze")
  .description("Run Ghidra auto-analysis (use --force to re-analyze everything)")
  .option("--force", "Re-analyze the whole program", false)
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRunAnalysis(bridge, { force: !!cmdOpts.force, format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Batch operations ---

program
  .command("batch-decompile <targets...>")
  .description("Decompile multiple functions in one round-trip")
  .action(async (targets) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchDecompile(bridge, targets, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("batch-set-comments <items_json>")
  .description('Set many comments in one transaction: JSON [{"address","comment_type","text"}]')
  .action(async (itemsJson) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchSetComments(bridge, JSON.parse(itemsJson), { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("batch-rename-variables <function> <renames_json>")
  .description('Rename many variables in one transaction: JSON [{"old_name","new_name"}]')
  .action(async (func, renamesJson) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchRenameVariables(bridge, func, JSON.parse(renamesJson), { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("batch-create-labels <labels_json>")
  .description('Create many labels in one transaction: JSON [{"address","name"}]')
  .action(async (labelsJson) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchCreateLabels(bridge, JSON.parse(labelsJson), { format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Structural / similarity / emulation / utility ---

program
  .command("call-graph")
  .description("Whole-program call graph as a function→callees adjacency list")
  .option("--limit <n>", "max functions", (v) => parseInt(v, 10))
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeCallGraph(bridge, { limit: cmdOpts.limit, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("dead-code")
  .description("Functions with no callers and no references (candidate dead code)")
  .option("--limit <n>", "max results", (v) => parseInt(v, 10))
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindDeadCode(bridge, { limit: cmdOpts.limit, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("code-gaps")
  .description("Gaps between functions in executable memory (uncovered regions)")
  .option("--limit <n>", "max results", (v) => parseInt(v, 10))
  .option("--min-gap <n>", "minimum gap size in bytes", (v) => parseInt(v, 10))
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindCodeGaps(bridge, { limit: cmdOpts.limit, minGap: cmdOpts.minGap, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("next-undefined")
  .description("First instruction not contained in any function (optionally after --start)")
  .option("--start <addr>", "address to scan from")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindNextUndefinedFunction(bridge, { start: cmdOpts.start, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("diff-functions <a> <b>")
  .description("Diff two functions' decompiled C (Jaccard similarity + unique lines)")
  .action(async (a, b) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDiffFunctions(bridge, a, b, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("similar-functions <target>")
  .description("Find functions structurally similar to target (mnemonic-histogram cosine)")
  .option("--threshold <n>", "min similarity 0..1", (v) => parseFloat(v))
  .option("--limit <n>", "max matches", (v) => parseInt(v, 10))
  .action(async (target, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindSimilarFunctions(bridge, target, { threshold: cmdOpts.threshold, limit: cmdOpts.limit, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("emulate <start>")
  .description("Emulate from an address/function with caller-supplied registers (p-code emulator)")
  .option("--stop <addr>", "stop address (breakpoint)")
  .option("--max-steps <n>", "step budget", (v) => parseInt(v, 10))
  .option("--registers <json>", 'preset registers JSON {"RDI":"0x10","RSP":"0x7fff0000"}')
  .option("--read <regs>", "comma-separated registers to read at stop", (v) => v.split(","))
  .action(async (start, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdEmulateFunction(bridge, start, {
        stop: cmdOpts.stop,
        maxSteps: cmdOpts.maxSteps,
        registers: cmdOpts.registers ? JSON.parse(cmdOpts.registers) : undefined,
        readRegisters: cmdOpts.read,
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("convert-number <value>")
  .description("Convert an integer between bases and signed/unsigned (no program needed)")
  .option("--bits <n>", "bit width (8/16/32/64)", (v) => parseInt(v, 10))
  .action(async (value, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdConvertNumber(bridge, value, { bits: cmdOpts.bits, format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Function tags / bookmarks ---

program
  .command("function-tags <function>")
  .description("List a function's tags")
  .action(async (func) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListFunctionTags(bridge, func, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("add-function-tag <function> <tag>")
  .description("Add a tag to a function")
  .action(async (func, tag) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAddFunctionTag(bridge, func, tag, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("remove-function-tag <function> <tag>")
  .description("Remove a tag from a function")
  .action(async (func, tag) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRemoveFunctionTag(bridge, func, tag, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("delete-bookmark <address>")
  .description("Delete bookmark(s) at an address (optionally one --category)")
  .option("--category <name>", "only delete this NOTE category")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDeleteBookmark(bridge, address, { category: cmdOpts.category, format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Patching / code manipulation ---

program
  .command("patch-bytes <address> <bytes>")
  .description('Overwrite raw bytes at an address (hex, e.g. "90 90" or 9090)')
  .action(async (address, bytes) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdPatchBytes(bridge, address, bytes, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("assemble <address> <instruction>")
  .description('Assemble an instruction at an address (e.g. "MOV EAX,0x1")')
  .action(async (address, instruction) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAssemble(bridge, address, instruction, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("disassemble-at <address>")
  .description("Force disassembly at an address (follows flow)")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDisassembleAt(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("clear-code <address>")
  .description("Clear code/data units over a range so the address can be redefined")
  .option("--length <n>", "number of bytes to clear", (v) => parseInt(v, 10))
  .option("--end <addr>", "clear through this end address")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdClearCode(bridge, address, { length: cmdOpts.length, end: cmdOpts.end, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-equate <address> <name> <value>")
  .description("Attach a named constant (equate) to a scalar operand")
  .option("--op-index <n>", "operand index", (v) => parseInt(v, 10))
  .action(async (address, name, value, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetEquate(bridge, address, name, parseInt(value, 10), { opIndex: cmdOpts.opIndex, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("get-data <address>")
  .description("Read the defined data item at an address (type, length, value)")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetData(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Android / JNI analysis + stack strings ---

program
  .command("jni-functions")
  .description("Enumerate Android JNI exports (Java_* demangled to class/method) + JNI_OnLoad/OnUnload")
  .option("--limit <n>", "max results", (v) => parseInt(v, 10))
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindJniFunctions(bridge, { limit: cmdOpts.limit, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("register-natives")
  .description("Locate RegisterNatives call sites (dynamically-registered native methods)")
  .option("--limit <n>", "max results", (v) => parseInt(v, 10))
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindRegisterNatives(bridge, { limit: cmdOpts.limit, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("stack-strings")
  .description("Recover inline/stack strings built from scalar immediates across instructions")
  .option("--limit <n>", "max results", (v) => parseInt(v, 10))
  .option("--min-length <n>", "minimum string length", (v) => parseInt(v, 10))
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindStackStrings(bridge, { limit: cmdOpts.limit, minLength: cmdOpts.minLength, format: opts.format }); }
    finally { await bridge.stop(); }
  });

// --- Search Operations ---

program
  .command("search-bytes <pattern>")
  .description("Search for byte pattern (hex, e.g. '48 8b 05' or '48 ?? 05')")
  .option("--limit <n>", "Max results", "100")
  .action(async (pattern, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdSearchBytes(bridge, pattern, {
        limit: parseInt(cmdOpts.limit, 10),
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("search-strings <regex>")
  .description("Search defined strings by regex")
  .option("--limit <n>", "Max results", "100")
  .action(async (regex, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdSearchStrings(bridge, regex, {
        limit: parseInt(cmdOpts.limit, 10),
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("search-instructions <regex>")
  .description("Search instructions by regex")
  .option("--limit <n>", "Max results", "100")
  .action(async (regex, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdSearchInstructions(bridge, regex, {
        limit: parseInt(cmdOpts.limit, 10),
        format: opts.format,
      });
    } finally { await bridge.stop(); }
  });

// --- Server Management ---
// These commands don't use getBridge() — they manage the bridge lifecycle directly.

const serverCmd = program
  .command("server")
  .description("Manage persistent bridge server");

serverCmd
  .command("start")
  .description("Start a persistent bridge server (keeps JVM running)")
  .option("--port <n>", "Port to bind (0 = auto)", "0")
  .option("--binary <path>", "Import binary into project on start")
  .option("--program <name>", "Program within project to bind (default: project name)")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    try {
      const info = await startServer({
        project: opts.project,
        port: parseInt(cmdOpts.port, 10),
        binary: cmdOpts.binary,
        // For an existing project (no --binary), pass an explicit program name to
        // bind via -process; if omitted, server.ts falls back to "*" (process every
        // program — single-program projects bind to that one program). The program
        // name is NOT the project name, so don't fall back to opts.project here.
        program: cmdOpts.program || opts.program,
        ghidraPath: opts.ghidraDir,
        projectDir: opts.projectDir,
      });
      console.log(JSON.stringify(info, null, 2));
    } catch (e: any) {
      console.error(`Error: ${e.message}`);
      process.exit(1);
    }
  });

serverCmd
  .command("stop")
  .description("Stop the running bridge server")
  .action(async () => {
    const opts = program.opts();
    try {
      await stopServer(opts.project);
      console.log(JSON.stringify({ status: "ok", message: "Server stopped" }));
    } catch (e: any) {
      console.error(`Error: ${e.message}`);
      process.exit(1);
    }
  });

serverCmd
  .command("status")
  .description("Check if a bridge server is running")
  .action(() => {
    const opts = program.opts();
    const info = serverStatus(opts.project);
    if (info) {
      console.log(JSON.stringify(info, null, 2));
    } else {
      console.log(JSON.stringify({ status: "not_running" }));
    }
  });

// --- Session Management (Multi-APK Isolation) ---

const sessionCmd = program
  .command("session")
  .description("Manage isolated analysis sessions (one APK per session)");

sessionCmd
  .command("create")
  .description("Create a new session by importing a binary")
  .requiredOption("--name <id>", "Session identifier")
  .requiredOption("--binary <path>", "Path to binary (APK, ELF, etc.)")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    try {
      const info = await createSession({
        sessionId: cmdOpts.name,
        binary: cmdOpts.binary,
        ghidraPath: opts.ghidraDir,
        projectDir: opts.projectDir,
      });
      console.log(JSON.stringify(info, null, 2));
    } catch (e: any) {
      console.error(`Error: ${e.message}`);
      process.exit(1);
    }
  });

sessionCmd
  .command("close")
  .description("Close a session and free its resources")
  .requiredOption("--name <id>", "Session identifier")
  .action(async (cmdOpts) => {
    try {
      await closeSession(cmdOpts.name);
      console.log(JSON.stringify({ status: "ok", message: `Session "${cmdOpts.name}" closed` }));
    } catch (e: any) {
      console.error(`Error: ${e.message}`);
      process.exit(1);
    }
  });

sessionCmd
  .command("list")
  .description("List all active sessions")
  .action(() => {
    const sessions = listSessions();
    console.log(JSON.stringify(sessions, null, 2));
  });

sessionCmd
  .command("info")
  .description("Show details of a specific session")
  .requiredOption("--name <id>", "Session identifier")
  .action((cmdOpts) => {
    const info = readSessionInfo(cmdOpts.name);
    if (info) {
      console.log(JSON.stringify(info, null, 2));
    } else {
      console.log(JSON.stringify({ status: "not_found" }));
    }
  });

// --- GUI-only Operations (require --gui and GhidraAiGuiPlugin) ---

program
  .command("current-address")
  .description("Get the current cursor address in the GUI (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCurrentAddress(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("current-function")
  .description("Get the function containing the cursor in the GUI (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCurrentFunction(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("current-selection")
  .description("Get the current address selection in the GUI (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCurrentSelection(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("current-highlight")
  .description("Get the current highlight in the GUI (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCurrentHighlight(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("goto <address>")
  .description("Navigate the GUI cursor to an address (GUI-only)")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGotoAddress(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("select <start> <end>")
  .description("Set the address selection range in the GUI (GUI-only)")
  .action(async (start, end) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetSelection(bridge, start, end, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("open-programs")
  .description("List all programs open in the GUI tool (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListOpenPrograms(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("running-tools")
  .description("List all running tools in the GUI project (GUI-only; bethington /tool/running_tools)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRunningTools(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("launch-codebrowser [path]")
  .description(
    "Launch or reuse a CodeBrowser tool in the GUI, optionally opening a program at <path> " +
    "(a project-relative DomainFile path, e.g. /prog). GUI-only; bethington /tool/launch_codebrowser."
  )
  .action(async (path?: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdLaunchCodeBrowser(bridge, { format: opts.format, path }); }
    finally { await bridge.stop(); }
  });

// ------------------------------------------------------------------
// Phase 8: incremental capability expansion
// ------------------------------------------------------------------

program
  .command("create-function <address>")
  .description("Create a function at the given address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateFunction(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("delete-function <target>")
  .description("Delete a function (by name or address)")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDeleteFunction(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-image-base <address>")
  .description("Set the program image base address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetImageBase(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("add-ref <from> <to>")
  .description("Add a memory reference from one address to another")
  .option("--type <type>", "Reference type (DATA, CALL, JUMP, READ, WRITE)", "DATA")
  .action(async (from, to, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAddMemoryReference(bridge, from, to, { format: opts.format, type: cmdOpts.type }); }
    finally { await bridge.stop(); }
  });

program
  .command("remove-ref <from> <to>")
  .description("Remove memory references from one address to another")
  .action(async (from, to) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRemoveMemoryReference(bridge, from, to, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

// Phase 14h — unified reference creation (memory/stack/register/external)
program
  .command("reference-create [operation] <from>")
  .description(
    "Create a reference from an address. Operations: memory | stack | register | external. " +
    "Default: memory. memory: --to. stack: --stack-offset. register: --register. " +
    "external: --library + (--label | --external-address). All take --type (CALL/JUMP/READ/" +
    "WRITE/DATA, default DATA), --operand-index (default 0), --source-type (default " +
    "USER_DEFINED). Absorbs mrphrazer reference_create_external/register/stack."
  )
  .option("--to <addr>", "To address (memory)")
  .option("--stack-offset <n>", "Stack offset (stack)", (v: string) => parseInt(v, 10))
  .option("--register <name>", "Register name (register)")
  .option("--library <name>", "External library name (external)")
  .option("--label <name>", "External label (external)")
  .option("--external-address <addr>", "External address (external)")
  .option("--type <t>", "Reference type: CALL|JUMP|READ|WRITE|DATA (default DATA)")
  .option("--operand-index <n>", "Operand index (default 0)", (v: string) => parseInt(v, 10))
  .option("--source-type <s>", "Source type (default USER_DEFINED)")
  .action(async (operation: string = "memory", from: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdReferenceCreate(bridge, operation, {
        format: opts.format,
        from,
        to: opts.to,
        stackOffset: opts.stackOffset,
        register: opts.register,
        library: opts.library,
        label: opts.label,
        externalAddress: opts.externalAddress,
        type: opts.type,
        operandIndex: opts.operandIndex,
        sourceType: opts.sourceType,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("function-signature <target>")
  .description("Get a function's signature details")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionSignature(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("function-at <address>")
  .description("Get the function at or containing an address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionByAddress(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("plate-comment <address>")
  .description("Get the plate comment at an address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetPlateComment(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("analysis-status")
  .description("Check if auto-analysis is running")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalysisStatus(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-analyzers")
  .description("List all registered analyzers and their status")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListAnalyzers(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-calling-conventions")
  .description("List available calling conventions")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListCallingConventions(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-class-members <class>")
  .description("List members of a class/namespace")
  .action(async (className) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListClassMembers(bridge, className, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-external-locations")
  .description("List external locations (imports by library)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListExternalLocations(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-scripts")
  .description("List Ghidra script source directories")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListScripts(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("address-spaces")
  .description("List the program's address spaces")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetAddressSpaces(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("asm-context <address>")
  .description("Get assembly context (instruction/data) at an address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetAssemblyContext(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("function-hash <target>")
  .description("Get a function's body hash and size")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionHash(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("function-labels <target>")
  .description("List labels/symbols within a function's body")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionLabels(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("valid-data-types <address>")
  .description("List built-in data types applicable at an address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetValidDataTypes(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("validate-type <name>")
  .description("Check if a data type name exists in the program")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdValidateDataType(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("validate-prototype <prototype>")
  .description("Validate a C function prototype string")
  .action(async (prototype) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdValidateFunctionPrototype(bridge, prototype, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("clear-flow-override <address>")
  .description("Clear the flow override on an instruction")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdClearInstructionFlowOverride(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("batch-add-tags <tag>")
  .description("Add a tag to multiple functions")
  .option("--targets <targets...>", "Function names or addresses")
  .action(async (tag, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchAddFunctionTags(bridge, tag, cmdOpts.targets || [], { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("batch-delete-labels")
  .description("Delete labels at multiple addresses")
  .option("--items <items...>", "Items in address or address:name format")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchDeleteLabels(bridge, cmdOpts.items || [], { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("batch-remove-tags <tag>")
  .description("Remove a tag from multiple functions")
  .option("--targets <targets...>", "Function names or addresses")
  .action(async (tag, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchRemoveFunctionTags(bridge, tag, cmdOpts.targets || [], { format: opts.format }); }
    finally { await bridge.stop(); }
  });

// Phase 8 remainder: additional high-value actions

program
  .command("can-rename <address>")
  .description("Check if the symbol at an address can be renamed")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCanRenameAt(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("create-category <path>")
  .description("Create a data type category path")
  .action(async (path) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateDataTypeCategory(bridge, path, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-categories")
  .description("List data type category paths")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListDataTypeCategories(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("move-to-category <name> <category>")
  .description("Move a data type to a different category")
  .action(async (name, category) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdMoveDataTypeToCategory(bridge, name, category, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("clone-type <name> <new_name>")
  .description("Clone a data type with a new name")
  .action(async (name, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCloneDataType(bridge, name, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("import-types <path>")
  .description("Import data types from a GDT archive file")
  .action(async (path) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdImportDataTypes(bridge, path, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("external-location")
  .description("Search external locations by library and/or label")
  .option("--library <library>", "Filter by library name substring")
  .option("--label <label>", "Filter by label substring")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetExternalLocation(bridge, { format: opts.format, library: cmdOpts.library, label: cmdOpts.label }); }
    finally { await bridge.stop(); }
  });

program
  .command("create-block <name> <address> <length>")
  .description("Create a new memory block")
  .option("--type <type>", "Block type (initialized or uninitialized)", "initialized")
  .option("--fill <hex>", "Fill bytes (hex string)")
  .action(async (name, address, length, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateMemoryBlock(bridge, name, address, parseInt(length, 10), { format: opts.format, type: cmdOpts.type, fill: cmdOpts.fill }); }
    finally { await bridge.stop(); }
  });

program
  .command("force-decompile <target>")
  .description("Force a fresh decompilation (bypass cache)")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdForceDecompile(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

// Phase 8: additional GUI-only subcommands (require --gui mode)

program
  .command("open-program <path>")
  .description("Open a program from the Ghidra project (GUI-only)")
  .action(async (path) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdOpenProgram(bridge, path, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("close-program")
  .description("Close the current or named program (GUI-only)")
  .option("--name <name>", "Program name to close (defaults to current)")
  .option("--save", "Save before closing", false)
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCloseProgram(bridge, { format: opts.format, name: cmdOpts.name, save: cmdOpts.save }); }
    finally { await bridge.stop(); }
  });

program
  .command("switch-program <name>")
  .description("Switch the active program (GUI-only)")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSwitchProgram(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("save-all")
  .description("Save all open programs (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSaveAllPrograms(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("program-info")
  .description("Get detailed info about the current program (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetCurrentProgramInfo(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("import-file <file_path>")
  .description("Import a binary file into the project (GUI-only, limited)")
  .action(async (filePath) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdImportFile(bridge, filePath, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("project-files")
  .description("List files in the Ghidra project (GUI-only)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListProjectFiles(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("create-folder <path>")
  .description("Create a folder in the Ghidra project (GUI-only)")
  .action(async (path) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateProjectFolder(bridge, path, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("delete-project-file <path>")
  .description("Delete a file from the Ghidra project (GUI-only)")
  .action(async (path) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDeleteProjectFile(bridge, path, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("run-script <script_name>")
  .description("Run a Ghidra script (GUI-only, requires GHIDRA_AI_ALLOW_SCRIPTS=1)")
  .action(async (scriptName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRunGhidraScript(bridge, scriptName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-tag-comment <function> <tag> <comment>")
  .description("Set a comment on a function tag (GUI-only)")
  .action(async (func, tag, comment) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetFunctionTagComment(bridge, func, tag, comment, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-this-type <function> <this_type>")
  .description("Set the 'this' parameter type on a member function (GUI-only)")
  .action(async (func, thisType) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetFunctionThisType(bridge, func, thisType, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("function-docs <function>")
  .description("Get function documentation (comments, signature, metadata) (GUI-only)")
  .action(async (func) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionDocumentation(bridge, func, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("clear-comments <function>")
  .description("Clear comments in a function's body (GUI-only)")
  .option("--type <type>", "Comment type: plate, pre, eol, all", "all")
  .action(async (func, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdClearFunctionComments(bridge, func, { format: opts.format, commentType: cmdOpts.type }); }
    finally { await bridge.stop(); }
  });

// Phase 8b: value-added actions from vendor reference analysis

program
  .command("control-flow <target>")
  .description("Analyze a function's control flow complexity (blocks, branches, calls)")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeControlFlow(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("array-bounds <address>")
  .description("Detect array/table size from context at an address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDetectArrayBounds(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("jump-targets <target>")
  .description("Get jump/branch targets within a function")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionJumpTargets(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("inspect-mem <address>")
  .description("Inspect memory content with hex dump and string detection")
  .option("--length <n>", "Bytes to read", "64")
  .option("--no-strings", "Disable string detection")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdInspectMemoryContent(bridge, address, { format: opts.format, length: parseInt(cmdOpts.length, 10), detectStrings: cmdOpts.strings !== false }); }
    finally { await bridge.stop(); }
  });

program
  .command("functions-enhanced")
  .description("Enhanced function listing with sorting and filtering")
  .option("--limit <n>", "Max results", "100")
  .option("--offset <n>", "Offset", "0")
  .option("--filter <text>", "Filter by name substring")
  .option("--sort <field>", "Sort by: address, size, name", "address")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListFunctionsEnhanced(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit, 10), offset: parseInt(cmdOpts.offset, 10), filter: cmdOpts.filter, sort: cmdOpts.sort }); }
    finally { await bridge.stop(); }
  });

program
  .command("rename-at <address> <new_name>")
  .description("Rename the function at an address (by address, not name)")
  .action(async (address, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRenameFunctionByAddress(bridge, address, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("rename-global <address> <new_name>")
  .description("Rename the global variable at an address")
  .action(async (address, newName) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRenameGlobalVariable(bridge, address, newName, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("search-types <query>")
  .description("Search data types by name substring")
  .option("--limit <n>", "Max results", "50")
  .action(async (query, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSearchDataTypes(bridge, query, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("suggest-fields <type>")
  .description("Suggest field names for a struct based on type and offset")
  .action(async (type) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSuggestFieldNames(bridge, type, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("field-access <address>")
  .description("Get struct field access context (xrefs to address+offset)")
  .option("--field-offset <n>", "Field offset within the struct", "0")
  .option("--examples <n>", "Max example access sites", "5")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFieldAccessContext(bridge, address, { format: opts.format, fieldOffset: parseInt(cmdOpts.fieldOffset, 10), numExamples: parseInt(cmdOpts.examples, 10) }); }
    finally { await bridge.stop(); }
  });

// ------------------------------------------------------------------
// Phase 8c: deeper vendor integration — 16 more subcommands
// ------------------------------------------------------------------

program
  .command("dataflow <target>")
  .description("Analyze dataflow for a function (variable reads/writes)")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeDataflow(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("language-metadata")
  .description("Get program language metadata (ISA, endianness, registers)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetLanguageMetadata(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("find-by-string <query>")
  .description("Find functions that reference a string containing the query")
  .option("--limit <n>", "Max results", "50")
  .action(async (query, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindFunctionsByString(bridge, query, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("rename-external <old_label> <new_label>")
  .description("Rename an external location (import)")
  .option("--library <lib>", "Filter by library name")
  .action(async (oldLabel, newLabel, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRenameExternalLocation(bridge, oldLabel, newLabel, { format: opts.format, library: cmdOpts.library }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-var-storage <function> <variable> <storage>")
  .description("Set a variable's storage location (e.g. stack:0x8)")
  .action(async (func, variable, storage) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetVariableStorage(bridge, func, variable, storage, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("batch-rename-components <function> <renames>")
  .description("Batch rename function parameters/locals (renames: JSON array of 'old:new')")
  .action(async (func, renames) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchRenameFunctionComponents(bridge, func, renames, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("search-by-tag <tag>")
  .description("Search functions by tag name")
  .option("--limit <n>", "Max results", "100")
  .action(async (tag, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSearchFunctionsByTag(bridge, tag, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("search-functions-advanced")
  .description("Enhanced function search with multiple filters")
  .option("--name <pattern>", "Filter by name (substring or regex)")
  .option("--tag <tag>", "Filter by function tag")
  .option("--return-type <type>", "Filter by return type name")
  .option("--limit <n>", "Max results", "100")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSearchFunctionsEnhanced(bridge, { format: opts.format, name: cmdOpts.name, tag: cmdOpts.tag, returnType: cmdOpts.returnType, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("full-call-graph")
  .description("Get the full program call graph (function→callees adjacency)")
  .option("--limit <n>", "Max functions to include", "500")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFullCallGraph(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("api-chains <api>")
  .description("Find callers of an API/import (call chain analysis)")
  .option("--limit <n>", "Max results", "50")
  .action(async (api, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeApiCallChains(bridge, api, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("audit-global <address>")
  .description("Audit a global variable (symbol, type, all references)")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAuditGlobal(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("audit-globals <target>")
  .description("Audit all global variable accesses within a function")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAuditGlobalsInFunction(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("fn-call-graph <target>")
  .description("Get a function's direct callers and callees")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionCallGraph(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("embed-field <name> <field_name> <field_type>")
  .description("Embed/replace a field in a struct at a given offset")
  .option("--offset <n>", "Offset to insert/replace at (appends if omitted)")
  .action(async (name, fieldName, fieldType, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdEmbedStructField(bridge, name, fieldName, fieldType, { format: opts.format, offset: cmdOpts.offset ? parseInt(cmdOpts.offset, 10) : undefined }); }
    finally { await bridge.stop(); }
  });

program
  .command("recreate-struct <address> <name> <size>")
  .description("Create a struct from data at an address and apply it")
  .action(async (address, name, size) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRecreateStruct(bridge, address, name, parseInt(size, 10), { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("data-by-xrefs")
  .description("List data items sorted by cross-reference count")
  .option("--limit <n>", "Max results", "50")
  .option("--min-refs <n>", "Minimum reference count", "1")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListDataItemsByXrefs(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit, 10), minRefs: parseInt(cmdOpts.minRefs, 10) }); }
    finally { await bridge.stop(); }
  });

// ------------------------------------------------------------------
// Phase 8d: final vendor integration — 9 more subcommands
// ------------------------------------------------------------------

program
  .command("analyze-region <address>")
  .description("Analyze a memory region for structure/patterns/pointers")
  .option("--length <n>", "Region length to analyze", "256")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeDataRegion(bridge, address, { format: opts.format, length: parseInt(cmdOpts.length, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("struct-field-usage <name>")
  .description("Analyze how struct fields are accessed (read/write per field)")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeStructFieldUsage(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("classify-data <address>")
  .description("Classify data at an address (string, pointer, array, struct candidate)")
  .option("--length <n>", "Bytes to inspect for classification", "64")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdApplyDataClassification(bridge, address, { format: opts.format, length: parseInt(cmdOpts.length, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("find-undocumented <query>")
  .description("Find functions referencing a string that lack documentation/comments")
  .option("--limit <n>", "Max results", "50")
  .action(async (query, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindUndocumentedByString(bridge, query, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("bulk-hashes <targets>")
  .description("Get body hashes for multiple functions (targets: JSON array)")
  .action(async (targets) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetBulkFunctionHashes(bridge, targets, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("bulk-xrefs <addresses>")
  .description("Get cross-references for multiple addresses (addresses: JSON array)")
  .option("--limit <n>", "Max refs per address", "50")
  .action(async (addresses, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetBulkXrefs(bridge, addresses, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("resolve-duplicate-type <name>")
  .description("Resolve a duplicate/conflicting data type")
  .option("--strategy <s>", "Resolution strategy: keep_newest, keep_oldest, rename_old", "keep_newest")
  .action(async (name, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdResolveDuplicateType(bridge, name, { format: opts.format, strategy: cmdOpts.strategy }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-global <address>")
  .description("Set a global variable (apply type, write value, create label)")
  .option("--data-type <type>", "Apply a data type at the address")
  .option("--value <hex>", "Write hex bytes at the address")
  .option("--name <name>", "Create or rename the label at the address")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetGlobal(bridge, address, { format: opts.format, dataType: cmdOpts.dataType, value: cmdOpts.value, name: cmdOpts.name }); }
    finally { await bridge.stop(); }
  });

program
  .command("emulate-batch <targets>")
  .description("Batch emulate functions (targets: JSON array of function names/addresses)")
  .option("--max-steps <n>", "Max steps per function", "1000")
  .action(async (targets, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdEmulateHashBatch(bridge, targets, { format: opts.format, maxSteps: parseInt(cmdOpts.maxSteps, 10) }); }
    finally { await bridge.stop(); }
  });

// ------------------------------------------------------------------
// Phase 9: Android security analysis — original capabilities
// ------------------------------------------------------------------

program
  .command("find-thunks")
  .description("Find all thunk (jump-stub/trampoline) functions and their targets")
  .option("--limit <n>", "Max results", "200")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindThunkFunctions(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("find-vtables")
  .description("Find C++ vtable candidates (pointer arrays to functions)")
  .option("--limit <n>", "Max results", "100")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindVtables(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("find-switch-tables")
  .description("Find switch/jump table patterns (computed jumps to data arrays)")
  .option("--limit <n>", "Max results", "100")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindSwitchTables(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit, 10) }); }
    finally { await bridge.stop(); }
  });

program
  .command("crypto-imports")
  .description("Identify cryptographic library imports by name pattern (hash, AES, RSA, TLS, etc.)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdIdentifyCryptoImports(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  // ------------------------------------------------------------------
  // Phase 10: bethington gap closure
  // ------------------------------------------------------------------

  program
  .command("doc-analysis <target>")
  .description("Composite analysis for RE documentation workflow (decompile + callees + callers + completeness)")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeForDocumentation(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fn-complete <target>")
  .description("Comprehensive single-call function analysis (decompile + xrefs + disasm + variables + completeness)")
  .option("--no-xrefs", "Exclude xrefs")
  .option("--no-callees", "Exclude callees")
  .option("--no-callers", "Exclude callers")
  .option("--no-disasm", "Exclude disassembly")
  .option("--no-variables", "Exclude variables")
  .option("--completeness", "Include completeness scoring")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeFunctionComplete(bridge, target, {
      format: opts.format,
      includeXrefs: opts.xrefs !== false,
      includeCallees: opts.callees !== false,
      includeCallers: opts.callers !== false,
      includeDisasm: opts.disasm !== false,
      includeVariables: opts.variables !== false,
      includeCompleteness: opts.completeness === true,
    }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fn-completeness <target>")
  .description("Check function documentation completeness (undefined vars, naming, comments)")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalyzeFunctionCompleteness(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("apply-doc <source> <target>")
  .description("Apply documentation from source function to target function")
  .action(async (source: string, target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdApplyFunctionDocumentation(bridge, source, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("batch-completeness <targets>")
  .description("Batch analyze documentation completeness for multiple functions (JSON array)")
  .action(async (targets: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchAnalyzeCompleteness(bridge, targets, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("string-anchor-report")
  .description("Report strings and their FUN_* anchor functions")
  .option("--limit <n>", "Max results", "100")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBatchStringAnchorReport(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit) }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fuzzy-match <references>")
  .description("Cross-binary fuzzy function matching (JSON array of {name, body_hash} or {name, mnemonic_histogram})")
  .option("--threshold <n>", "Similarity threshold (0-1)", "0.7")
  .option("--limit <n>", "Max matches", "20")
  .action(async (references: string, cmdOpts: { threshold: string; limit: string }) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBulkFuzzyMatch(bridge, references, { format: opts.format, threshold: parseFloat(cmdOpts.threshold), limit: parseInt(cmdOpts.limit) }); }
    finally { await bridge.stop(); }
  });

  program
  .command("doc-compare")
  .description("Compare documented vs undocumented function counts in the program")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCompareProgramsDocumentation(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("create-tag <name>")
  .description("Create a program-wide function tag definition")
  .option("--comment <text>", "Tag comment", "")
  .action(async (name: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateFunctionTag(bridge, name, { format: opts.format, comment: opts.comment }); }
    finally { await bridge.stop(); }
  });

  program
  .command("delete-tag <name>")
  .description("Delete a program-wide function tag definition (detaches from all functions)")
  .action(async (name: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDeleteFunctionTag(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("disasm-fn <target>")
  .description("Get full assembly listing of a function")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDisassembleFunction(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fuzzy-similar <target>")
  .description("Find functions similar to target using fuzzy mnemonic+call-graph matching")
  .option("--threshold <n>", "Similarity threshold (0-1)", "0.7")
  .option("--limit <n>", "Max results", "20")
  .action(async (target: string, cmdOpts: { threshold: string; limit: string }) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindSimilarFunctionsFuzzy(bridge, target, { format: opts.format, threshold: parseFloat(cmdOpts.threshold), limit: parseInt(cmdOpts.limit) }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fn-xrefs <target>")
  .description("Get all cross-references to a function (call refs + data refs)")
  .option("--limit <n>", "Max references", "100")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdGetFunctionXrefs(bridge, target, { format: opts.format, limit: parseInt(opts.limit) }); }
    finally { await bridge.stop(); }
  });

  program
  .command("list-tags")
  .description("List all program-wide function tag definitions")
  .option("--limit <n>", "Max results", "500")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListAllFunctionTags(bridge, { format: opts.format, limit: parseInt(cmdOpts.limit) }); }
    finally { await bridge.stop(); }
  });

  program
  .command("merge-doc <mappings>")
  .description("Merge documentation between functions (JSON array of {source, target})")
  .action(async (mappings: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdMergeProgramDocumentation(bridge, mappings, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("set-param-type <target> <parameter_name> <new_type>")
  .description("Set the data type of a function parameter")
  .action(async (target: string, parameterName: string, newType: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetParameterType(bridge, target, parameterName, newType, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("set-vars <target> <variables>")
  .description("Batch set variable types and names atomically (variables: JSON object {oldName: {name?, type?}})")
  .action(async (target: string, variables: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetVariables(bridge, target, variables, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  // Phase 10 GUI-only subcommands (require --gui mode)
  program
  .command("archive-ingest-fn <target> <archive>")
  .description("[GUI] Import documentation for a function from a JSON archive payload")
  .action(async (target: string, archive: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdArchiveIngestFunction(bridge, target, archive, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("archive-ingest-prog <functions>")
  .description("[GUI] Import documentation for an entire program from a JSON archive")
  .action(async (functions: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdArchiveIngestProgram(bridge, functions, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("prompt-policy")
  .description("[GUI] Get or set the prompt policy for write operations")
  .option("--mode <mode>", "Policy mode to request (allow/deny/confirm)")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdPromptPolicy(bridge, { format: opts.format, mode: cmdOpts.mode || "" }); }
    finally { await bridge.stop(); }
  });

  program
  .command("run-inline <code>")
  .description("[GUI] Execute inline Ghidra script code (DANGEROUS, requires GHIDRA_AI_ALLOW_SCRIPTS=1)")
  .action(async (code: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRunScriptInline(bridge, code, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  // ======================================================================
  // Phase 11 — mrphrazer gap closure (27 high-value headless commands)
  // ======================================================================

  program
  .command("basic-blocks <target>")
  .description("List basic blocks in a function with address ranges and sizes")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionBasicBlocks(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("cfg-edges <target>")
  .description("List control-flow edges (from→to pairs) for a function")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCfgEdges(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("callgraph-paths <from> <to>")
  .description("Find call paths between two functions")
  .option("--max-depth <n>", "Maximum path depth", parseInt)
  .option("--max-paths <n>", "Maximum number of paths", parseInt)
  .action(async (from: string, to: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCallgraphPaths(bridge, from, to, { format: opts.format, maxDepth: opts.maxDepth, maxPaths: opts.maxPaths }); }
    finally { await bridge.stop(); }
  });

  program
  .command("search-text <query>")
  .description("Search for text in strings, labels, and comments")
  .option("--max-results <n>", "Maximum number of results", parseInt)
  .option("--case-sensitive", "Case-sensitive search")
  .option("--search-in <scope>", "Search scope: all, strings, labels, comments")
  .action(async (query: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSearchText(bridge, query, { format: opts.format, maxResults: opts.maxResults, caseSensitive: opts.caseSensitive ?? false, searchIn: opts.searchIn }); }
    finally { await bridge.stop(); }
  });

  program
  .command("search-constants")
  .description("Search for numeric constants in instruction operands")
  .option("--value <n>", "Search value (decimal)", parseInt)
  .option("--hex <h>", "Search value (hex string, e.g. 0xFF)")
  .option("--max-results <n>", "Maximum number of results", parseInt)
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSearchConstants(bridge, { format: opts.format, value: cmdOpts.value, hex: cmdOpts.hex, maxResults: cmdOpts.maxResults }); }
    finally { await bridge.stop(); }
  });

  program
  .command("type-define <c-declaration>")
  .description("Define a new data type from a C declaration string")
  .action(async (cDeclaration: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeDefineC(bridge, cDeclaration, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("type-parse <c-declaration>")
  .description("Parse a C declaration and return type info (no side effects)")
  .action(async (cDeclaration: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTypeParseC(bridge, cDeclaration, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("decomp-override-get <target>")
  .description("Get the current decompiler override for a function")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompOverrideGet(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("decomp-override-set <target>")
  .description("Set decompiler override (signature, calling convention)")
  .option("--calling-convention <cc>", "Calling convention name")
  .option("--return-type <type>", "Return type name")
  .option("--param-types <json>", "Parameter type names as JSON array")
  .option("--param-names <json>", "Parameter names as JSON array")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompOverrideSet(bridge, target, { format: opts.format, callingConvention: opts.callingConvention, returnType: opts.returnType, paramTypes: opts.paramTypes, paramNames: opts.paramNames }); }
    finally { await bridge.stop(); }
  });

  program
  .command("trace-type-forward <target> <variable>")
  .description("Trace a type forward from a variable through assignments")
  .action(async (target: string, variable: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompTraceTypeForward(bridge, target, variable, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("trace-type-backward <target> <variable>")
  .description("Trace a type backward from a variable to its sources")
  .action(async (target: string, variable: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompTraceTypeBackward(bridge, target, variable, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("analysis-options")
  .description("List all available analysis options/analyzers")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalysisOptionsList(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("analysis-option-get")
  .description("Get current analysis option settings")
  .option("--analyzer <name>", "Specific analyzer name")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalysisOptionsGet(bridge, { format: opts.format, analyzer: cmdOpts.analyzer }); }
    finally { await bridge.stop(); }
  });

  program
  .command("analysis-option-set <analyzer> <enabled>")
  .description("Enable or disable an analysis option (enabled: true/false)")
  .action(async (analyzer: string, enabled: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAnalysisOptionsSet(bridge, analyzer, enabled === "true", { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("struct-bitfield-add")
  .description("Add a bitfield to a structure data type")
  .option("--struct <name>", "Structure name")
  .option("--field-name <name>", "Bitfield name")
  .option("--bit-offset <n>", "Bit offset within struct", parseInt)
  .option("--bit-size <n>", "Bit size of the field", parseInt)
  .option("--base-type <type>", "Base type (default: uint)")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStructBitfieldAdd(bridge, { format: opts.format, struct: cmdOpts.struct, fieldName: cmdOpts.fieldName, bitOffset: cmdOpts.bitOffset, bitSize: cmdOpts.bitSize, baseType: cmdOpts.baseType }); }
    finally { await bridge.stop(); }
  });

  program
  .command("struct-fill-from-decompiler")
  .description("Fill a structure with fields derived from decompiler output")
  .option("--struct <name>", "Structure name")
  .option("--target <func>", "Function to analyze for field accesses")
  .option("--variable <name>", "Specific variable to trace")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStructFillFromDecompiler(bridge, { format: opts.format, struct: cmdOpts.struct, target: cmdOpts.target, variable: cmdOpts.variable }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fn-body-set <target> <start> <end>")
  .description("Set the body (address range) of a function")
  .action(async (target: string, start: string, end: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionBodySet(bridge, target, start, end, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fn-return-type <target> <return-type>")
  .description("Set the return type of a function")
  .action(async (target: string, returnType: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionReturnTypeSet(bridge, target, returnType, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("param-add <target> <name>")
  .description("Add a parameter to a function")
  .option("--type <type>", "Parameter data type", "int")
  .action(async (target: string, name: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdParameterAdd(bridge, target, name, { format: opts.format, type: opts.type }); }
    finally { await bridge.stop(); }
  });

  program
  .command("param-remove <target>")
  .description("Remove a parameter from a function")
  .option("--name <name>", "Parameter name to remove")
  .option("--ordinal <n>", "Parameter ordinal to remove", parseInt)
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdParameterRemove(bridge, target, { format: opts.format, name: opts.name, ordinal: opts.ordinal }); }
    finally { await bridge.stop(); }
  });

  program
  .command("var-comment <target> <variable> <comment>")
  .description("Set a comment on a variable in a function")
  .action(async (target: string, variable: string, comment: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdVariableCommentSet(bridge, target, variable, comment, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("stackframe-vars <target>")
  .description("List all variables in a function's stack frame")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStackframeVariables(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("stackframe-var-create <target> <name>")
  .description("Create a new variable in a function's stack frame")
  .option("--type <type>", "Variable data type", "int")
  .option("--stack-offset <n>", "Stack offset for the variable", parseInt)
  .action(async (target: string, name: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStackframeVariableCreate(bridge, target, name, { format: opts.format, type: opts.type, stackOffset: opts.stackOffset }); }
    finally { await bridge.stop(); }
  });

  program
  .command("stackframe-var-clear <target>")
  .description("Remove all user-defined variables from a function's stack frame")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdStackframeVariableClear(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("patch-nop <address>")
  .description("NOP out instruction(s) at a given address")
  .option("--length <n>", "Number of bytes to NOP (default: instruction size)", parseInt)
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdPatchNop(bridge, address, { format: opts.format, length: opts.length }); }
    finally { await bridge.stop(); }
  });

  program
  .command("patch-branch-invert <address>")
  .description("Invert a conditional branch instruction")
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdPatchBranchInvert(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("memory-write <address> <bytes>")
  .description("Write raw bytes to memory at a given address (hex string)")
  .action(async (address: string, bytes: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdMemoryWrite(bridge, address, bytes, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  // ======================================================================
  // Phase 12 — vendor full coverage (4 actions)
  // ======================================================================

  program
  .command("fn-calling-convention <target> <name>")
  .description("Set the calling convention of a function")
  .action(async (target: string, name: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionCallingConventionSet(bridge, target, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("search-pcode <query>")
  .description("Search for pcode operations matching a query string")
  .option("--case-sensitive", "Case-sensitive search")
  .option("--target <func>", "Limit search to a specific function")
  .option("--limit <n>", "Maximum number of results", parseInt)
  .action(async (query: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSearchPcode(bridge, query, { format: opts.format, caseSensitive: opts.caseSensitive ?? false, target: opts.target, limit: opts.limit }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fn-flags <target>")
  .description("Set function flags (varargs, inline, noreturn, custom_storage)")
  .option("--varargs <bool>", "Set varargs flag (true/false)")
  .option("--inline <bool>", "Set inline flag (true/false)")
  .option("--noreturn <bool>", "Set noreturn flag (true/false)")
  .option("--custom-storage <bool>", "Set custom variable storage flag (true/false)")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    const parseBool = (v: string | undefined): boolean | undefined => v === undefined ? undefined : v === "true";
    try { await cmds.cmdFunctionFlagsSet(bridge, target, { format: opts.format, varargs: parseBool(opts.varargs), inline: parseBool(opts.inline), noreturn: parseBool(opts.noreturn), customStorage: parseBool(opts.customStorage) }); }
    finally { await bridge.stop(); }
  });

  program
  .command("fn-thunk <target>")
  .description("Set or clear the thunk target of a function")
  .option("--thunk-target <func>", "Thunk target function (omit to clear)")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFunctionThunkSet(bridge, target, { format: opts.format, thunkTarget: opts.thunkTarget }); }
    finally { await bridge.stop(); }
  });

  // ===== Phase 13: 13bm + themixednuts (18 commands) =====

  program
  .command("binary-info")
  .description("Show binary metadata: format, image base, processor, sections, entry points")
  .option("--kind <pe|elf>", "Alias that maps to get_pe_info / get_elf_info (same output)")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdBinaryInfo(bridge, { format: opts.format, kind: cmdOpts.kind }); }
    finally { await bridge.stop(); }
  });

  program
  .command("detect-security-mitigations")
  .description("Detect NX, ASLR/PIE, stack canaries, FORTIFY_SOURCE, RELRO and score the binary")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDetectSecurityMitigations(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("find-dynamic-api")
  .description("Find dynamic API resolution calls (GetProcAddress, dlsym, LoadLibrary, ...)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindDynamicApiResolution(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("find-format-string-vulns")
  .description("Find potential format string vulnerabilities (printf/sprintf/snprintf ...)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdFindFormatStringVulns(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("find-rop-gadgets")
  .description("Find ROP gadgets (ret / jmp reg / call reg) in executable memory")
  .option("--max-length <n>", "Maximum gadget instruction count (1-20)", parseInt)
  .option("--types <list>", "Comma-separated gadget types: ret,jmp,call (default: all)")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    const types = cmdOpts.types ? String(cmdOpts.types).split(",").map((s: string) => s.trim()).filter(Boolean) : [];
    try { await cmds.cmdFindRopGadgets(bridge, { format: opts.format, maxLength: cmdOpts.maxLength ?? 0, types }); }
    finally { await bridge.stop(); }
  });

  program
  .command("identify-user-input")
  .description("Identify user input source functions (scanf, read, recv, ReadFile, ...)")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdIdentifyUserInputSources(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("detect-cff <function>")
  .description("Detect OLLVM-style control flow flattening in a function")
  .action(async (func: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDetectControlFlowFlattening(bridge, func, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("mark-coverage <addresses...>")
  .description("Mark addresses as covered code with bookmarks")
  .option("--bookmark-type <type>", "Bookmark category (default: CodeCoverage)")
  .action(async (addresses: string[]) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdMarkCodeCoverage(bridge, addresses, { format: opts.format, bookmarkType: opts.bookmarkType }); }
    finally { await bridge.stop(); }
  });

  program
  .command("set-mem-perms <address>")
  .description("Set memory block permissions (read/write/execute/volatile)")
  .option("--read <bool>", "Read permission (true/false)")
  .option("--write <bool>", "Write permission (true/false)")
  .option("--execute <bool>", "Execute permission (true/false)")
  .option("--volatile <bool>", "Mark block volatile (true/false)")
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    const parseBool = (v: string | undefined): boolean | undefined => v === undefined ? undefined : v === "true";
    try { await cmds.cmdSetMemoryPermissions(bridge, address, { format: opts.format, read: parseBool(opts.read), write: parseBool(opts.write), execute: parseBool(opts.execute), volatile: parseBool(opts.volatile) }); }
    finally { await bridge.stop(); }
  });

  program
  .command("set-namespace <address> <namespace>")
  .description("Move a function into a (possibly nested, ::-separated) namespace")
  .option("--type <type>", "Namespace type: namespace | class | library (default: namespace)")
  .option("--structure <name>", "Also move a matching structure into the namespace category")
  .action(async (address: string, namespace: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetNamespace(bridge, address, namespace, { format: opts.format, type: opts.type, structure: opts.structure }); }
    finally { await bridge.stop(); }
  });

  program
  .command("rtti-analysis <address>")
  .description("Analyze Microsoft RTTI structure (Complete Object Locator / Class Hierarchy)")
  .option("--from-vtable", "Treat address as a vtable: read COL pointer from vtable[-1]")
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRttiAnalysis(bridge, address, { format: opts.format, fromVtable: opts.fromVtable ?? false }); }
    finally { await bridge.stop(); }
  });

  program
  .command("demangle <symbol>")
  .description("Demangle a C++ mangled symbol (MSVC or Itanium)")
  .action(async (symbol: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDemangle(bridge, symbol, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("apply-vtable <address>")
  .description("Walk a function-pointer vtable starting at address, defining pointer slots")
  .option("--max-slots <n>", "Maximum slots to walk (1-4096, default 256)", parseInt)
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdApplyVtable(bridge, address, { format: opts.format, maxSlots: opts.maxSlots ?? 0 }); }
    finally { await bridge.stop(); }
  });

  program
  .command("map-data-type <address> <data-type>")
  .description("Apply a data type to memory and return structured field values")
  .option("--max-fields <n>", "Maximum fields to enumerate (default 64)", parseInt)
  .action(async (address: string, dataType: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdMemoryMapDataType(bridge, address, dataType, { format: opts.format, maxFields: opts.maxFields ?? 0 }); }
    finally { await bridge.stop(); }
  });

  program
  .command("inspect-refs <address>")
  .description("Inspect references TO and FROM an address (combined xref view)")
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdInspectReferences(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

  program
  .command("undo-redo [operation]")
  .description("Undo/redo program changes or list history (operation: undo | redo | history)")
  .action(async (operation: string = "history") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdUndoRedo(bridge, operation, { format: opts.format, session: undefined }); }
    finally { await bridge.stop(); }
  });

  program
  .command("version-tracking [operation]")
  .description(
    "Version tracking operations: list_sessions | session_info | accept | reject | clear | " +
    "accept_bulk | reject_bulk | list_matches | list_correlators | run_correlator | " +
    "list_markup | apply_markup | apply_all_markup | unapply_markup"
  )
  .option("--session <name>", "VT session name/path (required for all ops except list_sessions/list_correlators)")
  .option("--source-address <addr>", "Source program address (accept/reject/clear/list_matches single/list_markup/apply_markup/unapply_markup)")
  .option("--destination-address <addr>", "Destination program address (same ops as --source-address)")
  .option("--correlator <type>", "Correlator type for run_correlator (use list_correlators to enumerate)")
  .option("--min-similarity <n>", "Minimum similarity 0..1 (accept_bulk/reject_bulk/run_correlator/apply_all_markup)", parseFloat)
  .option("--min-confidence <n>", "Minimum confidence (accept_bulk/reject_bulk/run_correlator/apply_all_markup)", parseFloat)
  .option("--status <name>", "Filter matches by association status for list_matches (ACCEPTED/REJECTED/AVAILABLE/BLOCKED)")
  .option("--match-type <name>", "Filter matches by association type for list_matches")
  .option("--limit <n>", "Max matches to return for list_matches", parseInt)
  .option("--markup-types <csv>", "Comma-separated markup types for apply_*/unapply (function_name,comment_eol,...)")
  .option("--apply-action <mode>", "Markup apply action: REPLACE (default) or ADD (apply_markup/apply_all_markup)")
  .action(async (operation: string = "list_sessions") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdVersionTracking(bridge, operation, {
        format: opts.format,
        session: opts.session,
        sourceAddress: opts.sourceAddress,
        destinationAddress: opts.destinationAddress,
        correlator: opts.correlator,
        minSimilarity: opts.minSimilarity,
        minConfidence: opts.minConfidence,
        status: opts.status,
        matchType: opts.matchType,
        limit: opts.limit,
        markupTypes: opts.markupTypes,
        applyAction: opts.applyAction,
      });
    } finally { await bridge.stop(); }
  });

// ===== Phase 14d: bethington project-level version control (1 command, 8 operations) =====

program
  .command("version-control [operation]")
  .description(
    "Project-level version control + project lifecycle: " +
    "file_vc_info | checkout_file | checkin_file | undo_checkout | " +
    "add_to_version_control | get_version_history | get_checkouts | terminate_checkout | " +
    "project_info | create_folder | delete_file | move_file | move_folder"
  )
  .option("--path <p>", "Domain file path (all ops except get_checkouts/project_info/create_folder)")
  .option("--folder <p>", "Folder path for get_checkouts (default /, recursive)")
  .option("--exclusive", "Exclusive checkout (checkout_file)")
  .option("--comment <text>", "Checkin/add-to-version-control comment")
  .option("--keep-checked-out", "Keep checked out after checkin (checkin_file)")
  .option("--keep-copy", "Keep a local copy when undoing checkout (undo_checkout)")
  .option("--name <n>", "Folder name (create_folder)")
  .option("--parent-path <p>", "Parent folder path (create_folder, default /)")
  .option("--dest-path <p>", "Destination folder path (move_file/move_folder)")
  .action(async (operation: string = "file_vc_info", options: any = {}) => {
    const opts = mergeOpts(program.opts(), options);
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdVersionControl(bridge, operation, {
        format: opts.format,
        path: opts.path,
        folder: opts.folder,
        exclusive: opts.exclusive,
        comment: opts.comment,
        keepCheckedOut: opts.keepCheckedOut,
        keepCopy: opts.keepCopy,
        name: opts.name,
        parentPath: opts.parentPath,
        destPath: opts.destPath,
      });
    } finally { await bridge.stop(); }
  });

// ===== Phase 14e: script execution (headless run_script — absorbs mrphrazer eval_code) =====

program
  .command("script [operation]")
  .description(
    "Run Ghidra script code headlessly (requires GHIDRA_AI_ALLOW_SCRIPTS=1 on the host). " +
    "Operations: run (run a named script on the script path), eval (run inline code). " +
    "Default operation: run. --lang selects java (default) or py (py needs PyGhidra/Jython installed)."
  )
  .option("--name <n>", "Script name to run (operation run)")
  .option("--code <c>", "Inline code to run (operation eval)")
  .option("--lang <l>", "Inline language: java (default) or py")
  .action(async (operation: string = "run") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdScriptRun(bridge, operation, {
        format: opts.format,
        name: opts.name,
        code: opts.code,
        lang: opts.lang,
      });
    } finally { await bridge.stop(); }
  });

// ===== Phase 14f: Ghidra Server management (connect to a remote Ghidra Server) =====

program
  .command("ghidra-server [operation]")
  .description(
    "Manage a REMOTE Ghidra Server (the user runs the server; we connect via ClientUtil). " +
    "Operations: connect | disconnect | status | list_repositories | create_repository | " +
    "list_repository_files | get_repository_file | get_version_history | get_checkouts | " +
    "terminate_checkout | terminate_all_checkouts | list_server_users | set_user_permissions. " +
    "Default operation: status. " +
    "Connection host/port/user/password fall back to GHIDRA_SERVER_HOST/PORT/USER/PASSWORD env vars."
  )
  .option("--host <h>", "Server host (default localhost or GHIDRA_SERVER_HOST)")
  .option("--port <p>", "Server port (default 13100 or GHIDRA_SERVER_PORT)")
  .option("--user <u>", "Connection username (or GHIDRA_SERVER_USER)")
  .option("--password <pw>", "Connection password (or GHIDRA_SERVER_PASSWORD)")
  .option("--repository <r>", "Repository name (for repo-scoped ops)")
  .option("--path <p>", "File/folder path within the repository")
  .option("--name <n>", "Repository name (create_repository)")
  .option("--checkout-id <id>", "Checkout ID to terminate (terminate_checkout)")
  .option("--target-user <u>", "User whose permissions are set (set_user_permissions)")
  .option("--access-level <0-3>", "Access level: 0=no_access 1=readonly 2=read_write 3=admin (set_user_permissions)")
  .action(async (operation: string = "status", options: any = {}) => {
    const opts = mergeOpts(program.opts(), options);
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdGhidraServer(bridge, operation, {
        format: opts.format,
        host: opts.host,
        port: opts.port,
        user: opts.user,
        password: opts.password,
        repository: opts.repository,
        path: opts.path,
        name: opts.name,
        checkoutId: opts.checkoutId,
        targetUser: opts.targetUser,
        accessLevel: opts.accessLevel,
      });
    } finally { await bridge.stop(); }
  });

// ===== Phase 14g: debugger (proxy to an external debugger HTTP service) =====

program
  .command("debugger [operation]")
  .description(
    "Drive an external debugger service via HTTP proxy (GHIDRA_DEBUGGER_URL, default " +
    "http://127.0.0.1:8099 — start bethington's `python -m debugger` or any TraceRmi-to-HTTP " +
    "bridge). Operations: attach | detach | status | modules | sync_modules | resolve_ordinal | " +
    "set_breakpoint | remove_breakpoint | list_breakpoints | continue | step_into | step_over | " +
    "step_out | resume | interrupt | traces | launch | launch_offers | registers | read_memory | " +
    "stack_trace | read_args | trace_function | trace_stop | trace_log | trace_list | watch_memory | " +
    "watch_stop | watch_log | dynamic_to_static | static_to_dynamic | proxy. Default operation: status. " +
    "`proxy` forwards an arbitrary --method/--path (with optional --query/--body) for the full " +
    "themixednuts debugger surface. Semantic ops take typed options (--target/--count/--depth/" +
    "--breakpoint-id/--address) plus --field key=val repeatable for body fields."
  )
  .option("--target <t>", "Target to attach to (attach)")
  .option("--count <n>", "Step count (step_into/step_over/step_out) or arg count (read_args)")
  .option("--depth <n>", "Stack trace depth (stack_trace)")
  .option("--breakpoint-id <id>", "Breakpoint ID (remove_breakpoint)")
  .option("--address <a>", "Address to translate (dynamic_to_static/static_to_dynamic)")
  .option("--method <m>", "HTTP method (proxy op)")
  .option("--path <p>", "HTTP path (proxy op)")
  .option("--field <key=val...>", "Body field for a semantic op (repeatable)", (val: string, prev: string[] = []) => [...prev, val], [] as string[])
  .action(async (operation: string = "status", options: any = {}) => {
    const opts = mergeOpts(program.opts(), options);
    const bridge = await getBridge(opts);
    // Collect repeatable --field key=val into a fields record
    const fields: Record<string, string> | undefined = opts.field?.length
      ? Object.fromEntries((opts.field as string[]).map((s: string) => {
          const i = s.indexOf("=");
          return i > 0 ? [s.slice(0, i), s.slice(i + 1)] : [s, ""];
        }))
      : undefined;
    try {
      await cmds.cmdDebugger(bridge, operation, {
        format: opts.format,
        target: opts.target,
        count: opts.count,
        depth: opts.depth,
        breakpointId: opts.breakpointId,
        address: opts.address,
        method: opts.method,
        path: opts.path,
        fields,
      });
    } finally { await bridge.stop(); }
  });

// ===== Phase 14h — residual vendor capabilities (source map, relocation, tag stats, PE header,
// namespace<->class conversion, analyzer config) =====

program
  .command("source-map [operation]")
  .description(
    "Source-file and source-map-entry CRUD. Operations: list | list_files | add | remove | " +
    "remove_file. Default: list. `add` takes --path/--line-number/--base-address/--length; " +
    "`remove` takes --path (and --line-number/--base-address to disambiguate). Absorbs " +
    "mrphrazer source_map_* / source_file_remove."
  )
  .option("--path <p>", "Source file path")
  .option("--line-number <n>", "Source line number (add/remove)")
  .option("--base-address <addr>", "Base address of the mapped range (add/remove)")
  .option("--length <n>", "Length in bytes of the mapped range (add)")
  .option("--min-line <n>", "Minimum line number filter (list)")
  .option("--max-line <n>", "Maximum line number filter (list)")
  .action(async (operation: string = "list") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdSourceMap(bridge, operation, {
        format: opts.format,
        path: opts.path,
        lineNumber: opts.lineNumber,
        baseAddress: opts.baseAddress,
        length: opts.length,
        minLine: opts.minLine,
        maxLine: opts.maxLine,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("relocation [operation]")
  .description(
    "Relocation table read + add. Operations: list | at | add. Default: list. `at` reads " +
    "relocations at an --address; `add` inserts a relocation (--address, --status=APPLIED " +
    "(default), --type, --byte-length, --symbol-name, --value repeatable). Absorbs mrphrazer " +
    "relocation_add."
  )
  .option("--address <addr>", "Relocation address (at/add)")
  .option("--status <s>", "Status: APPLIED | SKIPPED | UNSUPPORTED | FAILURE | PARTIAL | APPLIED_OTHER (add)")
  .option("--type <n>", "Relocation type integer (add)")
  .option("--byte-length <n>", "Byte length (add)")
  .option("--symbol-name <s>", "Forwarded symbol name (add)")
  .option("--value <v...>", "Relocation value (repeatable, add)", (val: string, prev: number[] = []) => [...prev, parseInt(val, 10)], [] as number[])
  .option("--limit <n>", "Max entries to return (list)")
  .action(async (operation: string = "list") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdRelocation(bridge, operation, {
        format: opts.format,
        address: opts.address,
        status: opts.status,
        type: opts.type,
        byteLength: opts.byteLength,
        symbolName: opts.symbolName,
        values: opts.value?.length ? opts.value as number[] : undefined,
        limit: opts.limit,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("tag-stats")
  .description(
    "List all function tags with the count of functions tagged by each (distinct from " +
    "`function-tags` which lists tags on one function). Absorbs mrphrazer tag_stats."
  )
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTagStats(bridge, { format: opts.format }); } finally { await bridge.stop(); }
  });

program
  .command("pe-optional-header")
  .description(
    "Structured PE OptionalHeader fields (Subsystem, CheckSum, SizeOfImage, DllCharacteristics, " +
    "entry point, ...). Returns all PE/header option trees Ghidra stored on load. " +
    "binary_info/get_pe_info return the generic header map; this surfaces the structured fields. " +
    "Absorbs themixednuts pe_optional_header."
  )
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdPeOptionalHeader(bridge, { format: opts.format }); } finally { await bridge.stop(); }
  });

program
  .command("symbol-convert [operation]")
  .description(
    "Convert a namespace to a class or a class back to a namespace. Operations: " +
    "convert_to_class | convert_to_namespace. Default: convert_to_class. Takes --name (the " +
    "namespace/class to convert) and optional --namespace (parent path). Absorbs themixednuts " +
    "convert_to_class / convert_to_namespace."
  )
  .option("--name <n>", "Namespace/class name to convert (required)")
  .option("--namespace <ns>", "Parent namespace path (optional, defaults to global)")
  .action(async (operation: string = "convert_to_class") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdSymbolConvert(bridge, operation, {
        format: opts.format,
        name: opts.name,
        namespace: opts.namespace,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("configure-analyzer [operation]")
  .description(
    "Enable/disable auto-analysis analyzers. Operations: list | enable | disable. Default: list. " +
    "`enable`/`disable` take --name (analyzer name from `list`). Extends list-analyzers " +
    "(read-only) with mutation. Absorbs bethington configure_analyzer."
  )
  .option("--name <n>", "Analyzer name (enable/disable)")
  .action(async (operation: string = "list") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdConfigureAnalyzer(bridge, operation, {
        format: opts.format,
        name: opts.name,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("batch-variable-types")
  .description(
    "Set multiple variable types on one function in a single transaction. Takes " +
    "--function <addr|name> and repeatable --field var_name=type_name (or --var for " +
    "short). Absorbs bethington batch_set_variable_types."
  )
  .option("--function <f>", "Function address or name (required)")
  .option("--field <key=val...>", "variable_name=type_name (repeatable)", (val: string, prev: string[] = []) => [...prev, val], [] as string[])
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    const variableTypes: Record<string, string> | undefined = cmdOpts.field?.length
      ? Object.fromEntries((cmdOpts.field as string[]).map((s: string) => {
          const i = s.indexOf("=");
          return i > 0 ? [s.slice(0, i), s.slice(i + 1)] : [s, ""];
        }))
      : undefined;
    if (!cmdOpts.function || !variableTypes) {
      console.error(JSON.stringify({ status: "error", error: "--function and at least one --field var=type are required" }));
      process.exit(1);
    }
    try {
      await cmds.cmdBatchVariableTypes(bridge, {
        format: opts.format,
        function: cmdOpts.function,
        variableTypes,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("batch-apply-documentation <target>")
  .description(
    "Apply a full documentation bundle to one function (address) in a single " +
    "transaction: optional name + plate/pre/eol/post comments + signature. Absorbs " +
    "bethington batch_apply_documentation (goto step omitted — headless)."
  )
  .option("--name <n>", "New function name")
  .option("--plate-comment <t>", "Plate comment text")
  .option("--pre-comment <t>", "Pre-comment text")
  .option("--eol-comment <t>", "End-of-line comment text")
  .option("--post-comment <t>", "Post-comment text")
  .option("--signature <s>", "Function signature/prototype (e.g. 'int main(int argc, char **argv)')")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdBatchApplyDocumentation(bridge, {
        format: opts.format,
        target,
        name: opts.name,
        plateComment: opts.plateComment,
        preComment: opts.preComment,
        eolComment: opts.eolComment,
        postComment: opts.postComment,
        signature: opts.signature,
      });
    } finally { await bridge.stop(); }
  });

// ===== Phase 14h: project management (list/create/delete .gpr projects) =====

program
  .command("project-management [operation]")
  .description(
    "List/create/delete Ghidra projects (.gpr) on disk. Operations: list | create | delete. " +
    "Default operation: list. list: --search-dir (default $HOME, recursive up to depth 3). " +
    "create: --parent-dir + --name. delete: --path (path to .gpr file or project dir). " +
    "Absorbs bethington /list_projects, /create_project, /delete_project. " +
    "To open a *secondary* project and load programs from it without restarting the JVM, " +
    "use `host-lifecycle` (open_project / load_program_from_project)."
  )
  .option("--search-dir <d>", "Directory to scan for .gpr (list)")
  .option("--parent-dir <d>", "Parent directory for the new project (create)")
  .option("--name <n>", "Project name (create)")
  .option("--path <p>", "Path to .gpr file or project dir (delete)")
  .action(async (operation: string = "list") => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdProjectManagement(bridge, operation, {
        format: opts.format,
        searchDir: opts.searchDir,
        parentDir: opts.parentDir,
        name: opts.name,
        path: opts.path,
      });
    } finally { await bridge.stop(); }
  });

program
  .command("host-lifecycle [operation]")
  .description(
    "Host / secondary-project lifecycle (bethington open_project / close_project / " +
    "load_program_from_project / exit_ghidra). Default operation: status. " +
    "open_project: --path (.gpr or project dir) opens a *secondary* project without replacing " +
    "the bridge's bound --project. load_program_from_project: --path (program path within the " +
    "project, e.g. /prog) returns a read-only snapshot of another binary's metadata. " +
    "close_project: release the secondary project. exit_ghidra: force-exit the JVM (vs shutdown " +
    "which saves first)."
  )
  .option("--path <p>", "Project path (open_project: .gpr/dir) or program path (load_program_from_project)")
  .action(async (operation: string = "status", options: any = {}) => {
    const opts = mergeOpts(program.opts(), options);
    const bridge = await getBridge(opts);
    try {
      await cmds.cmdHostLifecycle(bridge, operation, { format: opts.format, path: opts.path });
    } finally { await bridge.stop(); }
  });

// ===== Phase 14: mrphrazer unique capabilities (13 commands) =====

program
  .command("decomp-ast <target>")
  .description("Structured decompiler Clang AST tree for a function (address or name)")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompAst(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("decomp-tokens <target>")
  .description("Decompiler C-code token markup tree for a function")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompTokens(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("decomp-high-summary <target>")
  .description("High-function summary: local/global symbols, basic blocks, jump tables")
  .action(async (target: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDecompHighFunctionSummary(bridge, target, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-equates")
  .description("List equates; filter by --name or --address (with optional --operand-index)")
  .option("--name <n>", "filter by equate name")
  .option("--address <a>", "filter by address")
  .option("--operand-index <n>", "operand index (with --address)", (v) => parseInt(v, 10))
  .option("--offset <n>", "pagination offset", (v) => parseInt(v, 10))
  .option("--limit <n>", "pagination limit", (v) => parseInt(v, 10))
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListEquates(bridge, { name: cmdOpts.name, address: cmdOpts.address, operandIndex: cmdOpts.operandIndex, offset: cmdOpts.offset, limit: cmdOpts.limit, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("delete-equate <name>")
  .description("Delete an equate, or remove one address reference (--address)")
  .option("--address <a>", "remove only the reference at this address")
  .option("--operand-index <n>", "operand index (with --address)", (v) => parseInt(v, 10))
  .action(async (name: string, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdDeleteEquate(bridge, name, { address: cmdOpts.address, operandIndex: cmdOpts.operandIndex, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("clear-equates-range <start>")
  .description("Remove all equate references in an address range")
  .option("--end <a>", "range end address")
  .option("--length <n>", "range length (alternative to --end)", (v) => parseInt(v, 10))
  .action(async (start: string, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdClearEquatesRange(bridge, start, { end: cmdOpts.end, length: cmdOpts.length, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("create-external-library <name>")
  .description("Create an external library symbol")
  .action(async (name: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateExternalLibrary(bridge, name, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("set-external-library-path <name> <path>")
  .description("Set the filesystem path associated with an external library")
  .action(async (name: string, path: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdSetExternalLibraryPath(bridge, name, path, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("create-external-location <library>")
  .description("Create an external location in a library (needs --label and/or --address)")
  .option("--label <l>", "external label")
  .option("--address <a>", "external memory address")
  .action(async (library: string, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateExternalLocation(bridge, library, { label: cmdOpts.label, address: cmdOpts.address, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("create-external-function <library> <name>")
  .description("Create an external function in a library")
  .option("--address <a>", "external memory address")
  .action(async (library: string, name: string, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdCreateExternalFunction(bridge, library, name, { address: cmdOpts.address, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("list-external-entrypoints")
  .description("List external entry point addresses")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdListExternalEntrypoints(bridge, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("add-external-entrypoint <address>")
  .description("Add an external entry point at an address")
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdAddExternalEntrypoint(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("remove-external-entrypoint <address>")
  .description("Remove an external entry point at an address")
  .action(async (address: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdRemoveExternalEntrypoint(bridge, address, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

// ===== Phase 14b: async analysis tasks (mrphrazer task_*) =====

program
  .command("task-analysis-update")
  .description("Submit a background analysis job (server/session mode); returns task_id")
  .option("--force", "force re-analysis of the whole program")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTaskAnalysisUpdate(bridge, { force: cmdOpts.force, format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("task-status <task_id>")
  .description("Poll the status of a background task")
  .action(async (taskId: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTaskStatus(bridge, taskId, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("task-result <task_id>")
  .description("Fetch the result of a completed/failed/cancelled task")
  .action(async (taskId: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTaskResult(bridge, taskId, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program
  .command("task-cancel <task_id>")
  .description("Request cancellation of a running background task")
  .action(async (taskId: string) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    try { await cmds.cmdTaskCancel(bridge, taskId, { format: opts.format }); }
    finally { await bridge.stop(); }
  });

program.parse();