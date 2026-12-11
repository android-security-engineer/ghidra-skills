import { BridgeClient } from "./bridge.js";

function output(data: unknown, format: string = "json"): void {
  if (format === "pretty") {
    console.log(JSON.stringify(data, null, 2));
  } else {
    console.log(JSON.stringify(data));
  }
}

/**
 * Parse a JSON string passed on the command line. On a malformed input this
 * prints a clean `{status:"error",code:"invalid_json",...}` line (in the
 * requested format) and exits 1 — instead of letting the bare `JSON.parse`
 * throw an uncaught SyntaxError that prints a Node stack trace and crashes the
 * process mid-action. Every command that accepts a `<json>` positional or
 * repeatable JSON option should route the raw string through this helper.
 *
 * `argName` is the option/positional name shown in the error (e.g. "targets").
 */
function parseJsonArg(argName: string, raw: string, format: string = "json"): unknown {
  try {
    return JSON.parse(raw);
  } catch (e) {
    output({ status: "error", code: "invalid_json", arg: argName, message: `Invalid JSON for <${argName}>: ${(e as Error).message}` }, format);
    process.exit(1);
  }
}


export async function cmdSummary(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "summary" });
  output(result, opts.format);
}

export async function cmdFunctionList(
  bridge: BridgeClient,
  opts: { limit: number; offset: number; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "function_list",
    limit: opts.limit,
    offset: opts.offset,
  });
  output(result, opts.format);
}

export async function cmdDecompile(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "decompile", target });
  output(result, opts.format);
}

export async function cmdDisassemble(
  bridge: BridgeClient,
  target: string,
  opts: { count: number; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "disassemble",
    target,
    count: opts.count,
  });
  output(result, opts.format);
}

export async function cmdStrings(
  bridge: BridgeClient,
  opts: { limit: number; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "strings_list",
    limit: opts.limit,
  });
  output(result, opts.format);
}

export async function cmdSymbols(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "symbol_list" });
  output(result, opts.format);
}

export async function cmdXrefTo(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "xref_to", address });
  output(result, opts.format);
}

export async function cmdXrefFrom(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "xref_from", address });
  output(result, opts.format);
}

export async function cmdMemoryMap(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "memory_map" });
  output(result, opts.format);
}

export async function cmdMemoryRead(
  bridge: BridgeClient,
  address: string,
  opts: { size: number; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "memory_read",
    address,
    size: opts.size,
  });
  output(result, opts.format);
}

export async function cmdImports(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "imports_list" });
  output(result, opts.format);
}

export async function cmdExports(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "exports_list" });
  output(result, opts.format);
}

export async function cmdTypes(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "type_list" });
  output(result, opts.format);
}

export async function cmdTypeGet(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "type_get", name });
  output(result, opts.format);
}

export async function cmdComments(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "comment_list" });
  output(result, opts.format);
}

export async function cmdGraphCallers(
  bridge: BridgeClient,
  func: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "graph_callers",
    function: func,
  });
  output(result, opts.format);
}

export async function cmdGraphCallees(
  bridge: BridgeClient,
  func: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "graph_callees",
    function: func,
  });
  output(result, opts.format);
}

// --- Write Operations ---

export async function cmdFunctionRename(
  bridge: BridgeClient,
  target: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "function_rename",
    target,
    new_name: newName,
  });
  output(result, opts.format);
}

export async function cmdCommentSet(
  bridge: BridgeClient,
  address: string,
  commentType: string,
  text: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "comment_set",
    address,
    comment_type: commentType,
    text,
  });
  output(result, opts.format);
}

export async function cmdCommentRemove(
  bridge: BridgeClient,
  address: string,
  commentType: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "comment_remove",
    address,
    comment_type: commentType,
  });
  output(result, opts.format);
}

export async function cmdTypeCreateStruct(
  bridge: BridgeClient,
  name: string,
  fields: Array<{ name: string; type: string; offset?: number }>,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "type_create_struct",
    name,
    fields,
  });
  output(result, opts.format);
}

export async function cmdTypeCreateEnum(
  bridge: BridgeClient,
  name: string,
  values: Array<{ name: string; value: number }>,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "type_create_enum",
    name,
    values,
  });
  output(result, opts.format);
}

export async function cmdTypeCreateTypedef(
  bridge: BridgeClient,
  name: string,
  baseType: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "type_create_typedef",
    name,
    base_type: baseType,
  });
  output(result, opts.format);
}

export async function cmdDataDefine(
  bridge: BridgeClient,
  address: string,
  dataType: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "data_define",
    address,
    data_type: dataType,
  });
  output(result, opts.format);
}

// --- Search Operations ---

export async function cmdSearchBytes(
  bridge: BridgeClient,
  pattern: string,
  opts: { limit: number; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "search_bytes",
    pattern,
    limit: opts.limit,
  });
  output(result, opts.format);
}

export async function cmdSearchStrings(
  bridge: BridgeClient,
  regex: string,
  opts: { limit: number; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "search_strings",
    regex,
    limit: opts.limit,
  });
  output(result, opts.format);
}

export async function cmdSearchInstructions(
  bridge: BridgeClient,
  regex: string,
  opts: { limit: number; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "search_instructions",
    regex,
    limit: opts.limit,
  });
  output(result, opts.format);
}
export async function cmdSave(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({ action: "save" });
  output(result, opts.format);
}

// --- P1: function / variable / label / data editing ---

export async function cmdFunctionSearch(
  bridge: BridgeClient,
  query: string,
  opts: { limit: number; caseSensitive?: boolean; format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "function_search",
    query,
    limit: opts.limit,
    case_sensitive: opts.caseSensitive ?? false,
  });
  output(result, opts.format);
}

export async function cmdFunctionVariables(
  bridge: BridgeClient,
  func: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "function_variables",
    function: func,
  });
  output(result, opts.format);
}

export async function cmdFunctionSetPrototype(
  bridge: BridgeClient,
  target: string,
  prototype: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "function_set_prototype",
    target,
    prototype,
  });
  output(result, opts.format);
}

export async function cmdVariableRename(
  bridge: BridgeClient,
  func: string,
  oldName: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "variable_rename",
    function: func,
    old_name: oldName,
    new_name: newName,
  });
  output(result, opts.format);
}

export async function cmdLabelCreate(
  bridge: BridgeClient,
  address: string,
  name: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "label_create",
    address,
    name,
  });
  output(result, opts.format);
}

export async function cmdLabelRename(
  bridge: BridgeClient,
  address: string,
  oldName: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "label_rename",
    address,
    old_name: oldName,
    new_name: newName,
  });
  output(result, opts.format);
}

export async function cmdLabelDelete(
  bridge: BridgeClient,
  address: string,
  name: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "label_delete",
    address,
    name,
  });
  output(result, opts.format);
}

export async function cmdDataRename(
  bridge: BridgeClient,
  address: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "data_rename",
    address,
    new_name: newName,
  });
  output(result, opts.format);
}

export async function cmdStructAddField(
  bridge: BridgeClient,
  name: string,
  fieldName: string,
  fieldType: string,
  opts: { offset?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = {
    action: "type_struct_add_field",
    name,
    field_name: fieldName,
    field_type: fieldType,
  };
  if (opts.offset !== undefined) req.offset = opts.offset;
  const result = await bridge.sendCommand(req);
  output(result, opts.format);
}

// --- P1 (cont.) + Phase 2/3/4 ---

export async function cmdFunctionPcode(
  bridge: BridgeClient,
  func: string,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "function_pcode", function: func };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdListNamespaces(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "list_namespaces" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdListClasses(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "list_classes" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdListGlobals(
  bridge: BridgeClient,
  opts: { limit?: number; filter?: string; typeFilter?: string; minXrefs?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "list_globals" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  if (opts.filter !== undefined) req.filter = opts.filter;
  if (opts.typeFilter !== undefined) req.type_filter = opts.typeFilter;
  if (opts.minXrefs !== undefined) req.min_xrefs = opts.minXrefs;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdListDataItems(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "list_data_items" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdStructLayout(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "struct_layout", name }), opts.format);
}

export async function cmdTypeSize(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "type_size", name }), opts.format);
}

export async function cmdEnumValues(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "enum_values", name }), opts.format);
}

export async function cmdMetadata(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "metadata" }), opts.format);
}

export async function cmdEntryPoints(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "entry_points" }), opts.format);
}

export async function cmdFunctionCount(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "function_count" }), opts.format);
}

export async function cmdBookmarkList(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "bookmark_list" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdDetectCryptoConstants(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "detect_crypto_constants" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdDetectMalwareBehaviors(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "detect_malware_behaviors" }), opts.format);
}

export async function cmdFindAntiAnalysis(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "find_anti_analysis_techniques" }), opts.format);
}

export async function cmdExtractIocs(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "extract_iocs_with_context" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdBatchDecompile(
  bridge: BridgeClient,
  targets: string[],
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_decompile", targets }), opts.format);
}

export async function cmdVariableSetType(
  bridge: BridgeClient,
  func: string,
  variableName: string,
  newType: string,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({
      action: "variable_set_type",
      function: func,
      variable_name: variableName,
      new_type: newType,
    }),
    opts.format
  );
}

export async function cmdFunctionSetNoReturn(
  bridge: BridgeClient,
  target: string,
  opts: { noReturn?: boolean; format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({
      action: "function_set_no_return",
      target,
      no_return: opts.noReturn !== false,
    }),
    opts.format
  );
}

export async function cmdRenameOrLabel(
  bridge: BridgeClient,
  address: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "rename_or_label", address, new_name: newName }),
    opts.format
  );
}

export async function cmdStructModifyField(
  bridge: BridgeClient,
  name: string,
  fieldName: string,
  opts: { newType?: string; newName?: string; format: string }
): Promise<void> {
  const req: Record<string, unknown> = {
    action: "struct_modify_field",
    name,
    field_name: fieldName,
  };
  if (opts.newType !== undefined) req.new_type = opts.newType;
  if (opts.newName !== undefined) req.new_name = opts.newName;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdStructRemoveField(
  bridge: BridgeClient,
  name: string,
  fieldName: string,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "struct_remove_field", name, field_name: fieldName }),
    opts.format
  );
}

export async function cmdStructResize(
  bridge: BridgeClient,
  name: string,
  newSize: number,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "struct_resize", name, new_size: newSize }),
    opts.format
  );
}

export async function cmdTypeCreateUnion(
  bridge: BridgeClient,
  name: string,
  fields: unknown[],
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "type_create_union", name, fields }), opts.format);
}

export async function cmdTypeCreateArray(
  bridge: BridgeClient,
  baseType: string,
  length: number,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "type_create_array", base_type: baseType, length }),
    opts.format
  );
}

export async function cmdTypeCreatePointer(
  bridge: BridgeClient,
  baseType: string,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "type_create_pointer", base_type: baseType }),
    opts.format
  );
}

export async function cmdTypeDelete(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "type_delete", name }), opts.format);
}

export async function cmdTypeApply(
  bridge: BridgeClient,
  address: string,
  typeName: string,
  opts: { clearExisting?: boolean; format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({
      action: "type_apply",
      address,
      type_name: typeName,
      clear_existing: opts.clearExisting !== false,
    }),
    opts.format
  );
}

export async function cmdBookmarkSet(
  bridge: BridgeClient,
  address: string,
  opts: { category?: string; comment?: string; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "bookmark_set", address };
  if (opts.category !== undefined) req.category = opts.category;
  if (opts.comment !== undefined) req.comment = opts.comment;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdRunAnalysis(
  bridge: BridgeClient,
  opts: { force?: boolean; format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "run_analysis", force: opts.force === true }),
    opts.format
  );
}

export async function cmdBatchSetComments(
  bridge: BridgeClient,
  items: unknown[],
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_set_comments", items }), opts.format);
}

export async function cmdBatchRenameVariables(
  bridge: BridgeClient,
  func: string,
  renames: unknown[],
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "batch_rename_variables", function: func, renames }),
    opts.format
  );
}

export async function cmdBatchCreateLabels(
  bridge: BridgeClient,
  labels: unknown[],
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_create_labels", labels }), opts.format);
}

// --- Phase 3 (cont.): structural / similarity / emulation / utility ---

export async function cmdAnalyzeCallGraph(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "analyze_call_graph" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdFindDeadCode(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "find_dead_code" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdFindCodeGaps(
  bridge: BridgeClient,
  opts: { limit?: number; minGap?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "find_code_gaps" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  if (opts.minGap !== undefined) req.min_gap = opts.minGap;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdFindNextUndefinedFunction(
  bridge: BridgeClient,
  opts: { start?: string; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "find_next_undefined_function" };
  if (opts.start !== undefined) req.start = opts.start;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdDiffFunctions(
  bridge: BridgeClient,
  a: string,
  b: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "diff_functions", a, b }), opts.format);
}

export async function cmdFindSimilarFunctions(
  bridge: BridgeClient,
  target: string,
  opts: { threshold?: number; limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "find_similar_functions", target };
  if (opts.threshold !== undefined) req.threshold = opts.threshold;
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdEmulateFunction(
  bridge: BridgeClient,
  start: string,
  opts: {
    stop?: string;
    maxSteps?: number;
    registers?: Record<string, string>;
    readRegisters?: string[];
    format: string;
  }
): Promise<void> {
  const req: Record<string, unknown> = { action: "emulate_function", start };
  if (opts.stop !== undefined) req.stop = opts.stop;
  if (opts.maxSteps !== undefined) req.max_steps = opts.maxSteps;
  if (opts.registers !== undefined) req.registers = opts.registers;
  if (opts.readRegisters !== undefined) req.read_registers = opts.readRegisters;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdConvertNumber(
  bridge: BridgeClient,
  value: string,
  opts: { bits?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "convert_number", value };
  if (opts.bits !== undefined) req.bits = opts.bits;
  output(await bridge.sendCommand(req), opts.format);
}

// --- Function tags / bookmarks ---

export async function cmdListFunctionTags(
  bridge: BridgeClient,
  func: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "function_tags", function: func }), opts.format);
}

export async function cmdAddFunctionTag(
  bridge: BridgeClient,
  func: string,
  tag: string,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "add_function_tag", function: func, tag }),
    opts.format
  );
}

export async function cmdRemoveFunctionTag(
  bridge: BridgeClient,
  func: string,
  tag: string,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "remove_function_tag", function: func, tag }),
    opts.format
  );
}

export async function cmdDeleteBookmark(
  bridge: BridgeClient,
  address: string,
  opts: { category?: string; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "delete_bookmark", address };
  if (opts.category !== undefined) req.category = opts.category;
  output(await bridge.sendCommand(req), opts.format);
}

// --- Patching / code manipulation ---

export async function cmdPatchBytes(
  bridge: BridgeClient,
  address: string,
  bytes: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "patch_bytes", address, bytes }), opts.format);
}

export async function cmdAssemble(
  bridge: BridgeClient,
  address: string,
  instruction: string,
  opts: { format: string }
): Promise<void> {
  output(
    await bridge.sendCommand({ action: "assemble", address, instruction }),
    opts.format
  );
}

export async function cmdDisassembleAt(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "disassemble_at", address }), opts.format);
}

export async function cmdClearCode(
  bridge: BridgeClient,
  address: string,
  opts: { length?: number; end?: string; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "clear_code", address };
  if (opts.length !== undefined) req.length = opts.length;
  if (opts.end !== undefined) req.end = opts.end;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdSetEquate(
  bridge: BridgeClient,
  address: string,
  name: string,
  value: number,
  opts: { opIndex?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "set_equate", address, name, value };
  if (opts.opIndex !== undefined) req.op_index = opts.opIndex;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdGetData(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_data", address }), opts.format);
}

// --- Android / JNI analysis + stack strings (read-only) ---

export async function cmdFindJniFunctions(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "find_jni_functions" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdFindRegisterNatives(
  bridge: BridgeClient,
  opts: { limit?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "find_register_natives" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  output(await bridge.sendCommand(req), opts.format);
}

export async function cmdFindStackStrings(
  bridge: BridgeClient,
  opts: { limit?: number; minLength?: number; format: string }
): Promise<void> {
  const req: Record<string, unknown> = { action: "find_stack_strings" };
  if (opts.limit !== undefined) req.limit = opts.limit;
  if (opts.minLength !== undefined) req.min_length = opts.minLength;
  output(await bridge.sendCommand(req), opts.format);
}

// --- GUI-only operations (require GhidraAiGuiPlugin running in GUI) ---

export async function cmdCurrentAddress(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_current_address" }), opts.format);
}

export async function cmdCurrentFunction(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_current_function" }), opts.format);
}

export async function cmdCurrentSelection(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_current_selection" }), opts.format);
}

export async function cmdCurrentHighlight(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_current_highlight" }), opts.format);
}

export async function cmdGotoAddress(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "goto_address", address }), opts.format);
}

export async function cmdSetSelection(
  bridge: BridgeClient,
  start: string,
  end: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_selection", start, end }), opts.format);
}

export async function cmdListOpenPrograms(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_open_programs" }), opts.format);
}

// ------------------------------------------------------------------
// Phase 8: incremental capability expansion
// ------------------------------------------------------------------

export async function cmdCreateFunction(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "create_function", address }), opts.format);
}

export async function cmdDeleteFunction(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "delete_function", target }), opts.format);
}

export async function cmdSetImageBase(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_image_base", address }), opts.format);
}

export async function cmdAddMemoryReference(
  bridge: BridgeClient,
  from: string,
  to: string,
  opts: { format: string; type: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "add_memory_reference", from, to, type: opts.type }), opts.format);
}

export async function cmdRemoveMemoryReference(
  bridge: BridgeClient,
  from: string,
  to: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "remove_memory_reference", from, to }), opts.format);
}

// Phase 14h — unified reference creation (memory/stack/register/external). Absorbs mrphrazer
// reference_create_external/register/stack; `memory` mirrors add_memory_reference.
export async function cmdReferenceCreate(
  bridge: BridgeClient,
  operation: string,
  opts: {
    format: string;
    from: string;
    to?: string;
    stackOffset?: number;
    register?: string;
    library?: string;
    label?: string;
    externalAddress?: string;
    type?: string;
    operandIndex?: number;
    sourceType?: string;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "reference_create", operation, from: opts.from };
  if (opts.to) cmd.to = opts.to;
  if (opts.stackOffset !== undefined) cmd.stack_offset = opts.stackOffset;
  if (opts.register) cmd.register = opts.register;
  if (opts.library) cmd.library = opts.library;
  if (opts.label) cmd.label = opts.label;
  if (opts.externalAddress) cmd.external_address = opts.externalAddress;
  if (opts.type) cmd.type = opts.type;
  if (opts.operandIndex !== undefined) cmd.operand_index = opts.operandIndex;
  if (opts.sourceType) cmd.source_type = opts.sourceType;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdGetFunctionSignature(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_signature", target }), opts.format);
}

export async function cmdGetFunctionByAddress(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_by_address", address }), opts.format);
}

export async function cmdGetPlateComment(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_plate_comment", address }), opts.format);
}

export async function cmdAnalysisStatus(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analysis_status" }), opts.format);
}

export async function cmdListAnalyzers(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_analyzers" }), opts.format);
}

export async function cmdListCallingConventions(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_calling_conventions" }), opts.format);
}

export async function cmdListClassMembers(
  bridge: BridgeClient,
  className: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_class_members", class: className }), opts.format);
}

export async function cmdListExternalLocations(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_external_locations" }), opts.format);
}

export async function cmdListScripts(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_scripts" }), opts.format);
}

export async function cmdGetAddressSpaces(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_address_spaces" }), opts.format);
}

export async function cmdGetAssemblyContext(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_assembly_context", address }), opts.format);
}

export async function cmdGetFunctionHash(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_hash", target }), opts.format);
}

export async function cmdGetFunctionLabels(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_labels", target }), opts.format);
}

export async function cmdGetValidDataTypes(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_valid_data_types", address }), opts.format);
}

export async function cmdValidateDataType(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "validate_data_type", name }), opts.format);
}

export async function cmdValidateFunctionPrototype(
  bridge: BridgeClient,
  prototype: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "validate_function_prototype", prototype }), opts.format);
}

export async function cmdClearInstructionFlowOverride(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "clear_instruction_flow_override", address }), opts.format);
}

export async function cmdBatchAddFunctionTags(
  bridge: BridgeClient,
  tag: string,
  targets: string[],
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_add_function_tags", tag, targets }), opts.format);
}

export async function cmdBatchDeleteLabels(
  bridge: BridgeClient,
  items: string[],
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_delete_labels", items }), opts.format);
}

export async function cmdBatchRemoveFunctionTags(
  bridge: BridgeClient,
  tag: string,
  targets: string[],
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_remove_function_tags", tag, targets }), opts.format);
}

export async function cmdCanRenameAt(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "can_rename_at", address }), opts.format);
}

export async function cmdCreateDataTypeCategory(
  bridge: BridgeClient,
  path: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "create_data_type_category", path }), opts.format);
}

export async function cmdListDataTypeCategories(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_data_type_categories" }), opts.format);
}

export async function cmdMoveDataTypeToCategory(
  bridge: BridgeClient,
  name: string,
  category: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "move_data_type_to_category", name, category }), opts.format);
}

export async function cmdCloneDataType(
  bridge: BridgeClient,
  name: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "clone_data_type", name, new_name: newName }), opts.format);
}

export async function cmdImportDataTypes(
  bridge: BridgeClient,
  path: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "import_data_types", path }), opts.format);
}

export async function cmdGetExternalLocation(
  bridge: BridgeClient,
  opts: { format: string; library?: string; label?: string }
): Promise<void> {
  const params: Record<string, string> = { action: "get_external_location" };
  if (opts.library) params.library = opts.library;
  if (opts.label) params.label = opts.label;
  output(await bridge.sendCommand(params), opts.format);
}

export async function cmdCreateMemoryBlock(
  bridge: BridgeClient,
  name: string,
  address: string,
  length: number,
  opts: { format: string; type: string; fill?: string }
): Promise<void> {
  const params: Record<string, unknown> = { action: "create_memory_block", name, address, length, type: opts.type };
  if (opts.fill) params.fill = opts.fill;
  output(await bridge.sendCommand(params), opts.format);
}

export async function cmdForceDecompile(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "force_decompile", target }), opts.format);
}

// ------------------------------------------------------------------
// Phase 8: GUI-only actions (require --gui mode)
// ------------------------------------------------------------------

export async function cmdOpenProgram(
  bridge: BridgeClient,
  path: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "open_program", path }), opts.format);
}

export async function cmdCloseProgram(
  bridge: BridgeClient,
  opts: { format: string; name?: string; save?: boolean }
): Promise<void> {
  const params: Record<string, unknown> = { action: "close_program" };
  if (opts.name) params.name = opts.name;
  if (opts.save) params.save = true;
  output(await bridge.sendCommand(params), opts.format);
}

export async function cmdSwitchProgram(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "switch_program", name }), opts.format);
}

export async function cmdSaveAllPrograms(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "save_all_programs" }), opts.format);
}

export async function cmdGetCurrentProgramInfo(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_current_program_info" }), opts.format);
}

export async function cmdImportFile(
  bridge: BridgeClient,
  filePath: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "import_file", file_path: filePath }), opts.format);
}

export async function cmdListProjectFiles(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_project_files" }), opts.format);
}

export async function cmdCreateProjectFolder(
  bridge: BridgeClient,
  path: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "create_project_folder", path }), opts.format);
}

export async function cmdDeleteProjectFile(
  bridge: BridgeClient,
  path: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "delete_project_file", path }), opts.format);
}

export async function cmdRunGhidraScript(
  bridge: BridgeClient,
  scriptName: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "run_ghidra_script", script_name: scriptName }), opts.format);
}

export async function cmdSetFunctionTagComment(
  bridge: BridgeClient,
  func: string,
  tag: string,
  comment: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_function_tag_comment", function: func, tag, comment }), opts.format);
}

export async function cmdSetFunctionThisType(
  bridge: BridgeClient,
  func: string,
  thisType: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_function_this_type", function: func, this_type: thisType }), opts.format);
}

export async function cmdGetFunctionDocumentation(
  bridge: BridgeClient,
  func: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_documentation", function: func }), opts.format);
}

export async function cmdClearFunctionComments(
  bridge: BridgeClient,
  func: string,
  opts: { format: string; commentType?: string }
): Promise<void> {
  const params: Record<string, unknown> = { action: "clear_function_comments", function: func };
  if (opts.commentType) params.comment_type = opts.commentType;
  output(await bridge.sendCommand(params), opts.format);
}

// ------------------------------------------------------------------
// Phase 8b: value-added actions from vendor reference analysis
// ------------------------------------------------------------------

export async function cmdAnalyzeControlFlow(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analyze_control_flow", target }), opts.format);
}

export async function cmdDetectArrayBounds(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "detect_array_bounds", address }), opts.format);
}

export async function cmdGetFunctionJumpTargets(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_jump_targets", target }), opts.format);
}

export async function cmdInspectMemoryContent(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; length: number; detectStrings: boolean }
): Promise<void> {
  output(await bridge.sendCommand({ action: "inspect_memory_content", address, length: opts.length, detect_strings: opts.detectStrings }), opts.format);
}

export async function cmdListFunctionsEnhanced(
  bridge: BridgeClient,
  opts: { format: string; limit: number; offset: number; filter?: string; sort: string }
): Promise<void> {
  const params: Record<string, unknown> = { action: "list_functions_enhanced", limit: opts.limit, offset: opts.offset, sort: opts.sort };
  if (opts.filter) params.filter = opts.filter;
  output(await bridge.sendCommand(params), opts.format);
}

export async function cmdRenameFunctionByAddress(
  bridge: BridgeClient,
  address: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "rename_function_by_address", address, new_name: newName }), opts.format);
}

export async function cmdRenameGlobalVariable(
  bridge: BridgeClient,
  address: string,
  newName: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "rename_global_variable", address, new_name: newName }), opts.format);
}

export async function cmdSearchDataTypes(
  bridge: BridgeClient,
  query: string,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "search_data_types", query, limit: opts.limit }), opts.format);
}

export async function cmdSuggestFieldNames(
  bridge: BridgeClient,
  type: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "suggest_field_names", type }), opts.format);
}

export async function cmdGetFieldAccessContext(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; fieldOffset: number; numExamples: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_field_access_context", address, field_offset: opts.fieldOffset, num_examples: opts.numExamples }), opts.format);
}

// ------------------------------------------------------------------
// Phase 8c: deeper vendor integration — 16 more actions
// ------------------------------------------------------------------

export async function cmdAnalyzeDataflow(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analyze_dataflow", target }), opts.format);
}

export async function cmdGetLanguageMetadata(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_language_metadata" }), opts.format);
}

export async function cmdFindFunctionsByString(
  bridge: BridgeClient,
  query: string,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "find_functions_by_string", query, limit: opts.limit }), opts.format);
}

export async function cmdRenameExternalLocation(
  bridge: BridgeClient,
  oldLabel: string,
  newLabel: string,
  opts: { format: string; library?: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "rename_external_location", old_label: oldLabel, new_label: newLabel, library: opts.library }), opts.format);
}

export async function cmdSetVariableStorage(
  bridge: BridgeClient,
  func: string,
  variable: string,
  storage: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_variable_storage", function: func, variable, storage }), opts.format);
}

export async function cmdBatchRenameFunctionComponents(
  bridge: BridgeClient,
  func: string,
  renames: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_rename_function_components", function: func, renames: parseJsonArg("renames", renames, opts.format) }), opts.format);
}

export async function cmdSearchFunctionsByTag(
  bridge: BridgeClient,
  tag: string,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "search_functions_by_tag", tag, limit: opts.limit }), opts.format);
}

export async function cmdSearchFunctionsEnhanced(
  bridge: BridgeClient,
  opts: { format: string; name?: string; tag?: string; returnType?: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "search_functions_enhanced", name: opts.name, tag: opts.tag, return_type: opts.returnType, limit: opts.limit }), opts.format);
}

export async function cmdGetFullCallGraph(
  bridge: BridgeClient,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_full_call_graph", limit: opts.limit }), opts.format);
}

export async function cmdAnalyzeApiCallChains(
  bridge: BridgeClient,
  api: string,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analyze_api_call_chains", api, limit: opts.limit }), opts.format);
}

export async function cmdAuditGlobal(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "audit_global", address }), opts.format);
}

export async function cmdAuditGlobalsInFunction(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "audit_globals_in_function", target }), opts.format);
}

export async function cmdGetFunctionCallGraph(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_call_graph", target }), opts.format);
}

export async function cmdEmbedStructField(
  bridge: BridgeClient,
  name: string,
  fieldName: string,
  fieldType: string,
  opts: { format: string; offset?: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "embed_struct_field", name, field_name: fieldName, field_type: fieldType, offset: opts.offset }), opts.format);
}

export async function cmdRecreateStruct(
  bridge: BridgeClient,
  address: string,
  name: string,
  size: number,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "recreate_struct", address, name, size }), opts.format);
}

export async function cmdListDataItemsByXrefs(
  bridge: BridgeClient,
  opts: { format: string; limit: number; minRefs: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_data_items_by_xrefs", limit: opts.limit, min_refs: opts.minRefs }), opts.format);
}

// ------------------------------------------------------------------
// Phase 8d: final vendor integration — 9 more actions
// ------------------------------------------------------------------

export async function cmdAnalyzeDataRegion(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; length: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analyze_data_region", address, length: opts.length }), opts.format);
}

export async function cmdAnalyzeStructFieldUsage(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analyze_struct_field_usage", name }), opts.format);
}

export async function cmdApplyDataClassification(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; length: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "apply_data_classification", address, length: opts.length }), opts.format);
}

export async function cmdFindUndocumentedByString(
  bridge: BridgeClient,
  query: string,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "find_undocumented_by_string", query, limit: opts.limit }), opts.format);
}

export async function cmdGetBulkFunctionHashes(
  bridge: BridgeClient,
  targets: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_bulk_function_hashes", targets: parseJsonArg("targets", targets, opts.format) }), opts.format);
}

export async function cmdGetBulkXrefs(
  bridge: BridgeClient,
  addresses: string,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_bulk_xrefs", addresses: parseJsonArg("addresses", addresses, opts.format), limit: opts.limit }), opts.format);
}

export async function cmdResolveDuplicateType(
  bridge: BridgeClient,
  name: string,
  opts: { format: string; strategy: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "resolve_duplicate_type", name, strategy: opts.strategy }), opts.format);
}

export async function cmdSetGlobal(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; dataType?: string; value?: string; name?: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_global", address, data_type: opts.dataType, value: opts.value, name: opts.name }), opts.format);
}

export async function cmdEmulateHashBatch(
  bridge: BridgeClient,
  targets: string,
  opts: { format: string; maxSteps: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "emulate_hash_batch", targets: parseJsonArg("targets", targets, opts.format), max_steps: opts.maxSteps }), opts.format);
}

// ------------------------------------------------------------------
// Phase 9: Android security analysis — original capabilities
// ------------------------------------------------------------------

export async function cmdFindThunkFunctions(
  bridge: BridgeClient,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "find_thunk_functions", limit: opts.limit }), opts.format);
}

export async function cmdFindVtables(
  bridge: BridgeClient,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "find_vtables", limit: opts.limit }), opts.format);
}

export async function cmdFindSwitchTables(
  bridge: BridgeClient,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "find_switch_tables", limit: opts.limit }), opts.format);
}

export async function cmdIdentifyCryptoImports(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "identify_crypto_imports" }), opts.format);
}

// ------------------------------------------------------------------
// Phase 10: bethington gap closure — 17 headless + 4 GUI-only actions
// ------------------------------------------------------------------

export async function cmdAnalyzeForDocumentation(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analyze_for_documentation", target }), opts.format);
}

export async function cmdAnalyzeFunctionComplete(
  bridge: BridgeClient,
  target: string,
  opts: { format: string; includeXrefs: boolean; includeCallees: boolean; includeCallers: boolean; includeDisasm: boolean; includeVariables: boolean; includeCompleteness: boolean }
): Promise<void> {
  output(await bridge.sendCommand({
    action: "analyze_function_complete", target,
    include_xrefs: opts.includeXrefs, include_callees: opts.includeCallees,
    include_callers: opts.includeCallers, include_disasm: opts.includeDisasm,
    include_variables: opts.includeVariables, include_completeness: opts.includeCompleteness,
  }), opts.format);
}

export async function cmdAnalyzeFunctionCompleteness(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analyze_function_completeness", target }), opts.format);
}

export async function cmdApplyFunctionDocumentation(
  bridge: BridgeClient,
  source: string,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "apply_function_documentation", source, target }), opts.format);
}

export async function cmdBatchAnalyzeCompleteness(
  bridge: BridgeClient,
  targets: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_analyze_completeness", targets: parseJsonArg("targets", targets, opts.format) }), opts.format);
}

export async function cmdBatchStringAnchorReport(
  bridge: BridgeClient,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "batch_string_anchor_report", limit: opts.limit }), opts.format);
}

export async function cmdBulkFuzzyMatch(
  bridge: BridgeClient,
  references: string,
  opts: { format: string; threshold: number; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "bulk_fuzzy_match", references: parseJsonArg("references", references, opts.format), threshold: opts.threshold, limit: opts.limit }), opts.format);
}

export async function cmdCompareProgramsDocumentation(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "compare_programs_documentation" }), opts.format);
}

export async function cmdCreateFunctionTag(
  bridge: BridgeClient,
  name: string,
  opts: { format: string; comment: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "create_function_tag", name, comment: opts.comment }), opts.format);
}

export async function cmdDeleteFunctionTag(
  bridge: BridgeClient,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "delete_function_tag", name }), opts.format);
}

export async function cmdDisassembleFunction(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "disassemble_function", target }), opts.format);
}

export async function cmdFindSimilarFunctionsFuzzy(
  bridge: BridgeClient,
  target: string,
  opts: { format: string; threshold: number; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "find_similar_functions_fuzzy", target, threshold: opts.threshold, limit: opts.limit }), opts.format);
}

export async function cmdGetFunctionXrefs(
  bridge: BridgeClient,
  target: string,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "get_function_xrefs", target, limit: opts.limit }), opts.format);
}

export async function cmdListAllFunctionTags(
  bridge: BridgeClient,
  opts: { format: string; limit: number }
): Promise<void> {
  output(await bridge.sendCommand({ action: "list_function_tags", limit: opts.limit }), opts.format);
}

export async function cmdMergeProgramDocumentation(
  bridge: BridgeClient,
  mappings: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "merge_program_documentation", mappings: parseJsonArg("mappings", mappings, opts.format) }), opts.format);
}

export async function cmdSetParameterType(
  bridge: BridgeClient,
  target: string,
  parameterName: string,
  newType: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_parameter_type", target, parameter_name: parameterName, new_type: newType }), opts.format);
}

export async function cmdSetVariables(
  bridge: BridgeClient,
  target: string,
  variables: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "set_variables", target, variables: parseJsonArg("variables", variables, opts.format) }), opts.format);
}

// Phase 10 GUI-only commands (only available in --gui mode)

export async function cmdArchiveIngestFunction(
  bridge: BridgeClient,
  target: string,
  archive: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "archive_ingest_function", target, archive: parseJsonArg("archive", archive, opts.format) }), opts.format);
}

export async function cmdArchiveIngestProgram(
  bridge: BridgeClient,
  functions: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "archive_ingest_program", functions: parseJsonArg("functions", functions, opts.format) }), opts.format);
}

export async function cmdPromptPolicy(
  bridge: BridgeClient,
  opts: { format: string; mode: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "prompt_policy", mode: opts.mode }), opts.format);
}

export async function cmdRunScriptInline(
  bridge: BridgeClient,
  code: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "run_script_inline", code }), opts.format);
}

// ======================================================================
// Phase 11 — mrphrazer gap closure (27 high-value headless commands)
// ======================================================================

export async function cmdFunctionBasicBlocks(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "function_basic_blocks", target }), opts.format);
}

export async function cmdCfgEdges(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "cfg_edges", target }), opts.format);
}

export async function cmdCallgraphPaths(
  bridge: BridgeClient,
  from: string,
  to: string,
  opts: { format: string; maxDepth: number; maxPaths: number }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "callgraph_paths", from, to };
  if (opts.maxDepth) cmd.max_depth = opts.maxDepth;
  if (opts.maxPaths) cmd.max_paths = opts.maxPaths;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdSearchText(
  bridge: BridgeClient,
  query: string,
  opts: { format: string; maxResults: number; caseSensitive: boolean; searchIn: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "search_text", query };
  if (opts.maxResults) cmd.max_results = opts.maxResults;
  if (opts.caseSensitive) cmd.case_sensitive = opts.caseSensitive;
  if (opts.searchIn) cmd.search_in = opts.searchIn;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdSearchConstants(
  bridge: BridgeClient,
  opts: { format: string; value: number | undefined; hex: string | undefined; maxResults: number }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "search_constants" };
  if (opts.value !== undefined) cmd.value = opts.value;
  if (opts.hex) cmd.hex = opts.hex;
  if (opts.maxResults) cmd.max_results = opts.maxResults;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdTypeDefineC(
  bridge: BridgeClient,
  cDeclaration: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "type_define_c", c_declaration: cDeclaration }), opts.format);
}

export async function cmdTypeParseC(
  bridge: BridgeClient,
  cDeclaration: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "type_parse_c", c_declaration: cDeclaration }), opts.format);
}

export async function cmdDecompOverrideGet(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "decomp_override_get", target }), opts.format);
}

export async function cmdDecompOverrideSet(
  bridge: BridgeClient,
  target: string,
  opts: { format: string; callingConvention: string | undefined; returnType: string | undefined; paramTypes: string | undefined; paramNames: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "decomp_override_set", target };
  if (opts.callingConvention) cmd.calling_convention = opts.callingConvention;
  if (opts.returnType) cmd.return_type = opts.returnType;
  if (opts.paramTypes) cmd.param_types = parseJsonArg("param-types", opts.paramTypes, opts.format);
  if (opts.paramNames) cmd.param_names = parseJsonArg("param-names", opts.paramNames, opts.format);
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdDecompTraceTypeForward(
  bridge: BridgeClient,
  target: string,
  variable: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "decomp_trace_type_forward", target, variable }), opts.format);
}

export async function cmdDecompTraceTypeBackward(
  bridge: BridgeClient,
  target: string,
  variable: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "decomp_trace_type_backward", target, variable }), opts.format);
}

export async function cmdAnalysisOptionsList(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analysis_options_list" }), opts.format);
}

export async function cmdAnalysisOptionsGet(
  bridge: BridgeClient,
  opts: { format: string; analyzer: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "analysis_options_get" };
  if (opts.analyzer) cmd.analyzer = opts.analyzer;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdAnalysisOptionsSet(
  bridge: BridgeClient,
  analyzer: string,
  enabled: boolean,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "analysis_options_set", analyzer, enabled }), opts.format);
}

export async function cmdStructBitfieldAdd(
  bridge: BridgeClient,
  opts: { format: string; struct: string; fieldName: string; bitOffset: number; bitSize: number; baseType: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = {
    action: "struct_bitfield_add",
    struct: opts.struct,
    field_name: opts.fieldName,
    bit_offset: opts.bitOffset,
    bit_size: opts.bitSize,
  };
  if (opts.baseType) cmd.base_type = opts.baseType;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdStructFillFromDecompiler(
  bridge: BridgeClient,
  opts: { format: string; struct: string; target: string; variable: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "struct_fill_from_decompiler", struct: opts.struct, target: opts.target };
  if (opts.variable) cmd.variable = opts.variable;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdFunctionBodySet(
  bridge: BridgeClient,
  target: string,
  start: string,
  end: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "function_body_set", target, start, end }), opts.format);
}

export async function cmdFunctionReturnTypeSet(
  bridge: BridgeClient,
  target: string,
  returnType: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "function_return_type_set", target, return_type: returnType }), opts.format);
}

export async function cmdParameterAdd(
  bridge: BridgeClient,
  target: string,
  name: string,
  opts: { format: string; type: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "parameter_add", target, name, type: opts.type }), opts.format);
}

export async function cmdParameterRemove(
  bridge: BridgeClient,
  target: string,
  opts: { format: string; name: string | undefined; ordinal: number | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "parameter_remove", target };
  if (opts.name) cmd.name = opts.name;
  if (opts.ordinal !== undefined) cmd.ordinal = opts.ordinal;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdVariableCommentSet(
  bridge: BridgeClient,
  target: string,
  variable: string,
  comment: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "variable_comment_set", target, variable, comment }), opts.format);
}

export async function cmdStackframeVariables(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "stackframe_variables", target }), opts.format);
}

export async function cmdStackframeVariableCreate(
  bridge: BridgeClient,
  target: string,
  name: string,
  opts: { format: string; type: string; stackOffset: number | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "stackframe_variable_create", target, name, type: opts.type };
  if (opts.stackOffset !== undefined) cmd.stack_offset = opts.stackOffset;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdStackframeVariableClear(
  bridge: BridgeClient,
  target: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "stackframe_variable_clear", target }), opts.format);
}

export async function cmdPatchNop(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; length: number | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "patch_nop", address };
  if (opts.length) cmd.length = opts.length;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdPatchBranchInvert(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "patch_branch_invert", address }), opts.format);
}

export async function cmdMemoryWrite(
  bridge: BridgeClient,
  address: string,
  bytes: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "memory_write", address, bytes }), opts.format);
}

// ======================================================================
// Phase 12 — vendor full coverage (4 actions)
// ======================================================================

export async function cmdFunctionCallingConventionSet(
  bridge: BridgeClient,
  target: string,
  name: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "function_calling_convention_set", target, name }), opts.format);
}

export async function cmdSearchPcode(
  bridge: BridgeClient,
  query: string,
  opts: { format: string; caseSensitive: boolean; target: string | undefined; limit: number }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "search_pcode", query };
  if (opts.caseSensitive) cmd.case_sensitive = opts.caseSensitive;
  if (opts.target) cmd.target = opts.target;
  if (opts.limit) cmd.limit = opts.limit;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdFunctionFlagsSet(
  bridge: BridgeClient,
  target: string,
  opts: { format: string; varargs: boolean | undefined; inline: boolean | undefined; noreturn: boolean | undefined; customStorage: boolean | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "function_flags_set", target };
  if (opts.varargs !== undefined) cmd.varargs = opts.varargs;
  if (opts.inline !== undefined) cmd.inline = opts.inline;
  if (opts.noreturn !== undefined) cmd.noreturn = opts.noreturn;
  if (opts.customStorage !== undefined) cmd.custom_storage = opts.customStorage;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdFunctionThunkSet(
  bridge: BridgeClient,
  target: string,
  opts: { format: string; thunkTarget: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "function_thunk_set", target };
  if (opts.thunkTarget) cmd.thunk_target = opts.thunkTarget;
  output(await bridge.sendCommand(cmd), opts.format);
}

// ======================================================================
// Phase 13 — 13bm/GhidraMCP + themixednuts/GhidraMCP (18 actions)
// ======================================================================

export async function cmdBinaryInfo(
  bridge: BridgeClient,
  opts: { format: string; kind: string | undefined }
): Promise<void> {
  const action = opts.kind === "pe" ? "get_pe_info" : opts.kind === "elf" ? "get_elf_info" : "binary_info";
  output(await bridge.sendCommand({ action }), opts.format);
}

export async function cmdDetectSecurityMitigations(bridge: BridgeClient, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "detect_security_mitigations" }), opts.format);
}

export async function cmdFindDynamicApiResolution(bridge: BridgeClient, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "find_dynamic_api_resolution" }), opts.format);
}

export async function cmdFindFormatStringVulns(bridge: BridgeClient, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "find_format_string_vulns" }), opts.format);
}

export async function cmdFindRopGadgets(
  bridge: BridgeClient,
  opts: { format: string; maxLength: number; types: string[] }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "find_rop_gadgets" };
  if (opts.maxLength) cmd.max_length = opts.maxLength;
  if (opts.types.length) cmd.types = opts.types;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdIdentifyUserInputSources(bridge: BridgeClient, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "identify_user_input_sources" }), opts.format);
}

export async function cmdDetectControlFlowFlattening(
  bridge: BridgeClient,
  functionRef: string,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "detect_control_flow_flattening", function: functionRef }), opts.format);
}

export async function cmdMarkCodeCoverage(
  bridge: BridgeClient,
  addresses: string[],
  opts: { format: string; bookmarkType: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "mark_code_coverage", addresses };
  if (opts.bookmarkType) cmd.bookmark_type = opts.bookmarkType;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdSetMemoryPermissions(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; read: boolean | undefined; write: boolean | undefined; execute: boolean | undefined; volatile: boolean | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "set_memory_permissions", address };
  if (opts.read !== undefined) cmd.read = opts.read;
  if (opts.write !== undefined) cmd.write = opts.write;
  if (opts.execute !== undefined) cmd.execute = opts.execute;
  if (opts.volatile !== undefined) cmd.volatile = opts.volatile;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdSetNamespace(
  bridge: BridgeClient,
  address: string,
  namespace: string,
  opts: { format: string; type: string | undefined; structure: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "set_namespace", address, namespace };
  if (opts.type) cmd.type = opts.type;
  if (opts.structure) cmd.structure = opts.structure;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdRttiAnalysis(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; fromVtable: boolean | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "rtti_analysis", address };
  if (opts.fromVtable) cmd.from_vtable = opts.fromVtable;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdDemangle(bridge: BridgeClient, symbol: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "demangle", symbol }), opts.format);
}

export async function cmdApplyVtable(
  bridge: BridgeClient,
  address: string,
  opts: { format: string; maxSlots: number }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "apply_vtable", address };
  if (opts.maxSlots) cmd.max_slots = opts.maxSlots;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdMemoryMapDataType(
  bridge: BridgeClient,
  address: string,
  dataType: string,
  opts: { format: string; maxFields: number }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "memory_map_data_type", address, data_type: dataType };
  if (opts.maxFields) cmd.max_fields = opts.maxFields;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdInspectReferences(bridge: BridgeClient, address: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "inspect_references", address }), opts.format);
}

export async function cmdUndoRedo(
  bridge: BridgeClient,
  operation: string,
  opts: { format: string; session: string | undefined }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "undo_redo", operation };
  if (opts.session) cmd.session = opts.session;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdVersionTracking(
  bridge: BridgeClient,
  operation: string,
  opts: {
    format: string;
    session: string | undefined;
    sourceAddress?: string;
    destinationAddress?: string;
    correlator?: string;
    minSimilarity?: number;
    minConfidence?: number;
    status?: string;
    matchType?: string;
    limit?: number;
    markupTypes?: string;
    applyAction?: string;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "version_tracking", operation };
  if (opts.session) cmd.session = opts.session;
  if (opts.sourceAddress) cmd.source_address = opts.sourceAddress;
  if (opts.destinationAddress) cmd.destination_address = opts.destinationAddress;
  if (opts.correlator) cmd.correlator = opts.correlator;
  if (opts.minSimilarity !== undefined) cmd.min_similarity = opts.minSimilarity;
  if (opts.minConfidence !== undefined) cmd.min_confidence = opts.minConfidence;
  if (opts.status) cmd.status = opts.status;
  if (opts.matchType) cmd.match_type = opts.matchType;
  if (opts.limit !== undefined) cmd.limit = opts.limit;
  if (opts.markupTypes) cmd.markup_types = opts.markupTypes.split(",").map((s) => s.trim());
  if (opts.applyAction) cmd.apply_action = opts.applyAction;
  output(await bridge.sendCommand(cmd), opts.format);
}

// Phase 14d — bethington project-level version control (1 action, 8 operations)

export async function cmdVersionControl(
  bridge: BridgeClient,
  operation: string,
  opts: {
    format: string;
    path?: string;
    folder?: string;
    exclusive?: boolean;
    comment?: string;
    keepCheckedOut?: boolean;
    keepCopy?: boolean;
    name?: string;
    parentPath?: string;
    destPath?: string;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "version_control", operation };
  if (opts.path) cmd.path = opts.path;
  if (opts.folder) cmd.folder = opts.folder;
  if (opts.exclusive !== undefined) cmd.exclusive = opts.exclusive;
  if (opts.comment !== undefined) cmd.comment = opts.comment;
  if (opts.keepCheckedOut !== undefined) cmd.keep_checked_out = opts.keepCheckedOut;
  if (opts.keepCopy !== undefined) cmd.keep_copy = opts.keepCopy;
  if (opts.name) cmd.name = opts.name;
  if (opts.parentPath) cmd.parent_path = opts.parentPath;
  if (opts.destPath) cmd.dest_path = opts.destPath;
  output(await bridge.sendCommand(cmd), opts.format);
}

// Phase 14 — mrphrazer/GhidraMCP unique capabilities (13 actions: structured decompile,
// equate CRUD, external-manager write ops)

export async function cmdDecompAst(bridge: BridgeClient, target: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "decomp_ast", target }), opts.format);
}

export async function cmdDecompTokens(bridge: BridgeClient, target: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "decomp_tokens", target }), opts.format);
}

export async function cmdDecompHighFunctionSummary(bridge: BridgeClient, target: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "decomp_high_function_summary", target }), opts.format);
}

export async function cmdListEquates(
  bridge: BridgeClient,
  opts: { name?: string; address?: string; operandIndex?: number; offset?: number; limit?: number; format: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "list_equates" };
  if (opts.name) cmd.name = opts.name;
  if (opts.address) cmd.address = opts.address;
  if (opts.operandIndex !== undefined) cmd.operand_index = opts.operandIndex;
  if (opts.offset !== undefined) cmd.offset = opts.offset;
  if (opts.limit !== undefined) cmd.limit = opts.limit;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdDeleteEquate(
  bridge: BridgeClient,
  name: string,
  opts: { address?: string; operandIndex?: number; format: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "delete_equate", name };
  if (opts.address) cmd.address = opts.address;
  if (opts.operandIndex !== undefined) cmd.operand_index = opts.operandIndex;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdClearEquatesRange(
  bridge: BridgeClient,
  start: string,
  opts: { end?: string; length?: number; format: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "clear_equates_range", start };
  if (opts.end) cmd.end = opts.end;
  if (opts.length !== undefined) cmd.length = opts.length;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdCreateExternalLibrary(bridge: BridgeClient, name: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "create_external_library", name }), opts.format);
}

export async function cmdSetExternalLibraryPath(bridge: BridgeClient, name: string, path: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "set_external_library_path", name, path }), opts.format);
}

export async function cmdCreateExternalLocation(
  bridge: BridgeClient,
  library: string,
  opts: { label?: string; address?: string; format: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "create_external_location", library };
  if (opts.label) cmd.label = opts.label;
  if (opts.address) cmd.address = opts.address;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdCreateExternalFunction(
  bridge: BridgeClient,
  library: string,
  name: string,
  opts: { address?: string; format: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "create_external_function", library, name };
  if (opts.address) cmd.address = opts.address;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdListExternalEntrypoints(bridge: BridgeClient, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "list_external_entrypoints" }), opts.format);
}

export async function cmdAddExternalEntrypoint(bridge: BridgeClient, address: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "add_external_entrypoint", address }), opts.format);
}

export async function cmdRemoveExternalEntrypoint(bridge: BridgeClient, address: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "remove_external_entrypoint", address }), opts.format);
}

// Phase 14b — mrphrazer async analysis tasks (task_*)

export async function cmdTaskAnalysisUpdate(bridge: BridgeClient, opts: { force?: boolean; format: string }): Promise<void> {
  const cmd: Record<string, unknown> = { action: "task_analysis_update" };
  if (opts.force) cmd.force = opts.force;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdTaskStatus(bridge: BridgeClient, taskId: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "task_status", task_id: taskId }), opts.format);
}

export async function cmdTaskResult(bridge: BridgeClient, taskId: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "task_result", task_id: taskId }), opts.format);
}

export async function cmdTaskCancel(bridge: BridgeClient, taskId: string, opts: { format: string }): Promise<void> {
  output(await bridge.sendCommand({ action: "task_cancel", task_id: taskId }), opts.format);
}

// ======================================================================
// Phase 14e — script execution (run_script). Headless analogue of the
// GUI-only run_ghidra_script / run_script_inline, plus absorption of
// mrphrazer's eval_code. Drives the new `run_script` action (operation
// run_named | run_inline). Gated by GHIDRA_AI_ALLOW_SCRIPTS=1 on the host.
// ======================================================================

export async function cmdScriptRun(
  bridge: BridgeClient,
  operation: string,
  opts: { format: string; name?: string; code?: string; lang?: string }
): Promise<void> {
  // Map friendly CLI operations to the wire operations the host understands.
  let wireOp: string;
  switch (operation) {
    case "run":
    case "run_named":
      wireOp = "run_named";
      break;
    case "eval":
    case "inline":
    case "run_inline":
      wireOp = "run_inline";
      break;
    default:
      wireOp = operation; // let the host reject unknown ops
  }
  const cmd: Record<string, unknown> = { action: "run_script", operation: wireOp };
  if (opts.name) cmd.name = opts.name;
  if (opts.code !== undefined) cmd.code = opts.code;
  if (opts.lang) cmd.lang = opts.lang;
  output(await bridge.sendCommand(cmd), opts.format);
}

// ======================================================================
// Phase 14f — Ghidra Server management (ghidra_server). Connects to a
// REMOTE Ghidra Server the user runs (ClientUtil.getRepositoryServer).
// Absorbs bethington's server_* admin subset. Connection params host/port/
// user/password per-request (fall back to GHIDRA_SERVER_* env vars on host).
// ======================================================================

export async function cmdGhidraServer(
  bridge: BridgeClient,
  operation: string,
  opts: {
    format: string;
    host?: string;
    port?: string;
    user?: string;
    password?: string;
    repository?: string;
    path?: string;
    name?: string;
    checkoutId?: string;
    targetUser?: string;
    accessLevel?: string;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "ghidra_server", operation };
  if (opts.host) cmd.host = opts.host;
  if (opts.port) cmd.port = opts.port;
  if (opts.user) cmd.user = opts.user; // connection username
  if (opts.password !== undefined) cmd.password = opts.password;
  if (opts.repository) cmd.repository = opts.repository;
  if (opts.path) cmd.path = opts.path;
  if (opts.name) cmd.name = opts.name;
  if (opts.checkoutId) cmd.checkout_id = opts.checkoutId;
  if (opts.targetUser) cmd.target_user = opts.targetUser; // set_user_permissions target
  if (opts.accessLevel) cmd.access_level = opts.accessLevel;
  output(await bridge.sendCommand(cmd), opts.format);
}

// ======================================================================
// Phase 14g — debugger (debugger). PROXIES to an external debugger HTTP
// service the user runs (bethington `python -m debugger` on :8099, or any
// TraceRmi-to-HTTP bridge). We do NOT implement a debugger backend — we
// forward over GHIDRA_DEBUGGER_URL via JDK HttpURLConnection. Semantic ops
// map to bethington REST paths; `proxy` forwards an arbitrary method+path.
// ======================================================================

export async function cmdDebugger(
  bridge: BridgeClient,
  operation: string,
  opts: {
    format: string;
    target?: string;
    count?: string;
    depth?: string;
    breakpointId?: string;
    address?: string;
    method?: string;
    path?: string;
    query?: Record<string, string>;
    body?: unknown;
    // free-form string params forwarded as JSON body fields for semantic ops
    fields?: Record<string, string>;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "debugger", operation };
  if (opts.target !== undefined) cmd.target = opts.target;
  if (opts.count !== undefined) cmd.count = opts.count;
  if (opts.depth !== undefined) cmd.depth = opts.depth;
  if (opts.breakpointId !== undefined) cmd.breakpoint_id = opts.breakpointId;
  if (opts.address !== undefined) cmd.address = opts.address;
  // proxy op: method/path/query/body forwarded verbatim
  if (opts.method) cmd.method = opts.method;
  if (opts.path) cmd.path = opts.path;
  if (opts.query) cmd.query = opts.query;
  if (opts.body !== undefined) cmd.body = opts.body;
  // semantic ops with a JSON body: merge free-form string fields into the body
  if (opts.fields) {
    const body: Record<string, unknown> = { ...(opts.body as Record<string, unknown> | undefined) };
    for (const [k, v] of Object.entries(opts.fields)) body[k] = v;
    cmd.body = body;
  }
  output(await bridge.sendCommand(cmd), opts.format);
}

// ===== Phase 14h — residual vendor capabilities =====

export async function cmdSourceMap(
  bridge: BridgeClient,
  operation: string,
  opts: {
    format: string;
    path?: string;
    lineNumber?: string;
    baseAddress?: string;
    length?: string;
    minLine?: string;
    maxLine?: string;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "source_map", operation };
  if (opts.path) cmd.path = opts.path;
  if (opts.lineNumber !== undefined) cmd.line_number = parseInt(opts.lineNumber, 10);
  if (opts.baseAddress) cmd.base_address = opts.baseAddress;
  if (opts.length !== undefined) cmd.length = parseInt(opts.length, 10);
  if (opts.minLine !== undefined) cmd.min_line = parseInt(opts.minLine, 10);
  if (opts.maxLine !== undefined) cmd.max_line = parseInt(opts.maxLine, 10);
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdRelocation(
  bridge: BridgeClient,
  operation: string,
  opts: {
    format: string;
    address?: string;
    status?: string;
    type?: string;
    byteLength?: string;
    symbolName?: string;
    values?: number[];
    limit?: string;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "relocation", operation };
  if (opts.address) cmd.address = opts.address;
  if (opts.status) cmd.status = opts.status;
  if (opts.type !== undefined) cmd.type = parseInt(opts.type, 10);
  if (opts.byteLength !== undefined) cmd.byte_length = parseInt(opts.byteLength, 10);
  if (opts.symbolName) cmd.symbol_name = opts.symbolName;
  if (opts.values) cmd.values = opts.values;
  if (opts.limit !== undefined) cmd.limit = parseInt(opts.limit, 10);
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdTagStats(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "tag_stats" };
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdPeOptionalHeader(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "pe_optional_header" };
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdSymbolConvert(
  bridge: BridgeClient,
  operation: string,
  opts: { format: string; name?: string; namespace?: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "symbol_convert", operation };
  if (opts.name) cmd.name = opts.name;
  if (opts.namespace) cmd.namespace = opts.namespace;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdConfigureAnalyzer(
  bridge: BridgeClient,
  operation: string,
  opts: { format: string; name?: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "configure_analyzer", operation };
  if (opts.name) cmd.name = opts.name;
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdBatchVariableTypes(
  bridge: BridgeClient,
  opts: { format: string; function: string; variableTypes: Record<string, string> }
): Promise<void> {
  const cmd: Record<string, unknown> = {
    action: "batch_variable_types",
    function: opts.function,
    variable_types: opts.variableTypes,
  };
  output(await bridge.sendCommand(cmd), opts.format);
}

export async function cmdBatchApplyDocumentation(
  bridge: BridgeClient,
  opts: {
    format: string;
    target: string;
    name?: string;
    plateComment?: string;
    preComment?: string;
    eolComment?: string;
    postComment?: string;
    signature?: string;
  }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "batch_apply_documentation", target: opts.target };
  if (opts.name) cmd.name = opts.name;
  if (opts.plateComment) cmd.plate_comment = opts.plateComment;
  if (opts.preComment) cmd.pre_comment = opts.preComment;
  if (opts.eolComment) cmd.eol_comment = opts.eolComment;
  if (opts.postComment) cmd.post_comment = opts.postComment;
  if (opts.signature) cmd.signature = opts.signature;
  output(await bridge.sendCommand(cmd), opts.format);
}

// Phase 14h — project management (list/create/delete .gpr projects). Absorbs bethington
// /list_projects, /create_project, /delete_project (HeadlessProgramProvider path — pure
// file-system + ProjectLocator, no GUI).
export async function cmdProjectManagement(
  bridge: BridgeClient,
  operation: string,
  opts: { format: string; searchDir?: string; parentDir?: string; name?: string; path?: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "project_management", operation };
  if (opts.searchDir) cmd.search_dir = opts.searchDir;
  if (opts.parentDir) cmd.parent_dir = opts.parentDir;
  if (opts.name) cmd.name = opts.name;
  if (opts.path) cmd.path = opts.path;
  output(await bridge.sendCommand(cmd), opts.format);
}

// Phase 14i — host lifecycle (bethington open_project / close_project /
// load_program_from_project / exit_ghidra). Operates on a *secondary* project
// distinct from the bridge's bound --project.
export async function cmdHostLifecycle(
  bridge: BridgeClient,
  operation: string,
  opts: { format: string; path?: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "host_lifecycle", operation };
  if (opts.path) cmd.path = opts.path;
  output(await bridge.sendCommand(cmd), opts.format);
}

// Phase 14i — GUI-only tool lifecycle (bethington running_tools / launch_codebrowser).
// GUI mode only — requires a running PluginTool.
export async function cmdRunningTools(
  bridge: BridgeClient,
  opts: { format: string }
): Promise<void> {
  output(await bridge.sendCommand({ action: "running_tools" }), opts.format);
}

export async function cmdLaunchCodeBrowser(
  bridge: BridgeClient,
  opts: { format: string; path?: string }
): Promise<void> {
  const cmd: Record<string, unknown> = { action: "launch_codebrowser" };
  if (opts.path) cmd.path = opts.path;
  output(await bridge.sendCommand(cmd), opts.format);
}
