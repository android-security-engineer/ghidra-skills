import { BridgeClient } from "./bridge.js";

function output(data: unknown, format: string = "json"): void {
  if (format === "pretty") {
    console.log(JSON.stringify(data, null, 2));
  } else {
    console.log(JSON.stringify(data));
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