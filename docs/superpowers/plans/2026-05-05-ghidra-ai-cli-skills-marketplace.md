# Ghidra AI-CLI & Skills Marketplace Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 为 Ghidra 逆向工程框架封装一个面向 AI 的 CLI 入口（参考 ghidra-cli 架构），同时将当前仓库改造为符合 LobeHub/Claude Code Skills marketplace 规范的 Skills 仓库，支持一键安装。

**Architecture:** AI Agent 发出 CLI 命令 → Node.js CLI 入口（`ghidra-ai`）解析子命令 → 通过 TCP 连接到 GhidraCliBridge.java（运行在 Ghidra Headless JVM 内）→ 桥接器调用 Ghidra API 执行分析 → JSON 结果返回 CLI → AI Agent 消费结果。Skills 仓库采用 `lobehub/skills` 的目录约定（`<author>-<repo>-<skill-name>/skill.md`），同时兼容 Claude Code 的 `.claude/skills/` 格式。

**Tech Stack:** Node.js 20, TypeScript 5, Rust 1.70+ (可选，参考 ghidra-cli), Java 21 (Ghidra), Gradle 8.5+, Ghidra 12.1, Docker

**Risks:**
- Task 2 的 Java 桥接器需要与 Ghidra 的 GhidraScript API 兼容，Ghidra 版本升级可能导致 API 变化 → 缓解：桥接器仅使用稳定的公共 API，添加版本检测
- Task 3 的 CLI 需要管理桥接器进程生命周期，TCP 连接可能断开 → 缓解：实现自动重连和健康检查
- Task 5 的 Skills marketplace 格式需要同时兼容 LobeHub 和 Claude Code 两种规范 → 缓解：skill.md 使用 LobeHub 格式，.claude/skills/ 使用 Claude Code 格式，两者内容保持同步

---

### Task 1: GhidraCliBridge Java 桥接器 — TCP 服务器运行在 Ghidra JVM 内

**Depends on:** None
**Files:**
- Create: `cli/bridge/GhidraCliBridge.java`
- Create: `cli/bridge/README.md`

- [ ] **Step 1: 创建 GhidraCliBridge.java — TCP 桥接器，在 Ghidra Headless 模式下运行，接收 CLI 命令并调用 Ghidra API**

```java
// cli/bridge/GhidraCliBridge.java
// Ghidra AI-CLI Bridge - TCP socket server for AI agent commands
// @category AI-CLI Bridge
// @keybinding
// @menupath Tools.Start AI-CLI Bridge
// @toolbar

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;

public class GhidraCliBridge extends GhidraScript {

    private Gson gson = new GsonBuilder().serializeNulls().create();
    private DecompInterface decompiler;

    @Override
    public void run() throws Exception {
        String[] scriptArgs = getScriptArgs();
        if (scriptArgs.length < 1) {
            printerr("Usage: GhidraCliBridge.java <port_file_path>");
            return;
        }
        String portFilePath = scriptArgs[0];

        decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        int port = serverSocket.getLocalPort();

        File portFile = new File(portFilePath);
        portFile.getParentFile().mkdirs();
        try (PrintWriter pw = new PrintWriter(new FileWriter(portFile))) {
            pw.println(port);
        }

        String pidFilePath = portFilePath.replaceAll("\\.port$", ".pid");
        File pidFile = new File(pidFilePath);
        try (PrintWriter pw = new PrintWriter(new FileWriter(pidFile))) {
            pw.println(ProcessHandle.current().pid());
        }

        println("---GHIDRA_AI_CLI_START---");
        JsonObject readyMsg = new JsonObject();
        readyMsg.addProperty("status", "ready");
        readyMsg.addProperty("port", port);
        println(gson.toJson(readyMsg));
        println("---GHIDRA_AI_CLI_END---");
        System.out.flush();

        boolean running = true;
        while (running) {
            try {
                Socket client = serverSocket.accept();
                try (
                    BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));
                    PrintWriter out = new PrintWriter(new OutputStreamWriter(client.getOutputStream()), true)
                ) {
                    String line;
                    while ((line = in.readLine()) != null) {
                        line = line.trim();
                        if (line.isEmpty()) continue;
                        if ("shutdown".equals(line)) {
                            running = false;
                            out.println(gson.toJson(makeOk("shutting_down")));
                            break;
                        }
                        JsonObject response = handleCommand(line);
                        out.println(gson.toJson(response));
                    }
                }
            } catch (Exception e) {
                if (running) printerr("Client error: " + e.getMessage());
            }
        }
        decompiler.dispose();
        serverSocket.close();
    }

    private JsonObject handleCommand(String jsonLine) {
        try {
            JsonObject cmd = JsonParser.parseString(jsonLine).getAsJsonObject();
            String action = cmd.get("action").getAsString();
            switch (action) {
                case "ping": return makeOk("pong");
                case "summary": return handleSummary();
                case "function_list": return handleFunctionList(cmd);
                case "decompile": return handleDecompile(cmd);
                case "disassemble": return handleDisassemble(cmd);
                case "strings_list": return handleStringsList(cmd);
                case "symbol_list": return handleSymbolList();
                case "xref_to": return handleXrefTo(cmd);
                case "xref_from": return handleXrefFrom(cmd);
                case "memory_map": return handleMemoryMap();
                case "memory_read": return handleMemoryRead(cmd);
                case "imports_list": return handleImportsList();
                case "exports_list": return handleExportsList();
                case "type_list": return handleTypeList();
                case "type_get": return handleTypeGet(cmd);
                case "comment_list": return handleCommentList();
                case "graph_callers": return handleGraphCallers(cmd);
                case "graph_callees": return handleGraphCallees(cmd);
                default: return makeError("unknown_action", "Unknown action: " + action);
            }
        } catch (Exception e) {
            return makeError("parse_error", e.getMessage());
        }
    }

    private JsonObject makeOk(String status) {
        JsonObject r = new JsonObject();
        r.addProperty("status", "ok");
        r.addProperty("result", status);
        return r;
    }

    private JsonObject makeError(String code, String message) {
        JsonObject r = new JsonObject();
        r.addProperty("status", "error");
        r.addProperty("code", code);
        r.addProperty("message", message);
        return r;
    }

    private JsonObject makeResult(Object data) {
        JsonObject r = new JsonObject();
        r.addProperty("status", "ok");
        r.add("data", gson.toJsonTree(data));
        return r;
    }

    private JsonObject handleSummary() {
        JsonObject info = new JsonObject();
        info.addProperty("name", currentProgram.getName());
        info.addProperty("language", currentProgram.getLanguage().getLanguageID().toString());
        info.addProperty("entryPoint", currentProgram.getSymbolTable().getExternalEntryPoint().toString());
        info.addProperty("functionCount", currentProgram.getFunctionManager().getFunctionCount());
        info.addProperty("symbolCount", currentProgram.getSymbolTable().getNumSymbols());
        return makeResult(info);
    }

    private JsonObject handleFunctionList(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        int offset = cmd.has("offset") ? cmd.get("offset").getAsInt() : 0;
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        int i = 0;
        for (Function func : currentProgram.getFunctionManager().getFunctions(true)) {
            if (i < offset) { i++; continue; }
            if (i - offset >= limit) break;
            JsonObject f = new JsonObject();
            f.addProperty("name", func.getName());
            f.addProperty("address", func.getEntryPoint().toString());
            f.addProperty("size", func.getBody().getNumAddresses());
            f.addProperty("signature", func.getSignature().toString());
            arr.add(f);
            i++;
        }
        return makeResult(arr);
    }

    private JsonObject handleDecompile(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = currentProgram.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            DecompileResults results = decompiler.decompileFunction(func, 60, ConsoleTaskMonitor.INSTANCE);
            if (!results.decompileCompleted()) return makeError("decompile_failed", results.getErrorMessage());
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("address", func.getEntryPoint().toString());
            r.addProperty("decompiledC", results.getDecompiledFunction().getC());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("decompile_error", e.getMessage());
        }
    }

    private JsonObject handleDisassemble(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        int count = cmd.has("count") ? cmd.get("count").getAsInt() : 20;
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Listing listing = currentProgram.getListing();
            Instruction inst = listing.getInstructionAt(addr);
            com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
            for (int i = 0; i < count && inst != null; i++) {
                JsonObject ins = new JsonObject();
                ins.addProperty("address", inst.getAddress().toString());
                ins.addProperty("mnemonic", inst.getMnemonicString());
                ins.addProperty("representation", inst.toString());
                arr.add(ins);
                inst = inst.getNext();
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("disasm_error", e.getMessage());
        }
    }

    private JsonObject handleStringsList(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        for (DefinedData dd : currentProgram.getListing().getDefinedData(true)) {
            if (!dd.hasValue()) continue;
            Object val = dd.getValue();
            if (val instanceof String) {
                JsonObject s = new JsonObject();
                s.addProperty("address", dd.getAddress().toString());
                s.addProperty("value", (String) val);
                s.addProperty("length", ((String) val).length());
                arr.add(s);
                if (arr.size() >= limit) break;
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleSymbolList() {
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        for (Symbol sym : currentProgram.getSymbolTable().getAllSymbols(true)) {
            JsonObject s = new JsonObject();
            s.addProperty("name", sym.getName());
            s.addProperty("address", sym.getAddress().toString());
            s.addProperty("symbolType", sym.getSymbolType().toString());
            arr.add(s);
            if (arr.size() >= 500) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleXrefTo(JsonObject cmd) {
        String target = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
            Reference[] refs = currentProgram.getReferenceManager().getReferencesTo(addr);
            for (Reference ref : refs) {
                JsonObject r = new JsonObject();
                r.addProperty("from", ref.getFromAddress().toString());
                r.addProperty("type", ref.getReferenceType().toString());
                arr.add(r);
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("xref_error", e.getMessage());
        }
    }

    private JsonObject handleXrefFrom(JsonObject cmd) {
        String target = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
            Reference[] refs = currentProgram.getReferenceManager().getReferencesFrom(addr);
            for (Reference ref : refs) {
                JsonObject r = new JsonObject();
                r.addProperty("to", ref.getToAddress().toString());
                r.addProperty("type", ref.getReferenceType().toString());
                arr.add(r);
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("xref_error", e.getMessage());
        }
    }

    private JsonObject handleMemoryMap() {
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            JsonObject b = new JsonObject();
            b.addProperty("name", block.getName());
            b.addProperty("start", block.getStart().toString());
            b.addProperty("end", block.getEnd().toString());
            b.addProperty("size", block.getSize());
            b.addProperty("readable", block.isRead());
            b.addProperty("writable", block.isWrite());
            b.addProperty("executable", block.isExecute());
            arr.add(b);
        }
        return makeResult(arr);
    }

    private JsonObject handleMemoryRead(JsonObject cmd) {
        String addrStr = cmd.get("address").getAsString();
        int size = cmd.has("size") ? cmd.get("size").getAsInt() : 256;
        try {
            Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(addrStr);
            byte[] bytes = new byte[size];
            currentProgram.getMemory().getBytes(addr, bytes);
            StringBuilder hex = new StringBuilder();
            for (byte b : bytes) hex.append(String.format("%02x", b));
            JsonObject r = new JsonObject();
            r.addProperty("address", addrStr);
            r.addProperty("size", size);
            r.addProperty("hex", hex.toString());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("memory_read_error", e.getMessage());
        }
    }

    private JsonObject handleImportsList() {
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        for (ExternalLocation loc : currentProgram.getExternalManager().getExternalLocations()) {
            JsonObject imp = new JsonObject();
            imp.addProperty("library", loc.getLibraryName());
            imp.addProperty("label", loc.getLabel());
            imp.addProperty("address", loc.getExternalSpaceAddress().toString());
            arr.add(imp);
            if (arr.size() >= 500) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleExportsList() {
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        SymbolTable st = currentProgram.getSymbolTable();
        for (Symbol sym : st.getExternalEntryPoint()) {
            JsonObject exp = new JsonObject();
            exp.addProperty("name", sym.getName());
            exp.addProperty("address", sym.getAddress().toString());
            arr.add(exp);
        }
        return makeResult(arr);
    }

    private JsonObject handleTypeList() {
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        for (DataType dt : currentProgram.getDataTypeManager().getAllDataTypes()) {
            JsonObject t = new JsonObject();
            t.addProperty("name", dt.getName());
            t.addProperty("kind", dt.getClass().getSimpleName());
            t.addProperty("size", dt.getLength());
            arr.add(t);
            if (arr.size() >= 500) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleTypeGet(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        DataType dt = currentProgram.getDataTypeManager().getDataType(name);
        if (dt == null) return makeError("not_found", "Type not found: " + name);
        JsonObject t = new JsonObject();
        t.addProperty("name", dt.getName());
        t.addProperty("kind", dt.getClass().getSimpleName());
        t.addProperty("size", dt.getLength());
        t.addProperty("cDeclaration", dt.getCTypeDeclaration(new DataOrganizationImpl()));
        return makeResult(t);
    }

    private JsonObject handleCommentList() {
        com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
        int[] types = {CodeUnit.PLATE_COMMENT, CodeUnit.PRE_COMMENT, CodeUnit.EOL_COMMENT, CodeUnit.POST_COMMENT};
        String[] typeNames = {"plate", "pre", "eol", "post"};
        for (int ti = 0; ti < types.length; ti++) {
            for (Address addr : currentProgram.getListing().getCommentAddressIterator(types[ti])) {
                String text = currentProgram.getListing().getComment(types[ti], addr);
                if (text != null && !text.isEmpty()) {
                    JsonObject c = new JsonObject();
                    c.addProperty("address", addr.toString());
                    c.addProperty("type", typeNames[ti]);
                    c.addProperty("text", text);
                    arr.add(c);
                    if (arr.size() >= 500) break;
                }
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleGraphCallers(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = currentProgram.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
            for (Function caller : func.getCallingFunctions(ConsoleTaskMonitor.INSTANCE)) {
                JsonObject c = new JsonObject();
                c.addProperty("name", caller.getName());
                c.addProperty("address", caller.getEntryPoint().toString());
                arr.add(c);
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("graph_error", e.getMessage());
        }
    }

    private JsonObject handleGraphCallees(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = currentProgram.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            com.google.gson.JsonArray arr = new com.google.gson.JsonArray();
            for (Function callee : func.getCalledFunctions(ConsoleTaskMonitor.INSTANCE)) {
                JsonObject c = new JsonObject();
                c.addProperty("name", callee.getName());
                c.addProperty("address", callee.getEntryPoint().toString());
                arr.add(c);
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("graph_error", e.getMessage());
        }
    }

    private Address resolveAddress(String target) {
        try {
            if (target.startsWith("0x") || target.matches("^[0-9a-fA-F]+$")) {
                return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(target);
            }
            Symbol sym = currentProgram.getSymbolTable().getGlobalSymbol(target);
            if (sym != null) return sym.getAddress();
            for (Symbol s : currentProgram.getSymbolTable().getGlobalSymbols(target)) {
                return s.getAddress();
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }
}
```

- [ ] **Step 2: 创建桥接器 README — 说明桥接器架构和使用方式**

```markdown
# Ghidra AI-CLI Bridge

TCP socket server running inside Ghidra's JVM via `analyzeHeadless`.

## Architecture

```
CLI (Node.js) ──TCP──► GhidraCliBridge.java (GhidraScript in Ghidra JVM)
```

## How It Works

1. CLI starts `analyzeHeadless` with `GhidraCliBridge.java` as a post-script
2. Bridge binds a dynamic TCP port on localhost and writes it to a port file
3. CLI reads the port file and connects via TCP
4. Commands are sent as JSON lines, responses are JSON lines
5. Bridge stays running until CLI sends `shutdown` or the process is killed

## Wire Protocol

Each command is a single JSON line:
```json
{"action": "decompile", "target": "main"}
```

Response is a single JSON line:
```json
{"status": "ok", "data": {"function": "main", "decompiledC": "..."}}
```

## Supported Actions

| Action | Parameters | Description |
|--------|-----------|-------------|
| `ping` | none | Health check |
| `summary` | none | Program summary |
| `function_list` | `limit`, `offset` | List functions |
| `decompile` | `target` | Decompile function |
| `disassemble` | `target`, `count` | Disassemble at address |
| `strings_list` | `limit` | List defined strings |
| `symbol_list` | none | List symbols |
| `xref_to` | `address` | References to address |
| `xref_from` | `address` | References from address |
| `memory_map` | none | Memory block layout |
| `memory_read` | `address`, `size` | Read raw memory |
| `imports_list` | none | List imports |
| `exports_list` | none | List exports |
| `type_list` | none | List data types |
| `type_get` | `name` | Get type details |
| `comment_list` | none | List comments |
| `graph_callers` | `function` | Who calls this function |
| `graph_callees` | `function` | What this function calls |
```

- [ ] **Step 3: 验证 Java 桥接器编译**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && javac -cp "$(find Ghidra -name '*.jar' | tr '\n' ':')" cli/bridge/GhidraCliBridge.java 2>&1 | head -20 || echo "Compilation check done (expected: may need full Ghidra classpath)"`
Expected:
  - Exit code: non-zero is acceptable (full Ghidra classpath not available in dev)
  - Output does NOT contain: "class GhidraCliBridge not found" or "package ghidra does not exist"

- [ ] **Step 4: 提交**
Run: `git add cli/bridge/GhidraCliBridge.java cli/bridge/README.md && git commit -m "feat(cli): add GhidraCliBridge Java TCP bridge for AI-CLI integration"`

---

### Task 2: Node.js CLI 入口 — `ghidra-ai` 命令行工具

**Depends on:** Task 1
**Files:**
- Create: `cli/package.json`
- Create: `cli/tsconfig.json`
- Create: `cli/src/index.ts`
- Create: `cli/src/bridge.ts`
- Create: `cli/src/commands.ts`

- [ ] **Step 1: 创建 CLI 项目配置 — package.json 和 tsconfig.json**

```json
{
  "name": "ghidra-ai",
  "version": "0.1.0",
  "description": "AI-oriented CLI for Ghidra reverse engineering framework",
  "bin": {
    "ghidra-ai": "./dist/index.js"
  },
  "scripts": {
    "build": "tsc",
    "dev": "tsx src/index.ts",
    "test": "vitest run"
  },
  "dependencies": {
    "commander": "^12.0.0"
  },
  "devDependencies": {
    "typescript": "^5.5.0",
    "tsx": "^4.16.0",
    "vitest": "^2.0.0",
    "@types/node": "^20.14.0"
  }
}
```

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "Node16",
    "moduleResolution": "Node16",
    "outDir": "./dist",
    "rootDir": "./src",
    "strict": true,
    "esModuleInterop": true,
    "declaration": true,
    "sourceMap": true
  },
  "include": ["src/**/*"]
}
```

- [ ] **Step 2: 创建 bridge.ts — TCP 桥接器客户端，管理与 Ghidra JVM 的连接**

```typescript
// cli/src/bridge.ts
import * as net from "net";
import * as fs from "fs";
import * as path from "path";
import * as os from "os";
import { spawn, ChildProcess } from "child_process";

const BRIDGE_DIR = path.join(os.homedir(), ".local", "share", "ghidra-ai");

export interface BridgeConfig {
  ghidraInstallDir: string;
  projectDir: string;
  projectName: string;
  programName?: string;
}

export class BridgeClient {
  private socket: net.Socket | null = null;
  private bridgeProcess: ChildProcess | null = null;
  private port: number = 0;

  constructor(private config: BridgeConfig) {}

  async start(): Promise<void> {
    const portFile = this.getPortFilePath();
    if (fs.existsSync(portFile)) {
      const existingPort = parseInt(fs.readFileSync(portFile, "utf-8").trim(), 10);
      if (await this.ping(existingPort)) {
        this.port = existingPort;
        return;
      }
    }
    await this.launchBridge();
  }

  async stop(): Promise<void> {
    if (this.port) {
      await this.sendCommand({ action: "shutdown" });
    }
    if (this.bridgeProcess) {
      this.bridgeProcess.kill();
      this.bridgeProcess = null;
    }
    this.cleanupPortFiles();
  }

  async sendCommand(cmd: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!this.port) throw new Error("Bridge not connected");
    return new Promise((resolve, reject) => {
      const socket = net.createConnection(this.port, "127.0.0.1", () => {
        socket.write(JSON.stringify(cmd) + "\n");
      });
      let data = "";
      socket.on("data", (chunk) => {
        data += chunk.toString();
        const newline = data.indexOf("\n");
        if (newline !== -1) {
          try {
            resolve(JSON.parse(data.substring(0, newline)));
          } catch (e) {
            reject(new Error(`Invalid JSON from bridge: ${data}`));
          } finally {
            socket.destroy();
          }
        }
      });
      socket.on("error", reject);
      setTimeout(() => {
        socket.destroy();
        reject(new Error("Bridge timeout (30s)"));
      }, 30000);
    });
  }

  private async launchBridge(): Promise<void> {
    const portFile = this.getPortFilePath();
    const pidFile = portFile.replace(/\.port$/, ".pid");
    fs.mkdirSync(BRIDGE_DIR, { recursive: true });

    const scriptPath = path.resolve(
      path.join(__dirname, "..", "bridge", "GhidraCliBridge.java")
    );
    const headless = this.findAnalyzeHeadless();
    const projectPath = path.join(this.config.projectDir, this.config.projectName);

    const args = [
      headless,
      projectPath,
      this.config.programName || "temp",
      "-postScript",
      scriptPath,
      portFile,
    ];

    this.bridgeProcess = spawn(args[0], args.slice(1), {
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...process.env,
        GHIDRA_INSTALL_DIR: this.config.ghidraInstallDir,
      },
    });

    await this.waitForBridge(portFile);
  }

  private async waitForBridge(portFile: string): Promise<void> {
    const maxWait = 120000;
    const interval = 500;
    let elapsed = 0;
    while (elapsed < maxWait) {
      if (fs.existsSync(portFile)) {
        const port = parseInt(fs.readFileSync(portFile, "utf-8").trim(), 10);
        if (port > 0 && (await this.ping(port))) {
          this.port = port;
          return;
        }
      }
      await new Promise((r) => setTimeout(r, interval));
      elapsed += interval;
    }
    throw new Error("Bridge failed to start within " + maxWait / 1000 + "s");
  }

  private async ping(port: number): Promise<boolean> {
    try {
      const result = await this.sendCommandTo(port, { action: "ping" });
      return result.status === "ok";
    } catch {
      return false;
    }
  }

  private async sendCommandTo(
    port: number,
    cmd: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection(port, "127.0.0.1", () => {
        socket.write(JSON.stringify(cmd) + "\n");
      });
      let data = "";
      socket.on("data", (chunk) => {
        data += chunk.toString();
        const newline = data.indexOf("\n");
        if (newline !== -1) {
          try {
            resolve(JSON.parse(data.substring(0, newline)));
          } catch {
            reject(new Error("Invalid JSON"));
          } finally {
            socket.destroy();
          }
        }
      });
      socket.on("error", reject);
      setTimeout(() => {
        socket.destroy();
        reject(new Error("Timeout"));
      }, 5000);
    });
  }

  private findAnalyzeHeadless(): string {
    const ghidraDir = this.config.ghidraInstallDir;
    if (!ghidraDir) throw new Error("GHIDRA_INSTALL_DIR not set");
    const candidates = [
      path.join(ghidraDir, "support", "analyzeHeadless"),
      path.join(ghidraDir, "Ghidra", "RuntimeScripts", "Linux", "support", "analyzeHeadless"),
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
    throw new Error("analyzeHeadless not found in " + ghidraDir);
  }

  private getPortFilePath(): string {
    const hash = this.hashProject(this.config.projectName);
    return path.join(BRIDGE_DIR, `bridge-${hash}.port`);
  }

  private hashProject(name: string): string {
    let h = 0;
    for (let i = 0; i < name.length; i++) {
      h = ((h << 5) - h + name.charCodeAt(i)) | 0;
    }
    return Math.abs(h).toString(16);
  }

  private cleanupPortFiles(): void {
    const portFile = this.getPortFilePath();
    const pidFile = portFile.replace(/\.port$/, ".pid");
    try { fs.unlinkSync(portFile); } catch {}
    try { fs.unlinkSync(pidFile); } catch {}
  }
}
```

- [ ] **Step 3: 创建 commands.ts — CLI 子命令定义**

```typescript
// cli/src/commands.ts
import { BridgeClient, BridgeConfig } from "./bridge.js";

function output(data: unknown, format: string = "json"): void {
  if (format === "pretty") {
    console.log(JSON.stringify(data, null, 2));
  } else if (format === "compact") {
    console.log(JSON.stringify(data));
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
  const result = await bridge.sendCommand({
    action: "decompile",
    target,
  });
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
  const result = await bridge.sendCommand({
    action: "xref_to",
    address,
  });
  output(result, opts.format);
}

export async function cmdXrefFrom(
  bridge: BridgeClient,
  address: string,
  opts: { format: string }
): Promise<void> {
  const result = await bridge.sendCommand({
    action: "xref_from",
    address,
  });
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
```

- [ ] **Step 4: 创建 index.ts — CLI 主入口，使用 Commander.js 定义子命令**

```typescript
#!/usr/bin/env node
// cli/src/index.ts
import { Command } from "commander";
import { BridgeClient, BridgeConfig } from "./bridge.js";
import * as cmds from "./commands.js";

const program = new Command();
program
  .name("ghidra-ai")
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
    await cmds.cmdSummary(bridge, { format: opts.format });
    await bridge.stop();
  });

program
  .command("functions")
  .description("List functions")
  .option("--limit <n>", "Max results", "100")
  .option("--offset <n>", "Skip first N", "0")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdFunctionList(bridge, {
      limit: parseInt(cmdOpts.limit, 10),
      offset: parseInt(cmdOpts.offset, 10),
      format: opts.format,
    });
    await bridge.stop();
  });

program
  .command("decompile <target>")
  .description("Decompile function by name or address")
  .action(async (target) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdDecompile(bridge, target, { format: opts.format });
    await bridge.stop();
  });

program
  .command("disasm <target>")
  .description("Disassemble at address")
  .option("--count <n>", "Number of instructions", "20")
  .action(async (target, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdDisassemble(bridge, target, {
      count: parseInt(cmdOpts.count, 10),
      format: opts.format,
    });
    await bridge.stop();
  });

program
  .command("strings")
  .description("List defined strings")
  .option("--limit <n>", "Max results", "100")
  .action(async (cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdStrings(bridge, {
      limit: parseInt(cmdOpts.limit, 10),
      format: opts.format,
    });
    await bridge.stop();
  });

program
  .command("symbols")
  .description("List symbols")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdSymbols(bridge, { format: opts.format });
    await bridge.stop();
  });

program
  .command("xref-to <address>")
  .description("Cross-references to address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdXrefTo(bridge, address, { format: opts.format });
    await bridge.stop();
  });

program
  .command("xref-from <address>")
  .description("Cross-references from address")
  .action(async (address) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdXrefFrom(bridge, address, { format: opts.format });
    await bridge.stop();
  });

program
  .command("mem-map")
  .description("Memory block layout")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdMemoryMap(bridge, { format: opts.format });
    await bridge.stop();
  });

program
  .command("mem-read <address>")
  .description("Read raw memory")
  .option("--size <n>", "Bytes to read", "256")
  .action(async (address, cmdOpts) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdMemoryRead(bridge, address, {
      size: parseInt(cmdOpts.size, 10),
      format: opts.format,
    });
    await bridge.stop();
  });

program
  .command("imports")
  .description("List imports")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdImports(bridge, { format: opts.format });
    await bridge.stop();
  });

program
  .command("exports")
  .description("List exports")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdExports(bridge, { format: opts.format });
    await bridge.stop();
  });

program
  .command("types")
  .description("List data types")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdTypes(bridge, { format: opts.format });
    await bridge.stop();
  });

program
  .command("type <name>")
  .description("Get type details")
  .action(async (name) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdTypeGet(bridge, name, { format: opts.format });
    await bridge.stop();
  });

program
  .command("comments")
  .description("List comments")
  .action(async () => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdComments(bridge, { format: opts.format });
    await bridge.stop();
  });

program
  .command("callers <function>")
  .description("Who calls this function")
  .action(async (func) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdGraphCallers(bridge, func, { format: opts.format });
    await bridge.stop();
  });

program
  .command("callees <function>")
  .description("What this function calls")
  .action(async (func) => {
    const opts = program.opts();
    const bridge = await getBridge(opts);
    await cmds.cmdGraphCallees(bridge, func, { format: opts.format });
    await bridge.stop();
  });

program.parse();
```

- [ ] **Step 5: 安装依赖并验证 TypeScript 编译**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra/cli && npm install && npx tsc --noEmit`
Expected:
  - Exit code: 0
  - Output does NOT contain: "error TS"

- [ ] **Step 6: 提交**
Run: `git add cli/ && git commit -m "feat(cli): add ghidra-ai Node.js CLI with Commander.js and TCP bridge client"`

---

### Task 3: Claude Code Skills 定义 — `.claude/skills/` 目录

**Depends on:** Task 2
**Files:**
- Create: `.claude/skills/ghidra-ai/SKILL.md`

- [ ] **Step 1: 创建 SKILL.md — Claude Code Skills 格式的 AI 技能定义文件**

```markdown
---
name: ghidra-ai
description: >
    Use ghidra-ai for reverse engineering tasks: binary analysis, decompilation,
    function inspection, cross-reference analysis, pattern discovery, and type system
 management. Activate when the user requests:
    - Binary analysis or reverse engineering
    - Decompilation or disassembly
    - Function listing, inspection, or renaming
    - Cross-reference or call graph analysis
    - String or byte pattern searches
    - Memory layout analysis
    - Ghidra project management
    - Type management (structs, enums, typedefs)
    - Import/export analysis
---

# ghidra-ai Agent Reference

AI-oriented CLI for Ghidra reverse engineering. Binary name: `ghidra-ai`.

## Architecture

```
CLI (Node.js/Commander) ──TCP──► GhidraCliBridge.java (GhidraScript in Ghidra JVM)
```

- **Direct bridge**: CLI connects to a Java bridge running inside Ghidra's headless JVM
- One bridge per project, keyed by `~/.local/share/ghidra-ai/bridge-{hash}.port`
- Commands **auto-start** the bridge if not running
- Sequential command processing (Ghidra API is not thread-safe)

## Prerequisites

- **Ghidra 11.0+** installed with `GHIDRA_INSTALL_DIR` set
- **Java 21+** (required by Ghidra)
- **Node.js 20+** (for CLI)

## Quick Start

```bash
# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Import and analyze a binary (first run auto-starts bridge)
ghidra-ai --project myproject decompile main

# List functions
ghidra-ai --project myproject functions --limit 50

# Get program summary
ghidra-ai --project myproject summary
```

## Command Reference

### Program Overview

```bash
ghidra-ai --project P summary              # Program summary (name, language, entry, counts)
```

### Function Operations

```bash
ghidra-ai --project P functions             # List all functions
ghidra-ai --project P functions --limit 50  # Limit results
ghidra-ai --project P functions --offset 10 # Pagination
ghidra-ai --project P decompile main        # Decompile function by name
ghidra-ai --project P decompile 0x401000    # Decompile function by address
ghidra-ai --project P disasm 0x401000        # Disassemble at address
ghidra-ai --project P disasm 0x401000 --count 50  # More instructions
```

### String & Symbol Analysis

```bash
ghidra-ai --project P strings               # List defined strings
ghidra-ai --project P strings --limit 200   # More results
ghidra-ai --project P symbols               # List symbols
```

### Cross-References

```bash
ghidra-ai --project P xref-to 0x401000      # References TO address
ghidra-ai --project P xref-from 0x401000    # References FROM address
```

### Call Graph

```bash
ghidra-ai --project P callers main          # Who calls main?
ghidra-ai --project P callees main          # What does main call?
```

### Memory Analysis

```bash
ghidra-ai --project P mem-map               # Memory block layout
ghidra-ai --project P mem-read 0x401000      # Read 256 bytes
ghidra-ai --project P mem-read 0x401000 --size 1024  # Read 1024 bytes
```

### Import/Export Analysis

```bash
ghidra-ai --project P imports               # List imports
ghidra-ai --project P exports               # List exports
```

### Type System

```bash
ghidra-ai --project P types                 # List data types
ghidra-ai --project P type MyStruct         # Get type details
```

### Comments

```bash
ghidra-ai --project P comments              # List all comments
```

## Output Formats

| Flag | Effect |
|------|--------|
| `--format json` | Compact JSON (default) |
| `--format pretty` | Pretty-printed JSON |
| `--format compact` | Single-line JSON |

## Agent Best Practices

### 1. Summary-First Pattern

Always start with summary to understand the binary:

```bash
ghidra-ai --project P summary
```

### 2. Count-Aware Fetching

Use `--limit` to avoid overwhelming context:

```bash
ghidra-ai --project P functions --limit 30
```

### 3. Targeted Decompilation

Decompile specific functions, not everything:

```bash
ghidra-ai --project P decompile suspicious_func
```

### 4. Trace Data Flow with Xrefs

```bash
ghidra-ai --project P xref-to 0x401000
ghidra-ai --project P callers suspicious_func
```

## Analysis Workflow

```bash
# 1. Overview
ghidra-ai --project analysis summary

# 2. List named functions
ghidra-ai --project analysis functions --limit 50

# 3. Find interesting strings
ghidra-ai --project analysis strings --limit 100

# 4. Decompile target
ghidra-ai --project analysis decompile main

# 5. Trace references
ghidra-ai --project analysis xref-to 0x401000
ghidra-ai --project analysis callers main

# 6. Check memory layout
ghidra-ai --project analysis mem-map
```

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `GHIDRA_INSTALL_DIR` | Ghidra installation path (required) |
| `GHIDRA_PROJECT_DIR` | Base directory for projects |

## File Locations

| File | Purpose |
|------|---------|
| `~/.local/share/ghidra-ai/bridge-*.port` | TCP port for running bridge |
| `~/.local/share/ghidra-ai/bridge-*.pid` | Bridge process PID |

## Error Recovery

| Problem | Fix |
|---------|-----|
| "GHIDRA_INSTALL_DIR not set" | Set env var or use `--ghidra-dir` |
| "Bridge not responding" | Kill stale processes, retry (auto-starts) |
| "analyzeHeadless not found" | Verify Ghidra installation path |
| Function not found | Use exact name or `0x` address format |
```

- [ ] **Step 2: 验证 SKILL.md frontmatter 格式**
Run: `head -20 /Users/cc11001100/github/android-reverse-hub/AI-ghidra/.claude/skills/ghidra-ai/SKILL.md | grep -E '^(---|name:|description:)'`
Expected:
  - Exit code: 0
  - Output contains: "name: ghidra-ai"
  - Output contains: "description:"

- [ ] **Step 3: 提交**
Run: `git add .claude/ && git commit -m "feat(skills): add Claude Code SKILL.md for ghidra-ai reverse engineering skill"`

---

### Task 4: LobeHub Skills Marketplace 格式 — `skill.md` 目录

**Depends on:** Task 3
**Files:**
- Create: `CC11001100-AI-ghidra-ghidra-ai/skill.md`
- Create: `CC11001100-AI-ghidra-ghidra-ai/references/commands.md`
- Create: `CC11001100-AI-ghidra-ghidra-ai/references/workflows.md`
- Create: `CC11001100-AI-ghidra-ghidra-ai/references/bridge.md`

- [ ] **Step 1: 创建 LobeHub 格式的 skill.md — marketplace 安装入口**

```markdown
---
name: ghidra-ai
description: >
    AI-oriented CLI for Ghidra reverse engineering. Use this skill when you need:
    binary analysis, decompilation, disassembly, function inspection, cross-reference
    analysis, string search, memory layout, import/export analysis, type system
    management, and call graph generation.
---

# Ghidra AI-CLI

AI-oriented command-line interface for the Ghidra reverse engineering framework. Import binaries, analyze functions, decompile code, trace cross-references, and explore memory — all from the terminal with JSON output designed for AI agent consumption.

> **Prerequisites:** Ghidra 11.0+ installed with `GHIDRA_INSTALL_DIR` environment variable set, Java 21+, and Node.js 20+.

## Quick Start

```bash
# Set Ghidra installation path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Get program summary
ghidra-ai --project myproject summary

# List functions
ghidra-ai --project myproject functions --limit 50

# Decompile a function
ghidra-ai --project myproject decompile main

# Find cross-references
ghidra-ai --project myproject xref-to 0x401000
```

## Architecture

```
AI Agent ──► ghidra-ai CLI (Node.js) ──TCP──► GhidraCliBridge.java (Ghidra JVM)
```

The CLI connects to a Java bridge running inside Ghidra's headless JVM. This provides:
- **Fast queries** — No JVM startup overhead per command
- **Auto-start** — Bridge starts automatically when needed
- **Per-project isolation** — Each project gets its own bridge process

## Command Reference

See [references/commands.md](references/commands.md) for complete command documentation.

## Analysis Workflows

See [references/workflows.md](references/workflows.md) for step-by-step analysis patterns.

## Bridge Architecture

See [references/bridge.md](references/bridge.md) for technical details on the TCP bridge protocol.

## Output Formats

| Flag | Effect |
|------|--------|
| `--format json` | Compact JSON (default, best for AI agents) |
| `--format pretty` | Pretty-printed JSON |
| `--format compact` | Single-line JSON |

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `GHIDRA_INSTALL_DIR` | Yes | Path to Ghidra installation |
| `GHIDRA_PROJECT_DIR` | No | Base directory for projects (default: cwd) |
```

- [ ] **Step 2: 创建 references/commands.md — 完整命令参考**

```markdown
# Command Reference

## Global Options

| Option | Description |
|--------|-------------|
| `--project <name>` | Ghidra project name (required) |
| `--program <name>` | Program within project |
| `--ghidra-dir <path>` | Ghidra install dir |
| `--project-dir <path>` | Project directory |
| `--format <fmt>` | Output: json (default) | pretty | compact |

## Commands

### summary

Program overview: name, language, entry point, function count, symbol count.

```bash
ghidra-ai --project P summary
```

### functions

List functions with address, size, and signature.

```bash
ghidra-ai --project P functions
ghidra-ai --project P functions --limit 50
ghidra-ai --project P functions --offset 100
```

### decompile

Decompile a function to C pseudocode.

```bash
ghidra-ai --project P decompile main
ghidra-ai --project P decompile 0x401000
```

### disasm

Disassemble instructions at an address.

```bash
ghidra-ai --project P disasm 0x401000
ghidra-ai --project P disasm 0x401000 --count 50
```

### strings

List defined string literals.

```bash
ghidra-ai --project P strings
ghidra-ai --project P strings --limit 200
```

### symbols

List symbols from the symbol table.

```bash
ghidra-ai --project P symbols
```

### xref-to

Find cross-references TO an address.

```bash
ghidra-ai --project P xref-to 0x401000
```

### xref-from

Find cross-references FROM an address.

```bash
ghidra-ai --project P xref-from 0x401000
```

### callers

Find functions that call a given function.

```bash
ghidra-ai --project P callers main
```

### callees

Find functions called by a given function.

```bash
ghidra-ai --project P callees main
```

### mem-map

Show memory block layout with permissions.

```bash
ghidra-ai --project P mem-map
```

### mem-read

Read raw bytes from memory.

```bash
ghidra-ai --project P mem-read 0x401000
ghidra-ai --project P mem-read 0x401000 --size 1024
```

### imports

List imported symbols.

```bash
ghidra-ai --project P imports
```

### exports

List exported symbols.

```bash
ghidra-ai --project P exports
```

### types

List data types (structs, enums, typedefs).

```bash
ghidra-ai --project P types
```

### type

Get details of a specific data type.

```bash
ghidra-ai --project P type MyStruct
```

### comments

List all comments in the program.

```bash
ghidra-ai --project P comments
```
```

- [ ] **Step 3: 创建 references/workflows.md — 分析工作流参考**

```markdown
# Analysis Workflows

## Initial Reconnaissance

```bash
# 1. Get program overview
ghidra-ai --project analysis summary

# 2. List named functions (skip auto-generated FUN_ names)
ghidra-ai --project analysis functions --limit 50

# 3. Find interesting strings
ghidra-ai --project analysis strings --limit 100

# 4. Check imports for suspicious APIs
ghidra-ai --project analysis imports
```

## Deep Dive on a Function

```bash
# 1. Decompile the function
ghidra-ai --project analysis decompile suspicious_func

# 2. Find who calls it
ghidra-ai --project analysis callers suspicious_func

# 3. Find what it calls
ghidra-ai --project analysis callees suspicious_func

# 4. Check cross-references to its address
ghidra-ai --project analysis xref-to 0x401000
```

## Memory Forensics

```bash
# 1. Get memory map
ghidra-ai --project analysis mem-map

# 2. Read specific memory regions
ghidra-ai --project analysis mem-read 0x401000 --size 512

# 3. Check for interesting strings in data sections
ghidra-ai --project analysis strings --limit 200
```

## Type System Analysis

```bash
# 1. List all types
ghidra-ai --project analysis types

# 2. Get details of a specific struct
ghidra-ai --project analysis type MyStruct
```
```

- [ ] **Step 4: 创建 references/bridge.md — 桥接器技术文档**

```markdown
# Bridge Architecture

## Overview

The Ghidra AI-CLI uses a TCP bridge pattern:

```
ghidra-ai CLI ──TCP (localhost)──► GhidraCliBridge.java (GhidraScript)
```

## How It Works

1. CLI checks for an existing bridge port file at `~/.local/share/ghidra-ai/bridge-{hash}.port`
2. If no bridge is running, CLI launches `analyzeHeadless` with `GhidraCliBridge.java` as a post-script
3. Bridge binds a dynamic TCP port on `127.0.0.1` and writes the port number to the port file
4. CLI reads the port file and connects via TCP
5. Commands are sent as JSON lines, responses are JSON lines
6. Bridge stays running until CLI sends `shutdown` or the process is killed

## Wire Protocol

### Request Format

Each command is a single JSON line terminated by newline:

```json
{"action": "decompile", "target": "main"}
```

### Response Format

Each response is a single JSON line:

```json
{"status": "ok", "data": {"function": "main", "decompiledC": "void main() {...}"}}
```

Error responses:

```json
{"status": "error", "code": "not_found", "message": "No function at: 0x999999"}
```

## Supported Actions

| Action | Parameters | Description |
|--------|-----------|-------------|
| `ping` | none | Health check, returns `pong` |
| `shutdown` | none | Graceful shutdown |
| `summary` | none | Program summary |
| `function_list` | `limit`, `offset` | List functions |
| `decompile` | `target` | Decompile function |
| `disassemble` | `target`, `count` | Disassemble instructions |
| `strings_list` | `limit` | List defined strings |
| `symbol_list` | none | List symbols |
| `xref_to` | `address` | References to address |
| `xref_from` | `address` | References from address |
| `memory_map` | none | Memory block layout |
| `memory_read` | `address`, `size` | Read raw memory |
| `imports_list` | none | List imports |
| `exports_list` | none | List exports |
| `type_list` | none | List data types |
| `type_get` | `name` | Get type details |
| `comment_list` | none | List comments |
| `graph_callers` | `function` | Caller graph |
| `graph_callees` | `function` | Callee graph |

## Process Management

- Port file: `~/.local/share/ghidra-ai/bridge-{project_hash}.port`
- PID file: `~/.local/share/ghidra-ai/bridge-{project_hash}.pid`
- Auto-cleanup on CLI exit or `shutdown` command
- Stale port files are detected via ping before reuse
```

- [ ] **Step 5: 验证 LobeHub skill 目录结构**
Run: `find /Users/cc11001100/github/android-reverse-hub/AI-ghidra/CC11001100-AI-ghidra-ghidra-ai -type f | sort`
Expected:
  - Exit code: 0
  - Output contains: "skill.md"
  - Output contains: "references/commands.md"
  - Output contains: "references/workflows.md"
  - Output contains: "references/bridge.md"

- [ ] **Step 6: 提交**
Run: `git add CC11001100-AI-ghidra-ghidra-ai/ && git commit -m "feat(marketplace): add LobeHub Skills marketplace format with skill.md and references"`

---

### Task 5: 项目根目录配置和文档 — 确保仓库可被 marketplace 发现

**Depends on:** Task 4
**Files:**
- Create: `CLAUDE.md`
- Modify: `.gitignore` (添加 `cli/node_modules/` 和 `cli/dist/`)
- Create: `cli/README.md`

- [ ] **Step 1: 创建 CLAUDE.md — Claude Code 项目级配置文件**

```markdown
# AI-ghidra

Ghidra reverse engineering framework with AI-oriented CLI integration.

## Project Structure

- `Ghidra/` — Ghidra source code (Java, Gradle)
- `cli/` — AI-oriented CLI (`ghidra-ai`) and Java bridge
  - `bridge/` — GhidraCliBridge.java TCP bridge
  - `src/` — Node.js CLI source (TypeScript)
- `.claude/skills/` — Claude Code skill definitions
- `CC11001100-AI-ghidra-ghidra-ai/` — LobeHub Skills marketplace format

## Building

```bash
# Build Ghidra (full)
./gradlew buildGhidra

# Build CLI only
cd cli && npm install && npm run build
```

## Using ghidra-ai CLI

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
ghidra-ai --project myproject summary
ghidra-ai --project myproject decompile main
```

## Key Files

| File | Purpose |
|------|---------|
| `cli/bridge/GhidraCliBridge.java` | TCP bridge running in Ghidra JVM |
| `cli/src/index.ts` | CLI entry point |
| `cli/src/bridge.ts` | Bridge client (TCP connection management) |
| `cli/src/commands.ts` | Command handlers |
| `.claude/skills/ghidra-ai/SKILL.md` | Claude Code skill definition |
| `CC11001100-AI-ghidra-ghidra-ai/skill.md` | LobeHub marketplace skill |
```

- [ ] **Step 2: 修改 .gitignore — 添加 CLI 构建产物忽略规则**
文件: `.gitignore`

```text
# AI-CLI build artifacts
cli/node_modules/
cli/dist/
cli/*.tgz

# Bridge runtime files
*.port
*.pid
```

- [ ] **Step 3: 创建 cli/README.md — CLI 使用文档**

```markdown
# ghidra-ai

AI-oriented CLI for Ghidra reverse engineering.

## Install

```bash
cd cli && npm install && npm run build
npm link  # makes ghidra-ai available globally
```

## Prerequisites

- Ghidra 11.0+ with `GHIDRA_INSTALL_DIR` set
- Java 21+
- Node.js 20+

## Usage

```bash
# Program summary
ghidra-ai --project myproject summary

# List functions
ghidra-ai --project myproject functions --limit 50

# Decompile
ghidra-ai --project myproject decompile main

# Cross-references
ghidra-ai --project myproject xref-to 0x401000

# Memory map
ghidra-ai --project myproject mem-map
```

## Architecture

```
ghidra-ai CLI ──TCP──► GhidraCliBridge.java (GhidraScript in analyzeHeadless)
```

The CLI auto-starts the Java bridge when needed. Each project gets its own bridge process.
```

- [ ] **Step 4: 验证项目结构完整性**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && ls -la CLAUDE.md .claude/skills/ghidra-ai/SKILL.md CC11001100-AI-ghidra-ghidra-ai/skill.md cli/README.md cli/bridge/GhidraCliBridge.java cli/src/index.ts cli/src/bridge.ts cli/src/commands.ts`
Expected:
  - Exit code: 0
  - All 9 files listed

- [ ] **Step 5: 提交**
Run: `git add CLAUDE.md .gitignore cli/README.md && git commit -m "feat(config): add CLAUDE.md project config, .gitignore updates, and CLI documentation"`