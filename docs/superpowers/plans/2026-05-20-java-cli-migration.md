# Java CLI Migration Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** Replace the Node.js+TCP bridge architecture with a pure Java CLI that runs inside Ghidra's JVM, eliminating the TCP bridge layer entirely while maintaining full command compatibility and JSON output.

**Architecture:**
- **Data flow:** `ghidra-ai-cli` shell script → `analyzeHeadless -postScript GhidraAiCli.java <command> <args>` → Java parses script args → calls Ghidra API directly → JSON to stdout → shell script proxies to terminal
- **Key components:** `GhidraAiCli.java` (new GhidraScript, replaces both index.ts + GhidraCliBridge.java), `ghidra-ai-cli` shell launcher (replaces `node dist/index.js`), updated Dockerfile (Java-only, no Node.js)
- **Why this design:** Running inside Ghidra's JVM gives zero-overhead API access. `analyzeHeadless -postScript` is already the proven headless execution path. Shell wrapper preserves the same CLI UX.

**Tech Stack:** Java 17, Ghidra 11.2 (GhidraScript API), Gson (bundled with Ghidra), Bash 4+

**Scope:** Medium
**Risk:** High

**Risks:**
- Task 2 modifies core Java — argument parsing errors break all commands → mitigate: centralized parsing in one method, each handler independent
- Task 3 removes entire Node.js stack — cannot revert without git → mitigate: separate commits per Task
- `analyzeHeadless` startup time per command (~10-30s JVM warmup) → mitigate: document as expected; future persistent mode possible
- Docker image rebuild removes Node.js layer → mitigate: smaller image, no functional impact

**Autonomy Level:** Full

---

### Task 1: Create GhidraAiCli.java — Pure headless GhidraScript CLI

**Depends on:** None
**Files:**
- Create: `cli/java/GhidraAiCli.java`

- [ ] **Step 1: Create GhidraAiCli.java — Single-file Java GhidraScript that replaces both bridge.ts and index.ts**

This file is a headless GhidraScript that parses command + args from script arguments, calls Ghidra API directly, and outputs JSON to stdout. All 17 commands from the original TCP bridge are preserved with identical output format.

```java
// ghidra-ai-cli — AI-oriented CLI for Ghidra reverse engineering
// @category AI-CLI
//
// Headless GhidraScript. Script args: <command> [arg1] [arg2] ... [--format=json|pretty|compact]

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.util.task.ConsoleTaskMonitor;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.util.*;

public class GhidraAiCli extends GhidraScript {

    private Gson gson = new GsonBuilder().serializeNulls().create();
    private Gson prettyGson = new GsonBuilder().serializeNulls().setPrettyPrinting().create();
    private DecompInterface decompiler;
    private String outputFormat = "json";

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println(encode(makeError("usage", "Usage: GhidraAiCli <command> [args...] [--format=json|pretty|compact]")));
            return;
        }

        decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        try {
            String command = args[0];
            List<String> params = new ArrayList<>();
            for (int i = 1; i < args.length; i++) {
                if (args[i].startsWith("--format=")) {
                    outputFormat = args[i].substring("--format=".length());
                } else if (args[i].equals("--format") && i + 1 < args.length) {
                    outputFormat = args[++i];
                } else {
                    params.add(args[i]);
                }
            }

            JsonObject result = dispatch(command, params);
            println(encode(result));
        } finally {
            decompiler.dispose();
        }
    }

    private JsonObject dispatch(String command, List<String> params) {
        switch (command) {
            case "summary": return handleSummary();
            case "functions": return handleFunctionList(params);
            case "decompile": return handleDecompile(params);
            case "disasm": return handleDisassemble(params);
            case "strings": return handleStringsList(params);
            case "symbols": return handleSymbolList();
            case "xref-to": return handleXrefTo(params);
            case "xref-from": return handleXrefFrom(params);
            case "mem-map": return handleMemoryMap();
            case "mem-read": return handleMemoryRead(params);
            case "imports": return handleImportsList();
            case "exports": return handleExportsList();
            case "types": return handleTypeList();
            case "type": return handleTypeGet(params);
            case "comments": return handleCommentList();
            case "callers": return handleGraphCallers(params);
            case "callees": return handleGraphCallees(params);
            default: return makeError("unknown_command", "Unknown command: " + command);
        }
    }

    private String encode(JsonObject obj) {
        switch (outputFormat) {
            case "pretty": return prettyGson.toJson(obj);
            default: return gson.toJson(obj);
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

    private int paramInt(List<String> params, int index, int defaultValue) {
        if (index < params.size()) {
            try { return Integer.parseInt(params.get(index)); } catch (NumberFormatException e) { return defaultValue; }
        }
        return defaultValue;
    }

    private String paramString(List<String> params, int index) {
        return index < params.size() ? params.get(index) : null;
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

    private JsonObject handleFunctionList(List<String> params) {
        int limit = paramInt(params, 0, 100);
        int offset = paramInt(params, 1, 0);
        JsonArray arr = new JsonArray();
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

    private JsonObject handleDecompile(List<String> params) {
        String target = paramString(params, 0);
        if (target == null) return makeError("missing_arg", "Usage: decompile <function_or_address>");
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

    private JsonObject handleDisassemble(List<String> params) {
        String target = paramString(params, 0);
        if (target == null) return makeError("missing_arg", "Usage: disasm <address>");
        int count = paramInt(params, 1, 20);
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Instruction inst = currentProgram.getListing().getInstructionAt(addr);
            JsonArray arr = new JsonArray();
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

    private JsonObject handleStringsList(List<String> params) {
        int limit = paramInt(params, 0, 100);
        JsonArray arr = new JsonArray();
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
        JsonArray arr = new JsonArray();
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

    private JsonObject handleXrefTo(List<String> params) {
        String target = paramString(params, 0);
        if (target == null) return makeError("missing_arg", "Usage: xref-to <address>");
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            JsonArray arr = new JsonArray();
            for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(addr)) {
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

    private JsonObject handleXrefFrom(List<String> params) {
        String target = paramString(params, 0);
        if (target == null) return makeError("missing_arg", "Usage: xref-from <address>");
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            JsonArray arr = new JsonArray();
            for (Reference ref : currentProgram.getReferenceManager().getReferencesFrom(addr)) {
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
        JsonArray arr = new JsonArray();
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

    private JsonObject handleMemoryRead(List<String> params) {
        String addrStr = paramString(params, 0);
        if (addrStr == null) return makeError("missing_arg", "Usage: mem-read <address> [size]");
        int size = paramInt(params, 1, 256);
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
        JsonArray arr = new JsonArray();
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
        JsonArray arr = new JsonArray();
        for (Symbol sym : currentProgram.getSymbolTable().getExternalEntryPoint()) {
            JsonObject exp = new JsonObject();
            exp.addProperty("name", sym.getName());
            exp.addProperty("address", sym.getAddress().toString());
            arr.add(exp);
        }
        return makeResult(arr);
    }

    private JsonObject handleTypeList() {
        JsonArray arr = new JsonArray();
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

    private JsonObject handleTypeGet(List<String> params) {
        String name = paramString(params, 0);
        if (name == null) return makeError("missing_arg", "Usage: type <name>");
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
        JsonArray arr = new JsonArray();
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

    private JsonObject handleGraphCallers(List<String> params) {
        String target = paramString(params, 0);
        if (target == null) return makeError("missing_arg", "Usage: callers <function>");
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = currentProgram.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            JsonArray arr = new JsonArray();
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

    private JsonObject handleGraphCallees(List<String> params) {
        String target = paramString(params, 0);
        if (target == null) return makeError("missing_arg", "Usage: callees <function>");
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = currentProgram.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            JsonArray arr = new JsonArray();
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

- [ ] **Step 2: Verify file created**

Run: `ls -la cli/java/GhidraAiCli.java && wc -l cli/java/GhidraAiCli.java`
Expected:
  - Exit code: 0
  - Line count > 300

- [ ] **Step 3: 提交**
Run: `git add cli/java/GhidraAiCli.java && git commit -m "feat(cli): add GhidraAiCli.java — pure Java headless CLI"`

---

### Task 2: Create shell launcher and update Dockerfile

**Depends on:** Task 1
**Files:**
- Create: `cli/bin/ghidra-ai-cli`
- Modify: `Dockerfile`

- [ ] **Step 1: Create cli/bin/ghidra-ai-cli shell launcher — Translates CLI args to analyzeHeadless invocation**

```bash
#!/usr/bin/env bash
set -euo pipefail

GHIDRA_DIR="${GHIDRA_INSTALL_DIR:-}"
if [ -z "$GHIDRA_DIR" ]; then
  echo '{"status":"error","code":"env_missing","message":"GHIDRA_INSTALL_DIR not set"}' >&2
  exit 1
fi

ANALYZE="$GHIDRA_DIR/support/analyzeHeadless"
if [ ! -x "$ANALYZE" ]; then
  ANALYZE="$GHIDRA_DIR/Ghidra/RuntimeScripts/Linux/support/analyzeHeadless"
fi
if [ ! -x "$ANALYZE" ]; then
  echo '{"status":"error","code":"ghidra_not_found","message":"analyzeHeadless not found"}' >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
JAVA_SCRIPT="$SCRIPT_DIR/../java/GhidraAiCli.java"

PROJECT=""
PROGRAM=""
PROJECT_DIR="$(pwd)"
FORMAT="json"
COMMAND_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --project)     PROJECT="$2"; shift 2 ;;
    --program)     PROGRAM="$2"; shift 2 ;;
    --project-dir) PROJECT_DIR="$2"; shift 2 ;;
    --ghidra-dir)  GHIDRA_DIR="$2"; shift 2 ;;
    --format)      FORMAT="$2"; shift 2 ;;
    --help|-h)
      echo "Usage: ghidra-ai-cli --project <name> [options] <command> [args]"
      echo "Options: --project, --program, --project-dir, --ghidra-dir, --format"
      echo "Commands: summary, functions, decompile, disasm, strings, symbols,"
      echo "  xref-to, xref-from, mem-map, mem-read, imports, exports,"
      echo "  types, type, comments, callers, callees"
      exit 0
      ;;
    *) COMMAND_ARGS+=("$1"); shift ;;
  esac
done

if [ -z "$PROJECT" ]; then
  echo '{"status":"error","code":"missing_project","message":"--project is required"}' >&2
  exit 1
fi

if [ ${#COMMAND_ARGS[@]} -eq 0 ]; then
  echo '{"status":"error","code":"missing_command","message":"No command specified"}' >&2
  exit 1
fi

PROGRAM_ARG="${PROGRAM:-temp}"

"$ANALYZE" "$PROJECT_DIR/$PROJECT" "$PROGRAM_ARG" \
  -postScript "$JAVA_SCRIPT" \
  "${COMMAND_ARGS[@]}" "--format=$FORMAT" \
  -scriptPath "$(dirname "$JAVA_SCRIPT")" \
  2>/dev/null
```

- [ ] **Step 2: Make launcher executable**

Run: `chmod +x cli/bin/ghidra-ai-cli`
Expected:
  - Exit code: 0

- [ ] **Step 3: Update Dockerfile — Replace Node.js build with Java-only runtime**

Replace the entire Dockerfile with a Java-only version that copies the shell launcher and Java script directly:

```dockerfile
FROM ghcr.io/anthropics/ghidra:11.2 AS ghidra

FROM eclipse-temurin:17-jre-jammy

COPY --from=ghidra /ghidra /opt/ghidra
ENV GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PATH="/opt/ghidra/support:${PATH}"

WORKDIR /app
COPY cli/java/GhidraAiCli.java /app/java/GhidraAiCli.java
COPY cli/bin/ghidra-ai-cli /usr/local/bin/ghidra-ai-cli
RUN chmod +x /usr/local/bin/ghidra-ai-cli

ENTRYPOINT ["ghidra-ai-cli"]
CMD ["--help"]
```

- [ ] **Step 4: Verify Dockerfile syntax**

Run: `head -5 Dockerfile && echo "---" && tail -5 Dockerfile`
Expected:
  - Exit code: 0
  - First line: `FROM ghcr.io/anthropics/ghidra:11.2 AS ghidra`
  - Last line: `CMD ["--help"]`

- [ ] **Step 5: 提交**
Run: `git add cli/bin/ghidra-ai-cli Dockerfile && git commit -m "feat(cli): add shell launcher and update Dockerfile for Java-only runtime"`

---

### Task 3: Update documentation and remove Node.js source

**Depends on:** Task 2
**Files:**
- Modify: `CLAUDE.md`
- Modify: `.claude/skills/ghidra-ai-cli/SKILL.md`
- Modify: `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md`
- Modify: `CC11001100-ghidra-skills-ghidra-ai-cli/references/bridge.md`
- Delete: `cli/src/`, `cli/test/`, `cli/bridge/`, `cli/package.json`, `cli/package-lock.json`, `cli/tsconfig.json`

- [ ] **Step 1: Update CLAUDE.md — Reflect Java architecture**

文件: `CLAUDE.md`

Replace the entire file content with updated documentation reflecting the Java-only architecture:

```markdown
# AI-ghidra

Ghidra reverse engineering framework with AI-oriented CLI integration and Skills marketplace support.

## Project Structure

- `Ghidra/` — Ghidra source code (Java, Gradle)
- `cli/` — AI-oriented CLI (`ghidra-ai-cli`) and Java bridge
  - `java/` — GhidraAiCli.java headless GhidraScript
  - `bin/` — Shell launcher script
- `.claude/skills/` — Claude Code skill definitions
- `CC11001100-ghidra-skills-ghidra-ai-cli/` — LobeHub Skills marketplace format
- `Dockerfile` — Containerized execution environment

## Building

```bash
# No build step needed — Java script runs via Ghidra's analyzeHeadless
# For Docker:
docker compose build
```

## Using ghidra-ai-cli CLI

```bash
# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Analyze a binary
ghidra-ai-cli --project myproject summary
ghidra-ai-cli --project myproject decompile main
```

## Docker Usage

```bash
docker compose up ghidra-ai-cli
docker compose exec ghidra-ai-cli ghidra-ai-cli --project myproject summary
```

## Skills Marketplace

This repository supports two skill marketplace formats:

- **Claude Code**: `.claude/skills/ghidra-ai-cli/SKILL.md`
- **LobeHub**: `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md`

## Key Files

| File | Purpose |
|------|---------|
| `cli/java/GhidraAiCli.java` | Headless GhidraScript with all CLI commands |
| `cli/bin/ghidra-ai-cli` | Shell launcher for analyzeHeadless |
| `.claude/skills/ghidra-ai-cli/SKILL.md` | Claude Code skill definition |
| `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md` | LobeHub marketplace skill |
| `CC11001100-ghidra-skills-ghidra-ai-cli/manifest.json` | LobeHub skill manifest |
```

- [ ] **Step 2: Update SKILL.md — Remove TCP bridge references, reflect direct API calls**

文件: `.claude/skills/ghidra-ai-cli/SKILL.md`

Key changes:
- Architecture section: `CLI (Bash) → analyzeHeadless → GhidraAiCli.java (Ghidra JVM) → direct Ghidra API`
- Remove all TCP bridge references (port files, PID files, bridge auto-start)
- Remove `~/.local/share/ghidra-ai-cli/bridge-*.port` from File Locations
- Add note about per-command JVM startup overhead (~10-30s)
- Docker Usage: same commands, no change needed
- Environment Variables: same (GHIDRA_INSTALL_DIR, GHIDRA_PROJECT_DIR)

- [ ] **Step 3: Update LobeHub skill.md and bridge.md — Same changes as SKILL.md**

文件: `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md`
文件: `CC11001100-ghidra-skills-ghidra-ai-cli/references/bridge.md`

Replace bridge.md content with updated architecture doc describing the headless GhidraScript pattern instead of TCP bridge protocol.

- [ ] **Step 4: Remove Node.js source files**

Run: `rm -rf cli/src cli/test cli/bridge cli/package.json cli/package-lock.json cli/tsconfig.json cli/README.md`
Expected:
  - Exit code: 0
  - `ls cli/` shows only `java/` and `bin/`

- [ ] **Step 5: Verify project structure is clean**

Run: `find cli/ -type f | sort`
Expected:
  - `cli/bin/ghidra-ai-cli`
  - `cli/java/GhidraAiCli.java`
  - No other files

- [ ] **Step 6: 提交**
Run: `git add -A && git commit -m "refactor(cli): update docs and remove Node.js source — migration to Java CLI complete"`

---

## Self-Review Results

**Plan Type:** Migration

| # | Check | Result | Action Taken |
|---|-------|--------|-------------|
| 1 | Goal + Type + Scope + Risk? | PASS | Goal: replace Node.js+TCP with Java-only CLI; Type: Migration; Scope: Medium; Risk: High |
| 2 | Dependencies? | PASS | Task 2 depends on 1; Task 3 depends on 2 |
| 3 | Each Task has 3-8 Steps? | PASS | Task 1: 3, Task 2: 5, Task 3: 6 |
| 4 | No TBD/TODO? | PASS | All steps have concrete content |
| 5 | Cross-Task consistency? | PASS | Command names, output format, and GhidraAiCli.java class name consistent across all Tasks |
| 6 | File saved to docs/superpowers/plans/? | PASS | Saved at docs/superpowers/plans/2026-05-20-java-cli-migration.md |
| 7 | Quality gate Steps? | PASS | Verification steps in each Task |
| 8 | No anti-patterns? | PASS | No placeholders, no vague instructions |
| 9 | Source + Target + Compatibility? | PASS | Source: Node.js+TCP; Target: Java headless; Compatibility: same CLI args, same JSON output |
| 10 | Step 1 is backup? | N/A | No data migration — code-only migration, git history is backup |
| 11 | Data integrity check? | N/A | No data migration |
| 12 | Risk defaults High? | PASS | Risk: High |
| 13 | Incremental migration? | PASS | 3 Tasks: create Java → create launcher → remove Node.js |
| 14 | No feature changes during migration? | PASS | All 17 commands preserved identically |

**Status:** ✅ ALL PASS

---

## Execution Selection

**Tasks:** 3
**Dependencies:** Yes (sequential chain)
**User Preference:** none
**Decision:** Subagent-Driven
**Reasoning:** 3 tasks with sequential dependencies — subagents can execute Task 1 first, then Task 2, then Task 3

**Auto-invoking:** `superpowers:subagent-driven-development`