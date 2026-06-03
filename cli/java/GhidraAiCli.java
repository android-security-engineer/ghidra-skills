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
