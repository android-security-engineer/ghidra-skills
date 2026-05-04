// Ghidra AI-CLI Bridge - TCP socket server for AI agent commands
// @category AI-CLI Bridge
// @keybinding
// @menupath Tools.Start AI-CLI Bridge
// @toolbar
//
// Single-file GhidraScript that runs a persistent TCP server inside Ghidra
// to serve AI-CLI commands. Uses Ghidra's bundled Gson for JSON serialization.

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
import com.google.gson.JsonArray;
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
                case "shutdown": return makeOk("shutting_down");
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

    private JsonObject handleStringsList(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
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

    private JsonObject handleXrefTo(JsonObject cmd) {
        String target = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            JsonArray arr = new JsonArray();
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
            JsonArray arr = new JsonArray();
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

    private JsonObject handleGraphCallers(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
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

    private JsonObject handleGraphCallees(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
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