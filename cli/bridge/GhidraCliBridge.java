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
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.symbol.*;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;

import ghidra.program.model.mem.MemoryAccessException;

import java.util.Iterator;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

@java.lang.SuppressWarnings("removal")
public class GhidraCliBridge extends GhidraScript {

    private Gson gson = new GsonBuilder().serializeNulls().create();
    private volatile boolean running = true;
    // All command handling is delegated to the shared CliCommandCore so this host
    // and the one-shot GhidraAiCli host cannot drift. autoSave / shutdown state now
    // live inside the core.
    private CliCommandCore core;

    @Override
    public void run() throws Exception {
        String[] scriptArgs = getScriptArgs();
        if (scriptArgs.length < 1) {
            printerr("Usage: GhidraCliBridge.java <port_file_path> [port]");
            return;
        }
        String portFilePath = scriptArgs[0];
        int requestedPort = 0; // 0 = auto-assign
        if (scriptArgs.length >= 2) {
            try { requestedPort = Integer.parseInt(scriptArgs[1]); } catch (NumberFormatException e) { requestedPort = 0; }
        }

        // GhidraScript wraps run() in a single session-long transaction
        // (FlatProgramAPI start()/end()). For a persistent server that is wrong:
        // every write would pile into one giant transaction that only commits when
        // run() returns at shutdown, so a SIGKILL would lose all edits and the undo
        // stack would grow unbounded. Close that ambient transaction now and manage
        // one transaction per write command instead — the same model ghidra-mcp uses
        // for headless mode (DirectThreadingStrategy). end() is guarded on a -1
        // transaction id, so the framework's own end(true) in the finally is a no-op.
        end(true);

        core = new CliCommandCore(currentProgram);
        // Inject the active project so project-scoped actions (e.g. version_tracking)
        // can enumerate VT sessions and open DomainFiles. Null when running on a
        // temporary program (no project context).
        try { core.setProject(getState().getProject()); } catch (Exception ignore) {}

        ServerSocket serverSocket = new ServerSocket(requestedPort, 50, InetAddress.getByName("127.0.0.1"));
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
                        JsonObject response;
                        try {
                            JsonObject cmd = JsonParser.parseString(line).getAsJsonObject();
                            response = core.dispatch(cmd);
                        } catch (Exception e) {
                            response = new JsonObject();
                            response.addProperty("status", "error");
                            response.addProperty("message", e.getMessage() == null ? e.toString() : e.getMessage());
                        }
                        out.println(gson.toJson(response));
                        // A "shutdown" command sets the flag inside the core; the reply is
                        // flushed above, so we can now stop accepting and exit cleanly.
                        if (core.isShutdownRequested()) { running = false; break; }
                    }
                }
            } catch (Exception e) {
                if (running) printerr("Client error: " + e.getMessage());
            }
        }
        core.close();
        serverSocket.close();
    }
}
