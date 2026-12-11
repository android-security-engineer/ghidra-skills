// Ghidra AI-CLI GUI Plugin — headed (GUI) mode host for the AI-oriented Ghidra CLI
//
// Runs as a ProgramPlugin inside the Ghidra GUI, exposing the same TCP line-JSON
// protocol that the headless GhidraCliBridge uses. The TS CLI connects via
// `--gui` and can drive all 182 shared actions (delegated to CliCommandCore) plus
// 25 GUI-only actions (cursor, selection, navigation, program lifecycle, project
// management, scripting, function documentation, archive ingest, prompt policy,
// inline scripts) that only exist in a live CodeBrowser.
//
// All dispatch runs on the Swing EDT via SwingUtilities.invokeAndWait to satisfy
// Ghidra's threading model (DB writes, navigation, and selection must happen on EDT).

package com.androidsecurityengineer.ghidraai;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import docking.options.OptionsService;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.services.ProgramManager;
import ghidra.framework.options.Options;
import ghidra.framework.plugintool.*;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.data.DataType;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.Msg;

import javax.swing.SwingUtilities;

import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Set;

//@formatter:off
@PluginInfo(
    status = PluginStatus.STABLE,
    packageName = PluginCategoryNames.ANALYSIS,
    category = PluginCategoryNames.ANALYSIS,
    shortDescription = "AI-CLI TCP bridge for Ghidra GUI",
    description = "Exposes a TCP line-JSON server inside the Ghidra GUI so that " +
                  "ghidra-ai-cli can drive analysis, navigation, and editing interactively. " +
                  "Delegates shared actions to CliCommandCore and adds GUI-only actions " +
                  "(cursor, selection, navigation) that require a live CodeBrowser."
)
//@formatter:on
public class GhidraAiGuiPlugin extends ProgramPlugin {

    private static final String OPTION_NAME = "Ghidra AI-CLI";
    private static final String PORT_OPTION = "Port";
    private static final int DEFAULT_PORT = 18500;
    private static final String GUI_PORT_FILE = System.getProperty("user.home")
        + "/.local/share/ghidra-ai-cli/gui.port";

    // GUI-only action names — handled by this plugin, not delegated to core
    private static final Set<String> GUI_ONLY_ACTIONS = Set.of(
        "get_current_address",
        "get_current_function",
        "get_current_selection",
        "get_current_highlight",
        "goto_address",
        "set_selection",
        "list_open_programs",
        "open_program",
        "close_program",
        "switch_program",
        "save_all_programs",
        "get_current_program_info",
        "import_file",
        "list_project_files",
        "create_project_folder",
        "delete_project_file",
        "run_ghidra_script",
        "set_function_tag_comment",
        "set_function_this_type",
        "get_function_documentation",
        "clear_function_comments",
        // Phase 10 — additional GUI-only actions from bethington gap closure
        "archive_ingest_function",
        "archive_ingest_program",
        "prompt_policy",
        "run_script_inline",
        // Phase 14i — bethington GUI tool lifecycle (require a running PluginTool/FrontEnd)
        "running_tools",
        "launch_codebrowser"
    );

    private Gson gson = new GsonBuilder().serializeNulls().create();
    private CliCommandCore core;
    private volatile boolean running = true;
    private ServerSocket serverSocket;
    private Thread serverThread;
    private int configuredPort = DEFAULT_PORT;

    public GhidraAiGuiPlugin(PluginTool tool) {
        super(tool);
    }

    @Override
    public void init() {
        super.init();

        // Register tool option for the TCP port
        Options options = tool.getOptions(OPTION_NAME);
        if (options.getInt(PORT_OPTION, -1) == -1) {
            options.setInt(PORT_OPTION, DEFAULT_PORT);
        }
        configuredPort = options.getInt(PORT_OPTION, DEFAULT_PORT);

        // Start the TCP server on a background thread
        startServer();
    }

    @Override
    public void dispose() {
        running = false;
        closeCore();
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException e) {
            Msg.error(this, "Error closing GUI server socket: " + e.getMessage());
        }
        if (serverThread != null) {
            serverThread.interrupt();
        }
        removePortFile();
        super.dispose();
    }

    @Override
    protected void programActivated(Program program) {
        // Rebuild the core when the active program changes
        closeCore();
        if (program != null) {
            core = new CliCommandCore(program);
            // Bind the active project (tool-owned) so project-scoped actions such as
            // version_tracking can reach VT sessions and DomainFiles.
            try { core.setProject(tool.getProject()); } catch (Exception ignore) {}
        }
    }

    // ------------------------------------------------------------------
    // TCP server
    // ------------------------------------------------------------------

    private void startServer() {
        serverThread = new Thread(this::serve, "ghidra-ai-gui-server");
        serverThread.setDaemon(true);
        serverThread.start();
    }

    private void serve() {
        try {
            serverSocket = new ServerSocket(
                configuredPort, 50, InetAddress.getByName("127.0.0.1"));
        } catch (IOException e) {
            Msg.error(this, "Cannot bind GUI server on port " + configuredPort + ": " + e.getMessage());
            return;
        }

        int actualPort = serverSocket.getLocalPort();
        writePortFile(actualPort);
        Msg.info(this, "Ghidra AI-CLI GUI server listening on 127.0.0.1:" + actualPort);

        while (running) {
            try {
                Socket client = serverSocket.accept();
                handleClient(client);
            } catch (IOException e) {
                if (running) {
                    Msg.error(this, "Accept error: " + e.getMessage());
                }
            }
        }
    }

    private void handleClient(Socket client) {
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
                    response = dispatchOnEdt(cmd);
                } catch (Exception e) {
                    response = new JsonObject();
                    response.addProperty("status", "error");
                    response.addProperty("message", e.getMessage() == null ? e.toString() : e.getMessage());
                }
                out.println(gson.toJson(response));

                // Check shutdown after flushing the reply
                if (core != null && core.isShutdownRequested()) {
                    running = false;
                    break;
                }
            }
        } catch (IOException e) {
            if (running) {
                Msg.error(this, "Client IO error: " + e.getMessage());
            }
        } finally {
            try { client.close(); } catch (IOException ignored) {}
        }
    }

    /**
     * Dispatch a command on the Swing EDT. All Ghidra DB writes, navigation,
     * and selection changes must happen on the EDT.
     */
    private JsonObject dispatchOnEdt(JsonObject cmd) throws Exception {
        final JsonObject[] result = new JsonObject[1];
        final Exception[] error = new Exception[1];

        if (SwingUtilities.isEventDispatchThread()) {
            return dispatch(cmd);
        }

        SwingUtilities.invokeAndWait(() -> {
            try {
                result[0] = dispatch(cmd);
            } catch (Exception e) {
                error[0] = e;
            }
        });

        if (error[0] != null) throw error[0];
        return result[0];
    }

    /**
     * Core dispatch: GUI-only actions are handled here; everything else
     * is delegated to CliCommandCore.
     */
    private JsonObject dispatch(JsonObject cmd) {
        String action = cmd.has("action") ? cmd.get("action").getAsString() : "";

        if (GUI_ONLY_ACTIONS.contains(action)) {
            return handleGuiOnly(action, cmd);
        }

        // Delegate shared actions to the core
        if (core == null) {
            JsonObject err = new JsonObject();
            err.addProperty("status", "error");
            err.addProperty("message", "No active program — open a program in the GUI first");
            return err;
        }
        return core.dispatch(cmd);
    }

    // ------------------------------------------------------------------
    // GUI-only handlers
    // ------------------------------------------------------------------

    private JsonObject handleGuiOnly(String action, JsonObject cmd) {
        switch (action) {
            case "get_current_address":
                return handleGetCurrentAddress();
            case "get_current_function":
                return handleGetCurrentFunction();
            case "get_current_selection":
                return handleGetCurrentSelection();
            case "get_current_highlight":
                return handleGetCurrentHighlight();
            case "goto_address":
                return handleGotoAddress(cmd);
            case "set_selection":
                return handleSetSelection(cmd);
            case "list_open_programs":
                return handleListOpenPrograms();
            case "open_program":
                return handleOpenProgram(cmd);
            case "close_program":
                return handleCloseProgram(cmd);
            case "switch_program":
                return handleSwitchProgram(cmd);
            case "save_all_programs":
                return handleSaveAllPrograms();
            case "get_current_program_info":
                return handleGetCurrentProgramInfo();
            case "import_file":
                return handleImportFile(cmd);
            case "list_project_files":
                return handleListProjectFiles();
            case "create_project_folder":
                return handleCreateProjectFolder(cmd);
            case "delete_project_file":
                return handleDeleteProjectFile(cmd);
            case "run_ghidra_script":
                return handleRunGhidraScript(cmd);
            case "set_function_tag_comment":
                return handleSetFunctionTagComment(cmd);
            case "set_function_this_type":
                return handleSetFunctionThisType(cmd);
            case "get_function_documentation":
                return handleGetFunctionDocumentation(cmd);
            case "clear_function_comments":
                return handleClearFunctionComments(cmd);
            // Phase 10 — additional GUI-only handlers
            case "archive_ingest_function":
                return handleArchiveIngestFunction(cmd);
            case "archive_ingest_program":
                return handleArchiveIngestProgram(cmd);
            case "prompt_policy":
                return handlePromptPolicy(cmd);
            case "run_script_inline":
                return handleRunScriptInline(cmd);
            // Phase 14i — bethington GUI tool lifecycle
            case "running_tools":
                return handleRunningTools();
            case "launch_codebrowser":
                return handleLaunchCodeBrowser(cmd);
            default:
                return makeError("unknown_gui_action", "Unknown GUI action: " + action);
        }
    }

    private JsonObject handleGetCurrentAddress() {
        ProgramLocation loc = getProgramLocation();
        if (loc == null) {
            return makeError("no_location", "No cursor location — click in a listing view");
        }
        Address addr = loc.getAddress();
        JsonObject r = new JsonObject();
        r.addProperty("address", addr.toString());
        return makeResult(r);
    }

    private JsonObject handleGetCurrentFunction() {
        ProgramLocation loc = getProgramLocation();
        if (loc == null) {
            return makeError("no_location", "No cursor location — click in a listing view");
        }
        Program prog = getCurrentProgram();
        if (prog == null) {
            return makeError("no_program", "No active program");
        }
        Function func = prog.getFunctionManager().getFunctionContaining(loc.getAddress());
        if (func == null) {
            return makeError("no_function", "No function at current location");
        }
        JsonObject r = new JsonObject();
        r.addProperty("name", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        r.addProperty("signature", func.getSignature(false).toString());
        return makeResult(r);
    }

    private JsonObject handleGetCurrentSelection() {
        ProgramSelection sel = getProgramSelection();
        if (sel == null || sel.isEmpty()) {
            JsonObject r = new JsonObject();
            r.addProperty("has_selection", false);
            return makeResult(r);
        }
        JsonArray ranges = new JsonArray();
        for (AddressRange range : sel) {
            JsonObject ro = new JsonObject();
            ro.addProperty("min", range.getMinAddress().toString());
            ro.addProperty("max", range.getMaxAddress().toString());
            ro.addProperty("length", range.getLength());
            ranges.add(ro);
        }
        JsonObject r = new JsonObject();
        r.addProperty("has_selection", true);
        r.addProperty("num_ranges", ranges.size());
        r.add("ranges", ranges);
        return makeResult(r);
    }

    private JsonObject handleGetCurrentHighlight() {
        ProgramSelection hl = getProgramHighlight();
        if (hl == null || hl.isEmpty()) {
            JsonObject r = new JsonObject();
            r.addProperty("has_highlight", false);
            return makeResult(r);
        }
        JsonArray ranges = new JsonArray();
        for (AddressRange range : hl) {
            JsonObject ro = new JsonObject();
            ro.addProperty("min", range.getMinAddress().toString());
            ro.addProperty("max", range.getMaxAddress().toString());
            ro.addProperty("length", range.getLength());
            ranges.add(ro);
        }
        JsonObject r = new JsonObject();
        r.addProperty("has_highlight", true);
        r.addProperty("num_ranges", ranges.size());
        r.add("ranges", ranges);
        return makeResult(r);
    }

    private JsonObject handleGotoAddress(JsonObject cmd) {
        if (!cmd.has("address")) {
            return makeError("missing_param", "address is required");
        }
        String addrStr = cmd.get("address").getAsString();
        Program prog = getCurrentProgram();
        if (prog == null) {
            return makeError("no_program", "No active program");
        }
        Address addr = prog.getAddressFactory().getDefaultAddressSpace().getAddress(addrStr);
        if (addr == null) {
            return makeError("bad_address", "Cannot parse address: " + addrStr);
        }
        boolean ok = goTo(addr);
        JsonObject r = new JsonObject();
        r.addProperty("navigated", ok);
        r.addProperty("address", addr.toString());
        return makeResult(r);
    }

    private JsonObject handleSetSelection(JsonObject cmd) {
        if (!cmd.has("start") || !cmd.has("end")) {
            return makeError("missing_param", "start and end addresses are required");
        }
        Program prog = getCurrentProgram();
        if (prog == null) {
            return makeError("no_program", "No active program");
        }
        Address startAddr = prog.getAddressFactory().getDefaultAddressSpace()
            .getAddress(cmd.get("start").getAsString());
        Address endAddr = prog.getAddressFactory().getDefaultAddressSpace()
            .getAddress(cmd.get("end").getAsString());
        if (startAddr == null || endAddr == null) {
            return makeError("bad_address", "Cannot parse start/end address");
        }
        AddressSet set = new AddressSet(startAddr, endAddr);
        setSelection(set);
        JsonObject r = new JsonObject();
        r.addProperty("start", startAddr.toString());
        r.addProperty("end", endAddr.toString());
        return makeResult(r);
    }

    private JsonObject handleListOpenPrograms() {
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) {
            return makeError("no_service", "ProgramManager service not available");
        }
        Program[] programs = pm.getAllOpenPrograms();
        JsonArray arr = new JsonArray();
        for (Program p : programs) {
            JsonObject o = new JsonObject();
            o.addProperty("name", p.getName());
            o.addProperty("path", p.getDomainFile().getPathname());
            o.addProperty("language", p.getLanguageID().toString());
            o.addProperty("image_base", p.getImageBase().toString());
            arr.add(o);
        }
        return makeResult(arr);
    }

    // ------------------------------------------------------------------
    // Phase 8: additional GUI-only handlers
    // ------------------------------------------------------------------

    private JsonObject handleOpenProgram(JsonObject cmd) {
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return makeError("no_service", "ProgramManager not available");
        String path = cmd.has("path") ? cmd.get("path").getAsString() : null;
        if (path == null) return makeError("missing_param", "path is required");
        // Use Ghidra's project data to find and open the file
        ghidra.framework.model.ProjectData data = getProjectData();
        if (data == null) return makeError("no_project", "No active Ghidra project");
        ghidra.framework.model.DomainFile df = data.getFile(path);
        if (df == null) return makeError("not_found", "File not found in project: " + path);
        Program prog = (Program) df.getDomainObject(this, false, false, null);
        if (prog == null) return makeError("open_failed", "Cannot open file: " + path);
        pm.openProgram(prog);
        JsonObject r = new JsonObject();
        r.addProperty("name", prog.getName());
        r.addProperty("path", df.getPathname());
        r.addProperty("language", prog.getLanguageID().toString());
        return makeResult(r);
    }

    private JsonObject handleCloseProgram(JsonObject cmd) {
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return makeError("no_service", "ProgramManager not available");
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        boolean save = cmd.has("save") && cmd.get("save").getAsBoolean();
        if (name != null) {
            Program[] progs = pm.getAllOpenPrograms();
            for (Program p : progs) {
                if (p.getName().equals(name)) {
                    pm.closeProgram(p, save);
                    JsonObject r = new JsonObject();
                    r.addProperty("closed", true);
                    r.addProperty("name", name);
                    return makeResult(r);
                }
            }
            return makeError("not_found", "No open program named: " + name);
        }
        // Close the current program if no name specified
        Program current = getCurrentProgram();
        if (current == null) return makeError("no_program", "No current program to close");
        pm.closeProgram(current, save);
        JsonObject r = new JsonObject();
        r.addProperty("closed", true);
        r.addProperty("name", current.getName());
        return makeResult(r);
    }

    private JsonObject handleSwitchProgram(JsonObject cmd) {
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return makeError("no_service", "ProgramManager not available");
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        if (name == null) return makeError("missing_param", "name is required");
        Program[] progs = pm.getAllOpenPrograms();
        for (Program p : progs) {
            if (p.getName().equals(name)) {
                pm.setCurrentProgram(p);
                JsonObject r = new JsonObject();
                r.addProperty("switched", true);
                r.addProperty("name", name);
                r.addProperty("language", p.getLanguageID().toString());
                return makeResult(r);
            }
        }
        return makeError("not_found", "No open program named: " + name);
    }

    private JsonObject handleSaveAllPrograms() {
        ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return makeError("no_service", "ProgramManager not available");
        Program[] progs = pm.getAllOpenPrograms();
        int saved = 0;
        for (Program p : progs) {
            try {
                p.save("Auto-save via ghidra-ai-cli", null);
                saved++;
            } catch (Exception e) {
                Msg.warn(this, "Save failed for " + p.getName() + ": " + e.getMessage());
            }
        }
        JsonObject r = new JsonObject();
        r.addProperty("saved", saved);
        r.addProperty("total", progs.length);
        return makeResult(r);
    }

    private JsonObject handleGetCurrentProgramInfo() {
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");
        JsonObject r = new JsonObject();
        r.addProperty("name", prog.getName());
        r.addProperty("path", prog.getDomainFile().getPathname());
        r.addProperty("language_id", prog.getLanguageID().toString());
        r.addProperty("compiler_spec", prog.getCompilerSpec().getName());
        r.addProperty("image_base", prog.getImageBase().toString());
        r.addProperty("function_count", prog.getFunctionManager().getFunctionCount());
        r.addProperty("symbol_count", prog.getSymbolTable().getNumSymbols());
        r.addProperty("address_factory", prog.getAddressFactory().getNumAddressSpaces());
        r.addProperty("creation_time", prog.getCreationDate().toString());
        return makeResult(r);
    }

    private JsonObject handleImportFile(JsonObject cmd) {
        String filePath = cmd.has("file_path") ? cmd.get("file_path").getAsString() : null;
        if (filePath == null) return makeError("missing_param", "file_path is required");
        // Import is a complex operation in Ghidra requiring AutoImport and project setup
        // Delegate to the import service; this is best-effort and may need manual steps
        ghidra.app.services.ProgramManager pm = tool.getService(ProgramManager.class);
        if (pm == null) return makeError("no_service", "ProgramManager not available");
        try {
            java.io.File f = new java.io.File(filePath);
            if (!f.exists()) return makeError("not_found", "File does not exist: " + filePath);
            // Use Ghidra's import facility
            ghidra.framework.model.ProjectData data = getProjectData();
            if (data == null) return makeError("no_project", "No active Ghidra project");
            JsonObject r = new JsonObject();
            r.addProperty("file_path", filePath);
            r.addProperty("hint", "Import requires Ghidra's AutoImport wizard — open the file manually via File > Import or use analyzeHeadless");
            return makeResult(r);
        } catch (Exception e) {
            return makeError("import_error", e.getMessage());
        }
    }

    private JsonObject handleListProjectFiles() {
        ghidra.framework.model.ProjectData data = getProjectData();
        if (data == null) return makeError("no_project", "No active Ghidra project");
        JsonArray arr = new JsonArray();
        ghidra.framework.model.DomainFile[] files = data.getFileIndex().getFiles();
        for (ghidra.framework.model.DomainFile df : files) {
            JsonObject o = new JsonObject();
            o.addProperty("name", df.getName());
            o.addProperty("path", df.getPathname());
            o.addProperty("type", df.getFileType().toString());
            o.addProperty("modifiable", df.canModify());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleCreateProjectFolder(JsonObject cmd) {
        String folderPath = cmd.has("path") ? cmd.get("path").getAsString() : null;
        if (folderPath == null) return makeError("missing_param", "path is required");
        ghidra.framework.model.ProjectData data = getProjectData();
        if (data == null) return makeError("no_project", "No active Ghidra project");
        ghidra.framework.model.DomainFolder folder = data.getFolder(folderPath);
        if (folder != null) {
            JsonObject r = new JsonObject();
            r.addProperty("path", folderPath);
            r.addProperty("already_exists", true);
            return makeResult(r);
        }
        // Try to create the folder by finding the parent and creating a subfolder
        String parentPath = folderPath.substring(0, folderPath.lastIndexOf('/'));
        String folderName = folderPath.substring(folderPath.lastIndexOf('/') + 1);
        ghidra.framework.model.DomainFolder parent = data.getFolder(parentPath);
        if (parent == null) return makeError("parent_not_found", "Parent folder not found: " + parentPath);
        try {
            ghidra.framework.model.DomainFolder created = parent.createFolder(folderName);
            JsonObject r = new JsonObject();
            r.addProperty("path", created.getPathname());
            r.addProperty("created", true);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("create_folder_error", e.getMessage());
        }
    }

    private JsonObject handleDeleteProjectFile(JsonObject cmd) {
        String path = cmd.has("path") ? cmd.get("path").getAsString() : null;
        if (path == null) return makeError("missing_param", "path is required");
        ghidra.framework.model.ProjectData data = getProjectData();
        if (data == null) return makeError("no_project", "No active Ghidra project");
        ghidra.framework.model.DomainFile df = data.getFile(path);
        if (df == null) return makeError("not_found", "File not found: " + path);
        try {
            df.delete();
            JsonObject r = new JsonObject();
            r.addProperty("deleted", true);
            r.addProperty("path", path);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("delete_error", e.getMessage());
        }
    }

    private JsonObject handleRunGhidraScript(JsonObject cmd) {
        String scriptName = cmd.has("script_name") ? cmd.get("script_name").getAsString() : null;
        if (scriptName == null) return makeError("missing_param", "script_name is required");
        // SECURITY: Only allow if explicitly enabled
        String allowEnv = System.getenv("GHIDRA_AI_ALLOW_SCRIPTS");
        if (!"1".equals(allowEnv) && !"true".equals(allowEnv)) {
            return makeError("scripts_disabled", "Script execution is disabled. Set GHIDRA_AI_ALLOW_SCRIPTS=1 to enable.");
        }
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");
        try {
            ghidra.app.script.GhidraScript script = ghidra.app.script.GhidraScriptUtil.findScriptByName(scriptName);
            if (script == null) return makeError("not_found", "Script not found: " + scriptName);
            script.setProgram(prog);
            script.run();
            JsonObject r = new JsonObject();
            r.addProperty("script_name", scriptName);
            r.addProperty("ran", true);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("script_error", "Script execution failed: " + e.getMessage());
        }
    }

    private JsonObject handleSetFunctionTagComment(JsonObject cmd) {
        String funcName = cmd.has("function") ? cmd.get("function").getAsString() : null;
        String tag = cmd.has("tag") ? cmd.get("tag").getAsString() : null;
        String comment = cmd.has("comment") ? cmd.get("comment").getAsString() : null;
        if (funcName == null || tag == null) return makeError("missing_param", "function and tag are required");
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");
        Function func = findFunction(prog, funcName);
        if (func == null) return makeError("not_found", "Function not found: " + funcName);
        ghidra.program.model.listing.FunctionTag ft = func.getTag(tag);
        if (ft == null) return makeError("tag_not_found", "Tag not found on function: " + tag);
        if (comment != null) {
            ft.setComment(comment);
        }
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("tag", tag);
        r.addProperty("comment", ft.getComment());
        return makeResult(r);
    }

    private JsonObject handleSetFunctionThisType(JsonObject cmd) {
        String funcName = cmd.has("function") ? cmd.get("function").getAsString() : null;
        String thisType = cmd.has("this_type") ? cmd.get("this_type").getAsString() : null;
        if (funcName == null || thisType == null) return makeError("missing_param", "function and this_type are required");
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");
        Function func = findFunction(prog, funcName);
        if (func == null) return makeError("not_found", "Function not found: " + funcName);
        DataType dt = prog.getDataTypeManager().getDataType(thisType);
        if (dt == null) return makeError("type_not_found", "Data type not found: " + thisType);
        // Set the 'this' parameter type for non-static member functions
        for (ghidra.program.model.listing.Variable var : func.getLocalVariables()) {
            if ("this".equals(var.getName())) {
                var.setDataType(dt, null, true, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("this_type", dt.getName());
                return makeResult(r);
            }
        }
        return makeError("no_this_param", "Function has no 'this' parameter — may not be a member function");
    }

    private JsonObject handleGetFunctionDocumentation(JsonObject cmd) {
        String funcName = cmd.has("function") ? cmd.get("function").getAsString() : null;
        if (funcName == null) return makeError("missing_param", "function is required");
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");
        Function func = findFunction(prog, funcName);
        if (func == null) return makeError("not_found", "Function not found: " + funcName);
        JsonObject r = new JsonObject();
        r.addProperty("name", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        // Collect all comment types as "documentation"
        Address entry = func.getEntryPoint();
        String plate = prog.getListing().getComment(ghidra.program.model.listing.CodeUnit.PLATE_COMMENT, entry);
        String pre = prog.getListing().getComment(ghidra.program.model.listing.CodeUnit.PRE_COMMENT, entry);
        String eol = prog.getListing().getComment(ghidra.program.model.listing.CodeUnit.EOL_COMMENT, entry);
        r.addProperty("plate_comment", plate != null ? plate : "");
        r.addProperty("pre_comment", pre != null ? pre : "");
        r.addProperty("eol_comment", eol != null ? eol : "");
        r.addProperty("signature", func.getSignature(false).toString());
        r.addProperty("return_type", func.getReturnType().getName());
        r.addProperty("calling_convention", func.getCallingConventionName());
        r.addProperty("is_non_returning", func.isNonReturning());
        r.addProperty("has_custom_storage", func.hasCustomStorage());
        return makeResult(r);
    }

    private JsonObject handleClearFunctionComments(JsonObject cmd) {
        String funcName = cmd.has("function") ? cmd.get("function").getAsString() : null;
        String commentType = cmd.has("comment_type") ? cmd.get("comment_type").getAsString() : "all";
        if (funcName == null) return makeError("missing_param", "function is required");
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");
        Function func = findFunction(prog, funcName);
        if (func == null) return makeError("not_found", "Function not found: " + funcName);
        AddressSet body = new AddressSet(func.getBody());
        int cleared = 0;
        ghidra.program.model.listing.CodeUnit[] units = prog.getListing().getCodeUnits(body);
        if (commentType.equals("all") || commentType.equals("plate")) {
            for (ghidra.program.model.listing.CodeUnit cu : prog.getListing().getCodeUnits(body)) {
                if (cu.getComment(ghidra.program.model.listing.CodeUnit.PLATE_COMMENT) != null) {
                    cu.setComment(ghidra.program.model.listing.CodeUnit.PLATE_COMMENT, null);
                    cleared++;
                }
            }
        }
        if (commentType.equals("all") || commentType.equals("pre")) {
            for (ghidra.program.model.listing.CodeUnit cu : prog.getListing().getCodeUnits(body)) {
                if (cu.getComment(ghidra.program.model.listing.CodeUnit.PRE_COMMENT) != null) {
                    cu.setComment(ghidra.program.model.listing.CodeUnit.PRE_COMMENT, null);
                    cleared++;
                }
            }
        }
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("comment_type", commentType);
        r.addProperty("cleared", cleared);
        return makeResult(r);
    }

    // ------------------------------------------------------------------
    // Phase 10: additional GUI-only handlers (bethington gap closure)
    // ------------------------------------------------------------------

    /**
     * archive_ingest_function — Import documentation for a single function from
     * a JSON archive payload. Applies plate comment, variable names/types, and
     * function name from the archive entry.
     */
    private JsonObject handleArchiveIngestFunction(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        JsonObject archive = cmd.has("archive") ? cmd.get("archive").getAsJsonObject() : null;
        if (target == null || archive == null)
            return makeError("missing_param", "target and archive are required");
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");
        Function func = findFunction(prog, target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        int applied = 0;
        java.util.List<String> appliedItems = new java.util.ArrayList<>();

        // Apply name from archive
        if (archive.has("name") && !archive.get("name").getAsString().startsWith("FUN_")) {
            try {
                func.setName(archive.get("name").getAsString(), ghidra.program.model.symbol.SourceType.USER_DEFINED);
                applied++;
                appliedItems.add("name");
            } catch (Exception e) {
                appliedItems.add("name_error: " + e.getMessage());
            }
        }

        // Apply plate comment from archive
        if (archive.has("plate_comment") && !archive.get("plate_comment").getAsString().isEmpty()) {
            prog.getListing().setComment(func.getEntryPoint(),
                ghidra.program.model.listing.CodeUnit.PLATE_COMMENT,
                archive.get("plate_comment").getAsString());
            applied++;
            appliedItems.add("plate_comment");
        }

        // Apply variable types/names from archive
        if (archive.has("variables")) {
            JsonArray vars = archive.get("variables").getAsJsonArray();
            Variable[] funcVars = func.getLocalVariables();
            for (int i = 0; i < Math.min(vars.size(), funcVars.length); i++) {
                JsonObject vSpec = vars.get(i).getAsJsonObject();
                Variable v = funcVars[i];
                if (vSpec.has("name") && !vSpec.get("name").getAsString().startsWith("local_")) {
                    try {
                        v.setName(vSpec.get("name").getAsString(), ghidra.program.model.symbol.SourceType.USER_DEFINED);
                        applied++;
                        appliedItems.add("var_name:" + vSpec.get("name").getAsString());
                    } catch (Exception ignored) {}
                }
                if (vSpec.has("type")) {
                    DataType dt = prog.getDataTypeManager().getDataType(vSpec.get("type").getAsString());
                    if (dt != null) {
                        try {
                            v.setDataType(dt, null, true, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                            applied++;
                            appliedItems.add("var_type:" + vSpec.get("type").getAsString());
                        } catch (Exception ignored) {}
                    }
                }
            }
        }

        JsonObject r = new JsonObject();
        r.addProperty("applied", applied);
        com.google.gson.JsonArray itemsArr = new com.google.gson.JsonArray();
        for (String s : appliedItems) itemsArr.add(s);
        r.add("applied_items", itemsArr);
        return makeResult(r);
    }

    /**
     * archive_ingest_program — Import documentation for an entire program from
     * a JSON archive. Iterates through all function entries and applies names,
     * comments, and variable documentation.
     */
    private JsonObject handleArchiveIngestProgram(JsonObject cmd) {
        JsonArray functions = cmd.has("functions") ? cmd.get("functions").getAsJsonArray() : null;
        if (functions == null || functions.size() == 0)
            return makeError("missing_param", "functions[] is required");
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");

        int totalApplied = 0;
        int funcsWithMatch = 0;
        int skipped = 0;

        for (int i = 0; i < functions.size(); i++) {
            JsonObject entry = functions.get(i).getAsJsonObject();
            // Match by address or hash
            String addr = entry.has("address") ? entry.get("address").getAsString() : null;
            String hash = entry.has("body_hash") ? entry.get("body_hash").getAsString() : null;

            Function func = null;
            if (addr != null) {
                func = findFunction(prog, addr);
            }
            if (func == null && hash != null) {
                // Try to match by body hash (expensive but thorough)
                java.util.Iterator<Function> it = prog.getFunctionManager().getFunctions(true);
                while (it.hasNext()) {
                    Function f = it.next();
                    // Simple hash comparison — use function size as a fast pre-filter
                    if (entry.has("body_size")) {
                        long expectedSize = entry.get("body_size").getAsLong();
                        if (f.getBody().getNumAddresses() != expectedSize) continue;
                    }
                    String fHash = computeBodyHash(f);
                    if (hash.equals(fHash)) { func = f; break; }
                }
            }

            if (func == null) { skipped++; continue; }
            funcsWithMatch++;
            int applied = 0;

            // Apply name
            if (entry.has("name") && !entry.get("name").getAsString().startsWith("FUN_")) {
                try {
                    func.setName(entry.get("name").getAsString(), ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    applied++;
                } catch (Exception ignored) {}
            }
            // Apply plate comment
            if (entry.has("plate_comment") && !entry.get("plate_comment").getAsString().isEmpty()) {
                prog.getListing().setComment(func.getEntryPoint(),
                    ghidra.program.model.listing.CodeUnit.PLATE_COMMENT,
                    entry.get("plate_comment").getAsString());
                applied++;
            }
            totalApplied += applied;
        }

        JsonObject r = new JsonObject();
        r.addProperty("total_entries", functions.size());
        r.addProperty("matched_functions", funcsWithMatch);
        r.addProperty("skipped", skipped);
        r.addProperty("total_applied", totalApplied);
        return makeResult(r);
    }

    /**
     * prompt_policy — Get or set the prompt policy for write operations.
     * Controls whether destructive operations require confirmation.
     * This is a GUI-side security feature since the GUI has interactive confirmation.
     */
    private JsonObject handlePromptPolicy(JsonObject cmd) {
        // Our policy model is simpler than bethington's: we use env vars for gating
        // and don't have per-operation prompts. Report current policy state.
        String mode = cmd.has("mode") ? cmd.get("mode").getAsString() : null;

        JsonObject r = new JsonObject();
        boolean scriptsAllowed = "1".equals(System.getenv("GHIDRA_AI_ALLOW_SCRIPTS"))
            || "true".equals(System.getenv("GHIDRA_AI_ALLOW_SCRIPTS"));
        r.addProperty("scripts_allowed", scriptsAllowed);
        r.addProperty("writes_allowed", true); // Our bridge always allows writes when connected
        r.addProperty("policy_source", "environment_variables");

        if (mode != null) {
            // We don't change policy at runtime (would need restart), but acknowledge the request
            r.addProperty("requested_mode", mode);
            r.addProperty("note", "Policy changes require environment variable update and restart");
        }
        return makeResult(r);
    }

    /**
     * run_script_inline — Execute inline Ghidra script code (Java).
     * VERY DANGEROUS — gated by GHIDRA_AI_ALLOW_SCRIPTS=1.
     * Unlike run_ghidra_script (which runs a named script), this takes inline code.
     */
    private JsonObject handleRunScriptInline(JsonObject cmd) {
        String code = cmd.has("code") ? cmd.get("code").getAsString() : null;
        if (code == null || code.trim().isEmpty())
            return makeError("missing_param", "code is required");

        // SECURITY: Only allow if explicitly enabled
        String allowEnv = System.getenv("GHIDRA_AI_ALLOW_SCRIPTS");
        if (!"1".equals(allowEnv) && !"true".equals(allowEnv)) {
            return makeError("scripts_disabled",
                "Inline script execution is disabled. Set GHIDRA_AI_ALLOW_SCRIPTS=1 to enable.");
        }

        // Write the inline code to a temp script file and execute via Ghidra's script manager
        Program prog = getCurrentProgram();
        if (prog == null) return makeError("no_program", "No active program");

        try {
            // Create a temporary script file
            java.io.File tempScript = java.io.File.createTempFile("ghidra_ai_inline_", ".java");
            tempScript.deleteOnExit();

            // Wrap the user code in a GhidraScript class skeleton
            String className = tempScript.getName().replace(".java", "");
            String scriptContent = "//Inline script from ghidra-ai-cli\n"
                + "import ghidra.app.script.GhidraScript;\n"
                + "import ghidra.program.model.listing.Program;\n"
                + "public class " + className + " extends GhidraScript {\n"
                + "    @Override\n"
                + "    public void run() throws Exception {\n"
                + "        " + code.replace("\n", "\n        ") + "\n"
                + "    }\n"
                + "}\n";
            java.nio.file.Files.writeString(tempScript.toPath(), scriptContent);

            // Use Ghidra's script service to compile and run
            ghidra.app.script.GhidraScriptProvider provider = ghidra.app.script.GhidraScriptUtil.getProvider(tempScript);
            if (provider == null) return makeError("no_provider", "No script provider for inline code");
            ghidra.app.script.GhidraScript script = provider.getScriptInstance(tempScript, writer);
            if (script == null) return makeError("compile_error", "Failed to compile inline script");
            script.setProgram(prog);
            script.run();

            JsonObject r = new JsonObject();
            r.addProperty("ran", true);
            r.addProperty("script_class", className);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("script_error", "Inline script execution failed: " + e.getMessage());
        }
    }

    /** Compute a simple body hash for a function (SHA-256 of instruction bytes). */
    private String computeBodyHash(Function func) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            ghidra.program.model.listing.Listing listing = getCurrentProgram().getListing();
            ghidra.program.model.address.Address start = func.getEntryPoint();
            ghidra.program.model.address.Address end = func.getBody().getMaxAddress();
            ghidra.program.model.listing.InstructionIterator it = listing.getInstructions(start, true);
            while (it.hasNext()) {
                ghidra.program.model.listing.Instruction instr = it.next();
                if (instr.getAddress().compareTo(end) > 0) break;
                byte[] bytes = instr.getBytes();
                if (bytes != null) md.update(bytes);
            }
            byte[] digest = md.digest();
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString().substring(0, 16);
        } catch (Exception e) {
            return null;
        }
    }

    // Helper: find a function by name or address string
    private Function findFunction(Program prog, String target) {
        // Try as address first
        try {
            Address addr = prog.getAddressFactory().getDefaultAddressSpace().getAddress(target);
            Function f = prog.getFunctionManager().getFunctionAt(addr);
            if (f != null) return f;
            f = prog.getFunctionManager().getFunctionContaining(addr);
            if (f != null) return f;
        } catch (Exception ignored) {}
        // Try as name
        return prog.getFunctionManager().getFunction(target);
    }

    // Helper: get project data
    private ghidra.framework.model.ProjectData getProjectData() {
        ghidra.framework.model.Project project = tool.getProject();
        if (project == null) return null;
        return project.getProjectData();
    }

    // ------------------------------------------------------------------
    // Phase 14i — bethington GUI tool lifecycle (running_tools / launch_codebrowser)
    // ------------------------------------------------------------------

    private JsonObject handleRunningTools() {
        ghidra.framework.model.Project project = tool.getProject();
        if (project == null) {
            return makeError("no_project", "No project open in the running tool");
        }
        ghidra.framework.model.ToolManager tm = project.getToolManager();
        JsonArray arr = new JsonArray();
        if (tm != null) {
            for (PluginTool rt : tm.getRunningTools()) {
                JsonObject t = new JsonObject();
                t.addProperty("name", rt.getName());
                boolean hasPm = rt.getService(ProgramManager.class) != null;
                t.addProperty("codebrowser", hasPm);
                arr.add(t);
            }
        }
        JsonObject r = new JsonObject();
        r.addProperty("count", arr.size());
        r.add("running_tools", arr);
        return makeResult(r);
    }

    private JsonObject handleLaunchCodeBrowser(JsonObject cmd) {
        String filePath = cmd.has("path") && cmd.get("path").isJsonPrimitive()
            ? cmd.get("path").getAsString() : null;
        ghidra.framework.model.Project project = tool.getProject();
        if (project == null) {
            return makeError("no_project", "No project open");
        }
        ghidra.framework.model.DomainFile domainFile = null;
        if (filePath != null && !filePath.trim().isEmpty()) {
            domainFile = project.getProjectData().getFile(filePath);
            if (domainFile == null) {
                return makeError("not_found", "File not found in project: " + filePath);
            }
        }
        ghidra.framework.model.ToolServices ts = project.getToolServices();
        if (ts == null) {
            return makeError("no_tool_services", "ToolServices not available");
        }
        ghidra.framework.model.ToolManager tm = project.getToolManager();
        PluginTool codeBrowser = null;
        if (tm != null) {
            for (PluginTool rt : tm.getRunningTools()) {
                if (rt.getService(ProgramManager.class) != null) {
                    codeBrowser = rt;
                    break;
                }
            }
        }
        final PluginTool cb = codeBrowser;
        try {
            if (cb != null && domainFile != null) {
                // Open the file in the existing CodeBrowser (already on EDT — dispatch ran there).
                final ProgramManager pm = cb.getService(ProgramManager.class);
                if (pm == null) {
                    return makeError("no_service", "ProgramManager service not available in " + cb.getName());
                }
                final ghidra.framework.model.DomainFile df = domainFile;
                final String fp = filePath;
                final Program program = (Program) df.getDomainObject(this, false, false,
                    ghidra.util.task.TaskMonitor.DUMMY);
                pm.openProgram(program);
                pm.setCurrentProgram(program);
                JsonObject r = new JsonObject();
                r.addProperty("launched", false);
                r.addProperty("reused", true);
                r.addProperty("tool", cb.getName());
                r.addProperty("program", program.getName());
                r.addProperty("path", fp);
                return makeResult(r);
            } else if (domainFile != null) {
                // No CodeBrowser running — launch a new one with the file.
                final ghidra.framework.model.DomainFile df = domainFile;
                PluginTool launched = ts.launchDefaultTool(java.util.Collections.singletonList(df));
                JsonObject r = new JsonObject();
                r.addProperty("launched", true);
                r.addProperty("reused", false);
                r.addProperty("tool", launched != null ? launched.getName() : "(unknown)");
                r.addProperty("path", filePath);
                return makeResult(r);
            } else {
                // No file requested — just launch a default (empty) CodeBrowser.
                PluginTool launched = ts.launchDefaultTool(java.util.Collections.emptyList());
                JsonObject r = new JsonObject();
                r.addProperty("launched", true);
                r.addProperty("reused", false);
                r.addProperty("tool", launched != null ? launched.getName() : "(unknown)");
                return makeResult(r);
            }
        } catch (Exception e) {
            return makeError("launch_failed", e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private JsonObject makeResult(Object data) {
        JsonObject r = new JsonObject();
        r.addProperty("status", "ok");
        if (data instanceof JsonObject) {
            r.add("data", (JsonObject) data);
        } else if (data instanceof JsonArray) {
            r.add("data", (JsonArray) data);
        }
        return r;
    }

    private JsonObject makeError(String code, String message) {
        JsonObject r = new JsonObject();
        r.addProperty("status", "error");
        r.addProperty("code", code);
        r.addProperty("message", message);
        return r;
    }

    private void closeCore() {
        if (core != null) {
            core.close();
            core = null;
        }
    }

    private void writePortFile(int port) {
        try {
            Path path = Paths.get(GUI_PORT_FILE);
            Files.createDirectories(path.getParent());
            Files.writeString(path, String.valueOf(port));
        } catch (IOException e) {
            Msg.error(this, "Cannot write GUI port file: " + e.getMessage());
        }
    }

    private void removePortFile() {
        try {
            Files.deleteIfExists(Paths.get(GUI_PORT_FILE));
        } catch (IOException ignored) {}
    }
}
