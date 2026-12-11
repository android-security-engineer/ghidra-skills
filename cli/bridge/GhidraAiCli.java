// ghidra-ai-cli — one-shot (no-TCP) host for the AI-oriented Ghidra CLI
// @category AI-CLI
//
// Headless GhidraScript run once per command by the TS OneshotClient
// (`--oneshot-script` / GHIDRA_AI_ONESHOT_SCRIPT=1). It receives a single
// JSON request as scriptArgs[0] — the same {action,...} envelope the TCP
// bridge serves — delegates it to the shared CliCommandCore, and prints the
// JSON reply on one line prefixed with a unique marker so the TS layer can
// extract it reliably from the analyzeHeadless log.
//
// Both this host and GhidraCliBridge delegate to CliCommandCore, so the two
// can never drift in action coverage or behaviour. CliCommandCore.java must
// sit in the same -scriptPath directory (default-package sibling compile).

import ghidra.app.script.GhidraScript;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

public class GhidraAiCli extends GhidraScript {

    // Marker the TS OneshotClient greps for; the JSON reply follows on the same line.
    private static final String JSON_MARKER = "__GHIDRA_AI_JSON__";

    private Gson gson = new GsonBuilder().serializeNulls().create();

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();

        // GhidraScript wraps run() in one session-long transaction. Close it so the
        // core can manage one transaction per write command (and auto-save on commit),
        // exactly like the persistent bridge does. end() is guarded, so the
        // framework's own end(true) in its finally becomes a no-op.
        end(true);

        JsonObject response;
        CliCommandCore core = null;
        try {
            if (args.length < 1 || args[0] == null || args[0].trim().isEmpty()) {
                response = new JsonObject();
                response.addProperty("status", "error");
                response.addProperty("message", "Usage: GhidraAiCli.java '<json request>'");
            } else {
                JsonObject cmd = JsonParser.parseString(args[0]).getAsJsonObject();
                core = new CliCommandCore(currentProgram);
                response = core.dispatch(cmd);
            }
        } catch (Exception e) {
            response = new JsonObject();
            response.addProperty("status", "error");
            response.addProperty("message", e.getMessage() == null ? e.toString() : e.getMessage());
        } finally {
            if (core != null) core.close();
        }

        // Single marked line — OneshotClient slices from JSON_MARKER to end-of-line.
        println(JSON_MARKER + gson.toJson(response));
        System.out.flush();
    }
}
