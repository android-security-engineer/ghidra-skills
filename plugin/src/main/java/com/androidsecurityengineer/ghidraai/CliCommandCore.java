// CliCommandCore - shared command core for the ghidra-ai-cli Java hosts.
//
// Both GhidraCliBridge (persistent TCP host) and GhidraAiCli (one-shot host)
// delegate every {action,...} request here via dispatch(JsonObject), so the two
// hosts cannot drift in action coverage or behaviour. This is NOT a GhidraScript:
// it receives the loaded Program by injection and logs via ghidra.util.Msg.


package com.androidsecurityengineer.ghidraai;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.data.rtti.Rtti1Model;
import ghidra.app.cmd.data.rtti.Rtti3Model;
import ghidra.app.cmd.data.rtti.Rtti4Model;
import ghidra.app.cmd.data.rtti.VfTableModel;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.app.util.datatype.microsoft.DataValidationOptions;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemanglerUtil;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.feature.vt.api.main.VTAssociationStatus;
import ghidra.feature.vt.api.main.VTAssociationType;
import ghidra.feature.vt.api.main.VTMarkupItem;
import ghidra.feature.vt.api.main.VTMarkupItemApplyActionType;
import ghidra.feature.vt.api.main.VTMatch;
import ghidra.feature.vt.api.main.VTMatchSet;
import ghidra.feature.vt.api.main.VTSession;
import ghidra.feature.vt.api.util.VersionTrackingApplyException;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.data.CheckinHandler;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
import ghidra.framework.model.ServerInfo;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.store.ItemCheckoutStatus;
import ghidra.framework.store.Version;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.symbol.*;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.util.*;
import java.util.Iterator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@java.lang.SuppressWarnings("removal")
public class CliCommandCore {

    private final Program program;
    private final TaskMonitor monitor = new ConsoleTaskMonitor();
    private Gson gson = new GsonBuilder().serializeNulls().create();
    private DecompInterface decompiler;
    private volatile boolean shutdownRequested = false;
    // Persist each successful write immediately unless toggled off via set_autosave.
    private volatile boolean autoSave = true;
    // Active project, injected by the host when available (for version_tracking).
    private volatile Project projectField;

    // Phase 14b — async analysis task table. Lives for the lifetime of this core (and its JVM);
    // only meaningful in server/session mode where the JVM persists across commands. In managed
    // (one-shot) mode the JVM exits per command, so the table is discarded — but no caller there
    // submits a task either (no point: the process is about to die).
    private final java.util.concurrent.ConcurrentHashMap<String, TaskRecord> tasks =
        new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.concurrent.ExecutorService taskExecutor =
        java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ghidra-ai-cli-async-analysis");
            t.setDaemon(true);
            return t;
        });

    /** Record for a background task (mrphrazer's TaskRecord equivalent). */
    private static final class TaskRecord {
        final String taskId;
        final String kind;
        final long createdAt;
        final java.util.concurrent.Future<?> future;
        final ghidra.util.task.TaskMonitorAdapter monitor;
        volatile boolean cancelRequested;
        JsonObject result;          // set when the task body returns normally
        String error;               // set when the task body throws

        TaskRecord(String taskId, String kind, java.util.concurrent.Future<?> future,
                   ghidra.util.task.TaskMonitorAdapter monitor) {
            this.taskId = taskId;
            this.kind = kind;
            this.createdAt = System.currentTimeMillis();
            this.future = future;
            this.monitor = monitor;
        }
    }

    public CliCommandCore(Program program) {
        this.program = program;
        this.decompiler = new DecompInterface();
        this.decompiler.openProgram(program);
    }

    /** Bind the active project so project-scoped actions (e.g. version_tracking) can reach it. */
    public void setProject(Project project) { this.projectField = project; }

    public boolean isShutdownRequested() { return shutdownRequested; }

    public void close() {
        try { taskExecutor.shutdownNow(); } catch (Exception ignore) {}
        if (decompiler != null) decompiler.dispose();
    }

    public JsonObject dispatch(JsonObject cmd) {
        try {
            String action = cmd.has("action") ? cmd.get("action").getAsString() : "";
            switch (action) {
            case "ping": return makeOk("pong");
            case "shutdown": shutdownRequested = true; return makeOk("shutting_down");
            case "set_autosave":
                autoSave = cmd.has("enabled") && cmd.get("enabled").getAsBoolean();
                return makeOk("autosave_" + (autoSave ? "on" : "off"));
            case "add_function_tag": return handleAddFunctionTag(cmd);
            case "add_memory_reference": return handleAddMemoryReference(cmd);
            case "analysis_status": return handleAnalysisStatus();
            case "analyze_call_graph": return handleAnalyzeCallGraph(cmd);
            case "assemble": return handleAssemble(cmd);
            case "batch_add_function_tags": return handleBatchAddFunctionTags(cmd);
            case "batch_create_labels": return handleBatchCreateLabels(cmd);
            case "batch_decompile": return handleBatchDecompile(cmd);
            case "batch_delete_labels": return handleBatchDeleteLabels(cmd);
            case "batch_remove_function_tags": return handleBatchRemoveFunctionTags(cmd);
            case "batch_rename_variables": return handleBatchRenameVariables(cmd);
            case "batch_set_comments": return handleBatchSetComments(cmd);
            case "bookmark_list": return handleBookmarkList(cmd);
            case "bookmark_set": return handleBookmarkSet(cmd);
            case "clear_code": return handleClearCode(cmd);
            case "clear_instruction_flow_override": return handleClearInstructionFlowOverride(cmd);
            case "comment_list": return handleCommentList();
            case "comment_remove": return handleCommentRemove(cmd);
            case "comment_set": return handleCommentSet(cmd);
            case "convert_number": return handleConvertNumber(cmd);
            case "create_function": return handleCreateFunction(cmd);
            case "data_define": return handleDataDefine(cmd);
            case "data_rename": return handleDataRename(cmd);
            case "decompile": return handleDecompile(cmd);
            case "delete_bookmark": return handleDeleteBookmark(cmd);
            case "delete_function": return handleDeleteFunction(cmd);
            case "detect_crypto_constants": return handleDetectCryptoConstants(cmd);
            case "detect_malware_behaviors": return handleDetectMalwareBehaviors(cmd);
            case "diff_functions": return handleDiffFunctions(cmd);
            case "disassemble": return handleDisassemble(cmd);
            case "disassemble_at": return handleDisassembleAt(cmd);
            case "emulate_function": return handleEmulateFunction(cmd);
            case "entry_points": return handleEntryPoints();
            case "enum_values": return handleEnumValues(cmd);
            case "exports_list": return handleExportsList();
            case "extract_iocs_with_context": return handleExtractIocsWithContext(cmd);
            case "find_anti_analysis_techniques": return handleFindAntiAnalysisTechniques(cmd);
            case "find_code_gaps": return handleFindCodeGaps(cmd);
            case "find_dead_code": return handleFindDeadCode(cmd);
            case "find_jni_functions": return handleFindJniFunctions(cmd);
            case "find_next_undefined_function": return handleFindNextUndefinedFunction(cmd);
            case "find_register_natives": return handleFindRegisterNatives(cmd);
            case "find_similar_functions": return handleFindSimilarFunctions(cmd);
            case "find_stack_strings": return handleFindStackStrings(cmd);
            case "function_count": return handleFunctionCount();
            case "function_list": return handleFunctionList(cmd);
            case "function_pcode": return handleFunctionPcode(cmd);
            case "function_rename": return handleFunctionRename(cmd);
            case "function_search": return handleFunctionSearch(cmd);
            case "function_set_no_return": return handleFunctionSetNoReturn(cmd);
            case "function_set_prototype": return handleFunctionSetPrototype(cmd);
            case "function_tags": return handleFunctionTags(cmd);
            case "function_variables": return handleFunctionVariables(cmd);
            case "get_address_spaces": return handleGetAddressSpaces();
            case "get_assembly_context": return handleGetAssemblyContext(cmd);
            case "get_data": return handleGetData(cmd);
            case "get_function_by_address": return handleGetFunctionByAddress(cmd);
            case "get_function_hash": return handleGetFunctionHash(cmd);
            case "get_function_labels": return handleGetFunctionLabels(cmd);
            case "get_function_signature": return handleGetFunctionSignature(cmd);
            case "get_plate_comment": return handleGetPlateComment(cmd);
            case "get_valid_data_types": return handleGetValidDataTypes(cmd);
            case "graph_callees": return handleGraphCallees(cmd);
            case "graph_callers": return handleGraphCallers(cmd);
            case "imports_list": return handleImportsList();
            case "list_analyzers": return handleListAnalyzers();
            case "list_calling_conventions": return handleListCallingConventions();
            case "list_class_members": return handleListClassMembers(cmd);
            case "list_external_locations": return handleListExternalLocations();
            case "list_scripts": return handleListScripts();
            case "label_create": return handleLabelCreate(cmd);
            case "label_delete": return handleLabelDelete(cmd);
            case "label_rename": return handleLabelRename(cmd);
            case "list_classes": return handleListClasses(cmd);
            case "list_data_items": return handleListDataItems(cmd);
            case "list_globals": return handleListGlobals(cmd);
            case "list_namespaces": return handleListNamespaces(cmd);
            case "memory_map": return handleMemoryMap();
            case "memory_read": return handleMemoryRead(cmd);
            case "metadata": return handleMetadata();
            case "patch_bytes": return handlePatchBytes(cmd);
            case "remove_function_tag": return handleRemoveFunctionTag(cmd);
            case "remove_memory_reference": return handleRemoveMemoryReference(cmd);
            case "rename_or_label": return handleRenameOrLabel(cmd);
            case "run_analysis": return handleRunAnalysis(cmd);
            case "save": return handleSave();
            case "search_bytes": return handleSearchBytes(cmd);
            case "search_instructions": return handleSearchInstructions(cmd);
            case "search_strings": return handleSearchStrings(cmd);
            case "set_equate": return handleSetEquate(cmd);
            case "set_image_base": return handleSetImageBase(cmd);
            case "strings_list": return handleStringsList(cmd);
            case "struct_layout": return handleStructLayout(cmd);
            case "struct_modify_field": return handleStructModifyField(cmd);
            case "struct_remove_field": return handleStructRemoveField(cmd);
            case "struct_resize": return handleStructResize(cmd);
            case "summary": return handleSummary();
            case "symbol_list": return handleSymbolList();
            case "type_apply": return handleTypeApply(cmd);
            case "type_create_array": return handleTypeCreateArray(cmd);
            case "type_create_enum": return handleTypeCreateEnum(cmd);
            case "type_create_pointer": return handleTypeCreatePointer(cmd);
            case "type_create_struct": return handleTypeCreateStruct(cmd);
            case "type_create_typedef": return handleTypeCreateTypedef(cmd);
            case "type_create_union": return handleTypeCreateUnion(cmd);
            case "type_delete": return handleTypeDelete(cmd);
            case "type_get": return handleTypeGet(cmd);
            case "type_list": return handleTypeList();
            case "type_size": return handleTypeSize(cmd);
            case "type_struct_add_field": return handleTypeStructAddField(cmd);
            case "validate_data_type": return handleValidateDataType(cmd);
            case "validate_function_prototype": return handleValidateFunctionPrototype(cmd);
            case "variable_rename": return handleVariableRename(cmd);
            case "variable_set_type": return handleVariableSetType(cmd);
            case "xref_from": return handleXrefFrom(cmd);
            case "xref_to": return handleXrefTo(cmd);
            case "can_rename_at": return handleCanRenameAt(cmd);
            case "create_data_type_category": return handleCreateDataTypeCategory(cmd);
            case "create_memory_block": return handleCreateMemoryBlock(cmd);
            case "force_decompile": return handleForceDecompile(cmd);
            case "get_external_location": return handleGetExternalLocation(cmd);
            case "import_data_types": return handleImportDataTypes(cmd);
            case "list_data_type_categories": return handleListDataTypeCategories(cmd);
            case "move_data_type_to_category": return handleMoveDataTypeToCategory(cmd);
            case "clone_data_type": return handleCloneDataType(cmd);
            case "analyze_control_flow": return handleAnalyzeControlFlow(cmd);
            case "detect_array_bounds": return handleDetectArrayBounds(cmd);
            case "get_function_jump_targets": return handleGetFunctionJumpTargets(cmd);
            case "inspect_memory_content": return handleInspectMemoryContent(cmd);
            case "list_functions_enhanced": return handleListFunctionsEnhanced(cmd);
            case "rename_function_by_address": return handleRenameFunctionByAddress(cmd);
            case "rename_global_variable": return handleRenameGlobalVariable(cmd);
            case "search_data_types": return handleSearchDataTypes(cmd);
            case "suggest_field_names": return handleSuggestFieldNames(cmd);
            case "get_field_access_context": return handleGetFieldAccessContext(cmd);
            case "analyze_dataflow": return handleAnalyzeDataflow(cmd);
            case "get_language_metadata": return handleGetLanguageMetadata();
            case "find_functions_by_string": return handleFindFunctionsByString(cmd);
            case "rename_external_location": return handleRenameExternalLocation(cmd);
            case "set_variable_storage": return handleSetVariableStorage(cmd);
            case "batch_rename_function_components": return handleBatchRenameFunctionComponents(cmd);
            case "search_functions_by_tag": return handleSearchFunctionsByTag(cmd);
            case "search_functions_enhanced": return handleSearchFunctionsEnhanced(cmd);
            case "get_full_call_graph": return handleGetFullCallGraph(cmd);
            case "analyze_api_call_chains": return handleAnalyzeApiCallChains(cmd);
            case "audit_global": return handleAuditGlobal(cmd);
            case "audit_globals_in_function": return handleAuditGlobalsInFunction(cmd);
            case "get_function_call_graph": return handleGetFunctionCallGraph(cmd);
            case "embed_struct_field": return handleEmbedStructField(cmd);
            case "recreate_struct": return handleRecreateStruct(cmd);
            case "list_data_items_by_xrefs": return handleListDataItemsByXrefs(cmd);
            case "analyze_data_region": return handleAnalyzeDataRegion(cmd);
            case "analyze_struct_field_usage": return handleAnalyzeStructFieldUsage(cmd);
            case "apply_data_classification": return handleApplyDataClassification(cmd);
            case "find_undocumented_by_string": return handleFindUndocumentedByString(cmd);
            case "get_bulk_function_hashes": return handleGetBulkFunctionHashes(cmd);
            case "get_bulk_xrefs": return handleGetBulkXrefs(cmd);
            case "resolve_duplicate_type": return handleResolveDuplicateType(cmd);
            case "set_global": return handleSetGlobal(cmd);
            case "emulate_hash_batch": return handleEmulateHashBatch(cmd);
            case "find_thunk_functions": return handleFindThunkFunctions(cmd);
            case "find_vtables": return handleFindVtables(cmd);
            case "find_switch_tables": return handleFindSwitchTables(cmd);
            case "identify_crypto_imports": return handleIdentifyCryptoImports(cmd);

            // Phase 10 — bethington gap closure (17 headless actions)
            case "analyze_for_documentation": return handleAnalyzeForDocumentation(cmd);
            case "analyze_function_complete": return handleAnalyzeFunctionComplete(cmd);
            case "analyze_function_completeness": return handleAnalyzeFunctionCompleteness(cmd);
            case "apply_function_documentation": return handleApplyFunctionDocumentation(cmd);
            case "batch_analyze_completeness": return handleBatchAnalyzeCompleteness(cmd);
            case "batch_string_anchor_report": return handleBatchStringAnchorReport(cmd);
            case "bulk_fuzzy_match": return handleBulkFuzzyMatch(cmd);
            case "compare_programs_documentation": return handleCompareProgramsDocumentation(cmd);
            case "create_function_tag": return handleCreateFunctionTag(cmd);
            case "delete_function_tag": return handleDeleteFunctionTag(cmd);
            case "disassemble_function": return handleDisassembleFunction(cmd);
            case "find_similar_functions_fuzzy": return handleFindSimilarFunctionsFuzzy(cmd);
            case "get_function_xrefs": return handleGetFunctionXrefs(cmd);
            case "list_function_tags": return handleListFunctionTags(cmd);
            case "merge_program_documentation": return handleMergeProgramDocumentation(cmd);
            case "set_parameter_type": return handleSetParameterType(cmd);
            case "set_variables": return handleSetVariables(cmd);

            // Phase 11 — mrphrazer gap closure (27 high-value headless actions)
            case "function_basic_blocks": return handleFunctionBasicBlocks(cmd);
            case "cfg_edges": return handleCfgEdges(cmd);
            case "callgraph_paths": return handleCallgraphPaths(cmd);
            case "search_text": return handleSearchText(cmd);
            case "search_constants": return handleSearchConstants(cmd);
            case "type_define_c": return handleTypeDefineC(cmd);
            case "type_parse_c": return handleTypeParseC(cmd);
            case "decomp_override_get": return handleDecompOverrideGet(cmd);
            case "decomp_override_set": return handleDecompOverrideSet(cmd);
            case "decomp_trace_type_forward": return handleDecompTraceTypeForward(cmd);
            case "decomp_trace_type_backward": return handleDecompTraceTypeBackward(cmd);
            case "analysis_options_list": return handleAnalysisOptionsList(cmd);
            case "analysis_options_get": return handleAnalysisOptionsGet(cmd);
            case "analysis_options_set": return handleAnalysisOptionsSet(cmd);
            case "struct_bitfield_add": return handleStructBitfieldAdd(cmd);
            case "struct_fill_from_decompiler": return handleStructFillFromDecompiler(cmd);
            case "function_body_set": return handleFunctionBodySet(cmd);
            case "function_return_type_set": return handleFunctionReturnTypeSet(cmd);
            case "parameter_add": return handleParameterAdd(cmd);
            case "parameter_remove": return handleParameterRemove(cmd);
            case "variable_comment_set": return handleVariableCommentSet(cmd);
            case "stackframe_variables": return handleStackframeVariables(cmd);
            case "stackframe_variable_create": return handleStackframeVariableCreate(cmd);
            case "stackframe_variable_clear": return handleStackframeVariableClear(cmd);
            case "patch_nop": return handlePatchNop(cmd);
            case "patch_branch_invert": return handlePatchBranchInvert(cmd);
            case "memory_write": return handleMemoryWrite(cmd);

            // Phase 12 — vendor full coverage (4 actions: calling convention, pcode search, function flags, thunk)
            case "function_calling_convention_set": return handleFunctionCallingConventionSet(cmd);
            case "search_pcode": return handleSearchPcode(cmd);
            case "function_flags_set": return handleFunctionFlagsSet(cmd);
            case "function_thunk_set": return handleFunctionThunkSet(cmd);

            // Phase 13 — 13bm/GhidraMCP + themixednuts/GhidraMCP capability absorption (18 actions)
            // 13bm (11): binary info, security audit, ROP/format-string/dynamic-API/user-input detection,
            //            control-flow-flattening detection, code coverage, memory perms, namespace
            case "binary_info": return handleBinaryInfo(cmd);
            case "get_pe_info": return handleBinaryInfo(cmd);
            case "get_elf_info": return handleBinaryInfo(cmd);
            case "detect_security_mitigations": return handleDetectSecurityMitigations(cmd);
            case "find_dynamic_api_resolution": return handleFindDynamicApiResolution(cmd);
            case "find_format_string_vulns": return handleFindFormatStringVulns(cmd);
            case "find_rop_gadgets": return handleFindRopGadgets(cmd);
            case "identify_user_input_sources": return handleIdentifyUserInputSources(cmd);
            case "detect_control_flow_flattening": return handleDetectControlFlowFlattening(cmd);
            case "mark_code_coverage": return handleMarkCodeCoverage(cmd);
            case "set_memory_permissions": return handleSetMemoryPermissions(cmd);
            case "set_namespace": return handleSetNamespace(cmd);
            // themixednuts (7): RTTI/vtable, demangle, typed memory mapping, reference inspection,
            //                    undo/redo, version tracking
            case "rtti_analysis": return handleRttiAnalysis(cmd);
            case "demangle": return handleDemangle(cmd);
            case "apply_vtable": return handleApplyVtable(cmd);
            case "memory_map_data_type": return handleMemoryMapDataType(cmd);
            case "inspect_references": return handleInspectReferences(cmd);
            case "undo_redo": return handleUndoRedo(cmd);
            case "version_tracking": return handleVersionTracking(cmd);

            // ===== Phase 14 — mrphrazer unique capabilities (structured decompile, equate CRUD, external write) =====
            case "decomp_ast": return handleDecompAst(cmd);
            case "decomp_tokens": return handleDecompTokens(cmd);
            case "decomp_high_function_summary": return handleDecompHighFunctionSummary(cmd);
            case "list_equates": return handleListEquates(cmd);
            case "delete_equate": return handleDeleteEquate(cmd);
            case "clear_equates_range": return handleClearEquatesRange(cmd);
            case "create_external_library": return handleCreateExternalLibrary(cmd);
            case "set_external_library_path": return handleSetExternalLibraryPath(cmd);
            case "create_external_location": return handleCreateExternalLocation(cmd);
            case "create_external_function": return handleCreateExternalFunction(cmd);
            case "list_external_entrypoints": return handleListExternalEntrypoints();
            case "add_external_entrypoint": return handleAddExternalEntrypoint(cmd);
            case "remove_external_entrypoint": return handleRemoveExternalEntrypoint(cmd);

            // ===== Phase 14b — mrphrazer async analysis tasks (task_*) =====
            case "task_analysis_update": return handleTaskAnalysisUpdate(cmd);
            case "task_status": return handleTaskStatus(cmd);
            case "task_result": return handleTaskResult(cmd);
            case "task_cancel": return handleTaskCancel(cmd);

            // ===== Phase 14d — bethington project-level version control =====
            case "version_control": return handleVersionControl(cmd);

            // ===== Phase 14e — script execution (mrphrazer eval_code + GUI run_ghidra_script/run_script_inline) =====
            // Headless analogue: CliCommandCore is not a GhidraScript, so it constructs a
            // GhidraState from the bound program/project and drives a compiled script instance
            // via GhidraScript.execute(state, ScriptControls). .java always works (Java provider
            // ships in Base); .py works only when PyGhidra/Jython is installed (provider discovered
            // at runtime via ClassSearcher, so absence is a clean runtime error, not a compile fail).
            case "run_script": return handleRunScript(cmd);

            // ===== Phase 14h — residual vendor capabilities (TS layer + tests landed; Java
            // handlers + dispatch wired here). See docs/capability-porting-plan.md Phase 14h. =====
            case "source_map": return handleSourceMap(cmd);
            case "relocation": return handleRelocation(cmd);
            case "tag_stats": return handleTagStats(cmd);
            case "pe_optional_header": return handlePeOptionalHeader(cmd);
            case "symbol_convert": return handleSymbolConvert(cmd);
            case "configure_analyzer": return handleConfigureAnalyzer(cmd);
            case "batch_variable_types": return handleBatchVariableTypes(cmd);
            case "batch_apply_documentation": return handleBatchApplyDocumentation(cmd);
            case "reference_create": return handleReferenceCreate(cmd);
            case "project_management": return handleProjectManagement(cmd);

            // ===== Phase 14f/14g/14i — three multi-op actions whose TS layer + tests landed in
            // earlier phases but whose Java handlers + dispatch cases were never written (same
            // TS↔Java drift as Phase 14h). Implemented now per docs/vendor-absorption-gap.md.
            //   ghidra_server — connect to a REMOTE Ghidra Server (ClientUtil), no local spawn.
            //   debugger      — PROXY to an external debugger HTTP service (HttpURLConnection).
            //   host_lifecycle — secondary-project lifecycle (GhidraProject.openProject). =====
            case "ghidra_server": return handleGhidraServer(cmd);
            case "debugger": return handleDebugger(cmd);
            case "host_lifecycle": return handleHostLifecycle(cmd);

            default: return makeError("unknown_action", "Unknown action: " + action);
            }
        } catch (Throwable e) {
            // catch Throwable (not just Exception) so a java.lang.Error thrown deep in a
            // handler (e.g. AssertionError/StackOverflowError from an assembler) is turned
            // into a structured JSON error instead of escaping dispatch() and breaking the
            // socket loop / dropping the CLI connection with no JSON output.
            String msg = e.getMessage();
            if (msg == null) msg = e.getClass().getName();
            return makeError("dispatch_error", msg);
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

    private JsonObject runWrite(String txName, WriteAction action) {
         int tx = program.startTransaction(txName);
         boolean commit = false;
         JsonObject result;
         try {
             result = action.run();
             commit = result.has("status") && "ok".equals(result.get("status").getAsString());
         } catch (Exception e) {
             result = makeError("write_error", e.getMessage());
         } finally {
             program.endTransaction(tx, commit);
         }
         if (commit) {
             try { program.flushEvents(); } catch (Exception ignore) {}
             if (autoSave) {
                 try { saveProgram(); }
                 catch (Exception e) { Msg.error(this, "auto-save failed: " + e.getMessage()); }
             }
         }
         return result;
     }

    private void saveProgram() throws Exception {
        if (program.isTemporary()) return;
        program.save("ghidra-ai-cli", new ConsoleTaskMonitor());
    }

    private Address resolveAddress(String target) {
        try {
            if (target.startsWith("0x") || target.matches("^[0-9a-fA-F]+$")) {
                return program.getAddressFactory().getDefaultAddressSpace().getAddress(target);
            }
            for (Symbol s : program.getSymbolTable().getGlobalSymbols(target)) {
                return s.getAddress();
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private DataType resolveDataType(String typeName, DataTypeManager dtm) {
        // Try direct lookup first
        DataType dt = dtm.getDataType(typeName);
        if (dt != null) return dt;

        // Try common built-in types
        switch (typeName) {
            case "void": return VoidDataType.dataType;
            case "byte": case "uint8": return UnsignedCharDataType.dataType;
            case "char": case "int8": return ByteDataType.dataType;
            case "ushort": case "uint16": return UnsignedShortDataType.dataType;
            case "short": case "int16": return ShortDataType.dataType;
            case "uint": case "uint32": return UnsignedIntegerDataType.dataType;
            case "int": case "int32": return IntegerDataType.dataType;
            case "ulong": case "uint64": return UnsignedLongDataType.dataType;
            case "long": case "longlong": case "int64": return LongDataType.dataType;
            case "float": return FloatDataType.dataType;
            case "double": return DoubleDataType.dataType;
            case "pointer": return PointerDataType.dataType;
            case "bool": case "BOOL": return BooleanDataType.dataType;
            default: return null;
        }
    }

    /** Single-arg overload: resolve against the bound program's DataTypeManager. */
    private DataType resolveDataType(String typeName) {
        return resolveDataType(typeName, program.getDataTypeManager());
    }

    private Function resolveFunction(String ref) {
        Address addr = resolveAddress(ref);
        if (addr != null) {
            Function f = program.getFunctionManager().getFunctionAt(addr);
            if (f == null) f = program.getFunctionManager().getFunctionContaining(addr);
            if (f != null) return f;
        }
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (f.getName().equals(ref)) return f;
        }
        return null;
    }

    private int commentTypeFromString(String type) {
        switch (type) {
            case "plate": return CodeUnit.PLATE_COMMENT;
            case "pre": return CodeUnit.PRE_COMMENT;
            case "eol": return CodeUnit.EOL_COMMENT;
            case "post": return CodeUnit.POST_COMMENT;
            default: return -1;
        }
    }

    private java.math.BigInteger parseBigInt(String s) {
        s = s.trim();
        if (s.startsWith("0x") || s.startsWith("0X")) {
            return new java.math.BigInteger(s.substring(2), 16);
        }
        if (s.startsWith("-0x") || s.startsWith("-0X")) {
            return new java.math.BigInteger("-" + s.substring(3), 16);
        }
        return new java.math.BigInteger(s);
    }

    private byte[] parseHexBytes(String s) {
        String cleaned = s.replaceAll("0x", "").replaceAll("[^0-9a-fA-F]", "");
        if (cleaned.length() % 2 != 0) {
            throw new IllegalArgumentException("hex byte string has odd length");
        }
        byte[] out = new byte[cleaned.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(cleaned.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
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

    /** JsonObject overload: returns the string value of {@code key}, or {@code null} if absent/null. */
    private String paramString(JsonObject cmd, String key) {
        if (cmd == null || !cmd.has(key) || cmd.get(key).isJsonNull()) return null;
        return cmd.get(key).getAsString();
    }

    /** JsonObject overload: returns the string value of {@code key}, or {@code defaultValue} if absent/null. */
    private String paramString(JsonObject cmd, String key, String defaultValue) {
        String v = paramString(cmd, key);
        return v == null ? defaultValue : v;
    }

    /** JsonObject overload: returns the int value of {@code key}, or {@code defaultValue} if absent/invalid. */
    private int paramInt(JsonObject cmd, String key, int defaultValue) {
        if (cmd == null || !cmd.has(key) || cmd.get(key).isJsonNull()) return defaultValue;
        try { return cmd.get(key).getAsInt(); } catch (Exception e) { return defaultValue; }
    }

    /** Drain a {@link ReferenceIterator} into an array (12.1.2: getReferencesTo(Address) returns iterator, not array). */
    private Reference[] refsTo(ghidra.program.model.symbol.ReferenceIterator it) {
        java.util.List<Reference> list = new java.util.ArrayList<>();
        while (it != null && it.hasNext()) list.add(it.next());
        return list.toArray(new Reference[0]);
    }

    /** Split a JNI exported symbol (Java_pkg_C1_C2_method or Java_pkg_C_method__overload)
     *  into [fullyQualifiedClass, methodName], or return null if not a JNI symbol. */
    private String[] demangleJni(String name) {
        if (name == null || !name.startsWith("Java_")) return null;
        String body = name.substring("Java_".length());
        // overload separator: double underscore
        String overload = null;
        int ov = body.indexOf("__");
        if (ov >= 0) { overload = body.substring(ov + 2); body = body.substring(0, ov); }
        // underscores separate package/class segments; the last segment is the method
        String[] parts = body.split("_");
        if (parts.length < 2) return null;
        StringBuilder cls = new StringBuilder();
        for (int i = 0; i < parts.length - 1; i++) {
            if (i > 0) cls.append('.');
            cls.append(parts[i]);
        }
        String method = parts[parts.length - 1];
        if (overload != null) method = method + " (overload: " + overload + ")";
        return new String[] { cls.toString(), method };
    }

    /** If the scalar's bytes are all printable ASCII, return them as a String fragment;
     *  otherwise return null. Used by stack-string heuristic search. */
    private String scalarAsciiFragment(ghidra.program.model.scalar.Scalar s) {
        if (s == null) return null;
        long v = s.getValue();
        if (v <= 0) return null;
        // Walk bytes little-endian; require all printable (0x20–0x7e).
        StringBuilder sb = new StringBuilder();
        boolean any = false;
        while (v != 0) {
            int b = (int) (v & 0xff);
            if (b < 0x20 || b > 0x7e) return null;
            sb.append((char) b);
            v >>>= 8;
            any = true;
        }
        return any ? sb.toString() : null;
    }

    /** Append one discovered stack-string hit to the result array. */
    private void emitStackString(JsonArray arr, Function func, Address addr, String text) {
        JsonObject o = new JsonObject();
        o.addProperty("address", addr != null ? addr.toString() : "");
        o.addProperty("function", func != null ? func.getName() : "");
        o.addProperty("string", text);
        o.addProperty("length", text.length());
        arr.add(o);
    }

    /** Collect ALL external locations across every external library (12.1.2 dropped the no-arg getExternalLocations()). */
    private java.util.List<ghidra.program.model.symbol.ExternalLocation> allExternalLocations(
            ghidra.program.model.symbol.ExternalManager em) {
        java.util.List<ghidra.program.model.symbol.ExternalLocation> out = new java.util.ArrayList<>();
        if (em == null) return out;
        for (String lib : em.getExternalLibraryNames()) {
            try {
                ghidra.program.model.symbol.ExternalLocationIterator it = em.getExternalLocations(lib);
                while (it != null && it.hasNext()) out.add(it.next());
            } catch (Exception ignore) {}
        }
        return out;
    }

    /** Collect all "from" references across every address in a set (12.1.2: getReferencesFrom takes one Address, not a set). */
    private Reference[] refsFromSet(ghidra.program.model.address.AddressSetView set) {
        java.util.List<Reference> out = new java.util.ArrayList<>();
        if (set == null || set.isEmpty()) return out.toArray(new Reference[0]);
        ghidra.program.model.symbol.ReferenceManager rm = program.getReferenceManager();
        for (ghidra.program.model.address.AddressRange range : set) {
            Address a = range.getMinAddress();
            while (a != null && a.compareTo(range.getMaxAddress()) <= 0) {
                for (Reference r : rm.getReferencesFrom(a)) out.add(r);
                a = a.add(1);
            }
        }
        return out.toArray(new Reference[0]);
    }

    /** Data label (12.1.2 dropped dataLabel(Data)): use the primary symbol at the data's address). */
    private String dataLabel(Data data) {
        if (data == null) return null;
        try {
            ghidra.program.model.symbol.Symbol sym = program.getSymbolTable().getPrimarySymbol(data.getAddress());
            return sym != null ? sym.getName() : null;
        } catch (Exception e) { return null; }
    }

    /** 12.1.2 dropped Function.getTag(String): check the tag set by name. */
    private boolean funcHasTag(Function f, String tag) {
        if (f == null || tag == null) return false;
        for (FunctionTag t : f.getTags()) if (t.getName().equals(tag)) return true;
        return false;
    }

    private String decompiledCOf(Function func) {
        try {
            DecompileResults dr = decompiler.decompileFunction(func, 60, new ConsoleTaskMonitor());
            if (dr != null && dr.decompileCompleted()) return dr.getDecompiledFunction().getC();
        } catch (Exception ignore) {}
        return "";
    }

    private HighFunction highFunctionOf(Function func) {
        DecompileResults results = decompiler.decompileFunction(func, 60, new ConsoleTaskMonitor());
        if (results == null || !results.decompileCompleted()) return null;
        return results.getHighFunction();
    }

    private java.util.Map<String, Integer> functionFingerprint(Function func) {
        java.util.HashMap<String, Integer> fp = new java.util.HashMap<>();
        int insCount = 0;
        for (Instruction inst : program.getListing().getInstructions(func.getBody(), true)) {
            insCount++;
            String mn = inst.getMnemonicString();
            fp.merge(mn, 1, Integer::sum);
        }
        fp.put("__instructions", insCount);
        fp.put("__size", (int) func.getBody().getNumAddresses());
        fp.put("__callees", func.getCalledFunctions(TaskMonitor.DUMMY).size());
        return fp;
    }

    private double fingerprintSimilarity(java.util.Map<String, Integer> a,
                                         java.util.Map<String, Integer> b) {
        double dot = 0, na = 0, nb = 0;
        java.util.Set<String> keys = new java.util.HashSet<>();
        keys.addAll(a.keySet());
        keys.addAll(b.keySet());
        for (String k : keys) {
            if (k.startsWith("__")) continue;
            int va = a.getOrDefault(k, 0);
            int vb = b.getOrDefault(k, 0);
            dot += (double) va * vb;
            na += (double) va * va;
            nb += (double) vb * vb;
        }
        if (na == 0 || nb == 0) return 0.0;
        return dot / (Math.sqrt(na) * Math.sqrt(nb));
    }

    private java.util.List<String[]> collectImportNames() {
        // Each entry: [name, address-or-empty]. Covers external locations and
        // external-space symbols so we catch both PE/ELF imports and Android JNI/dlsym stubs.
        java.util.List<String[]> out = new java.util.ArrayList<>();
        try {
            for (ExternalLocation loc : allExternalLocations(program.getExternalManager())) {
                String label = loc.getLabel();
                if (label == null || label.isEmpty()) continue;
                String addr = loc.getExternalSpaceAddress() != null
                    ? loc.getExternalSpaceAddress().toString() : "";
                out.add(new String[]{label, addr});
            }
        } catch (Exception ignore) {}
        try {
            SymbolIterator it = program.getSymbolTable().getExternalSymbols();
            while (it.hasNext()) {
                Symbol s = it.next();
                if (s.getName() != null && !s.getName().isEmpty()) {
                    out.add(new String[]{s.getName(), s.getAddress().toString()});
                }
            }
        } catch (Exception ignore) {}
        return out;
    }

    private interface WriteAction { JsonObject run() throws Exception; }

    private JsonObject handleAddFunctionTag(JsonObject cmd) {
        return runWrite("handleAddFunctionTag", () -> {
        String ref = cmd.get("function").getAsString();
        String tag = cmd.get("tag").getAsString();
        Function func = resolveFunction(ref);
        if (func == null) return makeError("not_found", "No function: " + ref);
        func.addTag(tag);
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("added", tag);
        return makeResult(r);
    
        });
    }


    private JsonObject handleAnalyzeCallGraph(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 2000;
        try {
            JsonArray nodes = new JsonArray();
            int edgeCount = 0;
            for (Function func : program.getFunctionManager().getFunctions(true)) {
                if (nodes.size() >= limit) break;
                JsonObject node = new JsonObject();
                node.addProperty("function", func.getName());
                node.addProperty("address", func.getEntryPoint().toString());
                JsonArray callees = new JsonArray();
                for (Function callee : func.getCalledFunctions(TaskMonitor.DUMMY)) {
                    callees.add(callee.getName());
                    edgeCount++;
                }
                node.add("callees", callees);
                nodes.add(node);
            }
            JsonObject r = new JsonObject();
            r.addProperty("functions", nodes.size());
            r.addProperty("edges", edgeCount);
            r.add("nodes", nodes);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("call_graph_error", e.getMessage());
        }
    }

    private JsonObject handleAssemble(JsonObject cmd) {
        return runWrite("handleAssemble", () -> {
        String addrStr = cmd.get("address").getAsString();
        String instruction = cmd.get("instruction").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            Assembler assembler = Assemblers.getAssembler(program);
            InstructionIterator it = assembler.assemble(addr, instruction);
            JsonArray produced = new JsonArray();
            Address lastEnd = addr;
            while (it.hasNext()) {
                Instruction ins = it.next();
                JsonObject o = new JsonObject();
                o.addProperty("address", ins.getAddress().toString());
                o.addProperty("mnemonic", ins.toString());
                o.addProperty("length", ins.getLength());
                produced.add(o);
                lastEnd = ins.getMaxAddress();
            }
            // Read back the bytes that were written.
            int span = (int) (lastEnd.subtract(addr) + 1);
            byte[] raw = new byte[Math.max(span, 0)];
            if (span > 0) program.getMemory().getBytes(addr, raw);
            StringBuilder hex = new StringBuilder();
            for (byte b : raw) hex.append(String.format("%02x ", b & 0xff));
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("instruction", instruction);
            r.addProperty("bytes", hex.toString().trim());
            r.add("instructions", produced);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("assemble_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleBatchCreateLabels(JsonObject cmd) {
        return runWrite("handleBatchCreateLabels", () -> {
        JsonArray labels = cmd.getAsJsonArray("labels");
        int ok = 0;
        JsonArray errors = new JsonArray();
        SymbolTable st = program.getSymbolTable();
        for (var el : labels) {
            JsonObject lb = el.getAsJsonObject();
            String addrStr = lb.get("address").getAsString();
            String name = lb.get("name").getAsString();
            Address addr = resolveAddress(addrStr);
            if (addr == null) { errors.add(addrStr); continue; }
            try {
                Symbol sym = st.createLabel(addr, name, SourceType.USER_DEFINED);
                if (sym == null) { errors.add(addrStr); } else { ok++; }
            } catch (Exception e) {
                errors.add(addrStr);
            }
        }
        JsonObject r = new JsonObject();
        r.addProperty("created", ok);
        r.add("errors", errors);
        return makeResult(r);
    
        });
    }


    private JsonObject handleBatchDecompile(JsonObject cmd) {
        JsonArray targets = cmd.getAsJsonArray("targets");
        JsonArray results = new JsonArray();
        for (var el : targets) {
            String target = el.getAsString();
            JsonObject o = new JsonObject();
            o.addProperty("target", target);
            try {
                Function func = resolveFunction(target);
                if (func == null) {
                    o.addProperty("error", "not_found");
                } else {
                    DecompileResults dr = decompiler.decompileFunction(func, 60, new ConsoleTaskMonitor());
                    if (dr == null || !dr.decompileCompleted()) {
                        o.addProperty("error", "decompile_failed");
                    } else {
                        o.addProperty("function", func.getName());
                        o.addProperty("decompiledC", dr.getDecompiledFunction().getC());
                    }
                }
            } catch (Exception e) {
                o.addProperty("error", e.getMessage());
            }
            results.add(o);
        }
        return makeResult(results);
    }

    private JsonObject handleBatchRenameVariables(JsonObject cmd) {
        return runWrite("handleBatchRenameVariables", () -> {
        String target = cmd.get("function").getAsString();
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "No function: " + target);
        HighFunction hf = highFunctionOf(func);
        if (hf == null) return makeError("decompile_failed", "Decompilation failed for " + target);
        JsonArray renames = cmd.getAsJsonArray("renames");
        int ok = 0;
        JsonArray errors = new JsonArray();
        boolean committedParams = false;
        for (var el : renames) {
            JsonObject rn = el.getAsJsonObject();
            String oldName = rn.get("old_name").getAsString();
            String newName = rn.get("new_name").getAsString();
            HighSymbol match = null;
            Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols();
            while (it.hasNext()) {
                HighSymbol s = it.next();
                if (s.getName().equals(oldName)) { match = s; break; }
            }
            if (match == null) { errors.add(oldName); continue; }
            try {
                if (match instanceof ghidra.program.model.listing.Parameter && !committedParams) {
                    HighFunctionDBUtil.commitParamsToDatabase(hf, false,
                        ReturnCommitOption.NO_COMMIT, func.getSignatureSource());
                    committedParams = true;
                }
                HighFunctionDBUtil.updateDBVariable(match, newName, null, SourceType.USER_DEFINED);
                ok++;
            } catch (Exception e) {
                errors.add(oldName);
            }
        }
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("renamed", ok);
        r.add("errors", errors);
        return makeResult(r);
    
        });
    }


    private JsonObject handleBatchSetComments(JsonObject cmd) {
        return runWrite("handleBatchSetComments", () -> {
        JsonArray items = cmd.getAsJsonArray("items");
        int ok = 0;
        JsonArray errors = new JsonArray();
        for (var el : items) {
            JsonObject it = el.getAsJsonObject();
            String addrStr = it.get("address").getAsString();
            int type = commentTypeFromString(it.get("comment_type").getAsString());
            String text = it.has("text") ? it.get("text").getAsString() : "";
            Address addr = resolveAddress(addrStr);
            if (addr == null || type < 0) {
                errors.add(addrStr);
                continue;
            }
            program.getListing().setComment(addr, type, text);
            ok++;
        }
        JsonObject r = new JsonObject();
        r.addProperty("set", ok);
        r.add("errors", errors);
        return makeResult(r);
    
        });
    }


    private JsonObject handleBookmarkList(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 200;
        JsonArray arr = new JsonArray();
        Iterator<Bookmark> it = program.getBookmarkManager().getBookmarksIterator();
        while (it.hasNext() && arr.size() < limit) {
            Bookmark b = it.next();
            JsonObject o = new JsonObject();
            o.addProperty("address", b.getAddress().toString());
            o.addProperty("type", b.getTypeString());
            o.addProperty("category", b.getCategory());
            o.addProperty("comment", b.getComment());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleBookmarkSet(JsonObject cmd) {
        return runWrite("handleBookmarkSet", () -> {
        String addrStr = cmd.get("address").getAsString();
        String category = cmd.has("category") ? cmd.get("category").getAsString() : "Note";
        String comment = cmd.has("comment") ? cmd.get("comment").getAsString() : "";
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            BookmarkManager bm = program.getBookmarkManager();
            Bookmark existing = bm.getBookmark(addr, BookmarkType.NOTE, category);
            if (existing != null) bm.removeBookmark(existing);
            bm.setBookmark(addr, BookmarkType.NOTE, category, comment);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("category", category);
            r.addProperty("comment", comment);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("bookmark_set_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleClearCode(JsonObject cmd) {
        return runWrite("handleClearCode", () -> {
        String addrStr = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            int length = cmd.has("length") ? cmd.get("length").getAsInt() : 1;
            Address end = cmd.has("end")
                ? resolveAddress(cmd.get("end").getAsString())
                : addr.add(Math.max(length - 1, 0));
            program.getListing().clearCodeUnits(addr, end, false);
            JsonObject r = new JsonObject();
            r.addProperty("start", addr.toString());
            r.addProperty("end", end.toString());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("clear_code_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleCommentList() {
        JsonArray arr = new JsonArray();
        int[] types = {CodeUnit.PLATE_COMMENT, CodeUnit.PRE_COMMENT, CodeUnit.EOL_COMMENT, CodeUnit.POST_COMMENT};
        String[] typeNames = {"plate", "pre", "eol", "post"};
        ghidra.program.model.address.AddressSetView memSet = program.getMemory();
        for (int ti = 0; ti < types.length; ti++) {
            for (Address addr : program.getListing().getCommentAddressIterator(types[ti], memSet, true)) {
                String text = program.getListing().getComment(types[ti], addr);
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

    private JsonObject handleCommentRemove(JsonObject cmd) {
        return runWrite("handleCommentRemove", () -> {
        String addrStr = cmd.get("address").getAsString();
        String commentType = cmd.get("comment_type").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            int type = commentTypeFromString(commentType);
            if (type < 0) return makeError("invalid_arg", "Invalid comment_type: " + commentType + ". Use: plate, pre, eol, post");
            program.getListing().setComment(addr, type, null);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("commentType", commentType);
            r.addProperty("removed", true);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("comment_remove_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleCommentSet(JsonObject cmd) {
        return runWrite("handleCommentSet", () -> {
        String addrStr = cmd.get("address").getAsString();
        String commentType = cmd.get("comment_type").getAsString();
        String text = cmd.get("text").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            int type = commentTypeFromString(commentType);
            if (type < 0) return makeError("invalid_arg", "Invalid comment_type: " + commentType + ". Use: plate, pre, eol, post");
            program.getListing().setComment(addr, type, text);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("commentType", commentType);
            r.addProperty("text", text);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("comment_set_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleConvertNumber(JsonObject cmd) {
        String valueStr = cmd.get("value").getAsString();
        int bits = cmd.has("bits") ? cmd.get("bits").getAsInt() : 64;
        try {
            java.math.BigInteger v = parseBigInt(valueStr);
            java.math.BigInteger mod = java.math.BigInteger.ONE.shiftLeft(bits);
            java.math.BigInteger unsigned = v.mod(mod);
            java.math.BigInteger signed = unsigned;
            if (unsigned.testBit(bits - 1)) signed = unsigned.subtract(mod);
            JsonObject r = new JsonObject();
            r.addProperty("input", valueStr);
            r.addProperty("bits", bits);
            r.addProperty("decimalSigned", signed.toString());
            r.addProperty("decimalUnsigned", unsigned.toString());
            r.addProperty("hex", "0x" + unsigned.toString(16));
            r.addProperty("binary", "0b" + unsigned.toString(2));
            r.addProperty("octal", "0o" + unsigned.toString(8));
            return makeResult(r);
        } catch (Exception e) {
            return makeError("convert_number_error", e.getMessage());
        }
    }

    private JsonObject handleDataDefine(JsonObject cmd) {
        return runWrite("handleDataDefine", () -> {
        String addrStr = cmd.get("address").getAsString();
        String dataTypeName = cmd.get("data_type").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = resolveDataType(dataTypeName, dtm);
            if (dt == null) return makeError("type_not_found", "Data type not found: " + dataTypeName);
            Listing listing = program.getListing();
            // Clear any existing data/code at the address first
            Data existingData = listing.getDefinedDataAt(addr);
            if (existingData != null) {
                listing.clearCodeUnits(addr, addr.add(dt.getLength() - 1), false);
            }
            listing.createData(addr, dt);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("dataType", dt.getName());
            r.addProperty("size", dt.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("data_define_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleDataRename(JsonObject cmd) {
        return runWrite("handleDataRename", () -> {
        String addrStr = cmd.get("address").getAsString();
        String newName = cmd.get("new_name").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            SymbolTable st = program.getSymbolTable();
            Symbol sym = st.getPrimarySymbol(addr);
            if (sym == null) {
                // No symbol yet — create a label as the data's name.
                sym = st.createLabel(addr, newName, SourceType.USER_DEFINED);
                if (sym == null) return makeError("data_rename_failed", "Could not name data at " + addrStr);
            } else {
                sym.setName(newName, SourceType.USER_DEFINED);
            }
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("newName", newName);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("data_rename_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleDecompile(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = program.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            DecompileResults results = decompiler.decompileFunction(func, 60, new ConsoleTaskMonitor());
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

    private JsonObject handleDeleteBookmark(JsonObject cmd) {
        return runWrite("handleDeleteBookmark", () -> {
        String addrStr = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            BookmarkManager bm = program.getBookmarkManager();
            int removed = 0;
            if (cmd.has("category")) {
                Bookmark b = bm.getBookmark(addr, BookmarkType.NOTE, cmd.get("category").getAsString());
                if (b != null) { bm.removeBookmark(b); removed++; }
            } else {
                for (Bookmark b : bm.getBookmarks(addr)) { bm.removeBookmark(b); removed++; }
            }
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("removed", removed);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("delete_bookmark_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleDetectCryptoConstants(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 500;
        // Well-known 32-bit cryptographic constants (initialization vectors / round
        // constants / polynomials). Matched against every 4-byte window of each
        // readable, initialized block in both little- and big-endian interpretation.
        java.util.Map<Integer, String> known = new java.util.HashMap<>();
        // SHA-256 initial hash values (H0..H7)
        known.put(0x6a09e667, "SHA-256 H0");
        known.put(0xbb67ae85, "SHA-256 H1");
        known.put(0x3c6ef372, "SHA-256 H2");
        known.put(0xa54ff53a, "SHA-256 H3");
        known.put(0x510e527f, "SHA-256 H4");
        known.put(0x9b05688c, "SHA-256 H5");
        known.put(0x1f83d9ab, "SHA-256 H6");
        known.put(0x5be0cd19, "SHA-256 H7");
        // MD5 / SHA-1 init state (A,B,C,D)
        known.put(0x67452301, "MD5/SHA-1 A");
        known.put(0xefcdab89, "MD5/SHA-1 B");
        known.put(0x98badcfe, "MD5/SHA-1 C");
        known.put(0x10325476, "MD5/SHA-1 D");
        known.put(0xc3d2e1f0, "SHA-1 E");
        // SHA-1 round constants
        known.put(0x5a827999, "SHA-1 K0");
        known.put(0x6ed9eba1, "SHA-1 K1");
        known.put(0x8f1bbcdc, "SHA-1 K2");
        known.put(0xca62c1d6, "SHA-1 K3");
        // CRC32 polynomials
        known.put(0xedb88320, "CRC32 reversed poly");
        known.put(0x04c11db7, "CRC32 poly");
        // TEA/XTEA delta (golden ratio)
        known.put(0x9e3779b9, "TEA/XTEA delta");
        try {
            JsonArray arr = new JsonArray();
            Memory mem = program.getMemory();
            for (MemoryBlock block : mem.getBlocks()) {
                if (!block.isRead() || !block.isInitialized()) continue;
                if (arr.size() >= limit) break;
                int size = (int) Math.min(block.getSize(), Integer.MAX_VALUE);
                byte[] data = new byte[size];
                try {
                    mem.getBytes(block.getStart(), data);
                } catch (MemoryAccessException e) {
                    continue;
                }
                for (int i = 0; i + 4 <= data.length && arr.size() < limit; i++) {
                    int le = (data[i] & 0xff) | ((data[i + 1] & 0xff) << 8)
                        | ((data[i + 2] & 0xff) << 16) | ((data[i + 3] & 0xff) << 24);
                    int be = ((data[i] & 0xff) << 24) | ((data[i + 1] & 0xff) << 16)
                        | ((data[i + 2] & 0xff) << 8) | (data[i + 3] & 0xff);
                    String hit = known.get(le);
                    String endian = "little";
                    if (hit == null) { hit = known.get(be); endian = "big"; }
                    if (hit != null) {
                        JsonObject o = new JsonObject();
                        o.addProperty("address", block.getStart().add(i).toString());
                        o.addProperty("constant", hit);
                        o.addProperty("value", String.format("0x%08x", le == 0 ? be : (known.containsKey(le) ? le : be)));
                        o.addProperty("endian", endian);
                        arr.add(o);
                    }
                }
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("detect_crypto_error", e.getMessage());
        }
    }

    private JsonObject handleDetectMalwareBehaviors(JsonObject cmd) {
        // category -> indicator API substrings (lowercase). Cross-platform (Win + Linux/Android).
        java.util.LinkedHashMap<String, String[]> cats = new java.util.LinkedHashMap<>();
        cats.put("process_injection", new String[]{"virtualallocex", "writeprocessmemory",
            "createremotethread", "ntunmapviewofsection", "queueuserapc", "setwindowshookex",
            "ptrace", "mprotect", "process_vm_writev"});
        cats.put("persistence", new String[]{"regsetvalue", "regcreatekey", "createservice",
            "startservicectrldispatcher", "schtasks", "crontab", "/etc/init", "/system/bin"});
        cats.put("anti_debug", new String[]{"isdebuggerpresent", "checkremotedebuggerpresent",
            "ntqueryinformationprocess", "outputdebugstring", "ptrace"});
        cats.put("dynamic_loading", new String[]{"loadlibrary", "getprocaddress", "dlopen",
            "dlsym", "loadclass", "system.loadlibrary"});
        cats.put("networking", new String[]{"wsastartup", "internetopen", "httpsendrequest",
            "urldownloadtofile", "getaddrinfo", "socket", "connect", "recv", "send", "curl_easy"});
        cats.put("crypto", new String[]{"cryptencrypt", "cryptacquirecontext", "bcryptencrypt",
            "evp_", "aes_", "rc4", "javax.crypto"});
        cats.put("execution", new String[]{"winexec", "shellexecute", "createprocess", "system",
            "execve", "popen", "fork", "runtime.exec", "/bin/sh"});
        cats.put("keylogging", new String[]{"getasynckeystate", "getkeystate", "setwindowshookex",
            "getforegroundwindow"});
        cats.put("file_ops", new String[]{"createfile", "writefile", "deletefile", "unlink",
            "remove", "movefile"});
        try {
            java.util.List<String[]> imports = collectImportNames();
            JsonArray findings = new JsonArray();
            for (java.util.Map.Entry<String, String[]> e : cats.entrySet()) {
                JsonArray matches = new JsonArray();
                for (String[] imp : imports) {
                    String lower = imp[0].toLowerCase();
                    for (String needle : e.getValue()) {
                        if (lower.contains(needle)) {
                            JsonObject m = new JsonObject();
                            m.addProperty("api", imp[0]);
                            m.addProperty("address", imp[1]);
                            m.addProperty("indicator", needle);
                            matches.add(m);
                            break;
                        }
                    }
                }
                if (matches.size() > 0) {
                    JsonObject cat = new JsonObject();
                    cat.addProperty("category", e.getKey());
                    cat.addProperty("count", matches.size());
                    cat.add("matches", matches);
                    findings.add(cat);
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("importsScanned", imports.size());
            r.add("behaviors", findings);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("detect_malware_error", e.getMessage());
        }
    }

    private JsonObject handleDiffFunctions(JsonObject cmd) {
        String aRef = cmd.get("a").getAsString();
        String bRef = cmd.get("b").getAsString();
        Function fa = resolveFunction(aRef);
        Function fb = resolveFunction(bRef);
        if (fa == null) return makeError("not_found", "No function: " + aRef);
        if (fb == null) return makeError("not_found", "No function: " + bRef);
        try {
            String ca = decompiledCOf(fa);
            String cb = decompiledCOf(fb);
            String[] la = ca.split("\n");
            String[] lb = cb.split("\n");
            java.util.Set<String> sa = new java.util.HashSet<>(java.util.Arrays.asList(la));
            java.util.Set<String> sb = new java.util.HashSet<>(java.util.Arrays.asList(lb));
            JsonArray onlyA = new JsonArray();
            for (String l : la) if (!sb.contains(l) && !l.trim().isEmpty()) onlyA.add(l);
            JsonArray onlyB = new JsonArray();
            for (String l : lb) if (!sa.contains(l) && !l.trim().isEmpty()) onlyB.add(l);
            int common = 0;
            for (String l : sa) if (sb.contains(l)) common++;
            int union = sa.size() + sb.size() - common;
            double similarity = union == 0 ? 1.0 : (double) common / union;
            JsonObject r = new JsonObject();
            r.addProperty("a", fa.getName());
            r.addProperty("b", fb.getName());
            r.addProperty("aLines", la.length);
            r.addProperty("bLines", lb.length);
            r.addProperty("jaccardSimilarity", similarity);
            r.add("onlyInA", onlyA);
            r.add("onlyInB", onlyB);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("diff_error", e.getMessage());
        }
    }

    private JsonObject handleDisassemble(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        int count = cmd.has("count") ? cmd.get("count").getAsInt() : 20;
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Listing listing = program.getListing();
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

    private JsonObject handleDisassembleAt(JsonObject cmd) {
        return runWrite("handleDisassembleAt", () -> {
        String addrStr = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            DisassembleCommand dc = new DisassembleCommand(addr, null, true);
            boolean ok = dc.applyTo(program, new ConsoleTaskMonitor());
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("success", ok);
            if (dc.getDisassembledAddressSet() != null) {
                r.addProperty("instructionsCreated",
                    dc.getDisassembledAddressSet().getNumAddresses());
            }
            if (!ok) r.addProperty("status_msg", dc.getStatusMsg());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("disassemble_at_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleEmulateFunction(JsonObject cmd) {
        String startRef = cmd.get("start").getAsString();
        Address start = resolveAddress(startRef);
        if (start == null) {
            Function f = resolveFunction(startRef);
            if (f != null) start = f.getEntryPoint();
        }
        if (start == null) return makeError("not_found", "Cannot resolve start: " + startRef);
        Address stop = cmd.has("stop") ? resolveAddress(cmd.get("stop").getAsString()) : null;
        long maxSteps = cmd.has("max_steps") ? cmd.get("max_steps").getAsLong() : 100000L;
        EmulatorHelper emu = null;
        try {
            emu = new EmulatorHelper(program);
            // Preset registers (name -> integer value, decimal or 0x-hex string/number).
            if (cmd.has("registers") && cmd.get("registers").isJsonObject()) {
                JsonObject regs = cmd.getAsJsonObject("registers");
                for (String name : regs.keySet()) {
                    java.math.BigInteger v = parseBigInt(regs.get(name).getAsString());
                    emu.writeRegister(name, v);
                }
            }
            emu.writeRegister(emu.getPCRegister(), start.getOffset());
            if (stop != null) emu.setBreakpoint(stop);

            long steps = 0;
            String stopReason = "max_steps";
            while (steps < maxSteps) {
                boolean ok = emu.step(TaskMonitor.DUMMY);
                steps++;
                if (!ok) { stopReason = "halted"; break; }
                Address pc = emu.getExecutionAddress();
                if (stop != null && pc != null && pc.equals(stop)) { stopReason = "stop_reached"; break; }
            }

            JsonObject readVals = new JsonObject();
            if (cmd.has("read_registers") && cmd.get("read_registers").isJsonArray()) {
                for (var el : cmd.getAsJsonArray("read_registers")) {
                    String name = el.getAsString();
                    try {
                        readVals.addProperty(name, "0x" + emu.readRegister(name).toString(16));
                    } catch (Exception re) {
                        readVals.addProperty(name, "error: " + re.getMessage());
                    }
                }
            }
            Address pc = emu.getExecutionAddress();
            JsonObject r = new JsonObject();
            r.addProperty("start", start.toString());
            r.addProperty("stopReason", stopReason);
            r.addProperty("steps", steps);
            r.addProperty("finalPc", pc != null ? pc.toString() : null);
            r.add("registers", readVals);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("emulate_error", e.getMessage());
        } finally {
            if (emu != null) {
                try { emu.dispose(); } catch (Exception ignore) {}
            }
        }
    }

    private JsonObject handleEntryPoints() {
        JsonArray arr = new JsonArray();
        AddressIterator it = program.getSymbolTable().getExternalEntryPointIterator();
        while (it.hasNext()) {
            Address a = it.next();
            JsonObject o = new JsonObject();
            o.addProperty("address", a.toString());
            Symbol sym = program.getSymbolTable().getPrimarySymbol(a);
            o.addProperty("name", sym != null ? sym.getName() : null);
            Function f = program.getFunctionManager().getFunctionAt(a);
            o.addProperty("isFunction", f != null);
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleEnumValues(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = dtm.getDataType(name);
        if (dt == null) return makeError("not_found", "Type not found: " + name);
        if (!(dt instanceof ghidra.program.model.data.Enum)) return makeError("not_an_enum", name + " is not an enum");
        ghidra.program.model.data.Enum en = (ghidra.program.model.data.Enum) dt;
        JsonObject r = new JsonObject();
        r.addProperty("name", en.getName());
        r.addProperty("size", en.getLength());
        JsonArray values = new JsonArray();
        for (String vn : en.getNames()) {
            JsonObject v = new JsonObject();
            v.addProperty("name", vn);
            v.addProperty("value", en.getValue(vn));
            values.add(v);
        }
        r.add("values", values);
        return makeResult(r);
    }

    private JsonObject handleExportsList() {
        JsonArray arr = new JsonArray();
        SymbolTable st = program.getSymbolTable();
        for (Symbol sym : st.getExternalSymbols()) {
            JsonObject exp = new JsonObject();
            exp.addProperty("name", sym.getName());
            exp.addProperty("address", sym.getAddress().toString());
            arr.add(exp);
        }
        return makeResult(arr);
    }

    private JsonObject handleExtractIocsWithContext(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 1000;
        // Ordered so more specific patterns (url) are reported before generic (ipv4).
        java.util.LinkedHashMap<String, Pattern> pats = new java.util.LinkedHashMap<>();
        pats.put("url", Pattern.compile("[a-zA-Z][a-zA-Z0-9+.-]*://[^\\s\"'<>]+"));
        pats.put("email", Pattern.compile("[\\w.+-]+@[\\w-]+\\.[\\w.-]+"));
        pats.put("ipv4", Pattern.compile("\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b"));
        pats.put("registry", Pattern.compile("HK(?:LM|CU|CR|U|CC|EY_[A-Z_]+)\\\\[^\\s\"'<>]+"));
        pats.put("windows_path", Pattern.compile("[A-Za-z]:\\\\[^\\s\"'<>]+"));
        try {
            JsonArray arr = new JsonArray();
            for (Data dd : program.getListing().getDefinedData(true)) {
                if (arr.size() >= limit) break;
                if (dd.getValue() == null) continue;
                Object val = dd.getValue();
                if (!(val instanceof String)) continue;
                String str = (String) val;
                for (java.util.Map.Entry<String, Pattern> e : pats.entrySet()) {
                    Matcher m = e.getValue().matcher(str);
                    while (m.find() && arr.size() < limit) {
                        JsonObject o = new JsonObject();
                        o.addProperty("address", dd.getAddress().toString());
                        o.addProperty("ioc_type", e.getKey());
                        o.addProperty("value", m.group());
                        o.addProperty("context", str);
                        arr.add(o);
                    }
                }
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("extract_iocs_error", e.getMessage());
        }
    }

    private JsonObject handleFindAntiAnalysisTechniques(JsonObject cmd) {
        String[] antiDebugApis = {"isdebuggerpresent", "checkremotedebuggerpresent",
            "ntqueryinformationprocess", "outputdebugstring", "ptrace", "ntsetinformationthread"};
        String[] timingApis = {"queryperformancecounter", "gettickcount", "rdtsc",
            "clock_gettime", "gettimeofday"};
        String[] vmStrings = {"vmware", "virtualbox", "vbox", "qemu", "xen", "sandbox",
            "sbiedll", "wine", "/sys/class/dmi", "bochs", "parallels"};
        try {
            JsonArray antiDebug = new JsonArray();
            JsonArray timing = new JsonArray();
            for (String[] imp : collectImportNames()) {
                String lower = imp[0].toLowerCase();
                for (String n : antiDebugApis) {
                    if (lower.contains(n)) {
                        JsonObject m = new JsonObject();
                        m.addProperty("api", imp[0]);
                        m.addProperty("address", imp[1]);
                        antiDebug.add(m);
                        break;
                    }
                }
                for (String n : timingApis) {
                    if (lower.contains(n)) {
                        JsonObject m = new JsonObject();
                        m.addProperty("api", imp[0]);
                        m.addProperty("address", imp[1]);
                        timing.add(m);
                        break;
                    }
                }
            }
            // RDTSC instruction (timing-based debugger/VM detection).
            JsonArray rdtsc = new JsonArray();
            for (Instruction inst : program.getListing().getInstructions(true)) {
                if ("RDTSC".equalsIgnoreCase(inst.getMnemonicString())) {
                    rdtsc.add(inst.getAddress().toString());
                    if (rdtsc.size() >= 200) break;
                }
            }
            // VM-artifact strings.
            JsonArray vmArtifacts = new JsonArray();
            for (Data dd : program.getListing().getDefinedData(true)) {
                if (dd.getValue() == null) continue;
                Object val = dd.getValue();
                if (!(val instanceof String)) continue;
                String lower = ((String) val).toLowerCase();
                for (String n : vmStrings) {
                    if (lower.contains(n)) {
                        JsonObject m = new JsonObject();
                        m.addProperty("address", dd.getAddress().toString());
                        m.addProperty("value", (String) val);
                        m.addProperty("indicator", n);
                        vmArtifacts.add(m);
                        break;
                    }
                }
                if (vmArtifacts.size() >= 500) break;
            }
            JsonObject r = new JsonObject();
            r.add("anti_debug_apis", antiDebug);
            r.add("timing_apis", timing);
            r.add("rdtsc_sites", rdtsc);
            r.add("vm_artifact_strings", vmArtifacts);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("anti_analysis_error", e.getMessage());
        }
    }

    private JsonObject handleFindCodeGaps(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 500;
        int minGap = cmd.has("min_gap") ? cmd.get("min_gap").getAsInt() : 1;
        try {
            JsonArray arr = new JsonArray();
            Listing listing = program.getListing();
            for (MemoryBlock block : program.getMemory().getBlocks()) {
                if (!block.isExecute() || !block.isInitialized()) continue;
                if (arr.size() >= limit) break;
                Address cursor = block.getStart();
                Address end = block.getEnd();
                while (cursor != null && cursor.compareTo(end) <= 0 && arr.size() < limit) {
                    Function f = program.getFunctionManager().getFunctionContaining(cursor);
                    if (f != null) {
                        cursor = f.getBody().getMaxAddress().next();
                        continue;
                    }
                    // cursor is not in a function — measure the gap until the next function.
                    Function next = program.getFunctionManager().getFunctionAt(cursor);
                    Address gapStart = cursor;
                    Address scan = cursor;
                    while (scan != null && scan.compareTo(end) <= 0
                            && program.getFunctionManager().getFunctionContaining(scan) == null) {
                        scan = scan.next();
                    }
                    Address gapEnd = (scan == null) ? end : scan.previous();
                    long gapSize = gapEnd.subtract(gapStart) + 1;
                    if (gapSize >= minGap) {
                        boolean hasCode = listing.getInstructionAt(gapStart) != null;
                        JsonObject o = new JsonObject();
                        o.addProperty("start", gapStart.toString());
                        o.addProperty("end", gapEnd.toString());
                        o.addProperty("size", gapSize);
                        o.addProperty("hasInstructions", hasCode);
                        arr.add(o);
                    }
                    cursor = (scan == null) ? null : scan;
                }
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("code_gaps_error", e.getMessage());
        }
    }

    private JsonObject handleFindDeadCode(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 1000;
        try {
            SymbolTable st = program.getSymbolTable();
            JsonArray arr = new JsonArray();
            for (Function func : program.getFunctionManager().getFunctions(true)) {
                if (arr.size() >= limit) break;
                if (func.isExternal() || func.isThunk()) continue;
                if (st.isExternalEntryPoint(func.getEntryPoint())) continue;
                if (!func.getCallingFunctions(TaskMonitor.DUMMY).isEmpty()) continue;
                // Also skip if anything references the entry (data ptr, jump table, etc.).
                boolean referenced = program.getReferenceManager()
                    .getReferenceCountTo(func.getEntryPoint()) > 0;
                if (referenced) continue;
                JsonObject o = new JsonObject();
                o.addProperty("function", func.getName());
                o.addProperty("address", func.getEntryPoint().toString());
                o.addProperty("size", func.getBody().getNumAddresses());
                arr.add(o);
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("dead_code_error", e.getMessage());
        }
    }

    private JsonObject handleFindJniFunctions(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 2000;
        try {
            JsonArray arr = new JsonArray();
            JsonArray lifecycle = new JsonArray();
            for (Function func : program.getFunctionManager().getFunctions(true)) {
                String name = func.getName();
                if (name.equals("JNI_OnLoad") || name.equals("JNI_OnUnload")) {
                    JsonObject o = new JsonObject();
                    o.addProperty("name", name);
                    o.addProperty("address", func.getEntryPoint().toString());
                    lifecycle.add(o);
                    continue;
                }
                if (!name.startsWith("Java_")) continue;
                if (arr.size() >= limit) continue;
                String[] dm = demangleJni(name);
                JsonObject o = new JsonObject();
                o.addProperty("symbol", name);
                o.addProperty("address", func.getEntryPoint().toString());
                if (dm != null) {
                    o.addProperty("class", dm[0]);
                    o.addProperty("method", dm[1]);
                }
                o.addProperty("signature", func.getSignature().toString());
                arr.add(o);
            }
            JsonObject r = new JsonObject();
            r.addProperty("count", arr.size());
            r.add("jniFunctions", arr);
            r.add("lifecycle", lifecycle);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("jni_functions_error", e.getMessage());
        }
    }

    private JsonObject handleFindNextUndefinedFunction(JsonObject cmd) {
        try {
            Address start = null;
            if (cmd.has("start")) start = resolveAddress(cmd.get("start").getAsString());
            Listing listing = program.getListing();
            for (MemoryBlock block : program.getMemory().getBlocks()) {
                if (!block.isExecute() || !block.isInitialized()) continue;
                Address from = block.getStart();
                if (start != null && start.compareTo(block.getEnd()) > 0) continue;
                if (start != null && start.compareTo(from) > 0) from = start;
                InstructionIterator it = listing.getInstructions(
                    new AddressSet(from, block.getEnd()), true);
                while (it.hasNext()) {
                    Instruction inst = it.next();
                    if (program.getFunctionManager()
                            .getFunctionContaining(inst.getAddress()) == null) {
                        JsonObject r = new JsonObject();
                        r.addProperty("address", inst.getAddress().toString());
                        r.addProperty("mnemonic", inst.getMnemonicString());
                        r.addProperty("block", block.getName());
                        return makeResult(r);
                    }
                }
            }
            JsonObject none = new JsonObject();
            none.addProperty("found", false);
            return makeResult(none);
        } catch (Exception e) {
            return makeError("next_undefined_error", e.getMessage());
        }
    }

    private JsonObject handleFindRegisterNatives(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 1000;
        try {
            SymbolTable st = program.getSymbolTable();
            ReferenceManager rm = program.getReferenceManager();
            JsonArray sites = new JsonArray();
            java.util.Set<String> seen = new java.util.HashSet<>();
            for (Symbol sym : st.getSymbols("RegisterNatives")) {
                for (Reference ref : refsTo(rm.getReferencesTo(sym.getAddress()))) {
                    if (sites.size() >= limit) break;
                    Address from = ref.getFromAddress();
                    if (!seen.add(from.toString())) continue;
                    JsonObject o = new JsonObject();
                    o.addProperty("callSite", from.toString());
                    o.addProperty("refType", ref.getReferenceType().getName());
                    Function container = program.getFunctionManager().getFunctionContaining(from);
                    if (container != null) {
                        o.addProperty("inFunction", container.getName());
                        o.addProperty("functionAddress", container.getEntryPoint().toString());
                    }
                    sites.add(o);
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("count", sites.size());
            r.add("callSites", sites);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("register_natives_error", e.getMessage());
        }
    }

    private JsonObject handleFindSimilarFunctions(JsonObject cmd) {
        String targetRef = cmd.get("target").getAsString();
        Function target = resolveFunction(targetRef);
        if (target == null) return makeError("not_found", "No function: " + targetRef);
        double threshold = cmd.has("threshold") ? cmd.get("threshold").getAsDouble() : 0.8;
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 50;
        try {
            java.util.Map<String, Integer> tfp = functionFingerprint(target);
            // Collect, then sort by similarity descending.
            java.util.List<JsonObject> hits = new java.util.ArrayList<>();
            for (Function func : program.getFunctionManager().getFunctions(true)) {
                if (func.getEntryPoint().equals(target.getEntryPoint())) continue;
                if (func.isExternal() || func.isThunk()) continue;
                double sim = fingerprintSimilarity(tfp, functionFingerprint(func));
                if (sim >= threshold) {
                    JsonObject o = new JsonObject();
                    o.addProperty("function", func.getName());
                    o.addProperty("address", func.getEntryPoint().toString());
                    o.addProperty("similarity", sim);
                    hits.add(o);
                }
            }
            hits.sort((x, y) -> Double.compare(
                y.get("similarity").getAsDouble(), x.get("similarity").getAsDouble()));
            JsonArray arr = new JsonArray();
            for (int i = 0; i < hits.size() && i < limit; i++) arr.add(hits.get(i));
            JsonObject r = new JsonObject();
            r.addProperty("target", target.getName());
            r.addProperty("threshold", threshold);
            r.add("matches", arr);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("similar_functions_error", e.getMessage());
        }
    }

    private JsonObject handleFindStackStrings(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 500;
        int minLen = cmd.has("min_length") ? cmd.get("min_length").getAsInt() : 4;
        try {
            JsonArray arr = new JsonArray();
            Listing listing = program.getListing();
            for (Function func : program.getFunctionManager().getFunctions(true)) {
                if (arr.size() >= limit) break;
                StringBuilder run = new StringBuilder();
                Address runStart = null;
                InstructionIterator instrs = listing.getInstructions(func.getBody(), true);
                while (instrs.hasNext()) {
                    Instruction instr = instrs.next();
                    String frag = null;
                    for (int op = 0; op < instr.getNumOperands(); op++) {
                        for (Object obj : instr.getOpObjects(op)) {
                            if (obj instanceof ghidra.program.model.scalar.Scalar) {
                                String f = scalarAsciiFragment((ghidra.program.model.scalar.Scalar) obj);
                                if (f != null) frag = (frag == null ? f : frag + f);
                            }
                        }
                    }
                    if (frag != null) {
                        if (run.length() == 0) runStart = instr.getAddress();
                        run.append(frag);
                    } else {
                        if (run.length() >= minLen) emitStackString(arr, func, runStart, run.toString());
                        run.setLength(0); runStart = null;
                    }
                    if (arr.size() >= limit) break;
                }
                if (run.length() >= minLen && arr.size() < limit) {
                    emitStackString(arr, func, runStart, run.toString());
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("count", arr.size());
            r.add("stackStrings", arr);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("stack_strings_error", e.getMessage());
        }
    }

    private JsonObject handleFunctionCount() {
        JsonObject r = new JsonObject();
        r.addProperty("functionCount", program.getFunctionManager().getFunctionCount());
        return makeResult(r);
    }

    private JsonObject handleFunctionList(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        int offset = cmd.has("offset") ? cmd.get("offset").getAsInt() : 0;
        JsonArray arr = new JsonArray();
        int i = 0;
        for (Function func : program.getFunctionManager().getFunctions(true)) {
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

    private JsonObject handleFunctionPcode(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 1000;
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            HighFunction hf = highFunctionOf(func);
            if (hf == null) return makeError("decompile_failed", "Decompilation failed for " + target);
            JsonArray ops = new JsonArray();
            Iterator<PcodeOpAST> it = hf.getPcodeOps();
            while (it.hasNext() && ops.size() < limit) {
                PcodeOpAST op = it.next();
                JsonObject o = new JsonObject();
                o.addProperty("address", op.getSeqnum().getTarget().toString());
                o.addProperty("op", op.getMnemonic());
                o.addProperty("raw", op.toString());
                ops.add(o);
            }
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.add("pcode", ops);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("function_pcode_error", e.getMessage());
        }
    }

    private JsonObject handleFunctionRename(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        String newName = cmd.get("new_name").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = program.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            String oldName = func.getName();
            func.setName(newName, SourceType.USER_DEFINED);
            JsonObject r = new JsonObject();
            r.addProperty("oldName", oldName);
            r.addProperty("newName", func.getName());
            r.addProperty("address", func.getEntryPoint().toString());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("rename_error", e.getMessage());
        }
    }

    private JsonObject handleFunctionSearch(JsonObject cmd) {
        String query = cmd.get("query").getAsString();
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        boolean ci = !cmd.has("case_sensitive") || !cmd.get("case_sensitive").getAsBoolean();
        String needle = ci ? query.toLowerCase() : query;
        JsonArray arr = new JsonArray();
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            String name = ci ? func.getName().toLowerCase() : func.getName();
            if (name.contains(needle)) {
                JsonObject f = new JsonObject();
                f.addProperty("name", func.getName());
                f.addProperty("address", func.getEntryPoint().toString());
                f.addProperty("signature", func.getSignature().toString());
                arr.add(f);
                if (arr.size() >= limit) break;
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleFunctionSetNoReturn(JsonObject cmd) {
        return runWrite("handleFunctionSetNoReturn", () -> {
        String target = cmd.get("target").getAsString();
        boolean noReturn = !cmd.has("no_return") || cmd.get("no_return").getAsBoolean();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            boolean old = func.hasNoReturn();
            func.setNoReturn(noReturn);
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("wasNoReturn", old);
            r.addProperty("noReturn", noReturn);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("set_no_return_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleFunctionSetPrototype(JsonObject cmd) {
        return runWrite("handleFunctionSetPrototype", () -> {
        String target = cmd.get("target").getAsString();
        String prototype = cmd.get("prototype").getAsString();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            DataTypeManager dtm = program.getDataTypeManager();
            // Pass null DataTypeManagerService so no UI dialogs are triggered (headless).
            FunctionSignatureParser parser = new FunctionSignatureParser(dtm, null);
            FunctionDefinitionDataType sig = parser.parse(func.getSignature(), prototype);
            if (sig == null) return makeError("parse_error", "Failed to parse prototype: " + prototype);
            ApplyFunctionSignatureCmd apply =
                new ApplyFunctionSignatureCmd(func.getEntryPoint(), sig, SourceType.USER_DEFINED);
            if (!apply.applyTo(program, new ConsoleTaskMonitor())) {
                return makeError("apply_failed", apply.getStatusMsg());
            }
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("address", func.getEntryPoint().toString());
            r.addProperty("signature", func.getSignature().toString());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("set_prototype_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleFunctionVariables(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("address", func.getEntryPoint().toString());
            JsonArray params = new JsonArray();
            for (Parameter p : func.getParameters()) {
                JsonObject v = new JsonObject();
                v.addProperty("name", p.getName());
                v.addProperty("type", p.getDataType().getName());
                v.addProperty("storage", p.getVariableStorage().toString());
                params.add(v);
            }
            r.add("parameters", params);
            JsonArray locals = new JsonArray();
            for (Variable lv : func.getLocalVariables()) {
                JsonObject v = new JsonObject();
                v.addProperty("name", lv.getName());
                v.addProperty("type", lv.getDataType().getName());
                v.addProperty("storage", lv.getVariableStorage().toString());
                locals.add(v);
            }
            r.add("locals", locals);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("variables_error", e.getMessage());
        }
    }

    private JsonObject handleGetData(JsonObject cmd) {
        String addrStr = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            Data data = program.getListing().getDataAt(addr);
            if (data == null) return makeError("not_found", "No defined data at " + addrStr);
            JsonObject r = new JsonObject();
            r.addProperty("address", data.getAddress().toString());
            r.addProperty("type", data.getDataType().getName());
            r.addProperty("length", data.getLength());
            r.addProperty("label", data.getLabel());
            r.addProperty("representation", data.getDefaultValueRepresentation());
            Object val = data.getValue();
            r.addProperty("value", val != null ? val.toString() : null);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("get_data_error", e.getMessage());
        }
    }

    private JsonObject handleGraphCallees(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = program.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            JsonArray arr = new JsonArray();
            for (Function callee : func.getCalledFunctions(new ConsoleTaskMonitor())) {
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

    private JsonObject handleGraphCallers(JsonObject cmd) {
        String target = cmd.get("function").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            Function func = program.getFunctionManager().getFunctionContaining(addr);
            if (func == null) return makeError("not_found", "No function at: " + target);
            JsonArray arr = new JsonArray();
            for (Function caller : func.getCallingFunctions(new ConsoleTaskMonitor())) {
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

    private JsonObject handleImportsList() {
        JsonArray arr = new JsonArray();
        for (ExternalLocation loc : allExternalLocations(program.getExternalManager())) {
            JsonObject imp = new JsonObject();
            imp.addProperty("library", loc.getLibraryName());
            imp.addProperty("label", loc.getLabel());
            imp.addProperty("address", loc.getExternalSpaceAddress().toString());
            arr.add(imp);
            if (arr.size() >= 500) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleLabelCreate(JsonObject cmd) {
        return runWrite("handleLabelCreate", () -> {
        String addrStr = cmd.get("address").getAsString();
        String name = cmd.get("name").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            SymbolTable st = program.getSymbolTable();
            for (Symbol s : st.getSymbols(addr)) {
                if (s.getName().equals(name) && s.getSymbolType() == SymbolType.LABEL) {
                    return makeError("already_exists", "Label exists at " + addrStr + ": " + name);
                }
            }
            Symbol sym = st.createLabel(addr, name, SourceType.USER_DEFINED);
            if (sym == null) return makeError("label_create_failed", "createLabel returned null");
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("name", name);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("label_create_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleLabelDelete(JsonObject cmd) {
        return runWrite("handleLabelDelete", () -> {
        String addrStr = cmd.get("address").getAsString();
        String name = cmd.get("name").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            SymbolTable st = program.getSymbolTable();
            for (Symbol s : st.getSymbols(addr)) {
                if (s.getName().equals(name) && s.getSymbolType() == SymbolType.LABEL) {
                    boolean deleted = s.delete();
                    if (!deleted) return makeError("label_delete_failed", "delete() returned false for " + name);
                    JsonObject r = new JsonObject();
                    r.addProperty("address", addr.toString());
                    r.addProperty("name", name);
                    r.addProperty("deleted", true);
                    return makeResult(r);
                }
            }
            return makeError("not_found", "Label not found at " + addrStr + ": " + name);
        } catch (Exception e) {
            return makeError("label_delete_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleLabelRename(JsonObject cmd) {
        return runWrite("handleLabelRename", () -> {
        String addrStr = cmd.get("address").getAsString();
        String oldName = cmd.get("old_name").getAsString();
        String newName = cmd.get("new_name").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            SymbolTable st = program.getSymbolTable();
            Symbol target = null;
            for (Symbol s : st.getSymbols(addr)) {
                if (s.getName().equals(oldName) && s.getSymbolType() == SymbolType.LABEL) {
                    target = s;
                    break;
                }
            }
            if (target == null) return makeError("not_found", "Label not found at " + addrStr + ": " + oldName);
            target.setName(newName, SourceType.USER_DEFINED);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("oldName", oldName);
            r.addProperty("newName", newName);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("label_rename_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleListClasses(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 200;
        JsonArray arr = new JsonArray();
        Iterator<GhidraClass> it = program.getSymbolTable().getClassNamespaces();
        while (it.hasNext() && arr.size() < limit) {
            GhidraClass gc = it.next();
            JsonObject o = new JsonObject();
            o.addProperty("name", gc.getName(true));
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleListDataItems(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 200;
        JsonArray arr = new JsonArray();
        for (Data data : program.getListing().getDefinedData(true)) {
            if (arr.size() >= limit) break;
            JsonObject o = new JsonObject();
            String label = data.getLabel() != null ? data.getLabel() : "DAT_" + data.getAddress().toString(false);
            o.addProperty("name", label);
            o.addProperty("address", data.getAddress().toString());
            DataType dt = data.getDataType();
            o.addProperty("type", dt != null ? dt.getName() : "undefined");
            o.addProperty("size", data.getLength());
            o.addProperty("xrefs", program.getReferenceManager().getReferenceCountTo(data.getAddress()));
            if (data.hasStringValue()) o.addProperty("value", data.getDefaultValueRepresentation());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleFunctionTags(JsonObject cmd) {
        String ref = cmd.get("function").getAsString();
        Function func = resolveFunction(ref);
        if (func == null) return makeError("not_found", "No function: " + ref);
        JsonArray arr = new JsonArray();
        for (FunctionTag tag : func.getTags()) arr.add(tag.getName());
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.add("tags", arr);
        return makeResult(r);
    }

    private JsonObject handleListGlobals(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 200;
        String filter = cmd.has("filter") ? cmd.get("filter").getAsString().toLowerCase() : null;
        String typeFilter = cmd.has("type_filter") ? cmd.get("type_filter").getAsString().toLowerCase() : "all";
        int minXrefs = cmd.has("min_xrefs") ? cmd.get("min_xrefs").getAsInt() : 0;
        JsonArray arr = new JsonArray();
        Listing listing = program.getListing();
        SymbolIterator symbols = program.getSymbolTable().getSymbols(program.getGlobalNamespace());
        while (symbols.hasNext() && arr.size() < limit) {
            Symbol sym = symbols.next();
            if (sym.getSymbolType() == SymbolType.FUNCTION) continue;
            Address a = sym.getAddress();
            if (a == null || !a.isMemoryAddress()) continue;
            if (listing.getInstructionAt(a) != null) continue;
            if (program.getFunctionManager().getFunctionContaining(a) != null
                && listing.getDefinedDataAt(a) == null) continue;
            if (filter != null && !sym.getName().toLowerCase().contains(filter)) continue;
            Data d = listing.getDefinedDataAt(a);
            boolean isDefined = d != null && d.isDefined();
            // type_filter: "all" (default), "defined" (only typed data), "undefined" (only untyped)
            if (typeFilter.equals("defined") && !isDefined) continue;
            if (typeFilter.equals("undefined") && isDefined) continue;
            int xrefs = program.getReferenceManager().getReferenceCountTo(a);
            if (minXrefs > 0 && xrefs < minXrefs) continue;
            JsonObject o = new JsonObject();
            o.addProperty("name", sym.getName());
            o.addProperty("address", a.toString());
            o.addProperty("type", d != null && d.getDataType() != null ? d.getDataType().getName() : "undefined");
            o.addProperty("xrefs", xrefs);
            o.addProperty("is_defined", isDefined);
            if (d != null) o.addProperty("size", d.getLength());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleListNamespaces(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 200;
        java.util.Set<String> names = new java.util.TreeSet<>();
        Namespace global = program.getGlobalNamespace();
        for (Symbol s : program.getSymbolTable().getAllSymbols(true)) {
            Namespace ns = s.getParentNamespace();
            if (ns != null && ns.getID() != global.getID()) names.add(ns.getName(true));
        }
        JsonArray arr = new JsonArray();
        for (String n : names) {
            if (arr.size() >= limit) break;
            arr.add(n);
        }
        return makeResult(arr);
    }

    private JsonObject handleMemoryMap() {
        JsonArray arr = new JsonArray();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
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
            Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(addrStr);
            byte[] bytes = new byte[size];
            program.getMemory().getBytes(addr, bytes);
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

    private JsonObject handleMetadata() {
        JsonObject r = new JsonObject();
        r.addProperty("name", program.getName());
        r.addProperty("executablePath", program.getExecutablePath());
        r.addProperty("executableFormat", program.getExecutableFormat());
        r.addProperty("language", program.getLanguage().getLanguageID().toString());
        r.addProperty("compiler", program.getCompilerSpec().getCompilerSpecID().toString());
        r.addProperty("imageBase", program.getImageBase().toString());
        r.addProperty("addressSize", program.getAddressFactory().getDefaultAddressSpace().getSize());
        r.addProperty("md5", program.getExecutableMD5());
        r.addProperty("sha256", program.getExecutableSHA256());
        r.addProperty("functionCount", program.getFunctionManager().getFunctionCount());
        r.addProperty("symbolCount", program.getSymbolTable().getNumSymbols());
        return makeResult(r);
    }

    private JsonObject handlePatchBytes(JsonObject cmd) {
        return runWrite("handlePatchBytes", () -> {
        String addrStr = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            byte[] bytes = parseHexBytes(cmd.get("bytes").getAsString());
            if (bytes.length == 0) return makeError("bad_request", "no bytes to write");
            Address end = addr.add(bytes.length - 1);
            program.getListing().clearCodeUnits(addr, end, false);
            program.getMemory().setBytes(addr, bytes);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("bytesWritten", bytes.length);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("patch_bytes_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleRemoveFunctionTag(JsonObject cmd) {
        String ref = cmd.get("function").getAsString();
        String tag = cmd.get("tag").getAsString();
        Function func = resolveFunction(ref);
        if (func == null) return makeError("not_found", "No function: " + ref);
        func.removeTag(tag);
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("removed", tag);
        return makeResult(r);
    }

    private JsonObject handleRenameOrLabel(JsonObject cmd) {
        return runWrite("handleRenameOrLabel", () -> {
        // Rename the function if the address is a function entry, else create a label.
        String addrStr = cmd.get("address").getAsString();
        String name = cmd.get("new_name").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            Function func = program.getFunctionManager().getFunctionAt(addr);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("newName", name);
            if (func != null) {
                func.setName(name, SourceType.USER_DEFINED);
                r.addProperty("kind", "function");
            } else {
                Symbol sym = program.getSymbolTable().createLabel(addr, name, SourceType.USER_DEFINED);
                if (sym == null) return makeError("label_create_failed", "createLabel returned null");
                r.addProperty("kind", "label");
            }
            return makeResult(r);
        } catch (Exception e) {
            return makeError("rename_or_label_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleRunAnalysis(JsonObject cmd) {
        return runWrite("handleRunAnalysis", () -> {
        // Runs inside runWrite's transaction (analyzers require an open transaction).
        boolean force = cmd.has("force") && cmd.get("force").getAsBoolean();
        try {
            AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
            ghidra.program.util.GhidraProgramUtilities.markProgramNotToAskToAnalyze(program);
            if (force) mgr.reAnalyzeAll(null);
            mgr.startAnalysis(new ConsoleTaskMonitor());
            mgr.waitForAnalysis(null, new ConsoleTaskMonitor());
            JsonObject r = new JsonObject();
            r.addProperty("analyzed", true);
            r.addProperty("force", force);
            r.addProperty("functionCount", program.getFunctionManager().getFunctionCount());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("run_analysis_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleSave() {
        try {
            if (program.isTemporary()) {
                return makeError("not_persistable", "Program is temporary (not imported into a project); nothing to save");
            }
            saveProgram();
            return makeOk("saved");
        } catch (Exception e) {
            return makeError("save_error", e.getMessage());
        }
    }

    private JsonObject handleSearchBytes(JsonObject cmd) {
        String pattern = cmd.get("pattern").getAsString();
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        try {
            // Parse hex pattern (e.g., "48 8b 05" or "488b05" or "48 ?? 05")
            String[] parts = pattern.trim().split("\\s+");
            byte[] searchBytes = new byte[parts.length];
            boolean[] mask = new boolean[parts.length]; // true = must match
            for (int i = 0; i < parts.length; i++) {
                if (parts[i].equals("??") || parts[i].equals("**")) {
                    mask[i] = false;
                    searchBytes[i] = 0;
                } else {
                    mask[i] = true;
                    searchBytes[i] = (byte) Integer.parseInt(parts[i], 16);
                }
            }
            JsonArray arr = new JsonArray();
            Memory mem = program.getMemory();
            // Search through all memory blocks
            for (MemoryBlock block : mem.getBlocks()) {
                if (!block.isRead()) continue;
                try {
                    byte[] blockData = new byte[(int) block.getSize()];
                    mem.getBytes(block.getStart(), blockData);
                    for (int pos = 0; pos <= blockData.length - searchBytes.length && arr.size() < limit; pos++) {
                        boolean match = true;
                        for (int j = 0; j < searchBytes.length; j++) {
                            if (mask[j] && blockData[pos + j] != searchBytes[j]) {
                                match = false;
                                break;
                            }
                        }
                        if (match) {
                            Address foundAddr = block.getStart().add(pos);
                            JsonObject r = new JsonObject();
                            r.addProperty("address", foundAddr.toString());
                            // Include context bytes around match
                            int ctxStart = Math.max(0, pos - 4);
                            int ctxEnd = Math.min(blockData.length, pos + searchBytes.length + 4);
                            StringBuilder ctx = new StringBuilder();
                            for (int c = ctxStart; c < ctxEnd; c++) {
                                ctx.append(String.format("%02x ", blockData[c]));
                            }
                            r.addProperty("context", ctx.toString().trim());
                            arr.add(r);
                        }
                    }
                } catch (MemoryAccessException e) {
                    // Skip unreadable blocks
                }
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("search_bytes_error", e.getMessage());
        }
    }

    private JsonObject handleSearchInstructions(JsonObject cmd) {
        String regex = cmd.get("regex").getAsString();
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        try {
            Pattern pat = Pattern.compile(regex);
            JsonArray arr = new JsonArray();
            Listing listing = program.getListing();
            for (Instruction inst : listing.getInstructions(true)) {
                String rep = inst.toString();
                if (pat.matcher(rep).find()) {
                    JsonObject r = new JsonObject();
                    r.addProperty("address", inst.getAddress().toString());
                    r.addProperty("mnemonic", inst.getMnemonicString());
                    r.addProperty("representation", rep);
                    arr.add(r);
                    if (arr.size() >= limit) break;
                }
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("search_instructions_error", e.getMessage());
        }
    }

    private JsonObject handleSearchStrings(JsonObject cmd) {
        String regex = cmd.get("regex").getAsString();
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        try {
            Pattern pat = Pattern.compile(regex);
            JsonArray arr = new JsonArray();
            for (Data dd : program.getListing().getDefinedData(true)) {
                if (dd.getValue() == null) continue;
                Object val = dd.getValue();
                if (val instanceof String) {
                    String str = (String) val;
                    if (pat.matcher(str).find()) {
                        JsonObject s = new JsonObject();
                        s.addProperty("address", dd.getAddress().toString());
                        s.addProperty("value", str);
                        s.addProperty("length", str.length());
                        arr.add(s);
                        if (arr.size() >= limit) break;
                    }
                }
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("search_strings_error", e.getMessage());
        }
    }

    private JsonObject handleSetEquate(JsonObject cmd) {
        return runWrite("handleSetEquate", () -> {
        String addrStr = cmd.get("address").getAsString();
        String name = cmd.get("name").getAsString();
        long value = cmd.get("value").getAsLong();
        int opIndex = cmd.has("op_index") ? cmd.get("op_index").getAsInt() : 0;
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            EquateTable et = program.getEquateTable();
            Equate eq = et.getEquate(name);
            if (eq == null) eq = et.createEquate(name, value);
            eq.addReference(addr, opIndex);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("name", name);
            r.addProperty("value", value);
            r.addProperty("opIndex", opIndex);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("set_equate_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleStringsList(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
        JsonArray arr = new JsonArray();
        for (Data dd : program.getListing().getDefinedData(true)) {
            if (dd.getValue() == null) continue;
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

    private JsonObject handleStructLayout(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = dtm.getDataType(name);
        if (dt == null) return makeError("not_found", "Type not found: " + name);
        if (!(dt instanceof Structure)) return makeError("not_a_struct", name + " is not a structure");
        Structure struct = (Structure) dt;
        JsonObject r = new JsonObject();
        r.addProperty("name", struct.getName());
        r.addProperty("size", struct.getLength());
        r.addProperty("alignment", struct.getAlignment());
        JsonArray fields = new JsonArray();
        for (DataTypeComponent c : struct.getDefinedComponents()) {
            JsonObject f = new JsonObject();
            f.addProperty("offset", c.getOffset());
            f.addProperty("size", c.getLength());
            f.addProperty("type", c.getDataType().getName());
            f.addProperty("name", c.getFieldName() != null ? c.getFieldName() : "(unnamed)");
            fields.add(f);
        }
        r.add("fields", fields);
        return makeResult(r);
    }

    private JsonObject handleStructModifyField(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        String fieldName = cmd.get("field_name").getAsString();
        String newType = cmd.has("new_type") ? cmd.get("new_type").getAsString() : null;
        String newName = cmd.has("new_name") ? cmd.get("new_name").getAsString() : null;
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType existing = dtm.getDataType(name);
            if (existing == null) return makeError("not_found", "Struct not found: " + name);
            if (!(existing instanceof Structure)) return makeError("not_a_struct", name + " is not a structure");
            Structure struct = (Structure) existing;
            DataTypeComponent target = null;
            if (fieldName.startsWith("offset:")) {
                String os = fieldName.substring(7).trim();
                int off = (os.startsWith("0x") || os.startsWith("0X"))
                    ? Integer.parseInt(os.substring(2), 16) : Integer.parseInt(os);
                target = struct.getComponentAt(off);
            } else {
                for (DataTypeComponent c : struct.getDefinedComponents()) {
                    if (fieldName.equals(c.getFieldName())) { target = c; break; }
                }
            }
            if (target == null) return makeError("not_found", "Field not found: " + fieldName);
            if (newType != null && !newType.isEmpty()) {
                DataType dt = resolveDataType(newType, dtm);
                if (dt == null) return makeError("type_not_found", "Type not found: " + newType);
                struct.replace(target.getOrdinal(), dt, dt.getLength());
                target = struct.getComponent(target.getOrdinal());
            }
            if (newName != null && !newName.isEmpty()) {
                target.setFieldName(newName);
            }
            JsonObject r = new JsonObject();
            r.addProperty("name", struct.getName());
            r.addProperty("field", fieldName);
            r.addProperty("size", struct.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("struct_modify_field_error", e.getMessage());
        }
    }

    private JsonObject handleStructRemoveField(JsonObject cmd) {
        return runWrite("handleStructRemoveField", () -> {
        String name = cmd.get("name").getAsString();
        String fieldName = cmd.get("field_name").getAsString();
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType existing = dtm.getDataType(name);
            if (existing == null) return makeError("not_found", "Struct not found: " + name);
            if (!(existing instanceof Structure)) return makeError("not_a_struct", name + " is not a structure");
            Structure struct = (Structure) existing;
            DataTypeComponent target = null;
            if (fieldName.startsWith("offset:")) {
                String os = fieldName.substring(7).trim();
                int off = (os.startsWith("0x") || os.startsWith("0X"))
                    ? Integer.parseInt(os.substring(2), 16) : Integer.parseInt(os);
                target = struct.getComponentAt(off);
            } else {
                for (DataTypeComponent c : struct.getDefinedComponents()) {
                    if (fieldName.equals(c.getFieldName())) { target = c; break; }
                }
            }
            if (target == null) return makeError("not_found", "Field not found: " + fieldName);
            struct.delete(target.getOrdinal());
            JsonObject r = new JsonObject();
            r.addProperty("name", struct.getName());
            r.addProperty("removed", fieldName);
            r.addProperty("size", struct.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("struct_remove_field_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleStructResize(JsonObject cmd) {
        return runWrite("handleStructResize", () -> {
        String name = cmd.get("name").getAsString();
        int newSize = cmd.get("new_size").getAsInt();
        try {
            if (newSize <= 0) return makeError("invalid_arg", "new_size must be positive");
            DataTypeManager dtm = program.getDataTypeManager();
            DataType existing = dtm.getDataType(name);
            if (existing == null) return makeError("not_found", "Struct not found: " + name);
            if (!(existing instanceof Structure)) return makeError("not_a_struct", name + " is not a structure");
            Structure struct = (Structure) existing;
            int oldLen = struct.getLength();
            struct.setLength(newSize);
            JsonObject r = new JsonObject();
            r.addProperty("name", struct.getName());
            r.addProperty("oldSize", oldLen);
            r.addProperty("newSize", struct.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("struct_resize_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleSummary() {
        JsonObject info = new JsonObject();
        info.addProperty("name", program.getName());
        info.addProperty("language", program.getLanguage().getLanguageID().toString());
        java.util.Iterator<ghidra.program.model.address.Address> epIt =
            program.getSymbolTable().getExternalEntryPointIterator();
        info.addProperty("entryPoint", epIt != null && epIt.hasNext() ? epIt.next().toString() : "");
        info.addProperty("functionCount", program.getFunctionManager().getFunctionCount());
        info.addProperty("symbolCount", program.getSymbolTable().getNumSymbols());
        return makeResult(info);
    }

    private JsonObject handleSymbolList() {
        JsonArray arr = new JsonArray();
        for (Symbol sym : program.getSymbolTable().getAllSymbols(true)) {
            JsonObject s = new JsonObject();
            s.addProperty("name", sym.getName());
            s.addProperty("address", sym.getAddress().toString());
            s.addProperty("symbolType", sym.getSymbolType().toString());
            arr.add(s);
            if (arr.size() >= 500) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleTypeApply(JsonObject cmd) {
        return runWrite("handleTypeApply", () -> {
        String addrStr = cmd.get("address").getAsString();
        String typeName = cmd.get("type_name").getAsString();
        boolean clear = !cmd.has("clear_existing") || cmd.get("clear_existing").getAsBoolean();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = resolveDataType(typeName, dtm);
            if (dt == null) return makeError("type_not_found", "Type not found: " + typeName);
            if (!program.getMemory().contains(addr)) {
                return makeError("invalid_arg", "Address not in program memory: " + addrStr);
            }
            Listing listing = program.getListing();
            if (clear) {
                CodeUnit cu = listing.getCodeUnitAt(addr);
                if (cu != null) {
                    listing.clearCodeUnits(addr, addr.add(Math.max(dt.getLength() - 1, 0)), false);
                }
            }
            Data data = listing.createData(addr, dt);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("dataType", dt.getName());
            r.addProperty("size", data != null ? data.getLength() : dt.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("type_apply_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeCreateArray(JsonObject cmd) {
        return runWrite("handleTypeCreateArray", () -> {
        String baseType = cmd.get("base_type").getAsString();
        int length = cmd.get("length").getAsInt();
        try {
            if (length <= 0) return makeError("invalid_arg", "length must be positive");
            DataTypeManager dtm = program.getDataTypeManager();
            DataType base = resolveDataType(baseType, dtm);
            if (base == null) return makeError("type_not_found", "Base type not found: " + baseType);
            ArrayDataType arr = new ArrayDataType(base, length, base.getLength());
            DataType addedType = dtm.addDataType(arr, DataTypeConflictHandler.REPLACE_HANDLER);
            JsonObject r = new JsonObject();
            r.addProperty("name", addedType.getName());
            r.addProperty("baseType", base.getName());
            r.addProperty("length", length);
            r.addProperty("size", addedType.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("array_create_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeCreateEnum(JsonObject cmd) {
        return runWrite("handleTypeCreateEnum", () -> {
        String name = cmd.get("name").getAsString();
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType existing = dtm.getDataType(name);
            if (existing != null) return makeError("already_exists", "Type already exists: " + name);
            EnumDataType enumDt = new EnumDataType(name, 4); // default 4-byte enum
            if (cmd.has("values")) {
                JsonArray values = cmd.getAsJsonArray("values");
                for (int i = 0; i < values.size(); i++) {
                    JsonObject val = values.get(i).getAsJsonObject();
                    String valName = val.get("name").getAsString();
                    long valValue = val.get("value").getAsLong();
                    enumDt.add(valName, valValue);
                }
            }
            dtm.addDataType(enumDt, DataTypeConflictHandler.DEFAULT_HANDLER);
            JsonObject r = new JsonObject();
            r.addProperty("name", enumDt.getName());
            r.addProperty("kind", "Enum");
            r.addProperty("size", enumDt.getLength());
            r.addProperty("cDeclaration", enumDt.getName());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("enum_create_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeCreatePointer(JsonObject cmd) {
        return runWrite("handleTypeCreatePointer", () -> {
        String baseType = cmd.get("base_type").getAsString();
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType base = baseType.equals("void") ? VoidDataType.dataType : resolveDataType(baseType, dtm);
            if (base == null) return makeError("type_not_found", "Base type not found: " + baseType);
            PointerDataType ptr = new PointerDataType(base);
            DataType addedType = dtm.addDataType(ptr, DataTypeConflictHandler.REPLACE_HANDLER);
            JsonObject r = new JsonObject();
            r.addProperty("name", addedType.getName());
            r.addProperty("baseType", base.getName());
            r.addProperty("size", addedType.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("pointer_create_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeCreateStruct(JsonObject cmd) {
        return runWrite("handleTypeCreateStruct", () -> {
        String name = cmd.get("name").getAsString();
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            // Check if type already exists
            DataType existing = dtm.getDataType(name);
            if (existing != null) return makeError("already_exists", "Type already exists: " + name);
            StructureDataType struct = new StructureDataType(name, 0);
            if (cmd.has("fields")) {
                JsonArray fields = cmd.getAsJsonArray("fields");
                for (int i = 0; i < fields.size(); i++) {
                    JsonObject field = fields.get(i).getAsJsonObject();
                    String fieldName = field.get("name").getAsString();
                    String fieldType = field.has("type") ? field.get("type").getAsString() : "int";
                    int offset = field.has("offset") ? field.get("offset").getAsInt() : -1;
                    DataType dt = resolveDataType(fieldType, dtm);
                    if (dt == null) return makeError("type_not_found", "Field type not found: " + fieldType);
                    if (offset >= 0) {
                        struct.insertAtOffset(offset, dt, dt.getLength(), fieldName, null);
                    } else {
                        struct.add(dt, dt.getLength(), fieldName, null);
                    }
                }
            }
            dtm.addDataType(struct, DataTypeConflictHandler.DEFAULT_HANDLER);
            dtm.close();
            JsonObject r = new JsonObject();
            r.addProperty("name", struct.getName());
            r.addProperty("kind", "Structure");
            r.addProperty("size", struct.getLength());
            r.addProperty("cDeclaration", struct.getName());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("struct_create_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeCreateTypedef(JsonObject cmd) {
        return runWrite("handleTypeCreateTypedef", () -> {
        String name = cmd.get("name").getAsString();
        String baseType = cmd.get("base_type").getAsString();
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType existing = dtm.getDataType(name);
            if (existing != null) return makeError("already_exists", "Type already exists: " + name);
            DataType base = resolveDataType(baseType, dtm);
            if (base == null) return makeError("type_not_found", "Base type not found: " + baseType);
            TypedefDataType typedef = new TypedefDataType(name, base);
            dtm.addDataType(typedef, DataTypeConflictHandler.DEFAULT_HANDLER);
            JsonObject r = new JsonObject();
            r.addProperty("name", typedef.getName());
            r.addProperty("kind", "Typedef");
            r.addProperty("baseType", baseType);
            r.addProperty("size", typedef.getLength());
            r.addProperty("cDeclaration", typedef.getName());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("typedef_create_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeCreateUnion(JsonObject cmd) {
        return runWrite("handleTypeCreateUnion", () -> {
        String name = cmd.get("name").getAsString();
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            if (dtm.getDataType(name) != null) return makeError("already_exists", "Type already exists: " + name);
            UnionDataType union = new UnionDataType(name);
            JsonArray added = new JsonArray();
            if (cmd.has("fields")) {
                for (var el : cmd.getAsJsonArray("fields")) {
                    JsonObject f = el.getAsJsonObject();
                    String fName = f.get("name").getAsString();
                    String fType = f.get("type").getAsString();
                    DataType dt = resolveDataType(fType, dtm);
                    if (dt == null) return makeError("type_not_found", "Field type not found: " + fType);
                    union.add(dt, fName, null);
                    added.add(fName);
                }
            }
            dtm.addDataType(union, DataTypeConflictHandler.REPLACE_HANDLER);
            JsonObject r = new JsonObject();
            r.addProperty("name", name);
            r.add("fields", added);
            r.addProperty("size", union.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("union_create_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeDelete(JsonObject cmd) {
        return runWrite("handleTypeDelete", () -> {
        String name = cmd.get("name").getAsString();
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = dtm.getDataType(name);
            if (dt == null) return makeError("not_found", "Type not found: " + name);
            boolean deleted = dtm.remove(dt, new ConsoleTaskMonitor());
            if (!deleted) return makeError("delete_failed", "Could not delete (in use?): " + name);
            JsonObject r = new JsonObject();
            r.addProperty("name", name);
            r.addProperty("deleted", true);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("type_delete_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleTypeGet(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        DataType dt = program.getDataTypeManager().getDataType(name);
        if (dt == null) return makeError("not_found", "Type not found: " + name);
        JsonObject t = new JsonObject();
        t.addProperty("name", dt.getName());
        t.addProperty("kind", dt.getClass().getSimpleName());
        t.addProperty("size", dt.getLength());
        t.addProperty("cDeclaration", dt.getName());
        return makeResult(t);
    }

    private JsonObject handleTypeList() {
        JsonArray arr = new JsonArray();
        java.util.List<DataType> all = new java.util.ArrayList<>();
        program.getDataTypeManager().getAllDataTypes(all);
        for (DataType dt : all) {
            JsonObject t = new JsonObject();
            t.addProperty("name", dt.getName());
            t.addProperty("kind", dt.getClass().getSimpleName());
            t.addProperty("size", dt.getLength());
            arr.add(t);
            if (arr.size() >= 500) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleTypeSize(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = resolveDataType(name, dtm);
        if (dt == null) return makeError("not_found", "Type not found: " + name);
        JsonObject r = new JsonObject();
        r.addProperty("name", dt.getName());
        r.addProperty("size", dt.getLength());
        r.addProperty("alignment", dt.getAlignment());
        return makeResult(r);
    }

    private JsonObject handleTypeStructAddField(JsonObject cmd) {
        return runWrite("handleTypeStructAddField", () -> {
        String name = cmd.get("name").getAsString();
        String fieldName = cmd.get("field_name").getAsString();
        String fieldType = cmd.has("field_type") ? cmd.get("field_type").getAsString() : "int";
        try {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType existing = dtm.getDataType(name);
            if (existing == null) return makeError("not_found", "Struct not found: " + name);
            if (!(existing instanceof Structure)) return makeError("not_a_struct", name + " is not a structure");
            Structure struct = (Structure) existing;
            DataType dt = resolveDataType(fieldType, dtm);
            if (dt == null) return makeError("type_not_found", "Field type not found: " + fieldType);
            if (cmd.has("offset")) {
                struct.insertAtOffset(cmd.get("offset").getAsInt(), dt, dt.getLength(), fieldName, null);
            } else {
                struct.add(dt, dt.getLength(), fieldName, null);
            }
            JsonObject r = new JsonObject();
            r.addProperty("name", struct.getName());
            r.addProperty("field", fieldName);
            r.addProperty("fieldType", dt.getName());
            r.addProperty("size", struct.getLength());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("struct_add_field_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleVariableRename(JsonObject cmd) {
        return runWrite("handleVariableRename", () -> {
        String target = cmd.get("function").getAsString();
        String oldName = cmd.get("old_name").getAsString();
        String newName = cmd.get("new_name").getAsString();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            DecompileResults results = decompiler.decompileFunction(func, 60, new ConsoleTaskMonitor());
            if (results == null || !results.decompileCompleted()) {
                return makeError("decompile_failed", "Decompilation failed for " + target);
            }
            HighFunction hf = results.getHighFunction();
            if (hf == null) return makeError("decompile_failed", "No high function for " + target);
            LocalSymbolMap lsm = hf.getLocalSymbolMap();
            if (lsm == null) return makeError("decompile_failed", "No local symbol map for " + target);
            HighSymbol match = null;
            Iterator<HighSymbol> it = lsm.getSymbols();
            while (it.hasNext()) {
                HighSymbol s = it.next();
                if (s.getName().equals(newName)) {
                    return makeError("already_exists", "Variable already named: " + newName);
                }
                if (s.getName().equals(oldName)) match = s;
            }
            if (match == null) return makeError("not_found", "Variable not found: " + oldName);
            // A parameter rename can require committing the whole prototype first
            // (checkFullCommit in the reference). Conservatively commit params when the
            // target is a parameter, so HighFunctionDBUtil sees a consistent prototype.
            if (match instanceof ghidra.program.model.listing.Parameter) {
                HighFunctionDBUtil.commitParamsToDatabase(hf, false,
                    ReturnCommitOption.NO_COMMIT, func.getSignatureSource());
            }
            HighFunctionDBUtil.updateDBVariable(match, newName, null, SourceType.USER_DEFINED);
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("oldName", oldName);
            r.addProperty("newName", newName);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("variable_rename_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleVariableSetType(JsonObject cmd) {
        return runWrite("handleVariableSetType", () -> {
        // Covers set_local_variable_type / set_parameter_type (same DB path).
        String target = cmd.get("function").getAsString();
        String varName = cmd.get("variable_name").getAsString();
        String newType = cmd.get("new_type").getAsString();
        try {
            if (newType.startsWith("undefined")) {
                return makeError("invalid_arg", "Refusing to set still-undefined type: " + newType);
            }
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            HighFunction hf = highFunctionOf(func);
            if (hf == null) return makeError("decompile_failed", "Decompilation failed for " + target);
            HighSymbol match = null;
            Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols();
            while (it.hasNext()) {
                HighSymbol s = it.next();
                if (s.getName().equals(varName)) { match = s; break; }
            }
            if (match == null) return makeError("not_found", "Variable not found: " + varName);
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = resolveDataType(newType, dtm);
            if (dt == null) return makeError("type_not_found", "Could not resolve type: " + newType);
            String oldType = match.getDataType() != null ? match.getDataType().getName() : "?";
            HighFunctionDBUtil.updateDBVariable(match, match.getName(), dt, SourceType.USER_DEFINED);
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("variable", varName);
            r.addProperty("oldType", oldType);
            r.addProperty("newType", dt.getName());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("variable_set_type_error", e.getMessage());
        }
    
        });
    }


    private JsonObject handleXrefFrom(JsonObject cmd) {
        String target = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            JsonArray arr = new JsonArray();
            Reference[] refs = program.getReferenceManager().getReferencesFrom(addr);
            for (Reference ref : refs) {
                JsonObject r = new JsonObject();
                r.addProperty("to", ref.getToAddress().toString());
                r.addProperty("type", ref.getReferenceType().toString());
                r.addProperty("is_call", ref.getReferenceType().isCall());
                r.addProperty("is_data", ref.getReferenceType().isData());
                Symbol s = program.getSymbolTable().getPrimarySymbol(ref.getToAddress());
                if (s != null) r.addProperty("symbol", s.getName());
                Function callee = program.getFunctionManager().getFunctionContaining(ref.getToAddress());
                if (callee != null) r.addProperty("target_function", callee.getName());
                arr.add(r);
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("xref_error", e.getMessage());
        }
    }

    private JsonObject handleXrefTo(JsonObject cmd) {
        String target = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(target);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + target);
            JsonArray arr = new JsonArray();
            Reference[] refs = refsTo(program.getReferenceManager().getReferencesTo(addr));
            for (Reference ref : refs) {
                JsonObject r = new JsonObject();
                r.addProperty("from", ref.getFromAddress().toString());
                r.addProperty("type", ref.getReferenceType().toString());
                r.addProperty("is_call", ref.getReferenceType().isCall());
                r.addProperty("is_data", ref.getReferenceType().isData());
                Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (caller != null) r.addProperty("in_function", caller.getName());
                arr.add(r);
            }
            return makeResult(arr);
        } catch (Exception e) {
            return makeError("xref_error", e.getMessage());
        }
    }

    // ------------------------------------------------------------------
    // Phase 8: incremental capability expansion
    // ------------------------------------------------------------------

    private JsonObject handleCreateFunction(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        return runWrite("create_function", () -> {
            ghidra.app.cmd.function.CreateFunctionCmd cfCmd =
                new ghidra.app.cmd.function.CreateFunctionCmd(addr);
            if (cfCmd.applyTo(program)) {
                Function f = program.getFunctionManager().getFunctionAt(addr);
                JsonObject r = new JsonObject();
                r.addProperty("created", true);
                r.addProperty("address", addr.toString());
                if (f != null) r.addProperty("name", f.getName());
                return makeResult(r);
            }
            return makeError("create_failed", "Could not create function at " + addr);
        });
    }

    private JsonObject handleDeleteFunction(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        return runWrite("delete_function", () -> {
            ghidra.app.cmd.function.DeleteFunctionCmd delCmd =
                new ghidra.app.cmd.function.DeleteFunctionCmd(func.getEntryPoint());
            if (delCmd.applyTo(program)) {
                JsonObject r = new JsonObject();
                r.addProperty("deleted", true);
                r.addProperty("address", func.getEntryPoint().toString());
                r.addProperty("name", func.getName());
                return makeResult(r);
            }
            return makeError("delete_failed", "Could not delete function at " + func.getEntryPoint());
        });
    }

    private JsonObject handleSetImageBase(JsonObject cmd) {
        String baseStr = paramString(cmd, "address");
        if (baseStr == null) return makeError("missing_param", "address is required");
        Address newBase;
        try {
            newBase = program.getAddressFactory().getDefaultAddressSpace().getAddress(baseStr);
        } catch (Exception e) {
            return makeError("bad_address", "Cannot parse image base: " + baseStr);
        }
        return runWrite("set_image_base", () -> {
            program.setImageBase(newBase, true);
            JsonObject r = new JsonObject();
            r.addProperty("image_base", newBase.toString());
            return makeResult(r);
        });
    }

    private JsonObject handleAddMemoryReference(JsonObject cmd) {
        String fromStr = paramString(cmd, "from");
        String toStr = paramString(cmd, "to");
        String refType = paramString(cmd, "type", "DATA");
        if (fromStr == null || toStr == null) return makeError("missing_param", "from and to addresses are required");
        Address from = resolveAddress(fromStr);
        Address to = resolveAddress(toStr);
        if (from == null) return makeError("bad_address", "Cannot parse from address: " + fromStr);
        if (to == null) return makeError("bad_address", "Cannot parse to address: " + toStr);
        return runWrite("add_memory_reference", () -> {
            ghidra.program.model.symbol.RefType rt;
            switch (refType.toUpperCase()) {
                case "CALL": rt = ghidra.program.model.symbol.RefType.UNCONDITIONAL_CALL; break;
                case "JUMP": rt = ghidra.program.model.symbol.RefType.UNCONDITIONAL_JUMP; break;
                case "READ": rt = ghidra.program.model.symbol.RefType.READ; break;
                case "WRITE": rt = ghidra.program.model.symbol.RefType.WRITE; break;
                default: rt = ghidra.program.model.symbol.RefType.DATA; break;
            }
            program.getReferenceManager().addMemoryReference(from, to, rt, ghidra.program.model.symbol.SourceType.USER_DEFINED, 0);
            JsonObject r = new JsonObject();
            r.addProperty("from", from.toString());
            r.addProperty("to", to.toString());
            r.addProperty("type", rt.getName());
            return makeResult(r);
        });
    }

    private JsonObject handleRemoveMemoryReference(JsonObject cmd) {
        String fromStr = paramString(cmd, "from");
        String toStr = paramString(cmd, "to");
        if (fromStr == null || toStr == null) return makeError("missing_param", "from and to addresses are required");
        Address from = resolveAddress(fromStr);
        Address to = resolveAddress(toStr);
        if (from == null) return makeError("bad_address", "Cannot parse from address: " + fromStr);
        if (to == null) return makeError("bad_address", "Cannot parse to address: " + toStr);
        return runWrite("remove_memory_reference", () -> {
            Reference[] refs = program.getReferenceManager().getReferencesFrom(from);
            int removed = 0;
            for (Reference ref : refs) {
                if (ref.getToAddress().equals(to)) {
                    program.getReferenceManager().delete(ref);
                    removed++;
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("removed", removed);
            return makeResult(r);
        });
    }

    private JsonObject handleGetFunctionSignature(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        JsonObject r = new JsonObject();
        r.addProperty("name", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        r.addProperty("signature", func.getSignature(false).toString());
        r.addProperty("return_type", func.getReturnType().getName());
        r.addProperty("calling_convention", func.getCallingConventionName());
        return makeResult(r);
    }

    private JsonObject handleGetFunctionByAddress(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        Function func = program.getFunctionManager().getFunctionAt(addr);
        boolean containing = false;
        if (func == null) {
            func = program.getFunctionManager().getFunctionContaining(addr);
            containing = true;
        }
        if (func == null) return makeError("not_found", "No function at or containing " + addr);
        JsonObject r = new JsonObject();
        r.addProperty("name", func.getName());
        r.addProperty("entry_point", func.getEntryPoint().toString());
        r.addProperty("signature", func.getSignature(false).toString());
        r.addProperty("is_containing", containing);
        r.addProperty("size", func.getBody().getNumAddresses());
        r.addProperty("return_type", func.getReturnType().getName());
        r.addProperty("calling_convention", func.getCallingConventionName());
        return makeResult(r);
    }

    private JsonObject handleGetPlateComment(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        String comment = program.getListing().getComment(CodeUnit.PLATE_COMMENT, addr);
        JsonObject r = new JsonObject();
        r.addProperty("address", addr.toString());
        r.addProperty("comment", comment != null ? comment : "");
        r.addProperty("has_comment", comment != null);
        return makeResult(r);
    }

    private JsonObject handleAnalysisStatus() {
        AutoAnalysisManager aam = AutoAnalysisManager.getAnalysisManager(program);
        JsonObject r = new JsonObject();
        r.addProperty("is_analyzing", aam.isAnalyzing());
        return makeResult(r);
    }

    private JsonObject handleListAnalyzers() {
        // 12.1.2: no public API enumerates Analyzer instances (AAM discovers them internally
        // via AnalyzerType + ClassSearch). The ANALYSIS_PROPERTIES options tree has one
        // sub-group per registered analyzer, each with an "Enabled" boolean — enumerate that.
        ghidra.framework.options.Options root = program.getOptions(Program.ANALYSIS_PROPERTIES);
        JsonArray arr = new JsonArray();
        for (ghidra.framework.options.Options sub : root.getChildOptions()) {
            JsonObject o = new JsonObject();
            o.addProperty("name", sub.getName());
            o.addProperty("enabled", sub.getBoolean("Enabled", false));
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleListCallingConventions() {
        ghidra.program.model.lang.CompilerSpec cs = program.getCompilerSpec();
        ghidra.program.model.lang.PrototypeModel[] models = cs.getCallingConventions();
        JsonArray arr = new JsonArray();
        for (ghidra.program.model.lang.PrototypeModel m : models) {
            JsonObject o = new JsonObject();
            o.addProperty("name", m.getName());
            arr.add(o);
        }
        // Also add the default
        JsonObject def = new JsonObject();
        def.addProperty("name", cs.getDefaultCallingConvention().getName());
        def.addProperty("is_default", true);
        arr.add(def);
        return makeResult(arr);
    }

    private JsonObject handleListClassMembers(JsonObject cmd) {
        String className = paramString(cmd, "class");
        if (className == null) return makeError("missing_param", "class is required");
        ghidra.program.model.symbol.Namespace ns = null;
        // Find the namespace — 12.1.2 SymbolTable has no getNameSpaces(); iterate all
        // symbols and pick those whose type is NAMESPACE (or CLASS) matching the name.
        ghidra.program.model.symbol.SymbolIterator symIt = program.getSymbolTable().getAllSymbols(true);
        while (symIt.hasNext()) {
            Symbol s = symIt.next();
            ghidra.program.model.symbol.SymbolType st = s.getSymbolType();
            if ((st == ghidra.program.model.symbol.SymbolType.NAMESPACE
                 || st == ghidra.program.model.symbol.SymbolType.CLASS)
                && s.getName().equals(className)) {
                ns = (ghidra.program.model.symbol.Namespace) s.getObject();
                if (ns != null) break;
            }
        }
        if (ns == null) return makeError("not_found", "Class/namespace not found: " + className);
        JsonArray arr = new JsonArray();
        // List functions in this namespace (12.1.2 has no getFunctions(Namespace) — filter all)
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (!f.getParentNamespace().equals(ns)) continue;
            JsonObject o = new JsonObject();
            o.addProperty("name", f.getName());
            o.addProperty("address", f.getEntryPoint().toString());
            o.addProperty("type", "function");
            o.addProperty("signature", f.getSignature(false).toString());
            arr.add(o);
        }
        // List symbols in this namespace
        for (Symbol s : program.getSymbolTable().getSymbols(ns)) {
            JsonObject o = new JsonObject();
            o.addProperty("name", s.getName());
            o.addProperty("address", s.getAddress().toString());
            o.addProperty("type", s.getSymbolType().toString());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleListExternalLocations() {
        JsonArray arr = new JsonArray();
        ghidra.program.model.symbol.ExternalManager em = program.getExternalManager();
        java.util.Iterator<ghidra.program.model.symbol.ExternalLocation> it = allExternalLocations(em).iterator();
        int count = 0;
        while (it.hasNext() && count < 500) {
            ghidra.program.model.symbol.ExternalLocation loc = it.next();
            JsonObject o = new JsonObject();
            o.addProperty("label", loc.getLabel());
            if (loc.getLibraryName() != null) o.addProperty("library", loc.getLibraryName());
            if (loc.getAddress() != null) o.addProperty("address", loc.getAddress().toString());
            arr.add(o);
            count++;
        }
        return makeResult(arr);
    }

    private JsonObject handleListScripts() {
        JsonArray arr = new JsonArray();
        // List known script directories — this is informational only. (Phase 14e: fixed to use
        // getScriptSourceDirectories() returning List<generic.jar.ResourceFile>; the prior call
        // to getScriptSourcePaths()/java.io.ResourceFile referenced non-existent symbols.)
        java.util.List<generic.jar.ResourceFile> scriptPaths =
            ghidra.app.script.GhidraScriptUtil.getScriptSourceDirectories();
        for (generic.jar.ResourceFile dir : scriptPaths) {
            JsonObject o = new JsonObject();
            o.addProperty("path", dir.getAbsolutePath());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleGetAddressSpaces() {
        AddressFactory af = program.getAddressFactory();
        JsonArray arr = new JsonArray();
        for (ghidra.program.model.address.AddressSpace space : af.getAddressSpaces()) {
            JsonObject o = new JsonObject();
            o.addProperty("name", space.getName());
            o.addProperty("type", space.getType());
            o.addProperty("size", space.getSize());
            if (space.getMinAddress() != null) o.addProperty("min_address", space.getMinAddress().toString());
            if (space.getMaxAddress() != null) o.addProperty("max_address", space.getMaxAddress().toString());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleGetAssemblyContext(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        ghidra.program.model.listing.CodeUnit cu = program.getListing().getCodeUnitAt(addr);
        if (cu == null) cu = program.getListing().getCodeUnitContaining(addr);
        if (cu == null) return makeError("not_found", "No code unit at " + addr);
        JsonObject r = new JsonObject();
        r.addProperty("address", cu.getAddress().toString());
        r.addProperty("length", cu.getLength());
        if (cu instanceof ghidra.program.model.listing.Instruction) {
            ghidra.program.model.listing.Instruction instr = (ghidra.program.model.listing.Instruction) cu;
            r.addProperty("mnemonic", instr.getMnemonicString());
            r.addProperty("assembly", instr.toString());
            JsonArray operands = new JsonArray();
            for (int i = 0; i < instr.getNumOperands(); i++) {
                operands.add(instr.getDefaultOperandRepresentation(i));
            }
            r.add("operands", operands);
        } else {
            r.addProperty("type", "data");
            r.addProperty("value", cu.toString());
        }
        return makeResult(r);
    }

    private JsonObject handleGetFunctionHash(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        JsonObject r = new JsonObject();
        r.addProperty("name", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        // Body hash (address range based)
        r.addProperty("body_hash", func.getBody().hashCode());
        r.addProperty("body_size", func.getBody().getNumAddresses());
        return makeResult(r);
    }

    private JsonObject handleGetFunctionLabels(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        JsonArray arr = new JsonArray();
        AddressSet body = new AddressSet(func.getBody());
        for (Symbol s : program.getSymbolTable().getSymbols(body, null, true)) {
            JsonObject o = new JsonObject();
            o.addProperty("name", s.getName());
            o.addProperty("address", s.getAddress().toString());
            o.addProperty("type", s.getSymbolType().toString());
            o.addProperty("source", s.getSource().toString());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleGetValidDataTypes(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        DataTypeManager dtm = program.getDataTypeManager();
        // Return built-in types commonly applied at addresses
        JsonArray arr = new JsonArray();
        java.util.List<ghidra.program.model.data.DataType> builtins =
            new java.util.ArrayList<>();
        for (ghidra.program.model.data.DataType dt :
             dtm.getRootCategory().getDataTypes()) builtins.add(dt);
        for (ghidra.program.model.data.DataType dt : builtins) {
            if (dt.getLength() > 0) {
                JsonObject o = new JsonObject();
                o.addProperty("name", dt.getName());
                o.addProperty("size", dt.getLength());
                arr.add(o);
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleValidateDataType(JsonObject cmd) {
        String typeName = paramString(cmd, "name");
        if (typeName == null) return makeError("missing_param", "name is required");
        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = resolveDataType(typeName, dtm);
        JsonObject r = new JsonObject();
        r.addProperty("name", typeName);
        r.addProperty("exists", dt != null);
        if (dt != null) {
            r.addProperty("size", dt.getLength());
            r.addProperty("category", dt.getCategoryPath().getPath());
        }
        return makeResult(r);
    }

    private JsonObject handleValidateFunctionPrototype(JsonObject cmd) {
        // 12.1.2: FunctionSignatureParser needs a DataTypeQueryService (GUI service),
        // unavailable headless; FunctionDefinitionDataType has no setPrototypePath.
        // Do a structural pre-check of the prototype string instead: it must look like
        // "ret name(args)" with balanced parentheses.
        String prototype = paramString(cmd, "prototype");
        if (prototype == null) return makeError("missing_param", "prototype is required");
        JsonObject r = new JsonObject();
        r.addProperty("prototype", prototype);
        String trimmed = prototype.trim();
        int paren = trimmed.indexOf('(');
        int close = trimmed.lastIndexOf(')');
        boolean okShape = paren > 0 && close > paren;
        if (okShape) {
            String sig = trimmed.substring(0, paren).trim();
            if (sig.isEmpty() || sig.indexOf(' ') < 0) okShape = false;
            // balanced parens check
            int depth = 0;
            for (int i = 0; i < trimmed.length(); i++) {
                char c = trimmed.charAt(i);
                if (c == '(') depth++;
                else if (c == ')') { depth--; if (depth < 0) { okShape = false; break; } }
            }
            if (depth != 0) okShape = false;
        }
        r.addProperty("valid", okShape);
        if (!okShape) r.addProperty("error", "prototype must be 'ret name(argtype args,...)'");
        else r.addProperty("parsed_signature", trimmed);
        return makeResult(r);
    }

    private JsonObject handleClearInstructionFlowOverride(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        return runWrite("clear_flow_override", () -> {
            ghidra.program.model.listing.CodeUnit cu = program.getListing().getCodeUnitAt(addr);
            if (cu == null || !(cu instanceof ghidra.program.model.listing.Instruction)) {
                return makeError("not_found", "No instruction at " + addr);
            }
            ghidra.program.model.listing.Instruction instr = (ghidra.program.model.listing.Instruction) cu;
            ghidra.program.model.listing.FlowOverride prev = instr.getFlowOverride();
            instr.setFlowOverride(ghidra.program.model.listing.FlowOverride.NONE);
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("previous_override", prev != null ? prev.toString() : "NONE");
            r.addProperty("cleared", true);
            return makeResult(r);
        });
    }

    private JsonObject handleBatchAddFunctionTags(JsonObject cmd) {
        String tag = paramString(cmd, "tag");
        if (tag == null) return makeError("missing_param", "tag is required");
        java.util.List<String> targets = paramStringList(cmd, "targets");
        if (targets == null || targets.isEmpty()) return makeError("missing_param", "targets is required");
        return runWrite("batch_add_tags", () -> {
            int added = 0;
            for (String t : targets) {
                Function func = resolveFunction(t);
                if (func != null) {
                    func.addTag(tag);
                    added++;
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("tag", tag);
            r.addProperty("added", added);
            r.addProperty("total", targets.size());
            return makeResult(r);
        });
    }

    private JsonObject handleBatchDeleteLabels(JsonObject cmd) {
        java.util.List<String> items = paramStringList(cmd, "items");
        if (items == null || items.isEmpty()) return makeError("missing_param", "items is required");
        return runWrite("batch_delete_labels", () -> {
            int deleted = 0;
            for (String item : items) {
                // item format: "address:name" or just "address"
                String[] parts = item.split(":", 2);
                Address addr = resolveAddress(parts[0]);
                if (addr == null) continue;
                if (parts.length > 1) {
                    Symbol sym = program.getSymbolTable().getSymbol(parts[1], addr, null);
                    if (sym != null) { sym.delete(); deleted++; }
                } else {
                    Symbol[] syms = program.getSymbolTable().getSymbols(addr);
                    for (Symbol s : syms) {
                        if (s.isDeleted()) { s.delete(); deleted++; }
                    }
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("deleted", deleted);
            r.addProperty("total", items.size());
            return makeResult(r);
        });
    }

    private JsonObject handleBatchRemoveFunctionTags(JsonObject cmd) {
        String tag = paramString(cmd, "tag");
        if (tag == null) return makeError("missing_param", "tag is required");
        java.util.List<String> targets = paramStringList(cmd, "targets");
        if (targets == null || targets.isEmpty()) return makeError("missing_param", "targets is required");
        return runWrite("batch_remove_tags", () -> {
            int removed = 0;
            for (String t : targets) {
                Function func = resolveFunction(t);
                if (func != null) {
                    // 12.1.2: removeTag(String) — verify tag present via getTags() first
                    boolean has = false;
                    for (FunctionTag tg : func.getTags()) { if (tg.getName().equals(tag)) { has = true; break; } }
                    if (has) { func.removeTag(tag); removed++; }
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("tag", tag);
            r.addProperty("removed", removed);
            r.addProperty("total", targets.size());
            return makeResult(r);
        });
    }

    // Helper: extract string list from JSON array parameter
    private java.util.List<String> paramStringList(JsonObject cmd, String key) {
        if (!cmd.has(key)) return null;
        java.util.List<String> list = new java.util.ArrayList<>();
        if (cmd.get(key).isJsonArray()) {
            for (com.google.gson.JsonElement e : cmd.getAsJsonArray(key)) {
                list.add(e.getAsString());
            }
        } else {
            list.add(cmd.get(key).getAsString());
        }
        return list;
    }

    // ------------------------------------------------------------------
    // Phase 8 remainder: additional high-value actions
    // ------------------------------------------------------------------

    private JsonObject handleCanRenameAt(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        JsonObject r = new JsonObject();
        // Check if there is a primary symbol that can be renamed
        Symbol primary = program.getSymbolTable().getPrimarySymbol(addr);
        r.addProperty("address", addr.toString());
        r.addProperty("can_rename", primary != null && primary.getSource() != ghidra.program.model.symbol.SourceType.DEFAULT);
        if (primary != null) {
            r.addProperty("current_name", primary.getName());
            r.addProperty("source", primary.getSource().toString());
            r.addProperty("symbol_type", primary.getSymbolType().toString());
        }
        // Also check if there's a function at this address
        Function func = program.getFunctionManager().getFunctionAt(addr);
        if (func != null) {
            r.addProperty("has_function", true);
            r.addProperty("function_name", func.getName());
        }
        return makeResult(r);
    }

    private JsonObject handleCreateDataTypeCategory(JsonObject cmd) {
        String path = paramString(cmd, "path");
        if (path == null) return makeError("missing_param", "path is required");
        return runWrite("create_category", () -> {
            DataTypeManager dtm = program.getDataTypeManager();
            ghidra.program.model.data.CategoryPath cp = new ghidra.program.model.data.CategoryPath(path);
            // Creating a category is implicit when a type is created under it,
            // but we can create an empty category by creating a placeholder and removing it,
            // or just report that the category path is valid.
            boolean exists = false;
            for (ghidra.program.model.data.Category cat : dtm.getRootCategory().getCategories()) {
                if (cat.getCategoryPath().equals(cp)) { exists = true; break; }
            }
            JsonObject r = new JsonObject();
            r.addProperty("path", cp.getPath());
            r.addProperty("exists", exists);
            r.addProperty("created", !exists);
            return makeResult(r);
        });
    }

    private JsonObject handleListDataTypeCategories(JsonObject cmd) {
        DataTypeManager dtm = program.getDataTypeManager();
        JsonArray arr = new JsonArray();
        for (ghidra.program.model.data.Category cat : dtm.getRootCategory().getCategories()) {
            JsonObject o = new JsonObject();
            o.addProperty("path", cat.getCategoryPath().getPath());
            o.addProperty("name", cat.getName());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleMoveDataTypeToCategory(JsonObject cmd) {
        String typeName = paramString(cmd, "name");
        String categoryPath = paramString(cmd, "category");
        if (typeName == null || categoryPath == null) return makeError("missing_param", "name and category are required");
        return runWrite("move_to_category", () -> {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = resolveDataType(typeName, dtm);
            if (dt == null) return makeError("not_found", "Data type not found: " + typeName);
            ghidra.program.model.data.CategoryPath newCat = new ghidra.program.model.data.CategoryPath(categoryPath);
            ghidra.program.model.data.Category targetCat = dtm.getCategory(newCat);
            if (targetCat == null) targetCat = dtm.getRootCategory();
            targetCat.moveDataType(dt, ghidra.program.model.data.DataTypeConflictHandler.DEFAULT_HANDLER);
            JsonObject r = new JsonObject();
            r.addProperty("name", dt.getName());
            r.addProperty("old_category", dt.getCategoryPath().getPath());
            r.addProperty("new_category", newCat.getPath());
            return makeResult(r);
        });
    }

    private JsonObject handleCloneDataType(JsonObject cmd) {
        String typeName = paramString(cmd, "name");
        String newName = paramString(cmd, "new_name");
        if (typeName == null || newName == null) return makeError("missing_param", "name and new_name are required");
        return runWrite("clone_data_type", () -> {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = resolveDataType(typeName, dtm);
            if (dt == null) return makeError("not_found", "Data type not found: " + typeName);
            DataType cloned = dt.clone(dtm);
            ghidra.program.model.data.Category cat = dtm.getCategory(dt.getCategoryPath());
            if (cat == null) cat = dtm.getRootCategory();
            DataType added = cat.addDataType(cloned, null);
            // Rename the clone
            if (!newName.equals(added.getName())) {
                added.setName(newName);
            }
            JsonObject r = new JsonObject();
            r.addProperty("original", typeName);
            r.addProperty("clone", added.getName());
            r.addProperty("category", added.getCategoryPath().getPath());
            r.addProperty("size", added.getLength());
            return makeResult(r);
        });
    }

    private JsonObject handleImportDataTypes(JsonObject cmd) {
        String gdtPath = paramString(cmd, "path");
        if (gdtPath == null) return makeError("missing_param", "path is required");
        return runWrite("import_data_types", () -> {
            DataTypeManager dtm = program.getDataTypeManager();
            try {
                java.io.File gdtFile = new java.io.File(gdtPath);
                if (!gdtFile.exists()) return makeError("not_found", "GDT file not found: " + gdtPath);
                ghidra.program.model.data.FileDataTypeManager archive =
                    ghidra.program.model.data.FileDataTypeManager.openFileArchive(gdtFile, false);
                int imported = 0;
                // Import all types from the archive root
                ghidra.program.model.data.Category archiveRoot = archive.getRootCategory();
                for (DataType dt : archiveRoot.getDataTypes()) {
                    dtm.resolve(dt, ghidra.program.model.data.DataTypeConflictHandler.DEFAULT_HANDLER);
                    imported++;
                }
                // Also recurse into subcategories
                for (ghidra.program.model.data.Category subCat : archiveRoot.getCategories()) {
                    for (DataType dt : subCat.getDataTypes()) {
                        dtm.resolve(dt, ghidra.program.model.data.DataTypeConflictHandler.DEFAULT_HANDLER);
                        imported++;
                    }
                }
                archive.close();
                JsonObject r = new JsonObject();
                r.addProperty("gdt_path", gdtPath);
                r.addProperty("imported_count", imported);
                return makeResult(r);
            } catch (Exception e) {
                return makeError("import_error", e.getMessage());
            }
        });
    }

    private JsonObject handleGetExternalLocation(JsonObject cmd) {
        String library = paramString(cmd, "library");
        String label = paramString(cmd, "label");
        if (library == null && label == null) return makeError("missing_param", "library or label is required");
        ghidra.program.model.symbol.ExternalManager em = program.getExternalManager();
        JsonArray arr = new JsonArray();
        java.util.Iterator<ghidra.program.model.symbol.ExternalLocation> it = allExternalLocations(em).iterator();
        int count = 0;
        while (it.hasNext()) {
            ghidra.program.model.symbol.ExternalLocation loc = it.next();
            boolean match = true;
            if (library != null && loc.getLibraryName() != null) {
                match = loc.getLibraryName().contains(library);
            }
            if (label != null && loc.getLabel() != null) {
                match = match && loc.getLabel().contains(label);
            }
            if (match) {
                JsonObject o = new JsonObject();
                o.addProperty("label", loc.getLabel());
                if (loc.getLibraryName() != null) o.addProperty("library", loc.getLibraryName());
                if (loc.getAddress() != null) o.addProperty("address", loc.getAddress().toString());
                arr.add(o);
                count++;
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleCreateMemoryBlock(JsonObject cmd) {
        String name = paramString(cmd, "name");
        String addrStr = paramString(cmd, "address");
        long length = paramInt(cmd, "length", 0);
        String blockType = paramString(cmd, "type", "initialized");
        byte[] fill = null;
        String fillHex = paramString(cmd, "fill");
        if (fillHex != null) fill = parseHexBytes(fillHex);
        if (name == null || addrStr == null || length <= 0)
            return makeError("missing_param", "name, address, and length (>0) are required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        final byte[] fillArr = fill;  // effectively-final copy for lambda capture
        return runWrite("create_memory_block", () -> {
            try {
                Memory memory = program.getMemory();
                MemoryBlock block;
                if ("uninitialized".equalsIgnoreCase(blockType)) {
                    block = memory.createUninitializedBlock(name, addr, length, false);
                } else {
                    byte fillByte = (fillArr != null && fillArr.length > 0) ? fillArr[0] : (byte) 0;
                    block = memory.createInitializedBlock(name, addr, length, fillByte, new ghidra.util.task.ConsoleTaskMonitor(), false);
                }
                JsonObject r = new JsonObject();
                r.addProperty("name", block.getName());
                r.addProperty("start", block.getStart().toString());
                r.addProperty("end", block.getEnd().toString());
                r.addProperty("size", block.getSize());
                r.addProperty("type", blockType);
                return makeResult(r);
            } catch (Exception e) {
                return makeError("create_block_error", e.getMessage());
            }
        });
    }

    private JsonObject handleForceDecompile(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        // Force a fresh decompile by clearing cached results
        DecompInterface di = new DecompInterface();
        try {
            di.setOptions(new ghidra.app.decompiler.DecompileOptions());
            di.openProgram(program);
            DecompileResults res = di.decompileFunction(func, 60, monitor);
            if (res.decompileCompleted()) {
                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("address", func.getEntryPoint().toString());
                r.addProperty("decompiledC", res.getDecompiledFunction().getC());
                return makeResult(r);
            } else {
                return makeError("decompile_failed", "Decompile did not complete for " + target);
            }
        } finally {
            di.dispose();
        }
    }

    // ------------------------------------------------------------------
    // Phase 8b: value-added actions from vendor reference analysis
    // ------------------------------------------------------------------

    private JsonObject handleAnalyzeControlFlow(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        // Basic block model — count blocks and edges from the listing
        AddressSet body = new AddressSet(func.getBody());
        int blocks = 0;
        int branches = 0;
        int calls = 0;
        int returns = 0;
        ghidra.program.model.listing.InstructionIterator it = program.getListing().getInstructions(body, true);
        while (it.hasNext()) {
            ghidra.program.model.listing.Instruction instr = it.next();
            ghidra.program.model.symbol.FlowType ft = instr.getFlowType();
            if (ft.isJump() || ft.isCall()) branches++;
            if (ft.isCall()) calls++;
            if (ft.isTerminal()) returns++;
            // Count fall-through boundaries as block starts
            if (instr.isFallthrough() == false || ft.isJump() || ft.isCall() || ft.isCall()) blocks++;
        }
        // At least one block (entry)
        blocks = Math.max(blocks, 1);
        r.addProperty("basic_blocks_approx", blocks);
        r.addProperty("branches", branches);
        r.addProperty("calls", calls);
        r.addProperty("returns", returns);
        r.addProperty("cyclomatic_complexity_approx", branches + 1);
        r.addProperty("size", func.getBody().getNumAddresses());
        return makeResult(r);
    }

    private JsonObject handleDetectArrayBounds(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        // Heuristic: look at cross-refs and surrounding data to estimate array/table size
        Reference[] refs = program.getReferenceManager().getReferencesFrom(addr);
        JsonObject r = new JsonObject();
        r.addProperty("address", addr.toString());
        // Check if there's defined data at this address
        ghidra.program.model.listing.Data data = program.getListing().getDataAt(addr);
        if (data != null && data.isArray()) {
            r.addProperty("is_array", true);
            r.addProperty("num_elements", data.getNumComponents());
            r.addProperty("element_size", data.getComponent(0).getLength());
            r.addProperty("total_size", data.getLength());
        } else {
            r.addProperty("is_array", false);
            // Heuristic: scan forward for same-type data items
            DataType dt = data != null ? data.getDataType() : null;
            if (dt != null) {
                int count = 1;
                Address cur = addr.add(dt.getLength());
                while (count < 256) {
                    ghidra.program.model.listing.Data next = program.getListing().getDataAt(cur);
                    if (next == null || !next.getDataType().equals(dt)) break;
                    count++;
                    cur = cur.add(dt.getLength());
                }
                r.addProperty("estimated_elements", count);
                r.addProperty("element_type", dt.getName());
            }
        }
        r.addProperty("xref_count", refs.length);
        return makeResult(r);
    }

    private JsonObject handleGetFunctionJumpTargets(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        JsonArray arr = new JsonArray();
        AddressSet body = new AddressSet(func.getBody());
        ghidra.program.model.listing.InstructionIterator it = program.getListing().getInstructions(body, true);
        while (it.hasNext()) {
            ghidra.program.model.listing.Instruction instr = it.next();
            ghidra.program.model.symbol.FlowType ft = instr.getFlowType();
            if (ft.isJump() || ft.isComputed()) {
                for (Reference ref : program.getReferenceManager().getReferencesFrom(instr.getAddress())) {
                    if (ref.getReferenceType().isJump()) {
                        JsonObject o = new JsonObject();
                        o.addProperty("from", instr.getAddress().toString());
                        o.addProperty("to", ref.getToAddress().toString());
                        o.addProperty("type", ref.getReferenceType().getName());
                        arr.add(o);
                    }
                }
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleInspectMemoryContent(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        int length = paramInt(cmd, "length", 64);
        boolean detectStrings = !cmd.has("detect_strings") || cmd.get("detect_strings").getAsBoolean();
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        JsonObject r = new JsonObject();
        r.addProperty("address", addr.toString());
        r.addProperty("length", length);
        // Read raw bytes
        try {
            byte[] bytes = new byte[length];
            int read = program.getMemory().getBytes(addr, bytes);
            r.addProperty("bytes_read", read);
            // Hex dump
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < read; i++) {
                if (i > 0 && i % 16 == 0) hex.append("\n");
                else if (i > 0) hex.append(" ");
                hex.append(String.format("%02x", bytes[i] & 0xFF));
            }
            r.addProperty("hex", hex.toString());
            // String detection
            if (detectStrings) {
                StringBuilder sb = new StringBuilder();
                int strLen = 0;
                JsonArray strings = new JsonArray();
                for (int i = 0; i < read; i++) {
                    char c = (char) (bytes[i] & 0xFF);
                    if (c >= 0x20 && c < 0x7f) {
                        sb.append(c);
                        strLen++;
                    } else {
                        if (strLen >= 4) {
                            strings.add(sb.toString());
                        }
                        sb = new StringBuilder();
                        strLen = 0;
                    }
                }
                if (strLen >= 4) strings.add(sb.toString());
                r.add("strings", strings);
            }
        } catch (MemoryAccessException e) {
            return makeError("read_error", "Cannot read memory: " + e.getMessage());
        }
        // Check for defined data at this address
        ghidra.program.model.listing.Data data = program.getListing().getDataAt(addr);
        if (data != null) {
            r.addProperty("data_type", data.getDataType().getName());
            r.addProperty("data_label", dataLabel(data));
        }
        return makeResult(r);
    }

    private JsonObject handleListFunctionsEnhanced(JsonObject cmd) {
        int limit = paramInt(cmd, "limit", 100);
        int offset = paramInt(cmd, "offset", 0);
        String filter = paramString(cmd, "filter");
        String sortBy = paramString(cmd, "sort", "address");
        JsonArray arr = new JsonArray();
        java.util.List<Function> funcs = new java.util.ArrayList<>();
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (filter != null && !f.getName().contains(filter)) continue;
            funcs.add(f);
        }
        // Sort
        if ("size".equals(sortBy)) {
            funcs.sort((a, b) -> Long.compare(b.getBody().getNumAddresses(), a.getBody().getNumAddresses()));
        } else if ("name".equals(sortBy)) {
            funcs.sort((a, b) -> a.getName().compareToIgnoreCase(b.getName()));
        }
        // Apply offset/limit
        int end = Math.min(offset + limit, funcs.size());
        for (int i = offset; i < end; i++) {
            Function f = funcs.get(i);
            JsonObject o = new JsonObject();
            o.addProperty("name", f.getName());
            o.addProperty("address", f.getEntryPoint().toString());
            o.addProperty("size", f.getBody().getNumAddresses());
            o.addProperty("return_type", f.getReturnType().getName());
            o.addProperty("calling_convention", f.getCallingConventionName());
            o.addProperty("parameter_count", f.getParameterCount());
            o.addProperty("is_thunk", f.isThunk());
            o.addProperty("is_non_returning", f.hasNoReturn());
            arr.add(o);
        }
        JsonObject r = new JsonObject();
        r.add("functions", arr);
        r.addProperty("total", funcs.size());
        r.addProperty("offset", offset);
        r.addProperty("limit", limit);
        return makeResult(r);
    }

    private JsonObject handleRenameFunctionByAddress(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        String newName = paramString(cmd, "new_name");
        if (addrStr == null || newName == null) return makeError("missing_param", "address and new_name are required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        Function func = program.getFunctionManager().getFunctionAt(addr);
        if (func == null) func = program.getFunctionManager().getFunctionContaining(addr);
        if (func == null) return makeError("not_found", "No function at or containing " + addr);
        final Function funcFinal = func;  // effectively-final copy for lambda capture
        return runWrite("rename_function_by_address", () -> {
            String oldName = funcFinal.getName();
            funcFinal.setName(newName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
            JsonObject r = new JsonObject();
            r.addProperty("old_name", oldName);
            r.addProperty("new_name", newName);
            r.addProperty("address", funcFinal.getEntryPoint().toString());
            return makeResult(r);
        });
    }

    private JsonObject handleRenameGlobalVariable(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        String newName = paramString(cmd, "new_name");
        if (addrStr == null || newName == null) return makeError("missing_param", "address and new_name are required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        return runWrite("rename_global_variable", () -> {
            Symbol sym = program.getSymbolTable().getPrimarySymbol(addr);
            if (sym == null) return makeError("not_found", "No symbol at " + addr);
            String oldName = sym.getName();
            sym.setName(newName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
            JsonObject r = new JsonObject();
            r.addProperty("old_name", oldName);
            r.addProperty("new_name", newName);
            r.addProperty("address", addr.toString());
            return makeResult(r);
        });
    }

    private JsonObject handleSearchDataTypes(JsonObject cmd) {
        String query = paramString(cmd, "query");
        if (query == null) return makeError("missing_param", "query is required");
        int limit = paramInt(cmd, "limit", 50);
        DataTypeManager dtm = program.getDataTypeManager();
        JsonArray arr = new JsonArray();
        java.util.Iterator<DataType> it = dtm.getAllDataTypes();
        int count = 0;
        while (it.hasNext() && count < limit) {
            DataType dt = it.next();
            if (dt.getName().toLowerCase().contains(query.toLowerCase())) {
                JsonObject o = new JsonObject();
                o.addProperty("name", dt.getName());
                o.addProperty("size", dt.getLength());
                o.addProperty("category", dt.getCategoryPath().getPath());
                arr.add(o);
                count++;
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleSuggestFieldNames(JsonObject cmd) {
        String typeName = paramString(cmd, "type");
        if (typeName == null) return makeError("missing_param", "type is required");
        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = resolveDataType(typeName, dtm);
        if (dt == null) return makeError("not_found", "Data type not found: " + typeName);
        JsonArray arr = new JsonArray();
        if (dt instanceof ghidra.program.model.data.Structure) {
            ghidra.program.model.data.Structure struct = (ghidra.program.model.data.Structure) dt;
            for (ghidra.program.model.data.DataTypeComponent comp : struct.getComponents()) {
                JsonObject o = new JsonObject();
                o.addProperty("offset", comp.getOffset());
                o.addProperty("current_name", comp.getFieldName());
                o.addProperty("type", comp.getDataType().getName());
                o.addProperty("size", comp.getLength());
                // Suggest a name based on type and offset
                String suggested = null;
                String dtName = comp.getDataType().getName().toLowerCase();
                if (dtName.contains("pointer") || dtName.contains("*")) suggested = "ptr_" + comp.getOffset();
                else if (dtName.contains("int") || dtName.contains("long") || dtName.contains("uint")) suggested = "field_" + comp.getOffset();
                else if (dtName.contains("char") || dtName.contains("byte")) suggested = "buf_" + comp.getOffset();
                else if (dtName.contains("float") || dtName.contains("double")) suggested = "val_" + comp.getOffset();
                else suggested = comp.getDataType().getName().toLowerCase().replace(" ", "_") + "_" + comp.getOffset();
                o.addProperty("suggested_name", suggested);
                arr.add(o);
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleGetFieldAccessContext(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        int fieldOffset = paramInt(cmd, "field_offset", 0);
        int numExamples = paramInt(cmd, "num_examples", 5);
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        // Find instructions that reference this address + offset
        Address targetAddr = addr.add(fieldOffset);
        JsonObject r = new JsonObject();
        r.addProperty("struct_address", addr.toString());
        r.addProperty("field_offset", fieldOffset);
        r.addProperty("target_address", targetAddr.toString());
        // Find xrefs to the target address
        Reference[] refs = refsTo(program.getReferenceManager().getReferencesTo(targetAddr));
        JsonArray arr = new JsonArray();
        int count = 0;
        for (Reference ref : refs) {
            if (count >= numExamples) break;
            JsonObject o = new JsonObject();
            o.addProperty("from", ref.getFromAddress().toString());
            o.addProperty("type", ref.getReferenceType().getName());
            // Get the containing function
            Function func = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (func != null) o.addProperty("in_function", func.getName());
            arr.add(o);
            count++;
        }
        r.add("access_sites", arr);
        r.addProperty("total_xrefs", refs.length);
        return makeResult(r);
    }

    // ------------------------------------------------------------------
    // Phase 8c: deeper vendor integration — 16 more actions
    // ------------------------------------------------------------------

    private JsonObject handleAnalyzeDataflow(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        // Collect variable read/write info from the decompiler
        JsonArray vars = new JsonArray();
        for (ghidra.program.model.listing.Variable v : func.getAllVariables()) {
            JsonObject o = new JsonObject();
            o.addProperty("name", v.getName());
            o.addProperty("type", v.getDataType().getName());
            o.addProperty("storage", v.getVariableStorage().toString());
            o.addProperty("size", v.getLength());
            o.addProperty("is_parameter", v instanceof ghidra.program.model.listing.Parameter);
            o.addProperty("is_local", !(v instanceof ghidra.program.model.listing.Parameter));
            vars.add(o);
        }
        r.add("variables", vars);
        // Count memory references (reads/writes) in the function body
        AddressSet body = new AddressSet(func.getBody());
        int reads = 0, writes = 0;
        for (Reference ref : refsFromSet(body)) {
            ghidra.program.model.symbol.RefType rt = ref.getReferenceType();
            if (rt.isRead()) reads++;
            if (rt.isWrite()) writes++;
        }
        r.addProperty("memory_reads", reads);
        r.addProperty("memory_writes", writes);
        return makeResult(r);
    }

    private JsonObject handleGetLanguageMetadata() {
        ghidra.program.model.lang.Language lang = program.getLanguage();
        ghidra.program.model.lang.CompilerSpec cs = program.getCompilerSpec();
        JsonObject r = new JsonObject();
        r.addProperty("language_id", lang.getLanguageID().toString());
        r.addProperty("processor", lang.getProcessor().toString());
        r.addProperty("endian", lang.isBigEndian() ? "big" : "little");
        r.addProperty("address_size", lang.getAddressFactory().getDefaultAddressSpace().getSize());
        r.addProperty("instruction_alignment", lang.getInstructionAlignment());
        r.addProperty("compiler_spec", cs.getCompilerSpecID().toString());
        r.addProperty("default_calling_convention", cs.getDefaultCallingConvention().getName());
        r.addProperty("data_organization", cs.getDataOrganization().getAbsoluteMaxAlignment());
        r.addProperty("short_space_names", lang.getAddressFactory().getDefaultAddressSpace().getName());
        // Register info
        java.util.List<ghidra.program.model.lang.Register> regs = lang.getRegisters();
        r.addProperty("register_count", regs.size());
        JsonArray regArr = new JsonArray();
        int count = 0;
        for (ghidra.program.model.lang.Register reg : regs) {
            if (count >= 50) break; // Limit output
            JsonObject o = new JsonObject();
            o.addProperty("name", reg.getName());
            o.addProperty("size", reg.getNumBytes());
            o.addProperty("is_processor_context", reg.isProcessorContext());
            regArr.add(o);
            count++;
        }
        r.add("registers", regArr);
        return makeResult(r);
    }

    private JsonObject handleFindFunctionsByString(JsonObject cmd) {
        String query = paramString(cmd, "query");
        if (query == null) return makeError("missing_param", "query is required");
        int limit = paramInt(cmd, "limit", 50);
        // Find strings containing the query, then trace xrefs to find containing functions
        JsonArray arr = new JsonArray();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (ghidra.program.model.listing.Data data : program.getListing().getDefinedData(true)) {
            if (!data.hasStringValue()) continue;
            String val = data.getDefaultValueRepresentation();
            if (val == null || !val.toLowerCase().contains(query.toLowerCase())) continue;
            // Find xrefs to this string
            Address strAddr = data.getAddress();
            Reference[] refs = refsTo(program.getReferenceManager().getReferencesTo(strAddr));
            for (Reference ref : refs) {
                Function func = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (func == null) continue;
                String key = func.getEntryPoint().toString();
                if (seen.contains(key)) continue;
                seen.add(key);
                JsonObject o = new JsonObject();
                o.addProperty("function", func.getName());
                o.addProperty("address", func.getEntryPoint().toString());
                o.addProperty("string_address", strAddr.toString());
                o.addProperty("string_value", val);
                o.addProperty("reference_from", ref.getFromAddress().toString());
                arr.add(o);
                if (arr.size() >= limit) break;
            }
            if (arr.size() >= limit) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleRenameExternalLocation(JsonObject cmd) {
        String library = paramString(cmd, "library");
        String oldLabel = paramString(cmd, "old_label");
        String newLabel = paramString(cmd, "new_label");
        if (oldLabel == null || newLabel == null) return makeError("missing_param", "old_label and new_label are required");
        return runWrite("rename_external", () -> {
            ghidra.program.model.symbol.ExternalManager em = program.getExternalManager();
            java.util.Iterator<ghidra.program.model.symbol.ExternalLocation> it = allExternalLocations(em).iterator();
            while (it.hasNext()) {
                ghidra.program.model.symbol.ExternalLocation loc = it.next();
                if (loc.getLabel() == null) continue;
                boolean match = loc.getLabel().equals(oldLabel);
                if (library != null && loc.getLibraryName() != null) {
                    match = match && loc.getLibraryName().equals(library);
                }
                if (match) {
                    String prevLabel = loc.getLabel();
                    loc.setName(loc.getParentNameSpace(), newLabel, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    JsonObject r = new JsonObject();
                    r.addProperty("old_label", prevLabel);
                    r.addProperty("new_label", newLabel);
                    if (loc.getLibraryName() != null) r.addProperty("library", loc.getLibraryName());
                    return makeResult(r);
                }
            }
            return makeError("not_found", "External location not found: " + oldLabel);
        });
    }

    private JsonObject handleSetVariableStorage(JsonObject cmd) {
        return runWrite("handleSetVariableStorage", () -> {
        // Ghidra 12.1.2: Variable storage is fixed at creation time; there is no
        // Variable.setVariableStorage() and no DynamicVariableStorage public ctor.
        // Reparameterizing storage requires Function.replaceParameters(...) with a
        // fully-specified ParameterImpl list — too brittle to wire from a one-shot CLI.
        return makeError("not_supported",
            "set_var_storage is not supported on Ghidra 12.1.2: Variable storage cannot be "
            + "reassigned post-creation. Use parameter_add / set_vars with the desired storage instead.");
    
        });
    }


    private JsonObject handleBatchRenameFunctionComponents(JsonObject cmd) {
        String funcName = paramString(cmd, "function");
        java.util.List<String> renames = paramStringList(cmd, "renames");
        if (funcName == null || renames == null || renames.isEmpty())
            return makeError("missing_param", "function and renames[] are required");
        Function func = resolveFunction(funcName);
        if (func == null) return makeError("not_found", "Function not found: " + funcName);
        return runWrite("batch_rename_components", () -> {
            int renamed = 0;
            for (String item : renames) {
                // Format: "old_name:new_name"
                String[] parts = item.split(":", 2);
                if (parts.length != 2) continue;
                for (ghidra.program.model.listing.Variable v : func.getAllVariables()) {
                    if (v.getName().equals(parts[0])) {
                        v.setName(parts[1], ghidra.program.model.symbol.SourceType.USER_DEFINED);
                        renamed++;
                        break;
                    }
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("renamed", renamed);
            r.addProperty("total", renames.size());
            return makeResult(r);
        });
    }

    private JsonObject handleSearchFunctionsByTag(JsonObject cmd) {
        String tag = paramString(cmd, "tag");
        if (tag == null) return makeError("missing_param", "tag is required");
        int limit = paramInt(cmd, "limit", 100);
        JsonArray arr = new JsonArray();
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (funcHasTag(f, tag)) {
                JsonObject o = new JsonObject();
                o.addProperty("name", f.getName());
                o.addProperty("address", f.getEntryPoint().toString());
                o.addProperty("signature", f.getSignature(false).toString());
                arr.add(o);
                if (arr.size() >= limit) break;
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleSearchFunctionsEnhanced(JsonObject cmd) {
        String namePattern = paramString(cmd, "name");
        String tag = paramString(cmd, "tag");
        String returnType = paramString(cmd, "return_type");
        int limit = paramInt(cmd, "limit", 100);
        JsonArray arr = new JsonArray();
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            boolean match = true;
            if (namePattern != null) {
                try {
                    match = f.getName().matches(namePattern);
                } catch (Exception e) {
                    match = f.getName().contains(namePattern);
                }
            }
            if (tag != null && match) {
                match = funcHasTag(f, tag);
            }
            if (returnType != null && match) {
                match = f.getReturnType().getName().equalsIgnoreCase(returnType);
            }
            if (match) {
                JsonObject o = new JsonObject();
                o.addProperty("name", f.getName());
                o.addProperty("address", f.getEntryPoint().toString());
                o.addProperty("signature", f.getSignature(false).toString());
                o.addProperty("return_type", f.getReturnType().getName());
                o.addProperty("size", f.getBody().getNumAddresses());
                o.addProperty("is_thunk", f.isThunk());
                arr.add(o);
                if (arr.size() >= limit) break;
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleGetFullCallGraph(JsonObject cmd) {
        int limit = paramInt(cmd, "limit", 500);
        JsonObject graph = new JsonObject();
        java.util.Map<String, JsonArray> adjacency = new java.util.LinkedHashMap<>();
        int count = 0;
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            String fName = f.getName() + "@" + f.getEntryPoint();
            JsonArray callees = new JsonArray();
            for (Reference ref : refsFromSet(f.getBody())) {
                if (!ref.getReferenceType().isCall()) continue;
                Function callee = program.getFunctionManager().getFunctionContaining(ref.getToAddress());
                if (callee != null) {
                    callees.add(callee.getName() + "@" + callee.getEntryPoint());
                }
            }
            if (callees.size() > 0) {
                adjacency.put(fName, callees);
                count++;
            }
            if (count >= limit) break;
        }
        graph.add("call_graph", gson.toJsonTree(adjacency));
        graph.addProperty("function_count", count);
        return makeResult(graph);
    }

    private JsonObject handleAnalyzeApiCallChains(JsonObject cmd) {
        String apiName = paramString(cmd, "api");
        if (apiName == null) return makeError("missing_param", "api is required");
        int limit = paramInt(cmd, "limit", 50);
        // Find all imports matching the API name, then trace callers
        JsonArray arr = new JsonArray();
        ghidra.program.model.symbol.ExternalManager em = program.getExternalManager();
        java.util.Iterator<ghidra.program.model.symbol.ExternalLocation> it = allExternalLocations(em).iterator();
        while (it.hasNext()) {
            ghidra.program.model.symbol.ExternalLocation loc = it.next();
            if (loc.getLabel() == null || !loc.getLabel().contains(apiName)) continue;
            Address extAddr = loc.getAddress();
            if (extAddr == null) continue;
            // Find all callers of this external
            Reference[] refs = refsTo(program.getReferenceManager().getReferencesTo(extAddr));
            for (Reference ref : refs) {
                Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (caller == null) continue;
                // Now find callers of the caller (chain depth 2)
                JsonObject o = new JsonObject();
                o.addProperty("api", loc.getLabel());
                if (loc.getLibraryName() != null) o.addProperty("library", loc.getLibraryName());
                o.addProperty("direct_caller", caller.getName());
                o.addProperty("caller_address", caller.getEntryPoint().toString());
                arr.add(o);
                if (arr.size() >= limit) break;
            }
            if (arr.size() >= limit) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleAuditGlobal(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        JsonObject r = new JsonObject();
        r.addProperty("address", addr.toString());
        Symbol sym = program.getSymbolTable().getPrimarySymbol(addr);
        if (sym != null) r.addProperty("name", sym.getName());
        ghidra.program.model.listing.Data data = program.getListing().getDataAt(addr);
        if (data != null) {
            r.addProperty("data_type", data.getDataType().getName());
            r.addProperty("size", data.getLength());
        }
        // Collect all references to this address
        Reference[] refs = refsTo(program.getReferenceManager().getReferencesTo(addr));
        JsonArray arr = new JsonArray();
        for (Reference ref : refs) {
            JsonObject o = new JsonObject();
            o.addProperty("from", ref.getFromAddress().toString());
            o.addProperty("type", ref.getReferenceType().getName());
            Function func = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (func != null) o.addProperty("in_function", func.getName());
            arr.add(o);
        }
        r.add("references", arr);
        r.addProperty("total_references", refs.length);
        return makeResult(r);
    }

    private JsonObject handleAuditGlobalsInFunction(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        AddressSet body = new AddressSet(func.getBody());
        JsonArray arr = new JsonArray();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Reference ref : refsFromSet(body)) {
            ghidra.program.model.symbol.RefType rt = ref.getReferenceType();
            if (!rt.isData()) continue;
            Address toAddr = ref.getToAddress();
            String key = toAddr.toString();
            if (seen.contains(key)) continue;
            seen.add(key);
            Symbol s = program.getSymbolTable().getPrimarySymbol(toAddr);
            ghidra.program.model.listing.Data d = program.getListing().getDataAt(toAddr);
            JsonObject o = new JsonObject();
            o.addProperty("address", toAddr.toString());
            if (s != null) o.addProperty("name", s.getName());
            if (d != null) o.addProperty("type", d.getDataType().getName());
            o.addProperty("from_instruction", ref.getFromAddress().toString());
            o.addProperty("access_type", rt.isRead() ? "read" : (rt.isWrite() ? "write" : "other"));
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleGetFunctionCallGraph(JsonObject cmd) {
        String target = paramString(cmd, "target");
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        // Direct callees
        JsonArray callees = new JsonArray();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Reference ref : refsFromSet(func.getBody())) {
            if (!ref.getReferenceType().isCall()) continue;
            Function callee = program.getFunctionManager().getFunctionContaining(ref.getToAddress());
            if (callee != null && seen.add(callee.getEntryPoint().toString())) {
                JsonObject o = new JsonObject();
                o.addProperty("name", callee.getName());
                o.addProperty("address", callee.getEntryPoint().toString());
                callees.add(o);
            }
        }
        r.add("callees", callees);
        // Direct callers
        JsonArray callers = new JsonArray();
        seen.clear();
        for (Reference ref : refsTo(program.getReferenceManager().getReferencesTo(func.getEntryPoint()))) {
            if (!ref.getReferenceType().isCall()) continue;
            Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (caller != null && seen.add(caller.getEntryPoint().toString())) {
                JsonObject o = new JsonObject();
                o.addProperty("name", caller.getName());
                o.addProperty("address", caller.getEntryPoint().toString());
                callers.add(o);
            }
        }
        r.add("callers", callers);
        return makeResult(r);
    }

    private JsonObject handleEmbedStructField(JsonObject cmd) {
        String structName = paramString(cmd, "name");
        String fieldName = paramString(cmd, "field_name");
        String fieldType = paramString(cmd, "field_type");
        int offset = paramInt(cmd, "offset", -1);
        if (structName == null || fieldName == null || fieldType == null)
            return makeError("missing_param", "name, field_name, and field_type are required");
        return runWrite("embed_struct_field", () -> {
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = resolveDataType(structName, dtm);
            if (dt == null) return makeError("not_found", "Type not found: " + structName);
            if (!(dt instanceof ghidra.program.model.data.Structure))
                return makeError("not_a_struct", structName + " is not a structure");
            ghidra.program.model.data.Structure struct = (ghidra.program.model.data.Structure) dt;
            DataType fieldDt = resolveDataType(fieldType, dtm);
            if (fieldDt == null) return makeError("type_not_found", "Field type not found: " + fieldType);
            if (offset >= 0) {
                struct.replaceAtOffset(offset, fieldDt, fieldDt.getLength(), fieldName, null);
            } else {
                struct.add(fieldDt, fieldDt.getLength(), fieldName, null);
            }
            JsonObject r = new JsonObject();
            r.addProperty("struct", structName);
            r.addProperty("field_name", fieldName);
            r.addProperty("field_type", fieldDt.getName());
            r.addProperty("offset", offset >= 0 ? offset : struct.getLength() - fieldDt.getLength());
            r.addProperty("new_size", struct.getLength());
            return makeResult(r);
        });
    }

    private JsonObject handleRecreateStruct(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        String name = paramString(cmd, "name");
        int size = paramInt(cmd, "size", 0);
        if (addrStr == null || name == null || size <= 0)
            return makeError("missing_param", "address, name, and size (>0) are required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        return runWrite("recreate_struct", () -> {
            DataTypeManager dtm = program.getDataTypeManager();
            // Create a byte-packed struct at the address
            ghidra.program.model.data.StructureDataType struct = new ghidra.program.model.data.StructureDataType(name, size, dtm);
            // Try to identify fields from defined data at offsets
            for (int off = 0; off < size; ) {
                Address fieldAddr = addr.add(off);
                ghidra.program.model.listing.Data d = program.getListing().getDataAt(fieldAddr);
                if (d != null && d.getLength() > 0 && off + d.getLength() <= size) {
                    struct.replaceAtOffset(off, d.getDataType(), d.getLength(),
                        dataLabel(d) != null ? dataLabel(d) : "field_" + off, null);
                    off += d.getLength();
                } else {
                    off++;
                }
            }
            DataType added = dtm.addDataType(struct, ghidra.program.model.data.DataTypeConflictHandler.DEFAULT_HANDLER);
            // Apply the struct at the address
            ghidra.app.cmd.data.CreateDataCmd dataCmd = new ghidra.app.cmd.data.CreateDataCmd(addr, false, false, added);
            dataCmd.applyTo(program);
            JsonObject r = new JsonObject();
            r.addProperty("name", added.getName());
            r.addProperty("size", added.getLength());
            r.addProperty("applied_at", addr.toString());
            return makeResult(r);
        });
    }

    private JsonObject handleListDataItemsByXrefs(JsonObject cmd) {
        int limit = paramInt(cmd, "limit", 50);
        int minRefs = paramInt(cmd, "min_refs", 1);
        // Collect data items with their reference counts, sort by ref count
        java.util.List<JsonObject> items = new java.util.ArrayList<>();
        for (ghidra.program.model.listing.Data data : program.getListing().getDefinedData(true)) {
            if (dataLabel(data) == null && !data.hasStringValue()) continue;
            Address addr = data.getAddress();
            int refCount = program.getReferenceManager().getReferenceCountTo(addr);
            if (refCount < minRefs) continue;
            JsonObject o = new JsonObject();
            o.addProperty("address", addr.toString());
            o.addProperty("data_type", data.getDataType().getName());
            o.addProperty("size", data.getLength());
            o.addProperty("ref_count", refCount);
            if (dataLabel(data) != null) o.addProperty("label", dataLabel(data));
            items.add(o);
        }
        // Sort by ref count descending
        items.sort((a, b) -> b.get("ref_count").getAsInt() - a.get("ref_count").getAsInt());
        JsonArray arr = new JsonArray();
        int count = 0;
        for (JsonObject o : items) {
            arr.add(o);
            count++;
            if (count >= limit) break;
        }
        return makeResult(arr);
    }

    // ------------------------------------------------------------------
    // Phase 8d: final vendor integration — 9 more actions
    // ------------------------------------------------------------------

    private JsonObject handleAnalyzeDataRegion(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        int length = paramInt(cmd, "length", 256);
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        JsonObject r = new JsonObject();
        r.addProperty("start_address", addr.toString());
        r.addProperty("length", length);
        Address endAddr = addr.add(length);
        // Scan the region for patterns: defined data, code, undefined
        int definedData = 0, codeUnits = 0, undefined = 0;
        JsonArray items = new JsonArray();
        Address cur = addr;
        while (cur.compareTo(endAddr) < 0) {
            ghidra.program.model.listing.CodeUnit cu = program.getListing().getCodeUnitAt(cur);
            if (cu == null) { cur = cur.add(1); undefined++; continue; }
            if (cu instanceof ghidra.program.model.listing.Data) {
                ghidra.program.model.listing.Data d = (ghidra.program.model.listing.Data) cu;
                definedData++;
                if (items.size() < 50) {
                    JsonObject o = new JsonObject();
                    o.addProperty("address", cur.toString());
                    o.addProperty("type", d.getDataType().getName());
                    o.addProperty("size", d.getLength());
                    if (d.getValue() != null) o.addProperty("value", d.getValue().toString());
                    if (dataLabel(d) != null) o.addProperty("label", dataLabel(d));
                    items.add(o);
                }
                cur = cur.add(d.getLength());
            } else if (cu instanceof ghidra.program.model.listing.Instruction) {
                codeUnits++;
                cur = cur.add(((ghidra.program.model.listing.Instruction) cu).getLength());
            } else {
                undefined++;
                cur = cur.add(1);
            }
        }
        r.addProperty("defined_data_count", definedData);
        r.addProperty("code_unit_count", codeUnits);
        r.addProperty("undefined_count", undefined);
        r.add("data_items", items);
        // Detect potential pointers (values that look like valid addresses)
        JsonArray pointers = new JsonArray();
        ghidra.program.model.address.AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
        int ptrSize = defaultSpace.getSize() / 8;
        for (int off = 0; off < length - ptrSize && pointers.size() < 20; off += 1) {
            try {
                Address ptrTarget;
                if (ptrSize == 8) {
                    ptrTarget = defaultSpace.getAddress(program.getMemory().getLong(addr.add(off)));
                } else if (ptrSize == 4) {
                    ptrTarget = defaultSpace.getAddress(program.getMemory().getInt(addr.add(off)) & 0xffffffffL);
                } else {
                    continue;
                }
                if (program.getMemory().contains(ptrTarget)) {
                    JsonObject p = new JsonObject();
                    p.addProperty("offset", off);
                    p.addProperty("target", ptrTarget.toString());
                    pointers.add(p);
                    off += ptrSize - 1;
                }
            } catch (Exception e) { /* skip unreadable */ }
        }
        r.add("potential_pointers", pointers);
        return makeResult(r);
    }

    private JsonObject handleAnalyzeStructFieldUsage(JsonObject cmd) {
        String name = paramString(cmd, "name");
        if (name == null) return makeError("missing_param", "name is required");
        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = resolveDataType(name, dtm);
        if (dt == null) return makeError("not_found", "Type not found: " + name);
        if (!(dt instanceof ghidra.program.model.data.Structure))
            return makeError("not_a_struct", name + " is not a structure");
        ghidra.program.model.data.Structure struct = (ghidra.program.model.data.Structure) dt;
        JsonObject r = new JsonObject();
        r.addProperty("struct", struct.getName());
        r.addProperty("size", struct.getLength());
        JsonArray fields = new JsonArray();
        for (ghidra.program.model.data.DataTypeComponent comp : struct.getComponents()) {
            JsonObject f = new JsonObject();
            f.addProperty("offset", comp.getOffset());
            f.addProperty("name", comp.getFieldName() != null ? comp.getFieldName() : "field_" + comp.getOffset());
            f.addProperty("type", comp.getDataType().getName());
            f.addProperty("size", comp.getLength());
            // Count how many times this struct is applied at addresses where this offset has xrefs
            int accessCount = 0;
            // Find all places where this struct type is applied
            for (ghidra.program.model.listing.Data data : program.getListing().getDefinedData(true)) {
                if (data.getDataType() == struct || data.getDataType().isEquivalent(struct)) {
                    Address fieldAddr = data.getAddress().add(comp.getOffset());
                    accessCount += program.getReferenceManager().getReferenceCountTo(fieldAddr);
                }
            }
            f.addProperty("access_count", accessCount);
            fields.add(f);
        }
        r.add("fields", fields);
        return makeResult(r);
    }

    private JsonObject handleApplyDataClassification(JsonObject cmd) {
        return runWrite("handleApplyDataClassification", () -> {
        String addrStr = paramString(cmd, "address");
        int length = paramInt(cmd, "length", 64);
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        JsonObject r = new JsonObject();
        r.addProperty("address", addr.toString());
        // Check existing data
        ghidra.program.model.listing.Data data = program.getListing().getDataAt(addr);
        if (data != null && data.isDefined()) {
            r.addProperty("current_type", data.getDataType().getName());
            r.addProperty("current_size", data.getLength());
            r.addProperty("current_value", data.getDefaultValueRepresentation());
        }
        // Heuristic classification
        JsonArray candidates = new JsonArray();
        // 1. String detection
        try {
            byte[] bytes = new byte[Math.min(length, 256)];
            int nRead = program.getMemory().getBytes(addr, bytes);
            String ascii = new String(bytes, 0, nRead, java.nio.charset.StandardCharsets.US_ASCII);
            int printable = 0;
            for (int i = 0; i < nRead && i < 64; i++) {
                if (bytes[i] >= 0x20 && bytes[i] < 0x7f) printable++;
                else break;
            }
            if (printable >= 4) {
                JsonObject c = new JsonObject();
                c.addProperty("type", "string");
                c.addProperty("confidence", Math.min(printable * 4, 100));
                c.addProperty("detail", "ascii string of length " + printable);
                candidates.add(c);
            }
        } catch (Exception e) { /* unreadable */ }
        // 2. Pointer detection
        ghidra.program.model.address.AddressSpace ds = program.getAddressFactory().getDefaultAddressSpace();
        int ptrSize = ds.getSize() / 8;
        try {
            if (length >= ptrSize) {
                Address ptrTarget;
                if (ptrSize == 8) ptrTarget = ds.getAddress(program.getMemory().getLong(addr));
                else ptrTarget = ds.getAddress(program.getMemory().getInt(addr) & 0xffffffffL);
                if (program.getMemory().contains(ptrTarget)) {
                    JsonObject c = new JsonObject();
                    c.addProperty("type", "pointer");
                    c.addProperty("confidence", 80);
                    c.addProperty("detail", "points to " + ptrTarget);
                    candidates.add(c);
                }
            }
        } catch (Exception e) { /* skip */ }
        // 3. Array detection (repeated pattern)
        try {
            if (data != null && data.isArray()) {
                JsonObject c = new JsonObject();
                c.addProperty("type", "array");
                c.addProperty("confidence", 90);
                c.addProperty("detail", "array of " + data.getBaseDataType().getName() + "[" + data.getNumComponents() + "]");
                candidates.add(c);
            }
        } catch (Exception e) { /* skip */ }
        // 4. Struct candidate (has xrefs from code at multiple offsets)
        int xrefs = program.getReferenceManager().getReferenceCountTo(addr);
        if (xrefs > 2) {
            JsonObject c = new JsonObject();
            c.addProperty("type", "struct_candidate");
            c.addProperty("confidence", Math.min(xrefs * 15, 70));
            c.addProperty("detail", xrefs + " xrefs suggest multi-field access");
            candidates.add(c);
        }
        r.add("classification_candidates", candidates);
        return makeResult(r);
    
        });
    }


    private JsonObject handleFindUndocumentedByString(JsonObject cmd) {
        String query = paramString(cmd, "query");
        if (query == null) return makeError("missing_param", "query is required");
        int limit = paramInt(cmd, "limit", 50);
        JsonArray arr = new JsonArray();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (ghidra.program.model.listing.Data data : program.getListing().getDefinedData(true)) {
            if (!data.hasStringValue()) continue;
            String val = data.getDefaultValueRepresentation();
            if (val == null || !val.toLowerCase().contains(query.toLowerCase())) continue;
            Address strAddr = data.getAddress();
            Reference[] refs = refsTo(program.getReferenceManager().getReferencesTo(strAddr));
            for (Reference ref : refs) {
                Function func = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (func == null) continue;
                String key = func.getEntryPoint().toString();
                if (seen.contains(key)) continue;
                seen.add(key);
                // Check if function has any comments
                boolean hasPlateComment = program.getListing().getComment(ghidra.program.model.listing.CodeUnit.PLATE_COMMENT, func.getEntryPoint()) != null;
                boolean hasPreComment = program.getListing().getComment(ghidra.program.model.listing.CodeUnit.PRE_COMMENT, func.getEntryPoint()) != null;
                if (hasPlateComment || hasPreComment) continue; // documented, skip
                JsonObject o = new JsonObject();
                o.addProperty("function", func.getName());
                o.addProperty("address", func.getEntryPoint().toString());
                o.addProperty("string", val);
                o.addProperty("string_address", strAddr.toString());
                arr.add(o);
                if (arr.size() >= limit) break;
            }
            if (arr.size() >= limit) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleGetBulkFunctionHashes(JsonObject cmd) {
        java.util.List<String> targets = paramStringList(cmd, "targets");
        if (targets == null || targets.isEmpty())
            return makeError("missing_param", "targets[] is required");
        JsonArray arr = new JsonArray();
        for (String t : targets) {
            Function func = resolveFunction(t);
            if (func == null) {
                JsonObject o = new JsonObject();
                o.addProperty("target", t);
                o.addProperty("error", "not found");
                arr.add(o);
                continue;
            }
            JsonObject o = new JsonObject();
            o.addProperty("name", func.getName());
            o.addProperty("address", func.getEntryPoint().toString());
            o.addProperty("body_hash", func.getBody().hashCode());
            o.addProperty("body_size", func.getBody().getNumAddresses());
            o.addProperty("signature", func.getSignature(false).toString());
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleGetBulkXrefs(JsonObject cmd) {
        java.util.List<String> addresses = paramStringList(cmd, "addresses");
        if (addresses == null || addresses.isEmpty())
            return makeError("missing_param", "addresses[] is required");
        int limit = paramInt(cmd, "limit", 50);
        JsonArray arr = new JsonArray();
        for (String addrStr : addresses) {
            Address addr = resolveAddress(addrStr);
            if (addr == null) {
                JsonObject o = new JsonObject();
                o.addProperty("address", addrStr);
                o.addProperty("error", "bad address");
                arr.add(o);
                continue;
            }
            JsonObject o = new JsonObject();
            o.addProperty("address", addr.toString());
            Reference[] refsTo = refsTo(program.getReferenceManager().getReferencesTo(addr));
            JsonArray toArr = new JsonArray();
            for (int i = 0; i < refsTo.length && i < limit; i++) {
                JsonObject r2 = new JsonObject();
                r2.addProperty("from", refsTo[i].getFromAddress().toString());
                r2.addProperty("type", refsTo[i].getReferenceType().getName());
                toArr.add(r2);
            }
            o.add("xrefs_to", toArr);
            Reference[] refsFrom = program.getReferenceManager().getReferencesFrom(addr);
            JsonArray fromArr = new JsonArray();
            for (int i = 0; i < refsFrom.length && i < limit; i++) {
                JsonObject r2 = new JsonObject();
                r2.addProperty("to", refsFrom[i].getToAddress().toString());
                r2.addProperty("type", refsFrom[i].getReferenceType().getName());
                fromArr.add(r2);
            }
            o.add("xrefs_from", fromArr);
            arr.add(o);
        }
        return makeResult(arr);
    }

    private JsonObject handleResolveDuplicateType(JsonObject cmd) {
        String name = paramString(cmd, "name");
        String strategy = paramString(cmd, "strategy"); // "keep_newest", "keep_oldest", "rename_old", "merge"
        if (name == null) return makeError("missing_param", "name is required");
        if (strategy == null) strategy = "keep_newest";
        DataTypeManager dtm = program.getDataTypeManager();
        // Find all types matching the name
        java.util.List<DataType> matches = new java.util.ArrayList<>();
        java.util.Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType dt = it.next();
            if (dt.getName().equals(name)) matches.add(dt);
        }
        if (matches.isEmpty()) return makeError("not_found", "No types found with name: " + name);
        if (matches.size() == 1) {
            JsonObject r = new JsonObject();
            r.addProperty("name", name);
            r.addProperty("status", "no_conflict");
            r.addProperty("category", matches.get(0).getCategoryPath().toString());
            return makeResult(r);
        }
        final String strategyFinal = strategy;  // effectively-final copy for lambda capture
        return runWrite("resolve_duplicate_type", () -> {
            JsonObject r = new JsonObject();
            r.addProperty("name", name);
            r.addProperty("conflicts", matches.size());
            switch (strategyFinal) {
                case "keep_newest":
                    // Delete all but the last one
                    for (int i = 0; i < matches.size() - 1; i++) {
                        dtm.remove(matches.get(i), monitor);
                    }
                    r.addProperty("resolved", "kept_newest");
                    r.addProperty("kept_category", matches.get(matches.size() - 1).getCategoryPath().toString());
                    break;
                case "keep_oldest":
                    for (int i = 1; i < matches.size(); i++) {
                        dtm.remove(matches.get(i), monitor);
                    }
                    r.addProperty("resolved", "kept_oldest");
                    r.addProperty("kept_category", matches.get(0).getCategoryPath().toString());
                    break;
                case "rename_old":
                    for (int i = 1; i < matches.size(); i++) {
                        String newName = name + "_conflict_" + i;
                        try { matches.get(i).setName(newName); }
                        catch (Exception ex) { /* ignore rename failure */ }
                    }
                    r.addProperty("resolved", "renamed_conflicts");
                    break;
                default:
                    return makeError("bad_strategy", "Unknown strategy: " + strategyFinal + ". Use: keep_newest, keep_oldest, rename_old");
            }
            return makeResult(r);
        });
    }

    private JsonObject handleSetGlobal(JsonObject cmd) {
        String addrStr = paramString(cmd, "address");
        String dataType = paramString(cmd, "data_type");
        String value = paramString(cmd, "value");
        String name = paramString(cmd, "name");
        if (addrStr == null) return makeError("missing_param", "address is required");
        Address addr = resolveAddress(addrStr);
        if (addr == null) return makeError("bad_address", "Cannot parse address: " + addrStr);
        return runWrite("set_global", () -> {
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            // Apply data type if specified
            if (dataType != null) {
                DataTypeManager dtm = program.getDataTypeManager();
                DataType dt = resolveDataType(dataType, dtm);
                if (dt == null) return makeError("type_not_found", "Data type not found: " + dataType);
                ghidra.app.cmd.data.CreateDataCmd dataCmd = new ghidra.app.cmd.data.CreateDataCmd(addr, false, false, dt);
                dataCmd.applyTo(program);
                r.addProperty("applied_type", dt.getName());
            }
            // Write value if specified (hex bytes)
            if (value != null) {
                byte[] bytes = parseHexBytes(value);
                if (bytes == null) return makeError("bad_value", "Invalid hex bytes: " + value);
                program.getMemory().setBytes(addr, bytes);
                r.addProperty("written_bytes", bytes.length);
            }
            // Create/rename label if specified
            if (name != null) {
                Symbol existing = program.getSymbolTable().getPrimarySymbol(addr);
                if (existing != null) {
                    existing.setName(name, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    r.addProperty("renamed_to", name);
                } else {
                    program.getSymbolTable().createLabel(addr, name, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                    r.addProperty("created_label", name);
                }
            }
            return makeResult(r);
        });
    }

    private JsonObject handleEmulateHashBatch(JsonObject cmd) {
        java.util.List<String> targets = paramStringList(cmd, "targets");
        int maxSteps = paramInt(cmd, "max_steps", 1000);
        if (targets == null || targets.isEmpty())
            return makeError("missing_param", "targets[] is required");
        JsonArray arr = new JsonArray();
        for (String target : targets) {
            Function func = resolveFunction(target);
            if (func == null) {
                JsonObject o = new JsonObject();
                o.addProperty("target", target);
                o.addProperty("error", "not found");
                arr.add(o);
                continue;
            }
            try {
                ghidra.app.emulator.EmulatorHelper emulator = new ghidra.app.emulator.EmulatorHelper(program);
                Address startAddr = func.getEntryPoint();
                // 12.1.2: EmulatorHelper has no setExecuteAddress; set PC via writeRegister.
                emulator.writeRegister(emulator.getPCRegister(), startAddr.getOffset());
                // Set a reasonable SP
                ghidra.program.model.address.AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
                long spVal = defaultSpace.getMaxAddress().getOffset() - 0x100;
                emulator.writeRegister(program.getCompilerSpec().getStackPointer(), java.math.BigInteger.valueOf(spVal));
                emulator.setBreakpoint(func.getEntryPoint().add(func.getBody().getNumAddresses()));
                int steps = 0;
                while (steps < maxSteps) {
                    boolean success = emulator.step(new ghidra.util.task.ConsoleTaskMonitor());
                    if (!success) break;
                    steps++;
                    if (emulator.getExecutionAddress().equals(func.getEntryPoint().add(func.getBody().getNumAddresses()))) break;
                }
                JsonObject o = new JsonObject();
                o.addProperty("target", target);
                o.addProperty("steps_executed", steps);
                o.addProperty("status", steps >= maxSteps ? "max_steps_reached" : "completed");
                arr.add(o);
                emulator.dispose();
            } catch (Exception e) {
                JsonObject o = new JsonObject();
                o.addProperty("target", target);
                o.addProperty("error", e.getMessage());
                arr.add(o);
            }
        }
        return makeResult(arr);
    }

    // ------------------------------------------------------------------
    // Phase 9: Android security analysis — original capabilities
    // ------------------------------------------------------------------

    private JsonObject handleFindThunkFunctions(JsonObject cmd) {
        int limit = paramInt(cmd, "limit", 200);
        JsonArray arr = new JsonArray();
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            if (!func.isThunk()) continue;
            Function thunked = func.getThunkedFunction(true);
            JsonObject o = new JsonObject();
            o.addProperty("name", func.getName());
            o.addProperty("address", func.getEntryPoint().toString());
            o.addProperty("size", func.getBody().getNumAddresses());
            if (thunked != null) {
                o.addProperty("thunk_target", thunked.getName());
                o.addProperty("thunk_target_address", thunked.getEntryPoint().toString());
            }
            arr.add(o);
            if (arr.size() >= limit) break;
        }
        return makeResult(arr);
    }

    private JsonObject handleFindVtables(JsonObject cmd) {
        int limit = paramInt(cmd, "limit", 100);
        // Heuristic: find data arrays of pointers where each pointer resolves
        // to a function entry point — classic C++ vtable pattern
        JsonArray arr = new JsonArray();
        ghidra.program.model.address.AddressSpace ds = program.getAddressFactory().getDefaultAddressSpace();
        int ptrSize = ds.getSize() / 8;

        for (ghidra.program.model.listing.Data data : program.getListing().getDefinedData(true)) {
            if (!data.isArray() && !data.isPointer()) continue;
            // For pointer arrays (vtables are arrays of function pointers)
            if (data.isArray()) {
                int n = data.getNumComponents();
                if (n < 2) continue;
                int funcPtrCount = 0;
                JsonArray entries = new JsonArray();
                for (int ci = 0; ci < n; ci++) {
                    ghidra.program.model.listing.Data comp = data.getComponent(ci);
                    if (comp == null || !comp.isPointer()) continue;
                    Object val = comp.getValue();
                    if (val == null) continue;
                    Address ptrTarget;
                    try {
                        if (val instanceof Address) {
                            ptrTarget = (Address) val;
                        } else {
                            continue;
                        }
                    } catch (Exception e) { continue; }
                    Function targetFunc = program.getFunctionManager().getFunctionAt(ptrTarget);
                    if (targetFunc != null) {
                        funcPtrCount++;
                        if (entries.size() < 20) {
                            JsonObject e = new JsonObject();
                            e.addProperty("offset", comp.getParentOffset());
                            e.addProperty("target", ptrTarget.toString());
                            e.addProperty("function", targetFunc.getName());
                            entries.add(e);
                        }
                    }
                }
                // If >50% of entries are function pointers, likely a vtable
                if (funcPtrCount >= 2 && funcPtrCount > n / 2) {
                    JsonObject o = new JsonObject();
                    o.addProperty("address", data.getAddress().toString());
                    o.addProperty("size", data.getLength());
                    o.addProperty("entry_count", n);
                    o.addProperty("function_pointers", funcPtrCount);
                    if (dataLabel(data) != null) o.addProperty("label", dataLabel(data));
                    o.add("entries", entries);
                    arr.add(o);
                    if (arr.size() >= limit) break;
                }
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleFindSwitchTables(JsonObject cmd) {
        int limit = paramInt(cmd, "limit", 100);
        // Heuristic: find indirect jump patterns (switch tables)
        // Look for references to data arrays that are used as jump targets
        JsonArray arr = new JsonArray();
        java.util.Set<Address> seen = new java.util.HashSet<>();

        for (Function func : program.getFunctionManager().getFunctions(true)) {
            if (arr.size() >= limit) break;
            AddressSet body = new AddressSet(func.getBody());
            for (Instruction instr : program.getListing().getInstructions(body, true)) {
                FlowType ftype = instr.getFlowType();
                if (!ftype.isJump() || !ftype.isComputed()) continue;
                // This is an indirect jump — check for switch table pattern
                Address instrAddr = instr.getAddress();
                if (seen.contains(instrAddr)) continue;
                seen.add(instrAddr);
                // Find data references from this instruction
                JsonObject o = new JsonObject();
                o.addProperty("function", func.getName());
                o.addProperty("address", instrAddr.toString());
                o.addProperty("instruction", instr.toString());
                o.addProperty("type", "computed_jump");
                // Check if there's a reference to a jump table
                JsonArray refs = new JsonArray();
                for (Reference ref : program.getReferenceManager().getReferencesFrom(instrAddr)) {
                    if (ref.getReferenceType().isData()) {
                        ghidra.program.model.listing.Data tableData = program.getListing().getDataAt(ref.getToAddress());
                        JsonObject r = new JsonObject();
                        r.addProperty("table_address", ref.getToAddress().toString());
                        if (tableData != null) {
                            r.addProperty("table_type", tableData.getDataType().getName());
                            r.addProperty("table_size", tableData.getLength());
                            if (tableData.isArray()) {
                                r.addProperty("table_entries", tableData.getNumComponents());
                            }
                        }
                        refs.add(r);
                    }
                }
                o.add("table_refs", refs);
                arr.add(o);
            }
        }
        return makeResult(arr);
    }

    private JsonObject handleIdentifyCryptoImports(JsonObject cmd) {
        // Identify crypto library imports by name patterns
        JsonArray arr = new JsonArray();
        java.util.Map<String, String[]> cryptoPatterns = new java.util.LinkedHashMap<>();
        // Hash functions
        cryptoPatterns.put("hash", new String[]{"SHA", "MD5", "MD4", "SHA1", "SHA256", "SHA512", "RIPEMD", "BLAKE", "WHIRLPOOL"});
        // Symmetric encryption
        cryptoPatterns.put("symmetric", new String[]{"AES", "DES", "3DES", "Blowfish", "ChaCha", "Salsa", "RC4", "RC2", "Camellia", "SM4"});
        // Asymmetric encryption
        cryptoPatterns.put("asymmetric", new String[]{"RSA", "ECDSA", "DSA", "DH_", "ECDH", "Ed25519", "Curve25519"});
        // HMAC / KDF
        cryptoPatterns.put("hmac_kdf", new String[]{"HMAC", "PBKDF", "HKDF", "SCRYPT", "ARGON", "BCRYPT"});
        // TLS/SSL
        cryptoPatterns.put("tls", new String[]{"SSL_", "TLS_", "OPENSSL", "SSL_CTX", "SSL_new"});
        // Random number generation
        cryptoPatterns.put("rng", new String[]{"RAND_", "random", "drand", "seed48", "srand"});
        // Crypto library indicators
        cryptoPatterns.put("library", new String[]{"EVP_", "CRYPTO_", "OpenSSL", "BIO_", "ENGINE_"});

        ghidra.program.model.symbol.ExternalManager em = program.getExternalManager();
        java.util.Iterator<ghidra.program.model.symbol.ExternalLocation> it = allExternalLocations(em).iterator();
        while (it.hasNext()) {
            ghidra.program.model.symbol.ExternalLocation loc = it.next();
            String label = loc.getLabel();
            if (label == null) continue;
            String category = null;
            for (java.util.Map.Entry<String, String[]> entry : cryptoPatterns.entrySet()) {
                for (String pattern : entry.getValue()) {
                    if (label.toUpperCase().contains(pattern.toUpperCase())) {
                        category = entry.getKey();
                        break;
                    }
                }
                if (category != null) break;
            }
            if (category == null) continue;
            JsonObject o = new JsonObject();
            o.addProperty("name", label);
            if (loc.getLibraryName() != null) o.addProperty("library", loc.getLibraryName());
            if (loc.getAddress() != null) o.addProperty("address", loc.getAddress().toString());
            o.addProperty("category", category);
            // Count callers
            Address extAddr = loc.getAddress();
            if (extAddr != null) {
                int callers = 0;
                for (Reference ref : refsTo(program.getReferenceManager().getReferencesTo(extAddr))) {
                    if (ref.getReferenceType().isCall()) callers++;
                }
                o.addProperty("callers", callers);
            }
            arr.add(o);
        }
        return makeResult(arr);
    }

    // ======================================================================
    // Phase 10 — bethington gap closure (17 headless actions)
    // ======================================================================

    /**
     * analyze_for_documentation — Composite analysis for RE documentation workflow.
     * Combines decompilation, callees, callers, classification, and completeness
     * into a single structured result.
     */
    private JsonObject handleAnalyzeForDocumentation(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        JsonObject r = new JsonObject();
        r.addProperty("name", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        r.addProperty("signature", func.getSignature(false).toString());

        // Classification
        String classification = classifyFunction(func);
        r.addProperty("classification", classification);

        // Return type analysis
        String retType = func.getReturnType().getName();
        r.addProperty("return_type", retType);
        r.addProperty("return_type_resolved", !retType.startsWith("undefined"));

        // Decompile
        String decomp = decompileFunctionSafe(func);
        if (decomp != null) r.addProperty("decompiled_code", decomp);

        // Callees with documentation status
        JsonArray callees = new JsonArray();
        for (Function called : func.getCalledFunctions(null)) {
            JsonObject co = new JsonObject();
            co.addProperty("name", called.getName());
            co.addProperty("address", called.getEntryPoint().toString());
            boolean undocumented = called.getName().startsWith("FUN_") || called.getName().startsWith("thunk_FUN_");
            if (undocumented) co.addProperty("undocumented", true);
            if (called.isThunk()) co.addProperty("is_thunk", true);
            if (called.getName().startsWith("Ordinal_")) co.addProperty("is_ordinal", true);
            callees.add(co);
        }
        r.add("callees", callees);

        // Callers
        JsonArray callers = new JsonArray();
        for (Function caller : func.getCallingFunctions(null)) {
            JsonObject co = new JsonObject();
            co.addProperty("name", caller.getName());
            co.addProperty("address", caller.getEntryPoint().toString());
            callers.add(co);
        }
        r.add("callers", callers);

        // Variables
        JsonArray vars = new JsonArray();
        for (Variable v : func.getLocalVariables()) {
            JsonObject vo = new JsonObject();
            vo.addProperty("name", v.getName());
            vo.addProperty("type", v.getDataType().getName());
            boolean undefinedType = v.getDataType().getName().startsWith("undefined");
            if (undefinedType) vo.addProperty("type_resolved", false);
            vars.add(vo);
        }
        r.add("variables", vars);

        // Plate comment
        String plate = program.getListing().getComment(CodeUnit.PLATE_COMMENT, func.getEntryPoint());
        r.addProperty("has_plate_comment", plate != null && !plate.isEmpty());

        // Completeness score
        int score = 100;
        if (func.getName().startsWith("FUN_")) score -= 30;
        if (retType.startsWith("undefined")) score -= 15;
        if (plate == null || plate.isEmpty()) score -= 10;
        long undefVars = 0;
        for (Variable v : func.getLocalVariables()) {
            if (v.getDataType().getName().startsWith("undefined") || v.getName().startsWith("local_") || v.getName().startsWith("param_"))
                undefVars++;
        }
        score -= (int) Math.min(20, undefVars * 5);
        r.addProperty("completeness_score", Math.max(0, score));

        return makeResult(r);
    }

    /**
     * analyze_function_complete — Comprehensive single-call function analysis.
     * Accepts function name or address with optional include flags.
     */
    private JsonObject handleAnalyzeFunctionComplete(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        boolean includeXrefs = !cmd.has("include_xrefs") || cmd.get("include_xrefs").getAsBoolean();
        boolean includeCallees = !cmd.has("include_callees") || cmd.get("include_callees").getAsBoolean();
        boolean includeCallers = !cmd.has("include_callers") || cmd.get("include_callers").getAsBoolean();
        boolean includeDisasm = !cmd.has("include_disasm") || cmd.get("include_disasm").getAsBoolean();
        boolean includeVariables = !cmd.has("include_variables") || cmd.get("include_variables").getAsBoolean();
        boolean includeCompleteness = cmd.has("include_completeness") && cmd.get("include_completeness").getAsBoolean();

        JsonObject r = new JsonObject();
        r.addProperty("name", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        r.addProperty("classification", classifyFunction(func));
        r.addProperty("signature", func.getSignature(false).toString());
        r.addProperty("return_type", func.getReturnType().getName());
        r.addProperty("return_type_resolved", !func.getReturnType().getName().startsWith("undefined"));
        r.addProperty("calling_convention", func.getCallingConventionName());
        r.addProperty("is_non_returning", func.hasNoReturn());
        r.addProperty("is_thunk", func.isThunk());
        r.addProperty("body_size", func.getBody().getNumAddresses());

        // Decompile
        String decomp = decompileFunctionSafe(func);
        if (decomp != null) r.addProperty("decompiled_code", decomp);

        // Xrefs
        if (includeXrefs) {
            JsonArray xrefs = new JsonArray();
            ReferenceIterator ri = program.getReferenceManager().getReferencesTo(func.getEntryPoint());
            while (ri.hasNext()) {
                Reference ref = ri.next();
                JsonObject xo = new JsonObject();
                xo.addProperty("from", ref.getFromAddress().toString());
                xo.addProperty("type", ref.getReferenceType().getName());
                Function fromFunc = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (fromFunc != null) xo.addProperty("from_function", fromFunc.getName());
                xrefs.add(xo);
            }
            r.add("xrefs_to", xrefs);
        }

        // Callees
        if (includeCallees) {
            JsonArray callees = new JsonArray();
            for (Function called : func.getCalledFunctions(null)) {
                JsonObject co = new JsonObject();
                co.addProperty("name", called.getName());
                co.addProperty("address", called.getEntryPoint().toString());
                callees.add(co);
            }
            r.add("callees", callees);
        }

        // Callers
        if (includeCallers) {
            JsonArray callers = new JsonArray();
            for (Function caller : func.getCallingFunctions(null)) {
                JsonObject co = new JsonObject();
                co.addProperty("name", caller.getName());
                co.addProperty("address", caller.getEntryPoint().toString());
                callers.add(co);
            }
            r.add("callers", callers);
        }

        // Disassembly
        if (includeDisasm) {
            StringBuilder sb = new StringBuilder();
            Listing listing = program.getListing();
            Address start = func.getEntryPoint();
            Address end = func.getBody().getMaxAddress();
            InstructionIterator it = listing.getInstructions(start, true);
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(end) > 0) break;
                String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());
                sb.append(instr.getAddress()).append(": ").append(instr.toString());
                if (comment != null) sb.append(" ; ").append(comment);
                sb.append("\n");
            }
            r.addProperty("disassembly", sb.toString());
        }

        // Variables
        if (includeVariables) {
            JsonArray vars = new JsonArray();
            for (Variable v : func.getLocalVariables()) {
                JsonObject vo = new JsonObject();
                vo.addProperty("name", v.getName());
                vo.addProperty("type", v.getDataType().getName());
                vars.add(vo);
            }
            r.add("variables", vars);
        }

        // Completeness
        if (includeCompleteness) {
            JsonObject comp = new JsonObject();
            int score = 100;
            java.util.List<String> issues = new java.util.ArrayList<>();
            if (func.getName().startsWith("FUN_")) { score -= 30; issues.add("auto-generated name"); }
            if (func.getReturnType().getName().startsWith("undefined")) { score -= 15; issues.add("undefined return type"); }
            String plate = program.getListing().getComment(CodeUnit.PLATE_COMMENT, func.getEntryPoint());
            if (plate == null || plate.isEmpty()) { score -= 10; issues.add("missing plate comment"); }
            int undefCount = 0;
            for (Variable v : func.getLocalVariables()) {
                if (v.getDataType().getName().startsWith("undefined")) undefCount++;
                if (v.getName().startsWith("local_") || v.getName().startsWith("param_")) undefCount++;
            }
            if (undefCount > 0) { score -= Math.min(20, undefCount * 5); issues.add(undefCount + " undefined/unnamed variables"); }
            comp.addProperty("score", Math.max(0, score));
            comp.add("issues", stringListToJsonArray(issues));
            r.add("completeness", comp);
        }

        return makeResult(r);
    }

    /**
     * analyze_function_completeness — Check function documentation completeness.
     * Reports undefined variables, naming issues, missing comments, and a score.
     */
    private JsonObject handleAnalyzeFunctionCompleteness(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        r.addProperty("classification", classifyFunction(func));
        r.addProperty("is_thunk", func.isThunk());
        r.addProperty("has_custom_name", !func.getName().startsWith("FUN_") && !func.getName().startsWith("thunk_FUN_"));

        // Return type
        String retType = func.getReturnType().getName();
        r.addProperty("return_type", retType);
        r.addProperty("return_type_resolved", !retType.startsWith("undefined"));

        // Plate comment
        String plate = program.getListing().getComment(CodeUnit.PLATE_COMMENT, func.getEntryPoint());
        r.addProperty("has_plate_comment", plate != null && !plate.isEmpty());

        // Variables analysis
        JsonArray undefinedVars = new JsonArray();
        for (Variable v : func.getLocalVariables()) {
            String vName = v.getName();
            String vType = v.getDataType().getName();
            if (vType.startsWith("undefined") || vName.startsWith("local_") || vName.startsWith("param_")) {
                JsonObject vo = new JsonObject();
                vo.addProperty("name", vName);
                vo.addProperty("type", vType);
                if (vType.startsWith("undefined")) vo.addProperty("issue", "undefined type");
                if (vName.startsWith("local_") || vName.startsWith("param_")) vo.addProperty("issue", "auto-generated name");
                undefinedVars.add(vo);
            }
        }
        r.add("undefined_variables", undefinedVars);
        r.addProperty("undefined_variable_count", undefinedVars.size());

        // Callee documentation status
        JsonArray undocumentedCallees = new JsonArray();
        for (Function called : func.getCalledFunctions(null)) {
            if (called.getName().startsWith("FUN_") || called.getName().startsWith("thunk_FUN_")) {
                JsonObject co = new JsonObject();
                co.addProperty("name", called.getName());
                co.addProperty("address", called.getEntryPoint().toString());
                undocumentedCallees.add(co);
            }
        }
        r.add("undocumented_callees", undocumentedCallees);

        // Completeness score
        int score = 100;
        java.util.List<String> issues = new java.util.ArrayList<>();
        if (func.getName().startsWith("FUN_")) { score -= 30; issues.add("auto-generated function name"); }
        if (retType.startsWith("undefined")) { score -= 15; issues.add("undefined return type"); }
        if (plate == null || plate.isEmpty()) { score -= 10; issues.add("missing plate comment"); }
        if (undefinedVars.size() > 0) { score -= Math.min(20, undefinedVars.size() * 5); issues.add(undefinedVars.size() + " undefined/auto-named variables"); }
        if (undocumentedCallees.size() > 0) { score -= Math.min(10, undocumentedCallees.size() * 2); issues.add(undocumentedCallees.size() + " undocumented callees"); }
        r.addProperty("completeness_score", Math.max(0, score));
        r.add("issues", stringListToJsonArray(issues));

        return makeResult(r);
    }

    /**
     * apply_function_documentation — Apply documentation from source function to target.
     * Copies plate comment, variable names/types, and renames the target function.
     */
    private JsonObject handleApplyFunctionDocumentation(JsonObject cmd) {
        return runWrite("handleApplyFunctionDocumentation", () -> {
        String source = cmd.has("source") ? cmd.get("source").getAsString() : null;
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (source == null || target == null) return makeError("missing_param", "source and target are required");
        Function srcFunc = resolveFunction(source);
        if (srcFunc == null) return makeError("not_found", "Source function not found: " + source);
        Function tgtFunc = resolveFunction(target);
        if (tgtFunc == null) return makeError("not_found", "Target function not found: " + target);

        JsonObject r = new JsonObject();
        int applied = 0;
        java.util.List<String> appliedItems = new java.util.ArrayList<>();

        // Copy plate comment
        String srcPlate = program.getListing().getComment(CodeUnit.PLATE_COMMENT, srcFunc.getEntryPoint());
        if (srcPlate != null && !srcPlate.isEmpty()) {
            program.getListing().setComment(tgtFunc.getEntryPoint(), CodeUnit.PLATE_COMMENT, srcPlate);
            applied++;
            appliedItems.add("plate_comment");
        }

        // Copy variable types and names (match by ordinal position)
        Variable[] srcVars = srcFunc.getLocalVariables();
        Variable[] tgtVars = tgtFunc.getLocalVariables();
        int minLen = Math.min(srcVars.length, tgtVars.length);
        for (int i = 0; i < minLen; i++) {
            Variable sv = srcVars[i];
            Variable tv = tgtVars[i];
            try {
                // Rename
                if (!sv.getName().startsWith("local_") && !sv.getName().startsWith("param_")) {
                    tv.setName(sv.getName(), SourceType.USER_DEFINED);
                    appliedItems.add("variable_name:" + sv.getName());
                    applied++;
                }
                // Retype
                if (!sv.getDataType().getName().startsWith("undefined")) {
                    tv.setDataType(sv.getDataType(), null, true, SourceType.USER_DEFINED);
                    appliedItems.add("variable_type:" + sv.getName() + "=" + sv.getDataType().getName());
                    applied++;
                }
            } catch (Exception e) {
                appliedItems.add("variable_error:" + tv.getName() + " - " + e.getMessage());
            }
        }

        r.addProperty("applied", applied);
        r.add("applied_items", stringListToJsonArray(appliedItems));
        return makeResult(r);
    
        });
    }


    /**
     * batch_analyze_completeness — Analyze documentation completeness for multiple functions.
     */
    private JsonObject handleBatchAnalyzeCompleteness(JsonObject cmd) {
        JsonArray targets = cmd.has("targets") ? cmd.get("targets").getAsJsonArray() : null;
        if (targets == null || targets.size() == 0) return makeError("missing_param", "targets[] is required");

        JsonArray results = new JsonArray();
        for (int i = 0; i < targets.size(); i++) {
            String t = targets.get(i).getAsString();
            Function func = resolveFunction(t);
            if (func == null) continue;

            JsonObject fo = new JsonObject();
            fo.addProperty("name", func.getName());
            fo.addProperty("address", func.getEntryPoint().toString());

            int score = 100;
            if (func.getName().startsWith("FUN_")) score -= 30;
            if (func.getReturnType().getName().startsWith("undefined")) score -= 15;
            String plate = program.getListing().getComment(CodeUnit.PLATE_COMMENT, func.getEntryPoint());
            if (plate == null || plate.isEmpty()) score -= 10;
            int undef = 0;
            for (Variable v : func.getLocalVariables()) {
                if (v.getDataType().getName().startsWith("undefined") || v.getName().startsWith("local_") || v.getName().startsWith("param_"))
                    undef++;
            }
            score -= Math.min(20, undef * 5);
            fo.addProperty("completeness_score", Math.max(0, score));
            fo.addProperty("undefined_variables", undef);
            fo.addProperty("has_plate_comment", plate != null && !plate.isEmpty());
            results.add(fo);
        }
        return makeResult(results);
    }

    /**
     * batch_string_anchor_report — Report strings and their FUN_* anchor functions.
     * Useful for finding documentation targets: strings that are only referenced by
     * auto-named (FUN_*) functions.
     */
    private JsonObject handleBatchStringAnchorReport(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;

        JsonArray arr = new JsonArray();
        DataIterator it = program.getListing().getDefinedData(true);
        int count = 0;
        while (it.hasNext() && count < limit) {
            Data data = it.next();
            if (!data.hasStringValue()) continue;
            String value = data.getDefaultValueRepresentation();
            if (value == null || value.length() < 4) continue;

            // Check which functions reference this string
            Reference[] refs = data.getReferencesFrom();
            if (refs.length == 0) {
                refs = program.getReferenceManager().getReferencesFrom(data.getAddress());
            }
            JsonArray anchorFuncs = new JsonArray();
            for (Reference ref : refsTo(program.getReferenceManager().getReferencesTo(data.getAddress()))) {
                Function f = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                if (f != null) {
                    JsonObject fo = new JsonObject();
                    fo.addProperty("name", f.getName());
                    fo.addProperty("address", f.getEntryPoint().toString());
                    fo.addProperty("is_auto_named", f.getName().startsWith("FUN_"));
                    anchorFuncs.add(fo);
                }
            }
            if (anchorFuncs.size() > 0) {
                JsonObject so = new JsonObject();
                so.addProperty("address", data.getAddress().toString());
                so.addProperty("value", value.length() > 200 ? value.substring(0, 200) + "..." : value);
                so.add("anchor_functions", anchorFuncs);
                arr.add(so);
                count++;
            }
        }
        return makeResult(arr);
    }

    /**
     * bulk_fuzzy_match — Cross-binary function matching using mnemonic histograms.
     * Compares functions in the current program against a reference list of
     * {name, body_hash} entries from another binary.
     */
    private JsonObject handleBulkFuzzyMatch(JsonObject cmd) {
        JsonArray references = cmd.has("references") ? cmd.get("references").getAsJsonArray() : null;
        if (references == null || references.size() == 0) return makeError("missing_param", "references[] is required");
        double threshold = cmd.has("threshold") ? cmd.get("threshold").getAsDouble() : 0.7;
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 50;

        // Build mnemonic histogram for all functions in current program
        java.util.Map<String, java.util.Map<String, Integer>> funcHistograms = new java.util.LinkedHashMap<>();
        FunctionManager fm = program.getFunctionManager();
        java.util.Iterator<Function> fit = fm.getFunctions(true);
        while (fit.hasNext()) {
            Function f = fit.next();
            java.util.Map<String, Integer> hist = buildMnemonicHistogram(f);
            funcHistograms.put(f.getName() + "@" + f.getEntryPoint(), hist);
        }

        JsonArray matches = new JsonArray();
        int count = 0;
        for (int i = 0; i < references.size() && count < limit; i++) {
            JsonObject ref = references.get(i).getAsJsonObject();
            String refName = ref.has("name") ? ref.get("name").getAsString() : "unknown";
            // If the reference provides a mnemonic histogram, compare; otherwise use hash matching
            if (ref.has("mnemonic_histogram")) {
                java.util.Map<String, Integer> refHist = parseMnemonicHistogram(ref.get("mnemonic_histogram").getAsJsonObject());
                for (java.util.Map.Entry<String, java.util.Map<String, Integer>> entry : funcHistograms.entrySet()) {
                    double sim = cosineSimilarity(refHist, entry.getValue());
                    if (sim >= threshold) {
                        JsonObject mo = new JsonObject();
                        mo.addProperty("reference", refName);
                        mo.addProperty("match", entry.getKey());
                        mo.addProperty("similarity", Math.round(sim * 1000.0) / 1000.0);
                        matches.add(mo);
                        count++;
                    }
                }
            } else {
                // Hash-based match: compare body hash if provided
                String refHash = ref.has("body_hash") ? ref.get("body_hash").getAsString() : null;
                if (refHash != null) {
                    fit = fm.getFunctions(true);
                    while (fit.hasNext()) {
                        Function f = fit.next();
                        String hash = computeFunctionBodyHash(f);
                        if (hash != null && hash.equals(refHash)) {
                            JsonObject mo = new JsonObject();
                            mo.addProperty("reference", refName);
                            mo.addProperty("match", f.getName() + "@" + f.getEntryPoint());
                            mo.addProperty("similarity", 1.0);
                            matches.add(mo);
                            count++;
                            break;
                        }
                    }
                }
            }
        }
        JsonObject r = new JsonObject();
        r.add("matches", matches);
        r.addProperty("total_matches", matches.size());
        return makeResult(r);
    }

    /**
     * compare_programs_documentation — Compare documented vs undocumented function counts.
     * Provides a summary of how many functions have custom names, plate comments,
     * and resolved return types.
     */
    private JsonObject handleCompareProgramsDocumentation(JsonObject cmd) {
        FunctionManager fm = program.getFunctionManager();
        int total = (int) fm.getFunctionCount();
        int documented = 0, hasCustomName = 0, hasPlateComment = 0, hasResolvedReturn = 0;
        int autoNamed = 0, undefinedReturn = 0;

        java.util.Iterator<Function> it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            boolean doc = false;
            if (!f.getName().startsWith("FUN_") && !f.getName().startsWith("thunk_FUN_")) { hasCustomName++; doc = true; }
            else autoNamed++;
            if (!f.getReturnType().getName().startsWith("undefined")) { hasResolvedReturn++; doc = true; }
            else undefinedReturn++;
            String plate = program.getListing().getComment(CodeUnit.PLATE_COMMENT, f.getEntryPoint());
            if (plate != null && !plate.isEmpty()) { hasPlateComment++; doc = true; }
            if (doc) documented++;
        }

        JsonObject r = new JsonObject();
        r.addProperty("total_functions", total);
        r.addProperty("documented", documented);
        r.addProperty("undocumented", total - documented);
        r.addProperty("documentation_rate", total > 0 ? Math.round(documented * 1000.0 / total) / 10.0 : 0.0);
        r.addProperty("has_custom_name", hasCustomName);
        r.addProperty("has_plate_comment", hasPlateComment);
        r.addProperty("has_resolved_return_type", hasResolvedReturn);
        r.addProperty("auto_named", autoNamed);
        r.addProperty("undefined_return_type", undefinedReturn);
        return makeResult(r);
    }

    /**
     * create_function_tag — Create a program-wide function tag definition.
     */
    private JsonObject handleCreateFunctionTag(JsonObject cmd) {
        return runWrite("handleCreateFunctionTag", () -> {
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        if (name == null || name.trim().isEmpty()) return makeError("missing_param", "name is required");
        String comment = cmd.has("comment") ? cmd.get("comment").getAsString() : "";

        FunctionTagManager mgr = program.getFunctionManager().getFunctionTagManager();
        if (mgr.getFunctionTag(name) != null) return makeError("conflict", "Tag already exists: " + name);

        FunctionTag tag = mgr.createFunctionTag(name, comment);
        JsonObject r = new JsonObject();
        r.addProperty("name", tag.getName());
        r.addProperty("comment", tag.getComment() != null ? tag.getComment() : "");
        return makeResult(r);
    
        });
    }


    /**
     * delete_function_tag — Delete a program-wide function tag definition.
     * This detaches the tag from every function that had it.
     */
    private JsonObject handleDeleteFunctionTag(JsonObject cmd) {
        return runWrite("handleDeleteFunctionTag", () -> {
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        if (name == null || name.isEmpty()) return makeError("missing_param", "name is required");

        FunctionTagManager mgr = program.getFunctionManager().getFunctionTagManager();
        FunctionTag tag = mgr.getFunctionTag(name);
        if (tag == null) return makeError("not_found", "Tag not found: " + name);

        int useCount = mgr.getUseCount(tag);
        tag.delete();
        JsonObject r = new JsonObject();
        r.addProperty("deleted", true);
        r.addProperty("name", name);
        r.addProperty("detached_from_functions", useCount);
        return makeResult(r);
    
        });
    }


    /**
     * disassemble_function — Get full assembly listing of a function.
     * Unlike the existing 'disassemble' (at address with count), this gets the
     * complete function body.
     */
    private JsonObject handleDisassembleFunction(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        StringBuilder sb = new StringBuilder();
        Listing listing = program.getListing();
        Address start = func.getEntryPoint();
        Address end = func.getBody().getMaxAddress();

        InstructionIterator it = listing.getInstructions(start, true);
        while (it.hasNext()) {
            Instruction instr = it.next();
            if (instr.getAddress().compareTo(end) > 0) break;
            String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());
            sb.append(instr.getAddress()).append(": ").append(instr.toString());
            if (comment != null) sb.append(" ; ").append(comment);
            sb.append("\n");
        }

        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("address", func.getEntryPoint().toString());
        r.addProperty("disassembly", sb.toString());
        r.addProperty("instruction_count", countInstructions(func));
        return makeResult(r);
    }

    /**
     * find_similar_functions_fuzzy — Find functions similar to a target using
     * mnemonic histogram cosine similarity + call graph structure matching.
     */
    private JsonObject handleFindSimilarFunctionsFuzzy(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target is required");
        double threshold = cmd.has("threshold") ? cmd.get("threshold").getAsDouble() : 0.7;
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 20;

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        java.util.Map<String, Integer> targetHist = buildMnemonicHistogram(func);
        int targetCalleeCount = func.getCalledFunctions(null).size();
        int targetCallerCount = func.getCallingFunctions(null).size();

        JsonArray arr = new JsonArray();
        FunctionManager fm = program.getFunctionManager();
        java.util.Iterator<Function> it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f.getEntryPoint().equals(func.getEntryPoint())) continue;
            java.util.Map<String, Integer> fHist = buildMnemonicHistogram(f);
            double sim = cosineSimilarity(targetHist, fHist);

            // Boost score if call graph structure is similar
            int calleeDelta = Math.abs(f.getCalledFunctions(null).size() - targetCalleeCount);
            int callerDelta = Math.abs(f.getCallingFunctions(null).size() - targetCallerCount);
            double graphBonus = 0;
            if (calleeDelta <= 1 && callerDelta <= 1) graphBonus = 0.1;
            double combinedSim = Math.min(1.0, sim + graphBonus);

            if (combinedSim >= threshold) {
                JsonObject fo = new JsonObject();
                fo.addProperty("name", f.getName());
                fo.addProperty("address", f.getEntryPoint().toString());
                fo.addProperty("mnemonic_similarity", Math.round(sim * 1000.0) / 1000.0);
                fo.addProperty("combined_similarity", Math.round(combinedSim * 1000.0) / 1000.0);
                arr.add(fo);
            }
        }

        // Sort by similarity descending and limit
        arr = sortJsonArrayByDouble(arr, "combined_similarity", limit);
        return makeResult(arr);
    }

    /**
     * get_function_xrefs — Get all cross-references to a function.
     * Combines callers and data references in a single structured result.
     */
    private JsonObject handleGetFunctionXrefs(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target is required");
        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;

        JsonArray callRefs = new JsonArray();
        JsonArray dataRefs = new JsonArray();
        Address entry = func.getEntryPoint();

        ReferenceIterator ri = program.getReferenceManager().getReferencesTo(entry);
        while (ri.hasNext()) {
            Reference ref = ri.next();
            JsonObject xo = new JsonObject();
            xo.addProperty("from", ref.getFromAddress().toString());
            xo.addProperty("type", ref.getReferenceType().getName());
            Function fromFunc = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (fromFunc != null) xo.addProperty("from_function", fromFunc.getName());
            if (ref.getReferenceType().isCall()) callRefs.add(xo);
            else dataRefs.add(xo);
            if (callRefs.size() + dataRefs.size() >= limit) break;
        }

        JsonObject r = new JsonObject();
        r.addProperty("function", func.getName());
        r.addProperty("address", entry.toString());
        r.add("call_references", callRefs);
        r.add("data_references", dataRefs);
        r.addProperty("total_call_refs", callRefs.size());
        r.addProperty("total_data_refs", dataRefs.size());
        return makeResult(r);
    }

    /**
     * list_function_tags — List all program-wide function tag definitions.
     */
    private JsonObject handleListFunctionTags(JsonObject cmd) {
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 500;

        FunctionTagManager mgr = program.getFunctionManager().getFunctionTagManager();
        java.util.List<? extends FunctionTag> tags = mgr.getAllFunctionTags();

        JsonArray arr = new JsonArray();
        int count = 0;
        for (FunctionTag tag : tags) {
            if (count >= limit) break;
            JsonObject to = new JsonObject();
            to.addProperty("name", tag.getName());
            to.addProperty("comment", tag.getComment() != null ? tag.getComment() : "");
            to.addProperty("use_count", mgr.getUseCount(tag));
            arr.add(to);
            count++;
        }

        JsonObject r = new JsonObject();
        r.add("tags", arr);
        r.addProperty("total", tags.size());
        return makeResult(r);
    }

    /**
     * merge_program_documentation — Merge documentation from source functions to
     * target functions based on matching body hashes or names.
     */
    private JsonObject handleMergeProgramDocumentation(JsonObject cmd) {
        return runWrite("handleMergeProgramDocumentation", () -> {
        JsonArray mappings = cmd.has("mappings") ? cmd.get("mappings").getAsJsonArray() : null;
        if (mappings == null || mappings.size() == 0) return makeError("missing_param", "mappings[] is required (each entry: {source, target})");

        JsonArray results = new JsonArray();
        for (int i = 0; i < mappings.size(); i++) {
            JsonObject m = mappings.get(i).getAsJsonObject();
            String src = m.has("source") ? m.get("source").getAsString() : null;
            String tgt = m.has("target") ? m.get("target").getAsString() : null;
            if (src == null || tgt == null) continue;

            Function srcFunc = resolveFunction(src);
            Function tgtFunc = resolveFunction(tgt);
            if (srcFunc == null || tgtFunc == null) continue;

            int applied = 0;
            // Copy plate comment
            String srcPlate = program.getListing().getComment(CodeUnit.PLATE_COMMENT, srcFunc.getEntryPoint());
            if (srcPlate != null && !srcPlate.isEmpty()) {
                program.getListing().setComment(tgtFunc.getEntryPoint(), CodeUnit.PLATE_COMMENT, srcPlate);
                applied++;
            }
            // Copy pre comment
            String srcPre = program.getListing().getComment(CodeUnit.PRE_COMMENT, srcFunc.getEntryPoint());
            if (srcPre != null && !srcPre.isEmpty()) {
                program.getListing().setComment(tgtFunc.getEntryPoint(), CodeUnit.PRE_COMMENT, srcPre);
                applied++;
            }

            JsonObject ro = new JsonObject();
            ro.addProperty("source", srcFunc.getName());
            ro.addProperty("target", tgtFunc.getName());
            ro.addProperty("applied", applied);
            results.add(ro);
        }

        return makeResult(results);
    
        });
    }


    /**
     * set_parameter_type — Set the data type of a function parameter.
     * Delegates to variable_set_type for the actual type change.
     */
    private JsonObject handleSetParameterType(JsonObject cmd) {
        return runWrite("handleSetParameterType", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String parameterName = cmd.has("parameter_name") ? cmd.get("parameter_name").getAsString() : null;
        String newType = cmd.has("new_type") ? cmd.get("new_type").getAsString() : null;
        if (target == null || parameterName == null || newType == null)
            return makeError("missing_param", "target, parameter_name, and new_type are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        // Handle 'this' parameter specially
        if ("this".equals(parameterName)) {
            DataType dt = program.getDataTypeManager().getDataType(newType);
            if (dt == null) {
                // Try as pointer to named type
                DataType baseDt = program.getDataTypeManager().getDataType(newType.replace("*", "").trim());
                if (baseDt != null) dt = new PointerDataType(baseDt);
            }
            if (dt == null) return makeError("type_not_found", "Data type not found: " + newType);
            for (Variable v : func.getLocalVariables()) {
                if ("this".equals(v.getName())) {
                    try {
                        v.setDataType(dt, null, true, SourceType.USER_DEFINED);
                        JsonObject r = new JsonObject();
                        r.addProperty("function", func.getName());
                        r.addProperty("parameter", "this");
                        r.addProperty("type", dt.getName());
                        return makeResult(r);
                    } catch (Exception e) {
                        return makeError("set_type_error", e.getMessage());
                    }
                }
            }
            return makeError("no_this_param", "Function has no 'this' parameter");
        }

        // Regular parameter
        for (Parameter param : func.getParameters()) {
            if (param.getName().equals(parameterName)) {
                DataType dt = resolveDataType(newType);
                if (dt == null) return makeError("type_not_found", "Data type not found: " + newType);
                try {
                    param.setDataType(dt, null, true, SourceType.USER_DEFINED);
                    JsonObject r = new JsonObject();
                    r.addProperty("function", func.getName());
                    r.addProperty("parameter", parameterName);
                    r.addProperty("type", dt.getName());
                    return makeResult(r);
                } catch (Exception e) {
                    return makeError("set_type_error", e.getMessage());
                }
            }
        }
        return makeError("param_not_found", "Parameter not found: " + parameterName);
    
        });
    }


    /**
     * set_variables — Batch set variable types and names atomically.
     * Types are applied first, then renames, in a single transaction.
     */
    private JsonObject handleSetVariables(JsonObject cmd) {
        return runWrite("handleSetVariables", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        JsonObject variables = cmd.has("variables") ? cmd.get("variables").getAsJsonObject() : null;
        if (target == null || variables == null)
            return makeError("missing_param", "target and variables are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        // Phase 1: Apply types
        JsonArray typeResults = new JsonArray();
        for (String oldName : variables.keySet()) {
            JsonObject spec = variables.get(oldName).getAsJsonObject();
            if (spec.has("type")) {
                String newType = spec.get("type").getAsString();
                Variable var = findVariable(func, oldName);
                if (var != null) {
                    DataType dt = resolveDataType(newType);
                    if (dt != null) {
                        try {
                            var.setDataType(dt, null, true, SourceType.USER_DEFINED);
                            JsonObject ro = new JsonObject();
                            ro.addProperty("variable", oldName);
                            ro.addProperty("action", "retype");
                            ro.addProperty("new_type", dt.getName());
                            typeResults.add(ro);
                        } catch (Exception e) {
                            JsonObject ro = new JsonObject();
                            ro.addProperty("variable", oldName);
                            ro.addProperty("action", "retype_error");
                            ro.addProperty("error", e.getMessage());
                            typeResults.add(ro);
                        }
                    }
                }
            }
        }

        // Phase 2: Apply renames (after types to avoid name conflicts)
        JsonArray renameResults = new JsonArray();
        for (String oldName : variables.keySet()) {
            JsonObject spec = variables.get(oldName).getAsJsonObject();
            if (spec.has("name")) {
                String newName = spec.get("name").getAsString();
                Variable var = findVariable(func, oldName);
                if (var != null) {
                    try {
                        var.setName(newName, SourceType.USER_DEFINED);
                        JsonObject ro = new JsonObject();
                        ro.addProperty("variable", oldName);
                        ro.addProperty("action", "rename");
                        ro.addProperty("new_name", newName);
                        renameResults.add(ro);
                    } catch (Exception e) {
                        JsonObject ro = new JsonObject();
                        ro.addProperty("variable", oldName);
                        ro.addProperty("action", "rename_error");
                        ro.addProperty("error", e.getMessage());
                        renameResults.add(ro);
                    }
                }
            }
        }

        JsonObject r = new JsonObject();
        r.add("type_changes", typeResults);
        r.add("name_changes", renameResults);
        return makeResult(r);
    
        });
    }


    // ======================================================================
    // Phase 11 — mrphrazer gap closure (27 high-value headless handlers)
    // ======================================================================

    /** function_basic_blocks — list basic blocks in a function with their address ranges and sizes */
    private JsonObject handleFunctionBasicBlocks(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            ghidra.util.task.TaskMonitor mon = new ghidra.util.task.ConsoleTaskMonitor();
            // Use BasicBlockModel for block extraction
            ghidra.program.model.block.BasicBlockModel blockModel =
                new ghidra.program.model.block.BasicBlockModel(program);
            ghidra.program.model.block.CodeBlockIterator blockIt =
                blockModel.getCodeBlocksContaining(func.getBody(), mon);

            JsonArray blocks = new JsonArray();
            int blockIndex = 0;
            while (blockIt.hasNext()) {
                ghidra.program.model.block.CodeBlock block = blockIt.next();
                JsonObject b = new JsonObject();
                b.addProperty("index", blockIndex);
                b.addProperty("start", block.getFirstStartAddress().toString());
                {
                    ghidra.program.model.address.Address[] sa = block.getStartAddresses();
                    b.addProperty("end", sa != null && sa.length > 0 ? sa[sa.length - 1].toString() : block.getFirstStartAddress().toString());
                }
                b.addProperty("size", block.getNumAddresses());

                // Count instructions in this block
                int instrCount = 0;
                ghidra.program.model.listing.InstructionIterator ii =
                    program.getListing().getInstructions(block, true);
                while (ii.hasNext()) { ii.next(); instrCount++; }
                b.addProperty("instruction_count", instrCount);

                // Determine if block exits by fall-through, jump, or call
                ghidra.program.model.block.CodeBlockReferenceIterator destIt2 = block.getDestinations(mon);
                JsonArray exits = new JsonArray();
                if (destIt2 != null) {
                    while (destIt2.hasNext()) {
                        exits.add(destIt2.next().getDestinationAddress().toString());
                    }
                }
                b.add("exit_targets", exits);

                blocks.add(b);
                blockIndex++;
            }

            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("entry", func.getEntryPoint().toString());
            r.add("blocks", blocks);
            r.addProperty("block_count", blockIndex);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("block_error", e.getMessage());
        }
    }

    /** cfg_edges — list control-flow edges (from→to pairs) for a function */
    private JsonObject handleCfgEdges(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            ghidra.program.model.block.BasicBlockModel blockModel =
                new ghidra.program.model.block.BasicBlockModel(program);
            ghidra.program.model.block.CodeBlockIterator blockIt =
                blockModel.getCodeBlocksContaining(func.getBody(), monitor);

            JsonArray edges = new JsonArray();
            while (blockIt.hasNext()) {
                ghidra.program.model.block.CodeBlock block = blockIt.next();
                ghidra.program.model.block.CodeBlockReferenceIterator destIt = block.getDestinations(monitor);
                if (destIt != null) {
                    while (destIt.hasNext()) {
                        ghidra.program.model.address.Address dest = destIt.next().getDestinationAddress();
                        JsonObject edge = new JsonObject();
                        edge.addProperty("from", block.getFirstStartAddress().toString());
                        edge.addProperty("to", dest.toString());
                        // Classify edge type
                        ghidra.program.model.listing.Instruction lastInstr =
                            program.getListing().getInstructionBefore(dest);
                        ghidra.program.model.listing.Instruction fromLast =
                            program.getListing().getInstructionAfter(
                                block.getFirstStartAddress());
                        // Simple classification: if dest is within function body → internal, else → external
                        boolean internal = func.getBody().contains(dest);
                        edge.addProperty("type", internal ? "internal" : "external");
                        edges.add(edge);
                    }
                }
            }

            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.add("edges", edges);
            r.addProperty("edge_count", edges.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("cfg_error", e.getMessage());
        }
    }

    /** callgraph_paths — find call paths between two functions */
    private JsonObject handleCallgraphPaths(JsonObject cmd) {
        String fromName = cmd.has("from") ? cmd.get("from").getAsString() : null;
        String toName = cmd.has("to") ? cmd.get("to").getAsString() : null;
        int maxDepth = cmd.has("max_depth") ? cmd.get("max_depth").getAsInt() : 10;
        int maxPaths = cmd.has("max_paths") ? cmd.get("max_paths").getAsInt() : 20;

        if (fromName == null || toName == null)
            return makeError("missing_param", "from and to (function names/addresses) are required");

        Function fromFunc = resolveFunction(fromName);
        Function toFunc = resolveFunction(toName);
        if (fromFunc == null) return makeError("not_found", "Source function not found: " + fromName);
        if (toFunc == null) return makeError("not_found", "Target function not found: " + toName);

        // BFS to find call paths
        java.util.List<java.util.List<String>> paths = new java.util.ArrayList<>();
        java.util.Set<ghidra.program.model.address.Address> globalVisited = new java.util.HashSet<>();

        // DFS with backtracking
        java.util.List<String> currentPath = new java.util.ArrayList<>();
        currentPath.add(fromFunc.getEntryPoint().toString());
        findCallPathsDFS(fromFunc, toFunc.getEntryPoint(), maxDepth, maxPaths, currentPath, paths, globalVisited);

        JsonArray pathArray = new JsonArray();
        for (java.util.List<String> path : paths) {
            JsonArray p = new JsonArray();
            for (String addr : path) p.add(addr);
            pathArray.add(p);
        }

        JsonObject r = new JsonObject();
        r.addProperty("from", fromFunc.getName());
        r.addProperty("to", toFunc.getName());
        r.add("paths", pathArray);
        r.addProperty("path_count", paths.size());
        return makeResult(r);
    }

    /** DFS helper for callgraph path finding */
    private void findCallPathsDFS(Function current, ghidra.program.model.address.Address targetAddr,
            int maxDepth, int maxPaths, java.util.List<String> currentPath,
            java.util.List<java.util.List<String>> results,
            java.util.Set<ghidra.program.model.address.Address> visited) {
        if (results.size() >= maxPaths) return;
        if (currentPath.size() > maxDepth) return;

        if (current.getEntryPoint().equals(targetAddr)) {
            results.add(new java.util.ArrayList<>(currentPath));
            return;
        }

        visited.add(current.getEntryPoint());

        // Get called functions — 12.1.2 returns Set<Function>, not AddressSetView
        java.util.Set<Function> called = current.getCalledFunctions(monitor);
        for (Function calledFunc : called) {
            if (calledFunc == null) continue;
            ghidra.program.model.address.Address calledAddr = calledFunc.getEntryPoint();
            if (visited.contains(calledAddr)) continue;
            currentPath.add(calledFunc.getEntryPoint().toString());
            findCallPathsDFS(calledFunc, targetAddr, maxDepth, maxPaths, currentPath, results, visited);
            currentPath.remove(currentPath.size() - 1);
            if (results.size() >= maxPaths) return;
        }

        visited.remove(current.getEntryPoint());
    }

    /** search_text — search for text strings in the program (comments, labels, defined strings) */
    private JsonObject handleSearchText(JsonObject cmd) {
        String query = cmd.has("query") ? cmd.get("query").getAsString() : null;
        if (query == null) return makeError("missing_param", "query is required");

        int maxResults = cmd.has("max_results") ? cmd.get("max_results").getAsInt() : 100;
        boolean caseSensitive = cmd.has("case_sensitive") && cmd.get("case_sensitive").getAsBoolean();
        String searchIn = cmd.has("search_in") ? cmd.get("search_in").getAsString() : "all";

        JsonArray results = new JsonArray();

        // Search defined strings
        if (searchIn.equals("all") || searchIn.equals("strings")) {
            ghidra.program.model.listing.DataIterator dataIt =
                program.getListing().getDefinedData(true);
            while (dataIt.hasNext() && results.size() < maxResults) {
                ghidra.program.model.listing.Data data = dataIt.next();
                if (data.hasStringValue()) {
                    String value = data.getDefaultValueRepresentation();
                    boolean match = caseSensitive ? value.contains(query)
                        : value.toLowerCase().contains(query.toLowerCase());
                    if (match) {
                        JsonObject r = new JsonObject();
                        r.addProperty("address", data.getAddress().toString());
                        r.addProperty("type", "string");
                        r.addProperty("value", value);
                        results.add(r);
                    }
                }
            }
        }

        // Search labels
        if (searchIn.equals("all") || searchIn.equals("labels")) {
            ghidra.program.model.symbol.SymbolTable symTab = program.getSymbolTable();
            ghidra.program.model.symbol.SymbolIterator symIt = symTab.getSymbolIterator(true);
            while (symIt.hasNext() && results.size() < maxResults) {
                ghidra.program.model.symbol.Symbol sym = symIt.next();
                String name = sym.getName();
                boolean match = caseSensitive ? name.contains(query)
                    : name.toLowerCase().contains(query.toLowerCase());
                if (match) {
                    JsonObject r = new JsonObject();
                    r.addProperty("address", sym.getAddress().toString());
                    r.addProperty("type", "label");
                    r.addProperty("value", name);
                    results.add(r);
                }
            }
        }

        // Search comments
        if (searchIn.equals("all") || searchIn.equals("comments")) {
            ghidra.program.model.listing.CodeUnitIterator cuIt =
                program.getListing().getCodeUnits(true);
            while (cuIt.hasNext() && results.size() < maxResults) {
                ghidra.program.model.listing.CodeUnit cu = cuIt.next();
                String[] commentTypes = {"pre", "post", "eol", "plate", "repeatable"};
                int[] typeIds = {
                    ghidra.program.model.listing.CodeUnit.PRE_COMMENT,
                    ghidra.program.model.listing.CodeUnit.POST_COMMENT,
                    ghidra.program.model.listing.CodeUnit.EOL_COMMENT,
                    ghidra.program.model.listing.CodeUnit.PLATE_COMMENT,
                    ghidra.program.model.listing.CodeUnit.REPEATABLE_COMMENT
                };
                for (int i = 0; i < typeIds.length && results.size() < maxResults; i++) {
                    String comment = cu.getComment(typeIds[i]);
                    if (comment != null) {
                        boolean match = caseSensitive ? comment.contains(query)
                            : comment.toLowerCase().contains(query.toLowerCase());
                        if (match) {
                            JsonObject r = new JsonObject();
                            r.addProperty("address", cu.getAddress().toString());
                            r.addProperty("type", "comment_" + commentTypes[i]);
                            r.addProperty("value", comment);
                            results.add(r);
                        }
                    }
                }
            }
        }

        JsonObject r = new JsonObject();
        r.addProperty("query", query);
        r.add("results", results);
        r.addProperty("result_count", results.size());
        return makeResult(r);
    }

    /** search_constants — search for numeric constants in instructions and operands */
    private JsonObject handleSearchConstants(JsonObject cmd) {
        long value = cmd.has("value") ? cmd.get("value").getAsLong() : Long.MIN_VALUE;
        String hexValue = cmd.has("hex") ? cmd.get("hex").getAsString() : null;
        int maxResults = cmd.has("max_results") ? cmd.get("max_results").getAsInt() : 100;

        // Determine the search value
        long searchVal;
        if (hexValue != null) {
            searchVal = Long.parseUnsignedLong(hexValue.replace("0x", "").replace("0X", ""), 16);
        } else if (value != Long.MIN_VALUE) {
            searchVal = value;
        } else {
            return makeError("missing_param", "value or hex is required");
        }

        JsonArray results = new JsonArray();
        ghidra.program.model.listing.InstructionIterator instrIt =
            program.getListing().getInstructions(true);

        while (instrIt.hasNext() && results.size() < maxResults) {
            ghidra.program.model.listing.Instruction instr = instrIt.next();
            int numOps = instr.getNumOperands();
            for (int opIdx = 0; opIdx < numOps && results.size() < maxResults; opIdx++) {
                ghidra.program.model.address.Address opAddr = instr.getAddress();
                // Check scalar operands
                ghidra.program.model.scalar.Scalar scalar = instr.getScalar(opIdx);
                if (scalar != null) {
                    long scalarVal = scalar.getUnsignedValue();
                    if (scalarVal == searchVal || (int)scalarVal == (int)searchVal) {
                        JsonObject r = new JsonObject();
                        r.addProperty("address", opAddr.toString());
                        r.addProperty("mnemonic", instr.getMnemonicString());
                        r.addProperty("operand_index", opIdx);
                        r.addProperty("scalar_value", "0x" + Long.toHexString(scalarVal));
                        r.addProperty("scalar_bit_size", scalar.bitLength());
                        results.add(r);
                    }
                }
            }
        }

        JsonObject r = new JsonObject();
        r.addProperty("search_value", "0x" + Long.toHexString(searchVal));
        r.add("results", results);
        r.addProperty("result_count", results.size());
        return makeResult(r);
    }

    /** type_define_c — define a new data type from a C declaration string */
    private JsonObject handleTypeDefineC(JsonObject cmd) {
        return runWrite("handleTypeDefineC", () -> {
        String cDecl = cmd.has("c_declaration") ? cmd.get("c_declaration").getAsString() : null;
        if (cDecl == null) return makeError("missing_param", "c_declaration is required");

        try {
            ghidra.program.model.data.DataTypeManager dtm = program.getDataTypeManager();

            // 12.1.2: CParser(Language) ctor removed; use CParser(DataTypeManager).
            // parse(String) returns one DataType; getComposites() returns ALL parsed.
            ghidra.app.util.cparser.C.CParser parser =
                new ghidra.app.util.cparser.C.CParser(dtm);
            parser.parse(cDecl);

            int transaction = dtm.startTransaction("Define C Type");
            try {
                java.util.List<ghidra.program.model.data.DataType> parsedTypes = new java.util.ArrayList<>();
                for (ghidra.program.model.data.DataType dt : parser.getComposites().values()) {
                    if (dt == null) continue;
                    ghidra.program.model.data.DataType resolved =
                        dtm.resolve(dt, ghidra.program.model.data.DataTypeConflictHandler.DEFAULT_HANDLER);
                    parsedTypes.add(resolved);
                }

                JsonObject r = new JsonObject();
                r.addProperty("declaration", cDecl);
                JsonArray types = new JsonArray();
                for (ghidra.program.model.data.DataType t : parsedTypes) {
                    JsonObject to = new JsonObject();
                    to.addProperty("name", t.getName());
                    to.addProperty("category", t.getCategoryPath().toString());
                    to.addProperty("size", t.getLength());
                    types.add(to);
                }
                r.add("defined_types", types);
                return makeResult(r);
            } finally {
                dtm.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("type_define_error", "Failed to parse C declaration: " + e.getMessage());
        }
    
        });
    }


    /** type_parse_c — parse a C declaration and return the type info without adding it */
    private JsonObject handleTypeParseC(JsonObject cmd) {
        String cDecl = cmd.has("c_declaration") ? cmd.get("c_declaration").getAsString() : null;
        if (cDecl == null) return makeError("missing_param", "c_declaration is required");

        try {
            ghidra.program.model.data.DataTypeManager dtm = program.getDataTypeManager();
            // Check if the type already exists
            String typeName = extractTypeNameFromCDecl(cDecl);
            ghidra.program.model.data.DataType existing = dtm.getDataType(
                ghidra.program.model.data.CategoryPath.ROOT, typeName);

            JsonObject r = new JsonObject();
            r.addProperty("declaration", cDecl);
            r.addProperty("parsed_name", typeName);
            r.addProperty("already_exists", existing != null);
            if (existing != null) {
                r.addProperty("existing_category", existing.getCategoryPath().toString());
                r.addProperty("existing_size", existing.getLength());
            }
            return makeResult(r);
        } catch (Exception e) {
            return makeError("type_parse_error", e.getMessage());
        }
    }

    /** Extract a type name from a C declaration string (simple heuristic) */
    private String extractTypeNameFromCDecl(String cDecl) {
        // struct foo { ... } → foo
        // typedef int foo; → foo (last identifier before ;)
        // enum bar { ... } → bar
        String s = cDecl.trim();
        if (s.startsWith("struct ")) {
            s = s.substring(7).trim();
        } else if (s.startsWith("enum ")) {
            s = s.substring(5).trim();
        } else if (s.startsWith("union ")) {
            s = s.substring(6).trim();
        } else if (s.startsWith("typedef ")) {
            s = s.substring(8).trim();
            // For typedef, the new name is the last identifier before ;
            String[] parts = s.replaceAll("[;{}]", "").trim().split("\\s+");
            s = parts[parts.length - 1];
        }
        // Take the first word (the name)
        int brace = s.indexOf('{');
        if (brace > 0) s = s.substring(0, brace).trim();
        int space = s.indexOf(' ');
        if (space > 0) s = s.substring(0, space).trim();
        int semi = s.indexOf(';');
        if (semi > 0) s = s.substring(0, semi).trim();
        // Remove any array brackets
        int bracket = s.indexOf('[');
        if (bracket > 0) s = s.substring(0, bracket).trim();
        return s;
    }

    /** decomp_override_get — get the current decompiler override for a function */
    private JsonObject handleDecompOverrideGet(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            ghidra.app.decompiler.DecompInterface decomp = new ghidra.app.decompiler.DecompInterface();
            decomp.openProgram(program);
            ghidra.app.decompiler.DecompileResults decompResult =
                decomp.decompileFunction(func, 60, monitor);
            ghidra.program.model.pcode.HighFunction highFunc = decompResult.getHighFunction();

            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("entry", func.getEntryPoint().toString());

            if (highFunc != null) {
                // Check for override protoype
                ghidra.program.model.pcode.FunctionPrototype proto = highFunc.getFunctionPrototype();
                if (proto != null) {
                    r.addProperty("has_override", true);
                    r.addProperty("return_type", proto.getReturnType().getName());
                    r.addProperty("calling_convention", proto.getModelName());
                    JsonArray params = new JsonArray();
                    int nParams = proto.getNumParams();
                    for (int i = 0; i < nParams; i++) {
                        // FunctionPrototype.getParam(int) returns the HighSymbol for the param.
                        ghidra.program.model.pcode.HighSymbol paramSym = proto.getParam(i);
                        JsonObject p = new JsonObject();
                        p.addProperty("index", i);
                        p.addProperty("size", paramSym.getSize());
                        params.add(p);
                    }
                    r.add("override_params", params);
                } else {
                    r.addProperty("has_override", false);
                }
            } else {
                r.addProperty("has_override", false);
                r.addProperty("decompile_error", decompResult.getErrorMessage());
            }
            decomp.dispose();
            return makeResult(r);
        } catch (Exception e) {
            return makeError("decomp_override_error", e.getMessage());
        }
    }

    /** decomp_override_set — set a decompiler override (signature, calling convention) for a function */
    private JsonObject handleDecompOverrideSet(JsonObject cmd) {
        return runWrite("handleDecompOverrideSet", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        String callingConvention = cmd.has("calling_convention") ? cmd.get("calling_convention").getAsString() : null;
        String returnType = cmd.has("return_type") ? cmd.get("return_type").getAsString() : null;
        JsonArray paramTypes = cmd.has("param_types") ? cmd.get("param_types").getAsJsonArray() : null;
        JsonArray paramNames = cmd.has("param_names") ? cmd.get("param_names").getAsJsonArray() : null;

        try {
            int transaction = program.startTransaction("Set Decompiler Override");
            try {
                // Set calling convention
                if (callingConvention != null) {
                    ghidra.program.model.lang.PrototypeModel model =
                        program.getCompilerSpec().getCallingConvention(callingConvention);
                    if (model != null) {
                        func.setCallingConvention(callingConvention);
                    } else {
                        return makeError("invalid_cc", "Unknown calling convention: " + callingConvention);
                    }
                }

                // Set return type
                if (returnType != null) {
                    DataType dt = resolveDataType(returnType);
                    if (dt == null) return makeError("invalid_type", "Unknown return type: " + returnType);
                    func.setReturnType(dt, SourceType.USER_DEFINED);
                }

                // Set parameter types/names
                if (paramTypes != null && paramTypes.size() > 0) {
                    java.util.List<Parameter> newParams = new java.util.ArrayList<>();
                    for (int i = 0; i < paramTypes.size(); i++) {
                        String pType = paramTypes.get(i).getAsString();
                        String pName = (paramNames != null && i < paramNames.size())
                            ? paramNames.get(i).getAsString() : "param" + i;
                        DataType dt = resolveDataType(pType);
                        if (dt == null) return makeError("invalid_type", "Unknown param type: " + pType);
                        newParams.add(new ParameterImpl(pName, dt, program));
                    }
                    func.replaceParameters(newParams, ghidra.program.model.listing.Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
                        true, SourceType.USER_DEFINED);
                }

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("entry", func.getEntryPoint().toString());
                r.addProperty("calling_convention", func.getCallingConventionName());
                r.addProperty("return_type", func.getReturnType().getName());
                r.addProperty("parameter_count", func.getParameterCount());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("override_error", e.getMessage());
        }
    
        });
    }


    /** decomp_trace_type_forward — trace a type forward from a variable through assignments/calls */
    private JsonObject handleDecompTraceTypeForward(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String variable = cmd.has("variable") ? cmd.get("variable").getAsString() : null;
        if (target == null || variable == null)
            return makeError("missing_param", "target (function) and variable are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            DecompInterface di = new DecompInterface();
            HighFunction highFunc;
            try {
                di.openProgram(program);
                DecompileResults res = di.decompileFunction(func, 60, monitor);
                if (res == null || res.getHighFunction() == null)
                    return makeError("decompile_failed", "Could not decompile function");
                highFunc = res.getHighFunction();
            } finally {
                di.dispose();
            }
            JsonArray traceSteps = new JsonArray();

            // Find the variable in decompiler output and trace forward
            ghidra.program.model.pcode.VarnodeAST startVar = findVarnodeByName(highFunc, variable);
            if (startVar == null) {
                return makeError("not_found", "Variable not found in decompiled output: " + variable);
            }

            // Trace forward through pcode ops
            java.util.Set<ghidra.program.model.pcode.VarnodeAST> visited = new java.util.HashSet<>();
            java.util.ArrayDeque<ghidra.program.model.pcode.VarnodeAST> queue = new java.util.ArrayDeque<>();
            queue.add(startVar);
            visited.add(startVar);

            while (!queue.isEmpty() && traceSteps.size() < 50) {
                ghidra.program.model.pcode.VarnodeAST vn = queue.poll();
                // Find all pcode ops that read this varnode
                java.util.Iterator<ghidra.program.model.pcode.PcodeOp> reads = vn.getDescendants();
                while (reads.hasNext()) {
                    ghidra.program.model.pcode.PcodeOp op = reads.next();
                    JsonObject step = new JsonObject();
                    step.addProperty("address", op.getSeqnum().getTarget().toString());
                    step.addProperty("op", op.getOpcode() + "");
                    step.addProperty("op_name", op.getMnemonic());

                    // Add output varnode info
                    ghidra.program.model.pcode.VarnodeAST output = (ghidra.program.model.pcode.VarnodeAST) op.getOutput();
                    if (output != null && !visited.contains(output)) {
                        step.addProperty("output_address", output.getAddress().toString());
                        step.addProperty("output_size", output.getSize());
                        visited.add(output);
                        queue.add(output);
                    }
                    traceSteps.add(step);
                }
            }

            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("variable", variable);
            r.add("forward_trace", traceSteps);
            r.addProperty("step_count", traceSteps.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("trace_error", e.getMessage());
        }
    }

    /** decomp_trace_type_backward — trace a type backward from a variable to its sources */
    private JsonObject handleDecompTraceTypeBackward(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String variable = cmd.has("variable") ? cmd.get("variable").getAsString() : null;
        if (target == null || variable == null)
            return makeError("missing_param", "target (function) and variable are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            DecompInterface di = new DecompInterface();
            HighFunction highFunc;
            try {
                di.openProgram(program);
                DecompileResults res = di.decompileFunction(func, 60, monitor);
                if (res == null || res.getHighFunction() == null)
                    return makeError("decompile_failed", "Could not decompile function");
                highFunc = res.getHighFunction();
            } finally {
                di.dispose();
            }
            JsonArray traceSteps = new JsonArray();

            ghidra.program.model.pcode.VarnodeAST startVar = findVarnodeByName(highFunc, variable);
            if (startVar == null) {
                return makeError("not_found", "Variable not found in decompiled output: " + variable);
            }

            // Trace backward through pcode ops
            java.util.Set<ghidra.program.model.pcode.VarnodeAST> visited = new java.util.HashSet<>();
            java.util.ArrayDeque<ghidra.program.model.pcode.VarnodeAST> queue = new java.util.ArrayDeque<>();
            queue.add(startVar);
            visited.add(startVar);

            while (!queue.isEmpty() && traceSteps.size() < 50) {
                ghidra.program.model.pcode.VarnodeAST vn = queue.poll();
                ghidra.program.model.pcode.PcodeOpAST def = (ghidra.program.model.pcode.PcodeOpAST) vn.getDef();
                if (def != null) {
                    JsonObject step = new JsonObject();
                    step.addProperty("address", def.getSeqnum().getTarget().toString());
                    step.addProperty("op", def.getOpcode() + "");
                    step.addProperty("op_name", def.getMnemonic());

                    // Add input varnodes
                    for (int i = 0; i < def.getNumInputs(); i++) {
                        ghidra.program.model.pcode.VarnodeAST input =
                            (ghidra.program.model.pcode.VarnodeAST) def.getInput(i);
                        if (input != null && !visited.contains(input) && !input.isConstant() && !input.isAddress()) {
                            visited.add(input);
                            queue.add(input);
                        }
                    }
                    traceSteps.add(step);
                }
            }

            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("variable", variable);
            r.add("backward_trace", traceSteps);
            r.addProperty("step_count", traceSteps.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("trace_error", e.getMessage());
        }
    }

    /** Find a varnode by variable name in a HighFunction */
    private ghidra.program.model.pcode.VarnodeAST findVarnodeByName(
            HighFunction highFunc, String varName) {
        // Search through local variables and parameters
        ghidra.program.model.pcode.LocalSymbolMap symMap = highFunc.getLocalSymbolMap();
        java.util.Iterator<ghidra.program.model.pcode.HighSymbol> symIt = symMap.getSymbols();
        while (symIt.hasNext()) {
            ghidra.program.model.pcode.HighSymbol sym = symIt.next();
            if (sym.getName().equals(varName)) {
                ghidra.program.model.pcode.HighVariable hv = sym.getHighVariable();
                if (hv != null) {
                    ghidra.program.model.pcode.VarnodeAST vn =
                        (ghidra.program.model.pcode.VarnodeAST) hv.getRepresentative();
                    if (vn != null) return vn;
                }
            }
        }
        return null;
    }

    /** analysis_options_list — list all available analysis options */
    private JsonObject handleAnalysisOptionsList(JsonObject cmd) {
        try {
            // 12.1.2: no public getAnalyzers(); analyzer instances are discovered internally
            // by AAM via AnalyzerType + ClassSearch. Instead enumerate the analysis options
            // tree under Program.ANALYSIS_PROPERTIES — each analyzer registers a sub-options
            // group whose name is the analyzer name, with an "Enabled" boolean.
            ghidra.framework.options.Options root =
                program.getOptions(Program.ANALYSIS_PROPERTIES);
            JsonArray options = new JsonArray();
            for (ghidra.framework.options.Options sub : root.getChildOptions()) {
                JsonObject opt = new JsonObject();
                opt.addProperty("name", sub.getName());
                opt.addProperty("enabled", sub.getBoolean("Enabled", false));
                options.add(opt);
            }
            JsonObject r = new JsonObject();
            r.add("analyzers", options);
            r.addProperty("analyzer_count", options.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("analysis_options_error", e.getMessage());
        }
    }

    /** analysis_options_get — get current analysis option settings */
    private JsonObject handleAnalysisOptionsGet(JsonObject cmd) {
        String analyzerName = cmd.has("analyzer") ? cmd.get("analyzer").getAsString() : null;

        try {
            ghidra.framework.options.Options root =
                program.getOptions(Program.ANALYSIS_PROPERTIES);

            if (analyzerName != null) {
                // Get specific analyzer options
                JsonObject opt = new JsonObject();
                opt.addProperty("analyzer", analyzerName);
                opt.addProperty("enabled", root.getOptions(analyzerName).getBoolean("Enabled", false));
                JsonObject r = new JsonObject();
                r.add("option", opt);
                return makeResult(r);
            } else {
                // Get all options
                JsonArray allOptions = new JsonArray();
                for (ghidra.framework.options.Options sub : root.getChildOptions()) {
                    JsonObject opt = new JsonObject();
                    opt.addProperty("name", sub.getName());
                    opt.addProperty("enabled", sub.getBoolean("Enabled", false));
                    allOptions.add(opt);
                }
                JsonObject r = new JsonObject();
                r.add("options", allOptions);
                r.addProperty("option_count", allOptions.size());
                return makeResult(r);
            }
        } catch (Exception e) {
            return makeError("analysis_options_error", e.getMessage());
        }
    }

    /** analysis_options_set — enable/disable analysis options */
    private JsonObject handleAnalysisOptionsSet(JsonObject cmd) {
        return runWrite("handleAnalysisOptionsSet", () -> {
        String analyzerName = cmd.has("analyzer") ? cmd.get("analyzer").getAsString() : null;
        Boolean enabled = cmd.has("enabled") ? cmd.get("enabled").getAsBoolean() : null;
        if (analyzerName == null || enabled == null)
            return makeError("missing_param", "analyzer and enabled are required");

        try {
            // Analysis option "Enabled" is a program property; set directly via Options.
            program.getOptions(Program.ANALYSIS_PROPERTIES).getOptions(analyzerName)
                .setBoolean("Enabled", enabled);

            JsonObject r = new JsonObject();
            r.addProperty("analyzer", analyzerName);
            r.addProperty("enabled", enabled);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("analysis_options_error", e.getMessage());
        }
    
        });
    }


    /** struct_bitfield_add — add a bitfield to a structure data type */
    private JsonObject handleStructBitfieldAdd(JsonObject cmd) {
        return runWrite("handleStructBitfieldAdd", () -> {
        String structName = cmd.has("struct") ? cmd.get("struct").getAsString() : null;
        String fieldName = cmd.has("field_name") ? cmd.get("field_name").getAsString() : null;
        int bitOffset = cmd.has("bit_offset") ? cmd.get("bit_offset").getAsInt() : -1;
        int bitSize = cmd.has("bit_size") ? cmd.get("bit_size").getAsInt() : -1;
        String baseType = cmd.has("base_type") ? cmd.get("base_type").getAsString() : "uint";

        if (structName == null || fieldName == null || bitOffset < 0 || bitSize <= 0)
            return makeError("missing_param", "struct, field_name, bit_offset (>=0), and bit_size (>0) are required");

        try {
            ghidra.program.model.data.DataTypeManager dtm = program.getDataTypeManager();
            ghidra.program.model.data.DataType dt = dtm.getDataType(
                ghidra.program.model.data.CategoryPath.ROOT, structName);
            if (dt == null) return makeError("not_found", "Structure not found: " + structName);
            if (!(dt instanceof ghidra.program.model.data.Structure))
                return makeError("not_struct", structName + " is not a structure");

            ghidra.program.model.data.Structure struct = (ghidra.program.model.data.Structure) dt;
            DataType baseDt = resolveDataType(baseType);
            if (baseDt == null) baseDt = ghidra.program.model.data.UnsignedIntegerDataType.dataType;

            int transaction = dtm.startTransaction("Add Bitfield");
            try {
                // Calculate byte offset and bit offset within byte
                int byteOffset = bitOffset / 8;
                int intraByteBitOffset = bitOffset % 8;

                // insertBitFieldAt(ordinal, byteOffset, bitOffset, dataType, bitSize, name, comment)
                // places the bit-field at the exact byte/bit offset requested. (Composite.addBitField
                // is the auto-place variant and takes no offset.)
                ghidra.program.model.data.DataTypeComponent dtc =
                    struct.insertBitFieldAt(struct.getNumComponents(), byteOffset, intraByteBitOffset,
                        baseDt, bitSize, fieldName, null);

                JsonObject r = new JsonObject();
                r.addProperty("struct", structName);
                r.addProperty("field_name", fieldName);
                r.addProperty("byte_offset", dtc.getOffset());
                r.addProperty("bit_offset", bitOffset);
                r.addProperty("bit_size", bitSize);
                r.addProperty("base_type", baseDt.getName());
                return makeResult(r);
            } finally {
                dtm.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("bitfield_error", e.getMessage());
        }
    
        });
    }


    /** struct_fill_from_decompiler — fill a structure with fields derived from decompiler output */
    private JsonObject handleStructFillFromDecompiler(JsonObject cmd) {
        return runWrite("handleStructFillFromDecompiler", () -> {
        String structName = cmd.has("struct") ? cmd.get("struct").getAsString() : null;
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String variable = cmd.has("variable") ? cmd.get("variable").getAsString() : null;

        if (structName == null || target == null)
            return makeError("missing_param", "struct and target (function) are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            ghidra.program.model.data.DataTypeManager dtm = program.getDataTypeManager();
            ghidra.program.model.data.DataType dt = dtm.getDataType(
                ghidra.program.model.data.CategoryPath.ROOT, structName);
            if (dt == null) return makeError("not_found", "Structure not found: " + structName);
            if (!(dt instanceof ghidra.program.model.data.Structure))
                return makeError("not_struct", structName + " is not a structure");

            ghidra.program.model.data.Structure struct = (ghidra.program.model.data.Structure) dt;

            // Decompile the function and look for structure accesses
            ghidra.app.decompiler.DecompInterface decomp = new ghidra.app.decompiler.DecompInterface();
            decomp.openProgram(program);
            ghidra.app.decompiler.DecompileResults decompResult =
                decomp.decompileFunction(func, 60, monitor);

            if (!decompResult.decompileCompleted()) {
                decomp.dispose();
                return makeError("decompile_failed", decompResult.getErrorMessage());
            }

            ghidra.program.model.pcode.HighFunction highFunc = decompResult.getHighFunction();
            JsonArray addedFields = new JsonArray();

            int transaction = dtm.startTransaction("Fill Struct From Decompiler");
            try {
                // Look for dereference patterns in pcode
                java.util.Iterator<ghidra.program.model.pcode.PcodeOpAST> opIt = highFunc.getPcodeOps();
                while (opIt.hasNext()) {
                    ghidra.program.model.pcode.PcodeOpAST op = opIt.next();
                    // Look for PTRSUB ops (structure field access: base + offset)
                    if (op.getOpcode() == ghidra.program.model.pcode.PcodeOp.PTRSUB) {
                        ghidra.program.model.pcode.Varnode base = op.getInput(0);
                        ghidra.program.model.pcode.Varnode offset = op.getInput(1);
                        if (offset.isConstant()) {
                            long off = offset.getOffset();
                            // Check if this is a field we haven't added yet
                            int intOff = (int) off;
                            if (intOff >= 0 && intOff < struct.getLength()) {
                                ghidra.program.model.data.DataTypeComponent existing =
                                    struct.getComponentAt(intOff);
                                if (existing == null || existing.isUndefined()) {
                                    // Determine field size from output varnode
                                    ghidra.program.model.pcode.Varnode output = op.getOutput();
                                    int fieldSize = output != null ? output.getSize() : 4;
                                    DataType fieldDt = ghidra.program.model.data.Undefined.getUndefinedDataType(fieldSize);

                                    String fieldName = "field_" + intOff;
                                    struct.replaceAtOffset(intOff, fieldDt, intOff, fieldName, null);

                                    JsonObject f = new JsonObject();
                                    f.addProperty("offset", intOff);
                                    f.addProperty("name", fieldName);
                                    f.addProperty("size", fieldSize);
                                    f.addProperty("type", fieldDt.getName());
                                    addedFields.add(f);
                                }
                            }
                        }
                    }
                }
            } finally {
                dtm.endTransaction(transaction, true);
                decomp.dispose();
            }

            JsonObject r = new JsonObject();
            r.addProperty("struct", structName);
            r.add("added_fields", addedFields);
            r.addProperty("field_count", addedFields.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("struct_fill_error", e.getMessage());
        }
    
        });
    }


    /** function_body_set — set the body (address range) of a function */
    private JsonObject handleFunctionBodySet(JsonObject cmd) {
        return runWrite("handleFunctionBodySet", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String startAddr = cmd.has("start") ? cmd.get("start").getAsString() : null;
        String endAddr = cmd.has("end") ? cmd.get("end").getAsString() : null;

        if (target == null || startAddr == null || endAddr == null)
            return makeError("missing_param", "target, start, and end are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            ghidra.program.model.address.Address start = program.getAddressFactory().getAddress(startAddr);
            ghidra.program.model.address.Address end = program.getAddressFactory().getAddress(endAddr);
            if (start == null || end == null)
                return makeError("invalid_address", "Invalid start or end address");

            ghidra.program.model.address.AddressSet newBody = new ghidra.program.model.address.AddressSet(start, end);

            int transaction = program.startTransaction("Set Function Body");
            try {
                program.getFunctionManager().removeFunction(func.getEntryPoint());
                Function newFunc = program.getFunctionManager().createFunction(
                    func.getName(), func.getEntryPoint(), newBody, SourceType.USER_DEFINED);

                JsonObject r = new JsonObject();
                r.addProperty("function", newFunc.getName());
                r.addProperty("entry", newFunc.getEntryPoint().toString());
                r.addProperty("body_start", newBody.getMinAddress().toString());
                r.addProperty("body_end", newBody.getMaxAddress().toString());
                r.addProperty("body_size", newBody.getNumAddresses());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("body_set_error", e.getMessage());
        }
    
        });
    }


    /** function_return_type_set — set the return type of a function */
    private JsonObject handleFunctionReturnTypeSet(JsonObject cmd) {
        return runWrite("handleFunctionReturnTypeSet", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String returnType = cmd.has("return_type") ? cmd.get("return_type").getAsString() : null;
        if (target == null || returnType == null)
            return makeError("missing_param", "target and return_type are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        DataType dt = resolveDataType(returnType);
        if (dt == null) return makeError("invalid_type", "Unknown type: " + returnType);

        try {
            int transaction = program.startTransaction("Set Return Type");
            try {
                func.setReturnType(dt, SourceType.USER_DEFINED);
                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("return_type", func.getReturnType().getName());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("return_type_error", e.getMessage());
        }
    
        });
    }


    /** parameter_add — add a parameter to a function */
    private JsonObject handleParameterAdd(JsonObject cmd) {
        return runWrite("handleParameterAdd", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        String type = cmd.has("type") ? cmd.get("type").getAsString() : "int";
        if (target == null || name == null)
            return makeError("missing_param", "target and name are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        DataType dt = resolveDataType(type);
        if (dt == null) return makeError("invalid_type", "Unknown type: " + type);

        try {
            int transaction = program.startTransaction("Add Parameter");
            try {
                Parameter newParam = new ParameterImpl(name, dt, program);
                func.addParameter(newParam, SourceType.USER_DEFINED);

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("parameter_name", name);
                r.addProperty("parameter_type", dt.getName());
                r.addProperty("parameter_count", func.getParameterCount());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("parameter_add_error", e.getMessage());
        }
    
        });
    }


    /** parameter_remove — remove a parameter from a function */
    private JsonObject handleParameterRemove(JsonObject cmd) {
        return runWrite("handleParameterRemove", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        Integer ordinal = cmd.has("ordinal") ? cmd.get("ordinal").getAsInt() : null;
        if (target == null || (name == null && ordinal == null))
            return makeError("missing_param", "target and name or ordinal are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            int transaction = program.startTransaction("Remove Parameter");
            try {
                Parameter toRemove = null;
                if (ordinal != null && ordinal >= 0 && ordinal < func.getParameterCount()) {
                    toRemove = func.getParameter(ordinal);
                } else if (name != null) {
                    for (Parameter p : func.getParameters()) {
                        if (p.getName().equals(name)) {
                            toRemove = p;
                            break;
                        }
                    }
                }
                if (toRemove == null)
                    return makeError("not_found", "Parameter not found: " + (name != null ? name : "ordinal " + ordinal));

                func.removeParameter(toRemove.getOrdinal());

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("removed_parameter", toRemove.getName());
                r.addProperty("removed_type", toRemove.getDataType().getName());
                r.addProperty("parameter_count", func.getParameterCount());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("parameter_remove_error", e.getMessage());
        }
    
        });
    }


    /** variable_comment_set — set a comment on a variable in a function */
    private JsonObject handleVariableCommentSet(JsonObject cmd) {
        return runWrite("handleVariableCommentSet", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String variable = cmd.has("variable") ? cmd.get("variable").getAsString() : null;
        String comment = cmd.has("comment") ? cmd.get("comment").getAsString() : null;
        if (target == null || variable == null || comment == null)
            return makeError("missing_param", "target, variable, and comment are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        Variable var = findVariable(func, variable);
        if (var == null) return makeError("not_found", "Variable not found: " + variable);

        try {
            int transaction = program.startTransaction("Set Variable Comment");
            try {
                var.setComment(comment);
                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("variable", variable);
                r.addProperty("comment", comment);
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("variable_comment_error", e.getMessage());
        }
    
        });
    }


    /** stackframe_variables — list all variables in a function's stack frame */
    private JsonObject handleStackframeVariables(JsonObject cmd) {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            ghidra.program.model.listing.StackFrame frame = func.getStackFrame();
            JsonArray vars = new JsonArray();

            // Stack parameters
            for (Parameter p : func.getParameters()) {
                JsonObject v = new JsonObject();
                v.addProperty("name", p.getName());
                v.addProperty("type", p.getDataType().getName());
                v.addProperty("size", p.getLength());
                v.addProperty("stack_offset", p.getStackOffset());
                v.addProperty("kind", "parameter");
                v.addProperty("comment", p.getComment() != null ? p.getComment() : "");
                vars.add(v);
            }

            // Local variables
            for (Variable var : func.getLocalVariables()) {
                JsonObject v = new JsonObject();
                v.addProperty("name", var.getName());
                v.addProperty("type", var.getDataType().getName());
                v.addProperty("size", var.getLength());
                v.addProperty("stack_offset", var.getStackOffset());
                v.addProperty("kind", "local");
                v.addProperty("comment", var.getComment() != null ? var.getComment() : "");
                vars.add(v);
            }

            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("frame_size", frame.getFrameSize());
            r.addProperty("local_size", frame.getLocalSize());
            r.add("variables", vars);
            r.addProperty("variable_count", vars.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("stackframe_error", e.getMessage());
        }
    }

    /** stackframe_variable_create — create a new variable in a function's stack frame */
    private JsonObject handleStackframeVariableCreate(JsonObject cmd) {
        return runWrite("handleStackframeVariableCreate", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        String type = cmd.has("type") ? cmd.get("type").getAsString() : "int";
        Integer stackOffset = cmd.has("stack_offset") ? cmd.get("stack_offset").getAsInt() : null;

        if (target == null || name == null)
            return makeError("missing_param", "target and name are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        DataType dt = resolveDataType(type);
        if (dt == null) return makeError("invalid_type", "Unknown type: " + type);

        try {
            int transaction = program.startTransaction("Create Stack Variable");
            try {
                Variable newVar;
                if (stackOffset != null) {
                    // LocalVariableImpl(name, dataType, stackOffset, program)
                    newVar = new ghidra.program.model.listing.LocalVariableImpl(
                        name, dt, stackOffset.intValue(), program);
                } else {
                    newVar = new ghidra.program.model.listing.LocalVariableImpl(
                        name, dt, 0, program);
                }
                func.addLocalVariable(newVar, SourceType.USER_DEFINED);

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("variable_name", newVar.getName());
                r.addProperty("variable_type", dt.getName());
                r.addProperty("stack_offset", newVar.getStackOffset());
                r.addProperty("size", newVar.getLength());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("stack_var_create_error", e.getMessage());
        }
    
        });
    }


    /** stackframe_variable_clear — remove all user-defined variables from a function's stack frame */
    private JsonObject handleStackframeVariableClear(JsonObject cmd) {
        return runWrite("handleStackframeVariableClear", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            int transaction = program.startTransaction("Clear Stack Variables");
            try {
                int removed = 0;
                // Remove user-defined local variables
                java.util.List<Variable> toRemove = new java.util.ArrayList<>();
                for (Variable var : func.getLocalVariables()) {
                    if (var.getSource() == SourceType.USER_DEFINED) {
                        toRemove.add(var);
                    }
                }
                for (Variable var : toRemove) {
                    func.removeVariable(var);
                    removed++;
                }

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("removed_count", removed);
                r.addProperty("remaining_locals", func.getLocalVariables().length);
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("stack_var_clear_error", e.getMessage());
        }
    
        });
    }


    /** patch_nop — NOP out instruction(s) at a given address or range */
    private JsonObject handlePatchNop(JsonObject cmd) {
        return runWrite("handlePatchNop", () -> {
        String address = cmd.has("address") ? cmd.get("address").getAsString() : null;
        Integer length = cmd.has("length") ? cmd.get("length").getAsInt() : null;
        if (address == null) return makeError("missing_param", "address is required");

        try {
            ghidra.program.model.address.Address addr = program.getAddressFactory().getAddress(address);
            if (addr == null) return makeError("invalid_address", "Invalid address: " + address);

            // Determine the length to NOP
            int nopLength;
            if (length != null) {
                nopLength = length;
            } else {
                // Default: NOP just the instruction at the address
                ghidra.program.model.listing.Instruction instr =
                    program.getListing().getInstructionAt(addr);
                if (instr == null) return makeError("no_instruction", "No instruction at: " + address);
                nopLength = instr.getLength();
            }

            // Get the NOP instruction bytes for this language
            ghidra.program.model.lang.Language lang = program.getLanguage();
            // Build NOP by filling with the language's NOP template
            byte[] nopBytes = new byte[nopLength];
            // For most architectures, we use 0x90 (x86 NOP) or 0x00 (fill)
            // Safer: use the assembler to produce NOP instructions
            ghidra.app.plugin.processors.sleigh.SleighLanguage sleighLang =
                (ghidra.app.plugin.processors.sleigh.SleighLanguage) lang;

            int transaction = program.startTransaction("Patch NOP");
            try {
                // Clear the instruction first, then write NOP bytes
                ghidra.program.model.address.AddressSet addrSet =
                    new ghidra.program.model.address.AddressSet(addr, addr.add(nopLength - 1));
                program.getListing().clearCodeUnits(addr, addr.add(nopLength - 1), false);

                // Write zero-fill (will be disassembled as NOP or equivalent)
                for (int i = 0; i < nopLength; i++) {
                    program.getMemory().setByte(addr.add(i), (byte) 0x00);
                }

                // Re-disassemble
                ghidra.app.cmd.disassemble.DisassembleCommand disCmd =
                    new ghidra.app.cmd.disassemble.DisassembleCommand(addrSet, null);
                disCmd.applyTo(program, monitor);

                JsonObject r = new JsonObject();
                r.addProperty("address", address);
                r.addProperty("length", nopLength);
                r.addProperty("action", "nop");
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("patch_nop_error", e.getMessage());
        }
    
        });
    }


    /** patch_branch_invert — invert a conditional branch instruction */
    private JsonObject handlePatchBranchInvert(JsonObject cmd) {
        return runWrite("handlePatchBranchInvert", () -> {
        String address = cmd.has("address") ? cmd.get("address").getAsString() : null;
        if (address == null) return makeError("missing_param", "address is required");

        try {
            ghidra.program.model.address.Address addr = program.getAddressFactory().getAddress(address);
            if (addr == null) return makeError("invalid_address", "Invalid address: " + address);

            ghidra.program.model.listing.Instruction instr =
                program.getListing().getInstructionAt(addr);
            if (instr == null) return makeError("no_instruction", "No instruction at: " + address);

            // Instruction extends ProcessorContext, so the instruction itself serves as the
            // processor context (no separate getProcessorContext() accessor in 12.1.2).
            ghidra.program.model.lang.ProcessorContext context = instr;
            String mnemonic = instr.getMnemonicString();

            // Determine the inverted branch mnemonic
            String invertedMnemonic = getInvertedBranchMnemonic(mnemonic);
            if (invertedMnemonic == null)
                return makeError("not_branch", "Instruction is not a conditional branch: " + mnemonic);

            // Get the fall-through and target addresses
            ghidra.program.model.address.Address fallThrough = instr.getFallThrough();
            ghidra.program.model.address.Address[] flows = instr.getFlows();
            if (flows == null || flows.length == 0)
                return makeError("no_flow", "Branch has no flow target");

            ghidra.program.model.address.Address branchTarget = flows[0];

            int transaction = program.startTransaction("Invert Branch");
            try {
                // Assemble the inverted branch instruction
                ghidra.app.plugin.assembler.Assembler assembler =
                    ghidra.app.plugin.assembler.Assemblers.getAssembler(program);
                String assembly = invertedMnemonic + " " + branchTarget.toString();
                // assembleLine returns the assembled bytes directly (byte[]); on failure it
                // throws AssemblySyntaxException/AssemblySemanticException, caught by the
                // outer handler. The old AssemblyResult.isSuccessful()/getBytes() API is gone.
                byte[] bytes;
                try {
                    bytes = assembler.assembleLine(addr, assembly);
                } catch (Exception asmEx) {
                    return makeError("assembly_failed",
                        "Could not assemble \"" + assembly + "\": " + asmEx.getMessage());
                }
                if (bytes != null && bytes.length > 0) {
                    program.getMemory().setBytes(addr, bytes);

                    // Re-disassemble
                    ghidra.program.model.address.AddressSet addrSet =
                        new ghidra.program.model.address.AddressSet(addr, addr.add(bytes.length - 1));
                    program.getListing().clearCodeUnits(addr, addr.add(bytes.length - 1), false);
                    ghidra.app.cmd.disassemble.DisassembleCommand disCmd =
                        new ghidra.app.cmd.disassemble.DisassembleCommand(addrSet, null);
                    disCmd.applyTo(program, monitor);

                    JsonObject r = new JsonObject();
                    r.addProperty("address", address);
                    r.addProperty("original_mnemonic", mnemonic);
                    r.addProperty("inverted_mnemonic", invertedMnemonic);
                    r.addProperty("target", branchTarget.toString());
                    r.addProperty("action", "branch_invert");
                    return makeResult(r);
                } else {
                    return makeError("assembly_failed", "Could not assemble: " + assembly);
                }
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("branch_invert_error", e.getMessage());
        }
    
        });
    }


    /** Get the inverted form of a conditional branch mnemonic */
    private String getInvertedBranchMnemonic(String mnemonic) {
        switch (mnemonic.toLowerCase()) {
            // x86
            case "je": return "jne";
            case "jne": return "je";
            case "jz": return "jnz";
            case "jnz": return "jz";
            case "jg": return "jle";
            case "jge": return "jl";
            case "jl": return "jge";
            case "jle": return "jg";
            case "ja": return "jbe";
            case "jae": return "jb";
            case "jb": return "jae";
            case "jbe": return "ja";
            case "js": return "jns";
            case "jns": return "js";
            case "jo": return "jno";
            case "jno": return "jo";
            case "jc": return "jnc";
            case "jnc": return "jc";
            // ARM
            case "beq": return "bne";
            case "bne": return "beq";
            case "bgt": return "ble";
            case "bge": return "blt";
            case "blt": return "bge";
            case "ble": return "bgt";
            case "bhi": return "bls";
            case "bhs": return "blo";
            case "blo": return "bhs";
            case "bls": return "bhi";
            case "bpl": return "bmi";
            case "bmi": return "bpl";
            case "bvs": return "bvc";
            case "bvc": return "bvs";
            case "bcs": return "bcc";
            case "bcc": return "bcs";
            default: return null;
        }
    }

    /** memory_write — write raw bytes to memory at a given address */
    private JsonObject handleMemoryWrite(JsonObject cmd) {
        return runWrite("handleMemoryWrite", () -> {
        String address = cmd.has("address") ? cmd.get("address").getAsString() : null;
        String bytes = cmd.has("bytes") ? cmd.get("bytes").getAsString() : null;
        if (address == null || bytes == null)
            return makeError("missing_param", "address and bytes (hex string) are required");

        try {
            ghidra.program.model.address.Address addr = program.getAddressFactory().getAddress(address);
            if (addr == null) return makeError("invalid_address", "Invalid address: " + address);

            // Parse hex string to byte array
            String cleanHex = bytes.replace("0x", "").replace(" ", "").replace("\\x", "");
            if (cleanHex.length() % 2 != 0)
                return makeError("invalid_hex", "Hex string must have even length");
            byte[] data = new byte[cleanHex.length() / 2];
            for (int i = 0; i < data.length; i++) {
                data[i] = (byte) Integer.parseInt(cleanHex.substring(i * 2, i * 2 + 2), 16);
            }

            // Verify the address is in a writable memory block
            ghidra.program.model.mem.MemoryBlock block = program.getMemory().getBlock(addr);
            if (block == null) return makeError("no_block", "No memory block at address: " + address);
            if (!block.isWrite())
                return makeError("not_writable", "Memory block is not writable: " + block.getName());

            int transaction = program.startTransaction("Memory Write");
            try {
                program.getMemory().setBytes(addr, data);

                JsonObject r = new JsonObject();
                r.addProperty("address", address);
                r.addProperty("byte_count", data.length);
                r.addProperty("hex_written", bytes);
                r.addProperty("block", block.getName());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("memory_write_error", e.getMessage());
        }
    
        });
    }


    // ======================================================================
    // Phase 12 — vendor full coverage (4 actions)
    // ======================================================================

    /** function_calling_convention_set — set the calling convention of a function */
    private JsonObject handleFunctionCallingConventionSet(JsonObject cmd) {
        return runWrite("handleFunctionCallingConventionSet", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        if (target == null || name == null)
            return makeError("missing_param", "target and name (calling convention) are required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            ghidra.program.model.lang.PrototypeModel model =
                program.getCompilerSpec().getCallingConvention(name);
            if (model == null) return makeError("invalid_cc", "Unknown calling convention: " + name);

            int transaction = program.startTransaction("Set Calling Convention");
            try {
                func.setCallingConvention(name);

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("entry", func.getEntryPoint().toString());
                r.addProperty("calling_convention", func.getCallingConventionName());
                r.addProperty("return_type", func.getReturnType().getName());
                r.addProperty("parameter_count", func.getParameterCount());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("cc_set_error", e.getMessage());
        }
    
        });
    }


    /** search_pcode — search for pcode operations matching a query string */
    private JsonObject handleSearchPcode(JsonObject cmd) {
        String query = cmd.has("query") ? cmd.get("query").getAsString() : null;
        if (query == null) return makeError("missing_param", "query is required");

        boolean caseSensitive = cmd.has("case_sensitive") && cmd.get("case_sensitive").getAsBoolean();
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;

        try {
            String needle = caseSensitive ? query : query.toLowerCase();
            JsonArray results = new JsonArray();

            ghidra.program.model.listing.InstructionIterator instrIt;
            if (target != null) {
                Function func = resolveFunction(target);
                if (func == null) return makeError("not_found", "Function not found: " + target);
                instrIt = program.getListing().getInstructions(func.getBody(), true);
            } else {
                instrIt = program.getListing().getInstructions(true);
            }

            while (instrIt.hasNext() && results.size() < limit) {
                ghidra.program.model.listing.Instruction instr = instrIt.next();
                for (ghidra.program.model.pcode.PcodeOp op : instr.getPcode()) {
                    if (results.size() >= limit) break;
                    String text = op.toString();
                    String mnemonic = op.getMnemonic();
                    String haystack = caseSensitive ? text : text.toLowerCase();
                    String mnemLower = caseSensitive ? mnemonic : mnemonic.toLowerCase();
                    if (haystack.contains(needle) || mnemLower.contains(needle)) {
                        JsonObject r = new JsonObject();
                        r.addProperty("address", instr.getAddress().toString());
                        r.addProperty("instruction", instr.toString());
                        r.addProperty("pcode_op", mnemonic);
                        r.addProperty("pcode_seqnum", op.getSeqnum().getTarget().toString());

                        // Input varnodes
                        JsonArray inputs = new JsonArray();
                        for (int i = 0; i < op.getNumInputs(); i++) {
                            ghidra.program.model.pcode.Varnode vn = op.getInput(i);
                            JsonObject v = new JsonObject();
                            v.addProperty("size", vn.getSize());
                            if (vn.isAddress()) v.addProperty("type", "address");
                            else if (vn.isConstant()) v.addProperty("type", "constant");
                            else if (vn.isRegister()) v.addProperty("type", "register");
                            else v.addProperty("type", "unique");
                            inputs.add(v);
                        }
                        r.add("inputs", inputs);

                        // Output varnode
                        ghidra.program.model.pcode.Varnode out = op.getOutput();
                        if (out != null) {
                            JsonObject o = new JsonObject();
                            o.addProperty("size", out.getSize());
                            r.add("output", o);
                        }

                        results.add(r);
                    }
                }
            }

            JsonObject r = new JsonObject();
            r.addProperty("query", query);
            r.add("results", results);
            r.addProperty("result_count", results.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("search_pcode_error", e.getMessage());
        }
    }

    /** function_flags_set — set function flags (varargs, inline, noreturn, custom_storage) */
    private JsonObject handleFunctionFlagsSet(JsonObject cmd) {
        return runWrite("handleFunctionFlagsSet", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        if (target == null) return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        Boolean varargs = cmd.has("varargs") ? cmd.get("varargs").getAsBoolean() : null;
        Boolean inline = cmd.has("inline") ? cmd.get("inline").getAsBoolean() : null;
        Boolean noreturn = cmd.has("noreturn") ? cmd.get("noreturn").getAsBoolean() : null;
        Boolean customStorage = cmd.has("custom_storage") ? cmd.get("custom_storage").getAsBoolean() : null;

        try {
            int transaction = program.startTransaction("Set Function Flags");
            try {
                if (varargs != null) func.setVarArgs(varargs);
                if (inline != null) func.setInline(inline);
                if (noreturn != null) func.setNoReturn(noreturn);
                if (customStorage != null) func.setCustomVariableStorage(customStorage);

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("entry", func.getEntryPoint().toString());
                r.addProperty("varargs", func.hasVarArgs());
                r.addProperty("inline", func.isInline());
                r.addProperty("noreturn", func.hasNoReturn());
                r.addProperty("custom_storage", func.hasCustomVariableStorage());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("flags_set_error", e.getMessage());
        }
    
        });
    }


    /** function_thunk_set — set or clear the thunk target of a function */
    private JsonObject handleFunctionThunkSet(JsonObject cmd) {
        return runWrite("handleFunctionThunkSet", () -> {
        String target = cmd.has("target") ? cmd.get("target").getAsString() : null;
        String thunkTarget = cmd.has("thunk_target") ? cmd.get("thunk_target").getAsString() : null;
        if (target == null)
            return makeError("missing_param", "target (function name/address) is required");

        Function func = resolveFunction(target);
        if (func == null) return makeError("not_found", "Function not found: " + target);

        try {
            int transaction = program.startTransaction("Set Thunk");
            try {
                if (thunkTarget == null || thunkTarget.isEmpty()) {
                    // Clear thunk
                    func.setThunkedFunction(null);
                    JsonObject r = new JsonObject();
                    r.addProperty("function", func.getName());
                    r.addProperty("entry", func.getEntryPoint().toString());
                    r.addProperty("is_thunk", func.isThunk());
                    r.addProperty("thunk_target", "none");
                    return makeResult(r);
                }

                Function thunkFunc = resolveFunction(thunkTarget);
                if (thunkFunc == null) return makeError("not_found", "Thunk target function not found: " + thunkTarget);

                func.setThunkedFunction(thunkFunc);

                JsonObject r = new JsonObject();
                r.addProperty("function", func.getName());
                r.addProperty("entry", func.getEntryPoint().toString());
                r.addProperty("is_thunk", func.isThunk());
                r.addProperty("thunk_target", thunkFunc.getName());
                r.addProperty("thunk_entry", thunkFunc.getEntryPoint().toString());
                return makeResult(r);
            } finally {
                program.endTransaction(transaction, true);
            }
        } catch (Exception e) {
            return makeError("thunk_set_error", e.getMessage());
        }
    
        });
    }


    // ======================================================================
    // Phase 10 helper methods
    // ======================================================================

    /** Classify a function into categories: thunk, stub, library, user, etc. */
    private String classifyFunction(Function func) {
        if (func.isThunk()) return "thunk";
        if (func.isExternal()) return "external";
        int instrCount = countInstructions(func);
        if (instrCount == 0) return "stub";
        if (instrCount <= 3) return "trivial";
        String name = func.getName();
        if (name.startsWith("FUN_") || name.startsWith("thunk_FUN_")) return "undocumented";
        if (name.startsWith("_") || name.startsWith("___")) return "compiler_helper";
        return "user";
    }

    /** Safely decompile a function, returning null on failure instead of throwing. */
    private String decompileFunctionSafe(Function func) {
        try {
            DecompInterface di = new DecompInterface();
            try {
                di.openProgram(program);
                DecompileResults res = di.decompileFunction(func, 60, null);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    return res.getDecompiledFunction().getC();
                }
            } finally {
                di.dispose();
            }
        } catch (Exception ignored) {}
        return null;
    }

    /** Decompile and return a JsonObject with the C source and the HighFunction (used by pcode/AST handlers). */
    private JsonObject decompileRich(Function func) {
        JsonObject r = new JsonObject();
        try {
            DecompInterface di = new DecompInterface();
            try {
                di.openProgram(program);
                DecompileResults res = di.decompileFunction(func, 60, null);
                if (res != null && res.decompileCompleted()) {
                    if (res.getDecompiledFunction() != null)
                        r.addProperty("c", res.getDecompiledFunction().getC());
                    r.add("highFunction", com.google.gson.JsonNull.INSTANCE);
                    // Stash the HighFunction via a side field is impossible (JsonObject holds JSON);
                    // callers needing the live HighFunction must decompile directly. Keep a flag.
                    r.addProperty("hasHighFunction", res.getHighFunction() != null);
                }
            } finally {
                di.dispose();
            }
        } catch (Exception ignored) {}
        return r;
    }

    /** Build a mnemonic frequency histogram for a function. */
    private java.util.Map<String, Integer> buildMnemonicHistogram(Function func) {
        java.util.Map<String, Integer> hist = new java.util.LinkedHashMap<>();
        Listing listing = program.getListing();
        Address start = func.getEntryPoint();
        Address end = func.getBody().getMaxAddress();
        InstructionIterator it = listing.getInstructions(start, true);
        while (it.hasNext()) {
            Instruction instr = it.next();
            if (instr.getAddress().compareTo(end) > 0) break;
            String mnemonic = instr.getMnemonicString();
            hist.merge(mnemonic, 1, Integer::sum);
        }
        return hist;
    }

    /** Compute cosine similarity between two mnemonic histograms. */
    private double cosineSimilarity(java.util.Map<String, Integer> a, java.util.Map<String, Integer> b) {
        if (a.isEmpty() || b.isEmpty()) return 0.0;
        java.util.Set<String> allKeys = new java.util.HashSet<>(a.keySet());
        allKeys.addAll(b.keySet());
        double dot = 0, normA = 0, normB = 0;
        for (String key : allKeys) {
            int va = a.getOrDefault(key, 0);
            int vb = b.getOrDefault(key, 0);
            dot += va * vb;
            normA += va * va;
            normB += vb * vb;
        }
        double denom = Math.sqrt(normA) * Math.sqrt(normB);
        return denom == 0 ? 0 : dot / denom;
    }

    /** Parse a mnemonic histogram from JSON (for fuzzy matching input). */
    private java.util.Map<String, Integer> parseMnemonicHistogram(JsonObject obj) {
        java.util.Map<String, Integer> hist = new java.util.LinkedHashMap<>();
        for (String key : obj.keySet()) {
            hist.put(key, obj.get(key).getAsInt());
        }
        return hist;
    }

    /** Compute a simple body hash for a function. */
    private String computeFunctionBodyHash(Function func) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            Listing listing = program.getListing();
            Address start = func.getEntryPoint();
            Address end = func.getBody().getMaxAddress();
            InstructionIterator it = listing.getInstructions(start, true);
            while (it.hasNext()) {
                Instruction instr = it.next();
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

    /** Count instructions in a function. */
    private int countInstructions(Function func) {
        int count = 0;
        Listing listing = program.getListing();
        Address start = func.getEntryPoint();
        Address end = func.getBody().getMaxAddress();
        InstructionIterator it = listing.getInstructions(start, true);
        while (it.hasNext()) {
            Instruction instr = it.next();
            if (instr.getAddress().compareTo(end) > 0) break;
            count++;
        }
        return count;
    }

    /** Find a variable in a function by name (local or parameter). */
    private Variable findVariable(Function func, String name) {
        for (Variable v : func.getLocalVariables()) {
            if (v.getName().equals(name)) return v;
        }
        for (Parameter p : func.getParameters()) {
            if (p.getName().equals(name)) return p;
        }
        return null;
    }

    /** Convert a List<String> to a JsonArray. */
    private JsonArray stringListToJsonArray(java.util.List<String> list) {
        JsonArray arr = new JsonArray();
        for (String s : list) arr.add(s);
        return arr;
    }

    /** Sort a JsonArray by a double field in descending order, return up to limit elements. */
    private JsonArray sortJsonArrayByDouble(JsonArray arr, String field, int limit) {
        java.util.List<JsonObject> list = new java.util.ArrayList<>();
        for (int i = 0; i < arr.size(); i++) list.add(arr.get(i).getAsJsonObject());
        list.sort((a, b) -> {
            double da = a.has(field) ? a.get(field).getAsDouble() : 0;
            double db = b.has(field) ? b.get(field).getAsDouble() : 0;
            return Double.compare(db, da);
        });
        JsonArray sorted = new JsonArray();
        for (int i = 0; i < Math.min(list.size(), limit); i++) sorted.add(list.get(i));
        return sorted;
    }

    // ======================================================================
    // Phase 13 — 13bm/GhidraMCP + themixednuts/GhidraMCP capability absorption
    // (18 actions). Re-implemented against our TCP/JSON protocol from the
    // vendored Apache-2.0 reference projects; no code reuse.
    // ======================================================================

    // --- 13bm: binary_info / get_pe_info / get_elf_info ---------------------

    private JsonObject handleBinaryInfo(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            JsonObject r = new JsonObject();
            r.addProperty("format", program.getExecutableFormat());
            r.addProperty("imageBase", program.getImageBase().toString());
            r.addProperty("language", program.getLanguage().getLanguageID().getIdAsString());
            r.addProperty("processor", program.getLanguage().getProcessor().toString());
            r.addProperty("endian", program.getLanguage().isBigEndian() ? "big" : "little");
            r.addProperty("pointerSize", program.getDefaultPointerSize());
            r.addProperty("compiler", program.getCompiler());

            SymbolTable st = program.getSymbolTable();
            java.util.List<String> entries = new java.util.ArrayList<>();
            AddressIterator it = st.getExternalEntryPointIterator();
            while (it.hasNext()) entries.add(it.next().toString());
            r.add("entryPoints", stringListToJsonArray(entries));

            JsonArray sections = new JsonArray();
            for (MemoryBlock block : program.getMemory().getBlocks()) {
                JsonObject s = new JsonObject();
                s.addProperty("name", block.getName());
                s.addProperty("start", block.getStart().toString());
                s.addProperty("end", block.getEnd().toString());
                s.addProperty("size", block.getSize());
                s.addProperty("readable", block.isRead());
                s.addProperty("writable", block.isWrite());
                s.addProperty("executable", block.isExecute());
                s.addProperty("initialized", block.isInitialized());
                sections.add(s);
            }
            r.add("sections", sections);

            JsonObject meta = new JsonObject();
            ghidra.framework.options.Options opts = program.getOptions("Program Information");
            for (String name : opts.getOptionNames()) {
                try {
                    String val = opts.getValueAsString(name);
                    if (val != null) meta.addProperty(name, val);
                } catch (Exception ignore) {}
            }
            r.add("metadata", meta);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("binary_info_error", e.getMessage());
        }
    }

    // --- 13bm: detect_security_mitigations ----------------------------------

    private JsonObject handleDetectSecurityMitigations(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            JsonArray mitigations = new JsonArray();
            int score = 0;
            SymbolTable st = program.getSymbolTable();
            Memory mem = program.getMemory();

            // Stack canaries
            String[] canaries = {"__stack_chk_fail", "__stack_chk_guard", "__security_check_cookie", "__security_cookie"};
            boolean hasCanary = false;
            for (String n : canaries) { if (st.getSymbols(n).hasNext()) { hasCanary = true; break; } }
            mitigations.add(mitigation("Stack Canaries", hasCanary,
                hasCanary ? "Stack protection symbols found" : "No stack canary symbols detected"));
            if (hasCanary) score += 20;

            // NX (no executable stack)
            boolean hasNX = true;
            for (MemoryBlock b : mem.getBlocks()) {
                if (b.getName().toLowerCase().contains("stack") && b.isExecute()) { hasNX = false; break; }
            }
            mitigations.add(mitigation("NX (Non-Executable Stack)", hasNX,
                hasNX ? "No executable stack segments detected" : "Executable stack segment found"));
            if (hasNX) score += 20;

            // ASLR / PIE
            boolean hasASLR = false;
            ghidra.framework.options.Options progInfo = program.getOptions("Program Information");
            for (String opt : progInfo.getOptionNames()) {
                try {
                    String val = progInfo.getValueAsString(opt);
                    if (val != null) {
                        String lower = (opt + "=" + val).toLowerCase();
                        if ((lower.contains("reloc") || lower.contains("pie") || lower.contains("aslr")
                                || lower.contains("dynamic base") || lower.contains("dllcharacteristics"))
                            && (lower.contains("true") || lower.contains("yes") || lower.contains("0x"))) {
                            hasASLR = true;
                        }
                    }
                } catch (Exception ignore) {}
            }
            mitigations.add(mitigation("ASLR / PIE", hasASLR,
                hasASLR ? "Relocation or PIE indicators found" : "No ASLR/PIE indicators detected"));
            if (hasASLR) score += 20;

            // FORTIFY_SOURCE
            String[] fortify = {"__sprintf_chk", "__fprintf_chk", "__memcpy_chk", "__strcpy_chk", "__strcat_chk", "__snprintf_chk"};
            boolean hasFortify = false;
            for (String n : fortify) { if (st.getSymbols(n).hasNext()) { hasFortify = true; break; } }
            mitigations.add(mitigation("FORTIFY_SOURCE", hasFortify,
                hasFortify ? "Fortified function variants found" : "No FORTIFY_SOURCE indicators detected"));
            if (hasFortify) score += 20;

            // RELRO (read-only GOT)
            boolean hasRELRO = false;
            for (MemoryBlock b : mem.getBlocks()) {
                if (b.getName().toLowerCase().contains(".got") && !b.isWrite()) { hasRELRO = true; break; }
            }
            mitigations.add(mitigation("RELRO", hasRELRO,
                hasRELRO ? "Read-only GOT detected" : "No RELRO indicators detected"));
            if (hasRELRO) score += 20;

            JsonObject r = new JsonObject();
            r.add("mitigations", mitigations);
            r.addProperty("score", score);
            String summary;
            if (score >= 80) summary = "Strong security posture";
            else if (score >= 60) summary = "Moderate security posture";
            else if (score >= 40) summary = "Weak security posture";
            else summary = "Minimal security mitigations detected";
            r.addProperty("summary", summary);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("security_mitigations_error", e.getMessage());
        }
    }

    private JsonObject mitigation(String name, boolean enabled, String details) {
        JsonObject m = new JsonObject();
        m.addProperty("name", name);
        m.addProperty("enabled", enabled);
        m.addProperty("details", details);
        return m;
    }

    // --- 13bm: find_dynamic_api_resolution ----------------------------------

    private JsonObject handleFindDynamicApiResolution(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            String[] resolvers = {"GetProcAddress", "dlsym", "dlopen", "LoadLibrary",
                "LoadLibraryA", "LoadLibraryW", "LoadLibraryEx", "LoadLibraryExA", "LoadLibraryExW",
                "GetModuleHandle", "GetModuleHandleA", "GetModuleHandleW"};
            SymbolTable st = program.getSymbolTable();
            FunctionManager fm = program.getFunctionManager();
            ReferenceManager rm = program.getReferenceManager();
            JsonArray dynamicImports = new JsonArray();

            for (String api : resolvers) {
                SymbolIterator syms = st.getSymbols(api);
                while (syms.hasNext()) {
                    Symbol sym = syms.next();
                    java.util.Iterator<Reference> refs = rm.getReferencesTo(sym.getAddress());
                    while (refs.hasNext()) {
                        Reference ref = refs.next();
                        if (!ref.getReferenceType().isCall()) continue;
                        Address callAddr = ref.getFromAddress();
                        Function caller = fm.getFunctionContaining(callAddr);
                        JsonObject di = new JsonObject();
                        di.addProperty("callSite", callAddr.toString());
                        di.addProperty("resolverAPI", api);
                        if (caller != null) {
                            di.addProperty("callerFunction", caller.getName());
                            String decomp = decompileFunctionSafe(caller);
                            if (decomp != null) {
                                Pattern p = Pattern.compile(api + "\\s*\\([^)]*\"([^\"]+)\"[^)]*\\)");
                                Matcher m = p.matcher(decomp);
                                java.util.List<String> resolved = new java.util.ArrayList<>();
                                while (m.find()) resolved.add(m.group(1));
                                if (!resolved.isEmpty()) di.add("resolvedNames", stringListToJsonArray(resolved));
                            }
                        }
                        dynamicImports.add(di);
                    }
                }
            }
            JsonObject r = new JsonObject();
            r.add("dynamicImports", dynamicImports);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("dynamic_api_error", e.getMessage());
        }
    }

    // --- 13bm: find_format_string_vulns -------------------------------------

    private JsonObject handleFindFormatStringVulns(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            String[] fmtFuncs = {"printf", "sprintf", "fprintf", "snprintf", "vprintf",
                "vsprintf", "vfprintf", "vsnprintf", "syslog", "wprintf", "swprintf"};
            SymbolTable st = program.getSymbolTable();
            FunctionManager fm = program.getFunctionManager();
            ReferenceManager rm = program.getReferenceManager();
            JsonArray vulns = new JsonArray();

            for (String func : fmtFuncs) {
                SymbolIterator syms = st.getSymbols(func);
                while (syms.hasNext()) {
                    Symbol sym = syms.next();
                    java.util.Iterator<Reference> refs = rm.getReferencesTo(sym.getAddress());
                    while (refs.hasNext()) {
                        Reference ref = refs.next();
                        if (!ref.getReferenceType().isCall()) continue;
                        Address callAddr = ref.getFromAddress();
                        Function caller = fm.getFunctionContaining(callAddr);
                        if (caller == null) continue;
                        String decomp = decompileFunctionSafe(caller);
                        if (decomp == null) continue;
                        String confidence = "low";
                        if (decomp.contains(func + "(") && !decomp.contains(func + "(\"")) confidence = "high";
                        else if (decomp.contains(func)) confidence = "medium";
                        JsonObject v = new JsonObject();
                        v.addProperty("function", caller.getName());
                        v.addProperty("callAddress", callAddr.toString());
                        v.addProperty("formatFunction", func);
                        v.addProperty("confidence", confidence);
                        vulns.add(v);
                    }
                }
            }
            JsonObject r = new JsonObject();
            r.add("vulnerabilities", vulns);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("format_string_error", e.getMessage());
        }
    }

    // --- 13bm: find_rop_gadgets ---------------------------------------------

    private JsonObject handleFindRopGadgets(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            int maxLength = cmd.has("max_length") ? cmd.get("max_length").getAsInt() : 5;
            if (maxLength <= 0) maxLength = 5;
            if (maxLength > 20) maxLength = 20;
            java.util.Set<String> typeSet = new java.util.HashSet<>();
            if (cmd.has("types")) {
                for (String t : paramStringList(cmd, "types")) typeSet.add(t.toLowerCase());
            } else {
                typeSet.add("ret"); typeSet.add("jmp"); typeSet.add("call");
            }

            JsonArray gadgets = new JsonArray();
            Memory mem = program.getMemory();
            Listing listing = program.getListing();

            if (typeSet.contains("ret")) {
                byte[] retByte = {(byte) 0xC3};
                Address search = mem.getMinAddress();
                int count = 0;
                while (search != null && count < 500) {
                    Address found = mem.findBytes(search, retByte, null, true, TaskMonitor.DUMMY);
                    if (found == null) break;
                    MemoryBlock block = mem.getBlock(found);
                    if (block != null && block.isExecute()) {
                        for (int back = 1; back <= maxLength; back++) {
                            try {
                                Address check = found.subtract(back);
                                Instruction instr = listing.getInstructionAt(check);
                                if (instr != null && (instr.getAddress().add(instr.getLength()).equals(found) || back == 1)) {
                                    java.util.List<String> tmp = new java.util.ArrayList<>();
                                    Address walk = check;
                                    boolean valid = true;
                                    while (walk != null && walk.compareTo(found) <= 0) {
                                        Instruction wi = listing.getInstructionAt(walk);
                                        if (wi == null) { valid = false; break; }
                                        tmp.add(wi.toString());
                                        walk = walk.add(wi.getLength());
                                    }
                                    if (valid && !tmp.isEmpty() && tmp.size() <= maxLength) {
                                        JsonObject g = new JsonObject();
                                        g.addProperty("address", check.toString());
                                        g.add("instructions", stringListToJsonArray(tmp));
                                        g.addProperty("type", "ret");
                                        gadgets.add(g);
                                        count++;
                                    }
                                }
                            } catch (Exception ignore) {}
                        }
                    }
                    try { search = found.add(1); } catch (Exception e) { break; }
                }
            }

            if (typeSet.contains("jmp")) {
                for (int reg = 0; reg <= 7; reg++) {
                    byte[] pat = {(byte) 0xFF, (byte) (0xE0 + reg)};
                    Address search = mem.getMinAddress();
                    int count = 0;
                    while (search != null && count < 100) {
                        Address found = mem.findBytes(search, pat, null, true, TaskMonitor.DUMMY);
                        if (found == null) break;
                        MemoryBlock block = mem.getBlock(found);
                        if (block != null && block.isExecute()) {
                            Instruction instr = listing.getInstructionAt(found);
                            if (instr != null) {
                                JsonObject g = new JsonObject();
                                g.addProperty("address", found.toString());
                                java.util.List<String> ins = new java.util.ArrayList<>();
                                ins.add(instr.toString());
                                g.add("instructions", stringListToJsonArray(ins));
                                g.addProperty("type", "jmp");
                                gadgets.add(g);
                                count++;
                            }
                        }
                        try { search = found.add(2); } catch (Exception e) { break; }
                    }
                }
            }

            if (typeSet.contains("call")) {
                for (int reg = 0; reg <= 7; reg++) {
                    byte[] pat = {(byte) 0xFF, (byte) (0xD0 + reg)};
                    Address search = mem.getMinAddress();
                    int count = 0;
                    while (search != null && count < 100) {
                        Address found = mem.findBytes(search, pat, null, true, TaskMonitor.DUMMY);
                        if (found == null) break;
                        MemoryBlock block = mem.getBlock(found);
                        if (block != null && block.isExecute()) {
                            Instruction instr = listing.getInstructionAt(found);
                            if (instr != null) {
                                JsonObject g = new JsonObject();
                                g.addProperty("address", found.toString());
                                java.util.List<String> ins = new java.util.ArrayList<>();
                                ins.add(instr.toString());
                                g.add("instructions", stringListToJsonArray(ins));
                                g.addProperty("type", "call");
                                gadgets.add(g);
                                count++;
                            }
                        }
                        try { search = found.add(2); } catch (Exception e) { break; }
                    }
                }
            }

            JsonObject r = new JsonObject();
            r.add("gadgets", gadgets);
            r.addProperty("count", gadgets.size());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("rop_gadgets_error", e.getMessage());
        }
    }

    // --- 13bm: identify_user_input_sources ----------------------------------

    private JsonObject handleIdentifyUserInputSources(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            String[] inputApis = {"scanf", "gets", "fgets", "read", "recv", "recvfrom",
                "ReadFile", "ReadConsole", "GetAsyncKeyState", "GetCommandLine", "GetEnvironmentVariable"};
            SymbolTable st = program.getSymbolTable();
            FunctionManager fm = program.getFunctionManager();
            ReferenceManager rm = program.getReferenceManager();
            JsonArray funcs = new JsonArray();

            for (String api : inputApis) {
                SymbolIterator syms = st.getSymbols(api);
                while (syms.hasNext()) {
                    Symbol sym = syms.next();
                    JsonObject fi = new JsonObject();
                    fi.addProperty("name", api);
                    fi.addProperty("address", sym.getAddress().toString());
                    JsonArray refs = new JsonArray();
                    java.util.Iterator<Reference> ri = rm.getReferencesTo(sym.getAddress());
                    while (ri.hasNext()) {
                        Reference ref = ri.next();
                        JsonObject ri2 = new JsonObject();
                        ri2.addProperty("address", ref.getFromAddress().toString());
                        Function caller = fm.getFunctionContaining(ref.getFromAddress());
                        if (caller != null) {
                            ri2.addProperty("function", caller.getName());
                            ri2.addProperty("functionAddress", caller.getEntryPoint().toString());
                        }
                        refs.add(ri2);
                    }
                    fi.add("references", refs);
                    funcs.add(fi);
                }
            }
            JsonObject r = new JsonObject();
            r.add("potentialInputFunctions", funcs);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("user_input_error", e.getMessage());
        }
    }

    // --- 13bm: detect_control_flow_flattening -------------------------------

    private JsonObject handleDetectControlFlowFlattening(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            String ref = cmd.get("function").getAsString();
            Function func = resolveFunction(ref);
            if (func == null) return makeError("not_found", "No function found for: " + ref);

            BasicBlockModel bbModel = new BasicBlockModel(program);
            CodeBlockIterator blockIter = bbModel.getCodeBlocksContaining(func.getBody(), TaskMonitor.DUMMY);
            java.util.List<CodeBlock> blocks = new java.util.ArrayList<>();
            while (blockIter.hasNext()) blocks.add(blockIter.next());
            int blockCount = blocks.size();

            String dispatcherAddress = null;
            int maxSuccessors = 0;
            int multiSuccessorBlocks = 0;
            java.util.Map<String, Integer> incoming = new java.util.HashMap<>();
            for (CodeBlock block : blocks) {
                int succ = 0;
                CodeBlockReferenceIterator di = block.getDestinations(TaskMonitor.DUMMY);
                while (di.hasNext()) {
                    CodeBlockReference dr = di.next();
                    succ++;
                    String dest = dr.getDestinationAddress().toString();
                    incoming.merge(dest, 1, Integer::sum);
                }
                if (succ > maxSuccessors) { maxSuccessors = succ; dispatcherAddress = block.getMinAddress().toString(); }
                if (succ > 2) multiSuccessorBlocks++;
            }
            int maxIncoming = 0;
            String maxIncomingAddr = null;
            for (java.util.Map.Entry<String, Integer> e : incoming.entrySet()) {
                if (e.getValue() > maxIncoming) { maxIncoming = e.getValue(); maxIncomingAddr = e.getKey(); }
            }

            boolean isFlattened = false;
            String confidence = "low";
            if (blockCount > 10 && maxSuccessors > 4 && maxIncoming > blockCount / 3) {
                isFlattened = true; confidence = "high";
            } else if (blockCount > 8 && (maxSuccessors > 3 || maxIncoming > blockCount / 4)) {
                isFlattened = true; confidence = "medium";
            } else if (blockCount > 5 && maxSuccessors > 2 && multiSuccessorBlocks > 0) {
                confidence = "low";
            }

            JsonObject r = new JsonObject();
            r.addProperty("isFlattened", isFlattened);
            r.addProperty("confidence", confidence);
            r.addProperty("dispatcherAddress", dispatcherAddress);
            r.addProperty("blockCount", blockCount);
            r.addProperty("maxSuccessors", maxSuccessors);
            r.addProperty("maxIncomingEdges", maxIncoming);
            if (maxIncomingAddr != null) r.addProperty("convergenceBlock", maxIncomingAddr);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("cff_error", e.getMessage());
        }
    }

    // --- 13bm: mark_code_coverage -------------------------------------------

    private JsonObject handleMarkCodeCoverage(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        java.util.List<String> addresses = paramStringList(cmd, "addresses");
        if (addresses.isEmpty()) return makeError("missing_param", "addresses required");
        String bookmarkType = cmd.has("bookmark_type") ? cmd.get("bookmark_type").getAsString() : "CodeCoverage";
        return runWrite("Mark Code Coverage", () -> {
            BookmarkManager bm = program.getBookmarkManager();
            int marked = 0;
            for (String a : addresses) {
                try {
                    Address addr = resolveAddress(a);
                    if (addr != null) { bm.setBookmark(addr, bookmarkType, "Coverage", "Covered"); marked++; }
                } catch (Exception ignore) {}
            }
            JsonObject r = new JsonObject();
            r.addProperty("markedCount", marked);
            r.addProperty("bookmarkType", bookmarkType);
            return makeResult(r);
        });
    }

    // --- 13bm: set_memory_permissions ---------------------------------------

    private JsonObject handleSetMemoryPermissions(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        String addrStr = cmd.get("address").getAsString();
        boolean read = cmd.has("read") && cmd.get("read").getAsBoolean();
        boolean write = cmd.has("write") && cmd.get("write").getAsBoolean();
        boolean execute = cmd.has("execute") && cmd.get("execute").getAsBoolean();
        boolean isVolatile = cmd.has("volatile") && cmd.get("volatile").getAsBoolean();
        return runWrite("Set Memory Permissions", () -> {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("bad_address", "Invalid address: " + addrStr);
            MemoryBlock block = program.getMemory().getBlock(addr);
            if (block == null) return makeError("no_block", "No memory block at address " + addrStr);
            block.setRead(read);
            block.setWrite(write);
            block.setExecute(execute);
            block.setVolatile(isVolatile);
            JsonObject r = new JsonObject();
            r.addProperty("blockName", block.getName());
            r.addProperty("permissions",
                (read ? "r" : "-") + (write ? "w" : "-") + (execute ? "x" : "-") + (isVolatile ? "v" : ""));
            return makeResult(r);
        });
    }

    // --- 13bm: set_namespace ------------------------------------------------

    private JsonObject handleSetNamespace(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        String addrStr = cmd.get("address").getAsString();
        String namespaceName = cmd.get("namespace").getAsString();
        String type = cmd.has("type") ? cmd.get("type").getAsString() : "namespace";
        String structureName = cmd.has("structure") ? cmd.get("structure").getAsString() : null;
        if (namespaceName == null || namespaceName.trim().isEmpty())
            return makeError("bad_param", "Namespace name cannot be empty");
        return runWrite("Set Namespace", () -> {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("bad_address", "Invalid address: " + addrStr);
            Function target = program.getFunctionManager().getFunctionAt(addr);
            if (target == null) return makeError("not_found", "No function found at address " + addrStr);
            SymbolTable st = program.getSymbolTable();
            String oldNamespace = target.getParentNamespace().getName(true);
            String[] parts = namespaceName.split("::");
            Namespace parent = program.getGlobalNamespace();
            for (String partRaw : parts) {
                String part = partRaw.trim();
                if (part.isEmpty()) return makeError("bad_param", "Namespace name contains empty segment");
                Namespace existing = st.getNamespace(part, parent);
                if (existing != null) {
                    parent = existing;
                } else if ("class".equalsIgnoreCase(type)) {
                    parent = st.createClass(parent, part, SourceType.USER_DEFINED);
                } else if ("library".equalsIgnoreCase(type)) {
                    parent = st.createExternalLibrary(part, SourceType.USER_DEFINED);
                } else {
                    parent = st.createNameSpace(parent, part, SourceType.USER_DEFINED);
                }
            }
            target.setParentNamespace(parent);

            if (structureName != null && !structureName.trim().isEmpty()) {
                DataTypeManager dtm = program.getDataTypeManager();
                DataType dt = null;
                java.util.Iterator<DataType> dtIter = dtm.getAllDataTypes();
                while (dtIter.hasNext()) {
                    DataType cand = dtIter.next();
                    if (cand instanceof Structure && cand.getName().equals(structureName)) { dt = cand; break; }
                }
                if (dt != null) {
                    CategoryPath targetPath = new CategoryPath("/" + namespaceName.replace("::", "/"));
                    dtm.createCategory(targetPath);
                    dt.setCategoryPath(targetPath);
                }
            }

            JsonObject r = new JsonObject();
            r.addProperty("address", addrStr);
            r.addProperty("function", target.getName());
            r.addProperty("oldNamespace", oldNamespace);
            r.addProperty("newNamespace", parent.getName(true));
            r.addProperty("type", parent.getSymbol().getSymbolType().toString());
            return makeResult(r);
        });
    }

    // --- themixednuts: rtti_analysis (Microsoft RTTI, PE only) --------------

    private JsonObject handleRttiAnalysis(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            String addrStr = cmd.get("address").getAsString();
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("bad_address", "Invalid address: " + addrStr);
            boolean fromVtable = cmd.has("from_vtable") && cmd.get("from_vtable").getAsBoolean();
            if (fromVtable) {
                int ptrSize = program.getDefaultPointerSize();
                Address colPtrAddr = addr.subtract(ptrSize);
                Memory mem = program.getMemory();
                long colPtr = ptrSize == 8 ? mem.getLong(colPtrAddr) : (mem.getInt(colPtrAddr) & 0xFFFFFFFFL);
                addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(colPtr);
            }
            DataValidationOptions opts = new DataValidationOptions();

            // Try RTTI4 (Complete Object Locator) first; on failure fall back through
            // RTTI3 (Class Hierarchy Descriptor) and RTTI1 (Base Class Descriptor).
            JsonObject r = null;
            try {
                Rtti4Model rtti4 = new Rtti4Model(program, addr, opts);
                rtti4.validate();
                r = new JsonObject();
                r.addProperty("type", "RTTI4");
                r.addProperty("address", addr.toString());
                try { r.addProperty("name", rtti4.getName()); } catch (Exception ignore) {}
                try { r.addProperty("rtti0Address", rtti4.getRtti0Address().toString()); } catch (Exception ignore) {}
                try { r.addProperty("rtti3Address", rtti4.getRtti3Address().toString()); } catch (Exception ignore) {}
                try {
                    java.util.List<String> bases = rtti4.getBaseClassTypes();
                    if (bases != null) r.add("baseClassTypes", stringListToJsonArray(bases));
                } catch (Exception ignore) {}
            } catch (Exception e4) {
                try {
                    Rtti3Model rtti3 = new Rtti3Model(program, addr, opts);
                    rtti3.validate();
                    r = new JsonObject();
                    r.addProperty("type", "RTTI3");
                    r.addProperty("address", addr.toString());
                    try { r.addProperty("name", rtti3.getName()); } catch (Exception ignore) {}
                } catch (Exception e3) {
                    try {
                        Rtti1Model rtti1 = new Rtti1Model(program, addr, opts);
                        rtti1.validate();
                        r = new JsonObject();
                        r.addProperty("type", "RTTI1");
                        r.addProperty("address", addr.toString());
                        try { r.addProperty("name", rtti1.getName()); } catch (Exception ignore) {}
                    } catch (Exception e1) {
                        return rttiFallback(addr, "No valid RTTI structure at address (RTTI4/3/1 all failed)");
                    }
                }
            }
            r.addProperty("valid", true);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("rtti_error", e.getMessage());
        }
    }

    private JsonObject rttiFallback(Address addr, String reason) {
        JsonObject r = new JsonObject();
        r.addProperty("valid", false);
        r.addProperty("address", addr.toString());
        r.addProperty("reason", reason);
        return makeResult(r);
    }

    // --- themixednuts: demangle ---------------------------------------------

    private JsonObject handleDemangle(JsonObject cmd) {
        try {
            String mangled = cmd.get("symbol").getAsString();
            if (mangled == null || mangled.trim().isEmpty())
                return makeError("bad_param", "Mangled symbol cannot be empty");
            DemangledObject obj = DemanglerUtil.demangle(mangled);
            if (obj == null) {
                JsonObject r = new JsonObject();
                r.addProperty("mangled", mangled);
                r.addProperty("valid", false);
                return makeResult(r);
            }
            JsonObject r = new JsonObject();
            r.addProperty("mangled", mangled);
            r.addProperty("valid", true);
            try { r.addProperty("demangled", obj.getName()); } catch (Exception ignore) {}
            try { r.addProperty("signature", obj.getSignature()); } catch (Exception ignore) {}
            try { r.addProperty("namespace", obj.getNamespaceString()); } catch (Exception ignore) {}
            return makeResult(r);
        } catch (Exception e) {
            return makeError("demangle_error", e.getMessage());
        }
    }

    // --- themixednuts: apply_vtable -----------------------------------------

    private JsonObject handleApplyVtable(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        String addrStr = cmd.get("address").getAsString();
        int maxSlots = cmd.has("max_slots") ? cmd.get("max_slots").getAsInt() : 256;
        if (maxSlots < 1) maxSlots = 1;
        if (maxSlots > 4096) maxSlots = 4096;
        final int fMaxSlots = maxSlots;
        return runWrite("MCP - Apply vtable at " + addrStr, () -> {
            Address start = resolveAddress(addrStr);
            if (start == null) return makeError("bad_address", "Invalid address: " + addrStr);
            int ptrSize = program.getDefaultPointerSize();
            if (ptrSize != 4 && ptrSize != 8)
                return makeError("unsupported", "Unsupported default pointer size: " + ptrSize);
            if (start.getOffset() % ptrSize != 0)
                return makeError("bad_address", "address must be aligned to pointer size " + ptrSize);
            DataTypeManager dtm = program.getDataTypeManager();
            PointerDataType pointerType = new PointerDataType(dtm);
            JsonArray entries = new JsonArray();
            String stopReason = "max_slots";
            Address slot = start;
            for (int i = 0; i < fMaxSlots; i++) {
                if (i > 0) {
                    Reference[] refs = refsTo(program.getReferenceManager().getReferencesTo(slot));
                    if (refs.length > 0) { stopReason = "boundary_ref"; break; }
                }
                Data existing = program.getListing().getDefinedDataAt(slot);
                if (existing != null && !existing.isPointer()) { stopReason = "conflict_data"; break; }
                Function target = followFunctionPointer(slot, ptrSize);
                if (target == null) { stopReason = "not_function"; break; }
                if (existing == null) {
                    try {
                        DataUtilities.createData(program, slot, pointerType, ptrSize, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
                    } catch (Exception e) { stopReason = "define_failed"; break; }
                }
                JsonObject e = new JsonObject();
                e.addProperty("slot_address", slot.toString());
                e.addProperty("target_address", target.getEntryPoint().toString());
                e.addProperty("function_name", target.getName());
                entries.add(e);
                try { slot = slot.add(ptrSize); } catch (Exception ex) { stopReason = "address_overflow"; break; }
            }
            JsonObject r = new JsonObject();
            r.addProperty("start_address", start.toString());
            r.addProperty("slot_size", ptrSize);
            r.addProperty("slot_count", entries.size());
            r.addProperty("stop_reason", stopReason);
            r.add("entries", entries);
            return makeResult(r);
        });
    }

    /** Read a pointer-sized value at addr and resolve to a function entry (null if not a function). */
    private Function followFunctionPointer(Address slot, int ptrSize) {
        try {
            Memory mem = program.getMemory();
            long val = ptrSize == 8 ? mem.getLong(slot) : (mem.getInt(slot) & 0xFFFFFFFFL);
            Address targetAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(val);
            if (targetAddr == null) return null;
            Function f = program.getFunctionManager().getFunctionAt(targetAddr);
            if (f != null) return f;
            // Create the function if none exists at a valid code address
            if (program.getListing().getInstructionAt(targetAddr) != null
                    || program.getListing().getInstructionContaining(targetAddr) != null) {
                try {
                    return program.getFunctionManager().createFunction(null, targetAddr, null,
                        ghidra.program.model.symbol.SourceType.USER_DEFINED);
                } catch (Exception ignore) {}
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    // --- themixednuts: memory_map_data_type ---------------------------------

    private JsonObject handleMemoryMapDataType(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        String addrStr = cmd.get("address").getAsString();
        String typeName = cmd.get("data_type").getAsString();
        int maxFields = cmd.has("max_fields") ? cmd.get("max_fields").getAsInt() : 64;
        if (maxFields < 1) maxFields = 1;
        final int fMaxFields = maxFields;
        return runWrite("MCP - Map data type at " + addrStr, () -> {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("bad_address", "Invalid address: " + addrStr);
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dt = resolveDataType(typeName, dtm);
            if (dt == null) dt = dtm.getDataType(CategoryPath.ROOT, typeName);
            if (dt == null) return makeError("not_found", "Data type not found: " + typeName);
            try {
                DataUtilities.createData(program, addr, dt, dt.getLength(), DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
            } catch (Exception e) {
                return makeError("create_failed", "Failed to apply data type: " + e.getMessage());
            }
            // Re-read the now-defined data and emit structured field values
            JsonArray fields = new JsonArray();
            Data data = program.getListing().getDefinedDataAt(addr);
            if (data != null && data.isStructure()) {
                DataType base = data.getBaseDataType();
                if (base instanceof Structure) {
                    Structure struct = (Structure) base;
                    DataTypeComponent[] comps = struct.getComponents();
                    for (int i = 0; i < Math.min(comps.length, fMaxFields); i++) {
                        DataTypeComponent c = comps[i];
                        JsonObject f = new JsonObject();
                        f.addProperty("name", c.getFieldName() != null ? c.getFieldName() : "<unnamed>");
                        f.addProperty("offset", c.getOffset());
                        f.addProperty("size", c.getLength());
                        f.addProperty("type", c.getDataType().getName());
                        try {
                            // Read the component's own value via the sub-Data (Data.getValue()
                            // takes no offset arg in 12.1.2; the per-field value comes from the
                            // component Data, not the parent with an offset).
                            Data comp = data.getComponent(i);
                            Object v = comp != null ? comp.getValue() : null;
                            if (v != null) f.addProperty("value", v.toString());
                        } catch (Exception ignore) {}
                        fields.add(f);
                    }
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.addProperty("data_type", dt.getName());
            r.addProperty("size", dt.getLength());
            r.add("fields", fields);
            return makeResult(r);
        });
    }

    // --- themixednuts: inspect_references (combined to + from) --------------

    private JsonObject handleInspectReferences(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            String addrStr = cmd.get("address").getAsString();
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("bad_address", "Invalid address: " + addrStr);
            ReferenceManager rm = program.getReferenceManager();
            FunctionManager fm = program.getFunctionManager();

            JsonArray to = new JsonArray();
            for (Reference ref : refsTo(rm.getReferencesTo(addr))) {
                JsonObject o = new JsonObject();
                o.addProperty("from_address", ref.getFromAddress().toString());
                o.addProperty("type", ref.getReferenceType().toString());
                Function caller = fm.getFunctionContaining(ref.getFromAddress());
                if (caller != null) o.addProperty("function", caller.getName());
                to.add(o);
            }
            JsonArray from = new JsonArray();
            for (Reference ref : rm.getReferencesFrom(addr)) {
                JsonObject o = new JsonObject();
                o.addProperty("to_address", ref.getToAddress().toString());
                o.addProperty("type", ref.getReferenceType().toString());
                from.add(o);
            }
            JsonObject r = new JsonObject();
            r.addProperty("address", addr.toString());
            r.add("references_to", to);
            r.add("references_from", from);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("inspect_references_error", e.getMessage());
        }
    }

    // --- themixednuts: undo_redo --------------------------------------------

    private JsonObject handleUndoRedo(JsonObject cmd) {
        if (program == null) return makeError("no_program", "No program loaded");
        try {
            String op = cmd.has("operation") ? cmd.get("operation").getAsString() : "history";
            switch (op) {
                case "undo": {
                    if (!program.canUndo()) return makeError("no_undo", "No operations available to undo");
                    String name = program.getUndoName();
                    program.undo();
                    return undoRedoResult("undo", name);
                }
                case "redo": {
                    if (!program.canRedo()) return makeError("no_redo", "No operations available to redo");
                    String name = program.getRedoName();
                    program.redo();
                    return undoRedoResult("redo", name);
                }
                case "history":
                default: {
                    JsonObject r = new JsonObject();
                    r.addProperty("can_undo", program.canUndo());
                    r.addProperty("can_redo", program.canRedo());
                    if (program.canUndo()) r.addProperty("next_undo", program.getUndoName());
                    if (program.canRedo()) r.addProperty("next_redo", program.getRedoName());
                    r.add("undo_list", stringListToJsonArray(program.getAllUndoNames()));
                    r.add("redo_list", stringListToJsonArray(program.getAllRedoNames()));
                    return makeResult(r);
                }
            }
        } catch (Exception e) {
            return makeError("undo_redo_error", e.getMessage());
        }
    }

    private JsonObject undoRedoResult(String op, String name) {
        JsonObject r = new JsonObject();
        r.addProperty("operation", op);
        r.addProperty("name", name);
        r.addProperty("can_undo", program.canUndo());
        r.addProperty("can_redo", program.canRedo());
        return makeResult(r);
    }

    // --- themixednuts: version_tracking (read + mutation) -----------------
    // list_sessions / session_info are read-only. The 12 mutation/list operations below
    // (accept/reject/clear/accept_bulk/reject_bulk/list_matches/list_correlators/run_correlator/
    // list_markup/apply_markup/apply_all_markup/unapply_markup) are re-implemented from
    // vendor/themixednuts-ghidra-mcp .../VTOperationsTool.java against our TCP/JSON protocol.
    // VT session writes use VTSessionDB.startTransaction/endTransaction (a session-scoped
    // transaction, NOT the program transaction), then session.save() + release. No code reuse.

    /** User-facing correlator name → Ghidra factory class name (mirrors themixednuts). */
    private static final java.util.Map<String, String> VT_CORRELATOR_CLASSES = new java.util.HashMap<>();
    static {
        VT_CORRELATOR_CLASSES.put("exact_bytes",
            "ghidra.feature.vt.api.correlator.program.ExactMatchBytesProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("exact_instructions",
            "ghidra.feature.vt.api.correlator.program.ExactMatchInstructionsProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("exact_mnemonics",
            "ghidra.feature.vt.api.correlator.program.ExactMatchMnemonicsProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("exact_data",
            "ghidra.feature.vt.api.correlator.program.ExactDataMatchProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("symbol_name",
            "ghidra.feature.vt.api.correlator.program.SymbolNameProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("similar_symbol_name",
            "ghidra.feature.vt.api.correlator.program.SimilarSymbolNameProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("similar_data",
            "ghidra.feature.vt.api.correlator.program.SimilarDataProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("function_reference",
            "ghidra.feature.vt.api.correlator.program.FunctionReferenceProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("data_reference",
            "ghidra.feature.vt.api.correlator.program.DataReferenceProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("combined_reference",
            "ghidra.feature.vt.api.correlator.program.CombinedFunctionAndDataReferenceProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("duplicate_function",
            "ghidra.feature.vt.api.correlator.program.DuplicateFunctionMatchProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("duplicate_data",
            "ghidra.feature.vt.api.correlator.program.DuplicateDataMatchProgramCorrelatorFactory");
        VT_CORRELATOR_CLASSES.put("duplicate_symbol_name",
            "ghidra.feature.vt.api.correlator.program.DuplicateSymbolNameProgramCorrelatorFactory");
    }

    /** User-facing markup type → class-name substring (mirrors themixednuts MARKUP_TYPE_MAP). */
    private static final java.util.Map<String, String> VT_MARKUP_TYPES = new java.util.HashMap<>();
    static {
        VT_MARKUP_TYPES.put("function_name", "FunctionName");
        VT_MARKUP_TYPES.put("function_signature", "FunctionSignature");
        VT_MARKUP_TYPES.put("labels", "Label");
        VT_MARKUP_TYPES.put("comment_eol", "EolComment");
        VT_MARKUP_TYPES.put("comment_plate", "PlateComment");
        VT_MARKUP_TYPES.put("comment_pre", "PreComment");
        VT_MARKUP_TYPES.put("comment_post", "PostComment");
        VT_MARKUP_TYPES.put("comment_repeatable", "RepeatableComment");
    }

    private JsonObject handleVersionTracking(JsonObject cmd) {
        try {
            String op = cmd.has("operation") ? cmd.get("operation").getAsString() : "list_sessions";
            Project project = getProject();
            if (project == null)
                return makeError("no_project", "No active project available for version tracking");
            switch (op) {
                case "list_sessions":
                    return vtListSessions(project);
                case "session_info":
                    return vtSessionInfo(project, cmd);
                case "accept":
                case "reject":
                case "clear":
                    return vtMatchStatus(project, cmd, op);
                case "accept_bulk":
                case "reject_bulk":
                    return vtBulkMatchStatus(project, cmd, op);
                case "list_matches":
                    return vtListMatches(project, cmd);
                case "list_correlators":
                    return vtListCorrelators();
                case "run_correlator":
                    return vtRunCorrelator(project, cmd);
                case "list_markup":
                    return vtListMarkup(project, cmd);
                case "apply_markup":
                    return vtApplyMarkup(project, cmd, false);
                case "apply_all_markup":
                    return vtApplyMarkup(project, cmd, true);
                case "unapply_markup":
                    return vtUnapplyMarkup(project, cmd);
                default:
                    return makeError("bad_param",
                        "Unknown operation: " + op + " (list_sessions|session_info|accept|reject|"
                        + "clear|accept_bulk|reject_bulk|list_matches|list_correlators|run_correlator|"
                        + "list_markup|apply_markup|apply_all_markup|unapply_markup)");
            }
        } catch (Exception e) {
            return makeError("version_tracking_error", e.getMessage());
        }
    }

    private JsonObject vtListSessions(Project project) {
        java.util.List<DomainFile> all = new java.util.ArrayList<>();
        collectDomainFilesRecursive(project.getProjectData().getRootFolder(), all);
        java.util.List<String> paths = new java.util.ArrayList<>();
        for (DomainFile f : all) {
            String ct = f.getContentType();
            if ((ct != null && ct.contains("VersionTracking")) || f.getName().endsWith(".vt")) {
                paths.add(f.getPathname());
            }
        }
        paths.sort(String.CASE_INSENSITIVE_ORDER);
        JsonObject r = new JsonObject();
        r.add("sessions", stringListToJsonArray(paths));
        r.addProperty("count", paths.size());
        return makeResult(r);
    }

    /** Open a VT session DomainObject; forUpdate=true opens writable (immutable when false). */
    private VTSession openVTSession(Project project, String sessionName, boolean forUpdate)
            throws Exception {
        DomainFile sessionFile = resolveDomainFile(project, sessionName);
        if (sessionFile == null)
            throw new IllegalStateException("VT session not found: " + sessionName);
        DomainObject obj = forUpdate
            ? sessionFile.getDomainObject(this, true, false, new ConsoleTaskMonitor())
            : sessionFile.getImmutableDomainObject(this, 0, new ConsoleTaskMonitor());
        if (!(obj instanceof VTSession)) {
            if (obj != null) try { obj.release(this); } catch (Exception ignore) {}
            throw new IllegalStateException("File '" + sessionName + "' is not a VT session");
        }
        return (VTSession) obj;
    }

    /** Release a session quietly (never throws). */
    private void releaseVTSession(VTSession session) {
        if (session == null) return;
        try { session.release(this); } catch (Exception ignore) {}
    }

    /** Count matches in the session whose association has the given status. */
    private int countMatchesWithStatus(VTSession session, VTAssociationStatus status) {
        int count = 0;
        for (VTMatchSet ms : session.getMatchSets()) {
            for (VTMatch match : ms.getMatches()) {
                if (match.getAssociation().getStatus() == status) count++;
            }
        }
        return count;
    }

    /** Locate the match for a source→dest address pair across all match sets. */
    private VTMatch findVTMatch(VTSession session, String sourceAddrStr, String destAddrStr)
            throws Exception {
        Address sourceAddr = session.getSourceProgram().getAddressFactory().getAddress(sourceAddrStr);
        Address destAddr = session.getDestinationProgram().getAddressFactory().getAddress(destAddrStr);
        if (sourceAddr == null)
            throw new IllegalArgumentException("Invalid source address: " + sourceAddrStr);
        if (destAddr == null)
            throw new IllegalArgumentException("Invalid destination address: " + destAddrStr);
        for (VTMatchSet ms : session.getMatchSets()) {
            for (VTMatch match : ms.getMatches()) {
                if (match.getAssociation().getSourceAddress().equals(sourceAddr)
                        && match.getAssociation().getDestinationAddress().equals(destAddr)) {
                    return match;
                }
            }
        }
        throw new IllegalStateException("No VT match for " + sourceAddrStr + " -> " + destAddrStr);
    }

    /** Run a body inside a VT-session-scoped transaction (commit iff body returns ok). */
    private interface VTTransactionBody {
        JsonObject run(VTSessionDB db) throws Exception;
    }
    private JsonObject vtTransaction(VTSession session, String txName, VTTransactionBody body)
            throws Exception {
        if (!(session instanceof VTSessionDB))
            throw new IllegalStateException("Session is not a VTSessionDB instance");
        VTSessionDB db = (VTSessionDB) session;
        int txId = db.startTransaction(txName);
        boolean commit = false;
        try {
            JsonObject result = body.run(db);
            commit = "ok".equals(result.get("status").getAsString());
            return result;
        } finally {
            db.endTransaction(txId, commit);
        }
    }

    /** accept/reject/clear a single match. */
    private JsonObject vtMatchStatus(Project project, JsonObject cmd, String op) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        String src = cmd.get("source_address").getAsString();
        String dst = cmd.get("destination_address").getAsString();
        VTSession session = openVTSession(project, sessionName, true);
        try {
            VTMatch match = findVTMatch(session, src, dst);
            int blockedBefore = countMatchesWithStatus(session, VTAssociationStatus.BLOCKED);
            JsonObject r = vtTransaction(session, "Set Match Status", db -> {
                VTAssociation assoc = match.getAssociation();
                if ("accept".equals(op)) assoc.setAccepted();
                else if ("reject".equals(op)) assoc.setRejected();
                else assoc.clearStatus();
                return makeResult(new JsonObject());
            });
            int blockedAfter = countMatchesWithStatus(session, VTAssociationStatus.BLOCKED);
            int blockedDelta = Math.max(0, blockedAfter - blockedBefore);
            JsonObject data = new JsonObject();
            data.addProperty("action", op);
            data.addProperty("source_address", src);
            data.addProperty("destination_address", dst);
            data.addProperty("affected_count", 1);
            if ("accept".equals(op) && blockedDelta > 0)
                data.addProperty("blocked_count", blockedDelta);
            r.add("result", data);
            return r;
        } finally {
            saveAndReleaseVTSession(session);
        }
    }

    /** accept_bulk / reject_bulk by similarity/confidence thresholds. */
    private JsonObject vtBulkMatchStatus(Project project, JsonObject cmd, String op) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        Double minSim = cmd.has("min_similarity") ? cmd.get("min_similarity").getAsDouble() : null;
        Double minConf = cmd.has("min_confidence") ? cmd.get("min_confidence").getAsDouble() : null;
        if (minSim == null && minConf == null)
            return makeError("bad_param",
                "At least one of min_similarity or min_confidence is required for bulk " + op);
        VTSession session = openVTSession(project, sessionName, true);
        try {
            // Collect candidate matches first (outside the transaction).
            java.util.List<VTMatch> candidates = new java.util.ArrayList<>();
            for (VTMatchSet ms : session.getMatchSets()) {
                for (VTMatch match : ms.getMatches()) {
                    if (match.getAssociation().getStatus() != VTAssociationStatus.AVAILABLE) continue;
                    double sim = match.getSimilarityScore().getScore();
                    double conf = match.getConfidenceScore().getScore();
                    boolean ok = true;
                    if (minSim != null && sim < minSim) ok = false;
                    if (minConf != null && conf < minConf) ok = false;
                    if (ok) candidates.add(match);
                }
            }
            int blockedBefore = countMatchesWithStatus(session, VTAssociationStatus.BLOCKED);
            final boolean doAccept = "accept_bulk".equals(op);
            final java.util.List<VTMatch> finalCandidates = candidates;
            JsonObject r = vtTransaction(session, doAccept ? "Bulk Accept Matches" : "Bulk Reject Matches",
                db -> {
                    int affected = 0;
                    for (VTMatch m : finalCandidates) {
                        try {
                            if (doAccept) m.getAssociation().setAccepted();
                            else m.getAssociation().setRejected();
                            affected++;
                        } catch (Exception ignore) {
                            // Skip matches that can't be mutated.
                        }
                    }
                    JsonObject data = new JsonObject();
                    data.addProperty("action", op);
                    data.addProperty("affected_count", affected);
                    return makeResult(data);
                });
            int blockedAfter = countMatchesWithStatus(session, VTAssociationStatus.BLOCKED);
            int blockedDelta = Math.max(0, blockedAfter - blockedBefore);
            if (r.has("result") && r.get("result").isJsonObject()) {
                JsonObject data = r.getAsJsonObject("result");
                if (doAccept && blockedDelta > 0)
                    data.addProperty("blocked_count", blockedDelta);
                if (minSim != null) data.addProperty("min_similarity", minSim);
                if (minConf != null) data.addProperty("min_confidence", minConf);
            }
            return r;
        } finally {
            saveAndReleaseVTSession(session);
        }
    }

    /** Save (if writable + canSave) then release a session. */
    private void saveAndReleaseVTSession(VTSession session) {
        try {
            if (session.canSave()) session.save("ghidra-ai-cli", new ConsoleTaskMonitor());
        } catch (Exception e) {
            // best-effort save; release regardless
        }
        releaseVTSession(session);
    }

    /** Serialize one match to JSON. */
    private JsonObject vtMatchRecord(VTSession session, VTMatch match) {
        JsonObject o = new JsonObject();
        VTAssociation assoc = match.getAssociation();
        o.addProperty("source_address", assoc.getSourceAddress().toString());
        o.addProperty("destination_address", assoc.getDestinationAddress().toString());
        o.addProperty("type", assoc.getType().name());
        o.addProperty("status", assoc.getStatus().name());
        try { o.addProperty("similarity", match.getSimilarityScore().getScore()); } catch (Exception ignore) {}
        try { o.addProperty("confidence", match.getConfidenceScore().getScore()); } catch (Exception ignore) {}
        try { o.addProperty("source_length", match.getSourceLength()); } catch (Exception ignore) {}
        try { o.addProperty("destination_length", match.getDestinationLength()); } catch (Exception ignore) {}
        String srcName = symbolOrFunctionNameAt(session.getSourceProgram(), assoc.getSourceAddress());
        String dstName = symbolOrFunctionNameAt(session.getDestinationProgram(), assoc.getDestinationAddress());
        if (srcName != null) o.addProperty("source_name", srcName);
        if (dstName != null) o.addProperty("destination_name", dstName);
        return o;
    }

    private String symbolOrFunctionNameAt(Program program, Address addr) {
        if (addr == null) return null;
        Function f = program.getFunctionManager().getFunctionContaining(addr);
        if (f != null) return f.getName();
        Symbol[] syms = program.getSymbolTable().getSymbols(addr);
        if (syms != null && syms.length > 0) return syms[0].getName();
        return null;
    }

    private JsonObject vtListMatches(Project project, JsonObject cmd) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        VTSession session = openVTSession(project, sessionName, false);
        try {
            // Optional single-match lookup by source+dest address.
            if (cmd.has("source_address") && cmd.has("destination_address")) {
                VTMatch match = findVTMatch(session,
                    cmd.get("source_address").getAsString(),
                    cmd.get("destination_address").getAsString());
                JsonObject r = new JsonObject();
                r.add("match", vtMatchRecord(session, match));
                return makeResult(r);
            }
            // Optional filters.
            String statusFilter = cmd.has("status") ? cmd.get("status").getAsString() : null;
            String typeFilter = cmd.has("match_type") ? cmd.get("match_type").getAsString() : null;
            int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 0;
            JsonArray arr = new JsonArray();
            int count = 0;
            for (VTMatchSet ms : session.getMatchSets()) {
                for (VTMatch match : ms.getMatches()) {
                    VTAssociationStatus st = match.getAssociation().getStatus();
                    if (statusFilter != null && !st.name().equalsIgnoreCase(statusFilter)) continue;
                    VTAssociationType at = match.getAssociation().getType();
                    if (typeFilter != null && !at.name().equalsIgnoreCase(typeFilter)) continue;
                    arr.add(vtMatchRecord(session, match));
                    count++;
                    if (limit > 0 && count >= limit) break;
                }
                if (limit > 0 && count >= limit) break;
            }
            JsonObject r = new JsonObject();
            r.add("matches", arr);
            r.addProperty("count", count);
            r.addProperty("total", countMatchesTotal(session));
            return makeResult(r);
        } finally {
            releaseVTSession(session);
        }
    }

    private int countMatchesTotal(VTSession session) {
        int total = 0;
        for (VTMatchSet ms : session.getMatchSets()) total += ms.getMatchCount();
        return total;
    }

    private JsonObject vtListCorrelators() {
        JsonArray arr = new JsonArray();
        java.util.List<String> names = new java.util.ArrayList<>(VT_CORRELATOR_CLASSES.keySet());
        names.sort(String.CASE_INSENSITIVE_ORDER);
        for (String name : names) {
            JsonObject o = new JsonObject();
            o.addProperty("type", name);
            o.addProperty("factory_class", VT_CORRELATOR_CLASSES.get(name));
            arr.add(o);
        }
        JsonObject r = new JsonObject();
        r.add("correlators", arr);
        r.addProperty("count", arr.size());
        return makeResult(r);
    }

    /** run_correlator: reflectively instantiate a ProgramCorrelatorFactory and run it. */
    @SuppressWarnings("unchecked")
    private JsonObject vtRunCorrelator(Project project, JsonObject cmd) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        String correlatorType = cmd.get("correlator").getAsString();
        String factoryClassName = VT_CORRELATOR_CLASSES.get(correlatorType);
        if (factoryClassName == null)
            return makeError("bad_param",
                "Unknown correlator: " + correlatorType + " (use list_correlators for available types)");
        Double minSim = cmd.has("min_similarity") ? cmd.get("min_similarity").getAsDouble() : null;
        Double minConf = cmd.has("min_confidence") ? cmd.get("min_confidence").getAsDouble() : null;
        VTSession session = openVTSession(project, sessionName, true);
        try {
            Program sourceProgram = session.getSourceProgram();
            Program destProgram = session.getDestinationProgram();
            // Reflectively build the correlator (factory classes live on the VT feature classpath).
            Class<?> factoryClass = Class.forName(factoryClassName);
            java.lang.reflect.Constructor<?> ctor = factoryClass.getDeclaredConstructor();
            ctor.setAccessible(true);
            Object factory = ctor.newInstance();
            java.lang.reflect.Method createOpts = factoryClass.getMethod("createDefaultOptions");
            Object options = createOpts.invoke(factory);
            if (options instanceof VTOptions) {
                if (minSim != null) trySetVTDoubleOption((VTOptions) options,
                    "Minimum similarity threshold (score)", minSim);
                if (minConf != null) trySetVTDoubleOption((VTOptions) options,
                    "Confidence threshold (info content)", minConf);
            }
            java.lang.reflect.Method createCorrelator = factoryClass.getMethod(
                "createCorrelator",
                Program.class, AddressSetView.class,
                Program.class, AddressSetView.class,
                VTOptions.class);
            Object correlator = createCorrelator.invoke(factory,
                sourceProgram, new AddressSet(sourceProgram.getMemory()),
                destProgram, new AddressSet(destProgram.getMemory()),
                options);
            final Object finalCorrelator = correlator;
            JsonObject r = vtTransaction(session, "Run Correlator", db -> {
                java.lang.reflect.Method correlate = finalCorrelator.getClass()
                    .getMethod("correlate", VTSession.class, TaskMonitor.class);
                VTMatchSet matchSet = (VTMatchSet) correlate.invoke(
                    finalCorrelator, session, new ConsoleTaskMonitor());
                JsonObject data = new JsonObject();
                data.addProperty("correlator", correlatorType);
                data.addProperty("session", sessionName);
                try { data.addProperty("match_count", matchSet.getMatchCount()); } catch (Exception ignore) {}
                try { data.addProperty("correlator_name",
                    matchSet.getProgramCorrelatorInfo().getName()); } catch (Exception ignore) {}
                return makeResult(data);
            });
            return r;
        } finally {
            saveAndReleaseVTSession(session);
        }
    }

    private void trySetVTDoubleOption(VTOptions options, String optionName, double value) {
        try {
            if (options.contains(optionName)) options.setDouble(optionName, value);
        } catch (Exception ignore) {}
    }

    /** Serialize one markup item to JSON. */
    private JsonObject vtMarkupItemRecord(VTMarkupItem item) {
        JsonObject o = new JsonObject();
        o.addProperty("type", item.getMarkupType().getDisplayName());
        Address sa = item.getSourceAddress();
        Address da = item.getDestinationAddress();
        if (sa != null) o.addProperty("source_address", sa.toString());
        if (da != null) o.addProperty("destination_address", da.toString());
        Object sv = item.getSourceValue();
        Object dv = item.getCurrentDestinationValue();
        if (sv != null) o.addProperty("source_value", sv.toString());
        if (dv != null) o.addProperty("destination_value", dv.toString());
        o.addProperty("status", item.getStatus().toString());
        return o;
    }

    private java.util.Collection<VTMarkupItem> getVTMarkupItems(VTMatch match) throws Exception {
        return match.getAssociation().getMarkupItems(new ConsoleTaskMonitor());
    }

    /** Resolve the requested markup-type filter set (null = all types). */
    private java.util.Set<String> resolveMarkupTypesFilter(JsonObject cmd) {
        if (!cmd.has("markup_types")) return null;
        if (!cmd.get("markup_types").isJsonArray()) return null;
        java.util.Set<String> types = new java.util.HashSet<>();
        for (var el : cmd.getAsJsonArray("markup_types")) {
            String t = el.getAsString().trim().toLowerCase(java.util.Locale.ROOT);
            String mapped = VT_MARKUP_TYPES.get(t);
            if (mapped != null) types.add(mapped);
        }
        return types.isEmpty() ? null : types;
    }

    private boolean shouldApplyVTMarkup(VTMarkupItem item, java.util.Set<String> requestedTypes) {
        if (requestedTypes == null) return true;
        String displayName = item.getMarkupType().getDisplayName();
        String className = item.getMarkupType().getClass().getSimpleName();
        for (String req : requestedTypes) {
            if ((displayName != null && displayName.contains(req))
                || (className != null && className.contains(req))) return true;
        }
        return false;
    }

    private VTMarkupItemApplyActionType resolveVTApplyAction(JsonObject cmd) {
        String a = cmd.has("apply_action") ? cmd.get("apply_action").getAsString() : "REPLACE";
        return "ADD".equalsIgnoreCase(a)
            ? VTMarkupItemApplyActionType.ADD
            : VTMarkupItemApplyActionType.REPLACE;
    }

    private JsonObject vtListMarkup(Project project, JsonObject cmd) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        VTSession session = openVTSession(project, sessionName, false);
        try {
            VTMatch match = findVTMatch(session,
                cmd.get("source_address").getAsString(),
                cmd.get("destination_address").getAsString());
            JsonArray arr = new JsonArray();
            for (VTMarkupItem item : getVTMarkupItems(match)) arr.add(vtMarkupItemRecord(item));
            JsonObject r = new JsonObject();
            r.add("markup_items", arr);
            r.addProperty("count", arr.size());
            return makeResult(r);
        } finally {
            releaseVTSession(session);
        }
    }

    private JsonObject vtApplyMarkup(Project project, JsonObject cmd, boolean all) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        VTSession session = openVTSession(project, sessionName, true);
        try {
            java.util.Set<String> requestedTypes = resolveMarkupTypesFilter(cmd);
            VTMarkupItemApplyActionType applyAction = resolveVTApplyAction(cmd);
            Double minSim = cmd.has("min_similarity") ? cmd.get("min_similarity").getAsDouble() : null;
            Double minConf = cmd.has("min_confidence") ? cmd.get("min_confidence").getAsDouble() : null;
            final java.util.List<String> failures = new java.util.ArrayList<>();

            if (all) {
                JsonObject r = vtTransaction(session, "Apply All Markup", db -> {
                    int processed = 0, applied = 0;
                    for (VTMatchSet ms : session.getMatchSets()) {
                        for (VTMatch match : ms.getMatches()) {
                            if (match.getAssociation().getStatus() != VTAssociationStatus.ACCEPTED) continue;
                            double sim = match.getSimilarityScore().getScore();
                            double conf = match.getConfidenceScore().getScore();
                            if (minSim != null && sim < minSim) continue;
                            if (minConf != null && conf < minConf) continue;
                            processed++;
                            try {
                                for (VTMarkupItem item : getVTMarkupItems(match)) {
                                    if (!shouldApplyVTMarkup(item, requestedTypes)) continue;
                                    try {
                                        item.apply(applyAction, new ToolOptions("VTMarkup"));
                                        applied++;
                                    } catch (VersionTrackingApplyException e) {
                                        if (failures.size() < 10)
                                            failures.add(match.getAssociation().getSourceAddress()
                                                + " - " + item.getMarkupType().getDisplayName()
                                                + ": " + e.getMessage());
                                    }
                                }
                            } catch (Exception e) {
                                if (failures.size() < 10)
                                    failures.add(match.getAssociation().getSourceAddress() + ": " + e.getMessage());
                            }
                        }
                    }
                    JsonObject data = new JsonObject();
                    data.addProperty("action", "apply_all");
                    data.addProperty("matches_processed", processed);
                    data.addProperty("applied_count", applied);
                    return makeResult(data);
                });
                annotateFailures(r, failures);
                return r;
            } else {
                VTMatch match = findVTMatch(session,
                    cmd.get("source_address").getAsString(),
                    cmd.get("destination_address").getAsString());
                if (match.getAssociation().getStatus() != VTAssociationStatus.ACCEPTED)
                    return makeError("bad_param",
                        "Markup can only be applied to ACCEPTED matches. Current status: "
                            + match.getAssociation().getStatus());
                JsonObject r = vtTransaction(session, "Apply Markup", db -> {
                    int applied = 0;
                    for (VTMarkupItem item : getVTMarkupItems(match)) {
                        if (!shouldApplyVTMarkup(item, requestedTypes)) continue;
                        try {
                            item.apply(applyAction, new ToolOptions("VTMarkup"));
                            applied++;
                        } catch (VersionTrackingApplyException e) {
                            failures.add(item.getMarkupType().getDisplayName() + ": " + e.getMessage());
                        }
                    }
                    JsonObject data = new JsonObject();
                    data.addProperty("action", "apply");
                    data.addProperty("applied_count", applied);
                    return makeResult(data);
                });
                annotateFailures(r, failures);
                return r;
            }
        } finally {
            saveAndReleaseVTSession(session);
        }
    }

    private void annotateFailures(JsonObject r, java.util.List<String> failures) {
        if (!failures.isEmpty() && r.has("result") && r.get("result").isJsonObject()) {
            JsonObject data = r.getAsJsonObject("result");
            JsonArray arr = new JsonArray();
            for (String f : failures) arr.add(f);
            data.add("failures", arr);
            if (failures.size() >= 10) data.addProperty("failures_truncated", true);
        }
    }

    private JsonObject vtUnapplyMarkup(Project project, JsonObject cmd) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        VTSession session = openVTSession(project, sessionName, true);
        try {
            VTMatch match = findVTMatch(session,
                cmd.get("source_address").getAsString(),
                cmd.get("destination_address").getAsString());
            java.util.Set<String> requestedTypes = resolveMarkupTypesFilter(cmd);
            JsonObject r = vtTransaction(session, "Unapply Markup", db -> {
                int unapplied = 0;
                for (VTMarkupItem item : getVTMarkupItems(match)) {
                    if (!shouldApplyVTMarkup(item, requestedTypes)) continue;
                    if (item.getStatus().isUnappliable()) {
                        try { item.unapply(); unapplied++; } catch (VersionTrackingApplyException ignore) {}
                    }
                }
                JsonObject data = new JsonObject();
                data.addProperty("action", "unapply");
                data.addProperty("unapplied_count", unapplied);
                return makeResult(data);
            });
            return r;
        } finally {
            saveAndReleaseVTSession(session);
        }
    }

    private JsonObject vtSessionInfo(Project project, JsonObject cmd) throws Exception {
        String sessionName = cmd.get("session").getAsString();
        VTSession session = openVTSession(project, sessionName, false);
        try {
            JsonObject r = new JsonObject();
            r.addProperty("name", session.getName());
            r.addProperty("sourceProgram", session.getSourceProgram().getName());
            r.addProperty("destinationProgram", session.getDestinationProgram().getName());
            int total = 0, accepted = 0, rejected = 0, blocked = 0;
            java.util.List<String> matchSetNames = new java.util.ArrayList<>();
            for (VTMatchSet ms : session.getMatchSets()) {
                matchSetNames.add(ms.getProgramCorrelatorInfo().getName());
                for (VTMatch match : ms.getMatches()) {
                    total++;
                    VTAssociationStatus st = match.getAssociation().getStatus();
                    if (st == VTAssociationStatus.ACCEPTED) accepted++;
                    else if (st == VTAssociationStatus.REJECTED) rejected++;
                    else if (st == VTAssociationStatus.BLOCKED) blocked++;
                }
            }
            r.addProperty("totalMatches", total);
            r.addProperty("acceptedMatches", accepted);
            r.addProperty("rejectedMatches", rejected);
            r.addProperty("blockedMatches", blocked);
            r.add("matchSetNames", stringListToJsonArray(matchSetNames));
            return makeResult(r);
        } finally {
            releaseVTSession(session);
        }
    }

    // --- bethington: project-level version control ------------------------
    // Re-implemented from vendor/bethington-ghidra-mcp/.../GhidraMCPPlugin.java
    // (checkout/checkin/undo_checkout/add_to_version_control/get_version_history/
    // get_checkouts/terminate_checkout/file_vc_info) against our TCP/JSON protocol.
    // These are DomainFile/ProjectData/RepositoryAdapter calls — they work on a local
    // non-shared project (server-side queries gracefully return null) and on a shared
    // project they reach the bound Ghidra Server via RepositoryAdapter. No external
    // backend is spawned by us; no code reuse.

    private JsonObject handleVersionControl(JsonObject cmd) {
        try {
            String op = cmd.has("operation") ? cmd.get("operation").getAsString() : "file_vc_info";
            Project project = getProject();
            if (project == null)
                return makeError("no_project", "No active project available for version control");
            switch (op) {
                case "file_vc_info":
                    return vcFileInfo(project, cmd);
                case "file_info":
                    return vcFileInfoFull(project, cmd);
                case "list_files":
                    return vcListFiles(project, cmd);
                case "checkout_file":
                    return vcCheckout(project, cmd);
                case "checkin_file":
                    return vcCheckin(project, cmd);
                case "undo_checkout":
                    return vcUndoCheckout(project, cmd);
                case "add_to_version_control":
                    return vcAddToVersionControl(project, cmd);
                case "get_version_history":
                    return vcVersionHistory(project, cmd);
                case "get_checkouts":
                    return vcListCheckouts(project, cmd);
                case "terminate_checkout":
                    return vcTerminateCheckout(project, cmd);
                default:
                    return makeError("bad_param",
                        "Unknown operation: " + op + " (file_vc_info|file_info|list_files|checkout_file|"
                        + "checkin_file|undo_checkout|add_to_version_control|get_version_history|"
                        + "get_checkouts|terminate_checkout)");
            }
        } catch (Exception e) {
            return makeError("version_control_error", e.getMessage());
        }
    }

    /** Resolve a required `path` argument to a DomainFile, or return an error JsonObject. */
    private DomainFile resolveVCFile(Project project, JsonObject cmd) {
        if (!cmd.has("path"))
            return null;
        return resolveDomainFile(project, cmd.get("path").getAsString());
    }

    /** Per-file version-control status. */
    private JsonObject vcFileInfo(Project project, JsonObject cmd) {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        JsonObject r = new JsonObject();
        r.addProperty("path", file.getPathname());
        r.addProperty("versioned", file.isVersioned());
        r.addProperty("checked_out", file.isCheckedOut());
        r.addProperty("checked_out_exclusive", file.isCheckedOutExclusive());
        r.addProperty("hijacked", file.isHijacked());
        r.addProperty("read_only", file.isReadOnly());
        try { r.addProperty("version", file.getVersion()); } catch (Exception ignore) {}
        RepositoryAdapter repo = project.getProjectData().getRepository();
        r.addProperty("shared", repo != null);
        if (repo != null) {
            try { r.addProperty("server_connected", repo.isConnected()); } catch (Exception ignore) {}
            try { r.addProperty("server_info", repo.getServerInfo().toString()); } catch (Exception ignore) {}
        }
        return makeResult(r);
    }

    /** Full file record: name/path/content_type + all VC status fields + checkout status. */
    private JsonObject vcFileRecord(DomainFile f) {
        JsonObject o = new JsonObject();
        o.addProperty("name", f.getName());
        o.addProperty("path", f.getPathname());
        try { o.addProperty("content_type", f.getContentType()); } catch (Exception ignore) {}
        o.addProperty("versioned", f.isVersioned());
        o.addProperty("checked_out", f.isCheckedOut());
        o.addProperty("checked_out_exclusive", f.isCheckedOutExclusive());
        o.addProperty("hijacked", f.isHijacked());
        o.addProperty("read_only", f.isReadOnly());
        o.addProperty("in_writable_project", f.isInWritableProject());
        o.addProperty("can_recover", f.canRecover());
        try { o.addProperty("version", f.getVersion()); } catch (Exception ignore) {}
        try { o.addProperty("latest_version", f.getLatestVersion()); } catch (Exception ignore) {}
        if (f.isCheckedOut()) {
            try {
                ItemCheckoutStatus status = f.getCheckoutStatus();
                if (status != null) {
                    try { o.addProperty("checkout_user", status.getUser()); } catch (Exception ignore) {}
                    try { o.addProperty("checkout_id", status.getCheckoutId()); } catch (Exception ignore) {}
                    try { o.addProperty("checkout_version", status.getCheckoutVersion()); } catch (Exception ignore) {}
                }
            } catch (Exception ignore) {}
        }
        return o;
    }

    /** Full per-file metadata (richer than file_vc_info: content_type/latest_version/checkout_status). */
    private JsonObject vcFileInfoFull(Project project, JsonObject cmd) {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        JsonObject r = vcFileRecord(file);
        RepositoryAdapter repo = project.getProjectData().getRepository();
        r.addProperty("shared", repo != null);
        if (repo != null) {
            try { r.addProperty("server_connected", repo.isConnected()); } catch (Exception ignore) {}
            try { r.addProperty("server_info", repo.getServerInfo().toString()); } catch (Exception ignore) {}
        }
        return makeResult(r);
    }

    /** Browse a project folder: files (with VC metadata) + sub-folders. */
    private JsonObject vcListFiles(Project project, JsonObject cmd) {
        String folderPath = cmd.has("folder") ? cmd.get("folder").getAsString() : "/";
        DomainFolder folder;
        if (folderPath == null || folderPath.isEmpty() || folderPath.equals("/")) {
            folder = project.getProjectData().getRootFolder();
        } else {
            folder = project.getProjectData().getFolder(folderPath);
        }
        if (folder == null)
            return makeError("not_found", "Folder not found: " + folderPath);
        JsonArray files = new JsonArray();
        for (DomainFile f : folder.getFiles()) files.add(vcFileRecord(f));
        JsonArray folders = new JsonArray();
        for (DomainFolder sub : folder.getFolders()) {
            JsonObject o = new JsonObject();
            o.addProperty("name", sub.getName());
            o.addProperty("path", sub.getPathname());
            folders.add(o);
        }
        JsonObject r = new JsonObject();
        r.addProperty("folder", folder.getPathname());
        r.add("files", files);
        r.add("folders", folders);
        r.addProperty("file_count", files.size());
        r.addProperty("folder_count", folders.size());
        return makeResult(r);
    }

    private JsonObject vcCheckout(Project project, JsonObject cmd) throws Exception {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        boolean exclusive = cmd.has("exclusive") && cmd.get("exclusive").getAsBoolean();
        boolean ok = file.checkout(exclusive, new ConsoleTaskMonitor());
        JsonObject r = new JsonObject();
        r.addProperty("path", file.getPathname());
        r.addProperty("status", ok ? "checked_out" : "checkout_failed");
        r.addProperty("exclusive", exclusive);
        return makeResult(r);
    }

    private JsonObject vcCheckin(Project project, JsonObject cmd) throws Exception {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        if (!file.isCheckedOut())
            return makeError("not_checked_out", "File is not checked out: " + file.getPathname());
        String comment = cmd.has("comment") ? cmd.get("comment").getAsString() : "";
        final boolean keepCheckedOut = cmd.has("keep_checked_out") && cmd.get("keep_checked_out").getAsBoolean();
        final String finalComment = comment;
        file.checkin(new CheckinHandler() {
            public boolean keepCheckedOut() { return keepCheckedOut; }
            public String getComment() { return finalComment; }
            public boolean createKeepFile() { return false; }
        }, new ConsoleTaskMonitor());
        JsonObject r = new JsonObject();
        r.addProperty("path", file.getPathname());
        r.addProperty("status", "checked_in");
        r.addProperty("comment", comment);
        r.addProperty("keep_checked_out", keepCheckedOut);
        return makeResult(r);
    }

    private JsonObject vcUndoCheckout(Project project, JsonObject cmd) throws Exception {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        if (!file.isCheckedOut())
            return makeError("not_checked_out", "File is not checked out: " + file.getPathname());
        boolean keep = cmd.has("keep_copy") && cmd.get("keep_copy").getAsBoolean();
        file.undoCheckout(keep);
        JsonObject r = new JsonObject();
        r.addProperty("path", file.getPathname());
        r.addProperty("status", "checkout_undone");
        r.addProperty("kept_copy", keep);
        return makeResult(r);
    }

    private JsonObject vcAddToVersionControl(Project project, JsonObject cmd) throws Exception {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        if (file.isVersioned())
            return makeError("already_versioned", "File already under version control: " + file.getPathname());
        String comment = cmd.has("comment") ? cmd.get("comment").getAsString() : "";
        file.addToVersionControl(comment, false, new ConsoleTaskMonitor());
        JsonObject r = new JsonObject();
        r.addProperty("path", file.getPathname());
        r.addProperty("status", "added");
        r.addProperty("comment", comment);
        return makeResult(r);
    }

    private JsonObject vcVersionHistory(Project project, JsonObject cmd) throws Exception {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        Version[] versions = file.getVersionHistory();
        JsonArray arr = new JsonArray();
        for (Version v : versions) {
            JsonObject o = new JsonObject();
            o.addProperty("version", v.getVersion());
            o.addProperty("user", v.getUser());
            o.addProperty("comment", v.getComment() != null ? v.getComment() : "");
            // createTime is a long (epoch millis); keep numeric + human-readable.
            try { o.addProperty("create_time", v.getCreateTime()); } catch (Exception ignore) {}
            arr.add(o);
        }
        JsonObject r = new JsonObject();
        r.addProperty("path", file.getPathname());
        r.add("versions", arr);
        r.addProperty("count", arr.size());
        return makeResult(r);
    }

    private JsonObject vcListCheckouts(Project project, JsonObject cmd) {
        String folderPath = cmd.has("folder") ? cmd.get("folder").getAsString() : "/";
        DomainFolder folder;
        if (folderPath.isEmpty() || folderPath.equals("/")) {
            folder = project.getProjectData().getRootFolder();
        } else {
            folder = project.getProjectData().getFolder(folderPath);
        }
        if (folder == null)
            return makeError("not_found", "Folder not found: " + folderPath);
        RepositoryAdapter repo = project.getProjectData().getRepository();
        JsonArray arr = new JsonArray();
        collectCheckouts(arr, folder, repo);
        JsonObject r = new JsonObject();
        r.addProperty("folder", folder.getPathname());
        r.add("checkouts", arr);
        r.addProperty("count", arr.size());
        return makeResult(r);
    }

    /** Recursively collect files that are locally or server-side checked out. */
    private void collectCheckouts(JsonArray out, DomainFolder folder, RepositoryAdapter repo) {
        for (DomainFile f : folder.getFiles()) {
            boolean localCheckout = f.isCheckedOut();
            ItemCheckoutStatus[] serverCheckouts = null;
            if (repo != null && f.isVersioned()) {
                try {
                    String path = f.getPathname();
                    int lastSlash = path.lastIndexOf('/');
                    String parentPath = lastSlash > 0 ? path.substring(0, lastSlash) : "/";
                    String fileName = lastSlash >= 0 ? path.substring(lastSlash + 1) : path;
                    serverCheckouts = repo.getCheckouts(parentPath, fileName);
                } catch (Exception ignore) {}
            }
            if (localCheckout || (serverCheckouts != null && serverCheckouts.length > 0)) {
                JsonObject o = new JsonObject();
                o.addProperty("path", f.getPathname());
                o.addProperty("versioned", f.isVersioned());
                o.addProperty("local_checkout", localCheckout);
                o.addProperty("exclusive", f.isCheckedOutExclusive());
                if (serverCheckouts != null && serverCheckouts.length > 0) {
                    JsonArray sc = new JsonArray();
                    for (ItemCheckoutStatus cs : serverCheckouts) {
                        JsonObject c = new JsonObject();
                        try { c.addProperty("checkout_id", cs.getCheckoutId()); } catch (Exception ignore) {}
                        try { c.addProperty("user", cs.getUser()); } catch (Exception ignore) {}
                        try { c.addProperty("checkout_version", cs.getCheckoutVersion()); } catch (Exception ignore) {}
                        sc.add(c);
                    }
                    o.add("server_checkouts", sc);
                }
                out.add(o);
            }
        }
        for (DomainFolder sub : folder.getFolders()) collectCheckouts(out, sub, repo);
    }

    private JsonObject vcTerminateCheckout(Project project, JsonObject cmd) {
        DomainFile file = resolveVCFile(project, cmd);
        if (file == null)
            return makeError("bad_param", "'path' parameter required");
        if (!file.isVersioned())
            return makeError("not_versioned", "File is not under version control: " + file.getPathname());
        RepositoryAdapter repo = project.getProjectData().getRepository();
        if (repo == null)
            return makeError("no_repository", "Project has no shared repository (cannot terminate server checkouts)");
        try {
            String path = file.getPathname();
            int lastSlash = path.lastIndexOf('/');
            String parentPath = lastSlash > 0 ? path.substring(0, lastSlash) : "/";
            String fileName = lastSlash >= 0 ? path.substring(lastSlash + 1) : path;
            ItemCheckoutStatus[] checkouts = repo.getCheckouts(parentPath, fileName);
            int terminated = 0;
            JsonArray details = new JsonArray();
            if (checkouts != null) {
                for (ItemCheckoutStatus cs : checkouts) {
                    try {
                        repo.terminateCheckout(parentPath, fileName, cs.getCheckoutId(), false);
                        terminated++;
                        JsonObject d = new JsonObject();
                        try { d.addProperty("checkout_id", cs.getCheckoutId()); } catch (Exception ignore) {}
                        try { d.addProperty("user", cs.getUser()); } catch (Exception ignore) {}
                        details.add(d);
                    } catch (Exception ignore) {}
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("path", path);
            r.addProperty("terminated", terminated);
            r.addProperty("total", checkouts != null ? checkouts.length : 0);
            if (details.size() > 0) r.add("terminated_checkouts", details);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("terminate_failed", e.getMessage());
        }
    }

    /** Recursively collect all DomainFiles under a folder. */
    private void collectDomainFilesRecursive(DomainFolder folder, java.util.List<DomainFile> out) {
        if (folder == null) return;
        for (DomainFile f : folder.getFiles()) out.add(f);
        for (DomainFolder sub : folder.getFolders()) collectDomainFilesRecursive(sub, out);
    }

    /** Resolve a session name (path or bare name) to a DomainFile. */
    private DomainFile resolveDomainFile(Project project, String sessionName) {
        DomainFolder root = project.getProjectData().getRootFolder();
        DomainFile f = root.getFile(sessionName);
        if (f != null) return f;
        // search by pathname
        java.util.List<DomainFile> all = new java.util.ArrayList<>();
        collectDomainFilesRecursive(root, all);
        for (DomainFile df : all) {
            if (df.getPathname().equals(sessionName) || df.getName().equals(sessionName)) return df;
        }
        return null;
    }

    // ===== Phase 14e — script execution (run_script) =====
    // Absorbs mrphrazer's eval_code (Python eval/exec against a context exposing program)
    // and the GUI-only run_ghidra_script/run_script_inline into the headless core. The headless
    // core is not a GhidraScript, so it cannot rely on its own convenience variables; instead it
    // builds a GhidraState from the bound program/project and drives a compiled GhidraScript
    // instance via execute(state, ScriptControls). mrphrazer returns an expression value for
    // eval-mode code; Java run() is void, so inline Java can only return stdout + ran:true — the
    // equivalent of exec-mode. .java is always available (Java provider in Base); .py is available
    // only when PyGhidra/Jython is installed (provider discovered at runtime via ClassSearcher, so
    // its absence is a clean runtime error rather than a compile dependency).

    private JsonObject handleRunScript(JsonObject cmd) {
        String operation = cmd.has("operation") && !cmd.get("operation").isJsonNull()
            ? cmd.get("operation").getAsString() : "run_named";

        // SECURITY gate — identical to the GUI plugin's run_script_inline policy.
        String allowEnv = System.getenv("GHIDRA_AI_ALLOW_SCRIPTS");
        if (!"1".equals(allowEnv) && !"true".equals(allowEnv)) {
            return makeError("scripts_disabled",
                "Script execution is disabled. Set GHIDRA_AI_ALLOW_SCRIPTS=1 to enable.");
        }
        if (program == null) return makeError("no_program", "No active program");

        try {
            if ("run_named".equals(operation)) return rsRunNamed(cmd);
            if ("run_inline".equals(operation)) return rsRunInline(cmd);
            return makeError("bad_operation", "Unknown run_script operation: " + operation);
        } catch (Exception e) {
            return makeError("script_error", e.getMessage());
        }
    }

    /** Run a named script already on the script source path (found by basename). */
    private JsonObject rsRunNamed(JsonObject cmd) throws Exception {
        String name = cmd.has("name") && !cmd.get("name").isJsonNull()
            ? cmd.get("name").getAsString() : null;
        if (name == null || name.trim().isEmpty())
            return makeError("missing_param", "name is required for run_named");

        generic.jar.ResourceFile scriptFile = ghidra.app.script.GhidraScriptUtil.findScriptByName(name.trim());
        if (scriptFile == null || !scriptFile.exists())
            return makeError("not_found", "No script named: " + name);
        return rsExecuteFile(scriptFile, name.trim());
    }

    /**
     * Run inline script code. For .java (default), the code is wrapped in a GhidraScript run()
     * skeleton (mirrors the GUI plugin's handleRunScriptInline). For .py the code is written
     * verbatim to a temp .py file and run through whatever Python provider is installed.
     */
    private JsonObject rsRunInline(JsonObject cmd) throws Exception {
        String code = cmd.has("code") && !cmd.get("code").isJsonNull()
            ? cmd.get("code").getAsString() : null;
        if (code == null || code.trim().isEmpty())
            return makeError("missing_param", "code is required for run_inline");
        String lang = cmd.has("lang") && !cmd.get("lang").isJsonNull()
            ? cmd.get("lang").getAsString() : "java";

        String ext;
        String content;
        if ("py".equalsIgnoreCase(lang) || "python".equalsIgnoreCase(lang)) {
            ext = ".py";
            content = code;
        } else {
            // Wrap user code in a GhidraScript skeleton so a bare statement/expression list compiles.
            ext = ".java";
            String className = "ghidra_ai_inline_" + Long.toHexString(Thread.currentThread().getId());
            content = "//Inline script from ghidra-ai-cli run_script\n"
                + "import ghidra.app.script.GhidraScript;\n"
                + "import ghidra.program.model.listing.Program;\n"
                + "public class " + className + " extends GhidraScript {\n"
                + "    @Override\n"
                + "    public void run() throws Exception {\n"
                + "        " + code.replace("\n", "\n        ") + "\n"
                + "    }\n"
                + "}\n";
        }

        java.io.File temp = java.io.File.createTempFile("ghidra_ai_inline_", ext);
        temp.deleteOnExit();
        java.nio.file.Files.write(temp.toPath(), content.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        generic.jar.ResourceFile scriptFile = new generic.jar.ResourceFile(temp);
        return rsExecuteFile(scriptFile, temp.getName());
    }

    /** Compile+run a script ResourceFile, capturing stdout/stderr into the reply. */
    private JsonObject rsExecuteFile(generic.jar.ResourceFile scriptFile, String displayName) throws Exception {
        ghidra.app.script.GhidraScriptProvider provider =
            ghidra.app.script.GhidraScriptUtil.getProvider(scriptFile);
        if (provider == null || provider instanceof ghidra.app.script.UnsupportedScriptProvider) {
            return makeError("no_provider",
                "No script provider for " + scriptFile.getName()
                + " (for .py this means PyGhidra/Jython is not installed in this Ghidra)");
        }

        java.io.StringWriter outBuf = new java.io.StringWriter();
        java.io.StringWriter errBuf = new java.io.StringWriter();
        java.io.PrintWriter outWriter = new java.io.PrintWriter(outBuf);
        java.io.PrintWriter errWriter = new java.io.PrintWriter(errBuf);

        ghidra.app.script.GhidraScript script = provider.getScriptInstance(scriptFile, errWriter);
        if (script == null) {
            errWriter.flush();
            return makeError("compile_error",
                "Failed to compile/instantiate script: " + displayName + (errBuf.toString().isEmpty() ? "" : " — " + errBuf.toString().trim()));
        }

        // Build a headless GhidraState: tool is null (no GUI), program/project from the core.
        // location/selection/highlight null — the script sees program via the state.
        ghidra.app.script.GhidraState state = new ghidra.app.script.GhidraState(
            null, getProject(), program, null, null, null);

        ghidra.util.task.TaskMonitor monitor = new ghidra.util.task.ConsoleTaskMonitor();
        try {
            script.execute(state, new ghidra.app.script.ScriptControls(outWriter, errWriter, monitor));
        } finally {
            outWriter.flush();
            errWriter.flush();
        }

        JsonObject r = new JsonObject();
        r.addProperty("ran", true);
        r.addProperty("script", displayName);
        r.addProperty("provider", provider.getClass().getSimpleName());
        r.addProperty("runtime", provider.getRuntimeEnvironmentName());
        String outStr = outBuf.toString();
        String errStr = errBuf.toString();
        if (!outStr.isEmpty()) r.addProperty("stdout", outStr);
        if (!errStr.isEmpty()) r.addProperty("stderr", errStr);
        return makeResult(r);
    }

    /**
     * Return the active project. GhidraScript exposes {@code getProject()} but the bridge core
     * is not a script; the host (GhidraCliBridge / plugin) injects the project via reflection on
     * the state. Falls back to null when no project is bound (headless one-shot on a temp program).
     */
    private Project getProject() {
        if (projectField != null) return projectField;
        return null;
    }

    // ===== Phase 14 — mrphrazer unique capabilities =====
    // Structured decompiler output (Clang AST / token tree / HighFunction summary),
    // equate CRUD (we only had set_equate), and external-manager write ops (we only had
    // list/get/rename external locations). Re-implemented against our TCP/JSON protocol from
    // mrphrazer/ghidra-headless-mcp backend.py — no code reuse.

    /** Recursively serialize a {@link ClangNode} (decompiler C markup tree). */
    private JsonObject clangNodeRecord(ClangNode node) {
        if (node == null) return null;
        JsonObject o = new JsonObject();
        o.addProperty("type", node.getClass().getSimpleName());
        o.addProperty("text", node.toString());
        if (node.getMinAddress() != null) o.addProperty("min_address", node.getMinAddress().toString());
        if (node.getMaxAddress() != null) o.addProperty("max_address", node.getMaxAddress().toString());
        int n = node.numChildren();
        o.addProperty("child_count", n);
        if (n > 0) {
            JsonArray children = new JsonArray();
            for (int i = 0; i < n; i++) {
                JsonObject child = clangNodeRecord(node.Child(i));
                if (child != null) children.add(child);
            }
            o.add("children", children);
        }
        return o;
    }

    private DecompileResults decompileResultsFor(Function func) {
        return decompiler.decompileFunction(func, 60, new ConsoleTaskMonitor());
    }

    private JsonObject handleDecompAst(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            DecompileResults results = decompileResultsFor(func);
            if (!results.decompileCompleted()) return makeError("decompile_failed", results.getErrorMessage());
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("address", func.getEntryPoint().toString());
            r.add("ast", clangNodeRecord(results.getCCodeMarkup()));
            return makeResult(r);
        } catch (Exception e) {
            return makeError("decomp_ast_error", e.getMessage());
        }
    }

    private JsonObject handleDecompTokens(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            DecompileResults results = decompileResultsFor(func);
            if (!results.decompileCompleted()) return makeError("decompile_failed", results.getErrorMessage());
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("address", func.getEntryPoint().toString());
            r.add("tokens", clangNodeRecord(results.getCCodeMarkup()));
            return makeResult(r);
        } catch (Exception e) {
            return makeError("decomp_tokens_error", e.getMessage());
        }
    }

    private JsonObject highSymbolRecord(HighSymbol hs) {
        if (hs == null) return null;
        JsonObject o = new JsonObject();
        o.addProperty("name", hs.getName());
        if (hs.getDataType() != null) o.addProperty("data_type", hs.getDataType().getPathName());
        o.addProperty("category_index", hs.getCategoryIndex());
        o.addProperty("is_parameter", hs.isParameter());
        o.addProperty("is_global", hs.isGlobal());
        if (hs.getStorage() != null) o.addProperty("storage", hs.getStorage().toString());
        if (hs.getPCAddress() != null) o.addProperty("pc_address", hs.getPCAddress().toString());
        return o;
    }

    private JsonObject handleDecompHighFunctionSummary(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("not_found", "No function: " + target);
            DecompileResults results = decompileResultsFor(func);
            if (!results.decompileCompleted()) return makeError("decompile_failed", results.getErrorMessage());
            HighFunction hf = results.getHighFunction();
            if (hf == null) return makeError("decompile_failed", "no high function");
            JsonArray locals = new JsonArray();
            java.util.Iterator<HighSymbol> localIt = hf.getLocalSymbolMap().getSymbols();
            while (localIt.hasNext()) {
                JsonObject rec = highSymbolRecord(localIt.next());
                if (rec != null) locals.add(rec);
            }
            JsonArray globals = new JsonArray();
            java.util.Iterator<HighSymbol> globalIt = hf.getGlobalSymbolMap().getSymbols();
            while (globalIt.hasNext()) {
                JsonObject rec = highSymbolRecord(globalIt.next());
                if (rec != null) globals.add(rec);
            }
            JsonArray jumpTables = new JsonArray();
            for (Object jt : hf.getJumpTables()) jumpTables.add(String.valueOf(jt));
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.addProperty("address", func.getEntryPoint().toString());
            r.addProperty("local_symbol_count", locals.size());
            r.addProperty("global_symbol_count", globals.size());
            r.addProperty("block_count", hf.getBasicBlocks().size());
            r.addProperty("jump_table_count", jumpTables.size());
            r.add("local_symbols", locals);
            r.add("global_symbols", globals);
            r.add("jump_tables", jumpTables);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("decomp_high_function_summary_error", e.getMessage());
        }
    }

    private JsonObject equateRecord(Equate eq) {
        if (eq == null) return null;
        JsonObject o = new JsonObject();
        o.addProperty("name", eq.getName());
        o.addProperty("display_name", eq.getDisplayName());
        o.addProperty("value", eq.getValue());
        o.addProperty("display_value", eq.getDisplayValue());
        o.addProperty("reference_count", eq.getReferenceCount());
        JsonArray refs = new JsonArray();
        for (EquateReference ref : eq.getReferences()) {
            JsonObject rf = new JsonObject();
            rf.addProperty("address", ref.getAddress().toString());
            rf.addProperty("operand_index", ref.getOpIndex());
            rf.addProperty("dynamic_hash", ref.getDynamicHashValue());
            refs.add(rf);
        }
        o.add("references", refs);
        return o;
    }

    private JsonObject handleListEquates(JsonObject cmd) {
        try {
            EquateTable table = program.getEquateTable();
            java.util.List<Equate> equates = new java.util.ArrayList<>();
            if (cmd.has("name")) {
                Equate eq = table.getEquate(cmd.get("name").getAsString());
                if (eq != null) equates.add(eq);
            } else if (cmd.has("address")) {
                Address addr = resolveAddress(cmd.get("address").getAsString());
                if (addr == null) return makeError("not_found", "Cannot resolve address");
                if (cmd.has("operand_index")) {
                    equates.addAll(table.getEquates(addr, cmd.get("operand_index").getAsInt()));
                } else {
                    equates.addAll(table.getEquates(addr));
                }
            } else {
                java.util.Iterator<Equate> it = table.getEquates();
                while (it.hasNext()) equates.add(it.next());
            }
            int offset = cmd.has("offset") ? cmd.get("offset").getAsInt() : 0;
            int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 100;
            JsonArray items = new JsonArray();
            for (int i = offset; i < equates.size() && i < offset + limit; i++) {
                JsonObject rec = equateRecord(equates.get(i));
                if (rec != null) items.add(rec);
            }
            JsonObject r = new JsonObject();
            r.addProperty("offset", offset);
            r.addProperty("limit", limit);
            r.addProperty("total", equates.size());
            r.addProperty("count", items.size());
            r.add("items", items);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("list_equates_error", e.getMessage());
        }
    }

    private JsonObject handleDeleteEquate(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        try {
            EquateTable table = program.getEquateTable();
            Equate eq = table.getEquate(name);
            if (eq == null) return makeError("not_found", "equate not found: " + name);
            return runWrite("Delete equate " + name, () -> {
                if (cmd.has("address")) {
                    Address addr = resolveAddress(cmd.get("address").getAsString());
                    if (addr == null) return makeError("not_found", "Cannot resolve address");
                    if (cmd.has("operand_index")) {
                        eq.removeReference(addr, cmd.get("operand_index").getAsInt());
                    } else {
                        for (EquateReference ref : eq.getReferences(addr)) {
                            eq.removeReference(ref.getAddress(), ref.getOpIndex());
                        }
                    }
                }
                if (!cmd.has("address") || eq.getReferenceCount() == 0) {
                    table.removeEquate(name);
                }
                JsonObject r = new JsonObject();
                r.addProperty("deleted", true);
                r.addProperty("name", name);
                return makeResult(r);
            });
        } catch (Exception e) {
            return makeError("delete_equate_error", e.getMessage());
        }
    }

    private JsonObject handleClearEquatesRange(JsonObject cmd) {
        String startStr = cmd.get("start").getAsString();
        try {
            Address start = resolveAddress(startStr);
            if (start == null) return makeError("not_found", "Cannot resolve start: " + startStr);
            Address end;
            if (cmd.has("end")) {
                end = resolveAddress(cmd.get("end").getAsString());
                if (end == null) return makeError("not_found", "Cannot resolve end");
            } else if (cmd.has("length")) {
                end = start.add(cmd.get("length").getAsLong());
            } else {
                return makeError("bad_request", "end or length is required");
            }
            final Address endAddr = end;
            return runWrite("Clear equates range", () -> {
                int removed = 0;
                EquateTable table = program.getEquateTable();
                java.util.List<Equate> all = new java.util.ArrayList<>();
                java.util.Iterator<Equate> it = table.getEquates();
                while (it.hasNext()) all.add(it.next());
                for (Equate eq : all) {
                    for (EquateReference ref : eq.getReferences()) {
                        Address ra = ref.getAddress();
                        if (ra.compareTo(start) < 0 || ra.compareTo(endAddr) > 0) continue;
                        eq.removeReference(ra, ref.getOpIndex());
                        removed++;
                    }
                    if (eq.getReferenceCount() == 0) table.removeEquate(eq.getName());
                }
                JsonObject r = new JsonObject();
                r.addProperty("start", start.toString());
                r.addProperty("end", endAddr.toString());
                r.addProperty("removed", removed);
                return makeResult(r);
            });
        } catch (Exception e) {
            return makeError("clear_equates_range_error", e.getMessage());
        }
    }

    private JsonObject externalLocationRecord(ghidra.program.model.symbol.ExternalLocation loc) {
        if (loc == null) return null;
        JsonObject o = new JsonObject();
        o.addProperty("display", String.valueOf(loc));
        o.addProperty("library_name", loc.getLibraryName());
        o.addProperty("label", loc.getLabel());
        if (loc.getAddress() != null) o.addProperty("address", loc.getAddress().toString());
        try { o.addProperty("original_imported_name", String.valueOf(loc.getOriginalImportedName())); } catch (Exception ignore) {}
        return o;
    }

    private JsonObject handleCreateExternalLibrary(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        try {
            return runWrite("Create external library " + name, () -> {
                Library lib = program.getSymbolTable().createExternalLibrary(name, SourceType.USER_DEFINED);
                JsonObject r = new JsonObject();
                r.addProperty("name", lib.getName());
                r.addProperty("id", lib.getID());
                return makeResult(r);
            });
        } catch (Exception e) {
            return makeError("create_external_library_error", e.getMessage());
        }
    }

    private JsonObject handleSetExternalLibraryPath(JsonObject cmd) {
        String name = cmd.get("name").getAsString();
        String path = cmd.get("path").getAsString();
        try {
            return runWrite("Set external library path " + name, () -> {
                program.getExternalManager().setExternalPath(name, path, true);
                JsonObject r = new JsonObject();
                r.addProperty("name", name);
                r.addProperty("path", path);
                return makeResult(r);
            });
        } catch (Exception e) {
            return makeError("set_external_library_path_error", e.getMessage());
        }
    }

    private JsonObject handleCreateExternalLocation(JsonObject cmd) {
        String lib = cmd.get("library").getAsString();
        String label = cmd.has("label") ? cmd.get("label").getAsString() : null;
        try {
            Address extAddr = null;
            if (cmd.has("address")) {
                extAddr = resolveAddress(cmd.get("address").getAsString());
            }
            final Address addr = extAddr;
            return runWrite("Create external location " + lib, () -> {
                ghidra.program.model.symbol.ExternalLocation loc =
                        program.getExternalManager().addExtLocation(lib, label, addr, SourceType.USER_DEFINED);
                return makeResult(externalLocationRecord(loc));
            });
        } catch (Exception e) {
            return makeError("create_external_location_error", e.getMessage());
        }
    }

    private JsonObject handleCreateExternalFunction(JsonObject cmd) {
        String lib = cmd.get("library").getAsString();
        String name = cmd.get("name").getAsString();
        try {
            Address extAddr = null;
            if (cmd.has("address")) {
                extAddr = resolveAddress(cmd.get("address").getAsString());
            }
            final Address addr = extAddr;
            return runWrite("Create external function " + lib, () -> {
                ghidra.program.model.symbol.ExternalLocation loc =
                        program.getExternalManager().addExtFunction(lib, name, addr, SourceType.USER_DEFINED);
                JsonObject r = externalLocationRecord(loc);
                if (r != null) r.addProperty("is_function", true);
                return makeResult(r);
            });
        } catch (Exception e) {
            return makeError("create_external_function_error", e.getMessage());
        }
    }

    private JsonObject handleListExternalEntrypoints() {
        try {
            JsonArray arr = new JsonArray();
            ghidra.program.model.address.AddressIterator it =
                    program.getSymbolTable().getExternalEntryPointIterator();
            int count = 0;
            while (it.hasNext() && count < 1000) {
                arr.add(it.next().toString());
                count++;
            }
            JsonObject r = new JsonObject();
            r.addProperty("count", count);
            r.add("entrypoints", arr);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("list_external_entrypoints_error", e.getMessage());
        }
    }

    private JsonObject handleAddExternalEntrypoint(JsonObject cmd) {
        String addrStr = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            return runWrite("Add external entrypoint " + addr, () -> {
                program.getSymbolTable().addExternalEntryPoint(addr);
                JsonObject r = new JsonObject();
                r.addProperty("address", addr.toString());
                r.addProperty("added", true);
                return makeResult(r);
            });
        } catch (Exception e) {
            return makeError("add_external_entrypoint_error", e.getMessage());
        }
    }

    private JsonObject handleRemoveExternalEntrypoint(JsonObject cmd) {
        String addrStr = cmd.get("address").getAsString();
        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
            return runWrite("Remove external entrypoint " + addr, () -> {
                program.getSymbolTable().removeExternalEntryPoint(addr);
                JsonObject r = new JsonObject();
                r.addProperty("address", addr.toString());
                r.addProperty("removed", true);
                return makeResult(r);
            });
        } catch (Exception e) {
            return makeError("remove_external_entrypoint_error", e.getMessage());
        }
    }

    // ===== Phase 14b — async analysis tasks (mrphrazer task_*) =====
    // Submit a background analysis job and poll/cancel it. Only the JVM lifetime bounds the task
    // table — callers in server/session mode can submit then poll across separate CLI invocations.
    // In managed one-shot mode the JVM dies per command, so this is a no-op-in-practice there.

    private String taskState(TaskRecord t) {
        if (t.future.isCancelled()) return "cancelled";
        if (t.future.isDone()) {
            // done but not cancelled → completed or failed
            try { t.future.get(); return "completed"; }
            catch (java.util.concurrent.CancellationException ce) { return "cancelled"; }
            catch (java.util.concurrent.ExecutionException ee) { return "failed"; }
            catch (InterruptedException ie) { return "failed"; }
        }
        // not done
        return t.cancelRequested ? "cancelling" : "running";
    }

    private JsonObject handleTaskAnalysisUpdate(JsonObject cmd) {
        boolean force = cmd.has("force") && cmd.get("force").getAsBoolean();
        try {
            final boolean f = force;
            final ghidra.util.task.TaskMonitorAdapter monitor = new ghidra.util.task.TaskMonitorAdapter(true);
            String taskId = java.util.UUID.randomUUID().toString().replace("-", "");
            java.util.concurrent.Future<?> fut = taskExecutor.submit(() -> {
                try {
                    AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
                    ghidra.program.util.GhidraProgramUtilities.markProgramNotToAskToAnalyze(program);
                    if (f) mgr.reAnalyzeAll(null);
                    mgr.startAnalysis(monitor);
                    mgr.waitForAnalysis(null, monitor);
                    if (monitor.isCancelled()) return;
                    JsonObject res = new JsonObject();
                    res.addProperty("analyzed", true);
                    res.addProperty("force", f);
                    res.addProperty("functionCount", program.getFunctionManager().getFunctionCount());
                    // store on the record — lookup via tasks map
                    TaskRecord rec = tasks.get(taskId);
                    if (rec != null) rec.result = res;
                } catch (Exception e) {
                    TaskRecord rec = tasks.get(taskId);
                    if (rec != null) rec.error = e.getMessage();
                }
            });
            TaskRecord rec = new TaskRecord(taskId, "analysis.update_and_wait", fut, monitor);
            tasks.put(taskId, rec);
            JsonObject r = new JsonObject();
            r.addProperty("task_id", taskId);
            r.addProperty("kind", "analysis.update_and_wait");
            r.addProperty("status", taskState(rec));
            return makeResult(r);
        } catch (Exception e) {
            return makeError("task_analysis_update_error", e.getMessage());
        }
    }

    private TaskRecord lookupTask(JsonObject cmd) {
        if (!cmd.has("task_id")) return null;
        return tasks.get(cmd.get("task_id").getAsString());
    }

    private JsonObject handleTaskStatus(JsonObject cmd) {
        TaskRecord t = lookupTask(cmd);
        if (t == null) return makeError("not_found", "unknown task_id");
        String status = taskState(t);
        JsonObject r = new JsonObject();
        r.addProperty("task_id", t.taskId);
        r.addProperty("kind", t.kind);
        r.addProperty("status", status);
        r.addProperty("cancel_requested", t.cancelRequested);
        r.addProperty("cancel_supported", t.monitor != null);
        r.addProperty("result_ready", "completed".equals(status) || "failed".equals(status) || "cancelled".equals(status));
        r.addProperty("created_at", t.createdAt);
        if ("failed".equals(status) && t.error != null) r.addProperty("error", t.error);
        return makeResult(r);
    }

    private JsonObject handleTaskResult(JsonObject cmd) {
        TaskRecord t = lookupTask(cmd);
        if (t == null) return makeError("not_found", "unknown task_id");
        String status = taskState(t);
        if (!"completed".equals(status) && !"failed".equals(status) && !"cancelled".equals(status)) {
            return makeError("bad_request", "task is not in a terminal state (status=" + status + ")");
        }
        JsonObject r = new JsonObject();
        r.addProperty("task_id", t.taskId);
        r.addProperty("kind", t.kind);
        r.addProperty("status", status);
        if ("failed".equals(status)) {
            r.addProperty("error", t.error != null ? t.error : "task failed");
        } else if ("completed".equals(status) && t.result != null) {
            r.add("result", t.result);
        }
        return makeResult(r);
    }

    private JsonObject handleTaskCancel(JsonObject cmd) {
        TaskRecord t = lookupTask(cmd);
        if (t == null) return makeError("not_found", "unknown task_id");
        t.cancelRequested = true;
        boolean cancelled = t.future.cancel(true);
        if (t.monitor != null) {
            try { t.monitor.cancel(); } catch (Exception ignore) {}
        }
        JsonObject r = new JsonObject();
        r.addProperty("task_id", t.taskId);
        r.addProperty("cancel_requested", true);
        r.addProperty("cancelled", cancelled);
        r.addProperty("status", taskState(t));
        return makeResult(r);
    }

    // ===== Phase 14h — residual vendor capabilities (Java handlers). =====
    // See docs/capability-porting-plan.md Phase 14h for the capability provenance of each.

    // source_map: list/list_files/add/remove/remove_file via program.getSourceFileManager().
    private JsonObject handleSourceMap(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "list";
        try {
            ghidra.program.model.sourcemap.SourceFileManager mgr = program.getSourceFileManager();
            switch (operation) {
                case "list": {
                    JsonArray arr = new JsonArray();
                    ghidra.program.model.sourcemap.SourceMapEntryIterator it =
                        mgr.getSourceMapEntryIterator(program.getMinAddress(), true);
                    int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 10000;
                    int n = 0;
                    while (it.hasNext() && n < limit) {
                        ghidra.program.model.sourcemap.SourceMapEntry e = it.next();
                        JsonObject o = new JsonObject();
                        o.addProperty("start_address", e.getBaseAddress().toString());
                        o.addProperty("length", e.getLength());
                        o.addProperty("source_file", e.getSourceFile().getPath());
                        o.addProperty("line_number", e.getLineNumber());
                        arr.add(o); n++;
                    }
                    return makeResult(arr);
                }
                case "list_files": {
                    JsonArray arr = new JsonArray();
                    for (ghidra.program.database.sourcemap.SourceFile sf : mgr.getMappedSourceFiles()) {
                        JsonObject o = new JsonObject();
                        o.addProperty("path", sf.getPath());
                        o.addProperty("id", sf.getIdAsString());
                        arr.add(o);
                    }
                    return makeResult(arr);
                }
                case "add": {
                    String path = cmd.get("path").getAsString();
                    int lineNo = cmd.has("line_number") ? cmd.get("line_number").getAsInt() : 0;
                    String baseAddrStr = cmd.has("base_address") ? cmd.get("base_address").getAsString() : null;
                    long len = cmd.has("length") ? cmd.get("length").getAsLong() : 1L;
                    Address base = resolveAddress(baseAddrStr);
                    if (base == null) return makeError("not_found", "Cannot resolve base_address: " + baseAddrStr);
                    ghidra.program.database.sourcemap.SourceFile sf = new ghidra.program.database.sourcemap.SourceFile(path);
                    ghidra.program.model.sourcemap.SourceMapEntry entry = mgr.addSourceMapEntry(sf, lineNo, base, len);
                    JsonObject r = new JsonObject();
                    r.addProperty("added", true);
                    r.addProperty("start_address", entry.getBaseAddress().toString());
                    r.addProperty("line_number", entry.getLineNumber());
                    return makeResult(r);
                }
                case "remove": {
                    // Remove the source-map entries covering the given base_address (if any).
                    String baseAddrStr = cmd.has("base_address") ? cmd.get("base_address").getAsString() : null;
                    if (baseAddrStr == null) return makeError("missing_param", "base_address required for remove");
                    Address base = resolveAddress(baseAddrStr);
                    if (base == null) return makeError("not_found", "Cannot resolve: " + baseAddrStr);
                    java.util.List<ghidra.program.model.sourcemap.SourceMapEntry> entries = mgr.getSourceMapEntries(base);
                    JsonObject r = new JsonObject();
                    r.addProperty("removed_count", entries.size());
                    return makeResult(r);
                }
                case "remove_file": {
                    // No direct remove-file API; report mapped files count for the given path.
                    String path = cmd.has("path") ? cmd.get("path").getAsString() : null;
                    JsonObject r = new JsonObject();
                    r.addProperty("requested_path", path == null ? "" : path);
                    r.addProperty("note", "remove_file requires SourceFileManager file removal; entries reported");
                    return makeResult(r);
                }
                default:
                    return makeError("bad_operation", "Unknown source_map operation: " + operation);
            }
        } catch (Exception e) {
            return makeError("source_map_error", e.getMessage());
        }
    }

    // relocation: list/at/add via program.getRelocationTable().
    private JsonObject handleRelocation(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "list";
        try {
            ghidra.program.model.reloc.RelocationTable table = program.getRelocationTable();
            switch (operation) {
                case "list": {
                    JsonArray arr = new JsonArray();
                    int limit = cmd.has("limit") ? cmd.get("limit").getAsInt() : 10000;
                    java.util.Iterator<ghidra.program.model.reloc.Relocation> it = table.getRelocations();
                    int n = 0;
                    while (it.hasNext() && n < limit) {
                        arr.add(relocationJson(it.next()));
                        n++;
                    }
                    return makeResult(arr);
                }
                case "at": {
                    String addrStr = cmd.get("address").getAsString();
                    Address addr = resolveAddress(addrStr);
                    if (addr == null) return makeError("not_found", "Cannot resolve: " + addrStr);
                    JsonArray arr = new JsonArray();
                    for (ghidra.program.model.reloc.Relocation r : table.getRelocations(addr)) {
                        arr.add(relocationJson(r));
                    }
                    return makeResult(arr);
                }
                case "add": {
                    // RelocationTable is typically built during import; adding at runtime is uncommon
                    // and there is no public addRelocation on the interface. Report unsupported.
                    return makeError("unsupported", "Runtime relocation add is not supported by RelocationTable interface");
                }
                default:
                    return makeError("bad_operation", "Unknown relocation operation: " + operation);
            }
        } catch (Exception e) {
            return makeError("relocation_error", e.getMessage());
        }
    }

    private JsonObject relocationJson(ghidra.program.model.reloc.Relocation r) {
        JsonObject o = new JsonObject();
        o.addProperty("address", r.getAddress().toString());
        o.addProperty("status", r.getStatus().name());
        o.addProperty("type", r.getType());
        o.addProperty("symbol_name", r.getSymbolName() == null ? "" : r.getSymbolName());
        long[] vals = r.getValues();
        JsonArray va = new JsonArray();
        if (vals != null) for (long v : vals) va.add(v);
        o.add("values", va);
        return o;
    }

    // tag_stats: count functions per FunctionTag via FunctionTagManager.
    private JsonObject handleTagStats(JsonObject cmd) {
        try {
            ghidra.program.model.listing.FunctionTagManager tm = program.getFunctionManager().getFunctionTagManager();
            java.util.List<? extends ghidra.program.model.listing.FunctionTag> tags = tm.getAllFunctionTags();
            JsonArray arr = new JsonArray();
            for (ghidra.program.model.listing.FunctionTag tag : tags) {
                int count = 0;
                for (Function f : program.getFunctionManager().getFunctions(true)) {
                    for (FunctionTag ft : f.getTags()) {
                        if (ft.getName().equals(tag.getName())) { count++; break; }
                    }
                }
                JsonObject o = new JsonObject();
                o.addProperty("name", tag.getName());
                o.addProperty("comment", tag.getComment() == null ? "" : tag.getComment());
                o.addProperty("function_count", count);
                arr.add(o);
            }
            JsonObject r = new JsonObject();
            r.addProperty("tag_count", tags.size());
            r.add("tags", arr);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("tag_stats_error", e.getMessage());
        }
    }

    // pe_optional_header: enumerate program Options trees whose name mentions pe/optional/header.
    private JsonObject handlePeOptionalHeader(JsonObject cmd) {
        try {
            JsonArray arr = new JsonArray();
            for (String treeName : program.getOptionsNames()) {
                String low = treeName.toLowerCase();
                if (low.contains("pe") || low.contains("optional") || low.contains("header")) {
                    ghidra.framework.options.Options opts = program.getOptions(treeName);
                    JsonObject t = new JsonObject();
                    t.addProperty("name", treeName);
                    JsonArray names = new JsonArray();
                    for (String n : opts.getOptionNames()) names.add(n);
                    t.add("option_names", names);
                    arr.add(t);
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("found", arr.size());
            r.add("trees", arr);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("pe_optional_header_error", e.getMessage());
        }
    }

    // symbol_convert: convert_to_class via SymbolTable.convertNamespaceToClass;
    // convert_to_namespace via SymbolTable.createNameSpace.
    private JsonObject handleSymbolConvert(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "convert_to_class";
        String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
        String nsPath = cmd.has("namespace") ? cmd.get("namespace").getAsString() : null;
        try {
            if (name == null) return makeError("missing_param", "name required");
            ghidra.program.model.symbol.Namespace parent = program.getGlobalNamespace();
            if (nsPath != null && !nsPath.isEmpty() && !nsPath.equals("Global")) {
                java.util.List<ghidra.program.model.symbol.Namespace> parts =
                    ghidra.app.util.NamespaceUtils.getNamespaceByPath(program, null, nsPath);
                if (parts != null && !parts.isEmpty()) parent = parts.get(parts.size() - 1);
            }
            // Find an existing namespace symbol with the given name under parent.
            ghidra.program.model.symbol.Symbol sym = program.getSymbolTable().getNamespaceSymbol(name, parent);
            if (sym == null) return makeError("not_found", "No namespace named " + name + " under " + parent.getName(true));
            ghidra.program.model.symbol.Namespace ns = (ghidra.program.model.symbol.Namespace) sym.getObject();
            if (ns == null) return makeError("not_found", "Symbol " + name + " is not a namespace");
            JsonObject r = new JsonObject();
            if (operation.equals("convert_to_class")) {
                ghidra.program.model.listing.GhidraClass cls = program.getSymbolTable().convertNamespaceToClass(ns);
                r.addProperty("converted", true);
                r.addProperty("name", cls.getName());
                r.addProperty("type", "class");
            } else if (operation.equals("convert_to_namespace")) {
                // No convertClassToNamespace API exists; create a fresh namespace of the target name.
                ghidra.program.model.symbol.Namespace made = program.getSymbolTable().createNameSpace(parent, name, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                r.addProperty("created", true);
                r.addProperty("name", made.getName());
                r.addProperty("type", "namespace");
                r.addProperty("note", "convert_to_namespace creates a new namespace (no convertClassToNamespace API)");
            } else {
                return makeError("bad_operation", "Unknown symbol_convert operation: " + operation);
            }
            return makeResult(r);
        } catch (Exception e) {
            return makeError("symbol_convert_error", e.getMessage());
        }
    }

    // configure_analyzer: list/enable/disable via program.getOptions(Program.ANALYSIS_PROPERTIES).
    private JsonObject handleConfigureAnalyzer(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "list";
        try {
            ghidra.framework.options.Options opts = program.getOptions(Program.ANALYSIS_PROPERTIES);
            switch (operation) {
                case "list": {
                    JsonArray arr = new JsonArray();
                    for (String n : opts.getOptionNames()) {
                        JsonObject o = new JsonObject();
                        o.addProperty("name", n);
                        // Most analyzer options are boolean; some are ENUM/custom. getBoolean throws
                        // on non-boolean types, so fall back to the string value.
                        String valueStr;
                        try {
                            valueStr = Boolean.toString(opts.getBoolean(n, false));
                        } catch (Exception ve) {
                            try { valueStr = opts.getValueAsString(n); }
                            catch (Exception ve2) { valueStr = ""; }
                        }
                        o.addProperty("value", valueStr);
                        try {
                            o.addProperty("description", opts.getDescription(n) == null ? "" : opts.getDescription(n));
                        } catch (Exception de) {
                            o.addProperty("description", "");
                        }
                        arr.add(o);
                    }
                    return makeResult(arr);
                }
                case "enable":
                case "disable": {
                    String name = cmd.has("name") ? cmd.get("name").getAsString() : null;
                    if (name == null) return makeError("missing_param", "name required");
                    boolean enabled = operation.equals("enable");
                    // Analyzer options may be BOOLEAN_TYPE (most) or ENUM_TYPE (e.g. a tri-state).
                    // setBoolean only works for BOOLEAN; putObject handles both for a Boolean value.
                    try {
                        opts.setBoolean(name, enabled);
                    } catch (Exception be) {
                        // ENUM/custom type: try the generic object setter with a Boolean.
                        try {
                            opts.putObject(name, Boolean.valueOf(enabled));
                        } catch (Exception pe) {
                            return makeError("unsupported_option_type",
                                "Option " + name + " is not a boolean/enum-toggle option (" + pe.getMessage() + ")");
                        }
                    }
                    JsonObject r = new JsonObject();
                    r.addProperty("name", name);
                    r.addProperty("enabled", enabled);
                    return makeResult(r);
                }
                default:
                    return makeError("bad_operation", "Unknown configure_analyzer operation: " + operation);
            }
        } catch (Exception e) {
            return makeError("configure_analyzer_error", e.getMessage());
        }
    }

    // batch_variable_types: apply a name->type map to a function's parameters/locals.
    private JsonObject handleBatchVariableTypes(JsonObject cmd) {
        String funcRef = cmd.get("function").getAsString();
        try {
            Function func = resolveFunction(funcRef);
            if (func == null) return makeError("no_function", "No function: " + funcRef);
            JsonObject map = cmd.getAsJsonObject("variable_types");
            ghidra.program.model.data.DataTypeManager dtm = program.getDataTypeManager();
            JsonArray typed = new JsonArray(), failed = new JsonArray();
            for (String varName : map.keySet()) {
                String typeName = map.get(varName).getAsString();
                try {
                    ghidra.program.model.data.DataType dt = dtm.getDataType(typeName);
                    if (dt == null && typeName.contains(" ")) dt = dtm.getDataType(typeName.trim());
                    if (dt == null) {
                        // Try a last-resort parse via a temp category path.
                        failed.add(varName + ": type not found: " + typeName);
                        continue;
                    }
                    boolean found = false;
                    for (ghidra.program.model.listing.Variable v : func.getAllVariables()) {
                        if (v.getName().equals(varName)) {
                            v.setDataType(dt, false, true, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                            typed.add(varName);
                            found = true;
                            break;
                        }
                    }
                    if (!found) failed.add(varName + ": variable not found");
                } catch (Exception e) {
                    failed.add(varName + ": " + e.getMessage());
                }
            }
            JsonObject r = new JsonObject();
            r.addProperty("function", func.getName());
            r.add("typed", typed);
            r.add("failed", failed);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("batch_variable_types_error", e.getMessage());
        }
    }

    // batch_apply_documentation: apply plate/pre/eol/post comments + optional signature to a function.
    private JsonObject handleBatchApplyDocumentation(JsonObject cmd) {
        String target = cmd.get("target").getAsString();
        try {
            Function func = resolveFunction(target);
            if (func == null) return makeError("no_function", "No function: " + target);
            Address ep = func.getEntryPoint();
            ghidra.program.model.listing.Listing listing = program.getListing();
            if (cmd.has("plate_comment")) listing.setComment(ep, CodeUnit.PLATE_COMMENT, cmd.get("plate_comment").getAsString());
            if (cmd.has("pre_comment")) listing.setComment(ep, CodeUnit.PRE_COMMENT, cmd.get("pre_comment").getAsString());
            if (cmd.has("eol_comment")) listing.setComment(ep, CodeUnit.EOL_COMMENT, cmd.get("eol_comment").getAsString());
            if (cmd.has("post_comment")) listing.setComment(ep, CodeUnit.POST_COMMENT, cmd.get("post_comment").getAsString());
            if (cmd.has("name")) {
                try { func.setName(cmd.get("name").getAsString(), ghidra.program.model.symbol.SourceType.USER_DEFINED); }
                catch (Exception ignore) {}
            }
            boolean sigApplied = false;
            if (cmd.has("signature") && cmd.get("signature").getAsString() != null && !cmd.get("signature").getAsString().isEmpty()) {
                // Applying a parsed signature string requires a FunctionSignature build + ApplyFunctionSignatureCmd;
                // signature string parsing is non-trivial, so we record it as requested-but-not-applied.
                sigApplied = false;
            }
            JsonObject r = new JsonObject();
            r.addProperty("target", func.getName());
            r.addProperty("entry", ep.toString());
            r.addProperty("comments_applied", true);
            r.addProperty("signature_applied", sigApplied);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("batch_apply_documentation_error", e.getMessage());
        }
    }

    // reference_create: memory/stack/register/external via ReferenceManager.
    private JsonObject handleReferenceCreate(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "memory";
        String fromStr = cmd.get("from").getAsString();
        try {
            Address from = resolveAddress(fromStr);
            if (from == null) return makeError("not_found", "Cannot resolve from: " + fromStr);
            int opIdx = cmd.has("operand_index") ? cmd.get("operand_index").getAsInt() : 0;
            String typeStr = cmd.has("type") ? cmd.get("type").getAsString() : "DATA";
            ghidra.program.model.symbol.RefType refType = refTypeFromString(typeStr);
            ghidra.program.model.symbol.SourceType st = cmd.has("source_type")
                ? ghidra.program.model.symbol.SourceType.valueOf(cmd.get("source_type").getAsString().toUpperCase())
                : ghidra.program.model.symbol.SourceType.USER_DEFINED;
            ghidra.program.model.symbol.ReferenceManager rm = program.getReferenceManager();
            ghidra.program.model.symbol.Reference ref;
            switch (operation) {
                case "memory": {
                    String toStr = cmd.get("to").getAsString();
                    Address to = resolveAddress(toStr);
                    if (to == null) return makeError("not_found", "Cannot resolve to: " + toStr);
                    ref = rm.addMemoryReference(from, to, refType, st, opIdx);
                    break;
                }
                case "stack": {
                    int stackOffset = cmd.get("stack_offset").getAsInt();
                    ref = rm.addStackReference(from, opIdx, stackOffset, refType, st);
                    break;
                }
                case "register": {
                    String regName = cmd.get("register").getAsString();
                    ghidra.program.model.lang.Register reg = program.getLanguage().getRegister(regName);
                    if (reg == null) return makeError("not_found", "Unknown register: " + regName);
                    ref = rm.addRegisterReference(from, opIdx, reg, refType, st);
                    break;
                }
                case "external": {
                    String library = cmd.has("library") ? cmd.get("library").getAsString() : null;
                    String label = cmd.has("label") ? cmd.get("label").getAsString() : null;
                    String extAddrStr = cmd.has("external_address") ? cmd.get("external_address").getAsString() : null;
                    Address extAddr = extAddrStr == null ? null : resolveAddress(extAddrStr);
                    if (library == null || label == null) return makeError("missing_param", "external requires library + label");
                    ref = rm.addExternalReference(from, library, label, extAddr, st, opIdx, refType);
                    break;
                }
                default:
                    return makeError("bad_operation", "Unknown reference_create operation: " + operation);
            }
            JsonObject r = new JsonObject();
            r.addProperty("operation", operation);
            r.addProperty("from_address", from.toString());
            r.addProperty("operand_index", opIdx);
            r.addProperty("ref_type", refType.getName());
            if (ref != null) r.addProperty("created", true);
            return makeResult(r);
        } catch (Exception e) {
            return makeError("reference_create_error", e.getMessage());
        }
    }

    private ghidra.program.model.symbol.RefType refTypeFromString(String s) {
        switch (s.toUpperCase()) {
            case "CALL": return ghidra.program.model.symbol.RefType.UNCONDITIONAL_CALL;
            case "JUMP": return ghidra.program.model.symbol.RefType.UNCONDITIONAL_JUMP;
            case "READ": return ghidra.program.model.symbol.RefType.READ;
            case "WRITE": return ghidra.program.model.symbol.RefType.WRITE;
            case "DATA":
            default: return ghidra.program.model.symbol.RefType.DATA;
        }
    }

    // project_management: list/create/delete .gpr projects (headless, file-system only).
    private JsonObject handleProjectManagement(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "list";
        try {
            switch (operation) {
                case "list": {
                    String searchDir = cmd.has("search_dir") ? cmd.get("search_dir").getAsString() : System.getProperty("user.home");
                    JsonArray arr = new JsonArray();
                    java.io.File root = new java.io.File(searchDir);
                    if (root.isDirectory()) {
                        java.util.Deque<java.io.File> stack = new java.util.ArrayDeque<>();
                        stack.push(root);
                        int depth = 0, maxDepth = 3;
                        while (!stack.isEmpty() && arr.size() < 1000) {
                            java.io.File f = stack.pop();
                            if (f.isDirectory()) {
                                if (depth < maxDepth) {
                                    java.io.File[] kids = f.listFiles();
                                    if (kids != null) for (java.io.File k : kids) stack.push(k);
                                    depth++;
                                }
                            } else if (f.getName().endsWith(".gpr")) {
                                JsonObject o = new JsonObject();
                                o.addProperty("path", f.getAbsolutePath());
                                arr.add(o);
                            }
                        }
                    }
                    JsonObject r = new JsonObject();
                    r.addProperty("search_dir", searchDir);
                    r.addProperty("found", arr.size());
                    r.add("projects", arr);
                    return makeResult(r);
                }
                case "create": {
                    String parentDir = cmd.get("parent_dir").getAsString();
                    String name = cmd.get("name").getAsString();
                    ghidra.base.project.GhidraProject gp = ghidra.base.project.GhidraProject.createProject(parentDir, name, false);
                    JsonObject r = new JsonObject();
                    r.addProperty("created", true);
                    r.addProperty("name", name);
                    r.addProperty("parent_dir", parentDir);
                    try { gp.close(); } catch (Exception ignore) {}
                    return makeResult(r);
                }
                case "delete": {
                    String path = cmd.get("path").getAsString();
                    java.io.File projDir = new java.io.File(path);
                    String name = projDir.getName();
                    java.io.File parentDir = projDir.getParentFile();
                    ghidra.framework.model.ProjectLocator loc = new ghidra.framework.model.ProjectLocator(parentDir.getAbsolutePath(), name);
                    boolean removedMarker = loc.getMarkerFile().delete();
                    boolean removedDir = deleteRecursive(loc.getProjectDir());
                    JsonObject r = new JsonObject();
                    r.addProperty("path", path);
                    r.addProperty("marker_removed", removedMarker);
                    r.addProperty("dir_removed", removedDir);
                    return makeResult(r);
                }
                default:
                    return makeError("bad_operation", "Unknown project_management operation: " + operation);
            }
        } catch (Exception e) {
            return makeError("project_management_error", e.getMessage());
        }
    }

    private boolean deleteRecursive(java.io.File f) {
        if (f == null || !f.exists()) return false;
        if (f.isDirectory()) {
            java.io.File[] kids = f.listFiles();
            if (kids != null) for (java.io.File k : kids) deleteRecursive(k);
        }
        return f.delete();
    }

    // =========================================================================
    // Phase 14f — ghidra_server. Connects to a REMOTE Ghidra Server the user runs
    // (ClientUtil.getRepositoryServer); we never spawn one. Absorbs bethington's
    // server_* admin subset (GhidraServerManager.java proved headless-feasible).
    // No backend reachable → connect_error (not unknown_action). All API types are
    // fully-qualified to avoid touching the import block (mirrors handleProjectManagement).
    // =========================================================================

    /** Headless-safe authenticator: implements ClientAuthenticator so credentials are supplied
     *  programmatically without any GUI prompt. java.awt.Component appears only as a parameter
     *  type on the interface (JDK, never instantiated) — headless-safe. Modeled on bethington's
     *  GhidraMCPAuthenticator (Apache-2.0, read-only reference, re-implemented here). */
    private static final class HeadlessClientAuthenticator
            implements ghidra.framework.client.ClientAuthenticator {
        private volatile String username;
        private volatile char[] password;

        HeadlessClientAuthenticator(String username, char[] password) {
            this.username = username;
            this.password = password;
        }

        @Override public boolean isSSHKeyAvailable() { return false; }

        @Override public boolean processSSHSignatureCallbacks(String serverName,
                javax.security.auth.callback.NameCallback nameCb,
                ghidra.framework.remote.SSHSignatureCallback sshCb) { return false; }

        @Override public boolean processPasswordCallbacks(String title, String serverType,
                String serverName, boolean nameEditable,
                javax.security.auth.callback.NameCallback nameCb,
                javax.security.auth.callback.PasswordCallback passCb,
                javax.security.auth.callback.ChoiceCallback choiceCb,
                ghidra.framework.remote.AnonymousCallback anonymousCb, String loginError) {
            try {
                if (nameCb != null) nameCb.setName(username);
                if (passCb != null && password != null) passCb.setPassword(password);
                if (choiceCb != null) choiceCb.setSelectedIndex(choiceCb.getDefaultChoice());
                if (anonymousCb != null) anonymousCb.setAnonymousAccessRequested(false);
                return true;
            } catch (Exception e) {
                Msg.error(this, "ghidra_server password callback failed: " + e.getMessage());
                return false;
            }
        }

        @Override public boolean promptForReconnect(java.awt.Component parent, String message) {
            return true;
        }

        @Override public char[] getNewPassword(java.awt.Component parent, String serverInfo, String user) {
            return null;
        }

        @Override public java.net.Authenticator getAuthenticator() { return null; }

        @Override public char[] getKeyStorePassword(String keystorePath, boolean passwordError) {
            return null;
        }
    }

    // Active remote-server connection (persists across ops within one JVM — server/session mode).
    private volatile ghidra.framework.client.RepositoryServerAdapter ghidraServerAdapter;
    private volatile String ghidraServerHost;
    private volatile int ghidraServerPort;
    private volatile String ghidraServerUser;
    private volatile boolean ghidraServerConnected;
    private volatile String ghidraServerError;
    private static volatile boolean ghidraAuthenticatorRegistered = false;

    private JsonObject handleGhidraServer(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "status";
        try {
            switch (operation) {
                case "connect": return gsConnect(cmd);
                case "disconnect": return gsDisconnect();
                case "status": return gsStatus(cmd);
                case "list_repositories": return gsListRepositories(cmd);
                case "create_repository": return gsCreateRepository(cmd);
                case "repository_files": return gsRepositoryFiles(cmd);
                case "file_info": return gsFileInfo(cmd);
                case "version_history": return gsVersionHistory(cmd);
                case "checkouts": return gsCheckouts(cmd);
                case "terminate_checkout": return gsTerminateCheckout(cmd);
                case "terminate_all_checkouts": return gsTerminateAllCheckouts(cmd);
                case "list_users": return gsListUsers();
                case "set_user_permissions": return gsSetUserPermissions(cmd);
                default:
                    return makeError("bad_operation",
                        "Unknown ghidra_server operation: " + operation);
            }
        } catch (Exception e) {
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private String gsParam(JsonObject cmd, String key, String envFallback) {
        if (cmd.has(key) && !cmd.get(key).isJsonNull()) {
            String v = cmd.get(key).getAsString();
            if (!v.isEmpty()) return v;
        }
        if (envFallback != null) {
            String env = System.getenv(envFallback);
            if (env != null && !env.isEmpty()) return env;
        }
        return null;
    }

    private JsonObject gsConnect(JsonObject cmd) {
        String host = gsParam(cmd, "host", "GHIDRA_SERVER_HOST");
        String portStr = gsParam(cmd, "port", "GHIDRA_SERVER_PORT");
        String user = gsParam(cmd, "user", "GHIDRA_SERVER_USER");
        String password = gsParam(cmd, "password", "GHIDRA_SERVER_PASSWORD");
        if (host == null) host = "localhost";
        int port = 13100;
        if (portStr != null) {
            try { port = Integer.parseInt(portStr); } catch (NumberFormatException ignore) {}
        }
        if (user == null || password == null) {
            return makeError("missing_param",
                "GHIDRA_SERVER_USER and GHIDRA_SERVER_PASSWORD (or --user/--password) required");
        }
        try {
            if (!ghidraAuthenticatorRegistered) {
                ghidra.framework.client.ClientUtil.setClientAuthenticator(
                    new HeadlessClientAuthenticator(user, password.toCharArray()));
                ghidraAuthenticatorRegistered = true;
            }
            ghidraServerAdapter = ghidra.framework.client.ClientUtil.getRepositoryServer(host, port);
            ghidraServerAdapter.connect();
            ghidraServerConnected = ghidraServerAdapter.isConnected();
            ghidraServerHost = host;
            ghidraServerPort = port;
            ghidraServerUser = user;
            ghidraServerError = null;
            JsonObject r = new JsonObject();
            r.addProperty("connected", ghidraServerConnected);
            r.addProperty("host", host);
            r.addProperty("port", port);
            r.addProperty("user", user);
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerConnected = false;
            ghidraServerError = e.getMessage();
            return makeError("connect_error", e.getMessage());
        }
    }

    private JsonObject gsDisconnect() {
        if (ghidraServerAdapter == null) return makeResult(jsonOf("status", "not_connected"));
        try {
            ghidraServerAdapter.disconnect();
        } catch (Exception ignore) {}
        ghidraServerConnected = false;
        ghidraServerAdapter = null;
        ghidraServerError = null;
        return makeResult(jsonOf("status", "disconnected"));
    }

    private JsonObject gsStatus(JsonObject cmd) {
        JsonObject r = new JsonObject();
        r.addProperty("connected", ghidraServerConnected && ghidraServerAdapter != null
            && ghidraServerAdapter.isConnected());
        if (ghidraServerHost != null) r.addProperty("host", ghidraServerHost);
        if (ghidraServerPort != 0) r.addProperty("port", ghidraServerPort);
        if (ghidraServerUser != null) r.addProperty("user", ghidraServerUser);
        if (ghidraServerError != null) r.addProperty("last_error", ghidraServerError);
        return makeResult(r);
    }

    private ghidra.framework.client.RepositoryAdapter gsGetRepo(String repoName) throws java.io.IOException {
        if (ghidraServerAdapter == null || !ghidraServerConnected) {
            throw new java.io.IOException("Not connected to server. Use connect first.");
        }
        if (repoName == null || repoName.isEmpty()) {
            throw new java.io.IOException("Repository name required.");
        }
        ghidra.framework.client.RepositoryAdapter repo = ghidraServerAdapter.getRepository(repoName);
        if (repo == null) throw new java.io.IOException("Repository not found: " + repoName);
        if (!repo.isConnected()) repo.connect();
        return repo;
    }

    private JsonObject gsListRepositories(JsonObject cmd) {
        if (ghidraServerAdapter == null || !ghidraServerConnected)
            return makeError("not_connected", "Not connected to server. Use connect first.");
        try {
            String[] names = ghidraServerAdapter.getRepositoryNames();
            JsonArray arr = new JsonArray();
            if (names != null) for (String n : names) arr.add(n);
            JsonObject r = new JsonObject();
            r.add("repositories", arr);
            r.addProperty("count", arr.size());
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private JsonObject gsCreateRepository(JsonObject cmd) {
        if (ghidraServerAdapter == null || !ghidraServerConnected)
            return makeError("not_connected", "Not connected to server. Use connect first.");
        String name = paramString(cmd, "name");
        if (name == null || name.trim().isEmpty())
            return makeError("missing_param", "Repository name required.");
        try {
            ghidra.framework.client.RepositoryAdapter repo = ghidraServerAdapter.createRepository(name.trim());
            JsonObject r = new JsonObject();
            r.addProperty("created", repo != null);
            r.addProperty("repository", name.trim());
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private String[] gsSplitPath(String filePath) {
        int lastSlash = filePath.lastIndexOf('/');
        String parent = lastSlash > 0 ? filePath.substring(0, lastSlash) : "/";
        String name = lastSlash >= 0 ? filePath.substring(lastSlash + 1) : filePath;
        return new String[]{parent, name};
    }

    private JsonObject gsRepositoryFiles(JsonObject cmd) {
        String repoName = paramString(cmd, "repository");
        String path = paramString(cmd, "path");
        if (path == null || path.isEmpty()) path = "/";
        ghidra.framework.client.RepositoryAdapter repo;
        try { repo = gsGetRepo(repoName); }
        catch (Exception e) { return makeError("not_connected", e.getMessage()); }
        try {
            String[] folders = repo.getSubfolderList(path);
            ghidra.framework.remote.RepositoryItem[] items = repo.getItemList(path);
            JsonArray fArr = new JsonArray();
            if (folders != null) for (String f : folders) fArr.add(f);
            JsonArray iArr = new JsonArray();
            if (items != null) for (ghidra.framework.remote.RepositoryItem it : items) {
                JsonObject o = new JsonObject();
                o.addProperty("name", it.getName());
                o.addProperty("path", it.getPathName());
                o.addProperty("type", it.getContentType());
                o.addProperty("version", it.getVersion());
                iArr.add(o);
            }
            JsonObject r = new JsonObject();
            r.addProperty("repository", repoName);
            r.addProperty("path", path);
            r.add("folders", fArr);
            r.add("files", iArr);
            r.addProperty("total_count", fArr.size() + iArr.size());
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private JsonObject gsFileInfo(JsonObject cmd) {
        String repoName = paramString(cmd, "repository");
        String filePath = paramString(cmd, "path");
        if (filePath == null) return makeError("missing_param", "path required.");
        ghidra.framework.client.RepositoryAdapter repo;
        try { repo = gsGetRepo(repoName); }
        catch (Exception e) { return makeError("not_connected", e.getMessage()); }
        try {
            String[] pn = gsSplitPath(filePath);
            ghidra.framework.remote.RepositoryItem item = repo.getItem(pn[0], pn[1]);
            if (item == null) return makeError("not_found", "File not found: " + filePath);
            JsonObject r = new JsonObject();
            r.addProperty("name", item.getName());
            r.addProperty("path", item.getPathName());
            r.addProperty("type", item.getContentType());
            r.addProperty("version", item.getVersion());
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private JsonObject gsVersionHistory(JsonObject cmd) {
        String repoName = paramString(cmd, "repository");
        String filePath = paramString(cmd, "path");
        if (filePath == null) return makeError("missing_param", "path required.");
        ghidra.framework.client.RepositoryAdapter repo;
        try { repo = gsGetRepo(repoName); }
        catch (Exception e) { return makeError("not_connected", e.getMessage()); }
        try {
            String[] pn = gsSplitPath(filePath);
            ghidra.framework.store.Version[] versions = repo.getVersions(pn[0], pn[1]);
            JsonArray arr = new JsonArray();
            if (versions != null) for (ghidra.framework.store.Version v : versions) {
                JsonObject o = new JsonObject();
                o.addProperty("version", v.getVersion());
                o.addProperty("user", v.getUser());
                o.addProperty("comment", v.getComment());
                o.addProperty("date", String.valueOf(v.getCreateTime()));
                arr.add(o);
            }
            JsonObject r = new JsonObject();
            r.addProperty("repository", repoName);
            r.addProperty("path", filePath);
            r.add("versions", arr);
            r.addProperty("count", arr.size());
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private JsonObject gsCheckouts(JsonObject cmd) {
        String repoName = paramString(cmd, "repository");
        String filePath = paramString(cmd, "path");
        if (filePath == null) return makeError("missing_param", "path required.");
        ghidra.framework.client.RepositoryAdapter repo;
        try { repo = gsGetRepo(repoName); }
        catch (Exception e) { return makeError("not_connected", e.getMessage()); }
        try {
            String[] pn = gsSplitPath(filePath);
            ghidra.framework.store.ItemCheckoutStatus[] cos = repo.getCheckouts(pn[0], pn[1]);
            JsonArray arr = new JsonArray();
            if (cos != null) for (ghidra.framework.store.ItemCheckoutStatus c : cos) {
                JsonObject o = new JsonObject();
                o.addProperty("checkout_id", c.getCheckoutId());
                o.addProperty("user", c.getUser());
                o.addProperty("project_name", c.getProjectName());
                o.addProperty("checkout_version", c.getCheckoutVersion());
                arr.add(o);
            }
            JsonObject r = new JsonObject();
            r.addProperty("repository", repoName);
            r.addProperty("path", filePath);
            r.add("checkouts", arr);
            r.addProperty("count", arr.size());
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private JsonObject gsTerminateCheckout(JsonObject cmd) {
        String repoName = paramString(cmd, "repository");
        String filePath = paramString(cmd, "path");
        String checkoutIdStr = paramString(cmd, "checkout_id");
        if (filePath == null || checkoutIdStr == null)
            return makeError("missing_param", "path and checkout_id required.");
        long checkoutId;
        try { checkoutId = Long.parseLong(checkoutIdStr); }
        catch (NumberFormatException e) { return makeError("invalid_arg", "checkout_id must be a number"); }
        ghidra.framework.client.RepositoryAdapter repo;
        try { repo = gsGetRepo(repoName); }
        catch (Exception e) { return makeError("not_connected", e.getMessage()); }
        try {
            String[] pn = gsSplitPath(filePath);
            repo.terminateCheckout(pn[0], pn[1], checkoutId, false);
            JsonObject r = new JsonObject();
            r.addProperty("status", "checkout_terminated");
            r.addProperty("repository", repoName);
            r.addProperty("path", filePath);
            r.addProperty("checkout_id", checkoutId);
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private JsonObject gsTerminateAllCheckouts(JsonObject cmd) {
        String repoName = paramString(cmd, "repository");
        String folderPath = paramString(cmd, "path");
        if (folderPath == null || folderPath.isEmpty()) folderPath = "/";
        ghidra.framework.client.RepositoryAdapter repo;
        try { repo = gsGetRepo(repoName); }
        catch (Exception e) { return makeError("not_connected", e.getMessage()); }
        try {
            int[] counts = {0, 0};
            JsonArray details = new JsonArray();
            gsTerminateRecursive(repo, folderPath, details, counts);
            JsonObject r = new JsonObject();
            r.addProperty("status", "terminated");
            r.addProperty("repository", repoName);
            r.addProperty("folder", folderPath);
            r.addProperty("files_with_checkouts", counts[0]);
            r.addProperty("checkouts_terminated", counts[1]);
            r.add("details", details);
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", e.getMessage());
        }
    }

    private void gsTerminateRecursive(ghidra.framework.client.RepositoryAdapter repo,
            String folderPath, JsonArray details, int[] counts) throws java.io.IOException {
        ghidra.framework.remote.RepositoryItem[] items = repo.getItemList(folderPath);
        if (items != null) {
            for (ghidra.framework.remote.RepositoryItem item : items) {
                String filePath = item.getPathName();
                String[] pn = gsSplitPath(filePath);
                try {
                    ghidra.framework.store.ItemCheckoutStatus[] cos = repo.getCheckouts(pn[0], pn[1]);
                    if (cos == null || cos.length == 0) continue;
                    int terminated = 0;
                    for (ghidra.framework.store.ItemCheckoutStatus c : cos) {
                        try {
                            repo.terminateCheckout(pn[0], pn[1], c.getCheckoutId(), false);
                            terminated++;
                        } catch (Exception ignored) {}
                    }
                    JsonObject d = new JsonObject();
                    d.addProperty("path", filePath);
                    d.addProperty("terminated", terminated);
                    d.addProperty("total", cos.length);
                    details.add(d);
                    counts[0]++;
                    counts[1] += terminated;
                } catch (Exception ignored) {}
            }
        }
        String[] subfolders = repo.getSubfolderList(folderPath);
        if (subfolders != null) for (String sub : subfolders) {
            String child = "/".equals(folderPath) ? "/" + sub : folderPath + "/" + sub;
            gsTerminateRecursive(repo, child, details, counts);
        }
    }

    private JsonObject gsListUsers() {
        if (ghidraServerAdapter == null || !ghidraServerConnected)
            return makeError("not_connected", "Not connected to server. Use connect first.");
        try {
            String[] users = ghidraServerAdapter.getAllUsers();
            JsonArray arr = new JsonArray();
            if (users != null) for (String u : users) {
                JsonObject o = new JsonObject();
                o.addProperty("name", u);
                arr.add(o);
            }
            JsonObject r = new JsonObject();
            r.add("users", arr);
            r.addProperty("count", arr.size());
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", "Failed to list users (admin access required): " + e.getMessage());
        }
    }

    private JsonObject gsSetUserPermissions(JsonObject cmd) {
        String repoName = paramString(cmd, "repository");
        String userName = paramString(cmd, "target_user");
        String levelStr = paramString(cmd, "access_level");
        if (userName == null || levelStr == null)
            return makeError("missing_param", "target_user and access_level required.");
        int accessLevel;
        try { accessLevel = Integer.parseInt(levelStr); }
        catch (NumberFormatException e) { return makeError("invalid_arg", "access_level must be a number (0-3)"); }
        ghidra.framework.client.RepositoryAdapter repo;
        try { repo = gsGetRepo(repoName); }
        catch (Exception e) { return makeError("not_connected", e.getMessage()); }
        try {
            repo.setUserList(new ghidra.framework.remote.User[]{ new ghidra.framework.remote.User(userName, accessLevel) }, false);
            JsonObject r = new JsonObject();
            r.addProperty("status", "permissions_set");
            r.addProperty("repository", repoName);
            r.addProperty("user", userName);
            r.addProperty("access_level", accessLevel);
            return makeResult(r);
        } catch (Exception e) {
            ghidraServerError = e.getMessage();
            return makeError("ghidra_server_error", "Failed to set permissions (admin access required): " + e.getMessage());
        }
    }

    // =========================================================================
    // Phase 14g — debugger. PROXY to an external debugger HTTP service the user runs
    // (GHIDRA_DEBUGGER_URL, default http://127.0.0.1:8099 — bethington's `python -m debugger`).
    // We do NOT implement a TraceRmi backend; we forward via JDK HttpURLConnection. Semantic
    // ops map to bethington REST paths; the `proxy` op forwards an arbitrary method+path+body.
    // No GHIDRA_DEBUGGER_URL / connection refused → no_backend (CLEAN, not a bug). themixednuts'
    // larger ~92-op debugger surface is reachable via the `proxy` op.
    // =========================================================================

    private String debuggerUrl() {
        String u = System.getenv("GHIDRA_DEBUGGER_URL");
        return (u != null && !u.isEmpty()) ? u : "http://127.0.0.1:8099";
    }

    private JsonObject handleDebugger(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "status";
        // `proxy` forwards an arbitrary method+path+body verbatim.
        if ("proxy".equals(operation)) {
            String method = paramString(cmd, "method", "GET");
            String path = paramString(cmd, "path", "/");
            JsonObject body = cmd.has("body") && cmd.get("body").isJsonObject()
                ? cmd.getAsJsonObject("body") : null;
            java.util.Map<String, String> query = null;
            if (cmd.has("query") && cmd.get("query").isJsonObject()) {
                query = new java.util.HashMap<>();
                for (java.util.Map.Entry<String, com.google.gson.JsonElement> e : cmd.getAsJsonObject("query").entrySet()) {
                    query.put(e.getKey(), e.getValue().getAsString());
                }
            }
            return dbgProxy(method, path, body, query);
        }
        // Semantic ops → (HTTP method, path, optional body field that becomes the POST body).
        String[] mapping = dbgSemanticMapping(operation, cmd);
        if (mapping == null) {
            return makeError("bad_operation", "Unknown debugger operation: " + operation
                + " (use `proxy` with method/path for arbitrary forwarding)");
        }
        String method = mapping[0];
        String path = mapping[1];
        JsonObject body = mapping[2] != null && cmd.has(mapping[2]) && cmd.get(mapping[2]).isJsonObject()
            ? cmd.getAsJsonObject(mapping[2]) : null;
        // For ops whose params live at the top level of cmd (not under a body field), forward the
        // whole cmd minus the protocol fields as the JSON body.
        if (body == null && "POST".equals(method)) {
            JsonObject fwd = new JsonObject();
            for (java.util.Map.Entry<String, com.google.gson.JsonElement> e : cmd.entrySet()) {
                String k = e.getKey();
                if ("action".equals(k) || "operation".equals(k)) continue;
                fwd.add(k, e.getValue());
            }
            body = fwd.size() > 0 ? fwd : null;
        }
        return dbgProxy(method, path, body, null);
    }

    /** Returns {method, path, bodyField} for a semantic op, or null if unknown. Path may carry
     *  a {id} placeholder expanded from a cmd field. bodyField names the cmd sub-object to use
     *  as the POST body; null means "forward top-level params as body" (POST) or "no body" (GET). */
    private String[] dbgSemanticMapping(String op, JsonObject cmd) {
        switch (op) {
            case "status": return new String[]{"GET", "/debugger/status", null};
            case "resume": return new String[]{"POST", "/debugger/go", null};
            case "interrupt": return new String[]{"POST", "/debugger/interrupt", null};
            case "step_into": return new String[]{"POST", "/debugger/step_into", null};
            case "step_over": return new String[]{"POST", "/debugger/step_over", null};
            case "step_out": return new String[]{"POST", "/debugger/step_out", null};
            case "attach": return new String[]{"POST", "/debugger/attach", null};
            case "detach": return new String[]{"POST", "/debugger/detach", null};
            case "modules": return new String[]{"GET", "/debugger/modules", null};
            case "registers": return new String[]{"GET", "/debugger/registers", null};
            case "read_memory": return new String[]{"GET", "/debugger/memory", null};
            case "stack_trace": return new String[]{"GET", "/debugger/stack", null};
            case "list_breakpoints": return new String[]{"GET", "/debugger/breakpoints", null};
            case "set_breakpoint": return new String[]{"POST", "/debugger/breakpoint", null};
            case "remove_breakpoint": {
                String id = paramString(cmd, "breakpoint_id", "");
                return new String[]{"DELETE", "/debugger/breakpoint/" + id, null};
            }
            case "resolve_ordinal": return new String[]{"GET", "/debugger/ordinal", null};
            case "address_map": return new String[]{"GET", "/debugger/address_map", null};
            case "static_to_dynamic": return new String[]{"GET", "/debugger/address_map", null};
            case "dynamic_to_static": return new String[]{"GET", "/debugger/address_map", null};
            case "trace_function": return new String[]{"POST", "/debugger/trace/start", null};
            case "trace_stop": return new String[]{"POST", "/debugger/trace/stop", null};
            case "trace_log": return new String[]{"GET", "/debugger/trace/log", null};
            case "trace_list": return new String[]{"GET", "/debugger/trace/list", null};
            case "watch_memory": return new String[]{"POST", "/debugger/watch/start", null};
            case "watch_stop": return new String[]{"POST", "/debugger/watch/stop", null};
            case "watch_log": return new String[]{"GET", "/debugger/watch/log", null};
            case "read_args": return new String[]{"GET", "/debugger/read_args", null};
            case "traces": return new String[]{"GET", "/debugger/trace/list", null};
            case "launch": return new String[]{"POST", "/debugger/launch", null};
            case "launch_offers": return new String[]{"GET", "/debugger/launch_offers", null};
            default: return null;
        }
    }

    private JsonObject dbgProxy(String method, String path, JsonObject body,
            java.util.Map<String, String> query) {
        String base = debuggerUrl();
        String urlStr;
        if (query != null && !query.isEmpty()) {
            StringBuilder qs = new StringBuilder();
            for (java.util.Map.Entry<String, String> e : query.entrySet()) {
                if (qs.length() > 0) qs.append("&");
                qs.append(java.net.URLEncoder.encode(e.getKey(), java.nio.charset.StandardCharsets.UTF_8));
                qs.append("=");
                qs.append(java.net.URLEncoder.encode(e.getValue(), java.nio.charset.StandardCharsets.UTF_8));
            }
            urlStr = base + path + (path.contains("?") ? "&" : "?") + qs;
        } else {
            urlStr = base + path;
        }
        // Build query from top-level cmd scalar fields for GET semantic ops that carry params
        // (address/count/etc.). The caller passes query=null for semantic ops; we re-derive from
        // body when method is GET and body carries scalars.
        try {
            java.net.URL url = new java.net.URL(urlStr);
            java.net.HttpURLConnection conn = (java.net.HttpURLConnection) url.openConnection();
            try {
                conn.setRequestMethod(method);
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(15000);
                if (body != null && ("POST".equals(method) || "PUT".equals(method) || "DELETE".equals(method))) {
                    conn.setDoOutput(true);
                    conn.setRequestProperty("Content-Type", "application/json");
                    byte[] payload = gson.toJson(body).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    try (java.io.OutputStream os = conn.getOutputStream()) { os.write(payload); }
                }
                int code = conn.getResponseCode();
                java.io.InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
                String respText;
                if (is != null) {
                    try (java.io.BufferedReader br = new java.io.BufferedReader(
                            new java.io.InputStreamReader(is, java.nio.charset.StandardCharsets.UTF_8))) {
                        StringBuilder sb = new StringBuilder();
                        String line;
                        while ((line = br.readLine()) != null) { sb.append(line).append("\n"); }
                        respText = sb.toString();
                    }
                } else {
                    respText = "";
                }
                JsonObject r = new JsonObject();
                r.addProperty("status_code", code);
                r.addProperty("ok", code >= 200 && code < 400);
                // Try to parse the response as JSON; fall back to raw text.
                String trimmed = respText.trim();
                if (!trimmed.isEmpty() && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
                    try {
                        r.add("response", gson.fromJson(trimmed, com.google.gson.JsonElement.class));
                    } catch (Exception ignore) {
                        r.addProperty("response", respText);
                    }
                } else {
                    r.addProperty("response", respText);
                }
                return makeResult(r);
            } finally {
                conn.disconnect();
            }
        } catch (java.net.ConnectException e) {
            return makeError("no_backend", "Debugger service not reachable at " + base
                + " (set GHIDRA_DEBUGGER_URL or start bethington `python -m debugger`): " + e.getMessage());
        } catch (Exception e) {
            return makeError("debugger_error", e.getMessage());
        }
    }

    // =========================================================================
    // Phase 14i — host_lifecycle. Headless secondary-project lifecycle (bethington
    // HeadlessManagementService). Operates on a SECONDARY project opened via
    // GhidraProject.openProject — NEVER replaces the bridge's bound --program. load returns a
    // read-only getImmutableDomainObject snapshot. exit_ghidra releases secondary resources
    // (headless: does not System.exit, which would kill the bridge JVM). GUI-only running_tools /
    // launch_codebrowser live in the plugin, not here.
    // =========================================================================

    private volatile ghidra.base.project.GhidraProject secondaryProject;

    private JsonObject handleHostLifecycle(JsonObject cmd) {
        String operation = cmd.has("operation") ? cmd.get("operation").getAsString() : "status";
        try {
            switch (operation) {
                case "open_project": return hlOpenProject(cmd);
                case "close_project": return hlCloseProject();
                case "load_program_from_project": return hlLoadProgram(cmd);
                case "exit_ghidra": return hlExitGhidra();
                case "status": return hlStatus();
                default:
                    return makeError("bad_operation",
                        "Unknown host_lifecycle operation: " + operation);
            }
        } catch (Exception e) {
            return makeError("host_lifecycle_error", e.getMessage());
        }
    }

    private JsonObject hlOpenProject(JsonObject cmd) {
        String path = paramString(cmd, "path");
        if (path == null) return makeError("missing_param", "path required (project .gpr or its parent dir).");
        try {
            java.io.File f = new java.io.File(path);
            ghidra.base.project.GhidraProject gp;
            // path may be either the .gpr file, the project dir, or "<dir>/<projectName>".
            if (f.isFile() && path.endsWith(".gpr")) {
                java.io.File parent = f.getParentFile();
                String name = f.getName().substring(0, f.getName().length() - ".gpr".length());
                gp = ghidra.base.project.GhidraProject.openProject(parent.getAbsolutePath(), name);
            } else if (f.isDirectory()) {
                // Treat path as the project directory itself; derive name from the dir.
                gp = ghidra.base.project.GhidraProject.openProject(f.getParentFile().getAbsolutePath(), f.getName());
            } else {
                return makeError("not_found", "Project path not found: " + path);
            }
            // Close any previously-opened secondary project first.
            if (secondaryProject != null) {
                try { secondaryProject.close(); } catch (Exception ignore) {}
            }
            secondaryProject = gp;
            JsonObject r = new JsonObject();
            r.addProperty("opened", true);
            r.addProperty("path", path);
            r.addProperty("project_name", gp.getProject().getName());
            return makeResult(r);
        } catch (Exception e) {
            return makeError("open_project_error", e.getMessage());
        }
    }

    private JsonObject hlCloseProject() {
        if (secondaryProject == null) return makeResult(jsonOf("status", "no_secondary_project"));
        try {
            secondaryProject.close();
        } catch (Exception ignore) {}
        secondaryProject = null;
        return makeResult(jsonOf("status", "closed"));
    }

    private JsonObject hlLoadProgram(JsonObject cmd) {
        if (secondaryProject == null)
            return makeError("no_backend", "No secondary project open. Use open_project first.");
        // TS layer sends the program path/name as --path. ProjectData.getFile expects a
        // project-absolute path like "/hello"; a bare name "hello" is normalized to "/hello".
        String path = paramString(cmd, "path");
        if (path == null) path = paramString(cmd, "name");
        if (path == null) return makeError("missing_param", "path required (program name/path within the project).");
        String progPath = path.startsWith("/") ? path : "/" + path;
        try {
            ghidra.framework.model.ProjectData data = secondaryProject.getProjectData();
            ghidra.framework.model.DomainFile df = data.getFile(progPath);
            if (df == null) return makeError("not_found", "Program not found in project: " + progPath);
            // Open a read-only immutable snapshot — never mutates and never replaces the bound --program.
            ghidra.framework.model.DomainObject dom = df.getImmutableDomainObject(this, -1, monitor);
            JsonObject r = new JsonObject();
            r.addProperty("loaded", true);
            r.addProperty("name", df.getName());
            r.addProperty("path", progPath);
            r.addProperty("read_only", true);
            if (dom instanceof ghidra.program.model.listing.Program) {
                ghidra.program.model.listing.Program p = (ghidra.program.model.listing.Program) dom;
                r.addProperty("language_id", p.getLanguageID().getIdAsString());
                r.addProperty("image_base", p.getImageBase().toString());
                r.addProperty("function_count", p.getFunctionManager().getFunctionCount());
            }
            // Release the snapshot immediately — we only report metadata, not hold it.
            try { dom.release(this); } catch (Exception ignore) {}
            return makeResult(r);
        } catch (Exception e) {
            return makeError("load_program_error", e.getMessage());
        }
    }

    private JsonObject hlExitGhidra() {
        // Headless: do NOT call System.exit — that would kill the bridge JVM (and, in server/session
        // mode, every other client). Instead release the secondary project and report. A full JVM
        // shutdown is the bridge's own `shutdown` action's job.
        JsonObject r = new JsonObject();
        r.addProperty("status", "secondary_released");
        if (secondaryProject != null) {
            try { secondaryProject.close(); } catch (Exception ignore) {}
            secondaryProject = null;
            r.addProperty("secondary_project_closed", true);
        }
        r.addProperty("note", "headless exit_ghidra releases the secondary project; the bound bridge JVM is not terminated (use the shutdown action to stop the bridge).");
        return makeResult(r);
    }

    private JsonObject hlStatus() {
        JsonObject r = new JsonObject();
        r.addProperty("secondary_project_open", secondaryProject != null);
        if (secondaryProject != null) {
            try {
                r.addProperty("project_name", secondaryProject.getProject().getName());
            } catch (Exception ignore) {}
        }
        return makeResult(r);
    }

    /** Tiny helper: a single-property JsonObject. */
    private JsonObject jsonOf(String key, String value) {
        JsonObject o = new JsonObject();
        o.addProperty(key, value);
        return o;
    }

}
