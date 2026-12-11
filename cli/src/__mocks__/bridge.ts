import { EventEmitter } from 'events';

export interface BridgeResponse {
  status: string;
  data?: unknown;
  error?: string;
}

const VALID_ACTIONS = [
  'summary', 'function_list', 'decompile', 'disassemble',
  'strings_list', 'symbol_list', 'xref_to', 'xref_from',
  'memory_map', 'memory_read', 'imports_list', 'exports_list',
  'type_list', 'type_get', 'comment_list',
  'graph_callers', 'graph_callees',
  // Write operations
  'function_rename', 'comment_set', 'comment_remove',
  'type_create_struct', 'type_create_enum', 'type_create_typedef',
  'data_define', 'save', 'set_autosave',
  // P1: function / variable / label / data editing
  'function_search', 'function_variables', 'function_set_prototype',
  'variable_rename', 'label_create', 'label_rename', 'label_delete',
  'data_rename', 'type_struct_add_field',
  // P1 (cont.): enumeration / pcode / struct & type editing
  'function_pcode', 'list_namespaces', 'list_classes', 'list_globals',
  'list_data_items', 'struct_layout', 'type_size', 'enum_values',
  'metadata', 'entry_points', 'function_count', 'bookmark_list',
  'variable_set_type', 'function_set_no_return', 'rename_or_label',
  'struct_modify_field', 'struct_remove_field', 'struct_resize',
  'type_create_union', 'type_create_array', 'type_create_pointer',
  'type_delete', 'type_apply', 'bookmark_set',
  // Phase 3: security analysis
  'detect_crypto_constants', 'detect_malware_behaviors',
  'find_anti_analysis_techniques', 'extract_iocs_with_context',
  // Phase 4: analysis lifecycle
  'run_analysis',
  // Phase 2: batch operations
  'batch_decompile', 'batch_set_comments', 'batch_rename_variables',
  'batch_create_labels',
  // Phase 3 (cont.): structural / similarity / emulation / utility
  'analyze_call_graph', 'find_dead_code', 'find_code_gaps',
  'find_next_undefined_function', 'diff_functions', 'find_similar_functions',
  'emulate_function', 'convert_number',
  // Phase 4 (cont.): bookmarks / function tags
  'function_tags', 'delete_bookmark', 'add_function_tag', 'remove_function_tag',
  // Patching / code manipulation
  'patch_bytes', 'assemble', 'disassemble_at', 'clear_code', 'set_equate', 'get_data',
  // Android / JNI analysis + stack strings
  'find_jni_functions', 'find_register_natives', 'find_stack_strings',
  // Search operations
  'search_bytes', 'search_strings', 'search_instructions',
  // Phase 8: incremental capability expansion
  'create_function', 'delete_function', 'set_image_base',
  'add_memory_reference', 'remove_memory_reference',
  'get_function_signature', 'get_function_by_address', 'get_plate_comment',
  'analysis_status', 'list_analyzers', 'list_calling_conventions',
  'list_class_members', 'list_external_locations', 'list_scripts',
  'get_address_spaces', 'get_assembly_context', 'get_function_hash',
  'get_function_labels', 'get_valid_data_types', 'validate_data_type',
  'validate_function_prototype', 'can_rename_at', 'get_external_location',
  'create_memory_block', 'clear_instruction_flow_override', 'force_decompile',
  'batch_add_function_tags', 'batch_delete_labels', 'batch_remove_function_tags',
  'create_data_type_category', 'list_data_type_categories',
  'move_data_type_to_category', 'clone_data_type', 'import_data_types',
  // Phase 8b: value-added actions
  'analyze_control_flow', 'detect_array_bounds', 'get_function_jump_targets',
  'inspect_memory_content', 'list_functions_enhanced', 'rename_function_by_address',
  'rename_global_variable', 'search_data_types', 'suggest_field_names',
  'get_field_access_context',
  // Phase 8c: deeper vendor integration
  'analyze_dataflow', 'get_language_metadata', 'find_functions_by_string',
  'rename_external_location', 'set_variable_storage',
  'batch_rename_function_components', 'search_functions_by_tag',
  'search_functions_enhanced', 'get_full_call_graph', 'get_function_call_graph',
  'analyze_api_call_chains', 'audit_global', 'audit_globals_in_function',
  'embed_struct_field', 'recreate_struct', 'list_data_items_by_xrefs',
  // Phase 8d: final vendor integration
  'analyze_data_region', 'analyze_struct_field_usage', 'apply_data_classification',
  'find_undocumented_by_string', 'get_bulk_function_hashes', 'get_bulk_xrefs',
  'resolve_duplicate_type', 'set_global', 'emulate_hash_batch',
  // Phase 9: Android security analysis — original capabilities
  'find_thunk_functions', 'find_vtables', 'find_switch_tables', 'identify_crypto_imports',
  // Phase 10: bethington gap closure — 17 headless + 4 GUI-only actions
  'analyze_for_documentation', 'analyze_function_complete', 'analyze_function_completeness',
  'apply_function_documentation', 'batch_analyze_completeness', 'batch_string_anchor_report',
  'bulk_fuzzy_match', 'compare_programs_documentation', 'create_function_tag',
  'delete_function_tag', 'disassemble_function', 'find_similar_functions_fuzzy',
  'get_function_xrefs', 'list_function_tags', 'merge_program_documentation',
  'set_parameter_type', 'set_variables',
  'archive_ingest_function', 'archive_ingest_program', 'prompt_policy', 'run_script_inline',
  // Phase 11: mrphrazer gap closure — 27 high-value headless actions
  'function_basic_blocks', 'cfg_edges', 'callgraph_paths', 'search_text', 'search_constants',
  'type_define_c', 'type_parse_c', 'decomp_override_get', 'decomp_override_set',
  'decomp_trace_type_forward', 'decomp_trace_type_backward',
  'analysis_options_list', 'analysis_options_get', 'analysis_options_set',
  'struct_bitfield_add', 'struct_fill_from_decompiler',
  'function_body_set', 'function_return_type_set', 'parameter_add', 'parameter_remove',
  'variable_comment_set', 'stackframe_variables', 'stackframe_variable_create', 'stackframe_variable_clear',
  'patch_nop', 'patch_branch_invert', 'memory_write',
  // Phase 12: vendor full coverage — 4 actions
  'function_calling_convention_set', 'search_pcode', 'function_flags_set', 'function_thunk_set',
  // Phase 13: 13bm + themixednuts — 18 actions
  'binary_info', 'get_pe_info', 'get_elf_info', 'detect_security_mitigations',
  'find_dynamic_api_resolution', 'find_format_string_vulns', 'find_rop_gadgets',
  'identify_user_input_sources', 'detect_control_flow_flattening', 'mark_code_coverage',
  'set_memory_permissions', 'set_namespace', 'rtti_analysis', 'demangle',
  'apply_vtable', 'memory_map_data_type', 'inspect_references', 'undo_redo',
  'version_tracking',
  // Phase 14: mrphrazer unique — 13 actions
  'decomp_ast', 'decomp_tokens', 'decomp_high_function_summary',
  'list_equates', 'delete_equate', 'clear_equates_range',
  'create_external_library', 'set_external_library_path', 'create_external_location',
  'create_external_function', 'list_external_entrypoints', 'add_external_entrypoint',
  'remove_external_entrypoint',
  // Phase 14b: mrphrazer async analysis tasks — 4 actions
  'task_analysis_update', 'task_status', 'task_result', 'task_cancel',
  // Phase 14d: bethington project-level version control — 1 action (8 operations)
  'version_control',
  // Phase 14e: script execution — 1 action (operations run_named | run_inline). Headless
  // analogue of the GUI-only run_ghidra_script/run_script_inline; absorbs mrphrazer eval_code.
  'run_script',
  // Phase 14f: Ghidra Server management — 1 action (12 operations). Connects to a remote
  // Ghidra Server via ClientUtil.getRepositoryServer; absorbs bethington server_* admin subset.
  'ghidra_server',
  // Phase 14g: debugger — 1 action (23 semantic operations + proxy). Proxies to an external
  // debugger HTTP service (GHIDRA_DEBUGGER_URL) via JDK HttpURLConnection; absorbs bethington
  // debugger/* + themixednuts debugger (we do NOT implement a debugger backend).
  'debugger',
  // Phase 14h: residual vendor capabilities — source map (mrphrazer), relocation (mrphrazer),
  // tag stats (mrphrazer), PE optional header (themixednuts), namespace<->class (themixednuts),
  // analyzer config (bethington). All pure Program-API, headless-reachable.
  'source_map', 'relocation', 'tag_stats', 'pe_optional_header', 'symbol_convert',
  'configure_analyzer',
  // Phase 14h (cont.): batch variable types + batch apply documentation (bethington).
  'batch_variable_types', 'batch_apply_documentation',
  // Phase 14h (cont.): project management (list/create/delete .gpr). Absorbs bethington
  // /list_projects, /create_project, /delete_project (HeadlessProgramProvider path).
  'project_management',
  // Phase 14h (cont.): unified reference creation (memory/stack/register/external). Absorbs
  // mrphrazer reference_create_external/register/stack.
  'reference_create',
  // Phase 14i: host lifecycle — secondary project open/close + load program + exit_ghidra.
  // Absorbs bethington /open_project, /close_project, /load_program_from_project, /exit_ghidra.
  'host_lifecycle',
  // Phase 14i: GUI-only tool lifecycle (bethington /tool/running_tools, /tool/launch_codebrowser).
  'running_tools', 'launch_codebrowser',
];

export class MockBridgeClient extends EventEmitter {
  private connected = false;

  async start(): Promise<void> {
    this.connected = true;
    this.emit('connected');
  }

  async stop(): Promise<void> {
    this.connected = false;
    this.emit('disconnected');
  }

  async sendCommand(cmd: Record<string, unknown>): Promise<BridgeResponse> {
    if (!this.connected) {
      return { status: 'error', error: 'Bridge not connected' };
    }

    const action = cmd.action as string;
    if (!VALID_ACTIONS.includes(action) && action !== 'ping' && action !== 'shutdown') {
      return { status: 'error', error: `Unknown action: ${action}` };
    }

    return {
      status: 'ok',
      data: { action, ...cmd },
    };
  }

  isConnected(): boolean {
    return this.connected;
  }
}
