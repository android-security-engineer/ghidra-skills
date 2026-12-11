# Ghidra AI-CLI Bridge

TCP socket server running inside Ghidra's JVM via `analyzeHeadless`.

## Architecture

```
CLI (Node.js) ──TCP──► GhidraCliBridge.java (GhidraScript in Ghidra JVM)
                          └─ delegates each {action} to CliCommandCore.java
```

`GhidraCliBridge.java` is a slim socket host: it owns the TCP loop, port file,
and lifecycle, but every `{action}` request is dispatched to the shared
**`CliCommandCore.java`** (a plain class injected with the loaded `Program`).
The optional no-TCP one-shot host `GhidraAiCli.java` delegates to the same core,
so the two hosts can never drift in action coverage or behaviour. All three Java
files live in this directory because Ghidra compiles default-package siblings
from one `-scriptPath`.

## How It Works

1. CLI starts `analyzeHeadless` with `GhidraCliBridge.java` as a post-script
2. Bridge binds a TCP port on localhost and writes it to a port file
3. CLI reads the port file and connects via TCP
4. Commands are sent as JSON lines, dispatched to `CliCommandCore`, responses are JSON lines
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

### System
| Action | Parameters | Description |
|--------|-----------|-------------|
| `ping` | none | Health check |
| `shutdown` | none | Graceful shutdown |

### Read Operations
| Action | Parameters | Description |
|--------|-----------|-------------|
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
| `function_search` | `query`, `limit`, `case_sensitive` | Find functions by name substring |
| `function_variables` | `function` | List a function's params and locals |
| `function_pcode` | `function`, `limit?` | Dump decompiler P-code ops for a function |
| `list_namespaces` | `limit?` | List non-global namespaces |
| `list_classes` | `limit?` | List class namespaces |
| `list_globals` | `limit?`, `filter?` | List global data symbols (optional name substring) |
| `list_data_items` | `limit?` | List defined data items |
| `struct_layout` | `name` | Show a struct's field layout |
| `type_size` | `name` | Data type size and alignment |
| `enum_values` | `name` | List an enum's name/value pairs |
| `metadata` | none | Program metadata (format, hashes, language, image base) |
| `entry_points` | none | List external entry points |
| `function_count` | none | Number of defined functions |
| `bookmark_list` | `limit?` | List bookmarks |
| `detect_crypto_constants` | `limit?` | Scan memory for well-known crypto constants (SHA/MD5/CRC/TEA) |
| `detect_malware_behaviors` | none | Flag imported APIs by malware-behavior category |
| `find_anti_analysis_techniques` | none | Anti-debug/anti-VM/timing indicators (imports, strings, RDTSC) |
| `extract_iocs_with_context` | `limit?` | Extract IOCs (URL/IP/email/path/registry) from strings with context |
| `find_jni_functions` | `limit?` | Enumerate Android JNI exports (`Java_*`, demangled to class/method) + `JNI_OnLoad/OnUnload` |
| `find_register_natives` | `limit?` | Locate `RegisterNatives` call sites (dynamically-registered native methods) |
| `find_stack_strings` | `limit?`, `min_length?` | Recover inline/stack strings built from scalar immediates across instructions |
| `analyze_call_graph` | `limit?` | Whole-program call graph (function→callees adjacency list) |
| `find_dead_code` | `limit?` | Functions with no callers and no references |
| `find_code_gaps` | `limit?`, `min_gap?` | Gaps between functions in executable memory |
| `find_next_undefined_function` | `start?` | First instruction not inside any function |
| `diff_functions` | `a`, `b` | Diff two functions' decompiled C (Jaccard similarity + unique lines) |
| `find_similar_functions` | `target`, `threshold?`, `limit?` | Functions similar to target (mnemonic-histogram cosine) |
| `emulate_function` | `start`, `stop?`, `max_steps?`, `registers?`, `read_registers?` | Drive the p-code emulator with caller-supplied register state |
| `convert_number` | `value`, `bits?` | Convert an integer between bases / signed-unsigned (no program needed) |
| `function_tags` | `function` | List a function's tags |
| `get_data` | `address` | Read the defined data item at an address (type/length/value) |
| `batch_decompile` | `targets[]` | Decompile multiple functions in one round-trip |
| `analysis_status` | none | Check if auto-analysis is running |
| `list_analyzers` | none | List all registered analyzers and their enabled status |
| `list_calling_conventions` | none | List available calling conventions |
| `list_class_members` | `class` | List members of a class/namespace |
| `list_external_locations` | none | List external locations (imports by library) |
| `list_scripts` | none | List Ghidra script source directories |
| `get_address_spaces` | none | List the program's address spaces |
| `get_assembly_context` | `address` | Get assembly context (instruction/data) at an address |
| `get_function_signature` | `target` | Get a function's signature details |
| `get_function_by_address` | `address` | Get the function at or containing an address |
| `get_function_hash` | `target` | Get a function's body hash and size |
| `get_function_labels` | `target` | List labels/symbols within a function's body |
| `get_plate_comment` | `address` | Get the plate comment at an address |
| `get_valid_data_types` | `address` | List built-in data types applicable at an address |
| `validate_data_type` | `name` | Check if a data type name exists in the program |
| `validate_function_prototype` | `prototype` | Validate a C function prototype string |
| `can_rename_at` | `address` | Check if the symbol at an address can be renamed |
| `get_external_location` | `library?`, `label?` | Search external locations by library and/or label substring |
| `binary_info` / `get_pe_info` / `get_elf_info` | — | Binary metadata: format, image base, processor, sections, entry points, metadata |
| `detect_security_mitigations` | — | Detect NX, ASLR/PIE, stack canaries, FORTIFY_SOURCE, RELRO and score the binary |
| `find_dynamic_api_resolution` | — | Find GetProcAddress/dlsym/LoadLibrary calls and resolved names from decompiler |
| `find_format_string_vulns` | — | Find printf/sprintf/snprintf calls with non-literal format args (confidence-ranked) |
| `find_rop_gadgets` | `max_length?`, `types?` | Find ret/jmp-reg/call-reg ROP gadgets in executable memory |
| `identify_user_input_sources` | — | Find calls to scanf/read/recv/ReadFile etc. and their callers |
| `detect_control_flow_flattening` | `function` | Heuristically detect OLLVM-style control-flow flattening (dispatcher/convergence) |
| `inspect_references` | `address` | Combined references-to and references-from view for an address |
| `rtti_analysis` | `address`, `from_vtable?` | Analyze Microsoft RTTI (RTTI4→3→1 fallback) structure at an address |
| `demangle` | `symbol` | Demangle a C++ mangled symbol (MSVC or Itanium) via DemanglerUtil |
| `undo_redo` | `operation?` | `undo` / `redo` / `history` (default history) on the program's undo stack |
| `version_tracking` | `operation`, `session?`, `source_address?`, `destination_address?`, `correlator?`, `min_similarity?`, `min_confidence?`, `status?`, `match_type?`, `limit?`, `markup_types?`, `apply_action?` | Version Tracking over sessions in the active project. **Read ops:** `list_sessions`, `session_info`, `list_matches` (filter by `status`/`match_type`/`limit`, or fetch one by `source_address`+`destination_address`), `list_correlators`, `list_markup`. **Write ops** (VT-session transaction, then `session.save()`): `accept`/`reject`/`clear` (one match by `source_address`+`destination_address`), `accept_bulk`/`reject_bulk` (by `min_similarity`/`min_confidence`), `run_correlator` (`correlator` + optional thresholds), `apply_markup`/`apply_all_markup` (`markup_types?`, `apply_action?` REPLACE\|ADD), `unapply_markup` |
| `decomp_ast` | `target` | Structured decompiler Clang AST tree for a function (address or name) |
| `decomp_tokens` | `target` | Decompiler C-code token markup tree for a function |
| `decomp_high_function_summary` | `target` | High-function summary: local/global symbols, basic blocks, jump tables |
| `list_equates` | `name?`, `address?`, `operand_index?`, `offset?`, `limit?` | List equates, optionally filtered by name or address |
| `list_external_entrypoints` | — | List external entry point addresses |
| `version_control` | `operation`, `path?`, `folder?`, `exclusive?`, `comment?`, `keep_checked_out?`, `keep_copy?`, `name?`, `parent_path?`, `dest_path?` | Project-level version control + project lifecycle over DomainFiles in the active project. **Read ops:** `file_vc_info` (`path` — versioned/checkedOut/hijacked/version/shared status), `file_info` (`path` — full record: content_type/version/latest_version/checkout_status + shared), `list_files` (`folder?` — browse folder: files with VC metadata + sub-folders), `get_version_history` (`path` → `Version[]`), `get_checkouts` (`folder?` recursive, local + server-side `ItemCheckoutStatus`), `project_info` (no params — project name/dir/URI/shared + recursive file/folder counts). **Write ops:** `checkout_file` (`path`, `exclusive?`), `checkin_file` (`path`, `comment?`, `keep_checked_out?`), `undo_checkout` (`path`, `keep_copy?`), `add_to_version_control` (`path`, `comment?`), `terminate_checkout` (`path` — terminates server-side checkouts via `RepositoryAdapter`; no-op without a shared repo), `create_folder` (`name`, `parent_path?` default `/` → `DomainFolder.createFolder`), `delete_file` (`path` → `DomainFile.delete`), `move_file` (`path`, `dest_path` → `DomainFile.moveTo`), `move_folder` (`path`, `dest_path` → `DomainFolder.moveTo`). No external Ghidra Server is spawned — works on local projects (server queries return null) and shared projects alike. Absorbs bethington's `createFolder`/`deleteFile`/`moveFile`/`moveFolder`/`getProjectInfo` (their GUI path uses `PluginTool.getProject()`; the headless path via `project.getProjectData()` + `DomainFile`/`DomainFolder` is what we use, mirroring `list_files`). |

### Write Operations
| Action | Parameters | Description |
|--------|-----------|-------------|
| `function_rename` | `target`, `new_name` | Rename a function |
| `function_set_prototype` | `target`, `prototype` | Apply a C function signature |
| `variable_rename` | `function`, `old_name`, `new_name` | Rename a local/param (via decompiler HighFunction) |
| `label_create` | `address`, `name` | Create a label at an address |
| `label_rename` | `address`, `old_name`, `new_name` | Rename a label at an address |
| `label_delete` | `address`, `name` | Delete a label at an address |
| `data_rename` | `address`, `new_name` | Rename (or label) the data symbol at an address |
| `comment_set` | `address`, `comment_type`, `text` | Set comment (type: plate/pre/eol/post) |
| `comment_remove` | `address`, `comment_type` | Remove comment |
| `type_create_struct` | `name`, `fields[]` | Create struct type |
| `type_create_enum` | `name`, `values[]` | Create enum type |
| `type_create_typedef` | `name`, `base_type` | Create typedef |
| `type_struct_add_field` | `name`, `field_name`, `field_type`, `offset?` | Add a field to an existing struct |
| `variable_set_type` | `function`, `variable_name`, `new_type` | Set a local/param variable's data type |
| `function_set_no_return` | `target`, `no_return` | Mark a function (non-)returning |
| `rename_or_label` | `address`, `new_name` | Rename the function at an address, or create a label if none |
| `struct_modify_field` | `name`, `field_name`, `new_type?`, `new_name?` | Change a struct field's type/name (field by name or `offset:N`) |
| `struct_remove_field` | `name`, `field_name` | Remove a struct field (by name or `offset:N`) |
| `struct_resize` | `name`, `new_size` | Set a struct's total length |
| `type_create_union` | `name`, `fields[]` | Create a union type |
| `type_create_array` | `base_type`, `length` | Create an array data type |
| `type_create_pointer` | `base_type` | Create a pointer data type |
| `type_delete` | `name` | Delete a data type |
| `type_apply` | `address`, `type_name`, `clear_existing` | Apply a data type at an address |
| `bookmark_set` | `address`, `category?`, `comment?` | Create/update a bookmark |
| `delete_bookmark` | `address`, `category?` | Delete bookmark(s) at an address (one category, or all) |
| `add_function_tag` | `function`, `tag` | Add a tag to a function |
| `remove_function_tag` | `function`, `tag` | Remove a tag from a function |
| `patch_bytes` | `address`, `bytes` | Overwrite raw bytes (hex) at an address |
| `assemble` | `address`, `instruction` | Assemble an instruction and patch it in |
| `disassemble_at` | `address` | Force disassembly at an address (follows flow) |
| `clear_code` | `address`, `length?`, `end?` | Clear code/data units over a range |
| `set_equate` | `address`, `name`, `value`, `op_index?` | Attach a named constant to a scalar operand |
| `run_analysis` | `force` | Run Ghidra auto-analysis (force re-analyzes everything) |
| `batch_set_comments` | `items[]` | Set many comments in one transaction |
| `batch_rename_variables` | `function`, `renames[]` | Rename many variables in one transaction |
| `batch_create_labels` | `labels[]` | Create many labels in one transaction |
| `data_define` | `address`, `data_type` | Define data at address |
| `save` | none | Persist program to its project file |
| `set_autosave` | `enabled` | Toggle auto-save after each write |
| `create_function` | `address` | Create a function at the given address |
| `delete_function` | `target` | Delete a function (by name or address) |
| `set_image_base` | `address` | Set the program image base address |
| `add_memory_reference` | `from`, `to`, `type?` | Add a memory reference (type: DATA/CALL/JUMP/READ/WRITE) |
| `remove_memory_reference` | `from`, `to` | Remove memory references from one address to another |
| `reference_create` | `operation` (memory/stack/register/external), `from`, `to`/`stack_offset`/`register`/`library`+`label`+`external_address`, `type?`, `operand_index?`, `source_type?` | Unified reference creation: memory, stack, register, or external (absorbs mrphrazer reference_create_external/register/stack) |
| `clear_instruction_flow_override` | `address` | Clear the flow override on an instruction |
| `batch_add_function_tags` | `tag`, `targets[]` | Add a tag to multiple functions |
| `batch_delete_labels` | `items[]` | Delete labels at multiple addresses (address or address:name) |
| `batch_remove_function_tags` | `tag`, `targets[]` | Remove a tag from multiple functions |
| `create_data_type_category` | `path` | Create a data type category path |
| `list_data_type_categories` | none | List data type category paths |
| `move_data_type_to_category` | `name`, `category` | Move a data type to a different category |
| `clone_data_type` | `name`, `new_name` | Clone a data type with a new name |
| `import_data_types` | `path` | Import data types from a GDT archive file |
| `create_memory_block` | `name`, `address`, `length`, `type?`, `fill?` | Create a new memory block (initialized/uninitialized) |
| `force_decompile` | `target` | Force a fresh decompilation (bypass cache) |
| `rename_external_location` | `old_label`, `new_label`, `library?` | Rename an external location (import) |
| `set_variable_storage` | `function`, `variable`, `storage` | Set a variable's storage location (e.g. stack:0x8) |
| `batch_rename_function_components` | `function`, `renames[]` | Batch rename function parameters/locals (old:new pairs) |
| `embed_struct_field` | `name`, `field_name`, `field_type`, `offset?` | Embed/replace a field in a struct at a given offset |
| `recreate_struct` | `address`, `name`, `size` | Create a struct from data at an address and apply it |
| `resolve_duplicate_type` | `name`, `strategy?` | Resolve a duplicate/conflicting data type (keep_newest/keep_oldest/rename_old) |
| `set_global` | `address`, `data_type?`, `value?`, `name?` | Set a global variable (apply type, write bytes, create label) |
| `get_bulk_function_hashes` | `targets[]` | Get body hashes for multiple functions at once |
| `get_bulk_xrefs` | `addresses[]`, `limit?` | Get cross-references for multiple addresses at once |
| `emulate_hash_batch` | `targets[]`, `max_steps?` | Batch emulate functions (lightweight emulation per target) |
| `analyze_control_flow` | `target` | Analyze a function's control flow complexity (blocks, branches, calls) |
| `detect_array_bounds` | `address` | Detect array/table size from context at an address |
| `get_function_jump_targets` | `target` | Get jump/branch targets within a function |
| `inspect_memory_content` | `address`, `length?`, `detect_strings?` | Inspect memory with hex dump and string detection |
| `list_functions_enhanced` | `limit?`, `offset?`, `filter?`, `sort?` | Enhanced function listing with sorting and filtering |
| `rename_function_by_address` | `address`, `new_name` | Rename function at an address (by address, not name) |
| `rename_global_variable` | `address`, `new_name` | Rename the global variable/symbol at an address |
| `search_data_types` | `query`, `limit?` | Search data types by name substring |
| `suggest_field_names` | `type` | Suggest field names for a struct based on type and offset |
| `get_field_access_context` | `address`, `field_offset?`, `num_examples?` | Get struct field access context (xrefs to address+offset) |
| `analyze_dataflow` | `target` | Analyze dataflow for a function (variables, reads/writes) |
| `get_language_metadata` | none | Get program language metadata (ISA, endianness, registers) |
| `find_functions_by_string` | `query`, `limit?` | Find functions referencing a string containing the query |
| `search_functions_by_tag` | `tag`, `limit?` | Search functions by tag name |
| `search_functions_enhanced` | `name?`, `tag?`, `return_type?`, `limit?` | Enhanced function search with multiple filters |
| `get_full_call_graph` | `limit?` | Full program call graph (function→callees adjacency) |
| `get_function_call_graph` | `target` | A function's direct callers and callees |
| `analyze_api_call_chains` | `api`, `limit?` | Find callers of an API/import (call chain analysis) |
| `audit_global` | `address` | Audit a global variable (symbol, type, all references) |
| `audit_globals_in_function` | `target` | Audit all global variable accesses within a function |
| `list_data_items_by_xrefs` | `limit?`, `min_refs?` | List data items sorted by cross-reference count |
| `analyze_data_region` | `address`, `length?` | Analyze a memory region for structure/patterns/pointers |
| `analyze_struct_field_usage` | `name` | Analyze how struct fields are accessed (access count per field) |
| `apply_data_classification` | `address`, `length?` | Classify data at an address (string, pointer, array, struct candidate) |
| `find_undocumented_by_string` | `query`, `limit?` | Find functions referencing a string that lack documentation |
| `find_thunk_functions` | `limit?` | Find all thunk (jump-stub/trampoline) functions and their targets |
| `find_vtables` | `limit?` | Find C++ vtable candidates (pointer arrays to functions) |
| `find_switch_tables` | `limit?` | Find switch/jump table patterns (computed jumps to data arrays) |
| `identify_crypto_imports` | none | Identify crypto library imports by name pattern (hash, AES, RSA, TLS, etc.) |
| `analyze_for_documentation` | `target` | Composite RE documentation analysis (decompile + callees + callers + completeness) |
| `analyze_function_complete` | `target`, `include_xrefs?`, `include_callees?`, `include_callers?`, `include_disasm?`, `include_variables?`, `include_completeness?` | Comprehensive single-call function analysis |
| `analyze_function_completeness` | `target` | Check function documentation completeness (undefined vars, naming, comments, score) |
| `apply_function_documentation` | `source`, `target` | Apply documentation from source function to target |
| `batch_analyze_completeness` | `targets[]` | Batch documentation completeness analysis |
| `batch_string_anchor_report` | `limit?` | Report strings and their FUN_* anchor functions |
| `bulk_fuzzy_match` | `references[]`, `threshold?`, `limit?` | Cross-binary fuzzy function matching (mnemonic histogram + hash) |
| `compare_programs_documentation` | none | Compare documented vs undocumented function counts |
| `create_function_tag` | `name`, `comment?` | Create a program-wide function tag definition |
| `delete_function_tag` | `name` | Delete a program-wide function tag definition |
| `disassemble_function` | `target` | Get full assembly listing of a function |
| `find_similar_functions_fuzzy` | `target`, `threshold?`, `limit?` | Find similar functions via fuzzy mnemonic + call-graph matching |
| `get_function_xrefs` | `target`, `limit?` | Get all cross-references to a function (call + data refs) |
| `list_function_tags` | `limit?` | List all program-wide function tag definitions |
| `merge_program_documentation` | `mappings[]` | Merge documentation between function pairs ({source, target}) |
| `set_parameter_type` | `target`, `parameter_name`, `new_type` | Set the data type of a function parameter |
| `set_variables` | `target`, `variables` | Batch set variable types and names atomically |
| `function_basic_blocks` | `target` | List basic blocks in a function with address ranges and sizes |
| `cfg_edges` | `target` | List control-flow edges (from→to pairs) for a function |
| `callgraph_paths` | `from`, `to`, `max_depth?`, `max_paths?` | Find call paths between two functions |
| `search_text` | `query`, `max_results?`, `case_sensitive?`, `search_in?` | Search for text in strings, labels, and comments |
| `search_constants` | `value?`, `hex?`, `max_results?` | Search for numeric constants in instruction operands |
| `type_define_c` | `c_declaration` | Define a new data type from a C declaration string |
| `type_parse_c` | `c_declaration` | Parse a C declaration and return type info (no side effects) |
| `decomp_override_get` | `target` | Get the current decompiler override for a function |
| `decomp_override_set` | `target`, `calling_convention?`, `return_type?`, `param_types?`, `param_names?` | Set decompiler override (signature, calling convention) |
| `decomp_trace_type_forward` | `target`, `variable` | Trace a type forward from a variable through assignments |
| `decomp_trace_type_backward` | `target`, `variable` | Trace a type backward from a variable to its sources |
| `analysis_options_list` | none | List all available analysis options/analyzers |
| `analysis_options_get` | `analyzer?` | Get current analysis option settings |
| `analysis_options_set` | `analyzer`, `enabled` | Enable or disable an analysis option |
| `struct_bitfield_add` | `struct`, `field_name`, `bit_offset`, `bit_size`, `base_type?` | Add a bitfield to a structure data type |
| `struct_fill_from_decompiler` | `struct`, `target`, `variable?` | Fill a structure with fields derived from decompiler output |
| `function_body_set` | `target`, `start`, `end` | Set the body (address range) of a function |
| `function_return_type_set` | `target`, `return_type` | Set the return type of a function |
| `parameter_add` | `target`, `name`, `type?` | Add a parameter to a function |
| `parameter_remove` | `target`, `name?`, `ordinal?` | Remove a parameter from a function |
| `variable_comment_set` | `target`, `variable`, `comment` | Set a comment on a variable in a function |
| `stackframe_variables` | `target` | List all variables in a function's stack frame |
| `stackframe_variable_create` | `target`, `name`, `type?`, `stack_offset?` | Create a new variable in a function's stack frame |
| `stackframe_variable_clear` | `target` | Remove all user-defined variables from a function's stack frame |
| `patch_nop` | `address`, `length?` | NOP out instruction(s) at a given address |
| `patch_branch_invert` | `address` | Invert a conditional branch instruction |
| `memory_write` | `address`, `bytes` | Write raw bytes to memory at a given address |
| `function_calling_convention_set` | `target`, `name` | Set the calling convention of a function |
| `search_pcode` | `query`, `case_sensitive?`, `target?`, `limit?` | Search for pcode operations matching a query string |
| `function_flags_set` | `target`, `varargs?`, `inline?`, `noreturn?`, `custom_storage?` | Set function flags (varargs, inline, noreturn, custom_storage) |
| `function_thunk_set` | `target`, `thunk_target?` | Set or clear the thunk target of a function |
| `mark_code_coverage` | `addresses`, `bookmark_type?` | Mark a list of addresses as covered code (bookmarks) |
| `set_memory_permissions` | `address`, `read?`, `write?`, `execute?`, `volatile?` | Set a memory block's r/w/x/volatile permissions |
| `set_namespace` | `address`, `namespace`, `type?`, `structure?` | Move a function into a (nested `::`) namespace; optionally relocate a structure |
| `apply_vtable` | `address`, `max_slots?` | Walk a function-pointer vtable, define pointer slots, create target functions |
| `memory_map_data_type` | `address`, `data_type`, `max_fields?` | Apply a data type to memory and return structured field values |

> Write actions adapted (re-implemented against this protocol) from the vendored
> `bethington/ghidra-mcp` core services — see `vendor/bethington-ghidra-mcp/`.

| `run_script` | `operation`, `name?`, `code?`, `lang?` | Execute Ghidra script code headlessly (requires `GHIDRA_AI_ALLOW_SCRIPTS=1` on the host). Operations: `run_named` (`name` — find a script on the script source path by basename and run it), `run_inline` (`code`, `lang?` — write inline code to a temp file and run it). `lang` defaults to `java` (code is wrapped in a `GhidraScript` `run()` skeleton); `py` writes the code verbatim and runs it through whatever Python provider is installed (PyGhidra/Jython — if none is installed the host returns a `no_provider` error, since script providers are discovered at runtime via `ClassSearcher`). Builds a headless `GhidraState` (`tool=null`, bound program/project) and drives `GhidraScript.execute(state, ScriptControls)`, capturing `stdout`/`stderr` into the reply. Absorbs mrphrazer's `eval_code` (Java `run()` is void, so inline Java returns stdout + `ran:true` rather than an expression value) and brings the GUI-only `run_ghidra_script`/`run_script_inline` capability to headless mode. |
| `ghidra_server` | `operation`, `host?`, `port?`, `user?`, `password?`, `repository?`, `path?`, `name?`, `checkout_id?`, `target_user?`, `access_level?` | Manage a **remote** Ghidra Server the user runs (we connect, never spawn). Operations: `connect` (`host`/`port`/`user`/`password`, fall back to `GHIDRA_SERVER_*` env vars; registers a headless `ClientAuthenticator` then `ClientUtil.getRepositoryServer(host,port).connect()`), `disconnect`, `status`, `list_repositories` (`getRepositoryNames()`), `create_repository` (`name`), `list_repository_files` (`repository`, `path?` → `RepositoryAdapter.getSubfolderList`/`getItemList`), `get_repository_file` (`repository`, `path` → `getItem`), `get_version_history` (`repository`, `path` → `Version[]`), `get_checkouts` (`repository`, `path` → `ItemCheckoutStatus[]`), `terminate_checkout` (`repository`, `path`, `checkout_id`), `list_server_users` (`getAllUsers()`), `set_user_permissions` (`repository`, `target_user`, `access_level` 0-3 → `setUserList(User[],false)`). The server connection + repo adapters are cached on the core for the JVM lifetime (server/session mode) so repeated ops reuse the connection. Absorbs bethington's `server_*` admin subset that truly requires a connected server — the project-level VC subset is already in `version_control` (Phase 14d). |
| `debugger` | `operation`, `target?`, `count?`, `depth?`, `breakpoint_id?`, `method?`, `path?`, `query?`, `body?` | **Proxy** to an external debugger HTTP service the user runs (we do NOT implement a debugger backend). `GHIDRA_DEBUGGER_URL` selects the service (default `http://127.0.0.1:8099` — bethington's `python -m debugger`, or any TraceRmi-to-HTTP bridge exposing the same REST surface). Driven over JDK `HttpURLConnection` (no external deps, headless-reachable). Semantic operations map to bethington's REST paths: `attach` (`target`→POST `/debugger/attach`), `detach`, `status`, `modules`, `sync_modules`, `resolve_ordinal` (`dll`/`ordinal`→GET `/debugger/ordinal`), `set_breakpoint` (body fields), `remove_breakpoint` (`breakpoint_id`→DELETE `/debugger/breakpoint/{id}`), `list_breakpoints`, `continue`/`go`/`resume`, `interrupt`, `step_into`/`step_over`/`step_out` (`count`), `traces`, `launch` (body), `launch_offers` (`program`), `registers`, `read_memory` (body), `stack_trace` (`depth`→GET `/debugger/stack?depth=`), `read_args`, `trace_function` (body), `trace_stop` (`trace_id`), `trace_log` (`trace_id`/`last_n`), `trace_list`, `watch_memory` (body), `watch_stop` (`watch_id`), `watch_log` (`watch_id`/`last_n`), `dynamic_to_static` (`address`→GET `/debugger/dynamic_to_static?address=`), `static_to_dynamic` (`address`→GET `/debugger/static_to_dynamic?address=`). A `proxy` operation forwards an arbitrary `method`/`path`/`query`/`body` for the larger themixednuts debugger surface. The debugger service's JSON reply is forwarded verbatim in the `reply` field (parsed if JSON, else raw string). Absorbs bethington `debugger/*` + themixednuts debugger — both need a live target, and the legitimate headless absorption path is to forward to an external service that owns the target session. |
| `source_map` | `operation`, `path?`, `line_number?`, `base_address?`, `length?`, `min_line?`, `max_line?` | Source-map management via `program.getSourceFileManager()`. Operations: `list` (all `SourceMapEntry` records → `[{path,line_no,base_addr,length}]`), `list_files` (registered `SourceFile`s), `add` (`path`, `line_number`, `base_address`, `length?` — registers the `SourceFile` if new, then `addSourceMapEntry`), `remove` (`min_line?`/`max_line?` → `removeSourceMapEntriesInRange`), `remove_file` (`path` → `removeSourceFile` + its entries). Absorbs mrphrazer `source_map_*`. |
| `relocation` | `operation`, `address?`, `status?`, `type?`, `value?`, `byte_length?`, `symbol_name?`, `limit?` | Relocation-table access via `program.getRelocationTable()`. Operations: `list` (`limit?` → `Relocation[]` records: addr/status/type/values/bytes/symbol), `at` (`address` → single relocation at address), `add` (`address`, `status`, `type`, `value?`, `byte_length?`, `symbol_name?` → `RelocationTable.add` with `Relocation.Status.valueOf(status.toUpperCase())`). Absorbs mrphrazer `relocation_*`. |
| `tag_stats` | none | Function-tag statistics: `FunctionTagManager.getAllFunctionTags()` → for each tag, count functions tagged with it (`f.getTags()`), sorted by name. Returns `[{name,count}]`. Absorbs mrphrazer `tag_stats`. |
| `pe_optional_header` | none | PE optional-header fields. Enumerates `program.getOptionsNames()`; for every option tree whose name contains `pe`/`optional`/`header` (PE binaries carry these trees), reads all fields via `opts.getObject(name, null)` and returns them grouped under `header_trees`. Robust across Ghidra versions (no hardcoded tree/key names). Absorbs themixednuts `get_pe_optional_header`. |
| `symbol_convert` | `operation`, `name?`, `namespace?` | Namespace↔class conversion. Operations: `convert_to_class` (`name`, `namespace?` → `SymbolTable.convertNamespaceToClass`), `convert_to_namespace` (`name`, `namespace?` → `SymbolTable.createNameSpace(parent, name, SourceType.USER_DEFINED)`; Ghidra exposes no `convertClassToNamespace`, so this *creates* the namespace — the caller is responsible for member migration). Parent resolved via `NamespaceUtils.getNamespaceByPath(program, null, namespace)`. Absorbs themixednuts `convertToClass`/`convertToNamespace`. |
| `configure_analyzer` | `operation`, `name?` | Analyzer enable/disable. Operates on `program.getOptions(Program.ANALYSIS_PROPERTIES)` ("Analyzers"). Operations: `list` (every analyzer option name → enabled/contains), `enable` (`name`), `disable` (`name` — both use `opts.setBoolean(name, enabled)`). Absorbs bethington `configureAnalyzer`. |
| `batch_variable_types` | `function`, `variable_types` | Bulk-apply data types to a function's variables. `variable_types` is a JSON object mapping variable name → data-type name; for each, resolves the `DataType` and applies `HighFunctionDBUtil.updateDBVariable(match, match.getName(), dt, SourceType.USER_DEFINED)` (params via `commitParamsToDatabase`) under a write transaction. Returns `typed`/`failed`/`errors`. Absorbs bethington `setVariables` batch form. |
| `batch_apply_documentation` | `target`, `address?`, `name?`, `plate_comment?`, `pre_comment?`, `eol_comment?`, `post_comment?`, `signature?` | Apply a documentation package to a function in one transaction: optional `setName`, comments at each CodeUnit slot (plate/pre/eol/post), and an optional `ApplyFunctionSignatureCmd` (parses `signature`). `target` resolves the function; `address` overrides the comment address. Returns the list of applied steps. Absorbs bethington `applyFunctionDocumentation`. |
| `project_management` | `operation`, `search_dir?`, `parent_dir?`, `name?`, `path?` | List/create/delete Ghidra projects (`.gpr`) on disk. Operations: `list` (`search_dir?` default `$HOME`, recursive up to depth 3 → `[{name,path}]`), `create` (`parent_dir`, `name` → `GhidraProject.createProject`), `delete` (`path` → `ProjectLocator` + delete marker file + project dir recursively). Absorbs bethington `/list_projects`, `/create_project`, `/delete_project` (HeadlessProgramProvider path — pure file-system + `ProjectLocator`, no GUI). To open a *secondary* project and load programs from it, use `host_lifecycle`. |
| `host_lifecycle` | `operation`, `path?` | Host / secondary-project lifecycle (bethington `/open_project`, `/close_project`, `/load_program_from_project`, `/exit_ghidra`). Operations: `status`, `open_project` (`path` = `.gpr`/dir → opens a secondary `GhidraProject` without replacing the bound `--project`), `load_program_from_project` (`path` = program path → read-only `getImmutableDomainObject` snapshot, returns name/language_id/image_base/function_count), `close_project` (release secondary project + snapshots), `exit_ghidra` (headless: releases the secondary project but does **not** call `System.exit` — that would kill the bridge JVM; use `shutdown` to stop the bridge and save the bound project). |

### Search Operations
| Action | Parameters | Description |
|--------|-----------|-------------|
| `search_bytes` | `pattern`, `limit` | Search byte pattern (hex with ?? wildcard) |
| `search_strings` | `regex`, `limit` | Search strings by regex |
| `search_instructions` | `regex`, `limit` | Search instructions by regex |

### GUI-only Operations (require GhidraAiGuiPlugin in headed mode)

These actions depend on a live Ghidra GUI (cursor position, selection, navigation)
and are only available when the CLI connects via `--gui` to the
`GhidraAiGuiPlugin` extension running inside the CodeBrowser. They are handled
directly by the plugin and never reach `CliCommandCore`.

| Action | Parameters | Description |
|--------|-----------|-------------|
| `get_current_address` | none | Return the cursor address |
| `get_current_function` | none | Return the function containing the cursor |
| `get_current_selection` | none | Return the current address selection (ranges) |
| `get_current_highlight` | none | Return the current highlight (ranges) |
| `goto_address` | `address` | Navigate the cursor to an address |
| `set_selection` | `start`, `end` | Set the address selection range |
| `list_open_programs` | none | List all programs open in the tool |
| `open_program` | `path` | Open a program from the Ghidra project |
| `close_program` | `name?`, `save?` | Close the current or named program |
| `switch_program` | `name` | Switch the active program |
| `save_all_programs` | none | Save all open programs |
| `get_current_program_info` | none | Detailed info about the current program |
| `import_file` | `file_path` | Import a binary file (limited — may need manual steps) |
| `list_project_files` | none | List files in the Ghidra project |
| `create_project_folder` | `path` | Create a folder in the project |
| `delete_project_file` | `path` | Delete a file from the project |
| `run_ghidra_script` | `script_name` | Run a Ghidra script (requires `GHIDRA_AI_ALLOW_SCRIPTS=1`) |
| `set_function_tag_comment` | `function`, `tag`, `comment` | Set a comment on a function tag |
| `set_function_this_type` | `function`, `this_type` | Set the 'this' parameter type on a member function |
| `get_function_documentation` | `function` | Get function documentation (comments, signature, metadata) |
| `clear_function_comments` | `function`, `comment_type?` | Clear comments in a function's body |
| `archive_ingest_function` | `target`, `archive` | Import documentation for a function from a JSON archive payload |
| `archive_ingest_program` | `functions[]` | Import documentation for an entire program from a JSON archive |
| `prompt_policy` | `mode?` | Get or set the prompt policy for write operations |
| `run_script_inline` | `code` | Execute inline Ghidra script code (requires `GHIDRA_AI_ALLOW_SCRIPTS=1`) |
| `running_tools` | none | List all running tools in the GUI project (bethington `/tool/running_tools`) |
| `launch_codebrowser` | `path?` | Launch or reuse a CodeBrowser tool, optionally opening a program at `path` (bethington `/tool/launch_codebrowser`) |
| `delete_equate` | `name`, `address?`, `operand_index?` | Delete an equate, or remove one address reference |
| `clear_equates_range` | `start`, `end? \| length?` | Remove all equate references in an address range |
| `create_external_library` | `name` | Create an external library symbol |
| `set_external_library_path` | `name`, `path` | Set the filesystem path of an external library |
| `create_external_location` | `library`, `label?`, `address?` | Create an external location in a library |
| `create_external_function` | `library`, `name`, `address?` | Create an external function in a library |
| `add_external_entrypoint` | `address` | Add an external entry point |
| `remove_external_entrypoint` | `address` | Remove an external entry point |

### Async Tasks (server/session mode only)

Background analysis jobs. The task table lives for the lifetime of the bridge JVM, so these are
only useful when the JVM persists across CLI invocations (server/session mode). In managed one-shot
mode the JVM exits per command, discarding any in-flight task.

| Action | Parameters | Description |
|--------|-----------|-------------|
| `task_analysis_update` | `force?` | Submit a background analysis job; returns `task_id` + initial `status` |
| `task_status` | `task_id` | Poll a task's status (`queued`/`running`/`cancelling`/`completed`/`failed`/`cancelled`) |
| `task_result` | `task_id` | Fetch the result of a terminal task (completed/failed/cancelled) |
| `task_cancel` | `task_id` | Request cancellation of a running task (cancels the analysis monitor) |

## Usage Modes

### GUI (Headed) Mode
```bash
# Connect to the GhidraAiGuiPlugin running inside Ghidra's CodeBrowser
ghidra-ai-cli --gui --project myproject summary
ghidra-ai-cli --gui --project myproject current-address
ghidra-ai-cli --gui --project myproject goto 0x00401000
ghidra-ai-cli --gui 127.0.0.1:18500 --project myproject current-selection
```
All 266 shared actions work identically in GUI mode (delegated to CliCommandCore).
The 27 GUI-only actions (cursor, selection, navigation, program lifecycle, project
management, scripting, function documentation, archive ingest, prompt policy,
inline scripts) are also available.

### Server Mode
```bash
# Start persistent bridge
ghidra-ai-cli --project myproject server start

# Connect and execute commands (sub-second latency)
ghidra-ai-cli --server 127.0.0.1:PORT --project myproject summary
ghidra-ai-cli --server 127.0.0.1:PORT --project myproject decompile main
ghidra-ai-cli --server 127.0.0.1:PORT --project myproject rename main new_main

# Stop bridge
ghidra-ai-cli --project myproject server stop
```

### Session Mode (Multi-APK)
```bash
# Create isolated sessions
ghidra-ai-cli session create --name app1 --binary /path/to/app1.apk
ghidra-ai-cli session create --name app2 --binary /path/to/app2.apk

# Execute commands per session
ghidra-ai-cli --session app1 decompile main
ghidra-ai-cli --session app2 decompile onCreate

# Clean up
ghidra-ai-cli session close --name app1
```

## Script Arguments

```
GhidraCliBridge.java <port_file_path> [port]
```

- `port_file_path` — File to write the bound port number to
- `port` (optional) — Port to bind (0 = auto-assign, default)
