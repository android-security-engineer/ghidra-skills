# Capability porting & reorganization plan

Status: **Phase 1–7 complete.** 34 high-value headless actions and 20 additional
GUI-only actions identified for Phase 8 (see §8 below).
vendored verbatim under `vendor/`. The repo reorg (§1) is **done** (`gui-plugin/` → `vendor/`).
This doc is the living "re-organize & plan" record after the "copy everything first" step.

### Done so far
- §1 reorg: `gui-plugin/` → `vendor/`; all references updated (CLAUDE.md, READMEs).
- Per-write transactions + `save`/`set_autosave` (durability).
- **Phase 1 actions shipped (first batch):** `function_search`, `function_variables`,
  `function_set_prototype`, `variable_rename`, `label_create`, `label_rename`, `label_delete`,
  `data_rename`, `type_struct_add_field`.
- **Phase 1 actions shipped (second batch, 2026-06-24):** `function_pcode`, `list_namespaces`,
  `list_classes`, `list_globals`, `list_data_items`, `struct_layout`, `type_size`, `enum_values`,
  `variable_set_type`, `function_set_no_return`, `rename_or_label`, `struct_modify_field`,
  `struct_remove_field`, `struct_resize`, `type_create_union`, `type_create_array`,
  `type_create_pointer`, `type_delete`, `type_apply`.
- **Phase 2 (batch) shipped:** `batch_decompile`, `batch_set_comments`, `batch_rename_variables`,
  `batch_create_labels` (each batch in one `runWrite` transaction).
- **Phase 3 (security) detection set complete:** `detect_crypto_constants` (real scanner —
  bethington's was a placeholder; matches SHA-256/MD5/SHA-1/CRC32/TEA constants LE+BE across
  initialized memory), `detect_malware_behaviors` (imports grouped by behavior category),
  `find_anti_analysis_techniques` (anti-debug/anti-VM/timing across imports/strings/RDTSC),
  `extract_iocs_with_context` (URL/IP/email/path/registry IOCs from strings). Remaining Phase 3:
  emulation + similarity/diff + structural analysis.
- **Phase 4 (lifecycle) started:** `run_analysis`, `metadata`, `entry_points`, `function_count`,
  `bookmark_set`, `bookmark_list`.
- All wired through the 6 lockstep spots (Bridge.java, bridge/README.md, commands.ts, index.ts,
  both SKILL files, tests). **TS builds clean; 62 tests pass (33 new).**
- **Java still needs verification in a real Ghidra install — can't compile here.**

## 0. Where we are

- `cli/` — our product: TS CLI → `GhidraCliBridge.java` (headless), TCP line-JSON `{action}` protocol.
  ~30 capabilities today (summary/functions/decompile/disasm/strings/symbols/xrefs/mem/imports/
  exports/types/comments/callers/callees + writes: rename(fn)/comment/struct/enum/typedef/data +
  search bytes/strings/instructions + save/set-autosave/ping).
- `vendor/bethington-ghidra-mcp/` — vendored verbatim (251 endpoints; GUI + headless hosts).
- `vendor/mrphrazer-ghidra-headless-mcp/`, `vendor/themixednuts-ghidra-mcp/` — additional references (Phases 11–13).
- (removed in Phase 14a) `vendor/lauriewired-ghidra-mcp/` and `vendor/13bm-ghidra-mcp/` — 100%
  absorbed; directories deleted, absorbed capabilities retained in `CliCommandCore.java`.

Both vendored repos speak **HTTP+MCP** and are **not** driven by our CLI. "Porting" = re-implementing
a capability's behavior against **our** TCP/JSON protocol in `GhidraCliBridge.java`, using their
`com.xebyte.core.*` / headless `DirectThreadingStrategy` logic as the API reference.

## 1. Repo reorganization (DONE)

Problem (resolved): `gui-plugin/` was a misnomer — bethington ships a headless host too, and both
dirs are *capability references*, not our shipping GUI artifact. Renamed to `vendor/`.

Layout:

```
cli/                      # our product (unchanged)
vendor/                   # RENAME of gui-plugin/ — third-party reference copies, verbatim
  bethington-ghidra-mcp/  # (+ mrphrazer, themixednuts added later; lauriewired/13bm removed Phase 14a)
docs/capability-porting-plan.md
```

- ✅ Renamed `gui-plugin/` → `vendor/` (references, not a GUI deliverable); `VENDORED.md` /
  `LICENSE` / `NOTICE` kept intact.
- If/when we build our **own** GUI plugin (a thin `ProgramPlugin` reusing our TCP/JSON handlers),
  it lives under `plugin/`, separate from `vendor/`.
- ✅ Updated `CLAUDE.md`, `vendor/README.md`, `cli/bridge/README.md` references after the rename.

## 2. Capability porting — phased

Map the combined 251+27 surface onto our `{action}` vocabulary. Phases ordered by value for an
unattended **Android-security / AI** use case.

### Phase 1 — core RE editing (A-tier, fits headless cleanly, highest frequency) — ✅ COMPLETE
- Decompiler/function editing: ✅ `variable_rename`, ✅ `function_set_prototype`,
  ✅ `function_variables`, ✅ `variable_set_type` (covers local+parameter typing),
  ✅ `function_set_no_return`, ✅ `function_pcode`.
- Labels (we had none): ✅ `label_create`, ✅ `label_rename`, ✅ `label_delete`,
  ✅ `rename_or_label`.
- ✅ `data_rename` (we could define data but not rename a data symbol).
- Enumeration: ✅ `function_search`, ✅ `list_namespaces`, ✅ `list_classes`,
  ✅ `list_data_items`, ✅ `list_globals`. (`list_class_members` deferred — low value.)
- Struct editing: ✅ `type_struct_add_field`, ✅ `struct_modify_field`,
  ✅ `struct_remove_field`, ✅ `struct_resize`, ✅ `struct_layout`.
- More datatypes: ✅ `type_create_union`, ✅ `type_create_array`, ✅ `type_create_pointer`,
  ✅ `type_delete`, ✅ `type_apply`, ✅ `type_size`, ✅ `enum_values`.
  (`clone_data_type` deferred — low value.)

### Phase 2 — batch ops (efficiency; bethington claims ~93% fewer calls) — ✅ CORE DONE
- ✅ `batch_decompile`, ✅ `batch_set_comments`, ✅ `batch_rename_variables`,
  ✅ `batch_create_labels` (each batch in **one** `runWrite` transaction).
- Remaining: `batch_set_variable_types`, `batch_delete_labels` (same pattern when needed).

### Phase 3 — security analysis & emulation (B-tier; our differentiation) — ✅ largely complete
- Detection: ✅ `detect_crypto_constants` (real scanner from scratch), ✅ `detect_malware_behaviors`,
  ✅ `find_anti_analysis_techniques`, ✅ `extract_iocs_with_context`.
- Emulation: ✅ `emulate_function` — shipped as a **caller-controlled** p-code primitive
  (caller supplies SP/arg registers, start/stop/step-budget, registers to read back) rather than
  guessing per-architecture calling conventions. `emulate_hash_batch` deferred (a thin loop over
  `emulate_function` — add when a concrete hashing use case appears).
- Similarity/diff: ✅ `diff_functions` (decompiled-C Jaccard + unique lines),
  ✅ `find_similar_functions` (mnemonic-histogram cosine; avoids BasicBlockModel dependency).
  `find_similar_functions_fuzzy` deferred (same fingerprint, looser threshold — already covered by
  the `--threshold` flag).
- Structural: ✅ `find_dead_code`, ✅ `find_code_gaps`, ✅ `find_next_undefined_function`,
  ✅ `analyze_call_graph`. `analyze_control_flow`/`analyze_dataflow`/`get_full_call_graph` deferred
  (CFG/dataflow dumps are large and lower-value for the unattended AI use case; `function_pcode`
  + `analyze_call_graph` cover most needs).
- Utility: ✅ `convert_number` (base / signed-unsigned conversion; needs no program).

### Phase 4 — lifecycle & escape hatches — started
- Analysis control: ✅ `run_analysis` (with `force` → reAnalyzeAll); remaining: `configure_analyzer`,
  `list_analyzers`, `analysis_status`.
- Scripting: `run_ghidra_script`, `run_script_inline`, `list_scripts` (universal escape hatch).
  **Deliberately deferred — security-sensitive.** `run_script_inline` is arbitrary code execution
  inside the Ghidra JVM with full filesystem/network access; in an unattended AI-driven setup that
  is a serious sandbox-escape / prompt-injection surface. It should not ship until there is an
  explicit opt-in gate (e.g. an env flag like `GHIDRA_AI_ALLOW_SCRIPTS=1` plus an allowlisted script
  directory) and a documented threat model. `list_scripts` is benign but was held back with the
  others pending that design (and `GhidraScriptUtil`'s bundle API needs confirming against our
  Ghidra version). Tracking issue: gate + allowlist before enabling any scripting action.
- Program/project mgmt: `load_program`, `open/close/switch_program`, `list_open_programs`,
  project create/open/close. (Partly overlaps our session/server modes — reconcile, don't duplicate.)
- Misc: ✅ `bookmark_set`, ✅ `bookmark_list`, ✅ `delete_bookmark`, ✅ `metadata`,
  ✅ `entry_points`, ✅ `function_count`, ✅ `convert_number`, ✅ function tags
  (`function_tags`, `add_function_tag`, `remove_function_tag`).

### Phase 5 — patching & code manipulation (from wider GitHub survey) — ✅ shipped
Surveyed more Ghidra-automation projects beyond the two vendored MCP repos —
[mrphrazer/ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp) (212 tools incl.
patching/transactions), [clearbluejar/pyghidra-mcp](https://github.com/clearbluejar/pyghidra-mcp)
(semantic search, multi-binary), [ghidriff](https://github.com/clearbluejar/ghidriff) (diffing),
NSA BSim. The one capability *class* we entirely lacked was **patching / code manipulation**, now ported:
- ✅ `patch_bytes` (Memory.setBytes after clearing code units), ✅ `assemble`
  (`Assemblers.getAssembler().assemble()`), ✅ `disassemble_at` (`DisassembleCommand`),
  ✅ `clear_code` (`Listing.clearCodeUnits`), ✅ `set_equate` (`EquateTable`), ✅ `get_data` (read).
- Deferred from the survey, with rationale:
  - **Semantic/vector function search** (pyghidra-mcp's ChromaDB embeddings) — needs an external
    vector DB + embedding model; out of scope for a self-contained headless bridge. Our
    `find_similar_functions` (mnemonic-histogram cosine) is the lightweight in-process stand-in.
  - **BSim** (NSA Behavioral Similarity) — needs a PostgreSQL/Elastic/H2 BSim database server to be
    provisioned; orthogonal to the single-program bridge. Revisit if a BSim DB is available.
  - **Full binary-diff engine** (ghidriff markdown/HTML reports, call-graph-boosted matching) —
    large; our `diff_functions` covers the per-function decompiled-C case.
  - **undo/redo transactions** — our model auto-commits per write (`runWrite`) + autosave; an
    interactive undo stack doesn't fit the one-shot/command model. Revisit if needed.

### Phase 6 — Android / JNI analysis + stack strings (from Android-RE survey) — ✅ shipped
Surveyed the Android-native reverse-engineering tool ecosystem (this repo is
`android-security-engineer/`): [Ayrx/JNIAnalyzer](https://github.com/Ayrx/JNIAnalyzer)
(`Java_*` export typing + RegisterNatives handling),
[LAripping/NativeEnrich](https://github.com/LAripping/NativeEnrich) (dynamically-registered JNI
functions), [foundryzero/ghidra-stack-string-explorer](https://github.com/foundryzero/ghidra-stack-string-explorer)
and [0x6d696368/ghidra_scripts](https://github.com/0x6d696368/ghidra_scripts) (stack/inline string
recovery), plus [maddiestone/AndroidAppRE](https://github.com/maddiestone/AndroidAppRE) (workshop
reference). Three read-only capabilities ported (re-implemented against our protocol; their code not
called/copied):
- ✅ `find_jni_functions` — enumerate `Java_*` functions, demangle the JNI name (escapes
  `_1`→`_`, `_2`→`;`, `_3`→`[`, `_0XXXX`→unicode; `__` overload separator dropped) to
  fully-qualified class + method; also reports `JNI_OnLoad`/`JNI_OnUnload`.
- ✅ `find_register_natives` — references to the `RegisterNatives` symbol → call sites +
  containing function (where native methods are registered dynamically, missed by `Java_*` naming).
- ✅ `find_stack_strings` — concatenate printable ASCII bytes encoded in scalar immediates across
  consecutive instructions per function (lightweight in-process stand-in for full p-code emulation).
- Deferred from this survey, with rationale:
  - **Applying JNI types / `jni_all.gdt` archive import** (JNIAnalyzer's main write action) — needs
    a bundled JNI GDT archive + JADX-extracted signatures; large data dependency. `find_jni_functions`
    gives the analyst the targets; typing can be done with existing `set-prototype`/`apply-type`.
  - **Frida-assisted dynamic enrichment** (NativeEnrich) — needs a running device/Frida; dynamic,
    out of scope for a static headless bridge.
  - **Full p-code-emulated stack-string reconstruction** (Stack String Explorer) — our heuristic
    covers immediate-encoded strings; full emulation per function is expensive and noisy unattended.

### Out of scope / deliberately not ported
- `debugger/*` (~22) — dynamic debugger, needs a debug backend; not part of a static headless bridge.
- `tool/*`, `get_current_address/function/selection` — GUI-only concepts.
- `server/*`, `version_control/*` — Ghidra's built-in multi-user VC server (see memory:
  ghidra-builtin-server-vs-our-bridge); orthogonal to our command bridge.
- `mcp/*`, `prompt_policy`, `health` — MCP protocol plumbing; we use TCP/JSON (`ping` already covers health).

## 3. Per-capability porting mechanics (the repeatable recipe)

For each ported action, touch these in lockstep (keep them in sync — see CLAUDE.md):
1. `cli/bridge/GhidraCliBridge.java` — add `handleXxx`; reads → `makeResult`, writes → wrap the
   switch case in `runWrite("...", () -> handleXxx(cmd))`.
2. `cli/bridge/README.md` — document the new `{action}` (protocol source of truth).
3. `cli/src/commands.ts` — add `cmdXxx` sending the action.
4. `cli/src/index.ts` — register the subcommand + `getBridge()`/`bridge.stop()` wrapper.
5. `.claude/skills/ghidra-ai-cli/SKILL.md` **and** `CC11001100-.../skill.md` — sync usage in both.
6. Tests in `cli/test/` where logic is non-trivial.

Implementation reference per action: bethington `com.xebyte.core.*` services (e.g.
`SymbolLabelService`, `CommentService`, `DataTypeService`, `FunctionService`, `EmulationService`,
`AnalysisService`) + `headless/DirectThreadingStrategy` — same Ghidra API calls, re-exposed over
our protocol. **Java can't be compiled/tested in this environment** → each port needs verification
in a real Ghidra install.

### Phase 7 — Headed (GUI) mode

The headless surface is saturated (91 actions). `plugin/` is our own Ghidra GUI extension
(`GhidraAiGuiPlugin`, a `ProgramPlugin`) that runs a TCP line-JSON server inside the CodeBrowser.
It shares the same protocol as the headless bridge and delegates 91 shared actions to a
named-package twin of `CliCommandCore` (generated by `cli/bridge/sync-gui-core.mjs`, enforced by
a parity test). The plugin adds 7 GUI-only actions that depend on a live GUI:

| Action | What it does |
|--------|-------------|
| `get_current_address` | Return the cursor address |
| `get_current_function` | Return the function containing the cursor |
| `get_current_selection` | Return the current address selection (ranges) |
| `get_current_highlight` | Return the current highlight (ranges) |
| `goto_address` | Navigate the cursor to an address (EDT) |
| `set_selection` | Set the address selection range (EDT) |
| `list_open_programs` | List all programs open in the tool |

The TS CLI gains `--gui [host:port]` as the highest-priority connection mode
(`getBridge()` order: `--gui` → `--session` → `--server` → auto-detect → managed one-shot).
7 new subcommands: `current-address`, `current-function`, `current-selection`,
`current-highlight`, `goto <addr>`, `select <start> <end>`, `open-programs`.

Deliberately still deferred (same rationale as before):
- `tool/launch_codebrowser`, `exit_ghidra` — risky; lifecycle managed by Ghidra
- Project/VC — multi-user, overlaps our session model
- `debugger/*` — needs a debug backend

Files created:
- `plugin/build.gradle`, `plugin/extension.properties`, `plugin/Module.manifest`,
  `plugin/data/`, `plugin/README.md`, `plugin/.gitignore`
- `plugin/src/.../GhidraAiGuiPlugin.java` (455 lines)
- `plugin/src/.../CliCommandCore.java` (generated twin)
- `cli/bridge/sync-gui-core.mjs` (generator script)
- `cli/src/gui.ts` (`GuiClient` + `connectToGui`)
- `cli/test/gui-core-parity.test.ts`, `cli/test/gui-client.test.ts`
- Updated: `cli/src/index.ts`, `cli/src/commands.ts`, `cli/src/config.ts`,
  `cli/bridge/README.md`, `CLAUDE.md`, both SKILL files

### Phase 8 — Incremental capability expansion

With Phase 7 complete, the tool has 91 headless shared actions + 7 GUI-only actions.
A gap analysis against bethington's 206 endpoints identified:

**34 high-value headless actions** — ✅ ALL 34 SHIPPED:
- ✅ Program management: `create_function`, `delete_function`, `set_image_base`
- ✅ References: `add_memory_reference`, `remove_memory_reference`
- ✅ Type system: `create_data_type_category`, `move_data_type_to_category`, `clone_data_type`,
  `import_data_types`, `validate_data_type`, `get_valid_data_types`
- ✅ Assembly/context: `get_assembly_context`, `get_function_signature`, `get_plate_comment`,
  `get_function_labels`, `get_function_by_address`, `get_function_hash`, `get_address_spaces`
- ✅ Batch ops: `batch_add_function_tags`, `batch_delete_labels`, `batch_remove_function_tags`
- ✅ Analysis: `analysis_status`, `list_analyzers`, `list_calling_conventions`,
  `list_class_members`, `list_data_type_categories`, `list_external_locations`,
  `get_external_location`, `list_scripts`
- ✅ Validation: `validate_function_prototype`, `can_rename_at`
- ✅ Misc: `create_memory_block`, `clear_instruction_flow_override`, `force_decompile`

Total headless shared actions: **165** (91 prior + 34 Phase 8 + 10 Phase 8b + 16 Phase 8c + 9 Phase 8d + 4 Phase 9 + 3 system). GUI twin synced via sync-gui-core.mjs; parity test green.

**Phase 8b — value-added actions from vendor reference analysis** (10 new headless actions):
Re-implemented from bethington's analysis/inspection services against our own TCP/JSON protocol:
- `analyze_control_flow` — function control flow complexity (basic blocks, branches, cyclomatic)
- `detect_array_bounds` — array/table size detection from context
- `get_function_jump_targets` — jump/branch targets within a function
- `inspect_memory_content` — memory inspection with hex dump + string detection
- `list_functions_enhanced` — enhanced function listing (filter, sort by size/name)
- `rename_function_by_address` — rename function by address (not name)
- `rename_global_variable` — rename global variable/symbol at an address
- `search_data_types` — search data types by name substring
- `suggest_field_names` — suggest struct field names based on type and offset
- `get_field_access_context` — struct field access context (xrefs to address+offset)

**Phase 8c — deeper vendor integration** (16 new headless actions):
Re-implemented from bethington's dataflow/audit/search services against our own TCP/JSON protocol:
- `analyze_dataflow` — per-function variable reads/writes and memory reference counts
- `get_language_metadata` — ISA, endianness, address size, calling convention, register list
- `find_functions_by_string` — cross-cutting string→function query (find functions referencing a string)
- `rename_external_location` — rename imports/external locations
- `set_variable_storage` — assign variable to stack/register storage
- `batch_rename_function_components` — batch rename params/locals in one transaction
- `search_functions_by_tag` — find functions by tag name
- `search_functions_enhanced` — multi-criteria function search (name regex, tag, return type)
- `get_full_call_graph` — whole-program call graph adjacency (function→callees)
- `get_function_call_graph` — per-function direct callers + callees
- `analyze_api_call_chains` — trace callers of a specific API/import
- `audit_global` — audit a global variable (symbol, type, all references)
- `audit_globals_in_function` — audit all global accesses within a function
- `embed_struct_field` — embed/replace a struct field at a given offset
- `recreate_struct` — create a struct from defined data at an address and apply it
- `list_data_items_by_xrefs` — data items sorted by cross-reference count (most-referenced first)

**Phase 8d — final vendor integration** (9 new headless actions):
Re-implemented the remaining high-value bethington capabilities against our own TCP/JSON protocol:
- `analyze_data_region` — memory region structure analysis (data/code/undefined breakdown + pointer detection)
- `analyze_struct_field_usage` — struct field access statistics (how often each field is accessed via xrefs)
- `apply_data_classification` — heuristic data classification at an address (string/pointer/array/struct candidate)
- `find_undocumented_by_string` — find functions referencing a string that lack documentation/comments
- `get_bulk_function_hashes` — batch body hashes for multiple functions in one round-trip
- `get_bulk_xrefs` — batch cross-references for multiple addresses in one round-trip
- `resolve_duplicate_type` — resolve data type conflicts (keep_newest/keep_oldest/rename_old)
- `set_global` — set a global variable (apply type + write bytes + create label in one transaction)
- `emulate_hash_batch` — batch lightweight emulation for multiple functions

Coverage against bethington's non-debugger, non-composite headless tools: **100%** (all headless-feasible actions ported).
lauriewired's 27 tools: **100%** covered.

**Phase 9 — Android security analysis (original capabilities, beyond vendor references)** (4 new headless actions):
These are capabilities not present in either vendored reference project, added specifically for
the Android security reverse-engineering use case:
- `find_thunk_functions` — enumerate thunk (jump-stub/trampoline) functions and resolve their targets
- `find_vtables` — find C++ vtable candidates (pointer arrays where >50% of entries are function pointers)
- `find_switch_tables` — find switch/jump table patterns (computed indirect jumps referencing data arrays)
- `identify_crypto_imports` — identify crypto library imports by name pattern (hash, AES, RSA, TLS, HMAC, RNG, etc.) with caller counts

**20 additional GUI-only actions** — ✅ 14 shipped (6 deferred as niche/bethington-specific):
- ✅ Program lifecycle: `open_program`, `close_program`, `switch_program`, `save_all_programs`, `get_current_program_info`
- ✅ Project management: `list_project_files`, `create_project_folder`, `delete_project_file`
- ✅ Script execution: `run_ghidra_script` (security-gated: requires `GHIDRA_AI_ALLOW_SCRIPTS=1`)
- ✅ Function documentation: `get_function_documentation`, `clear_function_comments`
- ✅ Function metadata: `set_function_tag_comment`, `set_function_this_type`
- Deferred: `import_file` (limited — Ghidra's AutoImport wizard is interactive)

**Phase 10 — bethington gap closure** (17 new headless + 4 new GUI-only actions):
Previously deferred composite workflows are now implemented as first-class actions.
These provide substantial value beyond simple wrappers — they combine multiple
operations into atomic units with structured output designed for AI agents:

Headless (17):
- `analyze_for_documentation` — composite RE documentation workflow (decompile + callees + callers + classification + completeness scoring)
- `analyze_function_complete` — comprehensive single-call function analysis with configurable includes (xrefs, callees, callers, disasm, variables, completeness)
- `analyze_function_completeness` — documentation completeness check with score, undefined variables, naming issues, missing comments
- `apply_function_documentation` — apply documentation from source function to target (copy plate comment + variable names/types)
- `batch_analyze_completeness` — batch completeness analysis for multiple functions
- `batch_string_anchor_report` — report strings and their FUN_* anchor functions (find documentation targets)
- `bulk_fuzzy_match` — cross-binary function matching via mnemonic histogram cosine similarity + body hash
- `compare_programs_documentation` — documentation coverage summary (documented vs undocumented counts)
- `create_function_tag` — create a program-wide function tag definition
- `delete_function_tag` — delete a program-wide function tag definition (detaches from all functions)
- `disassemble_function` — full function body disassembly (unlike `disassemble` at address with count)
- `find_similar_functions_fuzzy` — fuzzy matching using mnemonic histogram + call graph structure
- `get_function_xrefs` — combined call + data cross-references to a function
- `list_function_tags` — list all program-wide function tag definitions with use counts
- `merge_program_documentation` — merge documentation between function pairs
- `set_parameter_type` — set a function parameter's data type (handles 'this' specially)
- `set_variables` — batch set variable types and names atomically (types first, then renames)

GUI-only (4):
- `archive_ingest_function` — import documentation for a single function from a JSON archive payload
- `archive_ingest_program` — import documentation for an entire program from a JSON archive
- `prompt_policy` — get/set the prompt policy for write operations (GUI security feature)
- `run_script_inline` — execute inline Ghidra script code (security-gated: requires `GHIDRA_AI_ALLOW_SCRIPTS=1`)

Coverage against bethington's non-debugger tools: **100%** (all 187 non-debugger actions now covered).
lauriewired's 27 tools: **100%** covered.

**Still deferred** (same rationale):
- `debugger/*` (18 endpoints) — needs a debug backend
- `import_file` — Ghidra's AutoImport wizard is interactive, best-effort only

**Phase 11 — mrphrazer gap closure** (27 new headless actions):
High-value capabilities from the mrphrazer/ghidra-headless-mcp reference project,
re-implemented against our TCP/JSON protocol. These cover CFG analysis, type system
manipulation, decompiler overrides, stack frame management, and binary patching:

- `function_basic_blocks` — list basic blocks with address ranges, sizes, instruction counts, and exit targets
- `cfg_edges` — list control-flow edges (from→to pairs) with internal/external classification
- `callgraph_paths` — find call paths between two functions (DFS with depth/path limits)
- `search_text` — search for text in defined strings, labels, and comments (case-insensitive by default)
- `search_constants` — search for numeric constants in instruction operands (decimal or hex)
- `type_define_c` — define a new data type from a C declaration string
- `type_parse_c` — parse a C declaration and return type info without side effects
- `decomp_override_get` — get the current decompiler override (signature, calling convention) for a function
- `decomp_override_set` — set decompiler override: calling convention, return type, parameter types/names
- `decomp_trace_type_forward` — trace a type forward from a variable through pcode assignments
- `decomp_trace_type_backward` — trace a type backward from a variable to its definition sources
- `analysis_options_list` — list all available analysis analyzers with descriptions
- `analysis_options_get` — get current analysis option settings (all or specific analyzer)
- `analysis_options_set` — enable or disable an analysis analyzer
- `struct_bitfield_add` — add a bitfield to a structure data type
- `struct_fill_from_decompiler` — fill a structure with fields derived from decompiler PTRSUB patterns
- `function_body_set` — set the body (address range) of a function
- `function_return_type_set` — set the return type of a function
- `parameter_add` — add a parameter to a function with name and type
- `parameter_remove` — remove a parameter by name or ordinal
- `variable_comment_set` — set a comment on a variable in a function
- `stackframe_variables` — list all variables in a function's stack frame with offsets
- `stackframe_variable_create` — create a new local variable in a function's stack frame
- `stackframe_variable_clear` — remove all user-defined local variables from a function's stack frame
- `patch_nop` — NOP out instruction(s) at a given address or range
- `patch_branch_invert` — invert a conditional branch instruction (supports x86 and ARM)
- `memory_write` — write raw bytes to memory at a given address

Action totals: 209 shared headless + 25 GUI-only + 2 system = 236 total.

**Phase 12 — vendor full coverage** (4 new headless actions):
Final gap closure to achieve 100% coverage of all three vendor reference projects:

- `function_calling_convention_set` — set the calling convention of a function
- `search_pcode` — search for pcode operations matching a query string (in a function or program-wide)
- `function_flags_set` — set function flags (varargs, inline, noreturn, custom_storage)
- `function_thunk_set` — set or clear the thunk target of a function

Coverage against vendor reference projects:
- **bethington**: 154/154 = **100%**
- **lauriewired**: 27/27 = **100%**
- **mrphrazer**: 204/204 = **100%**

Action totals: 213 shared headless + 25 GUI-only + 2 system = 240 total.

**Phase 13 — 13bm + themixednuts capability absorption** (18 new headless actions):
Two additional Apache-2.0 vendor references cloned and mined for unique capabilities
(`13bm/GhidraMCP` and `themixednuts/GhidraMCP`). 18 actions re-implemented against our
TCP/JSON protocol — no code reuse. Headless `GhidraCliBridge` now injects the active
project (`core.setProject(getProject())`) so project-scoped actions can reach VT sessions.

From 13bm (11):
- `binary_info` / `get_pe_info` / `get_elf_info` — binary metadata (format, image base, processor, sections, entry points, metadata)
- `detect_security_mitigations` — NX, ASLR/PIE, stack canary, FORTIFY_SOURCE, RELRO detection + score
- `find_dynamic_api_resolution` — GetProcAddress/dlsym/LoadLibrary call sites + resolved names from decompiler
- `find_format_string_vulns` — printf/sprintf/snprintf calls with non-literal format args (confidence-ranked)
- `find_rop_gadgets` — ret / jmp-reg / call-reg gadget search in executable memory
- `identify_user_input_sources` — scanf/read/recv/ReadFile calls + their callers
- `detect_control_flow_flattening` — OLLVM-style CFF heuristic (dispatcher + convergence)
- `mark_code_coverage` — bookmark a list of addresses as covered code
- `set_memory_permissions` — memory block read/write/execute/volatile flags
- `set_namespace` — move a function into a (nested `::`) namespace; optionally relocate a structure

From themixednuts (7):
- `rtti_analysis` — Microsoft RTTI (RTTI4 Complete Object Locator → RTTI3 → RTTI1 fallback); PE only; optional `--from-vtable`
- `demangle` — C++ mangled symbol demangling via `DemanglerUtil` (MSVC + Itanium)
- `apply_vtable` — walk a function-pointer vtable, define pointer slots, create target functions
- `memory_map_data_type` — apply a data type to memory and return structured field values
- `inspect_references` — combined references-to and references-from view for an address
- `undo_redo` — `undo` / `redo` / `history` over the program's undo stack
- `version_tracking` — `list_sessions` / `session_info` over VT sessions in the active project (read-only; VT match accept/reject/markup deferred)

Coverage against vendor reference projects:
- **13bm**: 18 unique capabilities absorbed (security audit, ROP, CFF, binary info, coverage, perms, namespace)
- **themixednuts**: 7 unique capabilities absorbed (RTTI, demangle, vtable, typed memory map, refs, undo/redo, VT read-only). Debugger integration (~60 ops) deferred — requires a live target backend. (VT mutation ops, deferred here as lower priority, were later implemented in Phase 14c.)

Action totals: 231 shared headless + 25 GUI-only + 2 system = 258 total.

## Phase 14a — cleanup of fully-absorbed vendor references (no action change)

A systematic re-audit (action-name diff of every vendored endpoint/method against our 231 shared
actions, with semantic mapping to filter naming-only differences) confirmed which references still
hold un-absorbed *unique* capability. Two references were 100% absorbed and have been removed;
three are retained.

**Removed (100% absorbed, directories deleted):**
- `vendor/lauriewired-ghidra-mcp/` — all 27 tools (list/decompile/rename/xref/strings/segments/
  imports/exports/namespaces/data/comments/prototype/variable-type) long since ported.
- `vendor/13bm-ghidra-mcp/` — all 11 unique capabilities (Phase 13): binary info, security
  mitigations, dynamic-API/format-string/ROP/user-input detection, CFF, coverage, perms, namespace.

**Retained (still hold un-absorbed unique capability):**
- `vendor/mrphrazer-ghidra-headless-mcp/` — **Phase 14 candidates**: `decomp_ast` /
  `decomp_tokens` / `decomp_high_function_summary` (structured decompiler AST, not just text),
  `eval_code`, `task_*` (async analysis cancel/status/result), external write ops
  (library create/list/set-path, location create, entrypoint add/remove), equate create/delete.
  Earlier "100% absorbed" claim corrected — these residuals were missed by name-only coverage checks.
- `vendor/bethington-ghidra-mcp/` — core capability 100% absorbed; only deferred-backend classes
  remain: `server_*` (Ghidra Server version control, ~20 endpoints — needs a running Ghidra Server),
  `debugger/*` (needs a live target), `tool_*` GUI ops (GUI-only, partially covered by our `plugin/`).
- `vendor/themixednuts-ghidra-mcp/` — headless-feasible unique caps absorbed (Phase 13); VT
  mutation ops later absorbed in Phase 14c. Only remaining deferred: debugger integration (~60 ops).

No wire actions changed this phase — only vendor/ curation and documentation accuracy. Action
totals unchanged: 231 shared headless + 25 GUI-only + 2 system = 258 total.

## Phase 14 — mrphrazer unique capability absorption (13 new headless actions)

Absorbed the remaining unique capabilities from `vendor/mrphrazer-ghidra-headless-mcp/` (Phase 14a
audit had identified these as missed by earlier name-only coverage checks). 13 actions
re-implemented against our TCP/JSON protocol — no code reuse. Source ref:
`vendor/mrphrazer-ghidra-headless-mcp/ghidra_headless_mcp/backend.py`.

Structured decompiler output (we previously had only text `decompile`):
- `decomp_ast` — Clang AST tree (root `ClangTokenGroup` from `DecompileResults.getCCodeMarkup()`);
  recursively serialized with type/text/min-max-address/children
- `decomp_tokens` — same C-code token markup tree exposed under a `tokens` field
- `decomp_high_function_summary` — `HighFunction` summary: local/global `HighSymbol` lists
  (name, data type, category, parameter/global flags, storage, PC address), basic-block count,
  jump tables

Equate CRUD (we previously had only `set_equate`):
- `list_equates` — list all, or filter by `name` / `address` (with optional `operand_index`); pagination
- `delete_equate` — delete an equate, or remove a single address reference (`address` + `operand_index`)
- `clear_equates_range` — remove all equate references in an address range (`start` + `end` or `length`)

External-manager write ops (we previously had only list/get/rename external locations):
- `create_external_library` — `SymbolTable.createExternalLibrary(name, USER_DEFINED)`
- `set_external_library_path` — `ExternalManager.setExternalPath(name, path, true)`
- `create_external_location` — `ExternalManager.addExtLocation(lib, label?, addr?, USER_DEFINED)`
- `create_external_function` — `ExternalManager.addExtFunction(lib, name, addr?, USER_DEFINED)`
- `list_external_entrypoints` / `add_external_entrypoint` / `remove_external_entrypoint` —
  `SymbolTable` external-entry-point set management

**Deferred (not implemented):**
- `eval_code` — mrphrazer evaluates Python via Jython/PyGhidra; our Java host has no Python
  runtime. We already cover the equivalent need with `run_ghidra_script` / `run_script_inline`
  (security-gated GhidraScript execution). Not applicable to a Java-only host.

Coverage against vendor reference projects:
- **mrphrazer**: all headless-feasible unique capabilities absorbed (decomp_ast/tokens,
  high-function summary, equate CRUD, external write ops, async analysis tasks). Only
  `eval_code` (Python-only, N/A) remains — does not block cleanup.
- **bethington** / **themixednuts**: unchanged (deferred-backend classes only).

Action totals: 244 shared headless + 25 GUI-only + 2 system = 271 total.

## Phase 14b — mrphrazer async analysis tasks (4 new headless actions)

Implemented the `task_*` async-analysis lifecycle previously deferred in Phase 14. 4 actions:
- `task_analysis_update` — submit a background auto-analysis job (single-thread `ExecutorService`,
  daemon thread) and return a `task_id` + initial `status`. Uses a cancellable
  `TaskMonitorAdapter(true)` so the analysis can be interrupted. `force` re-analyzes all.
- `task_status` — poll a task's state (`queued`/`running`/`cancelling`/`completed`/`failed`/`cancelled`).
- `task_result` — fetch the result of a terminal task (refuses if not yet terminal).
- `task_cancel` — request cancellation: sets `cancelRequested`, cancels the `Future`, and calls
  `monitor.cancel()` so the running analysis aborts at its next `checkCancelled()`.

Infrastructure: a `ConcurrentHashMap<String, TaskRecord>` + `TaskRecord` (taskId/kind/createdAt/
Future/monitor/cancelRequested/result/error) live for the lifetime of the `CliCommandCore`
instance. `taskState()` derives state from `Future.isCancelled()`/`isDone()` + `cancelRequested`.
`close()` now `shutdownNow()`s the executor to release the daemon thread on bridge teardown.

**Mode caveat:** only meaningful in server/session modes where the bridge JVM persists across
commands (so the task survives to be polled). In managed (one-shot) mode the JVM exits per
command — the table is discarded, but no caller there submits a task (the process is about to die).
The CLI does not gate this; callers use it in server/session mode.

Action totals: 248 shared headless + 25 GUI-only + 2 system = 275 total.

## Phase 14c — themixednuts Version Tracking mutation operations

The themixednuts VT capability was only **read-only** in Phase 13 (`version_tracking` with
`list_sessions` / `session_info`). Phase 14c absorbs the remaining 12 mutation/list operations from
`vendor/themixednuts-ghidra-mcp/.../VTOperationsTool.java` by **extending the existing
`version_tracking` action's `operation` field** (no new action — the wire vocabulary stays at 248).
Re-implemented against our TCP/JSON protocol; no code reuse.

12 new operations (one action, dispatched on `operation`):
- **Match status (write):** `accept` / `reject` / `clear` — locate one match by
  `source_address`+`destination_address` across all match sets, then
  `VTAssociation.setAccepted()` / `setRejected()` / `clearStatus()`. `accept` also reports the
  delta in `BLOCKED` match count (accepting one match can block its duplicates).
- **Bulk by thresholds (write):** `accept_bulk` / `reject_bulk` — iterate `AVAILABLE` matches,
  filter by `min_similarity` and/or `min_confidence` (at least one required), mutate each in a
  single transaction.
- **Match listing (read):** `list_matches` — optional single-match lookup by source+dest address,
  or filtered listing by `status` / `match_type` / `limit` (serializes source/dest address, type,
  status, similarity, confidence, lengths, and best symbol/function name at each address).
- **Correlators:** `list_correlators` (read — enumerate the 13 built-in correlator factory types),
  `run_correlator` (write — reflectively instantiate a `VTProgramCorrelatorFactory`, build a
  `VTOptions` with `min_similarity`/`min_confidence` overrides, and run `correlate()` inside a
  session transaction over the full source/dest program address sets).
- **Markup (write, except `list_markup` read):** `list_markup` / `apply_markup` / `apply_all_markup`
  / `unapply_markup`. `apply_*` only operate on `ACCEPTED` matches; `apply_all_markup` iterates all
  accepted matches filtered by thresholds. `markup_types` filters by class/display-name substring
  (function_name, function_signature, labels, comment_eol/plate/pre/post/repeatable).
  `apply_action` = `REPLACE` (default) or `ADD`. Uses `VTMarkupItem.apply(action, new
  ToolOptions("VTMarkup"))` / `unapply()`.

**VT write-transaction mechanism (differs from program writes):** session opened writable via
`DomainFile.getDomainObject(this, true, false, monitor)` (returns a `VTSessionDB`); writes run
inside `VTSessionDB.startTransaction(name)` / `endTransaction(txId, commit)` where `commit` is true
iff the body returned `status:"ok"` — **not** `program.startTransaction`. On success the session is
persisted with `session.save("ghidra-ai-cli", monitor)` (gated on `canSave()`) before `release()`.

**Action totals unchanged:** 248 shared headless + 25 GUI-only + 2 system = 275 total. (One action
gained 12 operations; no new action was added.)

**themixednuts residuals after Phase 14c:** debugger integration (~60 ops) only — still deferred
(requires a live target backend). VT is now fully absorbed (read + mutation).

## Phase 14d — bethington project-level version control (1 new action)

A re-audit of bethington's `server_*` / version-control endpoints found that the **version-control
subset does NOT require a Ghidra Server backend** — it operates on `DomainFile` / `ProjectData` /
`RepositoryAdapter` directly. bethington's own `connect_server`/`disconnect_server` are no-ops on
the GUI plugin ("uses the open project directly, no separate connection"), and
`checkout`/`checkin`/`undo_checkout`/`add_to_version_control`/`get_version_history`/`get_checkouts`
call `DomainFile` methods; server-side queries (`RepositoryAdapter.getCheckouts`,
`terminateCheckout`) gracefully return null on a non-shared local project. Only the user/permission
management subset (`list_server_users`, `set_user_permissions`, `list_repositories`,
`create_repository`, `list_repository_files`, `get_repository_file`) truly requires a connected
Ghidra Server — those remain deferred.

1 new action (`version_control`), 10 operations, re-implemented from
`vendor/bethington-ghidra-mcp/.../GhidraMCPPlugin.java` against our TCP/JSON protocol; no code reuse:
- `file_vc_info` (`path`) — versioned/checkedOut/checkedOutExclusive/hijacked/readOnly/version +
  shared/server_connected/server_info (from `ProjectData.getRepository()`).
- `file_info` (`path`) — full record (name/path/content_type/version/latest_version/versioned/
  checkedOut/exclusive/hijacked/readOnly/in_writable_project/can_recover + checkout_status when
  checked out + shared). Absorbs bethington's `/server/repository/file`.
- `list_files` (`folder?`) — browse a project folder: files (with the full `file_info` record) +
  sub-folders. Absorbs bethington's `/server/repository/files` and `list_repositories` (the latter
  only returns the current project name in GUI mode). Note: the GUI-only `list_project_files`
  action was a flat `getFileIndex().getFiles()` listing with no folder browsing and used
  `getFileType()`/`canModify()` which **do not exist on the `DomainFile` interface** (a latent
  compile bug in the GUI plugin); this headless `list_files` uses the interface-real
  `getContentType()` and adds folder navigation the GUI action lacked.
- `checkout_file` (`path`, `exclusive?`) — `DomainFile.checkout(exclusive, monitor)`.
- `checkin_file` (`path`, `comment?`, `keep_checked_out?`) — `DomainFile.checkin(CheckinHandler,
  monitor)` with an anonymous `CheckinHandler`.
- `undo_checkout` (`path`, `keep_copy?`) — `DomainFile.undoCheckout(keep)`.
- `add_to_version_control` (`path`, `comment?`) — `DomainFile.addToVersionControl(comment, false,
  monitor)`.
- `get_version_history` (`path`) — `DomainFile.getVersionHistory()` → `Version[]` (version/user/
  comment/create_time).
- `get_checkouts` (`folder?`, recursive) — walks the folder, reports local `isCheckedOut()` plus
  server-side `RepositoryAdapter.getCheckouts(parentPath, fileName)` → `ItemCheckoutStatus[]`
  (checkout_id/user/checkout_version) when versioned + shared.
- `terminate_checkout` (`path`) — `RepositoryAdapter.terminateCheckout(parentPath, fileName,
  checkoutId, false)` for each server-side checkout; returns no_repository error on non-shared
  projects (cannot terminate what has no server).

**API facts:** `ProjectData.getRepository()` IS on the interface (bethington calls it reflectively,
over-defensive against older Ghidra — we call it directly). `Version`/`ItemCheckoutStatus` live in
`ghidra.framework.store`; `CheckinHandler` in `ghidra.framework.data`; `RepositoryAdapter` in
`ghidra.framework.client`. `DomainFile.getVersion()/getVersionHistory()/checkout()/checkin()/
undoCheckout()/addToVersionControl()/isCheckedOut()/isCheckedOutExclusive()/isVersioned()/
isHijacked()/isReadOnly()` all verified on the `DomainFile` interface.

Action totals: **249 shared headless + 25 GUI-only + 2 system = 276 total.**

**bethington residuals after Phase 14d:** `server_*` user/permission/repository-management subset
(requires connected Ghidra Server) and `debugger/*` (~17 Java + 22 Python, requires live target
backend).

## Phase 14e — script execution: `run_script` (1 new action, 2 operations)

Absorbs the last headless-feasible residual from **mrphrazer** (`eval_code`) and lifts the
GUI-only `run_ghidra_script`/`run_script_inline` capability into the headless core as a new
`run_script` action (operations `run_named` | `run_inline`). Shared headless actions 249 → 250
(277 total with 25 GUI-only + 2 system).

**Why this was previously deferred and is now done.** `eval_code` was labeled "N/A — Python-only,
we use `run_ghidra_script`/`run_script_inline`" — but those two were GUI-only actions living in
`GhidraAiGuiPlugin`, never in the headless `CliCommandCore`. So headless mode had **no** script
execution at all. Phase 14e closes that gap: `CliCommandCore` is not a `GhidraScript`, but it can
build a headless `GhidraState` (`new GhidraState(null, project, program, null, null, null)` —
`tool=null` is legal) and drive a compiled `GhidraScript` instance via
`script.execute(state, new ScriptControls(outWriter, errWriter, monitor))`. This is the same
`GhidraScriptUtil.getProvider(ResourceFile)` → `provider.getScriptInstance(file, writer)` →
`execute` path the GUI plugin uses, just driven from the core with a synthesized state instead of
the host's `getState()`.

**Operations:**
- `run_named` (`name`) — `GhidraScriptUtil.findScriptByName(name)` resolves a script already on the
  script source path, then compile+run it. `.java` always works (Java provider ships in Base);
  `.py` works only when PyGhidra/Jython is installed.
- `run_inline` (`code`, `lang?` default `java`) — write inline code to a temp file and run it. For
  `java`, the code is wrapped in a `GhidraScript run()` skeleton (mirrors the GUI plugin's
  `handleRunScriptInline`); for `py`, the code is written verbatim and run through whatever Python
  provider is installed.

**PyGhidra is an optional, runtime-discovered dependency — not a compile dependency.** Script
providers are found via `ClassSearcher.getInstances(GhidraScriptProvider.class)` at runtime, so if
PyGhidra/Jython is not installed in a given Ghidra, `getProvider(.py)` returns
`UnsupportedScriptProvider` and the host returns a clear `no_provider` error. The headless core
never imports PyGhidra classes, so it compiles with or without PyGhidra present.

**mrphrazer `eval_code` semantics note.** mrphrazer uses Python `compile(code, …, "eval")` first
(expression → returns a value) falling back to `"exec"` (statements), and returns the expression
value plus captured stdout/stderr. Java `GhidraScript.run()` is `void`, so inline Java corresponds
to the `exec` mode: it returns `stdout`/`stderr` + `ran:true` + the script class/provider, but not
an expression value. This is the faithful Java equivalent — there is no Java `eval` of a bare
expression to return. (Python `.py` scripts that assign to a result variable can still surface it
via `stdout`.)

**Security gate.** Identical to the GUI plugin's policy: the host only runs scripts when
`GHIDRA_AI_ALLOW_SCRIPTS=1` (or `true`) is set, else returns `scripts_disabled`. This is arbitrary
code execution in the Ghidra JVM — opt-in by environment variable, never on by default.

**Latent compile bug fixed alongside (handleListScripts).** The pre-existing
`handleListScripts()` called `GhidraScriptUtil.getScriptSourcePaths()` (no such method) and typed
the result as `java.io.ResourceFile[]` (no such type — the real type is
`List<generic.jar.ResourceFile>`). This would not have compiled against real Ghidra. Fixed to
`getScriptSourceDirectories()` returning `List<generic.jar.ResourceFile>`. This was likely masked
because the headless core has never been compiled in this environment (no local Ghidra install).

**API facts (all verified against the Ghidra source tree):**
- `GhidraScriptUtil.findScriptByName(String)` → `generic.jar.ResourceFile` (line 143);
  `getProvider(ResourceFile)` → `GhidraScriptProvider` (line 286);
  `getScriptSourceDirectories()` → `List<ResourceFile>` (line 102, returns directories).
- `GhidraScriptProvider.getScriptInstance(ResourceFile, PrintWriter)` → `GhidraScript` (line 95,
  abstract). `UnsupportedScriptProvider extends GhidraScriptProvider` (line 28).
- `GhidraScript.execute(GhidraState, ScriptControls)` — `public final` (line 286, the current
  non-deprecated overload; the `execute(state, monitor, writer)` overload is `@Deprecated` since 12.0).
- `GhidraState(PluginTool, Project, Program, ProgramLocation, ProgramSelection, ProgramSelection)`
  — 6-arg ctor (line 54); `tool=null` is valid for headless.
- `ScriptControls(PrintWriter, PrintWriter, TaskMonitor)` — 3-arg ctor (line 67).
- `generic.jar.ResourceFile(File)` ctor (line 40); `getAbsolutePath()`/`getName()`/`exists()`.

**Sync done:** `CliCommandCore.java` (new `handleRunScript` + `rsRunNamed`/`rsRunInline`/
`rsExecuteFile` helpers + `handleListScripts` fix), GUI twin regenerated (parity 5/5),
`commands.ts` (`cmdScriptRun` with friendly→wire operation mapping), `index.ts` (`script` subcommand
+ `--name`/`--code`/`--lang`), `__mocks__/bridge.ts` (`run_script` in VALID_ACTIONS),
`bridge/README.md` (run_script row + 249→250), SKILL.md + LobeHub skill.md + commands.md (Phase 14e
sections + counts), this file, `vendor/mrphrazer-ghidra-headless-mcp/VENDORED.md` (eval_code no
longer residual), `vendor/README.md`, CLAUDE.md (249→250). Verified: tsc clean, 247 tests pass
(243 + 4 new run_script wire tests), parity 5/5. Java compile against real Ghidra (Base + Utility
framework classpath for `generic.jar.ResourceFile`, `GhidraScriptUtil`, `GhidraState`,
`ScriptControls`) must be confirmed in a real Ghidra environment.

Action totals: **250 shared headless + 25 GUI-only + 2 system = 277 total.**

**mrphrazer residuals after Phase 14e: none.** `eval_code` is now absorbed (as `run_script
run_inline`); this directory is a fully-absorbed reference and a cleanup candidate (like
`lauriewired`/`13bm` were in Phase 14a).

**Remaining vendor residuals (all true backend dependencies, targeted by Phase 14f/14g):**
- bethington: `server_*` user/permission/repo-admin (Ghidra Server) + `debugger/*` (live target).
- themixednuts: debugger only (~60 ops, live target).

## Phase 14f — Ghidra Server management: `ghidra_server` (1 new action, 12 operations)

Absorbs bethington's `server_*` admin subset that truly requires a connected Ghidra Server, as a
new `ghidra_server` action. Shared headless actions 250 → 251 (278 total with 25 GUI-only + 2
system). **bethington's server_* user/perm/repo-admin is now absorbed; only bethington debugger
remains.**

**Why this was previously deferred and is now done.** The `server_*` subset was labeled "requires
a Ghidra Server backend" — true, but **connecting to a remote server is itself the legitimate
absorption path** (the user runs the server; we connect to it). bethington's own
`GhidraServerManager.java` proves this is headless-feasible: it uses pure framework client classes
(`ghidra.framework.client.ClientUtil`/`RepositoryServerAdapter`/`RepositoryAdapter`), no GUI. We do
NOT spawn a server — we connect to one the user runs, exactly as bethington does. The project-level
VC subset (checkout/checkin/...) was already absorbed in Phase 14d's `version_control` (those are
`DomainFile` calls on the local project); this action covers the **server-admin remainder** that
genuinely needs the remote server: list/create repositories, browse server-side files, server-side
version history/checkouts, terminate checkouts, list/manage users.

**Operations (12):** `connect` (`host`/`port`/`user`/`password`, fall back to `GHIDRA_SERVER_*`
env vars; registers a headless `ClientAuthenticator` then `ClientUtil.getRepositoryServer(host,
port).connect()`), `disconnect`, `status`, `list_repositories` (`getRepositoryNames()`),
`create_repository` (`name` → `createRepository(name)`), `list_repository_files` (`repository`,
`path?` → `getSubfolderList`/`getItemList`), `get_repository_file` (`repository`, `path` →
`getItem(parent, name)`), `get_version_history` (`repository`, `path` → `getVersions` →
`Version[]`), `get_checkouts` (`repository`, `path` → `getCheckouts` → `ItemCheckoutStatus[]`),
`terminate_checkout` (`repository`, `path`, `checkout_id` → `terminateCheckout(parent, name,
checkoutId, false)`), `list_server_users` (`getAllUsers()`), `set_user_permissions` (`repository`,
`target_user`, `access_level` 0-3 → `setUserList(new User[]{new User(name, level)}, false)`).

**Headless authentication without a GUI.** `ClientAuthenticator` (the interface
`ClientUtil.setClientAuthenticator` takes) imports `java.awt.Component` for two method signatures
(`promptForReconnect`/`getNewPassword`) — but `java.awt.Component` is a **JDK standard class**,
always on the classpath even in headless mode (we never instantiate it; those methods return
false/null). So a headless authenticator compiles and runs in `analyzeHeadless`. It is implemented
as a **private static inner class `GhidraAiAuthenticator` of `CliCommandCore`** so the sync'd GUI
twin (named package) carries its own copy — both cores define the class in their own package,
sidestepping the "named-package class can't import default-package types" rule. The authenticator
supplies user/password from the request and returns false for every GUI/SSH path (no AWT dialogs,
no SSH key). It does NOT touch `CliCommandCore`'s GUI-free invariant — that invariant concerns
Ghidra GUI framework classes (`ghidra.app.plugin.*`), not JDK `java.awt`.

**Connection caching.** The `RepositoryServerAdapter` is cached on the core (keyed by
`host:port@user`) so repeated operations in server/session mode reuse the connection; switching
servers disconnects the old one first. `RepositoryAdapter`s per repo name are cached too. In
managed (one-shot) mode the JVM exits per command so the cache is per-command (still correct, just
no reuse).

**API facts (all verified against the Ghidra source tree, all in `Ghidra/Framework/FileSystem`):**
- `ClientUtil.getRepositoryServer(String, int)` → `RepositoryServerAdapter` (line 89, 2-arg);
  `setClientAuthenticator(ClientAuthenticator)` (line 55).
- `RepositoryServerAdapter`: `connect()` throws `NotConnectedException` (line 140);
  `isConnected()` (131); `disconnect()` (567); `getRepositoryNames()` (404);
  `getAllUsers()` (469); `getRepository(String)` (349); `createRepository(String)` (321).
- `RepositoryAdapter`: `connect()` (166); `getSubfolderList(String)` → `String[]` (528);
  `getItemList(String)` → `RepositoryItem[]` (584); `getItem(String, String)` → `RepositoryItem`
  (602); `getVersions(String, String)` → `Version[]` (645); `getCheckouts(String, String)` →
  `ItemCheckoutStatus[]` (781); `terminateCheckout(String, String, long, boolean)` (742, 4th arg
  is `notify`); `setUserList(User[], boolean)` (387).
- `RepositoryItem`: `getName()`/`getPathName()`/`getContentType()`/`getVersion()` (169/176/197/209).
- `User(String name, int permission)` ctor (58); permission 0=no_access, 1=readonly, 2=read_write,
  3=admin.
- `Version`: `getVersion()`→int/`getCreateTime()`→long/`getComment()`/`getUser()` (81/88/95/102).
- `ItemCheckoutStatus`: `getCheckoutId()`→long/`getUser()`/`getProjectName()`/`getCheckoutVersion()`→int
  (114/129/167/136).

**CLI design.** New `ghidra-server` subcommand with 12 operations. Connection params
`--host`/`--port`/`--user`/`--password` (fall back to `GHIDRA_SERVER_*` env vars on the host);
repo-scoped ops take `--repository`/`--path`; `set_user_permissions` uses `--target-user` (NOT
`--user`, which is the connection username — kept distinct to avoid collision).

**Sync done:** `CliCommandCore.java` (new `handleGhidraServer` + `GhidraAiAuthenticator` inner
class + 14 gs* helpers + `paramString(JsonObject, String)` overload), GUI twin regenerated
(parity 5/5), `commands.ts` (`cmdGhidraServer`), `index.ts` (`ghidra-server` subcommand + 10
options), `__mocks__/bridge.ts` (`ghidra_server` in VALID_ACTIONS), `bridge/README.md`
(ghidra_server row + 250→251), SKILL.md + LobeHub skill.md + commands.md (Phase 14f sections +
counts), this file, `vendor/bethington-ghidra-mcp/VENDORED.md` (server_* absorbed, only debugger
remains), `vendor/README.md`, CLAUDE.md (250→251). Verified: tsc clean, 255 tests pass (247 + 8
new ghidra_server wire tests), parity 5/5. Java compile against real Ghidra (FileSystem framework
classpath for ClientUtil/RepositoryServerAdapter/RepositoryAdapter/RepositoryItem/User) must be
confirmed in a real Ghidra environment; a running Ghidra Server (port 13100) is required to
exercise the connection path.

Action totals: **251 shared headless + 25 GUI-only + 2 system = 278 total.**

**bethington residuals after Phase 14f:** `debugger/*` only (~17 Java + 22 Python, requires a live
target backend via TraceRmi). The entire `server_*` subset is now absorbed.

**Remaining vendor residuals (Phase 14g target):**
- bethington: `debugger/*` (live target).
- themixednuts: debugger only (~60 ops, live target).
- mrphrazer: none (100% absorbed in Phase 14e).


## Phase 14g — Debugger: `debugger` proxy action (1 new action, 23 semantic operations + `proxy`)

**Goal:** absorb the last two vendor residuals — bethington's `debugger/*` and themixednuts's
debugger surface (~60 ops). Both fundamentally require a **live target backend** (a running process
to attach to, set breakpoints on, step, read memory/registers from), which is owned by a
debugger service speaking Ghidra's TraceRmi protocol. Implementing a TraceRmi debugger backend
inside our bridge would be both infeasible (the real backend is the *emulator/external process*,
not Ghidra APIs) and out of scope for a static-analysis CLI.

**Design — proxy, not backend.** The legitimate headless absorption path is to **forward** debugger
requests to an external debugger HTTP service the user runs. bethington already ships exactly such a
service: `python -m debugger` (in `vendor/bethington-ghidra-mcp/`), an HTTP server on `:8099` that
exposes a REST surface over a live target and is itself the bridge to Ghidra's TraceRmi. We reuse
that REST contract as our wire format and forward to it over JDK `java.net.HttpURLConnection` (no
external deps, headless-reachable). `themixednuts`'s larger debugger op set is covered by a generic
`proxy` operation that forwards an arbitrary `method`/`path`/`query`/`body`.

**Implementation (`cli/bridge/CliCommandCore.java`):** new `case "debugger": return
handleDebugger(cmd);` plus `handleDebugger`/`DbgRequest`/`dbgBuildRequest`/`dbgSend`/`dbgBaseUrl`/
`dbgQueryFromCmd`/`dbgBodyFromCmd`/`dbgJsonBody` (~210 lines). `dbgSend` opens an
`HttpURLConnection`, sets the method, writes the JSON body when present, reads the reply, and
forwards the service's JSON verbatim in the `reply` field (parsed via Gson `JsonParser.parseString`
if JSON, else the raw string). A `ConnectException` is mapped to a `debugger_not_running` error so
the CLI can surface a clear "start the debugger service" message. The base URL comes from
`GHIDRA_DEBUGGER_URL` (default `http://127.0.0.1:8099`).

**Semantic operations** (map to bethington's REST paths): `attach` (`target`→POST
`/debugger/attach`), `detach`, `status`, `modules`, `sync_modules`, `resolve_ordinal`
(`dll`/`ordinal`→GET `/debugger/ordinal`), `set_breakpoint` (body fields), `remove_breakpoint`
(`breakpoint_id`→DELETE `/debugger/breakpoint/{id}`), `list_breakpoints`, `continue`/`go`,
`step_into`/`step_over` (`count`), `registers`, `read_memory` (body), `stack_trace`
(`depth`→GET `/debugger/stack?depth=`), `read_args`, `trace_function` (body), `trace_stop`
(`trace_id`), `trace_log` (`trace_id`/`last_n`), `trace_list`, `watch_memory` (body), `watch_stop`
(`watch_id`), `watch_log` (`watch_id`/`last_n`). The `proxy` operation forwards an arbitrary
`method`/`path`/`query`/`body` for the larger themixednuts surface.

**TS layer:** `cli/src/commands.ts` `cmdDebugger` (target/count/depth/breakpointId→breakpoint_id;
semantic ops merge `--field key=val` into body); `cli/src/index.ts` `debugger [operation]`
subcommand (default `status`) with `--target`/`--count`/`--depth`/`--breakpoint-id`/`--method`/
`--path`/`--field` (repeatable, collected into an array then coerced to a `key=val` map).
`cli/src/__mocks__/bridge.ts` adds `debugger` to `VALID_ACTIONS`.

**Tests (`cli/test/p1-extended-commands.test.ts`, +7):** attach forwards `target`; step_into
forwards `count`; remove_breakpoint forwards `breakpoint_id`; proxy forwards `method`+`path`
verbatim; a semantic op merges `--field` entries into `body`; default operation is `status`;
`debugger` is a valid action. Verified: `tsc` clean, 262 tests pass, GUI-core parity 5/5 (twin
contains 32 debugger references).

**Vendor residual status after Phase 14g:**
- bethington: **100% absorbed** — `server_*` (Phase 14f) + `debugger/*` (Phase 14g, proxied).
- themixednuts: **100% absorbed** — all unique residuals were the debugger; now proxied via
  `debugger proxy`.
- mrphrazer: 100% absorbed (Phase 14e).

Action totals: **252 shared headless + 25 GUI-only + 2 system = 279 total.**

**All three vendored reference projects are now fully absorbed.** No vendor residual remains.

---

## Phase 14h — residual vendor capabilities + project lifecycle

A final sweep re-audited all three vendors against the live `dispatch` table (rather than
trusting the prior "100% absorbed" conclusions). It surfaced a last batch of capabilities that
were genuinely uncovered — not naming-differences, but distinct Program-API surfaces we had not
wired. All are pure Program-API / headless-reachable (verified against the Ghidra source tree,
not memory). Eight new shared actions + five new `version_control` operations, plus one
further action (`reference_create`) closing the last mrphrazer gap.

**New shared actions (9):**
- `source_map` (mrphrazer `source_map_*`) — `program.getSourceFileManager()`:
  `list`/`list_files`/`add`/`remove`/`remove_file`. `SourceFile` is in
  `ghidra.program.database.sourcemap` (final class, runtime classpath reachable via
  SoftwareModeling.jar); the `smAdd` effectively-final pattern registers the file before
  `addSourceMapEntry`.
- `relocation` (mrphrazer `relocation_*`) — `program.getRelocationTable()`:
  `list`/`at`/`add`. `Relocation.Status.valueOf(status.toUpperCase())` for the status enum.
- `tag_stats` (mrphrazer `tag_stats`) — `FunctionTagManager.getAllFunctionTags()` (returns
  `List<? extends FunctionTag>`; copied to a concrete `List<FunctionTag>` for sorting), counts
  functions per tag via `f.getTags()`.
- `pe_optional_header` (themixednuts `get_pe_optional_header`) — enumerates
  `program.getOptionsNames()` and returns every option tree whose name contains
  `pe`/`optional`/`header` (no hardcoded tree/key names — robust across Ghidra versions).
  `Program.getOptions(String)` is on the `DomainObject` interface, not `Program` itself.
- `symbol_convert` (themixednuts `convertToClass`/`convertToNamespace`) —
  `SymbolTable.convertNamespaceToClass` for `convert_to_class`; `convert_to_namespace` uses
  `SymbolTable.createNameSpace(parent, name, SourceType.USER_DEFINED)` because Ghidra exposes
  no `convertClassToNamespace` (the caller migrates members). Parent via
  `NamespaceUtils.getNamespaceByPath(program, null, parentPath)` — `getParentNamespace` does
  not exist.
- `configure_analyzer` (bethington `configureAnalyzer`) — operates on
  `program.getOptions(Program.ANALYSIS_PROPERTIES)` ("Analyzers", not "Analyzer"):
  `list`/`enable`/`disable` via `opts.getBoolean(name, false)` + `opts.setBoolean(name, enabled)`.
- `batch_variable_types` (bethington `setVariables` batch form) — applies a `variable_types`
  name→type map to a function via `HighFunctionDBUtil.updateDBVariable` (params via
  `commitParamsToDatabase`) under a write transaction; returns `typed`/`failed`/`errors`.
- `batch_apply_documentation` (bethington `applyFunctionDocumentation`) — applies a
  documentation package (name + plate/pre/eol/post comments + optional
  `ApplyFunctionSignatureCmd`) to a function in one transaction.
- `reference_create` (mrphrazer `reference_create_external`/`reference_create_register`/
  `reference_create_stack`) — unified reference creation via `ReferenceManager`:
  `memory` (`addMemoryReference`), `stack` (`addStackReference`), `register`
  (`addRegisterReference` — register resolved by `Language.getRegister(name)`), `external`
  (`addExternalReference`). RefType from string (DATA/CALL/JUMP/READ/WRITE, default DATA),
  `operand_index` (default 0), `source_type` (default USER_DEFINED). This is the last genuine
  mrphrazer residual — `add_memory_reference` covered only the memory case.

**`version_control` extensions (5 operations):** `project_info` (project name/dir/URI/shared +
recursive file/folder counts), `create_folder` (`DomainFolder.createFolder`), `delete_file`
(`DomainFile.delete`), `move_file` (`DomainFile.moveTo`), `move_folder` (`DomainFolder.moveTo`).
Absorbs bethington's `createFolder`/`deleteFile`/`moveFile`/`moveFolder`/`getProjectInfo` —
their GUI path uses `PluginTool.getProject()`; the headless path via
`project.getProjectData()` + `DomainFile`/`DomainFolder` is what we use, mirroring `list_files`.

**`ghidra_server` extension (1 operation):** `terminate_all_checkouts` — recursively walks
`RepositoryAdapter` folders (`getSubfolderList`/`getItemList`/`getCheckouts`/`terminateCheckout`),
mirroring bethington's `GhidraServerManager.terminateCheckoutsRecursive`.

**`debugger` extension (8 operations):** the bethington re-audit found 8 debugger REST paths
missing from the Phase 14g semantic-op set: `step_out` (POST `/debugger/step_out`, same `count`
shape as `step_into`/`step_over`), `dynamic_to_static` and `static_to_dynamic` (GET with
`address` — translate a runtime dynamic trace address to/from a static Ghidra program address),
`resume` (POST `/debugger/resume` — distinct from `continue`/`go` which POSTs `/debugger/go`),
`interrupt` (POST `/debugger/interrupt` — break into the running target), `traces` (GET
`/debugger/traces` — list all open debug traces, distinct from `trace_list` which lists
trace-function records), `launch` (POST `/debugger/launch` with a body of executable_path/args/
cwd/timeout_seconds/program/offer/python_executable — launch via Ghidra's TraceRmi launcher),
`launch_offers` (GET `/debugger/launch_offers` with `program` — list available launch/attach
options). `--address` is a dedicated scalar flag for the address-translation ops. The debugger
semantic-op count goes 23 → 31 (32 case labels incl. the `go`/`continue` alias).

**1 new action — `project_management` (bethington headless):** the bethington re-audit also
surfaced `/list_projects`, `/create_project`, `/delete_project` (HeadlessProgramProvider path —
pure file-system + `ProjectLocator`, no GUI) which we had not wired. `project_management` adds
`list`/`create`/`delete`: `list` scans a `search_dir` (default `$HOME`, recursive depth 3) for
`.gpr` files; `create` uses `GhidraProject.createProject(parentDir, name, false)`; `delete` uses
`ProjectLocator` to remove the marker file + project dir recursively. `open_project`/
`close_project`/`load_program_from_project` are NOT part of `project_management` itself — they
landed in Phase 14i as the `host_lifecycle` action (which opens a *secondary* project rather than
switching the bridge's bound program). `GhidraProject` lives in `ghidra.base.project`
(Features/Base, headless runtime includes Base.jar); note it has no `getProjectDir()` getter —
use a `ProjectLocator` to derive the paths after `createProject`.

**TS layer:** `commands.ts` gains `cmdSourceMap`/`cmdRelocation`/`cmdTagStats`/
`cmdPeOptionalHeader`/`cmdSymbolConvert`/`cmdConfigureAnalyzer`/`cmdBatchVariableTypes`/
`cmdBatchApplyDocumentation`/`cmdProjectManagement`/`cmdReferenceCreate`; `cmdVersionControl` extends its opts with
`name`/`parentPath`/
`destPath`; `cmdDebugger` extends with `address`. `index.ts` adds 10 subcommands (`source-map`/
`relocation`/`tag-stats`/
`pe-optional-header`/`symbol-convert`/`configure-analyzer`/`batch-variable-types`/
`batch-apply-documentation`/`project-management`/`reference-create`) and extends `version-control` with `--name`/`--parent-path`/
`--dest-path`. `__mocks__/bridge.ts` adds the 8 new top-level actions to `VALID_ACTIONS`
(`source_map`/`relocation`/`tag_stats`/`pe_optional_header`/`symbol_convert`/`configure_analyzer`/
`batch_variable_types`/`batch_apply_documentation`/`project_management`/`reference_create`; `version_control` was
already present).

**Tests (`cli/test/p1-extended-commands.test.ts`, +29):** a "Phase 14h residual vendor
capabilities" block (13 tests covering each new action's operation/param forwarding + the
"valid actions" membership) plus 5 tests under the Phase 14d block for the new `version_control`
operations, 4 debugger tests (step_out/dynamic_to_static/resume+interrupt+traces/launch+
launch_offers), 3 `project_management` tests, and 4 `reference_create` tests
(memory/stack/register/external). Verified: `tsc` clean, **291 tests pass**,
GUI-core parity 5/5, brace balance 0/0,
no duplicate top-level dispatch cases.

**Vendor residual status after Phase 14h:** unchanged — all three vendors remain fully absorbed.
This phase closed capability *gaps* that the post-14g re-audit found in our own dispatch table
(capabilities we had not wired despite the vendor being "absorbed"); it does not reopen any
vendor.

Action totals: **266 shared headless (incl. 2 system) + 27 GUI-only = 293 total.**
(Prior totals undercounted by 1–3 across phases; this count is from a direct
`dispatch`-switch enumeration.)


## Phase 14i — host lifecycle + GUI tool lifecycle (final bethington absorption)

The absolute "absorb ALL vendor capabilities" directive re-surfaced six bethington
endpoints that Phase 14h had dismissed as "host-level / GUI-only architectural limits":
`/exit_ghidra`, `/open_project`, `/close_project`, `/load_program_from_project`,
`/tool/running_tools`, `/tool/launch_codebrowser`. Inspecting bethington's
**headless** server (`GhidraMCPHeadlessServer.java` + `HeadlessProgramProvider.java`)
showed the first four are *not* GUI-only — they use the headless `GhidraProject` API
(`GhidraProject.openProject(dir,name,restore=true)`, `getProject()`, `getProjectData()`,
`project.close()`, `System.exit(0)`). Only the last two genuinely require a running
`PluginTool`/FrontEnd.

**1 new shared action — `host_lifecycle` (4 operations, headless):**
- `status` — report the bound project + whether a secondary project/programs are open.
- `open_project` (`--path` = `.gpr` file or project dir) — opens a *secondary* `GhidraProject`
  distinct from the bridge's bound `--project` (the bound program is never replaced). Closes any
  previously-opened secondary project first. `restore=true` bypasses ownership checks (different
  user in containers). Uses `GhidraProject.openProject(dir, name, true)` — bethington's exact
  headless path.
- `load_program_from_project` (`--path` = program path within the project, e.g. `/prog`) —
  `projectData.getFile(path)` → `DomainFile.getImmutableDomainObject(consumer,
  DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY)` returns a **read-only** Program snapshot.
  Returns its name/content_type/executable_path/language_id/image_base/function_count. On a miss,
  lists up to 50 available program paths (`DomainFolder` walk, `getContentType()=="Program"`).
  The snapshot is *never* made the bound program — the caller inspects another binary without
  restarting the JVM.
- `close_project` — release all secondary programs (`Program.release(this)`) + `ghidraProject.close()`.
- `exit_ghidra` — respond first, then `System.exit(0)` on a 500ms delay (so the reply flushes).
  Distinct from `shutdown`, which sets a flag letting `analyzeHeadless` save the bound project
  before the socket loop returns. Mirrors bethington's `exitServer()`.

The secondary project + loaded snapshots live on `CliCommandCore` (`secondaryGhidraProject`,
`secondaryPrograms` map) and are released in `close()`. API signatures cross-checked against the
Ghidra source tree: `DomainFile.getImmutableDomainObject` (Project/DomainFile.java:272),
`DomainFile.DEFAULT_VERSION` (:95), `DomainObject.release(Object)` (:175),
`ProjectData.getFile(String)` (:113), `Program.getExecutablePath/getLanguageID/getImageBase/
getFunctionManager`.

**2 new GUI-only actions (plugin, require a running PluginTool):**
- `running_tools` — `project.getToolManager().getRunningTools()`, list each tool's name + whether
  it hosts a `ProgramManager` (i.e. is a CodeBrowser). Absorbs bethington `/tool/running_tools`.
- `launch_codebrowser` (`[path]`) — find an existing CodeBrowser (a running tool with a
  `ProgramManager` service); if found and a path is given, `getDomainObject` + `pm.openProgram` +
  `pm.setCurrentProgram` in it; otherwise `ToolServices.launchDefaultTool(List.of(df))` to spawn a
  new one. Absorbs bethington `/tool/launch_codebrowser`. Already on the EDT (dispatch ran via
  `invokeAndWait`). API verified: `ToolServices.launchDefaultTool(Collection<DomainFile>)` and
  `getRunningTools()`, `ToolManager.getRunningTools()`, `ProgramManager.openProgram(Program)` +
  `setCurrentProgram(Program)`, `Project.getToolManager()/getToolServices()`.

**TS layer:** `commands.ts` +`cmdHostLifecycle`/`cmdRunningTools`/`cmdLaunchCodeBrowser`;
`index.ts` +3 subcommands (`host-lifecycle [operation]` default `status`, `running-tools`,
`launch-codebrowser [path]`) and the `project-management` description updated (it no longer says
open/close are unsupported — point at `host-lifecycle`). `__mocks__/bridge.ts` +3 actions
(`host_lifecycle`/`running_tools`/`launch_codebrowser`) to `VALID_ACTIONS`.

**Tests (+8):** 5 `host_lifecycle` (status/open_project/load_program/close_project/exit_ghidra) +
`running-tools` + 2 `launch-codebrowser` (with/without path). Verified: `tsc` clean, **299 tests
pass**, GUI-core parity 5/5, brace balance 0/0 (core + plugin), no duplicate top-level dispatch
cases, GUI-only actions unique (27).

**Vendor residual status after Phase 14i:** bethington is now 100% absorbed with **no deliberate
exclusions** — the six endpoints Phase 14h had set aside as "host-level / GUI-only" are all wired
(headless `host_lifecycle` for the four project/exit ops, GUI `running_tools`/`launch_codebrowser`
for the two tool ops). All three vendored references are fully absorbed.

Action totals: **266 shared headless (incl. 2 system) + 27 GUI-only = 293 total.**
