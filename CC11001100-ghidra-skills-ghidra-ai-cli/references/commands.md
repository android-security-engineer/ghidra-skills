# Command Reference

## Global Options

| Option | Description |
|--------|-------------|
| `--project <name>` | Ghidra project name (required) |
| `--program <name>` | Program within project |
| `--ghidra-dir <path>` | Ghidra install dir |
| `--project-dir <path>` | Project directory |
| `--format <fmt>` | Output: json (default) | pretty | compact |

## Commands

### summary

Program overview: name, language, entry point, function count, symbol count.

```bash
ghidra-ai-cli --project P summary
```

### functions

List functions with address, size, and signature.

```bash
ghidra-ai-cli --project P functions
ghidra-ai-cli --project P functions --limit 50
ghidra-ai-cli --project P functions --offset 100
```

### decompile

Decompile a function to C pseudocode.

```bash
ghidra-ai-cli --project P decompile main
ghidra-ai-cli --project P decompile 0x401000
```

### disasm

Disassemble instructions at an address.

```bash
ghidra-ai-cli --project P disasm 0x401000
ghidra-ai-cli --project P disasm 0x401000 --count 50
```

### strings

List defined string literals.

```bash
ghidra-ai-cli --project P strings
ghidra-ai-cli --project P strings --limit 200
```

### symbols

List symbols from the symbol table.

```bash
ghidra-ai-cli --project P symbols
```

### xref-to

Find cross-references TO an address.

```bash
ghidra-ai-cli --project P xref-to 0x401000
```

### xref-from

Find cross-references FROM an address.

```bash
ghidra-ai-cli --project P xref-from 0x401000
```

### callers

Find functions that call a given function.

```bash
ghidra-ai-cli --project P callers main
```

### callees

Find functions called by a given function.

```bash
ghidra-ai-cli --project P callees main
```

### mem-map

Show memory block layout with permissions.

```bash
ghidra-ai-cli --project P mem-map
```

### mem-read

Read raw bytes from memory.

```bash
ghidra-ai-cli --project P mem-read 0x401000
ghidra-ai-cli --project P mem-read 0x401000 --size 1024
```

### imports

List imported symbols.

```bash
ghidra-ai-cli --project P imports
```

### exports

List exported symbols.

```bash
ghidra-ai-cli --project P exports
```

### types

List data types (structs, enums, typedefs).

```bash
ghidra-ai-cli --project P types
```

### type

Get details of a specific data type.

```bash
ghidra-ai-cli --project P type MyStruct
```

### comments

List all comments in the program.

```bash
ghidra-ai-cli --project P comments
```

### search-functions

Find functions whose name contains a substring (case-insensitive by default).

```bash
ghidra-ai-cli --project P search-functions init
ghidra-ai-cli --project P search-functions Init --case-sensitive --limit 20
```

### variables

List a function's parameters and local variables.

```bash
ghidra-ai-cli --project P variables main
```

### pcode

Dump a function's decompiler P-code operations.

```bash
ghidra-ai-cli --project P pcode main
ghidra-ai-cli --project P pcode main --limit 200
```

### namespaces / classes / globals / data-items

Enumerate program structure.

```bash
ghidra-ai-cli --project P namespaces
ghidra-ai-cli --project P classes
ghidra-ai-cli --project P globals --filter g_
ghidra-ai-cli --project P data-items
```

### struct-layout / type-size / enum-values

Inspect data types.

```bash
ghidra-ai-cli --project P struct-layout MyStruct
ghidra-ai-cli --project P type-size int
ghidra-ai-cli --project P enum-values Color
```

### metadata / entry-points / function-count / bookmarks

Program-level reads.

```bash
ghidra-ai-cli --project P metadata
ghidra-ai-cli --project P entry-points
ghidra-ai-cli --project P function-count
ghidra-ai-cli --project P bookmarks
```

### detect-crypto / detect-malware / anti-analysis / extract-iocs

Security-analysis heuristics. `detect-crypto` scans memory for cryptographic constants;
`detect-malware` groups suspicious imported APIs by behavior; `anti-analysis` finds
anti-debug/anti-VM/timing indicators; `extract-iocs` pulls IOCs from strings with context.

```bash
ghidra-ai-cli --project P detect-crypto
ghidra-ai-cli --project P detect-crypto --limit 200
ghidra-ai-cli --project P detect-malware
ghidra-ai-cli --project P anti-analysis
ghidra-ai-cli --project P extract-iocs
ghidra-ai-cli --project P extract-iocs --limit 500
```

### jni-functions / register-natives / stack-strings

Android / JNI-focused analysis (read-only). `jni-functions` enumerates `Java_*` exports
demangled to class/method (plus `JNI_OnLoad`/`JNI_OnUnload`); `register-natives` locates
`RegisterNatives` call sites (dynamically-registered native methods); `stack-strings`
recovers strings built inline from scalar immediates across consecutive instructions.

```bash
ghidra-ai-cli --project P jni-functions
ghidra-ai-cli --project P jni-functions --limit 100
ghidra-ai-cli --project P register-natives
ghidra-ai-cli --project P stack-strings --min-length 6 --limit 200
```

### call-graph / dead-code / code-gaps / next-undefined

Structural analysis (read-only).

```bash
ghidra-ai-cli --project P call-graph --limit 1000
ghidra-ai-cli --project P dead-code
ghidra-ai-cli --project P code-gaps --min-gap 4
ghidra-ai-cli --project P next-undefined --start 0x401000
```

### diff-functions / similar-functions

Compare functions. `diff-functions` diffs two decompilations (Jaccard similarity + unique
lines); `similar-functions` finds structurally similar functions by mnemonic-histogram cosine.

```bash
ghidra-ai-cli --project P diff-functions main init
ghidra-ai-cli --project P similar-functions main --threshold 0.9 --limit 10
```

### emulate

Drive Ghidra's p-code emulator. The caller fully controls setup — preset registers (incl. SP
and argument registers), an optional stop breakpoint, a step budget, and which registers to read
back at the stop point. Read-only (operates on an in-memory emulator state).

```bash
ghidra-ai-cli --project P emulate 0x401000 \
  --stop 0x401050 --max-steps 5000 \
  --registers '{"RDI":"0x10","RSP":"0x7fffff00"}' --read RAX,RDX
```

### convert-number

Convert an integer between bases and signed/unsigned interpretations. Needs no program.

```bash
ghidra-ai-cli --project P convert-number 0xdeadbeef --bits 32
```

### function-tags / get-data

Read a function's tags, or the defined data item at an address.

```bash
ghidra-ai-cli --project P function-tags main
ghidra-ai-cli --project P get-data 0x402000
```

## Write Commands

Every write runs in its own Ghidra transaction and (unless auto-save is disabled)
persists to the project file immediately.

### rename

Rename a function.

```bash
ghidra-ai-cli --project P rename FUN_00401234 decrypt_string
```

### set-prototype

Apply a C function signature/prototype.

```bash
ghidra-ai-cli --project P set-prototype main "int main(int argc, char **argv)"
```

### rename-variable / set-variable-type

Rename a decompiler local variable or parameter, or set its data type.

```bash
ghidra-ai-cli --project P rename-variable main iVar1 count
ghidra-ai-cli --project P set-variable-type main iVar1 uint
```

### set-no-return

Mark a function as non-returning (`--returning` clears the flag).

```bash
ghidra-ai-cli --project P set-no-return abort
ghidra-ai-cli --project P set-no-return abort --returning
```

### rename-or-label

Rename the function at an address; if there is no function, create a label instead.

```bash
ghidra-ai-cli --project P rename-or-label 0x401000 handler
```

### create-label / rename-label / delete-label

Manage labels at an address.

```bash
ghidra-ai-cli --project P create-label 0x401000 loop_start
ghidra-ai-cli --project P rename-label 0x401000 loop_start main_loop
ghidra-ai-cli --project P delete-label 0x401000 main_loop
```

### rename-data

Rename (or label) the data symbol at an address.

```bash
ghidra-ai-cli --project P rename-data 0x402000 g_config
```

### set-comment / remove-comment

Set or remove a comment (type: `plate` | `pre` | `eol` | `post`).

```bash
ghidra-ai-cli --project P set-comment 0x401000 plate "Entry point"
ghidra-ai-cli --project P remove-comment 0x401000 plate
```

### define-struct / struct-add-field / struct-modify-field / struct-remove-field / struct-resize

Create and edit structs. Fields are identified by name or `offset:N`.

```bash
ghidra-ai-cli --project P define-struct MyStruct --fields '[{"name":"x","type":"int"}]'
ghidra-ai-cli --project P struct-add-field MyStruct y double
ghidra-ai-cli --project P struct-add-field MyStruct flags int --offset 16
ghidra-ai-cli --project P struct-modify-field MyStruct x --new-type uint --new-name count
ghidra-ai-cli --project P struct-modify-field MyStruct offset:8 --new-type char
ghidra-ai-cli --project P struct-remove-field MyStruct flags
ghidra-ai-cli --project P struct-resize MyStruct 32
```

### define-enum / define-typedef / define-union / define-array / define-pointer / delete-type / apply-type / define-data

Create other data types, apply a type at an address, and define data.

```bash
ghidra-ai-cli --project P define-enum Color --values '[{"name":"RED","value":0}]'
ghidra-ai-cli --project P define-typedef HANDLE void*
ghidra-ai-cli --project P define-union U --fields '[{"name":"a","type":"int"},{"name":"b","type":"float"}]'
ghidra-ai-cli --project P define-array int 16
ghidra-ai-cli --project P define-pointer char
ghidra-ai-cli --project P delete-type OldType
ghidra-ai-cli --project P apply-type 0x403000 MyStruct
ghidra-ai-cli --project P apply-type 0x403000 MyStruct --no-clear
ghidra-ai-cli --project P define-data 0x401000 int
```

### set-bookmark

Create or update a bookmark at an address.

```bash
ghidra-ai-cli --project P set-bookmark 0x401000 --category Analysis --comment "review this"
```

### analyze

Run Ghidra auto-analysis (`--force` re-analyzes the whole program).

```bash
ghidra-ai-cli --project P analyze
ghidra-ai-cli --project P analyze --force
```

### batch-decompile / batch-set-comments / batch-rename-variables / batch-create-labels

Batch variants — each runs in a single transaction / round-trip.

```bash
ghidra-ai-cli --project P batch-decompile main onCreate 0x401000
ghidra-ai-cli --project P batch-set-comments '[{"address":"0x401000","comment_type":"eol","text":"loop"}]'
ghidra-ai-cli --project P batch-rename-variables main '[{"old_name":"iVar1","new_name":"count"}]'
ghidra-ai-cli --project P batch-create-labels '[{"address":"0x401000","name":"entry"}]'
```

### add-function-tag / remove-function-tag / delete-bookmark

Organize functions with tags, and clear bookmarks.

```bash
ghidra-ai-cli --project P add-function-tag main CRYPTO
ghidra-ai-cli --project P remove-function-tag main CRYPTO
ghidra-ai-cli --project P delete-bookmark 0x401000
ghidra-ai-cli --project P delete-bookmark 0x401000 --category Analysis
```

### patch-bytes / assemble / disassemble-at / clear-code / set-equate

Patch and manipulate code. `patch-bytes` overwrites raw bytes; `assemble` assembles an
instruction and patches it in; `disassemble-at` forces disassembly; `clear-code` clears
code/data units; `set-equate` attaches a named constant to a scalar operand.

```bash
ghidra-ai-cli --project P patch-bytes 0x401000 "90 90 90 90 90"
ghidra-ai-cli --project P assemble 0x401000 "MOV EAX,0x1"
ghidra-ai-cli --project P disassemble-at 0x401000
ghidra-ai-cli --project P clear-code 0x401000 --length 16
ghidra-ai-cli --project P set-equate 0x401000 O_RDONLY 0 --op-index 1
```

### save

Persist pending edits to the project file (write ops auto-save by default).

```bash
ghidra-ai-cli --project P save
```

## Search Commands

### search-bytes / search-strings / search-instructions

```bash
ghidra-ai-cli --project P search-bytes "48 8b 05 ?? ?? ?? ??"
ghidra-ai-cli --project P search-strings "password|secret|key" --limit 50
ghidra-ai-cli --project P search-instructions "CALL|JMP" --limit 50
```

## Phase 8 — Incremental Capability Expansion

### create-function / delete-function

Create or delete a function at an address.

```bash
ghidra-ai-cli --project P create-function 0x401000
ghidra-ai-cli --project P delete-function main
```

### set-image-base

Set the program image base address.

```bash
ghidra-ai-cli --project P set-image-base 0x00400000
```

### add-ref / remove-ref

Add or remove memory references between addresses.

```bash
ghidra-ai-cli --project P add-ref 0x401000 0x402000
ghidra-ai-cli --project P add-ref 0x401000 0x402000 --type CALL
ghidra-ai-cli --project P remove-ref 0x401000 0x402000
```

### reference-create

Unified reference creation (memory / stack / register / external). Absorbs mrphrazer's
`reference_create_external` / `reference_create_register` / `reference_create_stack`.

```bash
# memory (same as add-ref, but accepts operand_index/source_type)
ghidra-ai-cli --project P reference-create memory 0x401000 --to 0x402000 --type CALL --operand-index 0
# stack reference (from -> stack offset)
ghidra-ai-cli --project P reference-create stack 0x401000 --stack-offset 0x8 --type READ
# register reference (from -> register name)
ghidra-ai-cli --project P reference-create register 0x401000 --register RAX --type DATA
# external reference (from -> library:label)
ghidra-ai-cli --project P reference-create external 0x401000 --library kernel32.dll --label ExitProcess --external-address 0x0 --type CALL
```

`--type` ∈ DATA (default) / CALL / JUMP / READ / WRITE; `--source-type` defaults to USER_DEFINED.

### function-signature / function-at / function-hash / function-labels

Inspect function details.

```bash
ghidra-ai-cli --project P function-signature main
ghidra-ai-cli --project P function-at 0x401000
ghidra-ai-cli --project P function-hash main
ghidra-ai-cli --project P function-labels main
```

### plate-comment

Get the plate comment at an address.

```bash
ghidra-ai-cli --project P plate-comment 0x401000
```

### analysis-status / list-analyzers / list-calling-conventions

Program analysis context.

```bash
ghidra-ai-cli --project P analysis-status
ghidra-ai-cli --project P list-analyzers
ghidra-ai-cli --project P list-calling-conventions
```

### list-class-members / list-external-locations / list-scripts

Enumerate program structure.

```bash
ghidra-ai-cli --project P list-class-members MyClass
ghidra-ai-cli --project P list-external-locations
ghidra-ai-cli --project P list-scripts
```

### address-spaces / asm-context

Address space and assembly context.

```bash
ghidra-ai-cli --project P address-spaces
ghidra-ai-cli --project P asm-context 0x401000
```

### valid-data-types / validate-type / validate-prototype

Data type and prototype validation.

```bash
ghidra-ai-cli --project P valid-data-types 0x401000
ghidra-ai-cli --project P validate-type int
ghidra-ai-cli --project P validate-prototype "int foo(char *s)"
```

### clear-flow-override

Clear the flow override on an instruction.

```bash
ghidra-ai-cli --project P clear-flow-override 0x401000
```

### batch-add-tags / batch-delete-labels / batch-remove-tags

Batch tag and label operations.

```bash
ghidra-ai-cli --project P batch-add-tags suspicious --targets main decrypt AES
ghidra-ai-cli --project P batch-delete-labels '[{"address":"0x401000","name":"old_label"}]'
ghidra-ai-cli --project P batch-remove-tags obsolete --targets main helper
```

### can-rename

Check if the symbol at an address can be renamed.

```bash
ghidra-ai-cli --project P can-rename 0x401000
```

### external-location

Search external locations by library and/or label substring.

```bash
ghidra-ai-cli --project P external-location --library libc
ghidra-ai-cli --project P external-location --label printf
ghidra-ai-cli --project P external-location --library libc --label printf
```

### create-block

Create a new memory block (initialized or uninitialized).

```bash
ghidra-ai-cli --project P create-block heap 0x100000 4096
ghidra-ai-cli --project P create-block bss 0x200000 1024 --type uninitialized
ghidra-ai-cli --project P create-block data 0x300000 64 --fill "00 00 00 00"
```

### force-decompile

Force a fresh decompilation, bypassing cached results.

```bash
ghidra-ai-cli --project P force-decompile main
```

### create-category / list-categories / move-to-category / clone-type / import-types

Data type category management and GDT import.

```bash
ghidra-ai-cli --project P create-category /my_types
ghidra-ai-cli --project P list-categories
ghidra-ai-cli --project P move-to-category MyStruct /my_types
ghidra-ai-cli --project P clone-type MyStruct MyStructCopy
ghidra-ai-cli --project P import-types /path/to/jni_all.gdt
```

### control-flow

Analyze a function's control flow complexity (basic blocks, branches, calls, cyclomatic complexity).

```bash
ghidra-ai-cli --project P control-flow main
```

### jump-targets

Get jump/branch targets within a function.

```bash
ghidra-ai-cli --project P jump-targets main
```

### inspect-mem

Inspect memory content with hex dump and automatic string detection.

```bash
ghidra-ai-cli --project P inspect-mem 0x401000
ghidra-ai-cli --project P inspect-mem 0x401000 --length 256 --no-strings
```

### array-bounds

Detect array/table size from context at an address.

```bash
ghidra-ai-cli --project P array-bounds 0x402000
```

### functions-enhanced

Enhanced function listing with sorting and filtering by name, size, or address.

```bash
ghidra-ai-cli --project P functions-enhanced
ghidra-ai-cli --project P functions-enhanced --sort size --limit 20
ghidra-ai-cli --project P functions-enhanced --filter crypto
```

### rename-at / rename-global

Rename a function by address, or a global variable/symbol.

```bash
ghidra-ai-cli --project P rename-at 0x401000 decrypt_aes
ghidra-ai-cli --project P rename-global 0x402000 g_config
```

### search-types

Search data types by name substring.

```bash
ghidra-ai-cli --project P search-types ELF
ghidra-ai-cli --project P search-types int --limit 20
```

### suggest-fields

Suggest field names for a struct based on type and offset heuristics.

```bash
ghidra-ai-cli --project P suggest-fields MyStruct
```

### field-access

Get struct field access context — cross-references to a struct address at a given offset.

```bash
ghidra-ai-cli --project P field-access 0x402000
ghidra-ai-cli --project P field-access 0x402000 --field-offset 8 --examples 10
```

## Phase 9 — Dataflow, Audit, and Advanced Search

### dataflow

Analyze dataflow for a function — trace how data moves through parameters, locals, and return values.

```bash
ghidra-ai-cli --project P dataflow main
ghidra-ai-cli --project P dataflow 0x401000
```

### language-metadata

Get program language metadata — processor, endianness, address size, and language description.

```bash
ghidra-ai-cli --project P language-metadata
```

### find-by-string

Find functions that reference a given string literal. Searches defined strings and returns the functions containing cross-references to matching string addresses.

```bash
ghidra-ai-cli --project P find-by-string "password"
ghidra-ai-cli --project P find-by-string "error" --limit 20
```

### rename-external

Rename an external location (imported symbol). Use `--library` to disambiguate when the same label appears in multiple libraries.

```bash
ghidra-ai-cli --project P rename-external printf my_printf
ghidra-ai-cli --project P rename-external open my_open --library libc.so
```

### set-var-storage

Set the storage location of a function variable (parameter or local). Allows remapping a variable to a specific register or stack offset.

```bash
ghidra-ai-cli --project P set-var-storage main argc RDI
ghidra-ai-cli --project P set-var-storage main local_var "Stack:0x8"
```

### batch-rename-components

Batch rename function components (parameters, locals) in a single transaction. Accepts a JSON array of old/new name pairs.

```bash
ghidra-ai-cli --project P batch-rename-components main '[{"old_name":"iVar1","new_name":"count"},{"old_name":"param_1","new_name":"key"}]'
```

### search-by-tag

Search functions by tag name. Returns functions that have the specified tag applied.

```bash
ghidra-ai-cli --project P search-by-tag CRYPTO
ghidra-ai-cli --project P search-by-tag CRYPTO --limit 20
```

### search-functions-advanced

Enhanced function search with multiple filter criteria — name substring, tag, return type. Combine filters for precise results.

```bash
ghidra-ai-cli --project P search-functions-advanced --name decrypt
ghidra-ai-cli --project P search-functions-advanced --tag CRYPTO --limit 20
ghidra-ai-cli --project P search-functions-advanced --return-type int --name init
ghidra-ai-cli --project P search-functions-advanced --name handle --tag CRYPTO --return-type void*
```

### full-call-graph

Generate the full program call graph — all caller/callee relationships across every function. Use `--limit` to cap output size for large binaries.

```bash
ghidra-ai-cli --project P full-call-graph
ghidra-ai-cli --project P full-call-graph --limit 500
```

### api-chains

Find all call chains leading to a specified API (imported function). Traces callers recursively up the call graph.

```bash
ghidra-ai-cli --project P api-chains printf
ghidra-ai-cli --project P api-chains malloc --limit 50
```

### audit-global

Audit a global variable — show its address, size, type, cross-references (reads and writes), and surrounding context.

```bash
ghidra-ai-cli --project P audit-global 0x402000
```

### audit-globals

Audit all global variables referenced within a function. Lists each global with its access type (read/write) and context.

```bash
ghidra-ai-cli --project P audit-globals main
ghidra-ai-cli --project P audit-globals 0x401000
```

### fn-call-graph

Get the call graph for a single function — both callers (who calls it) and callees (what it calls) in one view.

```bash
ghidra-ai-cli --project P fn-call-graph main
ghidra-ai-cli --project P fn-call-graph 0x401000
```

### embed-field

Embed a field into an existing struct at a specified offset. Unlike `struct-add-field` which appends, `embed-field` inserts at an explicit offset, filling any gap with undefined padding if needed.

```bash
ghidra-ai-cli --project P embed-field MyStruct flags int
ghidra-ai-cli --project P embed-field MyStruct flags int --offset 16
```

### recreate-struct

Create a new struct definition from raw data at an address. Ghidra auto-detects field boundaries based on the data layout at the given address.

```bash
ghidra-ai-cli --project P recreate-struct 0x402000 ConfigStruct 32
```

### data-by-xrefs

List data items sorted by cross-reference count — discover the most-referenced global variables and data structures.

```bash
ghidra-ai-cli --project P data-by-xrefs
ghidra-ai-cli --project P data-by-xrefs --limit 50
ghidra-ai-cli --project P data-by-xrefs --min-refs 3 --limit 100
```

## Phase 10 — Data Region Analysis, Classification, and Batch Operations

### analyze-region

Analyze a memory region for structure, patterns, and potential pointers.

```bash
ghidra-ai-cli --project P analyze-region 0x402000
ghidra-ai-cli --project P analyze-region 0x402000 --length 512
```

### struct-field-usage

Analyze how struct fields are accessed (access count per field via xrefs).

```bash
ghidra-ai-cli --project P struct-field-usage MyStruct
```

### classify-data

Classify data at an address using heuristics (string, pointer, array, struct candidate).

```bash
ghidra-ai-cli --project P classify-data 0x403000
ghidra-ai-cli --project P classify-data 0x403000 --length 128
```

### find-undocumented

Find functions referencing a string that lack documentation/comments.

```bash
ghidra-ai-cli --project P find-undocumented "password"
ghidra-ai-cli --project P find-undocumented "error" --limit 100
```

### bulk-hashes

Get body hashes for multiple functions in one round-trip.

```bash
ghidra-ai-cli --project P bulk-hashes '["main","decrypt","encrypt"]'
```

### bulk-xrefs

Get cross-references for multiple addresses in one round-trip.

```bash
ghidra-ai-cli --project P bulk-xrefs '["0x401000","0x402000","0x403000"]'
ghidra-ai-cli --project P bulk-xrefs '["0x401000"]' --limit 20
```

### resolve-duplicate-type

Resolve a duplicate/conflicting data type.

```bash
ghidra-ai-cli --project P resolve-duplicate-type MyStruct
ghidra-ai-cli --project P resolve-duplicate-type MyStruct --strategy rename_old
```

### set-global

Set a global variable — apply a data type, write hex bytes, and/or create a label at an address.

```bash
ghidra-ai-cli --project P set-global 0x402000 --data-type int --name g_count
ghidra-ai-cli --project P set-global 0x402000 --value "01 00 00 00" --name g_flag
ghidra-ai-cli --project P set-global 0x402000 --data-type "int[10]"
```

### emulate-batch

Batch emulate multiple functions (lightweight emulation per target).

```bash
ghidra-ai-cli --project P emulate-batch '["hash_sha256","hash_md5"]'
ghidra-ai-cli --project P emulate-batch '["func1","func2"]' --max-steps 5000
```

## Phase 11 — Android Security Analysis (Original Capabilities)

### find-thunks

Find all thunk (jump-stub/trampoline) functions and resolve their targets.

```bash
ghidra-ai-cli --project P find-thunks
ghidra-ai-cli --project P find-thunks --limit 500
```

### find-vtables

Find C++ vtable candidates (pointer arrays where >50% of entries are function pointers).

```bash
ghidra-ai-cli --project P find-vtables
ghidra-ai-cli --project P find-vtables --limit 200
```

### find-switch-tables

Find switch/jump table patterns (computed indirect jumps referencing data arrays).

```bash
ghidra-ai-cli --project P find-switch-tables
ghidra-ai-cli --project P find-switch-tables --limit 50
```

### crypto-imports

Identify cryptographic library imports by name pattern (hash, AES, RSA, TLS, HMAC, RNG, etc.).

```bash
ghidra-ai-cli --project P crypto-imports
```

## Phase 10: Bethington Gap Closure (21 new commands)

### doc-analysis

Composite analysis for RE documentation workflow. Combines decompilation,
callees, callers, classification, and completeness scoring into a single result.

```bash
ghidra-ai-cli --project P doc-analysis main
ghidra-ai-cli --project P doc-analysis 0x401000
```

### fn-complete

Comprehensive single-call function analysis with configurable includes.

```bash
ghidra-ai-cli --project P fn-complete main
ghidra-ai-cli --project P fn-complete main --completeness
ghidra-ai-cli --project P fn-complete 0x401000 --no-disasm --no-xrefs
```

### fn-completeness

Check function documentation completeness (undefined vars, naming issues, missing comments).

```bash
ghidra-ai-cli --project P fn-completeness FUN_001234
ghidra-ai-cli --project P fn-completeness main
```

### apply-doc

Apply documentation from source function to target (copy plate comment + variable names/types).

```bash
ghidra-ai-cli --project P apply-doc real_func FUN_005678
```

### batch-completeness

Batch analyze documentation completeness for multiple functions.

```bash
ghidra-ai-cli --project P batch-completeness '["main","FUN_001","FUN_002"]'
```

### string-anchor-report

Report strings and their FUN_* anchor functions (find documentation targets).

```bash
ghidra-ai-cli --project P string-anchor-report
ghidra-ai-cli --project P string-anchor-report --limit 50
```

### fuzzy-match

Cross-binary fuzzy function matching via mnemonic histogram + body hash.

```bash
ghidra-ai-cli --project P fuzzy-match '[{"name":"foo","body_hash":"abc123"}]'
ghidra-ai-cli --project P fuzzy-match '[{"name":"bar","mnemonic_histogram":{"MOV":10,"CALL":3}}]' --threshold 0.8
```

### doc-compare

Compare documented vs undocumented function counts in the program.

```bash
ghidra-ai-cli --project P doc-compare
```

### create-tag

Create a program-wide function tag definition.

```bash
ghidra-ai-cli --project P create-tag malware --comment "suspicious function"
```

### delete-tag

Delete a program-wide function tag definition (detaches from all functions).

```bash
ghidra-ai-cli --project P delete-tag old_tag
```

### disasm-fn

Get full assembly listing of a function (unlike `disassemble` which operates at address).

```bash
ghidra-ai-cli --project P disasm-fn main
ghidra-ai-cli --project P disasm-fn 0x401000
```

### fuzzy-similar

Find functions similar to a target using fuzzy mnemonic + call-graph matching.

```bash
ghidra-ai-cli --project P fuzzy-similar main --threshold 0.75 --limit 15
```

### fn-xrefs

Get all cross-references to a function (call refs + data refs).

```bash
ghidra-ai-cli --project P fn-xrefs main
ghidra-ai-cli --project P fn-xrefs 0x401000 --limit 50
```

### list-tags

List all program-wide function tag definitions.

```bash
ghidra-ai-cli --project P list-tags
ghidra-ai-cli --project P list-tags --limit 200
```

### merge-doc

Merge documentation between function pairs.

```bash
ghidra-ai-cli --project P merge-doc '[{"source":"real_func","target":"FUN_001"}]'
```

### set-param-type

Set the data type of a function parameter.

```bash
ghidra-ai-cli --project P set-param-type main param1 int
ghidra-ai-cli --project P set-param-type 0x401000 this "MyClass *"
```

### set-vars

Batch set variable types and names atomically.

```bash
ghidra-ai-cli --project P set-vars main '{"local_8":{"name":"dwFlags","type":"uint"}}'
```

### archive-ingest-fn (GUI only)

Import documentation for a function from a JSON archive payload.

```bash
ghidra-ai-cli --gui --project P archive-ingest-fn FUN_001 '{"name":"real_func","plate_comment":"..."}'
```

### archive-ingest-prog (GUI only)

Import documentation for an entire program from a JSON archive.

```bash
ghidra-ai-cli --gui --project P archive-ingest-prog '[{"address":"0x401000","name":"main","plate_comment":"..."}]'
```

### prompt-policy (GUI only)

Get or set the prompt policy for write operations.

```bash
ghidra-ai-cli --gui --project P prompt-policy
ghidra-ai-cli --gui --project P prompt-policy --mode allow
```

### run-inline (GUI only)

Execute inline Ghidra script code. DANGEROUS — requires `GHIDRA_AI_ALLOW_SCRIPTS=1`.

```bash
ghidra-ai-cli --gui --project P run-inline 'println("hello");'
```

## Phase 11: Mrphrazer Gap Closure (27 new commands)

### basic-blocks

List basic blocks in a function with address ranges and sizes.

```bash
ghidra-ai-cli --project P basic-blocks main
```

### cfg-edges

List control-flow edges (from→to pairs) for a function.

```bash
ghidra-ai-cli --project P cfg-edges main
```

### callgraph-paths

Find call paths between two functions.

```bash
ghidra-ai-cli --project P callgraph-paths main target_fn --max-depth 5 --max-paths 10
```

### search-text

Search for text in strings, labels, and comments.

```bash
ghidra-ai-cli --project P search-text "password" --search-in strings --max-results 50
ghidra-ai-cli --project P search-text "error" --case-sensitive
```

### search-constants

Search for numeric constants in instruction operands.

```bash
ghidra-ai-cli --project P search-constants --hex 0xDEADBEEF
ghidra-ai-cli --project P search-constants --value 42 --max-results 100
```

### type-define

Define a new data type from a C declaration string.

```bash
ghidra-ai-cli --project P type-define 'struct Foo { int x; int y; };'
```

### type-parse

Parse a C declaration and return type info (no side effects).

```bash
ghidra-ai-cli --project P type-parse 'struct Bar { char* name; };'
```

### decomp-override-get

Get the current decompiler override for a function.

```bash
ghidra-ai-cli --project P decomp-override-get main
```

### decomp-override-set

Set decompiler override (signature, calling convention).

```bash
ghidra-ai-cli --project P decomp-override-set main --calling-convention __stdcall --return-type int --param-types '["int","char*"]' --param-names '["argc","argv"]'
```

### trace-type-forward

Trace a type forward from a variable through assignments.

```bash
ghidra-ai-cli --project P trace-type-forward main input_buf
```

### trace-type-backward

Trace a type backward from a variable to its sources.

```bash
ghidra-ai-cli --project P trace-type-backward main result
```

### analysis-options

List all available analysis options/analyzers.

```bash
ghidra-ai-cli --project P analysis-options
```

### analysis-option-get

Get current analysis option settings.

```bash
ghidra-ai-cli --project P analysis-option-get --analyzer DecompilerParameterID
```

### analysis-option-set

Enable or disable an analysis option.

```bash
ghidra-ai-cli --project P analysis-option-set DecompilerParameterID true
```

### struct-bitfield-add

Add a bitfield to a structure data type.

```bash
ghidra-ai-cli --project P struct-bitfield-add --struct MyStruct --field-name flags --bit-offset 4 --bit-size 3 --base-type uint
```

### struct-fill-from-decompiler

Fill a structure with fields derived from decompiler output.

```bash
ghidra-ai-cli --project P struct-fill-from-decompiler --struct MyStruct --target init_struct --variable ctx
```

### fn-body-set

Set the body (address range) of a function.

```bash
ghidra-ai-cli --project P fn-body-set main 0x401000 0x4010FF
```

### fn-return-type

Set the return type of a function.

```bash
ghidra-ai-cli --project P fn-return-type main int
```

### param-add

Add a parameter to a function.

```bash
ghidra-ai-cli --project P param-add main count --type int
```

### param-remove

Remove a parameter from a function.

```bash
ghidra-ai-cli --project P param-remove main --name count
ghidra-ai-cli --project P param-remove main --ordinal 2
```

### var-comment

Set a comment on a variable in a function.

```bash
ghidra-ai-cli --project P var-comment main buf "input buffer"
```

### stackframe-vars

List all variables in a function's stack frame.

```bash
ghidra-ai-cli --project P stackframe-vars main
```

### stackframe-var-create

Create a new variable in a function's stack frame.

```bash
ghidra-ai-cli --project P stackframe-var-create main local_var --type int --stack-offset -8
```

### stackframe-var-clear

Remove all user-defined variables from a function's stack frame.

```bash
ghidra-ai-cli --project P stackframe-var-clear main
```

### patch-nop

NOP out instruction(s) at a given address.

```bash
ghidra-ai-cli --project P patch-nop 0x401000 --length 4
```

### patch-branch-invert

Invert a conditional branch instruction.

```bash
ghidra-ai-cli --project P patch-branch-invert 0x401005
```

### memory-write

Write raw bytes to memory at a given address (hex string).

```bash
ghidra-ai-cli --project P memory-write 0x401000 90909090
```

## Phase 12: Vendor Full Coverage (4 new commands)

### fn-calling-convention

Set the calling convention of a function.

```bash
ghidra-ai-cli --project P fn-calling-convention main __stdcall
```

### search-pcode

Search for pcode operations matching a query string.

```bash
ghidra-ai-cli --project P search-pcode "CALL" --target main --limit 50
ghidra-ai-cli --project P search-pcode "INT_ADD" --case-sensitive
```

### fn-flags

Set function flags (varargs, inline, noreturn, custom_storage).

```bash
ghidra-ai-cli --project P fn-flags main --noreturn true --varargs true
ghidra-ai-cli --project P fn-flags main --inline false
```

### fn-thunk

Set or clear the thunk target of a function.

```bash
ghidra-ai-cli --project P fn-thunk thunk_func --thunk-target real_func
ghidra-ai-cli --project P fn-thunk thunk_func  # clear thunk
```

## Phase 13: 13bm + themixednuts Capability Absorption (18 new commands)

### binary-info

Show binary metadata: format, image base, processor, sections, entry points.

```bash
ghidra-ai-cli --project P binary-info
ghidra-ai-cli --project P binary-info --kind pe   # alias get_pe_info
ghidra-ai-cli --project P binary-info --kind elf  # alias get_elf_info
```

### detect-security-mitigations

Detect NX, ASLR/PIE, stack canaries, FORTIFY_SOURCE, RELRO and score the binary.

```bash
ghidra-ai-cli --project P detect-security-mitigations
```

### find-dynamic-api

Find GetProcAddress/dlsym/LoadLibrary calls and resolved names from the decompiler.

```bash
ghidra-ai-cli --project P find-dynamic-api
```

### find-format-string-vulns

Find printf/sprintf/snprintf calls with non-literal format args (confidence-ranked).

```bash
ghidra-ai-cli --project P find-format-string-vulns
```

### find-rop-gadgets

Find ret / jmp-reg / call-reg ROP gadgets in executable memory.

```bash
ghidra-ai-cli --project P find-rop-gadgets --max-length 8 --types ret,jmp
ghidra-ai-cli --project P find-rop-gadgets  # defaults: length 5, all types
```

### identify-user-input

Find calls to scanf/read/recv/ReadFile etc. and their callers.

```bash
ghidra-ai-cli --project P identify-user-input
```

### detect-cff

Heuristically detect OLLVM-style control-flow flattening (dispatcher/convergence).

```bash
ghidra-ai-cli --project P detect-cff main
ghidra-ai-cli --project P detect-cff 0x401000
```

### mark-coverage

Mark addresses as covered code with bookmarks.

```bash
ghidra-ai-cli --project P mark-coverage 0x1000 0x2000 0x3000 --bookmark-type Fuzz
```

### set-mem-perms

Set a memory block's read/write/execute/volatile permissions.

```bash
ghidra-ai-cli --project P set-mem-perms 0x400000 --read true --write false --execute true
```

### set-namespace

Move a function into a (possibly nested `::`-separated) namespace.

```bash
ghidra-ai-cli --project P set-namespace 0x401000 Outer::Inner --type class
ghidra-ai-cli --project P set-namespace 0x401000 MyLib --type library --structure MyClass
```

### rtti-analysis

Analyze a Microsoft RTTI structure (Complete Object Locator / Class Hierarchy). PE only.

```bash
ghidra-ai-cli --project P rtti-analysis 0x401000
ghidra-ai-cli --project P rtti-analysis 0x402000 --from-vtable  # read COL from vtable[-1]
```

### demangle

Demangle a C++ mangled symbol (MSVC or Itanium).

```bash
ghidra-ai-cli --project P demangle "_Z3fooi"
ghidra-ai-cli --project P demangle "?foo@@YAXH@Z"
```

### apply-vtable

Walk a function-pointer vtable, define pointer slots, create target functions.

```bash
ghidra-ai-cli --project P apply-vtable 0x402000 --max-slots 64
```

### map-data-type

Apply a data type to memory and return structured field values.

```bash
ghidra-ai-cli --project P map-data-type 0x403000 MyStruct --max-fields 32
```

### inspect-refs

Inspect references TO and FROM an address (combined xref view).

```bash
ghidra-ai-cli --project P inspect-refs 0x404000
```

### undo-redo

Undo/redo program changes or list history.

```bash
ghidra-ai-cli --project P undo-redo history
ghidra-ai-cli --project P undo-redo undo
ghidra-ai-cli --project P undo-redo redo
```

### version-tracking

Version tracking over VT sessions in the active project — full match lifecycle (read + mutation).
Write operations run inside a VT-session-scoped transaction (`VTSessionDB.startTransaction`/
`endTransaction`) and save the session on success.

```bash
# Read
ghidra-ai-cli --project P version-tracking list_sessions
ghidra-ai-cli --project P version-tracking session_info --session /vt/sample.vt
ghidra-ai-cli --project P version-tracking list_matches --session /vt/sample.vt --status ACCEPTED --limit 50
ghidra-ai-cli --project P version-tracking list_correlators

# Match mutation (accept/reject/clear a single match by source+dest address)
ghidra-ai-cli --project P version-tracking accept --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
ghidra-ai-cli --project P version-tracking reject --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
ghidra-ai-cli --project P version-tracking clear --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000

# Bulk by thresholds
ghidra-ai-cli --project P version-tracking accept_bulk --session /vt/sample.vt --min-similarity 0.9
ghidra-ai-cli --project P version-tracking reject_bulk --session /vt/sample.vt --min-confidence 0.8

# Run a correlator over the session's source/dest programs
ghidra-ai-cli --project P version-tracking run_correlator --session /vt/sample.vt --correlator exact_instructions

# Markup (apply only to ACCEPTED matches)
ghidra-ai-cli --project P version-tracking list_markup --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
ghidra-ai-cli --project P version-tracking apply_markup --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000 --markup-types function_name,comment_eol
ghidra-ai-cli --project P version-tracking apply_all_markup --session /vt/sample.vt --min-similarity 0.9 --apply-action REPLACE
ghidra-ai-cli --project P version-tracking unapply_markup --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
```

Operations: `list_sessions` \| `session_info` \| `accept` \| `reject` \| `clear` \| `accept_bulk` \|
`reject_bulk` \| `list_matches` \| `list_correlators` \| `run_correlator` \| `list_markup` \|
`apply_markup` \| `apply_all_markup` \| `unapply_markup`.

## Phase 14: mrphrazer Unique Capability Absorption (13 new commands)

Structured decompiler output, equate CRUD, and external-manager write ops — re-implemented from
`vendor/mrphrazer-ghidra-headless-mcp/` against our TCP/JSON protocol.

### decomp-ast / decomp-tokens / decomp-high-summary

Structured decompiler output for a function (richer than the text `decompile` command).

```bash
ghidra-ai-cli --project P decomp-ast 0x401000          # Clang AST tree
ghidra-ai-cli --project P decomp-tokens main            # C-code token markup tree
ghidra-ai-cli --project P decomp-high-summary 0x401000  # HighFunction symbols/blocks/jump tables
```

### list-equates / delete-equate / clear-equates-range

Equate CRUD (we previously only had `set-equate`).

```bash
ghidra-ai-cli --project P list-equates
ghidra-ai-cli --project P list-equates --name O_RDONLY
ghidra-ai-cli --project P list-equates --address 0x401000 --operand-index 1
ghidra-ai-cli --project P delete-equate O_RDONLY
ghidra-ai-cli --project P delete-equate O_RDONLY --address 0x401000 --operand-index 0
ghidra-ai-cli --project P clear-equates-range 0x401000 --end 0x402000
ghidra-ai-cli --project P clear-equates-range 0x401000 --length 256
```

### create-external-library / set-external-library-path / create-external-location / create-external-function

External-manager write ops (we previously only had list/get/rename external locations).

```bash
ghidra-ai-cli --project P create-external-library libc.so
ghidra-ai-cli --project P set-external-library-path libc.so /lib/libc.so.6
ghidra-ai-cli --project P create-external-location libc.so --label printf
ghidra-ai-cli --project P create-external-location libc.so --label printf --address 0x0
ghidra-ai-cli --project P create-external-function libc.so printf
```

### list-external-entrypoints / add-external-entrypoint / remove-external-entrypoint

External entry-point set management.

```bash
ghidra-ai-cli --project P list-external-entrypoints
ghidra-ai-cli --project P add-external-entrypoint 0x401000
ghidra-ai-cli --project P remove-external-entrypoint 0x401000
```

## Phase 14b: Async Analysis Tasks (4 new commands)

Submit a background auto-analysis job, then poll for completion and fetch the result. Only useful in
server/session mode where the bridge JVM persists across commands (managed/one-shot mode exits per
command — there is no time to poll).

### task-analysis-update / task-status / task-result / task-cancel

```bash
# Start a persistent server first
ghidra-ai-cli --project P server start

# Submit a background analysis job → returns task_id + initial status
ghidra-ai-cli --project P task-analysis-update
ghidra-ai-cli --project P task-analysis-update --force   # re-analyze everything

# Poll status until terminal (completed/failed/cancelled)
ghidra-ai-cli --project P task-status <task_id>

# Fetch the result once terminal
ghidra-ai-cli --project P task-result <task_id>

# Cancel a running job (cancels the analysis monitor)
ghidra-ai-cli --project P task-cancel <task_id>
```

## Phase 14d: Project-Level Version Control (1 new command, 8 operations)

Ghidra DomainFile checkin/checkout lifecycle, absorbed from bethington/ghidra-mcp. These are
`DomainFile` / `ProjectData` / `RepositoryAdapter` calls — they work on a local non-shared project
(server-side queries gracefully return null) and on a shared project they reach the bound Ghidra
Server. No external Ghidra Server is spawned by the CLI.

### version-control

```bash
# File VC status (versioned / checked-out / hijacked / version / shared)
ghidra-ai-cli --project P version-control file_vc_info --path /prog.gpr

# Full file record (content_type / latest_version / checkout_status) + folder browsing
ghidra-ai-cli --project P version-control file_info --path /prog.gpr
ghidra-ai-cli --project P version-control list_files --folder /

# Checkout / checkin / undo
ghidra-ai-cli --project P version-control checkout_file --path /prog.gpr --exclusive
ghidra-ai-cli --project P version-control checkin_file --path /prog.gpr --comment "rename main"
ghidra-ai-cli --project P version-control undo_checkout --path /prog.gpr --keep-copy

# Put a file under version control
ghidra-ai-cli --project P version-control add_to_version_control --path /notes.txt --comment "add notes"

# History & active checkouts (folder is recursive, defaults to /)
ghidra-ai-cli --project P version-control get_version_history --path /prog.gpr
ghidra-ai-cli --project P version-control get_checkouts --folder /sub

# Forcibly terminate server-side checkouts on a file (shared projects only)
ghidra-ai-cli --project P version-control terminate_checkout --path /prog.gpr
```

Operations: `file_vc_info` | `file_info` | `list_files` | `checkout_file` | `checkin_file` |
`undo_checkout` | `add_to_version_control` | `get_version_history` | `get_checkouts` |
`terminate_checkout`.

## Phase 14e: Headless Script Execution (1 new command, 2 operations)

Absorbs mrphrazer's `eval_code` and lifts the GUI-only `run_ghidra_script`/`run_script_inline`
into the headless core via the `run_script` action. Requires `GHIDRA_AI_ALLOW_SCRIPTS=1` on the
host (arbitrary code execution in the Ghidra JVM — opt-in, never on by default).

### script

```bash
# Run a named script already on the Ghidra script source path
ghidra-ai-cli --project P script run --name MyScript.java

# Run inline Java (wrapped in a GhidraScript run() skeleton automatically)
ghidra-ai-cli --project P script eval --code 'println(currentProgram.getName())'

# Run inline Python (.py needs PyGhidra/Jython installed in this Ghidra)
ghidra-ai-cli --project P script eval --lang py --code 'print(currentProgram.getName())'
```

Operations: `run` (alias `run_named`) | `eval` (alias `run_inline`).

`.java` always works (Java provider ships in Base); `.py` works only when PyGhidra/Jython is
installed (script providers are discovered at runtime via `ClassSearcher`, so absence is a clean
`no_provider` error, not a compile dependency). Builds a headless `GhidraState` (`tool=null`,
bound program/project) and drives `GhidraScript.execute(state, ScriptControls)`, capturing
stdout/stderr. mrphrazer's Python `eval` returns an expression value; Java `run()` is void, so
inline Java returns stdout + `ran:true` (the faithful exec-mode equivalent — surface a result via
stdout).

## Phase 14f: Ghidra Server Management (1 new command, 12 operations)

Absorbs bethington's `server_*` admin subset that truly requires a connected Ghidra Server via the
`ghidra_server` action. We connect to a remote server the user runs (never spawn one) via
`ClientUtil.getRepositoryServer(host, port)`.

### ghidra-server

```bash
# Connect (host/port/user/password fall back to GHIDRA_SERVER_* env vars on the host)
ghidra-ai-cli --project P ghidra-server connect --host srv --port 13100 --user alice --password pw
ghidra-ai-cli --project P ghidra-server status
ghidra-ai-cli --project P ghidra-server disconnect

# Repositories
ghidra-ai-cli --project P ghidra-server list_repositories
ghidra-ai-cli --project P ghidra-server create_repository --name newrepo

# Server-side file browsing / history / checkouts
ghidra-ai-cli --project P ghidra-server list_repository_files --repository rep --path /
ghidra-ai-cli --project P ghidra-server get_repository_file --repository rep --path /prog.gpr
ghidra-ai-cli --project P ghidra-server get_version_history --repository rep --path /prog.gpr
ghidra-ai-cli --project P ghidra-server get_checkouts --repository rep --path /prog.gpr

# Admin
ghidra-ai-cli --project P ghidra-server terminate_checkout --repository rep --path /prog.gpr --checkout-id 12345
ghidra-ai-cli --project P ghidra-server list_server_users
ghidra-ai-cli --project P ghidra-server set_user_permissions --repository rep --target-user bob --access-level 2
```

Operations: `connect` | `disconnect` | `status` | `list_repositories` | `create_repository` |
`list_repository_files` | `get_repository_file` | `get_version_history` | `get_checkouts` |
`terminate_checkout` | `list_server_users` | `set_user_permissions`.

Access levels for `set_user_permissions`: 0=no_access, 1=readonly, 2=read_write, 3=admin. The
connection username is `--user`; the user whose permissions are set is `--target-user` (kept
distinct to avoid collision). The server connection + repo adapters are cached on the core for the
JVM lifetime (server/session mode) so repeated ops reuse the connection.

## Phase 14g: Debugger — live target via an external service (1 new command, 30 semantic ops + `proxy`)

**Goal:** absorb the last two vendor residuals — bethington's `debugger/*` and themixednuts's
debugger surface. Both require a **live target backend** owned by a debugger service speaking
Ghidra's TraceRmi protocol. We **do not implement a backend**; we **proxy** to an external
debugger HTTP service the user runs over JDK `HttpURLConnection`. The default service is
bethington's `python -m debugger` on `:8099` (`GHIDRA_DEBUGGER_URL`, default
`http://127.0.0.1:8099`). That service owns the live target; the service's JSON reply is forwarded
verbatim in the `reply` field. If the service isn't running you get a `debugger_not_running`
error.

### debugger

```bash
# Point at the debugger HTTP service you run (bethington's `python -m debugger` on :8099 by default)
export GHIDRA_DEBUGGER_URL=http://127.0.0.1:8099

# Attach to a live target, then read its state
ghidra-ai-cli --project P debugger attach --target notepad.exe
ghidra-ai-cli --project P debugger status
ghidra-ai-cli --project P debugger modules
ghidra-ai-cli --project P debugger registers

# Breakpoints + control flow
ghidra-ai-cli --project P debugger set_breakpoint --field ghidra_address=0x401000 --field module=test.dll --field type=exec
ghidra-ai-cli --project P debugger list_breakpoints
ghidra-ai-cli --project P debugger remove_breakpoint --breakpoint-id bp_1
ghidra-ai-cli --project P debugger continue
ghidra-ai-cli --project P debugger step_into --count 1

# Memory / stack / args
ghidra-ai-cli --project P debugger read_memory --field address=0x10000 --field size=32
ghidra-ai-cli --project P debugger stack_trace --depth 16
ghidra-ai-cli --project P debugger read_args --field count=4

# Tracing + memory watching (returns trace_id/watch_id for later *_log/*_stop calls)
ghidra-ai-cli --project P debugger trace_function --field address=0x401000
ghidra-ai-cli --project P debugger trace_log --field trace_id=t_1 --field last_n=50
ghidra-ai-cli --project P debugger trace_stop --field trace_id=t_1
ghidra-ai-cli --project P debugger trace_list
ghidra-ai-cli --project P debugger watch_memory --field address=0x10000 --field size=4
ghidra-ai-cli --project P debugger watch_log --field watch_id=w_1 --field last_n=20
ghidra-ai-cli --project P debugger watch_stop --field watch_id=w_1

# Ordinal resolution + module sync
ghidra-ai-cli --project P debugger resolve_ordinal --field dll=test.dll --field ordinal=42
ghidra-ai-cli --project P debugger sync_modules

# Generic proxy for the larger themixednuts debugger surface
ghidra-ai-cli --project P debugger proxy --method POST --path /debugger/custom --field foo=bar
ghidra-ai-cli --project P debugger proxy --method GET --path /debugger/something --field q=42
```

Operations: `attach` | `detach` | `status` | `modules` | `sync_modules` | `resolve_ordinal` |
`set_breakpoint` | `remove_breakpoint` | `list_breakpoints` | `continue` (`go`) | `resume` |
`interrupt` | `step_into` | `step_over` | `step_out` | `traces` | `launch` | `launch_offers` |
`registers` | `read_memory` | `stack_trace` | `read_args` | `trace_function` | `trace_stop` |
`trace_log` | `trace_list` | `watch_memory` | `watch_stop` | `watch_log` | `dynamic_to_static` |
`static_to_dynamic` | `proxy`.

Semantic ops map to fixed REST paths; `--field k=v` (repeatable) populates the request body for
body-bearing ops and the query string for `resolve_ordinal`/`stack_trace`/`read_args`/`trace_log`/
`watch_log`. `proxy` is the escape hatch: forward an arbitrary `--method`/`--path` with a
`--field`-merged body. `--target`/`--count`/`--depth`/`--breakpoint-id` are dedicated scalar flags
for the common ops. Absorbs bethington `debugger/*` + themixednuts debugger.

---

## Phase 14h — residual vendor capabilities + project lifecycle

A final sweep added nine actions plus five `version_control` operations + one
`ghidra_server` operation. All pure Program-API / headless-reachable.

### version-control (project lifecycle operations)

```bash
ghidra-ai-cli --project P version-control project_info
ghidra-ai-cli --project P version-control create_folder --name subdir --parent-path /parent
ghidra-ai-cli --project P version-control delete_file --path /prog.gpr
ghidra-ai-cli --project P version-control move_file --path /a/prog.gpr --dest-path /b
ghidra-ai-cli --project P version-control move_folder --path /a/sub --dest-path /b
```

Operations: `project_info` | `create_folder` (`--name`, `--parent-path` default `/`) |
`delete_file` (`--path`) | `move_file` (`--path`, `--dest-path`) | `move_folder` (`--path`,
`--dest-path`). Backed by `DomainFolder.createFolder`/`DomainFile.delete`/`DomainFile.moveTo`/
`DomainFolder.moveTo` via `project.getProjectData()`. Absorbs bethington `createFolder`/
`deleteFile`/`moveFile`/`moveFolder`/`getProjectInfo`.

### source-map

```bash
ghidra-ai-cli --project P source-map list
ghidra-ai-cli --project P source-map list_files
ghidra-ai-cli --project P source-map add --path src/main.c --line-number 42 --base-address 0x401000 --length 1
ghidra-ai-cli --project P source-map remove --min-line 1 --max-line 100
ghidra-ai-cli --project P source-map remove_file --path src/main.c
```

Operations: `list` (default) | `list_files` | `add` | `remove` | `remove_file`. Backed by
`program.getSourceFileManager()`. Absorbs mrphrazer `source_map_*`.

### relocation

```bash
ghidra-ai-cli --project P relocation list --limit 50
ghidra-ai-cli --project P relocation at --address 0x401000
ghidra-ai-cli --project P relocation add --address 0x401000 --status APPLIED --type 6 --value 0x5000 --byte-length 4 --symbol-name foo
```

Operations: `list` (default) | `at` | `add`. Backed by `program.getRelocationTable()`;
`Relocation.Status.valueOf(status.toUpperCase())` for `--status`. Absorbs mrphrazer `relocation_*`.

### tag-stats

```bash
ghidra-ai-cli --project P tag-stats
```

No arguments. `FunctionTagManager.getAllFunctionTags()` → per-tag function counts, sorted by
name. Absorbs mrphrazer `tag_stats`.

### pe-optional-header

```bash
ghidra-ai-cli --project P pe-optional-header
```

No arguments. Enumerates `program.getOptionsNames()` and returns every option tree whose name
contains `pe`/`optional`/`header` (no hardcoded tree/key names). Absorbs themixednuts
`get_pe_optional_header`.

### symbol-convert

```bash
ghidra-ai-cli --project P symbol-convert convert_to_class --name MyNs --namespace /parent
ghidra-ai-cli --project P symbol-convert convert_to_namespace --name MyNs --namespace /parent
```

Operations: `convert_to_class` (default) | `convert_to_namespace`. `--namespace` resolves the
parent via `NamespaceUtils.getNamespaceByPath`. `convert_to_namespace` *creates* the namespace
(Ghidra has no `convertClassToNamespace`). Absorbs themixednuts `convertToClass`/
`convertToNamespace`.

### configure-analyzer

```bash
ghidra-ai-cli --project P configure-analyzer list
ghidra-ai-cli --project P configure-analyzer enable --name "Decompiler Switch Analysis"
ghidra-ai-cli --project P configure-analyzer disable --name "Decompiler Switch Analysis"
```

Operations: `list` (default) | `enable` | `disable`. Operates on
`program.getOptions(Program.ANALYSIS_PROPERTIES)` ("Analyzers"). Absorbs bethington
`configureAnalyzer`.

### batch-variable-types

```bash
ghidra-ai-cli --project P batch-variable-types --function main --field buf=char[32] --field len=int
```

`--function` selects the function; `--field name=type` (repeatable) builds the variable→type
map. Each type is resolved and applied via `HighFunctionDBUtil.updateDBVariable` under one write
transaction. Returns `typed`/`failed`/`errors`. Absorbs bethington `setVariables` batch form.

### batch-apply-documentation

```bash
ghidra-ai-cli --project P batch-apply-documentation 0x401000 --name do_thing --plate-comment "entry" --pre-comment "pre" --eol-comment "eol" --post-comment "post" --signature "int do_thing(char *buf, int len)"
```

Positional `target` (address or function name); optional `--name`/`--plate-comment`/
`--pre-comment`/`--eol-comment`/`--post-comment`/`--signature`. Applies name + comments at each
CodeUnit slot + an optional `ApplyFunctionSignatureCmd` in one transaction. Absorbs bethington
`applyFunctionDocumentation`.

### reference-create

```bash
ghidra-ai-cli --project P reference-create memory 0x401000 --to 0x402000 --type CALL --operand-index 0
ghidra-ai-cli --project P reference-create stack 0x401000 --stack-offset 0x8 --type READ
ghidra-ai-cli --project P reference-create register 0x401000 --register RAX --type DATA
ghidra-ai-cli --project P reference-create external 0x401000 --library kernel32.dll --label ExitProcess --external-address 0x0 --type CALL
```

Operations: `memory` (default) | `stack` | `register` | `external`. Positional `from` address.
`memory` → `ReferenceManager.addMemoryReference(from,to,type,source,opIndex)`; `stack` →
`addStackReference(from,opIndex,stackOffset,type,source)`; `register` → `addRegisterReference`
(register resolved by `Language.getRegister(name)`); `external` →
`addExternalReference(from,library,label,extAddr,source,opIndex,type)`. `--type` ∈
DATA/CALL/JUMP/READ/WRITE (default DATA); `--operand-index` default 0; `--source-type` default
USER_DEFINED. Absorbs mrphrazer `reference_create_external`/`reference_create_register`/
`reference_create_stack` (the memory case was already covered by `add-ref`/`add_memory_reference`).

### project-management

```bash
ghidra-ai-cli --project P project-management list --search-dir /home/me
ghidra-ai-cli --project P project-management create --parent-dir /tmp --name myproj
ghidra-ai-cli --project P project-management delete --path /tmp/myproj.gpr
```

Operations: `list` (default) | `create` | `delete`. `list` scans `--search-dir` (default `$HOME`,
recursive up to depth 3) for `.gpr` files. `create` uses `GhidraProject.createProject(parentDir,
name, false)`. `delete` uses `ProjectLocator` to remove the marker file + project dir recursively.
Absorbs bethington `/list_projects`, `/create_project`, `/delete_project` (HeadlessProgramProvider
path — pure file-system, no GUI). To open a *secondary* project and load programs from it without
restarting the JVM, use `host-lifecycle`.

### host-lifecycle

```bash
ghidra-ai-cli --project P host-lifecycle status
ghidra-ai-cli --project P host-lifecycle open_project --path /tmp/other.gpr
ghidra-ai-cli --project P host-lifecycle load_program_from_project --path /sub/prog
ghidra-ai-cli --project P host-lifecycle close_project
ghidra-ai-cli --project P host-lifecycle exit_ghidra
```

Operations: `status` (default) | `open_project` | `close_project` |
`load_program_from_project` | `exit_ghidra`. Absorbs bethington `/open_project`,
`/close_project`, `/load_program_from_project`, `/exit_ghidra` (headless GhidraProject API).
`open_project` opens a *secondary* `GhidraProject` (`.gpr` file or dir, `restore=true`) distinct
from the bridge's bound `--project` — the bound program is never replaced. `load_program_from_project`
returns a read-only `getImmutableDomainObject` snapshot of another binary's metadata
(name/language_id/image_base/function_count); on a path miss it lists up to 50 available program
paths. `exit_ghidra` responds then force-exits the JVM on a 500 ms delay (vs `shutdown` which lets
analyzeHeadless save first). GUI-only tool-lifecycle counterparts (`running-tools`,
`launch-codebrowser`) are listed under GUI mode.

### ghidra-server (extension)

`ghidra_server` gained a `terminate_all_checkouts` operation (`--repository`, `--path` optional)
that recursively walks `RepositoryAdapter` folders and terminates all server-side checkouts.
Mirrors bethington `GhidraServerManager.terminateCheckoutsRecursive`.

### Phase 14i — GUI tool lifecycle (GUI-only)

```bash
ghidra-ai-cli --gui --project P running-tools
ghidra-ai-cli --gui --project P launch-codebrowser /sub/prog
ghidra-ai-cli --gui --project P launch-codebrowser
```

`running-tools` lists all running tools in the GUI project (`ToolManager.getRunningTools`), marking
which host a `ProgramManager` (i.e. are CodeBrowsers). `launch-codebrowser` reuses an existing
CodeBrowser (opening the program at `path` in it via `ProgramManager.openProgram` +
`setCurrentProgram`) or spawns a new one via `ToolServices.launchDefaultTool`. Absorbs bethington
`/tool/running_tools` and `/tool/launch_codebrowser`. GUI mode only.

---

Action totals after Phase 14i: **266 shared headless (incl. 2 system) + 27 GUI-only = 293 total.**
All three vendored reference projects remain fully absorbed with no deliberate exclusions;
Phase 14i closed the last six bethington endpoints that Phase 14h had set aside.
