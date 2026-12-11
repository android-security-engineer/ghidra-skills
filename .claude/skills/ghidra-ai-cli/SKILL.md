---
name: ghidra-ai-cli
version: 2.0.0
description: >
    Use ghidra-ai-cli for reverse engineering tasks: binary analysis, decompilation,
    function inspection, cross-reference analysis, pattern discovery, and type system
    management. Activate when the user requests:
    - Binary analysis or reverse engineering
    - Decompilation or disassembly
    - Function listing, inspection, or renaming
    - Cross-reference or call graph analysis
    - String or byte pattern searches
    - Memory layout analysis
    - Ghidra project management
    - Type management (structs, enums, typedefs)
    - Import/export analysis
    - Persistent server mode for fast iterative analysis
    - Multi-APK analysis with session isolation
tags: [reverse-engineering, ghidra, binary-analysis, decompiler, security, malware-analysis]
---

# ghidra-ai-cli Agent Reference

AI-oriented CLI for Ghidra reverse engineering. Binary name: `ghidra-ai-cli`.

## Installation

Install the prebuilt package from GitHub Releases (see the dedicated
`ghidra-ai-install` skill for full options):

```bash
curl -fsSL https://raw.githubusercontent.com/android-security-engineer/ghidra-skills/master/scripts/install.sh | bash
# GUI plugin too (headed mode):
GHIDRA_INSTALL_DIR=/opt/ghidra INSTALL_PLUGIN=1 bash install.sh
```

## Architecture

```
# Managed mode (default, per-command JVM)
ghidra-ai-cli ──TCP──► GhidraCliBridge.java (per-command Ghidra JVM)

# Server mode (persistent JVM, sub-second commands)
ghidra-ai-cli ──TCP──► GhidraCliBridge.java (persistent Ghidra JVM)

# Multi-APK mode (isolated sessions, each with own persistent JVM)
ghidra-ai-cli session create ──TCP──► GhidraCliBridge.java (per-APK Ghidra JVM)

# Optional no-TCP one-shot (opt-in: --oneshot-script / GHIDRA_AI_ONESHOT_SCRIPT=1)
ghidra-ai-cli --oneshot-script ──► analyzeHeadless ──► GhidraAiCli.java (per-command Ghidra JVM)

# GUI (headed) mode — connects to running Ghidra GUI extension, no JVM launch
ghidra-ai-cli --gui ──TCP──► GhidraAiGuiPlugin.java (ProgramPlugin inside Ghidra GUI)
```

- **Direct API access**: the bridge/host calls the Ghidra API directly
- **Managed mode (default)**: each command spins up a fresh `analyzeHeadless` TCP bridge (~10-30s startup)
- **Server mode**: persistent TCP bridge, sub-second command response
- **Session mode**: multiple APKs analyzed simultaneously with full process isolation
- **One-shot mode (opt-in)**: skips TCP entirely — each command runs `GhidraAiCli.java`, which
  delegates to the same `CliCommandCore` as the bridge (identical action coverage)
- **GUI (headed) mode**: connects to the `GhidraAiGuiPlugin` running inside Ghidra's CodeBrowser.
  All 266 shared actions work identically (delegated to `CliCommandCore`). 27 additional GUI-only
  actions (cursor, selection, navigation, program lifecycle, project management, scripting,
  function documentation, archive ingest, prompt policy, inline scripts) are available that require a live GUI.

## Prerequisites

- **Ghidra 11.0+** installed with `GHIDRA_INSTALL_DIR` set
- **Java 17+** (required by Ghidra)

## Quick Start

```bash
# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# One-shot mode (auto-starts JVM per command)
ghidra-ai-cli --project myproject summary
ghidra-ai-cli --project myproject decompile main

# Server mode (start once, reuse for all commands)
ghidra-ai-cli --project myproject server start
ghidra-ai-cli --server 127.0.0.1:PORT --project myproject summary
ghidra-ai-cli --server 127.0.0.1:PORT --project myproject decompile main

# Multi-APK session mode
ghidra-ai-cli session create --name app1 --binary /path/to/app1.apk
ghidra-ai-cli session create --name app2 --binary /path/to/app2.apk
ghidra-ai-cli --session app1 decompile main
ghidra-ai-cli --session app2 decompile onCreate

# GUI (headed) mode — connect to GhidraAiGuiPlugin running in Ghidra GUI
ghidra-ai-cli --gui --project myproject summary
ghidra-ai-cli --gui --project myproject current-address
ghidra-ai-cli --gui --project myproject goto 0x00401000
```

## Command Reference

### Program Overview

```bash
ghidra-ai-cli --project P summary              # Program summary (name, language, entry, counts)
```

### Function Operations

```bash
ghidra-ai-cli --project P functions             # List all functions
ghidra-ai-cli --project P functions --limit 50  # Limit results
ghidra-ai-cli --project P functions --offset 10 # Pagination
ghidra-ai-cli --project P decompile main        # Decompile function by name
ghidra-ai-cli --project P decompile 0x401000    # Decompile function by address
ghidra-ai-cli --project P disasm 0x401000        # Disassemble at address
ghidra-ai-cli --project P disasm 0x401000 --count 50  # More instructions
ghidra-ai-cli --project P search-functions init  # Find functions by name substring
ghidra-ai-cli --project P variables main          # List a function's params + locals
ghidra-ai-cli --project P pcode main              # Dump decompiler P-code ops
ghidra-ai-cli --project P pcode main --limit 200
ghidra-ai-cli --project P function-count          # Number of defined functions
ghidra-ai-cli --project P create-function 0x401000  # Create a function at an address
ghidra-ai-cli --project P delete-function main     # Delete a function
ghidra-ai-cli --project P function-signature main  # Get function signature details
ghidra-ai-cli --project P function-at 0x401000     # Function at or containing address
ghidra-ai-cli --project P function-hash main       # Function body hash and size
ghidra-ai-cli --project P function-labels main     # Labels within function body
```

### Write Operations

```bash
# Rename a function
ghidra-ai-cli --project P rename main new_main

# Set a function signature/prototype
ghidra-ai-cli --project P set-prototype main "int main(int argc, char **argv)"

# Rename a decompiler local/parameter inside a function
ghidra-ai-cli --project P rename-variable main iVar1 count

# Set a decompiler variable's data type
ghidra-ai-cli --project P set-variable-type main iVar1 uint

# Mark a function non-returning (or clear with --returning)
ghidra-ai-cli --project P set-no-return abort
ghidra-ai-cli --project P set-no-return abort --returning

# Labels
ghidra-ai-cli --project P create-label 0x401000 loop_start
ghidra-ai-cli --project P rename-label 0x401000 loop_start main_loop
ghidra-ai-cli --project P delete-label 0x401000 main_loop

# Image base
ghidra-ai-cli --project P set-image-base 0x00400000

# Memory references
ghidra-ai-cli --project P add-ref 0x401000 0x402000        # Add memory reference
ghidra-ai-cli --project P add-ref 0x401000 0x402000 --type CALL  # As call reference
ghidra-ai-cli --project P remove-ref 0x401000 0x402000     # Remove memory reference

# Flow overrides
ghidra-ai-cli --project P clear-flow-override 0x401000     # Clear flow override on instruction

# Rename the function at an address, or create a label if there's no function
ghidra-ai-cli --project P rename-or-label 0x401000 handler

# Rename the data symbol at an address
ghidra-ai-cli --project P rename-data 0x402000 g_config

# Add comments
ghidra-ai-cli --project P set-comment 0x401000 plate "Entry point of main"
ghidra-ai-cli --project P set-comment 0x401100 eol "Buffer overflow here"

# Remove comments
ghidra-ai-cli --project P remove-comment 0x401000 plate

# Define data types
ghidra-ai-cli --project P define-struct MyStruct --fields '[{"name":"x","type":"int"},{"name":"y","type":"float"}]'
ghidra-ai-cli --project P struct-add-field MyStruct z double       # append a field
ghidra-ai-cli --project P struct-add-field MyStruct flags int --offset 16
ghidra-ai-cli --project P struct-modify-field MyStruct x --new-type uint --new-name count
ghidra-ai-cli --project P struct-modify-field MyStruct offset:8 --new-type char
ghidra-ai-cli --project P struct-remove-field MyStruct flags
ghidra-ai-cli --project P struct-resize MyStruct 32
ghidra-ai-cli --project P define-enum Color --values '[{"name":"RED","value":0},{"name":"GREEN","value":1}]'
ghidra-ai-cli --project P define-typedef HANDLE void*
ghidra-ai-cli --project P define-union U --fields '[{"name":"a","type":"int"},{"name":"b","type":"float"}]'
ghidra-ai-cli --project P define-array int 16          # create int[16]
ghidra-ai-cli --project P define-pointer char          # create char *
ghidra-ai-cli --project P delete-type OldType
ghidra-ai-cli --project P apply-type 0x403000 MyStruct       # apply a type at an address
ghidra-ai-cli --project P apply-type 0x403000 MyStruct --no-clear

# Define data at address
ghidra-ai-cli --project P define-data 0x401000 int

# Bookmarks
ghidra-ai-cli --project P set-bookmark 0x401000 --category Analysis --comment "review this"

# Rename an external location/import
ghidra-ai-cli --project P rename-external malloc my_malloc
ghidra-ai-cli --project P rename-external malloc my_malloc --library libc

# Set a variable's storage location
ghidra-ai-cli --project P set-var-storage main param1 "stack:0x8"

# Batch rename function parameters/locals
ghidra-ai-cli --project P batch-rename-components main '[{"old":"param_1","new":"argc"},{"old":"local_1","new":"buf"}]'

# Embed/replace a struct field
ghidra-ai-cli --project P embed-field MyStruct flags int
ghidra-ai-cli --project P embed-field MyStruct flags int --offset 16

# Create a struct from data at an address and apply it
ghidra-ai-cli --project P recreate-struct 0x402000 Header 24

# Persist edits (write ops auto-save by default)
ghidra-ai-cli --project P save
```

### Enumeration & Listings

```bash
ghidra-ai-cli --project P namespaces            # Non-global namespaces
ghidra-ai-cli --project P classes               # Class namespaces
ghidra-ai-cli --project P globals               # Global data symbols
ghidra-ai-cli --project P globals --filter g_    # Filter by name substring
ghidra-ai-cli --project P data-items            # Defined data items
ghidra-ai-cli --project P struct-layout MyStruct # Struct field layout
ghidra-ai-cli --project P type-size int          # Type size & alignment
ghidra-ai-cli --project P enum-values Color      # Enum name/value pairs
ghidra-ai-cli --project P metadata              # Format, hashes, language, image base
ghidra-ai-cli --project P entry-points          # External entry points
ghidra-ai-cli --project P bookmarks             # List bookmarks
```

### Security Analysis

```bash
# Scan memory for well-known crypto constants (SHA-256/MD5/SHA-1/CRC32/TEA)
ghidra-ai-cli --project P detect-crypto
ghidra-ai-cli --project P detect-crypto --limit 200

# Flag imported APIs by malware-behavior category (injection/persistence/networking/...)
ghidra-ai-cli --project P detect-malware

# Anti-debug / anti-VM / timing indicators (imports, VM strings, RDTSC sites)
ghidra-ai-cli --project P anti-analysis

# Extract IOCs (URLs, IPs, emails, Windows paths, registry keys) from strings with context
ghidra-ai-cli --project P extract-iocs
ghidra-ai-cli --project P extract-iocs --limit 500

# Binary metadata (format, image base, processor, sections, entry points)
ghidra-ai-cli --project P binary-info
ghidra-ai-cli --project P binary-info --kind pe    # alias get_pe_info
ghidra-ai-cli --project P binary-info --kind elf   # alias get_elf_info

# Detect security mitigations (NX, ASLR/PIE, canary, FORTIFY_SOURCE, RELRO) + score
ghidra-ai-cli --project P detect-security-mitigations

# Find dynamic API resolution (GetProcAddress/dlsym/LoadLibrary) + resolved names
ghidra-ai-cli --project P find-dynamic-api

# Find potential format-string vulnerabilities (non-literal format args, confidence-ranked)
ghidra-ai-cli --project P find-format-string-vulns

# Find ROP gadgets (ret / jmp reg / call reg) in executable memory
ghidra-ai-cli --project P find-rop-gadgets --max-length 8 --types ret,jmp

# Identify user input source functions (scanf/read/recv/ReadFile) + callers
ghidra-ai-cli --project P identify-user-input

# Detect OLLVM-style control-flow flattening (dispatcher + convergence heuristics)
ghidra-ai-cli --project P detect-cff main
```

### Android / JNI Analysis (read-only)

```bash
# Enumerate statically-named JNI exports (Java_* demangled to class/method) + JNI_OnLoad/OnUnload
ghidra-ai-cli --project P jni-functions
ghidra-ai-cli --project P jni-functions --limit 100

# Find RegisterNatives call sites — native methods registered dynamically (not Java_*-named)
ghidra-ai-cli --project P register-natives

# Recover inline/stack strings built from scalar immediates across consecutive instructions
ghidra-ai-cli --project P stack-strings
ghidra-ai-cli --project P stack-strings --min-length 6 --limit 200
```

### Structural Analysis & Similarity (read-only)

```bash
ghidra-ai-cli --project P call-graph --limit 1000     # function→callees adjacency list
ghidra-ai-cli --project P dead-code                   # functions with no callers/refs
ghidra-ai-cli --project P code-gaps --min-gap 4       # uncovered regions in executable memory
ghidra-ai-cli --project P next-undefined --start 0x401000

# Compare functions
ghidra-ai-cli --project P diff-functions main init    # Jaccard similarity + unique lines
ghidra-ai-cli --project P similar-functions main --threshold 0.9 --limit 10
```

### C++ RTTI & Cross-Reference Inspection (read-only)

```bash
# Demangle a C++ symbol (MSVC or Itanium)
ghidra-ai-cli --project P demangle "_Z3fooi"
ghidra-ai-cli --project P demangle "?foo@@YAXH@Z"

# Analyze a Microsoft RTTI structure (RTTI4→3→1 fallback). PE only.
ghidra-ai-cli --project P rtti-analysis 0x401000
ghidra-ai-cli --project P rtti-analysis 0x402000 --from-vtable  # read COL from vtable[-1]

# Combined references-to and references-from view for an address
ghidra-ai-cli --project P inspect-refs 0x404000
```

### Audit

```bash
ghidra-ai-cli --project P audit-global 0x402000         # Audit a global variable (symbol, type, all references)
ghidra-ai-cli --project P audit-globals main             # Audit all global variable accesses within a function
ghidra-ai-cli --project P data-by-xrefs                  # List data items sorted by cross-reference count
ghidra-ai-cli --project P data-by-xrefs --limit 50 --min-refs 3
```

### Data Region & Classification Analysis

```bash
ghidra-ai-cli --project P analyze-region 0x402000          # Analyze a memory region for structure/patterns
ghidra-ai-cli --project P analyze-region 0x402000 --length 512
ghidra-ai-cli --project P struct-field-usage MyStruct       # Analyze struct field access patterns
ghidra-ai-cli --project P classify-data 0x403000            # Classify data (string/pointer/array/struct)
ghidra-ai-cli --project P find-undocumented "password"      # Find undocumented functions referencing a string
```

### Batch Operations (Advanced)

```bash
ghidra-ai-cli --project P bulk-hashes '["main","decrypt"]' # Get body hashes for multiple functions
ghidra-ai-cli --project P bulk-xrefs '["0x401000","0x402000"]'  # Get xrefs for multiple addresses
ghidra-ai-cli --project P emulate-batch '["hash_sha256","hash_md5"]'  # Batch emulate functions
```

### Data Type Conflict Resolution & Global Writes

```bash
ghidra-ai-cli --project P resolve-duplicate-type MyStruct   # Resolve duplicate type (default: keep_newest)
ghidra-ai-cli --project P resolve-duplicate-type MyStruct --strategy rename_old
ghidra-ai-cli --project P set-global 0x402000               # Set a global variable
ghidra-ai-cli --project P set-global 0x402000 --data-type int --name g_count
ghidra-ai-cli --project P set-global 0x402000 --value "01 00 00 00" --name g_flag
```

### Android Security Analysis (Original Capabilities)

```bash
ghidra-ai-cli --project P find-thunks                # Find thunk (jump-stub/trampoline) functions
ghidra-ai-cli --project P find-vtables                # Find C++ vtable candidates
ghidra-ai-cli --project P find-switch-tables           # Find switch/jump table patterns
ghidra-ai-cli --project P crypto-imports               # Identify crypto library imports by name
```

### Emulation & Utilities

```bash
# Drive the p-code emulator; you supply registers (incl. SP/args), stop, step budget, reads
ghidra-ai-cli --project P emulate 0x401000 \
  --stop 0x401050 --max-steps 5000 \
  --registers '{"RDI":"0x10","RSP":"0x7fffff00"}' --read RAX,RDX

# Convert an integer between bases / signed-unsigned (no program needed)
ghidra-ai-cli --project P convert-number 0xdeadbeef --bits 32

# Function tags (organize/triage functions)
ghidra-ai-cli --project P function-tags main
ghidra-ai-cli --project P add-function-tag main CRYPTO
ghidra-ai-cli --project P remove-function-tag main CRYPTO

# Delete bookmark(s) at an address
ghidra-ai-cli --project P delete-bookmark 0x401000
ghidra-ai-cli --project P delete-bookmark 0x401000 --category Analysis
```

### Patching & Code Manipulation

```bash
# Overwrite raw bytes (e.g. NOP out a call) — hex, spaces optional
ghidra-ai-cli --project P patch-bytes 0x401000 "90 90 90 90 90"

# Assemble an instruction and patch it in
ghidra-ai-cli --project P assemble 0x401000 "MOV EAX,0x1"

# Force disassembly / clear code so an address can be redefined
ghidra-ai-cli --project P disassemble-at 0x401000
ghidra-ai-cli --project P clear-code 0x401000 --length 16

# Attach a named constant (equate) to an operand; read a defined data item
ghidra-ai-cli --project P set-equate 0x401000 O_RDONLY 0 --op-index 1
ghidra-ai-cli --project P get-data 0x402000

# Mark code coverage with bookmarks
ghidra-ai-cli --project P mark-coverage 0x1000 0x2000 --bookmark-type Fuzz

# Set a memory block's r/w/x/volatile permissions
ghidra-ai-cli --project P set-mem-perms 0x400000 --read true --execute true

# Move a function into a (nested ::) namespace; optionally relocate a structure
ghidra-ai-cli --project P set-namespace 0x401000 Outer::Inner --type class

# Walk a function-pointer vtable, define pointer slots, create target functions
ghidra-ai-cli --project P apply-vtable 0x402000 --max-slots 64

# Apply a data type to memory and return structured field values
ghidra-ai-cli --project P map-data-type 0x403000 MyStruct --max-fields 32
```

### Analysis & Dataflow

```bash
ghidra-ai-cli --project P dataflow main             # Analyze dataflow for a function (variable reads/writes)
ghidra-ai-cli --project P language-metadata          # Program language metadata (ISA, endianness, registers)
ghidra-ai-cli --project P api-chains malloc          # Find callers of an API/import (call chain analysis)
```

### Analysis Lifecycle

```bash
ghidra-ai-cli --project P analyze               # Run Ghidra auto-analysis
ghidra-ai-cli --project P analyze --force        # Re-analyze the whole program
```

### Project State & Version Tracking

```bash
# Undo / redo program changes, or list the undo/redo history
ghidra-ai-cli --project P undo-redo history
ghidra-ai-cli --project P undo-redo undo
ghidra-ai-cli --project P undo-redo redo

# Version tracking (cross-binary function matching) over VT sessions in the active project
ghidra-ai-cli --project P version-tracking list_sessions
ghidra-ai-cli --project P version-tracking session_info --session /vt/sample.vt

# Match mutation (write ops use a VT-session transaction, then save the session)
ghidra-ai-cli --project P version-tracking accept --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
ghidra-ai-cli --project P version-tracking reject --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
ghidra-ai-cli --project P version-tracking clear --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
ghidra-ai-cli --project P version-tracking accept_bulk --session /vt/sample.vt --min-similarity 0.9
ghidra-ai-cli --project P version-tracking reject_bulk --session /vt/sample.vt --min-confidence 0.8

# Match listing & correlators
ghidra-ai-cli --project P version-tracking list_matches --session /vt/sample.vt --status ACCEPTED --limit 50
ghidra-ai-cli --project P version-tracking list_correlators
ghidra-ai-cli --project P version-tracking run_correlator --session /vt/sample.vt --correlator exact_instructions

# Markup (apply only to ACCEPTED matches)
ghidra-ai-cli --project P version-tracking list_markup --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
ghidra-ai-cli --project P version-tracking apply_markup --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000 --markup-types function_name,comment_eol
ghidra-ai-cli --project P version-tracking apply_all_markup --session /vt/sample.vt --min-similarity 0.9 --apply-action REPLACE
ghidra-ai-cli --project P version-tracking unapply_markup --session /vt/sample.vt --source-address 0x401000 --destination-address 0x1000
```

### Project-Level Version Control (Ghidra DomainFile checkin/checkout)

```bash
# File VC status (versioned/checked-out/hijacked/version/shared)
ghidra-ai-cli --project P version-control file_vc_info --path /prog.gpr

# Browse project folders (files with VC metadata + sub-folders)
ghidra-ai-cli --project P version-control list_files --folder /
ghidra-ai-cli --project P version-control file_info --path /prog.gpr

# Checkout / checkin / undo
ghidra-ai-cli --project P version-control checkout_file --path /prog.gpr --exclusive
ghidra-ai-cli --project P version-control checkin_file --path /prog.gpr --comment "rename main"
ghidra-ai-cli --project P version-control undo_checkout --path /prog.gpr --keep-copy

# Put a new file under version control
ghidra-ai-cli --project P version-control add_to_version_control --path /notes.txt --comment "add notes"

# History & active checkouts (folder is recursive, defaults to /)
ghidra-ai-cli --project P version-control get_version_history --path /prog.gpr
ghidra-ai-cli --project P version-control get_checkouts --folder /sub

# Forcibly terminate server-side checkouts on a file (shared projects only)
ghidra-ai-cli --project P version-control terminate_checkout --path /prog.gpr
```

### Script Execution (Phase 14e — headless, requires GHIDRA_AI_ALLOW_SCRIPTS=1)

```bash
# Run a named script already on the Ghidra script source path
ghidra-ai-cli --project P script run --name MyScript.java

# Run inline Java code (wrapped in a GhidraScript run() skeleton automatically)
ghidra-ai-cli --project P script eval --code 'println(currentProgram.getName())'

# Run inline Python (.py needs PyGhidra/Jython installed in this Ghidra)
ghidra-ai-cli --project P script eval --lang py --code 'print(currentProgram.getName())'
```

`script` drives the `run_script` action headlessly: it builds a `GhidraState` from the bound
program/project and compiles+runs the code via `GhidraScript.execute`, capturing `stdout`/`stderr`.
`.java` always works; `.py` works only when PyGhidra/Jython is installed (else `no_provider`).
Arbitrary code execution — gated by `GHIDRA_AI_ALLOW_SCRIPTS=1`, never on by default.

### Ghidra Server Management (Phase 14f — connect to a remote Ghidra Server)

```bash
# Connect (host/port/user/password fall back to GHIDRA_SERVER_* env vars on the host)
ghidra-ai-cli --project P ghidra-server connect --host srv --port 13100 --user alice --password pw

# List / create repositories on the connected server
ghidra-ai-cli --project P ghidra-server list_repositories
ghidra-ai-cli --project P ghidra-server create_repository --name newrepo

# Browse a server-side repository + file metadata / version history / checkouts
ghidra-ai-cli --project P ghidra-server list_repository_files --repository rep --path /
ghidra-ai-cli --project P ghidra-server get_version_history --repository rep --path /prog.gpr
ghidra-ai-cli --project P ghidra-server get_checkouts --repository rep --path /prog.gpr

# Admin: terminate a checkout / list users / set a user's access level
ghidra-ai-cli --project P ghidra-server terminate_checkout --repository rep --path /prog.gpr --checkout-id 12345
ghidra-ai-cli --project P ghidra-server list_server_users
ghidra-ai-cli --project P ghidra-server set_user_permissions --repository rep --target-user bob --access-level 2
```

`ghidra-server` connects to a **remote** Ghidra Server the user runs (we never spawn one) via
`ClientUtil.getRepositoryServer(host, port)`. The connection + repo adapters are cached for the JVM
lifetime (server/session mode) so repeated ops reuse the connection. Access levels: 0=no_access,
1=readonly, 2=read_write, 3=admin.

### Debugger — live target via an external service (Phase 14g — proxy, not a backend)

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
ghidra-ai-cli --project P debugger watch_memory --field address=0x10000 --field size=4
ghidra-ai-cli --project P debugger watch_log --field watch_id=w_1 --field last_n=20
ghidra-ai-cli --project P debugger watch_stop --field watch_id=w_1

# Generic proxy for the larger themixednuts debugger surface
ghidra-ai-cli --project P debugger proxy --method POST --path /debugger/custom --field foo=bar
ghidra-ai-cli --project P debugger proxy --method GET --path /debugger/something --field q=42
```

`debugger` **does not implement a debugger backend** — it forwards over JDK `HttpURLConnection`
to an external debugger HTTP service the user runs (`GHIDRA_DEBUGGER_URL`, default
`http://127.0.0.1:8099`). That service owns the live target session and speaks Ghidra's TraceRmi
internally. 30 semantic operations map to bethington's REST paths; `proxy` forwards an arbitrary
`method`/`path`/`--field`-merged body for the broader themixednuts surface. The service's JSON reply
is forwarded verbatim. If the service isn't running you get a `debugger_not_running` error.

### Project Lifecycle, Source Maps, Relocations, Tag Stats, PE Headers, Namespace Conversion, Analyzer Config

A residual-vendor sweep (Phases 14h + 14i) added ten shared actions plus five `version-control`
operations, plus GUI-only tool-lifecycle commands:

```bash
# Project lifecycle (version-control operations) — folder/file CRUD + project info
ghidra-ai-cli --project P version-control project_info
ghidra-ai-cli --project P version-control create_folder --name subdir --parent-path /parent
ghidra-ai-cli --project P version-control delete_file --path /prog.gpr
ghidra-ai-cli --project P version-control move_file --path /a/prog.gpr --dest-path /b
ghidra-ai-cli --project P version-control move_folder --path /a/sub --dest-path /b

# Source map entries (mrphrazer source_map_*)
ghidra-ai-cli --project P source-map list
ghidra-ai-cli --project P source-map add --path src/main.c --line-number 42 --base-address 0x401000

# Relocation table (mrphrazer relocation_*)
ghidra-ai-cli --project P relocation list --limit 50
ghidra-ai-cli --project P relocation at --address 0x401000

# Function-tag statistics (mrphrazer tag_stats)
ghidra-ai-cli --project P tag-stats

# PE optional-header fields (themixednuts get_pe_optional_header) — enumerates option trees
ghidra-ai-cli --project P pe-optional-header

# Namespace <-> class conversion (themixednuts convertToClass/convertToNamespace)
ghidra-ai-cli --project P symbol-convert convert_to_class --name MyNs
ghidra-ai-cli --project P symbol-convert convert_to_namespace --name MyNs --namespace /parent

# Analyzer enable/disable (bethington configureAnalyzer)
ghidra-ai-cli --project P configure-analyzer list
ghidra-ai-cli --project P configure-analyzer disable --name "Decompiler Switch Analysis"

# Batch variable typing + batch apply documentation (bethington)
ghidra-ai-cli --project P batch-variable-types --function main --field buf=char[32] --field len=int
ghidra-ai-cli --project P batch-apply-documentation 0x401000 --name do_thing --plate-comment "entry" --signature "int do_thing(char *buf, int len)"

# Unified reference creation — memory/stack/register/external (mrphrazer reference_create_*)
ghidra-ai-cli --project P reference-create memory 0x401000 --to 0x402000 --type CALL
ghidra-ai-cli --project P reference-create stack 0x401000 --stack-offset 0x8 --type READ
ghidra-ai-cli --project P reference-create register 0x401000 --register RAX
ghidra-ai-cli --project P reference-create external 0x401000 --library kernel32.dll --label ExitProcess --external-address 0x0
```

`symbol_convert convert_to_namespace` *creates* the namespace (Ghidra has no
`convertClassToNamespace`) — the caller is responsible for member migration. `batch-variable-types`
and `batch-apply-documentation` each run in a single transaction.

```bash
# Project management (list/create/delete .gpr projects on disk) — bethington headless
ghidra-ai-cli --project P project-management list --search-dir /home/me
ghidra-ai-cli --project P project-management create --parent-dir /tmp --name myproj
ghidra-ai-cli --project P project-management delete --path /tmp/myproj.gpr
```

`project-management` only lists/creates/deletes `.gpr` project files on disk. To open a
*secondary* project and inspect programs from it without restarting the JVM, use `host-lifecycle`:

```bash
# Host / secondary-project lifecycle — bethington open_project / load_program_from_project / exit_ghidra
ghidra-ai-cli --project P host-lifecycle open_project --path /tmp/other.gpr
ghidra-ai-cli --project P host-lifecycle load_program_from_project --path /sub/prog   # read-only snapshot
ghidra-ai-cli --project P host-lifecycle close_project
ghidra-ai-cli --project P host-lifecycle exit_ghidra   # force-exit JVM (vs shutdown which saves first)
```

`open_project` opens a secondary `GhidraProject` without replacing the bound `--project`;
`load_program_from_project` returns a read-only snapshot of another binary's metadata
(name/language/image_base/function_count).

### Structured Decompiler Output & Low-Level Symbol Inspection

```bash
# Clang AST tree of a function (richer than text decompile — type/text/address per node)
ghidra-ai-cli --project P decomp-ast 0x401000
# C-code token markup tree
ghidra-ai-cli --project P decomp-tokens main
# HighFunction summary: local/global HighSymbols, basic-block count, jump tables
ghidra-ai-cli --project P decomp-high-summary 0x401000
```

### Equates & External Symbols (CRUD)

```bash
# List equates (all, by name, or by address + operand index)
ghidra-ai-cli --project P list-equates
ghidra-ai-cli --project P list-equates --name O_RDONLY
ghidra-ai-cli --project P list-equates --address 0x401000 --operand-index 1
# Delete an equate (or just one address reference)
ghidra-ai-cli --project P delete-equate O_RDONLY
ghidra-ai-cli --project P delete-equate O_RDONLY --address 0x401000 --operand-index 0
# Clear all equate references in an address range
ghidra-ai-cli --project P clear-equates-range 0x401000 --end 0x402000

# External libraries / locations / functions / entry points
ghidra-ai-cli --project P create-external-library libc.so
ghidra-ai-cli --project P set-external-library-path libc.so /lib/libc.so.6
ghidra-ai-cli --project P create-external-location libc.so --label printf
ghidra-ai-cli --project P create-external-function libc.so printf
ghidra-ai-cli --project P list-external-entrypoints
ghidra-ai-cli --project P add-external-entrypoint 0x401000
ghidra-ai-cli --project P remove-external-entrypoint 0x401000
```

### Async Analysis Tasks (server/session mode)

Submit a background auto-analysis job, then poll for completion and fetch the result. Only useful in
server/session mode where the bridge JVM persists across commands.

```bash
# Start a persistent server first (managed/one-shot mode exits per command — no time to poll)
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

### Batch Operations (one transaction / round-trip)

```bash
ghidra-ai-cli --project P batch-decompile main onCreate 0x401000
ghidra-ai-cli --project P batch-set-comments '[{"address":"0x401000","comment_type":"eol","text":"loop"}]'
ghidra-ai-cli --project P batch-rename-variables main '[{"old_name":"iVar1","new_name":"count"}]'
ghidra-ai-cli --project P batch-create-labels '[{"address":"0x401000","name":"entry"}]'
ghidra-ai-cli --project P batch-add-tags suspicious --targets main decrypt AES
ghidra-ai-cli --project P batch-delete-labels '[{"address":"0x401000","name":"old_label"}]'
ghidra-ai-cli --project P batch-remove-tags obsolete --targets main helper
```

### Search Operations

```bash
# Search for byte patterns (supports wildcards with ??)
ghidra-ai-cli --project P search-bytes "48 8b 05 ?? ?? ?? ??"
ghidra-ai-cli --project P search-bytes "E8 ?? ?? ?? ??" --limit 50

# Search strings by regex
ghidra-ai-cli --project P search-strings "password|secret|key"
ghidra-ai-cli --project P search-strings "error|fail" --limit 50

# Search instructions by regex
ghidra-ai-cli --project P search-instructions "CALL|JMP" --limit 50

# Find functions referencing a string containing the query
ghidra-ai-cli --project P find-by-string "password"
ghidra-ai-cli --project P find-by-string "error" --limit 20

# Search functions by tag name
ghidra-ai-cli --project P search-by-tag CRYPTO
ghidra-ai-cli --project P search-by-tag CRYPTO --limit 10

# Enhanced function search with multiple filters
ghidra-ai-cli --project P search-functions-advanced --name decrypt --limit 20
ghidra-ai-cli --project P search-functions-advanced --tag CRYPTO --return-type int --limit 10
```

### Program Context & Validation

```bash
ghidra-ai-cli --project P analysis-status           # Is auto-analysis running?
ghidra-ai-cli --project P list-analyzers            # All analyzers and their status
ghidra-ai-cli --project P list-calling-conventions  # Available calling conventions
ghidra-ai-cli --project P list-class-members MyClass  # Members of a class/namespace
ghidra-ai-cli --project P list-external-locations   # External locations (imports by library)
ghidra-ai-cli --project P list-scripts              # Ghidra script source directories
ghidra-ai-cli --project P address-spaces            # Program address spaces
ghidra-ai-cli --project P asm-context 0x401000      # Assembly context at address
ghidra-ai-cli --project P plate-comment 0x401000    # Plate comment at address
ghidra-ai-cli --project P valid-data-types 0x401000 # Data types applicable at address
ghidra-ai-cli --project P validate-type int         # Check if a data type exists
ghidra-ai-cli --project P validate-prototype "int foo(char *s)"  # Validate a C prototype
ghidra-ai-cli --project P can-rename 0x401000       # Check if symbol at address can be renamed
ghidra-ai-cli --project P external-location --library libc  # Search external locations by library
ghidra-ai-cli --project P create-block heap 0x100000 4096  # Create a memory block
ghidra-ai-cli --project P force-decompile main      # Force fresh decompilation (bypass cache)
ghidra-ai-cli --project P create-category /my_types  # Create data type category
ghidra-ai-cli --project P list-categories           # List data type categories
ghidra-ai-cli --project P move-to-category MyStruct /my_types  # Move type to category
ghidra-ai-cli --project P clone-type MyStruct MyStruct2  # Clone a data type
ghidra-ai-cli --project P import-types /path/to/archive.gdt  # Import types from GDT
```

### Control Flow & Memory Inspection

```bash
ghidra-ai-cli --project P control-flow main          # Function complexity analysis
ghidra-ai-cli --project P jump-targets main            # Branch/jump targets in function
ghidra-ai-cli --project P inspect-mem 0x401000         # Memory hex dump + string detection
ghidra-ai-cli --project P inspect-mem 0x401000 --length 256
ghidra-ai-cli --project P array-bounds 0x402000        # Detect array/table size
```

### Enhanced Function Listing

```bash
ghidra-ai-cli --project P functions-enhanced           # Full listing with metadata
ghidra-ai-cli --project P functions-enhanced --sort size --limit 20  # Largest functions
ghidra-ai-cli --project P functions-enhanced --filter crypto  # Filter by name
```

### Variable & Type Operations

```bash
ghidra-ai-cli --project P rename-at 0x401000 decrypt_aes  # Rename function by address
ghidra-ai-cli --project P rename-global 0x402000 g_config  # Rename global symbol
ghidra-ai-cli --project P search-types ELF             # Search data types
ghidra-ai-cli --project P suggest-fields MyStruct       # Suggest field names for struct
ghidra-ai-cli --project P field-access 0x402000 --field-offset 8  # Field access xrefs
```

### GUI-only Operations (require `--gui` and GhidraAiGuiPlugin)

These commands interact with the live Ghidra GUI — cursor position, selection, and navigation.
They only work in GUI (headed) mode with the `GhidraAiGuiPlugin` extension loaded.

```bash
ghidra-ai-cli --gui --project P current-address     # Current cursor address
ghidra-ai-cli --gui --project P current-function     # Function at cursor
ghidra-ai-cli --gui --project P current-selection    # Current address selection
ghidra-ai-cli --gui --project P current-highlight    # Current highlight
ghidra-ai-cli --gui --project P goto 0x00401000      # Navigate cursor to address
ghidra-ai-cli --gui --project P select 0x401000 0x4010ff  # Set selection range
ghidra-ai-cli --gui --project P open-programs        # List all open programs

# Program lifecycle
ghidra-ai-cli --gui --project P open-program /path/to/binary
ghidra-ai-cli --gui --project P close-program --name binary --save
ghidra-ai-cli --gui --project P switch-program binary2
ghidra-ai-cli --gui --project P save-all              # Save all open programs
ghidra-ai-cli --gui --project P program-info          # Current program details

# Project management
ghidra-ai-cli --gui --project P project-files         # List project files
ghidra-ai-cli --gui --project P create-folder /analysis
ghidra-ai-cli --gui --project P delete-project-file /old_binary

# Tool lifecycle (Phase 14i — bethington /tool/*)
ghidra-ai-cli --gui --project P running-tools              # List running tools (which are CodeBrowsers)
ghidra-ai-cli --gui --project P launch-codebrowser /prog   # Launch/reuse CodeBrowser, open program
ghidra-ai-cli --gui --project P launch-codebrowser         # Launch a new CodeBrowser (no file)

# Function documentation
ghidra-ai-cli --gui --project P function-docs main     # Function comments & metadata
ghidra-ai-cli --gui --project P clear-comments main    # Clear comments in function
ghidra-ai-cli --gui --project P clear-comments main --type plate  # Only plate comments

# Script execution (requires GHIDRA_AI_ALLOW_SCRIPTS=1)
ghidra-ai-cli --gui --project P run-script MyScript
```

### String & Symbol Analysis

```bash
ghidra-ai-cli --project P strings               # List defined strings
ghidra-ai-cli --project P strings --limit 200   # More results
ghidra-ai-cli --project P symbols               # List symbols
```

### Cross-References

```bash
ghidra-ai-cli --project P xref-to 0x401000      # References TO address
ghidra-ai-cli --project P xref-from 0x401000    # References FROM address
```

### Call Graph

```bash
ghidra-ai-cli --project P callers main          # Who calls main?
ghidra-ai-cli --project P callees main          # What does main call?
ghidra-ai-cli --project P full-call-graph       # Full program call graph
ghidra-ai-cli --project P full-call-graph --limit 500
ghidra-ai-cli --project P fn-call-graph main    # A function's direct callers and callees
```

### Memory Analysis

```bash
ghidra-ai-cli --project P mem-map               # Memory block layout
ghidra-ai-cli --project P mem-read 0x401000      # Read 256 bytes
ghidra-ai-cli --project P mem-read 0x401000 --size 1024  # Read 1024 bytes
```

### Import/Export Analysis

```bash
ghidra-ai-cli --project P imports               # List imports
ghidra-ai-cli --project P exports               # List exports
```

### Type System

```bash
ghidra-ai-cli --project P types                 # List data types
ghidra-ai-cli --project P type MyStruct         # Get type details
```

### Comments

```bash
ghidra-ai-cli --project P comments              # List all comments
```

### Server Management

```bash
ghidra-ai-cli --project P server start          # Start persistent bridge
ghidra-ai-cli --project P server start --port 18473  # Bind to specific port
ghidra-ai-cli --project P server stop           # Stop bridge
ghidra-ai-cli --project P server status         # Check bridge status
```

### Session Management (Multi-APK)

```bash
ghidra-ai-cli session create --name app1 --binary /path/to/app1.apk
ghidra-ai-cli session create --name app2 --binary /path/to/app2.apk
ghidra-ai-cli session list                       # List active sessions
ghidra-ai-cli session info --name app1           # Session details
ghidra-ai-cli session close --name app1          # Close and free resources
```

## Connection Modes

| Mode | Flag | Latency | Use Case |
|------|------|---------|----------|
| One-shot | (default) | ~10-30s/cmd | Single commands, no setup needed |
| Server | `--server host:port` | <1s/cmd | Iterative analysis, many commands |
| Session | `--session <id>` | <1s/cmd | Multi-APK analysis with isolation |
| GUI (headed) | `--gui [host:port]` | <1s/cmd | Interactive analysis with cursor/navigation |

## Output Formats

| Flag | Effect |
|------|--------|
| `--format json` | Compact JSON (default) |
| `--format pretty` | Pretty-printed JSON |
| `--format compact` | Single-line JSON |

## Agent Best Practices

### 1. Summary-First Pattern

Always start with summary to understand the binary:

```bash
ghidra-ai-cli --project P summary
```

### 2. Use Server Mode for Iterative Analysis

Start a server once, then run many commands without JVM restart:

```bash
ghidra-ai-cli --project P server start
# Now all commands via --server are instant
ghidra-ai-cli --server 127.0.0.1:PORT --project P summary
ghidra-ai-cli --server 127.0.0.1:PORT --project P decompile main
```

### 3. Use Sessions for Multi-APK Analysis

Isolate multiple binaries in separate sessions:

```bash
ghidra-ai-cli session create --name malware --binary /samples/malware.apk
ghidra-ai-cli session create --name benign --binary /samples/benign.apk
ghidra-ai-cli --session malware decompile main
ghidra-ai-cli --session benign decompile main
```

### 4. Write Back Analysis Results

```bash
# Rename identified functions
ghidra-ai-cli --project P rename FUN_00401234 decrypt_string

# Add analysis comments
ghidra-ai-cli --project P set-comment 0x401234 plate "Decryption routine — uses XOR with key 0xAB"

# Define custom types
ghidra-ai-cli --project P define-struct ConfigEntry --fields '[{"name":"key","type":"pointer"},{"name":"value","type":"int"}]'
```

### 5. Count-Aware Fetching

Use `--limit` to avoid overwhelming context:

```bash
ghidra-ai-cli --project P functions --limit 30
```

### 6. Targeted Decompilation

Decompile specific functions, not everything:

```bash
ghidra-ai-cli --project P decompile suspicious_func
```

### 7. Trace Data Flow with Xrefs

```bash
ghidra-ai-cli --project P xref-to 0x401000
ghidra-ai-cli --project P callers suspicious_func
```

## Analysis Workflow

```bash
# 1. Overview
ghidra-ai-cli --project analysis summary

# 2. Search for interesting patterns
ghidra-ai-cli --project analysis search-strings "encrypt|decrypt|key"
ghidra-ai-cli --project analysis search-bytes "E8 ?? ?? ?? ??"

# 3. List named functions
ghidra-ai-cli --project analysis functions --limit 50

# 4. Decompile target
ghidra-ai-cli --project analysis decompile main

# 5. Write back findings
ghidra-ai-cli --project analysis rename FUN_00401234 decrypt_aes
ghidra-ai-cli --project analysis set-comment 0x401234 plate "AES-128 CBC decryption"

# 6. Trace references
ghidra-ai-cli --project analysis xref-to 0x401234
ghidra-ai-cli --project analysis callers decrypt_aes

# 7. Check memory layout
ghidra-ai-cli --project analysis mem-map
```

## Docker Usage

```bash
docker compose up ghidra-ai-cli
docker compose exec ghidra-ai-cli ghidra-ai-cli --project myproject summary
```

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `GHIDRA_INSTALL_DIR` | Ghidra installation path (required) |
| `GHIDRA_PROJECT_DIR` | Base directory for projects |
| `GHIDRA_AI_SERVER_HOST` | Default server host |
| `GHIDRA_AI_SERVER_PORT` | Default server port |

## File Locations

| File | Purpose |
|------|---------|
| `cli/bridge/GhidraCliBridge.java` | Persistent TCP bridge host (slim socket loop over CliCommandCore) |
| `cli/bridge/CliCommandCore.java` | Shared command core — every `{action}` handler; both Java hosts delegate here |
| `cli/bridge/GhidraAiCli.java` | Optional no-TCP one-shot host (opt-in via `--oneshot-script`); delegates to CliCommandCore |
| `cli/bridge/sync-gui-core.mjs` | Generates named-package twin of CliCommandCore for GUI plugin |
| `cli/src/index.ts` | CLI entry point (Commander) |
| `cli/src/commands.ts` | Command implementations |
| `cli/src/bridge.ts` | Bridge TCP client + `OneshotClient` |
| `cli/src/gui.ts` | `GuiClient` — TCP-only client for GUI plugin (no JVM launch) |
| `cli/src/launch.ts` | Shared analyzeHeadless launch helpers (all three modes) |
| `cli/src/server.ts` | Server lifecycle management |
| `cli/src/session.ts` | Multi-APK session management |
| `plugin/src/.../GhidraAiGuiPlugin.java` | GUI host: ProgramPlugin + TCP server + EDT dispatch + 27 GUI-only handlers |
| `plugin/src/.../CliCommandCore.java` | Named-package twin of headless core (generated — do not edit) |

## Error Recovery

| Problem | Fix |
|---------|-----|
| "GHIDRA_INSTALL_DIR not set" | Set env var or use `--ghidra-dir` |
| "analyzeHeadless not found" | Verify Ghidra installation path |
| Slow first command | Normal — JVM startup takes 10-30s; use server mode for speed |
| Function not found | Use exact name or `0x` address format |
| "Server already running" | Use `server status` to check, `server stop` to stop |
| "No active session" | Create with `session create --name ID --binary PATH` |
| "No GUI plugin port found" | Install GhidraAiGuiPlugin extension and restart Ghidra; or pass `--gui host:port` |
