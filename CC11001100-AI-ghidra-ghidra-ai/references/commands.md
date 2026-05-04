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
ghidra-ai --project P summary
```

### functions

List functions with address, size, and signature.

```bash
ghidra-ai --project P functions
ghidra-ai --project P functions --limit 50
ghidra-ai --project P functions --offset 100
```

### decompile

Decompile a function to C pseudocode.

```bash
ghidra-ai --project P decompile main
ghidra-ai --project P decompile 0x401000
```

### disasm

Disassemble instructions at an address.

```bash
ghidra-ai --project P disasm 0x401000
ghidra-ai --project P disasm 0x401000 --count 50
```

### strings

List defined string literals.

```bash
ghidra-ai --project P strings
ghidra-ai --project P strings --limit 200
```

### symbols

List symbols from the symbol table.

```bash
ghidra-ai --project P symbols
```

### xref-to

Find cross-references TO an address.

```bash
ghidra-ai --project P xref-to 0x401000
```

### xref-from

Find cross-references FROM an address.

```bash
ghidra-ai --project P xref-from 0x401000
```

### callers

Find functions that call a given function.

```bash
ghidra-ai --project P callers main
```

### callees

Find functions called by a given function.

```bash
ghidra-ai --project P callees main
```

### mem-map

Show memory block layout with permissions.

```bash
ghidra-ai --project P mem-map
```

### mem-read

Read raw bytes from memory.

```bash
ghidra-ai --project P mem-read 0x401000
ghidra-ai --project P mem-read 0x401000 --size 1024
```

### imports

List imported symbols.

```bash
ghidra-ai --project P imports
```

### exports

List exported symbols.

```bash
ghidra-ai --project P exports
```

### types

List data types (structs, enums, typedefs).

```bash
ghidra-ai --project P types
```

### type

Get details of a specific data type.

```bash
ghidra-ai --project P type MyStruct
```

### comments

List all comments in the program.

```bash
ghidra-ai --project P comments
```