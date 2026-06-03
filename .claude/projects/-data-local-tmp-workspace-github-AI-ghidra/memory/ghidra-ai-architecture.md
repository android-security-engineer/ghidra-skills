---
name: ghidra-ai-architecture
description: Architecture of the ghidra-ai bridge: Node.js CLI → TCP JSON-lines → GhidraCliBridge.java (Ghidra JVM)
metadata:
  type: project
---

ghidra-ai is a 3-layer architecture:

1. **CLI layer** (TypeScript/Node.js, `cli/src/`): Commander.js CLI with 16 commands, each constructing a JSON request
2. **Bridge client** (`cli/src/bridge.ts`): TCP client that auto-starts GhidraCliBridge via analyzeHeadless, uses port files for per-project isolation
3. **Java bridge** (`cli/bridge/GhidraCliBridge.java`, 451 lines): GhidraScript running a TCP server inside Ghidra's JVM, handles 18 actions via switch dispatch, returns JSON responses

Key pain points: every CLI command creates a new bridge connection then destroys it (slow); no HTTP layer (AI must use shell); single-threaded TCP; 500-item hard limits on some queries.

**Why:** Understanding the current architecture is essential for any improvement work.

**How to apply:** When modifying ghidra-ai, respect the layer separation. The Java bridge should stay focused on Ghidra API calls; the Node.js layer handles protocol adaptation and AI-facing interface design.

[[project-direction-ai-analysis-api]]
