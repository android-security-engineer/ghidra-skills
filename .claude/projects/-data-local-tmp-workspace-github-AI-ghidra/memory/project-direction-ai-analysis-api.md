---
name: project-direction-ai-analysis-api
description: Project strategic direction: focus on exposing Ghidra reverse engineering capabilities to AI, not GhidraServer
metadata:
  type: project
---

Project priority is exposing Ghidra's reverse engineering analysis capabilities (decompile, disassemble, xref, callers/callees, etc.) to AI agents. GhidraServer (RMI version control server) is NOT relevant to this goal and should not be prioritized.

**Why:** User confirmed the core mission is AI-driven analysis, not team collaboration/version control. GhidraServer provides file storage, not analysis API.

**How to apply:** When evaluating work priorities, always favor improvements to the AI-facing interface (ghidra-ai CLI/HTTP/MCP) over GhidraServer-related work. The two key next steps are: (1) persistent connection + HTTP REST server mode, (2) MCP Server adaptation. Both reuse existing GhidraCliBridge.java and BridgeClient.ts.

[[ghidra-ai-architecture]]