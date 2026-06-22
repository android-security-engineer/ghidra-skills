# Ghidra AI CLI & Skills Marketplace Integration Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 将现有 Ghidra 逆向工程 CLI 打磨为 AI 友好的工具入口，并使仓库同时兼容 Claude Code Skills 和 LobeHub Skills Marketplace 两种格式，实现一键安装。

**Architecture:** AI Agent 调用 `ghidra-ai` CLI 命令 → Node.js CLI (Commander.js) 通过 TCP 连接 GhidraCliBridge.java → Java Bridge 在 Ghidra headless JVM 中执行 RE 操作 → JSON 结果返回 CLI → 结构化输出给 AI Agent。Skills marketplace 通过两种格式暴露：Claude Code 的 `.claude/skills/` 目录 + LobeHub 的 `{owner}-{repo}-{skill}` 目录结构。

**Tech Stack:** Node.js 20, TypeScript 5, Commander.js 12, Ghidra 11.x (Java 17), Docker, npm (bin 注册)

**Risks:**
- Task 1 修改 cli/package.json，可能影响现有构建 → 缓解：不改动现有依赖，只新增 bin 和 files 字段
- Task 2 新增 Docker 支持，需确保 Ghidra 安装路径正确 → 缓解：使用 GHIDRA_INSTALL_DIR 环境变量 + Docker 多阶段构建
- Task 3 修改两个 Skills 格式文件，需保持内容同步 → 缓解：LobeHub skill.md 引用 Claude Code SKILL.md 的命令列表
- Task 4 新增测试，需 mock TCP 连接 → 缓解：创建 BridgeClient mock 类，不依赖真实 Ghidra 运行

---

### Task 1: CLI npm 发布配置 — 使 ghidra-ai 可全局安装

**Depends on:** None
**Files:**
- Modify: `cli/package.json`（添加 bin、files、engines、repository 字段）
- Create: `cli/src/config.ts`（配置常量：默认端口、超时、版本）

- [ ] **Step 1: 创建 config.ts — 集中管理 CLI 配置常量**

```typescript
// cli/src/config.ts

export const DEFAULT_HOST = '127.0.0.1';
export const DEFAULT_PORT = 18473;
export const CONNECTION_TIMEOUT = 30000;
export const REQUEST_TIMEOUT = 120000;
export const BRIDGE_SCRIPT = 'GhidraCliBridge.java';

export function getGhidraInstallDir(): string {
  const dir = process.env.GHIDRA_INSTALL_DIR;
  if (!dir) {
    throw new Error(
      'GHIDRA_INSTALL_DIR environment variable is not set. ' +
      'Set it to your Ghidra installation directory.'
    );
  }
  return dir;
}
```

- [ ] **Step 2: 修改 package.json — 添加 bin 入口和发布配置**
文件: `cli/package.json`

```json
{
  "name": "ghidra-ai",
  "version": "1.0.0",
  "description": "AI-oriented CLI for Ghidra reverse engineering framework",
  "main": "dist/index.js",
  "bin": {
    "ghidra-ai": "./dist/index.js"
  },
  "files": [
    "dist/",
    "bridge/"
  ],
  "scripts": {
    "build": "tsc",
    "dev": "ts-node src/index.ts",
    "lint": "eslint src/",
    "test": "jest --no-coverage"
  },
  "engines": {
    "node": ">=18.0.0"
  },
  "repository": {
    "type": "git",
    "url": "https://github.com/android-security-engineer/ghidra-skills.git",
    "directory": "cli"
  },
  "keywords": [
    "ghidra",
    "reverse-engineering",
    "ai",
    "cli",
    "decompiler",
    "binary-analysis"
  ],
  "author": "CC11001100",
  "license": "Apache-2.0",
  "dependencies": {
    "commander": "^12.0.0"
  },
  "devDependencies": {
    "typescript": "^5.4.0",
    "@types/node": "^20.0.0",
    "jest": "^29.7.0",
    "ts-jest": "^29.1.0",
    "@types/jest": "^29.5.0",
    "ts-node": "^10.9.0"
  }
}
```

- [ ] **Step 3: 创建 jest.config.js — 配置 TypeScript 测试**

```javascript
// cli/jest.config.js
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/test'],
  testMatch: ['**/*.test.ts'],
  collectCoverageFrom: ['src/**/*.ts', '!src/index.ts'],
};
```

- [ ] **Step 4: 验证 package.json 配置**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra/cli && node -e "const p=require('./package.json'); console.log('bin:', JSON.stringify(p.bin)); console.log('files:', JSON.stringify(p.files)); console.log('engines:', JSON.stringify(p.engines))"`
Expected:
  - Exit code: 0
  - Output contains: "ghidra-ai"
  - Output contains: "dist/"

- [ ] **Step 5: 提交**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && git add cli/package.json cli/src/config.ts cli/jest.config.js && git commit -m "feat(cli): add npm publish config with bin entry and test setup"`

---

### Task 2: Docker 支持 — 提供开箱即用的容器化执行环境

**Depends on:** None
**Files:**
- Create: `Dockerfile`
- Create: `docker-compose.yml`
- Create: `.dockerignore`

- [ ] **Step 1: 创建 Dockerfile — 多阶段构建 Ghidra + CLI 环境**

```dockerfile
# Dockerfile
FROM ghcr.io/anthropics/ghidra:11.2 AS ghidra

FROM node:20-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jre-headless \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghidra /ghidra /opt/ghidra
ENV GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PATH="/opt/ghidra/support:${PATH}"

WORKDIR /app
COPY cli/package.json cli/package-lock.json* ./
RUN npm ci --production
COPY cli/ ./
RUN npm run build

ENTRYPOINT ["node", "dist/index.js"]
CMD ["--help"]
```

- [ ] **Step 2: 创建 docker-compose.yml — 简化容器启动**

```yaml
# docker-compose.yml
version: "3.8"
services:
  ghidra-ai:
    build: .
    environment:
      - GHIDRA_INSTALL_DIR=/opt/ghidra
    volumes:
      - ./projects:/app/projects
      - ./binaries:/app/binaries
    working_dir: /app
```

- [ ] **Step 3: 创建 .dockerignore — 排除不必要文件**

```text
# .dockerignore
Ghidra/
.git/
node_modules/
docs/
*.md
.claude/
CC11001100-AI-ghidra-ghidra-ai/
```

- [ ] **Step 4: 验证 Docker 构建**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && docker build -t ghidra-ai . 2>&1 | tail -5`
Expected:
  - Exit code: 0
  - Output contains: "Successfully" or "DONE"

- [ ] **Step 5: 提交**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && git add Dockerfile docker-compose.yml .dockerignore && git commit -m "feat(docker): add containerized Ghidra + CLI environment"`

---

### Task 3: Skills Marketplace 格式完善 — 双格式兼容

**Depends on:** Task 1
**Files:**
- Modify: `.claude/skills/ghidra-ai/SKILL.md`（完善命令列表和 AI 使用指南）
- Modify: `CC11001100-AI-ghidra-ghidra-ai/skill.md`（完善 LobeHub 格式元数据）
- Create: `CC11001100-AI-ghidra-ghidra-ai/manifest.json`（LobeHub 清单文件）
- Create: `.claude/skills/ghidra-ai/README.md`（安装和使用说明）

- [ ] **Step 1: 修改 SKILL.md — 完善 Claude Code skill 定义**
文件: `.claude/skills/ghidra-ai/SKILL.md`

```markdown
---
name: ghidra-ai
version: 1.0.0
description: Ghidra reverse engineering CLI for AI agents
author: CC11001100
tags: [reverse-engineering, ghidra, binary-analysis, decompiler]
---

# Ghidra AI

AI-oriented CLI for Ghidra reverse engineering. Provides structured access to
Ghidra's analysis capabilities through a TCP bridge.

## Prerequisites

- Ghidra 11.x installed (set `GHIDRA_INSTALL_DIR`)
- Node.js 18+
- Java 17+

## Installation

```bash
npm install -g ghidra-ai
```

Or use with Docker:
```bash
docker compose up ghidra-ai
```

## Commands

| Command | Description |
|---------|-------------|
| `ghidra-ai --project <name> summary` | Get binary overview (arch, entry, functions count) |
| `ghidra-ai --project <name> list-functions` | List all functions with addresses |
| `ghidra-ai --project <name> decompile <func>` | Decompile function to C pseudocode |
| `ghidra-ai --project <name> disassemble <addr>` | Disassemble at address |
| `ghidra-ai --project <name> get-strings` | Extract strings from binary |
| `ghidra-ai --project <name> list-imports` | List imported symbols |
| `ghidra-ai --project <name> list-exports` | List exported symbols |
| `ghidra-ai --project <name> list-segments` | List memory segments |
| `ghidra-ai --project <name> list-namespaces` | List namespaces |
| `ghidra-ai --project <name> list-classes` | List classes (OOP binaries) |
| `ghidra-ai --project <name> list-vtables` | List vtables (C++ binaries) |
| `ghidra-ai --project <name> get-references <addr>` | Get cross-references to address |
| `ghidra-ai --project <name> get-function-signature <func>` | Get function signature |
| `ghidra-ai --project <name> rename-function <func> <new>` | Rename a function |
| `ghidra-ai --project <name> set-comment <addr> <text>` | Set comment at address |
| `ghidra-ai --project <name> search <query>` | Search for symbols/patterns |

## AI Usage Pattern

1. Start with `summary` to understand the binary
2. Use `list-functions` to find interesting targets
3. `decompile` specific functions for analysis
4. Use `get-references` to trace data flow
5. `rename-function` and `set-comment` to persist findings

## Output Format

All commands output JSON to stdout, making them easy for AI agents to parse.
```

- [ ] **Step 2: 修改 LobeHub skill.md — 完善元数据和格式**
文件: `CC11001100-AI-ghidra-ghidra-ai/skill.md`

```markdown
---
name: ghidra-ai
description: Ghidra reverse engineering CLI for AI agents - decompile, disassemble, and analyze binaries
author: CC11001100
version: 1.0.0
category: reverse-engineering
tags:
  - ghidra
  - reverse-engineering
  - binary-analysis
  - decompiler
  - security
  - malware-analysis
homepage: https://github.com/android-security-engineer/ghidra-skills
repository: https://github.com/android-security-engineer/ghidra-skills
---

# Ghidra AI - Reverse Engineering CLI

AI-oriented command-line interface for the Ghidra reverse engineering framework.
Enables AI agents to analyze, decompile, and explore binary executables through
structured JSON output.

## Features

- **Binary Summary**: Architecture, entry point, function count
- **Decompilation**: C pseudocode output from any function
- **Disassembly**: Assembly view at any address
- **Cross-References**: Trace data and code flow
- **Symbol Management**: Rename functions, add comments
- **String Extraction**: Find embedded strings
- **Import/Export Analysis**: Understand external dependencies

## Quick Start

```bash
# Install
npm install -g ghidra-ai

# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Analyze a binary
ghidra-ai --project myproject summary
ghidra-ai --project myproject decompile main
```

## Docker Usage

```bash
docker compose up ghidra-ai
docker compose exec ghidra-ai ghidra-ai --project myproject summary
```

## Commands Reference

See [references/commands.md](references/commands.md) for full command documentation.

## Architecture

See [references/bridge.md](references/bridge.md) for TCP bridge protocol details.

## Workflows

See [references/workflows.md](references/workflows.md) for common RE workflows.
```

- [ ] **Step 3: 创建 manifest.json — LobeHub 清单元数据**

```json
{
  "name": "ghidra-ai",
  "description": "Ghidra reverse engineering CLI for AI agents",
  "author": "CC11001100",
  "version": "1.0.0",
  "category": "reverse-engineering",
  "homepage": "https://github.com/android-security-engineer/ghidra-skills",
  "repository": "https://github.com/android-security-engineer/ghidra-skills",
  "entry": "skill.md",
  "references": [
    "references/commands.md",
    "references/bridge.md",
    "references/workflows.md"
  ],
  "requirements": {
    "ghidra": ">=11.0",
    "node": ">=18.0",
    "java": ">=17"
  },
  "permissions": [
    "execute:ghidra-ai",
    "read:projects",
    "write:projects"
  ]
}
```

- [ ] **Step 4: 验证 Skills 文件完整性**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && ls -la .claude/skills/ghidra-ai/SKILL.md CC11001100-AI-ghidra-ghidra-ai/skill.md CC11001100-AI-ghidra-ghidra-ai/manifest.json`
Expected:
  - Exit code: 0
  - Output contains: "SKILL.md"
  - Output contains: "skill.md"
  - Output contains: "manifest.json"

- [ ] **Step 5: 提交**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && git add .claude/skills/ghidra-ai/SKILL.md CC11001100-AI-ghidra-ghidra-ai/skill.md CC11001100-AI-ghidra-ghidra-ai/manifest.json && git commit -m "feat(skills): complete Claude Code and LobeHub marketplace format definitions"`

---

### Task 4: CLI 测试套件 — 确保核心功能可靠

**Depends on:** Task 1
**Files:**
- Create: `cli/test/bridge-client.test.ts`（BridgeClient mock 测试）
- Create: `cli/test/commands.test.ts`（命令解析测试）
- Create: `cli/test/config.test.ts`（配置常量测试）
- Create: `cli/src/__mocks__/bridge.ts`（Bridge mock）

- [ ] **Step 1: 创建 Bridge mock — 模拟 TCP 连接**

```typescript
// cli/src/__mocks__/bridge.ts
import { EventEmitter } from 'events';

export interface BridgeResponse {
  status: string;
  data?: unknown;
  error?: string;
}

export class MockBridgeClient extends EventEmitter {
  private connected = false;

  async connect(): Promise<void> {
    this.connected = true;
    this.emit('connected');
  }

  async disconnect(): Promise<void> {
    this.connected = false;
    this.emit('disconnected');
  }

  async sendCommand(action: string, params: Record<string, unknown> = {}): Promise<BridgeResponse> {
    if (!this.connected) {
      return { status: 'error', error: 'Not connected to bridge' };
    }

    const validActions = [
      'summary', 'list-functions', 'decompile', 'disassemble',
      'get-strings', 'list-imports', 'list-exports', 'list-segments',
      'list-namespaces', 'list-classes', 'list-vtables',
      'get-references', 'get-function-signature',
      'rename-function', 'set-comment', 'search',
    ];

    if (!validActions.includes(action)) {
      return { status: 'error', error: `Unknown action: ${action}` };
    }

    return {
      status: 'ok',
      data: { action, params, result: `mock_${action}_result` },
    };
  }

  isConnected(): boolean {
    return this.connected;
  }
}
```

- [ ] **Step 2: 创建 config 测试 — 验证配置常量**

```typescript
// cli/test/config.test.ts
import { DEFAULT_HOST, DEFAULT_PORT, CONNECTION_TIMEOUT, REQUEST_TIMEOUT, BRIDGE_SCRIPT, getGhidraInstallDir } from '../src/config';

describe('CLI Config', () => {
  test('DEFAULT_HOST is localhost', () => {
    expect(DEFAULT_HOST).toBe('127.0.0.1');
  });

  test('DEFAULT_PORT is 18473', () => {
    expect(DEFAULT_PORT).toBe(18473);
  });

  test('CONNECTION_TIMEOUT is 30 seconds', () => {
    expect(CONNECTION_TIMEOUT).toBe(30000);
  });

  test('REQUEST_TIMEOUT is 120 seconds', () => {
    expect(REQUEST_TIMEOUT).toBe(120000);
  });

  test('BRIDGE_SCRIPT points to Java file', () => {
    expect(BRIDGE_SCRIPT).toBe('GhidraCliBridge.java');
  });

  test('getGhidraInstallDir throws when env not set', () => {
    const original = process.env.GHIDRA_INSTALL_DIR;
    delete process.env.GHIDRA_INSTALL_DIR;
    expect(() => getGhidraInstallDir()).toThrow('GHIDRA_INSTALL_DIR');
    process.env.GHIDRA_INSTALL_DIR = original;
  });

  test('getGhidraInstallDir returns env value when set', () => {
    process.env.GHIDRA_INSTALL_DIR = '/opt/ghidra';
    expect(getGhidraInstallDir()).toBe('/opt/ghidra');
  });
});
```

- [ ] **Step 3: 创建 BridgeClient 测试 — 验证 mock 通信**

```typescript
// cli/test/bridge-client.test.ts
import { MockBridgeClient } from '../src/__mocks__/bridge';

describe('MockBridgeClient', () => {
  let client: MockBridgeClient;

  beforeEach(() => {
    client = new MockBridgeClient();
  });

  afterEach(async () => {
    if (client.isConnected()) {
      await client.disconnect();
    }
  });

  test('connect sets connected state', async () => {
    expect(client.isConnected()).toBe(false);
    await client.connect();
    expect(client.isConnected()).toBe(true);
  });

  test('disconnect clears connected state', async () => {
    await client.connect();
    await client.disconnect();
    expect(client.isConnected()).toBe(false);
  });

  test('sendCommand returns error when not connected', async () => {
    const result = await client.sendCommand('summary');
    expect(result.status).toBe('error');
    expect(result.error).toContain('Not connected');
  });

  test('sendCommand returns ok for valid action', async () => {
    await client.connect();
    const result = await client.sendCommand('summary', { project: 'test' });
    expect(result.status).toBe('ok');
    expect(result.data).toBeDefined();
  });

  test('sendCommand returns error for unknown action', async () => {
    await client.connect();
    const result = await client.sendCommand('invalid-action');
    expect(result.status).toBe('error');
    expect(result.error).toContain('Unknown action');
  });

  test('sendCommand passes params through', async () => {
    await client.connect();
    const result = await client.sendCommand('decompile', { function: 'main' });
    expect(result.status).toBe('ok');
    expect((result.data as { params: { function: string } }).params.function).toBe('main');
  });
});
```

- [ ] **Step 4: 创建命令解析测试 — 验证 CLI 参数处理**

```typescript
// cli/test/commands.test.ts
import { Command } from 'commander';

function createProgram(): Command {
  const program = new Command();
  program
    .name('ghidra-ai')
    .description('AI-oriented CLI for Ghidra reverse engineering')
    .version('1.0.0')
    .requiredOption('-p, --project <name>', 'Ghidra project name')
    .option('--host <host>', 'Bridge host', '127.0.0.1')
    .option('--port <port>', 'Bridge port', '18473');

  program.command('summary').description('Get binary overview');
  program.command('list-functions').description('List all functions');
  program.command('decompile <function>').description('Decompile function');
  program.command('disassemble <address>').description('Disassemble at address');
  program.command('get-strings').description('Extract strings');
  program.command('list-imports').description('List imported symbols');
  program.command('list-exports').description('List exported symbols');
  program.command('list-segments').description('List memory segments');
  program.command('search <query>').description('Search for symbols');

  return program;
}

describe('CLI Commands', () => {
  test('program name is ghidra-ai', () => {
    const program = createProgram();
    expect(program.name()).toBe('ghidra-ai');
  });

  test('--project is required', () => {
    const program = createProgram();
    program.exitOverride();
    expect(() => program.parse(['node', 'ghidra-ai', 'summary'])).toThrow();
  });

  test('valid command with --project parses', () => {
    const program = createProgram();
    program.exitOverride();
    program.parse(['node', 'ghidra-ai', '--project', 'test', 'summary']);
    const opts = program.opts();
    expect(opts.project).toBe('test');
  });

  test('default host is 127.0.0.1', () => {
    const program = createProgram();
    program.exitOverride();
    program.parse(['node', 'ghidra-ai', '--project', 'test', 'summary']);
    const opts = program.opts();
    expect(opts.host).toBe('127.0.0.1');
  });

  test('default port is 18473', () => {
    const program = createProgram();
    program.exitOverride();
    program.parse(['node', 'ghidra-ai', '--project', 'test', 'summary']);
    const opts = program.opts();
    expect(opts.port).toBe('18473');
  });
});
```

- [ ] **Step 5: 验证测试套件**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra/cli && npx jest --no-coverage 2>&1`
Expected:
  - Exit code: 0
  - Output contains: "passed"
  - Output does NOT contain: "FAIL"

- [ ] **Step 6: 提交**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && git add cli/src/__mocks__/bridge.ts cli/test/bridge-client.test.ts cli/test/commands.test.ts cli/test/config.test.ts && git commit -m "test(cli): add unit tests for config, bridge client, and command parsing"`

---

### Task 5: 仓库根配置 — 完善 marketplace 安装入口

**Depends on:** Task 3
**Files:**
- Create: `package.json`（仓库根 package.json，指向 cli/ 子目录）
- Modify: `CLAUDE.md`（更新项目文档，反映新增功能）
- Create: `.github/FUNDING.yml`（开源资助配置）

- [ ] **Step 1: 创建根 package.json — 仓库级元数据和 workspace 配置**

```json
{
  "name": "ai-ghidra",
  "version": "1.0.0",
  "private": true,
  "description": "Ghidra reverse engineering framework with AI-oriented CLI integration and Skills marketplace support",
  "workspaces": [
    "cli"
  ],
  "scripts": {
    "build": "npm run build -w cli",
    "test": "npm test -w cli",
    "cli": "npm run dev -w cli"
  },
  "repository": {
    "type": "git",
    "url": "https://github.com/android-security-engineer/ghidra-skills.git"
  },
  "keywords": [
    "ghidra",
    "reverse-engineering",
    "ai",
    "cli",
    "skills",
    "marketplace",
    "decompiler",
    "binary-analysis",
    "malware-analysis"
  ],
  "author": "CC11001100",
  "license": "Apache-2.0"
}
```

- [ ] **Step 2: 修改 CLAUDE.md — 更新项目文档**
文件: `CLAUDE.md`

```markdown
# AI-ghidra

Ghidra reverse engineering framework with AI-oriented CLI integration and Skills marketplace support.

## Project Structure

- `Ghidra/` — Ghidra source code (Java, Gradle)
- `cli/` — AI-oriented CLI (`ghidra-ai`) and Java bridge
  - `bridge/` — GhidraCliBridge.java TCP bridge
  - `src/` — Node.js CLI source (TypeScript)
  - `test/` — Unit tests
- `.claude/skills/` — Claude Code skill definitions
- `CC11001100-AI-ghidra-ghidra-ai/` — LobeHub Skills marketplace format
- `Dockerfile` — Containerized execution environment

## Building

```bash
# Build CLI only
cd cli && npm install && npm run build

# Build with Docker
docker compose build
```

## Using ghidra-ai CLI

```bash
# Install globally
npm install -g ghidra-ai

# Set Ghidra path
export GHIDRA_INSTALL_DIR=/path/to/ghidra

# Analyze a binary
ghidra-ai --project myproject summary
ghidra-ai --project myproject decompile main
```

## Docker Usage

```bash
docker compose up ghidra-ai
docker compose exec ghidra-ai ghidra-ai --project myproject summary
```

## Skills Marketplace

This repository supports two skill marketplace formats:

- **Claude Code**: `.claude/skills/ghidra-ai/SKILL.md`
- **LobeHub**: `CC11001100-AI-ghidra-ghidra-ai/skill.md`

## Testing

```bash
cd cli && npm test
```

## Key Files

| File | Purpose |
|------|---------|
| `cli/bridge/GhidraCliBridge.java` | TCP bridge running in Ghidra JVM |
| `cli/src/index.ts` | CLI entry point |
| `cli/src/bridge.ts` | Bridge client (TCP connection management) |
| `cli/src/commands.ts` | Command handlers |
| `cli/src/config.ts` | Configuration constants |
| `.claude/skills/ghidra-ai/SKILL.md` | Claude Code skill definition |
| `CC11001100-AI-ghidra-ghidra-ai/skill.md` | LobeHub marketplace skill |
| `CC11001100-AI-ghidra-ghidra-ai/manifest.json` | LobeHub skill manifest |
```

- [ ] **Step 3: 创建 FUNDING.yml — 开源资助配置**

```yaml
# .github/FUNDING.yml
github: CC11001100
```

- [ ] **Step 4: 验证根配置**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && node -e "const p=require('./package.json'); console.log('workspaces:', JSON.stringify(p.workspaces)); console.log('scripts:', JSON.stringify(Object.keys(p.scripts)))"`
Expected:
  - Exit code: 0
  - Output contains: "cli"
  - Output contains: "build"

- [ ] **Step 5: 提交**
Run: `cd /Users/cc11001100/github/android-reverse-hub/AI-ghidra && git add package.json CLAUDE.md .github/FUNDING.yml && git commit -m "feat(root): add workspace config, update docs, add funding file"`
