# Refactor: Rename ghidra-ai to ghidra-ai-cli

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** Rename the `ghidra-ai` npm module/binary/directory to `ghidra-ai-cli` across all code, config, and docs — pure rename, no behavior change.

**Architecture:** String replacement across 3 layers: (1) core code (package.json, CLI entry, bridge runtime dir, docker-compose), (2) directory names (skill dir, LobeHub dir), (3) documentation (CLAUDE.md, skill defs, references). Data flow unchanged.

**Tech Stack:** Node.js 20, TypeScript 5, npm, Docker Compose, YAML/JSON config

**Scope:** Small

**Risk:** Medium — runtime directory path change affects existing users' port files; npm package name change requires re-install

**Risks:**
- Task 1 changes `~/.local/share/ghidra-ai/` → `~/.local/share/ghidra-ai-cli/`, existing bridge port files won't be found → mitigated: old port files are ephemeral, bridge restarts create new ones
- npm package name change means `npm install -g ghidra-ai` stops working → expected, part of the rename
- LobeHub directory rename `CC11001100-AI-ghidra-ghidra-ai` → `CC11001100-ghidra-skills-ghidra-ai-cli` changes marketplace identifier → low risk, marketplace hasn't been published yet

**Autonomy Level:** Full

**Safety Net:** 9 unit tests in `cli/test/` verify CLI behavior; `npm run build` + `npm test` confirms no regression.

**Before/After:** `ghidra-ai` (ambiguous — is it the project? the CLI? the whole system?) → `ghidra-ai-cli` (clearly the CLI component), paving the way for `ghidra-ai-server` and `ghidra-ai-mcp` as sibling modules.

---

### Task 1: Rename core code references

**Depends on:** None
**Files:**
- Modify: `cli/package.json:2,7`
- Modify: `cli/src/index.ts:8`
- Modify: `cli/src/bridge.ts:7`
- Modify: `docker-compose.yml:2`

- [ ] **Step 1: Update package.json — rename npm package and binary**

File: `cli/package.json:2`

```json
  "name": "ghidra-ai-cli",
```

File: `cli/package.json:7`

```json
  "ghidra-ai-cli": "./dist/index.js"
```

- [ ] **Step 2: Update Commander program name in index.ts — rename CLI invocation name**

File: `cli/src/index.ts:8`

```typescript
.name("ghidra-ai-cli")
```

- [ ] **Step 3: Update bridge runtime directory in bridge.ts — change port/pid file location**

File: `cli/src/bridge.ts:7`

```typescript
const BRIDGE_DIR = path.join(os.homedir(), ".local", "share", "ghidra-ai-cli");
```

- [ ] **Step 4: Update docker-compose service name — rename Docker service**

File: `docker-compose.yml:2`

```yaml
  ghidra-ai-cli:
```

- [ ] **Step 5: Verify build and tests pass**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra/cli && npm run build && npm test`
Expected:
  - Exit code: 0
  - Output contains: "9 passed" or equivalent test count
  - Output does NOT contain: "FAIL" or "error TS"

- [ ] **Step 6: Quality gate — compile + test + regression**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra/cli && npm run build && npm test`
Expected:
  - Exit code: 0
  - No TypeScript compilation errors
  - All 9 existing tests pass unchanged

- [ ] **Step 7: Commit**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra && git add cli/package.json cli/src/index.ts cli/src/bridge.ts docker-compose.yml && git commit -m "refactor(cli): rename ghidra-ai to ghidra-ai-cli"`

---

### Task 2: Rename directories and Docker references

**Depends on:** Task 1
**Files:**
- Rename: `.claude/skills/ghidra-ai/` → `.claude/skills/ghidra-ai-cli/`
- Rename: `CC11001100-AI-ghidra-ghidra-ai/` → `CC11001100-ghidra-skills-ghidra-ai-cli/`

- [ ] **Step 1: Rename skill directory — align Claude Code skill path with new name**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra && git mv .claude/skills/ghidra-ai .claude/skills/ghidra-ai-cli`
Expected:
  - Exit code: 0
  - `.claude/skills/ghidra-ai/` no longer exists
  - `.claude/skills/ghidra-ai-cli/SKILL.md` exists

- [ ] **Step 2: Rename LobeHub marketplace directory — align marketplace dir with new name**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra && git mv CC11001100-AI-ghidra-ghidra-ai CC11001100-ghidra-skills-ghidra-ai-cli`
Expected:
  - Exit code: 0
  - `CC11001100-AI-ghidra-ghidra-ai/` no longer exists
  - `CC11001100-ghidra-skills-ghidra-ai-cli/` exists

- [ ] **Step 3: Verify directory structure**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra && ls -la .claude/skills/ && ls -la CC11001100-ghidra-skills-ghidra-ai-cli/`
Expected:
  - `.claude/skills/ghidra-ai-cli/` directory exists
  - `CC11001100-ghidra-skills-ghidra-ai-cli/` directory exists with skill.md, manifest.json, references/

- [ ] **Step 4: Commit**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra && git add .claude/skills/ghidra-ai-cli/ CC11001100-ghidra-skills-ghidra-ai-cli/ && git commit -m "refactor: rename skill directories from ghidra-ai to ghidra-ai-cli"`

---

### Task 3: Update all documentation and skill definitions

**Depends on:** Task 2
**Files:**
- Modify: `CLAUDE.md` (lines 8, 28, 37, 38, 44, 51, 69)
- Modify: `.claude/skills/ghidra-ai-cli/SKILL.md` (~60+ occurrences)
- Modify: `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md` (~7 occurrences)
- Modify: `CC11001100-ghidra-skills-ghidra-ai-cli/manifest.json` (lines 2, 21)
- Modify: `CC11001100-ghidra-skills-ghidra-ai-cli/references/commands.md` (~23 occurrences)
- Modify: `CC11001100-ghidra-skills-ghidra-ai-cli/references/bridge.md` (~4 occurrences)
- Modify: `CC11001100-ghidra-skills-ghidra-ai-cli/references/workflows.md` (~13 occurrences)

- [ ] **Step 1: Update CLAUDE.md — replace all ghidra-ai references with ghidra-ai-cli**

Use `replace_all` on `CLAUDE.md`: replace `ghidra-ai` with `ghidra-ai-cli` in all occurrences. Specific replacements:
- Line 8: `` (`ghidra-ai`) `` → `` (`ghidra-ai-cli`) ``
- Line 28: `npm install -g ghidra-ai` → `npm install -g ghidra-ai-cli`
- Line 37: `ghidra-ai --project myproject summary` → `ghidra-ai-cli --project myproject summary`
- Line 38: `ghidra-ai --project myproject decompile main` → `ghidra-ai-cli --project myproject decompile main`
- Line 44: `docker compose exec ghidra-ai ghidra-ai` → `docker compose exec ghidra-ai-cli ghidra-ai-cli`
- Line 51: `.claude/skills/ghidra-ai/SKILL.md` → `.claude/skills/ghidra-ai-cli/SKILL.md`
- Line 69: `.claude/skills/ghidra-ai/SKILL.md` → `.claude/skills/ghidra-ai-cli/SKILL.md`

- [ ] **Step 2: Update SKILL.md — replace all ghidra-ai references with ghidra-ai-cli**

Use `replace_all` on `.claude/skills/ghidra-ai-cli/SKILL.md`: replace all `ghidra-ai` with `ghidra-ai-cli`. This covers ~60+ occurrences including:
- YAML frontmatter `name: ghidra-ai` → `name: ghidra-ai-cli`
- All CLI usage examples: `ghidra-ai --project` → `ghidra-ai-cli --project`
- Runtime directory paths: `~/.local/share/ghidra-ai/` → `~/.local/share/ghidra-ai-cli/`
- Docker references: `docker compose up ghidra-ai` → `docker compose up ghidra-ai-cli`

- [ ] **Step 3: Update LobeHub skill.md — replace all ghidra-ai references**

Use `replace_all` on `CC11001100-ghidra-skills-ghidra-ai-cli/skill.md`: replace all `ghidra-ai` with `ghidra-ai-cli`.

- [ ] **Step 4: Update manifest.json — replace name and permission**

Use `replace_all` on `CC11001100-ghidra-skills-ghidra-ai-cli/manifest.json`: replace all `ghidra-ai` with `ghidra-ai-cli`.

- [ ] **Step 5: Update LobeHub reference docs — replace all ghidra-ai references**

Use `replace_all` on each of the 3 reference files:
- `CC11001100-ghidra-skills-ghidra-ai-cli/references/commands.md`
- `CC11001100-ghidra-skills-ghidra-ai-cli/references/bridge.md`
- `CC11001100-ghidra-skills-ghidra-ai-cli/references/workflows.md`

- [ ] **Step 6: Verify no stale references remain**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra && grep -r "ghidra-ai" --include="*.ts" --include="*.json" --include="*.md" --include="*.yml" --include="*.yaml" . | grep -v node_modules | grep -v ".git/" | grep -v "ghidra-ai-cli"`
Expected:
  - Exit code: 1 (no matches found — all `ghidra-ai` without `-cli` suffix have been replaced)
  - If any matches found, fix them before proceeding

- [ ] **Step 7: Verify build still passes**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra/cli && npm run build && npm test`
Expected:
  - Exit code: 0
  - All 9 tests pass

- [ ] **Step 8: Quality gate — final full verification**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra/cli && npm run build && npm test`
Expected:
  - Exit code: 0
  - TypeScript compilation clean
  - All tests pass
  - `grep -r '"ghidra-ai"' cli/ --include="*.ts" --include="*.json"` returns 0 matches (old name fully gone)

- [ ] **Step 9: Commit**

Run: `cd /data/local/tmp/workspace/github/AI-ghidra && git add CLAUDE.md .claude/skills/ghidra-ai-cli/SKILL.md CC11001100-ghidra-skills-ghidra-ai-cli/ && git commit -m "docs: update all references from ghidra-ai to ghidra-ai-cli"`
