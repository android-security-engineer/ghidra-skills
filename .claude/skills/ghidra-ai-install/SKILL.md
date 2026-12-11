---
name: ghidra-ai-install
version: 1.0.0
description: >
    Install ghidra-ai-cli (and optionally its Ghidra GUI plugin) from the
    project's GitHub Releases. Activate when the user requests:
    - Installing or setting up ghidra-ai-cli
    - Getting the prebuilt CLI package
    - Installing the headed-mode (GUI) Ghidra extension
    - Upgrading ghidra-ai-cli to a specific release
tags: [installation, setup, ghidra, release, distribution]
---

# ghidra-ai-install — install ghidra-ai-cli from GitHub Releases

Installs the **prebuilt packages** published on the project's GitHub Releases —
you do **not** build from source. Two artifacts are published per release:

| Artifact | What it is | Needed for |
|----------|-----------|------------|
| `ghidra-ai-cli-<version>.tgz` | The CLI (npm package: compiled `dist/` + `bridge/`) | headless modes (all of them) |
| `ghidra_<gver>_..._plugin.zip` | The Ghidra GUI extension | headed / GUI mode only |

> **Prerequisites:** Node.js 18+ and npm (for the CLI). Ghidra 11+ with
> `GHIDRA_INSTALL_DIR` set is required to *run* headless modes and to install
> the GUI plugin, but not to install the CLI itself.

## One-line install (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/android-security-engineer/ghidra-skills/master/scripts/install.sh | bash
```

This downloads the **latest** release, installs the CLI globally via npm, and —
if `GHIDRA_INSTALL_DIR` is set — also installs the GUI plugin into that Ghidra.

## Controlling the install (env vars)

```bash
# Pin a specific release
GHIDRA_AI_VERSION=v2.1.0 bash install.sh

# Also install the GUI plugin (headed mode) into a Ghidra install
GHIDRA_INSTALL_DIR=/opt/ghidra INSTALL_PLUGIN=1 bash install.sh

# Install the CLI into a user prefix instead of `npm -g` (no sudo)
NO_GLOBAL=1 PREFIX=$HOME/.local bash install.sh

# Install ONLY the GUI plugin, skip the CLI
INSTALL_CLI=0 GHIDRA_INSTALL_DIR=/opt/ghidra INSTALL_PLUGIN=1 bash install.sh
```

| Variable | Default | Meaning |
|----------|---------|---------|
| `GHIDRA_AI_VERSION` | latest | Release tag to install |
| `GHIDRA_AI_REPO` | `android-security-engineer/ghidra-skills` | Source repo |
| `GHIDRA_INSTALL_DIR` | — | When set, the GUI plugin is installed into this Ghidra |
| `INSTALL_PLUGIN` | auto | `1` forces plugin install (needs `GHIDRA_INSTALL_DIR`); `0` skips |
| `INSTALL_CLI` | `1` | `0` skips the CLI |
| `NO_GLOBAL` / `PREFIX` | `0` / `~/.local` | Install CLI into a prefix instead of globally |

## Manual install (no script)

```bash
# 1. Find the latest release assets
curl -fsSL https://api.github.com/repos/android-security-engineer/ghidra-skills/releases/latest \
  | grep browser_download_url

# 2. CLI: download the .tgz and install it
curl -fSLO <ghidra-ai-cli-X.Y.Z.tgz url>
npm install -g ./ghidra-ai-cli-*.tgz

# 3. GUI plugin (optional, headed mode): unzip into Ghidra's Extensions dir
curl -fSLO <..._plugin.zip url>
unzip -o ./*_plugin.zip -d "$GHIDRA_INSTALL_DIR/Ghidra/Extensions"
#   then restart Ghidra → File → Configure → enable "Ghidra AI-CLI"
```

## Verify

```bash
ghidra-ai-cli --help
export GHIDRA_INSTALL_DIR=/path/to/ghidra
ghidra-ai-cli --project myproject summary       # headless smoke test (needs a binary imported)
```

## After installing — which mode?

- **Headless** (this machine has no GUI): use the default managed mode, or
  `server start` / `session create` for sub-second commands. See the
  `ghidra-ai-cli` skill for the full command set.
- **Headed** (GUI): install the plugin, open a program in CodeBrowser, then
  drive it with `ghidra-ai-cli --gui ...`.
