#!/usr/bin/env bash
#
# ghidra-ai-cli installer
# -----------------------
# Downloads a prebuilt package from the project's GitHub Releases and installs it.
#
#   curl -fsSL https://raw.githubusercontent.com/android-security-engineer/ghidra-skills/master/scripts/install.sh | bash
#
# What it installs
#   1. The CLI  (ghidra-ai-cli, the AI-oriented headless driver) — always.
#   2. The GUI plugin (headed mode Ghidra extension) — only when a Ghidra
#      install is available (GHIDRA_INSTALL_DIR set) or INSTALL_PLUGIN=1.
#
# Configuration (environment variables)
#   GHIDRA_AI_VERSION   Release tag to install           (default: latest release)
#   GHIDRA_AI_REPO      owner/repo to pull releases from  (default: android-security-engineer/ghidra-skills)
#   GHIDRA_INSTALL_DIR  Ghidra install dir; when set the GUI plugin is also installed
#   INSTALL_PLUGIN      Force plugin install (requires GHIDRA_INSTALL_DIR)   (default: auto)
#   INSTALL_CLI         Set to 0 to skip the CLI and only install the plugin (default: 1)
#   NO_GLOBAL           Set to 1 to install the CLI into a local prefix instead of `npm -g`
#   PREFIX              Local prefix used when NO_GLOBAL=1                    (default: ~/.local)
#
set -euo pipefail

REPO="${GHIDRA_AI_REPO:-android-security-engineer/ghidra-skills}"
API="https://api.github.com/repos/${REPO}"
INSTALL_CLI="${INSTALL_CLI:-1}"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m warning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m error:\033[0m %s\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "required tool '$1' not found on PATH"; }

need curl

# --- resolve the release ----------------------------------------------------
if [ -n "${GHIDRA_AI_VERSION:-}" ]; then
  REL_URL="${API}/releases/tags/${GHIDRA_AI_VERSION}"
  log "Fetching release ${GHIDRA_AI_VERSION} from ${REPO}"
else
  REL_URL="${API}/releases/latest"
  log "Fetching latest release from ${REPO}"
fi

REL_JSON="$(curl -fsSL -H 'Accept: application/vnd.github+json' "$REL_URL")" \
  || die "no matching release found (repo has no releases yet, or the tag is wrong)"

TAG="$(printf '%s' "$REL_JSON" | grep -oE '"tag_name":[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"$/\1/')"
log "Release: ${TAG:-<unknown>}"

# Extract every browser_download_url; pick assets by name pattern (no jq dependency).
ASSET_URLS="$(printf '%s' "$REL_JSON" | grep -oE '"browser_download_url":[[:space:]]*"[^"]+"' | sed -E 's/.*"(https[^"]+)"$/\1/')"
[ -n "$ASSET_URLS" ] || die "release ${TAG} has no downloadable assets"

pick() { printf '%s\n' "$ASSET_URLS" | grep -iE "$1" | head -1 || true; }

CLI_URL="$(pick 'ghidra-ai-cli-[0-9].*\.tgz$')"
PLUGIN_URL="$(pick '_plugin\.zip$|ghidra-ai-cli-plugin.*\.zip$')"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- install the CLI --------------------------------------------------------
if [ "$INSTALL_CLI" = "1" ]; then
  [ -n "$CLI_URL" ] || die "no CLI package (ghidra-ai-cli-*.tgz) in release ${TAG}"
  need npm
  log "Downloading CLI package: $(basename "$CLI_URL")"
  curl -fSL --progress-bar -o "$WORK/cli.tgz" "$CLI_URL"

  if [ "${NO_GLOBAL:-0}" = "1" ]; then
    PREFIX="${PREFIX:-$HOME/.local}"
    log "Installing CLI into prefix ${PREFIX} (NO_GLOBAL=1)"
    npm install --prefix "$PREFIX" -g "$WORK/cli.tgz"
    warn "Ensure ${PREFIX}/bin is on your PATH."
  else
    log "Installing CLI globally via npm"
    if npm install -g "$WORK/cli.tgz" 2>/dev/null; then :; else
      warn "Global npm install failed (permissions?). Retrying with sudo."
      sudo npm install -g "$WORK/cli.tgz"
    fi
  fi
  command -v ghidra-ai-cli >/dev/null 2>&1 \
    && log "CLI installed: $(command -v ghidra-ai-cli)" \
    || warn "ghidra-ai-cli not on PATH yet — open a new shell or fix PATH."
fi

# --- install the GUI plugin (headed mode) -----------------------------------
WANT_PLUGIN="${INSTALL_PLUGIN:-auto}"
if [ "$WANT_PLUGIN" = "auto" ]; then
  [ -n "${GHIDRA_INSTALL_DIR:-}" ] && WANT_PLUGIN=1 || WANT_PLUGIN=0
fi

if [ "$WANT_PLUGIN" = "1" ]; then
  [ -n "${GHIDRA_INSTALL_DIR:-}" ] || die "INSTALL_PLUGIN=1 requires GHIDRA_INSTALL_DIR to point at a Ghidra install"
  [ -d "$GHIDRA_INSTALL_DIR" ] || die "GHIDRA_INSTALL_DIR '$GHIDRA_INSTALL_DIR' is not a directory"
  [ -n "$PLUGIN_URL" ] || die "no GUI plugin (*_plugin.zip) in release ${TAG}"
  need unzip
  EXT_DIR="${GHIDRA_INSTALL_DIR}/Ghidra/Extensions"
  mkdir -p "$EXT_DIR"
  log "Downloading GUI plugin: $(basename "$PLUGIN_URL")"
  curl -fSL --progress-bar -o "$WORK/plugin.zip" "$PLUGIN_URL"
  log "Installing GUI plugin into ${EXT_DIR}"
  unzip -oq "$WORK/plugin.zip" -d "$EXT_DIR"
  log "GUI plugin installed. Restart Ghidra, then enable 'Ghidra AI-CLI' via File → Configure."
else
  [ "$INSTALL_CLI" = "1" ] && log "Skipping GUI plugin (set GHIDRA_INSTALL_DIR + INSTALL_PLUGIN=1 to install it for headed mode)."
fi

echo
log "Done. Next steps:"
echo "  export GHIDRA_INSTALL_DIR=/path/to/ghidra    # required for headless modes"
echo "  ghidra-ai-cli --project myproject summary"
