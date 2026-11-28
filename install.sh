#!/usr/bin/env bash
# install.sh — deploy the zcode CPA plugin (+ captcha solver) onto a machine
# running CLIProxyAPI. Works on Linux VPS (amd64/arm64) and macOS.
#
# Usage:
#   ./install.sh <dir-with-dist-artifacts>            # from a CI download / release zip
#   ./install.sh --from-release v0.1.0                # downloads the GitHub release
#
# Environment:
#   CPA_HOME   auth dir of CLIProxyAPI (default ~/.cli-proxy-api)
#   CPA_USER   when run as root with --system-user <name>, installs into that user's home
set -euo pipefail

PLUGIN_ID="zcode"
CPA_HOME="${CPA_HOME:-$HOME/.cli-proxy-api}"
DEST_PARENT="${CPA_PLUGINS_DIR:-$CPA_HOME/plugins}"

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

SRC=""
MODE="local"
if [ "${1:-}" = "--from-release" ]; then
  [ -n "${2:-}" ] || die "usage: install.sh --from-release <tag>"
  MODE="release"
  TAG="$2"
else
  [ -n "${1:-}" ] || die "usage: install.sh <dist-dir> | install.sh --from-release <tag>"
  SRC="$1"
  [ -d "$SRC" ] || die "not a directory: $SRC"
fi

# Release tags are v<version>; artifacts are named after the version.
if [ -n "${PLUGIN_VERSION:-}" ]; then
  VERSION="$PLUGIN_VERSION"
elif [ "$MODE" = release ]; then
  VERSION="${TAG#v}"
else
  VERSION=""   # detected from the artifact names in $SRC below
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"   # darwin | linux
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH=amd64;  BUNARCH=x64   ;;
  aarch64|arm64) GOARCH=arm64; BUNARCH=arm64 ;;
  *) die "unsupported arch: $ARCH" ;;
esac

EXT="so"; [ "$OS" = darwin ] && EXT="dylib"
if [ -z "$VERSION" ]; then
  match="$(cd "$SRC" && ls ${PLUGIN_ID}-v*-${OS}-${GOARCH}.${EXT} 2>/dev/null | sort -V | tail -n 1)"
  [ -n "$match" ] || die "no ${PLUGIN_ID}-v<version>-${OS}-${GOARCH}.${EXT} in $SRC"
  VERSION="${match#${PLUGIN_ID}-v}"
  VERSION="${VERSION%-${OS}-${GOARCH}.${EXT}}"
fi
PLUGIN_FILE="${PLUGIN_ID}-v${VERSION}-${OS}-${GOARCH}.${EXT}"
SOLVER_FILE="captcha-solver-${OS}-${BUNARCH}"

if [ "$MODE" = release ]; then
  say "downloading release $TAG"
  TMP="$(mktemp -d)"
  REPO="${ZCODE_PLUGIN_REPO:-duchm1606/zcode-cpa-plugin}"
  for f in "$PLUGIN_FILE" "$SOLVER_FILE" "checksums.txt"; do
    curl -fsSL -o "$TMP/$f" "https://github.com/$REPO/releases/download/$TAG/$f"
  done
  SRC="$TMP"
  (cd "$TMP" && sha256sum -c --ignore-missing checksums.txt) || die "checksum verification failed"
fi

[ -f "$SRC/$PLUGIN_FILE" ] || die "missing plugin artifact: $SRC/$PLUGIN_FILE"
[ -f "$SRC/$SOLVER_FILE" ] || die "missing solver artifact: $SRC/$SOLVER_FILE (build it with: make solver + bun --target cross-compile)"

# 1. plugin library
PLUGIN_DIR="$DEST_PARENT/$OS/$GOARCH"
mkdir -p "$PLUGIN_DIR"
# CPA derives the plugin id and version from the file name
# (<id>[-v<version>]<ext>), so drop the os/arch suffix of the artifact name.
INSTALLED_FILE="${PLUGIN_ID}-v${VERSION}.${EXT}"
install -m 0755 "$SRC/$PLUGIN_FILE" "$PLUGIN_DIR/$INSTALLED_FILE"
say "plugin  → $PLUGIN_DIR/$INSTALLED_FILE"
OTHERS="$(find "$PLUGIN_DIR" -maxdepth 1 -type f -name "${PLUGIN_ID}-v*.${EXT}" ! -name "$INSTALLED_FILE" 2>/dev/null || true)"
if [ -n "$OTHERS" ]; then
  printf '\033[1;33mWARN:\033[0m other %s builds in %s — CPA picks the highest version; remove the ones you do not want:\n%s\n' \
    "$PLUGIN_ID" "$PLUGIN_DIR" "$OTHERS"
fi

# 2. captcha solver
STATE_DIR="$HOME/.zcode-cpa-plugin"
mkdir -p "$STATE_DIR"
install -m 0755 "$SRC/$SOLVER_FILE" "$STATE_DIR/captcha-solver"
say "solver  → $STATE_DIR/captcha-solver"

# 3. config hint
cat <<EOF

Next steps in CLIProxyAPI config.yaml:

  plugins:
    enabled: true
    dir: "$DEST_PARENT"
    configs:
      zcode:
        enabled: true
        priority: 10
        plan: "coding-plan"          # or "start-plan"
        claim:
          enabled: true
          poll_interval_minutes: 5
        captcha:
          enabled: true
          solver_path: "$STATE_DIR/captcha-solver"

Then restart cli-proxy-api and log in:

  curl -H "Authorization: Bearer \$MANAGEMENT_KEY" \\
    http://127.0.0.1:<port>/v0/management/zai-auth-url
EOF
