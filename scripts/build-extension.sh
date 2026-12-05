#!/usr/bin/env bash
# Builds the Safari web extension into build/WebExtension/:
#   1. copies the unmodified upstream extension (upstream/keepassxc-browser)
#   2. copies the Safari overlay (safari-overlay/) over it (same-path files are replaced)
#   3. removes Chrome-only entry files that the Safari manifest does not reference
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SRC_DIR="$PROJECT_ROOT/upstream/keepassxc-browser"
OVERLAY_DIR="$PROJECT_ROOT/safari-overlay"
OUT_DIR="$PROJECT_ROOT/build/WebExtension"
MANIFEST="$OUT_DIR/manifest.json"

# Removes a path from the output only if the Safari manifest does not reference it.
# $1: path relative to OUT_DIR, $2: string that the manifest would contain if it referenced the path
remove_if_unreferenced() {
    local rel_path="$1"
    local manifest_needle="$2"

    if grep -qF -- "$manifest_needle" "$MANIFEST"; then
        echo "keep:   $rel_path (referenced by manifest)"
    else
        rm -rf -- "${OUT_DIR:?}/$rel_path"
        echo "remove: $rel_path (not referenced by manifest)"
    fi
}

if [ ! -d "$SRC_DIR" ]; then
    echo "error: upstream extension not found: $SRC_DIR" >&2
    exit 1
fi
if [ ! -d "$OVERLAY_DIR" ]; then
    echo "error: overlay directory not found: $OVERLAY_DIR" >&2
    exit 1
fi

rm -rf -- "$OUT_DIR"
mkdir -p -- "$OUT_DIR"

cp -R "$SRC_DIR/." "$OUT_DIR/"
cp -R "$OVERLAY_DIR/." "$OUT_DIR/"

if [ ! -f "$MANIFEST" ]; then
    echo "error: manifest missing after overlay copy: $MANIFEST" >&2
    exit 1
fi

# Chrome MV3 service worker entry point: Safari uses background.scripts instead
remove_if_unreferenced "background/background_service.js" "background/background_service.js"
# Offscreen document (Chrome only). background/offscreen.js is kept if a background script still loads it
remove_if_unreferenced "background/offscreen.js" "background/offscreen.js"
remove_if_unreferenced "offscreen" "offscreen/"

echo "build complete: $OUT_DIR"
