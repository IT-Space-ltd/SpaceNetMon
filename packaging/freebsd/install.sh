#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX=${PREFIX:-/usr/local}

if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        exec sudo env PREFIX="$PREFIX" sh "$0" "$@"
    elif command -v doas >/dev/null 2>&1; then
        exec doas env PREFIX="$PREFIX" sh "$0" "$@"
    fi
    echo "This installer needs administrator privileges. Run it as root or install sudo/doas." >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    *)
        echo "Unsupported FreeBSD architecture: $(uname -m). This package contains an x86_64 build." >&2
        exit 1
        ;;
esac

GUI_BIN="$ROOT/bin/$ARCH/spacenetmon"
DAEMON_BIN="$ROOT/bin/$ARCH/spacenetmond"
AI_BIN="$ROOT/bin/$ARCH/spacenetmon-ai"
if [ ! -f "$GUI_BIN" ] || [ ! -f "$DAEMON_BIN" ] || [ ! -f "$AI_BIN" ]; then
    echo "The package is incomplete: missing binaries for FreeBSD/$ARCH." >&2
    exit 1
fi

mkdir -p \
    "$PREFIX/bin" \
    "$PREFIX/sbin" \
    "$PREFIX/share/applications" \
    "$PREFIX/share/icons/hicolor/512x512/apps" \
    "$PREFIX/share/spacenetmon/catalog" \
    "$PREFIX/share/doc/spacenetmon"

install -m 0755 "$GUI_BIN" "$PREFIX/bin/spacenetmon"
install -m 0755 "$DAEMON_BIN" "$PREFIX/sbin/spacenetmond"
install -m 0755 "$AI_BIN" "$PREFIX/bin/spacenetmon-ai"
install -m 0644 "$ROOT/desktop/spacenetmon.desktop" "$PREFIX/share/applications/spacenetmon.desktop" 2>/dev/null || true
install -m 0644 "$ROOT/desktop/spacenetmon.png" "$PREFIX/share/icons/hicolor/512x512/apps/spacenetmon.png"
install -m 0644 "$ROOT/catalog/catalog.sqlite" "$PREFIX/share/spacenetmon/catalog/catalog.sqlite"
install -m 0644 "$ROOT/catalog/catalog-ccbysa.sqlite" "$PREFIX/share/spacenetmon/catalog/catalog-ccbysa.sqlite"
if [ -f "$ROOT/LICENSE" ]; then
    install -m 0644 "$ROOT/LICENSE" "$PREFIX/share/doc/spacenetmon/LICENSE"
fi
if [ -d "$ROOT/licenses" ]; then
    mkdir -p "$PREFIX/share/doc/spacenetmon/licenses"
    cp "$ROOT/licenses"/* "$PREFIX/share/doc/spacenetmon/licenses/" 2>/dev/null || true
fi
if [ -d "$ROOT/catalog-licenses" ]; then
    mkdir -p "$PREFIX/share/doc/spacenetmon/catalog-licenses"
    cp "$ROOT/catalog-licenses"/* "$PREFIX/share/doc/spacenetmon/catalog-licenses/" 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$PREFIX/share/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q "$PREFIX/share/icons/hicolor" >/dev/null 2>&1 || true
fi

cat <<MSG
Space Net Monitor has been installed for FreeBSD/$ARCH.

Start it from the application menu or run:
  spacenetmon

The daemon binary was installed at $PREFIX/sbin/spacenetmond, and the optional
local Assistant helper was installed beside the GUI at $PREFIX/bin/spacenetmon-ai.
FreeBSD service installation and firewall/DNS enforcement are currently unsupported and experimental.
The build is intended for desktop interface/traffic evaluation; it is not a fully
validated per-connection monitoring or enforcement release. If the GUI cannot start
on a minimal desktop, install runtime libraries with:
  pkg install fontconfig libxkbcommon libxcb wayland dbus
MSG
