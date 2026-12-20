#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX=${PREFIX:-/usr/local}

if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        exec sudo env PREFIX="$PREFIX" sh "$0" "$@"
    fi
    echo "This installer needs administrator privileges. Run it as root or install sudo." >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    aarch64|arm64) ARCH=aarch64 ;;
    *)
        echo "Unsupported Linux architecture: $(uname -m). This package contains x86_64 and aarch64 builds." >&2
        exit 1
        ;;
esac

GUI_BIN="$ROOT/bin/$ARCH/spacenetmon"
DAEMON_BIN="$ROOT/bin/$ARCH/spacenetmond"
AI_BIN="$ROOT/bin/$ARCH/spacenetmon-ai"
if [ ! -f "$GUI_BIN" ] || [ ! -f "$DAEMON_BIN" ] || [ ! -f "$AI_BIN" ]; then
    echo "The package is incomplete: missing binaries for $ARCH." >&2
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
install -m 0644 "$ROOT/desktop/spacenetmon.desktop" "$PREFIX/share/applications/spacenetmon.desktop"
install -m 0644 "$ROOT/desktop/spacenetmon.png" "$PREFIX/share/icons/hicolor/512x512/apps/spacenetmon.png"
install -m 0644 "$ROOT/catalog/catalog.sqlite" "$PREFIX/share/spacenetmon/catalog/catalog.sqlite"
install -m 0644 "$ROOT/catalog/catalog-ccbysa.sqlite" "$PREFIX/share/spacenetmon/catalog/catalog-ccbysa.sqlite"
if command -v systemctl >/dev/null 2>&1; then
    mkdir -p /etc/systemd/system
    install -m 0644 "$ROOT/systemd/spacenetmond.service" /etc/systemd/system/spacenetmond.service
fi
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

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$PREFIX/share/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q "$PREFIX/share/icons/hicolor" >/dev/null 2>&1 || true
fi

cat <<MSG
Space Net Monitor has been installed for Linux/$ARCH.

Start it from the application menu or run:
  spacenetmon

The privileged daemon binary was installed at $PREFIX/sbin/spacenetmond, and the
optional local Assistant helper was installed beside the GUI at
$PREFIX/bin/spacenetmon-ai. No service was enabled automatically. Open Space Net Monitor and use "Install service"
only if you want the optional enforcement daemon.
MSG
