#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-$ROOT/.devin/verification/ai06-gui}
mkdir -p "$OUT"
cd "$ROOT"

if [ ! -x "$ROOT/target/release/spacenetmon" ]; then
    echo "gui-smoke-assistant: target/release/spacenetmon missing; build release first" >&2
    exit 66
fi
missing=0
for tool in xvfb-run xwininfo python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "gui-smoke-assistant: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi
if ! python3 - <<'PY' >/dev/null 2>&1
import Xlib
import PIL
PY
then
    echo "gui-smoke-assistant: python3 Xlib and PIL modules are required for XTEST capture" >&2
    exit 97
fi

tmp=$(mktemp -d /tmp/snm-gui-smoke.XXXXXX)
app_pid=""
wrapper_pid=""
cleanup() {
    if [ -n "$app_pid" ] && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$app_pid" 2>/dev/null || break
            sleep 0.2
        done
    fi
    if [ -n "$wrapper_pid" ]; then
        for _ in $(seq 1 50); do
            kill -0 "$wrapper_pid" 2>/dev/null || break
            state=$(awk '{print $3}' "/proc/$wrapper_pid/stat" 2>/dev/null || echo Z)
            [ "$state" != Z ] || break
            sleep 0.1
        done
        if kill -0 "$wrapper_pid" 2>/dev/null; then
            state=$(awk '{print $3}' "/proc/$wrapper_pid/stat" 2>/dev/null || echo Z)
            if [ "$state" != Z ]; then
                kill "$wrapper_pid" 2>/dev/null || true
            fi
        fi
        wait "$wrapper_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

cp "$ROOT/target/release/spacenetmon" "$tmp/spacenetmon-smoke"
mkdir -p "$tmp/data"
cat >"$tmp/launch.sh" <<LAUNCHER
printf '%s' "\$DISPLAY" >"$tmp/display"
printf '%s' "\${XAUTHORITY:-}" >"$tmp/xauthority"
exec env -u WAYLAND_DISPLAY SPACENETMON_DATA_DIR="$tmp/data" "$tmp/spacenetmon-smoke" >"$tmp/gui.log" 2>&1
LAUNCHER
chmod +x "$tmp/launch.sh"

xvfb-run -a -s '-screen 0 1280x760x24' "$tmp/launch.sh" >"$tmp/xvfb.stdout" 2>"$tmp/xvfb.stderr" &
wrapper_pid=$!

display_ready=0
for _ in $(seq 1 100); do
    if [ -s "$tmp/display" ]; then
        display_ready=1
        break
    fi
    if ! kill -0 "$wrapper_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if [ "$display_ready" -ne 1 ]; then
    echo "gui-smoke-assistant: Xvfb launcher did not create a display" >&2
    cat "$tmp/xvfb.stderr" >&2 2>/dev/null || true
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi
export DISPLAY=$(cat "$tmp/display")
if [ -s "$tmp/xauthority" ]; then
    export XAUTHORITY=$(cat "$tmp/xauthority")
fi

for _ in $(seq 1 100); do
    for pid in $(pgrep -f "$tmp/spacenetmon-smoke" 2>/dev/null || true); do
        if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon-smoke" ]; then
            app_pid=$pid
            break
        fi
    done
    [ -n "$app_pid" ] && break
    sleep 0.1
done
if [ -z "$app_pid" ]; then
    echo "gui-smoke-assistant: release GUI did not start" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi

python3 - "$tmp" "$OUT" <<'PY'
import sys
import time
from pathlib import Path

from PIL import Image, ImageStat
from Xlib import X, XK, display
from Xlib.ext import xtest

tmp = Path(sys.argv[1])
out = Path(sys.argv[2])
evidence = []
disp = display.Display()
root = disp.screen().root

def window_name(win):
    try:
        return win.get_wm_name() or ""
    except Exception:
        return ""

def find_window():
    try:
        children = root.query_tree().children
    except Exception:
        return None
    for win in children:
        if window_name(win) == "Space Net Monitor":
            return win
    return None

deadline = time.time() + 15
win = None
while time.time() < deadline:
    win = find_window()
    if win is not None:
        break
    time.sleep(0.2)
if win is None:
    raise SystemExit("gui-smoke-assistant: could not find the Space Net Monitor X11 window")

def wait_until_viewable(context, timeout=30):
    started = time.time()
    map_state = None
    while time.time() - started < timeout:
        try:
            map_state = win.get_attributes().map_state
        except Exception as exc:
            raise SystemExit(f"gui-smoke-assistant: could not query window map state while waiting for {context}: {exc}")
        if map_state == X.IsViewable:
            evidence.append(f"window viewable for {context}: map_state={map_state} after {time.time() - started:.2f}s")
            return
        time.sleep(0.2)
    raise SystemExit(
        f"gui-smoke-assistant: window did not become viewable for {context} within {timeout}s "
        f"(last X11 map_state={map_state}); XGetImage requires a viewable window"
    )

win.configure(x=0, y=0, width=1280, height=720)
disp.sync()
wait_until_viewable("initial show")
win.clear_area(0, 0, 1280, 720, exposures=True)
disp.sync()
# Xvfb has no window manager to activate the application. Give the window the
# same X11 input focus a desktop window manager would provide before sending
# keyboard input; pointer-only XTEST events do not do this implicitly.
disp.set_input_focus(win, X.RevertToParent, X.CurrentTime)
disp.sync()
time.sleep(0.2)
focused_window = disp.get_input_focus().focus
focused_xid = focused_window.id if hasattr(focused_window, "id") else focused_window
if focused_xid != win.id:
    raise SystemExit(
        f"gui-smoke-assistant: could not focus the application window for keyboard input "
        f"(focused XID {focused_xid!r}, wanted 0x{win.id:x})"
    )
evidence.append(f"window input focus explicitly set for keyboard smoke: xid=0x{win.id:x}")
time.sleep(4)
wait_until_viewable("initial capture", timeout=5)
geom = win.get_geometry()
evidence.append(f"window title: {window_name(win)}")
evidence.append(f"window geometry: {geom.width}x{geom.height}+{geom.x}+{geom.y}")
if geom.width != 1280 or geom.height != 720:
    raise SystemExit(f"gui-smoke-assistant: expected 1280x720 window, got {geom.width}x{geom.height}")

def visual_for_depth(depth, visual_id):
    for depth_info in disp.screen().allowed_depths:
        if depth_info.depth != depth:
            continue
        for visual in depth_info.visuals:
            if visual["visual_id"] == visual_id:
                return visual
    return None

def mask_to_8bit(pixel, mask):
    if not mask:
        return 0
    shift = (mask & -mask).bit_length() - 1
    bits = mask.bit_count()
    maximum = (1 << bits) - 1
    return ((pixel & mask) >> shift) * 255 // maximum

def read_window_image(label):
    wait_until_viewable(f"{label} capture", timeout=5)
    geom_now = win.get_geometry()
    image_reply = win.get_image(0, 0, geom_now.width, geom_now.height, X.ZPixmap, 0xFFFFFFFF)
    depth = image_reply.depth
    visual = visual_for_depth(depth, image_reply.visual)
    pixmap_format = next((item for item in disp.display.info.pixmap_formats if item["depth"] == depth), None)
    if visual is None or pixmap_format is None:
        raise SystemExit(f"gui-smoke-assistant: unsupported X11 visual/depth {image_reply.visual}/{depth}")
    bpp = pixmap_format["bits_per_pixel"]
    if bpp not in (16, 24, 32):
        raise SystemExit(f"gui-smoke-assistant: unsupported X11 bits-per-pixel {bpp}")
    pad = disp.display.info.bitmap_format_scanline_pad
    stride_bits = ((geom_now.width * bpp + pad - 1) // pad) * pad
    stride = stride_bits // 8
    pixel_bytes = (bpp + 7) // 8
    raw = image_reply.data
    if len(raw) < stride * geom_now.height:
        raise SystemExit(f"gui-smoke-assistant: short X11 image reply ({len(raw)} bytes)")
    byteorder = "little" if disp.display.info.image_byte_order == 0 else "big"
    pixels = bytearray(geom_now.width * geom_now.height * 3)
    write = 0
    for row in range(geom_now.height):
        base = row * stride
        for col in range(geom_now.width):
            start = base + col * pixel_bytes
            value = int.from_bytes(raw[start:start + pixel_bytes], byteorder)
            pixels[write] = mask_to_8bit(value, visual["red_mask"])
            pixels[write + 1] = mask_to_8bit(value, visual["green_mask"])
            pixels[write + 2] = mask_to_8bit(value, visual["blue_mask"])
            write += 3
    return Image.frombytes("RGB", (geom_now.width, geom_now.height), bytes(pixels))

def capture(label, render_timeout=12):
    png_path = out / f"{label}.png"
    deadline = time.monotonic() + render_timeout
    attempts = 0
    while True:
        attempts += 1
        rgb = read_window_image(label)
        probe = rgb.resize((160, 90))
        colors = len(set(probe.getdata()))
        mean = tuple(round(value, 2) for value in ImageStat.Stat(probe).mean)
        if colors >= 16:
            rgb.save(png_path)
            evidence.append(f"screenshot: {png_path} colors={colors} mean_rgb={mean} render_attempts={attempts}")
            return rgb
        if time.monotonic() >= deadline:
            rgb.save(png_path)
            evidence.append(f"screenshot: {png_path} colors={colors} mean_rgb={mean} render_attempts={attempts}")
            raise SystemExit(
                f"gui-smoke-assistant: {label} appears blank or uniform after {render_timeout}s "
                f"and {attempts} capture attempt(s) (colors={colors})"
            )
        time.sleep(0.5)

def click_relative(rel_x, rel_y):
    abs_x = geom.x + rel_x
    abs_y = geom.y + rel_y
    xtest.fake_input(disp, X.MotionNotify, root=root, x=abs_x, y=abs_y)
    disp.sync()
    time.sleep(0.15)
    xtest.fake_input(disp, X.ButtonPress, detail=1, x=abs_x, y=abs_y)
    disp.sync()
    time.sleep(0.12)
    xtest.fake_input(disp, X.ButtonRelease, detail=1, x=abs_x, y=abs_y)
    disp.sync()
    evidence.append(f"click target: root {abs_x},{abs_y} (window-relative {rel_x},{rel_y}, intended Assistant button)")

before = capture("01-overview-1280x720", render_timeout=20)
click_relative(730, 26)
time.sleep(2)
after = capture("02-assistant-review-1280x720")

def channel_distance(a, b):
    return max(abs(int(a[index]) - int(b[index])) for index in range(3))

def panel_like_ratio(image):
    panel_colors = ((6, 51, 69), (244, 247, 248))
    panel_width = min(570, image.width)
    box = (image.width - panel_width, 45, image.width, image.height)
    crop = image.crop(box)
    total = crop.width * crop.height
    matching = 0
    for pixel in crop.getdata():
        if min(channel_distance(pixel, color) for color in panel_colors) <= 2:
            matching += 1
    return matching / total if total else 0.0

panel_ratio = panel_like_ratio(after)
evidence.append(f"assistant-panel-color ratio: {panel_ratio:.4f} (heuristic threshold 0.2000)")
if panel_ratio < 0.20:
    raise SystemExit(f"gui-smoke-assistant: Assistant click did not show the opaque review panel (ratio {panel_ratio:.4f})")

def press_keysym(keysym):
    keycode = disp.keysym_to_keycode(keysym)
    xtest.fake_input(disp, X.KeyPress, keycode)
    disp.sync()
    time.sleep(0.08)
    xtest.fake_input(disp, X.KeyRelease, keycode)
    disp.sync()

press_keysym(XK.XK_Escape)
time.sleep(1)
closed = capture("03-assistant-escape-close-1280x720")
closed_ratio = panel_like_ratio(closed)
evidence.append(f"assistant-panel-color ratio after Escape: {closed_ratio:.4f} (heuristic close threshold 0.0800)")
if closed_ratio > 0.08:
    raise SystemExit(f"gui-smoke-assistant: Escape did not close the review panel (ratio {closed_ratio:.4f})")

# Reopen while the wide toolbar hit target is visible, then resize the bare
# Xvfb window. This exercises the panel's reduced-width layout path; the
# horizontally scrollable toolbar intentionally keeps the Assistant control reachable
# by scrolling rather than compressing every toolbar control into 700 px.
click_relative(730, 26)
time.sleep(1)
win.configure(x=0, y=0, width=700, height=620)
disp.sync()
win.clear_area(0, 0, 700, 620, exposures=True)
disp.sync()
time.sleep(2)
reduced = capture("04-assistant-review-reduced-700x620")
reduced_geom = win.get_geometry()
evidence.append(
    f"reduced-width geometry: {reduced_geom.width}x{reduced_geom.height}+{reduced_geom.x}+{reduced_geom.y}"
)
if reduced_geom.width != 700 or reduced_geom.height != 620:
    raise SystemExit(
        f"gui-smoke-assistant: expected reduced 700x620 window, got {reduced_geom.width}x{reduced_geom.height}"
    )
reduced_ratio = panel_like_ratio(reduced)
evidence.append(f"reduced-width assistant-panel-color ratio: {reduced_ratio:.4f} (heuristic threshold 0.2000)")
if reduced_ratio < 0.20:
    raise SystemExit(f"gui-smoke-assistant: reduced-width review panel did not remain visible (ratio {reduced_ratio:.4f})")

# Settings -> Assistant at reduced width. Escape closes the review panel,
# the window is restored to the wide geometry so the Settings tab hit target is
# deterministic, and the Assistant settings category is opened through the same
# click path a user takes. Pixel-diff assertions are deliberately heuristic;
# the captures are retained for finalize visual review.
press_keysym(XK.XK_Escape)
time.sleep(1)
win.configure(x=0, y=0, width=1280, height=720)
disp.sync()
win.clear_area(0, 0, 1280, 720, exposures=True)
disp.sync()
time.sleep(2)
click_relative(1112, 71)
time.sleep(2)
settings_general = capture("05-settings-1280x720")
click_relative(100, 474)
time.sleep(2)
settings_assistant = capture("06-settings-assistant-1280x720")

def differing_pixel_ratio(left, right):
    if left.size != right.size:
        return 1.0
    total = left.width * left.height
    differing = 0
    for left_pixel, right_pixel in zip(left.getdata(), right.getdata()):
        if channel_distance(left_pixel, right_pixel) > 8:
            differing += 1
    return differing / total if total else 0.0

category_diff = differing_pixel_ratio(settings_general, settings_assistant)
evidence.append(f"settings-category pixel-diff ratio after Assistant nav click: {category_diff:.4f} (heuristic threshold 0.0200; live-toolbar counter noise stays far below, a real category change replaces most of the content area)")
if category_diff < 0.02:
    raise SystemExit(
        f"gui-smoke-assistant: Assistant settings nav click did not change the settings category (diff {category_diff:.4f})"
    )
win.configure(x=0, y=0, width=700, height=620)
disp.sync()
win.clear_area(0, 0, 700, 620, exposures=True)
disp.sync()
time.sleep(2)
settings_reduced = capture("07-settings-assistant-reduced-700x620")
settings_reduced_geom = win.get_geometry()
evidence.append(
    f"reduced-width settings geometry: {settings_reduced_geom.width}x{settings_reduced_geom.height}+{settings_reduced_geom.x}+{settings_reduced_geom.y}"
)
if settings_reduced_geom.width != 700 or settings_reduced_geom.height != 620:
    raise SystemExit(
        f"gui-smoke-assistant: expected reduced 700x620 settings window, got {settings_reduced_geom.width}x{settings_reduced_geom.height}"
    )
reduced_diff = differing_pixel_ratio(settings_assistant, settings_reduced)
evidence.append(f"reduced-width settings pixel-diff ratio: {reduced_diff:.4f} (heuristic layout-change threshold 0.0200)")
if reduced_diff < 0.02:
    raise SystemExit(
        f"gui-smoke-assistant: reduced-width settings capture is indistinguishable from the wide capture (diff {reduced_diff:.4f})"
    )

with open(tmp / "evidence.txt", "w", encoding="utf-8") as handle:
    handle.write("\n".join(evidence) + "\n")
with open(tmp / "window-id", "w", encoding="utf-8") as handle:
    handle.write(str(win.id))
PY

if ! kill -0 "$app_pid" 2>/dev/null; then
    echo "gui-smoke-assistant: release GUI exited during smoke" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi
if grep -Eiq 'thread .*panicked|panic!|fatal error' "$tmp/gui.log" 2>/dev/null; then
    echo "gui-smoke-assistant: release GUI log contains panic/fatal text" >&2
    cat "$tmp/gui.log" >&2
    exit 1
fi

window_id=$(cat "$tmp/window-id")
xwininfo -id "$window_id" >"$OUT/xwininfo.txt" 2>&1 || true
cp "$tmp/gui.log" "$OUT/gui.log"
{
    cat "$tmp/evidence.txt"
    echo "process: alive pid $app_pid at capture completion"
    echo "artifacts: $OUT/01-overview-1280x720.png, $OUT/02-assistant-review-1280x720.png, $OUT/03-assistant-escape-close-1280x720.png, $OUT/04-assistant-review-reduced-700x620.png, $OUT/05-settings-1280x720.png, $OUT/06-settings-assistant-1280x720.png, and $OUT/07-settings-assistant-reduced-700x620.png"
    echo "note: Xvfb has no real desktop tray host; StatusNotifier fallback text is expected and screenshots are retained for finalize visual review"
} >"$OUT/evidence.txt"
cat "$OUT/evidence.txt"
echo "gui-smoke-assistant: PASS"
