#!/usr/bin/env bash
# Reduced-width release GUI smoke evidence for NGX01. The harness starts the
# already-built release binary in an isolated Xvfb session, forces the minimum
# 1280x720 window, clicks the Network graph tab with XTEST, and captures PNG
# artifacts for finalize review. It never touches the user's real data directory.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-$ROOT/.devin/verification/ngx01-gui}
mkdir -p "$OUT"
cd "$ROOT"

if [ ! -x "$ROOT/target/release/spacenetmon" ]; then
    echo "gui-smoke-network-graph: target/release/spacenetmon missing; build release first" >&2
    exit 66
fi
missing=0
for tool in xvfb-run xwininfo python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "gui-smoke-network-graph: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi
if ! python3 - <<'PY' >/dev/null 2>&1
import Xlib
from Xlib.ext import xinput, xtest
import PIL
PY
then
    echo "gui-smoke-network-graph: python3 Xlib/XInput2 and PIL modules are required for XTEST capture" >&2
    exit 97
fi

tmp=$(mktemp -d /tmp/snm-gui-smoke.XXXXXX)
app_pid=""
wrapper_pid=""
final_evidence_written=0
cleanup() {
    # Preserve whatever evidence the Python probe managed to write, especially
    # when a smoke assertion exits before the normal end-of-probe copy step.
    if [ "$final_evidence_written" != 1 ] && [ -f "$tmp/evidence.txt" ]; then
        cp "$tmp/evidence.txt" "$OUT/evidence.txt" 2>/dev/null || true
    fi
    if [ -f "$tmp/gui.log" ]; then
        cp "$tmp/gui.log" "$OUT/gui.log" 2>/dev/null || true
    fi
    if [ -n "$app_pid" ] && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$app_pid" 2>/dev/null || break
            sleep 0.2
        done
    fi
    # Let xvfb-run observe the command exit and run its own EXIT trap, which
    # removes the temporary authority file and kills Xvfb. Killing the wrapper
    # immediately can strand the X server because a signal-terminated shell does
    # not reliably run that trap.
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
#!/usr/bin/env bash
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
    echo "gui-smoke-network-graph: Xvfb launcher did not create a display" >&2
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
    echo "gui-smoke-network-graph: release GUI did not start" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi

python3 - "$tmp" "$OUT" <<'PY'
import atexit
import sys
import time
from pathlib import Path

from PIL import Image, ImageChops, ImageStat
from Xlib import X, display
from Xlib.ext import xinput, xtest

tmp = Path(sys.argv[1])
out = Path(sys.argv[2])
evidence = []

def write_evidence_snapshot():
    try:
        with open(tmp / "evidence.txt", "w", encoding="utf-8") as handle:
            handle.write("\n".join(evidence) + "\n")
    except Exception:
        pass

atexit.register(write_evidence_snapshot)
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
    raise SystemExit("gui-smoke-network-graph: could not find the Space Net Monitor X11 window")

def wait_until_viewable(context, timeout=30):
    started = time.time()
    map_state = None
    while time.time() - started < timeout:
        try:
            map_state = win.get_attributes().map_state
        except Exception as exc:
            raise SystemExit(f"gui-smoke-network-graph: could not query window map state while waiting for {context}: {exc}")
        if map_state == X.IsViewable:
            evidence.append(f"window viewable for {context}: map_state={map_state} after {time.time() - started:.2f}s")
            return
        time.sleep(0.2)
    raise SystemExit(
        f"gui-smoke-network-graph: window did not become viewable for {context} within {timeout}s "
        f"(last X11 map_state={map_state}); XGetImage requires a viewable window"
    )

def focus_main_window(context):
    # Xvfb has no window manager to activate the application. Give the window
    # the same X11 input focus a desktop window manager would provide before
    # sending synthetic input; pointer-only XTEST events do not do this
    # implicitly, and auxiliary tray/popup windows can otherwise leave focus
    # unset or owned by a hidden window.
    disp.set_input_focus(win, X.RevertToParent, X.CurrentTime)
    disp.sync()
    time.sleep(0.2)
    focused_window = disp.get_input_focus().focus
    focused_xid = focused_window.id if hasattr(focused_window, "id") else focused_window
    if focused_xid != win.id:
        raise SystemExit(
            f"gui-smoke-network-graph: could not focus the application window for {context} "
            f"(focused XID {focused_xid!r}, wanted 0x{win.id:x})"
        )
    evidence.append(f"window input focus explicitly set for {context}: xid=0x{win.id:x}")

win.configure(x=0, y=0, width=1280, height=720)
disp.sync()
wait_until_viewable("initial show")
focus_main_window("initial pointer smoke")
time.sleep(4)
wait_until_viewable("initial capture", timeout=5)
geom = win.get_geometry()
evidence.append(f"window title: {window_name(win)}")
evidence.append(f"window geometry: {geom.width}x{geom.height}+{geom.x}+{geom.y}")
if geom.width != 1280 or geom.height != 720:
    raise SystemExit(f"gui-smoke-network-graph: expected 1280x720 window, got {geom.width}x{geom.height}")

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

def capture(label):
    png_path = out / f"{label}.png"
    wait_until_viewable(f"{label} capture", timeout=5)
    geom_now = win.get_geometry()
    image_reply = win.get_image(0, 0, geom_now.width, geom_now.height, X.ZPixmap, 0xFFFFFFFF)
    depth = image_reply.depth
    visual = visual_for_depth(depth, image_reply.visual)
    pixmap_format = next((item for item in disp.display.info.pixmap_formats if item["depth"] == depth), None)
    if visual is None or pixmap_format is None:
        raise SystemExit(f"gui-smoke-network-graph: unsupported X11 visual/depth {image_reply.visual}/{depth}")
    bpp = pixmap_format["bits_per_pixel"]
    if bpp not in (16, 24, 32):
        raise SystemExit(f"gui-smoke-network-graph: unsupported X11 bits-per-pixel {bpp}")
    pad = disp.display.info.bitmap_format_scanline_pad
    stride_bits = ((geom_now.width * bpp + pad - 1) // pad) * pad
    stride = stride_bits // 8
    pixel_bytes = (bpp + 7) // 8
    raw = image_reply.data
    if len(raw) < stride * geom_now.height:
        raise SystemExit(f"gui-smoke-network-graph: short X11 image reply ({len(raw)} bytes)")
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
    rgb = Image.frombytes("RGB", (geom_now.width, geom_now.height), bytes(pixels))
    rgb.save(png_path)
    probe = rgb.resize((160, 90))
    colors = len(set(probe.getdata()))
    mean = tuple(round(value, 2) for value in ImageStat.Stat(probe).mean)
    evidence.append(f"screenshot: {png_path} colors={colors} mean_rgb={mean}")
    if colors < 16:
        raise SystemExit(f"gui-smoke-network-graph: {label} appears blank or uniform (colors={colors})")
    return rgb

root.xinput_select_events([
    (
        xinput.AllMasterDevices,
        xinput.RawMotionMask | xinput.RawButtonPressMask | xinput.RawButtonReleaseMask,
    )
])
disp.sync()

def drain_raw_input_events():
    disp.sync()
    observed = []
    while disp.pending_events():
        event = disp.next_event()
        # XInput2 raw input events arrive as protocol GenericEvent (35) with
        # the XI2 event type in evtype.
        if event.type == 35 and hasattr(event, "evtype"):
            observed.append(event.evtype)
    return observed

def raw_event_names(events):
    names = {
        xinput.RawMotion: "RawMotion",
        xinput.RawButtonPress: "RawButtonPress",
        xinput.RawButtonRelease: "RawButtonRelease",
    }
    return [names.get(event, f"XI2-{event}") for event in events]

def click_relative(rel_x, rel_y):
    abs_x = geom.x + rel_x
    abs_y = geom.y + rel_y
    focus_main_window("Network graph input")
    drain_raw_input_events()
    xtest.fake_input(disp, X.MotionNotify, x=abs_x, y=abs_y)
    disp.sync()
    time.sleep(0.15)
    pointer = root.query_pointer()
    motion_events = drain_raw_input_events()
    xtest.fake_input(disp, X.ButtonPress, detail=1)
    disp.sync()
    time.sleep(0.12)
    xtest.fake_input(disp, X.ButtonRelease, detail=1)
    disp.sync()
    time.sleep(0.15)
    button_events = drain_raw_input_events()
    observed = motion_events + button_events
    evidence.append(f"click target: root {abs_x},{abs_y} (window-relative {rel_x},{rel_y}, intended network-graph target)")
    evidence.append(f"pointer after synthetic motion: root {pointer.root_x},{pointer.root_y}")
    evidence.append(f"raw injected input observed: {','.join(raw_event_names(observed)) or 'none'}")
    if pointer.root_x != abs_x or pointer.root_y != abs_y:
        raise SystemExit(
            f"gui-smoke-network-graph: synthetic pointer motion did not reach the target "
            f"(got {pointer.root_x},{pointer.root_y}, wanted {abs_x},{abs_y})"
        )
    missing_buttons = [
        name
        for event, name in ((xinput.RawButtonPress, "RawButtonPress"), (xinput.RawButtonRelease, "RawButtonRelease"))
        if event not in button_events
    ]
    if missing_buttons:
        raise SystemExit(
            f"gui-smoke-network-graph: XTEST button injection was not observed ({', '.join(missing_buttons)} missing)"
        )

before = capture("01-overview-1280x720")
# At the 1280 px minimum width the tab strip fits horizontally. This coordinate
# is inside the static third IconTabButton (`Network graph`) in ui.rs. The PNG
# screenshots remain the primary visual proof rather than OCR-style assertions.
network_graph_click_x = 275
click_relative(network_graph_click_x, 73)
time.sleep(4)
graph = capture("02-network-graph-1280x720")

# The selected Network graph tab receives a visibly different background.
def channel_distance(a, b):
    return max(abs(int(a[index]) - int(b[index])) for index in range(3))
click_x = network_graph_click_x
region_x0 = max(0, click_x - 120)
region_x1 = min(before.width, click_x + 120)
changed_tab_pixels = 0
for sample_x in range(region_x0, region_x1):
    for sample_y in range(55, 91):
        if channel_distance(before.getpixel((sample_x, sample_y)), graph.getpixel((sample_x, sample_y))) > 20:
            changed_tab_pixels += 1
evidence.append(f"tab-strip changed pixels near Network graph click: {changed_tab_pixels} in x {region_x0}..{region_x1}, y 55..90")
if changed_tab_pixels < 80:
    raise SystemExit(f"gui-smoke-network-graph: tab strip did not change enough near the Network graph click ({changed_tab_pixels} pixels)")

width = min(before.width, graph.width)
height = min(before.height, graph.height)
content_box = (0, 100, width, height)
diff = ImageChops.difference(before.crop(content_box), graph.crop(content_box))
changed = 0
total = diff.width * diff.height
for pixel in diff.getdata():
    if max(pixel) > 20:
        changed += 1
ratio = changed / total if total else 0.0
evidence.append(f"Network graph content-difference ratio: {ratio:.4f} (heuristic threshold 0.0400)")
if ratio < 0.04:
    raise SystemExit(f"gui-smoke-network-graph: Network graph click did not materially change the content area (ratio {ratio:.4f})")

# The Legend button is the sixth control in the graph header at the fixed
# minimum width. Opening it must paint the bounded legend panel over the upper
# left of the canvas. This is coordinate smoke evidence, not proof of every
# interactive state; the retained PNGs are reviewed during finalize.
click_relative(428, 127)
time.sleep(1)
legend = capture("03-network-graph-legend-1280x720")
legend_box = (16, 185, min(520, graph.width), min(360, graph.height))
legend_diff = ImageChops.difference(graph.crop(legend_box), legend.crop(legend_box))
legend_changed = 0
legend_total = legend_diff.width * legend_diff.height
for pixel in legend_diff.getdata():
    if max(pixel) > 12:
        legend_changed += 1
legend_ratio = legend_changed / legend_total if legend_total else 0.0
evidence.append(f"legend-region changed pixels: {legend_changed}/{legend_total} ratio={legend_ratio:.4f}")
if legend_changed < 100:
    raise SystemExit(f"gui-smoke-network-graph: Legend click did not visibly open the legend panel ({legend_changed} pixels)")

with open(tmp / "evidence.txt", "w", encoding="utf-8") as handle:
    handle.write("\n".join(evidence) + "\n")
with open(tmp / "window-id", "w", encoding="utf-8") as handle:
    handle.write(str(win.id))
PY

if ! kill -0 "$app_pid" 2>/dev/null; then
    echo "gui-smoke-network-graph: release GUI exited during smoke" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi
if grep -Eiq 'thread .*panicked|panic!|fatal error' "$tmp/gui.log" 2>/dev/null; then
    echo "gui-smoke-network-graph: release GUI log contains panic/fatal text" >&2
    cat "$tmp/gui.log" >&2
    exit 1
fi

window_id=$(cat "$tmp/window-id")
xwininfo -id "$window_id" >"$OUT/xwininfo.txt" 2>&1 || true
cp "$tmp/gui.log" "$OUT/gui.log"
{
    cat "$tmp/evidence.txt"
    echo "process: alive pid $app_pid at capture completion"
    echo "artifacts: $OUT/01-overview-1280x720.png, $OUT/02-network-graph-1280x720.png, and $OUT/03-network-graph-legend-1280x720.png"
    echo "note: Xvfb has no real desktop tray host; StatusNotifier fallback text is expected and screenshots are retained for finalize visual review"
} >"$OUT/evidence.txt"
final_evidence_written=1
cat "$OUT/evidence.txt"
echo "gui-smoke-network-graph: PASS"
