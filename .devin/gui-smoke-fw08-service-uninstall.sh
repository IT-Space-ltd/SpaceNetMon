#!/usr/bin/env bash
# Reduced-width release GUI smoke evidence for FW08. The harness starts the
# already-built release binary in an isolated Xvfb session, opens Settings ->
# Adblock lists, exercises the uninstall confirmation cancel path, then confirms
# through a deterministic pkexec test double that drives the same argv into a
# non-destructive beside-the-app daemon shim. The host polkit agent is
# intentionally not involved: whether it presents an interactive prompt is
# session-dependent and cannot complete in unattended Xvfb evidence. The daemon
# shim can remove only the isolated temporary service marker, never a host
# service. The harness never touches the user's real data directory.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-$ROOT/.devin/verification/fw08-gui}
mkdir -p "$OUT"
cd "$ROOT"

if [ ! -x "$ROOT/target/release/spacenetmon" ]; then
    echo "gui-smoke-fw08-service-uninstall: target/release/spacenetmon missing; build release first" >&2
    exit 66
fi
missing=0
for tool in xvfb-run xwininfo python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "gui-smoke-fw08-service-uninstall: missing required tool: $tool" >&2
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
    echo "gui-smoke-fw08-service-uninstall: python3 Xlib/XInput2 and PIL modules are required for XTEST capture" >&2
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
: >"$tmp/service-marker"
cat >"$tmp/spacenetmond" <<SHIM
#!/usr/bin/env sh
if [ "\${1:-}" != "uninstall" ]; then
    echo "fw08 smoke daemon invoked with wrong argument: \${1:-missing}" >&2
    exit 42
fi
echo "fw08 smoke daemon uninstall invoked" >&2
rm -f "$tmp/service-marker"
echo "fw08 smoke uninstall completed"
SHIM
chmod +x "$tmp/spacenetmond"
mkdir -p "$tmp/bin"
cat >"$tmp/bin/pkexec" <<PKEXEC_SHIM
#!/usr/bin/env bash
set -u
count_file="$tmp/pkexec-count"
count=0
if [ -f "\$count_file" ]; then
    count=\$(cat "\$count_file")
fi
count=\$((count + 1))
printf '%s\n' "\$count" >"\$count_file"
if [ "\$#" -ne 2 ] || [ "\${1:-}" != "$tmp/spacenetmond" ] || [ "\${2:-}" != "uninstall" ]; then
    echo "fw08 smoke pkexec received unexpected argv: \$*" >&2
    exit 42
fi
if [ "\$count" -eq 1 ]; then
    echo "fw08 smoke pkexec authentication cancelled deterministically" >&2
    exit 126
fi
echo "fw08 smoke pkexec invoking the isolated daemon uninstall shim" >&2
"\$@"
PKEXEC_SHIM
chmod +x "$tmp/bin/pkexec"
cat >"$tmp/launch.sh" <<LAUNCHER
#!/usr/bin/env bash
export PATH="$tmp/bin:\$PATH"
printf '%s' "\$DISPLAY" >"$tmp/display"
printf '%s' "\${XAUTHORITY:-}" >"$tmp/xauthority"
exec env -u WAYLAND_DISPLAY SPACENETMON_DATA_DIR="$tmp/data" SPACENETMON_TEST_LINUX_SERVICE_UNIT_PATH="$tmp/service-marker" "$tmp/spacenetmon-smoke" >"$tmp/gui.log" 2>&1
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
    echo "gui-smoke-fw08-service-uninstall: Xvfb launcher did not create a display" >&2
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
    echo "gui-smoke-fw08-service-uninstall: release GUI did not start" >&2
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
    raise SystemExit("gui-smoke-fw08-service-uninstall: could not find the Space Net Monitor X11 window")

def wait_until_viewable(context, timeout=30):
    started = time.time()
    map_state = None
    while time.time() - started < timeout:
        try:
            map_state = win.get_attributes().map_state
        except Exception as exc:
            raise SystemExit(f"gui-smoke-fw08-service-uninstall: could not query window map state while waiting for {context}: {exc}")
        if map_state == X.IsViewable:
            evidence.append(f"window viewable for {context}: map_state={map_state} after {time.time() - started:.2f}s")
            return
        time.sleep(0.2)
    raise SystemExit(
        f"gui-smoke-fw08-service-uninstall: window did not become viewable for {context} within {timeout}s "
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
            f"gui-smoke-fw08-service-uninstall: could not focus the application window for {context} "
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
    raise SystemExit(f"gui-smoke-fw08-service-uninstall: expected 1280x720 window, got {geom.width}x{geom.height}")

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
        raise SystemExit(f"gui-smoke-fw08-service-uninstall: unsupported X11 visual/depth {image_reply.visual}/{depth}")
    bpp = pixmap_format["bits_per_pixel"]
    if bpp not in (16, 24, 32):
        raise SystemExit(f"gui-smoke-fw08-service-uninstall: unsupported X11 bits-per-pixel {bpp}")
    pad = disp.display.info.bitmap_format_scanline_pad
    stride_bits = ((geom_now.width * bpp + pad - 1) // pad) * pad
    stride = stride_bits // 8
    pixel_bytes = (bpp + 7) // 8
    raw = image_reply.data
    if len(raw) < stride * geom_now.height:
        raise SystemExit(f"gui-smoke-fw08-service-uninstall: short X11 image reply ({len(raw)} bytes)")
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
        raise SystemExit(f"gui-smoke-fw08-service-uninstall: {label} appears blank or uniform (colors={colors})")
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
    focus_main_window("FW08 click")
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
    evidence.append(f"click target: root {abs_x},{abs_y} (window-relative {rel_x},{rel_y}, intended FW08 target)")
    evidence.append(f"pointer after synthetic motion: root {pointer.root_x},{pointer.root_y}")
    evidence.append(f"raw injected input observed: {','.join(raw_event_names(observed)) or 'none'}")
    if pointer.root_x != abs_x or pointer.root_y != abs_y:
        raise SystemExit(
            f"gui-smoke-fw08-service-uninstall: synthetic pointer motion did not reach the target "
            f"(got {pointer.root_x},{pointer.root_y}, wanted {abs_x},{abs_y})"
        )
    missing_buttons = [
        name
        for event, name in ((xinput.RawButtonPress, "RawButtonPress"), (xinput.RawButtonRelease, "RawButtonRelease"))
        if event not in button_events
    ]
    if missing_buttons:
        raise SystemExit(
            f"gui-smoke-fw08-service-uninstall: XTEST button injection was not observed ({', '.join(missing_buttons)} missing)"
        )

def diff_ratio(before_image, after_image, box, threshold=20):
    width = min(before_image.width, after_image.width)
    height = min(before_image.height, after_image.height)
    x0, y0, x1, y1 = box
    box = (max(0, x0), max(0, y0), min(width, x1), min(height, y1))
    diff = ImageChops.difference(before_image.crop(box), after_image.crop(box))
    changed = 0
    total = diff.width * diff.height
    for pixel in diff.getdata():
        if max(pixel) > threshold:
            changed += 1
    return changed / total if total else 0.0

def color_close(pixel, target, tolerance=8):
    return all(abs(int(pixel[index]) - target[index]) <= tolerance for index in range(3))

def find_color_region(image, target, box, tolerance=8, minimum=24):
    x0, y0, x1, y1 = box
    xs = []
    ys = []
    count = 0
    for y in range(y0, min(y1, image.height)):
        for x in range(x0, min(x1, image.width)):
            if color_close(image.getpixel((x, y)), target, tolerance):
                xs.append(x)
                ys.append(y)
                count += 1
    if count < minimum:
        return None
    return (min(xs), min(ys), max(xs), max(ys), count)

def region_center(region):
    x0, y0, x1, y1, _ = region
    return ((x0 + x1) // 2, (y0 + y1) // 2)

# Dark-theme destructive-button background from theme.slint. The smoke uses an
# isolated first-run database, whose default theme is dark.
danger_background = (0x57, 0x2A, 0x32)

before = capture("01-overview-1280x720")
# Settings is the final static tab. The coordinate is recorded explicitly;
# screenshots are retained for visual review just as in the other GUI smokes.
click_relative(1112, 71)
time.sleep(2)
settings_general = capture("02-settings-general")
settings_ratio = diff_ratio(before, settings_general, (0, 95, 1280, 720))
evidence.append(f"settings-open content-difference ratio: {settings_ratio:.4f}")
if settings_ratio < 0.04:
    raise SystemExit(f"gui-smoke-fw08-service-uninstall: Settings click did not materially change content ({settings_ratio:.4f})")

# Adblock lists is settings category index 3 in the fixed category list.
click_relative(100, 301)
time.sleep(2)
adblock_settings = capture("03-settings-adblock-service")
category_ratio = diff_ratio(settings_general, adblock_settings, (210, 95, 1280, 720))
evidence.append(f"adblock-category content-difference ratio: {category_ratio:.4f}")
if category_ratio < 0.03:
    raise SystemExit(f"gui-smoke-fw08-service-uninstall: Adblock category click did not materially change content ({category_ratio:.4f})")

uninstall_region = find_color_region(adblock_settings, danger_background, (235, 150, 900, 340), minimum=30)
evidence.append(f"settings uninstall destructive-button region: {uninstall_region}")
if uninstall_region is None:
    raise SystemExit("gui-smoke-fw08-service-uninstall: uninstall button was not visible although the isolated service marker exists")
uninstall_x, uninstall_y = region_center(uninstall_region)

click_relative(uninstall_x, uninstall_y)
time.sleep(1)
dialog = capture("04-uninstall-confirmation")
confirm_region = find_color_region(dialog, danger_background, (650, 485, 950, 565), minimum=30)
evidence.append(f"dialog destructive-confirm region: {confirm_region}")
if confirm_region is None:
    raise SystemExit("gui-smoke-fw08-service-uninstall: uninstall confirmation destructive action was not visible")
dialog_ratio = diff_ratio(adblock_settings, dialog, (250, 110, 1040, 650))
evidence.append(f"confirmation-dialog content-difference ratio: {dialog_ratio:.4f}")
if dialog_ratio < 0.05:
    raise SystemExit(f"gui-smoke-fw08-service-uninstall: confirmation dialog did not visibly open ({dialog_ratio:.4f})")
confirm_x, confirm_y = region_center(confirm_region)
cancel_x = max(650, confirm_region[0] - 47)
cancel_y = confirm_y

click_relative(cancel_x, cancel_y)
time.sleep(1)
after_cancel = capture("05-uninstall-cancelled")
cancel_confirm_region = find_color_region(after_cancel, danger_background, (650, 485, 950, 565), minimum=30)
evidence.append(f"post-cancel dialog destructive-confirm region: {cancel_confirm_region}")
if cancel_confirm_region is not None:
    raise SystemExit("gui-smoke-fw08-service-uninstall: cancel did not close the confirmation dialog")

# Reopen the same confirmation and exercise the exact pkexec argv/launch
# plumbing through the deterministic test double. Its first invocation emulates
# a cancelled authorization. That host-independent failure must surface as a
# result and return the still-installed control to a clean enabled state.
click_relative(uninstall_x, uninstall_y)
time.sleep(1)
dialog_reopened = capture("06-uninstall-confirmation-reopened")
confirm_region = find_color_region(dialog_reopened, danger_background, (650, 485, 950, 565), minimum=30)
if confirm_region is None:
    raise SystemExit("gui-smoke-fw08-service-uninstall: confirmation dialog did not reopen after cancel")
confirm_x, confirm_y = region_center(confirm_region)
click_relative(confirm_x, confirm_y)
time.sleep(1)
capture("07-uninstall-confirm-pending-or-result")

time.sleep(2)
after_error = capture("08-uninstall-error-clean-state")
marker_exists_after_error = (tmp / "service-marker").exists()
error_button_region = find_color_region(after_error, danger_background, (235, 150, 900, 340), minimum=30)
evidence.append(f"isolated service marker exists after controlled authentication failure: {marker_exists_after_error}")
evidence.append(f"post-error settings uninstall destructive-button region: {error_button_region}")
if not marker_exists_after_error:
    raise SystemExit("gui-smoke-fw08-service-uninstall: the controlled authentication failure unexpectedly removed the isolated service marker")
if error_button_region is None:
    raise SystemExit("gui-smoke-fw08-service-uninstall: controlled authentication failure did not return the uninstall button to an enabled visible state")
evidence.append("confirm outcome: controlled pkexec authentication failure remained installed and returned to a clean enabled control state")
error_x, error_y = region_center(error_button_region)

# Confirm once more. The test double's second invocation executes only the
# beside-the-app daemon shim after validating the exact two-argument uninstall
# argv. That exercises the operation-complete path and the post-action reprobe
# without depending on a host interactive polkit agent or root authorization.
click_relative(error_x, error_y)
time.sleep(1)
dialog_after_error = capture("09-uninstall-confirmation-after-error")
confirm_region = find_color_region(dialog_after_error, danger_background, (650, 485, 950, 565), minimum=30)
if confirm_region is None:
    raise SystemExit("gui-smoke-fw08-service-uninstall: confirmation dialog did not reopen after the controlled authentication failure")
confirm_x, confirm_y = region_center(confirm_region)
click_relative(confirm_x, confirm_y)
time.sleep(1)
capture("10-uninstall-success-pending-or-result")

time.sleep(2)
final = capture("11-uninstall-success-final-state")
marker_exists = (tmp / "service-marker").exists()
final_button_region = find_color_region(final, danger_background, (235, 150, 900, 340), minimum=30)
pkexec_invocations = (tmp / "pkexec-count").read_text(encoding="utf-8").strip() if (tmp / "pkexec-count").exists() else "missing"
evidence.append(f"controlled pkexec invocation count: {pkexec_invocations}")
evidence.append(f"isolated service marker exists after controlled successful uninstall: {marker_exists}")
evidence.append(f"final settings uninstall destructive-button region: {final_button_region}")
if pkexec_invocations != "2":
    raise SystemExit(f"gui-smoke-fw08-service-uninstall: expected exactly two controlled pkexec uninstall invocations, got {pkexec_invocations}")
if marker_exists:
    raise SystemExit("gui-smoke-fw08-service-uninstall: the controlled successful uninstall did not remove the isolated service marker")
if final_button_region is not None:
    raise SystemExit("gui-smoke-fw08-service-uninstall: isolated marker was removed but the uninstall control is still enabled")
evidence.append("confirm outcome: controlled pkexec success completed the non-destructive daemon shim; post-action reprobe disabled the uninstall control")

with open(tmp / "evidence.txt", "w", encoding="utf-8") as handle:
    handle.write("\n".join(evidence) + "\n")
with open(tmp / "window-id", "w", encoding="utf-8") as handle:
    handle.write(str(win.id))
PY

if ! kill -0 "$app_pid" 2>/dev/null; then
    echo "gui-smoke-fw08-service-uninstall: release GUI exited during smoke" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi
if grep -Eiq 'thread .*panicked|panic!|fatal error' "$tmp/gui.log" 2>/dev/null; then
    echo "gui-smoke-fw08-service-uninstall: release GUI log contains panic/fatal text" >&2
    cat "$tmp/gui.log" >&2
    exit 1
fi

window_id=$(cat "$tmp/window-id")
xwininfo -id "$window_id" >"$OUT/xwininfo.txt" 2>&1 || true
cp "$tmp/gui.log" "$OUT/gui.log"
{
    cat "$tmp/evidence.txt"
    echo "process: alive pid $app_pid at capture completion"
    echo "artifacts: $OUT/01-overview-1280x720.png through $OUT/11-uninstall-success-final-state.png"
    echo "note: Xvfb has no real desktop tray host. The beside-app spacenetmond and pkexec executables are deterministic non-destructive FW08 smoke shims; they validate exact argv, failure recovery, success completion and reprobe behavior without depending on the host polkit agent. Screenshots are retained for finalize visual review"
} >"$OUT/evidence.txt"
final_evidence_written=1
cat "$OUT/evidence.txt"
echo "gui-smoke-fw08-service-uninstall: PASS"
