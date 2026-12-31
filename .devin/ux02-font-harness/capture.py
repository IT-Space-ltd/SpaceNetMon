#!/usr/bin/env python3
"""Capture and measure rendered glyph heights in the UX02 font harness."""

import json
import sys
import time
from pathlib import Path

from PIL import Image, ImageStat
from Xlib import X, display

OUT = Path(sys.argv[1])
TITLE = "UX02 font harness"


def window_name(win):
    try:
        return win.get_wm_name() or ""
    except Exception:
        return ""


def main():
    disp = display.Display()
    root = disp.screen().root
    deadline = time.time() + 10
    win = None
    while time.time() < deadline:
        try:
            children = root.query_tree().children
        except Exception:
            children = []
        for candidate in children:
            if window_name(candidate) == TITLE:
                win = candidate
                break
        if win is not None:
            break
        time.sleep(0.15)
    if win is None:
        raise SystemExit(f"could not find X11 window titled {TITLE!r}")

    def wait_until_viewable(context, timeout=8):
        started = time.time()
        while time.time() - started < timeout:
            if win.get_attributes().map_state == X.IsViewable:
                return
            time.sleep(0.1)
        raise SystemExit(f"window did not become viewable for {context}")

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

    def read_window_image():
        wait_until_viewable("capture")
        geom = win.get_geometry()
        reply = win.get_image(0, 0, geom.width, geom.height, X.ZPixmap, 0xFFFFFFFF)
        visual = visual_for_depth(reply.depth, reply.visual)
        pixmap_format = next(
            (item for item in disp.display.info.pixmap_formats if item["depth"] == reply.depth),
            None,
        )
        if visual is None or pixmap_format is None:
            raise SystemExit(f"unsupported X11 visual/depth {reply.visual}/{reply.depth}")
        bpp = pixmap_format["bits_per_pixel"]
        if bpp not in (16, 24, 32):
            raise SystemExit(f"unsupported X11 bits-per-pixel {bpp}")
        pad = disp.display.info.bitmap_format_scanline_pad
        stride_bits = ((geom.width * bpp + pad - 1) // pad) * pad
        stride = stride_bits // 8
        pixel_bytes = (bpp + 7) // 8
        raw = reply.data
        if len(raw) < stride * geom.height:
            raise SystemExit(f"short X11 image reply ({len(raw)} bytes)")
        byteorder = "little" if disp.display.info.image_byte_order == 0 else "big"
        pixels = bytearray(geom.width * geom.height * 3)
        write = 0
        for row in range(geom.height):
            base = row * stride
            for col in range(geom.width):
                start = base + col * pixel_bytes
                value = int.from_bytes(raw[start : start + pixel_bytes], byteorder)
                pixels[write] = mask_to_8bit(value, visual["red_mask"])
                pixels[write + 1] = mask_to_8bit(value, visual["green_mask"])
                pixels[write + 2] = mask_to_8bit(value, visual["blue_mask"])
                write += 3
        return Image.frombytes("RGB", (geom.width, geom.height), bytes(pixels)), geom

    time.sleep(2.0)
    image, geom = read_window_image()
    probe = image.resize((160, 72))
    colors = len(set(probe.getdata()))
    mean = tuple(round(value, 2) for value in ImageStat.Stat(probe).mean)
    if colors < 16:
        raise SystemExit(f"captured image appears blank or uniform: colors={colors} mean={mean}")
    image.save(OUT / "harness.png")
    image.resize((image.width * 2, image.height * 2), Image.Resampling.NEAREST).save(
        OUT / "harness-2x.png"
    )

    columns = {"validated": 24, "settings": 274, "assistant": 524, "firewall": 724}
    roles = {
        "row_body": 48,
        "secondary_status": 108,
        "dense_caption": 168,
        "action_chip": 228,
        "navigation": 288,
    }
    measurements = {}
    pix = image.load()
    for role, y0 in roles.items():
        measurements[role] = {}
        for column, x0 in columns.items():
            points = []
            for y in range(y0, min(y0 + 30, image.height)):
                for x in range(x0, min(x0 + 225, image.width)):
                    r, g, b = pix[x, y]
                    if r > 135 and g > 135 and b > 135 and abs(r - g) < 28 and abs(g - b) < 28:
                        points.append((x, y))
            if points:
                xs = [p[0] for p in points]
                ys = [p[1] for p in points]
                measurements[role][column] = {
                    "x0": min(xs),
                    "x1": max(xs),
                    "y0": min(ys),
                    "y1": max(ys),
                    "width": max(xs) - min(xs) + 1,
                    "height": max(ys) - min(ys) + 1,
                    "pixels": len(points),
                }
            else:
                measurements[role][column] = None

    result = {
        "window": {"width": geom.width, "height": geom.height, "x": geom.x, "y": geom.y},
        "screenshot_colors_reduced_probe": colors,
        "screenshot_mean_rgb_reduced_probe": mean,
        "measurements": measurements,
    }
    (OUT / "measurements.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
