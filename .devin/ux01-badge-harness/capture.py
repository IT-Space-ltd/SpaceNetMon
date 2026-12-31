#!/usr/bin/env python3
"""Capture and measure the UX01 Slint badge harness in an existing X11 session."""

import json
import sys
import time
from pathlib import Path

from PIL import Image, ImageStat
from Xlib import X, display

OUT = Path(sys.argv[1])
TITLE = "UX01 badge harness"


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

    # Let the dynamic hidden-to-visible badge transition, first rendered frame,
    # and harness geometry timer settle.
    time.sleep(2.2)
    image, geom = read_window_image()
    probe = image.resize((160, 68))
    colors = len(set(probe.getdata()))
    mean = tuple(round(value, 2) for value in ImageStat.Stat(probe).mean)
    if colors < 16:
        raise SystemExit(f"captured image appears blank or uniform: colors={colors} mean={mean}")
    image.save(OUT / "harness.png")
    image.resize((image.width * 2, image.height * 2), Image.Resampling.NEAREST).save(
        OUT / "harness-2x.png"
    )

    # Dark-theme pill fill is #f3aab1. Classify strongly pink pixels; white
    # glyph cores and bluish toolbar controls do not satisfy these deltas.
    pix = image.load()
    row_hits = []
    for y in range(image.height):
        xs = []
        for x in range(image.width):
            r, g, b = pix[x, y]
            if r > 180 and r - g > 25 and r - b > 20:
                xs.append(x)
        if xs:
            row_hits.append((y, min(xs), max(xs), len(xs)))

    groups = []
    for hit in row_hits:
        y, x0, x1, count = hit
        if not groups or y > groups[-1]["y1"] + 1:
            groups.append({"y0": y, "y1": y, "x0": x0, "x1": x1, "pixels": count})
        else:
            group = groups[-1]
            group["y1"] = y
            group["x0"] = min(group["x0"], x0)
            group["x1"] = max(group["x1"], x1)
            group["pixels"] += count

    # Drop accidental tiny noise groups, then order the six real pills vertically.
    groups = [group for group in groups if group["pixels"] >= 40 and group["y1"] - group["y0"] >= 5]
    names = ["old1", "old2", "old3", "new1", "new2", "new3"]
    measurements = {}
    for index, group in enumerate(groups[:6]):
        name = names[index] if index < len(names) else f"pill{index + 1}"
        x0, x1, y0, y1 = group["x0"], group["x1"], group["y0"], group["y1"]
        mid_y = (y0 + y1) // 2
        pink_xs = []
        white_xs = []
        white_points = []
        for x in range(x0, x1 + 1):
            r, g, b = pix[x, mid_y]
            if r > 180 and r - g > 25 and r - b > 20:
                pink_xs.append(x)
            if r > 225 and g > 225 and b > 225:
                white_xs.append(x)
        for yy in range(y0, y1 + 1):
            for xx in range(x0, x1 + 1):
                r, g, b = pix[xx, yy]
                if r > 225 and g > 225 and b > 225:
                    white_points.append((xx, yy))
        white_bbox = None
        if white_points:
            white_bbox = {
                "x0": min(point[0] for point in white_points),
                "y0": min(point[1] for point in white_points),
                "x1": max(point[0] for point in white_points),
                "y1": max(point[1] for point in white_points),
            }
        measurements[name] = {
            "pink_bbox": {"x0": x0, "y0": y0, "x1": x1, "y1": y1},
            "pink_bbox_width": x1 - x0 + 1,
            "pink_bbox_height": y1 - y0 + 1,
            "pink_pixels": group["pixels"],
            "mid_y": mid_y,
            "mid_pink_min_x": min(pink_xs) if pink_xs else None,
            "mid_pink_max_x": max(pink_xs) if pink_xs else None,
            "mid_white_min_x": min(white_xs) if white_xs else None,
            "mid_white_max_x": max(white_xs) if white_xs else None,
            "white_bbox": white_bbox,
        }

    result = {
        "window": {"width": geom.width, "height": geom.height, "x": geom.x, "y": geom.y},
        "screenshot_colors_reduced_probe": colors,
        "screenshot_mean_rgb_reduced_probe": mean,
        "pink_group_count": len(groups),
        "measurements": measurements,
    }
    (OUT / "measurements.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
