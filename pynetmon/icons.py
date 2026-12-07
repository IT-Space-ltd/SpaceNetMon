"""Per-app icons: real .app icons on macOS via NSWorkspace, colorful
letter-tile fallback everywhere. Cached per app name; lazy PIL import."""
import hashlib
import io

_cache = {}

TILE_COLORS = ["#4c8dff", "#2bc1a3", "#eab676", "#f2555a", "#9b6df2",
               "#e06ba7", "#58b0f0", "#7ab87a", "#e0864a", "#5bc8c8"]


def _pil_letter_tile(name, size=18):
    from PIL import Image, ImageDraw, ImageFont
    h = int(hashlib.md5(name.encode()).hexdigest(), 16)
    color = TILE_COLORS[h % len(TILE_COLORS)]
    scale = 4  # supersample for smooth corners
    img = Image.new("RGBA", (size * scale, size * scale), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, size * scale - 1, size * scale - 1),
                        radius=size, fill=color)
    letter = (name[0] if name else "?").upper()
    try:
        font = ImageFont.truetype("Helvetica", int(size * scale * 0.62))
    except Exception:
        font = ImageFont.load_default()
    bbox = d.textbbox((0, 0), letter, font=font)
    d.text(((size * scale - bbox[2] + bbox[0]) / 2 - bbox[0],
            (size * scale - bbox[3] + bbox[1]) / 2 - bbox[1]),
           letter, font=font, fill="#ffffff")
    return img.resize((size, size), Image.LANCZOS)


def _mac_app_icon(path, size=18):
    """Real icon via NSWorkspace; walks up to the .app bundle."""
    try:
        from Cocoa import NSWorkspace
        p = path
        if ".app/" in p:
            p = p[:p.index(".app/") + 4]
        nsimg = NSWorkspace.sharedWorkspace().iconForFile_(p)
        nsimg.setSize_((size * 2, size * 2))
        tiff = nsimg.TIFFRepresentation()
        if tiff is None:
            return None
        from PIL import Image
        im = Image.open(io.BytesIO(bytes(tiff))).convert("RGBA")
        return im.resize((size, size), Image.LANCZOS)
    except Exception:
        return None


def app_icon(name, exe=None, size=18):
    """Returns a PIL image for the app (cached)."""
    key = (name, exe or "")
    if key in _cache:
        return _cache[key]
    img = None
    if exe:
        import sys
        if sys.platform == "darwin":
            img = _mac_app_icon(exe, size)
    if img is None:
        img = _pil_letter_tile(name, size)
    if len(_cache) > 300:
        _cache.clear()
    _cache[key] = img
    return img
