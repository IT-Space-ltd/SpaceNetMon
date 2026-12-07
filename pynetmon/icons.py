"""Per-app icons. macOS: real icons via NSWorkspace rendered small by AppKit
itself (NSBitmapImageRep -> PNG bytes, no PIL, no full-res TIFF decoding).
Unknown processes get the system generic executable icon. Other platforms
fall back to a shipped generic asset. Everything is cached as PNG bytes."""
import sys

_png_cache = {}
GENERIC = ""  # cache key for unknown apps


def _png_for_path(path, size=36):
    """Render the file's icon to PNG bytes at `size` px via AppKit."""
    try:
        from Cocoa import (NSBitmapImageRep, NSImage, NSPNGFileType,
                           NSZeroRect, NSCompositingOperationSourceOver,
                           NSWorkspace)
        from Foundation import NSMakeRect
        ws = NSWorkspace.sharedWorkspace()
        src = ws.iconForFile_(path) if path else None
        if src is None:
            return None
        small = NSImage.alloc().initWithSize_((size, size))
        small.lockFocus()
        src.drawInRect_fromRect_operation_fraction_(
            NSMakeRect(0, 0, size, size), NSZeroRect,
            NSCompositingOperationSourceOver, 1.0)
        small.unlockFocus()
        rep = NSBitmapImageRep.imageRepWithData_(small.TIFFRepresentation())
        png = rep.representationUsingType_properties_(NSPNGFileType, None)
        return bytes(png) if png is not None else None
    except Exception:
        return None


def _generic_png(size=36):
    """System generic executable/document icon."""
    try:
        from Cocoa import NSWorkspace
        import tempfile, os
        ws = NSWorkspace.sharedWorkspace()
        img = ws.iconForFileType_("public.executable")
        if img is None:
            return None
        from Cocoa import NSBitmapImageRep, NSImage, NSPNGFileType, NSZeroRect, NSCompositingOperationSourceOver
        from Foundation import NSMakeRect
        small = NSImage.alloc().initWithSize_((size, size))
        small.lockFocus()
        img.drawInRect_fromRect_operation_fraction_(
            NSMakeRect(0, 0, size, size), NSZeroRect,
            NSCompositingOperationSourceOver, 1.0)
        small.unlockFocus()
        rep = NSBitmapImageRep.imageRepWithData_(small.TIFFRepresentation())
        png = rep.representationUsingType_properties_(NSPNGFileType, None)
        return bytes(png) if png is not None else None
    except Exception:
        return None


def icon_png(name, exe=None):
    """Returns PNG bytes for the app's icon (cached), or None."""
    key = exe or GENERIC
    if key in _png_cache:
        return _png_cache[key]
    data = None
    if sys.platform == "darwin":
        path = exe or ""
        if ".app/" in path:
            path = path[:path.index(".app/") + 4]
        data = _png_for_path(path) if path else None
        if data is None:
            data = _generic_png()
    if len(_png_cache) > 300:
        _png_cache.clear()
    _png_cache[key] = data
    return data
