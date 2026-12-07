"""System tray icon (pystray) with show/hide/quit. Icon drawn once, tiny."""
import threading


def make_image():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((6, 6, 58, 58), fill="#1f6aa5")
    d.ellipse((24, 24, 40, 40), fill="#e6e6e6")
    return img


class Tray:
    def __init__(self, on_show, on_quit):
        self.on_show = on_show
        self.on_quit = on_quit
        self.icon = None
        self.thread = None

    def start(self):
        import sys
        if sys.platform == "darwin":
            # pystray's NSApplication backend crashes when Tk owns the main
            # thread (Trace/BPT trap 5). Use Dock minimize instead; a native
            # pyobjc status-bar item is planned as replacement.
            return False
        try:
            import pystray
        except Exception:
            return False
        menu = pystray.Menu(
            pystray.MenuItem("Show PyNetMon", lambda: self.on_show(), default=True),
            pystray.MenuItem("Quit", lambda: self.on_quit()),
        )
        try:
            self.icon = pystray.Icon("pynetmon", make_image(), "PyNetMon", menu)
            self.thread = threading.Thread(target=self.icon.run, daemon=True)
            self.thread.start()
            return True
        except Exception:
            self.icon = None
            return False

    def stop(self):
        if self.icon:
            try:
                self.icon.stop()
            except Exception:
                pass
