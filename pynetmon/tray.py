"""Tray facade: native pyobjc NSStatusItem on macOS, pystray elsewhere."""
import sys


def make_image():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((6, 6, 58, 58), fill="#4c8dff")
    d.ellipse((24, 24, 40, 40), fill="#e6e6e6")
    return img


class Tray:
    def __init__(self, on_show, on_quit):
        self.on_show = on_show
        self.on_quit = on_quit
        self.icon = None
        self.backend = None

    def start(self):
        if sys.platform == "darwin":
            try:
                from pynetmon.tray_mac import MacTray
                self.backend = MacTray(self.on_show, self.on_quit)
                if self.backend.start():
                    self.icon = True  # sentinel: tray available
                    return True
            except Exception:
                pass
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
            import threading
            self.backend = pystray.Icon("pynetmon", make_image(), "PyNetMon", menu)
            threading.Thread(target=self.backend.run, daemon=True).start()
            self.icon = True
            return True
        except Exception:
            self.backend = None
            return False

    def stop(self):
        if self.backend is None:
            return
        try:
            if sys.platform == "darwin":
                self.backend.stop()
            else:
                self.backend.stop()
        except Exception:
            pass
