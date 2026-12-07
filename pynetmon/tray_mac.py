"""Native macOS menu-bar status item via pyobjc.

Tk Aqua already runs an NSApplication on the main thread, so the status item
is created there and menu actions dispatch through the shared run loop — no
second process, no thread conflict. Falls back to a text glyph if the SF
Symbol is unavailable.
"""


class MacTray:
    def __init__(self, on_show, on_quit):
        self.on_show = on_show
        self.on_quit = on_quit
        self.item = None
        self._delegate = None
        self.ok = False

    def start(self):
        try:
            import objc
            from Cocoa import (NSImage, NSMenu, NSMenuItem, NSObject,
                               NSStatusBar, NSVariableStatusItemLength)
        except Exception:
            return False

        tray = self

        class Delegate(NSObject):
            def showWindow_(self, sender):
                tray.on_show()

            def quitApp_(self, sender):
                tray.on_quit()

        try:
            self._delegate = Delegate.alloc().init()
            bar = NSStatusBar.systemStatusBar()
            self.item = bar.statusItemWithLength_(NSVariableStatusItemLength)
            button = self.item.button()
            img = NSImage.imageWithSystemSymbolName_accessibilityDescription_(
                "network", "PyNetMon")
            if img is not None:
                img.setTemplate_(True)  # auto-adapts to light/dark menu bar
                button.setImage_(img)
            else:
                button.setTitle_("PM")

            menu = NSMenu.alloc().init()
            show = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
                "Show PyNetMon", objc.selector(self._delegate.showWindow_,
                                               signature=b"v@:@"), "")
            show.setTarget_(self._delegate)
            menu.addItem_(show)
            quit_item = NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(
                "Quit PyNetMon", objc.selector(self._delegate.quitApp_,
                                               signature=b"v@:@"), "")
            quit_item.setTarget_(self._delegate)
            menu.addItem_(quit_item)
            self.item.setMenu_(menu)
            self.ok = True
            return True
        except Exception:
            self.item = None
            return False

    def stop(self):
        if self.item is not None:
            try:
                from Cocoa import NSStatusBar
                NSStatusBar.systemStatusBar().removeStatusItem_(self.item)
            except Exception:
                pass
            self.item = None
