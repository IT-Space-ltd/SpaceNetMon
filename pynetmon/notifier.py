"""Cross-platform desktop notifications via plyer, rate-limited."""
import threading
import time


class Notifier:
    def __init__(self, per_key_cooldown=300):
        self.last = {}
        self.cooldown = per_key_cooldown
        self.lock = threading.Lock()
        self.enabled = True
        self._plyer = None

    def notify(self, key, title, message):
        if not self.enabled:
            return False
        now = time.time()
        with self.lock:
            if now - self.last.get(key, 0) < self.cooldown:
                return False
            self.last[key] = now
        threading.Thread(target=self._send, args=(title, message), daemon=True).start()
        return True

    def _send(self, title, message):
        try:
            if self._plyer is None:
                from plyer import notification
                self._plyer = notification
            self._plyer.notify(title=title, message=message,
                               app_name="PyNetMon", timeout=5)
        except Exception:
            pass
