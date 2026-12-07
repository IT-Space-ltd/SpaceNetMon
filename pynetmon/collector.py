"""Connection collection via psutil, DNS resolution with persistent SQLite cache."""
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psutil

PRIVATE_NETS = ("10.", "192.168.", "169.254.", "127.", "fe80:", "::1", "fc", "fd")


def is_private(ip):
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return ip.startswith(PRIVATE_NETS)


class Collector:
    """Gathers connections in a background thread; resolves names lazily.
    Caches are bounded; DNS results persist in SQLite across runs."""

    def __init__(self, db):
        self.db = db
        self.dns = {}
        self.pending = set()
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.names = {}
        self.lock = threading.Lock()

    def host(self, ip):
        hit = self.dns.get(ip)
        if hit is not None:
            return hit
        cached = self.db.dns_get(ip)
        if cached is not None:
            self._mem_put(ip, cached)
            return cached
        if ip not in self.pending:
            self.pending.add(ip)
            self.pool.submit(self._resolve, ip)
        return ip

    def _mem_put(self, ip, name):
        if len(self.dns) > 2000:
            self.dns.clear()
        self.dns[ip] = name

    def _resolve(self, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            name = ip
        self._mem_put(ip, name)
        self.db.dns_put(ip, name)
        self.pending.discard(ip)

    def pname(self, pid):
        return self.pinfo(pid)[0]

    def pinfo(self, pid):
        """Returns (name, exe) cached per pid."""
        if pid is None:
            return "?", ""
        if pid not in self.names:
            if len(self.names) > 500:
                self.names.clear()
            try:
                p = psutil.Process(pid)
                self.names[pid] = (p.name(), p.exe() or "")
            except Exception:
                return f"pid {pid}", ""
        return self.names[pid]

    def raw(self):
        try:
            return [(c, c.pid) for c in psutil.net_connections(kind="inet")]
        except (psutil.AccessDenied, PermissionError):
            out = []  # macOS without root: per-process fallback
            for p in psutil.process_iter(["pid"]):
                try:
                    fn = getattr(p, "net_connections", None) or p.connections
                    out += [(c, p.pid) for c in fn(kind="inet")]
                except Exception:
                    pass
            return out

    def snapshot(self, show_listen):
        rows = {}
        for c, pid in self.raw():
            listen = c.status == psutil.CONN_LISTEN
            if not c.raddr and not (listen and show_listen):
                continue
            rip, rport = (c.raddr.ip, c.raddr.port) if c.raddr else ("", 0)
            if listen and not show_listen:
                continue
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            key = f"{pid}|{proto}|{c.laddr.port}|{rip}|{rport}"
            dest = self.host(rip) if rip else "-"
            name, exe = self.pinfo(pid)
            rows[key] = {
                "app": name, "exe": exe, "pid": pid or "", "proto": proto,
                "lport": c.laddr.port, "dest": dest, "ip": rip,
                "rport": rport or "", "state": c.status or "",
                "local": bool(rip) and is_private(rip),
            }
        return rows
