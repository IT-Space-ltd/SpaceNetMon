"""PyNetMon main window: connections/apps/favorites/events tabs, tray minimize,
themes, SQLite persistence. Diff-updated treeviews to keep CPU low."""
import sys
import threading
import tkinter as tk
from collections import defaultdict
from tkinter import ttk

import customtkinter as ctk
import psutil

from pynetmon.collector import Collector, is_private
from pynetmon.db import DB
from pynetmon.notifier import Notifier
from pynetmon.services import ServiceDB, seed_services
from pynetmon.tray import Tray

COLS = ("app", "pid", "proto", "lport", "dest", "ip", "rport", "svc", "state")
HEAD = ("App", "PID", "Proto", "Local", "Destination", "IP", "Port", "Service", "State")
WIDTH = (150, 60, 55, 65, 240, 130, 60, 110, 95)


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.db = DB()
        seed_services(self.db)
        self.svcdb = ServiceDB(self.db)
        ctk.set_appearance_mode(self.db.get("theme", "dark"))
        ctk.set_default_color_theme("blue")
        self.title("PyNetMon")
        self.geometry(self.db.get("geometry", "1150x640"))
        self.col = Collector(self.db)
        self.notifier = Notifier()
        self.paused = False
        self.rows = {}
        self.busy = False
        self.sort_col, self.sort_rev = "app", False
        self.known_keys = set()
        self.first_pass = True
        self.favset = set()

        bar = ctk.CTkFrame(self)
        bar.pack(fill="x", padx=10, pady=(10, 4))
        self.filter = ctk.CTkEntry(bar, placeholder_text="Filter app / host / port...", width=280)
        self.filter.pack(side="left", padx=6, pady=6)
        self.filter.insert(0, self.db.get("filter", ""))
        self.filter.bind("<KeyRelease>", lambda e: self.on_filter())
        self.listen = ctk.CTkSwitch(bar, text="Listening ports", command=self.on_listen)
        self.listen.pack(side="left", padx=10)
        if self.db.get("listen", "0") == "1":
            self.listen.select()
        self.pause_btn = ctk.CTkButton(bar, text="Pause", width=70, command=self.toggle_pause)
        self.pause_btn.pack(side="left", padx=6)
        self.tray_btn = ctk.CTkButton(bar, text="To tray", width=70, command=self.hide_to_tray)
        self.tray_btn.pack(side="left", padx=6)
        self.theme = ctk.CTkOptionMenu(bar, values=["dark", "light", "system"],
                                       width=80, command=self.on_theme)
        self.theme.set(self.db.get("theme", "dark"))
        self.theme.pack(side="right", padx=6)
        self.interval = ctk.CTkOptionMenu(bar, values=["1s", "2s", "5s", "10s"], width=70)
        self.interval.set(self.db.get("interval", "2s"))
        self.interval.pack(side="right", padx=6)
        ctk.CTkLabel(bar, text="Refresh").pack(side="right")
        self.stats = ctk.CTkLabel(bar, text="")
        self.stats.pack(side="right", padx=14)

        self.tabs = ctk.CTkTabview(self)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        t1 = self.tabs.add("Connections")
        t2 = self.tabs.add("Apps")
        t3 = self.tabs.add("Favorites")
        t4 = self.tabs.add("Events")

        style = ttk.Style()
        style.theme_use("clam")
        self.apply_tree_style(style)

        self.tree = self.make_tree(t1, COLS, HEAD, WIDTH, sortable=True)
        self.tree.tag_configure("malware", foreground="#ff5555")
        self.tree.tag_configure("favorite", foreground="#ffd166")
        self.tree.tag_configure("lan", foreground="#8ec07c")
        self.tree.bind("<Button-3>", self.conn_menu)
        self.tree.bind("<Button-2>", self.conn_menu)  # macOS right-click variant
        acols = ("app", "conns", "dests", "ports")
        self.atree = self.make_tree(t2, acols, ("App", "Connections", "Destinations", "Remote ports"),
                                    (200, 100, 120, 400))
        self.atree.bind("<Button-3>", self.app_menu)
        self.atree.bind("<Button-2>", self.app_menu)
        fcols = ("kind", "value", "note")
        self.ftree = self.make_tree(t3, fcols, ("Type", "Value", "Note"), (110, 320, 300))
        self.ftree.bind("<Delete>", lambda e: self.fav_delete_selected())
        self.ftree.bind("<Button-3>", self.fav_menu)
        self.ftree.bind("<Button-2>", self.fav_menu)
        ecols = ("time", "kind", "text")
        self.etree = self.make_tree(t4, ecols, ("Time", "Type", "Event"), (140, 110, 620))

        self.tray = Tray(self.show_from_tray, self.quit_app)
        self.tray.start()
        self.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
        self.refresh_favorites()
        self.load_events()
        self.after(100, self.tick)

    # ---------- ui construction ----------
    def apply_tree_style(self, style):
        dark = self.db.get("theme", "dark") != "light"
        bg, fg, hd = ("#1f1f23", "#e6e6e6", "#2b2b31") if dark else ("#f5f5f5", "#1a1a1a", "#e0e0e0")
        style.configure("Treeview", background=bg, fieldbackground=bg,
                        foreground=fg, rowheight=24, borderwidth=0)
        style.configure("Treeview.Heading", background=hd, foreground=fg, relief="flat")
        style.map("Treeview", background=[("selected", "#1f6aa5")])

    def make_tree(self, parent, cols, heads, widths, sortable=False):
        tree = ttk.Treeview(parent, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, heads, widths):
            if sortable:
                tree.heading(c, text=h, command=lambda c=c: self.sort_by(c))
            else:
                tree.heading(c, text=h)
            tree.column(c, width=w, anchor="w", stretch=(c in ("dest", "ports", "text", "note")))
        sb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        return tree

    # ---------- settings ----------
    def on_filter(self):
        self.db.set("filter", self.filter.get())
        self.render()

    def on_listen(self):
        self.db.set("listen", "1" if self.listen.get() else "0")
        self.render()

    def on_theme(self, val):
        self.db.set("theme", val)
        ctk.set_appearance_mode(val)
        self.apply_tree_style(ttk.Style())

    def sort_by(self, c):
        self.sort_rev = not self.sort_rev if c == self.sort_col else False
        self.sort_col = c
        self.render()

    def toggle_pause(self):
        self.paused = not self.paused
        self.pause_btn.configure(text="Resume" if self.paused else "Pause")

    # ---------- tray ----------
    def hide_to_tray(self):
        if self.tray.icon:
            self.withdraw()
        elif sys.platform == "darwin":
            self.iconify()  # minimize to Dock; tray not available on macOS yet
        else:
            self.quit_app()

    def show_from_tray(self):
        self.after(0, self._show)

    def _show(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def quit_app(self):
        self.db.set("geometry", self.geometry())
        self.db.set("interval", self.interval.get())
        self.after(0, self._quit)

    def _quit(self):
        self.tray.stop()
        self.db.close()
        self.destroy()

    # ---------- collection ----------
    def tick(self):
        ms = int(self.interval.get()[:-1]) * 1000
        if not self.paused and not self.busy:
            self.busy = True
            show = bool(self.listen.get())
            threading.Thread(target=self.work, args=(show,), daemon=True).start()
        self.after(ms, self.tick)

    def work(self, show):
        try:
            rows = self.col.snapshot(show)
        except Exception:
            rows = self.rows
        self.after(0, self.done, rows)

    def done(self, rows):
        self.rows = rows
        self.busy = False
        self.detect_events(rows)
        self.render()

    # ---------- event detection / notifications ----------
    def detect_events(self, rows):
        favs = self.favset
        new_keys = set(rows) - self.known_keys
        if self.first_pass:  # don't flood on startup
            self.known_keys = set(rows)
            self.first_pass = False
            return
        for k in list(new_keys)[:20]:
            v = rows[k]
            hits = []
            if ("host", v["dest"]) in favs or ("host", v["ip"]) in favs:
                hits.append(f"favorite host {v['dest']}")
            if ("app", v["app"]) in favs:
                hits.append(f"favorite app {v['app']}")
            name, cat = self.svcdb.lookup(v["rport"] if v["rport"] != "" else 0,
                                          "tcp" if v["proto"] == "TCP" else "udp")
            if cat in ("trojan", "worm"):
                hits.append(f"known {cat} port {v['rport']} ({name})")
            if hits:
                text = f"{v['app']} -> {v['dest']}:{v['rport']} — {'; '.join(hits)}"
                self.db.log_event("alert", text)
                self.after(0, lambda t=text: self.add_event_row("alert", t))
                self.notifier.notify(k, "PyNetMon alert", text)
        self.known_keys = set(rows)

    # ---------- rendering ----------
    def row_values(self, v):
        rport = v["rport"]
        proto = "tcp" if v["proto"] == "TCP" else "udp"
        svcname = ""
        if rport != "":
            svcname = self.svcdb.lookup(rport, proto)[0]
        return (v["app"], v["pid"], v["proto"], v["lport"], v["dest"],
                v["ip"], rport, svcname, v["state"])

    def row_tags(self, v):
        tags = []
        proto = "tcp" if v["proto"] == "TCP" else "udp"
        ports = [p for p in (v["rport"], v["lport"]) if p != ""]
        for p in ports:
            if self.svcdb.lookup(p, proto)[1] in ("trojan", "worm"):
                tags.append("malware")
                break
        favs = self.favset
        if ("host", v["dest"]) in favs or ("host", v["ip"]) in favs or ("app", v["app"]) in favs:
            tags.append("favorite")
        if v["local"]:
            tags.append("lan")
        return tuple(tags)

    def render(self):
        q = self.filter.get().lower().strip()
        show_listen = bool(self.listen.get())
        idx = COLS.index(self.sort_col)
        items = []
        for k, v in self.rows.items():
            if v["state"] == psutil.CONN_LISTEN and not show_listen:
                continue
            vals = self.row_values(v)
            if q and q not in " ".join(map(str, vals)).lower():
                continue
            items.append((k, v, vals))
        items.sort(key=lambda kv: str(kv[2][idx]).zfill(8) if isinstance(kv[2][idx], int)
                   else str(kv[2][idx]).lower(), reverse=self.sort_rev)

        existing = set(self.tree.get_children())
        wanted = {k for k, _, _ in items}
        for k in existing - wanted:
            self.tree.delete(k)
        for i, (k, v, vals) in enumerate(items):
            tags = self.row_tags(v)
            if k in existing:
                cur = self.tree.item(k)
                if tuple(map(str, cur["values"])) != tuple(str(x) for x in vals):
                    self.tree.item(k, values=vals)
                if tuple(cur["tags"]) != tags:
                    self.tree.item(k, tags=tags)
                self.tree.move(k, "", i)
            else:
                self.tree.insert("", i, iid=k, values=vals, tags=tags)

        agg = defaultdict(lambda: [0, set(), set()])
        for _, v, _ in items:
            a = agg[v["app"]]
            a[0] += 1
            if v["ip"]:
                a[1].add(v["ip"])
            if v["rport"] != "":
                a[2].add(v["rport"])
        self.atree.delete(*self.atree.get_children())
        for app, (n, d, p) in sorted(agg.items(), key=lambda x: -x[1][0]):
            proto = "tcp"
            ports = ", ".join(f"{x}/{self.svcdb.lookup(x, proto)[0]}"
                              if self.svcdb.lookup(x, proto)[0] else str(x)
                              for x in sorted(p)[:12])
            self.atree.insert("", "end", values=(app, n, len(d), ports))
        self.stats.configure(text=f"{len(items)} connections · {len(agg)} apps")

    # ---------- context menus / favorites ----------
    def conn_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid or iid not in self.rows:
            return
        self.tree.selection_set(iid)
        v = self.rows[iid]
        menu = tk.Menu(self, tearoff=0)
        if v["ip"]:
            menu.add_command(label=f"★ Favorite host {v['dest']}",
                             command=lambda: self.fav_add("host", v["dest"]))
        menu.add_command(label=f"★ Favorite app {v['app']}",
                         command=lambda: self.fav_add("app", v["app"]))
        menu.tk_popup(event.x_root, event.y_root)

    def app_menu(self, event):
        iid = self.atree.identify_row(event.y)
        if not iid:
            return
        app = self.atree.item(iid, "values")[0]
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label=f"★ Favorite app {app}",
                         command=lambda: self.fav_add("app", app))
        menu.tk_popup(event.x_root, event.y_root)

    def fav_menu(self, event):
        iid = self.ftree.identify_row(event.y)
        if not iid:
            return
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label="Remove favorite", command=self.fav_delete_selected)
        menu.tk_popup(event.x_root, event.y_root)

    def fav_add(self, kind, value):
        self.db.fav_add(kind, value)
        self.refresh_favorites()

    def fav_delete_selected(self):
        for iid in self.ftree.selection():
            self.db.fav_del(int(iid))
        self.refresh_favorites()

    def refresh_favorites(self):
        self.favset = self.db.fav_set()
        self.ftree.delete(*self.ftree.get_children())
        for fid, kind, value, note in self.db.favorites():
            self.ftree.insert("", "end", iid=fid, values=(kind, value, note))

    # ---------- events tab ----------
    def load_events(self):
        rows = self.db.execute(
            "SELECT datetime(ts,'unixepoch','localtime'),kind,text FROM events "
            "ORDER BY id DESC LIMIT 200").fetchall()
        for ts, kind, text in rows:
            self.etree.insert("", "end", values=(ts, kind, text))

    def add_event_row(self, kind, text):
        import time as _t
        ts = _t.strftime("%Y-%m-%d %H:%M:%S")
        self.etree.insert("", 0, values=(ts, kind, text))
        kids = self.etree.get_children()
        if len(kids) > 500:
            self.etree.delete(*kids[500:])
