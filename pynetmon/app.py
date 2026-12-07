"""PyNetMon main window: overview dashboard + detail tabs, native macOS tray,
SQLite persistence. Diff-updated treeviews and a light canvas chart."""
import sys
import threading
import time
import tkinter as tk
from collections import defaultdict
from tkinter import ttk

import customtkinter as ctk
import psutil

from pynetmon.charts import BandwidthChart, fmt_rate
from pynetmon.icons import app_icon
from pynetmon.collector import Collector
from pynetmon.db import DB
from pynetmon.notifier import Notifier
from pynetmon.services import ServiceDB, seed_services
from pynetmon.tray import Tray

COLS = ("app", "pid", "proto", "lport", "dest", "ip", "rport", "svc", "state")
HEAD = ("App", "PID", "Proto", "Local", "Destination", "IP", "Port", "Service", "State")
WIDTH = (150, 60, 50, 60, 230, 125, 55, 105, 90)

PALETTES = {
    "dark": {
        "bg": "#10131a", "panel": "#171b24", "panel2": "#1e2431",
        "border": "#262d3d", "text": "#e8eaf0", "subtext": "#8b93a5",
        "accent": "#4c8dff", "accent_fill": "#1b2c4f",
        "accent2": "#2bc1a3", "accent2_fill": "#12332c",
        "danger": "#f2555a", "yellow": "#eab676", "green": "#7ab87a",
    },
    "light": {
        "bg": "#eef1f6", "panel": "#ffffff", "panel2": "#f2f4f9",
        "border": "#d8dde8", "text": "#1a1d26", "subtext": "#68708a",
        "accent": "#2f6fe0", "accent_fill": "#d3e0fb",
        "accent2": "#159a80", "accent2_fill": "#cceeE7".lower(),
        "danger": "#d93b3b", "yellow": "#b07908", "green": "#3d8a3d",
    },
}


def pal_for(mode):
    if mode == "system":
        mode = ctk.get_appearance_mode().lower()
    return PALETTES.get(mode, PALETTES["dark"])


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.db = DB()
        seed_services(self.db)
        self.svcdb = ServiceDB(self.db)
        mode = self.db.get("theme", "dark")
        ctk.set_appearance_mode(mode)
        ctk.set_default_color_theme("blue")
        self.pal = pal_for(mode)
        self.title("PyNetMon")
        self.geometry(self.db.get("geometry", "1180x720"))
        self.minsize(860, 520)
        self.col = Collector(self.db)
        self.notifier = Notifier()
        self.paused = False
        self.rows = {}
        self.busy = False
        self.sort_col, self.sort_rev = "app", False
        self.known_keys = set()
        self.first_pass = True
        self.favset = set()
        self.last_io = None
        self.last_io_t = 0.0
        self.tk_icons = {}  # app name -> ImageTk.PhotoImage (keeps refs alive)

        self.configure(fg_color=self.pal["bg"])
        self.build_header()
        self.build_tabs()
        self.build_statusbar()

        self.tray = Tray(self.show_from_tray, self.quit_app)
        self.tray.start()
        self.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
        self.refresh_favorites()
        self.load_events()
        self.after(100, self.tick)

    # ---------- construction ----------
    def build_header(self):
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=(10, 6))
        ctk.CTkLabel(bar, text="◉", font=("", 20), text_color=self.pal["accent"]).pack(side="left")
        ctk.CTkLabel(bar, text="PyNetMon", font=("", 17, "bold")).pack(side="left", padx=(4, 14))

        self.filter = ctk.CTkEntry(bar, placeholder_text="🔎  Filter app / host / port...",
                                   width=260, height=32, corner_radius=8,
                                   border_width=1, border_color=self.pal["border"])
        self.filter.pack(side="left", padx=6)
        self.filter.insert(0, self.db.get("filter", ""))
        self.filter.bind("<KeyRelease>", lambda e: self.on_filter())

        self.listen = ctk.CTkSwitch(bar, text="Listening", command=self.on_listen,
                                    font=("", 12))
        self.listen.pack(side="left", padx=10)
        if self.db.get("listen", "0") == "1":
            self.listen.select()

        self.pause_btn = ctk.CTkButton(bar, text="⏸ Pause", width=86, height=32,
                                       corner_radius=8, fg_color=self.pal["panel2"],
                                       hover_color=self.pal["border"],
                                       command=self.toggle_pause)
        self.pause_btn.pack(side="left", padx=4)
        self.tray_btn = ctk.CTkButton(bar, text="⬇ Tray", width=76, height=32,
                                      corner_radius=8, fg_color=self.pal["panel2"],
                                      hover_color=self.pal["border"],
                                      command=self.hide_to_tray)
        self.tray_btn.pack(side="left", padx=4)

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.pack(side="right")
        ctk.CTkLabel(right, text="Refresh", font=("", 11),
                     text_color=self.pal["subtext"]).pack(side="left", padx=(0, 4))
        self.interval = ctk.CTkSegmentedButton(right, values=["1s", "2s", "5s", "10s"],
                                               height=30, font=("", 12))
        self.interval.set(self.db.get("interval", "2s"))
        self.interval.pack(side="left", padx=(0, 12))
        self.theme = ctk.CTkSegmentedButton(right, values=["dark", "light"],
                                            height=30, font=("", 12),
                                            command=self.on_theme)
        self.theme.set(self.db.get("theme", "dark") if self.db.get("theme", "dark") in
                       ("dark", "light") else "dark")
        self.theme.pack(side="left")

    def build_tabs(self):
        self.tabs = ctk.CTkTabview(self, corner_radius=10, segmented_button_selected_color=self.pal["accent"],
                                   fg_color=self.pal["panel"])
        self.tabs.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        t_over = self.tabs.add("Overview")
        t_conn = self.tabs.add("Connections")
        t_apps = self.tabs.add("Apps")
        t_fav = self.tabs.add("Favorites")
        t_ev = self.tabs.add("Events")

        style = ttk.Style()
        style.theme_use("clam")
        self.apply_tree_style(style)

        # -- overview dashboard --
        chart_card = ctk.CTkFrame(t_over, corner_radius=10, fg_color=self.pal["panel"])
        chart_card.pack(fill="x", padx=8, pady=(8, 4))
        ctk.CTkLabel(chart_card, text="Network traffic", font=("", 13, "bold"),
                     anchor="w").pack(fill="x", padx=12, pady=(8, 0))
        self.chart = BandwidthChart(chart_card, self.pal, height=170)

        cards = ctk.CTkFrame(t_over, fg_color="transparent")
        cards.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        cards.columnconfigure((0, 1, 2), weight=1, uniform="c")
        self.mini_apps = self.mini_panel(cards, 0, "Top apps", ("app", "n"), ("Application", "Conns"), (170, 60))
        self.mini_hosts = self.mini_panel(cards, 1, "Top destinations", ("h", "n"), ("Host", "Conns"), (200, 60))
        self.mini_svcs = self.mini_panel(cards, 2, "Top services", ("s", "n"), ("Service", "Conns"), (140, 60))

        # -- detail tabs --
        self.tree = self.make_tree(t_conn, COLS, HEAD, WIDTH, sortable=True)
        self.tree.tag_configure("malware", foreground=self.pal["danger"])
        self.tree.tag_configure("favorite", foreground=self.pal["yellow"])
        self.tree.tag_configure("lan", foreground=self.pal["green"])
        self.tree.bind("<Button-3>", self.conn_menu)
        self.tree.bind("<Button-2>", self.conn_menu)
        acols = ("conns", "dests", "ports")
        self.atree = self.make_tree(t_apps, acols, ("Connections", "Destinations", "Remote ports"),
                                    (100, 120, 400), treecol=("App", 220))
        self.atree.bind("<Button-3>", self.app_menu)
        self.atree.bind("<Button-2>", self.app_menu)
        fcols = ("kind", "value", "note")
        self.ftree = self.make_tree(t_fav, fcols, ("Type", "Value", "Note"), (110, 320, 300))
        self.ftree.bind("<Delete>", lambda e: self.fav_delete_selected())
        self.ftree.bind("<Button-3>", self.fav_menu)
        self.ftree.bind("<Button-2>", self.fav_menu)
        ecols = ("time", "kind", "text")
        self.etree = self.make_tree(t_ev, ecols, ("Time", "Type", "Event"), (140, 110, 620))

    def mini_panel(self, parent, col, title, cols, heads, widths):
        card = ctk.CTkFrame(parent, corner_radius=10, fg_color=self.pal["panel"])
        card.grid(row=0, column=col, sticky="nsew", padx=4)
        ctk.CTkLabel(card, text=title, font=("", 13, "bold"), anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        tree = ttk.Treeview(card, columns=cols, show="headings", height=9, selectmode="browse")
        for i, (c, h, w) in enumerate(zip(cols, heads, widths)):
            tree.heading(c, text=h, anchor="w")
            tree.column(c, width=w, anchor="w", stretch=(i == 0))
        tree.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        return tree

    def build_statusbar(self):
        bar = ctk.CTkFrame(self, height=26, fg_color=self.pal["panel"], corner_radius=0)
        bar.pack(fill="x", side="bottom")
        self.stats = ctk.CTkLabel(bar, text="", font=("", 11), text_color=self.pal["subtext"])
        self.stats.pack(side="left", padx=12)
        self.bw_label = ctk.CTkLabel(bar, text="", font=("", 11, "bold"))
        self.bw_label.pack(side="right", padx=12)

    def apply_tree_style(self, style):
        p = self.pal
        style.configure("Treeview", background=p["panel"], fieldbackground=p["panel"],
                        foreground=p["text"], rowheight=27, borderwidth=0,
                        font=("", 12))
        style.configure("Treeview.Heading", background=p["panel2"], foreground=p["subtext"],
                        relief="flat", font=("", 11, "bold"), padding=(6, 5))
        style.map("Treeview", background=[("selected", p["accent"])],
                  foreground=[("selected", "#ffffff")])
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])  # no borders

    def make_tree(self, parent, cols, heads, widths, sortable=False, treecol=None):
        show = "tree headings" if treecol else "headings"
        tree = ttk.Treeview(parent, columns=cols, show=show, selectmode="browse")
        if treecol:
            tree.heading("#0", text=treecol[0], anchor="w")
            tree.column("#0", width=treecol[1], anchor="w", stretch=False)
        for c, h, w in zip(cols, heads, widths):
            if sortable:
                tree.heading(c, text=h, anchor="w", command=lambda c=c: self.sort_by(c))
            else:
                tree.heading(c, text=h, anchor="w")
            tree.column(c, width=w, anchor="w", stretch=(c in ("dest", "ports", "text", "note")))
        xsb = ttk.Scrollbar(parent, orient="horizontal", command=tree.xview)
        tree.configure(xscrollcommand=xsb.set)
        xsb.pack(side="bottom", fill="x")
        sb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True, pady=(4, 0))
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
        self.pal = pal_for(val)
        self.chart.pal = self.pal
        self.apply_tree_style(ttk.Style())
        self.tree.tag_configure("malware", foreground=self.pal["danger"])
        self.tree.tag_configure("favorite", foreground=self.pal["yellow"])
        self.tree.tag_configure("lan", foreground=self.pal["green"])
        self.chart.draw()
        self.render()

    def sort_by(self, c):
        self.sort_rev = not self.sort_rev if c == self.sort_col else False
        self.sort_col = c
        self.render()

    def toggle_pause(self):
        self.paused = not self.paused
        self.pause_btn.configure(text="▶ Resume" if self.paused else "⏸ Pause")

    # ---------- tray ----------
    def hide_to_tray(self):
        if self.tray.icon:
            self.withdraw()
        elif sys.platform == "darwin":
            self.iconify()
        else:
            self.quit_app()

    def show_from_tray(self):
        self.after(0, self._show)

    def _show(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def quit_app(self):
        self.after(0, self._quit)

    def _quit(self):
        try:
            self.db.set("geometry", self.geometry())
            self.db.set("interval", self.interval.get())
        except Exception:
            pass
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
        io = psutil.net_io_counters()
        now = time.time()
        rates = (0.0, 0.0)
        if self.last_io is not None:
            dt = max(now - self.last_io_t, 0.1)
            rates = (max(io.bytes_recv - self.last_io.bytes_recv, 0) / dt,
                     max(io.bytes_sent - self.last_io.bytes_sent, 0) / dt)
        self.last_io, self.last_io_t = io, now
        try:
            rows = self.col.snapshot(show)
        except Exception:
            rows = self.rows
        self.after(0, self.done, rows, rates)

    def done(self, rows, rates):
        self.rows = rows
        self.busy = False
        self.chart.push(*rates)
        self.bw_label.configure(text=f"▼ {fmt_rate(rates[0])}   ▲ {fmt_rate(rates[1])}")
        self.detect_events(rows)
        self.render()

    # ---------- events ----------
    def detect_events(self, rows):
        favs = self.favset
        new_keys = set(rows) - self.known_keys
        if self.first_pass:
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
            if v["rport"] != "":
                name, cat = self.svcdb.lookup(v["rport"],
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
        svcname = ""
        if rport != "":
            svcname = self.svcdb.lookup(rport, "tcp" if v["proto"] == "TCP" else "udp")[0]
        return (v["app"], v["pid"], v["proto"], v["lport"], v["dest"],
                v["ip"], rport, svcname, v["state"])

    def row_tags(self, v):
        tags = []
        proto = "tcp" if v["proto"] == "TCP" else "udp"
        for p in (v["rport"], v["lport"]):
            if p != "" and self.svcdb.lookup(p, proto)[1] in ("trojan", "worm"):
                tags.append("malware")
                break
        if (("host", v["dest"]) in self.favset or ("host", v["ip"]) in self.favset
                or ("app", v["app"]) in self.favset):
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
        exe_by_app = {}
        for _, v, _ in items:
            if v["app"] not in exe_by_app and v.get("exe"):
                exe_by_app[v["app"]] = v["exe"]
        for app, (n, d, p) in sorted(agg.items(), key=lambda x: -x[1][0]):
            ports = ", ".join(f"{x}/{self.svcdb.lookup(x, 'tcp')[0]}"
                              if self.svcdb.lookup(x, "tcp")[0] else str(x)
                              for x in sorted(p)[:12])
            self.atree.insert("", "end", text=app, values=(n, len(d), ports),
                              image=self.icon_for(app, exe_by_app.get(app)))

        # overview mini panels
        top_apps = sorted(agg.items(), key=lambda x: -x[1][0])[:9]
        self.fill_mini(self.mini_apps, [(a, n) for a, (n, d, p) in top_apps])
        hosts = defaultdict(int)
        svcs = defaultdict(int)
        for _, v, _ in items:
            if v["dest"] not in ("-", ""):
                hosts[v["dest"]] += 1
            if v["rport"] != "":
                name = self.svcdb.lookup(v["rport"], "tcp" if v["proto"] == "TCP" else "udp")[0]
                svcs[name or str(v["rport"])] += 1
        self.fill_mini(self.mini_hosts, sorted(hosts.items(), key=lambda x: -x[1])[:9])
        self.fill_mini(self.mini_svcs, sorted(svcs.items(), key=lambda x: -x[1])[:9])
        self.stats.configure(text=f"{len(items)} connections · {len(agg)} apps · "
                                  f"{len(hosts)} destinations")

    def fill_mini(self, tree, rows):
        existing = tree.get_children()
        cur = [tuple(map(str, tree.item(k, "values"))) for k in existing]
        new = [tuple(map(str, r)) for r in rows]
        if cur == new:
            return
        tree.delete(*existing)
        for r in rows:
            tree.insert("", "end", values=r)

    def icon_for(self, app, exe=None):
        key = (app, exe or "")
        if key not in self.tk_icons:
            from PIL import ImageTk
            pil = app_icon(app, exe)
            if len(self.tk_icons) > 300:
                self.tk_icons.clear()
            self.tk_icons[key] = ImageTk.PhotoImage(pil)
        return self.tk_icons[key]

    # ---------- menus / favorites ----------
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
        app = self.atree.item(iid, "text")
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label=f"★ Favorite app {app}",
                         command=lambda: self.fav_add("app", app))
        menu.tk_popup(event.x_root, event.y_root)

    def fav_menu(self, event):
        if not self.ftree.identify_row(event.y):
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
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        self.etree.insert("", 0, values=(ts, kind, text))
        kids = self.etree.get_children()
        if len(kids) > 500:
            self.etree.delete(*kids[500:])
