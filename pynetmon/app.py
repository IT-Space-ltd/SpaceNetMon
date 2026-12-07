"""PyNetMon main window. Little Snitch-inspired: hierarchical connection list
grouped by app, dense rows with real 16px icons, refined traffic chart."""
import sys
import threading
import time
import tkinter as tk
from collections import defaultdict
from tkinter import ttk

import customtkinter as ctk
import psutil

from pynetmon.charts import BandwidthChart, fmt_rate
from pynetmon.collector import Collector
from pynetmon.db import DB
from pynetmon.icons import icon_png
from pynetmon.notifier import Notifier
from pynetmon.services import ServiceDB, seed_services
from pynetmon.tray import Tray

# detail columns (tree column itself carries icon + app/destination label)
COLS = ("proto", "lport", "ip", "rport", "svc", "state")
HEAD = ("Proto", "Local", "IP", "Port", "Service", "State")
WIDTH = (62, 70, 150, 62, 130, 105)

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
        "accent2": "#159a80", "accent2_fill": "#cceee7",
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
        self.known_keys = set()
        self.first_pass = True
        self.favset = set()
        self.last_io = None
        self.last_io_t = 0.0
        self.tk_icons = {}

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
        ctk.CTkLabel(bar, text="◉", font=("", 18), text_color=self.pal["accent"]).pack(side="left")
        ctk.CTkLabel(bar, text="PyNetMon", font=("", 16, "bold")).pack(side="left", padx=(4, 14))

        self.filter = ctk.CTkEntry(bar, placeholder_text="🔎  Filter app / host / port...",
                                   width=250, height=30, corner_radius=8, border_width=1,
                                   font=("", 12))
        self.filter.pack(side="left", padx=6)
        self.filter.insert(0, self.db.get("filter", ""))
        self.filter.bind("<KeyRelease>", lambda e: self.on_filter())

        self.listen = ctk.CTkSwitch(bar, text="Listening", command=self.on_listen, font=("", 12))
        self.listen.pack(side="left", padx=10)
        if self.db.get("listen", "0") == "1":
            self.listen.select()

        self.pause_btn = ctk.CTkButton(bar, text="⏸ Pause", width=84, height=30,
                                       corner_radius=8, font=("", 12), command=self.toggle_pause)
        self.pause_btn.pack(side="left", padx=4)
        self.tray_btn = ctk.CTkButton(bar, text="⬇ Tray", width=74, height=30,
                                      corner_radius=8, font=("", 12), command=self.hide_to_tray)
        self.tray_btn.pack(side="left", padx=4)

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.pack(side="right")
        ctk.CTkLabel(right, text="Refresh", font=("", 11)).pack(side="left", padx=(0, 4))
        self.interval = ctk.CTkSegmentedButton(right, values=["1s", "2s", "5s", "10s"],
                                               height=28, font=("", 12))
        self.interval.set(self.db.get("interval", "2s"))
        self.interval.pack(side="left", padx=(0, 12))
        self.theme = ctk.CTkSegmentedButton(right, values=["dark", "light"],
                                            height=28, font=("", 12), command=self.on_theme)
        self.theme.set(self.db.get("theme", "dark") if self.db.get("theme") in ("dark", "light") else "dark")
        self.theme.pack(side="left")

    def build_tabs(self):
        self.tabs = ctk.CTkTabview(self, corner_radius=10)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        t_over = self.tabs.add("Overview")
        t_conn = self.tabs.add("Connections")
        t_apps = self.tabs.add("Apps")
        t_fav = self.tabs.add("Favorites")
        t_ev = self.tabs.add("Events")

        style = ttk.Style()
        style.theme_use("clam")
        self.apply_tree_style(style)

        # -- overview --
        chart_card = ctk.CTkFrame(t_over, corner_radius=10)
        chart_card.pack(fill="x", padx=8, pady=(8, 4))
        ctk.CTkLabel(chart_card, text="Network traffic", font=("", 12, "bold"),
                     anchor="w").pack(fill="x", padx=12, pady=(8, 0))
        self.chart = BandwidthChart(chart_card, self.pal, height=165)

        cards = ctk.CTkFrame(t_over, fg_color="transparent")
        cards.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        cards.columnconfigure((0, 1, 2), weight=1, uniform="c")
        self.mini_apps = self.mini_panel(cards, 0, "Top apps", ("app", "n"), ("Application", "Connections"), (200, 85))
        self.mini_hosts = self.mini_panel(cards, 1, "Top destinations", ("h", "n"), ("Host", "Connections"), (230, 85))
        self.mini_svcs = self.mini_panel(cards, 2, "Top services", ("s", "n"), ("Service", "Connections"), (170, 85))

        # -- connections: hierarchical, icon + label in tree column --
        self.tree = self.make_tree(t_conn, COLS, HEAD, WIDTH, treecol=("App / Connection", 300))
        for tag in ("malware", "favorite", "lan"):
            self.tree.tag_configure(tag, foreground=self.pal[{"malware": "danger",
                                    "favorite": "yellow", "lan": "green"}[tag]])
        self.tree.tag_configure("parent", font=("", 12, "bold"))
        self.tree.bind("<Button-3>", self.conn_menu)
        self.tree.bind("<Button-2>", self.conn_menu)

        acols = ("conns", "dests", "ports")
        self.atree = self.make_tree(t_apps, acols, ("Connections", "Destinations", "Remote ports"),
                                    (90, 110, 400), treecol=("App", 230))
        self.atree.bind("<Button-3>", self.app_menu)
        self.atree.bind("<Button-2>", self.app_menu)

        self.ftree = self.make_tree(t_fav, ("kind", "value", "note"), ("Type", "Value", "Note"),
                                    (110, 320, 300))
        self.ftree.bind("<Delete>", lambda e: self.fav_delete_selected())
        self.ftree.bind("<Button-3>", self.fav_menu)
        self.ftree.bind("<Button-2>", self.fav_menu)

        self.etree = self.make_tree(t_ev, ("time", "kind", "text"), ("Time", "Type", "Event"),
                                    (140, 110, 620))

    def mini_panel(self, parent, col, title, cols, heads, widths):
        card = ctk.CTkFrame(parent, corner_radius=10)
        card.grid(row=0, column=col, sticky="nsew", padx=4)
        ctk.CTkLabel(card, text=title, font=("", 12, "bold"), anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        tree = ttk.Treeview(card, columns=cols, show="headings", height=9,
                            selectmode="browse", style="Mini.Treeview")
        for i, (c, h, w) in enumerate(zip(cols, heads, widths)):
            if i == 0:
                tree.heading(c, text=h, anchor="w")
                tree.column(c, width=w, anchor="w", stretch=True)
            else:
                tree.heading(c, text=h, anchor="e")
                tree.column(c, width=w, anchor="e", stretch=False)
        tree.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        return tree

    def build_statusbar(self):
        bar = ctk.CTkFrame(self, height=26, corner_radius=0)
        bar.pack(fill="x", side="bottom")
        self.stats = ctk.CTkLabel(bar, text="", font=("", 11))
        self.stats.pack(side="left", padx=12)
        self.bw_label = ctk.CTkLabel(bar, text="", font=("", 11, "bold"))
        self.bw_label.pack(side="right", padx=12)

    def apply_tree_style(self, style):
        p = self.pal
        style.configure("Treeview", background=p["panel"], fieldbackground=p["panel"],
                        foreground=p["text"], rowheight=26, borderwidth=0, font=("", 12))
        style.configure("Treeview.Heading", background=p["panel2"], foreground=p["subtext"],
                        relief="flat", font=("", 11, "bold"), padding=(6, 5))
        style.map("Treeview", background=[("selected", p["accent"])],
                  foreground=[("selected", "#ffffff")])
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Mini.Treeview", background=p["panel"], fieldbackground=p["panel"],
                        foreground=p["text"], rowheight=21, borderwidth=0, font=("", 11))
        style.configure("Mini.Treeview.Heading", font=("", 10, "bold"), padding=(4, 4))

    def make_tree(self, parent, cols, heads, widths, treecol=None):
        show = "tree headings" if treecol else "headings"
        tree = ttk.Treeview(parent, columns=cols, show=show, selectmode="browse")
        if treecol:
            tree.heading("#0", text=treecol[0], anchor="w")
            tree.column("#0", width=treecol[1], anchor="w", stretch=True)
        for c, h, w in zip(cols, heads, widths):
            tree.heading(c, text=h, anchor="w")
            tree.column(c, width=w, anchor="w", stretch=(c in ("ports", "text", "note")))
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
        import os
        try:
            self.db.set("geometry", self.geometry())
            self.db.set("interval", self.interval.get())
        except Exception:
            pass
        try:
            self.tray.stop()
        except Exception:
            pass
        try:
            self.db.close()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass
        # hard exit: daemon worker threads (DNS pool, collector) must not be
        # torn down mid-execution by interpreter finalization (GIL crash)
        os._exit(0)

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
                name, cat = self.svcdb.lookup(v["rport"], "tcp" if v["proto"] == "TCP" else "udp")
                if cat in ("trojan", "worm"):
                    hits.append(f"known {cat} port {v['rport']} ({name})")
            if hits:
                text = f"{v['app']} -> {v['dest']}:{v['rport']} — {'; '.join(hits)}"
                self.db.log_event("alert", text)
                self.after(0, lambda t=text: self.add_event_row("alert", t))
                self.notifier.notify(k, "PyNetMon alert", text)
        self.known_keys = set(rows)

    # ---------- rendering ----------
    def conn_detail(self, v):
        """Detail column values for one connection row."""
        rport = v["rport"]
        svcname = ""
        if rport != "":
            svcname = self.svcdb.lookup(rport, "tcp" if v["proto"] == "TCP" else "udp")[0]
        return (v["proto"], v["lport"], v["ip"], rport, svcname, v["state"])

    def conn_label(self, v):
        if v["dest"] not in ("-", ""):
            return v["dest"]
        return v["state"] or "-"

    def conn_tags(self, v):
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

        # group connections by app
        groups = defaultdict(dict)  # app -> {key: row}
        exe_by_app = {}
        for k, v in self.rows.items():
            if v["state"] == psutil.CONN_LISTEN and not show_listen:
                continue
            groups[v["app"]][k] = v
            if v["app"] not in exe_by_app and v.get("exe"):
                exe_by_app[v["app"]] = v["exe"]

        # apply filter: keep connection if any field matches; drop empty groups
        if q:
            filtered = defaultdict(dict)
            for app, conns in groups.items():
                if q in app.lower():
                    filtered[app] = conns
                    continue
                for k, v in conns.items():
                    hay = f"{app} {v['dest']} {v['ip']} {v['rport']} {v['lport']} {v['proto']} {v['state']}".lower()
                    if q in hay:
                        filtered[app][k] = v
            groups = filtered

        # --- diff-update the hierarchical tree ---
        existing_apps = {}
        for iid in self.tree.get_children():
            existing_apps[iid] = set(self.tree.get_children(iid))

        ordered_apps = sorted(groups, key=str.lower)
        wanted_apps = set()
        total_conns = 0
        all_dests = set()
        for pos, app in enumerate(ordered_apps):
            conns = groups[app]
            total_conns += len(conns)
            for v in conns.values():
                if v["ip"]:
                    all_dests.add(v["ip"])
            pid = f"app::{app}"
            wanted_apps.add(pid)
            label = f"{app}  ·  {len(conns)}"
            img = self.icon_for(app, exe_by_app.get(app))
            if pid in existing_apps:
                item = self.tree.item(pid)
                if item["text"] != label:
                    self.tree.item(pid, text=label)
                self.tree.move(pid, "", pos)
            else:
                self.tree.insert("", pos, iid=pid, text=label, image=img,
                                 values=("", "", "", "", "", ""), tags=("parent",), open=True)
            # children
            existing_kids = existing_apps.get(pid, set())
            ordered = sorted(conns.items(),
                             key=lambda kv: (str(kv[1]["dest"]), kv[1]["lport"]))
            wanted_kids = set()
            for cpos, (k, v) in enumerate(ordered):
                wanted_kids.add(k)
                vals = self.conn_detail(v)
                label = self.conn_label(v)
                tags = self.conn_tags(v)
                if k in existing_kids:
                    cur = self.tree.item(k)
                    if tuple(map(str, cur["values"])) != tuple(str(x) for x in vals):
                        self.tree.item(k, values=vals)
                    if cur["text"] != label:
                        self.tree.item(k, text=label)
                    if tuple(cur["tags"]) != tags:
                        self.tree.item(k, tags=tags)
                    self.tree.move(k, pid, cpos)
                else:
                    self.tree.insert(pid, cpos, iid=k, text=label, values=vals, tags=tags)
            for k in existing_kids - wanted_kids:
                self.tree.delete(k)
        # remove vanished apps
        for pid in set(existing_apps) - wanted_apps:
            self.tree.delete(pid)

        # --- apps tab ---
        self.atree.delete(*self.atree.get_children())
        agg = {}
        for app, conns in groups.items():
            dests = {v["ip"] for v in conns.values() if v["ip"]}
            ports = {v["rport"] for v in conns.values() if v["rport"] != ""}
            agg[app] = (len(conns), dests, ports)
        for app, (n, d, p) in sorted(agg.items(), key=lambda x: -x[1][0]):
            ports = ", ".join(self.svc_label(x, "tcp") for x in sorted(p)[:12])
            self.atree.insert("", "end", text=app, values=(n, len(d), ports),
                              image=self.icon_for(app, exe_by_app.get(app)))

        # --- overview minis ---
        top_apps = sorted(agg.items(), key=lambda x: -x[1][0])[:9]
        self.fill_mini(self.mini_apps, [(a, n) for a, (n, d, p) in top_apps])
        hosts = defaultdict(int)
        svcs = defaultdict(int)
        for app, conns in groups.items():
            for v in conns.values():
                if v["dest"] not in ("-", ""):
                    hosts[v["dest"]] += 1
                if v["rport"] != "":
                    proto = "tcp" if v["proto"] == "TCP" else "udp"
                    name, cat = self.svcdb.lookup(v["rport"], proto)
                    label = (f"{name} ({v['rport']})" if name
                             else f"unidentified ({v['rport']})")
                    svcs[label] += 1
        self.fill_mini(self.mini_hosts, sorted(hosts.items(), key=lambda x: -x[1])[:9])
        self.fill_mini(self.mini_svcs, sorted(svcs.items(), key=lambda x: -x[1])[:9])
        self.stats.configure(text=f"{total_conns} connections · {len(groups)} apps · "
                                  f"{len(all_dests)} destinations")

    def svc_label(self, port, proto):
        name = self.svcdb.lookup(port, proto)[0]
        return f"{name} ({port})" if name else str(port)

    def fill_mini(self, tree, rows, maxlen=38):
        def ellipsize(row):
            return tuple((str(v)[:maxlen - 1] + "…") if len(str(v)) > maxlen else str(v)
                         for v in row)
        new = [ellipsize(r) for r in rows]
        existing = tree.get_children()
        cur = [tuple(map(str, tree.item(k, "values"))) for k in existing]
        if cur == new:
            return
        tree.delete(*existing)
        for r in new:
            tree.insert("", "end", values=r)

    def icon_for(self, app, exe=None):
        key = exe or app
        if key not in self.tk_icons:
            data = icon_png(app, exe)
            if data is None:
                self.tk_icons[key] = tk.PhotoImage(width=16, height=16)
            else:
                img = tk.PhotoImage(data=data)
                factor = max(1, round(img.width() / 16))
                self.tk_icons[key] = img.subsample(factor, factor) if factor > 1 else img
            if len(self.tk_icons) > 300:
                self.tk_icons.clear()
        return self.tk_icons[key]

    # ---------- menus / favorites ----------
    def conn_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        menu = tk.Menu(self, tearoff=0)
        if iid.startswith("app::"):
            app = iid[5:]
            menu.add_command(label=f"★ Favorite app {app}",
                             command=lambda: self.fav_add("app", app))
        elif iid in self.rows:
            self.tree.selection_set(iid)
            v = self.rows[iid]
            if v["ip"]:
                menu.add_command(label=f"★ Favorite host {v['dest']}",
                                 command=lambda: self.fav_add("host", v["dest"]))
            menu.add_command(label=f"★ Favorite app {v['app']}",
                             command=lambda: self.fav_add("app", v["app"]))
        if menu.index("end") is not None:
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
