# PyNetMon — agent notes

## Hard constraints (user rules)
- NEVER modify or override system-installed versions or apps. macOS system
  Python (/usr/bin/python3) is 3.9 with ancient Tk 8.5 — renders CustomTkinter
  blank, do not use it.
- Everything lives in local disposable folders. Project venv is `.venv/`:
  `uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python psutil customtkinter pystray pillow plyer`
  (uv python 3.12 ships Tk 9.0 — required for correct rendering on macOS)
- Pure Python + CustomTkinter desktop app. NO web UI / browser / websocket
  architecture, ever.
- Storage: SQLite only (`~/.pynetmon/pynetmon.db`, override with
  PYNETMON_DATA_DIR). Schema in pynetmon/db.py.
- Minimize memory/CPU/GPU/disk: lazy-import heavy deps (PIL, plyer) inside
  functions, keep caches bounded, diff-update treeviews instead of rebuilds.
- Keep the current psutil-based refresh behavior (1s/2s/5s/10s selector).

## Platform gotchas
- Quit MUST go through os._exit(0) after cleanup (see App._quit): daemon
  worker threads (DNS pool, collector) otherwise get killed mid-bytecode by
  interpreter finalization -> fatal "GIL is released" crash. Never remove it.
- NSWorkspace icon TIFFs are retina 2x — subsample by measured width/16,
  never a fixed factor.
- macOS: pystray crashes the app (Trace/BPT trap 5 — NSApplication must own
  the main thread, conflicts with Tk mainloop). Do NOT re-enable it on darwin.
  macOS tray = native pyobjc NSStatusItem in pynetmon/tray_mac.py, created on
  the main thread inside Tk Aqua's existing NSApplication loop. SF Symbol
  "network", template-rendered. pystray is used on Windows/Linux only.
- Right-click on treeviews: bind both <Button-3> and <Button-2> (macOS).
- tkinter/CTk must run in the main thread; pystray on win/linux runs in a
  daemon thread fine.

## Run
`.venv/bin/python pynetmon.py` — sudo gives all-process visibility.

## Architecture
- pynetmon/db.py — SQLite: settings, dns_cache, favorites, notify_rules,
  services (9890 entries seeded from bundled TSV + curated trojan/worm ports),
  events log
- pynetmon/collector.py — psutil snapshot collection, lazy reverse DNS with
  persistent SQLite cache
- pynetmon/services.py — ServiceDB with small in-memory LRU over sqlite
- pynetmon/app.py — CTk UI: Connections/Apps/Favorites/Events tabs,
  malware/favorite/LAN row highlighting, context menus, themes, tray
- Planned phases: 2) GeoIP+ASN+blacklists+IoC matching 3) stats+charts
  4) packet capture (hybrid: scapy when elevated) 5) IPFIX+reports

## Baseline resources (macOS, idle visible)
phys_footprint ~65 MB, CPU ~2-4% — measure with `footprint -p <pid>`, not ps RSS.
