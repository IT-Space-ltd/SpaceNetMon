# PyNetMon — Requirements & Roadmap

Cross-platform network monitor inspired by **Little Snitch** (macOS) and
**Sniffnet**. Pure Python + CustomTkinter desktop app — no web UI, no browser.
Targets: macOS, Linux, Windows. Single-user, tray-resident, privacy-first:
all data stays local in SQLite.

## Hard constraints

1. **Python + CustomTkinter only** for the UI. No web UI / browser / websocket
   architecture. (Rust hot-path modules via PyO3 are an accepted future
   optimization for capture/DPI, not a rewrite.)
2. **Never touch system-installed software** — no system Python, no sudo
   installers, everything in disposable local folders (`.venv/`, uv-managed
   Python ≥ 3.12 required for Tk ≥ 8.6; system Tk 8.5 renders CTk blank).
3. **Low resources**: target ≤ 80 MB RAM, ≤ 3% CPU idle-visible, near-zero
   when minimized. Lazy-import heavy deps, bounded caches, diff-updated
   widgets, no polling storms.
4. **SQLite for all persistence** (`~/.pynetmon/pynetmon.db`): settings,
   DNS cache, favorites, events, service DB, blacklists, flow history.
5. **Graceful degradation**: full functionality unprivileged (psutil mode);
   capture features unlock when elevated. Never require admin for basic use.

## UX reference — how information should be presented

Modeled on Little Snitch Network Monitor (macOS) and Little Snitch for Linux:

- **Hierarchical connection list**: apps as collapsible parent rows with real
  icons and live connection counts, expanding into individual connections.
  Sort by last activity / volume / name; instant filter-as-you-type.
- **Traffic diagram at the bottom/top of the connections view**, draggable
  time-range selection that zooms and filters the connection list to that
  period (LS-Linux pattern — Phase 3).
- **Data volumes and traffic history per connection**, not just state —
  current and past activity, what was blocked, volume per app/host.
- **Menu-bar presence** with essential info at a glance (LS Control Center):
  recent activity mini-chart, current throughput, quick access to the window.
- **Restraint**: dense rows, small fonts, muted palette, thin lines,
  native-feeling. Information density over decoration.

## Status — DONE (Phase 1, committed)

- Modular package: `db / collector / services / notifier / tray / icons /
  charts / app`
- SQLite layer: settings, persistent DNS cache, favorites, events log,
  9,890-entry service database (IANA + curated trojan/worm ports)
- Hierarchical connections view grouped by app, real macOS app icons
  (NSWorkspace, retina-rendered without PIL), diff-update rendering
- Overview dashboard: real-time system bandwidth chart (no root needed,
  psutil.net_io_counters), top apps/destinations/services panels with
  service names ("https (443)", "unidentified (port)")
- Native macOS menu-bar tray (pyobjc NSStatusItem, SF Symbol, template mode);
  pystray on Windows/Linux; close-to-tray; crash-free hard exit
- Alerts: new connections to favorited hosts/apps or known trojan/worm ports
  → desktop notification + persistent Events tab entries
- Row highlighting: malware red, favorites yellow, LAN green
- Favorites management via context menus + Favorites tab
- Themes (dark/light), persisted filter/interval/geometry; refresh 1–10 s
- Baseline: ~76 MB RAM, ~2–4% CPU visible on macOS

## NEXT — Phase 2: intelligence layer

Goal: every remote host is enriched with context, and dangerous infrastructure
is flagged. Little Snitch-style grouping becomes possible.

1. **GeoIP + ASN** — offline MMDB databases (DB-IP or MaxMind GeoLite2,
   country + ASN editions, auto-downloadable into `~/.pynetmon/`):
   - country flag/code + ASN org shown per connection (new columns)
   - group-by selector for the connections view: Application / Domain /
     Country (LS6 hierarchical grouping model)
2. **Passive DNS** — cache forward DNS answers observed per destination so
   IPs display as meaningful domain names even when reverse DNS fails
   (full accuracy needs capture mode; psutil mode uses reverse DNS)
3. **Blacklists / IoC matching** (the headline feature):
   - match domains, IPs, IP:port pairs, and (in capture mode) User-Agents
     against indicator sets
   - built-in curated blocklist sources, auto-updated, in common formats:
     one-domain-per-line, hosts-file style, CIDR ranges (LS-Linux accepts
     the same — copy that)
   - user-imported custom IP/domain blacklists (file import + URL)
   - blacklisted connections highlighted and logged; optional notification
4. **Local network identification** — RFC1918/ULA detection already present;
   extend with mDNS/ARP-based device naming where possible, dedicated LAN view

## Phase 3: statistics & charts

1. **Traffic history persistence** — per-app/per-host byte volumes sampled
   into SQLite (flow table), powering "data volumes over time"
2. **Interactive traffic chart** — drag-to-select time range zooms the chart
   and filters the connection list to that period (LS-Linux pattern)
3. **Per-process bandwidth** — capture mode: attribute bytes to processes;
   psutil mode: system-wide only (documented limitation)
4. **Statistics view** — totals per app/host/service/country over selectable
   periods (hour/day/week)

## Phase 4: packet capture (hybrid mode)

1. **Adapter selection** — pick the network interface to inspect
2. **scapy/libpcap capture** when elevated (Npcap required on Windows) —
   unlocks: true bandwidth per process, payload inspection, User-Agent
   extraction, protocol anomaly detection, accurate passive DNS
3. **Anomaly detection** — report selected traffic anomalies: connections to
   known-malicious infrastructure, unusual port usage, protocol/port mismatch
4. **Notifications upgrade** — custom notification rules UI (kind/target/
   channel), sound options (LS6-style audible alerts)

## Phase 5: reports & IPFIX

1. **Capture report import/export** — comprehensive JSON/CSV reports of
   connections, volumes, alerts over a time range
2. **IPFIX/NetFlow collector** — UDP listener parsing flow records exported
   by routers/other devices, integrated into the same views

## Explicit non-goals

- No firewall/blocking enforcement in v1 (LS-style rule engine is a possible
  v2; observing and alerting comes first)
- No web UI, no remote access, no cloud sync — local-first by design
- No hardening-against-adversaries claims (same honest limitation LS states
  for its Linux version); this is a visibility/privacy tool

## Deferred technical notes

- Rust+PyO3 hot path for capture/DPI if Python profiling shows need
- pystray→native tray already solved on macOS; Linux/Windows use pystray
- Pillow intentionally absent on macOS (icons via AppKit PNG rendering)
