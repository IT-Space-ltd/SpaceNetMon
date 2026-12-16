# SpaceNetMon: icon coverage and "Network graph" tab

Checked against `main` at `3341fc2` (2026-12-14). Rust only, MIT, no third-party logos, no cloud services. Low resource use. Tab ids and Settings category indexes: take the next free ones when building (scorecard may already hold tab 10 and Settings category 5).

## Part 1: Icons that are not viewable

### What the code does now (`crates/snm-app/src/icons.rs`, 646 lines)
- `IconCache::icon_for(app, exe)` is called from about 30 places in `main.rs` (connections, apps, favourites, details, help). Key = canonical app name.
- **Linux:** reads `.desktop` files for `Icon=`, then looks the name up in a one-time scan of `/usr/share/icons`, `/usr/share/pixmaps`, `/usr/local/share/icons`, flatpak and snap export folders and `~/.local/share/icons`. The scan keeps one file per name, scored by folder name (hicolor, 48x48, 32x32). It does not follow the freedesktop icon-theme rules (theme inheritance, size matching). Last resort: `bundled_icon` searches up to 7 parent folders of the executable for an image.
- **Windows/macOS:** `systemicons::get_icon(exe, 32)` (vendored, PNG). An empty `exe` returns nothing.
- **Fallback:** `fallback_icon` draws a plain coloured disc chosen by a hash of the name. It has no letter and no glyph, so unresolved apps are indistinguishable dots.
- **Cache:** capped at 600 entries and then cleared completely. Misses (the fallback disc) are cached for the whole session.
- **Rows with no icon at all:** several row builders in `main.rs` set `icon: slint::Image::default()` (for example country rows and two other row kinds). An empty image draws nothing.
- Domains, services, ports and LAN devices have no icons.
- The first call on Linux scans the icon folders. It appears to run while the UI builds rows (to verify), which can stall the UI.

The causes above are the likely ones. Devin should add the coverage report (ICON-09) first and look at real numbers.

### Requirements
| ID | Requirement |
|---|---|
| ICON-01 | One resolution chain for every row: platform icon, then catalog or bundled glyph for the category, then a letter tile (first letter on a deterministic colour). Never return an empty image. |
| ICON-02 | Ship a small set of original SVG glyphs: system service, daemon, browser, terminal/CLI, script, container, kernel, package manager, unknown. Taken from the ICON-10 pack or drawn by the project. |
| ICON-03 | Linux: implement the freedesktop icon lookup (theme inheritance, sizes, scalable, hicolor, pixmaps) and include flatpak, snap and AppImage locations. Build the index on a background thread. Rows show the glyph first and swap in the real icon when ready. |
| ICON-04 | Windows: when the executable path is empty, resolve it from the process or service name, and handle Store/UWP apps. macOS: walk up from the executable to the enclosing `.app` and use its icon. If nothing resolves, use the ICON-01 fallback. |
| ICON-05 | Cache key = executable path plus bundle id or service name, not only the name. LRU eviction, never clear-all. Misses are cached with a 10-minute lifetime so newly installed icons appear. Memory cap 5 MB. |
| ICON-06 | Every row type with an `icon` property must be given a non-empty image. Add a test that fails if a row builder uses `Image::default()` where an icon is expected. Country rows use the flag or a globe glyph. |
| ICON-07 | HiDPI: load at twice the displayed size (17, 24, 32 px) and let Slint scale down. |
| ICON-08 | Small category glyphs for domains and services in Adblock, Firewall and connection rows (ads, tracker, update, time, cloud, local), taken from the catalog category. Display-time lookup only (CAT-12). |
| ICON-09 | Coverage report: a `--icon-report` flag and a row in Settings, Data and storage that shows how many apps resolved at each stage and lists those that fell back. |
| ICON-10 | **Offline icon pack.** Ship every icon the app needs inside the binary or the installer: no network access, ever. Sources must be permissive and compatible with MIT: category and device glyphs from Tabler Icons (MIT) or Lucide (ISC); brand marks from Simple Icons (CC0-1.0). Do not use GPL or CC BY-SA icon themes. Devin must verify each licence at the pinned version and record it in `assets/icons/NOTICES.md` with the licence text. |
| ICON-11 | Include **as many icons as the permissive sources provide**, since SVG icons are small: the full Simple Icons brand set (CC0-1.0) plus the Tabler or Lucide glyphs needed for categories and devices. Pack them in one compressed file (`assets/icons/icons.pack`: SVGs plus an index, zstd or a permissive equivalent) built from a manifest (`icons-manifest.tsv`: icon id, source, upstream file, licence). Lazy decode on demand through the bounded cache of ICON-05, so unused icons cost no memory. Soft budget: the pack stays under 5 MB compressed; Devin reports the real size and, if it is exceeded, drops the least common brands first. |
| ICON-12 | Catalog link: add an `icon` column (icon id) to `core-entries.tsv` and `catalog-builder` (new schema version). An app, service or domain that matches a catalog entry gets its icon by id. Entries without an icon fall back to the category glyph. Extend the 122 new catalog entries with icon ids where an icon exists. |
| ICON-13 | Resolution order: the app's own installed icon from the system, then the bundled brand mark through the catalog, then the category glyph, then the letter tile. Setting "Prefer built-in icons" for a uniform look. Setting "Show brand logos" (default on) to turn brand marks off and use glyphs only. |
| ICON-14 | Brand marks identify the application the user is running and nothing else. Do not alter them, do not use them in the app icon, the README banner or promotional material, and add a short trademark note to `NOTICES.md` ("logos are trademarks of their owners; shown only to identify software"). The project owner should confirm this approach is acceptable; this is not legal advice. |

## Part 2: "Network graph" tab

### Feasibility: yes
Existing parts to reuse: ARP/neighbour reading (`collector.rs` `read_lan_devices`, `LanDeviceInfo {ip, mac, interface, state, hostname}`), mDNS discovery of 17 service types (`mdns.rs`, merged into `lan_devices` in `main.rs`), the shared details panel, the Slint `Path` element, `Notifier`, the user database, and the forwarded-device model from the firewall tab.

Missing: a device model with types, an IEEE vendor (OUI) table, gateway detection, active discovery, a graph layout and a drawing surface. The current Windows/macOS reader parses the text of `arp -a`, which depends on the system language.

**Honest limits to show in the UI:** the graph shows what this computer can see on the networks it is attached to. It cannot show physical wiring, switches or access points, and it cannot see other subnets. Device types are guesses, always labelled with confidence.

### Requirements
| ID | Requirement |
|---|---|
| NG-01 | New tab "Network graph" with its own icon (`assets/tabs/network.svg`, original artwork), placed after Connections or before Events. Add a help arm and use the shared controls (`AppButton`, `AppComboBox`). |
| NG-02 | Device model: id (MAC when stable, else IP), IPv4/IPv6 addresses, MAC, vendor, hostname, mDNS name and services, interface, kind, confidence, first seen, last seen, online or offline, user label and user-chosen kind. Stored in the user database. |
| NG-03 | Discovery modes. **Passive (default):** neighbour table plus mDNS. **Active (opt-in):** probes on the local directly attached subnet to fill the neighbour table (ICMP echo, short TCP connects to a few common ports, SSDP/UPnP M-SEARCH). No raw sockets and no privileged daemon needed. |
| NG-04 | Active scanning only on directly attached private ranges (RFC 1918, ULA, link-local), at most a /24 per interface, never public ranges. Consent screen on first use, a per-interface switch, a stop button, off by default, and a warning that it should only be used on networks the user owns or administers. |
| NG-05 | Gateway detection from the routing table on all three systems. The gateway is the hub of the graph. Virtual interfaces (Docker bridges, VPN, tunnels) form separate clusters. This computer is its own node. |
| NG-06 | Neighbour tables read through system APIs: Linux netlink or `/proc/net/arp` plus `ip neigh`; Windows `GetIpNetTable2`; macOS the routing sysctl. Remove locale-dependent text parsing. |
| NG-07 | Device kind guesses (laptop, desktop, phone, tablet, TV, speaker, printer, router, switch/access point, NAS, camera, game console, smart-home device, IoT, this computer, unknown) from mDNS service types and model strings, hostname patterns, vendor, and in active mode a few open ports. Every guess has a confidence. The user can override kind and name, and the override wins. |
| NG-08 | OUI table: compact sorted or FST file built from the IEEE public registry, shipped with a notice. Devin must verify and record the registry's redistribution terms before bundling. Do not use GPL-licensed vendor lists. Locally administered (randomised) MACs are shown as "private address" with no vendor. |
| NG-09 | Device icons: SVGs per kind that look like the real device, taken from the permissive offline pack of ICON-10 (Tabler or Lucide: laptop, desktop, phone, tablet, TV, speaker, printer, router, server, camera, game controller, plug) and completed with project-drawn originals where one is missing (laptop is a laptop, phone is a phone, printer is a printer, and so on). The IP address is drawn above the icon and the name below. Offline devices are dimmed and also marked by shape or text, not by colour alone. |
| NG-10 | Layout computed on a worker thread: deterministic radial or force layout, positions saved, user can drag nodes, "Auto layout" and "Fit" buttons. Up to 500 nodes. Pan and zoom, off-screen nodes not drawn. |
| NG-11 | Drawn with Slint elements, updated at most once per second, no continuous animation, no timers while the tab is hidden. |
| NG-12 | Optional overlay: lines from this computer to the devices it is currently talking to, thickness by traffic from the existing connection data, plus one "Internet" node behind the gateway. |
| NG-13 | Clicking a node opens the existing details panel with the fields from NG-02 and actions: rename, set type, copy IP or MAC, show connections, create a forwarding rule when forwarding is on (FWD-05), forget device. |
| NG-14 | Optional "new device joined" notification and an Events row, off by default, using the notifier with its per-call cooldown (ties to FWD-12). |
| NG-15 | Privacy: other people's MAC addresses and hostnames stay local. Offline devices are removed after 30 days by default (setting), with export and clear. No cloud lookups. |
| NG-16 | Settings category "Network graph": discovery mode, scan interval (off by default), interfaces, retention, notifications. Fix any ternary-chain title or subtitle fall-through when adding the category. |
| NG-17 | Budgets: at most 64 probes in flight and 200 packets per second, a /24 sweep in about 30 s or less, memory 5 MB, no work when the tab is hidden and active mode is off. |
| NG-18 | Tests: classification table, OUI lookup, randomised-MAC detection, scan-target validation (property test that public ranges are refused), layout determinism, parser tests for each OS output, a Linux network-namespace test for the scanner. |

### FWD-05 authoritative scope: device access rules

FWD-05 was previously referenced by NG-13 without a definition. For this queue it means **ordered per-source forwarding access rules**, not merely preparing a forwarding-zone form and not destination-NAT/port forwarding.

Required minimum semantics:

- Add a bounded core forwarding-access-rule model (at most 128 rules) with stable id, enabled flag, user-visible name/note, action `accept`/`drop`/`reject`, and a source matcher reusing the existing forwarded-source grammar: exact IPv4/IPv6 address or network-base CIDR, optionally pinned by ingress interface and/or on-link MAC. Validate canonical and unsafe values. UI and documentation must state that IP/MAC identity is spoofable network evidence, not proof of physical device identity.
- Rules are ordered first-match and apply only to routed/forwarded traffic. On Linux they render after the existing established/related acceptance and routed-threat jump and before the configurable forwarding-policy tail; no match falls through to that policy. This preserves existing established-flow behavior: rules affect new/non-established traffic and do not retroactively kill already established flows. Do not claim otherwise.
- `accept` is only a forwarding-policy verdict. It must not bypass threat, adblock, TLS, input, or output enforcement and must never create NAT, port forwarding, or broader local access.
- Persist rules through the daemon policy database with audit and backward-compatible IPC/configuration. Linux nftables renders/enforces them atomically, exposes bounded per-rule counters where implementable, and cleanup/recovery removes owned artifacts. Windows/macOS may implement compile-checked support or explicit stored-unenforced status where backend support is absent; fake runtime enforcement claims are prohibited.
- The Firewall forwarding UI needs a real rule list/editor with add/edit/enable/disable/delete/reorder, validation errors, and counter/status visibility where implemented. The Network graph node action opens that editor prefilled from the selected device using the best current IP plus ingress interface/MAC evidence when available, but it must never silently apply a firewall change; the user reviews and saves explicitly. When forwarding is disabled or unsupported, the action is hidden or disabled with a direct explanation.
- Cover validation, canonicalization, ordering, persistence, rendering, and UI logic in tests. Add Linux network-namespace evidence for a new forwarded flow accepted/dropped according to rule order and for input/output non-interference where practical; compile-check Windows/macOS backend changes without runtime claims. Document exact semantics and caveats in README/HANDOVER.

## Queue rows
| ID | Task | Status | Attempts | Notes |
|---|---|---|---|---|
| IC01 | Icon pipeline: resolution chain, letter tile fallback, Linux theme lookup on a worker, Windows and macOS path fixes, cache rework, no empty images (ICON-01, 03–07) | pending | 0 | |
| IC02 | Offline icon pack: manifest, pack builder, NOTICES, glyph set, category glyphs for domains and services, `--icon-report` and Settings row (ICON-02, 08–11) | pending | 0 | |
| IC03 | Catalog `icon` column and builder schema change, brand-mark mapping for all catalog entries and a name-alias table so common process names map to the right brand, resolution order and the two settings (ICON-12–14) | pending | 0 | after CT01 |
| NG01 | Device model, database tables, cross-platform neighbour and gateway readers (NG-02, 05, 06) | pending | 0 | |
| NG02 | OUI table and device classification with confidence and overrides (NG-07, 08) | pending | 0 | |
| NG03 | Passive and active discovery with consent and limits (NG-03, 04, 15, 17) | pending | 0 | |
| NG04 | Network graph tab: layout worker, drawing, pan and zoom, device SVG set, details panel, Settings category, help (NG-01, 09–13, 16) | pending | 0 | |
| NG05 | New-device notification, tests and docs (NG-14, 18) | pending | 0 | |
