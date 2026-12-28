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
| NG-02 | Device model: id (MAC when stable, else IP), IPv4/IPv6 addresses, MAC, vendor, hostname, mDNS name and services, interface, kind, confidence, first seen, last seen, online or offline plus the locally stored current-state transition time, user label and user-chosen kind. Stored in the user database. |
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

### FWD-05: Device rules

Implement the authoritative expanded FWD-05 device-rules requirement below. This supersedes every earlier shorter or narrower FWD-05 interpretation. This row is a prerequisite for completing NG04: the graph's create-forwarding-rule action cannot be finished with a forwarding-zone prefill.

## 1. Purpose

A device rule controls what one device on your network can reach through this computer. It applies only when this computer routes, shares or bridges traffic for that device. Traffic to and from this computer itself is handled by the normal app and inbound rules. Forwarding is off by default, and the Forwarding view is hidden until it is on (FWD-01).

## 2. Data model

Stored in the admin-only policy database, not the user database.

| Field | Detail |
|---|---|
| id | Stable rule id. |
| device_ref | Device id from the Network graph model (NG-02) plus a snapshot of MAC and last known IPs, so the rule survives if the device record is forgotten. |
| match_by | `mac` or `ip`, chosen at creation (see identity rules). |
| direction | `from` (default), `to`, `both`. |
| action | `allow`, `drop`, `reject`. |
| scope | Optional destination address or subnet, protocol (TCP, UDP, ICMP, any), port list or ranges. Empty means everything. |
| in_iface / out_iface or zone | Where the device was seen by default; the user may widen it to a zone. |
| group | Rule group. Device rules go in a "Devices" group by default. |
| expires | `never`, a timestamp, or `until_reboot`. |
| label | Device name at creation. Display only; renaming never changes the match. |
| created_by, created_at, note | For the audit log. |

## 3. Identity

- By MAC is preferred only when the device is on a directly attached layer-2 segment and has a stable MAC.
- A MAC rule matches from-traffic whatever the device's IP and for both IPv4 and IPv6, including IPv6 privacy addresses.
- MAC matching cannot be used if the MAC is locally administered/randomised, or if the device is behind another router, because then the MAC seen is the router's. In those cases the editor selects IP and explains why.
- By IP matches the device's current address or addresses. The UI warns that DHCP can give the address to another device. Offer "reserve this address in your router" as advice text only; the app does not change the router.
- Destination MAC is not available when traffic is forwarded toward a device, so `to` and `both` rules cannot rely on the MAC alone. For a MAC-identified device the daemon keeps a named set of that device's current IPv4 and IPv6 addresses, filled from the neighbour table, and the `to` rule matches that set. When the neighbour table changes, the set is updated without reloading the ruleset.

## 4. Evaluation order in the forward chain

1. Established and related traffic: accept.
2. Required ICMPv6 types (neighbour discovery, router advertisement, packet too big and the like): accept (FWD-06).
3. Device rules, in the order shown in the Rules list. First match wins. Within the list, allow rules that are more specific should sit above a broad drop; the editor shows a shadow warning if a rule can never match (the same check as the existing rules engine).
4. Zone and general forward rules (FWD-04).
5. Default forward policy (FWD-03, default accept).

## 5. Entry points and flow

- Network graph: click a device, then Create device rule in the existing action row (below the protection row).
- Forwarding view: a device row has the same button.
- Blocked view: a blocked forwarded flow offers Make a rule for this device.
- The existing forward-rule editor opens with device, identity, interface and direction filled in. The user picks action, scope, group and expiry.
- A preview shows the exact rule text, which devices or flows it affects, and a lockout warning if it could cut the management path (SSH, remote desktop, the GUI's own connection).
- Safe apply: the rule applies, a countdown (default 30 s) asks for confirmation, and the daemon rolls back automatically if the user does not confirm (IN-06, FWD-16).
- Quarantine shortcut: one button on a device creates a drop rule, direction both, scope everything, with an expiry picker (15 min, 1 h, 24 h, until I remove it). Default 1 hour. It still shows the preview.

## 6. Platform behaviour

- Linux uses nftables in the project table `inet spacenetmon`, forward chain. A from-rule by MAC is an `ether saddr` match plus the interface, for example (illustrative): `iifname "br0" ether saddr aa:bb:cc:dd:ee:ff drop`. A to-rule uses the device address set, for example `oifname "br0" ip daddr @dev_<id> drop`. Expiry uses element timeouts on sets, or a daemon timer that removes the rule.
- Windows uses the WFP forward layers, project provider and sublayer. Device rules are by IP address only because the forward layers do not match MAC addresses (Devin must verify this). Active only when routing or Internet Connection Sharing is on. Compile-checked only until validated on real hardware.
- macOS uses the project's own `pf` anchor. Device rules are by IP address only because pf has no MAC match (Devin must verify this). Do not modify anchors that Internet Sharing uses. Not runtime-validated.
- Where a platform cannot do something, the editor hides or disables that choice and says why, for example "MAC matching is not available on this system".

## 7. Display

- Rules list in the Forwarding view columns: label, direction, action, scope, interface or zone, group, expiry countdown, hits. Colour is not the only status marker.
- Device details panel has a "Rules for this device" section listing its rules with enable, disable and delete.
- Rule hit counters: the daemon reads counters at 5 s or slower (P-07).
- Events: creating, changing, expiring and rolling back a device rule are logged in the audit log and the Events tab.

## 8. Edge cases

- Device not seen for a long time: the rule stays; the device is shown as offline.
- Device record forgotten (NG-15): the rule stays and shows the stored label and MAC or IP.
- MAC appears on a different interface: the rule's interface is part of the match; the UI notes "seen on another interface" and offers to widen it.
- Two devices share an IP over time: an IP rule affects whoever holds the address. That is why the warning exists.
- IPv6: a MAC rule covers all the device's IPv6 addresses for from-traffic. An IP rule must list each address.
- Forwarding switched off: rules are kept but inactive, marked "inactive: forwarding is off".
- Conflict with other firewalls (ufw, firewalld, Docker): shown read-only with a warning, as in FWD-08. Device rules never edit other tables.
- Recovery: `--disable-all` removes all device rules' effect immediately.

## 9. Out of scope

NAT and port forwarding (FWD-07), domain-based matching for forwarded traffic, prompts for forwarded flows (FWD-12), router or switch configuration, and blocking a device at layer 2. This computer cannot stop a device from talking to others on the same switch.

## 10. Limits to state in the UI

A device rule can only control traffic that actually passes through this computer. If the device can reach the internet some other way (a different router, mobile data), this rule does not stop it.

## 11. Acceptance criteria

- A drop rule by MAC blocks the device's forwarded traffic on both IPv4 and IPv6 in a three-namespace test, while a second device is unaffected.
- A to-rule follows the device when its IP changes; neighbour-table update changes the set without reloading the ruleset.
- A rule that would cut the management path is flagged in the preview, and the safe-apply rollback removes it if unconfirmed.
- Expiry removes the rule at the right time and logs it.
- A randomised-MAC device cannot get a MAC rule; the editor falls back to IP and says why.
- Windows and macOS show only the choices they support.
- Idle cost: no extra timers when no device rules exist.

Items for Devin to verify before building: whether `ether saddr` matches reliably in the forward hook for the interfaces in use, MAC matching limits on WFP and pf, and how the existing `FirewallForwardedDeviceRow` and forward-rule editor can be reused.

Implementation boundaries and integration notes:

- Preserve the existing uncommitted NG04 Network graph implementation; it is paused dependent work, not unrelated debris. Do not revert it. You may modify its forwarding-rule callback/details integration because FWD-05.4 explicitly requires that entry point, but do not commit unrelated unfinished graph polish as though FD03 completed NG04.
- Reuse existing forwarding zones, rule-group/expiry/safe-apply/audit IPC patterns where they fit rather than inventing a second architecture. If an "existing forward-rule editor" does not actually exist yet, FD03 must create it; a zone editor is not a substitute.
- Device identity is network evidence, not proof of physical identity. Implement the MAC/IP selection, randomized-MAC explanation, DHCP-reassignment warning, interface-widening warning, direction semantics, and label/display behavior exactly and honestly.
- Linux enforcement must remain inside the owned nftables table/chain and preserve the exact evaluation order above. Windows/macOS code must be compile-checked where possible and explicitly labelled when routing/ICS/pf support cannot be runtime-validated in this Linux environment. Never claim untested cross-platform runtime enforcement.
- Safe-apply preview/rollback and management-path warnings are mandatory, not optional UI polish. Expiry removal must be daemon-enforced even if the GUI is closed. There must be no extra timers when no device rules exist.
- NAT/port forwarding, forwarded-flow prompting, domain matching, router/switch configuration, and layer-2 blocking remain out of scope. Do not silently weaken threat/adblock/TLS/input/output enforcement.
- Add focused validation/render/order/expiry/persistence tests and the required three-namespace blocked-vs-allowed device coverage where practical. Document exact platform limitations and test topology in README/HANDOVER and the commit body.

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
