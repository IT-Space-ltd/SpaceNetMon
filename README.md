# Space Net Monitor

Space Net Monitor is a local-first, cross-platform network visibility application written in Rust. It uses a native Slint desktop interface — no browser, web UI, Python runtime, or cloud service.

## Current capabilities

- Live TCP/UDP socket monitoring on Linux, with a cross-platform collector abstraction for macOS and Windows
- Hierarchical connection grouping by application, domain, or country
- Process/executable normalization, helper-parent attribution, application icons, favorites, filtering, and dark/light themes
- Real-time download/upload chart with drag-to-zoom time filtering
- Persistent traffic-rate and connection-lifetime history with retention limits, JSON import/export, CSV reports, and cleanup controls
- Offline GeoIP/ASN enrichment using DB-IP Lite or compatible MMDB databases
- Local threat-indicator matching for domains, URLs, IP addresses, CIDR ranges, and IP:port pairs
- Recommended threat feeds, manual/automatic URL-list updates, usage statistics, enable/disable controls, alert highlighting, and configurable notification categories and optional alert sounds
- Country-level offline world map, network-interface inventory, multi-interface selection with live per-interface rates, LAN endpoints, and neighbor-table inventory
- Optional packet capture through the operating-system libpcap/Npcap runtime, with explicit enablement, permission/status reporting, per-process byte attribution, passive DNS, plaintext HTTP metadata, TLS SNI hostname correlation, and protocol anomaly detection
- mDNS local device enrichment, configurable process aliases/interpreter/helper attribution, and system-service endpoint splitting
- Opt-in NetFlow v5/v9 and IPFIX UDP collection with persisted router-flow records and CSV export
- Hourly downsampled long-term traffic statistics retained independently of raw-history retention
- Tokenized filtering, live connection log, interactive chart hover inspection, clickable country-endpoint map details, small-resolution scrolling, tray/quick-activity panel, and native desktop notifications

## Privacy and accuracy boundary

All monitoring data is stored locally in SQLite under `~/.spacenetmon/` by default. GeoIP and ASN lookups are offline. Threat-feed downloads retrieve only indicator lists; connection data is never uploaded.

Packet capture is optional and disabled by default. When enabled and permitted by the operating system, it can attribute bytes to processes and observe passive DNS/TLS/plaintext HTTP metadata locally. Without capture permission, the application still accurately reports system-wide rates and socket lifetimes but does not invent per-process byte volumes.

## Build and run

```sh
cargo run -p snm-app --bin spacenetmon
```

Run tests:

```sh
cargo test --workspace
```

Release build:

```sh
cargo build --release
```

The release profile is optimized for small size (`opt-level = "z"`, LTO, symbol stripping).

## Privileged enforcement daemon scaffold

The workspace now contains the Phase 1 `spacenetmond` service scaffold. It currently provides versioned local IPC, an admin-only embedded policy database with audit entries, service installation and idempotent recovery; DNS/firewall enforcement is implemented in later phases and is intentionally still disabled.

```sh
cargo build -p snm-daemon
sudo target/debug/spacenetmond install
target/debug/spacenetmond status
sudo target/debug/spacenetmond --disable-all
sudo target/debug/spacenetmond uninstall
```

`spacenetmond --disable-all` is the recovery entry point. It is safe to run repeatedly and is also the cleanup hook used before later firewall/DNS backends remove objects they own.

## Data location

- Linux/macOS: `~/.spacenetmon/spacenetmon.db`
- Override: set `SPACENETMON_DATA_DIR`

GeoIP MMDB files are stored beside the database. DB-IP Lite data requires attribution: “IP Geolocation by DB-IP, CC BY 4.0”.

## Map and icon assets

- `crates/snm-app/assets/ne_110m_land.geojson` and `crates/snm-app/assets/country_centroids.tsv` are derived from public-domain Natural Earth data.
- `crates/snm-app/assets/tabs/*.svg` are original project-generated vector icons and are covered by the repository MIT license.
- `crates/snm-app/assets/app-icon/` contains the original Space Net Monitor application icon as SVG/PNG plus Windows `.ico` and macOS `.icns` variants. `packaging/` contains the Linux desktop entry, macOS bundle metadata, and Windows resource script for installers or bundles.
