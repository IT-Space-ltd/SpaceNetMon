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
- Tokenized filtering, live connection log, interactive chart hover inspection, small-resolution scrolling, tray/quick-activity panel, and native desktop notifications

## Privacy and accuracy boundary

All monitoring data is stored locally in SQLite under `~/.spacenetmon/` by default. GeoIP and ASN lookups are offline. Threat-feed downloads retrieve only indicator lists; connection data is never uploaded.

Without packet capture or kernel integration, the application can accurately report system-wide rates and socket lifetimes, but cannot honestly attribute exact bytes to individual processes. Capture/eBPF/libpcap integration is planned for that capability.

## Build and run

```sh
cargo run
```

Run tests:

```sh
cargo test
```

Release build:

```sh
cargo build --release
```

The release profile is optimized for small size (`opt-level = "z"`, LTO, symbol stripping).

## Data location

- Linux/macOS: `~/.spacenetmon/spacenetmon.db`
- Override: set `SPACENETMON_DATA_DIR`

GeoIP MMDB files are stored beside the database. DB-IP Lite data requires attribution: “IP Geolocation by DB-IP, CC BY 4.0”.

## Map and icon assets

- `assets/ne_110m_land.geojson` and `assets/country_centroids.tsv` are derived from public-domain Natural Earth data.
- `assets/tabs/*.svg` are original project-generated vector icons and are covered by the repository MIT license.
