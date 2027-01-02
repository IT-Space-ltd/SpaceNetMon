# Security gate

Date: 2027-01-02T05:21:39Z

- cargo audit with warnings denied
- cargo deny license/advisory/ban/source checks
- high-confidence committed-secret pattern scan
- memory/parallelism: .devin/run-capped.sh, sequential steps
- result: PASS

## Final-state notes

- cargo audit exited zero without emitting vulnerability or unsoundness
  advisories; the only remaining advisories are transitive-only
  'unmaintained' notices, each individually justified in .cargo/audit.toml
  (chrono, pin-utils, bincode, ttf-parser, zvariant, zbus_names,
  zvariant_derive).
- Tool divergence: cargo-audit flags bincode 2.0.1 under RUSTSEC-2025-0141
  (patched = [] covers all versions) while cargo-deny's matching does not
  detect that advisory for bincode 2.x; the ignore therefore lives only in
  .cargo/audit.toml. deny.toml sets unmaintained = "all" so future
  transitive unmaintained advisories are still linted by both tools.
- cargo deny warnings are informational duplicate-version entries only
  (e.g. two base64/zbus majors via disjoint upstream chains); no bans,
  license, or source violations. The only license exceptions are the
  recorded Slint GPL-3.0-only carve-out and MPL-2.0 option-ext.
- Secret scan covers tracked files only (git grep), excluding target/.

```text
== cargo audit --deny warnings ==
    Fetching advisory database from `https://github.com/RustSec/advisory-db.git`
      Loaded 1729 security advisories (from /home/szefi/.cargo/advisory-db)
    Updating crates.io index
    Scanning Cargo.lock for vulnerabilities (714 crate dependencies)
rc=0
== cargo deny check ==
warning[duplicate]: found 2 duplicate entries for crate 'bitflags'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:49:1
   │
49 │ ╭ bitflags 1.3.2 registry+https://github.com/rust-lang/crates.io-index
50 │ │ bitflags 2.13.2 registry+https://github.com/rust-lang/crates.io-index
   │ ╰─────────────────────────────────────────────────────────────────────┘ lock entries
   │
   ├ bitflags v1.3.2
     ├── core-graphics v0.23.2
     │   └── winit v0.30.13
     │       ├── accesskit_winit v0.34.3
     │       │   └── i-slint-backend-winit v1.19.1
     │       │       ├── i-slint-backend-selector v1.19.1
     │       │       │   └── slint v1.19.1
     │       │       │       ├── snm-app v2.0.4
     │       │       │       └── snm-app-ui v2.0.4
     │       │       │           └── snm-app v2.0.4 (*)
     │       │       └── slint v1.19.1 (*)
     │       ├── glutin-winit v0.5.0
     │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       └── i-slint-backend-winit v1.19.1 (*)
     ├── core-graphics-types v0.1.3
     │   └── core-graphics v0.23.2 (*)
     └── redox_syscall v0.4.1
         └── winit v0.30.13 (*)
   ├ bitflags v2.13.2
     ├── android-activity v0.6.2
     │   └── winit v0.30.13
     │       ├── accesskit_winit v0.34.3
     │       │   └── i-slint-backend-winit v1.19.1
     │       │       ├── i-slint-backend-selector v1.19.1
     │       │       │   └── slint v1.19.1
     │       │       │       ├── snm-app v2.0.4
     │       │       │       └── snm-app-ui v2.0.4
     │       │       │           └── snm-app v2.0.4 (*)
     │       │       └── slint v1.19.1 (*)
     │       ├── glutin-winit v0.5.0
     │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       └── i-slint-backend-winit v1.19.1 (*)
     ├── bindgen v0.73.2
     │   ├── (build) libproc v0.15.0
     │   │   └── snm-fw v2.0.4
     │   │       ├── snm-app v2.0.4 (*)
     │   │       └── snm-daemon v2.0.4
     │   ├── (build) netstat2 v0.11.2
     │   │   ├── snm-app v2.0.4 (*)
     │   │   ├── snm-daemon v2.0.4 (*)
     │   │   └── snm-fw v2.0.4 (*)
     │   └── (build) skia-bindings v0.157.0
     │       └── skia-safe v0.157.0
     │           └── i-slint-renderer-skia v1.19.1
     │               └── i-slint-backend-winit v1.19.1 (*)
     ├── calloop v0.13.0
     │   ├── calloop-wayland-source v0.3.0
     │   │   └── smithay-client-toolkit v0.19.2
     │   │       ├── sctk-adwaita v0.10.1
     │   │       │   └── winit v0.30.13 (*)
     │   │       └── winit v0.30.13 (*)
     │   ├── smithay-client-toolkit v0.19.2 (*)
     │   └── winit v0.30.13 (*)
     ├── calloop v0.14.5
     │   ├── calloop-wayland-source v0.4.2
     │   │   └── smithay-client-toolkit v0.20.0
     │   │       └── smithay-clipboard v0.7.3
     │   │           └── i-slint-backend-winit v1.19.1 (*)
     │   └── smithay-client-toolkit v0.20.0 (*)
     ├── core-graphics v0.25.0
     │   └── snm-app v2.0.4 (*)
     ├── core-graphics-types v0.2.0
     │   └── core-graphics v0.25.0 (*)
     ├── dispatch2 v0.3.1
     │   ├── glutin v0.32.3
     │   │   ├── glutin-winit v0.5.0 (*)
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── i-slint-renderer-skia v1.19.1 (*)
     │   └── rfd v0.18.0
     │       └── snm-app v2.0.4 (*)
     ├── femtovg v0.28.0
     │   └── i-slint-renderer-femtovg v1.19.1
     │       ├── i-slint-backend-selector v1.19.1 (*)
     │       ├── i-slint-backend-winit v1.19.1 (*)
     │       └── slint v1.19.1 (*)
     ├── glutin v0.32.3 (*)
     ├── harfrust v0.12.0
     │   ├── parley_engine v0.12.0
     │   │   └── parley v0.12.0
     │   │       └── i-slint-core v1.19.1
     │   │           ├── i-slint-backend-selector v1.19.1 (*)
     │   │           ├── i-slint-backend-winit v1.19.1 (*)
     │   │           ├── i-slint-renderer-femtovg v1.19.1 (*)
     │   │           ├── i-slint-renderer-skia v1.19.1 (*)
     │   │           ├── i-slint-renderer-software v1.19.1
     │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │           │   └── slint v1.19.1 (*)
     │   │           └── slint v1.19.1 (*)
     │   └── usvg v0.49.0
     │       └── resvg v0.49.0
     │           ├── i-slint-common v1.19.1
     │           │   ├── (build) i-slint-backend-selector v1.19.1 (*)
     │           │   ├── i-slint-backend-winit v1.19.1 (*)
     │           │   ├── i-slint-compiler v1.19.1
     │           │   │   └── slint-macros v1.19.1
     │           │   │       └── slint v1.19.1 (*)
     │           │   ├── i-slint-core v1.19.1 (*)
     │           │   ├── i-slint-renderer-femtovg v1.19.1 (*)
     │           │   ├── i-slint-renderer-skia v1.19.1 (*)
     │           │   ├── i-slint-renderer-software v1.19.1 (*)
     │           │   └── slint v1.19.1 (*)
     │           └── i-slint-core v1.19.1 (*)
     ├── i-slint-core v1.19.1 (*)
     ├── keyboard-types v0.8.3
     │   ├── muda v0.21.2
     │   │   └── i-slint-backend-winit v1.19.1 (*)
     │   └── muda v0.22.3
     │       └── tray-icon v0.28.0
     │           └── snm-app v2.0.4 (*)
     ├── libredox v0.1.25
     │   ├── orbclient v0.3.55
     │   │   └── winit v0.30.13 (*)
     │   └── redox_users v0.5.3
     │       └── dirs-sys v0.5.0
     │           └── dirs v7.0.0
     │               └── snm-app v2.0.4 (*)
     ├── naga v30.0.2
     │   ├── wgpu-core v30.0.2
     │   │   └── wgpu v30.0.2
     │   │       ├── i-slint-core v1.19.1 (*)
     │   │       └── i-slint-renderer-skia v1.19.1 (*)
     │   ├── wgpu-hal v30.0.2
     │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   ├── wgpu v30.0.2 (*)
     │   │   ├── wgpu-core v30.0.2 (*)
     │   │   ├── wgpu-core-deps-apple v30.0.2
     │   │   │   └── wgpu-core v30.0.2 (*)
     │   │   └── wgpu-core-deps-windows-linux-android v30.0.2
     │   │       └── wgpu-core v30.0.2 (*)
     │   └── wgpu-naga-bridge v30.0.2
     │       ├── wgpu-core v30.0.2 (*)
     │       └── wgpu-hal v30.0.2 (*)
     ├── ndk v0.9.0
     │   ├── android-activity v0.6.2 (*)
     │   ├── softbuffer v0.4.8
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── i-slint-renderer-skia v1.19.1 (*)
     │   └── winit v0.30.13 (*)
     ├── netlink-packet-sock-diag v0.5.0
     │   ├── netstat2 v0.11.2 (*)
     │   └── snm-daemon v2.0.4 (*)
     ├── netstat2 v0.11.2 (*)
     ├── nix v0.31.4
     │   └── zip v9.10.1
     │       └── snm-app v2.0.4 (*)
     ├── objc2-app-kit v0.2.2
     │   ├── accesskit_macos v0.27.3
     │   │   └── accesskit_winit v0.34.3 (*)
     │   └── winit v0.30.13 (*)
     ├── objc2-app-kit v0.3.2
     │   ├── arboard v3.7.0
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── snm-app v2.0.4 (*)
     │   ├── glutin v0.32.3 (*)
     │   ├── i-slint-backend-winit v1.19.1 (*)
     │   ├── i-slint-core v1.19.1 (*)
     │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.3 (*)
     │   ├── rfd v0.18.0 (*)
     │   ├── tray-icon v0.28.0 (*)
     │   └── webbrowser v1.2.8
     │       ├── i-slint-backend-winit v1.19.1 (*)
     │       └── snm-app v2.0.4 (*)
     ├── objc2-core-foundation v0.3.2
     │   ├── arboard v3.7.0 (*)
     │   ├── fontique v0.12.0
     │   │   ├── i-slint-common v1.19.1 (*)
     │   │   ├── parley v0.12.0 (*)
     │   │   └── parley_engine v0.12.0 (*)
     │   ├── glutin v0.32.3 (*)
     │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.3 (*)
     │   ├── objc2-app-kit v0.3.2 (*)
     │   ├── objc2-core-graphics v0.3.2
     │   │   ├── arboard v3.7.0 (*)
     │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   ├── objc2-quartz-core v0.3.2
     │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   │   ├── objc2-ui-kit v0.3.2
     │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   │   └── muda v0.22.3 (*)
     │   │   │   ├── raw-window-metal v1.1.0
     │   │   │   │   └── wgpu-hal v30.0.2 (*)
     │   │   │   ├── softbuffer v0.4.8 (*)
     │   │   │   └── wgpu-hal v30.0.2 (*)
     │   │   ├── softbuffer v0.4.8 (*)
     │   │   ├── tray-icon v0.28.0 (*)
     │   │   └── wgpu-hal v30.0.2 (*)
     │   ├── objc2-core-text v0.3.2
     │   │   └── fontique v0.12.0 (*)
     │   ├── objc2-foundation v0.3.2
     │   │   ├── arboard v3.7.0 (*)
     │   │   ├── fontique v0.12.0 (*)
     │   │   ├── glutin v0.32.3 (*)
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   ├── i-slint-core v1.19.1 (*)
     │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   ├── mac-notification-sys v0.6.16
     │   │   │   └── notify-rust v4.19.1
     │   │   │       └── snm-app v2.0.4 (*)
     │   │   ├── muda v0.21.2 (*)
     │   │   ├── muda v0.22.3 (*)
     │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   ├── objc2-metal v0.3.2
     │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   ├── objc2-quartz-core v0.3.2 (*)
     │   │   │   └── wgpu-hal v30.0.2 (*)
     │   │   ├── objc2-quartz-core v0.3.2 (*)
     │   │   ├── objc2-ui-kit v0.3.2 (*)
     │   │   ├── objc2-uniform-type-identifiers v0.3.2
     │   │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   │   └── rfd v0.18.0 (*)
     │   │   ├── raw-window-metal v1.1.0 (*)
     │   │   ├── rfd v0.18.0 (*)
     │   │   ├── softbuffer v0.4.8 (*)
     │   │   ├── tray-icon v0.28.0 (*)
     │   │   ├── webbrowser v1.2.8 (*)
     │   │   └── wgpu-hal v30.0.2 (*)
     │   ├── objc2-io-kit v0.3.2
     │   │   └── sysinfo v0.40.5
     │   │       ├── snm-app v2.0.4 (*)
     │   │       └── snm-fw v2.0.4 (*)
     │   ├── objc2-quartz-core v0.3.2 (*)
     │   ├── objc2-ui-kit v0.3.2 (*)
     │   ├── raw-window-metal v1.1.0 (*)
     │   ├── rfd v0.18.0 (*)
     │   ├── softbuffer v0.4.8 (*)
     │   ├── sysinfo v0.40.5 (*)
     │   ├── tray-icon v0.28.0 (*)
     │   └── wgpu-hal v30.0.2 (*)
     ├── objc2-core-graphics v0.3.2 (*)
     ├── objc2-core-text v0.3.2 (*)
     ├── objc2-foundation v0.2.2
     │   ├── accesskit_ios v0.3.0
     │   │   └── accesskit_winit v0.34.3 (*)
     │   ├── accesskit_macos v0.27.3 (*)
     │   ├── objc2-app-kit v0.2.2 (*)
     │   ├── objc2-ui-kit v0.2.2
     │   │   ├── accesskit_ios v0.3.0 (*)
     │   │   └── winit v0.30.13 (*)
     │   └── winit v0.30.13 (*)
     ├── objc2-foundation v0.3.2 (*)
     ├── objc2-metal v0.3.2 (*)
     ├── objc2-quartz-core v0.3.2 (*)
     ├── objc2-ui-kit v0.2.2 (*)
     ├── objc2-ui-kit v0.3.2 (*)
     ├── png v0.18.1
     │   ├── image v0.25.10
     │   │   ├── arboard v3.7.0 (*)
     │   │   ├── i-slint-core v1.19.1 (*)
     │   │   └── systemicons v0.9.13
     │   │       └── snm-app v2.0.4 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.3 (*)
     │   ├── tiny-skia v0.12.0
     │   │   └── resvg v0.49.0 (*)
     │   └── tray-icon v0.28.0 (*)
     ├── proptest v1.12.0
     │   ├── (dev) snm-core v2.0.4
     │   │   ├── snm-app v2.0.4 (*)
     │   │   ├── snm-daemon v2.0.4 (*)
     │   │   ├── snm-dns v2.0.4
     │   │   │   └── snm-daemon v2.0.4 (*)
     │   │   ├── snm-fw v2.0.4 (*)
     │   │   └── snm-ipc v2.0.4
     │   │       ├── snm-app v2.0.4 (*)
     │   │       └── snm-daemon v2.0.4 (*)
     │   └── (dev) snm-daemon v2.0.4 (*)
     ├── pulldown-cmark v0.13.6
     │   └── i-slint-common v1.19.1 (*)
     ├── redox_syscall v0.5.18
     │   ├── parking_lot_core v0.9.12
     │   │   └── parking_lot v0.12.5
     │   │       ├── arboard v3.7.0 (*)
     │   │       ├── wgpu-core v30.0.2 (*)
     │   │       └── wgpu-hal v30.0.2 (*)
     │   └── softbuffer v0.4.8 (*)
     ├── redox_syscall v0.9.5
     │   └── libredox v0.1.25 (*)
     ├── rusqlite v0.44.0
     │   └── snm-app v2.0.4 (*)
     ├── rustix v0.38.44
     │   ├── calloop v0.13.0 (*)
     │   ├── calloop-wayland-source v0.3.0 (*)
     │   ├── smithay-client-toolkit v0.19.2 (*)
     │   └── winit v0.30.13 (*)
     ├── rustix v1.1.7
     │   ├── async-io v2.7.0
     │   │   ├── async-process v2.6.0
     │   │   │   └── zbus v5.19.3
     │   │   │       ├── accesskit_unix v0.24.2
     │   │   │       │   └── accesskit_winit v0.34.3 (*)
     │   │   │       ├── atspi-common v0.13.0
     │   │   │       │   ├── accesskit_atspi_common v0.21.2
     │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
     │   │   │       │   ├── atspi v0.29.0
     │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
     │   │   │       │   └── atspi-proxies v0.13.0
     │   │   │       │       └── atspi v0.29.0 (*)
     │   │   │       ├── atspi-proxies v0.13.0 (*)
     │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │       └── ksni v0.3.9
     │   │   │           ├── i-slint-core v1.19.1 (*)
     │   │   │           ├── snm-app v2.0.4 (*)
     │   │   │           └── tray-icon v0.28.0 (*)
     │   │   ├── async-signal v0.2.15
     │   │   │   └── async-process v2.6.0 (*)
     │   │   ├── ksni v0.3.9 (*)
     │   │   └── zbus v5.19.3 (*)
     │   ├── async-process v2.6.0 (*)
     │   ├── async-signal v0.2.15 (*)
     │   ├── calloop v0.14.5 (*)
     │   ├── calloop-wayland-source v0.4.2 (*)
     │   ├── gethostname v1.1.0
     │   │   ├── x11rb v0.13.2
     │   │   │   ├── arboard v3.7.0 (*)
     │   │   │   ├── softbuffer v0.4.8 (*)
     │   │   │   └── winit v0.30.13 (*)
     │   │   └── x11rb v0.14.0
     │   │       └── snm-app v2.0.4 (*)
     │   ├── nfq v0.2.6
     │   │   └── snm-daemon v2.0.4 (*)
     │   ├── polling v3.12.0
     │   │   ├── async-io v2.7.0 (*)
     │   │   ├── calloop v0.13.0 (*)
     │   │   └── calloop v0.14.5 (*)
     │   ├── smithay-client-toolkit v0.20.0 (*)
     │   ├── softbuffer v0.4.8 (*)
     │   ├── tempfile v3.27.0
     │   │   ├── proptest v1.12.0 (*)
     │   │   ├── rusty-fork v0.3.1
     │   │   │   └── proptest v1.12.0 (*)
     │   │   ├── snm-app v2.0.4 (*)
     │   │   ├── snm-fw v2.0.4 (*)
     │   │   └── uds_windows v1.2.1
     │   │       ├── zbus v5.19.3 (*)
     │   │       └── zbus v6.12.0
     │   │           └── notify-rust v4.19.1 (*)
     │   ├── wayland-backend v0.3.17
     │   │   ├── calloop-wayland-source v0.3.0 (*)
     │   │   ├── calloop-wayland-source v0.4.2 (*)
     │   │   ├── rfd v0.18.0 (*)
     │   │   ├── smithay-client-toolkit v0.19.2 (*)
     │   │   ├── smithay-client-toolkit v0.20.0 (*)
     │   │   ├── smithay-clipboard v0.7.3 (*)
     │   │   ├── softbuffer v0.4.8 (*)
     │   │   ├── wayland-client v0.31.15
     │   │   │   ├── calloop-wayland-source v0.3.0 (*)
     │   │   │   ├── calloop-wayland-source v0.4.2 (*)
     │   │   │   ├── rfd v0.18.0 (*)
     │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
     │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
     │   │   │   ├── softbuffer v0.4.8 (*)
     │   │   │   ├── wayland-cursor v0.31.14
     │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
     │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
     │   │   │   ├── wayland-protocols v0.32.13
     │   │   │   │   ├── rfd v0.18.0 (*)
     │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
     │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
     │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
     │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
     │   │   │   │   ├── wayland-protocols-misc v0.3.12
     │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
     │   │   │   │   ├── wayland-protocols-plasma v0.3.12
     │   │   │   │   │   └── winit v0.30.13 (*)
     │   │   │   │   ├── wayland-protocols-wlr v0.3.12
     │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
     │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
     │   │   │   │   └── winit v0.30.13 (*)
     │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
     │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
     │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
     │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
     │   │   │   └── winit v0.30.13 (*)
     │   │   ├── wayland-csd-frame v0.3.0
     │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
     │   │   │   └── smithay-client-toolkit v0.20.0 (*)
     │   │   ├── wayland-protocols v0.32.13 (*)
     │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
     │   │   ├── wayland-protocols-misc v0.3.12 (*)
     │   │   ├── wayland-protocols-plasma v0.3.12 (*)
     │   │   ├── wayland-protocols-wlr v0.3.12 (*)
     │   │   └── winit v0.30.13 (*)
     │   ├── wayland-client v0.31.15 (*)
     │   ├── wayland-cursor v0.31.14 (*)
     │   ├── x11rb v0.13.2 (*)
     │   ├── x11rb v0.14.0 (*)
     │   ├── xattr v1.7.0
     │   │   └── tar v0.4.47
     │   │       └── (build) skia-bindings v0.157.0 (*)
     │   └── zbus v5.19.3 (*)
     ├── security-framework v3.7.0
     │   ├── rustls-native-certs v0.8.5
     │   │   └── rustls-platform-verifier v0.7.1
     │   │       └── snm-daemon v2.0.4 (*)
     │   └── rustls-platform-verifier v0.7.1 (*)
     ├── skia-safe v0.157.0 (*)
     ├── smithay-client-toolkit v0.19.2 (*)
     ├── smithay-client-toolkit v0.20.0 (*)
     ├── spirv v0.4.0+sdk-1.4.341.0
     │   └── naga v30.0.2 (*)
     ├── wayland-client v0.31.15 (*)
     ├── wayland-csd-frame v0.3.0 (*)
     ├── wayland-protocols v0.32.13 (*)
     ├── wayland-protocols-experimental v20250721.0.1 (*)
     ├── wayland-protocols-misc v0.3.12 (*)
     ├── wayland-protocols-plasma v0.3.12 (*)
     ├── wayland-protocols-wlr v0.3.12 (*)
     ├── wgpu v30.0.2 (*)
     ├── wgpu-core v30.0.2 (*)
     ├── wgpu-hal v30.0.2 (*)
     ├── wgpu-types v30.0.2
     │   ├── wgpu v30.0.2 (*)
     │   ├── wgpu-core v30.0.2 (*)
     │   ├── wgpu-hal v30.0.2 (*)
     │   └── wgpu-naga-bridge v30.0.2 (*)
     ├── windows-service v0.8.1
     │   └── snm-daemon v2.0.4 (*)
     ├── winit v0.30.13 (*)
     ├── xkbcommon-dl v0.4.2
     │   └── winit v0.30.13 (*)
     └── zbus v6.12.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'block2'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:52:1
   │
52 │ ╭ block2 0.5.1 registry+https://github.com/rust-lang/crates.io-index
53 │ │ block2 0.6.2 registry+https://github.com/rust-lang/crates.io-index
   │ ╰──────────────────────────────────────────────────────────────────┘ lock entries
   │
   ├ block2 v0.5.1
     ├── objc2-foundation v0.2.2
     │   ├── accesskit_ios v0.3.0
     │   │   └── accesskit_winit v0.34.3
     │   │       └── i-slint-backend-winit v1.19.1
     │   │           ├── i-slint-backend-selector v1.19.1
     │   │           │   └── slint v1.19.1
     │   │           │       ├── snm-app v2.0.4
     │   │           │       └── snm-app-ui v2.0.4
     │   │           │           └── snm-app v2.0.4 (*)
     │   │           └── slint v1.19.1 (*)
     │   ├── accesskit_macos v0.27.3
     │   │   └── accesskit_winit v0.34.3 (*)
     │   ├── objc2-app-kit v0.2.2
     │   │   ├── accesskit_macos v0.27.3 (*)
     │   │   └── winit v0.30.13
     │   │       ├── accesskit_winit v0.34.3 (*)
     │   │       ├── glutin-winit v0.5.0
     │   │       │   └── i-slint-backend-winit v1.19.1 (*)
     │   │       └── i-slint-backend-winit v1.19.1 (*)
     │   ├── objc2-ui-kit v0.2.2
     │   │   ├── accesskit_ios v0.3.0 (*)
     │   │   └── winit v0.30.13 (*)
     │   └── winit v0.30.13 (*)
     └── winit v0.30.13 (*)
   ├ block2 v0.6.2
     ├── dispatch2 v0.3.1
     │   ├── glutin v0.32.3
     │   │   ├── glutin-winit v0.5.0
     │   │   │   └── i-slint-backend-winit v1.19.1
     │   │   │       ├── i-slint-backend-selector v1.19.1
     │   │   │       │   └── slint v1.19.1
     │   │   │       │       ├── snm-app v2.0.4
     │   │   │       │       └── snm-app-ui v2.0.4
     │   │   │       │           └── snm-app v2.0.4 (*)
     │   │   │       └── slint v1.19.1 (*)
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── i-slint-renderer-skia v1.19.1
     │   │       └── i-slint-backend-winit v1.19.1 (*)
     │   └── rfd v0.18.0
     │       └── snm-app v2.0.4 (*)
     ├── i-slint-backend-winit v1.19.1 (*)
     ├── muda v0.22.3
     │   └── tray-icon v0.28.0
     │       └── snm-app v2.0.4 (*)
     ├── objc2-app-kit v0.3.2
     │   ├── arboard v3.7.0
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── snm-app v2.0.4 (*)
     │   ├── glutin v0.32.3 (*)
     │   ├── i-slint-backend-winit v1.19.1 (*)
     │   ├── i-slint-core v1.19.1
     │   │   ├── i-slint-backend-selector v1.19.1 (*)
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   ├── i-slint-renderer-femtovg v1.19.1
     │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
     │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   └── slint v1.19.1 (*)
     │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   ├── i-slint-renderer-software v1.19.1
     │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   └── slint v1.19.1 (*)
     │   │   └── slint v1.19.1 (*)
     │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   ├── muda v0.21.2
     │   │   └── i-slint-backend-winit v1.19.1 (*)
     │   ├── muda v0.22.3 (*)
     │   ├── rfd v0.18.0 (*)
     │   ├── tray-icon v0.28.0 (*)
     │   └── webbrowser v1.2.8
     │       ├── i-slint-backend-winit v1.19.1 (*)
     │       └── snm-app v2.0.4 (*)
     ├── objc2-foundation v0.3.2
     │   ├── arboard v3.7.0 (*)
     │   ├── fontique v0.12.0
     │   │   ├── i-slint-common v1.19.1
     │   │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
     │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   ├── i-slint-compiler v1.19.1
     │   │   │   │   └── slint-macros v1.19.1
     │   │   │   │       └── slint v1.19.1 (*)
     │   │   │   ├── i-slint-core v1.19.1 (*)
     │   │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
     │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   ├── i-slint-renderer-software v1.19.1 (*)
     │   │   │   └── slint v1.19.1 (*)
     │   │   ├── parley v0.12.0
     │   │   │   └── i-slint-core v1.19.1 (*)
     │   │   └── parley_engine v0.12.0
     │   │       └── parley v0.12.0 (*)
     │   ├── glutin v0.32.3 (*)
     │   ├── i-slint-backend-winit v1.19.1 (*)
     │   ├── i-slint-core v1.19.1 (*)
     │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   ├── mac-notification-sys v0.6.16
     │   │   └── notify-rust v4.19.1
     │   │       └── snm-app v2.0.4 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.3 (*)
     │   ├── objc2-app-kit v0.3.2 (*)
     │   ├── objc2-metal v0.3.2
     │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   ├── objc2-quartz-core v0.3.2
     │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   │   ├── objc2-ui-kit v0.3.2
     │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   │   └── muda v0.22.3 (*)
     │   │   │   ├── raw-window-metal v1.1.0
     │   │   │   │   └── wgpu-hal v30.0.2
     │   │   │   │       ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   │       ├── wgpu v30.0.2
     │   │   │   │       │   ├── i-slint-core v1.19.1 (*)
     │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   │       ├── wgpu-core v30.0.2
     │   │   │   │       │   └── wgpu v30.0.2 (*)
     │   │   │   │       ├── wgpu-core-deps-apple v30.0.2
     │   │   │   │       │   └── wgpu-core v30.0.2 (*)
     │   │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
     │   │   │   │           └── wgpu-core v30.0.2 (*)
     │   │   │   ├── softbuffer v0.4.8
     │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   └── wgpu-hal v30.0.2 (*)
     │   │   └── wgpu-hal v30.0.2 (*)
     │   ├── objc2-quartz-core v0.3.2 (*)
     │   ├── objc2-ui-kit v0.3.2 (*)
     │   ├── objc2-uniform-type-identifiers v0.3.2
     │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   └── rfd v0.18.0 (*)
     │   ├── raw-window-metal v1.1.0 (*)
     │   ├── rfd v0.18.0 (*)
     │   ├── softbuffer v0.4.8 (*)
     │   ├── tray-icon v0.28.0 (*)
     │   ├── webbrowser v1.2.8 (*)
     │   └── wgpu-hal v30.0.2 (*)
     ├── objc2-metal v0.3.2 (*)
     ├── objc2-ui-kit v0.3.2 (*)
     ├── rfd v0.18.0 (*)
     └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'calloop'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:62:1
   │
62 │ ╭ calloop 0.13.0 registry+https://github.com/rust-lang/crates.io-index
63 │ │ calloop 0.14.5 registry+https://github.com/rust-lang/crates.io-index
   │ ╰────────────────────────────────────────────────────────────────────┘ lock entries
   │
   ├ calloop v0.13.0
     ├── calloop-wayland-source v0.3.0
     │   └── smithay-client-toolkit v0.19.2
     │       ├── sctk-adwaita v0.10.1
     │       │   └── winit v0.30.13
     │       │       ├── accesskit_winit v0.34.3
     │       │       │   └── i-slint-backend-winit v1.19.1
     │       │       │       ├── i-slint-backend-selector v1.19.1
     │       │       │       │   └── slint v1.19.1
     │       │       │       │       ├── snm-app v2.0.4
     │       │       │       │       └── snm-app-ui v2.0.4
     │       │       │       │           └── snm-app v2.0.4 (*)
     │       │       │       └── slint v1.19.1 (*)
     │       │       ├── glutin-winit v0.5.0
     │       │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       │       └── i-slint-backend-winit v1.19.1 (*)
     │       └── winit v0.30.13 (*)
     ├── smithay-client-toolkit v0.19.2 (*)
     └── winit v0.30.13 (*)
   ├ calloop v0.14.5
     ├── calloop-wayland-source v0.4.2
     │   └── smithay-client-toolkit v0.20.0
     │       └── smithay-clipboard v0.7.3
     │           └── i-slint-backend-winit v1.19.1
     │               ├── i-slint-backend-selector v1.19.1
     │               │   └── slint v1.19.1
     │               │       ├── snm-app v2.0.4
     │               │       └── snm-app-ui v2.0.4
     │               │           └── snm-app v2.0.4 (*)
     │               └── slint v1.19.1 (*)
     └── smithay-client-toolkit v0.20.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'calloop-wayland-source'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:64:1
   │
64 │ ╭ calloop-wayland-source 0.3.0 registry+https://github.com/rust-lang/crates.io-index
65 │ │ calloop-wayland-source 0.4.2 registry+https://github.com/rust-lang/crates.io-index
   │ ╰──────────────────────────────────────────────────────────────────────────────────┘ lock entries
   │
   ├ calloop-wayland-source v0.3.0
     └── smithay-client-toolkit v0.19.2
         ├── sctk-adwaita v0.10.1
         │   └── winit v0.30.13
         │       ├── accesskit_winit v0.34.3
         │       │   └── i-slint-backend-winit v1.19.1
         │       │       ├── i-slint-backend-selector v1.19.1
         │       │       │   └── slint v1.19.1
         │       │       │       ├── snm-app v2.0.4
         │       │       │       └── snm-app-ui v2.0.4
         │       │       │           └── snm-app v2.0.4 (*)
         │       │       └── slint v1.19.1 (*)
         │       ├── glutin-winit v0.5.0
         │       │   └── i-slint-backend-winit v1.19.1 (*)
         │       └── i-slint-backend-winit v1.19.1 (*)
         └── winit v0.30.13 (*)
   ├ calloop-wayland-source v0.4.2
     └── smithay-client-toolkit v0.20.0
         └── smithay-clipboard v0.7.3
             └── i-slint-backend-winit v1.19.1
                 ├── i-slint-backend-selector v1.19.1
                 │   └── slint v1.19.1
                 │       ├── snm-app v2.0.4
                 │       └── snm-app-ui v2.0.4
                 │           └── snm-app v2.0.4 (*)
                 └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'core-foundation'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:84:1
   │
84 │ ╭ core-foundation 0.9.4 registry+https://github.com/rust-lang/crates.io-index
85 │ │ core-foundation 0.10.1 registry+https://github.com/rust-lang/crates.io-index
   │ ╰────────────────────────────────────────────────────────────────────────────┘ lock entries
   │
   ├ core-foundation v0.9.4
     ├── core-graphics v0.23.2
     │   └── winit v0.30.13
     │       ├── accesskit_winit v0.34.3
     │       │   └── i-slint-backend-winit v1.19.1
     │       │       ├── i-slint-backend-selector v1.19.1
     │       │       │   └── slint v1.19.1
     │       │       │       ├── snm-app v2.0.4
     │       │       │       └── snm-app-ui v2.0.4
     │       │       │           └── snm-app v2.0.4 (*)
     │       │       └── slint v1.19.1 (*)
     │       ├── glutin-winit v0.5.0
     │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       └── i-slint-backend-winit v1.19.1 (*)
     ├── core-graphics-types v0.1.3
     │   └── core-graphics v0.23.2 (*)
     └── winit v0.30.13 (*)
   ├ core-foundation v0.10.1
     ├── core-graphics v0.25.0
     │   └── snm-app v2.0.4
     ├── core-graphics-types v0.2.0
     │   └── core-graphics v0.25.0 (*)
     ├── rustls-platform-verifier v0.7.1
     │   └── snm-daemon v2.0.4
     └── security-framework v3.7.0
         ├── rustls-native-certs v0.8.5
         │   └── rustls-platform-verifier v0.7.1 (*)
         └── rustls-platform-verifier v0.7.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'core-graphics'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:87:1
   │
87 │ ╭ core-graphics 0.23.2 registry+https://github.com/rust-lang/crates.io-index
88 │ │ core-graphics 0.25.0 registry+https://github.com/rust-lang/crates.io-index
   │ ╰──────────────────────────────────────────────────────────────────────────┘ lock entries
   │
   ├ core-graphics v0.23.2
     └── winit v0.30.13
         ├── accesskit_winit v0.34.3
         │   └── i-slint-backend-winit v1.19.1
         │       ├── i-slint-backend-selector v1.19.1
         │       │   └── slint v1.19.1
         │       │       ├── snm-app v2.0.4
         │       │       └── snm-app-ui v2.0.4
         │       │           └── snm-app v2.0.4 (*)
         │       └── slint v1.19.1 (*)
         ├── glutin-winit v0.5.0
         │   └── i-slint-backend-winit v1.19.1 (*)
         └── i-slint-backend-winit v1.19.1 (*)
   ├ core-graphics v0.25.0
     └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'core-graphics-types'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:89:1
   │
89 │ ╭ core-graphics-types 0.1.3 registry+https://github.com/rust-lang/crates.io-index
90 │ │ core-graphics-types 0.2.0 registry+https://github.com/rust-lang/crates.io-index
   │ ╰───────────────────────────────────────────────────────────────────────────────┘ lock entries
   │
   ├ core-graphics-types v0.1.3
     └── core-graphics v0.23.2
         └── winit v0.30.13
             ├── accesskit_winit v0.34.3
             │   └── i-slint-backend-winit v1.19.1
             │       ├── i-slint-backend-selector v1.19.1
             │       │   └── slint v1.19.1
             │       │       ├── snm-app v2.0.4
             │       │       └── snm-app-ui v2.0.4
             │       │           └── snm-app v2.0.4 (*)
             │       └── slint v1.19.1 (*)
             ├── glutin-winit v0.5.0
             │   └── i-slint-backend-winit v1.19.1 (*)
             └── i-slint-backend-winit v1.19.1 (*)
   ├ core-graphics-types v0.2.0
     └── core-graphics v0.25.0
         └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'getrandom'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:168:1
    │
168 │ ╭ getrandom 0.2.17 registry+https://github.com/rust-lang/crates.io-index
169 │ │ getrandom 0.4.4 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ getrandom v0.2.17
      └── ring v0.17.14
          ├── rcgen v0.14.12
          │   └── snm-daemon v2.0.4
          ├── rustls v0.23.49
          │   ├── hickory-net v0.26.4
          │   │   └── snm-dns v2.0.4
          │   │       └── snm-daemon v2.0.4 (*)
          │   ├── rustls-platform-verifier v0.7.1
          │   │   └── snm-daemon v2.0.4 (*)
          │   ├── snm-app v2.0.4
          │   ├── snm-daemon v2.0.4 (*)
          │   ├── snm-dns v2.0.4 (*)
          │   ├── tokio-rustls v0.26.6
          │   │   └── hickory-net v0.26.4 (*)
          │   └── ureq v3.6.0
          │       └── snm-app v2.0.4 (*)
          └── rustls-webpki v0.103.17
              ├── rustls v0.23.49 (*)
              └── rustls-platform-verifier v0.7.1 (*)
    ├ getrandom v0.4.4
      ├── ahash v0.8.17
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       ├── snm-app v2.0.4
      │       │       │       └── snm-app-ui v2.0.4
      │       │       │           └── snm-app v2.0.4 (*)
      │       │       └── slint v1.19.1 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── jobserver v0.1.36
      │   └── cc v1.15.0
      │       ├── (build) android-activity v0.6.2
      │       │   └── winit v0.30.13 (*)
      │       ├── embed-resource v3.0.12
      │       │   └── (build) snm-app v2.0.4 (*)
      │       ├── (build) iana-time-zone-haiku v0.1.2
      │       │   └── iana-time-zone v0.1.65
      │       │       └── chrono v0.4.46
      │       │           └── i-slint-core v1.19.1
      │       │               ├── i-slint-backend-selector v1.19.1 (*)
      │       │               ├── i-slint-backend-winit v1.19.1 (*)
      │       │               ├── i-slint-renderer-femtovg v1.19.1
      │       │               │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │               │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │               │   └── slint v1.19.1 (*)
      │       │               ├── i-slint-renderer-skia v1.19.1
      │       │               │   └── i-slint-backend-winit v1.19.1 (*)
      │       │               ├── i-slint-renderer-software v1.19.1
      │       │               │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │               │   └── slint v1.19.1 (*)
      │       │               └── slint v1.19.1 (*)
      │       ├── (build) libsqlite3-sys v0.41.0
      │       │   └── rusqlite v0.44.0
      │       │       └── snm-app v2.0.4 (*)
      │       ├── (build) mac-notification-sys v0.6.16
      │       │   └── notify-rust v4.19.1
      │       │       └── snm-app v2.0.4 (*)
      │       ├── (build) ring v0.17.14
      │       │   ├── rcgen v0.14.12
      │       │   │   └── snm-daemon v2.0.4
      │       │   ├── rustls v0.23.49
      │       │   │   ├── hickory-net v0.26.4
      │       │   │   │   └── snm-dns v2.0.4
      │       │   │   │       └── snm-daemon v2.0.4 (*)
      │       │   │   ├── rustls-platform-verifier v0.7.1
      │       │   │   │   └── snm-daemon v2.0.4 (*)
      │       │   │   ├── snm-app v2.0.4 (*)
      │       │   │   ├── snm-daemon v2.0.4 (*)
      │       │   │   ├── snm-dns v2.0.4 (*)
      │       │   │   ├── tokio-rustls v0.26.6
      │       │   │   │   └── hickory-net v0.26.4 (*)
      │       │   │   └── ureq v3.6.0
      │       │   │       └── snm-app v2.0.4 (*)
      │       │   └── rustls-webpki v0.103.17
      │       │       ├── rustls v0.23.49 (*)
      │       │       └── rustls-platform-verifier v0.7.1 (*)
      │       ├── (build) skia-bindings v0.157.0
      │       │   └── skia-safe v0.157.0
      │       │       └── i-slint-renderer-skia v1.19.1 (*)
      │       ├── (build) sqlite-wasm-rs v0.7.1
      │       │   └── libsqlite3-sys v0.41.0 (*)
      │       ├── (build) vswhom-sys v0.1.3
      │       │   └── vswhom v0.1.0
      │       │       └── embed-resource v3.0.12 (*)
      │       └── (build) wayland-backend v0.3.17
      │           ├── calloop-wayland-source v0.3.0
      │           │   └── smithay-client-toolkit v0.19.2
      │           │       ├── sctk-adwaita v0.10.1
      │           │       │   └── winit v0.30.13 (*)
      │           │       └── winit v0.30.13 (*)
      │           ├── calloop-wayland-source v0.4.2
      │           │   └── smithay-client-toolkit v0.20.0
      │           │       └── smithay-clipboard v0.7.3
      │           │           └── i-slint-backend-winit v1.19.1 (*)
      │           ├── rfd v0.18.0
      │           │   └── snm-app v2.0.4 (*)
      │           ├── smithay-client-toolkit v0.19.2 (*)
      │           ├── smithay-client-toolkit v0.20.0 (*)
      │           ├── smithay-clipboard v0.7.3 (*)
      │           ├── softbuffer v0.4.8
      │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   └── i-slint-renderer-skia v1.19.1 (*)
      │           ├── wayland-client v0.31.15
      │           │   ├── calloop-wayland-source v0.3.0 (*)
      │           │   ├── calloop-wayland-source v0.4.2 (*)
      │           │   ├── rfd v0.18.0 (*)
      │           │   ├── smithay-client-toolkit v0.19.2 (*)
      │           │   ├── smithay-client-toolkit v0.20.0 (*)
      │           │   ├── softbuffer v0.4.8 (*)
      │           │   ├── wayland-cursor v0.31.14
      │           │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │           │   │   └── smithay-client-toolkit v0.20.0 (*)
      │           │   ├── wayland-protocols v0.32.13
      │           │   │   ├── rfd v0.18.0 (*)
      │           │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │           │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │           │   │   ├── wayland-protocols-experimental v20250721.0.1
      │           │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │           │   │   ├── wayland-protocols-misc v0.3.12
      │           │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │           │   │   ├── wayland-protocols-plasma v0.3.12
      │           │   │   │   └── winit v0.30.13 (*)
      │           │   │   ├── wayland-protocols-wlr v0.3.12
      │           │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │           │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │           │   │   └── winit v0.30.13 (*)
      │           │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │           │   ├── wayland-protocols-misc v0.3.12 (*)
      │           │   ├── wayland-protocols-plasma v0.3.12 (*)
      │           │   ├── wayland-protocols-wlr v0.3.12 (*)
      │           │   └── winit v0.30.13 (*)
      │           ├── wayland-csd-frame v0.3.0
      │           │   ├── smithay-client-toolkit v0.19.2 (*)
      │           │   └── smithay-client-toolkit v0.20.0 (*)
      │           ├── wayland-protocols v0.32.13 (*)
      │           ├── wayland-protocols-experimental v20250721.0.1 (*)
      │           ├── wayland-protocols-misc v0.3.12 (*)
      │           ├── wayland-protocols-plasma v0.3.12 (*)
      │           ├── wayland-protocols-wlr v0.3.12 (*)
      │           └── winit v0.30.13 (*)
      ├── rand v0.10.5
      │   ├── hickory-net v0.26.4 (*)
      │   ├── hickory-proto v0.26.4
      │   │   ├── hickory-net v0.26.4 (*)
      │   │   └── snm-dns v2.0.4 (*)
      │   └── proptest v1.12.0
      │       ├── (dev) snm-core v2.0.4
      │       │   ├── snm-app v2.0.4 (*)
      │       │   ├── snm-daemon v2.0.4 (*)
      │       │   ├── snm-dns v2.0.4 (*)
      │       │   ├── snm-fw v2.0.4
      │       │   │   ├── snm-app v2.0.4 (*)
      │       │   │   └── snm-daemon v2.0.4 (*)
      │       │   └── snm-ipc v2.0.4
      │       │       ├── snm-app v2.0.4 (*)
      │       │       └── snm-daemon v2.0.4 (*)
      │       └── (dev) snm-daemon v2.0.4 (*)
      ├── snm-app v2.0.4 (*)
      ├── tempfile v3.27.0
      │   ├── proptest v1.12.0 (*)
      │   ├── rusty-fork v0.3.1
      │   │   └── proptest v1.12.0 (*)
      │   ├── snm-app v2.0.4 (*)
      │   ├── snm-fw v2.0.4 (*)
      │   └── uds_windows v1.2.1
      │       ├── zbus v5.19.3
      │       │   ├── accesskit_unix v0.24.2
      │       │   │   └── accesskit_winit v0.34.3 (*)
      │       │   ├── atspi-common v0.13.0
      │       │   │   ├── accesskit_atspi_common v0.21.2
      │       │   │   │   └── accesskit_unix v0.24.2 (*)
      │       │   │   ├── atspi v0.29.0
      │       │   │   │   └── accesskit_unix v0.24.2 (*)
      │       │   │   └── atspi-proxies v0.13.0
      │       │   │       └── atspi v0.29.0 (*)
      │       │   ├── atspi-proxies v0.13.0 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── ksni v0.3.9
      │       │       ├── i-slint-core v1.19.1 (*)
      │       │       ├── snm-app v2.0.4 (*)
      │       │       └── tray-icon v0.28.0
      │       │           └── snm-app v2.0.4 (*)
      │       └── zbus v6.12.0
      │           └── notify-rust v4.19.1 (*)
      ├── uuid v1.30.0
      │   ├── accesskit v0.25.2
      │   │   ├── accesskit_atspi_common v0.21.2 (*)
      │   │   ├── accesskit_consumer v0.39.3
      │   │   │   ├── accesskit_atspi_common v0.21.2 (*)
      │   │   │   ├── accesskit_ios v0.3.0
      │   │   │   │   └── accesskit_winit v0.34.3 (*)
      │   │   │   ├── accesskit_macos v0.27.3
      │   │   │   │   └── accesskit_winit v0.34.3 (*)
      │   │   │   └── accesskit_windows v0.35.3
      │   │   │       └── accesskit_winit v0.34.3 (*)
      │   │   ├── accesskit_ios v0.3.0 (*)
      │   │   ├── accesskit_macos v0.27.3 (*)
      │   │   ├── accesskit_unix v0.24.2 (*)
      │   │   ├── accesskit_windows v0.35.3 (*)
      │   │   ├── accesskit_winit v0.34.3 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── i-slint-core v1.19.1 (*)
      │   ├── mac-notification-sys v0.6.16 (*)
      │   ├── zbus v5.19.3 (*)
      │   └── zbus v6.12.0 (*)
      └── zip v9.10.1
          └── snm-app v2.0.4 (*)

warning[duplicate]: found 3 duplicate entries for crate 'hashbrown'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:183:1
    │
183 │ ╭ hashbrown 0.14.5 registry+https://github.com/rust-lang/crates.io-index
184 │ │ hashbrown 0.16.1 registry+https://github.com/rust-lang/crates.io-index
185 │ │ hashbrown 0.17.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ hashbrown v0.14.5
      └── rowan v0.17.0
          └── i-slint-compiler v1.19.1
              └── slint-macros v1.19.1
                  └── slint v1.19.1
                      ├── snm-app v2.0.4
                      └── snm-app-ui v2.0.4
                          └── snm-app v2.0.4 (*)
    ├ hashbrown v0.16.1
      ├── clru v0.6.3
      │   ├── i-slint-core v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       ├── snm-app v2.0.4
      │   │   │       └── snm-app-ui v2.0.4
      │   │   │           └── snm-app v2.0.4 (*)
      │   │   ├── i-slint-backend-winit v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   └── i-slint-renderer-software v1.19.1 (*)
      └── gpu-allocator v0.28.0
          └── wgpu-hal v30.0.2
              ├── i-slint-renderer-skia v1.19.1 (*)
              ├── wgpu v30.0.2
              │   ├── i-slint-core v1.19.1 (*)
              │   └── i-slint-renderer-skia v1.19.1 (*)
              ├── wgpu-core v30.0.2
              │   └── wgpu v30.0.2 (*)
              ├── wgpu-core-deps-apple v30.0.2
              │   └── wgpu-core v30.0.2 (*)
              └── wgpu-core-deps-windows-linux-android v30.0.2
                  └── wgpu-core v30.0.2 (*)
    ├ hashbrown v0.17.2
      ├── accesskit_consumer v0.39.3
      │   ├── accesskit_atspi_common v0.21.2
      │   │   └── accesskit_unix v0.24.2
      │   │       └── accesskit_winit v0.34.3
      │   │           └── i-slint-backend-winit v1.19.1
      │   │               ├── i-slint-backend-selector v1.19.1
      │   │               │   └── slint v1.19.1
      │   │               │       ├── snm-app v2.0.4
      │   │               │       └── snm-app-ui v2.0.4
      │   │               │           └── snm-app v2.0.4 (*)
      │   │               └── slint v1.19.1 (*)
      │   ├── accesskit_ios v0.3.0
      │   │   └── accesskit_winit v0.34.3 (*)
      │   ├── accesskit_macos v0.27.3
      │   │   └── accesskit_winit v0.34.3 (*)
      │   └── accesskit_windows v0.35.3
      │       └── accesskit_winit v0.34.3 (*)
      ├── accesskit_ios v0.3.0 (*)
      ├── accesskit_macos v0.27.3 (*)
      ├── accesskit_windows v0.35.3 (*)
      ├── fontique v0.12.0
      │   ├── i-slint-common v1.19.1
      │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-compiler v1.19.1
      │   │   │   └── slint-macros v1.19.1
      │   │   │       └── slint v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── parley v0.12.0
      │   │   └── i-slint-core v1.19.1 (*)
      │   └── parley_engine v0.12.0
      │       └── parley v0.12.0 (*)
      ├── hashlink v0.12.3
      │   └── rusqlite v0.44.0
      │       └── snm-app v2.0.4 (*)
      ├── indexmap v2.15.0
      │   ├── h2 v0.4.21
      │   │   └── hickory-net v0.26.4
      │   │       └── snm-dns v2.0.4
      │   │           └── snm-daemon v2.0.4
      │   ├── i-slint-compiler v1.19.1 (*)
      │   ├── naga v30.0.2
      │   │   ├── wgpu-core v30.0.2
      │   │   │   └── wgpu v30.0.2
      │   │   │       ├── i-slint-core v1.19.1 (*)
      │   │   │       └── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── wgpu-hal v30.0.2
      │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   ├── wgpu v30.0.2 (*)
      │   │   │   ├── wgpu-core v30.0.2 (*)
      │   │   │   ├── wgpu-core-deps-apple v30.0.2
      │   │   │   │   └── wgpu-core v30.0.2 (*)
      │   │   │   └── wgpu-core-deps-windows-linux-android v30.0.2
      │   │   │       └── wgpu-core v30.0.2 (*)
      │   │   └── wgpu-naga-bridge v30.0.2
      │   │       ├── wgpu-core v30.0.2 (*)
      │   │       └── wgpu-hal v30.0.2 (*)
      │   ├── naga-types v30.0.2
      │   │   ├── naga v30.0.2 (*)
      │   │   ├── wgpu-core v30.0.2 (*)
      │   │   ├── wgpu-hal v30.0.2 (*)
      │   │   └── wgpu-types v30.0.2
      │   │       ├── wgpu v30.0.2 (*)
      │   │       ├── wgpu-core v30.0.2 (*)
      │   │       ├── wgpu-hal v30.0.2 (*)
      │   │       └── wgpu-naga-bridge v30.0.2 (*)
      │   ├── toml_edit v0.25.22+spec-1.1.0
      │   │   └── proc-macro-crate v3.5.0
      │   │       ├── num_enum_derive v0.7.6
      │   │       │   └── num_enum v0.7.6
      │   │       │       ├── android-activity v0.6.2
      │   │       │       │   └── winit v0.30.13
      │   │       │       │       ├── accesskit_winit v0.34.3 (*)
      │   │       │       │       ├── glutin-winit v0.5.0
      │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       ├── i-slint-compiler v1.19.1 (*)
      │   │       │       └── ndk v0.9.0
      │   │       │           ├── android-activity v0.6.2 (*)
      │   │       │           ├── softbuffer v0.4.8
      │   │       │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │           │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │       │           └── winit v0.30.13 (*)
      │   │       ├── zbus_macros v5.19.3
      │   │       │   └── zbus v5.19.3
      │   │       │       ├── accesskit_unix v0.24.2 (*)
      │   │       │       ├── atspi-common v0.13.0
      │   │       │       │   ├── accesskit_atspi_common v0.21.2 (*)
      │   │       │       │   ├── atspi v0.29.0
      │   │       │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │       │       │   └── atspi-proxies v0.13.0
      │   │       │       │       └── atspi v0.29.0 (*)
      │   │       │       ├── atspi-proxies v0.13.0 (*)
      │   │       │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │       └── ksni v0.3.9
      │   │       │           ├── i-slint-core v1.19.1 (*)
      │   │       │           ├── snm-app v2.0.4 (*)
      │   │       │           └── tray-icon v0.28.0
      │   │       │               └── snm-app v2.0.4 (*)
      │   │       └── zvariant_derive v5.15.1
      │   │           └── zvariant v5.15.2
      │   │               ├── accesskit_atspi_common v0.21.2 (*)
      │   │               ├── atspi-common v0.13.0 (*)
      │   │               ├── zbus v5.19.3 (*)
      │   │               ├── zbus-lockstep v0.5.2
      │   │               │   ├── atspi-common v0.13.0 (*)
      │   │               │   └── zbus-lockstep-macros v0.5.2
      │   │               │       └── atspi-common v0.13.0 (*)
      │   │               ├── zbus-lockstep-macros v0.5.2 (*)
      │   │               ├── zbus_macros v5.19.3 (*)
      │   │               ├── zbus_names v4.3.5
      │   │               │   ├── atspi-common v0.13.0 (*)
      │   │               │   ├── zbus v5.19.3 (*)
      │   │               │   ├── zbus_macros v5.19.3 (*)
      │   │               │   └── zbus_xml v5.2.1
      │   │               │       ├── zbus-lockstep v0.5.2 (*)
      │   │               │       └── zbus-lockstep-macros v0.5.2 (*)
      │   │               └── zbus_xml v5.2.1 (*)
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── write-fonts v0.50.0
      │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   └── zip v9.10.1
      │       └── snm-app v2.0.4 (*)
      ├── naga v30.0.2 (*)
      ├── naga-types v30.0.2 (*)
      ├── parley v0.12.0 (*)
      ├── parley_engine v0.12.0 (*)
      ├── wgpu v30.0.2 (*)
      ├── wgpu-core v30.0.2 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'jni-sys'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:236:1
    │
236 │ ╭ jni-sys 0.3.1 registry+https://github.com/rust-lang/crates.io-index
237 │ │ jni-sys 0.4.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ jni-sys v0.3.1
      ├── ndk v0.9.0
      │   ├── android-activity v0.6.2
      │   │   └── winit v0.30.13
      │   │       ├── accesskit_winit v0.34.3
      │   │       │   └── i-slint-backend-winit v1.19.1
      │   │       │       ├── i-slint-backend-selector v1.19.1
      │   │       │       │   └── slint v1.19.1
      │   │       │       │       ├── snm-app v2.0.4
      │   │       │       │       └── snm-app-ui v2.0.4
      │   │       │       │           └── snm-app v2.0.4 (*)
      │   │       │       └── slint v1.19.1 (*)
      │   │       ├── glutin-winit v0.5.0
      │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   ├── softbuffer v0.4.8
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── i-slint-renderer-skia v1.19.1
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   └── winit v0.30.13 (*)
      └── ndk-sys v0.6.0+11769913
          ├── android-activity v0.6.2 (*)
          └── ndk v0.9.0 (*)
    ├ jni-sys v0.4.1
      ├── jni v0.22.5
      │   ├── android-activity v0.6.2
      │   │   └── winit v0.30.13
      │   │       ├── accesskit_winit v0.34.3
      │   │       │   └── i-slint-backend-winit v1.19.1
      │   │       │       ├── i-slint-backend-selector v1.19.1
      │   │       │       │   └── slint v1.19.1
      │   │       │       │       ├── snm-app v2.0.4
      │   │       │       │       └── snm-app-ui v2.0.4
      │   │       │       │           └── snm-app v2.0.4 (*)
      │   │       │       └── slint v1.19.1 (*)
      │   │       ├── glutin-winit v0.5.0
      │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   ├── hickory-net v0.26.4
      │   │   └── snm-dns v2.0.4
      │   │       └── snm-daemon v2.0.4
      │   ├── hickory-proto v0.26.4
      │   │   ├── hickory-net v0.26.4 (*)
      │   │   └── snm-dns v2.0.4 (*)
      │   ├── rustls-platform-verifier v0.7.1
      │   │   └── snm-daemon v2.0.4 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v2.0.4 (*)
      └── jni-sys v0.3.1
          ├── ndk v0.9.0
          │   ├── android-activity v0.6.2 (*)
          │   ├── softbuffer v0.4.8
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1
          │   │       └── i-slint-backend-winit v1.19.1 (*)
          │   └── winit v0.30.13 (*)
          └── ndk-sys v0.6.0+11769913
              ├── android-activity v0.6.2 (*)
              └── ndk v0.9.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'libloading'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:247:1
    │
247 │ ╭ libloading 0.8.9 registry+https://github.com/rust-lang/crates.io-index
248 │ │ libloading 0.9.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ libloading v0.8.9
      ├── ash v0.38.0+1.3.281
      │   ├── gpu-allocator v0.28.0
      │   │   └── wgpu-hal v30.0.2
      │   │       ├── i-slint-renderer-skia v1.19.1
      │   │       │   └── i-slint-backend-winit v1.19.1
      │   │       │       ├── i-slint-backend-selector v1.19.1
      │   │       │       │   └── slint v1.19.1
      │   │       │       │       ├── snm-app v2.0.4
      │   │       │       │       └── snm-app-ui v2.0.4
      │   │       │       │           └── snm-app v2.0.4 (*)
      │   │       │       └── slint v1.19.1 (*)
      │   │       ├── wgpu v30.0.2
      │   │       │   ├── i-slint-core v1.19.1
      │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   │   └── slint v1.19.1 (*)
      │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │       │   │   ├── i-slint-renderer-software v1.19.1
      │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   │   └── slint v1.19.1 (*)
      │   │       │   │   └── slint v1.19.1 (*)
      │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │       ├── wgpu-core v30.0.2
      │   │       │   └── wgpu v30.0.2 (*)
      │   │       ├── wgpu-core-deps-apple v30.0.2
      │   │       │   └── wgpu-core v30.0.2 (*)
      │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │   │           └── wgpu-core v30.0.2 (*)
      │   └── wgpu-hal v30.0.2 (*)
      ├── clang-sys v1.9.1
      │   └── bindgen v0.73.2
      │       ├── (build) libproc v0.15.0
      │       │   └── snm-fw v2.0.4
      │       │       ├── snm-app v2.0.4 (*)
      │       │       └── snm-daemon v2.0.4
      │       ├── (build) netstat2 v0.11.2
      │       │   ├── snm-app v2.0.4 (*)
      │       │   ├── snm-daemon v2.0.4 (*)
      │       │   └── snm-fw v2.0.4 (*)
      │       └── (build) skia-bindings v0.157.0
      │           └── skia-safe v0.157.0
      │               └── i-slint-renderer-skia v1.19.1 (*)
      ├── dlib v0.5.3
      │   ├── wayland-sys v0.31.11
      │   │   ├── glutin v0.32.3
      │   │   │   ├── glutin-winit v0.5.0
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── softbuffer v0.4.8
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   └── wayland-backend v0.3.17
      │   │       ├── calloop-wayland-source v0.3.0
      │   │       │   └── smithay-client-toolkit v0.19.2
      │   │       │       ├── sctk-adwaita v0.10.1
      │   │       │       │   └── winit v0.30.13
      │   │       │       │       ├── accesskit_winit v0.34.3
      │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       │       ├── glutin-winit v0.5.0 (*)
      │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       └── winit v0.30.13 (*)
      │   │       ├── calloop-wayland-source v0.4.2
      │   │       │   └── smithay-client-toolkit v0.20.0
      │   │       │       └── smithay-clipboard v0.7.3
      │   │       │           └── i-slint-backend-winit v1.19.1 (*)
      │   │       ├── rfd v0.18.0
      │   │       │   └── snm-app v2.0.4 (*)
      │   │       ├── smithay-client-toolkit v0.19.2 (*)
      │   │       ├── smithay-client-toolkit v0.20.0 (*)
      │   │       ├── smithay-clipboard v0.7.3 (*)
      │   │       ├── softbuffer v0.4.8 (*)
      │   │       ├── wayland-client v0.31.15
      │   │       │   ├── calloop-wayland-source v0.3.0 (*)
      │   │       │   ├── calloop-wayland-source v0.4.2 (*)
      │   │       │   ├── rfd v0.18.0 (*)
      │   │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │       │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │       │   ├── softbuffer v0.4.8 (*)
      │   │       │   ├── wayland-cursor v0.31.14
      │   │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │       │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │       │   ├── wayland-protocols v0.32.13
      │   │       │   │   ├── rfd v0.18.0 (*)
      │   │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │       │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │       │   │   ├── wayland-protocols-experimental v20250721.0.1
      │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │       │   │   ├── wayland-protocols-misc v0.3.12
      │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │       │   │   ├── wayland-protocols-plasma v0.3.12
      │   │       │   │   │   └── winit v0.30.13 (*)
      │   │       │   │   ├── wayland-protocols-wlr v0.3.12
      │   │       │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │       │   │   └── winit v0.30.13 (*)
      │   │       │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │       │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │       │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │       │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │       │   └── winit v0.30.13 (*)
      │   │       ├── wayland-csd-frame v0.3.0
      │   │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │       │   └── smithay-client-toolkit v0.20.0 (*)
      │   │       ├── wayland-protocols v0.32.13 (*)
      │   │       ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │       ├── wayland-protocols-misc v0.3.12 (*)
      │   │       ├── wayland-protocols-plasma v0.3.12 (*)
      │   │       ├── wayland-protocols-wlr v0.3.12 (*)
      │   │       └── winit v0.30.13 (*)
      │   ├── xkbcommon-dl v0.4.2
      │   │   └── winit v0.30.13 (*)
      │   └── yeslogic-fontconfig-sys v6.0.2
      │       └── fontique v0.12.0
      │           ├── i-slint-common v1.19.1
      │           │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   ├── i-slint-compiler v1.19.1
      │           │   │   └── slint-macros v1.19.1
      │           │   │       └── slint v1.19.1 (*)
      │           │   ├── i-slint-core v1.19.1 (*)
      │           │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │           │   ├── i-slint-renderer-skia v1.19.1 (*)
      │           │   ├── i-slint-renderer-software v1.19.1 (*)
      │           │   └── slint v1.19.1 (*)
      │           ├── parley v0.12.0
      │           │   └── i-slint-core v1.19.1 (*)
      │           └── parley_engine v0.12.0
      │               └── parley v0.12.0 (*)
      ├── glutin v0.32.3 (*)
      ├── tiny-xlib v0.2.5
      │   └── softbuffer v0.4.8 (*)
      ├── wgpu-hal v30.0.2 (*)
      └── x11rb v0.13.2
          ├── arboard v3.7.0
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   └── snm-app v2.0.4 (*)
          ├── softbuffer v0.4.8 (*)
          └── winit v0.30.13 (*)
    ├ libloading v0.9.1
      └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'linux-raw-sys'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:254:1
    │
254 │ ╭ linux-raw-sys 0.4.15 registry+https://github.com/rust-lang/crates.io-index
255 │ │ linux-raw-sys 0.12.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ linux-raw-sys v0.4.15
      └── rustix v0.38.44
          ├── calloop v0.13.0
          │   ├── calloop-wayland-source v0.3.0
          │   │   └── smithay-client-toolkit v0.19.2
          │   │       ├── sctk-adwaita v0.10.1
          │   │       │   └── winit v0.30.13
          │   │       │       ├── accesskit_winit v0.34.3
          │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │       │       │       │   └── slint v1.19.1
          │   │       │       │       │       ├── snm-app v2.0.4
          │   │       │       │       │       └── snm-app-ui v2.0.4
          │   │       │       │       │           └── snm-app v2.0.4 (*)
          │   │       │       │       └── slint v1.19.1 (*)
          │   │       │       ├── glutin-winit v0.5.0
          │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │       └── winit v0.30.13 (*)
          │   ├── smithay-client-toolkit v0.19.2 (*)
          │   └── winit v0.30.13 (*)
          ├── calloop-wayland-source v0.3.0 (*)
          ├── smithay-client-toolkit v0.19.2 (*)
          └── winit v0.30.13 (*)
    ├ linux-raw-sys v0.12.1
      └── rustix v1.1.7
          ├── async-io v2.7.0
          │   ├── async-process v2.6.0
          │   │   └── zbus v5.19.3
          │   │       ├── accesskit_unix v0.24.2
          │   │       │   └── accesskit_winit v0.34.3
          │   │       │       └── i-slint-backend-winit v1.19.1
          │   │       │           ├── i-slint-backend-selector v1.19.1
          │   │       │           │   └── slint v1.19.1
          │   │       │           │       ├── snm-app v2.0.4
          │   │       │           │       └── snm-app-ui v2.0.4
          │   │       │           │           └── snm-app v2.0.4 (*)
          │   │       │           └── slint v1.19.1 (*)
          │   │       ├── atspi-common v0.13.0
          │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │       │   ├── atspi v0.29.0
          │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │       │   └── atspi-proxies v0.13.0
          │   │       │       └── atspi v0.29.0 (*)
          │   │       ├── atspi-proxies v0.13.0 (*)
          │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │       └── ksni v0.3.9
          │   │           ├── i-slint-core v1.19.1
          │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │           │   │   └── slint v1.19.1 (*)
          │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │           │   │   └── slint v1.19.1 (*)
          │   │           │   └── slint v1.19.1 (*)
          │   │           ├── snm-app v2.0.4 (*)
          │   │           └── tray-icon v0.28.0
          │   │               └── snm-app v2.0.4 (*)
          │   ├── async-signal v0.2.15
          │   │   └── async-process v2.6.0 (*)
          │   ├── ksni v0.3.9 (*)
          │   └── zbus v5.19.3 (*)
          ├── async-process v2.6.0 (*)
          ├── async-signal v0.2.15 (*)
          ├── calloop v0.14.5
          │   ├── calloop-wayland-source v0.4.2
          │   │   └── smithay-client-toolkit v0.20.0
          │   │       └── smithay-clipboard v0.7.3
          │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   └── smithay-client-toolkit v0.20.0 (*)
          ├── calloop-wayland-source v0.4.2 (*)
          ├── gethostname v1.1.0
          │   ├── x11rb v0.13.2
          │   │   ├── arboard v3.7.0
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   └── snm-app v2.0.4 (*)
          │   │   ├── softbuffer v0.4.8
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   └── winit v0.30.13
          │   │       ├── accesskit_winit v0.34.3 (*)
          │   │       ├── glutin-winit v0.5.0
          │   │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │       └── i-slint-backend-winit v1.19.1 (*)
          │   └── x11rb v0.14.0
          │       └── snm-app v2.0.4 (*)
          ├── nfq v0.2.6
          │   └── snm-daemon v2.0.4
          ├── polling v3.12.0
          │   ├── async-io v2.7.0 (*)
          │   ├── calloop v0.13.0
          │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │       │   └── winit v0.30.13 (*)
          │   │   │       └── winit v0.30.13 (*)
          │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   └── winit v0.30.13 (*)
          │   └── calloop v0.14.5 (*)
          ├── smithay-client-toolkit v0.20.0 (*)
          ├── softbuffer v0.4.8 (*)
          ├── tempfile v3.27.0
          │   ├── proptest v1.12.0
          │   │   ├── (dev) snm-core v2.0.4
          │   │   │   ├── snm-app v2.0.4 (*)
          │   │   │   ├── snm-daemon v2.0.4 (*)
          │   │   │   ├── snm-dns v2.0.4
          │   │   │   │   └── snm-daemon v2.0.4 (*)
          │   │   │   ├── snm-fw v2.0.4
          │   │   │   │   ├── snm-app v2.0.4 (*)
          │   │   │   │   └── snm-daemon v2.0.4 (*)
          │   │   │   └── snm-ipc v2.0.4
          │   │   │       ├── snm-app v2.0.4 (*)
          │   │   │       └── snm-daemon v2.0.4 (*)
          │   │   └── (dev) snm-daemon v2.0.4 (*)
          │   ├── rusty-fork v0.3.1
          │   │   └── proptest v1.12.0 (*)
          │   ├── snm-app v2.0.4 (*)
          │   ├── snm-fw v2.0.4 (*)
          │   └── uds_windows v1.2.1
          │       ├── zbus v5.19.3 (*)
          │       └── zbus v6.12.0
          │           └── notify-rust v4.19.1
          │               └── snm-app v2.0.4 (*)
          ├── wayland-backend v0.3.17
          │   ├── calloop-wayland-source v0.3.0 (*)
          │   ├── calloop-wayland-source v0.4.2 (*)
          │   ├── rfd v0.18.0
          │   │   └── snm-app v2.0.4 (*)
          │   ├── smithay-client-toolkit v0.19.2 (*)
          │   ├── smithay-client-toolkit v0.20.0 (*)
          │   ├── smithay-clipboard v0.7.3 (*)
          │   ├── softbuffer v0.4.8 (*)
          │   ├── wayland-client v0.31.15
          │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   ├── calloop-wayland-source v0.4.2 (*)
          │   │   ├── rfd v0.18.0 (*)
          │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   ├── softbuffer v0.4.8 (*)
          │   │   ├── wayland-cursor v0.31.14
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   ├── wayland-protocols v0.32.13
          │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   └── winit v0.30.13 (*)
          │   ├── wayland-csd-frame v0.3.0
          │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   ├── wayland-protocols v0.32.13 (*)
          │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   ├── wayland-protocols-misc v0.3.12 (*)
          │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   └── winit v0.30.13 (*)
          ├── wayland-client v0.31.15 (*)
          ├── wayland-cursor v0.31.14 (*)
          ├── x11rb v0.13.2 (*)
          ├── x11rb v0.14.0 (*)
          ├── xattr v1.7.0
          │   └── tar v0.4.47
          │       └── (build) skia-bindings v0.157.0
          │           └── skia-safe v0.157.0
          │               └── i-slint-renderer-skia v1.19.1 (*)
          └── zbus v5.19.3 (*)

warning[duplicate]: found 2 duplicate entries for crate 'log'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:259:1
    │
259 │ ╭ log 0.3.9 registry+https://github.com/rust-lang/crates.io-index
260 │ │ log 0.4.35 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ log v0.3.9
      └── hpack-patched v0.3.0
          └── snm-daemon v2.0.4
    ├ log v0.4.35
      ├── android-activity v0.6.2
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       ├── snm-app v2.0.4
      │       │       │       └── snm-app-ui v2.0.4
      │       │       │           └── snm-app v2.0.4 (*)
      │       │       └── slint v1.19.1 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── arboard v3.7.0
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── snm-app v2.0.4 (*)
      ├── bindgen v0.73.2
      │   ├── (build) libproc v0.15.0
      │   │   └── snm-fw v2.0.4
      │   │       ├── snm-app v2.0.4 (*)
      │   │       └── snm-daemon v2.0.4
      │   ├── (build) netstat2 v0.11.2
      │   │   ├── snm-app v2.0.4 (*)
      │   │   ├── snm-daemon v2.0.4 (*)
      │   │   └── snm-fw v2.0.4 (*)
      │   └── (build) skia-bindings v0.157.0
      │       └── skia-safe v0.157.0
      │           └── i-slint-renderer-skia v1.19.1
      │               └── i-slint-backend-winit v1.19.1 (*)
      ├── calloop v0.13.0
      │   ├── calloop-wayland-source v0.3.0
      │   │   └── smithay-client-toolkit v0.19.2
      │   │       ├── sctk-adwaita v0.10.1
      │   │       │   └── winit v0.30.13 (*)
      │   │       └── winit v0.30.13 (*)
      │   ├── smithay-client-toolkit v0.19.2 (*)
      │   └── winit v0.30.13 (*)
      ├── femtovg v0.28.0
      │   └── i-slint-renderer-femtovg v1.19.1
      │       ├── i-slint-backend-selector v1.19.1 (*)
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── slint v1.19.1 (*)
      ├── fontdb v0.24.0
      │   └── usvg v0.49.0
      │       └── resvg v0.49.0
      │           ├── i-slint-common v1.19.1
      │           │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   ├── i-slint-compiler v1.19.1
      │           │   │   └── slint-macros v1.19.1
      │           │   │       └── slint v1.19.1 (*)
      │           │   ├── i-slint-core v1.19.1
      │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │           │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │           │   │   ├── i-slint-renderer-software v1.19.1
      │           │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   │   │   └── slint v1.19.1 (*)
      │           │   │   └── slint v1.19.1 (*)
      │           │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │           │   ├── i-slint-renderer-skia v1.19.1 (*)
      │           │   ├── i-slint-renderer-software v1.19.1 (*)
      │           │   └── slint v1.19.1 (*)
      │           └── i-slint-core v1.19.1 (*)
      ├── gl_generator v0.14.0
      │   ├── (build) glutin_egl_sys v0.7.1
      │   │   └── glutin v0.32.3
      │   │       ├── glutin-winit v0.5.0 (*)
      │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │       └── i-slint-renderer-skia v1.19.1 (*)
      │   ├── (build) glutin_glx_sys v0.6.1
      │   │   └── glutin v0.32.3 (*)
      │   └── (build) glutin_wgl_sys v0.6.1
      │       └── glutin v0.32.3 (*)
      ├── gpu-allocator v0.28.0
      │   └── wgpu-hal v30.0.2
      │       ├── i-slint-renderer-skia v1.19.1 (*)
      │       ├── wgpu v30.0.2
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │       ├── wgpu-core v30.0.2
      │       │   └── wgpu v30.0.2 (*)
      │       ├── wgpu-core-deps-apple v30.0.2
      │       │   └── wgpu-core v30.0.2 (*)
      │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │           └── wgpu-core v30.0.2 (*)
      ├── iana-time-zone v0.1.65
      │   └── chrono v0.4.46
      │       └── i-slint-core v1.19.1 (*)
      ├── jni v0.22.5
      │   ├── android-activity v0.6.2 (*)
      │   ├── hickory-net v0.26.4
      │   │   └── snm-dns v2.0.4
      │   │       └── snm-daemon v2.0.4 (*)
      │   ├── hickory-proto v0.26.4
      │   │   ├── hickory-net v0.26.4 (*)
      │   │   └── snm-dns v2.0.4 (*)
      │   ├── rustls-platform-verifier v0.7.1
      │   │   └── snm-daemon v2.0.4 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v2.0.4 (*)
      ├── log v0.3.9
      │   └── hpack-patched v0.3.0
      │       └── snm-daemon v2.0.4 (*)
      ├── mac-notification-sys v0.6.16
      │   └── notify-rust v4.19.1
      │       └── snm-app v2.0.4 (*)
      ├── mio v1.2.6
      │   ├── mdns-sd v0.23.1
      │   │   └── snm-app v2.0.4 (*)
      │   └── tokio v1.55.0
      │       ├── h2 v0.4.21
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── snm-dns v2.0.4 (*)
      │       ├── tokio-rustls v0.26.6
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── tokio-util v0.7.20
      │       │   └── h2 v0.4.21 (*)
      │       └── wasm-bindgen-futures v0.4.80
      │           ├── rfd v0.18.0
      │           │   └── snm-app v2.0.4 (*)
      │           └── winit v0.30.13 (*)
      ├── naga v30.0.2
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── wgpu-naga-bridge v30.0.2
      │       ├── wgpu-core v30.0.2 (*)
      │       └── wgpu-hal v30.0.2 (*)
      ├── ndk v0.9.0
      │   ├── android-activity v0.6.2 (*)
      │   ├── softbuffer v0.4.8
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   └── winit v0.30.13 (*)
      ├── netlink-sys v0.9.0
      │   ├── netstat2 v0.11.2 (*)
      │   └── snm-daemon v2.0.4 (*)
      ├── notify-rust v4.19.1 (*)
      ├── resvg v0.49.0 (*)
      ├── rfd v0.18.0 (*)
      ├── rustls v0.23.49
      │   ├── hickory-net v0.26.4 (*)
      │   ├── rustls-platform-verifier v0.7.1 (*)
      │   ├── snm-app v2.0.4 (*)
      │   ├── snm-daemon v2.0.4 (*)
      │   ├── snm-dns v2.0.4 (*)
      │   ├── tokio-rustls v0.26.6 (*)
      │   └── ureq v3.6.0
      │       └── snm-app v2.0.4 (*)
      ├── rustls-platform-verifier v0.7.1 (*)
      ├── sctk-adwaita v0.10.1 (*)
      ├── simplecss v0.2.2
      │   └── usvg v0.49.0 (*)
      ├── smithay-client-toolkit v0.19.2 (*)
      ├── smithay-client-toolkit v0.20.0
      │   └── smithay-clipboard v0.7.3
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── tiny-skia v0.11.4
      │   └── sctk-adwaita v0.10.1 (*)
      ├── tiny-skia v0.12.0
      │   └── resvg v0.49.0 (*)
      ├── tracing v0.1.45
      │   ├── calloop v0.14.5
      │   │   ├── calloop-wayland-source v0.4.2
      │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   ├── h2 v0.4.21 (*)
      │   ├── hickory-net v0.26.4 (*)
      │   ├── hickory-proto v0.26.4 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── tiny-xlib v0.2.5
      │   │   └── softbuffer v0.4.8 (*)
      │   ├── winit v0.30.13 (*)
      │   └── zbus v5.19.3
      │       ├── accesskit_unix v0.24.2
      │       │   └── accesskit_winit v0.34.3 (*)
      │       ├── atspi-common v0.13.0
      │       │   ├── accesskit_atspi_common v0.21.2
      │       │   │   └── accesskit_unix v0.24.2 (*)
      │       │   ├── atspi v0.29.0
      │       │   │   └── accesskit_unix v0.24.2 (*)
      │       │   └── atspi-proxies v0.13.0
      │       │       └── atspi v0.29.0 (*)
      │       ├── atspi-proxies v0.13.0 (*)
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── ksni v0.3.9
      │           ├── i-slint-core v1.19.1 (*)
      │           ├── snm-app v2.0.4 (*)
      │           └── tray-icon v0.28.0
      │               └── snm-app v2.0.4 (*)
      ├── ureq v3.6.0 (*)
      ├── ureq-proto v0.7.2
      │   └── ureq v3.6.0 (*)
      ├── usvg v0.49.0 (*)
      ├── wayland-sys v0.31.11
      │   ├── glutin v0.32.3 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   └── wayland-backend v0.3.17
      │       ├── calloop-wayland-source v0.3.0 (*)
      │       ├── calloop-wayland-source v0.4.2 (*)
      │       ├── rfd v0.18.0 (*)
      │       ├── smithay-client-toolkit v0.19.2 (*)
      │       ├── smithay-client-toolkit v0.20.0 (*)
      │       ├── smithay-clipboard v0.7.3 (*)
      │       ├── softbuffer v0.4.8 (*)
      │       ├── wayland-client v0.31.15
      │       │   ├── calloop-wayland-source v0.3.0 (*)
      │       │   ├── calloop-wayland-source v0.4.2 (*)
      │       │   ├── rfd v0.18.0 (*)
      │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   ├── smithay-client-toolkit v0.20.0 (*)
      │       │   ├── softbuffer v0.4.8 (*)
      │       │   ├── wayland-cursor v0.31.14
      │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   ├── wayland-protocols v0.32.13
      │       │   │   ├── rfd v0.18.0 (*)
      │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │       │   │   ├── wayland-protocols-experimental v20250721.0.1
      │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   ├── wayland-protocols-misc v0.3.12
      │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   ├── wayland-protocols-plasma v0.3.12
      │       │   │   │   └── winit v0.30.13 (*)
      │       │   │   ├── wayland-protocols-wlr v0.3.12
      │       │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   └── winit v0.30.13 (*)
      │       │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │       │   ├── wayland-protocols-misc v0.3.12 (*)
      │       │   ├── wayland-protocols-plasma v0.3.12 (*)
      │       │   ├── wayland-protocols-wlr v0.3.12 (*)
      │       │   └── winit v0.30.13 (*)
      │       ├── wayland-csd-frame v0.3.0
      │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   └── smithay-client-toolkit v0.20.0 (*)
      │       ├── wayland-protocols v0.32.13 (*)
      │       ├── wayland-protocols-experimental v20250721.0.1 (*)
      │       ├── wayland-protocols-misc v0.3.12 (*)
      │       ├── wayland-protocols-plasma v0.3.12 (*)
      │       ├── wayland-protocols-wlr v0.3.12 (*)
      │       └── winit v0.30.13 (*)
      ├── webbrowser v1.2.8 (*)
      ├── wgpu v30.0.2 (*)
      ├── wgpu-core v30.0.2 (*)
      ├── wgpu-hal v30.0.2 (*)
      ├── wgpu-types v30.0.2
      │   ├── wgpu v30.0.2 (*)
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── wgpu-naga-bridge v30.0.2 (*)
      ├── write-fonts v0.50.0
      │   └── i-slint-renderer-skia v1.19.1 (*)
      └── xkbcommon-dl v0.4.2
          └── winit v0.30.13 (*)

warning[duplicate]: found 2 duplicate entries for crate 'miniz_oxide'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:273:1
    │
273 │ ╭ miniz_oxide 0.8.9 registry+https://github.com/rust-lang/crates.io-index
274 │ │ miniz_oxide 0.9.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ miniz_oxide v0.8.9
      └── png v0.18.1
          ├── image v0.25.10
          │   ├── arboard v3.7.0
          │   │   ├── i-slint-backend-winit v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1
          │   │   │   │   └── slint v1.19.1
          │   │   │   │       ├── snm-app v2.0.4
          │   │   │   │       └── snm-app-ui v2.0.4
          │   │   │   │           └── snm-app v2.0.4 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   └── snm-app v2.0.4 (*)
          │   ├── i-slint-core v1.19.1
          │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   └── systemicons v0.9.13
          │       └── snm-app v2.0.4 (*)
          ├── muda v0.21.2
          │   └── i-slint-backend-winit v1.19.1 (*)
          ├── muda v0.22.3
          │   └── tray-icon v0.28.0
          │       └── snm-app v2.0.4 (*)
          ├── tiny-skia v0.12.0
          │   └── resvg v0.49.0
          │       ├── i-slint-common v1.19.1
          │       │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   ├── i-slint-compiler v1.19.1
          │       │   │   └── slint-macros v1.19.1
          │       │   │       └── slint v1.19.1 (*)
          │       │   ├── i-slint-core v1.19.1 (*)
          │       │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │       │   ├── i-slint-renderer-skia v1.19.1 (*)
          │       │   ├── i-slint-renderer-software v1.19.1 (*)
          │       │   └── slint v1.19.1 (*)
          │       └── i-slint-core v1.19.1 (*)
          └── tray-icon v0.28.0 (*)
    ├ miniz_oxide v0.9.1
      └── flate2 v1.1.11
          ├── png v0.18.1
          │   ├── image v0.25.10
          │   │   ├── arboard v3.7.0
          │   │   │   ├── i-slint-backend-winit v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │   └── slint v1.19.1
          │   │   │   │   │       ├── snm-app v2.0.4
          │   │   │   │   │       └── snm-app-ui v2.0.4
          │   │   │   │   │           └── snm-app v2.0.4 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── snm-app v2.0.4 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   └── systemicons v0.9.13
          │   │       └── snm-app v2.0.4 (*)
          │   ├── muda v0.21.2
          │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   ├── muda v0.22.3
          │   │   └── tray-icon v0.28.0
          │   │       └── snm-app v2.0.4 (*)
          │   ├── tiny-skia v0.12.0
          │   │   └── resvg v0.49.0
          │   │       ├── i-slint-common v1.19.1
          │   │       │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │       │   ├── i-slint-compiler v1.19.1
          │   │       │   │   └── slint-macros v1.19.1
          │   │       │   │       └── slint v1.19.1 (*)
          │   │       │   ├── i-slint-core v1.19.1 (*)
          │   │       │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │       │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │       │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │       │   └── slint v1.19.1 (*)
          │   │       └── i-slint-core v1.19.1 (*)
          │   └── tray-icon v0.28.0 (*)
          ├── (build) skia-bindings v0.157.0
          │   └── skia-safe v0.157.0
          │       └── i-slint-renderer-skia v1.19.1 (*)
          ├── snm-app v2.0.4 (*)
          ├── tiff v0.11.3
          │   └── image v0.25.10 (*)
          ├── ureq v3.6.0
          │   └── snm-app v2.0.4 (*)
          ├── usvg v0.49.0
          │   └── resvg v0.49.0 (*)
          └── zip v9.10.1
              └── snm-app v2.0.4 (*)

warning[duplicate]: found 2 duplicate entries for crate 'muda'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:277:1
    │
277 │ ╭ muda 0.21.2 registry+https://github.com/rust-lang/crates.io-index
278 │ │ muda 0.22.3 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ muda v0.21.2
      └── i-slint-backend-winit v1.19.1
          ├── i-slint-backend-selector v1.19.1
          │   └── slint v1.19.1
          │       ├── snm-app v2.0.4
          │       └── snm-app-ui v2.0.4
          │           └── snm-app v2.0.4 (*)
          └── slint v1.19.1 (*)
    ├ muda v0.22.3
      └── tray-icon v0.28.0
          └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'objc2'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:302:1
    │
302 │ ╭ objc2 0.5.3 registry+https://github.com/rust-lang/crates.io-index
303 │ │ objc2 0.6.5 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ objc2 v0.5.3
      ├── accesskit_ios v0.3.0
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       ├── snm-app v2.0.4
      │           │       └── snm-app-ui v2.0.4
      │           │           └── snm-app v2.0.4 (*)
      │           └── slint v1.19.1 (*)
      ├── accesskit_macos v0.27.3
      │   └── accesskit_winit v0.34.3 (*)
      ├── block2 v0.5.1
      │   ├── objc2-foundation v0.2.2
      │   │   ├── accesskit_ios v0.3.0 (*)
      │   │   ├── accesskit_macos v0.27.3 (*)
      │   │   ├── objc2-app-kit v0.2.2
      │   │   │   ├── accesskit_macos v0.27.3 (*)
      │   │   │   └── winit v0.30.13
      │   │   │       ├── accesskit_winit v0.34.3 (*)
      │   │   │       ├── glutin-winit v0.5.0
      │   │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── objc2-ui-kit v0.2.2
      │   │   │   ├── accesskit_ios v0.3.0 (*)
      │   │   │   └── winit v0.30.13 (*)
      │   │   └── winit v0.30.13 (*)
      │   └── winit v0.30.13 (*)
      ├── objc2-app-kit v0.2.2 (*)
      ├── objc2-foundation v0.2.2 (*)
      ├── objc2-ui-kit v0.2.2 (*)
      └── winit v0.30.13 (*)
    ├ objc2 v0.6.5
      ├── arboard v3.7.0
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       ├── snm-app v2.0.4
      │   │   │       └── snm-app-ui v2.0.4
      │   │   │           └── snm-app v2.0.4 (*)
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v2.0.4 (*)
      ├── block2 v0.6.2
      │   ├── dispatch2 v0.3.1
      │   │   ├── glutin v0.32.3
      │   │   │   ├── glutin-winit v0.5.0
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── i-slint-renderer-skia v1.19.1
      │   │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   └── rfd v0.18.0
      │   │       └── snm-app v2.0.4 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── muda v0.22.3
      │   │   └── tray-icon v0.28.0
      │   │       └── snm-app v2.0.4 (*)
      │   ├── objc2-app-kit v0.3.2
      │   │   ├── arboard v3.7.0 (*)
      │   │   ├── glutin v0.32.3 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── muda v0.21.2
      │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── muda v0.22.3 (*)
      │   │   ├── rfd v0.18.0 (*)
      │   │   ├── tray-icon v0.28.0 (*)
      │   │   └── webbrowser v1.2.8
      │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │       └── snm-app v2.0.4 (*)
      │   ├── objc2-foundation v0.3.2
      │   │   ├── arboard v3.7.0 (*)
      │   │   ├── fontique v0.12.0
      │   │   │   ├── i-slint-common v1.19.1
      │   │   │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   ├── i-slint-compiler v1.19.1
      │   │   │   │   │   └── slint-macros v1.19.1
      │   │   │   │   │       └── slint v1.19.1 (*)
      │   │   │   │   ├── i-slint-core v1.19.1 (*)
      │   │   │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   ├── parley v0.12.0
      │   │   │   │   └── i-slint-core v1.19.1 (*)
      │   │   │   └── parley_engine v0.12.0
      │   │   │       └── parley v0.12.0 (*)
      │   │   ├── glutin v0.32.3 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── mac-notification-sys v0.6.16
      │   │   │   └── notify-rust v4.19.1
      │   │   │       └── snm-app v2.0.4 (*)
      │   │   ├── muda v0.21.2 (*)
      │   │   ├── muda v0.22.3 (*)
      │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   ├── objc2-metal v0.3.2
      │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   ├── objc2-quartz-core v0.3.2
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   │   │   ├── objc2-ui-kit v0.3.2
      │   │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │   └── muda v0.22.3 (*)
      │   │   │   │   ├── raw-window-metal v1.1.0
      │   │   │   │   │   └── wgpu-hal v30.0.2
      │   │   │   │   │       ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   │       ├── wgpu v30.0.2
      │   │   │   │   │       │   ├── i-slint-core v1.19.1 (*)
      │   │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   │       ├── wgpu-core v30.0.2
      │   │   │   │   │       │   └── wgpu v30.0.2 (*)
      │   │   │   │   │       ├── wgpu-core-deps-apple v30.0.2
      │   │   │   │   │       │   └── wgpu-core v30.0.2 (*)
      │   │   │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │   │   │   │   │           └── wgpu-core v30.0.2 (*)
      │   │   │   │   ├── softbuffer v0.4.8
      │   │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   └── wgpu-hal v30.0.2 (*)
      │   │   │   └── wgpu-hal v30.0.2 (*)
      │   │   ├── objc2-quartz-core v0.3.2 (*)
      │   │   ├── objc2-ui-kit v0.3.2 (*)
      │   │   ├── objc2-uniform-type-identifiers v0.3.2
      │   │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   │   └── rfd v0.18.0 (*)
      │   │   ├── raw-window-metal v1.1.0 (*)
      │   │   ├── rfd v0.18.0 (*)
      │   │   ├── softbuffer v0.4.8 (*)
      │   │   ├── tray-icon v0.28.0 (*)
      │   │   ├── webbrowser v1.2.8 (*)
      │   │   └── wgpu-hal v30.0.2 (*)
      │   ├── objc2-metal v0.3.2 (*)
      │   ├── objc2-ui-kit v0.3.2 (*)
      │   ├── rfd v0.18.0 (*)
      │   └── wgpu-hal v30.0.2 (*)
      ├── dispatch2 v0.3.1 (*)
      ├── fontique v0.12.0 (*)
      ├── glutin v0.32.3 (*)
      ├── i-slint-backend-winit v1.19.1 (*)
      ├── i-slint-common v1.19.1 (*)
      ├── i-slint-core v1.19.1 (*)
      ├── i-slint-renderer-skia v1.19.1 (*)
      ├── mac-notification-sys v0.6.16 (*)
      ├── muda v0.21.2 (*)
      ├── muda v0.22.3 (*)
      ├── objc2-app-kit v0.3.2 (*)
      ├── objc2-core-foundation v0.3.2
      │   ├── arboard v3.7.0 (*)
      │   ├── fontique v0.12.0 (*)
      │   ├── glutin v0.32.3 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── muda v0.21.2 (*)
      │   ├── muda v0.22.3 (*)
      │   ├── objc2-app-kit v0.3.2 (*)
      │   ├── objc2-core-graphics v0.3.2
      │   │   ├── arboard v3.7.0 (*)
      │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   ├── objc2-quartz-core v0.3.2 (*)
      │   │   ├── softbuffer v0.4.8 (*)
      │   │   ├── tray-icon v0.28.0 (*)
      │   │   └── wgpu-hal v30.0.2 (*)
      │   ├── objc2-core-text v0.3.2
      │   │   └── fontique v0.12.0 (*)
      │   ├── objc2-foundation v0.3.2 (*)
      │   ├── objc2-io-kit v0.3.2
      │   │   └── sysinfo v0.40.5
      │   │       ├── snm-app v2.0.4 (*)
      │   │       └── snm-fw v2.0.4
      │   │           ├── snm-app v2.0.4 (*)
      │   │           └── snm-daemon v2.0.4
      │   ├── objc2-quartz-core v0.3.2 (*)
      │   ├── objc2-ui-kit v0.3.2 (*)
      │   ├── raw-window-metal v1.1.0 (*)
      │   ├── rfd v0.18.0 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── sysinfo v0.40.5 (*)
      │   ├── tray-icon v0.28.0 (*)
      │   └── wgpu-hal v30.0.2 (*)
      ├── objc2-core-graphics v0.3.2 (*)
      ├── objc2-foundation v0.3.2 (*)
      ├── objc2-metal v0.3.2 (*)
      ├── objc2-quartz-core v0.3.2 (*)
      ├── objc2-ui-kit v0.3.2 (*)
      ├── objc2-uniform-type-identifiers v0.3.2 (*)
      ├── raw-window-metal v1.1.0 (*)
      ├── rfd v0.18.0 (*)
      ├── softbuffer v0.4.8 (*)
      ├── tray-icon v0.28.0 (*)
      ├── webbrowser v1.2.8 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'objc2-app-kit'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:304:1
    │
304 │ ╭ objc2-app-kit 0.2.2 registry+https://github.com/rust-lang/crates.io-index
305 │ │ objc2-app-kit 0.3.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ objc2-app-kit v0.2.2
      ├── accesskit_macos v0.27.3
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       ├── snm-app v2.0.4
      │           │       └── snm-app-ui v2.0.4
      │           │           └── snm-app v2.0.4 (*)
      │           └── slint v1.19.1 (*)
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ objc2-app-kit v0.3.2
      ├── arboard v3.7.0
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       ├── snm-app v2.0.4
      │   │   │       └── snm-app-ui v2.0.4
      │   │   │           └── snm-app v2.0.4 (*)
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v2.0.4 (*)
      ├── glutin v0.32.3
      │   ├── glutin-winit v0.5.0
      │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── i-slint-renderer-skia v1.19.1
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── i-slint-backend-winit v1.19.1 (*)
      ├── i-slint-core v1.19.1
      │   ├── i-slint-backend-selector v1.19.1 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── i-slint-renderer-software v1.19.1
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   └── slint v1.19.1 (*)
      ├── i-slint-renderer-skia v1.19.1 (*)
      ├── muda v0.21.2
      │   └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.22.3
      │   └── tray-icon v0.28.0
      │       └── snm-app v2.0.4 (*)
      ├── rfd v0.18.0
      │   └── snm-app v2.0.4 (*)
      ├── tray-icon v0.28.0 (*)
      └── webbrowser v1.2.8
          ├── i-slint-backend-winit v1.19.1 (*)
          └── snm-app v2.0.4 (*)

warning[duplicate]: found 2 duplicate entries for crate 'objc2-foundation'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:310:1
    │
310 │ ╭ objc2-foundation 0.2.2 registry+https://github.com/rust-lang/crates.io-index
311 │ │ objc2-foundation 0.3.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ objc2-foundation v0.2.2
      ├── accesskit_ios v0.3.0
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       ├── snm-app v2.0.4
      │           │       └── snm-app-ui v2.0.4
      │           │           └── snm-app v2.0.4 (*)
      │           └── slint v1.19.1 (*)
      ├── accesskit_macos v0.27.3
      │   └── accesskit_winit v0.34.3 (*)
      ├── objc2-app-kit v0.2.2
      │   ├── accesskit_macos v0.27.3 (*)
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── objc2-ui-kit v0.2.2
      │   ├── accesskit_ios v0.3.0 (*)
      │   └── winit v0.30.13 (*)
      └── winit v0.30.13 (*)
    ├ objc2-foundation v0.3.2
      ├── arboard v3.7.0
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       ├── snm-app v2.0.4
      │   │   │       └── snm-app-ui v2.0.4
      │   │   │           └── snm-app v2.0.4 (*)
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v2.0.4 (*)
      ├── fontique v0.12.0
      │   ├── i-slint-common v1.19.1
      │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-compiler v1.19.1
      │   │   │   └── slint-macros v1.19.1
      │   │   │       └── slint v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── parley v0.12.0
      │   │   └── i-slint-core v1.19.1 (*)
      │   └── parley_engine v0.12.0
      │       └── parley v0.12.0 (*)
      ├── glutin v0.32.3
      │   ├── glutin-winit v0.5.0
      │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── i-slint-renderer-skia v1.19.1 (*)
      ├── i-slint-backend-winit v1.19.1 (*)
      ├── i-slint-core v1.19.1 (*)
      ├── i-slint-renderer-skia v1.19.1 (*)
      ├── mac-notification-sys v0.6.16
      │   └── notify-rust v4.19.1
      │       └── snm-app v2.0.4 (*)
      ├── muda v0.21.2
      │   └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.22.3
      │   └── tray-icon v0.28.0
      │       └── snm-app v2.0.4 (*)
      ├── objc2-app-kit v0.3.2
      │   ├── arboard v3.7.0 (*)
      │   ├── glutin v0.32.3 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-core v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── muda v0.21.2 (*)
      │   ├── muda v0.22.3 (*)
      │   ├── rfd v0.18.0
      │   │   └── snm-app v2.0.4 (*)
      │   ├── tray-icon v0.28.0 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v2.0.4 (*)
      ├── objc2-metal v0.3.2
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── objc2-quartz-core v0.3.2
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   ├── objc2-ui-kit v0.3.2
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── muda v0.22.3 (*)
      │   │   ├── raw-window-metal v1.1.0
      │   │   │   └── wgpu-hal v30.0.2
      │   │   │       ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │       ├── wgpu v30.0.2
      │   │   │       │   ├── i-slint-core v1.19.1 (*)
      │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │       ├── wgpu-core v30.0.2
      │   │   │       │   └── wgpu v30.0.2 (*)
      │   │   │       ├── wgpu-core-deps-apple v30.0.2
      │   │   │       │   └── wgpu-core v30.0.2 (*)
      │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │   │   │           └── wgpu-core v30.0.2 (*)
      │   │   ├── softbuffer v0.4.8
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   └── wgpu-hal v30.0.2 (*)
      │   └── wgpu-hal v30.0.2 (*)
      ├── objc2-quartz-core v0.3.2 (*)
      ├── objc2-ui-kit v0.3.2 (*)
      ├── objc2-uniform-type-identifiers v0.3.2
      │   ├── objc2-app-kit v0.3.2 (*)
      │   └── rfd v0.18.0 (*)
      ├── raw-window-metal v1.1.0 (*)
      ├── rfd v0.18.0 (*)
      ├── softbuffer v0.4.8 (*)
      ├── tray-icon v0.28.0 (*)
      ├── webbrowser v1.2.8 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'objc2-ui-kit'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:315:1
    │
315 │ ╭ objc2-ui-kit 0.2.2 registry+https://github.com/rust-lang/crates.io-index
316 │ │ objc2-ui-kit 0.3.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ objc2-ui-kit v0.2.2
      ├── accesskit_ios v0.3.0
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       ├── snm-app v2.0.4
      │           │       └── snm-app-ui v2.0.4
      │           │           └── snm-app v2.0.4 (*)
      │           └── slint v1.19.1 (*)
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ objc2-ui-kit v0.3.2
      ├── i-slint-backend-winit v1.19.1
      │   ├── i-slint-backend-selector v1.19.1
      │   │   └── slint v1.19.1
      │   │       ├── snm-app v2.0.4
      │   │       └── snm-app-ui v2.0.4
      │   │           └── snm-app v2.0.4 (*)
      │   └── slint v1.19.1 (*)
      └── muda v0.22.3
          └── tray-icon v0.28.0
              └── snm-app v2.0.4 (*)

warning[duplicate]: found 2 duplicate entries for crate 'read-fonts'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:378:1
    │
378 │ ╭ read-fonts 0.41.0 registry+https://github.com/rust-lang/crates.io-index
379 │ │ read-fonts 0.47.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ read-fonts v0.41.0
      ├── fontique v0.12.0
      │   ├── i-slint-common v1.19.1
      │   │   ├── (build) i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       ├── snm-app v2.0.4
      │   │   │       └── snm-app-ui v2.0.4
      │   │   │           └── snm-app v2.0.4 (*)
      │   │   ├── i-slint-backend-winit v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-compiler v1.19.1
      │   │   │   └── slint-macros v1.19.1
      │   │   │       └── slint v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── parley v0.12.0
      │   │   └── i-slint-core v1.19.1 (*)
      │   └── parley_engine v0.12.0
      │       └── parley v0.12.0 (*)
      ├── harfrust v0.12.0
      │   ├── parley_engine v0.12.0 (*)
      │   └── usvg v0.49.0
      │       └── resvg v0.49.0
      │           ├── i-slint-common v1.19.1 (*)
      │           └── i-slint-core v1.19.1 (*)
      ├── i-slint-renderer-skia v1.19.1 (*)
      ├── skrifa v0.44.0
      │   ├── i-slint-common v1.19.1 (*)
      │   ├── i-slint-core v1.19.1 (*)
      │   ├── i-slint-renderer-software v1.19.1 (*)
      │   ├── parley_engine v0.12.0 (*)
      │   └── usvg v0.49.0 (*)
      └── write-fonts v0.50.0
          └── i-slint-renderer-skia v1.19.1 (*)
    ├ read-fonts v0.47.0
      └── skrifa v0.50.0
          └── swash v0.2.11
              ├── femtovg v0.28.0
              │   └── i-slint-renderer-femtovg v1.19.1
              │       ├── i-slint-backend-selector v1.19.1
              │       │   └── slint v1.19.1
              │       │       ├── snm-app v2.0.4
              │       │       └── snm-app-ui v2.0.4
              │       │           └── snm-app v2.0.4 (*)
              │       ├── i-slint-backend-winit v1.19.1
              │       │   ├── i-slint-backend-selector v1.19.1 (*)
              │       │   └── slint v1.19.1 (*)
              │       └── slint v1.19.1 (*)
              ├── i-slint-core v1.19.1
              │   ├── i-slint-backend-selector v1.19.1 (*)
              │   ├── i-slint-backend-winit v1.19.1 (*)
              │   ├── i-slint-renderer-femtovg v1.19.1 (*)
              │   ├── i-slint-renderer-skia v1.19.1
              │   │   └── i-slint-backend-winit v1.19.1 (*)
              │   ├── i-slint-renderer-software v1.19.1
              │   │   ├── i-slint-backend-winit v1.19.1 (*)
              │   │   └── slint v1.19.1 (*)
              │   └── slint v1.19.1 (*)
              └── i-slint-renderer-software v1.19.1 (*)

warning[duplicate]: found 3 duplicate entries for crate 'redox_syscall'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:382:1
    │
382 │ ╭ redox_syscall 0.4.1 registry+https://github.com/rust-lang/crates.io-index
383 │ │ redox_syscall 0.5.18 registry+https://github.com/rust-lang/crates.io-index
384 │ │ redox_syscall 0.9.5 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ redox_syscall v0.4.1
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3
          │   └── i-slint-backend-winit v1.19.1
          │       ├── i-slint-backend-selector v1.19.1
          │       │   └── slint v1.19.1
          │       │       ├── snm-app v2.0.4
          │       │       └── snm-app-ui v2.0.4
          │       │           └── snm-app v2.0.4 (*)
          │       └── slint v1.19.1 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ redox_syscall v0.5.18
      ├── parking_lot_core v0.9.12
      │   └── parking_lot v0.12.5
      │       ├── arboard v3.7.0
      │       │   ├── i-slint-backend-winit v1.19.1
      │       │   │   ├── i-slint-backend-selector v1.19.1
      │       │   │   │   └── slint v1.19.1
      │       │   │   │       ├── snm-app v2.0.4
      │       │   │   │       └── snm-app-ui v2.0.4
      │       │   │   │           └── snm-app v2.0.4 (*)
      │       │   │   └── slint v1.19.1 (*)
      │       │   └── snm-app v2.0.4 (*)
      │       ├── wgpu-core v30.0.2
      │       │   └── wgpu v30.0.2
      │       │       ├── i-slint-core v1.19.1
      │       │       │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │       │   ├── i-slint-renderer-femtovg v1.19.1
      │       │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │       │   │   └── slint v1.19.1 (*)
      │       │       │   ├── i-slint-renderer-skia v1.19.1
      │       │       │   │   └── i-slint-backend-winit v1.19.1 (*)
      │       │       │   ├── i-slint-renderer-software v1.19.1
      │       │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │       │   │   └── slint v1.19.1 (*)
      │       │       │   └── slint v1.19.1 (*)
      │       │       └── i-slint-renderer-skia v1.19.1 (*)
      │       └── wgpu-hal v30.0.2
      │           ├── i-slint-renderer-skia v1.19.1 (*)
      │           ├── wgpu v30.0.2 (*)
      │           ├── wgpu-core v30.0.2 (*)
      │           ├── wgpu-core-deps-apple v30.0.2
      │           │   └── wgpu-core v30.0.2 (*)
      │           └── wgpu-core-deps-windows-linux-android v30.0.2
      │               └── wgpu-core v30.0.2 (*)
      └── softbuffer v0.4.8
          ├── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-renderer-skia v1.19.1 (*)
    ├ redox_syscall v0.9.5
      └── libredox v0.1.25
          ├── orbclient v0.3.55
          │   └── winit v0.30.13
          │       ├── accesskit_winit v0.34.3
          │       │   └── i-slint-backend-winit v1.19.1
          │       │       ├── i-slint-backend-selector v1.19.1
          │       │       │   └── slint v1.19.1
          │       │       │       ├── snm-app v2.0.4
          │       │       │       └── snm-app-ui v2.0.4
          │       │       │           └── snm-app v2.0.4 (*)
          │       │       └── slint v1.19.1 (*)
          │       ├── glutin-winit v0.5.0
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       └── i-slint-backend-winit v1.19.1 (*)
          └── redox_users v0.5.3
              └── dirs-sys v0.5.0
                  └── dirs v7.0.0
                      └── snm-app v2.0.4 (*)

warning[duplicate]: found 2 duplicate entries for crate 'rustc-hash'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:398:1
    │
398 │ ╭ rustc-hash 1.1.0 registry+https://github.com/rust-lang/crates.io-index
399 │ │ rustc-hash 2.1.5 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ rustc-hash v1.1.0
      ├── naga v30.0.2
      │   ├── wgpu-core v30.0.2
      │   │   └── wgpu v30.0.2
      │   │       ├── i-slint-core v1.19.1
      │   │       │   ├── i-slint-backend-selector v1.19.1
      │   │       │   │   └── slint v1.19.1
      │   │       │   │       ├── snm-app v2.0.4
      │   │       │   │       └── snm-app-ui v2.0.4
      │   │       │   │           └── snm-app v2.0.4 (*)
      │   │       │   ├── i-slint-backend-winit v1.19.1
      │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │       │   │   └── slint v1.19.1 (*)
      │   │       │   ├── i-slint-renderer-femtovg v1.19.1
      │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   └── slint v1.19.1 (*)
      │   │       │   ├── i-slint-renderer-skia v1.19.1
      │   │       │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │   ├── i-slint-renderer-software v1.19.1
      │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   └── slint v1.19.1 (*)
      │   │       │   └── slint v1.19.1 (*)
      │   │       └── i-slint-renderer-skia v1.19.1 (*)
      │   ├── wgpu-hal v30.0.2
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── wgpu v30.0.2 (*)
      │   │   ├── wgpu-core v30.0.2 (*)
      │   │   ├── wgpu-core-deps-apple v30.0.2
      │   │   │   └── wgpu-core v30.0.2 (*)
      │   │   └── wgpu-core-deps-windows-linux-android v30.0.2
      │   │       └── wgpu-core v30.0.2 (*)
      │   └── wgpu-naga-bridge v30.0.2
      │       ├── wgpu-core v30.0.2 (*)
      │       └── wgpu-hal v30.0.2 (*)
      ├── naga-types v30.0.2
      │   ├── naga v30.0.2 (*)
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── wgpu-types v30.0.2
      │       ├── wgpu v30.0.2 (*)
      │       ├── wgpu-core v30.0.2 (*)
      │       ├── wgpu-hal v30.0.2 (*)
      │       └── wgpu-naga-bridge v30.0.2 (*)
      ├── rowan v0.17.0
      │   └── i-slint-compiler v1.19.1
      │       └── slint-macros v1.19.1
      │           └── slint v1.19.1 (*)
      └── wgpu-core v30.0.2 (*)
    ├ rustc-hash v2.1.5
      └── bindgen v0.73.2
          ├── (build) libproc v0.15.0
          │   └── snm-fw v2.0.4
          │       ├── snm-app v2.0.4
          │       └── snm-daemon v2.0.4
          ├── (build) netstat2 v0.11.2
          │   ├── snm-app v2.0.4 (*)
          │   ├── snm-daemon v2.0.4 (*)
          │   └── snm-fw v2.0.4 (*)
          └── (build) skia-bindings v0.157.0
              └── skia-safe v0.157.0
                  └── i-slint-renderer-skia v1.19.1
                      └── i-slint-backend-winit v1.19.1
                          ├── i-slint-backend-selector v1.19.1
                          │   └── slint v1.19.1
                          │       ├── snm-app v2.0.4 (*)
                          │       └── snm-app-ui v2.0.4
                          │           └── snm-app v2.0.4 (*)
                          └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'rustix'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:402:1
    │
402 │ ╭ rustix 0.38.44 registry+https://github.com/rust-lang/crates.io-index
403 │ │ rustix 1.1.7 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ rustix v0.38.44
      ├── calloop v0.13.0
      │   ├── calloop-wayland-source v0.3.0
      │   │   └── smithay-client-toolkit v0.19.2
      │   │       ├── sctk-adwaita v0.10.1
      │   │       │   └── winit v0.30.13
      │   │       │       ├── accesskit_winit v0.34.3
      │   │       │       │   └── i-slint-backend-winit v1.19.1
      │   │       │       │       ├── i-slint-backend-selector v1.19.1
      │   │       │       │       │   └── slint v1.19.1
      │   │       │       │       │       ├── snm-app v2.0.4
      │   │       │       │       │       └── snm-app-ui v2.0.4
      │   │       │       │       │           └── snm-app v2.0.4 (*)
      │   │       │       │       └── slint v1.19.1 (*)
      │   │       │       ├── glutin-winit v0.5.0
      │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── winit v0.30.13 (*)
      │   ├── smithay-client-toolkit v0.19.2 (*)
      │   └── winit v0.30.13 (*)
      ├── calloop-wayland-source v0.3.0 (*)
      ├── smithay-client-toolkit v0.19.2 (*)
      └── winit v0.30.13 (*)
    ├ rustix v1.1.7
      ├── async-io v2.7.0
      │   ├── async-process v2.6.0
      │   │   └── zbus v5.19.3
      │   │       ├── accesskit_unix v0.24.2
      │   │       │   └── accesskit_winit v0.34.3
      │   │       │       └── i-slint-backend-winit v1.19.1
      │   │       │           ├── i-slint-backend-selector v1.19.1
      │   │       │           │   └── slint v1.19.1
      │   │       │           │       ├── snm-app v2.0.4
      │   │       │           │       └── snm-app-ui v2.0.4
      │   │       │           │           └── snm-app v2.0.4 (*)
      │   │       │           └── slint v1.19.1 (*)
      │   │       ├── atspi-common v0.13.0
      │   │       │   ├── accesskit_atspi_common v0.21.2
      │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │       │   ├── atspi v0.29.0
      │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │       │   └── atspi-proxies v0.13.0
      │   │       │       └── atspi v0.29.0 (*)
      │   │       ├── atspi-proxies v0.13.0 (*)
      │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │       └── ksni v0.3.9
      │   │           ├── i-slint-core v1.19.1
      │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-femtovg v1.19.1
      │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │           │   │   └── slint v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-skia v1.19.1
      │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-software v1.19.1
      │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │           │   │   └── slint v1.19.1 (*)
      │   │           │   └── slint v1.19.1 (*)
      │   │           ├── snm-app v2.0.4 (*)
      │   │           └── tray-icon v0.28.0
      │   │               └── snm-app v2.0.4 (*)
      │   ├── async-signal v0.2.15
      │   │   └── async-process v2.6.0 (*)
      │   ├── ksni v0.3.9 (*)
      │   └── zbus v5.19.3 (*)
      ├── async-process v2.6.0 (*)
      ├── async-signal v0.2.15 (*)
      ├── calloop v0.14.5
      │   ├── calloop-wayland-source v0.4.2
      │   │   └── smithay-client-toolkit v0.20.0
      │   │       └── smithay-clipboard v0.7.3
      │   │           └── i-slint-backend-winit v1.19.1 (*)
      │   └── smithay-client-toolkit v0.20.0 (*)
      ├── calloop-wayland-source v0.4.2 (*)
      ├── gethostname v1.1.0
      │   ├── x11rb v0.13.2
      │   │   ├── arboard v3.7.0
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── snm-app v2.0.4 (*)
      │   │   ├── softbuffer v0.4.8
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   └── winit v0.30.13
      │   │       ├── accesskit_winit v0.34.3 (*)
      │   │       ├── glutin-winit v0.5.0
      │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   └── x11rb v0.14.0
      │       └── snm-app v2.0.4 (*)
      ├── nfq v0.2.6
      │   └── snm-daemon v2.0.4
      ├── polling v3.12.0
      │   ├── async-io v2.7.0 (*)
      │   ├── calloop v0.13.0
      │   │   ├── calloop-wayland-source v0.3.0
      │   │   │   └── smithay-client-toolkit v0.19.2
      │   │   │       ├── sctk-adwaita v0.10.1
      │   │   │       │   └── winit v0.30.13 (*)
      │   │   │       └── winit v0.30.13 (*)
      │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   └── winit v0.30.13 (*)
      │   └── calloop v0.14.5 (*)
      ├── smithay-client-toolkit v0.20.0 (*)
      ├── softbuffer v0.4.8 (*)
      ├── tempfile v3.27.0
      │   ├── proptest v1.12.0
      │   │   ├── (dev) snm-core v2.0.4
      │   │   │   ├── snm-app v2.0.4 (*)
      │   │   │   ├── snm-daemon v2.0.4 (*)
      │   │   │   ├── snm-dns v2.0.4
      │   │   │   │   └── snm-daemon v2.0.4 (*)
      │   │   │   ├── snm-fw v2.0.4
      │   │   │   │   ├── snm-app v2.0.4 (*)
      │   │   │   │   └── snm-daemon v2.0.4 (*)
      │   │   │   └── snm-ipc v2.0.4
      │   │   │       ├── snm-app v2.0.4 (*)
      │   │   │       └── snm-daemon v2.0.4 (*)
      │   │   └── (dev) snm-daemon v2.0.4 (*)
      │   ├── rusty-fork v0.3.1
      │   │   └── proptest v1.12.0 (*)
      │   ├── snm-app v2.0.4 (*)
      │   ├── snm-fw v2.0.4 (*)
      │   └── uds_windows v1.2.1
      │       ├── zbus v5.19.3 (*)
      │       └── zbus v6.12.0
      │           └── notify-rust v4.19.1
      │               └── snm-app v2.0.4 (*)
      ├── wayland-backend v0.3.17
      │   ├── calloop-wayland-source v0.3.0 (*)
      │   ├── calloop-wayland-source v0.4.2 (*)
      │   ├── rfd v0.18.0
      │   │   └── snm-app v2.0.4 (*)
      │   ├── smithay-client-toolkit v0.19.2 (*)
      │   ├── smithay-client-toolkit v0.20.0 (*)
      │   ├── smithay-clipboard v0.7.3 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── wayland-client v0.31.15
      │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   ├── calloop-wayland-source v0.4.2 (*)
      │   │   ├── rfd v0.18.0 (*)
      │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   ├── softbuffer v0.4.8 (*)
      │   │   ├── wayland-cursor v0.31.14
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   ├── wayland-protocols v0.32.13
      │   │   │   ├── rfd v0.18.0 (*)
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── wayland-protocols-experimental v20250721.0.1
      │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── wayland-protocols-misc v0.3.12
      │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── wayland-protocols-plasma v0.3.12
      │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   ├── wayland-protocols-wlr v0.3.12
      │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   └── winit v0.30.13 (*)
      │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   └── winit v0.30.13 (*)
      │   ├── wayland-csd-frame v0.3.0
      │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   ├── wayland-protocols v0.32.13 (*)
      │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   ├── wayland-protocols-misc v0.3.12 (*)
      │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   └── winit v0.30.13 (*)
      ├── wayland-client v0.31.15 (*)
      ├── wayland-cursor v0.31.14 (*)
      ├── x11rb v0.13.2 (*)
      ├── x11rb v0.14.0 (*)
      ├── xattr v1.7.0
      │   └── tar v0.4.47
      │       └── (build) skia-bindings v0.157.0
      │           └── skia-safe v0.157.0
      │               └── i-slint-renderer-skia v1.19.1 (*)
      └── zbus v5.19.3 (*)

warning[duplicate]: found 2 duplicate entries for crate 'skrifa'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:438:1
    │
438 │ ╭ skrifa 0.44.0 registry+https://github.com/rust-lang/crates.io-index
439 │ │ skrifa 0.50.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ skrifa v0.44.0
      ├── i-slint-common v1.19.1
      │   ├── (build) i-slint-backend-selector v1.19.1
      │   │   └── slint v1.19.1
      │   │       ├── snm-app v2.0.4
      │   │       └── snm-app-ui v2.0.4
      │   │           └── snm-app v2.0.4 (*)
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── i-slint-compiler v1.19.1
      │   │   └── slint-macros v1.19.1
      │   │       └── slint v1.19.1 (*)
      │   ├── i-slint-core v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── i-slint-renderer-software v1.19.1 (*)
      │   └── slint v1.19.1 (*)
      ├── i-slint-core v1.19.1 (*)
      ├── i-slint-renderer-software v1.19.1 (*)
      ├── parley_engine v0.12.0
      │   └── parley v0.12.0
      │       └── i-slint-core v1.19.1 (*)
      └── usvg v0.49.0
          └── resvg v0.49.0
              ├── i-slint-common v1.19.1 (*)
              └── i-slint-core v1.19.1 (*)
    ├ skrifa v0.50.0
      └── swash v0.2.11
          ├── femtovg v0.28.0
          │   └── i-slint-renderer-femtovg v1.19.1
          │       ├── i-slint-backend-selector v1.19.1
          │       │   └── slint v1.19.1
          │       │       ├── snm-app v2.0.4
          │       │       └── snm-app-ui v2.0.4
          │       │           └── snm-app v2.0.4 (*)
          │       ├── i-slint-backend-winit v1.19.1
          │       │   ├── i-slint-backend-selector v1.19.1 (*)
          │       │   └── slint v1.19.1 (*)
          │       └── slint v1.19.1 (*)
          ├── i-slint-core v1.19.1
          │   ├── i-slint-backend-selector v1.19.1 (*)
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   ├── i-slint-renderer-skia v1.19.1
          │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-renderer-software v1.19.1
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   └── slint v1.19.1 (*)
          └── i-slint-renderer-software v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'smithay-client-toolkit'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:445:1
    │
445 │ ╭ smithay-client-toolkit 0.19.2 registry+https://github.com/rust-lang/crates.io-index
446 │ │ smithay-client-toolkit 0.20.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ smithay-client-toolkit v0.19.2
      ├── sctk-adwaita v0.10.1
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       ├── snm-app v2.0.4
      │       │       │       └── snm-app-ui v2.0.4
      │       │       │           └── snm-app v2.0.4 (*)
      │       │       └── slint v1.19.1 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
      └── winit v0.30.13 (*)
    ├ smithay-client-toolkit v0.20.0
      └── smithay-clipboard v0.7.3
          └── i-slint-backend-winit v1.19.1
              ├── i-slint-backend-selector v1.19.1
              │   └── slint v1.19.1
              │       ├── snm-app v2.0.4
              │       └── snm-app-ui v2.0.4
              │           └── snm-app v2.0.4 (*)
              └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'smol_str'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:448:1
    │
448 │ ╭ smol_str 0.2.2 registry+https://github.com/rust-lang/crates.io-index
449 │ │ smol_str 0.3.7 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ smol_str v0.2.2
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3
          │   └── i-slint-backend-winit v1.19.1
          │       ├── i-slint-backend-selector v1.19.1
          │       │   └── slint v1.19.1
          │       │       ├── snm-app v2.0.4
          │       │       └── snm-app-ui v2.0.4
          │       │           └── snm-app v2.0.4 (*)
          │       └── slint v1.19.1 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ smol_str v0.3.7
      └── i-slint-compiler v1.19.1
          └── slint-macros v1.19.1
              └── slint v1.19.1
                  ├── snm-app v2.0.4
                  └── snm-app-ui v2.0.4
                      └── snm-app v2.0.4 (*)

warning[duplicate]: found 2 duplicate entries for crate 'syn'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:472:1
    │
472 │ ╭ syn 2.0.119 registry+https://github.com/rust-lang/crates.io-index
473 │ │ syn 3.0.10 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ syn v2.0.119
      ├── asn1-rs-derive v0.6.0
      │   └── asn1-rs v0.7.2
      │       ├── der-parser v10.0.0
      │       │   └── x509-parser v0.18.1
      │       │       └── (dev) snm-daemon v2.0.4
      │       ├── oid-registry v0.8.1
      │       │   └── x509-parser v0.18.1 (*)
      │       └── x509-parser v0.18.1 (*)
      ├── asn1-rs-impl v0.2.0
      │   └── asn1-rs v0.7.2 (*)
      ├── bindgen v0.73.2
      │   ├── (build) libproc v0.15.0
      │   │   └── snm-fw v2.0.4
      │   │       ├── snm-app v2.0.4
      │   │       └── snm-daemon v2.0.4 (*)
      │   ├── (build) netstat2 v0.11.2
      │   │   ├── snm-app v2.0.4 (*)
      │   │   ├── snm-daemon v2.0.4 (*)
      │   │   └── snm-fw v2.0.4 (*)
      │   └── (build) skia-bindings v0.157.0
      │       └── skia-safe v0.157.0
      │           └── i-slint-renderer-skia v1.19.1
      │               └── i-slint-backend-winit v1.19.1
      │                   ├── i-slint-backend-selector v1.19.1
      │                   │   └── slint v1.19.1
      │                   │       ├── snm-app v2.0.4 (*)
      │                   │       └── snm-app-ui v2.0.4
      │                   │           └── snm-app v2.0.4 (*)
      │                   └── slint v1.19.1 (*)
      ├── derive_more-impl v2.1.1
      │   └── derive_more v2.1.1
      │       ├── i-slint-common v1.19.1
      │       │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   ├── i-slint-compiler v1.19.1
      │       │   │   └── slint-macros v1.19.1
      │       │   │       └── slint v1.19.1 (*)
      │       │   ├── i-slint-core v1.19.1
      │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-femtovg v1.19.1
      │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   └── slint v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-software v1.19.1
      │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   └── slint v1.19.1 (*)
      │       │   │   └── slint v1.19.1 (*)
      │       │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── i-slint-renderer-software v1.19.1 (*)
      │       │   └── slint v1.19.1 (*)
      │       ├── i-slint-compiler v1.19.1 (*)
      │       ├── i-slint-core v1.19.1 (*)
      │       └── i-slint-renderer-software v1.19.1 (*)
      ├── enumflags2_derive v0.7.12
      │   └── enumflags2 v0.7.12
      │       ├── atspi-common v0.13.0
      │       │   ├── accesskit_atspi_common v0.21.2
      │       │   │   └── accesskit_unix v0.24.2
      │       │   │       └── accesskit_winit v0.34.3
      │       │   │           └── i-slint-backend-winit v1.19.1 (*)
      │       │   ├── atspi v0.29.0
      │       │   │   └── accesskit_unix v0.24.2 (*)
      │       │   └── atspi-proxies v0.13.0
      │       │       └── atspi v0.29.0 (*)
      │       ├── zbus v5.19.3
      │       │   ├── accesskit_unix v0.24.2 (*)
      │       │   ├── atspi-common v0.13.0 (*)
      │       │   ├── atspi-proxies v0.13.0 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── ksni v0.3.9
      │       │       ├── i-slint-core v1.19.1 (*)
      │       │       ├── snm-app v2.0.4 (*)
      │       │       └── tray-icon v0.28.0
      │       │           └── snm-app v2.0.4 (*)
      │       └── zvariant v5.15.2
      │           ├── accesskit_atspi_common v0.21.2 (*)
      │           ├── atspi-common v0.13.0 (*)
      │           ├── zbus v5.19.3 (*)
      │           ├── zbus-lockstep v0.5.2
      │           │   ├── atspi-common v0.13.0 (*)
      │           │   └── zbus-lockstep-macros v0.5.2
      │           │       └── atspi-common v0.13.0 (*)
      │           ├── zbus-lockstep-macros v0.5.2 (*)
      │           ├── zbus_macros v5.19.3
      │           │   └── zbus v5.19.3 (*)
      │           ├── zbus_names v4.3.5
      │           │   ├── atspi-common v0.13.0 (*)
      │           │   ├── zbus v5.19.3 (*)
      │           │   ├── zbus_macros v5.19.3 (*)
      │           │   └── zbus_xml v5.2.1
      │           │       ├── zbus-lockstep v0.5.2 (*)
      │           │       └── zbus-lockstep-macros v0.5.2 (*)
      │           └── zbus_xml v5.2.1 (*)
      ├── jni-sys-macros v0.4.1
      │   └── jni-sys v0.4.1
      │       ├── jni v0.22.5
      │       │   ├── android-activity v0.6.2
      │       │   │   └── winit v0.30.13
      │       │   │       ├── accesskit_winit v0.34.3 (*)
      │       │   │       ├── glutin-winit v0.5.0
      │       │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       │   │       └── i-slint-backend-winit v1.19.1 (*)
      │       │   ├── hickory-net v0.26.4
      │       │   │   └── snm-dns v2.0.4
      │       │   │       └── snm-daemon v2.0.4 (*)
      │       │   ├── hickory-proto v0.26.4
      │       │   │   ├── hickory-net v0.26.4 (*)
      │       │   │   └── snm-dns v2.0.4 (*)
      │       │   ├── rustls-platform-verifier v0.7.1
      │       │   │   └── snm-daemon v2.0.4 (*)
      │       │   └── webbrowser v1.2.8
      │       │       ├── i-slint-backend-winit v1.19.1 (*)
      │       │       └── snm-app v2.0.4 (*)
      │       └── jni-sys v0.3.1
      │           ├── ndk v0.9.0
      │           │   ├── android-activity v0.6.2 (*)
      │           │   ├── softbuffer v0.4.8
      │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │           │   └── winit v0.30.13 (*)
      │           └── ndk-sys v0.6.0+11769913
      │               ├── android-activity v0.6.2 (*)
      │               └── ndk v0.9.0 (*)
      ├── num_enum_derive v0.7.6
      │   └── num_enum v0.7.6
      │       ├── android-activity v0.6.2 (*)
      │       ├── i-slint-compiler v1.19.1 (*)
      │       └── ndk v0.9.0 (*)
      ├── phf_macros v0.14.0
      │   └── phf v0.14.0
      │       └── accesskit_atspi_common v0.21.2 (*)
      ├── prettyplease v0.2.37
      │   └── bindgen v0.73.2 (*)
      ├── strum_macros v0.28.0
      │   └── strum v0.28.0
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       ├── i-slint-compiler v1.19.1 (*)
      │       └── i-slint-core v1.19.1 (*)
      ├── synstructure v0.13.2
      │   └── asn1-rs-derive v0.6.0 (*)
      ├── thiserror-impl v1.0.69
      │   └── thiserror v1.0.69
      │       ├── calloop v0.13.0
      │       │   ├── calloop-wayland-source v0.3.0
      │       │   │   └── smithay-client-toolkit v0.19.2
      │       │   │       ├── sctk-adwaita v0.10.1
      │       │   │       │   └── winit v0.30.13 (*)
      │       │   │       └── winit v0.30.13 (*)
      │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   └── winit v0.30.13 (*)
      │       ├── ndk v0.9.0 (*)
      │       └── smithay-client-toolkit v0.19.2 (*)
      ├── windows-implement v0.101.0
      │   └── windows-core v0.101.0
      │       ├── windows v0.101.0
      │       │   └── systemicons v0.9.13
      │       │       └── snm-app v2.0.4 (*)
      │       ├── windows-collections v0.101.0
      │       │   └── windows v0.101.0 (*)
      │       ├── windows-future v0.101.0
      │       │   └── windows v0.101.0 (*)
      │       ├── windows-numerics v0.101.0
      │       │   └── windows v0.101.0 (*)
      │       ├── windows-reference v0.101.0
      │       │   └── windows v0.101.0 (*)
      │       └── windows-time v0.101.0
      │           ├── windows v0.101.0 (*)
      │           └── windows-reference v0.101.0 (*)
      ├── windows-implement v0.60.2
      │   └── windows-core v0.62.2
      │       ├── accesskit_windows v0.35.3
      │       │   └── accesskit_winit v0.34.3 (*)
      │       ├── fontique v0.12.0
      │       │   ├── i-slint-common v1.19.1 (*)
      │       │   ├── parley v0.12.0
      │       │   │   └── i-slint-core v1.19.1 (*)
      │       │   └── parley_engine v0.12.0
      │       │       └── parley v0.12.0 (*)
      │       ├── i-slint-renderer-skia v1.19.1 (*)
      │       ├── iana-time-zone v0.1.65
      │       │   └── chrono v0.4.46
      │       │       └── i-slint-core v1.19.1 (*)
      │       ├── wgpu-hal v30.0.2
      │       │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── wgpu v30.0.2
      │       │   │   ├── i-slint-core v1.19.1 (*)
      │       │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── wgpu-core v30.0.2
      │       │   │   └── wgpu v30.0.2 (*)
      │       │   ├── wgpu-core-deps-apple v30.0.2
      │       │   │   └── wgpu-core v30.0.2 (*)
      │       │   └── wgpu-core-deps-windows-linux-android v30.0.2
      │       │       └── wgpu-core v30.0.2 (*)
      │       ├── windows v0.62.2
      │       │   ├── accesskit_windows v0.35.3 (*)
      │       │   ├── fontique v0.12.0 (*)
      │       │   ├── gpu-allocator v0.28.0
      │       │   │   └── wgpu-hal v30.0.2 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── skia-safe v0.157.0 (*)
      │       │   ├── sysinfo v0.40.5
      │       │   │   ├── snm-app v2.0.4 (*)
      │       │   │   └── snm-fw v2.0.4 (*)
      │       │   ├── tauri-winrt-notification v0.8.1
      │       │   │   └── notify-rust v4.19.1
      │       │   │       └── snm-app v2.0.4 (*)
      │       │   └── wgpu-hal v30.0.2 (*)
      │       ├── windows-collections v0.3.2
      │       │   └── windows v0.62.2 (*)
      │       ├── windows-future v0.3.2
      │       │   └── windows v0.62.2 (*)
      │       └── windows-numerics v0.3.1
      │           └── windows v0.62.2 (*)
      ├── windows-interface v0.101.0
      │   └── windows-core v0.101.0 (*)
      ├── windows-interface v0.59.3
      │   └── windows-core v0.62.2 (*)
      ├── zbus-lockstep-macros v0.5.2 (*)
      ├── zerocopy-derive v0.8.66
      │   └── zerocopy v0.8.66
      │       ├── ahash v0.8.17
      │       │   └── winit v0.30.13 (*)
      │       ├── half v2.7.1
      │       │   ├── naga v30.0.2
      │       │   │   ├── wgpu-core v30.0.2 (*)
      │       │   │   ├── wgpu-hal v30.0.2 (*)
      │       │   │   └── wgpu-naga-bridge v30.0.2
      │       │   │       ├── wgpu-core v30.0.2 (*)
      │       │   │       └── wgpu-hal v30.0.2 (*)
      │       │   └── tiff v0.11.3
      │       │       └── image v0.25.10
      │       │           ├── arboard v3.7.0
      │       │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │           │   └── snm-app v2.0.4 (*)
      │       │           ├── i-slint-core v1.19.1 (*)
      │       │           └── systemicons v0.9.13 (*)
      │       ├── netlink-packet-sock-diag v0.5.0
      │       │   ├── netstat2 v0.11.2 (*)
      │       │   └── snm-daemon v2.0.4 (*)
      │       └── nfq v0.2.6
      │           └── snm-daemon v2.0.4 (*)
      └── zeroize_derive v1.5.0
          └── zeroize v1.9.2
              ├── rustls v0.23.49
              │   ├── hickory-net v0.26.4 (*)
              │   ├── rustls-platform-verifier v0.7.1 (*)
              │   ├── snm-app v2.0.4 (*)
              │   ├── snm-daemon v2.0.4 (*)
              │   ├── snm-dns v2.0.4 (*)
              │   ├── tokio-rustls v0.26.6
              │   │   └── hickory-net v0.26.4 (*)
              │   └── ureq v3.6.0
              │       └── snm-app v2.0.4 (*)
              ├── rustls-pki-types v1.16.0
              │   ├── rcgen v0.14.12
              │   │   └── snm-daemon v2.0.4 (*)
              │   ├── rustls v0.23.49 (*)
              │   ├── rustls-native-certs v0.8.5
              │   │   └── rustls-platform-verifier v0.7.1 (*)
              │   ├── rustls-webpki v0.103.17
              │   │   ├── rustls v0.23.49 (*)
              │   │   └── rustls-platform-verifier v0.7.1 (*)
              │   ├── snm-dns v2.0.4 (*)
              │   ├── ureq v3.6.0 (*)
              │   ├── webpki-root-certs v1.0.12
              │   │   └── rustls-platform-verifier v0.7.1 (*)
              │   └── webpki-roots v1.0.12
              │       ├── snm-dns v2.0.4 (*)
              │       └── ureq v3.6.0 (*)
              └── zip v9.10.1
                  └── snm-app v2.0.4 (*)
    ├ syn v3.0.10
      ├── async-recursion v1.2.0
      │   └── zbus v5.19.3
      │       ├── accesskit_unix v0.24.2
      │       │   └── accesskit_winit v0.34.3
      │       │       └── i-slint-backend-winit v1.19.1
      │       │           ├── i-slint-backend-selector v1.19.1
      │       │           │   └── slint v1.19.1
      │       │           │       ├── snm-app v2.0.4
      │       │           │       └── snm-app-ui v2.0.4
      │       │           │           └── snm-app v2.0.4 (*)
      │       │           └── slint v1.19.1 (*)
      │       ├── atspi-common v0.13.0
      │       │   ├── accesskit_atspi_common v0.21.2
      │       │   │   └── accesskit_unix v0.24.2 (*)
      │       │   ├── atspi v0.29.0
      │       │   │   └── accesskit_unix v0.24.2 (*)
      │       │   └── atspi-proxies v0.13.0
      │       │       └── atspi v0.29.0 (*)
      │       ├── atspi-proxies v0.13.0 (*)
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── ksni v0.3.9
      │           ├── i-slint-core v1.19.1
      │           │   ├── i-slint-backend-selector v1.19.1 (*)
      │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   ├── i-slint-renderer-femtovg v1.19.1
      │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   │   └── slint v1.19.1 (*)
      │           │   ├── i-slint-renderer-skia v1.19.1
      │           │   │   └── i-slint-backend-winit v1.19.1 (*)
      │           │   ├── i-slint-renderer-software v1.19.1
      │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   │   └── slint v1.19.1 (*)
      │           │   └── slint v1.19.1 (*)
      │           ├── snm-app v2.0.4 (*)
      │           └── tray-icon v0.28.0
      │               └── snm-app v2.0.4 (*)
      ├── async-trait v0.1.92
      │   ├── hickory-net v0.26.4
      │   │   └── snm-dns v2.0.4
      │   │       └── snm-daemon v2.0.4
      │   ├── zbus v5.19.3 (*)
      │   └── zbus v6.12.0
      │       └── notify-rust v4.19.1
      │           └── snm-app v2.0.4 (*)
      ├── bytemuck_derive v1.12.1
      │   └── bytemuck v1.25.2
      │       ├── femtovg v0.28.0
      │       │   └── i-slint-renderer-femtovg v1.19.1 (*)
      │       ├── font-types v0.12.7
      │       │   ├── read-fonts v0.41.0
      │       │   │   ├── fontique v0.12.0
      │       │   │   │   ├── i-slint-common v1.19.1
      │       │   │   │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │       │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   │   ├── i-slint-compiler v1.19.1
      │       │   │   │   │   │   └── slint-macros v1.19.1
      │       │   │   │   │   │       └── slint v1.19.1 (*)
      │       │   │   │   │   ├── i-slint-core v1.19.1 (*)
      │       │   │   │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       │   │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   │   │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │       │   │   │   │   └── slint v1.19.1 (*)
      │       │   │   │   ├── parley v0.12.0
      │       │   │   │   │   └── i-slint-core v1.19.1 (*)
      │       │   │   │   └── parley_engine v0.12.0
      │       │   │   │       └── parley v0.12.0 (*)
      │       │   │   ├── harfrust v0.12.0
      │       │   │   │   ├── parley_engine v0.12.0 (*)
      │       │   │   │   └── usvg v0.49.0
      │       │   │   │       └── resvg v0.49.0
      │       │   │   │           ├── i-slint-common v1.19.1 (*)
      │       │   │   │           └── i-slint-core v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   │   ├── skrifa v0.44.0
      │       │   │   │   ├── i-slint-common v1.19.1 (*)
      │       │   │   │   ├── i-slint-core v1.19.1 (*)
      │       │   │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │       │   │   │   ├── parley_engine v0.12.0 (*)
      │       │   │   │   └── usvg v0.49.0 (*)
      │       │   │   └── write-fonts v0.50.0
      │       │   │       └── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── read-fonts v0.47.0
      │       │   │   └── skrifa v0.50.0
      │       │   │       └── swash v0.2.11
      │       │   │           ├── femtovg v0.28.0 (*)
      │       │   │           ├── i-slint-core v1.19.1 (*)
      │       │   │           └── i-slint-renderer-software v1.19.1 (*)
      │       │   └── write-fonts v0.50.0 (*)
      │       ├── harfrust v0.12.0 (*)
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       ├── i-slint-core v1.19.1 (*)
      │       ├── i-slint-renderer-skia v1.19.1 (*)
      │       ├── i-slint-renderer-software v1.19.1 (*)
      │       ├── image v0.25.10
      │       │   ├── arboard v3.7.0
      │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   └── snm-app v2.0.4 (*)
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   └── systemicons v0.9.13
      │       │       └── snm-app v2.0.4 (*)
      │       ├── parlance v0.1.2
      │       │   ├── fontique v0.12.0 (*)
      │       │   ├── parley v0.12.0 (*)
      │       │   └── parley_engine v0.12.0 (*)
      │       ├── read-fonts v0.41.0 (*)
      │       ├── read-fonts v0.47.0 (*)
      │       ├── resvg v0.49.0 (*)
      │       ├── rgb v0.8.53
      │       │   ├── femtovg v0.28.0 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       │   └── resvg v0.49.0 (*)
      │       ├── skrifa v0.44.0 (*)
      │       ├── skrifa v0.50.0 (*)
      │       ├── softbuffer v0.4.8
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │       ├── tiny-skia v0.11.4
      │       │   └── sctk-adwaita v0.10.1
      │       │       └── winit v0.30.13
      │       │           ├── accesskit_winit v0.34.3 (*)
      │       │           ├── glutin-winit v0.5.0
      │       │           │   └── i-slint-backend-winit v1.19.1 (*)
      │       │           └── i-slint-backend-winit v1.19.1 (*)
      │       ├── tiny-skia v0.12.0
      │       │   └── resvg v0.49.0 (*)
      │       ├── tiny-skia-path v0.11.4
      │       │   └── tiny-skia v0.11.4 (*)
      │       ├── tiny-skia-path v0.12.0
      │       │   ├── tiny-skia v0.12.0 (*)
      │       │   └── usvg v0.49.0 (*)
      │       ├── wgpu v30.0.2
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │       ├── wgpu-core v30.0.2
      │       │   └── wgpu v30.0.2 (*)
      │       ├── wgpu-hal v30.0.2
      │       │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── wgpu v30.0.2 (*)
      │       │   ├── wgpu-core v30.0.2 (*)
      │       │   ├── wgpu-core-deps-apple v30.0.2
      │       │   │   └── wgpu-core v30.0.2 (*)
      │       │   └── wgpu-core-deps-windows-linux-android v30.0.2
      │       │       └── wgpu-core v30.0.2 (*)
      │       ├── wgpu-types v30.0.2
      │       │   ├── wgpu v30.0.2 (*)
      │       │   ├── wgpu-core v30.0.2 (*)
      │       │   ├── wgpu-hal v30.0.2 (*)
      │       │   └── wgpu-naga-bridge v30.0.2
      │       │       ├── wgpu-core v30.0.2 (*)
      │       │       └── wgpu-hal v30.0.2 (*)
      │       └── winit v0.30.13 (*)
      ├── const-field-offset-macro v0.2.1
      │   └── const-field-offset v0.2.1
      │       ├── i-slint-core v1.19.1 (*)
      │       ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       ├── i-slint-renderer-skia v1.19.1 (*)
      │       ├── slint v1.19.1 (*)
      │       └── vtable v0.5.1
      │           ├── i-slint-backend-winit v1.19.1 (*)
      │           ├── i-slint-core v1.19.1 (*)
      │           ├── i-slint-renderer-skia v1.19.1 (*)
      │           └── slint v1.19.1 (*)
      ├── displaydoc v0.2.7
      │   ├── asn1-rs v0.7.2
      │   │   ├── der-parser v10.0.0
      │   │   │   └── x509-parser v0.18.1
      │   │   │       └── (dev) snm-daemon v2.0.4 (*)
      │   │   ├── oid-registry v0.8.1
      │   │   │   └── x509-parser v0.18.1 (*)
      │   │   └── x509-parser v0.18.1 (*)
      │   ├── der-parser v10.0.0 (*)
      │   ├── fixed_decimal v0.7.3
      │   │   └── icu_decimal v2.4.0
      │   │       └── i-slint-common v1.19.1 (*)
      │   ├── icu_collections v2.4.0
      │   │   ├── icu_normalizer v2.4.0
      │   │   │   ├── i-slint-compiler v1.19.1 (*)
      │   │   │   ├── i-slint-core v1.19.1 (*)
      │   │   │   ├── idna_adapter v1.2.2
      │   │   │   │   └── idna v1.1.0
      │   │   │   │       ├── hickory-net v0.26.4 (*)
      │   │   │   │       ├── hickory-proto v0.26.4
      │   │   │   │       │   ├── hickory-net v0.26.4 (*)
      │   │   │   │       │   └── snm-dns v2.0.4 (*)
      │   │   │   │       ├── snm-app v2.0.4 (*)
      │   │   │   │       ├── snm-core v2.0.4
      │   │   │   │       │   ├── snm-app v2.0.4 (*)
      │   │   │   │       │   ├── snm-daemon v2.0.4 (*)
      │   │   │   │       │   ├── snm-dns v2.0.4 (*)
      │   │   │   │       │   ├── snm-fw v2.0.4
      │   │   │   │       │   │   ├── snm-app v2.0.4 (*)
      │   │   │   │       │   │   └── snm-daemon v2.0.4 (*)
      │   │   │   │       │   └── snm-ipc v2.0.4
      │   │   │   │       │       ├── snm-app v2.0.4 (*)
      │   │   │   │       │       └── snm-daemon v2.0.4 (*)
      │   │   │   │       └── url v2.5.9
      │   │   │   │           ├── hickory-net v0.26.4 (*)
      │   │   │   │           ├── hickory-proto v0.26.4 (*)
      │   │   │   │           ├── i-slint-compiler v1.19.1 (*)
      │   │   │   │           └── webbrowser v1.2.8
      │   │   │   │               ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │               └── snm-app v2.0.4 (*)
      │   │   │   └── parley_engine v0.12.0 (*)
      │   │   ├── icu_properties v2.4.0
      │   │   │   ├── i-slint-compiler v1.19.1 (*)
      │   │   │   ├── idna_adapter v1.2.2 (*)
      │   │   │   ├── parley_data v0.12.0
      │   │   │   │   └── parley_engine v0.12.0 (*)
      │   │   │   └── parley_engine v0.12.0 (*)
      │   │   ├── icu_segmenter v2.4.0
      │   │   │   └── parley_engine v0.12.0 (*)
      │   │   └── parley_data v0.12.0 (*)
      │   ├── icu_decimal v2.4.0 (*)
      │   ├── icu_locale_core v2.4.0
      │   │   ├── i-slint-common v1.19.1 (*)
      │   │   ├── icu_decimal v2.4.0 (*)
      │   │   ├── icu_locale_fallback v2.4.0
      │   │   │   ├── icu_decimal v2.4.0 (*)
      │   │   │   └── icu_segmenter v2.4.0 (*)
      │   │   ├── icu_properties v2.4.0 (*)
      │   │   ├── icu_provider v2.4.0
      │   │   │   ├── i-slint-common v1.19.1 (*)
      │   │   │   ├── icu_decimal v2.4.0 (*)
      │   │   │   ├── icu_locale_fallback v2.4.0 (*)
      │   │   │   ├── icu_normalizer v2.4.0 (*)
      │   │   │   ├── icu_properties v2.4.0 (*)
      │   │   │   └── icu_segmenter v2.4.0 (*)
      │   │   └── parley_engine v0.12.0 (*)
      │   ├── icu_properties v2.4.0 (*)
      │   ├── icu_provider v2.4.0 (*)
      │   ├── tinystr v0.8.5
      │   │   ├── icu_locale_core v2.4.0 (*)
      │   │   └── icu_locale_fallback v2.4.0 (*)
      │   └── zerotrie v0.2.5
      │       ├── icu_properties v2.4.0 (*)
      │       ├── icu_provider v2.4.0 (*)
      │       └── icu_segmenter v2.4.0 (*)
      ├── foreign-types-macros v0.2.4
      │   └── foreign-types v0.5.0
      │       ├── core-graphics v0.23.2
      │       │   └── winit v0.30.13 (*)
      │       └── core-graphics v0.25.0
      │           └── snm-app v2.0.4 (*)
      ├── futures-macro v0.3.34
      │   └── futures-util v0.3.34
      │       ├── accesskit_unix v0.24.2 (*)
      │       ├── futures v0.3.34
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       ├── futures-executor v0.3.34
      │       │   └── futures v0.3.34 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── js-sys v0.3.107
      │       │   ├── chrono v0.4.46
      │       │   │   └── i-slint-core v1.19.1 (*)
      │       │   ├── getrandom v0.4.4
      │       │   │   ├── ahash v0.8.17
      │       │   │   │   └── winit v0.30.13 (*)
      │       │   │   ├── jobserver v0.1.36
      │       │   │   │   └── cc v1.15.0
      │       │   │   │       ├── (build) android-activity v0.6.2
      │       │   │   │       │   └── winit v0.30.13 (*)
      │       │   │   │       ├── embed-resource v3.0.12
      │       │   │   │       │   └── (build) snm-app v2.0.4 (*)
      │       │   │   │       ├── (build) iana-time-zone-haiku v0.1.2
      │       │   │   │       │   └── iana-time-zone v0.1.65
      │       │   │   │       │       └── chrono v0.4.46 (*)
      │       │   │   │       ├── (build) libsqlite3-sys v0.41.0
      │       │   │   │       │   └── rusqlite v0.44.0
      │       │   │   │       │       └── snm-app v2.0.4 (*)
      │       │   │   │       ├── (build) mac-notification-sys v0.6.16
      │       │   │   │       │   └── notify-rust v4.19.1 (*)
      │       │   │   │       ├── (build) ring v0.17.14
      │       │   │   │       │   ├── rcgen v0.14.12
      │       │   │   │       │   │   └── snm-daemon v2.0.4 (*)
      │       │   │   │       │   ├── rustls v0.23.49
      │       │   │   │       │   │   ├── hickory-net v0.26.4 (*)
      │       │   │   │       │   │   ├── rustls-platform-verifier v0.7.1
      │       │   │   │       │   │   │   └── snm-daemon v2.0.4 (*)
      │       │   │   │       │   │   ├── snm-app v2.0.4 (*)
      │       │   │   │       │   │   ├── snm-daemon v2.0.4 (*)
      │       │   │   │       │   │   ├── snm-dns v2.0.4 (*)
      │       │   │   │       │   │   ├── tokio-rustls v0.26.6
      │       │   │   │       │   │   │   └── hickory-net v0.26.4 (*)
      │       │   │   │       │   │   └── ureq v3.6.0
      │       │   │   │       │   │       └── snm-app v2.0.4 (*)
      │       │   │   │       │   └── rustls-webpki v0.103.17
      │       │   │   │       │       ├── rustls v0.23.49 (*)
      │       │   │   │       │       └── rustls-platform-verifier v0.7.1 (*)
      │       │   │   │       ├── (build) skia-bindings v0.157.0
      │       │   │   │       │   └── skia-safe v0.157.0
      │       │   │   │       │       └── i-slint-renderer-skia v1.19.1 (*)
      │       │   │   │       ├── (build) sqlite-wasm-rs v0.7.1
      │       │   │   │       │   └── libsqlite3-sys v0.41.0 (*)
      │       │   │   │       ├── (build) vswhom-sys v0.1.3
      │       │   │   │       │   └── vswhom v0.1.0
      │       │   │   │       │       └── embed-resource v3.0.12 (*)
      │       │   │   │       └── (build) wayland-backend v0.3.17
      │       │   │   │           ├── calloop-wayland-source v0.3.0
      │       │   │   │           │   └── smithay-client-toolkit v0.19.2
      │       │   │   │           │       ├── sctk-adwaita v0.10.1 (*)
      │       │   │   │           │       └── winit v0.30.13 (*)
      │       │   │   │           ├── calloop-wayland-source v0.4.2
      │       │   │   │           │   └── smithay-client-toolkit v0.20.0
      │       │   │   │           │       └── smithay-clipboard v0.7.3
      │       │   │   │           │           └── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │           ├── rfd v0.18.0
      │       │   │   │           │   └── snm-app v2.0.4 (*)
      │       │   │   │           ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │           ├── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           ├── smithay-clipboard v0.7.3 (*)
      │       │   │   │           ├── softbuffer v0.4.8 (*)
      │       │   │   │           ├── wayland-client v0.31.15
      │       │   │   │           │   ├── calloop-wayland-source v0.3.0 (*)
      │       │   │   │           │   ├── calloop-wayland-source v0.4.2 (*)
      │       │   │   │           │   ├── rfd v0.18.0 (*)
      │       │   │   │           │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │           │   ├── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           │   ├── softbuffer v0.4.8 (*)
      │       │   │   │           │   ├── wayland-cursor v0.31.14
      │       │   │   │           │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │           │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           │   ├── wayland-protocols v0.32.13
      │       │   │   │           │   │   ├── rfd v0.18.0 (*)
      │       │   │   │           │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │           │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           │   │   ├── wayland-protocols-experimental v20250721.0.1
      │       │   │   │           │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           │   │   ├── wayland-protocols-misc v0.3.12
      │       │   │   │           │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           │   │   ├── wayland-protocols-plasma v0.3.12
      │       │   │   │           │   │   │   └── winit v0.30.13 (*)
      │       │   │   │           │   │   ├── wayland-protocols-wlr v0.3.12
      │       │   │   │           │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │           │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           │   │   └── winit v0.30.13 (*)
      │       │   │   │           │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │       │   │   │           │   ├── wayland-protocols-misc v0.3.12 (*)
      │       │   │   │           │   ├── wayland-protocols-plasma v0.3.12 (*)
      │       │   │   │           │   ├── wayland-protocols-wlr v0.3.12 (*)
      │       │   │   │           │   └── winit v0.30.13 (*)
      │       │   │   │           ├── wayland-csd-frame v0.3.0
      │       │   │   │           │   ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │           │   └── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           ├── wayland-protocols v0.32.13 (*)
      │       │   │   │           ├── wayland-protocols-experimental v20250721.0.1 (*)
      │       │   │   │           ├── wayland-protocols-misc v0.3.12 (*)
      │       │   │   │           ├── wayland-protocols-plasma v0.3.12 (*)
      │       │   │   │           ├── wayland-protocols-wlr v0.3.12 (*)
      │       │   │   │           └── winit v0.30.13 (*)
      │       │   │   ├── rand v0.10.5
      │       │   │   │   ├── hickory-net v0.26.4 (*)
      │       │   │   │   ├── hickory-proto v0.26.4 (*)
      │       │   │   │   └── proptest v1.12.0
      │       │   │   │       ├── (dev) snm-core v2.0.4 (*)
      │       │   │   │       └── (dev) snm-daemon v2.0.4 (*)
      │       │   │   ├── snm-app v2.0.4 (*)
      │       │   │   ├── tempfile v3.27.0
      │       │   │   │   ├── proptest v1.12.0 (*)
      │       │   │   │   ├── rusty-fork v0.3.1
      │       │   │   │   │   └── proptest v1.12.0 (*)
      │       │   │   │   ├── snm-app v2.0.4 (*)
      │       │   │   │   ├── snm-fw v2.0.4 (*)
      │       │   │   │   └── uds_windows v1.2.1
      │       │   │   │       ├── zbus v5.19.3 (*)
      │       │   │   │       └── zbus v6.12.0 (*)
      │       │   │   ├── uuid v1.30.0
      │       │   │   │   ├── accesskit v0.25.2
      │       │   │   │   │   ├── accesskit_atspi_common v0.21.2 (*)
      │       │   │   │   │   ├── accesskit_consumer v0.39.3
      │       │   │   │   │   │   ├── accesskit_atspi_common v0.21.2 (*)
      │       │   │   │   │   │   ├── accesskit_ios v0.3.0
      │       │   │   │   │   │   │   └── accesskit_winit v0.34.3 (*)
      │       │   │   │   │   │   ├── accesskit_macos v0.27.3
      │       │   │   │   │   │   │   └── accesskit_winit v0.34.3 (*)
      │       │   │   │   │   │   └── accesskit_windows v0.35.3
      │       │   │   │   │   │       └── accesskit_winit v0.34.3 (*)
      │       │   │   │   │   ├── accesskit_ios v0.3.0 (*)
      │       │   │   │   │   ├── accesskit_macos v0.27.3 (*)
      │       │   │   │   │   ├── accesskit_unix v0.24.2 (*)
      │       │   │   │   │   ├── accesskit_windows v0.35.3 (*)
      │       │   │   │   │   ├── accesskit_winit v0.34.3 (*)
      │       │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   │   └── i-slint-core v1.19.1 (*)
      │       │   │   │   ├── mac-notification-sys v0.6.16 (*)
      │       │   │   │   ├── zbus v5.19.3 (*)
      │       │   │   │   └── zbus v6.12.0 (*)
      │       │   │   └── zip v9.10.1
      │       │   │       └── snm-app v2.0.4 (*)
      │       │   ├── glow v0.18.0
      │       │   │   ├── femtovg v0.28.0 (*)
      │       │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   ├── iana-time-zone v0.1.65 (*)
      │       │   ├── rfd v0.18.0 (*)
      │       │   ├── softbuffer v0.4.8 (*)
      │       │   ├── sys-locale v0.3.2
      │       │   │   └── i-slint-core v1.19.1 (*)
      │       │   ├── wasm-bindgen-futures v0.4.80
      │       │   │   ├── rfd v0.18.0 (*)
      │       │   │   └── winit v0.30.13 (*)
      │       │   ├── web-sys v0.3.107
      │       │   │   ├── femtovg v0.28.0 (*)
      │       │   │   ├── glow v0.18.0 (*)
      │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   ├── i-slint-core v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       │   │   ├── rfd v0.18.0 (*)
      │       │   │   ├── softbuffer v0.4.8 (*)
      │       │   │   ├── sys-locale v0.3.2 (*)
      │       │   │   ├── webbrowser v1.2.8 (*)
      │       │   │   └── winit v0.30.13 (*)
      │       │   ├── web-time v1.1.0
      │       │   │   ├── i-slint-core v1.19.1 (*)
      │       │   │   └── winit v0.30.13 (*)
      │       │   └── winit v0.30.13 (*)
      │       ├── ksni v0.3.9 (*)
      │       └── snm-dns v2.0.4 (*)
      ├── i-slint-compiler v1.19.1 (*)
      ├── i-slint-core-macros v1.19.1
      │   ├── i-slint-backend-selector v1.19.1 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-core v1.19.1 (*)
      │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   └── slint v1.19.1 (*)
      ├── jni-macros v0.22.5
      │   └── jni v0.22.5
      │       ├── android-activity v0.6.2 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── hickory-proto v0.26.4 (*)
      │       ├── rustls-platform-verifier v0.7.1 (*)
      │       └── webbrowser v1.2.8 (*)
      ├── pin-project-internal v1.2.0
      │   └── pin-project v1.2.0
      │       ├── i-slint-core v1.19.1 (*)
      │       └── winit v0.30.13 (*)
      ├── serde_derive v1.0.230
      │   └── serde v1.0.230
      │       ├── accesskit_atspi_common v0.21.2 (*)
      │       ├── accesskit_unix v0.24.2 (*)
      │       ├── atspi-common v0.13.0 (*)
      │       ├── atspi-proxies v0.13.0 (*)
      │       ├── enumflags2 v0.7.12
      │       │   ├── atspi-common v0.13.0 (*)
      │       │   ├── zbus v5.19.3 (*)
      │       │   └── zvariant v5.15.2
      │       │       ├── accesskit_atspi_common v0.21.2 (*)
      │       │       ├── atspi-common v0.13.0 (*)
      │       │       ├── zbus v5.19.3 (*)
      │       │       ├── zbus-lockstep v0.5.2
      │       │       │   ├── atspi-common v0.13.0 (*)
      │       │       │   └── zbus-lockstep-macros v0.5.2
      │       │       │       └── atspi-common v0.13.0 (*)
      │       │       ├── zbus-lockstep-macros v0.5.2 (*)
      │       │       ├── zbus_macros v5.19.3
      │       │       │   └── zbus v5.19.3 (*)
      │       │       ├── zbus_names v4.3.5
      │       │       │   ├── atspi-common v0.13.0 (*)
      │       │       │   ├── zbus v5.19.3 (*)
      │       │       │   ├── zbus_macros v5.19.3 (*)
      │       │       │   └── zbus_xml v5.2.1
      │       │       │       ├── zbus-lockstep v0.5.2 (*)
      │       │       │       └── zbus-lockstep-macros v0.5.2 (*)
      │       │       └── zbus_xml v5.2.1 (*)
      │       ├── i-slint-compiler v1.19.1 (*)
      │       ├── ipnet v2.12.3
      │       │   ├── hickory-net v0.26.4 (*)
      │       │   ├── hickory-proto v0.26.4 (*)
      │       │   ├── snm-app v2.0.4 (*)
      │       │   ├── snm-core v2.0.4 (*)
      │       │   ├── snm-daemon v2.0.4 (*)
      │       │   └── snm-fw v2.0.4 (*)
      │       ├── ksni v0.3.9 (*)
      │       ├── maxminddb v0.34.1
      │       │   └── snm-app v2.0.4 (*)
      │       ├── notify-rust v4.19.1 (*)
      │       ├── snm-app v2.0.4 (*)
      │       ├── snm-core v2.0.4 (*)
      │       ├── snm-daemon v2.0.4 (*)
      │       ├── snm-dns v2.0.4 (*)
      │       ├── snm-ipc v2.0.4 (*)
      │       ├── zbus v5.19.3 (*)
      │       ├── zbus v6.12.0 (*)
      │       ├── zbus_names v4.3.5 (*)
      │       ├── zbus_utils v6.3.0
      │       │   ├── zbus v6.12.0 (*)
      │       │   └── zbus_macros v6.12.0
      │       │       └── zbus v6.12.0 (*)
      │       ├── zbus_xml v5.2.1 (*)
      │       ├── zcheapstr v1.4.0
      │       │   ├── zbus v6.12.0 (*)
      │       │   └── zvariant v5.15.2 (*)
      │       ├── zvariant v5.15.2 (*)
      │       └── zvariant_utils v4.2.1
      │           ├── zbus_macros v5.19.3 (*)
      │           ├── zvariant v5.15.2 (*)
      │           └── zvariant_derive v5.15.1
      │               └── zvariant v5.15.2 (*)
      ├── serde_repr v0.1.21
      │   ├── zbus v5.19.3 (*)
      │   └── zbus v6.12.0 (*)
      ├── synstructure v0.14.0
      │   ├── yoke-derive v0.8.4
      │   │   └── yoke v0.8.4
      │   │       ├── icu_collections v2.4.0 (*)
      │   │       ├── icu_provider v2.4.0 (*)
      │   │       ├── read-fonts v0.47.0 (*)
      │   │       ├── skrifa v0.50.0 (*)
      │   │       ├── zerotrie v0.2.5 (*)
      │   │       └── zerovec v0.11.9
      │   │           ├── icu_collections v2.4.0 (*)
      │   │           ├── icu_decimal v2.4.0 (*)
      │   │           ├── icu_locale_core v2.4.0 (*)
      │   │           ├── icu_locale_fallback v2.4.0 (*)
      │   │           ├── icu_normalizer v2.4.0 (*)
      │   │           ├── icu_properties v2.4.0 (*)
      │   │           ├── icu_provider v2.4.0 (*)
      │   │           ├── icu_segmenter v2.4.0 (*)
      │   │           ├── potential_utf v0.1.6
      │   │           │   ├── icu_collections v2.4.0 (*)
      │   │           │   ├── icu_locale_fallback v2.4.0 (*)
      │   │           │   └── icu_segmenter v2.4.0 (*)
      │   │           └── tinystr v0.8.5 (*)
      │   └── zerofrom-derive v0.1.8
      │       └── zerofrom v0.1.8
      │           ├── icu_collections v2.4.0 (*)
      │           ├── icu_provider v2.4.0 (*)
      │           ├── yoke v0.8.4 (*)
      │           ├── zerotrie v0.2.5 (*)
      │           └── zerovec v0.11.9 (*)
      ├── thiserror-impl v2.0.24
      │   └── thiserror v2.0.24
      │       ├── android-activity v0.6.2 (*)
      │       ├── asn1-rs v0.7.2 (*)
      │       ├── gpu-allocator v0.28.0
      │       │   └── wgpu-hal v30.0.2 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── hickory-proto v0.26.4 (*)
      │       ├── jni v0.22.5 (*)
      │       ├── lyon_extra v1.1.0
      │       │   ├── i-slint-compiler v1.19.1 (*)
      │       │   └── i-slint-core v1.19.1 (*)
      │       ├── maxminddb v0.34.1 (*)
      │       ├── muda v0.21.2
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       ├── muda v0.22.3
      │       │   └── tray-icon v0.28.0 (*)
      │       ├── naga v30.0.2
      │       │   ├── wgpu-core v30.0.2 (*)
      │       │   ├── wgpu-hal v30.0.2 (*)
      │       │   └── wgpu-naga-bridge v30.0.2 (*)
      │       ├── naga-types v30.0.2
      │       │   ├── naga v30.0.2 (*)
      │       │   ├── wgpu-core v30.0.2 (*)
      │       │   ├── wgpu-hal v30.0.2 (*)
      │       │   └── wgpu-types v30.0.2 (*)
      │       ├── netstat2 v0.11.2
      │       │   ├── snm-app v2.0.4 (*)
      │       │   ├── snm-daemon v2.0.4 (*)
      │       │   └── snm-fw v2.0.4 (*)
      │       ├── redox_users v0.5.3
      │       │   └── dirs-sys v0.5.0
      │       │       └── dirs v7.0.0
      │       │           └── snm-app v2.0.4 (*)
      │       ├── rsqlite-vfs v0.2.0
      │       │   └── sqlite-wasm-rs v0.7.1 (*)
      │       ├── smithay-client-toolkit v0.20.0 (*)
      │       ├── tauri-winrt-notification v0.8.1
      │       │   └── notify-rust v4.19.1 (*)
      │       ├── tray-icon v0.28.0 (*)
      │       ├── wgpu-core v30.0.2 (*)
      │       ├── wgpu-hal v30.0.2 (*)
      │       └── x509-parser v0.18.1 (*)
      ├── tokio-macros v2.7.2
      │   └── tokio v1.55.0
      │       ├── h2 v0.4.21
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── snm-dns v2.0.4 (*)
      │       ├── tokio-rustls v0.26.6 (*)
      │       ├── tokio-util v0.7.20
      │       │   └── h2 v0.4.21 (*)
      │       └── wasm-bindgen-futures v0.4.80 (*)
      ├── tracing-attributes v0.1.32
      │   └── tracing v0.1.45
      │       ├── calloop v0.14.5
      │       │   ├── calloop-wayland-source v0.4.2 (*)
      │       │   └── smithay-client-toolkit v0.20.0 (*)
      │       ├── h2 v0.4.21 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── hickory-proto v0.26.4 (*)
      │       ├── softbuffer v0.4.8 (*)
      │       ├── tiny-xlib v0.2.5
      │       │   └── softbuffer v0.4.8 (*)
      │       ├── winit v0.30.13 (*)
      │       └── zbus v5.19.3 (*)
      ├── vtable-macro v0.5.1
      │   └── vtable v0.5.1 (*)
      ├── wasm-bindgen-macro-support v0.2.130
      │   └── wasm-bindgen-macro v0.2.130
      │       └── wasm-bindgen v0.2.130
      │           ├── chrono v0.4.46 (*)
      │           ├── femtovg v0.28.0 (*)
      │           ├── getrandom v0.4.4 (*)
      │           ├── glow v0.18.0 (*)
      │           ├── i-slint-backend-winit v1.19.1 (*)
      │           ├── i-slint-core v1.19.1 (*)
      │           ├── i-slint-renderer-femtovg v1.19.1 (*)
      │           ├── iana-time-zone v0.1.65 (*)
      │           ├── js-sys v0.3.107 (*)
      │           ├── rfd v0.18.0 (*)
      │           ├── softbuffer v0.4.8 (*)
      │           ├── sys-locale v0.3.2 (*)
      │           ├── wasm-bindgen-futures v0.4.80 (*)
      │           ├── web-sys v0.3.107 (*)
      │           ├── web-time v1.1.0 (*)
      │           └── winit v0.30.13 (*)
      ├── yoke-derive v0.8.4 (*)
      ├── zbus_macros v5.19.3 (*)
      ├── zbus_macros v6.12.0 (*)
      ├── zbus_utils v6.3.0 (*)
      ├── zerofrom-derive v0.1.8 (*)
      ├── zerovec-derive v0.11.7
      │   └── zerovec v0.11.9 (*)
      ├── zvariant_derive v5.15.1 (*)
      └── zvariant_utils v4.2.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'thiserror'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:485:1
    │
485 │ ╭ thiserror 1.0.69 registry+https://github.com/rust-lang/crates.io-index
486 │ │ thiserror 2.0.24 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ thiserror v1.0.69
      ├── calloop v0.13.0
      │   ├── calloop-wayland-source v0.3.0
      │   │   └── smithay-client-toolkit v0.19.2
      │   │       ├── sctk-adwaita v0.10.1
      │   │       │   └── winit v0.30.13
      │   │       │       ├── accesskit_winit v0.34.3
      │   │       │       │   └── i-slint-backend-winit v1.19.1
      │   │       │       │       ├── i-slint-backend-selector v1.19.1
      │   │       │       │       │   └── slint v1.19.1
      │   │       │       │       │       ├── snm-app v2.0.4
      │   │       │       │       │       └── snm-app-ui v2.0.4
      │   │       │       │       │           └── snm-app v2.0.4 (*)
      │   │       │       │       └── slint v1.19.1 (*)
      │   │       │       ├── glutin-winit v0.5.0
      │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── winit v0.30.13 (*)
      │   ├── smithay-client-toolkit v0.19.2 (*)
      │   └── winit v0.30.13 (*)
      ├── ndk v0.9.0
      │   ├── android-activity v0.6.2
      │   │   └── winit v0.30.13 (*)
      │   ├── softbuffer v0.4.8
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── i-slint-renderer-skia v1.19.1
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   └── winit v0.30.13 (*)
      └── smithay-client-toolkit v0.19.2 (*)
    ├ thiserror v2.0.24
      ├── android-activity v0.6.2
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       ├── snm-app v2.0.4
      │       │       │       └── snm-app-ui v2.0.4
      │       │       │           └── snm-app v2.0.4 (*)
      │       │       └── slint v1.19.1 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── asn1-rs v0.7.2
      │   ├── der-parser v10.0.0
      │   │   └── x509-parser v0.18.1
      │   │       └── (dev) snm-daemon v2.0.4
      │   ├── oid-registry v0.8.1
      │   │   └── x509-parser v0.18.1 (*)
      │   └── x509-parser v0.18.1 (*)
      ├── gpu-allocator v0.28.0
      │   └── wgpu-hal v30.0.2
      │       ├── i-slint-renderer-skia v1.19.1
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       ├── wgpu v30.0.2
      │       │   ├── i-slint-core v1.19.1
      │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-femtovg v1.19.1
      │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   └── slint v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-software v1.19.1
      │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   └── slint v1.19.1 (*)
      │       │   │   └── slint v1.19.1 (*)
      │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │       ├── wgpu-core v30.0.2
      │       │   └── wgpu v30.0.2 (*)
      │       ├── wgpu-core-deps-apple v30.0.2
      │       │   └── wgpu-core v30.0.2 (*)
      │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │           └── wgpu-core v30.0.2 (*)
      ├── hickory-net v0.26.4
      │   └── snm-dns v2.0.4
      │       └── snm-daemon v2.0.4 (*)
      ├── hickory-proto v0.26.4
      │   ├── hickory-net v0.26.4 (*)
      │   └── snm-dns v2.0.4 (*)
      ├── jni v0.22.5
      │   ├── android-activity v0.6.2 (*)
      │   ├── hickory-net v0.26.4 (*)
      │   ├── hickory-proto v0.26.4 (*)
      │   ├── rustls-platform-verifier v0.7.1
      │   │   └── snm-daemon v2.0.4 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v2.0.4 (*)
      ├── lyon_extra v1.1.0
      │   ├── i-slint-compiler v1.19.1
      │   │   └── slint-macros v1.19.1
      │   │       └── slint v1.19.1 (*)
      │   └── i-slint-core v1.19.1 (*)
      ├── maxminddb v0.34.1
      │   └── snm-app v2.0.4 (*)
      ├── muda v0.21.2
      │   └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.22.3
      │   └── tray-icon v0.28.0
      │       └── snm-app v2.0.4 (*)
      ├── naga v30.0.2
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── wgpu-naga-bridge v30.0.2
      │       ├── wgpu-core v30.0.2 (*)
      │       └── wgpu-hal v30.0.2 (*)
      ├── naga-types v30.0.2
      │   ├── naga v30.0.2 (*)
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── wgpu-types v30.0.2
      │       ├── wgpu v30.0.2 (*)
      │       ├── wgpu-core v30.0.2 (*)
      │       ├── wgpu-hal v30.0.2 (*)
      │       └── wgpu-naga-bridge v30.0.2 (*)
      ├── netstat2 v0.11.2
      │   ├── snm-app v2.0.4 (*)
      │   ├── snm-daemon v2.0.4 (*)
      │   └── snm-fw v2.0.4
      │       ├── snm-app v2.0.4 (*)
      │       └── snm-daemon v2.0.4 (*)
      ├── redox_users v0.5.3
      │   └── dirs-sys v0.5.0
      │       └── dirs v7.0.0
      │           └── snm-app v2.0.4 (*)
      ├── rsqlite-vfs v0.2.0
      │   └── sqlite-wasm-rs v0.7.1
      │       └── libsqlite3-sys v0.41.0
      │           └── rusqlite v0.44.0
      │               └── snm-app v2.0.4 (*)
      ├── smithay-client-toolkit v0.20.0
      │   └── smithay-clipboard v0.7.3
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── tauri-winrt-notification v0.8.1
      │   └── notify-rust v4.19.1
      │       └── snm-app v2.0.4 (*)
      ├── tray-icon v0.28.0 (*)
      ├── wgpu-core v30.0.2 (*)
      ├── wgpu-hal v30.0.2 (*)
      └── x509-parser v0.18.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'thiserror-impl'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:487:1
    │
487 │ ╭ thiserror-impl 1.0.69 registry+https://github.com/rust-lang/crates.io-index
488 │ │ thiserror-impl 2.0.24 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ thiserror-impl v1.0.69
      └── thiserror v1.0.69
          ├── calloop v0.13.0
          │   ├── calloop-wayland-source v0.3.0
          │   │   └── smithay-client-toolkit v0.19.2
          │   │       ├── sctk-adwaita v0.10.1
          │   │       │   └── winit v0.30.13
          │   │       │       ├── accesskit_winit v0.34.3
          │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │       │       │       │   └── slint v1.19.1
          │   │       │       │       │       ├── snm-app v2.0.4
          │   │       │       │       │       └── snm-app-ui v2.0.4
          │   │       │       │       │           └── snm-app v2.0.4 (*)
          │   │       │       │       └── slint v1.19.1 (*)
          │   │       │       ├── glutin-winit v0.5.0
          │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │       └── winit v0.30.13 (*)
          │   ├── smithay-client-toolkit v0.19.2 (*)
          │   └── winit v0.30.13 (*)
          ├── ndk v0.9.0
          │   ├── android-activity v0.6.2
          │   │   └── winit v0.30.13 (*)
          │   ├── softbuffer v0.4.8
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1
          │   │       └── i-slint-backend-winit v1.19.1 (*)
          │   └── winit v0.30.13 (*)
          └── smithay-client-toolkit v0.19.2 (*)
    ├ thiserror-impl v2.0.24
      └── thiserror v2.0.24
          ├── android-activity v0.6.2
          │   └── winit v0.30.13
          │       ├── accesskit_winit v0.34.3
          │       │   └── i-slint-backend-winit v1.19.1
          │       │       ├── i-slint-backend-selector v1.19.1
          │       │       │   └── slint v1.19.1
          │       │       │       ├── snm-app v2.0.4
          │       │       │       └── snm-app-ui v2.0.4
          │       │       │           └── snm-app v2.0.4 (*)
          │       │       └── slint v1.19.1 (*)
          │       ├── glutin-winit v0.5.0
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       └── i-slint-backend-winit v1.19.1 (*)
          ├── asn1-rs v0.7.2
          │   ├── der-parser v10.0.0
          │   │   └── x509-parser v0.18.1
          │   │       └── (dev) snm-daemon v2.0.4
          │   ├── oid-registry v0.8.1
          │   │   └── x509-parser v0.18.1 (*)
          │   └── x509-parser v0.18.1 (*)
          ├── gpu-allocator v0.28.0
          │   └── wgpu-hal v30.0.2
          │       ├── i-slint-renderer-skia v1.19.1
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       ├── wgpu v30.0.2
          │       │   ├── i-slint-core v1.19.1
          │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   │   │   └── slint v1.19.1 (*)
          │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │       │   │   ├── i-slint-renderer-software v1.19.1
          │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   │   │   └── slint v1.19.1 (*)
          │       │   │   └── slint v1.19.1 (*)
          │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │       ├── wgpu-core v30.0.2
          │       │   └── wgpu v30.0.2 (*)
          │       ├── wgpu-core-deps-apple v30.0.2
          │       │   └── wgpu-core v30.0.2 (*)
          │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │           └── wgpu-core v30.0.2 (*)
          ├── hickory-net v0.26.4
          │   └── snm-dns v2.0.4
          │       └── snm-daemon v2.0.4 (*)
          ├── hickory-proto v0.26.4
          │   ├── hickory-net v0.26.4 (*)
          │   └── snm-dns v2.0.4 (*)
          ├── jni v0.22.5
          │   ├── android-activity v0.6.2 (*)
          │   ├── hickory-net v0.26.4 (*)
          │   ├── hickory-proto v0.26.4 (*)
          │   ├── rustls-platform-verifier v0.7.1
          │   │   └── snm-daemon v2.0.4 (*)
          │   └── webbrowser v1.2.8
          │       ├── i-slint-backend-winit v1.19.1 (*)
          │       └── snm-app v2.0.4 (*)
          ├── lyon_extra v1.1.0
          │   ├── i-slint-compiler v1.19.1
          │   │   └── slint-macros v1.19.1
          │   │       └── slint v1.19.1 (*)
          │   └── i-slint-core v1.19.1 (*)
          ├── maxminddb v0.34.1
          │   └── snm-app v2.0.4 (*)
          ├── muda v0.21.2
          │   └── i-slint-backend-winit v1.19.1 (*)
          ├── muda v0.22.3
          │   └── tray-icon v0.28.0
          │       └── snm-app v2.0.4 (*)
          ├── naga v30.0.2
          │   ├── wgpu-core v30.0.2 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── wgpu-naga-bridge v30.0.2
          │       ├── wgpu-core v30.0.2 (*)
          │       └── wgpu-hal v30.0.2 (*)
          ├── naga-types v30.0.2
          │   ├── naga v30.0.2 (*)
          │   ├── wgpu-core v30.0.2 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── wgpu-types v30.0.2
          │       ├── wgpu v30.0.2 (*)
          │       ├── wgpu-core v30.0.2 (*)
          │       ├── wgpu-hal v30.0.2 (*)
          │       └── wgpu-naga-bridge v30.0.2 (*)
          ├── netstat2 v0.11.2
          │   ├── snm-app v2.0.4 (*)
          │   ├── snm-daemon v2.0.4 (*)
          │   └── snm-fw v2.0.4
          │       ├── snm-app v2.0.4 (*)
          │       └── snm-daemon v2.0.4 (*)
          ├── redox_users v0.5.3
          │   └── dirs-sys v0.5.0
          │       └── dirs v7.0.0
          │           └── snm-app v2.0.4 (*)
          ├── rsqlite-vfs v0.2.0
          │   └── sqlite-wasm-rs v0.7.1
          │       └── libsqlite3-sys v0.41.0
          │           └── rusqlite v0.44.0
          │               └── snm-app v2.0.4 (*)
          ├── smithay-client-toolkit v0.20.0
          │   └── smithay-clipboard v0.7.3
          │       └── i-slint-backend-winit v1.19.1 (*)
          ├── tauri-winrt-notification v0.8.1
          │   └── notify-rust v4.19.1
          │       └── snm-app v2.0.4 (*)
          ├── tray-icon v0.28.0 (*)
          ├── wgpu-core v30.0.2 (*)
          ├── wgpu-hal v30.0.2 (*)
          └── x509-parser v0.18.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'tiny-skia'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:493:1
    │
493 │ ╭ tiny-skia 0.11.4 registry+https://github.com/rust-lang/crates.io-index
494 │ │ tiny-skia 0.12.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ tiny-skia v0.11.4
      └── sctk-adwaita v0.10.1
          └── winit v0.30.13
              ├── accesskit_winit v0.34.3
              │   └── i-slint-backend-winit v1.19.1
              │       ├── i-slint-backend-selector v1.19.1
              │       │   └── slint v1.19.1
              │       │       ├── snm-app v2.0.4
              │       │       └── snm-app-ui v2.0.4
              │       │           └── snm-app v2.0.4 (*)
              │       └── slint v1.19.1 (*)
              ├── glutin-winit v0.5.0
              │   └── i-slint-backend-winit v1.19.1 (*)
              └── i-slint-backend-winit v1.19.1 (*)
    ├ tiny-skia v0.12.0
      └── resvg v0.49.0
          ├── i-slint-common v1.19.1
          │   ├── (build) i-slint-backend-selector v1.19.1
          │   │   └── slint v1.19.1
          │   │       ├── snm-app v2.0.4
          │   │       └── snm-app-ui v2.0.4
          │   │           └── snm-app v2.0.4 (*)
          │   ├── i-slint-backend-winit v1.19.1
          │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── i-slint-compiler v1.19.1
          │   │   └── slint-macros v1.19.1
          │   │       └── slint v1.19.1 (*)
          │   ├── i-slint-core v1.19.1
          │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── i-slint-renderer-software v1.19.1 (*)
          │   └── slint v1.19.1 (*)
          └── i-slint-core v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'tiny-skia-path'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:495:1
    │
495 │ ╭ tiny-skia-path 0.11.4 registry+https://github.com/rust-lang/crates.io-index
496 │ │ tiny-skia-path 0.12.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ tiny-skia-path v0.11.4
      └── tiny-skia v0.11.4
          └── sctk-adwaita v0.10.1
              └── winit v0.30.13
                  ├── accesskit_winit v0.34.3
                  │   └── i-slint-backend-winit v1.19.1
                  │       ├── i-slint-backend-selector v1.19.1
                  │       │   └── slint v1.19.1
                  │       │       ├── snm-app v2.0.4
                  │       │       └── snm-app-ui v2.0.4
                  │       │           └── snm-app v2.0.4 (*)
                  │       └── slint v1.19.1 (*)
                  ├── glutin-winit v0.5.0
                  │   └── i-slint-backend-winit v1.19.1 (*)
                  └── i-slint-backend-winit v1.19.1 (*)
    ├ tiny-skia-path v0.12.0
      ├── tiny-skia v0.12.0
      │   └── resvg v0.49.0
      │       ├── i-slint-common v1.19.1
      │       │   ├── (build) i-slint-backend-selector v1.19.1
      │       │   │   └── slint v1.19.1
      │       │   │       ├── snm-app v2.0.4
      │       │   │       └── snm-app-ui v2.0.4
      │       │   │           └── snm-app v2.0.4 (*)
      │       │   ├── i-slint-backend-winit v1.19.1
      │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   │   └── slint v1.19.1 (*)
      │       │   ├── i-slint-compiler v1.19.1
      │       │   │   └── slint-macros v1.19.1
      │       │   │       └── slint v1.19.1 (*)
      │       │   ├── i-slint-core v1.19.1
      │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-femtovg v1.19.1
      │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   └── slint v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-skia v1.19.1
      │       │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │       │   │   ├── i-slint-renderer-software v1.19.1
      │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │   └── slint v1.19.1 (*)
      │       │   │   └── slint v1.19.1 (*)
      │       │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       │   ├── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── i-slint-renderer-software v1.19.1 (*)
      │       │   └── slint v1.19.1 (*)
      │       └── i-slint-core v1.19.1 (*)
      └── usvg v0.49.0
          └── resvg v0.49.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:578:1
    │
578 │ ╭ windows 0.62.2 registry+https://github.com/rust-lang/crates.io-index
579 │ │ windows 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows v0.62.2
      ├── accesskit_windows v0.35.3
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       ├── snm-app v2.0.4
      │           │       └── snm-app-ui v2.0.4
      │           │           └── snm-app v2.0.4 (*)
      │           └── slint v1.19.1 (*)
      ├── fontique v0.12.0
      │   ├── i-slint-common v1.19.1
      │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-compiler v1.19.1
      │   │   │   └── slint-macros v1.19.1
      │   │   │       └── slint v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── parley v0.12.0
      │   │   └── i-slint-core v1.19.1 (*)
      │   └── parley_engine v0.12.0
      │       └── parley v0.12.0 (*)
      ├── gpu-allocator v0.28.0
      │   └── wgpu-hal v30.0.2
      │       ├── i-slint-renderer-skia v1.19.1 (*)
      │       ├── wgpu v30.0.2
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │       ├── wgpu-core v30.0.2
      │       │   └── wgpu v30.0.2 (*)
      │       ├── wgpu-core-deps-apple v30.0.2
      │       │   └── wgpu-core v30.0.2 (*)
      │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │           └── wgpu-core v30.0.2 (*)
      ├── i-slint-backend-winit v1.19.1 (*)
      ├── i-slint-core v1.19.1 (*)
      ├── i-slint-renderer-skia v1.19.1 (*)
      ├── skia-safe v0.157.0
      │   └── i-slint-renderer-skia v1.19.1 (*)
      ├── sysinfo v0.40.5
      │   ├── snm-app v2.0.4 (*)
      │   └── snm-fw v2.0.4
      │       ├── snm-app v2.0.4 (*)
      │       └── snm-daemon v2.0.4
      ├── tauri-winrt-notification v0.8.1
      │   └── notify-rust v4.19.1
      │       └── snm-app v2.0.4 (*)
      └── wgpu-hal v30.0.2 (*)
    ├ windows v0.101.0
      └── systemicons v0.9.13
          └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'windows-collections'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:580:1
    │
580 │ ╭ windows-collections 0.3.2 registry+https://github.com/rust-lang/crates.io-index
581 │ │ windows-collections 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-collections v0.3.2
      └── windows v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── fontique v0.12.0
          │   ├── i-slint-common v1.19.1
          │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-compiler v1.19.1
          │   │   │   └── slint-macros v1.19.1
          │   │   │       └── slint v1.19.1 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── parley v0.12.0
          │   │   └── i-slint-core v1.19.1 (*)
          │   └── parley_engine v0.12.0
          │       └── parley v0.12.0 (*)
          ├── gpu-allocator v0.28.0
          │   └── wgpu-hal v30.0.2
          │       ├── i-slint-renderer-skia v1.19.1 (*)
          │       ├── wgpu v30.0.2
          │       │   ├── i-slint-core v1.19.1 (*)
          │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │       ├── wgpu-core v30.0.2
          │       │   └── wgpu v30.0.2 (*)
          │       ├── wgpu-core-deps-apple v30.0.2
          │       │   └── wgpu-core v30.0.2 (*)
          │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │           └── wgpu-core v30.0.2 (*)
          ├── i-slint-backend-winit v1.19.1 (*)
          ├── i-slint-core v1.19.1 (*)
          ├── i-slint-renderer-skia v1.19.1 (*)
          ├── skia-safe v0.157.0
          │   └── i-slint-renderer-skia v1.19.1 (*)
          ├── sysinfo v0.40.5
          │   ├── snm-app v2.0.4 (*)
          │   └── snm-fw v2.0.4
          │       ├── snm-app v2.0.4 (*)
          │       └── snm-daemon v2.0.4
          ├── tauri-winrt-notification v0.8.1
          │   └── notify-rust v4.19.1
          │       └── snm-app v2.0.4 (*)
          └── wgpu-hal v30.0.2 (*)
    ├ windows-collections v0.101.0
      └── windows v0.101.0
          └── systemicons v0.9.13
              └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'windows-core'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:582:1
    │
582 │ ╭ windows-core 0.62.2 registry+https://github.com/rust-lang/crates.io-index
583 │ │ windows-core 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-core v0.62.2
      ├── accesskit_windows v0.35.3
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       ├── snm-app v2.0.4
      │           │       └── snm-app-ui v2.0.4
      │           │           └── snm-app v2.0.4 (*)
      │           └── slint v1.19.1 (*)
      ├── fontique v0.12.0
      │   ├── i-slint-common v1.19.1
      │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-compiler v1.19.1
      │   │   │   └── slint-macros v1.19.1
      │   │   │       └── slint v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1
      │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── slint v1.19.1 (*)
      │   │   │   └── slint v1.19.1 (*)
      │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── i-slint-renderer-software v1.19.1 (*)
      │   │   └── slint v1.19.1 (*)
      │   ├── parley v0.12.0
      │   │   └── i-slint-core v1.19.1 (*)
      │   └── parley_engine v0.12.0
      │       └── parley v0.12.0 (*)
      ├── i-slint-renderer-skia v1.19.1 (*)
      ├── iana-time-zone v0.1.65
      │   └── chrono v0.4.46
      │       └── i-slint-core v1.19.1 (*)
      ├── wgpu-hal v30.0.2
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── wgpu v30.0.2
      │   │   ├── i-slint-core v1.19.1 (*)
      │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   ├── wgpu-core v30.0.2
      │   │   └── wgpu v30.0.2 (*)
      │   ├── wgpu-core-deps-apple v30.0.2
      │   │   └── wgpu-core v30.0.2 (*)
      │   └── wgpu-core-deps-windows-linux-android v30.0.2
      │       └── wgpu-core v30.0.2 (*)
      ├── windows v0.62.2
      │   ├── accesskit_windows v0.35.3 (*)
      │   ├── fontique v0.12.0 (*)
      │   ├── gpu-allocator v0.28.0
      │   │   └── wgpu-hal v30.0.2 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-core v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── skia-safe v0.157.0
      │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   ├── sysinfo v0.40.5
      │   │   ├── snm-app v2.0.4 (*)
      │   │   └── snm-fw v2.0.4
      │   │       ├── snm-app v2.0.4 (*)
      │   │       └── snm-daemon v2.0.4
      │   ├── tauri-winrt-notification v0.8.1
      │   │   └── notify-rust v4.19.1
      │   │       └── snm-app v2.0.4 (*)
      │   └── wgpu-hal v30.0.2 (*)
      ├── windows-collections v0.3.2
      │   └── windows v0.62.2 (*)
      ├── windows-future v0.3.2
      │   └── windows v0.62.2 (*)
      └── windows-numerics v0.3.1
          └── windows v0.62.2 (*)
    ├ windows-core v0.101.0
      ├── windows v0.101.0
      │   └── systemicons v0.9.13
      │       └── snm-app v2.0.4
      ├── windows-collections v0.101.0
      │   └── windows v0.101.0 (*)
      ├── windows-future v0.101.0
      │   └── windows v0.101.0 (*)
      ├── windows-numerics v0.101.0
      │   └── windows v0.101.0 (*)
      ├── windows-reference v0.101.0
      │   └── windows v0.101.0 (*)
      └── windows-time v0.101.0
          ├── windows v0.101.0 (*)
          └── windows-reference v0.101.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-future'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:584:1
    │
584 │ ╭ windows-future 0.3.2 registry+https://github.com/rust-lang/crates.io-index
585 │ │ windows-future 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-future v0.3.2
      └── windows v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── fontique v0.12.0
          │   ├── i-slint-common v1.19.1
          │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-compiler v1.19.1
          │   │   │   └── slint-macros v1.19.1
          │   │   │       └── slint v1.19.1 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── parley v0.12.0
          │   │   └── i-slint-core v1.19.1 (*)
          │   └── parley_engine v0.12.0
          │       └── parley v0.12.0 (*)
          ├── gpu-allocator v0.28.0
          │   └── wgpu-hal v30.0.2
          │       ├── i-slint-renderer-skia v1.19.1 (*)
          │       ├── wgpu v30.0.2
          │       │   ├── i-slint-core v1.19.1 (*)
          │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │       ├── wgpu-core v30.0.2
          │       │   └── wgpu v30.0.2 (*)
          │       ├── wgpu-core-deps-apple v30.0.2
          │       │   └── wgpu-core v30.0.2 (*)
          │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │           └── wgpu-core v30.0.2 (*)
          ├── i-slint-backend-winit v1.19.1 (*)
          ├── i-slint-core v1.19.1 (*)
          ├── i-slint-renderer-skia v1.19.1 (*)
          ├── skia-safe v0.157.0
          │   └── i-slint-renderer-skia v1.19.1 (*)
          ├── sysinfo v0.40.5
          │   ├── snm-app v2.0.4 (*)
          │   └── snm-fw v2.0.4
          │       ├── snm-app v2.0.4 (*)
          │       └── snm-daemon v2.0.4
          ├── tauri-winrt-notification v0.8.1
          │   └── notify-rust v4.19.1
          │       └── snm-app v2.0.4 (*)
          └── wgpu-hal v30.0.2 (*)
    ├ windows-future v0.101.0
      └── windows v0.101.0
          └── systemicons v0.9.13
              └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'windows-implement'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:586:1
    │
586 │ ╭ windows-implement 0.60.2 registry+https://github.com/rust-lang/crates.io-index
587 │ │ windows-implement 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-implement v0.60.2
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── fontique v0.12.0
          │   ├── i-slint-common v1.19.1
          │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-compiler v1.19.1
          │   │   │   └── slint-macros v1.19.1
          │   │   │       └── slint v1.19.1 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── parley v0.12.0
          │   │   └── i-slint-core v1.19.1 (*)
          │   └── parley_engine v0.12.0
          │       └── parley v0.12.0 (*)
          ├── i-slint-renderer-skia v1.19.1 (*)
          ├── iana-time-zone v0.1.65
          │   └── chrono v0.4.46
          │       └── i-slint-core v1.19.1 (*)
          ├── wgpu-hal v30.0.2
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu v30.0.2
          │   │   ├── i-slint-core v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu-core v30.0.2
          │   │   └── wgpu v30.0.2 (*)
          │   ├── wgpu-core-deps-apple v30.0.2
          │   │   └── wgpu-core v30.0.2 (*)
          │   └── wgpu-core-deps-windows-linux-android v30.0.2
          │       └── wgpu-core v30.0.2 (*)
          ├── windows v0.62.2
          │   ├── accesskit_windows v0.35.3 (*)
          │   ├── fontique v0.12.0 (*)
          │   ├── gpu-allocator v0.28.0
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-core v1.19.1 (*)
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── skia-safe v0.157.0
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── sysinfo v0.40.5
          │   │   ├── snm-app v2.0.4 (*)
          │   │   └── snm-fw v2.0.4
          │   │       ├── snm-app v2.0.4 (*)
          │   │       └── snm-daemon v2.0.4
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.1
          │   │       └── snm-app v2.0.4 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)
    ├ windows-implement v0.101.0
      └── windows-core v0.101.0
          ├── windows v0.101.0
          │   └── systemicons v0.9.13
          │       └── snm-app v2.0.4
          ├── windows-collections v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-future v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-numerics v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-reference v0.101.0
          │   └── windows v0.101.0 (*)
          └── windows-time v0.101.0
              ├── windows v0.101.0 (*)
              └── windows-reference v0.101.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-interface'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:588:1
    │
588 │ ╭ windows-interface 0.59.3 registry+https://github.com/rust-lang/crates.io-index
589 │ │ windows-interface 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-interface v0.59.3
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── fontique v0.12.0
          │   ├── i-slint-common v1.19.1
          │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-compiler v1.19.1
          │   │   │   └── slint-macros v1.19.1
          │   │   │       └── slint v1.19.1 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── parley v0.12.0
          │   │   └── i-slint-core v1.19.1 (*)
          │   └── parley_engine v0.12.0
          │       └── parley v0.12.0 (*)
          ├── i-slint-renderer-skia v1.19.1 (*)
          ├── iana-time-zone v0.1.65
          │   └── chrono v0.4.46
          │       └── i-slint-core v1.19.1 (*)
          ├── wgpu-hal v30.0.2
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu v30.0.2
          │   │   ├── i-slint-core v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu-core v30.0.2
          │   │   └── wgpu v30.0.2 (*)
          │   ├── wgpu-core-deps-apple v30.0.2
          │   │   └── wgpu-core v30.0.2 (*)
          │   └── wgpu-core-deps-windows-linux-android v30.0.2
          │       └── wgpu-core v30.0.2 (*)
          ├── windows v0.62.2
          │   ├── accesskit_windows v0.35.3 (*)
          │   ├── fontique v0.12.0 (*)
          │   ├── gpu-allocator v0.28.0
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-core v1.19.1 (*)
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── skia-safe v0.157.0
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── sysinfo v0.40.5
          │   │   ├── snm-app v2.0.4 (*)
          │   │   └── snm-fw v2.0.4
          │   │       ├── snm-app v2.0.4 (*)
          │   │       └── snm-daemon v2.0.4
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.1
          │   │       └── snm-app v2.0.4 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)
    ├ windows-interface v0.101.0
      └── windows-core v0.101.0
          ├── windows v0.101.0
          │   └── systemicons v0.9.13
          │       └── snm-app v2.0.4
          ├── windows-collections v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-future v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-numerics v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-reference v0.101.0
          │   └── windows v0.101.0 (*)
          └── windows-time v0.101.0
              ├── windows v0.101.0 (*)
              └── windows-reference v0.101.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows-link'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:590:1
    │
590 │ ╭ windows-link 0.2.1 registry+https://github.com/rust-lang/crates.io-index
591 │ │ windows-link 0.100.0 registry+https://github.com/rust-lang/crates.io-index
592 │ │ windows-link 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-link v0.2.1
      ├── chrono v0.4.46
      │   └── i-slint-core v1.19.1
      │       ├── i-slint-backend-selector v1.19.1
      │       │   └── slint v1.19.1
      │       │       ├── snm-app v2.0.4
      │       │       └── snm-app-ui v2.0.4
      │       │           └── snm-app v2.0.4 (*)
      │       ├── i-slint-backend-winit v1.19.1
      │       │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   └── slint v1.19.1 (*)
      │       ├── i-slint-renderer-femtovg v1.19.1
      │       │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── slint v1.19.1 (*)
      │       ├── i-slint-renderer-skia v1.19.1
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       ├── i-slint-renderer-software v1.19.1
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── slint v1.19.1 (*)
      │       └── slint v1.19.1 (*)
      ├── gethostname v1.1.0
      │   ├── x11rb v0.13.2
      │   │   ├── arboard v3.7.0
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── snm-app v2.0.4 (*)
      │   │   ├── softbuffer v0.4.8
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   └── winit v0.30.13
      │   │       ├── accesskit_winit v0.34.3
      │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       ├── glutin-winit v0.5.0
      │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   └── x11rb v0.14.0
      │       └── snm-app v2.0.4 (*)
      ├── libloading v0.8.9
      │   ├── ash v0.38.0+1.3.281
      │   │   ├── gpu-allocator v0.28.0
      │   │   │   └── wgpu-hal v30.0.2
      │   │   │       ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │       ├── wgpu v30.0.2
      │   │   │       │   ├── i-slint-core v1.19.1 (*)
      │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │       ├── wgpu-core v30.0.2
      │   │   │       │   └── wgpu v30.0.2 (*)
      │   │   │       ├── wgpu-core-deps-apple v30.0.2
      │   │   │       │   └── wgpu-core v30.0.2 (*)
      │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │   │   │           └── wgpu-core v30.0.2 (*)
      │   │   └── wgpu-hal v30.0.2 (*)
      │   ├── clang-sys v1.9.1
      │   │   └── bindgen v0.73.2
      │   │       ├── (build) libproc v0.15.0
      │   │       │   └── snm-fw v2.0.4
      │   │       │       ├── snm-app v2.0.4 (*)
      │   │       │       └── snm-daemon v2.0.4
      │   │       ├── (build) netstat2 v0.11.2
      │   │       │   ├── snm-app v2.0.4 (*)
      │   │       │   ├── snm-daemon v2.0.4 (*)
      │   │       │   └── snm-fw v2.0.4 (*)
      │   │       └── (build) skia-bindings v0.157.0
      │   │           └── skia-safe v0.157.0
      │   │               └── i-slint-renderer-skia v1.19.1 (*)
      │   ├── dlib v0.5.3
      │   │   ├── wayland-sys v0.31.11
      │   │   │   ├── glutin v0.32.3
      │   │   │   │   ├── glutin-winit v0.5.0 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   └── wayland-backend v0.3.17
      │   │   │       ├── calloop-wayland-source v0.3.0
      │   │   │       │   └── smithay-client-toolkit v0.19.2
      │   │   │       │       ├── sctk-adwaita v0.10.1
      │   │   │       │       │   └── winit v0.30.13 (*)
      │   │   │       │       └── winit v0.30.13 (*)
      │   │   │       ├── calloop-wayland-source v0.4.2
      │   │   │       │   └── smithay-client-toolkit v0.20.0
      │   │   │       │       └── smithay-clipboard v0.7.3
      │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       ├── rfd v0.18.0
      │   │   │       │   └── snm-app v2.0.4 (*)
      │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │       ├── smithay-clipboard v0.7.3 (*)
      │   │   │       ├── softbuffer v0.4.8 (*)
      │   │   │       ├── wayland-client v0.31.15
      │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │       │   ├── calloop-wayland-source v0.4.2 (*)
      │   │   │       │   ├── rfd v0.18.0 (*)
      │   │   │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │       │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │       │   ├── softbuffer v0.4.8 (*)
      │   │   │       │   ├── wayland-cursor v0.31.14
      │   │   │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │       │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │       │   ├── wayland-protocols v0.32.13
      │   │   │       │   │   ├── rfd v0.18.0 (*)
      │   │   │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │       │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │       │   │   ├── wayland-protocols-experimental v20250721.0.1
      │   │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │       │   │   ├── wayland-protocols-misc v0.3.12
      │   │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │       │   │   ├── wayland-protocols-plasma v0.3.12
      │   │   │       │   │   │   └── winit v0.30.13 (*)
      │   │   │       │   │   ├── wayland-protocols-wlr v0.3.12
      │   │   │       │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │       │   │   └── winit v0.30.13 (*)
      │   │   │       │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │       │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │       │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │       │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │       │   └── winit v0.30.13 (*)
      │   │   │       ├── wayland-csd-frame v0.3.0
      │   │   │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │       │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │       ├── wayland-protocols v0.32.13 (*)
      │   │   │       ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │       ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │       ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │       ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │       └── winit v0.30.13 (*)
      │   │   ├── xkbcommon-dl v0.4.2
      │   │   │   └── winit v0.30.13 (*)
      │   │   └── yeslogic-fontconfig-sys v6.0.2
      │   │       └── fontique v0.12.0
      │   │           ├── i-slint-common v1.19.1
      │   │           │   ├── (build) i-slint-backend-selector v1.19.1 (*)
      │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │           │   ├── i-slint-compiler v1.19.1
      │   │           │   │   └── slint-macros v1.19.1
      │   │           │   │       └── slint v1.19.1 (*)
      │   │           │   ├── i-slint-core v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-software v1.19.1 (*)
      │   │           │   └── slint v1.19.1 (*)
      │   │           ├── parley v0.12.0
      │   │           │   └── i-slint-core v1.19.1 (*)
      │   │           └── parley_engine v0.12.0
      │   │               └── parley v0.12.0 (*)
      │   ├── glutin v0.32.3 (*)
      │   ├── tiny-xlib v0.2.5
      │   │   └── softbuffer v0.4.8 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── x11rb v0.13.2 (*)
      ├── libloading v0.9.1
      │   └── snm-app v2.0.4 (*)
      ├── parking_lot_core v0.9.12
      │   └── parking_lot v0.12.5
      │       ├── arboard v3.7.0 (*)
      │       ├── wgpu-core v30.0.2 (*)
      │       └── wgpu-hal v30.0.2 (*)
      ├── windows-core v0.62.2
      │   ├── accesskit_windows v0.35.3
      │   │   └── accesskit_winit v0.34.3 (*)
      │   ├── fontique v0.12.0 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── iana-time-zone v0.1.65
      │   │   └── chrono v0.4.46 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   ├── windows v0.62.2
      │   │   ├── accesskit_windows v0.35.3 (*)
      │   │   ├── fontique v0.12.0 (*)
      │   │   ├── gpu-allocator v0.28.0 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── skia-safe v0.157.0 (*)
      │   │   ├── sysinfo v0.40.5
      │   │   │   ├── snm-app v2.0.4 (*)
      │   │   │   └── snm-fw v2.0.4 (*)
      │   │   ├── tauri-winrt-notification v0.8.1
      │   │   │   └── notify-rust v4.19.1
      │   │   │       └── snm-app v2.0.4 (*)
      │   │   └── wgpu-hal v30.0.2 (*)
      │   ├── windows-collections v0.3.2
      │   │   └── windows v0.62.2 (*)
      │   ├── windows-future v0.3.2
      │   │   └── windows v0.62.2 (*)
      │   └── windows-numerics v0.3.1
      │       └── windows v0.62.2 (*)
      ├── windows-future v0.3.2 (*)
      ├── windows-numerics v0.3.1 (*)
      ├── windows-result v0.4.1
      │   └── windows-core v0.62.2 (*)
      ├── windows-strings v0.5.1
      │   └── windows-core v0.62.2 (*)
      ├── windows-sys v0.61.2
      │   ├── dns-lookup v4.0.2
      │   │   └── snm-app v2.0.4 (*)
      │   ├── if-addrs v0.15.0
      │   │   └── mdns-sd v0.23.1
      │   │       └── snm-app v2.0.4 (*)
      │   ├── interprocess v2.4.11
      │   │   ├── snm-daemon v2.0.4 (*)
      │   │   └── snm-ipc v2.0.4
      │   │       ├── snm-app v2.0.4 (*)
      │   │       └── snm-daemon v2.0.4 (*)
      │   ├── mio v1.2.6
      │   │   ├── mdns-sd v0.23.1 (*)
      │   │   └── tokio v1.55.0
      │   │       ├── h2 v0.4.21
      │   │       │   └── hickory-net v0.26.4
      │   │       │       └── snm-dns v2.0.4
      │   │       │           └── snm-daemon v2.0.4 (*)
      │   │       ├── hickory-net v0.26.4 (*)
      │   │       ├── snm-dns v2.0.4 (*)
      │   │       ├── tokio-rustls v0.26.6
      │   │       │   └── hickory-net v0.26.4 (*)
      │   │       ├── tokio-util v0.7.20
      │   │       │   └── h2 v0.4.21 (*)
      │   │       └── wasm-bindgen-futures v0.4.80
      │   │           ├── rfd v0.18.0 (*)
      │   │           └── winit v0.30.13 (*)
      │   ├── muda v0.21.2
      │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   ├── muda v0.22.3
      │   │   └── tray-icon v0.28.0
      │   │       └── snm-app v2.0.4 (*)
      │   ├── rfd v0.18.0 (*)
      │   ├── socket-pktinfo v0.4.3
      │   │   └── mdns-sd v0.23.1 (*)
      │   ├── socket2 v0.6.7
      │   │   ├── dns-lookup v4.0.2 (*)
      │   │   ├── mdns-sd v0.23.1 (*)
      │   │   ├── snm-app v2.0.4 (*)
      │   │   ├── snm-daemon v2.0.4 (*)
      │   │   ├── snm-dns v2.0.4 (*)
      │   │   ├── socket-pktinfo v0.4.3 (*)
      │   │   └── tokio v1.55.0 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── tray-icon v0.28.0 (*)
      │   ├── uds_windows v1.2.1
      │   │   ├── zbus v5.19.3
      │   │   │   ├── accesskit_unix v0.24.2
      │   │   │   │   └── accesskit_winit v0.34.3 (*)
      │   │   │   ├── atspi-common v0.13.0
      │   │   │   │   ├── accesskit_atspi_common v0.21.2
      │   │   │   │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   │   ├── atspi v0.29.0
      │   │   │   │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   │   └── atspi-proxies v0.13.0
      │   │   │   │       └── atspi v0.29.0 (*)
      │   │   │   ├── atspi-proxies v0.13.0 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── ksni v0.3.9
      │   │   │       ├── i-slint-core v1.19.1 (*)
      │   │   │       ├── snm-app v2.0.4 (*)
      │   │   │       └── tray-icon v0.28.0 (*)
      │   │   └── zbus v6.12.0
      │   │       └── notify-rust v4.19.1 (*)
      │   ├── windows-service v0.8.1
      │   │   └── snm-daemon v2.0.4 (*)
      │   ├── winreg v0.56.0
      │   │   └── embed-resource v3.0.12
      │   │       └── (build) snm-app v2.0.4 (*)
      │   └── zbus v5.19.3 (*)
      ├── windows-threading v0.2.1
      │   └── windows-future v0.3.2 (*)
      └── windows-version v0.1.7
          └── tauri-winrt-notification v0.8.1 (*)
    ├ windows-link v0.100.0
      └── jni v0.22.5
          ├── android-activity v0.6.2
          │   └── winit v0.30.13
          │       ├── accesskit_winit v0.34.3
          │       │   └── i-slint-backend-winit v1.19.1
          │       │       ├── i-slint-backend-selector v1.19.1
          │       │       │   └── slint v1.19.1
          │       │       │       ├── snm-app v2.0.4
          │       │       │       └── snm-app-ui v2.0.4
          │       │       │           └── snm-app v2.0.4 (*)
          │       │       └── slint v1.19.1 (*)
          │       ├── glutin-winit v0.5.0
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       └── i-slint-backend-winit v1.19.1 (*)
          ├── hickory-net v0.26.4
          │   └── snm-dns v2.0.4
          │       └── snm-daemon v2.0.4
          ├── hickory-proto v0.26.4
          │   ├── hickory-net v0.26.4 (*)
          │   └── snm-dns v2.0.4 (*)
          ├── rustls-platform-verifier v0.7.1
          │   └── snm-daemon v2.0.4 (*)
          └── webbrowser v1.2.8
              ├── i-slint-backend-winit v1.19.1 (*)
              └── snm-app v2.0.4 (*)
    ├ windows-link v0.101.0
      ├── tokio v1.55.0
      │   ├── h2 v0.4.21
      │   │   └── hickory-net v0.26.4
      │   │       └── snm-dns v2.0.4
      │   │           └── snm-daemon v2.0.4
      │   ├── hickory-net v0.26.4 (*)
      │   ├── snm-dns v2.0.4 (*)
      │   ├── tokio-rustls v0.26.6
      │   │   └── hickory-net v0.26.4 (*)
      │   ├── tokio-util v0.7.20
      │   │   └── h2 v0.4.21 (*)
      │   └── wasm-bindgen-futures v0.4.80
      │       ├── rfd v0.18.0
      │       │   └── snm-app v2.0.4
      │       └── winit v0.30.13
      │           ├── accesskit_winit v0.34.3
      │           │   └── i-slint-backend-winit v1.19.1
      │           │       ├── i-slint-backend-selector v1.19.1
      │           │       │   └── slint v1.19.1
      │           │       │       ├── snm-app v2.0.4 (*)
      │           │       │       └── snm-app-ui v2.0.4
      │           │       │           └── snm-app v2.0.4 (*)
      │           │       └── slint v1.19.1 (*)
      │           ├── glutin-winit v0.5.0
      │           │   └── i-slint-backend-winit v1.19.1 (*)
      │           └── i-slint-backend-winit v1.19.1 (*)
      ├── windows-core v0.101.0
      │   ├── windows v0.101.0
      │   │   └── systemicons v0.9.13
      │   │       └── snm-app v2.0.4 (*)
      │   ├── windows-collections v0.101.0
      │   │   └── windows v0.101.0 (*)
      │   ├── windows-future v0.101.0
      │   │   └── windows v0.101.0 (*)
      │   ├── windows-numerics v0.101.0
      │   │   └── windows v0.101.0 (*)
      │   ├── windows-reference v0.101.0
      │   │   └── windows v0.101.0 (*)
      │   └── windows-time v0.101.0
      │       ├── windows v0.101.0 (*)
      │       └── windows-reference v0.101.0 (*)
      ├── windows-future v0.101.0 (*)
      ├── windows-result v0.101.0
      │   └── windows-core v0.101.0 (*)
      ├── windows-strings v0.101.0
      │   └── windows-core v0.101.0 (*)
      ├── windows-sys v0.101.0
      │   ├── async-io v2.7.0
      │   │   ├── async-process v2.6.0
      │   │   │   └── zbus v5.19.3
      │   │   │       ├── accesskit_unix v0.24.2
      │   │   │       │   └── accesskit_winit v0.34.3 (*)
      │   │   │       ├── atspi-common v0.13.0
      │   │   │       │   ├── accesskit_atspi_common v0.21.2
      │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │       │   ├── atspi v0.29.0
      │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │       │   └── atspi-proxies v0.13.0
      │   │   │       │       └── atspi v0.29.0 (*)
      │   │   │       ├── atspi-proxies v0.13.0 (*)
      │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │       └── ksni v0.3.9
      │   │   │           ├── i-slint-core v1.19.1
      │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │           │   │   └── slint v1.19.1 (*)
      │   │   │           │   ├── i-slint-renderer-skia v1.19.1
      │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │           │   ├── i-slint-renderer-software v1.19.1
      │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │           │   │   └── slint v1.19.1 (*)
      │   │   │           │   └── slint v1.19.1 (*)
      │   │   │           ├── snm-app v2.0.4 (*)
      │   │   │           └── tray-icon v0.28.0
      │   │   │               └── snm-app v2.0.4 (*)
      │   │   ├── async-signal v0.2.15
      │   │   │   └── async-process v2.6.0 (*)
      │   │   ├── ksni v0.3.9 (*)
      │   │   └── zbus v5.19.3 (*)
      │   ├── async-signal v0.2.15 (*)
      │   ├── dirs-sys v0.5.0
      │   │   └── dirs v7.0.0
      │   │       └── snm-app v2.0.4 (*)
      │   ├── polling v3.12.0
      │   │   ├── async-io v2.7.0 (*)
      │   │   ├── calloop v0.13.0
      │   │   │   ├── calloop-wayland-source v0.3.0
      │   │   │   │   └── smithay-client-toolkit v0.19.2
      │   │   │   │       ├── sctk-adwaita v0.10.1
      │   │   │   │       │   └── winit v0.30.13 (*)
      │   │   │   │       └── winit v0.30.13 (*)
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   └── winit v0.30.13 (*)
      │   │   └── calloop v0.14.5
      │   │       ├── calloop-wayland-source v0.4.2
      │   │       │   └── smithay-client-toolkit v0.20.0
      │   │       │       └── smithay-clipboard v0.7.3
      │   │       │           └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── smithay-client-toolkit v0.20.0 (*)
      │   ├── snm-app v2.0.4 (*)
      │   ├── snm-daemon v2.0.4 (*)
      │   ├── snm-fw v2.0.4
      │   │   ├── snm-app v2.0.4 (*)
      │   │   └── snm-daemon v2.0.4 (*)
      │   ├── zbus v6.12.0
      │   │   └── notify-rust v4.19.1
      │   │       └── snm-app v2.0.4 (*)
      │   ├── zip v9.10.1
      │   │   └── snm-app v2.0.4 (*)
      │   ├── zocket v0.3.0
      │   │   ├── zbus v6.12.0 (*)
      │   │   └── zruntime v0.3.1
      │   │       └── zbus v6.12.0 (*)
      │   └── zruntime v0.3.1 (*)
      └── windows-threading v0.101.0
          └── windows-future v0.101.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-numerics'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:593:1
    │
593 │ ╭ windows-numerics 0.3.1 registry+https://github.com/rust-lang/crates.io-index
594 │ │ windows-numerics 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-numerics v0.3.1
      └── windows v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── fontique v0.12.0
          │   ├── i-slint-common v1.19.1
          │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-compiler v1.19.1
          │   │   │   └── slint-macros v1.19.1
          │   │   │       └── slint v1.19.1 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── parley v0.12.0
          │   │   └── i-slint-core v1.19.1 (*)
          │   └── parley_engine v0.12.0
          │       └── parley v0.12.0 (*)
          ├── gpu-allocator v0.28.0
          │   └── wgpu-hal v30.0.2
          │       ├── i-slint-renderer-skia v1.19.1 (*)
          │       ├── wgpu v30.0.2
          │       │   ├── i-slint-core v1.19.1 (*)
          │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │       ├── wgpu-core v30.0.2
          │       │   └── wgpu v30.0.2 (*)
          │       ├── wgpu-core-deps-apple v30.0.2
          │       │   └── wgpu-core v30.0.2 (*)
          │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │           └── wgpu-core v30.0.2 (*)
          ├── i-slint-backend-winit v1.19.1 (*)
          ├── i-slint-core v1.19.1 (*)
          ├── i-slint-renderer-skia v1.19.1 (*)
          ├── skia-safe v0.157.0
          │   └── i-slint-renderer-skia v1.19.1 (*)
          ├── sysinfo v0.40.5
          │   ├── snm-app v2.0.4 (*)
          │   └── snm-fw v2.0.4
          │       ├── snm-app v2.0.4 (*)
          │       └── snm-daemon v2.0.4
          ├── tauri-winrt-notification v0.8.1
          │   └── notify-rust v4.19.1
          │       └── snm-app v2.0.4 (*)
          └── wgpu-hal v30.0.2 (*)
    ├ windows-numerics v0.101.0
      └── windows v0.101.0
          └── systemicons v0.9.13
              └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'windows-result'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:596:1
    │
596 │ ╭ windows-result 0.4.1 registry+https://github.com/rust-lang/crates.io-index
597 │ │ windows-result 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-result v0.4.1
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── fontique v0.12.0
          │   ├── i-slint-common v1.19.1
          │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-compiler v1.19.1
          │   │   │   └── slint-macros v1.19.1
          │   │   │       └── slint v1.19.1 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── parley v0.12.0
          │   │   └── i-slint-core v1.19.1 (*)
          │   └── parley_engine v0.12.0
          │       └── parley v0.12.0 (*)
          ├── i-slint-renderer-skia v1.19.1 (*)
          ├── iana-time-zone v0.1.65
          │   └── chrono v0.4.46
          │       └── i-slint-core v1.19.1 (*)
          ├── wgpu-hal v30.0.2
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu v30.0.2
          │   │   ├── i-slint-core v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu-core v30.0.2
          │   │   └── wgpu v30.0.2 (*)
          │   ├── wgpu-core-deps-apple v30.0.2
          │   │   └── wgpu-core v30.0.2 (*)
          │   └── wgpu-core-deps-windows-linux-android v30.0.2
          │       └── wgpu-core v30.0.2 (*)
          ├── windows v0.62.2
          │   ├── accesskit_windows v0.35.3 (*)
          │   ├── fontique v0.12.0 (*)
          │   ├── gpu-allocator v0.28.0
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-core v1.19.1 (*)
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── skia-safe v0.157.0
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── sysinfo v0.40.5
          │   │   ├── snm-app v2.0.4 (*)
          │   │   └── snm-fw v2.0.4
          │   │       ├── snm-app v2.0.4 (*)
          │   │       └── snm-daemon v2.0.4
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.1
          │   │       └── snm-app v2.0.4 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)
    ├ windows-result v0.101.0
      └── windows-core v0.101.0
          ├── windows v0.101.0
          │   └── systemicons v0.9.13
          │       └── snm-app v2.0.4
          ├── windows-collections v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-future v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-numerics v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-reference v0.101.0
          │   └── windows v0.101.0 (*)
          └── windows-time v0.101.0
              ├── windows v0.101.0 (*)
              └── windows-reference v0.101.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-strings'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:599:1
    │
599 │ ╭ windows-strings 0.5.1 registry+https://github.com/rust-lang/crates.io-index
600 │ │ windows-strings 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-strings v0.5.1
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── fontique v0.12.0
          │   ├── i-slint-common v1.19.1
          │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   ├── i-slint-compiler v1.19.1
          │   │   │   └── slint-macros v1.19.1
          │   │   │       └── slint v1.19.1 (*)
          │   │   ├── i-slint-core v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── slint v1.19.1 (*)
          │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
          │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   ├── i-slint-renderer-software v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── parley v0.12.0
          │   │   └── i-slint-core v1.19.1 (*)
          │   └── parley_engine v0.12.0
          │       └── parley v0.12.0 (*)
          ├── i-slint-renderer-skia v1.19.1 (*)
          ├── iana-time-zone v0.1.65
          │   └── chrono v0.4.46
          │       └── i-slint-core v1.19.1 (*)
          ├── wgpu-hal v30.0.2
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu v30.0.2
          │   │   ├── i-slint-core v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── wgpu-core v30.0.2
          │   │   └── wgpu v30.0.2 (*)
          │   ├── wgpu-core-deps-apple v30.0.2
          │   │   └── wgpu-core v30.0.2 (*)
          │   └── wgpu-core-deps-windows-linux-android v30.0.2
          │       └── wgpu-core v30.0.2 (*)
          ├── windows v0.62.2
          │   ├── accesskit_windows v0.35.3 (*)
          │   ├── fontique v0.12.0 (*)
          │   ├── gpu-allocator v0.28.0
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-core v1.19.1 (*)
          │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   ├── skia-safe v0.157.0
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── sysinfo v0.40.5
          │   │   ├── snm-app v2.0.4 (*)
          │   │   └── snm-fw v2.0.4
          │   │       ├── snm-app v2.0.4 (*)
          │   │       └── snm-daemon v2.0.4
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.1
          │   │       └── snm-app v2.0.4 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)
    ├ windows-strings v0.101.0
      └── windows-core v0.101.0
          ├── windows v0.101.0
          │   └── systemicons v0.9.13
          │       └── snm-app v2.0.4
          ├── windows-collections v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-future v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-numerics v0.101.0
          │   └── windows v0.101.0 (*)
          ├── windows-reference v0.101.0
          │   └── windows v0.101.0 (*)
          └── windows-time v0.101.0
              ├── windows v0.101.0 (*)
              └── windows-reference v0.101.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows-sys'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:601:1
    │
601 │ ╭ windows-sys 0.52.0 registry+https://github.com/rust-lang/crates.io-index
602 │ │ windows-sys 0.61.2 registry+https://github.com/rust-lang/crates.io-index
603 │ │ windows-sys 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-sys v0.52.0
      ├── arboard v3.7.0
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       ├── snm-app v2.0.4
      │   │   │       └── snm-app-ui v2.0.4
      │   │   │           └── snm-app v2.0.4 (*)
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v2.0.4 (*)
      ├── errno v0.3.15
      │   ├── libproc v0.15.0
      │   │   └── snm-fw v2.0.4
      │   │       ├── snm-app v2.0.4 (*)
      │   │       └── snm-daemon v2.0.4
      │   ├── rustix v0.38.44
      │   │   ├── calloop v0.13.0
      │   │   │   ├── calloop-wayland-source v0.3.0
      │   │   │   │   └── smithay-client-toolkit v0.19.2
      │   │   │   │       ├── sctk-adwaita v0.10.1
      │   │   │   │       │   └── winit v0.30.13
      │   │   │   │       │       ├── accesskit_winit v0.34.3
      │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       │       ├── glutin-winit v0.5.0
      │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       └── winit v0.30.13 (*)
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   └── winit v0.30.13 (*)
      │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   └── winit v0.30.13 (*)
      │   ├── rustix v1.1.7
      │   │   ├── async-io v2.7.0
      │   │   │   ├── async-process v2.6.0
      │   │   │   │   └── zbus v5.19.3
      │   │   │   │       ├── accesskit_unix v0.24.2
      │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
      │   │   │   │       ├── atspi-common v0.13.0
      │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
      │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   │       │   ├── atspi v0.29.0
      │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   │       │   └── atspi-proxies v0.13.0
      │   │   │   │       │       └── atspi v0.29.0 (*)
      │   │   │   │       ├── atspi-proxies v0.13.0 (*)
      │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       └── ksni v0.3.9
      │   │   │   │           ├── i-slint-core v1.19.1
      │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │           │   │   └── slint v1.19.1 (*)
      │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │           │   │   └── slint v1.19.1 (*)
      │   │   │   │           │   └── slint v1.19.1 (*)
      │   │   │   │           ├── snm-app v2.0.4 (*)
      │   │   │   │           └── tray-icon v0.28.0
      │   │   │   │               └── snm-app v2.0.4 (*)
      │   │   │   ├── async-signal v0.2.15
      │   │   │   │   └── async-process v2.6.0 (*)
      │   │   │   ├── ksni v0.3.9 (*)
      │   │   │   └── zbus v5.19.3 (*)
      │   │   ├── async-process v2.6.0 (*)
      │   │   ├── async-signal v0.2.15 (*)
      │   │   ├── calloop v0.14.5
      │   │   │   ├── calloop-wayland-source v0.4.2
      │   │   │   │   └── smithay-client-toolkit v0.20.0
      │   │   │   │       └── smithay-clipboard v0.7.3
      │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   ├── calloop-wayland-source v0.4.2 (*)
      │   │   ├── gethostname v1.1.0
      │   │   │   ├── x11rb v0.13.2
      │   │   │   │   ├── arboard v3.7.0 (*)
      │   │   │   │   ├── softbuffer v0.4.8
      │   │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   └── x11rb v0.14.0
      │   │   │       └── snm-app v2.0.4 (*)
      │   │   ├── nfq v0.2.6
      │   │   │   └── snm-daemon v2.0.4 (*)
      │   │   ├── polling v3.12.0
      │   │   │   ├── async-io v2.7.0 (*)
      │   │   │   ├── calloop v0.13.0 (*)
      │   │   │   └── calloop v0.14.5 (*)
      │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   ├── softbuffer v0.4.8 (*)
      │   │   ├── tempfile v3.27.0
      │   │   │   ├── proptest v1.12.0
      │   │   │   │   ├── (dev) snm-core v2.0.4
      │   │   │   │   │   ├── snm-app v2.0.4 (*)
      │   │   │   │   │   ├── snm-daemon v2.0.4 (*)
      │   │   │   │   │   ├── snm-dns v2.0.4
      │   │   │   │   │   │   └── snm-daemon v2.0.4 (*)
      │   │   │   │   │   ├── snm-fw v2.0.4 (*)
      │   │   │   │   │   └── snm-ipc v2.0.4
      │   │   │   │   │       ├── snm-app v2.0.4 (*)
      │   │   │   │   │       └── snm-daemon v2.0.4 (*)
      │   │   │   │   └── (dev) snm-daemon v2.0.4 (*)
      │   │   │   ├── rusty-fork v0.3.1
      │   │   │   │   └── proptest v1.12.0 (*)
      │   │   │   ├── snm-app v2.0.4 (*)
      │   │   │   ├── snm-fw v2.0.4 (*)
      │   │   │   └── uds_windows v1.2.1
      │   │   │       ├── zbus v5.19.3 (*)
      │   │   │       └── zbus v6.12.0
      │   │   │           └── notify-rust v4.19.1
      │   │   │               └── snm-app v2.0.4 (*)
      │   │   ├── wayland-backend v0.3.17
      │   │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   ├── calloop-wayland-source v0.4.2 (*)
      │   │   │   ├── rfd v0.18.0
      │   │   │   │   └── snm-app v2.0.4 (*)
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── smithay-clipboard v0.7.3 (*)
      │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   ├── wayland-client v0.31.15
      │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   │   ├── calloop-wayland-source v0.4.2 (*)
      │   │   │   │   ├── rfd v0.18.0 (*)
      │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   │   ├── wayland-cursor v0.31.14
      │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   ├── wayland-protocols v0.32.13
      │   │   │   │   │   ├── rfd v0.18.0 (*)
      │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
      │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
      │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
      │   │   │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
      │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   ├── wayland-csd-frame v0.3.0
      │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── wayland-protocols v0.32.13 (*)
      │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │   └── winit v0.30.13 (*)
      │   │   ├── wayland-client v0.31.15 (*)
      │   │   ├── wayland-cursor v0.31.14 (*)
      │   │   ├── x11rb v0.13.2 (*)
      │   │   ├── x11rb v0.14.0 (*)
      │   │   ├── xattr v1.7.0
      │   │   │   └── tar v0.4.47
      │   │   │       └── (build) skia-bindings v0.157.0
      │   │   │           └── skia-safe v0.157.0
      │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
      │   │   └── zbus v5.19.3 (*)
      │   └── signal-hook-registry v1.4.9
      │       ├── async-signal v0.2.15 (*)
      │       └── signal-hook v0.4.6
      │           └── snm-daemon v2.0.4 (*)
      ├── glutin v0.32.3
      │   ├── glutin-winit v0.5.0 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── i-slint-renderer-skia v1.19.1 (*)
      ├── glutin_egl_sys v0.7.1
      │   └── glutin v0.32.3 (*)
      ├── ring v0.17.14
      │   ├── rcgen v0.14.12
      │   │   └── snm-daemon v2.0.4 (*)
      │   ├── rustls v0.23.49
      │   │   ├── hickory-net v0.26.4
      │   │   │   └── snm-dns v2.0.4 (*)
      │   │   ├── rustls-platform-verifier v0.7.1
      │   │   │   └── snm-daemon v2.0.4 (*)
      │   │   ├── snm-app v2.0.4 (*)
      │   │   ├── snm-daemon v2.0.4 (*)
      │   │   ├── snm-dns v2.0.4 (*)
      │   │   ├── tokio-rustls v0.26.6
      │   │   │   └── hickory-net v0.26.4 (*)
      │   │   └── ureq v3.6.0
      │   │       └── snm-app v2.0.4 (*)
      │   └── rustls-webpki v0.103.17
      │       ├── rustls v0.23.49 (*)
      │       └── rustls-platform-verifier v0.7.1 (*)
      ├── rustix v0.38.44 (*)
      ├── rustix v1.1.7 (*)
      ├── rustls-platform-verifier v0.7.1 (*)
      ├── tempfile v3.27.0 (*)
      └── winit v0.30.13 (*)
    ├ windows-sys v0.61.2
      ├── dns-lookup v4.0.2
      │   └── snm-app v2.0.4
      ├── if-addrs v0.15.0
      │   └── mdns-sd v0.23.1
      │       └── snm-app v2.0.4 (*)
      ├── interprocess v2.4.11
      │   ├── snm-daemon v2.0.4
      │   └── snm-ipc v2.0.4
      │       ├── snm-app v2.0.4 (*)
      │       └── snm-daemon v2.0.4 (*)
      ├── mio v1.2.6
      │   ├── mdns-sd v0.23.1 (*)
      │   └── tokio v1.55.0
      │       ├── h2 v0.4.21
      │       │   └── hickory-net v0.26.4
      │       │       └── snm-dns v2.0.4
      │       │           └── snm-daemon v2.0.4 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── snm-dns v2.0.4 (*)
      │       ├── tokio-rustls v0.26.6
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── tokio-util v0.7.20
      │       │   └── h2 v0.4.21 (*)
      │       └── wasm-bindgen-futures v0.4.80
      │           ├── rfd v0.18.0
      │           │   └── snm-app v2.0.4 (*)
      │           └── winit v0.30.13
      │               ├── accesskit_winit v0.34.3
      │               │   └── i-slint-backend-winit v1.19.1
      │               │       ├── i-slint-backend-selector v1.19.1
      │               │       │   └── slint v1.19.1
      │               │       │       ├── snm-app v2.0.4 (*)
      │               │       │       └── snm-app-ui v2.0.4
      │               │       │           └── snm-app v2.0.4 (*)
      │               │       └── slint v1.19.1 (*)
      │               ├── glutin-winit v0.5.0
      │               │   └── i-slint-backend-winit v1.19.1 (*)
      │               └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.21.2
      │   └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.22.3
      │   └── tray-icon v0.28.0
      │       └── snm-app v2.0.4 (*)
      ├── rfd v0.18.0 (*)
      ├── socket-pktinfo v0.4.3
      │   └── mdns-sd v0.23.1 (*)
      ├── socket2 v0.6.7
      │   ├── dns-lookup v4.0.2 (*)
      │   ├── mdns-sd v0.23.1 (*)
      │   ├── snm-app v2.0.4 (*)
      │   ├── snm-daemon v2.0.4 (*)
      │   ├── snm-dns v2.0.4 (*)
      │   ├── socket-pktinfo v0.4.3 (*)
      │   └── tokio v1.55.0 (*)
      ├── softbuffer v0.4.8
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── i-slint-renderer-skia v1.19.1
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── tray-icon v0.28.0 (*)
      ├── uds_windows v1.2.1
      │   ├── zbus v5.19.3
      │   │   ├── accesskit_unix v0.24.2
      │   │   │   └── accesskit_winit v0.34.3 (*)
      │   │   ├── atspi-common v0.13.0
      │   │   │   ├── accesskit_atspi_common v0.21.2
      │   │   │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   ├── atspi v0.29.0
      │   │   │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   └── atspi-proxies v0.13.0
      │   │   │       └── atspi v0.29.0 (*)
      │   │   ├── atspi-proxies v0.13.0 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── ksni v0.3.9
      │   │       ├── i-slint-core v1.19.1
      │   │       │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   ├── i-slint-renderer-femtovg v1.19.1
      │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   └── slint v1.19.1 (*)
      │   │       │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │       │   ├── i-slint-renderer-software v1.19.1
      │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   └── slint v1.19.1 (*)
      │   │       │   └── slint v1.19.1 (*)
      │   │       ├── snm-app v2.0.4 (*)
      │   │       └── tray-icon v0.28.0 (*)
      │   └── zbus v6.12.0
      │       └── notify-rust v4.19.1
      │           └── snm-app v2.0.4 (*)
      ├── windows-service v0.8.1
      │   └── snm-daemon v2.0.4 (*)
      ├── winreg v0.56.0
      │   └── embed-resource v3.0.12
      │       └── (build) snm-app v2.0.4 (*)
      └── zbus v5.19.3 (*)
    ├ windows-sys v0.101.0
      ├── async-io v2.7.0
      │   ├── async-process v2.6.0
      │   │   └── zbus v5.19.3
      │   │       ├── accesskit_unix v0.24.2
      │   │       │   └── accesskit_winit v0.34.3
      │   │       │       └── i-slint-backend-winit v1.19.1
      │   │       │           ├── i-slint-backend-selector v1.19.1
      │   │       │           │   └── slint v1.19.1
      │   │       │           │       ├── snm-app v2.0.4
      │   │       │           │       └── snm-app-ui v2.0.4
      │   │       │           │           └── snm-app v2.0.4 (*)
      │   │       │           └── slint v1.19.1 (*)
      │   │       ├── atspi-common v0.13.0
      │   │       │   ├── accesskit_atspi_common v0.21.2
      │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │       │   ├── atspi v0.29.0
      │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │       │   └── atspi-proxies v0.13.0
      │   │       │       └── atspi v0.29.0 (*)
      │   │       ├── atspi-proxies v0.13.0 (*)
      │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │       └── ksni v0.3.9
      │   │           ├── i-slint-core v1.19.1
      │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-femtovg v1.19.1
      │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │           │   │   └── slint v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-skia v1.19.1
      │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │           │   ├── i-slint-renderer-software v1.19.1
      │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │           │   │   └── slint v1.19.1 (*)
      │   │           │   └── slint v1.19.1 (*)
      │   │           ├── snm-app v2.0.4 (*)
      │   │           └── tray-icon v0.28.0
      │   │               └── snm-app v2.0.4 (*)
      │   ├── async-signal v0.2.15
      │   │   └── async-process v2.6.0 (*)
      │   ├── ksni v0.3.9 (*)
      │   └── zbus v5.19.3 (*)
      ├── async-signal v0.2.15 (*)
      ├── dirs-sys v0.5.0
      │   └── dirs v7.0.0
      │       └── snm-app v2.0.4 (*)
      ├── polling v3.12.0
      │   ├── async-io v2.7.0 (*)
      │   ├── calloop v0.13.0
      │   │   ├── calloop-wayland-source v0.3.0
      │   │   │   └── smithay-client-toolkit v0.19.2
      │   │   │       ├── sctk-adwaita v0.10.1
      │   │   │       │   └── winit v0.30.13
      │   │   │       │       ├── accesskit_winit v0.34.3 (*)
      │   │   │       │       ├── glutin-winit v0.5.0
      │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       └── winit v0.30.13 (*)
      │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   └── winit v0.30.13 (*)
      │   └── calloop v0.14.5
      │       ├── calloop-wayland-source v0.4.2
      │       │   └── smithay-client-toolkit v0.20.0
      │       │       └── smithay-clipboard v0.7.3
      │       │           └── i-slint-backend-winit v1.19.1 (*)
      │       └── smithay-client-toolkit v0.20.0 (*)
      ├── snm-app v2.0.4 (*)
      ├── snm-daemon v2.0.4
      ├── snm-fw v2.0.4
      │   ├── snm-app v2.0.4 (*)
      │   └── snm-daemon v2.0.4 (*)
      ├── zbus v6.12.0
      │   └── notify-rust v4.19.1
      │       └── snm-app v2.0.4 (*)
      ├── zip v9.10.1
      │   └── snm-app v2.0.4 (*)
      ├── zocket v0.3.0
      │   ├── zbus v6.12.0 (*)
      │   └── zruntime v0.3.1
      │       └── zbus v6.12.0 (*)
      └── zruntime v0.3.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-threading'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:605:1
    │
605 │ ╭ windows-threading 0.2.1 registry+https://github.com/rust-lang/crates.io-index
606 │ │ windows-threading 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ windows-threading v0.2.1
      └── windows-future v0.3.2
          └── windows v0.62.2
              ├── accesskit_windows v0.35.3
              │   └── accesskit_winit v0.34.3
              │       └── i-slint-backend-winit v1.19.1
              │           ├── i-slint-backend-selector v1.19.1
              │           │   └── slint v1.19.1
              │           │       ├── snm-app v2.0.4
              │           │       └── snm-app-ui v2.0.4
              │           │           └── snm-app v2.0.4 (*)
              │           └── slint v1.19.1 (*)
              ├── fontique v0.12.0
              │   ├── i-slint-common v1.19.1
              │   │   ├── (build) i-slint-backend-selector v1.19.1 (*)
              │   │   ├── i-slint-backend-winit v1.19.1 (*)
              │   │   ├── i-slint-compiler v1.19.1
              │   │   │   └── slint-macros v1.19.1
              │   │   │       └── slint v1.19.1 (*)
              │   │   ├── i-slint-core v1.19.1
              │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
              │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
              │   │   │   ├── i-slint-renderer-femtovg v1.19.1
              │   │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
              │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
              │   │   │   │   └── slint v1.19.1 (*)
              │   │   │   ├── i-slint-renderer-skia v1.19.1
              │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
              │   │   │   ├── i-slint-renderer-software v1.19.1
              │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
              │   │   │   │   └── slint v1.19.1 (*)
              │   │   │   └── slint v1.19.1 (*)
              │   │   ├── i-slint-renderer-femtovg v1.19.1 (*)
              │   │   ├── i-slint-renderer-skia v1.19.1 (*)
              │   │   ├── i-slint-renderer-software v1.19.1 (*)
              │   │   └── slint v1.19.1 (*)
              │   ├── parley v0.12.0
              │   │   └── i-slint-core v1.19.1 (*)
              │   └── parley_engine v0.12.0
              │       └── parley v0.12.0 (*)
              ├── gpu-allocator v0.28.0
              │   └── wgpu-hal v30.0.2
              │       ├── i-slint-renderer-skia v1.19.1 (*)
              │       ├── wgpu v30.0.2
              │       │   ├── i-slint-core v1.19.1 (*)
              │       │   └── i-slint-renderer-skia v1.19.1 (*)
              │       ├── wgpu-core v30.0.2
              │       │   └── wgpu v30.0.2 (*)
              │       ├── wgpu-core-deps-apple v30.0.2
              │       │   └── wgpu-core v30.0.2 (*)
              │       └── wgpu-core-deps-windows-linux-android v30.0.2
              │           └── wgpu-core v30.0.2 (*)
              ├── i-slint-backend-winit v1.19.1 (*)
              ├── i-slint-core v1.19.1 (*)
              ├── i-slint-renderer-skia v1.19.1 (*)
              ├── skia-safe v0.157.0
              │   └── i-slint-renderer-skia v1.19.1 (*)
              ├── sysinfo v0.40.5
              │   ├── snm-app v2.0.4 (*)
              │   └── snm-fw v2.0.4
              │       ├── snm-app v2.0.4 (*)
              │       └── snm-daemon v2.0.4
              ├── tauri-winrt-notification v0.8.1
              │   └── notify-rust v4.19.1
              │       └── snm-app v2.0.4 (*)
              └── wgpu-hal v30.0.2 (*)
    ├ windows-threading v0.101.0
      └── windows-future v0.101.0
          └── windows v0.101.0
              └── systemicons v0.9.13
                  └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'x11rb'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:623:1
    │
623 │ ╭ x11rb 0.13.2 registry+https://github.com/rust-lang/crates.io-index
624 │ │ x11rb 0.14.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ x11rb v0.13.2
      ├── arboard v3.7.0
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       ├── snm-app v2.0.4
      │   │   │       └── snm-app-ui v2.0.4
      │   │   │           └── snm-app v2.0.4 (*)
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v2.0.4 (*)
      ├── softbuffer v0.4.8
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── i-slint-renderer-skia v1.19.1
      │       └── i-slint-backend-winit v1.19.1 (*)
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3
          │   └── i-slint-backend-winit v1.19.1 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ x11rb v0.14.0
      └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'x11rb-protocol'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:625:1
    │
625 │ ╭ x11rb-protocol 0.13.2 registry+https://github.com/rust-lang/crates.io-index
626 │ │ x11rb-protocol 0.14.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ x11rb-protocol v0.13.2
      └── x11rb v0.13.2
          ├── arboard v3.7.0
          │   ├── i-slint-backend-winit v1.19.1
          │   │   ├── i-slint-backend-selector v1.19.1
          │   │   │   └── slint v1.19.1
          │   │   │       ├── snm-app v2.0.4
          │   │   │       └── snm-app-ui v2.0.4
          │   │   │           └── snm-app v2.0.4 (*)
          │   │   └── slint v1.19.1 (*)
          │   └── snm-app v2.0.4 (*)
          ├── softbuffer v0.4.8
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   └── i-slint-renderer-skia v1.19.1
          │       └── i-slint-backend-winit v1.19.1 (*)
          └── winit v0.30.13
              ├── accesskit_winit v0.34.3
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── glutin-winit v0.5.0
              │   └── i-slint-backend-winit v1.19.1 (*)
              └── i-slint-backend-winit v1.19.1 (*)
    ├ x11rb-protocol v0.14.0
      └── x11rb v0.14.0
          └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'zbus'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:639:1
    │
639 │ ╭ zbus 5.19.3 registry+https://github.com/rust-lang/crates.io-index
640 │ │ zbus 6.12.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ zbus v5.19.3
      ├── accesskit_unix v0.24.2
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       ├── snm-app v2.0.4
      │           │       └── snm-app-ui v2.0.4
      │           │           └── snm-app v2.0.4 (*)
      │           └── slint v1.19.1 (*)
      ├── atspi-common v0.13.0
      │   ├── accesskit_atspi_common v0.21.2
      │   │   └── accesskit_unix v0.24.2 (*)
      │   ├── atspi v0.29.0
      │   │   └── accesskit_unix v0.24.2 (*)
      │   └── atspi-proxies v0.13.0
      │       └── atspi v0.29.0 (*)
      ├── atspi-proxies v0.13.0 (*)
      ├── i-slint-backend-winit v1.19.1 (*)
      └── ksni v0.3.9
          ├── i-slint-core v1.19.1
          │   ├── i-slint-backend-selector v1.19.1 (*)
          │   ├── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   ├── i-slint-renderer-skia v1.19.1
          │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   ├── i-slint-renderer-software v1.19.1
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── slint v1.19.1 (*)
          │   └── slint v1.19.1 (*)
          ├── snm-app v2.0.4 (*)
          └── tray-icon v0.28.0
              └── snm-app v2.0.4 (*)
    ├ zbus v6.12.0
      └── notify-rust v4.19.1
          └── snm-app v2.0.4

warning[duplicate]: found 2 duplicate entries for crate 'zbus_macros'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:643:1
    │
643 │ ╭ zbus_macros 5.19.3 registry+https://github.com/rust-lang/crates.io-index
644 │ │ zbus_macros 6.12.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────┘ lock entries
    │
    ├ zbus_macros v5.19.3
      └── zbus v5.19.3
          ├── accesskit_unix v0.24.2
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       ├── snm-app v2.0.4
          │           │       └── snm-app-ui v2.0.4
          │           │           └── snm-app v2.0.4 (*)
          │           └── slint v1.19.1 (*)
          ├── atspi-common v0.13.0
          │   ├── accesskit_atspi_common v0.21.2
          │   │   └── accesskit_unix v0.24.2 (*)
          │   ├── atspi v0.29.0
          │   │   └── accesskit_unix v0.24.2 (*)
          │   └── atspi-proxies v0.13.0
          │       └── atspi v0.29.0 (*)
          ├── atspi-proxies v0.13.0 (*)
          ├── i-slint-backend-winit v1.19.1 (*)
          └── ksni v0.3.9
              ├── i-slint-core v1.19.1
              │   ├── i-slint-backend-selector v1.19.1 (*)
              │   ├── i-slint-backend-winit v1.19.1 (*)
              │   ├── i-slint-renderer-femtovg v1.19.1
              │   │   ├── i-slint-backend-selector v1.19.1 (*)
              │   │   ├── i-slint-backend-winit v1.19.1 (*)
              │   │   └── slint v1.19.1 (*)
              │   ├── i-slint-renderer-skia v1.19.1
              │   │   └── i-slint-backend-winit v1.19.1 (*)
              │   ├── i-slint-renderer-software v1.19.1
              │   │   ├── i-slint-backend-winit v1.19.1 (*)
              │   │   └── slint v1.19.1 (*)
              │   └── slint v1.19.1 (*)
              ├── snm-app v2.0.4 (*)
              └── tray-icon v0.28.0
                  └── snm-app v2.0.4 (*)
    ├ zbus_macros v6.12.0
      └── zbus v6.12.0
          └── notify-rust v4.19.1
              └── snm-app v2.0.4

advisories ok, bans ok, licenses ok, sources ok
rc=0
== local secret-pattern scan ==
no high-confidence secret patterns found
```
