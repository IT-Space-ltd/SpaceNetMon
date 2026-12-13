# Security gate

Date: 2026-12-13T02:04:24Z

- cargo audit with warnings denied
- cargo deny license/advisory/ban/source checks
- high-confidence committed-secret pattern scan
- memory/parallelism: .devin/run-capped.sh, sequential steps
- result: PASS

## Final-state notes

- cargo audit reports zero vulnerabilities and zero unsoundness; the only
  remaining advisories are transitive-only 'unmaintained' notices, each
  individually justified in .cargo/audit.toml (chrono, paste, pin-utils,
  bincode, ttf-parser, zvariant, zbus_names, zvariant_derive).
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
      Loaded 1641 security advisories (from /home/szefi/.cargo/advisory-db)
    Updating crates.io index
    Scanning Cargo.lock for vulnerabilities (716 crate dependencies)
rc=0
== cargo deny check ==
warning[duplicate]: found 2 duplicate entries for crate 'base64'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:42:1
   │  
42 │ ╭ base64 0.22.1 registry+https://github.com/rust-lang/crates.io-index
43 │ │ base64 0.23.1 registry+https://github.com/rust-lang/crates.io-index
   │ ╰───────────────────────────────────────────────────────────────────┘ lock entries
   │  
   ├ base64 v0.22.1
     └── ureq v2.12.1
         └── snm-app v0.1.0
   ├ base64 v0.23.1
     ├── pem v4.0.0
     │   └── rcgen v0.14.10
     │       └── snm-daemon v0.1.0
     └── usvg v0.49.0
         └── resvg v0.49.0
             ├── i-slint-common v1.19.1
             │   ├── (build) i-slint-backend-selector v1.19.1
             │   │   └── slint v1.19.1
             │   │       └── snm-app v0.1.0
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

warning[duplicate]: found 2 duplicate entries for crate 'bindgen'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:44:1
   │  
44 │ ╭ bindgen 0.72.1 registry+https://github.com/rust-lang/crates.io-index
45 │ │ bindgen 0.73.2 registry+https://github.com/rust-lang/crates.io-index
   │ ╰────────────────────────────────────────────────────────────────────┘ lock entries
   │  
   ├ bindgen v0.72.1
     └── (build) netstat2 v0.11.2
         ├── snm-app v0.1.0
         └── snm-daemon v0.1.0
   ├ bindgen v0.73.2
     └── (build) skia-bindings v0.157.0
         └── skia-safe v0.157.0
             └── i-slint-renderer-skia v1.19.1
                 └── i-slint-backend-winit v1.19.1
                     ├── i-slint-backend-selector v1.19.1
                     │   └── slint v1.19.1
                     │       └── snm-app v0.1.0
                     └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'bitflags'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:48:1
   │  
48 │ ╭ bitflags 1.3.2 registry+https://github.com/rust-lang/crates.io-index
49 │ │ bitflags 2.13.2 registry+https://github.com/rust-lang/crates.io-index
   │ ╰─────────────────────────────────────────────────────────────────────┘ lock entries
   │  
   ├ bitflags v1.3.2
     ├── core-graphics v0.23.2
     │   └── winit v0.30.13
     │       ├── accesskit_winit v0.34.3
     │       │   └── i-slint-backend-winit v1.19.1
     │       │       ├── i-slint-backend-selector v1.19.1
     │       │       │   └── slint v1.19.1
     │       │       │       └── snm-app v0.1.0
     │       │       └── slint v1.19.1 (*)
     │       ├── glutin-winit v0.5.0
     │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       └── i-slint-backend-winit v1.19.1 (*)
     ├── core-graphics-types v0.1.3
     │   └── core-graphics v0.23.2 (*)
     ├── netlink-packet-sock-diag v0.4.2
     │   ├── netstat2 v0.11.2
     │   │   ├── snm-app v0.1.0 (*)
     │   │   └── snm-daemon v0.1.0
     │   └── snm-daemon v0.1.0 (*)
     └── redox_syscall v0.4.1
         └── winit v0.30.13 (*)
   ├ bitflags v2.13.2
     ├── android-activity v0.6.1
     │   └── winit v0.30.13
     │       ├── accesskit_winit v0.34.3
     │       │   └── i-slint-backend-winit v1.19.1
     │       │       ├── i-slint-backend-selector v1.19.1
     │       │       │   └── slint v1.19.1
     │       │       │       └── snm-app v0.1.0
     │       │       └── slint v1.19.1 (*)
     │       ├── glutin-winit v0.5.0
     │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       └── i-slint-backend-winit v1.19.1 (*)
     ├── bindgen v0.72.1
     │   └── (build) netstat2 v0.11.2
     │       ├── snm-app v0.1.0 (*)
     │       └── snm-daemon v0.1.0
     ├── bindgen v0.73.2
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
     │   ├── calloop-wayland-source v0.4.1
     │   │   └── smithay-client-toolkit v0.20.0
     │   │       └── smithay-clipboard v0.7.3
     │   │           └── i-slint-backend-winit v1.19.1 (*)
     │   └── smithay-client-toolkit v0.20.0 (*)
     ├── cocoa v0.26.1
     │   └── systemicons v0.9.13
     │       └── snm-app v0.1.0 (*)
     ├── cocoa-foundation v0.2.1
     │   └── cocoa v0.26.1 (*)
     ├── core-graphics v0.24.0
     │   ├── cocoa v0.26.1 (*)
     │   └── snm-app v0.1.0 (*)
     ├── core-graphics-types v0.2.0
     │   ├── cocoa-foundation v0.2.1 (*)
     │   └── core-graphics v0.24.0 (*)
     ├── dispatch2 v0.3.1
     │   ├── glutin v0.32.3
     │   │   ├── glutin-winit v0.5.0 (*)
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── i-slint-renderer-skia v1.19.1 (*)
     │   └── rfd v0.18.0
     │       └── snm-app v0.1.0 (*)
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
     │   └── muda v0.22.2
     │       └── tray-icon v0.27.0
     │           └── snm-app v0.1.0 (*)
     ├── libredox v0.1.25
     │   ├── orbclient v0.3.55
     │   │   └── winit v0.30.13 (*)
     │   └── redox_users v0.5.3
     │       └── dirs-sys v0.5.0
     │           └── dirs v7.0.0
     │               └── snm-app v0.1.0 (*)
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
     │   ├── android-activity v0.6.1 (*)
     │   ├── softbuffer v0.4.8
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── i-slint-renderer-skia v1.19.1 (*)
     │   └── winit v0.30.13 (*)
     ├── netstat2 v0.11.2 (*)
     ├── nix v0.31.4
     │   └── zip v9.9.0
     │       └── snm-app v0.1.0 (*)
     ├── objc2-app-kit v0.2.2
     │   ├── accesskit_macos v0.27.3
     │   │   └── accesskit_winit v0.34.3 (*)
     │   └── winit v0.30.13 (*)
     ├── objc2-app-kit v0.3.2
     │   ├── arboard v3.6.1
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── snm-app v0.1.0 (*)
     │   ├── glutin v0.32.3 (*)
     │   ├── i-slint-backend-winit v1.19.1 (*)
     │   ├── i-slint-core v1.19.1 (*)
     │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.2 (*)
     │   ├── rfd v0.18.0 (*)
     │   ├── tray-icon v0.27.0 (*)
     │   └── webbrowser v1.2.8
     │       ├── i-slint-backend-winit v1.19.1 (*)
     │       └── snm-app v0.1.0 (*)
     ├── objc2-core-foundation v0.3.2
     │   ├── arboard v3.6.1 (*)
     │   ├── fontique v0.12.0
     │   │   ├── i-slint-common v1.19.1 (*)
     │   │   ├── parley v0.12.0 (*)
     │   │   └── parley_engine v0.12.0 (*)
     │   ├── glutin v0.32.3 (*)
     │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.2 (*)
     │   ├── objc2-app-kit v0.3.2 (*)
     │   ├── objc2-core-graphics v0.3.2
     │   │   ├── arboard v3.6.1 (*)
     │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   ├── objc2-quartz-core v0.3.2
     │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   │   ├── objc2-ui-kit v0.3.2
     │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   │   └── muda v0.22.2 (*)
     │   │   │   ├── raw-window-metal v1.1.0
     │   │   │   │   └── wgpu-hal v30.0.2 (*)
     │   │   │   ├── softbuffer v0.4.8 (*)
     │   │   │   └── wgpu-hal v30.0.2 (*)
     │   │   ├── softbuffer v0.4.8 (*)
     │   │   ├── tray-icon v0.27.0 (*)
     │   │   └── wgpu-hal v30.0.2 (*)
     │   ├── objc2-core-text v0.3.2
     │   │   └── fontique v0.12.0 (*)
     │   ├── objc2-foundation v0.3.2
     │   │   ├── arboard v3.6.1 (*)
     │   │   ├── fontique v0.12.0 (*)
     │   │   ├── glutin v0.32.3 (*)
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   ├── i-slint-core v1.19.1 (*)
     │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   ├── mac-notification-sys v0.6.15
     │   │   │   └── notify-rust v4.19.0
     │   │   │       └── snm-app v0.1.0 (*)
     │   │   ├── muda v0.21.2 (*)
     │   │   ├── muda v0.22.2 (*)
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
     │   │   ├── tray-icon v0.27.0 (*)
     │   │   ├── webbrowser v1.2.8 (*)
     │   │   └── wgpu-hal v30.0.2 (*)
     │   ├── objc2-io-kit v0.3.2
     │   │   └── sysinfo v0.40.5
     │   │       └── snm-app v0.1.0 (*)
     │   ├── objc2-quartz-core v0.3.2 (*)
     │   ├── objc2-ui-kit v0.3.2 (*)
     │   ├── raw-window-metal v1.1.0 (*)
     │   ├── rfd v0.18.0 (*)
     │   ├── softbuffer v0.4.8 (*)
     │   ├── sysinfo v0.40.5 (*)
     │   ├── tray-icon v0.27.0 (*)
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
     │   │   ├── arboard v3.6.1 (*)
     │   │   ├── i-slint-core v1.19.1 (*)
     │   │   └── systemicons v0.9.13 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.2 (*)
     │   ├── tiny-skia v0.12.0
     │   │   └── resvg v0.49.0 (*)
     │   └── tray-icon v0.27.0 (*)
     ├── pulldown-cmark v0.13.6
     │   └── i-slint-common v1.19.1 (*)
     ├── redox_syscall v0.5.18
     │   ├── parking_lot_core v0.9.12
     │   │   └── parking_lot v0.12.5
     │   │       ├── arboard v3.6.1 (*)
     │   │       ├── wgpu-core v30.0.2 (*)
     │   │       └── wgpu-hal v30.0.2 (*)
     │   └── softbuffer v0.4.8 (*)
     ├── redox_syscall v0.9.5
     │   └── libredox v0.1.25 (*)
     ├── rusqlite v0.43.0
     │   └── snm-app v0.1.0 (*)
     ├── rustix v0.38.44
     │   ├── calloop v0.13.0 (*)
     │   ├── calloop-wayland-source v0.3.0 (*)
     │   ├── smithay-client-toolkit v0.19.2 (*)
     │   └── winit v0.30.13 (*)
     ├── rustix v1.1.6
     │   ├── async-io v2.6.0
     │   │   ├── async-process v2.6.0
     │   │   │   └── zbus v5.19.0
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
     │   │   │           └── snm-app v0.1.0 (*)
     │   │   ├── async-signal v0.2.15
     │   │   │   └── async-process v2.6.0 (*)
     │   │   ├── ksni v0.3.9 (*)
     │   │   └── zbus v5.19.0 (*)
     │   ├── async-process v2.6.0 (*)
     │   ├── async-signal v0.2.15 (*)
     │   ├── calloop v0.14.5 (*)
     │   ├── calloop-wayland-source v0.4.1 (*)
     │   ├── gethostname v1.1.0
     │   │   └── x11rb v0.13.2
     │   │       ├── arboard v3.6.1 (*)
     │   │       ├── snm-app v0.1.0 (*)
     │   │       ├── softbuffer v0.4.8 (*)
     │   │       └── winit v0.30.13 (*)
     │   ├── nfq v0.2.6
     │   │   └── snm-daemon v0.1.0 (*)
     │   ├── polling v3.12.0
     │   │   ├── async-io v2.6.0 (*)
     │   │   ├── calloop v0.13.0 (*)
     │   │   └── calloop v0.14.5 (*)
     │   ├── smithay-client-toolkit v0.20.0 (*)
     │   ├── softbuffer v0.4.8 (*)
     │   ├── tempfile v3.27.0
     │   │   ├── snm-fw v0.1.0
     │   │   │   ├── snm-app v0.1.0 (*)
     │   │   │   └── snm-daemon v0.1.0 (*)
     │   │   └── uds_windows v1.2.1
     │   │       ├── zbus v5.19.0 (*)
     │   │       └── zbus v6.6.0
     │   │           └── notify-rust v4.19.0 (*)
     │   ├── wayland-backend v0.3.17
     │   │   ├── calloop-wayland-source v0.3.0 (*)
     │   │   ├── calloop-wayland-source v0.4.1 (*)
     │   │   ├── rfd v0.18.0 (*)
     │   │   ├── smithay-client-toolkit v0.19.2 (*)
     │   │   ├── smithay-client-toolkit v0.20.0 (*)
     │   │   ├── smithay-clipboard v0.7.3 (*)
     │   │   ├── softbuffer v0.4.8 (*)
     │   │   ├── wayland-client v0.31.15
     │   │   │   ├── calloop-wayland-source v0.3.0 (*)
     │   │   │   ├── calloop-wayland-source v0.4.1 (*)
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
     │   ├── xattr v1.7.0
     │   │   └── tar v0.4.46
     │   │       └── (build) skia-bindings v0.157.0 (*)
     │   ├── zbus v5.19.0 (*)
     │   ├── zbus v6.6.0 (*)
     │   └── zruntime v0.2.4
     │       └── zbus v6.6.0 (*)
     ├── security-framework v3.7.0
     │   ├── rustls-native-certs v0.8.5
     │   │   └── rustls-platform-verifier v0.7.1
     │   │       └── snm-daemon v0.1.0 (*)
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
     │   └── snm-daemon v0.1.0 (*)
     ├── winit v0.30.13 (*)
     ├── xkbcommon-dl v0.4.2
     │   └── winit v0.30.13 (*)
     └── zbus v6.6.0 (*)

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
     │   │           │       └── snm-app v0.1.0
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
     │   │   │       │       └── snm-app v0.1.0
     │   │   │       └── slint v1.19.1 (*)
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── i-slint-renderer-skia v1.19.1
     │   │       └── i-slint-backend-winit v1.19.1 (*)
     │   └── rfd v0.18.0
     │       └── snm-app v0.1.0 (*)
     ├── i-slint-backend-winit v1.19.1 (*)
     ├── muda v0.22.2
     │   └── tray-icon v0.27.0
     │       └── snm-app v0.1.0 (*)
     ├── objc2-app-kit v0.3.2
     │   ├── arboard v3.6.1
     │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   └── snm-app v0.1.0 (*)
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
     │   ├── muda v0.22.2 (*)
     │   ├── rfd v0.18.0 (*)
     │   ├── tray-icon v0.27.0 (*)
     │   └── webbrowser v1.2.8
     │       ├── i-slint-backend-winit v1.19.1 (*)
     │       └── snm-app v0.1.0 (*)
     ├── objc2-foundation v0.3.2
     │   ├── arboard v3.6.1 (*)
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
     │   ├── mac-notification-sys v0.6.15
     │   │   └── notify-rust v4.19.0
     │   │       └── snm-app v0.1.0 (*)
     │   ├── muda v0.21.2 (*)
     │   ├── muda v0.22.2 (*)
     │   ├── objc2-app-kit v0.3.2 (*)
     │   ├── objc2-metal v0.3.2
     │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   ├── objc2-quartz-core v0.3.2
     │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
     │   │   │   ├── objc2-app-kit v0.3.2 (*)
     │   │   │   ├── objc2-ui-kit v0.3.2
     │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
     │   │   │   │   └── muda v0.22.2 (*)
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
     │   ├── tray-icon v0.27.0 (*)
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
     │       │       │       │       └── snm-app v0.1.0
     │       │       │       └── slint v1.19.1 (*)
     │       │       ├── glutin-winit v0.5.0
     │       │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       │       └── i-slint-backend-winit v1.19.1 (*)
     │       └── winit v0.30.13 (*)
     ├── smithay-client-toolkit v0.19.2 (*)
     └── winit v0.30.13 (*)
   ├ calloop v0.14.5
     ├── calloop-wayland-source v0.4.1
     │   └── smithay-client-toolkit v0.20.0
     │       └── smithay-clipboard v0.7.3
     │           └── i-slint-backend-winit v1.19.1
     │               ├── i-slint-backend-selector v1.19.1
     │               │   └── slint v1.19.1
     │               │       └── snm-app v0.1.0
     │               └── slint v1.19.1 (*)
     └── smithay-client-toolkit v0.20.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'calloop-wayland-source'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:64:1
   │  
64 │ ╭ calloop-wayland-source 0.3.0 registry+https://github.com/rust-lang/crates.io-index
65 │ │ calloop-wayland-source 0.4.1 registry+https://github.com/rust-lang/crates.io-index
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
         │       │       │       └── snm-app v0.1.0
         │       │       └── slint v1.19.1 (*)
         │       ├── glutin-winit v0.5.0
         │       │   └── i-slint-backend-winit v1.19.1 (*)
         │       └── i-slint-backend-winit v1.19.1 (*)
         └── winit v0.30.13 (*)
   ├ calloop-wayland-source v0.4.1
     └── smithay-client-toolkit v0.20.0
         └── smithay-clipboard v0.7.3
             └── i-slint-backend-winit v1.19.1
                 ├── i-slint-backend-selector v1.19.1
                 │   └── slint v1.19.1
                 │       └── snm-app v0.1.0
                 └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'core-foundation'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:86:1
   │  
86 │ ╭ core-foundation 0.9.4 registry+https://github.com/rust-lang/crates.io-index
87 │ │ core-foundation 0.10.1 registry+https://github.com/rust-lang/crates.io-index
   │ ╰────────────────────────────────────────────────────────────────────────────┘ lock entries
   │  
   ├ core-foundation v0.9.4
     ├── core-graphics v0.23.2
     │   └── winit v0.30.13
     │       ├── accesskit_winit v0.34.3
     │       │   └── i-slint-backend-winit v1.19.1
     │       │       ├── i-slint-backend-selector v1.19.1
     │       │       │   └── slint v1.19.1
     │       │       │       └── snm-app v0.1.0
     │       │       └── slint v1.19.1 (*)
     │       ├── glutin-winit v0.5.0
     │       │   └── i-slint-backend-winit v1.19.1 (*)
     │       └── i-slint-backend-winit v1.19.1 (*)
     ├── core-graphics-types v0.1.3
     │   └── core-graphics v0.23.2 (*)
     └── winit v0.30.13 (*)
   ├ core-foundation v0.10.1
     ├── cocoa v0.26.1
     │   └── systemicons v0.9.13
     │       └── snm-app v0.1.0
     ├── cocoa-foundation v0.2.1
     │   └── cocoa v0.26.1 (*)
     ├── core-graphics v0.24.0
     │   ├── cocoa v0.26.1 (*)
     │   └── snm-app v0.1.0 (*)
     ├── core-graphics-types v0.2.0
     │   ├── cocoa-foundation v0.2.1 (*)
     │   └── core-graphics v0.24.0 (*)
     ├── rustls-platform-verifier v0.7.1
     │   └── snm-daemon v0.1.0
     └── security-framework v3.7.0
         ├── rustls-native-certs v0.8.5
         │   └── rustls-platform-verifier v0.7.1 (*)
         └── rustls-platform-verifier v0.7.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'core-graphics'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:89:1
   │  
89 │ ╭ core-graphics 0.23.2 registry+https://github.com/rust-lang/crates.io-index
90 │ │ core-graphics 0.24.0 registry+https://github.com/rust-lang/crates.io-index
   │ ╰──────────────────────────────────────────────────────────────────────────┘ lock entries
   │  
   ├ core-graphics v0.23.2
     └── winit v0.30.13
         ├── accesskit_winit v0.34.3
         │   └── i-slint-backend-winit v1.19.1
         │       ├── i-slint-backend-selector v1.19.1
         │       │   └── slint v1.19.1
         │       │       └── snm-app v0.1.0
         │       └── slint v1.19.1 (*)
         ├── glutin-winit v0.5.0
         │   └── i-slint-backend-winit v1.19.1 (*)
         └── i-slint-backend-winit v1.19.1 (*)
   ├ core-graphics v0.24.0
     ├── cocoa v0.26.1
     │   └── systemicons v0.9.13
     │       └── snm-app v0.1.0
     └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'core-graphics-types'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:91:1
   │  
91 │ ╭ core-graphics-types 0.1.3 registry+https://github.com/rust-lang/crates.io-index
92 │ │ core-graphics-types 0.2.0 registry+https://github.com/rust-lang/crates.io-index
   │ ╰───────────────────────────────────────────────────────────────────────────────┘ lock entries
   │  
   ├ core-graphics-types v0.1.3
     └── core-graphics v0.23.2
         └── winit v0.30.13
             ├── accesskit_winit v0.34.3
             │   └── i-slint-backend-winit v1.19.1
             │       ├── i-slint-backend-selector v1.19.1
             │       │   └── slint v1.19.1
             │       │       └── snm-app v0.1.0
             │       └── slint v1.19.1 (*)
             ├── glutin-winit v0.5.0
             │   └── i-slint-backend-winit v1.19.1 (*)
             └── i-slint-backend-winit v1.19.1 (*)
   ├ core-graphics-types v0.2.0
     ├── cocoa-foundation v0.2.1
     │   └── cocoa v0.26.1
     │       └── systemicons v0.9.13
     │           └── snm-app v0.1.0
     └── core-graphics v0.24.0
         ├── cocoa v0.26.1 (*)
         └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'cpufeatures'
   ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:94:1
   │  
94 │ ╭ cpufeatures 0.2.17 registry+https://github.com/rust-lang/crates.io-index
95 │ │ cpufeatures 0.3.2 registry+https://github.com/rust-lang/crates.io-index
   │ ╰───────────────────────────────────────────────────────────────────────┘ lock entries
   │  
   ├ cpufeatures v0.2.17
     └── sha2 v0.10.9
         ├── snm-app v0.1.0
         ├── snm-daemon v0.1.0
         └── snm-fw v0.1.0
             ├── snm-app v0.1.0 (*)
             └── snm-daemon v0.1.0 (*)
   ├ cpufeatures v0.3.2
     └── chacha20 v0.10.2
         └── rand v0.10.5
             ├── hickory-net v0.26.4
             │   └── snm-dns v0.1.0
             │       └── snm-daemon v0.1.0
             └── hickory-proto v0.26.4
                 ├── hickory-net v0.26.4 (*)
                 └── snm-dns v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'getrandom'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:170:1
    │  
170 │ ╭ getrandom 0.2.17 registry+https://github.com/rust-lang/crates.io-index
171 │ │ getrandom 0.4.4 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ getrandom v0.2.17
      └── ring v0.17.14
          ├── rcgen v0.14.10
          │   └── snm-daemon v0.1.0
          ├── rustls v0.23.48
          │   ├── hickory-net v0.26.4
          │   │   └── snm-dns v0.1.0
          │   │       └── snm-daemon v0.1.0 (*)
          │   ├── rustls-platform-verifier v0.7.1
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── snm-daemon v0.1.0 (*)
          │   ├── snm-dns v0.1.0 (*)
          │   ├── tokio-rustls v0.26.6
          │   │   └── hickory-net v0.26.4 (*)
          │   └── ureq v2.12.1
          │       └── snm-app v0.1.0
          └── rustls-webpki v0.103.17
              ├── rustls v0.23.48 (*)
              └── rustls-platform-verifier v0.7.1 (*)
    ├ getrandom v0.4.4
      ├── ahash v0.8.16
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       └── snm-app v0.1.0
      │       │       └── slint v1.19.1 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── jobserver v0.1.35
      │   └── cc v1.13.0
      │       ├── (build) android-activity v0.6.1
      │       │   └── winit v0.30.13 (*)
      │       ├── embed-resource v3.0.12
      │       │   └── (build) snm-app v0.1.0 (*)
      │       ├── (build) iana-time-zone-haiku v0.1.2
      │       │   └── iana-time-zone v0.1.65
      │       │       └── chrono v0.4.45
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
      │       ├── (build) libsqlite3-sys v0.40.0
      │       │   └── rusqlite v0.43.0
      │       │       └── snm-app v0.1.0 (*)
      │       ├── (build) mac-notification-sys v0.6.15
      │       │   └── notify-rust v4.19.0
      │       │       └── snm-app v0.1.0 (*)
      │       ├── (build) ring v0.17.14
      │       │   ├── rcgen v0.14.10
      │       │   │   └── snm-daemon v0.1.0
      │       │   ├── rustls v0.23.48
      │       │   │   ├── hickory-net v0.26.4
      │       │   │   │   └── snm-dns v0.1.0
      │       │   │   │       └── snm-daemon v0.1.0 (*)
      │       │   │   ├── rustls-platform-verifier v0.7.1
      │       │   │   │   └── snm-daemon v0.1.0 (*)
      │       │   │   ├── snm-daemon v0.1.0 (*)
      │       │   │   ├── snm-dns v0.1.0 (*)
      │       │   │   ├── tokio-rustls v0.26.6
      │       │   │   │   └── hickory-net v0.26.4 (*)
      │       │   │   └── ureq v2.12.1
      │       │   │       └── snm-app v0.1.0 (*)
      │       │   └── rustls-webpki v0.103.17
      │       │       ├── rustls v0.23.48 (*)
      │       │       └── rustls-platform-verifier v0.7.1 (*)
      │       ├── (build) skia-bindings v0.157.0
      │       │   └── skia-safe v0.157.0
      │       │       └── i-slint-renderer-skia v1.19.1 (*)
      │       ├── (build) sqlite-wasm-rs v0.6.3
      │       │   └── rusqlite v0.43.0 (*)
      │       ├── (build) vswhom-sys v0.1.3
      │       │   └── vswhom v0.1.0
      │       │       └── embed-resource v3.0.12 (*)
      │       └── (build) wayland-backend v0.3.17
      │           ├── calloop-wayland-source v0.3.0
      │           │   └── smithay-client-toolkit v0.19.2
      │           │       ├── sctk-adwaita v0.10.1
      │           │       │   └── winit v0.30.13 (*)
      │           │       └── winit v0.30.13 (*)
      │           ├── calloop-wayland-source v0.4.1
      │           │   └── smithay-client-toolkit v0.20.0
      │           │       └── smithay-clipboard v0.7.3
      │           │           └── i-slint-backend-winit v1.19.1 (*)
      │           ├── rfd v0.18.0
      │           │   └── snm-app v0.1.0 (*)
      │           ├── smithay-client-toolkit v0.19.2 (*)
      │           ├── smithay-client-toolkit v0.20.0 (*)
      │           ├── smithay-clipboard v0.7.3 (*)
      │           ├── softbuffer v0.4.8
      │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   └── i-slint-renderer-skia v1.19.1 (*)
      │           ├── wayland-client v0.31.15
      │           │   ├── calloop-wayland-source v0.3.0 (*)
      │           │   ├── calloop-wayland-source v0.4.1 (*)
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
      │   └── hickory-proto v0.26.4
      │       ├── hickory-net v0.26.4 (*)
      │       └── snm-dns v0.1.0 (*)
      ├── tempfile v3.27.0
      │   ├── snm-fw v0.1.0
      │   │   ├── snm-app v0.1.0 (*)
      │   │   └── snm-daemon v0.1.0 (*)
      │   └── uds_windows v1.2.1
      │       ├── zbus v5.19.0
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
      │       │       └── snm-app v0.1.0 (*)
      │       └── zbus v6.6.0
      │           └── notify-rust v4.19.0 (*)
      ├── uuid v1.29.3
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
      │   ├── mac-notification-sys v0.6.15 (*)
      │   ├── zbus v5.19.0 (*)
      │   └── zbus v6.6.0 (*)
      └── zip v9.9.0
          └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'hashbrown'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:185:1
    │  
185 │ ╭ hashbrown 0.14.5 registry+https://github.com/rust-lang/crates.io-index
186 │ │ hashbrown 0.16.1 registry+https://github.com/rust-lang/crates.io-index
187 │ │ hashbrown 0.17.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ hashbrown v0.14.5
      └── rowan v0.17.0
          └── i-slint-compiler v1.19.1
              └── slint-macros v1.19.1
                  └── slint v1.19.1
                      └── snm-app v0.1.0
    ├ hashbrown v0.16.1
      ├── clru v0.6.3
      │   ├── i-slint-core v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       └── snm-app v0.1.0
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
      │   │               │       └── snm-app v0.1.0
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
      ├── hashlink v0.12.2
      │   └── rusqlite v0.43.0
      │       └── snm-app v0.1.0 (*)
      ├── indexmap v2.14.2
      │   ├── h2 v0.4.20
      │   │   └── hickory-net v0.26.4
      │   │       └── snm-dns v0.1.0
      │   │           └── snm-daemon v0.1.0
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
      │   ├── toml_edit v0.25.21+spec-1.1.0
      │   │   └── proc-macro-crate v3.5.0
      │   │       ├── num_enum_derive v0.7.6
      │   │       │   └── num_enum v0.7.6
      │   │       │       ├── android-activity v0.6.1
      │   │       │       │   └── winit v0.30.13
      │   │       │       │       ├── accesskit_winit v0.34.3 (*)
      │   │       │       │       ├── glutin-winit v0.5.0
      │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       ├── i-slint-compiler v1.19.1 (*)
      │   │       │       └── ndk v0.9.0
      │   │       │           ├── android-activity v0.6.1 (*)
      │   │       │           ├── softbuffer v0.4.8
      │   │       │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │           │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │       │           └── winit v0.30.13 (*)
      │   │       ├── zbus_macros v5.19.0
      │   │       │   └── zbus v5.19.0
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
      │   │       │           └── snm-app v0.1.0 (*)
      │   │       └── zvariant_derive v5.15.1
      │   │           └── zvariant v5.15.1
      │   │               ├── accesskit_atspi_common v0.21.2 (*)
      │   │               ├── atspi-common v0.13.0 (*)
      │   │               ├── zbus v5.19.0 (*)
      │   │               ├── zbus-lockstep v0.5.2
      │   │               │   ├── atspi-common v0.13.0 (*)
      │   │               │   └── zbus-lockstep-macros v0.5.2
      │   │               │       └── atspi-common v0.13.0 (*)
      │   │               ├── zbus-lockstep-macros v0.5.2 (*)
      │   │               ├── zbus_macros v5.19.0 (*)
      │   │               ├── zbus_names v4.3.5
      │   │               │   ├── atspi-common v0.13.0 (*)
      │   │               │   ├── zbus v5.19.0 (*)
      │   │               │   ├── zbus_macros v5.19.0 (*)
      │   │               │   └── zbus_xml v5.2.1
      │   │               │       ├── zbus-lockstep v0.5.2 (*)
      │   │               │       └── zbus-lockstep-macros v0.5.2 (*)
      │   │               └── zbus_xml v5.2.1 (*)
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── write-fonts v0.50.0
      │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   └── zip v9.9.0
      │       └── snm-app v0.1.0 (*)
      ├── naga v30.0.2 (*)
      ├── naga-types v30.0.2 (*)
      ├── parley v0.12.0 (*)
      ├── parley_engine v0.12.0 (*)
      ├── wgpu v30.0.2 (*)
      ├── wgpu-core v30.0.2 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'itertools'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:232:1
    │  
232 │ ╭ itertools 0.13.0 registry+https://github.com/rust-lang/crates.io-index
233 │ │ itertools 0.15.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ itertools v0.13.0
      └── bindgen v0.72.1
          └── (build) netstat2 v0.11.2
              ├── snm-app v0.1.0
              └── snm-daemon v0.1.0
    ├ itertools v0.15.0
      ├── femtovg v0.28.0
      │   └── i-slint-renderer-femtovg v1.19.1
      │       ├── i-slint-backend-selector v1.19.1
      │       │   └── slint v1.19.1
      │       │       └── snm-app v0.1.0
      │       ├── i-slint-backend-winit v1.19.1
      │       │   ├── i-slint-backend-selector v1.19.1 (*)
      │       │   └── slint v1.19.1 (*)
      │       └── slint v1.19.1 (*)
      ├── i-slint-backend-winit v1.19.1 (*)
      └── i-slint-compiler v1.19.1
          └── slint-macros v1.19.1
              └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'jni-sys'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:237:1
    │  
237 │ ╭ jni-sys 0.3.1 registry+https://github.com/rust-lang/crates.io-index
238 │ │ jni-sys 0.4.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ jni-sys v0.3.1
      ├── ndk v0.9.0
      │   ├── android-activity v0.6.1
      │   │   └── winit v0.30.13
      │   │       ├── accesskit_winit v0.34.3
      │   │       │   └── i-slint-backend-winit v1.19.1
      │   │       │       ├── i-slint-backend-selector v1.19.1
      │   │       │       │   └── slint v1.19.1
      │   │       │       │       └── snm-app v0.1.0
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
          ├── android-activity v0.6.1 (*)
          └── ndk v0.9.0 (*)
    ├ jni-sys v0.4.1
      ├── jni v0.22.4
      │   ├── android-activity v0.6.1
      │   │   └── winit v0.30.13
      │   │       ├── accesskit_winit v0.34.3
      │   │       │   └── i-slint-backend-winit v1.19.1
      │   │       │       ├── i-slint-backend-selector v1.19.1
      │   │       │       │   └── slint v1.19.1
      │   │       │       │       └── snm-app v0.1.0
      │   │       │       └── slint v1.19.1 (*)
      │   │       ├── glutin-winit v0.5.0
      │   │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   ├── hickory-net v0.26.4
      │   │   └── snm-dns v0.1.0
      │   │       └── snm-daemon v0.1.0
      │   ├── hickory-proto v0.26.4
      │   │   ├── hickory-net v0.26.4 (*)
      │   │   └── snm-dns v0.1.0 (*)
      │   ├── rustls-platform-verifier v0.7.1
      │   │   └── snm-daemon v0.1.0 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v0.1.0 (*)
      └── jni-sys v0.3.1
          ├── ndk v0.9.0
          │   ├── android-activity v0.6.1 (*)
          │   ├── softbuffer v0.4.8
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1
          │   │       └── i-slint-backend-winit v1.19.1 (*)
          │   └── winit v0.30.13 (*)
          └── ndk-sys v0.6.0+11769913
              ├── android-activity v0.6.1 (*)
              └── ndk v0.9.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'linux-raw-sys'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:252:1
    │  
252 │ ╭ linux-raw-sys 0.4.15 registry+https://github.com/rust-lang/crates.io-index
253 │ │ linux-raw-sys 0.12.1 registry+https://github.com/rust-lang/crates.io-index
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
          │   │       │       │       │       └── snm-app v0.1.0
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
      └── rustix v1.1.6
          ├── async-io v2.6.0
          │   ├── async-process v2.6.0
          │   │   └── zbus v5.19.0
          │   │       ├── accesskit_unix v0.24.2
          │   │       │   └── accesskit_winit v0.34.3
          │   │       │       └── i-slint-backend-winit v1.19.1
          │   │       │           ├── i-slint-backend-selector v1.19.1
          │   │       │           │   └── slint v1.19.1
          │   │       │           │       └── snm-app v0.1.0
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
          │   │           └── snm-app v0.1.0 (*)
          │   ├── async-signal v0.2.15
          │   │   └── async-process v2.6.0 (*)
          │   ├── ksni v0.3.9 (*)
          │   └── zbus v5.19.0 (*)
          ├── async-process v2.6.0 (*)
          ├── async-signal v0.2.15 (*)
          ├── calloop v0.14.5
          │   ├── calloop-wayland-source v0.4.1
          │   │   └── smithay-client-toolkit v0.20.0
          │   │       └── smithay-clipboard v0.7.3
          │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   └── smithay-client-toolkit v0.20.0 (*)
          ├── calloop-wayland-source v0.4.1 (*)
          ├── gethostname v1.1.0
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │       └── winit v0.30.13
          │           ├── accesskit_winit v0.34.3 (*)
          │           ├── glutin-winit v0.5.0
          │           │   └── i-slint-backend-winit v1.19.1 (*)
          │           └── i-slint-backend-winit v1.19.1 (*)
          ├── nfq v0.2.6
          │   └── snm-daemon v0.1.0
          ├── polling v3.12.0
          │   ├── async-io v2.6.0 (*)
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
          │   ├── snm-fw v0.1.0
          │   │   ├── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   └── uds_windows v1.2.1
          │       ├── zbus v5.19.0 (*)
          │       └── zbus v6.6.0
          │           └── notify-rust v4.19.0
          │               └── snm-app v0.1.0 (*)
          ├── wayland-backend v0.3.17
          │   ├── calloop-wayland-source v0.3.0 (*)
          │   ├── calloop-wayland-source v0.4.1 (*)
          │   ├── rfd v0.18.0
          │   │   └── snm-app v0.1.0 (*)
          │   ├── smithay-client-toolkit v0.19.2 (*)
          │   ├── smithay-client-toolkit v0.20.0 (*)
          │   ├── smithay-clipboard v0.7.3 (*)
          │   ├── softbuffer v0.4.8 (*)
          │   ├── wayland-client v0.31.15
          │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   ├── calloop-wayland-source v0.4.1 (*)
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
          ├── xattr v1.7.0
          │   └── tar v0.4.46
          │       └── (build) skia-bindings v0.157.0
          │           └── skia-safe v0.157.0
          │               └── i-slint-renderer-skia v1.19.1 (*)
          ├── zbus v5.19.0 (*)
          ├── zbus v6.6.0 (*)
          └── zruntime v0.2.4
              └── zbus v6.6.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'log'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:257:1
    │  
257 │ ╭ log 0.3.9 registry+https://github.com/rust-lang/crates.io-index
258 │ │ log 0.4.35 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ log v0.3.9
      └── hpack-patched v0.3.0
          └── snm-daemon v0.1.0
    ├ log v0.4.35
      ├── android-activity v0.6.1
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       └── snm-app v0.1.0
      │       │       └── slint v1.19.1 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── arboard v3.6.1
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── snm-app v0.1.0 (*)
      ├── bindgen v0.72.1
      │   └── (build) netstat2 v0.11.2
      │       ├── snm-app v0.1.0 (*)
      │       └── snm-daemon v0.1.0
      ├── bindgen v0.73.2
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
      │   └── chrono v0.4.45
      │       └── i-slint-core v1.19.1 (*)
      ├── jni v0.22.4
      │   ├── android-activity v0.6.1 (*)
      │   ├── hickory-net v0.26.4
      │   │   └── snm-dns v0.1.0
      │   │       └── snm-daemon v0.1.0 (*)
      │   ├── hickory-proto v0.26.4
      │   │   ├── hickory-net v0.26.4 (*)
      │   │   └── snm-dns v0.1.0 (*)
      │   ├── rustls-platform-verifier v0.7.1
      │   │   └── snm-daemon v0.1.0 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v0.1.0 (*)
      ├── log v0.3.9
      │   └── hpack-patched v0.3.0
      │       └── snm-daemon v0.1.0 (*)
      ├── mac-notification-sys v0.6.15
      │   └── notify-rust v4.19.0
      │       └── snm-app v0.1.0 (*)
      ├── mio v1.2.5
      │   ├── mdns-sd v0.13.11
      │   │   └── snm-app v0.1.0 (*)
      │   └── tokio v1.54.1
      │       ├── h2 v0.4.20
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── snm-dns v0.1.0 (*)
      │       ├── tokio-rustls v0.26.6
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── tokio-util v0.7.20
      │       │   └── h2 v0.4.20 (*)
      │       └── wasm-bindgen-futures v0.4.80
      │           ├── rfd v0.18.0
      │           │   └── snm-app v0.1.0 (*)
      │           └── winit v0.30.13 (*)
      ├── naga v30.0.2
      │   ├── wgpu-core v30.0.2 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── wgpu-naga-bridge v30.0.2
      │       ├── wgpu-core v30.0.2 (*)
      │       └── wgpu-hal v30.0.2 (*)
      ├── ndk v0.9.0
      │   ├── android-activity v0.6.1 (*)
      │   ├── softbuffer v0.4.8
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   └── winit v0.30.13 (*)
      ├── netlink-sys v0.8.8
      │   ├── netstat2 v0.11.2 (*)
      │   └── snm-daemon v0.1.0 (*)
      ├── notify-rust v4.19.0 (*)
      ├── resvg v0.49.0 (*)
      ├── rfd v0.18.0 (*)
      ├── rustls v0.23.48
      │   ├── hickory-net v0.26.4 (*)
      │   ├── rustls-platform-verifier v0.7.1 (*)
      │   ├── snm-daemon v0.1.0 (*)
      │   ├── snm-dns v0.1.0 (*)
      │   ├── tokio-rustls v0.26.6 (*)
      │   └── ureq v2.12.1
      │       └── snm-app v0.1.0 (*)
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
      ├── tracing v0.1.44
      │   ├── calloop v0.14.5
      │   │   ├── calloop-wayland-source v0.4.1
      │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   ├── h2 v0.4.20 (*)
      │   ├── hickory-net v0.26.4 (*)
      │   ├── hickory-proto v0.26.4 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── tiny-xlib v0.2.5
      │   │   └── softbuffer v0.4.8 (*)
      │   ├── winit v0.30.13 (*)
      │   └── zbus v5.19.0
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
      │           └── snm-app v0.1.0 (*)
      ├── ureq v2.12.1 (*)
      ├── usvg v0.49.0 (*)
      ├── wayland-sys v0.31.11
      │   ├── glutin v0.32.3 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   └── wayland-backend v0.3.17
      │       ├── calloop-wayland-source v0.3.0 (*)
      │       ├── calloop-wayland-source v0.4.1 (*)
      │       ├── rfd v0.18.0 (*)
      │       ├── smithay-client-toolkit v0.19.2 (*)
      │       ├── smithay-client-toolkit v0.20.0 (*)
      │       ├── smithay-clipboard v0.7.3 (*)
      │       ├── softbuffer v0.4.8 (*)
      │       ├── wayland-client v0.31.15
      │       │   ├── calloop-wayland-source v0.3.0 (*)
      │       │   ├── calloop-wayland-source v0.4.1 (*)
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
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:271:1
    │  
271 │ ╭ miniz_oxide 0.8.9 registry+https://github.com/rust-lang/crates.io-index
272 │ │ miniz_oxide 0.9.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ miniz_oxide v0.8.9
      └── png v0.18.1
          ├── image v0.25.10
          │   ├── arboard v3.6.1
          │   │   ├── i-slint-backend-winit v1.19.1
          │   │   │   ├── i-slint-backend-selector v1.19.1
          │   │   │   │   └── slint v1.19.1
          │   │   │   │       └── snm-app v0.1.0
          │   │   │   └── slint v1.19.1 (*)
          │   │   └── snm-app v0.1.0 (*)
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
          │       └── snm-app v0.1.0 (*)
          ├── muda v0.21.2
          │   └── i-slint-backend-winit v1.19.1 (*)
          ├── muda v0.22.2
          │   └── tray-icon v0.27.0
          │       └── snm-app v0.1.0 (*)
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
          └── tray-icon v0.27.0 (*)
    ├ miniz_oxide v0.9.1
      └── flate2 v1.1.11
          ├── png v0.18.1
          │   ├── image v0.25.10
          │   │   ├── arboard v3.6.1
          │   │   │   ├── i-slint-backend-winit v1.19.1
          │   │   │   │   ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │   └── slint v1.19.1
          │   │   │   │   │       └── snm-app v0.1.0
          │   │   │   │   └── slint v1.19.1 (*)
          │   │   │   └── snm-app v0.1.0 (*)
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
          │   │       └── snm-app v0.1.0 (*)
          │   ├── muda v0.21.2
          │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   ├── muda v0.22.2
          │   │   └── tray-icon v0.27.0
          │   │       └── snm-app v0.1.0 (*)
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
          │   └── tray-icon v0.27.0 (*)
          ├── (build) skia-bindings v0.157.0
          │   └── skia-safe v0.157.0
          │       └── i-slint-renderer-skia v1.19.1 (*)
          ├── snm-app v0.1.0 (*)
          ├── tiff v0.11.3
          │   └── image v0.25.10 (*)
          ├── ureq v2.12.1
          │   └── snm-app v0.1.0 (*)
          ├── usvg v0.49.0
          │   └── resvg v0.49.0 (*)
          └── zip v9.9.0
              └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'muda'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:275:1
    │  
275 │ ╭ muda 0.21.2 registry+https://github.com/rust-lang/crates.io-index
276 │ │ muda 0.22.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ muda v0.21.2
      └── i-slint-backend-winit v1.19.1
          ├── i-slint-backend-selector v1.19.1
          │   └── slint v1.19.1
          │       └── snm-app v0.1.0
          └── slint v1.19.1 (*)
    ├ muda v0.22.2
      └── tray-icon v0.27.0
          └── snm-app v0.1.0

warning[duplicate]: found 2 duplicate entries for crate 'objc2'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:300:1
    │  
300 │ ╭ objc2 0.5.3 registry+https://github.com/rust-lang/crates.io-index
301 │ │ objc2 0.6.5 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ objc2 v0.5.3
      ├── accesskit_ios v0.3.0
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       └── snm-app v0.1.0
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
      ├── arboard v3.6.1
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       └── snm-app v0.1.0
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v0.1.0 (*)
      ├── block2 v0.6.2
      │   ├── dispatch2 v0.3.1
      │   │   ├── glutin v0.32.3
      │   │   │   ├── glutin-winit v0.5.0
      │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── i-slint-renderer-skia v1.19.1
      │   │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   └── rfd v0.18.0
      │   │       └── snm-app v0.1.0 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── muda v0.22.2
      │   │   └── tray-icon v0.27.0
      │   │       └── snm-app v0.1.0 (*)
      │   ├── objc2-app-kit v0.3.2
      │   │   ├── arboard v3.6.1 (*)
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
      │   │   ├── muda v0.22.2 (*)
      │   │   ├── rfd v0.18.0 (*)
      │   │   ├── tray-icon v0.27.0 (*)
      │   │   └── webbrowser v1.2.8
      │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │       └── snm-app v0.1.0 (*)
      │   ├── objc2-foundation v0.3.2
      │   │   ├── arboard v3.6.1 (*)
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
      │   │   ├── mac-notification-sys v0.6.15
      │   │   │   └── notify-rust v4.19.0
      │   │   │       └── snm-app v0.1.0 (*)
      │   │   ├── muda v0.21.2 (*)
      │   │   ├── muda v0.22.2 (*)
      │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   ├── objc2-metal v0.3.2
      │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   ├── objc2-quartz-core v0.3.2
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   │   │   ├── objc2-ui-kit v0.3.2
      │   │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │   └── muda v0.22.2 (*)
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
      │   │   ├── tray-icon v0.27.0 (*)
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
      ├── mac-notification-sys v0.6.15 (*)
      ├── muda v0.21.2 (*)
      ├── muda v0.22.2 (*)
      ├── objc2-app-kit v0.3.2 (*)
      ├── objc2-core-foundation v0.3.2
      │   ├── arboard v3.6.1 (*)
      │   ├── fontique v0.12.0 (*)
      │   ├── glutin v0.32.3 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── muda v0.21.2 (*)
      │   ├── muda v0.22.2 (*)
      │   ├── objc2-app-kit v0.3.2 (*)
      │   ├── objc2-core-graphics v0.3.2
      │   │   ├── arboard v3.6.1 (*)
      │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   ├── objc2-quartz-core v0.3.2 (*)
      │   │   ├── softbuffer v0.4.8 (*)
      │   │   ├── tray-icon v0.27.0 (*)
      │   │   └── wgpu-hal v30.0.2 (*)
      │   ├── objc2-core-text v0.3.2
      │   │   └── fontique v0.12.0 (*)
      │   ├── objc2-foundation v0.3.2 (*)
      │   ├── objc2-io-kit v0.3.2
      │   │   └── sysinfo v0.40.5
      │   │       └── snm-app v0.1.0 (*)
      │   ├── objc2-quartz-core v0.3.2 (*)
      │   ├── objc2-ui-kit v0.3.2 (*)
      │   ├── raw-window-metal v1.1.0 (*)
      │   ├── rfd v0.18.0 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── sysinfo v0.40.5 (*)
      │   ├── tray-icon v0.27.0 (*)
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
      ├── tray-icon v0.27.0 (*)
      ├── webbrowser v1.2.8 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'objc2-app-kit'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:302:1
    │  
302 │ ╭ objc2-app-kit 0.2.2 registry+https://github.com/rust-lang/crates.io-index
303 │ │ objc2-app-kit 0.3.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ objc2-app-kit v0.2.2
      ├── accesskit_macos v0.27.3
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       └── snm-app v0.1.0
      │           └── slint v1.19.1 (*)
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ objc2-app-kit v0.3.2
      ├── arboard v3.6.1
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       └── snm-app v0.1.0
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v0.1.0 (*)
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
      ├── muda v0.22.2
      │   └── tray-icon v0.27.0
      │       └── snm-app v0.1.0 (*)
      ├── rfd v0.18.0
      │   └── snm-app v0.1.0 (*)
      ├── tray-icon v0.27.0 (*)
      └── webbrowser v1.2.8
          ├── i-slint-backend-winit v1.19.1 (*)
          └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'objc2-foundation'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:308:1
    │  
308 │ ╭ objc2-foundation 0.2.2 registry+https://github.com/rust-lang/crates.io-index
309 │ │ objc2-foundation 0.3.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ objc2-foundation v0.2.2
      ├── accesskit_ios v0.3.0
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       └── snm-app v0.1.0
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
      ├── arboard v3.6.1
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       └── snm-app v0.1.0
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v0.1.0 (*)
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
      ├── mac-notification-sys v0.6.15
      │   └── notify-rust v4.19.0
      │       └── snm-app v0.1.0 (*)
      ├── muda v0.21.2
      │   └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.22.2
      │   └── tray-icon v0.27.0
      │       └── snm-app v0.1.0 (*)
      ├── objc2-app-kit v0.3.2
      │   ├── arboard v3.6.1 (*)
      │   ├── glutin v0.32.3 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-core v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── muda v0.21.2 (*)
      │   ├── muda v0.22.2 (*)
      │   ├── rfd v0.18.0
      │   │   └── snm-app v0.1.0 (*)
      │   ├── tray-icon v0.27.0 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v0.1.0 (*)
      ├── objc2-metal v0.3.2
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── objc2-quartz-core v0.3.2
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── objc2-app-kit v0.3.2 (*)
      │   │   ├── objc2-ui-kit v0.3.2
      │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── muda v0.22.2 (*)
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
      ├── tray-icon v0.27.0 (*)
      ├── webbrowser v1.2.8 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'objc2-ui-kit'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:313:1
    │  
313 │ ╭ objc2-ui-kit 0.2.2 registry+https://github.com/rust-lang/crates.io-index
314 │ │ objc2-ui-kit 0.3.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ objc2-ui-kit v0.2.2
      ├── accesskit_ios v0.3.0
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       └── snm-app v0.1.0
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
      │   │       └── snm-app v0.1.0
      │   └── slint v1.19.1 (*)
      └── muda v0.22.2
          └── tray-icon v0.27.0
              └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'prettyplease'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:357:1
    │  
357 │ ╭ prettyplease 0.2.37 registry+https://github.com/rust-lang/crates.io-index
358 │ │ prettyplease 0.3.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ prettyplease v0.2.37
      └── bindgen v0.72.1
          └── (build) netstat2 v0.11.2
              ├── snm-app v0.1.0
              └── snm-daemon v0.1.0
    ├ prettyplease v0.3.0
      └── bindgen v0.73.2
          └── (build) skia-bindings v0.157.0
              └── skia-safe v0.157.0
                  └── i-slint-renderer-skia v1.19.1
                      └── i-slint-backend-winit v1.19.1
                          ├── i-slint-backend-selector v1.19.1
                          │   └── slint v1.19.1
                          │       └── snm-app v0.1.0
                          └── slint v1.19.1 (*)

warning[duplicate]: found 3 duplicate entries for crate 'redox_syscall'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:377:1
    │  
377 │ ╭ redox_syscall 0.4.1 registry+https://github.com/rust-lang/crates.io-index
378 │ │ redox_syscall 0.5.18 registry+https://github.com/rust-lang/crates.io-index
379 │ │ redox_syscall 0.9.5 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ redox_syscall v0.4.1
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3
          │   └── i-slint-backend-winit v1.19.1
          │       ├── i-slint-backend-selector v1.19.1
          │       │   └── slint v1.19.1
          │       │       └── snm-app v0.1.0
          │       └── slint v1.19.1 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ redox_syscall v0.5.18
      ├── parking_lot_core v0.9.12
      │   └── parking_lot v0.12.5
      │       ├── arboard v3.6.1
      │       │   ├── i-slint-backend-winit v1.19.1
      │       │   │   ├── i-slint-backend-selector v1.19.1
      │       │   │   │   └── slint v1.19.1
      │       │   │   │       └── snm-app v0.1.0
      │       │   │   └── slint v1.19.1 (*)
      │       │   └── snm-app v0.1.0 (*)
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
          │       │       │       └── snm-app v0.1.0
          │       │       └── slint v1.19.1 (*)
          │       ├── glutin-winit v0.5.0
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       └── i-slint-backend-winit v1.19.1 (*)
          └── redox_users v0.5.3
              └── dirs-sys v0.5.0
                  └── dirs v7.0.0
                      └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'rustc-hash'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:393:1
    │  
393 │ ╭ rustc-hash 1.1.0 registry+https://github.com/rust-lang/crates.io-index
394 │ │ rustc-hash 2.1.4 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ rustc-hash v1.1.0
      ├── naga v30.0.2
      │   ├── wgpu-core v30.0.2
      │   │   └── wgpu v30.0.2
      │   │       ├── i-slint-core v1.19.1
      │   │       │   ├── i-slint-backend-selector v1.19.1
      │   │       │   │   └── slint v1.19.1
      │   │       │   │       └── snm-app v0.1.0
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
    ├ rustc-hash v2.1.4
      ├── bindgen v0.72.1
      │   └── (build) netstat2 v0.11.2
      │       ├── snm-app v0.1.0
      │       └── snm-daemon v0.1.0
      └── bindgen v0.73.2
          └── (build) skia-bindings v0.157.0
              └── skia-safe v0.157.0
                  └── i-slint-renderer-skia v1.19.1
                      └── i-slint-backend-winit v1.19.1
                          ├── i-slint-backend-selector v1.19.1
                          │   └── slint v1.19.1
                          │       └── snm-app v0.1.0 (*)
                          └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'rustix'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:396:1
    │  
396 │ ╭ rustix 0.38.44 registry+https://github.com/rust-lang/crates.io-index
397 │ │ rustix 1.1.6 registry+https://github.com/rust-lang/crates.io-index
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
      │   │       │       │       │       └── snm-app v0.1.0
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
    ├ rustix v1.1.6
      ├── async-io v2.6.0
      │   ├── async-process v2.6.0
      │   │   └── zbus v5.19.0
      │   │       ├── accesskit_unix v0.24.2
      │   │       │   └── accesskit_winit v0.34.3
      │   │       │       └── i-slint-backend-winit v1.19.1
      │   │       │           ├── i-slint-backend-selector v1.19.1
      │   │       │           │   └── slint v1.19.1
      │   │       │           │       └── snm-app v0.1.0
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
      │   │           └── snm-app v0.1.0 (*)
      │   ├── async-signal v0.2.15
      │   │   └── async-process v2.6.0 (*)
      │   ├── ksni v0.3.9 (*)
      │   └── zbus v5.19.0 (*)
      ├── async-process v2.6.0 (*)
      ├── async-signal v0.2.15 (*)
      ├── calloop v0.14.5
      │   ├── calloop-wayland-source v0.4.1
      │   │   └── smithay-client-toolkit v0.20.0
      │   │       └── smithay-clipboard v0.7.3
      │   │           └── i-slint-backend-winit v1.19.1 (*)
      │   └── smithay-client-toolkit v0.20.0 (*)
      ├── calloop-wayland-source v0.4.1 (*)
      ├── gethostname v1.1.0
      │   └── x11rb v0.13.2
      │       ├── arboard v3.6.1
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── snm-app v0.1.0 (*)
      │       ├── snm-app v0.1.0 (*)
      │       ├── softbuffer v0.4.8
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │       └── winit v0.30.13
      │           ├── accesskit_winit v0.34.3 (*)
      │           ├── glutin-winit v0.5.0
      │           │   └── i-slint-backend-winit v1.19.1 (*)
      │           └── i-slint-backend-winit v1.19.1 (*)
      ├── nfq v0.2.6
      │   └── snm-daemon v0.1.0
      ├── polling v3.12.0
      │   ├── async-io v2.6.0 (*)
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
      │   ├── snm-fw v0.1.0
      │   │   ├── snm-app v0.1.0 (*)
      │   │   └── snm-daemon v0.1.0 (*)
      │   └── uds_windows v1.2.1
      │       ├── zbus v5.19.0 (*)
      │       └── zbus v6.6.0
      │           └── notify-rust v4.19.0
      │               └── snm-app v0.1.0 (*)
      ├── wayland-backend v0.3.17
      │   ├── calloop-wayland-source v0.3.0 (*)
      │   ├── calloop-wayland-source v0.4.1 (*)
      │   ├── rfd v0.18.0
      │   │   └── snm-app v0.1.0 (*)
      │   ├── smithay-client-toolkit v0.19.2 (*)
      │   ├── smithay-client-toolkit v0.20.0 (*)
      │   ├── smithay-clipboard v0.7.3 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── wayland-client v0.31.15
      │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   ├── calloop-wayland-source v0.4.1 (*)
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
      ├── xattr v1.7.0
      │   └── tar v0.4.46
      │       └── (build) skia-bindings v0.157.0
      │           └── skia-safe v0.157.0
      │               └── i-slint-renderer-skia v1.19.1 (*)
      ├── zbus v5.19.0 (*)
      ├── zbus v6.6.0 (*)
      └── zruntime v0.2.4
          └── zbus v6.6.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'shlex'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:422:1
    │  
422 │ ╭ shlex 1.3.0 registry+https://github.com/rust-lang/crates.io-index
423 │ │ shlex 2.0.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ shlex v1.3.0
      └── bindgen v0.72.1
          └── (build) netstat2 v0.11.2
              ├── snm-app v0.1.0
              └── snm-daemon v0.1.0
    ├ shlex v2.0.1
      ├── bindgen v0.73.2
      │   └── (build) skia-bindings v0.157.0
      │       └── skia-safe v0.157.0
      │           └── i-slint-renderer-skia v1.19.1
      │               └── i-slint-backend-winit v1.19.1
      │                   ├── i-slint-backend-selector v1.19.1
      │                   │   └── slint v1.19.1
      │                   │       └── snm-app v0.1.0
      │                   └── slint v1.19.1 (*)
      └── cc v1.13.0
          ├── (build) android-activity v0.6.1
          │   └── winit v0.30.13
          │       ├── accesskit_winit v0.34.3
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       ├── glutin-winit v0.5.0
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       └── i-slint-backend-winit v1.19.1 (*)
          ├── embed-resource v3.0.12
          │   └── (build) snm-app v0.1.0 (*)
          ├── (build) iana-time-zone-haiku v0.1.2
          │   └── iana-time-zone v0.1.65
          │       └── chrono v0.4.45
          │           └── i-slint-core v1.19.1
          │               ├── i-slint-backend-selector v1.19.1 (*)
          │               ├── i-slint-backend-winit v1.19.1 (*)
          │               ├── i-slint-renderer-femtovg v1.19.1
          │               │   ├── i-slint-backend-selector v1.19.1 (*)
          │               │   ├── i-slint-backend-winit v1.19.1 (*)
          │               │   └── slint v1.19.1 (*)
          │               ├── i-slint-renderer-skia v1.19.1 (*)
          │               ├── i-slint-renderer-software v1.19.1
          │               │   ├── i-slint-backend-winit v1.19.1 (*)
          │               │   └── slint v1.19.1 (*)
          │               └── slint v1.19.1 (*)
          ├── (build) libsqlite3-sys v0.40.0
          │   └── rusqlite v0.43.0
          │       └── snm-app v0.1.0 (*)
          ├── (build) mac-notification-sys v0.6.15
          │   └── notify-rust v4.19.0
          │       └── snm-app v0.1.0 (*)
          ├── (build) ring v0.17.14
          │   ├── rcgen v0.14.10
          │   │   └── snm-daemon v0.1.0
          │   ├── rustls v0.23.48
          │   │   ├── hickory-net v0.26.4
          │   │   │   └── snm-dns v0.1.0
          │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── snm-daemon v0.1.0 (*)
          │   │   ├── snm-dns v0.1.0 (*)
          │   │   ├── tokio-rustls v0.26.6
          │   │   │   └── hickory-net v0.26.4 (*)
          │   │   └── ureq v2.12.1
          │   │       └── snm-app v0.1.0 (*)
          │   └── rustls-webpki v0.103.17
          │       ├── rustls v0.23.48 (*)
          │       └── rustls-platform-verifier v0.7.1 (*)
          ├── (build) skia-bindings v0.157.0 (*)
          ├── (build) sqlite-wasm-rs v0.6.3
          │   └── rusqlite v0.43.0 (*)
          ├── (build) vswhom-sys v0.1.3
          │   └── vswhom v0.1.0
          │       └── embed-resource v3.0.12 (*)
          └── (build) wayland-backend v0.3.17
              ├── calloop-wayland-source v0.3.0
              │   └── smithay-client-toolkit v0.19.2
              │       ├── sctk-adwaita v0.10.1
              │       │   └── winit v0.30.13 (*)
              │       └── winit v0.30.13 (*)
              ├── calloop-wayland-source v0.4.1
              │   └── smithay-client-toolkit v0.20.0
              │       └── smithay-clipboard v0.7.3
              │           └── i-slint-backend-winit v1.19.1 (*)
              ├── rfd v0.18.0
              │   └── snm-app v0.1.0 (*)
              ├── smithay-client-toolkit v0.19.2 (*)
              ├── smithay-client-toolkit v0.20.0 (*)
              ├── smithay-clipboard v0.7.3 (*)
              ├── softbuffer v0.4.8
              │   ├── i-slint-backend-winit v1.19.1 (*)
              │   └── i-slint-renderer-skia v1.19.1 (*)
              ├── wayland-client v0.31.15
              │   ├── calloop-wayland-source v0.3.0 (*)
              │   ├── calloop-wayland-source v0.4.1 (*)
              │   ├── rfd v0.18.0 (*)
              │   ├── smithay-client-toolkit v0.19.2 (*)
              │   ├── smithay-client-toolkit v0.20.0 (*)
              │   ├── softbuffer v0.4.8 (*)
              │   ├── wayland-cursor v0.31.14
              │   │   ├── smithay-client-toolkit v0.19.2 (*)
              │   │   └── smithay-client-toolkit v0.20.0 (*)
              │   ├── wayland-protocols v0.32.13
              │   │   ├── rfd v0.18.0 (*)
              │   │   ├── smithay-client-toolkit v0.19.2 (*)
              │   │   ├── smithay-client-toolkit v0.20.0 (*)
              │   │   ├── wayland-protocols-experimental v20250721.0.1
              │   │   │   └── smithay-client-toolkit v0.20.0 (*)
              │   │   ├── wayland-protocols-misc v0.3.12
              │   │   │   └── smithay-client-toolkit v0.20.0 (*)
              │   │   ├── wayland-protocols-plasma v0.3.12
              │   │   │   └── winit v0.30.13 (*)
              │   │   ├── wayland-protocols-wlr v0.3.12
              │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
              │   │   │   └── smithay-client-toolkit v0.20.0 (*)
              │   │   └── winit v0.30.13 (*)
              │   ├── wayland-protocols-experimental v20250721.0.1 (*)
              │   ├── wayland-protocols-misc v0.3.12 (*)
              │   ├── wayland-protocols-plasma v0.3.12 (*)
              │   ├── wayland-protocols-wlr v0.3.12 (*)
              │   └── winit v0.30.13 (*)
              ├── wayland-csd-frame v0.3.0
              │   ├── smithay-client-toolkit v0.19.2 (*)
              │   └── smithay-client-toolkit v0.20.0 (*)
              ├── wayland-protocols v0.32.13 (*)
              ├── wayland-protocols-experimental v20250721.0.1 (*)
              ├── wayland-protocols-misc v0.3.12 (*)
              ├── wayland-protocols-plasma v0.3.12 (*)
              ├── wayland-protocols-wlr v0.3.12 (*)
              └── winit v0.30.13 (*)

warning[duplicate]: found 2 duplicate entries for crate 'smithay-client-toolkit'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:439:1
    │  
439 │ ╭ smithay-client-toolkit 0.19.2 registry+https://github.com/rust-lang/crates.io-index
440 │ │ smithay-client-toolkit 0.20.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ smithay-client-toolkit v0.19.2
      ├── sctk-adwaita v0.10.1
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       └── snm-app v0.1.0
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
              │       └── snm-app v0.1.0
              └── slint v1.19.1 (*)

warning[duplicate]: found 2 duplicate entries for crate 'smol_str'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:442:1
    │  
442 │ ╭ smol_str 0.2.2 registry+https://github.com/rust-lang/crates.io-index
443 │ │ smol_str 0.3.7 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ smol_str v0.2.2
      └── winit v0.30.13
          ├── accesskit_winit v0.34.3
          │   └── i-slint-backend-winit v1.19.1
          │       ├── i-slint-backend-selector v1.19.1
          │       │   └── slint v1.19.1
          │       │       └── snm-app v0.1.0
          │       └── slint v1.19.1 (*)
          ├── glutin-winit v0.5.0
          │   └── i-slint-backend-winit v1.19.1 (*)
          └── i-slint-backend-winit v1.19.1 (*)
    ├ smol_str v0.3.7
      └── i-slint-compiler v1.19.1
          └── slint-macros v1.19.1
              └── slint v1.19.1
                  └── snm-app v0.1.0

warning[duplicate]: found 2 duplicate entries for crate 'socket2'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:450:1
    │  
450 │ ╭ socket2 0.5.10 registry+https://github.com/rust-lang/crates.io-index
451 │ │ socket2 0.6.5 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ socket2 v0.5.10
      ├── mdns-sd v0.13.11
      │   └── snm-app v0.1.0
      └── snm-daemon v0.1.0
    ├ socket2 v0.6.5
      ├── dns-lookup v4.0.2
      │   └── snm-app v0.1.0
      ├── tokio v1.54.1
      │   ├── h2 v0.4.20
      │   │   └── hickory-net v0.26.4
      │   │       └── snm-dns v0.1.0
      │   │           └── snm-daemon v0.1.0
      │   ├── hickory-net v0.26.4 (*)
      │   ├── snm-dns v0.1.0 (*)
      │   ├── tokio-rustls v0.26.6
      │   │   └── hickory-net v0.26.4 (*)
      │   ├── tokio-util v0.7.20
      │   │   └── h2 v0.4.20 (*)
      │   └── wasm-bindgen-futures v0.4.80
      │       ├── rfd v0.18.0
      │       │   └── snm-app v0.1.0 (*)
      │       └── winit v0.30.13
      │           ├── accesskit_winit v0.34.3
      │           │   └── i-slint-backend-winit v1.19.1
      │           │       ├── i-slint-backend-selector v1.19.1
      │           │       │   └── slint v1.19.1
      │           │       │       └── snm-app v0.1.0 (*)
      │           │       └── slint v1.19.1 (*)
      │           ├── glutin-winit v0.5.0
      │           │   └── i-slint-backend-winit v1.19.1 (*)
      │           └── i-slint-backend-winit v1.19.1 (*)
      ├── zbus v6.6.0
      │   └── notify-rust v4.19.0
      │       └── snm-app v0.1.0 (*)
      └── zruntime v0.2.4
          └── zbus v6.6.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'syn'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:465:1
    │  
465 │ ╭ syn 1.0.109 registry+https://github.com/rust-lang/crates.io-index
466 │ │ syn 2.0.119 registry+https://github.com/rust-lang/crates.io-index
467 │ │ syn 3.0.10 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ syn v1.0.109
      └── num-derive v0.3.3
          └── netstat2 v0.11.2
              ├── snm-app v0.1.0
              └── snm-daemon v0.1.0
    ├ syn v2.0.119
      ├── bindgen v0.72.1
      │   └── (build) netstat2 v0.11.2
      │       ├── snm-app v0.1.0
      │       └── snm-daemon v0.1.0
      ├── derive_more-impl v2.1.1
      │   └── derive_more v2.1.1
      │       ├── i-slint-common v1.19.1
      │       │   ├── (build) i-slint-backend-selector v1.19.1
      │       │   │   └── slint v1.19.1
      │       │   │       └── snm-app v0.1.0 (*)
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
      │       ├── zbus v5.19.0
      │       │   ├── accesskit_unix v0.24.2 (*)
      │       │   ├── atspi-common v0.13.0 (*)
      │       │   ├── atspi-proxies v0.13.0 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── ksni v0.3.9
      │       │       ├── i-slint-core v1.19.1 (*)
      │       │       └── snm-app v0.1.0 (*)
      │       └── zvariant v5.15.1
      │           ├── accesskit_atspi_common v0.21.2 (*)
      │           ├── atspi-common v0.13.0 (*)
      │           ├── zbus v5.19.0 (*)
      │           ├── zbus-lockstep v0.5.2
      │           │   ├── atspi-common v0.13.0 (*)
      │           │   └── zbus-lockstep-macros v0.5.2
      │           │       └── atspi-common v0.13.0 (*)
      │           ├── zbus-lockstep-macros v0.5.2 (*)
      │           ├── zbus_macros v5.19.0
      │           │   └── zbus v5.19.0 (*)
      │           ├── zbus_names v4.3.5
      │           │   ├── atspi-common v0.13.0 (*)
      │           │   ├── zbus v5.19.0 (*)
      │           │   ├── zbus_macros v5.19.0 (*)
      │           │   └── zbus_xml v5.2.1
      │           │       ├── zbus-lockstep v0.5.2 (*)
      │           │       └── zbus-lockstep-macros v0.5.2 (*)
      │           └── zbus_xml v5.2.1 (*)
      ├── jni-macros v0.22.4
      │   └── jni v0.22.4
      │       ├── android-activity v0.6.1
      │       │   └── winit v0.30.13
      │       │       ├── accesskit_winit v0.34.3 (*)
      │       │       ├── glutin-winit v0.5.0
      │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       │       └── i-slint-backend-winit v1.19.1 (*)
      │       ├── hickory-net v0.26.4
      │       │   └── snm-dns v0.1.0
      │       │       └── snm-daemon v0.1.0 (*)
      │       ├── hickory-proto v0.26.4
      │       │   ├── hickory-net v0.26.4 (*)
      │       │   └── snm-dns v0.1.0 (*)
      │       ├── rustls-platform-verifier v0.7.1
      │       │   └── snm-daemon v0.1.0 (*)
      │       └── webbrowser v1.2.8
      │           ├── i-slint-backend-winit v1.19.1 (*)
      │           └── snm-app v0.1.0 (*)
      ├── jni-sys-macros v0.4.1
      │   └── jni-sys v0.4.1
      │       ├── jni v0.22.4 (*)
      │       └── jni-sys v0.3.1
      │           ├── ndk v0.9.0
      │           │   ├── android-activity v0.6.1 (*)
      │           │   ├── softbuffer v0.4.8
      │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │           │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │           │   └── winit v0.30.13 (*)
      │           └── ndk-sys v0.6.0+11769913
      │               ├── android-activity v0.6.1 (*)
      │               └── ndk v0.9.0 (*)
      ├── num_enum_derive v0.7.6
      │   └── num_enum v0.7.6
      │       ├── android-activity v0.6.1 (*)
      │       ├── i-slint-compiler v1.19.1 (*)
      │       └── ndk v0.9.0 (*)
      ├── phf_macros v0.14.0
      │   └── phf v0.14.0
      │       └── accesskit_atspi_common v0.21.2 (*)
      ├── prettyplease v0.2.37
      │   └── bindgen v0.72.1 (*)
      ├── strum_macros v0.28.0
      │   └── strum v0.28.0
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       ├── i-slint-compiler v1.19.1 (*)
      │       └── i-slint-core v1.19.1 (*)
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
      │       ├── netlink-packet-utils v0.5.2
      │       │   ├── netlink-packet-core v0.7.0
      │       │   │   ├── netlink-packet-sock-diag v0.4.2
      │       │   │   │   ├── netstat2 v0.11.2 (*)
      │       │   │   │   └── snm-daemon v0.1.0 (*)
      │       │   │   ├── netstat2 v0.11.2 (*)
      │       │   │   └── snm-daemon v0.1.0 (*)
      │       │   ├── netlink-packet-sock-diag v0.4.2 (*)
      │       │   └── netstat2 v0.11.2 (*)
      │       └── smithay-client-toolkit v0.19.2 (*)
      ├── tracing-attributes v0.1.31
      │   └── tracing v0.1.44
      │       ├── calloop v0.14.5
      │       │   ├── calloop-wayland-source v0.4.1
      │       │   │   └── smithay-client-toolkit v0.20.0
      │       │   │       └── smithay-clipboard v0.7.3
      │       │   │           └── i-slint-backend-winit v1.19.1 (*)
      │       │   └── smithay-client-toolkit v0.20.0 (*)
      │       ├── h2 v0.4.20
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── hickory-proto v0.26.4 (*)
      │       ├── softbuffer v0.4.8 (*)
      │       ├── tiny-xlib v0.2.5
      │       │   └── softbuffer v0.4.8 (*)
      │       ├── winit v0.30.13 (*)
      │       └── zbus v5.19.0 (*)
      ├── windows-implement v0.58.0
      │   └── windows-core v0.58.0
      │       └── windows v0.58.0
      │           └── systemicons v0.9.13
      │               └── snm-app v0.1.0 (*)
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
      │       │   └── chrono v0.4.45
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
      │       │   ├── skia-safe v0.157.0
      │       │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │       │   ├── sysinfo v0.40.5
      │       │   │   └── snm-app v0.1.0 (*)
      │       │   ├── tauri-winrt-notification v0.8.1
      │       │   │   └── notify-rust v4.19.0
      │       │   │       └── snm-app v0.1.0 (*)
      │       │   └── wgpu-hal v30.0.2 (*)
      │       ├── windows-collections v0.3.2
      │       │   └── windows v0.62.2 (*)
      │       ├── windows-future v0.3.2
      │       │   └── windows v0.62.2 (*)
      │       └── windows-numerics v0.3.1
      │           └── windows v0.62.2 (*)
      ├── windows-interface v0.58.0
      │   └── windows-core v0.58.0 (*)
      ├── windows-interface v0.59.3
      │   └── windows-core v0.62.2 (*)
      ├── zbus-lockstep-macros v0.5.2 (*)
      ├── zerocopy-derive v0.8.66
      │   └── zerocopy v0.8.66
      │       ├── ahash v0.8.16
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
      │       │           ├── arboard v3.6.1
      │       │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │           │   └── snm-app v0.1.0 (*)
      │       │           ├── i-slint-core v1.19.1 (*)
      │       │           └── systemicons v0.9.13 (*)
      │       └── nfq v0.2.6
      │           └── snm-daemon v0.1.0 (*)
      └── zeroize_derive v1.5.0
          └── zeroize v1.9.2
              ├── rustls v0.23.48
              │   ├── hickory-net v0.26.4 (*)
              │   ├── rustls-platform-verifier v0.7.1 (*)
              │   ├── snm-daemon v0.1.0 (*)
              │   ├── snm-dns v0.1.0 (*)
              │   ├── tokio-rustls v0.26.6
              │   │   └── hickory-net v0.26.4 (*)
              │   └── ureq v2.12.1
              │       └── snm-app v0.1.0 (*)
              ├── rustls-pki-types v1.16.0
              │   ├── rcgen v0.14.10
              │   │   └── snm-daemon v0.1.0 (*)
              │   ├── rustls v0.23.48 (*)
              │   ├── rustls-native-certs v0.8.5
              │   │   └── rustls-platform-verifier v0.7.1 (*)
              │   ├── rustls-webpki v0.103.17
              │   │   ├── rustls v0.23.48 (*)
              │   │   └── rustls-platform-verifier v0.7.1 (*)
              │   ├── snm-dns v0.1.0 (*)
              │   ├── ureq v2.12.1 (*)
              │   ├── webpki-root-certs v1.0.12
              │   │   └── rustls-platform-verifier v0.7.1 (*)
              │   └── webpki-roots v1.0.12
              │       └── webpki-roots v0.26.11
              │           ├── snm-dns v0.1.0 (*)
              │           └── ureq v2.12.1 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)
    ├ syn v3.0.10
      ├── async-recursion v1.2.0
      │   └── zbus v5.19.0
      │       ├── accesskit_unix v0.24.2
      │       │   └── accesskit_winit v0.34.3
      │       │       └── i-slint-backend-winit v1.19.1
      │       │           ├── i-slint-backend-selector v1.19.1
      │       │           │   └── slint v1.19.1
      │       │           │       └── snm-app v0.1.0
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
      │           └── snm-app v0.1.0 (*)
      ├── async-trait v0.1.92
      │   ├── hickory-net v0.26.4
      │   │   └── snm-dns v0.1.0
      │   │       └── snm-daemon v0.1.0
      │   ├── zbus v5.19.0 (*)
      │   └── zbus v6.6.0
      │       └── notify-rust v4.19.0
      │           └── snm-app v0.1.0 (*)
      ├── bindgen v0.73.2
      │   └── (build) skia-bindings v0.157.0
      │       └── skia-safe v0.157.0
      │           └── i-slint-renderer-skia v1.19.1 (*)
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
      │       │   │   │   ├── swash v0.2.10
      │       │   │   │   │   ├── femtovg v0.28.0 (*)
      │       │   │   │   │   ├── i-slint-core v1.19.1 (*)
      │       │   │   │   │   └── i-slint-renderer-software v1.19.1 (*)
      │       │   │   │   └── usvg v0.49.0 (*)
      │       │   │   └── write-fonts v0.50.0
      │       │   │       └── i-slint-renderer-skia v1.19.1 (*)
      │       │   └── write-fonts v0.50.0 (*)
      │       ├── harfrust v0.12.0 (*)
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       ├── i-slint-core v1.19.1 (*)
      │       ├── i-slint-renderer-skia v1.19.1 (*)
      │       ├── i-slint-renderer-software v1.19.1 (*)
      │       ├── image v0.25.10
      │       │   ├── arboard v3.6.1
      │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   │   └── snm-app v0.1.0 (*)
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   └── systemicons v0.9.13
      │       │       └── snm-app v0.1.0 (*)
      │       ├── parlance v0.1.2
      │       │   ├── fontique v0.12.0 (*)
      │       │   ├── parley v0.12.0 (*)
      │       │   └── parley_engine v0.12.0 (*)
      │       ├── read-fonts v0.41.0 (*)
      │       ├── resvg v0.49.0 (*)
      │       ├── rgb v0.8.53
      │       │   ├── femtovg v0.28.0 (*)
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   ├── i-slint-core v1.19.1 (*)
      │       │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │       │   └── resvg v0.49.0 (*)
      │       ├── skrifa v0.44.0 (*)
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
      │   │   │   │       │   └── snm-dns v0.1.0 (*)
      │   │   │   │       ├── snm-app v0.1.0 (*)
      │   │   │   │       ├── snm-core v0.1.0
      │   │   │   │       │   ├── snm-app v0.1.0 (*)
      │   │   │   │       │   ├── snm-daemon v0.1.0 (*)
      │   │   │   │       │   ├── snm-dns v0.1.0 (*)
      │   │   │   │       │   ├── snm-fw v0.1.0
      │   │   │   │       │   │   ├── snm-app v0.1.0 (*)
      │   │   │   │       │   │   └── snm-daemon v0.1.0 (*)
      │   │   │   │       │   └── snm-ipc v0.1.0
      │   │   │   │       │       ├── snm-app v0.1.0 (*)
      │   │   │   │       │       └── snm-daemon v0.1.0 (*)
      │   │   │   │       └── url v2.5.9
      │   │   │   │           ├── hickory-net v0.26.4 (*)
      │   │   │   │           ├── hickory-proto v0.26.4 (*)
      │   │   │   │           ├── i-slint-compiler v1.19.1 (*)
      │   │   │   │           ├── ureq v2.12.1
      │   │   │   │           │   └── snm-app v0.1.0 (*)
      │   │   │   │           └── webbrowser v1.2.8
      │   │   │   │               ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │               └── snm-app v0.1.0 (*)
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
      │       ├── cocoa v0.26.1
      │       │   └── systemicons v0.9.13 (*)
      │       ├── core-graphics v0.23.2
      │       │   └── winit v0.30.13 (*)
      │       └── core-graphics v0.24.0
      │           ├── cocoa v0.26.1 (*)
      │           └── snm-app v0.1.0 (*)
      ├── futures-macro v0.3.34
      │   └── futures-util v0.3.34
      │       ├── accesskit_unix v0.24.2 (*)
      │       ├── futures v0.3.34
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       ├── futures-executor v0.3.34
      │       │   └── futures v0.3.34 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── js-sys v0.3.107
      │       │   ├── chrono v0.4.45
      │       │   │   └── i-slint-core v1.19.1 (*)
      │       │   ├── getrandom v0.4.4
      │       │   │   ├── ahash v0.8.16
      │       │   │   │   └── winit v0.30.13 (*)
      │       │   │   ├── jobserver v0.1.35
      │       │   │   │   └── cc v1.13.0
      │       │   │   │       ├── (build) android-activity v0.6.1
      │       │   │   │       │   └── winit v0.30.13 (*)
      │       │   │   │       ├── embed-resource v3.0.12
      │       │   │   │       │   └── (build) snm-app v0.1.0 (*)
      │       │   │   │       ├── (build) iana-time-zone-haiku v0.1.2
      │       │   │   │       │   └── iana-time-zone v0.1.65
      │       │   │   │       │       └── chrono v0.4.45 (*)
      │       │   │   │       ├── (build) libsqlite3-sys v0.40.0
      │       │   │   │       │   └── rusqlite v0.43.0
      │       │   │   │       │       └── snm-app v0.1.0 (*)
      │       │   │   │       ├── (build) mac-notification-sys v0.6.15
      │       │   │   │       │   └── notify-rust v4.19.0 (*)
      │       │   │   │       ├── (build) ring v0.17.14
      │       │   │   │       │   ├── rcgen v0.14.10
      │       │   │   │       │   │   └── snm-daemon v0.1.0 (*)
      │       │   │   │       │   ├── rustls v0.23.48
      │       │   │   │       │   │   ├── hickory-net v0.26.4 (*)
      │       │   │   │       │   │   ├── rustls-platform-verifier v0.7.1
      │       │   │   │       │   │   │   └── snm-daemon v0.1.0 (*)
      │       │   │   │       │   │   ├── snm-daemon v0.1.0 (*)
      │       │   │   │       │   │   ├── snm-dns v0.1.0 (*)
      │       │   │   │       │   │   ├── tokio-rustls v0.26.6
      │       │   │   │       │   │   │   └── hickory-net v0.26.4 (*)
      │       │   │   │       │   │   └── ureq v2.12.1 (*)
      │       │   │   │       │   └── rustls-webpki v0.103.17
      │       │   │   │       │       ├── rustls v0.23.48 (*)
      │       │   │   │       │       └── rustls-platform-verifier v0.7.1 (*)
      │       │   │   │       ├── (build) skia-bindings v0.157.0 (*)
      │       │   │   │       ├── (build) sqlite-wasm-rs v0.6.3
      │       │   │   │       │   └── rusqlite v0.43.0 (*)
      │       │   │   │       ├── (build) vswhom-sys v0.1.3
      │       │   │   │       │   └── vswhom v0.1.0
      │       │   │   │       │       └── embed-resource v3.0.12 (*)
      │       │   │   │       └── (build) wayland-backend v0.3.17
      │       │   │   │           ├── calloop-wayland-source v0.3.0
      │       │   │   │           │   └── smithay-client-toolkit v0.19.2
      │       │   │   │           │       ├── sctk-adwaita v0.10.1 (*)
      │       │   │   │           │       └── winit v0.30.13 (*)
      │       │   │   │           ├── calloop-wayland-source v0.4.1
      │       │   │   │           │   └── smithay-client-toolkit v0.20.0
      │       │   │   │           │       └── smithay-clipboard v0.7.3
      │       │   │   │           │           └── i-slint-backend-winit v1.19.1 (*)
      │       │   │   │           ├── rfd v0.18.0
      │       │   │   │           │   └── snm-app v0.1.0 (*)
      │       │   │   │           ├── smithay-client-toolkit v0.19.2 (*)
      │       │   │   │           ├── smithay-client-toolkit v0.20.0 (*)
      │       │   │   │           ├── smithay-clipboard v0.7.3 (*)
      │       │   │   │           ├── softbuffer v0.4.8 (*)
      │       │   │   │           ├── wayland-client v0.31.15
      │       │   │   │           │   ├── calloop-wayland-source v0.3.0 (*)
      │       │   │   │           │   ├── calloop-wayland-source v0.4.1 (*)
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
      │       │   │   │   └── hickory-proto v0.26.4 (*)
      │       │   │   ├── tempfile v3.27.0
      │       │   │   │   ├── snm-fw v0.1.0 (*)
      │       │   │   │   └── uds_windows v1.2.1
      │       │   │   │       ├── zbus v5.19.0 (*)
      │       │   │   │       └── zbus v6.6.0 (*)
      │       │   │   ├── uuid v1.29.3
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
      │       │   │   │   ├── mac-notification-sys v0.6.15 (*)
      │       │   │   │   ├── zbus v5.19.0 (*)
      │       │   │   │   └── zbus v6.6.0 (*)
      │       │   │   └── zip v9.9.0
      │       │   │       └── snm-app v0.1.0 (*)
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
      │       └── snm-dns v0.1.0 (*)
      ├── i-slint-compiler v1.19.1 (*)
      ├── i-slint-core-macros v1.19.1
      │   ├── i-slint-backend-selector v1.19.1 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   ├── i-slint-core v1.19.1 (*)
      │   ├── i-slint-renderer-femtovg v1.19.1 (*)
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   └── slint v1.19.1 (*)
      ├── pin-project-internal v1.2.0
      │   └── pin-project v1.2.0
      │       ├── i-slint-core v1.19.1 (*)
      │       └── winit v0.30.13 (*)
      ├── prettyplease v0.3.0
      │   └── bindgen v0.73.2 (*)
      ├── serde_derive v1.0.230
      │   └── serde v1.0.230
      │       ├── accesskit_atspi_common v0.21.2 (*)
      │       ├── accesskit_unix v0.24.2 (*)
      │       ├── atspi-common v0.13.0 (*)
      │       ├── atspi-proxies v0.13.0 (*)
      │       ├── csv v1.3.1
      │       │   └── snm-app v0.1.0 (*)
      │       ├── enumflags2 v0.7.12
      │       │   ├── atspi-common v0.13.0 (*)
      │       │   ├── zbus v5.19.0 (*)
      │       │   └── zvariant v5.15.1
      │       │       ├── accesskit_atspi_common v0.21.2 (*)
      │       │       ├── atspi-common v0.13.0 (*)
      │       │       ├── zbus v5.19.0 (*)
      │       │       ├── zbus-lockstep v0.5.2
      │       │       │   ├── atspi-common v0.13.0 (*)
      │       │       │   └── zbus-lockstep-macros v0.5.2
      │       │       │       └── atspi-common v0.13.0 (*)
      │       │       ├── zbus-lockstep-macros v0.5.2 (*)
      │       │       ├── zbus_macros v5.19.0
      │       │       │   └── zbus v5.19.0 (*)
      │       │       ├── zbus_names v4.3.5
      │       │       │   ├── atspi-common v0.13.0 (*)
      │       │       │   ├── zbus v5.19.0 (*)
      │       │       │   ├── zbus_macros v5.19.0 (*)
      │       │       │   └── zbus_xml v5.2.1
      │       │       │       ├── zbus-lockstep v0.5.2 (*)
      │       │       │       └── zbus-lockstep-macros v0.5.2 (*)
      │       │       └── zbus_xml v5.2.1 (*)
      │       ├── i-slint-compiler v1.19.1 (*)
      │       ├── ipnet v2.12.3
      │       │   ├── hickory-net v0.26.4 (*)
      │       │   ├── hickory-proto v0.26.4 (*)
      │       │   ├── snm-app v0.1.0 (*)
      │       │   ├── snm-core v0.1.0 (*)
      │       │   └── snm-fw v0.1.0 (*)
      │       ├── ksni v0.3.9 (*)
      │       ├── maxminddb v0.33.0
      │       │   └── snm-app v0.1.0 (*)
      │       ├── notify-rust v4.19.0 (*)
      │       ├── snm-app v0.1.0 (*)
      │       ├── snm-core v0.1.0 (*)
      │       ├── snm-daemon v0.1.0 (*)
      │       ├── snm-dns v0.1.0 (*)
      │       ├── snm-ipc v0.1.0 (*)
      │       ├── zbus v5.19.0 (*)
      │       ├── zbus v6.6.0 (*)
      │       ├── zbus_names v4.3.5 (*)
      │       ├── zbus_utils v6.2.0
      │       │   ├── zbus v6.6.0 (*)
      │       │   └── zbus_macros v6.6.0
      │       │       └── zbus v6.6.0 (*)
      │       ├── zbus_xml v5.2.1 (*)
      │       ├── zcheapstr v1.4.0
      │       │   ├── zbus v6.6.0 (*)
      │       │   └── zvariant v5.15.1 (*)
      │       ├── zvariant v5.15.1 (*)
      │       └── zvariant_utils v4.2.0
      │           ├── zbus_macros v5.19.0 (*)
      │           ├── zvariant v5.15.1 (*)
      │           └── zvariant_derive v5.15.1
      │               └── zvariant v5.15.1 (*)
      ├── serde_repr v0.1.21
      │   ├── zbus v5.19.0 (*)
      │   └── zbus v6.6.0 (*)
      ├── synstructure v0.14.0
      │   ├── yoke-derive v0.8.4
      │   │   └── yoke v0.8.4
      │   │       ├── icu_collections v2.4.0 (*)
      │   │       ├── icu_provider v2.4.0 (*)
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
      ├── thiserror-impl v2.0.21
      │   └── thiserror v2.0.21
      │       ├── android-activity v0.6.1 (*)
      │       ├── gpu-allocator v0.28.0
      │       │   └── wgpu-hal v30.0.2 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── hickory-proto v0.26.4 (*)
      │       ├── jni v0.22.4
      │       │   ├── android-activity v0.6.1 (*)
      │       │   ├── hickory-net v0.26.4 (*)
      │       │   ├── hickory-proto v0.26.4 (*)
      │       │   ├── rustls-platform-verifier v0.7.1 (*)
      │       │   └── webbrowser v1.2.8 (*)
      │       ├── lyon_extra v1.1.0
      │       │   ├── i-slint-compiler v1.19.1 (*)
      │       │   └── i-slint-core v1.19.1 (*)
      │       ├── maxminddb v0.33.0 (*)
      │       ├── muda v0.21.2
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       ├── muda v0.22.2
      │       │   └── tray-icon v0.27.0
      │       │       └── snm-app v0.1.0 (*)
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
      │       │   ├── snm-app v0.1.0 (*)
      │       │   └── snm-daemon v0.1.0 (*)
      │       ├── redox_users v0.5.3
      │       │   └── dirs-sys v0.5.0
      │       │       └── dirs v7.0.0
      │       │           └── snm-app v0.1.0 (*)
      │       ├── rsqlite-vfs v0.2.0
      │       │   └── sqlite-wasm-rs v0.6.3 (*)
      │       ├── smithay-client-toolkit v0.20.0 (*)
      │       ├── tauri-winrt-notification v0.8.1
      │       │   └── notify-rust v4.19.0 (*)
      │       ├── tray-icon v0.27.0 (*)
      │       ├── wgpu-core v30.0.2 (*)
      │       └── wgpu-hal v30.0.2 (*)
      ├── tokio-macros v2.7.2
      │   └── tokio v1.54.1
      │       ├── h2 v0.4.20
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── snm-dns v0.1.0 (*)
      │       ├── tokio-rustls v0.26.6 (*)
      │       ├── tokio-util v0.7.20
      │       │   └── h2 v0.4.20 (*)
      │       └── wasm-bindgen-futures v0.4.80 (*)
      ├── vtable-macro v0.5.1
      │   └── vtable v0.5.1 (*)
      ├── wasm-bindgen-macro-support v0.2.130
      │   └── wasm-bindgen-macro v0.2.130
      │       └── wasm-bindgen v0.2.130
      │           ├── chrono v0.4.45 (*)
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
      ├── zbus_macros v5.19.0 (*)
      ├── zbus_macros v6.6.0 (*)
      ├── zbus_utils v6.2.0 (*)
      ├── zerofrom-derive v0.1.8 (*)
      ├── zerovec-derive v0.11.7
      │   └── zerovec v0.11.9 (*)
      ├── zvariant_derive v5.15.1 (*)
      └── zvariant_utils v4.2.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'thiserror'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:478:1
    │  
478 │ ╭ thiserror 1.0.69 registry+https://github.com/rust-lang/crates.io-index
479 │ │ thiserror 2.0.21 registry+https://github.com/rust-lang/crates.io-index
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
      │   │       │       │       │       └── snm-app v0.1.0
      │   │       │       │       └── slint v1.19.1 (*)
      │   │       │       ├── glutin-winit v0.5.0
      │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │       └── winit v0.30.13 (*)
      │   ├── smithay-client-toolkit v0.19.2 (*)
      │   └── winit v0.30.13 (*)
      ├── ndk v0.9.0
      │   ├── android-activity v0.6.1
      │   │   └── winit v0.30.13 (*)
      │   ├── softbuffer v0.4.8
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── i-slint-renderer-skia v1.19.1
      │   │       └── i-slint-backend-winit v1.19.1 (*)
      │   └── winit v0.30.13 (*)
      ├── netlink-packet-utils v0.5.2
      │   ├── netlink-packet-core v0.7.0
      │   │   ├── netlink-packet-sock-diag v0.4.2
      │   │   │   ├── netstat2 v0.11.2
      │   │   │   │   ├── snm-app v0.1.0 (*)
      │   │   │   │   └── snm-daemon v0.1.0
      │   │   │   └── snm-daemon v0.1.0 (*)
      │   │   ├── netstat2 v0.11.2 (*)
      │   │   └── snm-daemon v0.1.0 (*)
      │   ├── netlink-packet-sock-diag v0.4.2 (*)
      │   └── netstat2 v0.11.2 (*)
      └── smithay-client-toolkit v0.19.2 (*)
    ├ thiserror v2.0.21
      ├── android-activity v0.6.1
      │   └── winit v0.30.13
      │       ├── accesskit_winit v0.34.3
      │       │   └── i-slint-backend-winit v1.19.1
      │       │       ├── i-slint-backend-selector v1.19.1
      │       │       │   └── slint v1.19.1
      │       │       │       └── snm-app v0.1.0
      │       │       └── slint v1.19.1 (*)
      │       ├── glutin-winit v0.5.0
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       └── i-slint-backend-winit v1.19.1 (*)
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
      │   └── snm-dns v0.1.0
      │       └── snm-daemon v0.1.0
      ├── hickory-proto v0.26.4
      │   ├── hickory-net v0.26.4 (*)
      │   └── snm-dns v0.1.0 (*)
      ├── jni v0.22.4
      │   ├── android-activity v0.6.1 (*)
      │   ├── hickory-net v0.26.4 (*)
      │   ├── hickory-proto v0.26.4 (*)
      │   ├── rustls-platform-verifier v0.7.1
      │   │   └── snm-daemon v0.1.0 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v0.1.0 (*)
      ├── lyon_extra v1.1.0
      │   ├── i-slint-compiler v1.19.1
      │   │   └── slint-macros v1.19.1
      │   │       └── slint v1.19.1 (*)
      │   └── i-slint-core v1.19.1 (*)
      ├── maxminddb v0.33.0
      │   └── snm-app v0.1.0 (*)
      ├── muda v0.21.2
      │   └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.22.2
      │   └── tray-icon v0.27.0
      │       └── snm-app v0.1.0 (*)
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
      │   ├── snm-app v0.1.0 (*)
      │   └── snm-daemon v0.1.0 (*)
      ├── redox_users v0.5.3
      │   └── dirs-sys v0.5.0
      │       └── dirs v7.0.0
      │           └── snm-app v0.1.0 (*)
      ├── rsqlite-vfs v0.2.0
      │   └── sqlite-wasm-rs v0.6.3
      │       └── rusqlite v0.43.0
      │           └── snm-app v0.1.0 (*)
      ├── smithay-client-toolkit v0.20.0
      │   └── smithay-clipboard v0.7.3
      │       └── i-slint-backend-winit v1.19.1 (*)
      ├── tauri-winrt-notification v0.8.1
      │   └── notify-rust v4.19.0
      │       └── snm-app v0.1.0 (*)
      ├── tray-icon v0.27.0 (*)
      ├── wgpu-core v30.0.2 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'thiserror-impl'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:480:1
    │  
480 │ ╭ thiserror-impl 1.0.69 registry+https://github.com/rust-lang/crates.io-index
481 │ │ thiserror-impl 2.0.21 registry+https://github.com/rust-lang/crates.io-index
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
          │   │       │       │       │       └── snm-app v0.1.0
          │   │       │       │       └── slint v1.19.1 (*)
          │   │       │       ├── glutin-winit v0.5.0
          │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │       └── winit v0.30.13 (*)
          │   ├── smithay-client-toolkit v0.19.2 (*)
          │   └── winit v0.30.13 (*)
          ├── ndk v0.9.0
          │   ├── android-activity v0.6.1
          │   │   └── winit v0.30.13 (*)
          │   ├── softbuffer v0.4.8
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1
          │   │       └── i-slint-backend-winit v1.19.1 (*)
          │   └── winit v0.30.13 (*)
          ├── netlink-packet-utils v0.5.2
          │   ├── netlink-packet-core v0.7.0
          │   │   ├── netlink-packet-sock-diag v0.4.2
          │   │   │   ├── netstat2 v0.11.2
          │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── netstat2 v0.11.2 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── netlink-packet-sock-diag v0.4.2 (*)
          │   └── netstat2 v0.11.2 (*)
          └── smithay-client-toolkit v0.19.2 (*)
    ├ thiserror-impl v2.0.21
      └── thiserror v2.0.21
          ├── android-activity v0.6.1
          │   └── winit v0.30.13
          │       ├── accesskit_winit v0.34.3
          │       │   └── i-slint-backend-winit v1.19.1
          │       │       ├── i-slint-backend-selector v1.19.1
          │       │       │   └── slint v1.19.1
          │       │       │       └── snm-app v0.1.0
          │       │       └── slint v1.19.1 (*)
          │       ├── glutin-winit v0.5.0
          │       │   └── i-slint-backend-winit v1.19.1 (*)
          │       └── i-slint-backend-winit v1.19.1 (*)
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
          │   └── snm-dns v0.1.0
          │       └── snm-daemon v0.1.0
          ├── hickory-proto v0.26.4
          │   ├── hickory-net v0.26.4 (*)
          │   └── snm-dns v0.1.0 (*)
          ├── jni v0.22.4
          │   ├── android-activity v0.6.1 (*)
          │   ├── hickory-net v0.26.4 (*)
          │   ├── hickory-proto v0.26.4 (*)
          │   ├── rustls-platform-verifier v0.7.1
          │   │   └── snm-daemon v0.1.0 (*)
          │   └── webbrowser v1.2.8
          │       ├── i-slint-backend-winit v1.19.1 (*)
          │       └── snm-app v0.1.0 (*)
          ├── lyon_extra v1.1.0
          │   ├── i-slint-compiler v1.19.1
          │   │   └── slint-macros v1.19.1
          │   │       └── slint v1.19.1 (*)
          │   └── i-slint-core v1.19.1 (*)
          ├── maxminddb v0.33.0
          │   └── snm-app v0.1.0 (*)
          ├── muda v0.21.2
          │   └── i-slint-backend-winit v1.19.1 (*)
          ├── muda v0.22.2
          │   └── tray-icon v0.27.0
          │       └── snm-app v0.1.0 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   └── snm-daemon v0.1.0 (*)
          ├── redox_users v0.5.3
          │   └── dirs-sys v0.5.0
          │       └── dirs v7.0.0
          │           └── snm-app v0.1.0 (*)
          ├── rsqlite-vfs v0.2.0
          │   └── sqlite-wasm-rs v0.6.3
          │       └── rusqlite v0.43.0
          │           └── snm-app v0.1.0 (*)
          ├── smithay-client-toolkit v0.20.0
          │   └── smithay-clipboard v0.7.3
          │       └── i-slint-backend-winit v1.19.1 (*)
          ├── tauri-winrt-notification v0.8.1
          │   └── notify-rust v4.19.0
          │       └── snm-app v0.1.0 (*)
          ├── tray-icon v0.27.0 (*)
          ├── wgpu-core v30.0.2 (*)
          └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'tiny-skia'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:486:1
    │  
486 │ ╭ tiny-skia 0.11.4 registry+https://github.com/rust-lang/crates.io-index
487 │ │ tiny-skia 0.12.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ tiny-skia v0.11.4
      └── sctk-adwaita v0.10.1
          └── winit v0.30.13
              ├── accesskit_winit v0.34.3
              │   └── i-slint-backend-winit v1.19.1
              │       ├── i-slint-backend-selector v1.19.1
              │       │   └── slint v1.19.1
              │       │       └── snm-app v0.1.0
              │       └── slint v1.19.1 (*)
              ├── glutin-winit v0.5.0
              │   └── i-slint-backend-winit v1.19.1 (*)
              └── i-slint-backend-winit v1.19.1 (*)
    ├ tiny-skia v0.12.0
      └── resvg v0.49.0
          ├── i-slint-common v1.19.1
          │   ├── (build) i-slint-backend-selector v1.19.1
          │   │   └── slint v1.19.1
          │   │       └── snm-app v0.1.0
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
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:488:1
    │  
488 │ ╭ tiny-skia-path 0.11.4 registry+https://github.com/rust-lang/crates.io-index
489 │ │ tiny-skia-path 0.12.0 registry+https://github.com/rust-lang/crates.io-index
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
                  │       │       └── snm-app v0.1.0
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
      │       │   │       └── snm-app v0.1.0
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
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:570:1
    │  
570 │ ╭ windows 0.58.0 registry+https://github.com/rust-lang/crates.io-index
571 │ │ windows 0.62.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows v0.58.0
      └── systemicons v0.9.13
          └── snm-app v0.1.0
    ├ windows v0.62.2
      ├── accesskit_windows v0.35.3
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       └── snm-app v0.1.0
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
      │   └── snm-app v0.1.0 (*)
      ├── tauri-winrt-notification v0.8.1
      │   └── notify-rust v4.19.0
      │       └── snm-app v0.1.0 (*)
      └── wgpu-hal v30.0.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-core'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:573:1
    │  
573 │ ╭ windows-core 0.58.0 registry+https://github.com/rust-lang/crates.io-index
574 │ │ windows-core 0.62.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-core v0.58.0
      └── windows v0.58.0
          └── systemicons v0.9.13
              └── snm-app v0.1.0
    ├ windows-core v0.62.2
      ├── accesskit_windows v0.35.3
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       └── snm-app v0.1.0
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
      │   └── chrono v0.4.45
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
      │   │   └── snm-app v0.1.0 (*)
      │   ├── tauri-winrt-notification v0.8.1
      │   │   └── notify-rust v4.19.0
      │   │       └── snm-app v0.1.0 (*)
      │   └── wgpu-hal v30.0.2 (*)
      ├── windows-collections v0.3.2
      │   └── windows v0.62.2 (*)
      ├── windows-future v0.3.2
      │   └── windows v0.62.2 (*)
      └── windows-numerics v0.3.1
          └── windows v0.62.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-implement'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:576:1
    │  
576 │ ╭ windows-implement 0.58.0 registry+https://github.com/rust-lang/crates.io-index
577 │ │ windows-implement 0.60.2 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-implement v0.58.0
      └── windows-core v0.58.0
          └── windows v0.58.0
              └── systemicons v0.9.13
                  └── snm-app v0.1.0
    ├ windows-implement v0.60.2
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       └── snm-app v0.1.0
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
          │   └── chrono v0.4.45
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
          │   │   └── snm-app v0.1.0 (*)
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.0
          │   │       └── snm-app v0.1.0 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-interface'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:578:1
    │  
578 │ ╭ windows-interface 0.58.0 registry+https://github.com/rust-lang/crates.io-index
579 │ │ windows-interface 0.59.3 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-interface v0.58.0
      └── windows-core v0.58.0
          └── windows v0.58.0
              └── systemicons v0.9.13
                  └── snm-app v0.1.0
    ├ windows-interface v0.59.3
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       └── snm-app v0.1.0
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
          │   └── chrono v0.4.45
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
          │   │   └── snm-app v0.1.0 (*)
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.0
          │   │       └── snm-app v0.1.0 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-link'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:580:1
    │  
580 │ ╭ windows-link 0.2.1 registry+https://github.com/rust-lang/crates.io-index
581 │ │ windows-link 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-link v0.2.1
      ├── chrono v0.4.45
      │   └── i-slint-core v1.19.1
      │       ├── i-slint-backend-selector v1.19.1
      │       │   └── slint v1.19.1
      │       │       └── snm-app v0.1.0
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
      │   └── x11rb v0.13.2
      │       ├── arboard v3.6.1
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── snm-app v0.1.0 (*)
      │       ├── snm-app v0.1.0 (*)
      │       ├── softbuffer v0.4.8
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │       └── winit v0.30.13
      │           ├── accesskit_winit v0.34.3
      │           │   └── i-slint-backend-winit v1.19.1 (*)
      │           ├── glutin-winit v0.5.0
      │           │   └── i-slint-backend-winit v1.19.1 (*)
      │           └── i-slint-backend-winit v1.19.1 (*)
      ├── jni v0.22.4
      │   ├── android-activity v0.6.1
      │   │   └── winit v0.30.13 (*)
      │   ├── hickory-net v0.26.4
      │   │   └── snm-dns v0.1.0
      │   │       └── snm-daemon v0.1.0
      │   ├── hickory-proto v0.26.4
      │   │   ├── hickory-net v0.26.4 (*)
      │   │   └── snm-dns v0.1.0 (*)
      │   ├── rustls-platform-verifier v0.7.1
      │   │   └── snm-daemon v0.1.0 (*)
      │   └── webbrowser v1.2.8
      │       ├── i-slint-backend-winit v1.19.1 (*)
      │       └── snm-app v0.1.0 (*)
      ├── parking_lot_core v0.9.12
      │   └── parking_lot v0.12.5
      │       ├── arboard v3.6.1 (*)
      │       ├── wgpu-core v30.0.2
      │       │   └── wgpu v30.0.2
      │       │       ├── i-slint-core v1.19.1 (*)
      │       │       └── i-slint-renderer-skia v1.19.1 (*)
      │       └── wgpu-hal v30.0.2
      │           ├── i-slint-renderer-skia v1.19.1 (*)
      │           ├── wgpu v30.0.2 (*)
      │           ├── wgpu-core v30.0.2 (*)
      │           ├── wgpu-core-deps-apple v30.0.2
      │           │   └── wgpu-core v30.0.2 (*)
      │           └── wgpu-core-deps-windows-linux-android v30.0.2
      │               └── wgpu-core v30.0.2 (*)
      ├── windows-core v0.62.2
      │   ├── accesskit_windows v0.35.3
      │   │   └── accesskit_winit v0.34.3 (*)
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
      │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   ├── iana-time-zone v0.1.65
      │   │   └── chrono v0.4.45 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   ├── windows v0.62.2
      │   │   ├── accesskit_windows v0.35.3 (*)
      │   │   ├── fontique v0.12.0 (*)
      │   │   ├── gpu-allocator v0.28.0
      │   │   │   └── wgpu-hal v30.0.2 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   ├── i-slint-core v1.19.1 (*)
      │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── skia-safe v0.157.0
      │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── sysinfo v0.40.5
      │   │   │   └── snm-app v0.1.0 (*)
      │   │   ├── tauri-winrt-notification v0.8.1
      │   │   │   └── notify-rust v4.19.0
      │   │   │       └── snm-app v0.1.0 (*)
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
      │   ├── async-io v2.6.0
      │   │   ├── async-process v2.6.0
      │   │   │   └── zbus v5.19.0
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
      │   │   │           └── snm-app v0.1.0 (*)
      │   │   ├── async-signal v0.2.15
      │   │   │   └── async-process v2.6.0 (*)
      │   │   ├── ksni v0.3.9 (*)
      │   │   └── zbus v5.19.0 (*)
      │   ├── interprocess v2.4.11
      │   │   ├── snm-daemon v0.1.0 (*)
      │   │   └── snm-ipc v0.1.0
      │   │       ├── snm-app v0.1.0 (*)
      │   │       └── snm-daemon v0.1.0 (*)
      │   ├── mio v1.2.5
      │   │   ├── mdns-sd v0.13.11
      │   │   │   └── snm-app v0.1.0 (*)
      │   │   └── tokio v1.54.1
      │   │       ├── h2 v0.4.20
      │   │       │   └── hickory-net v0.26.4 (*)
      │   │       ├── hickory-net v0.26.4 (*)
      │   │       ├── snm-dns v0.1.0 (*)
      │   │       ├── tokio-rustls v0.26.6
      │   │       │   └── hickory-net v0.26.4 (*)
      │   │       ├── tokio-util v0.7.20
      │   │       │   └── h2 v0.4.20 (*)
      │   │       └── wasm-bindgen-futures v0.4.80
      │   │           ├── rfd v0.18.0
      │   │           │   └── snm-app v0.1.0 (*)
      │   │           └── winit v0.30.13 (*)
      │   ├── rfd v0.18.0 (*)
      │   ├── snm-app v0.1.0 (*)
      │   ├── snm-daemon v0.1.0 (*)
      │   ├── snm-fw v0.1.0
      │   │   ├── snm-app v0.1.0 (*)
      │   │   └── snm-daemon v0.1.0 (*)
      │   ├── softbuffer v0.4.8 (*)
      │   ├── tokio v1.54.1 (*)
      │   ├── windows-service v0.8.1
      │   │   └── snm-daemon v0.1.0 (*)
      │   ├── zbus v5.19.0 (*)
      │   ├── zbus v6.6.0
      │   │   └── notify-rust v4.19.0 (*)
      │   └── zruntime v0.2.4
      │       └── zbus v6.6.0 (*)
      ├── windows-targets v0.53.5
      │   ├── libloading v0.8.8
      │   │   ├── ash v0.38.0+1.3.281
      │   │   │   ├── gpu-allocator v0.28.0 (*)
      │   │   │   └── wgpu-hal v30.0.2 (*)
      │   │   ├── clang-sys v1.9.1
      │   │   │   ├── bindgen v0.72.1
      │   │   │   │   └── (build) netstat2 v0.11.2
      │   │   │   │       ├── snm-app v0.1.0 (*)
      │   │   │   │       └── snm-daemon v0.1.0 (*)
      │   │   │   └── bindgen v0.73.2
      │   │   │       └── (build) skia-bindings v0.157.0
      │   │   │           └── skia-safe v0.157.0 (*)
      │   │   ├── dlib v0.5.3
      │   │   │   ├── wayland-sys v0.31.11
      │   │   │   │   ├── glutin v0.32.3
      │   │   │   │   │   ├── glutin-winit v0.5.0 (*)
      │   │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   │   └── wayland-backend v0.3.17
      │   │   │   │       ├── calloop-wayland-source v0.3.0
      │   │   │   │       │   └── smithay-client-toolkit v0.19.2
      │   │   │   │       │       ├── sctk-adwaita v0.10.1
      │   │   │   │       │       │   └── winit v0.30.13 (*)
      │   │   │   │       │       └── winit v0.30.13 (*)
      │   │   │   │       ├── calloop-wayland-source v0.4.1
      │   │   │   │       │   └── smithay-client-toolkit v0.20.0
      │   │   │   │       │       └── smithay-clipboard v0.7.3
      │   │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       ├── rfd v0.18.0 (*)
      │   │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       ├── smithay-clipboard v0.7.3 (*)
      │   │   │   │       ├── softbuffer v0.4.8 (*)
      │   │   │   │       ├── wayland-client v0.31.15
      │   │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
      │   │   │   │       │   ├── rfd v0.18.0 (*)
      │   │   │   │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │       │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       │   ├── softbuffer v0.4.8 (*)
      │   │   │   │       │   ├── wayland-cursor v0.31.14
      │   │   │   │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │       │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       │   ├── wayland-protocols v0.32.13
      │   │   │   │       │   │   ├── rfd v0.18.0 (*)
      │   │   │   │       │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │       │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       │   │   ├── wayland-protocols-experimental v20250721.0.1
      │   │   │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       │   │   ├── wayland-protocols-misc v0.3.12
      │   │   │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       │   │   ├── wayland-protocols-plasma v0.3.12
      │   │   │   │       │   │   │   └── winit v0.30.13 (*)
      │   │   │   │       │   │   ├── wayland-protocols-wlr v0.3.12
      │   │   │   │       │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │       │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       │   │   └── winit v0.30.13 (*)
      │   │   │   │       │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │   │       │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │   │       │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │   │       │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │   │       │   └── winit v0.30.13 (*)
      │   │   │   │       ├── wayland-csd-frame v0.3.0
      │   │   │   │       │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │       │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │       ├── wayland-protocols v0.32.13 (*)
      │   │   │   │       ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │   │       ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │   │       ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │   │       ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │   │       └── winit v0.30.13 (*)
      │   │   │   ├── xkbcommon-dl v0.4.2
      │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   └── yeslogic-fontconfig-sys v6.0.2
      │   │   │       └── fontique v0.12.0 (*)
      │   │   ├── glutin v0.32.3 (*)
      │   │   ├── snm-app v0.1.0 (*)
      │   │   ├── tiny-xlib v0.2.5
      │   │   │   └── softbuffer v0.4.8 (*)
      │   │   ├── wgpu-hal v30.0.2 (*)
      │   │   └── x11rb v0.13.2 (*)
      │   └── windows-sys v0.60.2
      │       ├── arboard v3.6.1 (*)
      │       ├── dns-lookup v4.0.2
      │       │   └── snm-app v0.1.0 (*)
      │       ├── muda v0.21.2
      │       │   └── i-slint-backend-winit v1.19.1 (*)
      │       ├── muda v0.22.2
      │       │   └── tray-icon v0.27.0
      │       │       └── snm-app v0.1.0 (*)
      │       ├── socket2 v0.6.5
      │       │   ├── dns-lookup v4.0.2 (*)
      │       │   ├── tokio v1.54.1 (*)
      │       │   ├── zbus v6.6.0 (*)
      │       │   └── zruntime v0.2.4 (*)
      │       ├── tray-icon v0.27.0 (*)
      │       ├── uds_windows v1.2.1
      │       │   ├── zbus v5.19.0 (*)
      │       │   └── zbus v6.6.0 (*)
      │       └── zip v9.9.0
      │           └── snm-app v0.1.0 (*)
      ├── windows-threading v0.2.1
      │   └── windows-future v0.3.2 (*)
      └── windows-version v0.1.7
          └── tauri-winrt-notification v0.8.1 (*)
    ├ windows-link v0.101.0
      └── windows-sys v0.101.0
          ├── async-signal v0.2.15
          │   └── async-process v2.6.0
          │       └── zbus v5.19.0
          │           ├── accesskit_unix v0.24.2
          │           │   └── accesskit_winit v0.34.3
          │           │       └── i-slint-backend-winit v1.19.1
          │           │           ├── i-slint-backend-selector v1.19.1
          │           │           │   └── slint v1.19.1
          │           │           │       └── snm-app v0.1.0
          │           │           └── slint v1.19.1 (*)
          │           ├── atspi-common v0.13.0
          │           │   ├── accesskit_atspi_common v0.21.2
          │           │   │   └── accesskit_unix v0.24.2 (*)
          │           │   ├── atspi v0.29.0
          │           │   │   └── accesskit_unix v0.24.2 (*)
          │           │   └── atspi-proxies v0.13.0
          │           │       └── atspi v0.29.0 (*)
          │           ├── atspi-proxies v0.13.0 (*)
          │           ├── i-slint-backend-winit v1.19.1 (*)
          │           └── ksni v0.3.9
          │               ├── i-slint-core v1.19.1
          │               │   ├── i-slint-backend-selector v1.19.1 (*)
          │               │   ├── i-slint-backend-winit v1.19.1 (*)
          │               │   ├── i-slint-renderer-femtovg v1.19.1
          │               │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │               │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │               │   │   └── slint v1.19.1 (*)
          │               │   ├── i-slint-renderer-skia v1.19.1
          │               │   │   └── i-slint-backend-winit v1.19.1 (*)
          │               │   ├── i-slint-renderer-software v1.19.1
          │               │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │               │   │   └── slint v1.19.1 (*)
          │               │   └── slint v1.19.1 (*)
          │               └── snm-app v0.1.0 (*)
          └── polling v3.12.0
              ├── async-io v2.6.0
              │   ├── async-process v2.6.0 (*)
              │   ├── async-signal v0.2.15 (*)
              │   ├── ksni v0.3.9 (*)
              │   └── zbus v5.19.0 (*)
              ├── calloop v0.13.0
              │   ├── calloop-wayland-source v0.3.0
              │   │   └── smithay-client-toolkit v0.19.2
              │   │       ├── sctk-adwaita v0.10.1
              │   │       │   └── winit v0.30.13
              │   │       │       ├── accesskit_winit v0.34.3 (*)
              │   │       │       ├── glutin-winit v0.5.0
              │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
              │   │       │       └── i-slint-backend-winit v1.19.1 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── smithay-client-toolkit v0.19.2 (*)
              │   └── winit v0.30.13 (*)
              └── calloop v0.14.5
                  ├── calloop-wayland-source v0.4.1
                  │   └── smithay-client-toolkit v0.20.0
                  │       └── smithay-clipboard v0.7.3
                  │           └── i-slint-backend-winit v1.19.1 (*)
                  └── smithay-client-toolkit v0.20.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-result'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:583:1
    │  
583 │ ╭ windows-result 0.2.0 registry+https://github.com/rust-lang/crates.io-index
584 │ │ windows-result 0.4.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-result v0.2.0
      ├── windows-core v0.58.0
      │   └── windows v0.58.0
      │       └── systemicons v0.9.13
      │           └── snm-app v0.1.0
      └── windows-strings v0.1.0
          └── windows-core v0.58.0 (*)
    ├ windows-result v0.4.1
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       └── snm-app v0.1.0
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
          │   └── chrono v0.4.45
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
          │   │   └── snm-app v0.1.0 (*)
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.0
          │   │       └── snm-app v0.1.0 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows-strings'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:586:1
    │  
586 │ ╭ windows-strings 0.1.0 registry+https://github.com/rust-lang/crates.io-index
587 │ │ windows-strings 0.5.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-strings v0.1.0
      └── windows-core v0.58.0
          └── windows v0.58.0
              └── systemicons v0.9.13
                  └── snm-app v0.1.0
    ├ windows-strings v0.5.1
      └── windows-core v0.62.2
          ├── accesskit_windows v0.35.3
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       └── snm-app v0.1.0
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
          │   └── chrono v0.4.45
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
          │   │   └── snm-app v0.1.0 (*)
          │   ├── tauri-winrt-notification v0.8.1
          │   │   └── notify-rust v4.19.0
          │   │       └── snm-app v0.1.0 (*)
          │   └── wgpu-hal v30.0.2 (*)
          ├── windows-collections v0.3.2
          │   └── windows v0.62.2 (*)
          ├── windows-future v0.3.2
          │   └── windows v0.62.2 (*)
          └── windows-numerics v0.3.1
              └── windows v0.62.2 (*)

warning[duplicate]: found 6 duplicate entries for crate 'windows-sys'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:588:1
    │  
588 │ ╭ windows-sys 0.48.0 registry+https://github.com/rust-lang/crates.io-index
589 │ │ windows-sys 0.52.0 registry+https://github.com/rust-lang/crates.io-index
590 │ │ windows-sys 0.59.0 registry+https://github.com/rust-lang/crates.io-index
591 │ │ windows-sys 0.60.2 registry+https://github.com/rust-lang/crates.io-index
592 │ │ windows-sys 0.61.2 registry+https://github.com/rust-lang/crates.io-index
593 │ │ windows-sys 0.101.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-sys v0.48.0
      └── winapi-util v0.1.11
          ├── same-file v1.0.6
          │   └── walkdir v2.5.1
          │       └── (build) jni v0.22.4
          │           ├── android-activity v0.6.1
          │           │   └── winit v0.30.13
          │           │       ├── accesskit_winit v0.34.3
          │           │       │   └── i-slint-backend-winit v1.19.1
          │           │       │       ├── i-slint-backend-selector v1.19.1
          │           │       │       │   └── slint v1.19.1
          │           │       │       │       └── snm-app v0.1.0
          │           │       │       └── slint v1.19.1 (*)
          │           │       ├── glutin-winit v0.5.0
          │           │       │   └── i-slint-backend-winit v1.19.1 (*)
          │           │       └── i-slint-backend-winit v1.19.1 (*)
          │           ├── hickory-net v0.26.4
          │           │   └── snm-dns v0.1.0
          │           │       └── snm-daemon v0.1.0
          │           ├── hickory-proto v0.26.4
          │           │   ├── hickory-net v0.26.4 (*)
          │           │   └── snm-dns v0.1.0 (*)
          │           ├── rustls-platform-verifier v0.7.1
          │           │   └── snm-daemon v0.1.0 (*)
          │           └── webbrowser v1.2.8
          │               ├── i-slint-backend-winit v1.19.1 (*)
          │               └── snm-app v0.1.0 (*)
          └── walkdir v2.5.1 (*)
    ├ windows-sys v0.52.0
      ├── errno v0.3.15
      │   ├── rustix v0.38.44
      │   │   ├── calloop v0.13.0
      │   │   │   ├── calloop-wayland-source v0.3.0
      │   │   │   │   └── smithay-client-toolkit v0.19.2
      │   │   │   │       ├── sctk-adwaita v0.10.1
      │   │   │   │       │   └── winit v0.30.13
      │   │   │   │       │       ├── accesskit_winit v0.34.3
      │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
      │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
      │   │   │   │       │       │       │   └── slint v1.19.1
      │   │   │   │       │       │       │       └── snm-app v0.1.0
      │   │   │   │       │       │       └── slint v1.19.1 (*)
      │   │   │   │       │       ├── glutin-winit v0.5.0
      │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       └── winit v0.30.13 (*)
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   └── winit v0.30.13 (*)
      │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   └── winit v0.30.13 (*)
      │   ├── rustix v1.1.6
      │   │   ├── async-io v2.6.0
      │   │   │   ├── async-process v2.6.0
      │   │   │   │   └── zbus v5.19.0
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
      │   │   │   │           └── snm-app v0.1.0 (*)
      │   │   │   ├── async-signal v0.2.15
      │   │   │   │   └── async-process v2.6.0 (*)
      │   │   │   ├── ksni v0.3.9 (*)
      │   │   │   └── zbus v5.19.0 (*)
      │   │   ├── async-process v2.6.0 (*)
      │   │   ├── async-signal v0.2.15 (*)
      │   │   ├── calloop v0.14.5
      │   │   │   ├── calloop-wayland-source v0.4.1
      │   │   │   │   └── smithay-client-toolkit v0.20.0
      │   │   │   │       └── smithay-clipboard v0.7.3
      │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   ├── calloop-wayland-source v0.4.1 (*)
      │   │   ├── gethostname v1.1.0
      │   │   │   └── x11rb v0.13.2
      │   │   │       ├── arboard v3.6.1
      │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │   └── snm-app v0.1.0 (*)
      │   │   │       ├── snm-app v0.1.0 (*)
      │   │   │       ├── softbuffer v0.4.8
      │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │       └── winit v0.30.13 (*)
      │   │   ├── nfq v0.2.6
      │   │   │   └── snm-daemon v0.1.0
      │   │   ├── polling v3.12.0
      │   │   │   ├── async-io v2.6.0 (*)
      │   │   │   ├── calloop v0.13.0 (*)
      │   │   │   └── calloop v0.14.5 (*)
      │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   ├── softbuffer v0.4.8 (*)
      │   │   ├── tempfile v3.27.0
      │   │   │   ├── snm-fw v0.1.0
      │   │   │   │   ├── snm-app v0.1.0 (*)
      │   │   │   │   └── snm-daemon v0.1.0 (*)
      │   │   │   └── uds_windows v1.2.1
      │   │   │       ├── zbus v5.19.0 (*)
      │   │   │       └── zbus v6.6.0
      │   │   │           └── notify-rust v4.19.0
      │   │   │               └── snm-app v0.1.0 (*)
      │   │   ├── wayland-backend v0.3.17
      │   │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   ├── calloop-wayland-source v0.4.1 (*)
      │   │   │   ├── rfd v0.18.0
      │   │   │   │   └── snm-app v0.1.0 (*)
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── smithay-clipboard v0.7.3 (*)
      │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   ├── wayland-client v0.31.15
      │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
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
      │   │   ├── xattr v1.7.0
      │   │   │   └── tar v0.4.46
      │   │   │       └── (build) skia-bindings v0.157.0
      │   │   │           └── skia-safe v0.157.0
      │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
      │   │   ├── zbus v5.19.0 (*)
      │   │   ├── zbus v6.6.0 (*)
      │   │   └── zruntime v0.2.4
      │   │       └── zbus v6.6.0 (*)
      │   └── signal-hook-registry v1.4.9
      │       ├── async-signal v0.2.15 (*)
      │       └── signal-hook v0.3.18
      │           └── snm-daemon v0.1.0 (*)
      ├── glutin v0.32.3
      │   ├── glutin-winit v0.5.0 (*)
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── i-slint-renderer-skia v1.19.1 (*)
      ├── glutin_egl_sys v0.7.1
      │   └── glutin v0.32.3 (*)
      ├── ring v0.17.14
      │   ├── rcgen v0.14.10
      │   │   └── snm-daemon v0.1.0 (*)
      │   ├── rustls v0.23.48
      │   │   ├── hickory-net v0.26.4
      │   │   │   └── snm-dns v0.1.0
      │   │   │       └── snm-daemon v0.1.0 (*)
      │   │   ├── rustls-platform-verifier v0.7.1
      │   │   │   └── snm-daemon v0.1.0 (*)
      │   │   ├── snm-daemon v0.1.0 (*)
      │   │   ├── snm-dns v0.1.0 (*)
      │   │   ├── tokio-rustls v0.26.6
      │   │   │   └── hickory-net v0.26.4 (*)
      │   │   └── ureq v2.12.1
      │   │       └── snm-app v0.1.0 (*)
      │   └── rustls-webpki v0.103.17
      │       ├── rustls v0.23.48 (*)
      │       └── rustls-platform-verifier v0.7.1 (*)
      ├── rustix v1.1.6 (*)
      ├── rustls-platform-verifier v0.7.1 (*)
      ├── socket2 v0.5.10
      │   ├── mdns-sd v0.13.11
      │   │   └── snm-app v0.1.0 (*)
      │   └── snm-daemon v0.1.0 (*)
      ├── tempfile v3.27.0 (*)
      └── winit v0.30.13 (*)
    ├ windows-sys v0.59.0
      ├── dirs-sys v0.5.0
      │   └── dirs v7.0.0
      │       └── snm-app v0.1.0
      ├── if-addrs v0.13.4
      │   └── mdns-sd v0.13.11
      │       └── snm-app v0.1.0 (*)
      ├── rustix v0.38.44
      │   ├── calloop v0.13.0
      │   │   ├── calloop-wayland-source v0.3.0
      │   │   │   └── smithay-client-toolkit v0.19.2
      │   │   │       ├── sctk-adwaita v0.10.1
      │   │   │       │   └── winit v0.30.13
      │   │   │       │       ├── accesskit_winit v0.34.3
      │   │   │       │       │   └── i-slint-backend-winit v1.19.1
      │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
      │   │   │       │       │       │   └── slint v1.19.1
      │   │   │       │       │       │       └── snm-app v0.1.0 (*)
      │   │   │       │       │       └── slint v1.19.1 (*)
      │   │   │       │       ├── glutin-winit v0.5.0
      │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       └── winit v0.30.13 (*)
      │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   └── winit v0.30.13 (*)
      │   ├── calloop-wayland-source v0.3.0 (*)
      │   ├── smithay-client-toolkit v0.19.2 (*)
      │   └── winit v0.30.13 (*)
      └── winreg v0.56.0
          └── embed-resource v3.0.12
              └── (build) snm-app v0.1.0 (*)
    ├ windows-sys v0.60.2
      ├── arboard v3.6.1
      │   ├── i-slint-backend-winit v1.19.1
      │   │   ├── i-slint-backend-selector v1.19.1
      │   │   │   └── slint v1.19.1
      │   │   │       └── snm-app v0.1.0
      │   │   └── slint v1.19.1 (*)
      │   └── snm-app v0.1.0 (*)
      ├── dns-lookup v4.0.2
      │   └── snm-app v0.1.0 (*)
      ├── muda v0.21.2
      │   └── i-slint-backend-winit v1.19.1 (*)
      ├── muda v0.22.2
      │   └── tray-icon v0.27.0
      │       └── snm-app v0.1.0 (*)
      ├── socket2 v0.6.5
      │   ├── dns-lookup v4.0.2 (*)
      │   ├── tokio v1.54.1
      │   │   ├── h2 v0.4.20
      │   │   │   └── hickory-net v0.26.4
      │   │   │       └── snm-dns v0.1.0
      │   │   │           └── snm-daemon v0.1.0
      │   │   ├── hickory-net v0.26.4 (*)
      │   │   ├── snm-dns v0.1.0 (*)
      │   │   ├── tokio-rustls v0.26.6
      │   │   │   └── hickory-net v0.26.4 (*)
      │   │   ├── tokio-util v0.7.20
      │   │   │   └── h2 v0.4.20 (*)
      │   │   └── wasm-bindgen-futures v0.4.80
      │   │       ├── rfd v0.18.0
      │   │       │   └── snm-app v0.1.0 (*)
      │   │       └── winit v0.30.13
      │   │           ├── accesskit_winit v0.34.3
      │   │           │   └── i-slint-backend-winit v1.19.1 (*)
      │   │           ├── glutin-winit v0.5.0
      │   │           │   └── i-slint-backend-winit v1.19.1 (*)
      │   │           └── i-slint-backend-winit v1.19.1 (*)
      │   ├── zbus v6.6.0
      │   │   └── notify-rust v4.19.0
      │   │       └── snm-app v0.1.0 (*)
      │   └── zruntime v0.2.4
      │       └── zbus v6.6.0 (*)
      ├── tray-icon v0.27.0 (*)
      ├── uds_windows v1.2.1
      │   ├── zbus v5.19.0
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
      │   │       │   ├── i-slint-renderer-skia v1.19.1
      │   │       │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │       │   ├── i-slint-renderer-software v1.19.1
      │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │       │   │   └── slint v1.19.1 (*)
      │   │       │   └── slint v1.19.1 (*)
      │   │       └── snm-app v0.1.0 (*)
      │   └── zbus v6.6.0 (*)
      └── zip v9.9.0
          └── snm-app v0.1.0 (*)
    ├ windows-sys v0.61.2
      ├── async-io v2.6.0
      │   ├── async-process v2.6.0
      │   │   └── zbus v5.19.0
      │   │       ├── accesskit_unix v0.24.2
      │   │       │   └── accesskit_winit v0.34.3
      │   │       │       └── i-slint-backend-winit v1.19.1
      │   │       │           ├── i-slint-backend-selector v1.19.1
      │   │       │           │   └── slint v1.19.1
      │   │       │           │       └── snm-app v0.1.0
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
      │   │           └── snm-app v0.1.0 (*)
      │   ├── async-signal v0.2.15
      │   │   └── async-process v2.6.0 (*)
      │   ├── ksni v0.3.9 (*)
      │   └── zbus v5.19.0 (*)
      ├── interprocess v2.4.11
      │   ├── snm-daemon v0.1.0
      │   └── snm-ipc v0.1.0
      │       ├── snm-app v0.1.0 (*)
      │       └── snm-daemon v0.1.0 (*)
      ├── mio v1.2.5
      │   ├── mdns-sd v0.13.11
      │   │   └── snm-app v0.1.0 (*)
      │   └── tokio v1.54.1
      │       ├── h2 v0.4.20
      │       │   └── hickory-net v0.26.4
      │       │       └── snm-dns v0.1.0
      │       │           └── snm-daemon v0.1.0 (*)
      │       ├── hickory-net v0.26.4 (*)
      │       ├── snm-dns v0.1.0 (*)
      │       ├── tokio-rustls v0.26.6
      │       │   └── hickory-net v0.26.4 (*)
      │       ├── tokio-util v0.7.20
      │       │   └── h2 v0.4.20 (*)
      │       └── wasm-bindgen-futures v0.4.80
      │           ├── rfd v0.18.0
      │           │   └── snm-app v0.1.0 (*)
      │           └── winit v0.30.13
      │               ├── accesskit_winit v0.34.3 (*)
      │               ├── glutin-winit v0.5.0
      │               │   └── i-slint-backend-winit v1.19.1 (*)
      │               └── i-slint-backend-winit v1.19.1 (*)
      ├── rfd v0.18.0 (*)
      ├── snm-app v0.1.0 (*)
      ├── snm-daemon v0.1.0 (*)
      ├── snm-fw v0.1.0
      │   ├── snm-app v0.1.0 (*)
      │   └── snm-daemon v0.1.0 (*)
      ├── softbuffer v0.4.8
      │   ├── i-slint-backend-winit v1.19.1 (*)
      │   └── i-slint-renderer-skia v1.19.1 (*)
      ├── tokio v1.54.1 (*)
      ├── windows-service v0.8.1
      │   └── snm-daemon v0.1.0 (*)
      ├── zbus v5.19.0 (*)
      ├── zbus v6.6.0
      │   └── notify-rust v4.19.0
      │       └── snm-app v0.1.0 (*)
      └── zruntime v0.2.4
          └── zbus v6.6.0 (*)
    ├ windows-sys v0.101.0
      ├── async-signal v0.2.15
      │   └── async-process v2.6.0
      │       └── zbus v5.19.0
      │           ├── accesskit_unix v0.24.2
      │           │   └── accesskit_winit v0.34.3
      │           │       └── i-slint-backend-winit v1.19.1
      │           │           ├── i-slint-backend-selector v1.19.1
      │           │           │   └── slint v1.19.1
      │           │           │       └── snm-app v0.1.0
      │           │           └── slint v1.19.1 (*)
      │           ├── atspi-common v0.13.0
      │           │   ├── accesskit_atspi_common v0.21.2
      │           │   │   └── accesskit_unix v0.24.2 (*)
      │           │   ├── atspi v0.29.0
      │           │   │   └── accesskit_unix v0.24.2 (*)
      │           │   └── atspi-proxies v0.13.0
      │           │       └── atspi v0.29.0 (*)
      │           ├── atspi-proxies v0.13.0 (*)
      │           ├── i-slint-backend-winit v1.19.1 (*)
      │           └── ksni v0.3.9
      │               ├── i-slint-core v1.19.1
      │               │   ├── i-slint-backend-selector v1.19.1 (*)
      │               │   ├── i-slint-backend-winit v1.19.1 (*)
      │               │   ├── i-slint-renderer-femtovg v1.19.1
      │               │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │               │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │               │   │   └── slint v1.19.1 (*)
      │               │   ├── i-slint-renderer-skia v1.19.1
      │               │   │   └── i-slint-backend-winit v1.19.1 (*)
      │               │   ├── i-slint-renderer-software v1.19.1
      │               │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │               │   │   └── slint v1.19.1 (*)
      │               │   └── slint v1.19.1 (*)
      │               └── snm-app v0.1.0 (*)
      └── polling v3.12.0
          ├── async-io v2.6.0
          │   ├── async-process v2.6.0 (*)
          │   ├── async-signal v0.2.15 (*)
          │   ├── ksni v0.3.9 (*)
          │   └── zbus v5.19.0 (*)
          ├── calloop v0.13.0
          │   ├── calloop-wayland-source v0.3.0
          │   │   └── smithay-client-toolkit v0.19.2
          │   │       ├── sctk-adwaita v0.10.1
          │   │       │   └── winit v0.30.13
          │   │       │       ├── accesskit_winit v0.34.3 (*)
          │   │       │       ├── glutin-winit v0.5.0
          │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │       └── winit v0.30.13 (*)
          │   ├── smithay-client-toolkit v0.19.2 (*)
          │   └── winit v0.30.13 (*)
          └── calloop v0.14.5
              ├── calloop-wayland-source v0.4.1
              │   └── smithay-client-toolkit v0.20.0
              │       └── smithay-clipboard v0.7.3
              │           └── i-slint-backend-winit v1.19.1 (*)
              └── smithay-client-toolkit v0.20.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows-targets'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:594:1
    │  
594 │ ╭ windows-targets 0.48.5 registry+https://github.com/rust-lang/crates.io-index
595 │ │ windows-targets 0.52.6 registry+https://github.com/rust-lang/crates.io-index
596 │ │ windows-targets 0.53.5 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows-targets v0.48.5
      └── windows-sys v0.48.0
          └── winapi-util v0.1.11
              ├── same-file v1.0.6
              │   └── walkdir v2.5.1
              │       └── (build) jni v0.22.4
              │           ├── android-activity v0.6.1
              │           │   └── winit v0.30.13
              │           │       ├── accesskit_winit v0.34.3
              │           │       │   └── i-slint-backend-winit v1.19.1
              │           │       │       ├── i-slint-backend-selector v1.19.1
              │           │       │       │   └── slint v1.19.1
              │           │       │       │       └── snm-app v0.1.0
              │           │       │       └── slint v1.19.1 (*)
              │           │       ├── glutin-winit v0.5.0
              │           │       │   └── i-slint-backend-winit v1.19.1 (*)
              │           │       └── i-slint-backend-winit v1.19.1 (*)
              │           ├── hickory-net v0.26.4
              │           │   └── snm-dns v0.1.0
              │           │       └── snm-daemon v0.1.0
              │           ├── hickory-proto v0.26.4
              │           │   ├── hickory-net v0.26.4 (*)
              │           │   └── snm-dns v0.1.0 (*)
              │           ├── rustls-platform-verifier v0.7.1
              │           │   └── snm-daemon v0.1.0 (*)
              │           └── webbrowser v1.2.8
              │               ├── i-slint-backend-winit v1.19.1 (*)
              │               └── snm-app v0.1.0 (*)
              └── walkdir v2.5.1 (*)
    ├ windows-targets v0.52.6
      ├── windows v0.58.0
      │   └── systemicons v0.9.13
      │       └── snm-app v0.1.0
      ├── windows-core v0.58.0
      │   └── windows v0.58.0 (*)
      ├── windows-result v0.2.0
      │   ├── windows-core v0.58.0 (*)
      │   └── windows-strings v0.1.0
      │       └── windows-core v0.58.0 (*)
      ├── windows-strings v0.1.0 (*)
      ├── windows-sys v0.52.0
      │   ├── errno v0.3.15
      │   │   ├── rustix v0.38.44
      │   │   │   ├── calloop v0.13.0
      │   │   │   │   ├── calloop-wayland-source v0.3.0
      │   │   │   │   │   └── smithay-client-toolkit v0.19.2
      │   │   │   │   │       ├── sctk-adwaita v0.10.1
      │   │   │   │   │       │   └── winit v0.30.13
      │   │   │   │   │       │       ├── accesskit_winit v0.34.3
      │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
      │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
      │   │   │   │   │       │       │       │   └── slint v1.19.1
      │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
      │   │   │   │   │       │       │       └── slint v1.19.1 (*)
      │   │   │   │   │       │       ├── glutin-winit v0.5.0
      │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │       └── winit v0.30.13 (*)
      │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   └── winit v0.30.13 (*)
      │   │   ├── rustix v1.1.6
      │   │   │   ├── async-io v2.6.0
      │   │   │   │   ├── async-process v2.6.0
      │   │   │   │   │   └── zbus v5.19.0
      │   │   │   │   │       ├── accesskit_unix v0.24.2
      │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
      │   │   │   │   │       ├── atspi-common v0.13.0
      │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
      │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   │   │       │   ├── atspi v0.29.0
      │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
      │   │   │   │   │       │   └── atspi-proxies v0.13.0
      │   │   │   │   │       │       └── atspi v0.29.0 (*)
      │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
      │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │       └── ksni v0.3.9
      │   │   │   │   │           ├── i-slint-core v1.19.1
      │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │           │   │   └── slint v1.19.1 (*)
      │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
      │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
      │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   │           │   │   └── slint v1.19.1 (*)
      │   │   │   │   │           │   └── slint v1.19.1 (*)
      │   │   │   │   │           └── snm-app v0.1.0 (*)
      │   │   │   │   ├── async-signal v0.2.15
      │   │   │   │   │   └── async-process v2.6.0 (*)
      │   │   │   │   ├── ksni v0.3.9 (*)
      │   │   │   │   └── zbus v5.19.0 (*)
      │   │   │   ├── async-process v2.6.0 (*)
      │   │   │   ├── async-signal v0.2.15 (*)
      │   │   │   ├── calloop v0.14.5
      │   │   │   │   ├── calloop-wayland-source v0.4.1
      │   │   │   │   │   └── smithay-client-toolkit v0.20.0
      │   │   │   │   │       └── smithay-clipboard v0.7.3
      │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── calloop-wayland-source v0.4.1 (*)
      │   │   │   ├── gethostname v1.1.0
      │   │   │   │   └── x11rb v0.13.2
      │   │   │   │       ├── arboard v3.6.1
      │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       │   └── snm-app v0.1.0 (*)
      │   │   │   │       ├── snm-app v0.1.0 (*)
      │   │   │   │       ├── softbuffer v0.4.8
      │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   │       └── winit v0.30.13 (*)
      │   │   │   ├── nfq v0.2.6
      │   │   │   │   └── snm-daemon v0.1.0
      │   │   │   ├── polling v3.12.0
      │   │   │   │   ├── async-io v2.6.0 (*)
      │   │   │   │   ├── calloop v0.13.0 (*)
      │   │   │   │   └── calloop v0.14.5 (*)
      │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   ├── tempfile v3.27.0
      │   │   │   │   ├── snm-fw v0.1.0
      │   │   │   │   │   ├── snm-app v0.1.0 (*)
      │   │   │   │   │   └── snm-daemon v0.1.0 (*)
      │   │   │   │   └── uds_windows v1.2.1
      │   │   │   │       ├── zbus v5.19.0 (*)
      │   │   │   │       └── zbus v6.6.0
      │   │   │   │           └── notify-rust v4.19.0
      │   │   │   │               └── snm-app v0.1.0 (*)
      │   │   │   ├── wayland-backend v0.3.17
      │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
      │   │   │   │   ├── rfd v0.18.0
      │   │   │   │   │   └── snm-app v0.1.0 (*)
      │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
      │   │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   │   ├── wayland-client v0.31.15
      │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
      │   │   │   │   │   ├── rfd v0.18.0 (*)
      │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   ├── softbuffer v0.4.8 (*)
      │   │   │   │   │   ├── wayland-cursor v0.31.14
      │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   ├── wayland-protocols v0.32.13
      │   │   │   │   │   │   ├── rfd v0.18.0 (*)
      │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
      │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
      │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
      │   │   │   │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
      │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   │   ├── wayland-csd-frame v0.3.0
      │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
      │   │   │   │   ├── wayland-protocols v0.32.13 (*)
      │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
      │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
      │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
      │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
      │   │   │   │   └── winit v0.30.13 (*)
      │   │   │   ├── wayland-client v0.31.15 (*)
      │   │   │   ├── wayland-cursor v0.31.14 (*)
      │   │   │   ├── x11rb v0.13.2 (*)
      │   │   │   ├── xattr v1.7.0
      │   │   │   │   └── tar v0.4.46
      │   │   │   │       └── (build) skia-bindings v0.157.0
      │   │   │   │           └── skia-safe v0.157.0
      │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   ├── zbus v5.19.0 (*)
      │   │   │   ├── zbus v6.6.0 (*)
      │   │   │   └── zruntime v0.2.4
      │   │   │       └── zbus v6.6.0 (*)
      │   │   └── signal-hook-registry v1.4.9
      │   │       ├── async-signal v0.2.15 (*)
      │   │       └── signal-hook v0.3.18
      │   │           └── snm-daemon v0.1.0 (*)
      │   ├── glutin v0.32.3
      │   │   ├── glutin-winit v0.5.0 (*)
      │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   ├── glutin_egl_sys v0.7.1
      │   │   └── glutin v0.32.3 (*)
      │   ├── ring v0.17.14
      │   │   ├── rcgen v0.14.10
      │   │   │   └── snm-daemon v0.1.0 (*)
      │   │   ├── rustls v0.23.48
      │   │   │   ├── hickory-net v0.26.4
      │   │   │   │   └── snm-dns v0.1.0
      │   │   │   │       └── snm-daemon v0.1.0 (*)
      │   │   │   ├── rustls-platform-verifier v0.7.1
      │   │   │   │   └── snm-daemon v0.1.0 (*)
      │   │   │   ├── snm-daemon v0.1.0 (*)
      │   │   │   ├── snm-dns v0.1.0 (*)
      │   │   │   ├── tokio-rustls v0.26.6
      │   │   │   │   └── hickory-net v0.26.4 (*)
      │   │   │   └── ureq v2.12.1
      │   │   │       └── snm-app v0.1.0 (*)
      │   │   └── rustls-webpki v0.103.17
      │   │       ├── rustls v0.23.48 (*)
      │   │       └── rustls-platform-verifier v0.7.1 (*)
      │   ├── rustix v1.1.6 (*)
      │   ├── rustls-platform-verifier v0.7.1 (*)
      │   ├── socket2 v0.5.10
      │   │   ├── mdns-sd v0.13.11
      │   │   │   └── snm-app v0.1.0 (*)
      │   │   └── snm-daemon v0.1.0 (*)
      │   ├── tempfile v3.27.0 (*)
      │   └── winit v0.30.13 (*)
      └── windows-sys v0.59.0
          ├── dirs-sys v0.5.0
          │   └── dirs v7.0.0
          │       └── snm-app v0.1.0 (*)
          ├── if-addrs v0.13.4
          │   └── mdns-sd v0.13.11 (*)
          ├── rustix v0.38.44 (*)
          └── winreg v0.56.0
              └── embed-resource v3.0.12
                  └── (build) snm-app v0.1.0 (*)
    ├ windows-targets v0.53.5
      ├── libloading v0.8.8
      │   ├── ash v0.38.0+1.3.281
      │   │   ├── gpu-allocator v0.28.0
      │   │   │   └── wgpu-hal v30.0.2
      │   │   │       ├── i-slint-renderer-skia v1.19.1
      │   │   │       │   └── i-slint-backend-winit v1.19.1
      │   │   │       │       ├── i-slint-backend-selector v1.19.1
      │   │   │       │       │   └── slint v1.19.1
      │   │   │       │       │       └── snm-app v0.1.0
      │   │   │       │       └── slint v1.19.1 (*)
      │   │   │       ├── wgpu v30.0.2
      │   │   │       │   ├── i-slint-core v1.19.1
      │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
      │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
      │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │   │   │   └── slint v1.19.1 (*)
      │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
      │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
      │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │   │   │   └── slint v1.19.1 (*)
      │   │   │       │   │   └── slint v1.19.1 (*)
      │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │       ├── wgpu-core v30.0.2
      │   │   │       │   └── wgpu v30.0.2 (*)
      │   │   │       ├── wgpu-core-deps-apple v30.0.2
      │   │   │       │   └── wgpu-core v30.0.2 (*)
      │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
      │   │   │           └── wgpu-core v30.0.2 (*)
      │   │   └── wgpu-hal v30.0.2 (*)
      │   ├── clang-sys v1.9.1
      │   │   ├── bindgen v0.72.1
      │   │   │   └── (build) netstat2 v0.11.2
      │   │   │       ├── snm-app v0.1.0 (*)
      │   │   │       └── snm-daemon v0.1.0
      │   │   └── bindgen v0.73.2
      │   │       └── (build) skia-bindings v0.157.0
      │   │           └── skia-safe v0.157.0
      │   │               └── i-slint-renderer-skia v1.19.1 (*)
      │   ├── dlib v0.5.3
      │   │   ├── wayland-sys v0.31.11
      │   │   │   ├── glutin v0.32.3
      │   │   │   │   ├── glutin-winit v0.5.0
      │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   ├── softbuffer v0.4.8
      │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
      │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
      │   │   │   └── wayland-backend v0.3.17
      │   │   │       ├── calloop-wayland-source v0.3.0
      │   │   │       │   └── smithay-client-toolkit v0.19.2
      │   │   │       │       ├── sctk-adwaita v0.10.1
      │   │   │       │       │   └── winit v0.30.13
      │   │   │       │       │       ├── accesskit_winit v0.34.3
      │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
      │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       │       └── winit v0.30.13 (*)
      │   │   │       ├── calloop-wayland-source v0.4.1
      │   │   │       │   └── smithay-client-toolkit v0.20.0
      │   │   │       │       └── smithay-clipboard v0.7.3
      │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
      │   │   │       ├── rfd v0.18.0
      │   │   │       │   └── snm-app v0.1.0 (*)
      │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
      │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
      │   │   │       ├── smithay-clipboard v0.7.3 (*)
      │   │   │       ├── softbuffer v0.4.8 (*)
      │   │   │       ├── wayland-client v0.31.15
      │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
      │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
      │   ├── snm-app v0.1.0 (*)
      │   ├── tiny-xlib v0.2.5
      │   │   └── softbuffer v0.4.8 (*)
      │   ├── wgpu-hal v30.0.2 (*)
      │   └── x11rb v0.13.2
      │       ├── arboard v3.6.1
      │       │   ├── i-slint-backend-winit v1.19.1 (*)
      │       │   └── snm-app v0.1.0 (*)
      │       ├── snm-app v0.1.0 (*)
      │       ├── softbuffer v0.4.8 (*)
      │       └── winit v0.30.13 (*)
      └── windows-sys v0.60.2
          ├── arboard v3.6.1 (*)
          ├── dns-lookup v4.0.2
          │   └── snm-app v0.1.0 (*)
          ├── muda v0.21.2
          │   └── i-slint-backend-winit v1.19.1 (*)
          ├── muda v0.22.2
          │   └── tray-icon v0.27.0
          │       └── snm-app v0.1.0 (*)
          ├── socket2 v0.6.5
          │   ├── dns-lookup v4.0.2 (*)
          │   ├── tokio v1.54.1
          │   │   ├── h2 v0.4.20
          │   │   │   └── hickory-net v0.26.4
          │   │   │       └── snm-dns v0.1.0
          │   │   │           └── snm-daemon v0.1.0 (*)
          │   │   ├── hickory-net v0.26.4 (*)
          │   │   ├── snm-dns v0.1.0 (*)
          │   │   ├── tokio-rustls v0.26.6
          │   │   │   └── hickory-net v0.26.4 (*)
          │   │   ├── tokio-util v0.7.20
          │   │   │   └── h2 v0.4.20 (*)
          │   │   └── wasm-bindgen-futures v0.4.80
          │   │       ├── rfd v0.18.0 (*)
          │   │       └── winit v0.30.13 (*)
          │   ├── zbus v6.6.0
          │   │   └── notify-rust v4.19.0
          │   │       └── snm-app v0.1.0 (*)
          │   └── zruntime v0.2.4
          │       └── zbus v6.6.0 (*)
          ├── tray-icon v0.27.0 (*)
          ├── uds_windows v1.2.1
          │   ├── zbus v5.19.0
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
          │   │       ├── i-slint-core v1.19.1 (*)
          │   │       └── snm-app v0.1.0 (*)
          │   └── zbus v6.6.0 (*)
          └── zip v9.9.0
              └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows_aarch64_gnullvm'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:599:1
    │  
599 │ ╭ windows_aarch64_gnullvm 0.48.5 registry+https://github.com/rust-lang/crates.io-index
600 │ │ windows_aarch64_gnullvm 0.52.6 registry+https://github.com/rust-lang/crates.io-index
601 │ │ windows_aarch64_gnullvm 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_aarch64_gnullvm v0.48.5
      └── windows-targets v0.48.5
          └── windows-sys v0.48.0
              └── winapi-util v0.1.11
                  ├── same-file v1.0.6
                  │   └── walkdir v2.5.1
                  │       └── (build) jni v0.22.4
                  │           ├── android-activity v0.6.1
                  │           │   └── winit v0.30.13
                  │           │       ├── accesskit_winit v0.34.3
                  │           │       │   └── i-slint-backend-winit v1.19.1
                  │           │       │       ├── i-slint-backend-selector v1.19.1
                  │           │       │       │   └── slint v1.19.1
                  │           │       │       │       └── snm-app v0.1.0
                  │           │       │       └── slint v1.19.1 (*)
                  │           │       ├── glutin-winit v0.5.0
                  │           │       │   └── i-slint-backend-winit v1.19.1 (*)
                  │           │       └── i-slint-backend-winit v1.19.1 (*)
                  │           ├── hickory-net v0.26.4
                  │           │   └── snm-dns v0.1.0
                  │           │       └── snm-daemon v0.1.0
                  │           ├── hickory-proto v0.26.4
                  │           │   ├── hickory-net v0.26.4 (*)
                  │           │   └── snm-dns v0.1.0 (*)
                  │           ├── rustls-platform-verifier v0.7.1
                  │           │   └── snm-daemon v0.1.0 (*)
                  │           └── webbrowser v1.2.8
                  │               ├── i-slint-backend-winit v1.19.1 (*)
                  │               └── snm-app v0.1.0 (*)
                  └── walkdir v2.5.1 (*)
    ├ windows_aarch64_gnullvm v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_aarch64_gnullvm v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows_aarch64_msvc'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:602:1
    │  
602 │ ╭ windows_aarch64_msvc 0.48.5 registry+https://github.com/rust-lang/crates.io-index
603 │ │ windows_aarch64_msvc 0.52.6 registry+https://github.com/rust-lang/crates.io-index
604 │ │ windows_aarch64_msvc 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_aarch64_msvc v0.48.5
      └── windows-targets v0.48.5
          └── windows-sys v0.48.0
              └── winapi-util v0.1.11
                  ├── same-file v1.0.6
                  │   └── walkdir v2.5.1
                  │       └── (build) jni v0.22.4
                  │           ├── android-activity v0.6.1
                  │           │   └── winit v0.30.13
                  │           │       ├── accesskit_winit v0.34.3
                  │           │       │   └── i-slint-backend-winit v1.19.1
                  │           │       │       ├── i-slint-backend-selector v1.19.1
                  │           │       │       │   └── slint v1.19.1
                  │           │       │       │       └── snm-app v0.1.0
                  │           │       │       └── slint v1.19.1 (*)
                  │           │       ├── glutin-winit v0.5.0
                  │           │       │   └── i-slint-backend-winit v1.19.1 (*)
                  │           │       └── i-slint-backend-winit v1.19.1 (*)
                  │           ├── hickory-net v0.26.4
                  │           │   └── snm-dns v0.1.0
                  │           │       └── snm-daemon v0.1.0
                  │           ├── hickory-proto v0.26.4
                  │           │   ├── hickory-net v0.26.4 (*)
                  │           │   └── snm-dns v0.1.0 (*)
                  │           ├── rustls-platform-verifier v0.7.1
                  │           │   └── snm-daemon v0.1.0 (*)
                  │           └── webbrowser v1.2.8
                  │               ├── i-slint-backend-winit v1.19.1 (*)
                  │               └── snm-app v0.1.0 (*)
                  └── walkdir v2.5.1 (*)
    ├ windows_aarch64_msvc v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_aarch64_msvc v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows_i686_gnu'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:605:1
    │  
605 │ ╭ windows_i686_gnu 0.48.5 registry+https://github.com/rust-lang/crates.io-index
606 │ │ windows_i686_gnu 0.52.6 registry+https://github.com/rust-lang/crates.io-index
607 │ │ windows_i686_gnu 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_i686_gnu v0.48.5
      └── windows-targets v0.48.5
          └── windows-sys v0.48.0
              └── winapi-util v0.1.11
                  ├── same-file v1.0.6
                  │   └── walkdir v2.5.1
                  │       └── (build) jni v0.22.4
                  │           ├── android-activity v0.6.1
                  │           │   └── winit v0.30.13
                  │           │       ├── accesskit_winit v0.34.3
                  │           │       │   └── i-slint-backend-winit v1.19.1
                  │           │       │       ├── i-slint-backend-selector v1.19.1
                  │           │       │       │   └── slint v1.19.1
                  │           │       │       │       └── snm-app v0.1.0
                  │           │       │       └── slint v1.19.1 (*)
                  │           │       ├── glutin-winit v0.5.0
                  │           │       │   └── i-slint-backend-winit v1.19.1 (*)
                  │           │       └── i-slint-backend-winit v1.19.1 (*)
                  │           ├── hickory-net v0.26.4
                  │           │   └── snm-dns v0.1.0
                  │           │       └── snm-daemon v0.1.0
                  │           ├── hickory-proto v0.26.4
                  │           │   ├── hickory-net v0.26.4 (*)
                  │           │   └── snm-dns v0.1.0 (*)
                  │           ├── rustls-platform-verifier v0.7.1
                  │           │   └── snm-daemon v0.1.0 (*)
                  │           └── webbrowser v1.2.8
                  │               ├── i-slint-backend-winit v1.19.1 (*)
                  │               └── snm-app v0.1.0 (*)
                  └── walkdir v2.5.1 (*)
    ├ windows_i686_gnu v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_i686_gnu v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'windows_i686_gnullvm'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:608:1
    │  
608 │ ╭ windows_i686_gnullvm 0.52.6 registry+https://github.com/rust-lang/crates.io-index
609 │ │ windows_i686_gnullvm 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰─────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_i686_gnullvm v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_i686_gnullvm v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows_i686_msvc'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:610:1
    │  
610 │ ╭ windows_i686_msvc 0.48.5 registry+https://github.com/rust-lang/crates.io-index
611 │ │ windows_i686_msvc 0.52.6 registry+https://github.com/rust-lang/crates.io-index
612 │ │ windows_i686_msvc 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰──────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_i686_msvc v0.48.5
      └── windows-targets v0.48.5
          └── windows-sys v0.48.0
              └── winapi-util v0.1.11
                  ├── same-file v1.0.6
                  │   └── walkdir v2.5.1
                  │       └── (build) jni v0.22.4
                  │           ├── android-activity v0.6.1
                  │           │   └── winit v0.30.13
                  │           │       ├── accesskit_winit v0.34.3
                  │           │       │   └── i-slint-backend-winit v1.19.1
                  │           │       │       ├── i-slint-backend-selector v1.19.1
                  │           │       │       │   └── slint v1.19.1
                  │           │       │       │       └── snm-app v0.1.0
                  │           │       │       └── slint v1.19.1 (*)
                  │           │       ├── glutin-winit v0.5.0
                  │           │       │   └── i-slint-backend-winit v1.19.1 (*)
                  │           │       └── i-slint-backend-winit v1.19.1 (*)
                  │           ├── hickory-net v0.26.4
                  │           │   └── snm-dns v0.1.0
                  │           │       └── snm-daemon v0.1.0
                  │           ├── hickory-proto v0.26.4
                  │           │   ├── hickory-net v0.26.4 (*)
                  │           │   └── snm-dns v0.1.0 (*)
                  │           ├── rustls-platform-verifier v0.7.1
                  │           │   └── snm-daemon v0.1.0 (*)
                  │           └── webbrowser v1.2.8
                  │               ├── i-slint-backend-winit v1.19.1 (*)
                  │               └── snm-app v0.1.0 (*)
                  └── walkdir v2.5.1 (*)
    ├ windows_i686_msvc v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_i686_msvc v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows_x86_64_gnu'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:613:1
    │  
613 │ ╭ windows_x86_64_gnu 0.48.5 registry+https://github.com/rust-lang/crates.io-index
614 │ │ windows_x86_64_gnu 0.52.6 registry+https://github.com/rust-lang/crates.io-index
615 │ │ windows_x86_64_gnu 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_x86_64_gnu v0.48.5
      └── windows-targets v0.48.5
          └── windows-sys v0.48.0
              └── winapi-util v0.1.11
                  ├── same-file v1.0.6
                  │   └── walkdir v2.5.1
                  │       └── (build) jni v0.22.4
                  │           ├── android-activity v0.6.1
                  │           │   └── winit v0.30.13
                  │           │       ├── accesskit_winit v0.34.3
                  │           │       │   └── i-slint-backend-winit v1.19.1
                  │           │       │       ├── i-slint-backend-selector v1.19.1
                  │           │       │       │   └── slint v1.19.1
                  │           │       │       │       └── snm-app v0.1.0
                  │           │       │       └── slint v1.19.1 (*)
                  │           │       ├── glutin-winit v0.5.0
                  │           │       │   └── i-slint-backend-winit v1.19.1 (*)
                  │           │       └── i-slint-backend-winit v1.19.1 (*)
                  │           ├── hickory-net v0.26.4
                  │           │   └── snm-dns v0.1.0
                  │           │       └── snm-daemon v0.1.0
                  │           ├── hickory-proto v0.26.4
                  │           │   ├── hickory-net v0.26.4 (*)
                  │           │   └── snm-dns v0.1.0 (*)
                  │           ├── rustls-platform-verifier v0.7.1
                  │           │   └── snm-daemon v0.1.0 (*)
                  │           └── webbrowser v1.2.8
                  │               ├── i-slint-backend-winit v1.19.1 (*)
                  │               └── snm-app v0.1.0 (*)
                  └── walkdir v2.5.1 (*)
    ├ windows_x86_64_gnu v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_x86_64_gnu v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows_x86_64_gnullvm'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:616:1
    │  
616 │ ╭ windows_x86_64_gnullvm 0.48.5 registry+https://github.com/rust-lang/crates.io-index
617 │ │ windows_x86_64_gnullvm 0.52.6 registry+https://github.com/rust-lang/crates.io-index
618 │ │ windows_x86_64_gnullvm 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_x86_64_gnullvm v0.48.5
      └── windows-targets v0.48.5
          └── windows-sys v0.48.0
              └── winapi-util v0.1.11
                  ├── same-file v1.0.6
                  │   └── walkdir v2.5.1
                  │       └── (build) jni v0.22.4
                  │           ├── android-activity v0.6.1
                  │           │   └── winit v0.30.13
                  │           │       ├── accesskit_winit v0.34.3
                  │           │       │   └── i-slint-backend-winit v1.19.1
                  │           │       │       ├── i-slint-backend-selector v1.19.1
                  │           │       │       │   └── slint v1.19.1
                  │           │       │       │       └── snm-app v0.1.0
                  │           │       │       └── slint v1.19.1 (*)
                  │           │       ├── glutin-winit v0.5.0
                  │           │       │   └── i-slint-backend-winit v1.19.1 (*)
                  │           │       └── i-slint-backend-winit v1.19.1 (*)
                  │           ├── hickory-net v0.26.4
                  │           │   └── snm-dns v0.1.0
                  │           │       └── snm-daemon v0.1.0
                  │           ├── hickory-proto v0.26.4
                  │           │   ├── hickory-net v0.26.4 (*)
                  │           │   └── snm-dns v0.1.0 (*)
                  │           ├── rustls-platform-verifier v0.7.1
                  │           │   └── snm-daemon v0.1.0 (*)
                  │           └── webbrowser v1.2.8
                  │               ├── i-slint-backend-winit v1.19.1 (*)
                  │               └── snm-app v0.1.0 (*)
                  └── walkdir v2.5.1 (*)
    ├ windows_x86_64_gnullvm v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_x86_64_gnullvm v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 3 duplicate entries for crate 'windows_x86_64_msvc'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:619:1
    │  
619 │ ╭ windows_x86_64_msvc 0.48.5 registry+https://github.com/rust-lang/crates.io-index
620 │ │ windows_x86_64_msvc 0.52.6 registry+https://github.com/rust-lang/crates.io-index
621 │ │ windows_x86_64_msvc 0.53.1 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ windows_x86_64_msvc v0.48.5
      └── windows-targets v0.48.5
          └── windows-sys v0.48.0
              └── winapi-util v0.1.11
                  ├── same-file v1.0.6
                  │   └── walkdir v2.5.1
                  │       └── (build) jni v0.22.4
                  │           ├── android-activity v0.6.1
                  │           │   └── winit v0.30.13
                  │           │       ├── accesskit_winit v0.34.3
                  │           │       │   └── i-slint-backend-winit v1.19.1
                  │           │       │       ├── i-slint-backend-selector v1.19.1
                  │           │       │       │   └── slint v1.19.1
                  │           │       │       │       └── snm-app v0.1.0
                  │           │       │       └── slint v1.19.1 (*)
                  │           │       ├── glutin-winit v0.5.0
                  │           │       │   └── i-slint-backend-winit v1.19.1 (*)
                  │           │       └── i-slint-backend-winit v1.19.1 (*)
                  │           ├── hickory-net v0.26.4
                  │           │   └── snm-dns v0.1.0
                  │           │       └── snm-daemon v0.1.0
                  │           ├── hickory-proto v0.26.4
                  │           │   ├── hickory-net v0.26.4 (*)
                  │           │   └── snm-dns v0.1.0 (*)
                  │           ├── rustls-platform-verifier v0.7.1
                  │           │   └── snm-daemon v0.1.0 (*)
                  │           └── webbrowser v1.2.8
                  │               ├── i-slint-backend-winit v1.19.1 (*)
                  │               └── snm-app v0.1.0 (*)
                  └── walkdir v2.5.1 (*)
    ├ windows_x86_64_msvc v0.52.6
      └── windows-targets v0.52.6
          ├── windows v0.58.0
          │   └── systemicons v0.9.13
          │       └── snm-app v0.1.0
          ├── windows-core v0.58.0
          │   └── windows v0.58.0 (*)
          ├── windows-result v0.2.0
          │   ├── windows-core v0.58.0 (*)
          │   └── windows-strings v0.1.0
          │       └── windows-core v0.58.0 (*)
          ├── windows-strings v0.1.0 (*)
          ├── windows-sys v0.52.0
          │   ├── errno v0.3.15
          │   │   ├── rustix v0.38.44
          │   │   │   ├── calloop v0.13.0
          │   │   │   │   ├── calloop-wayland-source v0.3.0
          │   │   │   │   │   └── smithay-client-toolkit v0.19.2
          │   │   │   │   │       ├── sctk-adwaita v0.10.1
          │   │   │   │   │       │   └── winit v0.30.13
          │   │   │   │   │       │       ├── accesskit_winit v0.34.3
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1
          │   │   │   │   │       │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │   │   │       │       │       │   └── slint v1.19.1
          │   │   │   │   │       │       │       │       └── snm-app v0.1.0 (*)
          │   │   │   │   │       │       │       └── slint v1.19.1 (*)
          │   │   │   │   │       │       ├── glutin-winit v0.5.0
          │   │   │   │   │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   └── winit v0.30.13 (*)
          │   │   ├── rustix v1.1.6
          │   │   │   ├── async-io v2.6.0
          │   │   │   │   ├── async-process v2.6.0
          │   │   │   │   │   └── zbus v5.19.0
          │   │   │   │   │       ├── accesskit_unix v0.24.2
          │   │   │   │   │       │   └── accesskit_winit v0.34.3 (*)
          │   │   │   │   │       ├── atspi-common v0.13.0
          │   │   │   │   │       │   ├── accesskit_atspi_common v0.21.2
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   ├── atspi v0.29.0
          │   │   │   │   │       │   │   └── accesskit_unix v0.24.2 (*)
          │   │   │   │   │       │   └── atspi-proxies v0.13.0
          │   │   │   │   │       │       └── atspi v0.29.0 (*)
          │   │   │   │   │       ├── atspi-proxies v0.13.0 (*)
          │   │   │   │   │       ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │       └── ksni v0.3.9
          │   │   │   │   │           ├── i-slint-core v1.19.1
          │   │   │   │   │           │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-skia v1.19.1
          │   │   │   │   │           │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   ├── i-slint-renderer-software v1.19.1
          │   │   │   │   │           │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   │           │   │   └── slint v1.19.1 (*)
          │   │   │   │   │           │   └── slint v1.19.1 (*)
          │   │   │   │   │           └── snm-app v0.1.0 (*)
          │   │   │   │   ├── async-signal v0.2.15
          │   │   │   │   │   └── async-process v2.6.0 (*)
          │   │   │   │   ├── ksni v0.3.9 (*)
          │   │   │   │   └── zbus v5.19.0 (*)
          │   │   │   ├── async-process v2.6.0 (*)
          │   │   │   ├── async-signal v0.2.15 (*)
          │   │   │   ├── calloop v0.14.5
          │   │   │   │   ├── calloop-wayland-source v0.4.1
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0
          │   │   │   │   │       └── smithay-clipboard v0.7.3
          │   │   │   │   │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   ├── gethostname v1.1.0
          │   │   │   │   └── x11rb v0.13.2
          │   │   │   │       ├── arboard v3.6.1
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │   │       ├── softbuffer v0.4.8
          │   │   │   │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   │       └── winit v0.30.13 (*)
          │   │   │   ├── nfq v0.2.6
          │   │   │   │   └── snm-daemon v0.1.0
          │   │   │   ├── polling v3.12.0
          │   │   │   │   ├── async-io v2.6.0 (*)
          │   │   │   │   ├── calloop v0.13.0 (*)
          │   │   │   │   └── calloop v0.14.5 (*)
          │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   ├── tempfile v3.27.0
          │   │   │   │   ├── snm-fw v0.1.0
          │   │   │   │   │   ├── snm-app v0.1.0 (*)
          │   │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   │   └── uds_windows v1.2.1
          │   │   │   │       ├── zbus v5.19.0 (*)
          │   │   │   │       └── zbus v6.6.0
          │   │   │   │           └── notify-rust v4.19.0
          │   │   │   │               └── snm-app v0.1.0 (*)
          │   │   │   ├── wayland-backend v0.3.17
          │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   ├── rfd v0.18.0
          │   │   │   │   │   └── snm-app v0.1.0 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── smithay-clipboard v0.7.3 (*)
          │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   ├── wayland-client v0.31.15
          │   │   │   │   │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │   │   │   ├── calloop-wayland-source v0.4.1 (*)
          │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── softbuffer v0.4.8 (*)
          │   │   │   │   │   ├── wayland-cursor v0.31.14
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   ├── wayland-protocols v0.32.13
          │   │   │   │   │   │   ├── rfd v0.18.0 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-misc v0.3.12
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12
          │   │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12
          │   │   │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   │   ├── wayland-csd-frame v0.3.0
          │   │   │   │   │   ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │   │   │   └── smithay-client-toolkit v0.20.0 (*)
          │   │   │   │   ├── wayland-protocols v0.32.13 (*)
          │   │   │   │   ├── wayland-protocols-experimental v20250721.0.1 (*)
          │   │   │   │   ├── wayland-protocols-misc v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-plasma v0.3.12 (*)
          │   │   │   │   ├── wayland-protocols-wlr v0.3.12 (*)
          │   │   │   │   └── winit v0.30.13 (*)
          │   │   │   ├── wayland-client v0.31.15 (*)
          │   │   │   ├── wayland-cursor v0.31.14 (*)
          │   │   │   ├── x11rb v0.13.2 (*)
          │   │   │   ├── xattr v1.7.0
          │   │   │   │   └── tar v0.4.46
          │   │   │   │       └── (build) skia-bindings v0.157.0
          │   │   │   │           └── skia-safe v0.157.0
          │   │   │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── zbus v5.19.0 (*)
          │   │   │   ├── zbus v6.6.0 (*)
          │   │   │   └── zruntime v0.2.4
          │   │   │       └── zbus v6.6.0 (*)
          │   │   └── signal-hook-registry v1.4.9
          │   │       ├── async-signal v0.2.15 (*)
          │   │       └── signal-hook v0.3.18
          │   │           └── snm-daemon v0.1.0 (*)
          │   ├── glutin v0.32.3
          │   │   ├── glutin-winit v0.5.0 (*)
          │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── glutin_egl_sys v0.7.1
          │   │   └── glutin v0.32.3 (*)
          │   ├── ring v0.17.14
          │   │   ├── rcgen v0.14.10
          │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   ├── rustls v0.23.48
          │   │   │   ├── hickory-net v0.26.4
          │   │   │   │   └── snm-dns v0.1.0
          │   │   │   │       └── snm-daemon v0.1.0 (*)
          │   │   │   ├── rustls-platform-verifier v0.7.1
          │   │   │   │   └── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-daemon v0.1.0 (*)
          │   │   │   ├── snm-dns v0.1.0 (*)
          │   │   │   ├── tokio-rustls v0.26.6
          │   │   │   │   └── hickory-net v0.26.4 (*)
          │   │   │   └── ureq v2.12.1
          │   │   │       └── snm-app v0.1.0 (*)
          │   │   └── rustls-webpki v0.103.17
          │   │       ├── rustls v0.23.48 (*)
          │   │       └── rustls-platform-verifier v0.7.1 (*)
          │   ├── rustix v1.1.6 (*)
          │   ├── rustls-platform-verifier v0.7.1 (*)
          │   ├── socket2 v0.5.10
          │   │   ├── mdns-sd v0.13.11
          │   │   │   └── snm-app v0.1.0 (*)
          │   │   └── snm-daemon v0.1.0 (*)
          │   ├── tempfile v3.27.0 (*)
          │   └── winit v0.30.13 (*)
          └── windows-sys v0.59.0
              ├── dirs-sys v0.5.0
              │   └── dirs v7.0.0
              │       └── snm-app v0.1.0 (*)
              ├── if-addrs v0.13.4
              │   └── mdns-sd v0.13.11 (*)
              ├── rustix v0.38.44 (*)
              └── winreg v0.56.0
                  └── embed-resource v3.0.12
                      └── (build) snm-app v0.1.0 (*)
    ├ windows_x86_64_msvc v0.53.1
      └── windows-targets v0.53.5
          ├── libloading v0.8.8
          │   ├── ash v0.38.0+1.3.281
          │   │   ├── gpu-allocator v0.28.0
          │   │   │   └── wgpu-hal v30.0.2
          │   │   │       ├── i-slint-renderer-skia v1.19.1
          │   │   │       │   └── i-slint-backend-winit v1.19.1
          │   │   │       │       ├── i-slint-backend-selector v1.19.1
          │   │   │       │       │   └── slint v1.19.1
          │   │   │       │       │       └── snm-app v0.1.0
          │   │   │       │       └── slint v1.19.1 (*)
          │   │   │       ├── wgpu v30.0.2
          │   │   │       │   ├── i-slint-core v1.19.1
          │   │   │       │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-femtovg v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-selector v1.19.1 (*)
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       │   │   ├── i-slint-renderer-software v1.19.1
          │   │   │       │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │   │   │   └── slint v1.19.1 (*)
          │   │   │       │   │   └── slint v1.19.1 (*)
          │   │   │       │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │       ├── wgpu-core v30.0.2
          │   │   │       │   └── wgpu v30.0.2 (*)
          │   │   │       ├── wgpu-core-deps-apple v30.0.2
          │   │   │       │   └── wgpu-core v30.0.2 (*)
          │   │   │       └── wgpu-core-deps-windows-linux-android v30.0.2
          │   │   │           └── wgpu-core v30.0.2 (*)
          │   │   └── wgpu-hal v30.0.2 (*)
          │   ├── clang-sys v1.9.1
          │   │   ├── bindgen v0.72.1
          │   │   │   └── (build) netstat2 v0.11.2
          │   │   │       ├── snm-app v0.1.0 (*)
          │   │   │       └── snm-daemon v0.1.0
          │   │   └── bindgen v0.73.2
          │   │       └── (build) skia-bindings v0.157.0
          │   │           └── skia-safe v0.157.0
          │   │               └── i-slint-renderer-skia v1.19.1 (*)
          │   ├── dlib v0.5.3
          │   │   ├── wayland-sys v0.31.11
          │   │   │   ├── glutin v0.32.3
          │   │   │   │   ├── glutin-winit v0.5.0
          │   │   │   │   │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   ├── softbuffer v0.4.8
          │   │   │   │   ├── i-slint-backend-winit v1.19.1 (*)
          │   │   │   │   └── i-slint-renderer-skia v1.19.1 (*)
          │   │   │   └── wayland-backend v0.3.17
          │   │   │       ├── calloop-wayland-source v0.3.0
          │   │   │       │   └── smithay-client-toolkit v0.19.2
          │   │   │       │       ├── sctk-adwaita v0.10.1
          │   │   │       │       │   └── winit v0.30.13
          │   │   │       │       │       ├── accesskit_winit v0.34.3
          │   │   │       │       │       │   └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       │       ├── glutin-winit v0.5.0 (*)
          │   │   │       │       │       └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       │       └── winit v0.30.13 (*)
          │   │   │       ├── calloop-wayland-source v0.4.1
          │   │   │       │   └── smithay-client-toolkit v0.20.0
          │   │   │       │       └── smithay-clipboard v0.7.3
          │   │   │       │           └── i-slint-backend-winit v1.19.1 (*)
          │   │   │       ├── rfd v0.18.0
          │   │   │       │   └── snm-app v0.1.0 (*)
          │   │   │       ├── smithay-client-toolkit v0.19.2 (*)
          │   │   │       ├── smithay-client-toolkit v0.20.0 (*)
          │   │   │       ├── smithay-clipboard v0.7.3 (*)
          │   │   │       ├── softbuffer v0.4.8 (*)
          │   │   │       ├── wayland-client v0.31.15
          │   │   │       │   ├── calloop-wayland-source v0.3.0 (*)
          │   │   │       │   ├── calloop-wayland-source v0.4.1 (*)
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
          │   ├── snm-app v0.1.0 (*)
          │   ├── tiny-xlib v0.2.5
          │   │   └── softbuffer v0.4.8 (*)
          │   ├── wgpu-hal v30.0.2 (*)
          │   └── x11rb v0.13.2
          │       ├── arboard v3.6.1
          │       │   ├── i-slint-backend-winit v1.19.1 (*)
          │       │   └── snm-app v0.1.0 (*)
          │       ├── snm-app v0.1.0 (*)
          │       ├── softbuffer v0.4.8 (*)
          │       └── winit v0.30.13 (*)
          └── windows-sys v0.60.2
              ├── arboard v3.6.1 (*)
              ├── dns-lookup v4.0.2
              │   └── snm-app v0.1.0 (*)
              ├── muda v0.21.2
              │   └── i-slint-backend-winit v1.19.1 (*)
              ├── muda v0.22.2
              │   └── tray-icon v0.27.0
              │       └── snm-app v0.1.0 (*)
              ├── socket2 v0.6.5
              │   ├── dns-lookup v4.0.2 (*)
              │   ├── tokio v1.54.1
              │   │   ├── h2 v0.4.20
              │   │   │   └── hickory-net v0.26.4
              │   │   │       └── snm-dns v0.1.0
              │   │   │           └── snm-daemon v0.1.0 (*)
              │   │   ├── hickory-net v0.26.4 (*)
              │   │   ├── snm-dns v0.1.0 (*)
              │   │   ├── tokio-rustls v0.26.6
              │   │   │   └── hickory-net v0.26.4 (*)
              │   │   ├── tokio-util v0.7.20
              │   │   │   └── h2 v0.4.20 (*)
              │   │   └── wasm-bindgen-futures v0.4.80
              │   │       ├── rfd v0.18.0 (*)
              │   │       └── winit v0.30.13 (*)
              │   ├── zbus v6.6.0
              │   │   └── notify-rust v4.19.0
              │   │       └── snm-app v0.1.0 (*)
              │   └── zruntime v0.2.4
              │       └── zbus v6.6.0 (*)
              ├── tray-icon v0.27.0 (*)
              ├── uds_windows v1.2.1
              │   ├── zbus v5.19.0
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
              │   │       ├── i-slint-core v1.19.1 (*)
              │   │       └── snm-app v0.1.0 (*)
              │   └── zbus v6.6.0 (*)
              └── zip v9.9.0
                  └── snm-app v0.1.0 (*)

warning[duplicate]: found 2 duplicate entries for crate 'zbus'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:641:1
    │  
641 │ ╭ zbus 5.19.0 registry+https://github.com/rust-lang/crates.io-index
642 │ │ zbus 6.6.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ zbus v5.19.0
      ├── accesskit_unix v0.24.2
      │   └── accesskit_winit v0.34.3
      │       └── i-slint-backend-winit v1.19.1
      │           ├── i-slint-backend-selector v1.19.1
      │           │   └── slint v1.19.1
      │           │       └── snm-app v0.1.0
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
          └── snm-app v0.1.0 (*)
    ├ zbus v6.6.0
      └── notify-rust v4.19.0
          └── snm-app v0.1.0

warning[duplicate]: found 2 duplicate entries for crate 'zbus_macros'
    ┌─ /home/szefi/Documents/Github/SpaceNetMon/Cargo.lock:645:1
    │  
645 │ ╭ zbus_macros 5.19.0 registry+https://github.com/rust-lang/crates.io-index
646 │ │ zbus_macros 6.6.0 registry+https://github.com/rust-lang/crates.io-index
    │ ╰───────────────────────────────────────────────────────────────────────┘ lock entries
    │  
    ├ zbus_macros v5.19.0
      └── zbus v5.19.0
          ├── accesskit_unix v0.24.2
          │   └── accesskit_winit v0.34.3
          │       └── i-slint-backend-winit v1.19.1
          │           ├── i-slint-backend-selector v1.19.1
          │           │   └── slint v1.19.1
          │           │       └── snm-app v0.1.0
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
              └── snm-app v0.1.0 (*)
    ├ zbus_macros v6.6.0
      └── zbus v6.6.0
          └── notify-rust v4.19.0
              └── snm-app v0.1.0

advisories ok, bans ok, licenses ok, sources ok
rc=0
== local secret-pattern scan ==
no high-confidence secret patterns found
```
