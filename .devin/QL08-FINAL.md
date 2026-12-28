# QL08 final Scorecard and Network graph quality gate

- started: 2026-12-24T05:39:08+01:00
- host: Linux 7.0.0-44-generic x86_64 GNU/Linux
- rustc: rustc 1.99.0 (b940084d7 2026-09-28)
- cargo: cargo 1.99.0 (5f94df478 2026-08-27)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=4G, CARGO_BUILD_JOBS=1, RUST_TEST_THREADS=1 for workspace tests, sequential steps
- scope: final Scorecard/Network graph audit after SX01-SX07 and NGX01-NGX04; QL09 remains a separate later audit row

## Step results

| Step | Result | Seconds |
|---|---:|---:|
| Scorecard/network final preflight | PASS | 0 |
| cargo fmt --check | PASS | 1 |
| cargo check --workspace | PASS | 0 |
| cargo test --workspace --no-fail-fast | PASS | 71 |
| assistant playbook lint | PASS | 0 |
| focused scorecard tests | PASS | 1 |
| focused network graph tests | PASS | 1 |
| cargo build --release | PASS | 0 |
| .devin/quality-gate.sh (static/leak/CPU/PF05/security) | PASS | 442 |
| reduced-width Scorecard release GUI smoke | PASS | 15 |
| reduced-width Network graph release GUI smoke | PASS | 14 |
| populated Scorecard/Network graph scale harness | PASS | 17 |
| populated scale artifact validation | PASS | 0 |

## Exact test-count summary

aggregate across 23 test targets: 1126 passed, 0 failed, 8 ignored, 0 measured, 95 filtered out

```text
test result: ok. 645 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out; finished in 15.92s
test result: ok. 30 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 83 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.85s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 41 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 5.31s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
test result: ok. 151 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 38.26s
test result: ok. 28 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.23s
test result: ok. 48 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 5.07s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 95 filtered out; finished in 0.00s
test result: ok. 95 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.41s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Release artifact sizes and hashes

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| target/release/spacenetmon | 52120440 | `cefef52fc5afd7b163fb624b6c7e051e2a094cffea2bf2c8ce63fa787b114680` |
| target/release/spacenetmond | 6617704 | `a865f863691284e80c9998f3c926a26cdadd2e7c2ff54117e9822f854f32e8cf` |
| crates/snm-app/assets/catalog.sqlite | 14172160 | `916b0f704031fb0d7b26fa4a4ac927e75caa2645c434de229acdcc7a4d52dcc5` |
| crates/snm-app/assets/catalog-ccbysa.sqlite | 118784 | `9a9c6eeb142148ae64cc32a5249cbfa5e4974439514a5e1acf08596d3c49790d` |
| crates/snm-app/assets/icons/icons.pack | 2431055 | `a31004b594964964660beb5e02a970bc6056d83e09c59b79af4d0bbb2d51dfbc` |

## Protected cards, weights, and bands

```text
ql08-preflight: PASS
protected-files: approved playbook/golden bytes plus scorecard weight/band source hashes unchanged
     Running `target/debug/playbook-lint`
playbook lint passed: 160 cards
glossary lint passed: 44 terms
```

The preflight hashes all three owner-approved playbook/golden pairs (the original pair plus the DT15/DT16 additions) and the current `scorecard/factors.rs`/`scorecard/score.rs` sources. QL08 therefore proves byte-for-byte that it did not alter approved card/golden files and source-for-source that it did not alter score weights or band thresholds. It does not claim those files can never change in a later separately reviewed task.

## Quality-gate report summaries

```text
STATIC: - result: PASS
LEAKS package results: - result: PASS - result: PASS - result: PASS - result: PASS
CPU: - average cpu: 2.93% (limit 8.00%) - growth: 0.27 percentage points (limit 3.00) - peak RSS: 184048 KiB - RSS growth: 0.02% (limit 10.00%) - result: PASS
SECURITY: - result: PASS
```

## Reduced-width GUI smoke evidence

### Scorecard smoke

```text
window viewable for initial show: map_state=2 after 0.00s
window input focus explicitly set for initial pointer smoke: xid=0x200012
window viewable for initial capture: map_state=2 after 0.00s
window title: Space Net Monitor
window geometry: 1280x720+0+0
window viewable for 01-overview-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scorecard-gui/01-overview-1280x720.png colors=1186 mean_rgb=(25.52, 60.54, 75.35)
window input focus explicitly set for Scorecard click: xid=0x200012
click target: root 950,73 (window-relative 950,73, intended Scorecard tab)
pointer after synthetic motion: root 950,73
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
window viewable for 02-scorecard-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scorecard-gui/02-scorecard-1280x720.png colors=1429 mean_rgb=(27.67, 63.96, 78.37)
tab-strip changed pixels near click: 3388 in x 830..1070, y 55..90
post-click content-difference ratio: 0.2077 (heuristic threshold 0.0800)
process: alive pid 1777536 at capture completion
artifacts: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scorecard-gui/01-overview-1280x720.png and /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scorecard-gui/02-scorecard-1280x720.png
note: Xvfb has no real desktop tray host; StatusNotifier fallback text is expected and screenshots are retained for finalize visual review
```

### Network graph smoke

```text
window viewable for initial show: map_state=2 after 0.00s
window input focus explicitly set for initial pointer smoke: xid=0x200012
window viewable for initial capture: map_state=2 after 0.00s
window title: Space Net Monitor
window geometry: 1280x720+0+0
window viewable for 01-overview-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-network-graph-gui/01-overview-1280x720.png colors=1177 mean_rgb=(25.49, 60.56, 75.38)
window input focus explicitly set for Network graph input: xid=0x200012
click target: root 275,73 (window-relative 275,73, intended network-graph target)
pointer after synthetic motion: root 275,73
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
window viewable for 02-network-graph-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-network-graph-gui/02-network-graph-1280x720.png colors=1336 mean_rgb=(11.86, 49.67, 64.7)
tab-strip changed pixels near Network graph click: 4697 in x 155..395, y 55..90
Network graph content-difference ratio: 0.2146 (heuristic threshold 0.0400)
window input focus explicitly set for Network graph input: xid=0x200012
click target: root 428,127 (window-relative 428,127, intended network-graph target)
pointer after synthetic motion: root 428,127
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
window viewable for 03-network-graph-legend-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-network-graph-gui/03-network-graph-legend-1280x720.png colors=1445 mean_rgb=(12.47, 50.72, 65.9)
legend-region changed pixels: 49000/88200 ratio=0.5556
process: alive pid 1777861 at capture completion
artifacts: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-network-graph-gui/01-overview-1280x720.png, /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-network-graph-gui/02-network-graph-1280x720.png, and /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-network-graph-gui/03-network-graph-legend-1280x720.png
note: Xvfb has no real desktop tray host; StatusNotifier fallback text is expected and screenshots are retained for finalize visual review
```

## Populated Scorecard/Network graph scale evidence

## Populated scale measurements

| Measurement | Result |
|---|---:|
| Scorecard rendered rows | 1000 |
| Scorecard worker items (including any ambient host rows) | 1011 |
| Scorecard scoring worker time | 102.960 ms |
| Scorecard warm-reopen Rust table-model rebuild time | 5.164 ms |
| Scorecard click-to-model-publication upper bound | 151.376 ms |
| Scorecard click-to-visible-update upper bound | 154.479 ms |
| Scorecard post-update rendered-frame upper bound | 151.565 ms |
| Scorecard whole-process memory delta | RSS 2200 KiB, HWM 2200 KiB, anonymous RSS 3972 KiB |
| Network graph displayed nodes | 500 |
| Network graph layout-worker time | 5.597 ms |
| Network graph first populated model update | 3.813 ms |
| Network graph collector-driven populated updates observed | 1 |
| Network graph update mean/max | 2.700 ms / 2.700 ms |
| Network graph click-to-model-publication upper bound | 199.558 ms |
| Network graph click-to-visible-update upper bound | 2225.106 ms |
| Network graph post-update rendered-frame upper bound | 199.815 ms |
| Network graph whole-process memory delta | RSS 19588 KiB, HWM 15380 KiB, anonymous RSS 19216 KiB |
| Network device fixture rows seeded/retained | 550 / 505 |
| Network device final rows/runtime capacity | 512 / 512 |
| Network device ambient/this-computer rows in final table | 7 |

### Database size growth (SQLite physical/allocated bytes)

| Scope | Baseline physical | Fixture-seeded physical | Final physical | Fixture-input growth | Application-generated growth | Total growth | Final allocated | Final free pages |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| spacenetmon.db | 970752 | 1228800 | 1384448 | 258048 | 155648 | 413696 | 1384448 | 0 |
| user.sqlite | 61440 | 204800 | 212992 | 143360 | 8192 | 151552 | 212992 | 12288 |
| total | 1032192 | 1433600 | 1597440 | 401408 | 163840 | 565248 | 1597440 | 12288 |

Relevant final row counts: assistant_baseline_apps=0, assistant_baseline_destinations=0, assistant_baseline_hourly=0, assistant_coverage=0, assistant_finding_state=0, behaviour_app_hour=0, behaviour_daily=0, behaviour_starts=0, connection_activity=1016, events=4, fixture_connection_activity=1000, fixture_network_device=505, network_device=512, score_feedback=0, scorecard_history=1011, scorecard_marks=0

Measurement definitions:
- Scorecard render evidence is exact Rust-side table-model rebuild/publication time. The summarized table/memory measurements are warm-reopen values after initial fixture population and hidden-row release; the initial cold publication in this run was 905.700 ms and also performed first-use icon/catalog/cache work. When the renderer supports the opt-in notifier, the post-update rendered-frame measurement is the first Slint AfterRendering callback after model publication; X11 wall-clock visual detection remains an upper-bound external observation. Neither is represented as a vertical-scanout guarantee. The 2225.106 ms Network graph click-to-visible value was dominated by the bounded two-second visual-sampling timeout after the 199.815 ms rendered-frame callback, so it is only a coarse loose upper bound.
- Network graph update evidence separates the exact layout-worker duration from exact Rust-side model update durations; collector-driven populated updates after the click-initiated first publication are reported individually in the JSON artifact.
- Memory is whole-process `/proc` RSS/HWM/anonymous-RSS delta for the integrated application, not allocator-exact memory attributable only to one feature.
- Database sizes are checkpointed physical bytes including main/WAL/SHM files plus allocated/free-page accounting; application-generated growth can be zero or negative when SQLite reuses existing/free pages.
- The fixture is synthetic and offline: 1000 stored connection-activity rows and 550 stored network-device rows saturate the caps. The device seed intentionally exceeds the centralized 512-device runtime inventory cap, so bounded retention is expected to evict some seeded rows while this-computer/ambient host rows occupy part of the cap; the audit validates exact saturated-cap accounting rather than impossible retention of all 550 seeds. The fixture is not physical heterogeneous-LAN or live-traffic proof.

### Scale harness X11 evidence

```text
window viewable for initial show: map_state=2 after 0.20s
window title: Space Net Monitor
window geometry: 1280x720+0+0
Slint post-render notifier available: True
window viewable for 01-overview-before-scale capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scale/01-overview-before-scale.png colors=1121 mean_rgb=(25.16, 60.65, 75.52)
click target: root 950,73 (window-relative 950,73, initial Scorecard population)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
initial fixture population: scorecard worker items=1011 duration_ms=102.96 ; table rows=1000 duration_ms=905.7
window viewable for 02-scorecard-initial-1000-rows capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scale/02-scorecard-initial-1000-rows.png colors=1116 mean_rgb=(23.86, 59.83, 74.64)
click target: root 65,73 (window-relative 65,73, hide Scorecard before return measurement)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
scorecard hidden invalidation rows=0 duration_ms=0.319
click target: root 950,73 (window-relative 950,73, measured Scorecard 1000-row reopen)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
window viewable for 03-scorecard-return-1000-rows capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scale/03-scorecard-return-1000-rows.png colors=1472 mean_rgb=(28.97, 65.0, 79.29)
scorecard initial/reopen content similarity: 0.8931 pixels within threshold
scorecard reopen worker items=1011 duration_ms=124.817
click target: root 65,73 (window-relative 65,73, hide Scorecard before Network graph measurement)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
click target: root 275,73 (window-relative 275,73, measured Network graph 500-node open)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
window viewable for 04-network-graph-500-nodes capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql08-scale/04-network-graph-500-nodes.png colors=2725 mean_rgb=(28.5, 63.48, 77.61)
network graph scale: layout nodes=500 duration_ms=5.597 ; updates=1 mean_ms=2.700 max_ms=2.700
scorecard scale: rows=1000 rebuild_ms=5.164 click_to_model_upper_ms=151.376 click_to_visible_upper_ms=154.479 post_update_frame_upper_ms=151.56474398099817
database network-device retention: seeded=550 final_total=512 capacity=512 fixture_retained=505 fixture_not_retained_after_cap=45 ambient_or_this_computer=7
process: measured intentionally after populated captures; pid 1778203 terminated before final SQLite checkpoint
fixture: 1000 synthetic connection-activity rows and 550 synthetic stored network-device rows in isolated data directory; the device seed intentionally exceeds the centralized 512-device runtime inventory cap so cap saturation is exercised, and first-run GeoIP download plus bundled threat-feed seeding are suppressed only there
```

Raw PNGs, JSON measurements, seed/final SQLite accounting, warmup/application logs, and per-step logs are retained in ignored `.devin/verification/ql08-*` storage for finalize review.

## Platform and measurement boundaries

- Linux compile/unit/Xvfb evidence only. QL08 does not claim Windows, macOS, or FreeBSD runtime validation, physical display-compositor behavior, physical heterogeneous-LAN behavior, or real tray/window-manager integration.
- Xvfb uses software rendering and no desktop window manager. Pixel/screenshot evidence proves material visible changes in this controlled environment, not every interactive path or hardware-accelerated rendering behavior.
- The scale fixture uses isolated synthetic rows/devices. Inside that throwaway data directory it suppresses the first-run GeoIP download and one-time bundled threat-feed seed so those one-time downloads/writes cannot confound the offline scale measurement. It does not alter user settings or product defaults, and passive host/network monitoring may still describe ambient host evidence honestly.
- Whole-process memory includes allocator retention, prior warmup/initial population, GUI state, Assistant/catalog/platform state, and ambient host monitoring; it is an integrated-product upper-bound measurement, not allocator-exact feature attribution.
- Scorecard internal timing is the Rust-side bounded row model rebuild/publication path. Network graph internal timing is split into layout-worker and model-update durations. Click-to-visible timings are upper-bound external observations because a process outside the compositor cannot prove the exact vertical-scanout/frame-completion instant.
- GUI evidence uses the release artifact built in this gate. Unit/source evidence covers bounded caps and deterministic behavior, while coordinate smoke does not prove every control state.

## Completion

- finished: 2026-12-24T05:48:30+01:00
- elapsed seconds: 562
- cgroup memory peak while final gate was active: 857 MiB
- result: PASS
