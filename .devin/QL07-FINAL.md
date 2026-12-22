# QL07 final deterministic Assistant quality gate

- started: 2026-12-22T15:58:36+01:00
- host: Linux 7.0.0-44-generic x86_64 GNU/Linux
- rustc: rustc 1.99.0 (b940084d7 2026-09-28)
- cargo: cargo 1.99.0 (5f94df478 2026-08-27)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=4G, CARGO_BUILD_JOBS=1, sequential steps
- scope: deterministic Assistant final audit; no language-model runtime/helper/download/package may be present

## Step results

| Step | Result | Seconds |
|---|---:|---:|
| Assistant queue/documentation/no-model preflight | PASS | 0 |
| cargo fmt --check | PASS | 1 |
| cargo check --workspace | PASS | 1 |
| cargo test --workspace --no-fail-fast | PASS | 57 |
| assistant playbook lint | PASS | 1 |
| approved playbook byte identity | PASS | 0 |
| focused assistant tests | PASS | 3 |
| deterministic assistant closeout consistency | PASS | 1 |
| catalog final consistency gate | PASS | 0 |
| Windows snm-fw compile check | PASS | 0 |
| Windows snm-daemon compile check | SKIP: x86_64-pc-windows-gnu Rust target is installed, but no usable MinGW C compiler was found (x86_64-w64-mingw32-gcc, SNM_MINGW_CC, or the documented temporary user-local root) | 0 |
| Windows snm-app compile check | SKIP: x86_64-pc-windows-gnu Rust target is installed, but no usable MinGW C compiler was found (x86_64-w64-mingw32-gcc, SNM_MINGW_CC, or the documented temporary user-local root) | 0 |
| macOS snm-fw compile check | PASS | 0 |
| macOS snm-daemon compile check | SKIP: x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found (SNM_MACOS_CC, x86_64-apple-darwin-cc, or x86_64-apple-darwin-clang); ring requires a Darwin C toolchain | 0 |
| macOS snm-app compile check | SKIP: x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found (SNM_MACOS_CC, x86_64-apple-darwin-cc, or x86_64-apple-darwin-clang) | 0 |
| TLS feature-on daemon check | PASS | 1 |
| TLS feature-off daemon check | PASS | 0 |
| TLS feature-off focused tests | PASS | 0 |
| cargo build --release | PASS | 352 |
| installer artifact presence and size audit | PASS | 0 |
| staged Linux catalog packaging lookup check | PASS | 1 |
| .devin/quality-gate.sh | PASS | 511 |
| reduced-width Assistant release GUI smoke | PASS | 28 |
| Assistant Linux Xvfb budget harness | PASS | 118 |

## Exact test-count summary

aggregate across 25 test targets: 1001 passed, 0 failed, 8 ignored, 0 measured, 95 filtered out

Focused Assistant corpus: test result: ok. 192 passed; 0 failed; 0 ignored; 0 measured; 333 filtered out; finished in 3.27s

```text
test result: ok. 521 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out; finished in 6.63s
test result: ok. 30 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 82 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.47s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 41 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 5.11s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
test result: ok. 151 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.98s
test result: ok. 28 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.67s
test result: ok. 48 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 1.06s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 95 filtered out; finished in 0.00s
test result: ok. 95 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.25s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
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
| target/release/spacenetmon | 50573048 | `ff9d1c181fc66c44337fe082bdfec15d83886ac151586dd45c17cc832bd44bf5` |
| target/release/spacenetmond | 6617704 | `a865f863691284e80c9998f3c926a26cdadd2e7c2ff54117e9822f854f32e8cf` |
| crates/snm-app/assets/catalog.sqlite | 14172160 | `916b0f704031fb0d7b26fa4a4ac927e75caa2645c434de229acdcc7a4d52dcc5` |
| crates/snm-app/assets/catalog-ccbysa.sqlite | 118784 | `9a9c6eeb142148ae64cc32a5249cbfa5e4974439514a5e1acf08596d3c49790d` |
| crates/snm-app/assets/icons/icons.pack | 2431055 | `a31004b594964964660beb5e02a970bc6056d83e09c59b79af4d0bbb2d51dfbc` |

```text
artifact-size target/release/spacenetmon bytes=50573048 sha256=ff9d1c181fc66c44337fe082bdfec15d83886ac151586dd45c17cc832bd44bf5
artifact-size target/release/spacenetmond bytes=6617704 sha256=a865f863691284e80c9998f3c926a26cdadd2e7c2ff54117e9822f854f32e8cf
artifact-size crates/snm-app/assets/catalog.sqlite bytes=14172160 sha256=916b0f704031fb0d7b26fa4a4ac927e75caa2645c434de229acdcc7a4d52dcc5
artifact-size crates/snm-app/assets/catalog-ccbysa.sqlite bytes=118784 sha256=9a9c6eeb142148ae64cc32a5249cbfa5e4974439514a5e1acf08596d3c49790d
artifact-size crates/snm-app/assets/icons/icons.pack bytes=2431055 sha256=a31004b594964964660beb5e02a970bc6056d83e09c59b79af4d0bbb2d51dfbc
artifact-size catalog-licenses files=4 bytes=20220
```

## Assistant playbook and coverage evidence

```text
     Running `target/debug/playbook-lint`
playbook lint passed: 150 cards
glossary lint passed: 44 terms
coverage-summary: cards=150 implemented_kinds=126 deferred_original_cards=24
```

The byte-identity step proves QL07 itself did not alter the owner-approved `cards.json` or existing `golden-renders.txt`. The coverage inventory remains 150 embedded owner-approved cards, 126 implemented deterministic evaluator kinds, and 24 original deferred cards with exact missing facts.

## Installer/packaging consistency

```text
packaging-static: linux/windows/macos/freebsd catalog payload, license payload, artifact-existence, and no-model-artifact checks present
HF101 packaging/source checks: PASS
HF101 staged Linux executable-relative catalog lookup: PASS
```

This is static workflow/packaging validation plus exact local artifact sizes and a staged Linux executable-relative catalog lookup. It proves the release workflow stages and checks the offline catalog database/license payloads for Linux, Windows, macOS, and FreeBSD and contains no Assistant model/helper artifact. It does not claim that locally unavailable Windows/macOS installers were built or executed during QL07.

## Quality-gate report summaries

```text
STATIC: - result: PASS
LEAKS package results: - result: PASS - result: PASS - result: PASS - result: PASS
CPU: - average cpu: 2.97% (limit 8.00%) - growth: 0.07 percentage points (limit 3.00) - peak RSS: 179352 KiB - RSS growth: 0.05% (limit 10.00%) - result: PASS
SECURITY: - result: PASS
```

## Assistant GUI smoke evidence

```text
window viewable for initial show: map_state=2 after 0.00s
window input focus explicitly set for keyboard smoke: xid=0x200012
window viewable for initial capture: map_state=2 after 0.00s
window title: Space Net Monitor
window geometry: 1280x720+0+0
window viewable for 01-overview-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/01-overview-1280x720.png colors=1138 mean_rgb=(25.08, 60.23, 75.08) render_attempts=1
click target: root 730,26 (window-relative 730,26, intended Assistant button)
window viewable for 02-assistant-review-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/02-assistant-review-1280x720.png colors=1251 mean_rgb=(19.02, 58.08, 73.97) render_attempts=1
assistant-panel-color ratio: 0.8861 (heuristic threshold 0.2000)
window viewable for 03-assistant-escape-close-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/03-assistant-escape-close-1280x720.png colors=1166 mean_rgb=(24.48, 59.7, 74.58) render_attempts=1
assistant-panel-color ratio after Escape: 0.0000 (heuristic close threshold 0.0800)
click target: root 730,26 (window-relative 730,26, intended Assistant button)
window viewable for 04-assistant-review-reduced-700x620 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/04-assistant-review-reduced-700x620.png colors=1207 mean_rgb=(13.63, 55.58, 72.45) render_attempts=1
reduced-width geometry: 700x620+0+0
reduced-width assistant-panel-color ratio: 0.8700 (heuristic threshold 0.2000)
click target: root 1112,71 (window-relative 1112,71, intended Assistant button)
window viewable for 05-settings-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/05-settings-1280x720.png colors=1605 mean_rgb=(41.88, 75.55, 89.31) render_attempts=1
click target: root 100,474 (window-relative 100,474, intended Assistant button)
window viewable for 06-settings-assistant-1280x720 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/06-settings-assistant-1280x720.png colors=1091 mean_rgb=(37.17, 71.62, 85.76) render_attempts=1
settings-category pixel-diff ratio after Assistant nav click: 0.2084 (heuristic threshold 0.0200; live-toolbar counter noise stays far below, a real category change replaces most of the content area)
window viewable for 07-settings-assistant-reduced-700x620 capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/07-settings-assistant-reduced-700x620.png colors=1244 mean_rgb=(35.47, 70.15, 84.24) render_attempts=1
reduced-width settings geometry: 700x620+0+0
reduced-width settings pixel-diff ratio: 1.0000 (heuristic layout-change threshold 0.0200)
process: alive pid 2351722 at capture completion
artifacts: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/01-overview-1280x720.png, /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/02-assistant-review-1280x720.png, /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/03-assistant-escape-close-1280x720.png, /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/04-assistant-review-reduced-700x620.png, /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/05-settings-1280x720.png, /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/06-settings-assistant-1280x720.png, and /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql07-gui/07-settings-assistant-reduced-700x620.png
note: Xvfb has no real desktop tray host; StatusNotifier fallback text is expected and screenshots are retained for finalize visual review
```

Xvfb has no real desktop tray host or window manager. Coordinates/pixel heuristics are smoke evidence that the release GUI starts, opens/closes the Assistant panel, opens Settings → Assistant, and continues rendering at reduced width; they are not proof of every interactive path and are not runtime evidence outside Linux.

## Assistant budget harness evidence

```text
first populated panel visible 63.94674599869177 ms/content 59.447388994158246 ms; repeat opens visible 70.33103400317486 ms/content 65.72776800021529 ms, visible 71.03491999441758 ms/content 66.55857698933687 ms; manual review coverage-write 0.29115205799462274 s/UI-result 0.3027664669934893 s; paused means closed 0.3493798194418434% CPU/7.786179105419763 events/s versus open 0.2994905435245747% CPU/7.786828038332035 events/s; logical assistant content 276007 bytes of 10485760; physical SQLite 1858160 bytes; coverage 182 observations across 14 kinds; binary 50573048 bytes sha256 ff9d1c181fc66c44337fe082bdfec15d83886ac151586dd45c17cc832bd44bf5
measurement scope: Linux Xvfb GUI with isolated local data; whole-process CPU/RSS is inclusive of normal application work, not isolated assistant-only kernel accounting
```

These are Linux Xvfb whole-process measurements with the attribution, quantization, and noise caveats documented in `docs/assistant-budgets.md`. They do not prove zero Assistant cost, Windows/macOS/FreeBSD runtime behavior, or assistant-only kernel CPU attribution.

## Cross-compile availability evidence

```text
Windows snm-daemon compile check — x86_64-pc-windows-gnu Rust target is installed, but no usable MinGW C compiler was found (x86_64-w64-mingw32-gcc, SNM_MINGW_CC, or the documented temporary user-local root)
Windows snm-app compile check — x86_64-pc-windows-gnu Rust target is installed, but no usable MinGW C compiler was found (x86_64-w64-mingw32-gcc, SNM_MINGW_CC, or the documented temporary user-local root)
macOS snm-daemon compile check — x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found (SNM_MACOS_CC, x86_64-apple-darwin-cc, or x86_64-apple-darwin-clang); ring requires a Darwin C toolchain
macOS snm-app compile check — x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found (SNM_MACOS_CC, x86_64-apple-darwin-cc, or x86_64-apple-darwin-clang)
```

A SKIP here means the Rust target or required cross C/SDK toolchain was unavailable in this Linux environment; it is explicit missing compile evidence, not a pass and not runtime validation. The host-independent `snm-fw` checks run whenever their Rust targets are installed. Windows/macOS enforcement remains compile-checked only unless separately runtime-validated; no such runtime validation was performed by QL07.

## Owner decisions and unresolved Assistant scope

- Owner decision 2026-12-21 closed and removed the optional language-model path. Deterministic embedded playbook cards are the only source of **In plain words** text; there is no model runtime, helper process, tokenizer/candle dependency, model download/package, model CI artifact, chat, telemetry, cloud assistance, or Assistant network transfer in the product source.
- Historical FLAN-T5 measurements remain only in `docs/archive/model-evaluation/`, explicitly marked as archived evaluation evidence rather than product implementation or rebuild instructions. The external GitHub model release/tag cleanup remains outside this repository and is not claimed here.
- Expected-destination suppression is owner-approved default-yes evaluator-only behavior; baseline learning is owner-approved default-on local-only behavior; Hungarian text is intentionally out of scope for now.
- Terminal owner-wording gaps: DT14=blocked-manual, DT15=blocked, DT16=blocked, DT17=blocked (terminal owner-wording blockers; not hidden and not runnable queue rows)
- The 24 original deferred cards remain deferred with exact missing facts. Catalog/Protocol/Baseline/Purpose/Hygiene groups remain explicit no-op settings because owner-approved DT14 wording is absent; they are not hidden, counted as implemented, or counted as deferred playbook coverage.

## Completion

- finished: 2026-12-22T16:16:31+01:00
- elapsed seconds: 1075
- Windows cross C compiler: unavailable
- macOS cross C compiler/SDK driver: unavailable
- cgroup memory peak while final gate was active: 4096 MiB
- result: PASS
