# PF06 GUI memory profile, renderer inventory, and lazy-data evidence

Measurement host: Linux 7.0.0-44-generic x86_64, 12th Gen Intel Core i5-12500T, 16,051,284 KiB memory, rustc 1.99.0, Xvfb 1280x760x24. These are Linux/Xvfb measurements only. They are not Windows/macOS runtime measurements and Xvfb llvmpipe is not representative of a real GPU driver.

## Method

The repeatable harness is:

```sh
./.devin/run-capped.sh .devin/measure-pf06-gui-memory.sh \
  <binary> <output-dir> [default|winit-software] [settle-scale] [heap-profile]
```

It uses an isolated temporary `SPACENETMON_DATA_DIR`, first warms that isolated database until bundled threat-feed seeding is complete, inserts 1000 synthetic `connection_activity` input rows, then drives the real X11 window with XTEST clicks through Overview, Connections, Applications, Network graph, Scorecard, back to Overview, and finally the in-window Tray control. Because Scorecard presentation groups repeated application/destination identities, the fixture produced 114 visible scored item rows in the measured run rather than literally filling the `MAX_SCORECARD_ROWS` visible-row cap; full-cap row behavior remains a documented measurement limitation. It records per-phase RSS (`/proc/status`), smaps/smaps_rollup attribution, per-thread schedstat/CPU, screenshots, and binary size. No user desktop data is touched.

The pre-change warm baseline is preserved in `.devin/pf06-baseline/` because `.devin/pf06/` is ephemeral. “Warm” means first-run feed seeding had finished before measurement, so seed allocations are not falsely attributed to a tab click. Baseline and verification both use settle scale 0.6; phase elapsed times in the CSV reflect that scale exactly.

The heap attribution command used for the pre-change debug-binary Massif run was:

```sh
./.devin/run-capped.sh .devin/measure-pf06-gui-memory.sh \
  target/debug/spacenetmon .devin/pf06/heap-before-debug default 1.0 1
```

Valgrind/Massif heavily inflates RSS and runtime, so its RSS timeline is not a product-memory measurement. Only the heap ownership/stacks in `massif.out` are used. The debug binary was 216,254,520 bytes because it is an unoptimized development artifact; release binary size below is the relevant size measurement.

## Pre-change RSS measurements

Release binary before changes: **47,896,568 bytes**.

### Selectable software renderer (`SLINT_BACKEND=winit-software`)

| phase | end RSS KiB | peak RSS KiB | CPU % | scheduler events/s |
|---|---:|---:|---:|---:|
| startup/overview | 119,524 | 119,524 | 4.524 | 35.474 |
| Connections | 119,844 | 119,844 | 1.333 | 24.332 |
| Applications | 120,168 | 120,168 | 3.333 | 21.999 |
| Network graph | 120,632 | 120,632 | 2.857 | 24.522 |
| Scorecard | 172,928 | 181,220 | 22.577 | 28.334 |
| return Overview | 172,936 | 172,936 | 2.667 | 11.999 |
| hidden | 172,256 | 172,608 | 0.828 | 10.437 |

Thus the measured material tab jump was Scorecard: about **52.3 MiB end-RSS growth over startup** and it remained almost entirely resident after returning to Overview and after hiding. Connections, Applications, and Network graph were each sub-MiB in this bounded fixture, so eager-to-lazy rewrites for those row builders were not justified by measurement.

### Default renderer on Linux Xvfb (femtovg/OpenGL through llvmpipe)

| phase | end RSS KiB | peak RSS KiB | CPU % | scheduler events/s |
|---|---:|---:|---:|---:|
| startup/overview | 343,516 | 343,516 | 23.333 | 980.212 |
| Connections | 344,352 | 344,352 | 9.667 | 490.999 |
| Applications | 344,368 | 344,368 | 6.000 | 285.989 |
| Network graph | 344,896 | 344,896 | 9.523 | 430.457 |
| Scorecard | 403,324 | 407,392 | 35.662 | 679.532 |
| return Overview | 403,580 | 403,580 | 11.665 | 443.263 |
| hidden | 403,684 | 403,684 | 0.657 | 7.722 |

The default-run scheduler rates are inflated by llvmpipe rendering threads and are renderer-environment evidence, not a portable application wake-up budget.

## smaps/static inventory attribution

At warm software-renderer startup, the 119,524 KiB RSS was approximately:

- 39,588 KiB anonymous non-heap mappings;
- 29,644 KiB allocator heap;
- 23,880 KiB application binary/static embedded pages;
- 15,524 KiB other file-backed pages;
- 5,884 KiB font/text libraries/caches;
- small windowing/shared-library/stack residue.

At software-renderer Scorecard end, anonymous non-heap mappings grew from 39,588 to 91,480 KiB (+51,892 KiB) while allocator heap stayed near 30 MiB. Hidden RSS stayed 172,256 KiB; no meaningful memory returned.

At default femtovg/llvmpipe startup, allocator heap was already 171,576 KiB. Largest file-backed segments included `libLLVM.so.20.1` (about 52,620 + 6,716 KiB in two mappings) and Mesa `libgallium` segments, plus SysV shared-memory renderer/window buffers. This explains most of the roughly 224 MiB startup RSS difference from the selectable software renderer in Xvfb.

Static embedded input inventory in the release binary includes the offline icon pack (2,431,055 bytes), IEEE OUI pack (635,782 bytes), compressed redistributable threat-feed snapshots (3,679,897 + 652,759 bytes), service metadata, map data, SVG/network-graph assets, code and dependency text/data. The 14 MiB catalog SQLite databases are external asset files opened through SQLite, not `include_bytes!` embedded in the executable. File-backed binary/asset pages are shared/evictable and are not the same as heap ownership.

The stripped pre-change release ELF (`opt-level = "z"`, thin LTO, 16 codegen units, panic abort) was 47,896,568 bytes on disk. Its largest sections were `.text` 19,960,327 bytes (19.04 MiB), `.rodata` 18,222,649 bytes (17.38 MiB), `.eh_frame` 4,596,644 bytes (4.38 MiB), `.rela.dyn` 2,793,696 bytes (2.66 MiB), `.data.rel.ro` 1,046,680 bytes (1.00 MiB), `.eh_frame_hdr` 768,196 bytes, `.got` 440,504 bytes, `.data` 39,352 bytes, and `.bss` 17,992 bytes. Thus the executable size was not dominated by the external catalog SQLite files; compressed threat/icon/OUI static input contributes to `.rodata`, but code, dependency metadata, relocations, and unwind tables are also material.

## Massif heap attribution summary

Pre-change Massif peak snapshot 202 recorded **418,841,168 bytes total heap** (402,315,398 useful + 16,525,770 extra) under Valgrind. Dominant owners:

1. **Mesa/Gallium llvmpipe:** 244,822,768 bytes (58.45%) in the largest direct `libgallium` allocation subtree, with additional direct Gallium subtrees (about 4.48%, 1.63%, and 1.31%). Much of this is shader/program/state allocation below FemtoVG/OpenGL in the Xvfb software-GL environment.
2. **GeoIP MMDB bytes:** 36,289,830 bytes (8.66%) through `maxminddb::Reader<Vec<u8>>::open_readfile`. The call-tree split showed both the UI `AppState` and the scorecard worker loading their own default `GeoResolver`; each side carried country+ASN data, so roughly half of this total was duplicate worker state.
3. **Blacklist matcher duplication:** direct live allocation stacks included 12,405,632 bytes in `BlacklistMatcher::finish` from the scorecard worker's `compile_blacklist`, 10,485,760 bytes in the FST builder from `AppState::blacklist_data`, and 6,202,816 bytes of matcher metadata capacity split across two finish call sites. Exact totals cannot be summed uncritically because intermediate build allocations and final owned allocations overlap in Massif stack attribution, but the profile directly proved two independently compiled matcher snapshots.
4. **SQLite/page cache:** sqlite3 heap allocation was about 5,929,280 bytes direct at peak, much smaller than renderer, GeoIP, and matcher state.
5. **Slint image decode/cache:** direct RGBA shared-vector/image decode paths were about 5.2 MiB at peak, far below renderer/driver memory in this Xvfb configuration.
6. The remaining many small application allocations were below Massif's 1% print threshold individually; no evidence supported a Connections/Applications/Network-graph-specific rewrite in this fixture.

## Renderer inventory and platform consequence

Both `renderer-femtovg` and `renderer-software` are compiled in through Slint 1.19.1 in `crates/snm-app/Cargo.toml` and `crates/snm-app-ui/Cargo.toml`, together with `backend-winit` and `unstable-winit-030`. There is no application-level explicit renderer selection. On Linux the observed default is the FemtoVG/OpenGL path: Xvfb loads Mesa/Gallium/LLVM and spawns llvmpipe threads. `SLINT_BACKEND=winit-software` selects the software renderer at runtime and reduced warm startup RSS from 343,516 KiB to 119,524 KiB in this Xvfb environment.

FemtoVG must not be removed as a compile feature based on this Xvfb result. It is the hardware-accelerated renderer path needed for normal GPU-backed Linux, Windows, and macOS rendering; removing it could regress real desktop platforms even though it is expensive under llvmpipe. The software-renderer comparison is retained as evidence and a runtime diagnostic option, not as a silent default change.

## Implemented measured changes

Implementation in this row is deliberately narrow:

1. The scorecard worker no longer owns a second `GeoResolver` or compiles a second permanent blacklist matcher. `AppState` owns shared immutable `Arc` snapshots; the worker receives the same `Arc<GeoResolver>` and a tiny mutex-protected revision/snapshot holder for `Arc<BlacklistMatcher>`. Matcher compilation remains revision-aware, and focused non-UI tests cover snapshot reuse plus `Send`/`Sync` suitability.
2. The bounded scorecard UI row model is released when the Scorecard tab or main window is not visible. Logical `ScoredItem` results, learning data, decisions, filters, and bounded caches remain intact; the visible tab rebuilds bounded row strings/icons from existing state. This targets the measured material Scorecard duplication rather than speculatively rewriting Connections/Applications.
3. When the main window is hidden, the persistent diffed window row models (scorecard, network graph, connections/applications/overview/favorites/blacklist/security/LAN/events/details) are replaced with fresh empty models once per hide transition. This drops row objects and retained `VecModel` spare capacity that the normal diffing cache deliberately keeps for visible refreshes. Linux then calls `malloc_trim(0)` to give the allocator an opportunity to return top-of-heap memory. Logical application state and bounded caches are preserved. Small directly assigned panel/protection rows are outside this measured target and are not claimed to be exhaustively released.
4. Tab changes now trigger an immediate UI refresh after their specialized handling so an inactive Scorecard row model is dropped promptly instead of waiting for the next periodic collector render. Hiding also wakes the UI event path directly, because hidden connection sampling intentionally backs off to as much as ten seconds; background detail rebuilds are deferred while hidden and restored once when the window becomes visible, and hidden GeoIP/feed-completion events no longer rebuild invisible window models.
5. `.devin/verify-task.sh` runs the same warm-fixture measurement after rebuilding, compares it with the preserved pre-change software-renderer baseline through `.devin/compare-pf06-memory.py`, and records a default-renderer run as renderer evidence. The strict comparison uses the software renderer to reduce host Mesa/llvmpipe noise.

No Slint renderer feature was removed, no runtime renderer default changed, no dependency was added, and no user data leaves the isolated measurement directory.

## Post-change measurements

External verification completed successfully at **2026-12-19T10:44:03+01:00**; the full command output is `.devin/verification/PF06.log` (ignored as a log artifact). Results:

- `cargo fmt --check` PASS;
- `cargo check --workspace` PASS in 4.63 s;
- `cargo test --workspace --no-fail-fast` PASS with an aggregate **780 passed / 0 failed / 8 ignored / 95 filtered** across 24 test summaries, including `geo_resolver_is_thread_shareable`, `compiled_matcher_is_thread_shareable`, `shared_blacklist_snapshot_is_reused_until_revision_changes`, and `hidden_release_replaces_cached_row_model_allocation`;
- the Windows `snm-fw` cross-check was correctly skipped because this row changed no firewall/core/daemon source;
- `cargo build --release` PASS in 4 m 58 s;
- both renderer measurement runs and the strict software-renderer comparator PASS;
- verification cgroup peak was 3,895 MiB, below the 4 GiB cap.

The post-change stripped release binary was **47,903,608 bytes**, an increase of **7,040 bytes** (about 0.015%) over the 47,896,568-byte baseline and far below the comparator allowance.

### Software renderer before/after (`SLINT_BACKEND=winit-software`)

Positive deltas are regressions. Scheduler events are Linux `schedstat` positive-delta rates, used here as the available wake-up/activity proxy rather than proof of literal application timer wake-ups.

| phase | before end RSS KiB | after end RSS KiB | delta KiB | before/after peak RSS KiB | before/after CPU % | before/after scheduler events/s |
|---|---:|---:|---:|---:|---:|---:|
| startup/overview | 119,524 | 116,056 | -3,468 | 119,524/116,524 | 4.524/3.809 | 35.474/43.563 |
| Connections | 119,844 | 116,492 | -3,352 | 119,844/116,492 | 1.333/3.000 | 24.332/38.663 |
| Applications | 120,168 | 116,816 | -3,352 | 120,168/116,816 | 3.333/2.000 | 21.999/11.999 |
| Network graph | 120,632 | 117,136 | -3,496 | 120,632/117,136 | 2.857/3.095 | 24.522/24.047 |
| Scorecard | 172,928 | 122,588 | **-50,340** | 181,220/122,588 | 22.577/5.125 | 28.334/30.149 |
| return Overview | 172,936 | 122,628 | **-50,308** | 172,936/122,628 | 2.667/4.333 | 11.999/20.998 |
| hidden | 172,256 | 114,896 | **-57,360** | 172,608/114,896 | 0.828/0.988 | 10.437/13.996 |

Strict comparator summary PASS:

- startup end RSS delta: **-3,468 KiB**;
- Scorecard end RSS delta: **-50,340 KiB**;
- hidden end RSS delta: **-57,360 KiB**;
- hidden retained-over-startup delta: **-53,892 KiB** (before retained +52,732 KiB; after retained -1,160 KiB);
- Scorecard-to-hidden RSS drop before/after: **672/7,692 KiB**;
- binary size before/after/delta: **47,896,568/47,903,608/+7,040 bytes**.

The dominant improvement is consistent with the Massif attribution: the worker no longer permanently duplicates GeoIP/MMDB and blacklist matcher snapshots. The additional several-MiB Scorecard-to-hidden drop validates bounded row/model release in this fixture, but because only 114 grouped scorecard rows were visible, this is not evidence about a completely filled 1000-row model.

### Default renderer before/after on Linux Xvfb (FemtoVG/OpenGL through llvmpipe)

This comparison is renderer-inventory evidence, not a strict cross-host budget. llvmpipe thread timing and Mesa allocation behavior dominate CPU and scheduler-event numbers and can vary independently of application changes.

| phase | before end RSS KiB | after end RSS KiB | delta KiB | before/after peak RSS KiB | before/after CPU % | before/after scheduler events/s |
|---|---:|---:|---:|---:|---:|---:|
| startup/overview | 343,516 | 341,340 | -2,176 | 343,516/341,340 | 23.333/28.804 | 980.212/1,600.670 |
| Connections | 344,352 | 344,596 | +244 | 344,352/344,596 | 9.667/5.666 | 490.999/407.950 |
| Applications | 344,368 | 344,872 | +504 | 344,368/344,872 | 6.000/3.334 | 285.989/204.679 |
| Network graph | 344,896 | 345,488 | +592 | 344,896/345,488 | 9.523/11.428 | 430.457/450.437 |
| Scorecard | 403,324 | 357,740 | **-45,584** | 407,392/357,740 | 35.662/23.946 | 679.532/715.654 |
| return Overview | 403,580 | 358,096 | **-45,484** | 403,580/358,096 | 11.665/12.331 | 443.263/664.234 |
| hidden | 403,684 | 339,132 | **-64,552** | 403,684/354,688 | 0.657/0.987 | 7.722/14.475 |

Even with the renderer noise, the same application-level pattern is visible: Scorecard end RSS fell by about 44.5 MiB, hidden RSS fell by about 63 MiB, and the Scorecard-to-hidden RSS drop changed from -360 KiB (no release; slight growth) to 18,608 KiB. Hidden idle CPU stayed below 1% in both software-renderer runs and both default-renderer runs. Scheduler-event deltas are mixed and are not claimed as a wake-up improvement because the fixture includes rendering, mDNS/runtime threads, preemption, and Xvfb driver work outside the optimized path.

## Remaining measurement/platform caveats

- All runtime numbers are Linux/Xvfb-only. Windows and macOS renderer behavior, allocator behavior, GPU driver memory, and runtime RSS were not measured.
- Xvfb uses llvmpipe for OpenGL. Its hundreds-of-MiB FemtoVG RSS and high scheduler rates are not representative of a real GPU-backed desktop and were not used as a reason to remove FemtoVG.
- `malloc_trim(0)` is Linux-specific; other platforms still replace the row models, but no equivalent allocator-return operation is claimed or measured.
- The fixture inserts 1000 connection-activity inputs but groups them into 114 visible scorecard item rows. It therefore validates the release mechanism and bounded rebuild path, not worst-case memory or rebuild latency for a completely filled 1000-row Scorecard model.
- Small directly assigned panel/protection rows, logical scorecard results, catalog/icon/cache state, SQLite state, capture/history state, and other bounded caches intentionally remain resident while hidden.
- Shared blacklist compilation is deliberately coordinated only after compilation so the mutex never covers database/decoder work. If the UI and worker race exactly at a blacklist revision change, a transient duplicate compile allocation remains possible; the measured improvement is removal of the permanent resident duplicate snapshot, not a claim that revision-change compile spikes can never overlap.
