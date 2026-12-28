# SpaceNetMon post-QL09 performance optimization requirements

Owner-supplied requirements, recorded 2026-12-24.

## Where to optimize, in order

1. **Collector thread, the biggest idle CPU user.** In `CPU.md` it used 25 CPU ticks in 30 s, more than half of the named idle CPU. It enumerates sockets and processes every interval, and only slows to 10 s when the window is hidden. Profile first by phase, then make the refresh delta-based so only new or changed sockets are resolved again. Consider a slower refresh for baseline collection when the Connections view isn't visible.

2. **Three polling threads that ignore "hidden".** `firewall_ui.rs` runs three loops with 2-second sleeps: status (three daemon calls per tick plus a listening-port scan every 10 s), threat-sync and DNS-bypass sync. Each wakes the UI thread when it sends a message.
   - Make the two sync workers wait on a change signal instead of polling.
   - Merge the three status calls into one daemon call. That adds a daemon interface, so it needs owner approval.
   - Slow all three when the window is hidden, as the collector already does.
   - The gain is modest, about 1 to 2 wake-ups per second, but it is cheap and safe.

3. **Release profile.** `opt-level = "z"` (smallest size) applies to everything except `snm-core`, which uses 3. Packet parsing, the adblock engine, TLS proxy, scoring and layout code is compiled for size, not speed.
   - Try `opt-level 3` (or `s`) for `snm-dns`, `snm-fw`, `snm-daemon` and the app's capture, collector and scorecard modules, and keep `z` for the UI glue.
   - Measure on the existing harness (Scorecard worker, collector tick, adblock benchmark). Trade-off: a larger binary and longer builds.

4. **Idle memory (183 MB).** Nobody has a breakdown of where it goes. Take a heap profile first (`heaptrack` or `massif` on Linux; Instruments on macOS).
   - Likely candidates: the embedded data (catalog 14 MB, icon pack 2.4 MB, adblock seed 4.3 MB, OUI table, world map 0.6 MB) if copied into the heap instead of memory-mapped or decoded on demand.
   - The graphics context also counts: both the femtovg and software renderers are compiled in.
   - Don't change anything before the profile exists.

5. **Cold first open of the Scorecard, 906 ms.** Warm reopening takes 3 ms, so the cost is one-time work such as icon decoding and the first table build. Warm it in the background after startup settles, and publish the first 50 rows immediately and the rest in later event-loop turns.

6. **SQLite cache is tiny.** `db.rs` sets `cache_size` to `-512`, about 512 KiB, with WAL and `synchronous = NORMAL`. With the new history, baseline and assistant tables, a 4 MiB cache and a periodic `PRAGMA optimize` are worth a test. Measure the maintenance run time before and after.

7. **Incremental Scorecard scoring.** Rescoring all 1,011 items per run takes about 100 ms. Only rescore items whose inputs changed. Low priority, because it only matters with many items.

8. **Build speed.** `main.rs` is about 20,900 lines in one crate. That is why builds are slow and tests hit the 4 GiB limit (one run was OOM-killed during NGX02). Splitting it into modules speeds up Devin's loop most. Also consider cargo nextest, a faster linker and `sccache`.

9. **macOS is unmeasured.** All numbers are from Linux with a test display. On macOS, idle energy use (Activity Monitor "Energy Impact", `powermetrics`) is what users notice. Add a measurement row, and run the polling and collector threads at background priority.

## Proposed queue rows

| Row | Task | Budget to confirm after profiling |
|---|---|---|
| PF08 | Profile idle CPU by thread and by phase (collector, status workers, UI), report only | A written breakdown |
| PF09 | Delta-based collector refresh and hidden-window slow-down for the three polling threads | Idle events from 33/s to about 25/s or less; CPU from 2.9% to about 2% |
| PF10 | Heap profile and memory breakdown, then lazy or mapped loading of embedded data | Idle RSS target set after the profile |
| PF11 | Per-package optimization levels, measured on the existing harness | No regression in size beyond an agreed limit |
| PF12 | Scorecard cold-open warm-up and chunked publication | Cold open under about 300 ms |
| PF13 | SQLite cache and optimize test | Maintenance time and read latency compared |
| PF14 | Split `main.rs` into modules, behaviour unchanged | Build and test time and peak memory reported |
| PF15 | macOS idle energy and CPU measurement | Numbers on the owner's MacBook |
