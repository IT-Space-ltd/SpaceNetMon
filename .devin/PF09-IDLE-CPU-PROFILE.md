# PF09 post-implementation idle CPU thread/phase profile
Generated: 2026-12-24 15:40:08 UTC by `.devin/measure-pf08-idle-cpu-profile.sh` in PF09 mode. This is measurement evidence for the implemented PF09 collector/signaling/backoff slice; the separate comparison document interprets it against the frozen PF08 baseline.
## Exact command and environment
- command: `env SNM_IDLE_PROFILE_MODE=PF09 ./.devin/measure-pf08-idle-cpu-profile.sh 30 /home/szefi/Documents/Github/SpaceNetMon/.devin/PF09-IDLE-CPU-PROFILE.md /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile`
- sampling schedule: 30 one-second sampling iterations for visible idle plus 30 for hidden idle after startup settle; exact wall-clock elapsed including per-second task-snapshot overhead is reported below (35.63 s visible, 35.64 s hidden)
- host/kernel: `Linux 7.0.0-44-generic` `x86_64`; CPU: 12th Gen Intel(R) Core(TM) i5-12500T; memory: 16051288 KiB
- git HEAD: `721e46c666a6eb77171cfe05a6db61314745ae1e45b1f08a67afafe868c9f065` with 17 dirty/untracked worktree entries at measurement time; release binary sha256: `3cfd4e6836ea5f4188fcacd5510c875da03fcbe20cd8e53688808ff07c9eeb6a`
- harness: real Slint GUI release binary under Xvfb (`1280x760x24`, application window expected 1280x720), isolated `SPACENETMON_DATA_DIR`, one-time GeoIP download marked complete, `SPACENETMON_PHASE_PROFILE=1`.
- startup settle before sampling: 7 s; feed seed complete=1; per-second CPU-tick deltas: 154,116,119,80,0,8,0
- hidden transition proof: XTEST click at window-relative 646,27 (root 646,27), final X11 map state `0`, hidden=true; a 2 s boundary settle was excluded before hidden sampling.
- daemon/proxy boundary: GUI `/proc` sampling covers only the GUI process tree. After the GUI sample, the harness sequentially attempts the existing isolated PF03 default-daemon and PF05 protection-enabled namespace measurements with the same release daemon binary; their status is reported separately below. GUI firewall worker rows measure the real unavailable-daemon/default-off GUI path because no host daemon is required by the Xvfb sample.

## Whole-process idle summary
| visibility | elapsed s | CPU ticks | CPU % | scheduler events | events/s |
|---|---:|---:|---:|---:|---:|
| visible | 35.63 | 181 | 5.080 | 6159 | 172.86 |
| hidden | 35.64 | 15 | 0.421 | 249 | 6.99 |

Linux scheduler-event accounting uses positive per-TID `/proc/<pid>/task/*/schedstat` deltas at one-second boundaries. CPU ticks use per-thread `utime+stime` deltas. These are measured facts for this instrumented Xvfb run, not allocator-exact or cross-platform evidence. Threads that exit between samples lose their final partial-second tail, and scheduler preemption is included in event counts.

## Visible-window thread attribution
| thread label | CPU ticks | CPU % | ticks/30s | sched events | events/s |
|---|---:|---:|---:|---:|---:|
| `main-ui` | 35 | 0.982 | 29.47 | 533 | 14.96 |
| `snm-collector` | 15 | 0.421 | 12.63 | 54 | 1.52 |
| `llvmpipe-0` | 13 | 0.365 | 10.95 | 454 | 12.74 |
| `llvmpipe-3` | 13 | 0.365 | 10.95 | 428 | 12.01 |
| `llvmpipe-2` | 12 | 0.337 | 10.10 | 452 | 12.69 |
| `llvmpipe-4` | 12 | 0.337 | 10.10 | 451 | 12.66 |
| `llvmpipe-1` | 12 | 0.337 | 10.10 | 441 | 12.38 |
| `llvmpipe-5` | 12 | 0.337 | 10.10 | 433 | 12.15 |
| `llvmpipe-7` | 10 | 0.281 | 8.42 | 420 | 11.79 |
| `llvmpipe-8` | 9 | 0.253 | 7.58 | 421 | 11.82 |
| `llvmpipe-6` | 9 | 0.253 | 7.58 | 419 | 11.76 |
| `llvmpipe-9` | 7 | 0.196 | 5.89 | 414 | 11.62 |
| `snm-fw-status` | 7 | 0.196 | 5.89 | 30 | 0.84 |
| `llvmpipe-11` | 6 | 0.168 | 5.05 | 393 | 11.03 |
| `llvmpipe-10` | 6 | 0.168 | 5.05 | 384 | 10.78 |
| `mDNS_daemon` | 2 | 0.056 | 1.68 | 128 | 3.59 |
| `spacenetmon` | 1 | 0.028 | 0.84 | 47 | 1.32 |
| `async-io` | 0 | 0.000 | 0.00 | 84 | 2.36 |
| `blocking-1` | 0 | 0.000 | 0.00 | 71 | 1.99 |
| `spacenetmon-mdn` | 0 | 0.000 | 0.00 | 55 | 1.54 |
| `snm-ui-forward` | 0 | 0.000 | 0.00 | 34 | 0.95 |
| `snm-adblock-ui` | 0 | 0.000 | 0.00 | 7 | 0.20 |
| `spacenetmon-not` | 0 | 0.000 | 0.00 | 4 | 0.11 |
| `snm-dns-bypass` | 0 | 0.000 | 0.00 | 1 | 0.03 |
| `snm-threat-sync` | 0 | 0.000 | 0.00 | 1 | 0.03 |

## Hidden-window thread attribution
| thread label | CPU ticks | CPU % | ticks/30s | sched events | events/s |
|---|---:|---:|---:|---:|---:|
| `snm-collector` | 9 | 0.253 | 7.58 | 17 | 0.48 |
| `snm-fw-status` | 2 | 0.056 | 1.68 | 7 | 0.20 |
| `snm-assistant` | 2 | 0.056 | 1.68 | 5 | 0.14 |
| `mDNS_daemon` | 1 | 0.028 | 0.84 | 67 | 1.88 |
| `main-ui` | 1 | 0.028 | 0.84 | 22 | 0.62 |
| `blocking-1` | 0 | 0.000 | 0.00 | 71 | 1.99 |
| `spacenetmon-mdn` | 0 | 0.000 | 0.00 | 20 | 0.56 |
| `snm-ui-forward` | 0 | 0.000 | 0.00 | 13 | 0.36 |
| `async-io` | 0 | 0.000 | 0.00 | 12 | 0.34 |
| `spacenetmon` | 0 | 0.000 | 0.00 | 8 | 0.22 |
| `snm-adblock-ui` | 0 | 0.000 | 0.00 | 7 | 0.20 |

Thread labels are Linux `comm` values. `main-ui` is the process leader/UI thread; other `spacenetmon` entries are unnamed runtime threads aggregated by the inherited process name. Named application workers include `snm-collector`, `snm-fw-status`, `snm-threat-sync`, `snm-dns-bypass`, reverse-DNS, identity, Scorecard, Assistant, graph, and UI forwarding workers. Linux truncates `comm` to 15 bytes. Rows are emitted only when a thread has a positive CPU-tick or scheduler-event delta. No positive-delta row was attributed to `snm-dns-reverse`, `snm-identity`, `snm-scorecard`, `snm-graph` in either visibility sample; those workers were quiescent or blocked during this measurement rather than proven absent.

## Daemon/proxy thread evidence
These rows are separate sequential measurements of `spacenetmond`, not threads inside the GUI process. PF03 covers the persisted-default daemon; PF05 covers the protection-enabled Linux namespace configuration including proxy/NFQUEUE worker families when the host sandbox permits it. A nonzero rc or skip is evidence about harness availability, not proof that the daemon is expensive or inexpensive.

### Default daemon idle

status: `rc=0`

```text
pf03-daemon-idle: binary=/home/szefi/Documents/Github/SpaceNetMon/target/release/spacenetmond duration=10s sched_delta=10 sched_per_s=1.000 cpu_ticks_delta=0 cpu_percent=0.000
pf03-daemon-idle-task: tid=2631683 comm=snm-maintenance sched_delta=10 sched_per_s=1.000 cpu_ticks_delta=0 cpu_percent=0.000
pf03-daemon-idle-env: kernel=Linux 7.0.0-44-generic machine=x86_64 cpu=12th Gen Intel(R) Core(TM) i5-12500T memory_kib=16051288
```

### Protection-enabled daemon/proxy idle

status: `rc=0`

```text
pf05-protection-idle: binary=/home/szefi/Documents/Github/SpaceNetMon/target/release/spacenetmond duration=10s sched_delta=44 sched_per_s=4.025 cpu_ticks_delta=0 cpu_percent=0.000
pf05-protection-idle-task: tid=2632001 comm=snm-maintenance sched_delta=33 sched_per_s=3.019 cpu_ticks_delta=0 cpu_percent=0.000
pf05-protection-idle-task: tid=2632026 comm=snm-tls-lansv sched_delta=11 sched_per_s=1.006 cpu_ticks_delta=0 cpu_percent=0.000
pf05-protection-idle-env: kernel=Linux 7.0.0-44-generic machine=x86_64 cpu=12th Gen Intel(R) Core(TM) i5-12500T memory_kib=16051288
```

## Collector phase attribution
Visible collector lines: 18; full process refreshes: 2; LAN refreshes: 1; mean input sockets 18.0; mean emitted rows 18.0.

| collector phase | mean µs/tick | max µs |
|---|---:|---:|
| total | 9120.7 | 36006 |
| process config reload | 8.3 | 75 |
| socket enumeration | 3923.4 | 14923 |
| owner inode scan (nested) | 1868.8 | 12280 |
| process enumeration | 3868.4 | 29766 |
| row loop total | 194.9 | 2101 |
| socket/process resolution | 7.9 | 15 |
| DNS host/cache path | 3.3 | 7 |
| service lookup | 0.0 | 0 |
| row residual/other | 183.6 | 2081 |
| network interfaces | 926.7 | 1162 |
| LAN refresh | 182.9 | 3292 |
| snapshot build/clone | 1.6 | 2 |

Hidden collector lines: 3; full process refreshes: 2; LAN refreshes: 1; mean input sockets 19.0; mean emitted rows 19.0.

| collector phase | mean µs/tick | max µs |
|---|---:|---:|
| total | 32779.7 | 44785 |
| process config reload | 47.0 | 141 |
| socket enumeration | 9528.0 | 13125 |
| owner inode scan (nested) | 7447.0 | 11209 |
| process enumeration | 21120.3 | 30725 |
| row loop total | 125.0 | 170 |
| socket/process resolution | 15.3 | 23 |
| DNS host/cache path | 5.7 | 8 |
| service lookup | 26.3 | 79 |
| row residual/other | 77.7 | 95 |
| network interfaces | 1184.0 | 1843 |
| LAN refresh | 753.7 | 2261 |
| snapshot build/clone | 1.3 | 2 |

The collector phase timers wrap existing phases only. `row_other` is a saturating residual for key construction/filtering/connection insertion work inside the row loop; subphase overlap or skipped rows can make it zero rather than negative. The `hidden`/`visible` tag is the collector control state for that tick.

## Firewall/status worker phase attribution
| worker | iterations | mean total µs | max total µs | mean DB poll µs | mean sync µs |
|---|---:|---:|---:|---:|---:|
| visible threat-sync | 1 | 54.0 | 54 | 53.0 | 0.0 |
| hidden threat-sync | 0 | 0.0 | 0 | 0.0 | 0.0 |
| visible dns-bypass | 1 | 61.0 | 61 | 60.0 | 0.0 |
| hidden dns-bypass | 0 | 0.0 | 0 | 0.0 | 0.0 |

Firewall status iterations: visible 18, hidden 3.

| firewall status iteration scope | visible mean µs | visible max µs | hidden mean µs | hidden max µs |
|---|---:|---:|---:|---:|
| total | 4035.1 | 19993 | 8290.3 | 24765 |
| firewall status IPC | 35.6 | 46 | 49.0 | 62 |
| TLS status IPC | 4.1 | 6 | 4.7 | 5 |
| prompt IPC | 3.3 | 5 | 4.0 | 5 |
| listen-socket scan | 3987.7 | 19940 | 8226.3 | 24679 |

In this post-PF09 build the two sync workers wait on the process-local firewall-state revision and use only slow honest integrity fallbacks when quiescent (30 s visible, 120 s hidden); explicit failed-sync retry deadlines remain 15 s. `db_poll_us` therefore measures the wake-up configuration reread, not fixed two-second polling. The status worker still performs three daemon IPC attempts because no asynchronous daemon status signal or approved merged IPC exists; it uses a two-second visible cadence and a ten-second hidden cadence outside enabled Ask mode, with visibility transitions waking it immediately. Ask mode remains two-second even hidden because prompts can expire in as little as five seconds.

## UI event/render work
| visibility | event drains | mean event-drain µs | max event-drain µs | housekeeping drains | model rebuilds | mean model µs | max model µs | render frames counted |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| visible | 33 | 3878.3 | 9399 | 4 | 18 | 5387.2 | 7296 | 38 |
| hidden | 12 | 932.8 | 5606 | 4 | 0 | 0.0 | 0 | 0 |

UI enrichment subphases inside `ui-model` (cache hits included; icon lookup is inclusive of any nested process-catalog lookup):

| visibility | mean GeoIP µs | max GeoIP µs | mean catalog µs | max catalog µs | mean icon µs | max icon µs |
|---|---:|---:|---:|---:|---:|---:|
| visible | 0.0 | 0 | 102.0 | 156 | 198.7 | 270 |
| hidden | 0.0 | 0 | 0.0 | 0 | 0.0 | 0 |

UI event timing measures the event-drain closure. `ui-model` measures the Rust render/model-construction function. Its disclosed GeoIP/catalog/icon subphase counters cover the lookup helpers used during that render; catalog combines domain, process, and port catalog cache/lookup work, while service strings primarily come from the collector's separately measured service lookup phase. Neither measurement includes the following raster/compositor time. Render frame counts are low-overhead `AfterRendering` atomic-counter deltas piggybacked on existing UI-drain profile lines rather than one log line per frame; their CPU is included in the `main-ui` thread attribution but cannot be split from event-drain/model CPU by this harness. Existing `SPACENETMON_BENCHMARK_TIMINGS=1` Scorecard/graph timings remain complementary evidence for larger UI operations.

## Baseline claims validation
| baseline claim | current visible measurement | assessment |
|---|---:|---|
| idle GUI about 2.9% CPU | 5.080% | differs from baseline (measured/baseline ratio 1.75) |
| steady-state scheduler events about 33/s | 172.86/s | differs from baseline (measured/baseline ratio 5.24) |
| collector about 25 CPU ticks in 30 s | 12.63 ticks/30s | consistent within a coarse ±50% short-sample uncertainty band |

These comparisons are descriptive, not pass/fail gates. The old baseline came from a pre-PF08 build and this run uses explicitly enabled phase instrumentation, so instrumentation/logging overhead is part of the measurement uncertainty.

## PF09 implementation measurement notes
This section intentionally does not repeat PF08's forward-looking optimization ranking. The meaningful post-implementation checks are direct worker/thread deltas, nested owner-scan time, sync-worker wake counts, hidden firewall-status cadence, and whole-process CPU/scheduler movement under the same harness; `.devin/compare-pf09-performance.py` evaluates those against the frozen PF08 report. Visible whole-process cost remains dominated in this Xvfb harness by UI/raster work, so it is supporting evidence rather than a clean collector-only measurement.

## Measurement uncertainty and facts/inference boundary
- Measured facts: the thread, scheduler, phase-count, and phase-timing tables above for this exact instrumented Linux/Xvfb run.
- Inference: the optimization ranking; it maps measured costs to later rows but does not prove implementation benefit.
- Instrumentation is opt-in (`SPACENETMON_PHASE_PROFILE=1`) and disabled in normal production use. Timing `Instant` calls are compiled in but produce no clock reads/log lines unless enabled; stderr profile lines occur only in this mode.
- The run is a synthetic isolated first-run GUI, not the user's real database, desktop compositor, network inventory, or protection-enabled daemon session. The hidden sample starts after a disclosed 2 s transition boundary.
- One-second thread snapshots bound attribution precision; short-lived thread tails and scheduler preemption can under/overrepresent intentional wakeups. CPU tick granularity is controlled by `CLK_TCK`.
- PF09 changed collector caching/refresh, visibility-aware waits, no-op UI publication elision, and worker priority as documented in HANDOVER; it did not change daemon IPC shape, network access, scoring, user-visible rendering content, firewall enforcement, or firewall decision semantics. The measurement isolates runtime effects but cannot separate normal machine noise from implementation effects without the frozen before/after comparison.

## Raw summarized artifacts
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-thread-attribution.tsv`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-phase-summary.tsv`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-phases.csv`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-hidden-proof.txt`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-pf03-daemon.txt` and `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-pf03-daemon.status`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-pf05-protection.txt` and `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-pf05-protection.status`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf09-profile/pf08-gui.log` (verbose only because profiling was explicitly enabled)
