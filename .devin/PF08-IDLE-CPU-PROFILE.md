# PF08 idle CPU thread/phase profile
Generated: 2026-12-24 08:45:09 UTC by `.devin/measure-pf08-idle-cpu-profile.sh`. This is measurement/report evidence only; no PF09-PF15 optimization behavior is implemented by PF08.
## Exact command and environment
- command: `./.devin/measure-pf08-idle-cpu-profile.sh 30 /home/szefi/Documents/Github/SpaceNetMon/.devin/PF08-IDLE-CPU-PROFILE.md /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile`
- sampling schedule: 30 one-second sampling iterations for visible idle plus 30 for hidden idle after startup settle; exact wall-clock elapsed including per-second task-snapshot overhead is reported below (44.77 s visible, 45.68 s hidden)
- host/kernel: `Linux 7.0.0-44-generic` `x86_64`; CPU: 12th Gen Intel(R) Core(TM) i5-12500T; memory: 16051288 KiB
- git HEAD: `7d58bd309e5851dbd2c1e5431e5c942a5db89a5291592a1e667cf6edeb558fe1` with 13 dirty/untracked worktree entries at measurement time; release binary sha256: `65148ebe70a50dda76763ffd1fa31899ee3c6e0c8fe6b977578f81129d40feb1`
- harness: real Slint GUI release binary under Xvfb (`1280x760x24`, application window expected 1280x720), isolated `SPACENETMON_DATA_DIR`, one-time GeoIP download marked complete, `SPACENETMON_PHASE_PROFILE=1`.
- startup settle before sampling: 7 s; feed seed complete=1; per-second CPU-tick deltas: 140,44,83,74,0,10,0
- hidden transition proof: XTEST click at window-relative 646,27 (root 646,27), final X11 map state `0`, hidden=true; a 2 s boundary settle was excluded before hidden sampling.
- daemon/proxy boundary: GUI `/proc` sampling covers only the GUI process tree. After the GUI sample, the harness sequentially attempts the existing isolated PF03 default-daemon and PF05 protection-enabled namespace measurements with the same release daemon binary; their status is reported separately below. GUI firewall worker rows measure the real unavailable-daemon/default-off GUI path because no host daemon is required by the Xvfb sample.

## Whole-process idle summary
| visibility | elapsed s | CPU ticks | CPU % | scheduler events | events/s |
|---|---:|---:|---:|---:|---:|
| visible | 44.77 | 455 | 10.163 | 7555 | 168.76 |
| hidden | 45.68 | 26 | 0.569 | 413 | 9.04 |

Linux scheduler-event accounting uses positive per-TID `/proc/<pid>/task/*/schedstat` deltas at one-second boundaries. CPU ticks use per-thread `utime+stime` deltas. These are measured facts for this instrumented Xvfb run, not allocator-exact or cross-platform evidence. Threads that exit between samples lose their final partial-second tail, and scheduler preemption is included in event counts.

## Visible-window thread attribution
| thread label | CPU ticks | CPU % | ticks/30s | sched events | events/s |
|---|---:|---:|---:|---:|---:|
| `snm-collector` | 51 | 1.139 | 34.18 | 38 | 0.85 |
| `main-ui` | 35 | 0.782 | 23.45 | 615 | 13.74 |
| `llvmpipe-4` | 31 | 0.692 | 20.77 | 558 | 12.46 |
| `llvmpipe-2` | 31 | 0.692 | 20.77 | 545 | 12.17 |
| `llvmpipe-1` | 31 | 0.692 | 20.77 | 536 | 11.97 |
| `llvmpipe-6` | 31 | 0.692 | 20.77 | 523 | 11.68 |
| `llvmpipe-3` | 31 | 0.692 | 20.77 | 523 | 11.68 |
| `llvmpipe-8` | 31 | 0.692 | 20.77 | 506 | 11.30 |
| `llvmpipe-5` | 30 | 0.670 | 20.10 | 535 | 11.95 |
| `llvmpipe-0` | 30 | 0.670 | 20.10 | 534 | 11.93 |
| `llvmpipe-9` | 28 | 0.625 | 18.76 | 526 | 11.75 |
| `llvmpipe-7` | 28 | 0.625 | 18.76 | 526 | 11.75 |
| `llvmpipe-10` | 26 | 0.581 | 17.42 | 527 | 11.77 |
| `llvmpipe-11` | 26 | 0.581 | 17.42 | 513 | 11.46 |
| `snm-fw-status` | 10 | 0.223 | 6.70 | 24 | 0.54 |
| `mDNS_daemon` | 3 | 0.067 | 2.01 | 94 | 2.10 |
| `spacenetmon` | 2 | 0.045 | 1.34 | 52 | 1.16 |
| `async-io` | 0 | 0.000 | 0.00 | 100 | 2.23 |
| `blocking-1` | 0 | 0.000 | 0.00 | 89 | 1.99 |
| `snm-ui-forward` | 0 | 0.000 | 0.00 | 59 | 1.32 |
| `spacenetmon-mdn` | 0 | 0.000 | 0.00 | 49 | 1.09 |
| `snm-dns-bypass` | 0 | 0.000 | 0.00 | 34 | 0.76 |
| `snm-threat-sync` | 0 | 0.000 | 0.00 | 33 | 0.74 |
| `snm-adblock-ui` | 0 | 0.000 | 0.00 | 9 | 0.20 |
| `spacenetmon-not` | 0 | 0.000 | 0.00 | 7 | 0.16 |

## Hidden-window thread attribution
| thread label | CPU ticks | CPU % | ticks/30s | sched events | events/s |
|---|---:|---:|---:|---:|---:|
| `snm-collector` | 11 | 0.241 | 7.22 | 9 | 0.20 |
| `snm-fw-status` | 8 | 0.175 | 5.25 | 23 | 0.50 |
| `mDNS_daemon` | 2 | 0.044 | 1.31 | 70 | 1.53 |
| `main-ui` | 2 | 0.044 | 1.31 | 52 | 1.14 |
| `snm-assistant` | 2 | 0.044 | 1.31 | 2 | 0.04 |
| `spacenetmon` | 1 | 0.022 | 0.66 | 14 | 0.31 |
| `blocking-1` | 0 | 0.000 | 0.00 | 91 | 1.99 |
| `snm-ui-forward` | 0 | 0.000 | 0.00 | 40 | 0.88 |
| `snm-threat-sync` | 0 | 0.000 | 0.00 | 31 | 0.68 |
| `snm-dns-bypass` | 0 | 0.000 | 0.00 | 30 | 0.66 |
| `async-io` | 0 | 0.000 | 0.00 | 25 | 0.55 |
| `spacenetmon-mdn` | 0 | 0.000 | 0.00 | 17 | 0.37 |
| `snm-adblock-ui` | 0 | 0.000 | 0.00 | 9 | 0.20 |

Thread labels are Linux `comm` values. `main-ui` is the process leader/UI thread; other `spacenetmon` entries are unnamed runtime threads aggregated by the inherited process name. Named application workers include `snm-collector`, `snm-fw-status`, `snm-threat-sync`, `snm-dns-bypass`, reverse-DNS, identity, Scorecard, Assistant, graph, and UI forwarding workers. Linux truncates `comm` to 15 bytes. Rows are emitted only when a thread has a positive CPU-tick or scheduler-event delta. No positive-delta row was attributed to `snm-dns-reverse`, `snm-identity`, `snm-scorecard`, or `snm-graph` in either visibility sample; those workers were quiescent or blocked during this measurement rather than proven absent.

## Daemon/proxy thread evidence
These rows are separate sequential measurements of `spacenetmond`, not threads inside the GUI process. PF03 covers the persisted-default daemon; PF05 covers the protection-enabled Linux namespace configuration including proxy/NFQUEUE worker families when the host sandbox permits it. A nonzero rc or skip is evidence about harness availability, not proof that the daemon is expensive or inexpensive.

### Default daemon idle

status: `rc=0`

```text
pf03-daemon-idle: binary=/home/szefi/Documents/Github/SpaceNetMon/target/release/spacenetmond duration=10s sched_delta=10 sched_per_s=0.999 cpu_ticks_delta=0 cpu_percent=0.000
pf03-daemon-idle-task: tid=2006476 comm=snm-maintenance sched_delta=10 sched_per_s=0.999 cpu_ticks_delta=0 cpu_percent=0.000
pf03-daemon-idle-env: kernel=Linux 7.0.0-44-generic machine=x86_64 cpu=12th Gen Intel(R) Core(TM) i5-12500T memory_kib=16051288
```

### Protection-enabled daemon/proxy idle

status: `rc=0`

```text
pf05-protection-idle: binary=/home/szefi/Documents/Github/SpaceNetMon/target/release/spacenetmond duration=10s sched_delta=34 sched_per_s=3.022 cpu_ticks_delta=0 cpu_percent=0.000
pf05-protection-idle-task: tid=2006712 comm=snm-maintenance sched_delta=23 sched_per_s=2.045 cpu_ticks_delta=0 cpu_percent=0.000
pf05-protection-idle-task: tid=2006737 comm=snm-tls-lansv sched_delta=11 sched_per_s=0.978 cpu_ticks_delta=0 cpu_percent=0.000
pf05-protection-idle-env: kernel=Linux 7.0.0-44-generic machine=x86_64 cpu=12th Gen Intel(R) Core(TM) i5-12500T memory_kib=16051288
```

## Collector phase attribution
Visible collector lines: 22; full process refreshes: 3; LAN refreshes: 1; mean input sockets 76.3; mean emitted rows 17.3.

| collector phase | mean µs/tick | max µs |
|---|---:|---:|
| total | 22860.2 | 32130 |
| process config reload | 16.4 | 199 |
| socket enumeration | 19414.7 | 26589 |
| process enumeration | 2301.0 | 13866 |
| row loop total | 263.7 | 351 |
| socket/process resolution | 23.5 | 33 |
| DNS host/cache path | 2.5 | 16 |
| service lookup | 188.1 | 255 |
| row residual/other | 49.5 | 61 |
| network interfaces | 804.1 | 1024 |
| LAN refresh | 50.5 | 1110 |
| snapshot build/clone | 1.3 | 2 |

Hidden collector lines: 4; full process refreshes: 2; LAN refreshes: 1; mean input sockets 76.0; mean emitted rows 17.0.

| collector phase | mean µs/tick | max µs |
|---|---:|---:|
| total | 27053.0 | 31539 |
| process config reload | 94.5 | 202 |
| socket enumeration | 18938.8 | 26277 |
| process enumeration | 6670.8 | 12802 |
| row loop total | 246.0 | 295 |
| socket/process resolution | 22.0 | 26 |
| DNS host/cache path | 2.0 | 2 |
| service lookup | 173.8 | 210 |
| row residual/other | 48.2 | 57 |
| network interfaces | 783.2 | 797 |
| LAN refresh | 310.8 | 1243 |
| snapshot build/clone | 1.2 | 2 |

The collector phase timers wrap existing phases only. `row_other` is a saturating residual for key construction/filtering/connection insertion work inside the row loop; subphase overlap or skipped rows can make it zero rather than negative. The `hidden`/`visible` tag is the collector control state for that tick.

## Firewall/status worker phase attribution
| worker | iterations | mean total µs | max total µs | mean DB poll µs | mean sync µs |
|---|---:|---:|---:|---:|---:|
| visible threat-sync | 22 | 151.2 | 394 | 149.6 | 0.0 |
| hidden threat-sync | 23 | 227.6 | 437 | 225.4 | 0.0 |
| visible dns-bypass | 22 | 153.2 | 469 | 151.7 | 0.0 |
| hidden dns-bypass | 23 | 196.4 | 512 | 194.0 | 0.0 |

Firewall status iterations: visible 22, hidden 22.

| firewall status iteration scope | visible mean µs | visible max µs | hidden mean µs | hidden max µs |
|---|---:|---:|---:|---:|
| total | 4683.5 | 28854 | 3693.9 | 25447 |
| firewall status IPC | 67.0 | 138 | 91.9 | 134 |
| TLS status IPC | 9.7 | 19 | 20.1 | 31 |
| prompt IPC | 8.8 | 16 | 17.7 | 45 |
| listen-socket scan | 4585.2 | 28772 | 3546.0 | 25315 |

The two sync workers currently wake every 2 s even when no synchronization is needed. The `sync_us` phase is zero for quiescent no-daemon-round-trip iterations; `db_poll_us` is the per-wake settings/revision read. The status worker performs three daemon IPC attempts every 2 s and a listen scan every fifth tick in both visibility states in this pre-PF09 build.

## UI event/render work
| visibility | event drains | mean event-drain µs | max event-drain µs | housekeeping drains | model rebuilds | mean model µs | max model µs | render frames counted |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| visible | 106 | 1255.7 | 30929 | 5 | 22 | 3624.7 | 4358 | 48 |
| hidden | 85 | 221.4 | 2953 | 4 | 0 | 0.0 | 0 | 0 |

UI enrichment subphases inside `ui-model` (cache hits included; icon lookup is inclusive of any nested process-catalog lookup):

| visibility | mean GeoIP µs | max GeoIP µs | mean catalog µs | max catalog µs | mean icon µs | max icon µs |
|---|---:|---:|---:|---:|---:|---:|
| visible | 0.0 | 0 | 63.4 | 77 | 130.3 | 160 |
| hidden | 0.0 | 0 | 0.0 | 0 | 0.0 | 0 |

UI event timing measures the event-drain closure. `ui-model` measures the Rust render/model-construction function. Its disclosed GeoIP/catalog/icon subphase counters cover the lookup helpers used during that render; catalog combines domain, process, and port catalog cache/lookup work, while service strings primarily come from the collector's separately measured service lookup phase. Neither measurement includes the following raster/compositor time. Render frame counts are low-overhead `AfterRendering` atomic-counter deltas piggybacked on existing UI-drain profile lines rather than one log line per frame; their CPU is included in the `main-ui` thread attribution but cannot be split from event-drain/model CPU by this harness. Existing `SPACENETMON_BENCHMARK_TIMINGS=1` Scorecard/graph timings remain complementary evidence for larger UI operations.

## Baseline claims validation
| baseline claim | current visible measurement | assessment |
|---|---:|---|
| idle GUI about 2.9% CPU | 10.163% | differs from baseline (measured/baseline ratio 3.50) |
| steady-state scheduler events about 33/s | 168.76/s | differs from baseline (measured/baseline ratio 5.11) |
| collector about 25 CPU ticks in 30 s | 34.18 ticks/30s | consistent within a coarse ±50% short-sample uncertainty band |

These comparisons are descriptive, not pass/fail gates. The old baseline came from a pre-PF08 build and this run uses explicitly enabled phase instrumentation, so instrumentation/logging overhead is part of the measurement uncertainty.

## Ranked optimization opportunities mapped to PF09-PF15
Ranking is by measured idle relevance in this Linux GUI sample. It is not approval to implement behavior changes in PF08.

1. **PF09 — collector refresh and polling slowdown:** largest direct match. Collector thread usage was 34.18 visible ticks/30s and 7.22 hidden ticks/30s; firewall status/sync workers still use fixed 2 s wakeups. Candidate phases are visible in the collector and worker tables.
2. **PF13 — SQLite cache/optimize measurement:** collector service lookup mean 188.1 µs/tick and sync-worker DB polls are measurable but small in this sample; PF13 should measure cache/page behavior rather than assume a SQLite problem.
3. **PF11 — package optimization levels:** process resolution mean 23.5 µs/tick and collector enumeration are the relevant CPU-sensitive paths, but this short idle sample does not by itself justify a size/performance trade-off.
4. **PF12 — Scorecard cold-open warmup/chunking:** idle Scorecard/Assistant threads are mostly blocked in this sample; PF12 remains a cold-open latency row, not an idle CPU row, and needs its own populated scale measurement.
5. **PF10 — memory breakdown:** this CPU harness deliberately does not provide heap evidence; PF10 must begin with its own heap/RSS profile before optimization.
6. **PF14 — split main.rs:** no direct idle-win is proven here. It remains architecture/maintainability work that can unblock module-level measurement or optimization boundaries.
7. **PF15 — macOS energy/CPU:** this Linux Xvfb evidence says nothing about macOS energy behavior; PF15 needs native macOS measurement.

## Measurement uncertainty and facts/inference boundary
- Measured facts: the thread, scheduler, phase-count, and phase-timing tables above for this exact instrumented Linux/Xvfb run.
- Inference: the optimization ranking; it maps measured costs to later rows but does not prove implementation benefit.
- Instrumentation is opt-in (`SPACENETMON_PHASE_PROFILE=1`) and disabled in normal production use. Timing `Instant` calls are compiled in but produce no clock reads/log lines unless enabled; stderr profile lines occur only in this mode.
- The run is a synthetic isolated first-run GUI, not the user's real database, desktop compositor, network inventory, or protection-enabled daemon session. The hidden sample starts after a disclosed 2 s transition boundary.
- One-second thread snapshots bound attribution precision; short-lived thread tails and scheduler preemption can under/overrepresent intentional wakeups. CPU tick granularity is controlled by `CLK_TCK`.
- No optimization behavior, polling interval, daemon IPC shape, network access, scoring, rendering, or firewall semantics were changed for this measurement row.

## Raw summarized artifacts
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-thread-attribution.tsv`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-phase-summary.tsv`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-phases.csv`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-hidden-proof.txt`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-pf03-daemon.txt` and `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-pf03-daemon.status`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-pf05-protection.txt` and `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-pf05-protection.status`
- `/home/szefi/Documents/Github/SpaceNetMon/.devin/verification/pf08-profile/pf08-gui.log` (verbose only because profiling was explicitly enabled)
