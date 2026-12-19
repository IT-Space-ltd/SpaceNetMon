# CPU/resource gate

Average CPU uses one-hardware-thread percent units over the steady-state measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks. Before that window starts, the harness waits for bounded first-run/startup work (feed seed insertion, catalog validation, renderer setup, and initial indexes) to reach consecutive quiet seconds. This startup work is reported separately below rather than being hidden or counted as idle CPU; failure to settle within the timeout fails the gate before measurement.

Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, while transient legitimate monitoring/rendering bursts remain visible in whole-window and peak values. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.

- startup settle: 11 s before measurement; excluded startup/quiet cost 361 CPU ticks
- startup settle proof: bundled-feed seed complete=1; 3 consecutive seconds at <= 12 CPU ticks/s after seed completion (timeout 60 s); per-second deltas: 64,51,21,28,25,51,100,14,1,6,0
- isolation: throwaway database marks the one-time GeoIP auto-download complete so this offline idle gate has no network-dependent download burst
- seconds: 30
- average cpu: 2.53% (limit 8.00%)
- first-half average: 2.40%
- second-half average: 2.67%
- growth: 0.27 percentage points (limit 3.00)
- peak RSS: 179968 KiB
- first-half RSS average: 179912 KiB
- second-half RSS average: 179963 KiB
- RSS growth: 0.03% (limit 10.00%)
- scheduler events: 867 in 30 s (28.90/s whole window)
- first-half scheduler events: 29.67/s
- steady-state scheduler events: 28.13/s (limit 48.00/s)
- peak one-second scheduler events: 53
- result: PASS

Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):

- spacenetmon-cpu: 157 events (10.47/s), 13 CPU ticks
- smithay-clipboa: 67 events (4.47/s), 0 CPU ticks
- mDNS_daemon: 41 events (2.73/s), 0 CPU ticks
- blocking-1: 34 events (2.27/s), 0 CPU ticks
- async-io: 34 events (2.27/s), 0 CPU ticks
- snm-threat-sync: 16 events (1.07/s), 0 CPU ticks
- snm-dns-bypass: 16 events (1.07/s), 0 CPU ticks
- spacenet:gdrv0: 16 events (1.07/s), 1 CPU ticks
- snm-collector: 15 events (1.00/s), 19 CPU ticks
- spacenetmon-mdn: 13 events (0.87/s), 0 CPU ticks
- snm-fw-status: 9 events (0.60/s), 4 CPU ticks
- snm-adblock-ui: 4 events (0.27/s), 0 CPU ticks

```text
legacy XEmbed tray unavailable: no legacy XEmbed system-tray selection owner; using StatusNotifier backend
using StatusNotifier tray backend

```
