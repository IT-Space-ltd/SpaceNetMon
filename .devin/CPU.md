# CPU/resource gate

Average CPU uses one-hardware-thread percent units over the steady-state measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks. Before that window starts, the harness waits for bounded first-run/startup work (feed seed insertion, catalog validation, renderer setup, and initial indexes) to reach consecutive quiet seconds. This startup work is reported separately below rather than being hidden or counted as idle CPU; failure to settle within the timeout fails the gate before measurement.

Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, while transient legitimate monitoring/rendering bursts remain visible in whole-window and peak values. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.

- startup settle: 7 s before measurement; excluded startup/quiet cost 304 CPU ticks
- startup settle proof: bundled-feed seed complete=1; 3 consecutive seconds at <= 12 CPU ticks/s after seed completion (timeout 60 s); per-second deltas: 131,108,58,4,1,2
- isolation: throwaway database marks the one-time GeoIP auto-download complete so this offline idle gate has no network-dependent download burst
- seconds: 30
- average cpu: 2.33% (limit 8.00%)
- first-half average: 2.40%
- second-half average: 2.27%
- growth: -0.13 percentage points (limit 3.00)
- peak RSS: 189712 KiB
- first-half RSS average: 189651 KiB
- second-half RSS average: 189708 KiB
- RSS growth: 0.03% (limit 10.00%)
- scheduler events: 836 in 30 s (27.87/s whole window)
- first-half scheduler events: 28.60/s
- steady-state scheduler events: 27.13/s (limit 48.00/s)
- peak one-second scheduler events: 46
- result: PASS

Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):

- spacenetmon-cpu: 161 events (10.73/s), 18 CPU ticks
- smithay-clipboa: 58 events (3.87/s), 0 CPU ticks
- async-io: 49 events (3.27/s), 0 CPU ticks
- blocking-1: 37 events (2.47/s), 0 CPU ticks
- mDNS_daemon: 25 events (1.67/s), 2 CPU ticks
- spacenet:gdrv0: 18 events (1.20/s), 1 CPU ticks
- spacenetmon-mdn: 17 events (1.13/s), 0 CPU ticks
- snm-ui-forward: 16 events (1.07/s), 0 CPU ticks
- snm-collector: 11 events (0.73/s), 8 CPU ticks
- snm-fw-status: 9 events (0.60/s), 3 CPU ticks
- snm-adblock-ui: 4 events (0.27/s), 0 CPU ticks
- snm-dns-bypass: 1 events (0.07/s), 0 CPU ticks

```text
legacy XEmbed tray unavailable: no legacy XEmbed system-tray selection owner; using StatusNotifier backend
using StatusNotifier tray backend

```
