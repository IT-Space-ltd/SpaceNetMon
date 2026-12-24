# CPU/resource gate

Average CPU uses one-hardware-thread percent units over the steady-state measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks. Before that window starts, the harness waits for bounded first-run/startup work (feed seed insertion, catalog validation, renderer setup, and initial indexes) to reach consecutive quiet seconds. This startup work is reported separately below rather than being hidden or counted as idle CPU; failure to settle within the timeout fails the gate before measurement.

Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, while transient legitimate monitoring/rendering bursts remain visible in whole-window and peak values. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.

- startup settle: 6 s before measurement; excluded startup/quiet cost 280 CPU ticks
- startup settle proof: bundled-feed seed complete=1; 3 consecutive seconds at <= 12 CPU ticks/s after seed completion (timeout 60 s); per-second deltas: 127,100,45,4,0,4
- isolation: throwaway database marks the one-time GeoIP auto-download complete so this offline idle gate has no network-dependent download burst
- seconds: 30
- average cpu: 2.93% (limit 8.00%)
- first-half average: 2.80%
- second-half average: 3.07%
- growth: 0.27 percentage points (limit 3.00)
- peak RSS: 184048 KiB
- first-half RSS average: 184000 KiB
- second-half RSS average: 184041 KiB
- RSS growth: 0.02% (limit 10.00%)
- scheduler events: 1021 in 30 s (34.03/s whole window)
- first-half scheduler events: 34.53/s
- steady-state scheduler events: 33.53/s (limit 48.00/s)
- peak one-second scheduler events: 51
- result: PASS

Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):

- spacenetmon-cpu: 213 events (14.20/s), 13 CPU ticks
- smithay-clipboa: 66 events (4.40/s), 0 CPU ticks
- async-io: 62 events (4.13/s), 0 CPU ticks
- blocking-1: 40 events (2.67/s), 0 CPU ticks
- mDNS_daemon: 34 events (2.27/s), 0 CPU ticks
- spacenet:gdrv0: 20 events (1.33/s), 1 CPU ticks
- snm-collector: 17 events (1.13/s), 25 CPU ticks
- spacenetmon-mdn: 17 events (1.13/s), 0 CPU ticks
- snm-fw-status: 10 events (0.67/s), 3 CPU ticks
- snm-dns-bypass: 10 events (0.67/s), 0 CPU ticks
- snm-threat-sync: 10 events (0.67/s), 0 CPU ticks
- snm-adblock-ui: 4 events (0.27/s), 0 CPU ticks

```text
legacy XEmbed tray unavailable: no legacy XEmbed system-tray selection owner; using StatusNotifier backend
using StatusNotifier tray backend

```
