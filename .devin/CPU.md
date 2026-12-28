# CPU/resource gate

Average CPU uses one-hardware-thread percent units over the steady-state measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks. Before that window starts, the harness waits for bounded first-run/startup work (feed seed insertion, catalog validation, renderer setup, and initial indexes) to reach consecutive quiet seconds. This startup work is reported separately below rather than being hidden or counted as idle CPU; failure to settle within the timeout fails the gate before measurement.

Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, while transient legitimate monitoring/rendering bursts remain visible in whole-window and peak values. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.

- startup settle: 6 s before measurement; excluded startup/quiet cost 294 CPU ticks
- startup settle proof: bundled-feed seed complete=1; 3 consecutive seconds at <= 12 CPU ticks/s after seed completion (timeout 60 s); per-second deltas: 123,106,56,6,0,3
- isolation: throwaway database marks the one-time GeoIP auto-download complete so this offline idle gate has no network-dependent download burst
- seconds: 30
- average cpu: 2.73% (limit 8.00%)
- first-half average: 2.47%
- second-half average: 3.00%
- growth: 0.53 percentage points (limit 3.00)
- peak RSS: 191336 KiB
- first-half RSS average: 189355 KiB
- second-half RSS average: 190832 KiB
- RSS growth: 0.78% (limit 10.00%)
- scheduler events: 1027 in 30 s (34.23/s whole window)
- first-half scheduler events: 33.20/s
- steady-state scheduler events: 35.27/s (limit 48.00/s)
- peak one-second scheduler events: 90
- result: PASS

Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):

- spacenetmon-cpu: 167 events (11.13/s), 20 CPU ticks
- smithay-clipboa: 86 events (5.73/s), 0 CPU ticks
- async-io: 63 events (4.20/s), 0 CPU ticks
- snm-dns-reverse: 40 events (2.67/s), 0 CPU ticks
- blocking-1: 40 events (2.67/s), 0 CPU ticks
- mDNS_daemon: 37 events (2.47/s), 1 CPU ticks
- spacenet:gdrv0: 21 events (1.40/s), 1 CPU ticks
- snm-ui-forward: 17 events (1.13/s), 0 CPU ticks
- spacenetmon-mdn: 17 events (1.13/s), 0 CPU ticks
- snm-collector: 16 events (1.07/s), 15 CPU ticks
- snm-fw-status: 11 events (0.73/s), 4 CPU ticks
- snm-adblock-ui: 4 events (0.27/s), 0 CPU ticks

```text
legacy XEmbed tray unavailable: no legacy XEmbed system-tray selection owner; using StatusNotifier backend
using StatusNotifier tray backend

```
