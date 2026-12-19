# CPU/resource gate

Average CPU uses one-hardware-thread percent units over the measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks.

Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, so legitimate startup bursts remain visible in the whole-window and peak values without making the gate flaky. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.

- seconds: 30
- average cpu: 3.40% (limit 8.00%)
- first-half average: 3.33%
- second-half average: 3.47%
- growth: 0.13 percentage points (limit 3.00)
- peak RSS: 191872 KiB
- first-half RSS average: 191777 KiB
- second-half RSS average: 191871 KiB
- RSS growth: 0.05% (limit 10.00%)
- scheduler events: 1106 in 30 s (36.87/s whole window)
- first-half scheduler events: 37.00/s
- steady-state scheduler events: 36.73/s (limit 48.00/s)
- peak one-second scheduler events: 100
- result: PASS

Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):

- spacenetmon-cpu: 201 events (13.40/s), 18 CPU ticks
- smithay-clipboa: 81 events (5.40/s), 0 CPU ticks
- async-io: 63 events (4.20/s), 0 CPU ticks
- mDNS_daemon: 43 events (2.87/s), 2 CPU ticks
- blocking-1: 40 events (2.67/s), 0 CPU ticks
- snm-threat-sync: 29 events (1.93/s), 0 CPU ticks
- spacenet:gdrv0: 26 events (1.73/s), 1 CPU ticks
- snm-dns-bypass: 21 events (1.40/s), 0 CPU ticks
- snm-collector: 16 events (1.07/s), 25 CPU ticks
- spacenetmon-mdn: 16 events (1.07/s), 0 CPU ticks
- snm-fw-status: 11 events (0.73/s), 6 CPU ticks
- snm-adblock-ui: 4 events (0.27/s), 0 CPU ticks

```text
legacy XEmbed tray unavailable: no legacy XEmbed system-tray selection owner; using StatusNotifier backend
using StatusNotifier tray backend

```
