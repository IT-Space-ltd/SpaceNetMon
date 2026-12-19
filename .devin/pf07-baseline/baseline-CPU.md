# CPU/resource gate

Average CPU uses one-hardware-thread percent units over the measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks.

Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, so legitimate startup bursts remain visible in the whole-window and peak values without making the gate flaky. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.

- seconds: 30
- average cpu: 7.57% (limit 8.00%)
- first-half average: 11.93%
- second-half average: 3.20%
- growth: -8.73 percentage points (limit 3.00)
- peak RSS: 204604 KiB
- first-half RSS average: 200851 KiB
- second-half RSS average: 201533 KiB
- RSS growth: 0.34% (limit 10.00%)
- scheduler events: 1035 in 30 s (34.50/s whole window)
- first-half scheduler events: 37.20/s
- steady-state scheduler events: 31.80/s (limit 48.00/s)
- peak one-second scheduler events: 56
- result: PASS

Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):

- spacenetmon-cpu: 184 events (12.27/s), 18 CPU ticks
- smithay-clipboa: 65 events (4.33/s), 0 CPU ticks
- async-io: 52 events (3.47/s), 0 CPU ticks
- blocking-1: 38 events (2.53/s), 0 CPU ticks
- mDNS_daemon: 33 events (2.20/s), 0 CPU ticks
- spacenet:gdrv0: 23 events (1.53/s), 0 CPU ticks
- snm-dns-bypass: 23 events (1.53/s), 0 CPU ticks
- spacenetmon-mdn: 17 events (1.13/s), 0 CPU ticks
- snm-threat-sync: 15 events (1.00/s), 0 CPU ticks
- snm-collector: 14 events (0.93/s), 23 CPU ticks
- snm-fw-status: 9 events (0.60/s), 5 CPU ticks
- snm-adblock-ui: 4 events (0.27/s), 0 CPU ticks

```text
legacy XEmbed tray unavailable: no legacy XEmbed system-tray selection owner; using StatusNotifier backend
using StatusNotifier tray backend

```
