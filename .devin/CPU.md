# CPU/resource gate

Average CPU uses one-hardware-thread percent units over the measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks.

Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, so legitimate startup bursts remain visible in the whole-window and peak values without making the gate flaky. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.

- seconds: 30
- average cpu: 4.13% (limit 8.00%)
- first-half average: 5.13%
- second-half average: 3.13%
- growth: -2.00 percentage points (limit 3.00)
- peak RSS: 200100 KiB
- first-half RSS average: 199700 KiB
- second-half RSS average: 200083 KiB
- RSS growth: 0.19% (limit 10.00%)
- scheduler events: 1094 in 30 s (36.47/s whole window)
- first-half scheduler events: 42.93/s
- steady-state scheduler events: 30.00/s (limit 48.00/s)
- peak one-second scheduler events: 97
- result: PASS

Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):

- spacenetmon-cpu: 181 events (12.07/s), 16 CPU ticks
- smithay-clipboa: 65 events (4.33/s), 0 CPU ticks
- async-io: 51 events (3.40/s), 0 CPU ticks
- blocking-1: 37 events (2.47/s), 0 CPU ticks
- mDNS_daemon: 34 events (2.27/s), 2 CPU ticks
- spacenet:gdrv0: 21 events (1.40/s), 1 CPU ticks
- spacenetmon-mdn: 17 events (1.13/s), 0 CPU ticks
- snm-collector: 12 events (0.80/s), 21 CPU ticks
- snm-fw-status: 10 events (0.67/s), 6 CPU ticks
- snm-dns-bypass: 9 events (0.60/s), 0 CPU ticks
- snm-threat-sync: 9 events (0.60/s), 0 CPU ticks
- snm-adblock-ui: 4 events (0.27/s), 0 CPU ticks

```text
legacy XEmbed tray unavailable: no legacy XEmbed system-tray selection owner; using StatusNotifier backend
using StatusNotifier tray backend

```
