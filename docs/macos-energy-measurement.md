# macOS idle energy and CPU measurement kit

This is a manual measurement procedure for a real MacBook. It is **not** runtime evidence: the Linux development host cannot execute macOS power management behavior, so no macOS energy or CPU result is claimed in this repository until a person records the evidence below.

## What is being measured

SpaceNetMon's collector, firewall-status, threat-sync, and DNS-bypass workers already use Linux per-thread nice level +5. The macOS implementation requests `QOS_CLASS_UTILITY` with relative priority 0 through `pthread_set_qos_class_self_np` on those same worker threads and on the Scorecard worker. The two reverse-DNS cache writer threads (`snm-dns-reverse`, the existing DNS log/cache writer path) request `QOS_CLASS_BACKGROUND` because reverse-resolution cache writes are delay-tolerant. This is the per-thread pthread QoS API, not Grand Central Dispatch: the application uses Rust `std::thread` workers rather than dispatch queues. It is also not POSIX/process-wide nice. `QOS_CLASS_BACKGROUND` was deliberately not selected for the collector, firewall-status/prompt, synchronization, or Scorecard workers because it can be much more aggressive and must not starve visible freshness, baseline correctness, scoring latency, or synchronization retries; its use is limited to the reverse-DNS cache writers. Windows, FreeBSD, and other targets remain at normal priority in this change: the QoS hook is a no-op outside macOS and the existing Linux nice behavior is unchanged.

The owner wording "DNS log writer" is implemented as the existing reverse-DNS cache writer threads. The daemon's bounded recent-query log is updated synchronously in resolver worker context and has no separate writer thread to demote.

The macOS QoS assignment is semantically justified because these workers perform background-priority collection, scoring, synchronization, and reverse-DNS cache work, but its energy benefit is unmeasured. The owner decided on 2026-12-28 to skip the MAC05 before/after measurement. The macOS QoS code is therefore compile preparation only until independent macOS runtime evidence exists. Do not turn a successful build, macOS CI compile, Activity Monitor launch, or the presence of the API call into runtime validation or evidence of a benefit; no runtime benefit is claimed.

The full-identity enrichment path has a separate compile/unit-tested subprocess control: `codesign` results are cached by executable path, modification time, and size in a 512-entry LRU, unsigned or unreadable-file failures are retained for ten minutes, and both `codesign` and `launchctl procinfo` are run one at a time through `taskpolicy -b` when it exists. `launchctl procinfo` is process-ID-specific and deliberately is not keyed only by the executable file. During the visible/hidden samples, watch the process evidence for repeated `codesign` or `launchctl` children while details are not being opened; repeated helpers in that idle state are a defect signal, not expected background cost. This paragraph is not runtime evidence that the cache or taskpolicy behavior works on macOS.

## Testbed preparation

1. Use a real MacBook, not a Linux cross-compile. Record macOS version/build, Mac model, CPU, memory, battery state, AC/battery power state, Low Power Mode, thermal state if visible, and whether the machine is a VM (prefer not a VM).
2. Use initialized application data. Launch the build once before measuring, complete first-run setup/downloads, let it become idle, then quit. This prevents one-time GeoIP/catalog/feed setup from being mistaken for idle cost.
3. Choose a network-quiet baseline period: no software updates, cloud synchronization, video/audio streaming, large copies, browser activity, speed tests, or deliberate network traffic. Keep the network configuration unchanged across every sample. Do not disable networking unless that is the configuration being tested; if it is disabled, record that explicitly.
4. Keep display brightness, power connection, Low Power Mode, visible desktop space, and other applications unchanged. Quit heavyweight applications that are not part of the baseline. Do not use the machine during samples.
5. For comparison across PF09-PF14, ideally measure the same three builds in the same order and environment:
   - pre-PF09 reference commit `721e46c` (PF08 instrumentation exists but the PF09 optimizations do not);
   - post-PF14 reference commit `79d8da3` (PF09-PF14 optimizations without PF15);
   - the current QoS build under test.
   If a reference build cannot be produced, record that as missing evidence rather than estimating a comparison.
6. Record the application version/commit plus SHA-256 of every `spacenetmon` binary or app bundle used:

   ```sh
   shasum -a 256 '/Applications/Space Net Monitor.app/Contents/MacOS/spacenetmon'
   ```

## Sampling cases and exact duration

Measure these three cases for each build. Each power sample is exactly **120 seconds** (`120000 ms`). Keep the application untouched during the sample.

1. **Network-quiet system baseline:** SpaceNetMon fully quit; wait 60 seconds after quitting, then sample for 120 seconds.
2. **Visible idle:** launch SpaceNetMon with the main window visible on the ordinary Connections view, let it settle visibly for 180 seconds after launch, then sample for 120 seconds without input.
3. **Hidden idle:** hide or close the main window while leaving the tray/menu-bar process running, wait 60 seconds, verify `spacenetmon` is still running, then sample for 120 seconds without input. Record the exact hide method. If the chosen close action exits the process, that sample is invalid; use minimize/hide or the tray behavior that leaves the process resident and document what macOS actually did.

Repeat the set on battery and on AC if practical. Do not mix power states inside one reported result.

## Activity Monitor evidence

Open Activity Monitor → Energy before each sample. Add/show at least CPU %, Energy Impact, and Memory if they are not already visible. For each visible/hidden case record the `spacenetmon` or Space Net Monitor row at sample start, after 60 seconds, and at sample end:

- CPU percent exactly as displayed, including whether the row is for the app bundle or bare executable;
- Energy Impact exactly as displayed (it is a relative macOS score, not a watt measurement);
- Memory exactly as displayed;
- a screenshot only after reviewing it for private process/network names.

For memory corroboration, record this script-free command at the end of each app sample, replacing `<PID>`:

```sh
ps -o pid=,rss=,vsz=,comm= -p <PID>
```

If `/usr/bin/footprint` exists on the macOS version, also record:

```sh
/usr/bin/footprint -p <PID>
```

## `powermetrics` evidence

First check which samplers the exact macOS version supports:

```sh
powermetrics -h | less
```

The preferred script-free command for each case is:

```sh
sudo powermetrics --samplers cpu_power,tasks --show-process-energy --show-process-samp-norm -r wakeups -i 120000 -n 1 -o pf15-CASE-powermetrics.txt
```

Replace `CASE` with `baseline`, `visible`, or `hidden`. Enter the administrator password when prompted; this kit never modifies system software. If `cpu_power` is unsupported, rerun the same command with `--samplers tasks` and record that package/CPU power fields are unavailable. If `--show-process-samp-norm` is unsupported on an older macOS version, rerun without that flag and explicitly mark CPU ms/s as not sample-normalized; do not mix those rows into the comparison table. Do not substitute a shorter interval: if the command fails, record the failure rather than silently changing duration.

After each run, extract the SpaceNetMon rows for the report with:

```sh
grep -n -i -A3 -B2 -E 'spacenetmon|Space Net Monitor' pf15-CASE-powermetrics.txt
```

For the baseline case, no application row is expected because SpaceNetMon is fully quit; record the system/package summary rather than treating the empty `grep` result as a failure. For visible/hidden cases, an empty result means the process name or measurement setup must be rechecked before using the sample.

Record, where present:

- process CPU ms/s and user/kernel breakdown;
- interrupt wakeups/s and package-idle wakeups/s;
- process Energy Impact or energy-impact-per-second value;
- package power, CPU power, package idle exits, and CPU frequency/C-state summaries;
- any thread or deadline/timer wakeup breakdown printed by that macOS version.

Current macOS `powermetrics` output is commonly per-process rather than per-thread. If no per-thread wakeup breakdown exists, write `unavailable on this macOS/powermetrics version`; do not infer one. A supporting thread-state snapshot may be collected with `sudo spindump <PID> 3 10 -onlyTarget -o pf15-CASE-spindump.txt`, but it is not a wakeup counter and must not be reported as one.

## Existing application timing surface

The app already has opt-in cross-platform phase timing. It is not production logging and does not add polling. To capture it during a manual run, launch the bundle executable directly:

```sh
SPACENETMON_PHASE_PROFILE=1 '/Applications/Space Net Monitor.app/Contents/MacOS/spacenetmon' 2>&1 | tee pf15-CASE-profile.log
```

Relevant lines begin with `profile ts_unix_ms=` and include `subject=collector`, `subject=fw-status`, `subject=threat-sync`, `subject=dns-bypass`, and `subject=ui-drain`. They expose worker phase durations and event-loop drain timing that help interpret CPU/wakeup results. They are not a substitute for `powermetrics` energy/package-wakeup evidence. Do not run extra helper scripts for this measurement; the commands above are sufficient.

## Privacy cautions

`powermetrics`, Activity Monitor screenshots, `spindump`, and application logs can reveal unrelated process names, local user names, hostnames, IP addresses, network services, hardware details, and sometimes command paths. Review and redact unrelated processes and local network identifiers before sharing evidence. Never upload an unreviewed raw `spindump`. The measurement must remain local; SpaceNetMon itself does not upload these artifacts.

## Required report template

Copy this table into the owner's report and fill every row with a number, exact text, or an explicit `unavailable`/`not-run` reason:

| Required field | Evidence |
|---|---|
| macOS version/build |  |
| Mac model, CPU, memory, VM/no VM |  |
| Power state, battery percentage, AC/battery, Low Power Mode |  |
| Thermal state or relevant throttling evidence |  |
| App version/commit and binary SHA-256 for each build |  |
| Network-quiet baseline description and network state |  |
| Hide method and proof process remained running |  |
| Sampling duration | exactly 120 seconds per case |
| Baseline powermetrics CPU/wakeups/package power summary |  |
| Visible CPU percent at 0/60/120 s |  |
| Hidden CPU percent at 0/60/120 s |  |
| Visible Activity Monitor Energy Impact at 0/60/120 s |  |
| Hidden Activity Monitor Energy Impact at 0/60/120 s |  |
| Visible powermetrics CPU ms/s, interrupt wakeups/s, package-idle wakeups/s, energy value |  |
| Hidden powermetrics CPU ms/s, interrupt wakeups/s, package-idle wakeups/s, energy value |  |
| Package/CPU power and package idle exit summary, or unavailable reason |  |
| Thread wakeup breakdown, or unavailable reason |  |
| Activity Monitor/`ps`/`footprint` memory for visible and hidden cases |  |
| PF09-PF14 comparison: pre-PF09 commit `721e46c` versus post-PF14 commit `79d8da3`, plus current QoS build result when available |  |
| Exact command output summaries and evidence file names |  |
| Deviations, missed samples, unexpected updates/network activity, or invalid runs |  |

A passing report compares like with like on the same MacBook and power state. It must quote raw units (`CPU ms/s`, wakeups/s, Energy Impact) rather than converting them into unsupported watt or battery-life claims. Differences across machines, macOS versions, thermal states, or power sources are not valid optimization evidence.
