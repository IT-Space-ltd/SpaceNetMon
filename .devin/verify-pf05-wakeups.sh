#!/usr/bin/env bash
# Sequential PF05 wake-up regression evidence generator. It expects the release
# binaries to have been built by verify-task, runs the protection-enabled
# daemon namespace measurement and the ordinary GUI CPU/wake gate, and writes
# PF05-WAKEUPS.md with both the budgeted after-evidence and the loop-by-loop
# disposition required by the performance requirements.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 70

if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    exec "$ROOT/.devin/run-capped.sh" "$0" "$@"
fi

REPORT="$ROOT/.devin/PF05-WAKEUPS.md"
OUT_DIR="$ROOT/.devin/pf05"
mkdir -p "$OUT_DIR"
DAEMON_OUT="$OUT_DIR/daemon-after.log"
GUI_OUT="$OUT_DIR/gui-after.log"
DAEMON_BUDGET=${PF05_DAEMON_WAKEUP_BUDGET:-8}
GUI_BUDGET=${SNM_WAKEUP_MAX_PER_SECOND:-48}

./.devin/measure-pf05-protection-idle.sh target/release/spacenetmond 10 "$DAEMON_BUDGET" \
    >"$DAEMON_OUT" 2>&1
daemon_rc=$?
env SNM_WAKEUP_MAX_PER_SECOND="$GUI_BUDGET" ./.devin/check-cpu.sh \
    >"$GUI_OUT" 2>&1
gui_rc=$?

{
cat <<'REPORT_HEADER'
# PF05 wake-up regression evidence

## Measurement method and platform

All runtime numbers in this file are Linux-only evidence. GUI measurements use the existing Xvfb release-binary harness in `.devin/check-cpu.sh`; daemon measurements use a throwaway user/network namespace in `.devin/measure-pf05-protection-idle.sh`. Wake-up regression data comes from the third field of Linux `/proc/<pid>/task/*/schedstat`, which is a scheduler timeslice/schedule counter. That is deliberately conservative: it includes involuntary scheduler activity while legitimate rendering or maintenance work is running, so it is not a pure count of application-requested timers. Per-thread attribution uses Linux thread names where available.

Each evidence-generator run executes the daemon measurement and then the GUI measurement sequentially on the same host; the daemon output records the kernel, machine, CPU model, and memory for that shared measurement environment.

Both gates sample every task once per second and sum positive per-TID deltas. This avoids the false negative/impossible decreasing totals produced when short-lived threads exit between endpoint snapshots. Events in a thread's final partial second after its last live sample are inherently unobservable and can be a small undercount. The steady-state budget applies to the second half of the 30 s window so startup bursts remain visible in whole-window and peak values without making the gate flaky. Missing schedstat support fails closed with exit 96 rather than silently skipping the gate.

## Before measurements and variance

- Protection-enabled daemon baseline, measured before the NFQUEUE worker change with `./.devin/measure-pf05-protection-idle.sh target/release/spacenetmond 10` on Linux 7.0.0-44-generic x86_64 (12th Gen Intel Core i5-12500T, 16,051,284 KiB memory): 9,959 scheduler events over 10 s = **995.700/s**, 13 CPU ticks = 1.300%. Attribution showed five NFQUEUE workers at about 198/s each: `snm-quic-classi` 198.360/s, `snm-firewall-pr` 198.160/s, two `snm-firewall-bl` workers 198.460/s and 198.360/s, and `snm-threat-hits` 198.360/s. Legitimate periodic threads were `snm-maintenance` 2.999/s and `snm-tls-lansv` 1.000/s. This disproved the weaker written hypothesis that the threat path was only a roughly 100 ms idle loop: all five workers were actually 5 ms nonblocking-receive/sleep pollers while their enforcement feature was active.
- Default daemon post-PF03 evidence already established the feature-off floor: 10 scheduler events over 10 s = **1.000/s**, all attributed to legitimate one-second `snm-maintenance` work, with 0 CPU ticks in the low-resolution measurement.
- Capture-enabled operation was already isolated by PF02 rather than remeasured as part of this row: the pre-PF02 capture transport loop ran at **49.998 scheduler events/s** while idle; the post-PF02 descriptor/event wait measured **exactly 4.000/s** in both the loop-transport harness and the full application netns evidence. PF05 keeps that evented packet path unchanged and removes only the separate disabled/no-selection control-plane sleep.
- GUI baseline, measured before the application-worker changes with the final positive-per-TID method in repeated 30 s `./.devin/run-capped.sh ./.devin/check-cpu.sh` runs: steady-state scheduler-event rates of **31.27/s** and **38.53/s**. The worst run passed the pre-existing CPU/RSS limits at 3.40% average CPU, 3.33% second-half CPU, and 0.18% RSS growth; another run failed only the pre-existing 8% whole-window CPU limit because startup/feed-seeding work was high in its first half. That pre-existing CPU variance was not hidden or relaxed. The GUI steady-state budget is **48/s**, the worst final-method baseline plus roughly 25% host-variance headroom. It is intentionally not a zero-wake claim because the visible Xvfb window performs legitimate roughly once-per-second monitoring refresh/software-rendering work and schedstat also counts preemption during that work.
- The protection-enabled daemon budget is **8/s**. Related steady-state measurements bounded the legitimate residual floor before this row: feature-off PF03 measured 1.000/s, post-PF04 TLS listeners measured 1.999/s, and the pre-PF05 protection run still showed only about 4/s outside the five NFQUEUE pollers (roughly 3/s maintenance bursts plus 1/s LAN supervision). Those are different feature configurations rather than a false claim of repeated identical post-fix variance, but they establish the legitimate scheduler-noise scale; 8/s is twice the worst observed non-NFQUEUE residual and is therefore tight enough to catch any return of even one 20 ms poller (50/s) or the former 5 ms pollers (about 200/s each) without depending on an impossible zero-event scheduler count.

REPORT_HEADER
cat <<'DISPOSITION'
## Loop-by-loop idle-poller disposition

- `crates/snm-daemon/src/firewall_prompt.rs` outbound prompt/program NFQUEUE worker: active only while Linux Ask/prompt enforcement owns the queue; measured at about 198/s while active. Converted from a 5 ms `WouldBlock` sleep loop to `poll(2)` on the netlink queue descriptor plus a shutdown pipe. Nonblocking nfq receive mode is retained so packets already batched inside the library are drained before waiting.
- `crates/snm-daemon/src/firewall_prompt.rs` outbound and inbound block-log NFQUEUE workers: active only while matching block/input-policy enforcement owns the queues; each measured at about 198/s while active. Converted to the same descriptor-plus-shutdown wait. Verdicts remain immediate drops and rule attribution is unchanged.
- `crates/snm-daemon/src/threat_hits.rs` threat-correlation NFQUEUE worker: active only while numeric threat enforcement is enabled; measured at about 198/s. Converted to the same descriptor-plus-shutdown wait.
- `crates/snm-daemon/src/quic.rs` scoped QUIC classifier: active only while TLS QUIC/HTTP3 gating owns the queue; measured at about 198/s. Converted to the same descriptor-plus-shutdown wait, with the poll timeout set to the earliest incomplete-ClientHello deadline. The 300 ms pending-flow timeout is preserved exactly but creates timer wake-ups only while an undecided QUIC flow exists; idle queue waiting is unbounded.
- NFQUEUE shutdown correctness: every worker owner now writes a one-byte nonblocking shutdown pipe before joining its worker, so normal engine shutdown cannot wait for accidental packet traffic. Focused unit tests in `crates/snm-daemon/src/nfq_wait.rs` cover timeout, readiness, and shutdown interruption without requiring netlink administrative privileges. External namespace evidence below must first prove all five truncated NFQUEUE worker thread names are present, so a queue startup failure cannot masquerade as zero wake-ups; it must also pass normal IPC shutdown with no client traffic.
- `crates/snm-app/src/mdns.rs`: the application-side browse worker always ran while the GUI was up and slept 500 ms idle/80 ms after events (about 2/s plus bursts). It now waits in one `flume::Selector` across all browse receivers and drains already batched events without sleeping. The `flume` dependency is direct but minimal (`default-features = false`, `select` only); `mdns-sd` already exposed flume receivers. The separate `mDNS_daemon` library thread remains event/protocol driven; residual scheduler events are multicast cache/protocol maintenance and OS/runtime noise, not an application sleep loop.
- `crates/snm-app/src/capture.rs` disabled/no-selection control plane: the default-disabled capture worker previously woke once per second just to reread atomics. `ControlState` now owns a condition-variable `ChangeSignal`; capture enable and interface-selection changes notify it, so disabled and `<none>` states block indefinitely. PF02's packet-descriptor/event waits are unchanged. When capture is requested but libpcap/devices/permission are unavailable, bounded retry waits remain intentional error recovery, now interruptible by the same control signal rather than fixed uninterruptible sleeps.
- `crates/snm-app/src/capture.rs` active packet path and privileged helper: no rewrite in PF05. PF02 already waits on capture descriptors/events where supported. The remaining 250 ms ceiling in the active path is a documented control-responsibility/libpcap-timeout bound; helper accept/shutdown slices of roughly 30-120 ms occur only during a transient permission handshake or active helper shutdown and are preserved as handshake waits, not idle pollers.
- `crates/snm-app/src/flow.rs`: the default-disabled NetFlow/IPFIX collector previously slept 2 s forever. It now uses the shared `ChangeSignal` and blocks indefinitely while disabled; enable/port changes notify it. Bind-failure retry remains a bounded four-second error-recovery wait. While the optional collector is enabled, the portable UDP socket read timeout of one second remains the documented cross-platform configuration-check mechanism; that is active optional feature operation, not default idle operation.
- `crates/snm-app/src/network/discovery.rs`: the disabled path was already condition-variable driven. The enabled-but-idle path still looped every 500 ms even with no automatic scan interval; it now waits on the same condition variable indefinitely when no interval is configured, or until the next legitimate scan deadline when one is configured. Manual Scan/Stop/settings changes notify it immediately. The worker is named `snm-lan-scan` for attribution. Probe pacing/backoff inside an active scan remains active-workload behavior.
- `crates/snm-app/src/collector.rs`: the collector remains a legitimate periodic monitoring sampler controlled by the user's refresh interval; PF01 already backs it off to at most once per ten seconds while all windows are hidden. This is the product's core visible monitoring function, not an unnecessary idle poller. It is now explicitly named `snm-collector` so its one-second visible-window scheduler events no longer masquerade as UI-main-thread work.
- `crates/snm-app/src/firewall_ui.rs` and the adblock status worker: the two-second firewall status/prompt/listen-socket refresh, two-second threat and DNS-bypass enforcement reconciliation loops, and five-second adblock daemon-status refresh are deliberate low-frequency pull synchronization. The daemon IPC has no event subscription/push channel, external daemon availability or enforcement state can change independently, and the threat/DNS-bypass loops must retry previously accepted enablement honestly rather than leaving stale kernel enforcement behind. The threat/DNS-bypass loops usually avoid an enforcement round-trip while synchronized, but status/adblock refresh still queries the daemon because the UI must surface daemon availability and externally changed state; all of them still sleep/wake at those documented cadences. Creating a push/event IPC protocol would be an architectural change beyond PF05's bounded slice. These workers are now named `snm-fw-status`, `snm-threat-sync`, `snm-dns-bypass`, and `snm-adblock-ui` so the gate can attribute their residual events separately instead of hiding them under the process main-thread name.
- Short bounded waits outside steady idle are preserved: tray activation-token probing is at most 20 ms during a click, Linux icon-index preparation is a bounded startup wait, capture helper accept/shutdown slices are transient handshakes, and shutdown/error retry sleeps in the daemon/TLS paths are bounded recovery behavior or explicit unsupported-platform fallbacks already dispositioned in PF04. Test-only sleeps are not runtime pollers.
- GUI main thread (`spacenetmon-cpu`): no additional unexplained hidden short sleep loop was found after separating the deliberately retained workers named above. Its residual events are attributed to the visible monitoring UI's rendering and winit/X11 scheduler preemption under Xvfb. Because schedstat counts involuntary scheduling during real work, this thread remains part of the conservative budget without representing a 16-18/s application timer; separating the newly named sampler/reconciliation workers makes that attribution more precise. No renderer/UI rewrite was broadened into PF05.
- `smithay-clipboa`, `async-io`, `blocking-*`, zbus, GPU driver, and notification threads: inspected as event-driven runtime/platform threads. Residual Xvfb/clipboard/DBus/GPU scheduler noise is documented rather than falsely attributed to application polling. The desktop-notification worker itself blocks on a bounded channel.
- `snm-maintenance` and `snm-tls-lansv`: legitimate documented one-second daemon maintenance and LAN-interface revalidation work from PF03/PF04. They are the intended residual daemon activity, not regressions.
- Unsupported-platform honesty: the NFQUEUE workers are Linux-only. No Windows/macOS runtime improvement is claimed from Linux/Xvfb/netns evidence. The GUI control/condition-variable changes are portable Rust synchronization, but only Linux runtime behavior was measured.

## After measurements

DISPOSITION
printf 'Daemon command: `./.devin/measure-pf05-protection-idle.sh target/release/spacenetmond 10 %s`\n\n' "$DAEMON_BUDGET"
printf '````text\n'
cat "$DAEMON_OUT"
printf '\n````\n\n'
printf 'GUI command: `env SNM_WAKEUP_MAX_PER_SECOND=%s ./.devin/check-cpu.sh`\n\n' "$GUI_BUDGET"
printf '````text\n'
cat "$GUI_OUT"
printf '\n````\n\n'
if [ "$daemon_rc" -eq 0 ] && [ "$gui_rc" -eq 0 ]; then
    printf 'PF05 gate result: PASS\n'
else
    printf 'PF05 gate result: FAIL (daemon rc=%s, GUI rc=%s)\n' "$daemon_rc" "$gui_rc"
fi
} >"$REPORT"

cat "$REPORT"
if [ "$daemon_rc" -ne 0 ] || [ "$gui_rc" -ne 0 ]; then
    exit 1
fi
exit 0
