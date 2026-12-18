# Performance correction requirements (PF02 to PF07)

These requirements are based on the owner's code review at commit `85a32f2` and the project's own CPU reports. They are investigation-backed hypotheses, not profiling proof. Every row must first verify the claimed hotspot in the current tree and must record before/after measurements. A row may conclude that a proposed change is unnecessary only when it documents concrete counter-evidence.

## 1. Goals and non-goals

Goals:

- PERF-01 Preserve correctness under load, especially packet/byte accounting and passive DNS/TLS metadata correlation.
- PERF-02 Remove unnecessary idle wake-ups in long-lived application, daemon, capture, and proxy threads.
- PERF-03 Understand and reduce avoidable GUI memory use without breaking bounded caches or tab behavior.
- PERF-04 Make build-profile and startup choices from measurements rather than generic optimization advice.
- PERF-05 Extend the existing performance gates so future polling regressions are visible.

Non-goals:

- No unmeasured “optimization” committed only because it looks plausible.
- No weakening of correctness, privacy, security, enforcement, bounded caches, or platform honesty.
- No busy-loop replacement that merely moves CPU cost elsewhere.
- No broad rewrite of capture, daemon shutdown, TLS proxying, or the UI when a small verified change is sufficient.
- No claim of Windows/macOS runtime improvement from Linux-only measurements.
- No relaxation of the 4 GiB agent/build memory boundary.
- Do not move forward with independent feature/2.0.0 work until these rows have been checked and either fixed or explicitly dispositioned with evidence.

## 2. Required measurement discipline

For every row:

1. Record a baseline before changing behavior. Include the exact command, duration, environment, and whether the feature involved is enabled or idle.
2. Record after-measurements with the same procedure. Relevant metrics are idle CPU percentage, wake-ups per second, RSS/peak RSS, binary size, build time/memory, throughput, packet/drop counts, and existing benchmark timings as applicable.
3. Keep measurements sequential and inside `.devin/run-capped.sh` when heavyweight. Do not run parallel measurement agents or jobs.
4. Distinguish GUI-idle, GUI-startup, daemon-idle, capture-enabled, TLS-enabled, and high-rate-load measurements; one number does not prove all modes.
5. Do not weaken an existing test/gate to make the result pass. If a gate is flaky or invalid, fix the measurement method and document why.
6. Commit bodies and task Notes must include exact before/after numbers and remaining caveats, including when a measurement is Linux/Xvfb-only.

Wake-up measurement requirements:

- Prefer Linux `/proc/<pid>/task/*/schedstat` or another low-overhead kernel accounting source for wake-up/schedule counts.
- The method must attribute wake-ups to the GUI/daemon/thread being measured as precisely as the platform permits.
- If a platform or container lacks the required data, report that honestly instead of silently skipping the gate.
- The gate must tolerate legitimate short bursts while measuring steady-state idle behavior separately.

## 3. PF02 — capture loop correctness and waiting

Observed hypothesis to verify: `capture.rs` reads at most 64 packets per device, then sleeps 20 ms. That caps the drain rate at roughly 3,200 packets/s per device and creates 50 wake-ups/s while capture is enabled. Above that rate the kernel buffer can fill and packets can be lost, undercounting bytes and missing DNS/SNI correlation. Treat this as a possible correctness defect first, not merely a CPU optimization.

Required work:

- Inspect both the normal packet loop around the reviewed lines 660–695 and the privileged-helper loop around 790–821; verify the exact current behavior before editing.
- Drain all immediately available packets up to a clearly documented fairness bound, so a hostile/saturated interface cannot starve shutdown or other devices.
- Sleep only when no packet is waiting. Prefer waiting on the capture handle/file descriptor or an appropriate timeout/poll mechanism where the capture API supports it. Verify API semantics rather than assuming a file descriptor is portable or valid.
- Preserve shutdown responsiveness, device removal/error handling, optional-capture behavior, bounded stream reconstruction, and passive-DNS/TLS correlation semantics.
- Do not spin at 100% CPU when idle. If event waiting is impossible on a platform, document the fallback timeout and measure its cost.
- Add a high-rate network-namespace replay/stress test comparing sent bytes/packets with counted bytes/packets and kernel/drop counters where available. Include enough DNS/SNI-shaped packets to prove correlation is not lost merely because the loop keeps up in the easy case.
- Measure capture-enabled CPU/wake-ups at idle and under the replay before and after.

Verification evidence required: focused unit/integration tests, high-rate netns evidence, existing capture/correlation tests, ordinary external verification, exact before/after throughput/drop/CPU/wake-up numbers, and platform caveats.

## 4. PF03 — daemon maintenance and shutdown wake-ups

Observed hypothesis to verify: `snm-daemon/src/server.rs` has two daemon threads that wake 10 times per second forever: a maintenance loop that takes global state lock every tick and a shutdown waker that only polls a flag.

Required work:

- Verify the threads, lock behavior, shutdown ordering, and DNS observer hook in the current implementation before editing.
- Remove the dedicated shutdown waker if a signal handler, channel, condition variable, or equivalent event can terminate the same waiters correctly.
- Make maintenance event-driven. Use the existing DNS observer hook to request fast follow-up work, with a slow fallback of about 1 second and a fast burst of about 100 ms only for a bounded couple of seconds after a DNS change.
- Avoid taking the global state lock on every idle tick. Preserve exact maintenance and correlation semantics.
- Shutdown must remain prompt and reliable, including daemon service stop and `--disable-all` recovery paths. No thread may be left blocked forever because an event is missed.
- Preserve existing firewall/DNS correlation tests and authorization boundaries.

Verification evidence required: focused maintenance/shutdown tests, existing correlation tests, daemon namespace tests where relevant, ordinary external verification, and before/after daemon idle wake-ups per second. Target evidence is approximately 20 unnecessary daemon wake-ups/s down to about 1/s when idle, but correctness outranks the numeric target.

## 5. PF04 — TLS proxy accept loops without polling

Observed hypothesis to verify: `snm-daemon/src/tls_proxy.rs` non-blocking accept loops sleep 50 ms when no connection arrives (about 20 wake-ups/s per listener), while the LAN proxy checks about every 100 ms.

Required work:

- Verify all transparent, explicit, and LAN listener accept loops and their shutdown mechanisms before editing.
- Replace idle polling with blocking accept plus a safe self-connect wakeup, a poll/select mechanism with timeout, or an equivalent evented design supported by the existing standard-library/dependency constraints.
- Shutdown must close listeners promptly and must not depend on a client arriving accidentally.
- Preserve TLS feature gating, listener binding/authorization behavior, forwarded-device semantics, transparent/explicit proxy behavior, and error handling.
- Compile/test both TLS feature on and off when the existing verification supports that distinction.
- Measure TLS-enabled idle listener wake-ups before and after.

Verification evidence required: focused accept/shutdown tests, existing TLS proxy/integration tests, ordinary external verification, exact before/after idle wake-up numbers, and clear platform caveats.

## 6. PF05 — wake-up regression gate and remaining idle pollers

Observed hypothesis to verify: additional short sleeps exist in `threat_hits.rs` (about 100 ms idle), `firewall_prompt.rs` (about 5 ms), `mdns.rs`, and elsewhere. Some may run only while their feature is active; this must be established rather than assumed.

Required work:

- Extend `.devin/check-cpu.sh` or a companion gate to report wake-ups/scheduling events per second for the measured GUI/daemon processes, using the measurement discipline in section 2.
- Keep the existing CPU and RSS measurements intact; add wake-up data rather than replacing them.
- Establish steady-state idle baselines for feature-off/default operation and, where practical, capture-enabled/TLS-enabled operation.
- Identify the top remaining idle pollers. Fix those that are unnecessary using event-driven waits, but do not broaden the row into an unbounded rewrite.
- Preserve legitimate short waits in protocol retry, packet processing, UI animation, or shutdown handshakes when evidence shows they are needed; document those cases.
- Add a regression budget only after measuring normal variance. Do not choose an unrealistically strict number that makes the gate flaky.

Verification evidence required: before/after gate output, a list of inspected sleep loops with active/idle disposition, fixes for unjustified idle polling, ordinary external verification, and the existing CPU gate still passing.

## 7. PF06 — GUI memory profile, lazy tab data, and renderer inventory

Observed hypothesis to verify: under Xvfb the app uses about 205 MB at idle and about 420 MB with the Scorecard tab open. Possible causes include embedded data (icon pack, GeoIP, vendor registry, catalog pages), renderer buffers, and large row models. Both `renderer-femtovg` and `renderer-software` appear to be compiled in, with no explicit choice found in `main.rs`.

Required work:

- Profile first; do not guess. Use an available heap profiler such as Valgrind DHAT or another already-available low-risk tool. Profile startup and tab switches, especially Scorecard, Connections, Applications, and Network graph.
- Attribute memory as precisely as practical: embedded/static data, heap allocations, renderer/window buffers, row models, caches, catalog/database pages, GeoIP/OUI/icon data, and allocator retention.
- Determine which Slint renderer is actually selected on Linux and what compile-time features are enabled. Compare renderer RSS where selectable. Do not remove a renderer until platform requirements are verified; macOS/Windows compile/runtime consequences must be documented.
- Load non-critical per-tab data lazily where this materially reduces memory without causing UI stalls or repeated reload churn. Drop hidden tab data only when it is safe and cheaper to rebuild than retain; preserve bounded caches.
- Do not break the load-bearing non-UI/UI crate split or compile the monolithic Slint test target inside implementation agents.
- Measure startup RSS, per-tab RSS, hidden-window RSS, idle CPU, wake-ups, and binary size before/after.

Verification evidence required: heap-profile summary, renderer evidence, focused regression tests for affected tab/cache behavior, ordinary external verification, before/after RSS and binary-size numbers, and clear Linux/Xvfb-only caveats.

## 8. PF07 — measured release-profile and startup-work experiment

Observed hypothesis to verify: the release profile uses `opt-level = "z"`, `codegen-units = 16`, and thin LTO globally. Hot paths may be slower than necessary. GUI startup dominates the latest CPU gate; non-critical startup work may be deferrable until after first paint.

Required work:

- Verify Cargo's supported per-package profile override semantics for workspace members/dependencies before editing. Do not assume an override applies merely because it parses.
- Try `opt-level = 3` only for measured hot crates such as `snm-dns`/`snm-core` if supported and beneficial. Measure parse/compile/verdict or benchmark times, artifact size, build time, and build memory. Revert or document the experiment if size/build cost outweighs measured benefit.
- Do not switch to `codegen-units = 1` or fat LTO without checking the 4 GiB build boundary; release builds already take several minutes.
- Profile or instrument startup sufficiently to identify non-critical first-paint work such as icon indexing, scorecard prefetch, catalog checks, or other expensive initialization.
- Defer non-critical work until after first paint only when ordering is race-free and user-visible state is honest. Do not make the first interaction flaky or defer security-critical initialization.
- Re-run the existing CPU gate and relevant adblock/scorecard benchmarks. Consider tightening the startup/idle CPU budget toward about 3% only if repeated measurements show enough margin; document if variance makes that inappropriate.

Verification evidence required: exact before/after benchmark, CPU, RSS, binary-size, build-time, and build-memory numbers; focused startup ordering/regression tests where practical; ordinary external verification; and honest platform caveats.

## 9. Completion and 2.0 gate

The 1.0.2 ordering is:

1. Complete the original CB catalog rows through CB06.
2. Complete PF02 through PF07 in order.
3. Run final validation/tag/release for v1.0.2.
4. Port the resulting fixes into `feature/2.0.0` before independent 2.0 feature work continues.

If a PF row proves a finding false or a fix architecturally unsuitable, the row may close only with exact evidence, measurements, and an explicit no-change or deferred-boundary rationale. “Not looked at” is not completion.
