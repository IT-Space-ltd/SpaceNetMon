# PF15 implementation evidence — macOS idle energy preparation

This file records only what was prepared or compile-checked on the Linux development host. It is **not** a macOS runtime measurement report and contains no MacBook energy, CPU, wakeup, or memory numbers.

## Implemented preparation

- `crates/snm-app/src/control.rs` keeps the PF09 Linux per-thread nice +5 behavior and adds a macOS worker-priority implementation using `pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0)` on the calling thread.
- The mechanism is per-thread pthread QoS, not Grand Central Dispatch and not process-wide POSIX nice. `QOS_CLASS_BACKGROUND` was rejected as too aggressive for visible freshness, firewall-status/prompt handling, baseline correctness, and synchronization retries. Windows, FreeBSD, and unsupported targets remain explicit normal-priority no-ops.
- Existing call sites are limited to the collector, firewall-status, threat-sync, and DNS-bypass workers. No UI thread, daemon thread, enforcement decision, scoring behavior, polling cadence, network access, or dependency behavior was intentionally changed.
- Linux regression tests were added for the platform mechanism string and for calling-thread nice +5 without changing the invoking thread's nice value. Test execution is deferred to external verification in accordance with the implementation-phase boundary.
- `.devin/pf15-qos-probe/` is a small non-workspace pure-Rust probe that includes the real `control.rs` and pins the root lockfile's exact `libc` version. It exists so external verification can compile the real macOS branch for `x86_64-apple-darwin` even though the full application needs an unavailable Darwin C SDK.
- `docs/macos-energy-measurement.md` is the manual MacBook measurement kit. It specifies network-quiet baseline, visible idle, and hidden idle cases; exact 120-second `powermetrics` samples; Activity Monitor CPU/Energy Impact/memory evidence; privacy cautions; existing `SPACENETMON_PHASE_PROFILE=1` script-free timing commands; and the complete required report template including pre-PF09/post-PF14 comparison fields.
- `.devin/check-pf15-macos-energy.py` is the read-only source/documentation consistency audit, and `.devin/verify-task.sh` now has the PF15 external verification hook.

## Implementation-phase lightweight commands actually run here

These commands do not compile `snm-app` or `snm-app-ui`:

```text
cargo fmt --check                                      PASS
cargo fmt --manifest-path .devin/pf15-qos-probe/Cargo.toml --check
                                                        PASS
.devin/run-capped.sh cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml --target x86_64-apple-darwin
                                                        PASS with libc 0.2.191
.devin/run-capped.sh cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml
                                                        PASS on Linux
.devin/run-capped.sh cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml --tests
                                                        PASS on Linux
bash -n .devin/verify-task.sh                         PASS
python3 -m py_compile .devin/check-pf15-macos-energy.py
                                                        PASS
python3 .devin/check-pf15-macos-energy.py             PASS
```

The first probe attempt exposed that current `libc` exposes the QoS class as `libc::qos_class_t::QOS_CLASS_UTILITY`, not as a crate-root constant; the implementation was corrected and the probe then passed using the exact root-lockfile `libc` 0.2.191.

## Explicitly not run or not available here

- No workspace check/test, release build, GUI harness, clippy gate, leak/CPU/security gate, or quality gate was run in this implementation phase. Those are external-verification work.
- No probe or workspace test binary was executed here; even the small Linux regression test is deferred to external verification.
- Full `snm-app` checking for `x86_64-apple-darwin` was not possible on this host because no usable Darwin cross C compiler/SDK driver exists (`SNM_MACOS_CC`, `x86_64-apple-darwin-cc`, and `x86_64-apple-darwin-clang` are absent), while the Rust target itself is installed. The external hook records this as an explicit compile-evidence skip rather than a pass.
- No real macOS runtime exists in this environment. Activity Monitor, `powermetrics`, thread wakeup behavior, QoS scheduling effects, battery impact, visible/hidden behavior, and before/after memory or energy comparisons remain manual owner work on a MacBook.

## External verification result

External heavyweight verification passed at `2026-12-25T08:18:45+01:00` in `.devin/verification/PF15.log`:

- `cargo fmt --check` PASS.
- `cargo check --workspace` PASS in 3.82s.
- `cargo test --workspace --no-fail-fast` PASS; the workspace test-result lines aggregate 1166 passed, 0 failed, 11 ignored, and 96 filtered across 23 result targets.
- Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed.
- `cargo build --release` PASS in 7m17s.
- Python compilation and the read-only PF15 source/documentation audit PASS.
- Probe formatting, native `cargo check`, `--tests` compile checking, Linux tests, and pure-Rust `x86_64-apple-darwin` typechecking PASS. The probe Linux test run passed 4/4 tests, including the calling-thread nice +5 regression.
- Full `snm-app` macOS checking remained an explicit compile-evidence skip because the Darwin C compiler/SDK driver is unavailable; this is not recorded as a pass.
- Final cgroup memory peak was 4096 MiB.

Finalize did not rerun heavyweight workspace verification. The runtime MacBook measurement remains manual owner work and no macOS energy/CPU/wakeup/QoS scheduling result is claimed.
