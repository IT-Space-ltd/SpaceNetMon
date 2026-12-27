# macOS continuous-integration gate

The GitHub Actions `macos` job in `.github/workflows/ci.yml` is the automated compile and test gate for macOS-only code. It runs on every push and on pull requests, using `macos-latest`.

The job performs these steps in order:

1. `cargo check --workspace`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test -p snm-fw -p snm-daemon -p snm-dns -p snm-core -p snm-app --no-fail-fast`
4. `rustup target add x86_64-apple-darwin`
5. `cargo check --target x86_64-apple-darwin`

The Linux job uses the same Rust cache action, timeout, and clippy flags. Both jobs keep `GIT_DEFAULT_HASH=sha256` and `fetch-depth: 0` because this repository uses Git's SHA-256 object format.

## Scope and evidence boundary

This CI job is compile/test evidence from a GitHub-hosted macOS runner. It is **not runtime validation** of firewall, DNS, TLS inspection, service installation, capture, tray, or desktop-notification behavior. Those behaviors still require the manual real-system procedures in `docs/platform-validation.md`; a green CI job must not be recorded as proof that they work on a user's Mac.

The x86_64 target step is a cross-target compile check from the runner architecture. It is intended to catch architecture-specific macOS compile breakage before the universal release build, but it does not execute x86_64 binaries.

If the job reaches the test step and macOS tests fail, record the exact failing test names and output. Under the MAC00 owner instruction those failures are inputs for follow-up MAC00-fix rows rather than evidence that the CI gate itself is unnecessary.

## MAC00 clippy parity repair

The first post-MAC00 Actions evidence did not reach the macOS test step because the workspace-wide clippy parity command exposed lint-only debt in newly wired Assistant code. The exact observed Linux failure set was three same-type `u64` conversions in the Unix `statvfs` free-space reader, a manually implemented `Default` that can be derived, one copyable-iterator closure, and one eight-argument internal finding helper; the preceding macOS run had already reported the latter two before cancellation/capacity interruptions.

The production-code repair is intentionally behavior-preserving: statvfs integer conversion goes through a small generic helper so 32-bit and 64-bit Unix integer widths remain portable without same-type conversion warnings, `TimestampEvidence::Missing` uses the derived enum default, reverse-DNS input iteration uses `copied()`, and the DNS finding helper receives a grouped evaluation context. The first pushed repair also exposed one additional test-target `obfuscated_if_else` lint in DNS catalog test metadata construction; that test fixture now uses an explicit `if`/`else` without changing the fixture values. No daemon IPC, thread, polling timer, network access, dependency, approved-card text, or firewall/TLS behavior changed. `.devin/check-mac00-ci.py` locks those exact regression shapes as a lightweight local check, but the GitHub Actions clippy steps remain the authoritative cross-platform evidence.

## MAC00 post-repair Actions evidence

Run `52067906154` for commit `ca8d9ce4aa410a1e8ce2e9d71e90f4aa4162106cb5fb0edd612f1dc78a24574a` is the first post-lint-repair evidence. The Linux job passed check, clippy, and workspace tests. The macOS job passed check in 4m16s and clippy in 2m27s, then reached the selected tests. The three MAC00-fix01 LAN regression tests passed there, but exactly two positive upstream-certificate tests failed with Apple Security-framework `-67689` standards-compliance errors: `tls_proxy::tests::tls12_upstream_valid_certificate_still_validates` and `tls_proxy::tests::upstream_tls_handshake_and_platform_validation_complete`. The x86_64 target steps were skipped because the test step failed.

Those two failures are tracked by prerequisite row MAC00-fix02 rather than hidden or repaired inside MAC00 finalization. The green Linux/macOS clippy steps do validate the completed lint repair, but they are not sufficient for MAC00 completion because the owner-required done condition is a green macOS job through the selected tests and x86_64 target check.

## MAC00-fix02 upstream certificate chain repair

The positive-test failure was a malformed generated chain, not a reason to weaken upstream validation. Inspecting the rcgen output showed that the leaf already carried the expected host common name and DNS subject-alt-name, digital-signature/key-encipherment key usage, server-auth extended key usage, authority key identifier, positive 20-byte serial, and short test validity. The generated root, however, encoded a critical name-constraints extension containing a zero-length `Permitted: DNS:` entry. RFC 5280 already leaves a name form unconstrained when no permitted subtree for that form exists; a zero-length DNS entry is not a portable wildcard, and Apple Security-framework name-constraint processing surfaced it as the `-67689` invalid-name/standards-compliance failure.

Newly generated local CA certificates now omit `permittedSubtrees` instead of encoding that empty DNS entry. When never-intercept exclusions exist they are still encoded as critical `excludedSubtrees`; when there are no exclusions the extension is omitted entirely. This preserves the intended namespace semantics and keeps the signing-time never-intercept check as the primary control. Focused certificate-parser tests lock both shapes, while the upstream positive and wrong-host/expired negative controls remain unchanged. The repair affects newly generated or manually rotated CA certificates; it does not rewrite an already stored CA or reinstall trust on client devices.

External Linux verification passed on 2026-12-27T08:10:10+01:00: workspace tests aggregated 1411 passed/0 failed/14 ignored/96 filtered across 23 targets, the generated-CA parser tests passed 3/3, both positive upstream-validation tests passed individually, the wrong-host/expired negative controls and TLS 1.2 downgrade control passed individually, the Windows `snm-fw` cross-check passed, and the release build passed. Those results prove the repaired DER shape and the unchanged rustls/platform-verifier behavior available on Linux, but they are deliberately not treated as Apple Security-framework evidence. A fresh macOS Actions run remains the authoritative platform evidence for the positive upstream-validation tests and the x86_64 target check, and this compile/test evidence is not macOS TLS runtime validation.

## MAC00 post-fix02 Actions evidence

Run `52073688310` for commit `22e282c15bbfb6155f9726155cdfe8a7736fbfe9f03fa3b9141cf15526450e07` is the first post-MAC00-fix02 hosted evidence. The Linux and licenses jobs passed completely. The macOS job passed `cargo check --workspace` in 5m41s and `cargo clippy --workspace --all-targets -- -D warnings` in 3m56s, then reached the selected tests. Both positive upstream-certificate tests passed on macOS (`tls_proxy::tests::tls12_upstream_valid_certificate_still_validates` and `tls_proxy::tests::upstream_tls_handshake_and_platform_validation_complete`), the wrong-host/expired negative controls passed, and the three MAC00-fix01 LAN regression tests passed.

Exactly one selected test still failed: `tls_proxy::tests::connect_tunnel_passes_bytes_without_inspection`. After the proxy returned `HTTP/1.1 200` and the client wrote `ping`, the echo-side thread saw `UnexpectedEof` at `crates/snm-daemon/src/tls_proxy.rs:5701` and the client side saw macOS connection-reset error 54 at line 5730. The `snm-daemon` unit target finished 88 passed/1 failed/1 ignored, so the x86_64 target installation and check steps were skipped. That failure is tracked by prerequisite row MAC00-fix03 rather than hidden or repaired inside MAC00 finalization. MAC00 is still not done, and this compile/test evidence is not runtime validation.

Finalize review of the bookkeeping/failure-triage state passed the lightweight row verification on 2026-12-27T08:39:49+01:00 (`cargo fmt --check`, `cargo check --workspace` in 0.84 s, Python syntax/static CI gate, and `git diff --check`; cgroup peak 136 MiB). Workspace tests, the Windows cross-check, and the release build were intentionally skipped because the phase changed no Rust/Cargo source. This verification validates the CI-contract bookkeeping only; it does not satisfy the owner-required green macOS job, so MAC00 remains `in_progress` behind MAC00-fix03 rather than being marked done or terminally blocked.

## MAC00-fix01 regression coverage

The LAN explicit CONNECT proxy listener remains nonblocking so its accept loop can use the evented shutdown waiter, but accepted client sockets are explicitly restored to blocking mode before CONNECT parsing or tunnel handoff. This distinction matters on macOS/BSD, where accepted sockets can inherit the listener's nonblocking file-status flags; the blocking tunnel copy paths must not see spurious `WouldBlock` reads after a successful CONNECT response.

Focused unit coverage injects restoration success/failure into the fail-closed preparation boundary and, on Unix, clears an intentionally nonblocking accepted socket while inspecting the resulting file-status flags. Portable socket-mode introspection is unavailable on Windows, so that direct mode assertion is Unix-scoped. The authoritative end-to-end regression is the existing LAN CONNECT pipeline test executing in this GitHub-hosted macOS job.

## MAC00-fix03 ordinary proxy accepted-socket repair

The ordinary loopback explicit-proxy listeners (and the Linux transparent forwarded listeners) remain nonblocking so the existing evented accept/shutdown waiter design is preserved, but every accepted client entering the shared `proxy_loop` path is now explicitly restored to blocking mode before CONNECT or transparent request parsing and before any tunnel handoff. This closes the macOS/BSD inheritance race in the ordinary accept path separately from the MAC00-fix01 LAN listener repair: if blocking-mode restoration fails, the accepted socket is dropped before request bytes are honored or response bytes are written. TLS certificate validation, scope enforcement, transparent-only listener classification, ACL ordering, fail-open/fail-closed behavior, daemon IPC, threading structure, and listener shutdown semantics are unchanged.

Focused unit coverage injects restoration success/failure into the fail-closed preparation boundary with platform-independent inputs. A Unix-scoped direct test intentionally sets an accepted socket nonblocking, invokes the production restoration helper, and inspects the resulting file-status flags; portable socket-mode introspection is unavailable on Windows, so that direct mode assertion is not claimed as platform-independent. The authoritative end-to-end regression remains `tls_proxy::tests::connect_tunnel_passes_bytes_without_inspection` in the GitHub-hosted macOS job. Linux compile/test evidence can prove the helper and fail-closed boundary but cannot reproduce the macOS `accept(2)` inheritance race, so a fresh green macOS Actions job is still required before MAC00-fix03 or MAC00 can be treated as done.

External Linux verification for MAC00-fix03 passed on 2026-12-27 at 09:03:10+01:00: formatting, workspace check, workspace tests (1413 passed, 0 failed, 14 ignored, 96 filtered across 23 result targets), the Windows `snm-fw` cross-check, release build, the read-only static gate, and four focused regressions (plain CONNECT byte tunneling, injected fail-closed preparation, Unix socket-mode restoration, and prompt listener shutdown) all passed. That evidence validates the Linux helper/boundary and cross-compile shape only. It is not Apple Security/OS runtime evidence, and it does not satisfy the required fresh post-repair macOS Actions job or the skipped x86_64 target evidence.
