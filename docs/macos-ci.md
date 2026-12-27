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

## MAC00-fix01 regression coverage

The LAN explicit CONNECT proxy listener remains nonblocking so its accept loop can use the evented shutdown waiter, but accepted client sockets are explicitly restored to blocking mode before CONNECT parsing or tunnel handoff. This distinction matters on macOS/BSD, where accepted sockets can inherit the listener's nonblocking file-status flags; the blocking tunnel copy paths must not see spurious `WouldBlock` reads after a successful CONNECT response.

Focused unit coverage injects restoration success/failure into the fail-closed preparation boundary and, on Unix, clears an intentionally nonblocking accepted socket while inspecting the resulting file-status flags. Portable socket-mode introspection is unavailable on Windows, so that direct mode assertion is Unix-scoped. The authoritative end-to-end regression is the existing LAN CONNECT pipeline test executing in this GitHub-hosted macOS job.
