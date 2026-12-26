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
