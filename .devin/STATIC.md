# Static analysis gate

Date: 2026-12-14T17:32:57Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-fw v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-fw)
    Checking snm-dns v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-dns)
    Checking snm-daemon v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-daemon)
    Checking snm-app v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Checking snm-ipc v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-ipc)
    Checking snm-core v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-core)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 05s
```
