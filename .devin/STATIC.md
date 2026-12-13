# Static analysis gate

Date: 2026-12-13T01:38:07Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-core v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-core)
    Checking snm-fw v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-fw)
    Checking snm-ipc v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-ipc)
    Checking snm-dns v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-dns)
    Checking snm-daemon v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-daemon)
    Checking snm-app v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Checking systemicons v0.9.13 (/home/szefi/Documents/Github/SpaceNetMon/vendor/systemicons)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 29.98s
```
