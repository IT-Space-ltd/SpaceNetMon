# Static analysis gate

Date: 2026-12-21T21:35:28Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-app v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Checking snm-app-ui v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app-ui)
    Checking snm-fw v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-fw)
    Checking snm-ipc v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-ipc)
    Checking systemicons v0.9.13 (/home/szefi/Documents/Github/SpaceNetMon/vendor/systemicons)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 40.29s
```
