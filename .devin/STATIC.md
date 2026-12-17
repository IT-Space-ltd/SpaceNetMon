# Static analysis gate

Date: 2026-12-17T04:57:11Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-app v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Checking snm-app-ui v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app-ui)
    Checking snm-fw v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-fw)
    Checking snm-ipc v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-ipc)
    Checking systemicons v0.9.13 (/home/szefi/Documents/Github/SpaceNetMon/vendor/systemicons)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 34.33s
```
