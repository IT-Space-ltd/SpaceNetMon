# Static analysis gate

Date: 2026-12-15T18:13:55Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-app-ui v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app-ui)
    Checking snm-app v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Checking systemicons v0.9.13 (/home/szefi/Documents/Github/SpaceNetMon/vendor/systemicons)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 06s
```
