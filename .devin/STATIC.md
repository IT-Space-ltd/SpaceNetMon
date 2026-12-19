# Static analysis gate

Date: 2026-12-19T13:14:33Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-app v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon-hotfix-1.0.2/crates/snm-app)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.58s
```
