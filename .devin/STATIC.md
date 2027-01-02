# Static analysis gate

Date: 2027-01-02T05:13:28Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-app v2.0.4 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.55s
```
