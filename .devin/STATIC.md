# Static analysis gate

Date: 2026-12-22T06:56:32Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.30s
```
