# Static analysis gate

Date: 2026-12-14T07:25:09Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
    Checking snm-core v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-core)
    Checking getrandom v0.3.4
    Checking snm-ipc v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-ipc)
    Checking snm-fw v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-fw)
    Checking rand_core v0.9.5
   Compiling snm-app v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Checking ppv-lite86 v0.2.21
    Checking wait-timeout v0.2.1
    Checking quick-error v1.2.3
    Checking bit-vec v0.8.0
    Checking bit-set v0.8.0
    Checking rusty-fork v0.3.1
    Checking rand_chacha v0.9.0
    Checking snm-dns v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-dns)
    Checking rand v0.9.5
    Checking rand_xorshift v0.4.0
    Checking regex-syntax v0.8.12
    Checking unarray v0.1.4
    Checking proptest v1.9.0
    Checking snm-daemon v0.1.0 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-daemon)
    Checking systemicons v0.9.13 (/home/szefi/Documents/Github/SpaceNetMon/vendor/systemicons)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 36s
```
