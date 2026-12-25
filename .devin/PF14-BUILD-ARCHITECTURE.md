# PF14 build architecture measurement

Result: **PASS** — the before/after measurement harness completed every required operation. This is a measurement-completeness result, not a claim that build time or memory necessarily improved.

## Scope and method

The `before` variant is the exact pre-PF14 `HEAD` source copied with `git archive`; the `after` variant is the uncommitted PF14 working tree copied without `.git`, `target`, or ignored verification artifacts. Each variant was built sequentially in its own target directory with `CARGO_BUILD_JOBS=1`, `CARGO_NET_CONCURRENCY=1`, `MAKEFLAGS=-j1`, and `CARGO_NET_OFFLINE=true` inherited from the capped task environment. The measured commands were:

- `cargo check -p snm-app --bin spacenetmon` in a fresh debug target (`check_clean`);
- `cargo test -p snm-app --bin spacenetmon --no-run` in that same debug target, so this is the additional test-compile cost after the clean check rather than an independent from-clean workspace test build;
- a second `cargo check -p snm-app --bin spacenetmon` after appending one no-op comment to `main.rs` in `before` or `details_panel.rs` in `after`; and
- `cargo build --release -p snm-app --bin spacenetmon` in a separate fresh release target.

These are targeted application-binary measurements. They are not whole-workspace clean builds and intentionally do not include the unchanged daemon utility targets.

## Host context

- `generated_utc`: `2026-12-25T06:00:51Z`
- `hostname`: `Dell-7020`
- `uname`: `Linux 7.0.0-44-generic x86_64 GNU/Linux`
- `cpu_model`: `12th Gen Intel(R) Core(TM) i5-12500T`
- `logical_cpus`: `12`
- `memory_kib`: `16051288`
- `rustc`: `rustc 1.99.0 (b940084d7 2026-09-28)`
- `cargo`: `cargo 1.99.0 (5f94df478 2026-08-27)`
- `cargo_build_jobs`: `1`
- `cargo_net_concurrency`: `1`
- `makeflags`: `-j1`
- `cgroup_peak_mode`: `cumulative-no-reset`
- `cargo_nextest`: `absent`
- `sccache`: `absent`
- `mold`: `absent`
- `ld_lld`: `absent`
- `clang`: `present`
- `rust_lld`: `present:/home/szefi/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld`

## Source-shape change

| variant | main.rs lines | main.rs bytes | PF14 module files | PF14 module lines | PF14 module bytes |
|---|---:|---:|---:|---:|---:|
| before | 23559 | 954907 | 0 | 0 | 0 |
| after | 10567 | 449474 | 16 | 13165 | 510429 |

The mechanical-move audit (`check-pf14-split.py`) reconstructs all 16 modules byte-for-byte from the exact pre-split baseline after rustfmt and requires `main.rs` to match that reconstruction plus exactly one reviewed, non-behavioral clippy repair to the inherited scorecard publication thread-local (type factoring and a const initializer). The moved payload is 323 free functions; the audit-accepted move differences are only module placement, rustfmt line wrapping/module ordering, and `pub(crate)` visibility needed for cross-module calls. Shared private state/types/constants deliberately remain in the crate root so existing field and method privacy semantics do not have to be widened.

## Build timing and memory comparison

| operation | before time | after time | delta | ratio | before max RSS | after max RSS | before raw cgroup peak | after raw cgroup peak |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| clean targeted debug check | 192.991s | 190.822s | -2.169s | 0.989x | 3383.3 MiB | 3396.1 MiB | 4096.0 MiB | 4096.0 MiB |
| `spacenetmon` test compile after that check | 279.168s | 280.367s | +1.199s | 1.004x | 3943.4 MiB | 3943.0 MiB | 4096.0 MiB | 4096.0 MiB |
| incremental check after a one-comment source edit | 1.251s | 1.234s | -0.017s | 0.986x | 303.6 MiB | 302.3 MiB | 4096.0 MiB | 4096.0 MiB |
| clean targeted release build | 576.047s | 578.608s | +2.561s | 1.004x | 3829.3 MiB | 3905.3 MiB | 4096.0 MiB | 4096.0 MiB |

- before cgroup peak recording mode(s): `cumulative-no-reset`.
- after cgroup peak recording mode(s): `cumulative-no-reset`.

GNU `time -v` maximum RSS is the primary per-command memory comparison. With the serialized one-cargo-job setting it represents the largest resident compiler/linker process in the measured child tree rather than a sum of concurrent compilers; it is not allocator-exact and does not include page cache. Raw `memory.peak` values are retained as cgroup evidence. The harness probes whether reset writes actually lower the kernel value before each run; when the host silently ignores reset writes (`cumulative-no-reset`), those raw values are cumulative high-water marks and are **not** valid per-operation before/after comparisons. When reset works, they are whole-cgroup peaks and can include cargo/rustc child processes plus memory charged to the build cgroup. Because the autonomous task loop serializes builds in this same style of cgroup, resettable cgroup peaks are relevant memory-pressure evidence even though they are not precise compiler attribution.

## Autonomous-loop memory-pressure summary

- before: largest GNU time max RSS 3943.4 MiB during `spacenetmon` test compile after that check; largest raw cgroup peak 4096.0 MiB.
- after: largest GNU time max RSS 3943.0 MiB during `spacenetmon` test compile after that check; largest raw cgroup peak 4096.0 MiB.

## Release binary size

| variant | spacenetmon bytes | sha256 |
|---|---:|---|
| before | 52214136 | `05a8fc85879fcd1bfff1c23efeca0450e3e58e134c6efc1fdaf94412d92af009` |
| after | 55926392 | `f079be0ede5dae7b6fd4e7dccff984f0064398258d0b872e5a38e9798a53cd48` |

Binary-size delta: **+3712256 bytes** (+7.1097%). This is a significant size increase, not noise. Changed module paths and panic-location file strings can explain small differences, but they do not explain a multi-megabyte delta by themselves. The harness does not attribute the increase at object/codegen level; changed codegen-unit partitioning, inlining, or read-only-data duplication are hypotheses for future measurement, not established causes. Runtime behavior is still covered by the mechanical-move audit and external tests/smokes.

## cargo nextest, faster linker, and sccache evaluation

These are developer/build-infrastructure choices, not runtime features. None is required by the PF14 implementation and none was added to the repository or user machine setup.

- **cargo nextest** (`absent` on this host): nextest is Apache-2.0/MIT and supports Linux/macOS/Windows, but it is a test execution runner, not a compiler. Its usefulness is bounded to test process isolation, output management, retries, partitioning, and possible parallel execution; it cannot reduce rustc type-checking/codegen memory and does not make the monolithic UI compile smaller. Default parallel test execution conflicts with this repository's hard sequential/4 GiB autonomous-loop contract, and forcing serial execution removes most wall-time benefit while adding a new tool installation and CI supply-chain surface. It is therefore **not adopted**.
- **faster linker** (`mold=absent`, `ld.lld=absent`, `rust_lld=present:/home/szefi/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld`): linker choice affects only final link time, not cargo-check type checking, rustc IR/memory pressure, or test compilation before the link step. `rust-lld` is already present in the rustup toolchain on this host, so a future focused experiment would not need a new runtime dependency; system `mold`/`ld.lld` are absent here and installing system software is outside the task boundary. LLVM lld has a permissive LLVM/Apache-style license, while mold has stronger copyleft/distribution considerations and would need separate review. Because the measured bottleneck scope is dominated before the final link and CI/debug/release link behavior differs by platform, no linker flag is **adopted** without a dedicated measured link-time row.
- **sccache** (`absent` on this host): sccache is Apache-2.0 and supports local or shared caches. Its usefulness is bounded to cache hits for unchanged dependency/compiler invocations; it does not reduce peak memory of a first compile and can mask clean-build regressions. It adds a long-lived disk cache, cache-invalidation/security considerations, a daemon/setup requirement, CI cache-size cost, and another supply-chain dependency. The copied-tree before/after measurements here intentionally avoid relying on such a cache. It is therefore **not adopted**.

## Remaining build bottlenecks and caveats

- This row performs a same-crate mechanical split. It does not create independent Cargo packages, so Cargo still type-checks the application binary crate as one crate and package-level release optimization overrides still cannot target individual modules inside `snm-app`.
- The startup/callback/event-dispatch `main` function remains the largest single function even though most helper logic now lives in cohesive modules. If the table shows little memory improvement, that function and the separately compiled Slint UI expansion are the remaining dominant bottlenecks to investigate rather than evidence of behavioral changes in this row.
- `snm-app-ui` remains the separate Slint compile crate; no generated UI expansion was folded back into `snm-app` or the binary test target.
- Measurements are Linux/x86_64 evidence on the exact host above with warm Cargo registry sources and no network access. They do not prove the same build-time or memory ratio on Windows, macOS, FreeBSD, another CPU, a cold dependency cache, or a different linker/toolchain.
- The test measurement is targeted to `--bin spacenetmon --no-run` after a clean check; full workspace test time is covered by standard external verification but is not duplicated in this already expensive copied-tree before/after harness.
- One repetition per operation is reported. It is useful for large architectural differences but not a statistically tight performance benchmark for small percentage changes.
