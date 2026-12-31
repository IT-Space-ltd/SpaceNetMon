# Static analysis gate

Date: 2026-12-31T19:24:53Z

SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point.

- command: `cargo clippy --workspace --all-targets -- -D warnings`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1
- result: PASS

```text
   Compiling displaydoc v0.2.7
    Checking tinystr v0.8.5
    Checking icu_locale_core v2.4.0
    Checking zerotrie v0.2.5
    Checking icu_provider v2.4.0
    Checking icu_collections v2.4.0
   Compiling num-traits v0.2.19
    Checking icu_properties v2.4.0
    Checking icu_normalizer v2.4.0
    Checking idna_adapter v1.2.2
    Checking idna v1.1.0
    Checking url v2.5.9
    Checking icu_locale_fallback v2.4.0
    Checking euclid v0.22.14
    Checking lyon_geom v1.0.20
    Checking snm-core v2.0.3 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-core)
    Checking moxcms v0.8.2
    Checking lyon_path v1.0.19
    Checking icu_segmenter v2.4.0
    Checking parley_data v0.12.0
    Checking fixed_decimal v0.7.3
    Checking time v0.3.55
    Checking parley_engine v0.12.0
    Checking icu_decimal v2.4.0
    Checking image v0.25.10
    Checking i-slint-common v1.19.1
    Checking chrono v0.4.46
    Checking parley v0.12.0
    Checking lyon_algorithms v1.0.22
    Checking lyon_extra v1.1.0
    Checking i-slint-core v1.19.1
    Checking arboard v3.7.0
    Checking i-slint-renderer-femtovg v1.19.1
    Checking i-slint-renderer-software v1.19.1
    Checking webbrowser v1.2.8
   Compiling i-slint-compiler v1.19.1
    Checking i-slint-backend-winit v1.19.1
    Checking i-slint-backend-selector v1.19.1
   Compiling slint-macros v1.19.1
    Checking snm-fw v2.0.3 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-fw)
    Checking snm-ipc v2.0.3 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-ipc)
    Checking slint v1.19.1
   Compiling snm-app v2.0.3 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app)
    Checking snm-app-ui v2.0.3 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-app-ui)
   Compiling synstructure v0.13.2
    Checking wait-timeout v0.2.1
    Checking rusty-fork v0.3.1
   Compiling asn1-rs-derive v0.6.0
    Checking hickory-proto v0.26.4
   Compiling asn1-rs-impl v0.2.0
    Checking proptest v1.12.0
    Checking asn1-rs v0.7.2
    Checking hickory-net v0.26.4
    Checking num-integer v0.1.47
    Checking num-bigint v0.4.8
    Checking yasna v0.6.0
    Checking rcgen v0.14.12
    Checking der-parser v10.0.0
    Checking oid-registry v0.8.1
    Checking snm-dns v2.0.3 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-dns)
    Checking x509-parser v0.18.1
    Checking snm-daemon v2.0.3 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-daemon)
    Checking systemicons v0.9.13 (/home/szefi/Documents/Github/SpaceNetMon/vendor/systemicons)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2m 34s
```
