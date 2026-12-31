# Catalog CAT05 profile-facts report

This report records the CAT05 additive profile-fact batch reviewed on
2026-12-31 UTC. It is evidence for explanatory catalog metadata only. Profile
facts are not signatures, trust verdicts, firewall inputs, Scorecard decision
inputs, automatic-decision inputs, or statements that software is safe or
unsafe.

## Scope and deterministic target snapshot

The CAT05 target is exactly the 426 process entries that had no row in the
pre-CAT05 `core-entry-profile.tsv`. The frozen pre-batch source is
`.devin/task-inputs/catalog/cat05/pre-cat05-entry-profile.expected.tsv`; the
immutable target/outcome manifest is `docs/cat05-target-snapshot.tsv`. Targets
are grouped into nine deterministic contiguous batches in lowercase entry-name
order: eight batches of 47 targets and one batch of 50. This is an audit and
review boundary, not a runtime behavior boundary.

CAT05 changes only additive rows in `catalog-sources/core-entry-profile.tsv`
and regenerated catalog artifacts. It adds no base catalog entries,
identifiers, aliases, or coverage rows, and it changes no Rust/runtime code,
process matching precedence, firewall behavior, Scorecard scoring or factors,
Assistant cards/text, golden files, daemon/IPC interface, threads, timers,
network activity, or user-facing help/status copy.

## Evidence rule actually applied

Every populated row uses `source_type=official-doc` with a bounded HTTPS
source reference; no `real-install` evidence was used. The review applied the
series skip-not-stop rule conservatively:

- project- or vendor-controlled product/documentation pages and project
  repositories were used for user-facing applications, open-source tools, and
  documented services where the page supports the product role or network
  effect being recorded;
- direct systemd manual pages were used for the seven systemd entries rather
  than the generic `systemd.io` landing page;
- direct Microsoft process/service documentation was used for the seven
  critical-system-process entries and four Microsoft Defender entries that it
  names; and
- broad OS-vendor landing pages such as `https://www.apple.com/` and the
  bare `https://learn.microsoft.com/` root were **not** accepted as evidence
  for undocumented process behavior.

The consequence is intentional incomplete background coverage. 115 macOS or
Windows process targets whose only support was such a broad OS-vendor landing
page were left unpopulated instead of carrying unsupported facts. This is a
valid skip-not-stop shortfall under the CAT series rules, not evidence that
those processes have no network behavior. No macOS launchd or Windows service
real-install evidence was fabricated. The ten replacement documentation URLs
for systemd, Microsoft critical-system services, and Microsoft Defender were
fetched successfully with HTTP 200 during the implementation audit.

`background_class` remains a conservative documented product/service-role
classification, not a runtime measurement. `dual_use` was populated only when
the cited official project/vendor documentation describes the tool in explicit
administration, testing, security-assessment, scanning, interception, or
password-audit terms. Merely being remote-access or security software was not
enough.

## Exact outcome

| Measure | Count |
|---|---:|
| original target entries | 426 |
| target entries with a populated profile row | 311 |
| target entries left without `background_class` for lack of process-specific evidence | 115 |
| pre-existing profile rows preserved byte-for-byte | 300 |
| total entry profiles after CAT05 | 611 |
| new `background_class` facts | 311 |
| new factual `if_blocked` lines | 226 |
| total entries with factual `if_blocked` lines after CAT05 | 445 |
| new `dual_use=true` facts | 27 |
| total sourced dual-use facts after CAT05 | 35 |
| CAT05 dual-use target entries | 126 |
| unpopulated fact records | 414 |

The total `if_blocked` count is 445, so the owner-required floor of at least
400 entries is met even though 200 of the 426 CAT05 target entries do not have
a new target-specific line. Pre-existing rows were not edited to reach that
count.

The machine-readable unpopulated list is `docs/cat05-unpopulated.tsv`. It has
one record per target/fact gap, so one entry can have more than one record:

| Fact type | Unpopulated records | Skip code |
|---|---:|---|
| `background_class` | 115 | `no-process-specific-official-evidence` |
| `if_blocked` | 200 | `no-official-network-loss-effect-evidence` |
| `dual_use` | 99 | `no-official-admin-testing-dual-use-fact` |

Every one of the 426 targets is therefore accounted for in the target snapshot;
every empty target fact is represented in the unpopulated list.

### Batch outcome

| Batch | Targets | Populated profiles | New `if_blocked` lines | New `dual_use=true` facts |
|---:|---:|---:|---:|---:|
| 1 | 47 | 28 | 20 | 5 |
| 2 | 47 | 33 | 25 | 3 |
| 3 | 47 | 38 | 32 | 5 |
| 4 | 47 | 42 | 35 | 4 |
| 5 | 47 | 39 | 30 | 3 |
| 6 | 47 | 36 | 26 | 3 |
| 7 | 47 | 29 | 20 | 3 |
| 8 | 47 | 30 | 19 | 0 |
| 9 | 50 | 36 | 19 | 1 |
| total | 426 | 311 | 226 | 27 |

### New background-class distribution

| Class | New facts |
|---|---:|
| `always-on` | 175 |
| `on-demand` | 64 |
| `interactive` | 50 |
| `updater` | 19 |
| `scheduled` | 3 |

### Target platform and populated-profile platform distribution

The 426 targets are 157 Linux, 103 cross-platform, 86 macOS, and 80 Windows
process entries. Because unsupported Apple/Microsoft-internal process facts
were skipped, the 311 populated profiles are 157 Linux, 103 cross-platform,
44 Windows, and 7 macOS entries. The 115 unpopulated background targets are 79
macOS and 36 Windows entries. This skew is a direct result of the evidence
rule, not a platform-support statement.

### Dual-use outcome

The 126 CAT05 dual-use targets are the no-profile security, network-tools, and
remote-access entries: 69 security, 45 network-tools, and 12 remote-access.
Exactly 27 network-tools entries received sourced `dual_use=true` facts:
`advanced-ip-scanner`, `aircrack-ng`, `amass`, `angry-ip-scanner`, `arp-scan`,
`bettercap`, `burp-suite`, `charles-proxy`, `ettercap`, `feroxbuster`, `ffuf`,
`fiddler-everywhere`, `fping`, `gobuster`, `hashcat`, `hping3`,
`john-the-ripper`, `kismet`, `masscan`, `mitmproxy`, `nbtscan`, `nuclei`,
`owasp-zap`, `proxyman`, `psexec`, `rustscan`, and `zmap`. The other 99
dual-use targets are explicitly unpopulated. Empty means no sourced CAT05
assertion, not that misuse is impossible.

### Source-type and reference coverage

| Fact family | `official-doc` | `real-install` | Distinct source references |
|---|---:|---:|---:|
| new `background_class` facts | 311 | 0 | 258 |
| new `if_blocked` lines | 226 | 0 | 189 |
| new `dual_use=true` facts | 27 | 0 | 27 |

Reference hosts include project/vendor documentation sites and
project-controlled repositories. The largest remaining host groups are
GitHub-hosted project documentation/repositories, Microsoft Learn, KDE Invent,
KDE Apps, GNOME GitLab/wiki/apps pages, freedesktop/systemd documentation, and
vendor product/documentation pages. The exact per-target background evidence
reference is in `docs/cat05-target-snapshot.tsv`; exact per-row references for
all three fact families are in `catalog-sources/core-entry-profile.tsv` and the
frozen batch manifests.

## Frozen batch evidence

`.devin/task-inputs/catalog/cat05/` contains the exact pre-CAT05 profile TSV
and nine frozen batch manifests. The manifests contain the exact added rows by
target batch: 28, 33, 38, 42, 39, 36, 29, 30, and 36 populated rows in
batches 1 through 9 respectively. They are reconciliation evidence, not
builder inputs. `.devin/check-cat05-profile-facts.py` compares those frozen
rows exactly against the current source after removing the frozen pre-CAT05
rows and verifies target/unpopulated coverage, counts, shapes, enums, source
shape, dual-use accounting, and the generated SQLite profile count.

## Artifact evidence

The implementation rebuild used the already compiled debug
`target/debug/catalog-builder` binary inside `.devin/run-capped.sh`; no cargo
command compiling `snm-app` or `snm-app-ui` was run in this implementation
phase. Builder lint and licence validation passed. The generated schema-5
catalog still contains 14,464 entries and 64,144 identifiers and reports 490
expected-domain facts, 303 location hints, 611 entry profiles, 300
domain-purpose tags, and 120 port rows. The CC BY-SA artifact has 36 entries,
36 identifiers, and no additive rows.

Implementation artifact fingerprints after the final CAT05 rebuild are:

| Artifact | Size | Semantic SHA-256 | File SHA-256 |
|---|---:|---|---|
| `catalog.sqlite` | 14,323,712 bytes | `ab44b3401fc33a5bae56bacb79cd0a78ecfb7000fa3c34e141064a1e15bd70d3` | `3dcb91686e262b0ff838ff117be7f2c7ca411525cd587876c420b91da9cf50e7` |
| `catalog-ccbysa.sqlite` | 118,784 bytes | `98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814` | `cb273deccbf95e0aaac96837bb4493a23d17d4d5de266f9857b3e39327a23779` |

Semantic content is the stable comparison contract. SQLite file bytes and size
can vary slightly with insertion order/page layout; byte-for-byte SQLite
reproducibility is not claimed. External verification rebuilt the catalog for
the semantic comparison. That rebuild changed SQLite layout/build metadata but
not the semantic row multisets; the committed artifacts are therefore the
external verification rebuild outputs:

| Artifact | Size | Semantic SHA-256 | Embedded content SHA-256 | File SHA-256 |
|---|---:|---|---|---|
| `catalog.sqlite` | 14,290,944 bytes | `ab44b3401fc33a5bae56bacb79cd0a78ecfb7000fa3c34e141064a1e15bd70d3` | `c146bdf8d4b0c822ac08f2b08cbba409cd0c311f0075d136eb1c397a9637b147` | `8324de84ba0cc1650b8d4995cdd987c9465bae09b5c3dd4c5cd48df44f7fe5c4` |
| `catalog-ccbysa.sqlite` | 118,784 bytes | `98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814` | `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` | `07f165e33271646aab45cc8acc6773258a4184db322206fcd79b5601a588d36c` |

## Budget measurements

The size/load/lookup/RSS comparison reused the CAT00-style temporary
debug-profile catalog-only harness on the same Linux host. The harness linked
the already compiled `snm-app` debug library artifact; it did not compile the
application crate. Thirty sequential cold-process/cache-invalidated load runs
and three sequential lookup runs ran inside `.devin/run-capped.sh`. These are
comparison measurements, not release-binary GUI idle-performance claims.

| Budget measure | CAT00 baseline | CAT05 implementation measurement | Result |
|---|---:|---:|---|
| primary `catalog.sqlite` size | 14,172,160 bytes | 14,323,712 bytes | under 22 MB |
| size change from post-CAT04 artifact | 14,278,656 bytes post-CAT04 | +45,056 bytes | small additive growth |
| cold load median | 367.116 ms | 329.178 ms | within baseline +10% |
| cold load p95 | 415.596 ms | 350.384 ms | within baseline +10% |
| harness RSS after load/250 ms idle median | 8,008 KiB | 8,002 KiB | no increase |

The primary implementation artifact has 7,676,288 bytes of headroom when 22 MB
is decimal, or 8,744,960 bytes of headroom when interpreted as 22 MiB. The
final externally rebuilt primary artifact is smaller at 14,290,944 bytes and
therefore also remains within the budget.

Lookup values below are the median of three run-level p95 values, with 240
samples per row after a warm-up hit and miss. Every measured p95 is within the
CAT00 baseline plus 10%.

| Lookup kind | CAT00 median run p95 | CAT05 median run p95 | +10% limit |
|---|---:|---:|---:|
| process hit | 17.095 µs | 15.643 µs | 18.805 µs |
| process miss | 70.838 µs | 59.850 µs | 77.922 µs |
| exe-name hit | 14.404 µs | 13.304 µs | 15.844 µs |
| exe-name miss | 18.432 µs | 15.847 µs | 20.275 µs |
| bundle-id hit | 14.269 µs | 13.698 µs | 15.696 µs |
| bundle-id miss | 17.331 µs | 16.344 µs | 19.064 µs |
| domain hit | 203.927 µs | 211.751 µs | 224.320 µs |
| domain miss | 202.812 µs | 212.958 µs | 223.093 µs |

CAT05 changes no runtime code, threads, timers, polling, daemon interface, or
network activity. It therefore has no mechanism to add idle CPU or wake-ups;
dedicated CPU, leak, security, and quality gates remain later/external
verification responsibilities rather than implementation-phase claims.

## Boundary confirmation

Profile facts remain advisory explanatory metadata only. In particular:

- `background_class` does not mean a process is permitted or denied;
- absence of `background_class` means lack of sufficient curated evidence in
  this batch, not abnormal behavior;
- `if_blocked` is a short factual effect statement, not advice to block or
  allow;
- `dual_use=true` is not an accusation and empty is not a negative verdict;
  and
- none of these facts feeds firewall enforcement, automatic rules, Scorecard
  factors, or default decisions.

## Final external verification

Implementation-phase validation completed the builder lint/import path, license
check, artifact fingerprinting, direct replacement-documentation URL checks,
frozen target/batch/unpopulated manifest generation, and the temporary harness
measurements above. Independent external verification then passed at
2026-12-31T02:29:47+01:00 with these exact results:

- `cargo fmt --check` PASS;
- `cargo check --workspace` PASS in 0.77 seconds;
- `cargo test --workspace --no-fail-fast` PASS with aggregate 1,481 passed, 0
  failed, 14 ignored, and 100 filtered across 23 test-result targets;
- Windows `snm-fw` cross-check correctly skipped because no firewall, core, or
  daemon source changed;
- `cargo build --release` PASS in 0.43 seconds;
- CAT05 read-only gate PASS with `targets=426 batches=47x8+50 profiles=611
  new_background=311 new_if_blocked=226 total_if_blocked=445
  new_dual_use_true=27 unpopulated_records=414 frozen_batches=exact`;
- catalog semantic snapshot, catalog-builder rebuild, and semantic compare PASS
  with complete semantic row multisets unchanged;
- cumulative catalog-final gate PASS with exact embedded checksum/multiset
  validation and zero normalized duplicate core identifiers;
- catalog-builder tests PASS, 35 passed and 0 failed;
- focused library catalog tests PASS, 53 passed and 0 failed plus one
  pre-existing ignored performance benchmark; and
- verification cgroup memory peak 635 MiB.

Finalize reviewed the external log and updated documentation/bookkeeping only;
it did not rerun heavyweight workspace verification, static-analysis, leak/CPU,
security, or quality gates. No Windows, macOS, or FreeBSD runtime validation is
claimed. The load/lookup/RSS values remain Linux debug-profile catalog-harness
comparison measurements, not release GUI/runtime validation. Document review is
not runtime traffic validation, and the Apple/Microsoft-internal skipped
entries remain future evidence work rather than guessed catalog facts.
