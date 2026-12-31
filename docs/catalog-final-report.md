# Offline catalog final coverage and verification report

This report summarizes the completed curated-catalog program through CB06 and
the CB01j/CB01k/CB01l security, monitoring, and network-tool batches closed out
by CB07. It is a local/offline catalog evidence report, not a claim that
cataloged software is trustworthy. Catalog and application-supplied metadata
are informational only and never drive automatic allow/block/trust decisions.

## Feature/2.0.0 CB07 reconciliation closeout

The completed feature/2.0.0 CB07 row was a schema-4 reconciliation and audit
closeout, not a repeat of the historical 1.0.2 CB07 release-quality gate. Its
consolidated schema-4 evidence, semantic reproducibility contract, license and
packaging audit, exact duplicate/conflict accounting, consolidated skipped-item
list, and threat-feed consistency audit are in
`docs/catalog-cb07-closeout.md`. The rest of this report intentionally preserves
historical schema-2 1.0.2 measurements plus later schema-3/4/5 context; schema-2
artifact hashes and byte counts below must not be read as current schema-6
artifact measurements.

## DT08/DT09/DT10/DT11 additive-schema and catalog-data note

The batch measurements in this report remain the historical CB07/schema-2
catalog evidence. DT08 subsequently changed the catalog schema, builder, lint,
compatibility validation, and documentation: the builder reports the exact
transition schema version 2 → 3 and creates additive `entry_expected_domains`,
`entry_location_hints`, and `entry_profile` tables. DT08 intentionally shipped
those tables empty.

DT09 then populated catalog data batch 1 without changing the base HF102/CB07
entry, identifier, alias, or coverage corpus. The batch annotates 150 existing
common-application entries with 171 expected-domain facts across 41 entries,
35 install-location hints across 18 entries, 150 background-class facts, 108
factual `if_blocked` lines, and four sourced dual-use flags. The exact fact
distribution, source coverage, artifact counts, and skipped/unpopulated items
are recorded in `docs/catalog-data-batch1-report.md`; the historical CB07
evidence below remains the base-corpus baseline rather than the current
additive-data count.

Schema-3/4/5/6 additive facts are CC0 project-curated explanatory metadata with
official-document or real-install sources (publisher profiles are restricted to
official documents). They are not signatures, trust verdicts, firewall inputs,
or Scorecard decision inputs. Schema-1/schema-2 and exact-shape schema-3/4/5
catalogs remain readable through compatibility views without being migrated in
place; schema-3/4/5/6 additive rows are covered by the same embedded content
checksum validation as the base catalog.

DT10 subsequently raised the current builder output additively to schema 4 by
adding the global `domain_purpose_tags` table while keeping the schema-2 base
shape and exact schema-3 entry fact tables unchanged. It populated catalog data
batch 2 for another 150 pre-existing entries and added 300 sourced global
well-known-domain purpose rows across 298 suffixes. The exact batch-2 counts,
source coverage, skipped/unpopulated items, and boundary language are recorded
in `docs/catalog-data-batch2-report.md`. Exact schema-3 files remain readable
as legacy catalogs, but schema 3 and schema 4 are not interchangeable: a file
whose version label and additive table shape disagree is rejected. Domain tags
describe documented infrastructure purposes only; advertising, telemetry, and
crash-report tags are not block recommendations, and update, authentication,
CDN, or cloud-API tags are not allow recommendations.

DT11 subsequently raised the current builder output additively to schema 5 by
adding the global `port_metadata` table while keeping the schema-2 base shape,
exact schema-3 entry fact tables, and schema-4 domain-purpose table unchanged.
The initial curated table contains exactly 120 unique sourced ports: 87 rows
marked cleartext and 33 encrypted, 71 usually-internal and 49 not usually
internal, with 78 TCP, 24 UDP, and 18 TCP+UDP rows. Every row uses an HTTPS
official-document source. Exact flag definitions, purpose/source distributions,
counterpart consistency rows, selected port list, and non-selected candidate
dispositions are recorded in `docs/catalog-port-metadata-report.md`. Exact
schema-4 files remain readable as legacy catalogs, but schema 4 and schema 5
are not interchangeable: a file whose version label and additive table shape
disagree is rejected. Port metadata is explanatory service evidence only;
cleartext/internal flags do not prove one connection's transport, create
exposure verdicts, identify malware, or feed firewall, Scorecard,
automatic-rule, or default-decision logic.

## Catalog v3 CAT00 research and baseline note

CAT00 added `docs/catalog-source-research.md` and
`docs/catalog-decisions.md` on 2026-12-30. It imported nothing and changed no
catalog source rows, generated SQLite bytes, runtime behavior, user-facing
text, Scorecard logic, firewall behavior, or Assistant cards. The fixed-rule
source verdicts are `usable` for Homebrew cask definitions (BSD-2-Clause),
winget manifests (MIT), and Wikidata structured data (CC0); `not-usable` for
Flathub metadata, AppStream metadata, Debian package file lists, and Ubuntu
package file lists; and no `usable-share-alike` candidate. The measured CAT00
baseline for the schema-5 artifacts is a primary catalog size of 14,172,160
bytes (118,784 bytes for the CC BY-SA artifact), median fresh-process
cache-invalidated `Catalog::load()` time of 367.116 ms in the explicitly
debug-profile catalog-only harness, steady-state lookup p95 values recorded by
hit/miss kind in the research document, and median minimal-harness idle RSS of
8,008 KiB with both catalogs loaded. Those measurements are a consistent
Linux comparison baseline, not release-binary or GUI idle-performance claims.

External verification for CAT00 passed at 2026-12-30T18:18:07+01:00:
`cargo fmt --check` passed, `cargo check --workspace` passed in 44.68 seconds,
and workspace tests, the Windows `snm-fw` cross-check, and the release build
were correctly skipped because the row changed no Rust/Cargo source. The
verification cgroup memory peak was 4,004 MiB. Finalize did not rerun that
standard compile verification. It additionally ran the read-only catalog
series consistency evidence: `.devin/check-catalog-final.sh` passed with schema
5, exact embedded checksums and project TSV/SQLite multisets, 14,464 main
entries, 64,144 main identifiers, additive counts 235/49/300/300/120, zero
normalized duplicate core identifiers, and the unchanged 14,172,160-byte main
artifact. The read-only semantic fingerprints are main
`fc1175ae7757846056205023de7d483fc242ab09e13dc9860299607b75c3b4d7` and CC
BY-SA `98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814`.
Finalize also spot-checked the three pinned upstream licence-file hashes
quoted in the research document; Homebrew, winget, and AppStream all matched
their recorded SHA-256 values. CAT00 has no batch-specific expected-TSV
comparison or skipped-list artifact because it imported no entries or facts.


## Catalog v3 CAT06 identifier-coverage batch note

CAT06 adds 158 evidenced identifier rows across 154 of exactly 544 frozen target entries, plus one positive coverage row for each additive identifier. The frozen target union is overlapping rather than a promise of 544 independent rows: 76 macOS-only bundle gaps, 319 explicit macOS process gaps, 108 Linux unit/path gaps, 37 Windows service/path gaps, and 151 single-identifier gaps. CAT06 resolves 101 of the 108 Linux gaps, 5 of the 37 Windows gaps, 33 explicit macOS process gaps, and 117 of the 151 single-identifier gaps; no macOS-only bundle target had acceptable bundle-manifest evidence. Exactly 435 target-gap outcomes, including structural representation and partial gaps, are recorded in `docs/cat06-skipped.tsv` rather than guessed.

The batch adds 113 Linux rows (112 protected-path rows plus the evidenced `gnome-session-binary` executable-name row), 39 macOS executable/bundle rows, and 6 Windows service/protected-path rows. CAT06 also makes the smallest runtime/builder change needed for the owner-approved Linux path evidence: Linux `exe_path` is accepted only beneath `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/lib`, `/usr/games`, `/bin`, `/sbin`, `/lib`, `/lib64`, or `/libexec`, while `/usr/local`, `/opt`, snap, Flatpak, user, portable, temporary, and traversal paths remain rejected; non-Linux Unix-like hosts do not inherit the Linux evidence. These paths are shape/package evidence, not signatures, trust evidence, firewall inputs, automatic-decision inputs, or proof of safety. Exact matches use the pre-existing protected-path catalog confidence and may therefore affect existing Scorecard presentation/factor outcomes and downstream deterministic Assistant suggestion ordering, but CAT06 adds no score factor/weight, approved card/text, or enforcement behavior. Full evidence, skip distribution, collision exclusions, artifact-pin caveats, and implementation caveats are in `docs/catalog-cat06-identifier-coverage-report.md`; the interpretation decisions are in `docs/catalog-decisions.md`.

External verification passed on 2026-12-31T05:40:27+01:00 after rebuilding the schema-5 catalog. The committed primary artifact is 14,286,848 bytes with file SHA-256 `0514ce8e71ab18cd10266b89452af514032cb54430bde969a2206bce91f34976`, embedded content SHA-256 `f08b2e6a8b2bc5961662a434cf55132db3de4f20fb1d877cccf8f5d5622345db`, semantic SHA-256 `d449d11aeafb79f46acb719ea9c13a63dd31598105b9dec9c90d80b3ccb38e1e`, 14,464 entries, and 64,302 identifiers. Workspace tests passed with aggregate 1484 passed/0 failed/14 ignored/100 filtered across 23 targets; the Windows `snm-fw` cross-check and release build passed; the CAT06 and cumulative catalog gates passed; catalog-builder tests passed 35/35; and focused catalog tests passed 55/55 with one pre-existing ignored benchmark. Successive-builder semantic row multisets matched, but byte-for-byte reproducibility is not claimed because row ids/insertion order/build metadata are layout details. Full exact evidence and caveats are in `docs/catalog-cat06-identifier-coverage-report.md` and `HANDOVER.md`.


## Catalog v3 CAT07 new-entry batch note

CAT07 adds exactly 600 new project-curated process entries: 250 Windows entries, 150 macOS entries, and 200 Linux entries, grouped as twelve batches of 50. Batches 1-5 are Microsoft-documented Windows services, batch 6 is Apple launchd inventory, batches 7-8 are pinned Homebrew cask metadata entries, and batches 9-12 are Debian package-evidenced Linux services/components. The batch adds 1,067 identifier rows, 255 evidence-backed process-alias rows, and 600 positive coverage rows. Every new entry has at least one identifier and one coverage row. Each remaining additive alias is the lowercase spelling of an executable-name identifier owned by the same entry; 345 entries have no alias because no evidence-backed process spelling exists (250 Windows service-only rows, 91 metadata-only Homebrew-cask rows, and four generic/ambiguous Linux process spellings). Those entries remain because their service, bundle/launchd, protected-path, or systemd identifiers are independently evidenced; the missing alias facts are explicit partial outcomes rather than guesses. Exact frozen row additions and complete pre-CAT07 snapshots are under `.devin/task-inputs/catalog/cat07/`; evidence, targets, and all executable-name/alias omissions are in `docs/cat07-identifier-evidence.tsv`, `docs/cat07-target-snapshot.tsv`, and `docs/cat07-skipped.tsv`.

CAT07 makes one necessary bounded builder data-structure change: even the evidence-repaired 255 additive aliases cannot fit the pre-existing 256-row total alias cap together with the 112 existing aliases, so the cap is now an explicit 1,024 rows while the two-alias-per-entry and uniqueness rules remain unchanged. The first implementation used 600 aliases to satisfy the nominal per-entry shape, but finalize review correctly found 430 of them substantively evidence-deficient: runtime process aliases are real name-only catalog matches that can affect Scorecard catalog presence and firewall/catalog identity annotation, so low lookup priority does not cure missing evidence. The repair replaces the 85 punctuation/normalization variants with exact owned executable spellings, retains the 170 rows that already used that form, and removes all 345 aliases for entries without an owned executable-name identifier. Generic `master`/`imap`/`pop3` and compressed forms such as `mitkadmind` no longer remain. The batch also adds the pinned Homebrew BSD-2-Clause license text to the catalog license payload and marks the 100 cask-backed entries with Homebrew factual-metadata attribution. Repair after the first external verification corrected the Microsoft service-heading parser's `AppXSvc` case mismatch, made the coverage harness choose lookup families only from identifiers owned by the coverage row's entry/platform, and removed the redundant physical `idx_identifier_type_value` SQLite prefix index so the existing cumulative artifact-growth gate is not weakened or raised. No Scorecard factor/weight, firewall behavior, approved card/text, network code, enforcement rule, or user-facing string is added.

Implementation source validation found exact platform/batch counts, no normalized identifier collisions, protected-path compliance, valid category/HTTPS/text lint shape, exactly one evidence row per additive identifier, no duplicate aliases, and exact correspondence between every additive alias and an owned executable spelling. External verification of the final alias-repaired implementation passed on 2026-12-31T09:05:16+01:00: `cargo fmt --check` passed, workspace check passed in 0.72 seconds, workspace tests passed with aggregate 1486 passed/0 failed/14 ignored/100 filtered across 23 targets, the Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed, the release build passed, both catalog-builder rebuilds passed, successive-builder semantic multiset comparison passed, the CAT07 gate passed with exactly 600 entries/1,067 identifiers/255 aliases/600 coverage rows/twelve frozen batches of 50, the cumulative catalog-final gate passed with exact multisets/checksums and zero normalized duplicate core identifiers, catalog-builder tests passed 37/37, focused catalog tests passed 55/55 plus one pre-existing ignored benchmark, and cgroup memory peaked at 1,268 MiB. The committed primary artifact is 12,341,248 bytes with file SHA-256 `0d96f87defc868bfa2dd8fbd93b900cecbd13e1512eadfc723242877dcfe5b3c`, embedded content SHA-256 `812ab49fefb9f23ddb0ea72c5217ecadb58a533afd22e921b7ac669fa38a7336`, semantic SHA-256 `5cb76ccfe4b8bdfbae61b7d286e8526a3ed5c18c4f3249c3f3ab95b36e1d1a7c`, 15,064 entries, and 65,624 identifiers; the semantically unchanged CC BY-SA artifact is 114,688 bytes with file SHA-256 `760d3518e2441ef63caa383ab1ece49ba32d349c0f30169db41f05a167674760`. Finalize same-method debug catalog-harness comparison of the repaired artifact with the original CAT00 artifact measured cold-load median +3.28%, post-load harness RSS median +0.15%, and every lookup p95 change within the CAT00-plus-10% envelope (all but two comparisons improved; the two increases were bundle-id hit +1.13% and exe-name miss +0.61%). Earlier 2026-12-31T07:37:24+01:00 verification and budget numbers apply only to the superseded 600-alias artifact and are retained as history. Full source pins, evidence limitations, exact historical and final verification/budget evidence, repair details, and caveats are in `docs/catalog-cat07-new-entries-report.md`; interpretation decisions are in `docs/catalog-decisions.md`.



## Catalog v3 CAT08 expected-location implementation note

CAT08 changes runtime identification code rather than catalog source data. The hardcoded process-location protection rules in `crates/snm-app/src/identify.rs` are now a platform-keyed table of process names and allowed path prefixes. The 52 pre-existing Windows rows preserve the prior System32/SysWOW64, UUS, servicing/WinSxS, SystemApps, and exact Explorer-path outcomes; a golden matrix covers every legacy Windows name and the exact-versus-directory prefix boundary. Linux coverage expands from four names to 27 evidenced operating-system/service daemon names, including every owner example, with the owner-specified `/usr/`, `/lib/`, `/lib64/`, `/sbin/`, `/bin/`, `/nix/store/`, `/run/current-system/`, `/gnu/store/`, `/snap/`, and `/var/lib/flatpak/` prefixes. macOS covers the 15 owner-listed Apple network-reaching background daemons plus the pre-existing `sshd` rule, with the owner-specified Apple/system prefixes and deliberately no `/usr/local/`. FreeBSD receives a small base/ports daemon table with `/usr/`, `/sbin/`, `/bin/`, and `/libexec/`.

Focused platform-independent tests assert fake `/tmp` copies as unexpected and normal install paths as expected on all four platforms, enumerate each added Linux/macOS/FreeBSD name, cover NixOS/Guix/snap/Flatpak roots, and reject macOS `/usr/local/bin/configd`. Verification evidence and the narrow scope interpretation are recorded in `docs/catalog-decisions.md`. No catalog source row, generated SQLite artifact, catalog `entry_location_hints` runtime use, Scorecard factor/weight, approved card/golden file, firewall behavior, or user-facing help/status string changed. `unexpected_location` remains a details-panel warning input only; existing temporary/download-folder scoring through S12 is independent pre-existing behavior. Implementation-phase execution of the app-linked test binary was intentionally deferred to external verification under the task-loop memory rules. External verification PASS 2026-12-31T09:59:15+01:00: `cargo fmt --check` PASS, `cargo check --workspace` PASS in 7.93s, workspace tests PASS with an aggregate 1494 passed/0 failed/14 ignored/100 filtered across 23 targets, Windows `snm-fw` cross-check correctly skipped because no firewall/core/daemon source changed, `cargo build --release` PASS in 7m45s, focused identify tests 15 passed/0 failed, Scorecard no-input boundary test 1 passed/0 failed, and cgroup memory peak 2227 MiB. This remains Linux compile/unit evidence only; no Windows/macOS/FreeBSD runtime validation is claimed.

## Catalog v3 CAT09 publisher-profile final note

CAT09 raises the additive catalog schema from 5 to 6 by adding the global `publisher_profile` table. The schema-2 base entry, identifier, relation, metadata, and icon shape remains unchanged; exact-shape schema-1 through schema-5 files remain readable in compatibility mode, and schema 6 requires the exact publisher table shape. Publisher rows participate in the same embedded content checksum. The pure normalization helper lowercases publisher text, removes Unicode punctuation, collapses whitespace, and repeatedly drops trailing legal-form words; `Catalog::publisher_profile_for` is read-only catalog plumbing. The initial `publisher-profile.tsv` batch contains 84 unique officially sourced publisher rows with purposes api=44, update=34, sync=5, and licence=1. Exact row/source counts, final artifact measurements, and verification evidence are in `docs/catalog-cat09-publisher-profiles-report.md`; interpretation decisions are in `docs/catalog-decisions.md`.

Publisher profiles are explanatory metadata only, not trust verdicts, legal identity resolution, signing evidence, firewall inputs, Scorecard decision inputs, or automatic allow/block recommendations. Display is intentionally out of scope: no UI, help/status string, Assistant card, Scorecard factor, firewall behavior, matching-precedence change, or enforcement behavior was added. External verification passed on 2026-12-31T10:54:41+01:00 with workspace tests aggregating 1501 passed/0 failed/14 ignored/100 filtered across 23 targets, a 9m31s release build, repeated catalog-builder semantic multiset equality, exact CAT09/cumulative catalog gates, and focused normalization/builder/catalog/boundary tests; exact hashes and platform caveats are recorded in the CAT09 report.


## Catalog v3 CAT10 bulk factual import closeout

CAT10 implements the first usable-source bulk import lane. One frozen 45-row batch of factual Windows process rows is imported from `microsoft/winget-pkgs` commit `1c8ed5cbb797bba59c375c683637ec2761df1a0d` under the MIT license. Rows carry 52 explicit `.exe` runtime identifiers and 45 `winget_package` provenance identifiers; package identifiers are not runtime lookup evidence. Exact inputs, evidence rows, and coverage rows are frozen under `.devin/task-inputs/catalog/cat10/`; reviewed duplicates and other skips are in `docs/cat10-winget-skipped.tsv`. The copied MIT license payload is `catalog-licenses/winget-pkgs-MIT.txt`, and row attribution identifies `microsoft/winget-pkgs` contributors.

Descriptions are builder-generated exactly as `{name} is {category} software published by {publisher}.`; no source description is copied. Hand-written `SRC-PROJECT` rows always win: the builder skips and reports bulk name/display/runtime-identifier collisions, and runtime source precedence ranks `SRC-WINGET` below the hand-written project corpus. Six reviewed duplicates already covered by project rows are logged. Homebrew cask and Wikidata direct bulk imports are zero-row outcomes in this slice because they lack the factual publisher/runtime-identifier evidence required by the owner template and catalog coverage rules; those adaptations are recorded in `docs/catalog-decisions.md`.

No CAT00 `usable-share-alike` source qualified, so `catalog-ccbysa.sqlite unchanged` is the intended CAT10 outcome and it remains limited to the pre-existing `SRC-WIKI` rows. CAT10 adds no UI/help/status text, Scorecard factor or weight, Assistant card, firewall behavior, thread, polling, network access, or enforcement behavior. External verification passed on 2026-12-31T12:57:40+01:00 with workspace tests aggregating 1506 passed/0 failed/14 ignored/100 filtered across 23 targets, a 8m56s release build, two catalog-builder rebuilds with unchanged semantic row multisets, exact CAT10/cumulative catalog gates, 43/43 builder tests, 59 focused catalog tests plus one pre-existing ignored benchmark, and both no-decision-input boundary tests. The final primary artifact is 12,427,264 bytes with 15,109 entries/65,721 identifiers, file SHA-256 `4f02b1a304ad7323ab9b7e28afa962c02dd286db0f99597a3ee28ed564607cae`, embedded content SHA-256 `45d111deeb9912a03801b01a54a8bd080b1d5260f699c3b33cd258520e39b8da`, and semantic SHA-256 `bf4f325ab72b74de22e3fb85496beaaac09604410acff45e264c2f2c8fae2e3f`. Finalize same-method CAT00-control catalog-harness evidence measured cold load +3.61%, post-load RSS -0.17%, and every lookup p95 inside the CAT00-plus-10% envelope; exact measurements, hash details, adaptation limits, and platform caveats are in `docs/catalog-cat10-bulk-import-report.md`.


## Catalog v3 CAT11 refresh-cadence and standalone-asset closeout

CAT11 does not change catalog rows or regenerate either SQLite artifact. It documents a quarterly refresh checklist in `HANDOVER.md` and `docs/catalog-contributing.md` so the `catalog_version` date normally remains near 90 days old and never reaches the 180-day catalog-age warning. The checklist requires pinned-input/license review, memory-capped rebuild of both artifacts, UTC version-date confirmation, semantic/cumulative/row-specific gates, focused tests, ordinary external verification, and one coherent source/license/artifact/documentation commit.

Release automation now derives an ISO `catalog_version` from the committed primary catalog, publishes that primary database as `catalog-<version-date>.sqlite`, creates and immediately verifies `catalog-<version-date>.sqlite.sha256`, includes the database in `SHA256SUMS.txt`, and documents the pair in generated release notes. The CC BY-SA catalog remains separately licensed bundled data and is not the standalone replacement asset. The `.sha256` sidecar is download-integrity evidence only; it is distinct from the embedded content checksum validated by the application.

Review of `import_catalog_file` confirmed that validation already occurred before copying. CAT11 added only an internal destination-injectable validate-then-copy helper for regression testing, with no runtime behavior change. Focused tests prove unknown schema 7 and embedded-checksum corruption are rejected before a destination file exists. README documents Linux/macOS/Windows sidecar verification and the existing **Settings → Data & storage → Import offline catalog** path. External verification passed on 2026-12-31T17:10:21+01:00 with workspace tests aggregating 1510 passed/0 failed/14 ignored/100 filtered across 23 targets, a 7m20s release build, CAT11 gate PASS, and both focused import-validation tests passing. No real CAT11-shaped release workflow has run yet; RELEASE02 remains the end-to-end publication validation, and no Windows/macOS/FreeBSD runtime validation is claimed.


## Catalog v3 CAT05 profile-facts batch note

CAT05 added additive profile facts without changing the base entry,
identifier, alias, coverage, runtime-code, firewall, Scorecard, Assistant-card,
or user-interface corpus. The exact target is 426 process entries that had no
pre-CAT05 profile row. Applying the series evidence rule conservatively, 311
targets received new profile rows and 115 macOS/Windows operating-system
process targets were left without `background_class` because only broad
OS-vendor landing-page evidence was found. The batch adds 311 sourced
`background_class` facts, 226 factual `if_blocked` lines, and 27 sourced
`dual_use=true` facts. Totals after CAT05 are 611 entry profiles, 445 entries
with `if_blocked` lines, and 35 sourced dual-use facts; the 445-line total
meets the owner requirement of at least 400 entries. Exactly 414 target/fact
gaps are machine-readably recorded in `docs/cat05-unpopulated.tsv` (115
background, 200 if_blocked, and 99 dual_use records). The detailed batch
report, batch distribution, evidence threshold, artifact hashes, and
load/lookup/RSS budget evidence are in
`docs/catalog-cat05-profile-facts-report.md`; the evidence-threshold and
conservative dual-use interpretations are recorded in
`docs/catalog-decisions.md`. The primary schema-5 implementation artifact was
14,323,712 bytes; external verification rebuilt it with unchanged semantic
rows and the committed artifact is 14,290,944 bytes with semantic SHA-256
`ab44b3401fc33a5bae56bacb79cd0a78ecfb7000fa3c34e141064a1e15bd70d3`, embedded
content SHA-256 `c146bdf8d4b0c822ac08f2b08cbba409cd0c311f0075d136eb1c397a9637b147`,
and file SHA-256 `8324de84ba0cc1650b8d4995cdd987c9465bae09b5c3dd4c5cd48df44f7fe5c4`.
The CC BY-SA artifact remains semantically unchanged; SQLite byte layout varies
slightly and byte-for-byte reproducibility is not claimed. These facts remain
explanatory metadata only and are not enforcement, automatic-rule, trust, or
Scorecard inputs.

## Historical schema-2 catalog state after CB01l

The authoritative 1.0.2 artifact at the historical end of CB01l was the
externally rebuilt and validated schema-2 catalog. `catalog_version` is still
`2026-12-19` because CB01g-2 through CB01l were all built on the same UTC
date; the build timestamp and content checksums below distinguish the artifacts.

| Measure | Value |
|---|---:|
| schema version | 2 |
| catalog version | 2026-12-19 |
| main build date | 2026-12-19T14:39:20.564715448Z |
| main SQLite entries | 14,464 |
| main SQLite identifiers | 64,144 |
| CC BY-SA SQLite entries / identifiers | 36 / 36 |
| combined SQLite entries / identifiers | 14,500 / 64,180 |
| curated core source entries | 751 |
| curated core non-alias identifiers | 2,290 |
| curated bounded process aliases | 112 |
| curated project identifiers including aliases | 2,402 |
| coverage regression rows | 1,131 |
| `catalog.sqlite` size | 13,955,072 bytes |
| `catalog-ccbysa.sqlite` size | 65,536 bytes |
| main embedded content SHA-256 | `09477fb0c00cbd0f000c85bc1bd3304c816cf137e1153a762faf870bf0dbd57c` |
| main file SHA-256 | `6aca5697317b5a10967d86bfe585d44181232ad04c703c7a3c6aa331c29aa4cf` |
| CC BY-SA embedded content SHA-256 | `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` |
| CC BY-SA file SHA-256 | `0d4f8cbc82808dd677c35fa01460a5be418cae1f3cc647b7ee65667469499554` |

Three legacy mixed-case source entry keys (`com.apple.mDNSResponder`,
`NetworkManager`, and `ModemManager`) are stored lowercase-normalized by the
builder; the final static gate allows only those legacy exceptions and rejects
new mixed-case entry names.

Coverage-row platform distribution is 257 Linux, 372 macOS, 432 Windows, and
70 cross-platform rows. Curated core non-alias identifier types are 1,445
`exe_name`, 213 `bundle_id`, 148 protected `exe_path`, 160 `launchd_label`,
184 `systemd_unit`, 54 `domain_suffix`, and 86 `win_service` rows.

The pre-CB01j artifact after CB01g-2 was 13,828,096 bytes. Growth across the
three security/network closeout batches is therefore **126,976 bytes
(124 KiB)**, and each individual batch stayed below its 150 KiB budget. The
pre-CB01a batch baseline was 13,459,456 bytes, so cumulative catalog-data
growth across CB01a through CB01l is **495,616 bytes (484 KiB)**. Compared
with the 13,451,264-byte artifact before the CB02 matching/source cleanup, the
whole catalog program delta is **503,808 bytes (492 KiB)**. All three
measurements are well under the 1 MiB cumulative budget. Intermediate batches
sometimes shrank because the SQLite file is rewritten and page packing changes;
those negative or disproportionate byte deltas are not treated as data loss
without the independently checked entry/identifier/count consistency evidence.

Across CB01j, CB01k, and CB01l the schema version remained 2 and
`catalog_version` remained `2026-12-19`; the exact version-string delta for
each batch was therefore zero. This is expected builder behavior because all
builds occurred on the same UTC date. The exact build timestamps and content
checksums in the batch sections are the distinguishing artifact-version
evidence.

## Entries and coverage added per batch

| Batch | Scope | New entries | Identifier/coverage evidence recorded |
|---|---|---:|---|
| CB01a | sync/backup, mail, password managers, endpoint security | 44 | 134 identifiers; 89 coverage rows |
| CB01b | network tools, VPNs, development tools, virtualization | 74 | 231 identifiers; 167 coverage rows |
| CB01c | productivity/office, Adobe, collaboration, media, games | 50 | 155 identifiers; 113 coverage rows |
| CB01d | platform utilities, remote access, browsers, update helpers | 51 | 148 identifiers; 96 coverage rows |
| CB01e | Linux desktop/network-visible system processes | 99 | 134 identifiers; 99 coverage rows |
| CB01f-1 | macOS networking/iCloud/update/diagnostic daemons | 31 | 132 identifier additions, 130 net after replacing two obsolete rows; 41 coverage rows |
| CB01f-2 | macOS Apple apps, sharing/enterprise, third-party updaters | 50 | 169 net identifiers; 140 coverage rows |
| CB01g-1 | Windows core OS, servicing, network tools | 40 | 110 identifiers plus 43 bounded aliases; 113 coverage rows |
| CB01g-2 | Windows apps, hardware-vendor software, update services | 14 | 47 identifiers; 31 coverage rows |
| CB01j | antivirus and endpoint-security vendors | 28 | 212 identifiers (156 on new entries, 56 extending 9 existing entries); 49 coverage rows |
| CB01k | defender-side monitoring, logging, and vulnerability tools | 45 | 219 identifiers; 62 coverage rows |
| CB01l | network and security-testing tools | 46 | 184 identifiers (149 on new entries, 35 extending Wireshark); 71 coverage rows |
| **Total** | curated application/system/security/network batches | **572** | **1,071 batch coverage rows; 1,131 rows including the 60-row CB05 seed harness** |

These counts are batch counts, not claims that every identifier is unique to a
new entry: several batches deliberately augmented existing entries or reused an
existing entry where doing so was more accurate than duplication. Examples are
Edge Update, Outlook, Xbox, Steam, Adobe updater, Google Update, `sshd`, Nmap,
Wireshark, the pre-existing endpoint-security entries extended in CB01j, and
the pre-existing Linux Samba `smbd` ownership boundary.

The exhaustive per-product source URLs, evidence types, OS/version notes, and
identifier lists were originally recorded in the 1.0.2 hotfix task-detail
sections. On `feature/2.0.0`, the CB01j endpoint-security evidence is preserved
in `docs/catalog-cb01j-reconciliation.md`, the CB01k monitoring/logging
evidence is preserved in `docs/catalog-cb01k-reconciliation.md`, and the CB01l
network/security-testing evidence is preserved in
`docs/catalog-cb01l-reconciliation.md`. The three closeout sections below record
the durable batch-level evidence, omissions, exact artifact transitions, and
verification outcomes without duplicating hundreds of identifier rows.

## CB01j closeout: antivirus and endpoint-security vendors

CB01j added 28 product-level endpoint-security entries and extended 9 existing
products rather than duplicating them. It added 212 verified identifiers (146
`exe_name`, 36 `systemd_unit`, 14 `win_service`, 10 `bundle_id`, and 6
`launchd_label`), of which 156 belong to new entries and 56 extend existing
entries, plus 49 coverage rows (48 positive rows and one user-copy negative).
No security product received an `exe_path` identifier.

Evidence came from vendor-current documentation, inspectable vendor packages or
installers, package payloads, and limited documented installed-copy/version
resource observations. Examples recorded in the CB01j detail report include
Microsoft Defender for Endpoint documentation, Cortex XDR agent guides, Trend
Micro Apex One documentation, Trellix/Symantec/Cisco/Elastic/Jamf/Kaspersky/
ESET/Dr.Web/Intego vendor material, and ThreatDown/Sophos/Microsoft endpoint
documentation. No endpoint product was installed or executed by the agent.

Important omissions and narrow decisions are:

- Cybereason, consumer F-Secure, and consumer McAfee were wholly skipped for
  lack of authoritative current vendor process evidence or inspectable
  installers. WithSecure business/Linux and Trellix business products are
  catalogued separately where formal evidence existed.
- SentinelOne was not extended beyond its pre-existing Windows identifiers
  because exact current macOS/Linux daemon names and requested Windows
  service-host/UI names were not publicly verifiable. Norton was not extended
  because no additional persistent current service process was verified.
- Avast/AVG `afwServ.exe` was omitted because both sibling vendors document the
  same filename and normalized identifiers must have exactly one owner. Cisco
  `sfc.exe` was omitted because it collides semantically with the Windows
  System File Checker executable name.
- Symantec macOS, Kaspersky Network Agent macOS, WatchGuard Linux, Webroot
  macOS, Dr.Web consumer macOS/Linux desktop variants, Avira macOS/current
  Windows service processes, Carbon Black macOS details beyond `repcli`,
  Trellix non-Windows variants, and ESET Management Agent Linux executable
  naming remain unverified rather than guessed.
- CrowdStrike macOS `falcond` and current ESET Linux `esets_daemon` were not
  added as current identifiers. Legacy ESET documentation was not treated as
  current evidence.
- Generic/short names retained only after collision checks include `pmd`,
  `cis.exe`, `smc`, `AgentSvc`, and `avscanner`; they remain exact name-only
  evidence and can collide with unrelated software outside the catalog.

Artifact transition:

- before CB01j (the final CB01g-2 artifact): 14,345 entries, 63,529
  identifiers, 949 coverage rows, 13,828,096 bytes, embedded SHA-256
  `16bfead7a8215ac0e94c748da84bc207cda73ab97c89ef8c75c349c477d35e35`, file
  SHA-256 `25b7066a58224e98b411921e08304c3459ba7e8532888b5507bb5a0c40271851`;
- after CB01j: 14,373 entries (+28), 63,741 identifiers (+212), 998 coverage
  rows (+49), 13,836,288 bytes (**+8,192 bytes / 8 KiB**), embedded SHA-256
  `6ee0c370d36c66900d5019b87b79b6ff301a8206aae9c299cc621aa5423645a8`, file
  SHA-256 `706dc1d928589001c914f0fa5d288c47d8aeb359eeefe4dc5b79b8adc1cfc648`,
  build date `2026-12-19T12:00:39.740381541Z`. The CB01j CC BY-SA artifact
  stayed 65,536 bytes with unchanged embedded content SHA-256
  `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`; its
  regenerated file SHA-256 was
  `d719af837848a3a636bee43468ae970e6ff586469d6ee8111b5a1f45d35b2bf4`.

External verification `.devin/verification/CB01j.log` passed at
`2026-12-19T13:06:39+01:00`: formatting, catalog-builder rebuild/lint, catalog
static consistency, workspace check, production coverage lookup, catalog and
identify tests, warnings-denied clippy, workspace tests (784 passed / 0 failed
/ 8 ignored / 95 filtered across 24 summaries), Windows `snm-fw` compile check,
and release build all passed; cgroup peak was exactly 4,096 MiB. The first
rounds exposed unrelated head-of-branch compile/static issues, which were
repaired with semantics-preserving compile/lint corrections before the gates
could pass.

Feature/2.0.0 reconciliation note: HF102 already carried this complete batch
into the current branch. The later CB01j row therefore adds no duplicate catalog
rows; `docs/catalog-cb01j-reconciliation.md` preserves the exhaustive evidence,
exact frozen row manifest, schema-4 reconciliation context, remaining platform gaps,
and the row-specific audit contract. The measurements above remain historical
schema-2 1.0.2 artifact evidence rather than later schema-4/5 artifact hashes.

## CB01k closeout: defender-side monitoring and logging tools

CB01k added 45 product-level monitoring/logging/vulnerability-management
entries and extended zero existing entries. The SEC-23 expectation that
Tripwire and auditd already existed did not match the actual catalog, so both
were added as new entries. It added 219 verified identifiers (104 `exe_name`,
60 `systemd_unit`, 36 `win_service`, 16 `launchd_label`, and 3 `bundle_id`)
plus 62 coverage rows (61 positive rows and one user-copy Sysmon negative). No
batch entry received an `exe_path` identifier.

Products include Sysmon, Wazuh/OSSEC/osquery/Velociraptor/Falco/Tetragon/AIDE/
Tripwire/auditd, Suricata/Snort/Zeek/ntopng/darkstat/vnStat, Elastic Agent and
Beats, Splunk, Graylog Sidecar, Fluent Bit, syslog-ng, Telegraf, Grafana Alloy/
Agent, Datadog, Zabbix, NRPE, Prometheus, node_exporter, Netdata, SNMP,
Microsoft monitoring agents, CrowdSec, Nessus, and Greenbone/OpenVAS. Evidence
came from upstream source trees pinned or retrieved on 2026-12-19, vendor
documentation, official packages, Homebrew metadata, and inspectable installer
or package contents. No product was installed or executed by the agent.

Important omissions and narrow decisions are:

- fail2ban, Fluentd, `ospd-openvas`, Lynis, rkhunter, and chkrootkit were
  wholly skipped as script/interpreter products rather than misattributing
  Python/Ruby/shell/Perl interpreters.
- Security Onion has no separate orchestration executable entry because the
  platform is composed of already represented components such as Suricata,
  Zeek, Elastic Agent/osquery, Elasticsearch, and containers.
- Grafana Alloy has no bare `alloy` executable identifier; Telegraf has no
  direct `telegraf` process-name identifier; Datadog has no generic executable
  identifiers. Verified service/systemd/launchd/bundle evidence is used
  instead. Manually started generic-name instances may remain unidentified by
  design.
- Snort, AIDE, Falco, Tetragon, auditd, Greenbone `gvmd`, OpenVAS scanner, and
  `openvasd` remain Linux-only in this batch where macOS/Windows packaging
  evidence was not verified. Many Unix network daemons likewise have no
  verified Windows service rows.
- `nessusd` intentionally represents the broader Nessus product family, while
  `mdsd`, `HealthService.exe`, and `MonitoringHost.exe` are documented shared
  Microsoft management-service identities rather than edition-unique proof.
- Short/common project names retained after collision checks include `aide`,
  `zeek`, `snort`, `prometheus`, `nrpe`, `snmpd`, and `cscli`; all remain
  name-only evidence.

Artifact transition:

- after CB01j: 14,373 entries, 63,741 identifiers, 998 coverage rows,
  13,836,288 bytes, embedded SHA-256
  `6ee0c370d36c66900d5019b87b79b6ff301a8206aae9c299cc621aa5423645a8`, file
  SHA-256 `706dc1d928589001c914f0fa5d288c47d8aeb359eeefe4dc5b79b8adc1cfc648`;
- after CB01k: 14,418 entries (+45), 63,960 identifiers (+219), 1,060 coverage
  rows (+62), 13,926,400 bytes (**+90,112 bytes / 88 KiB**), embedded SHA-256
  `848f6a44d64d73974f6b4e615a1d1b593eec5faa06dd90d12be59162d181b13d`, file
  SHA-256 `30c6f5d2bc24bf9b49f1d41c43aca1c59f72ecb2167655802ad76240d46980ec`,
  build date `2026-12-19T13:14:13.893456506Z`. The CB01k CC BY-SA artifact
  stayed 65,536 bytes with unchanged embedded content SHA-256
  `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`; its
  regenerated file SHA-256 was
  `05d2580555d514022b86a819dc2da87ff7ceb8bbb007d01e06a1f59ea8fc14bc`.

External verification `.devin/verification/CB01k.log` passed at
`2026-12-19T14:21:18+01:00`: formatting, catalog-builder rebuild/lint, catalog
static consistency, workspace check, production coverage lookup, catalog and
identify tests, warnings-denied clippy, workspace tests (784 passed / 0 failed
/ 8 ignored / 95 filtered across 24 summaries), and release build all passed;
cgroup peak was 4,081 MiB. The first verification correctly exposed a coverage
harness ordering bug for values legitimately verified as both bundle identifiers
and launchd labels; the repair changed only the test harness dispatch order to
match production evidence order. SEC-26 service lookup was confirmed as cgroup
leaf `.service` identity independent of system/user slices, with template
normalization, but real unit instantiation was not runtime-tested.

Feature/2.0.0 reconciliation note: HF102 already carried this complete batch
into the current branch. The later CB01k row therefore adds no duplicate catalog
rows; `docs/catalog-cb01k-reconciliation.md` preserves the exhaustive evidence,
exact frozen row manifest, schema-4 reconciliation context, the deliberate
case-sensitive `Splunkd.service`/`splunkd.service` boundary, the overlapping
bundle/launchd regression boundary, remaining platform gaps, and the
row-specific audit contract. Feature/2.0.0 external verification passed at
`2026-12-22T07:56:32+01:00` with the schema-4 catalog rebuild, cumulative
consistency gate, row gate, production coverage lookup, focused catalog and
identify tests, and warnings-denied clippy all passing; full workspace tests
and the release build were skipped by the harness because no Rust/Cargo source
changed. The measurements above remain historical schema-2 1.0.2 artifact
evidence rather than later schema-4/5 artifact hashes.

## CB01l closeout: network and security-testing tools

CB01l added 46 network/security-testing product entries and extended the
existing Wireshark entry rather than duplicating it. It added 184 verified
identifiers (172 `exe_name`, 5 `bundle_id`, 2 `win_service`, 2 `systemd_unit`,
1 `launchd_label`, and 2 protected `exe_path` rows), of which 149 belong to new
entries and 35 extend Wireshark, plus 71 coverage rows (70 positive rows and
one deliberate user-copy Npcap negative). All new entries use the existing
`network-tools` category; no icon or category was added.

Products span scanners/discovery tools, web-testing proxies, password/wireless
auditing tools, ordinary network utilities, PsExec/Npcap, and vendor-supported
cloudflared. Scanner, web-testing, password, and wireless entries carry neutral
dual-use wording; PsExec uses the exact SEC-31 sentence; ordinary utilities use
plain factual descriptions. The two Npcap `exe_path` rows are confined to
protected `C:\Windows\System32\Npcap` locations.

Evidence came from official vendor archives/installers/bundles, upstream
release artifacts, Ubuntu package file inspection, vendor/project
documentation, and source/packaging evidence recorded in the CB01l detail
report. It establishes identifier names and packaging forms, not runtime
operation. No product was installed or executed by the agent.

Important omissions and narrow decisions are:

- Zenmap and `ndiff` were skipped because the inspected Nmap Windows copy uses
  Python/script launchers rather than native product executables. Nmap itself
  already had `nmap`, `ncat`, and `nping` identifiers.
- speedtest-cli, sqlmap, nikto, enum4linux, Metasploit/`msfconsole`, and
  Responder remain excluded as script/interpreter tools. Mimikatz, LaZagne,
  Rubeus, Chisel, Ligolo, Cobalt Strike, Sliver, Empire, and frp remain
  excluded by the explicit SEC-08 credential-theft/C2/tunnelling/reverse-proxy
  decision.
- Burp, ZAP, Charles, and Angry IP Scanner platforms whose launchers are
  script/Java based were skipped rather than cataloguing generic `java` or
  script identities. Burp has only the precise verified macOS bundle id; ZAP
  has only the verified native Windows `ZAP.exe` launcher.
- The existing generated ngrok row is a cloud/domain-list entry, not a curated
  process entry. Process identifiers could not be attached without making that
  generated row inaccurate, and creating a second ngrok entry would violate
  one-product/name-uniqueness rules. This structural limitation is documented
  rather than hidden.
- hashcat macOS, aircrack-ng Windows/macOS, Kismet macOS/Windows, Ettercap
  macOS/Windows, and several Unix-only tools' unverified platform ports remain
  absent because evidence was insufficient. Absence is not proof that no port
  exists.
- Short/generic names retained after collision checks include `nc`, `host`,
  `john`, `trip`, and `dig`; aircrack component names `ivstools`, `kstats`,
  and `wpaclean` are also descriptive rather than vendor-unique. All remain
  exact name-only evidence.

Artifact transition:

- after CB01k: 14,418 entries, 63,960 identifiers, 1,060 coverage rows,
  13,926,400 bytes, embedded SHA-256
  `848f6a44d64d73974f6b4e615a1d1b593eec5faa06dd90d12be59162d181b13d`, file
  SHA-256 `30c6f5d2bc24bf9b49f1d41c43aca1c59f72ecb2167655802ad76240d46980ec`;
- after CB01l: 14,464 entries (+46), 64,144 identifiers (+184), 1,131 coverage
  rows (+71), 13,955,072 bytes (**+28,672 bytes / 28 KiB**), embedded SHA-256
  `09477fb0c00cbd0f000c85bc1bd3304c816cf137e1153a762faf870bf0dbd57c`, file
  SHA-256 `6aca5697317b5a10967d86bfe585d44181232ad04c703c7a3c6aa331c29aa4cf`,
  build date `2026-12-19T14:39:20.564715448Z`. The CB01l CC BY-SA artifact
  stayed 65,536 bytes with unchanged embedded content SHA-256
  `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`; its
  regenerated file SHA-256 is
  `0d4f8cbc82808dd677c35fa01460a5be418cae1f3cc647b7ee65667469499554`.

External verification `.devin/verification/CB01l.log` passed at
`2026-12-19T15:40:24+01:00`: formatting, catalog-builder rebuild/lint, catalog
static consistency, workspace check, production coverage lookup, catalog and
identify tests, warnings-denied clippy, workspace tests (784 passed / 0 failed
/ 8 ignored / 95 filtered across 24 summaries), and release build all passed;
cgroup peak was 2,425 MiB. Finalize independently recomputed the embedded
checksums and corrected stale implementation-phase artifact measurements.

Feature/2.0.0 reconciliation note: HF102 already carried this complete batch
into the current branch. The later CB01l row therefore adds no duplicate catalog
rows; `docs/catalog-cb01l-reconciliation.md` preserves the exhaustive evidence,
exact frozen row manifest, schema-4 reconciliation context, script/Java/generic-name
boundaries, the generated-ngrok structural limitation, remaining platform gaps,
and the row-specific audit contract. Feature/2.0.0 external verification passed
at `2026-12-22T08:11:09+01:00` with the schema-4 catalog rebuild, cumulative
consistency gate, row gate, production coverage lookup, focused catalog and
identify tests, and warnings-denied clippy all passing; full workspace tests
and the release build were skipped by the harness because no Rust/Cargo source
changed. The measurements above remain historical schema-2 1.0.2 artifact
evidence rather than later schema-4/5 artifact hashes.

## Decision-input and behavior boundary confirmation

The accurate closeout boundary is precise rather than absolute. CB01j, CB01k,
and CB01l added catalog data only: no product-specific runtime code, firewall
prompt wording, rule template, automatic/default decision path, enforcement
logic, scorecard factor, scorecard weight, or hidden product exception was
added for these entries. No CB01j/CB01k/CB01l entry is referenced by the
built-in update/time-sync service-rule seeds or inserted into a firewall rule
automatically. The complete hardcoded seed set remains `apple-time`,
`apple-update`, `debian-package-updates`, `fedora-package-updates`,
`microsoft-update`, `ntp-pool`, `ubuntu-package-updates`, and `windows-time`.
Manual use of the pre-existing catalog service picker remains a user-initiated
action, not automatic behavior.

A blanket statement that no catalog-derived information is ever a scorecard
input would be false for the pre-existing application: the generic catalog
lookup already supplies advisory identity-confidence evidence to the Scorecard
(for example name-only versus protected-path confidence), exactly as it did
before these batches. The new entries are visible to that generic mechanism in
the same way as older catalog entries; this is not a new batch-specific
decision path and it does not block, allow, trust, or change firewall state.
Catalog data still never automatically allows, blocks, trusts, or treats a
program as safe/unsafe. Application-supplied fallback metadata is stricter:
`local_application_metadata_has_no_scorecard_decision_input` keeps it
display-only and outside Scorecard/firewall/rule/default inputs. That test is
metadata-specific. SEC-09's blanket reference to catalog-derived information is
therefore not literally true of the pre-existing architecture, because generic
catalog identity confidence is already Scorecard evidence; the CB07
confirmation is scoped to the absence of any new batch-specific decision input
or automatic behavior.

## Collisions and narrow identity decisions

The final curated core source has **zero unresolved normalized
`(id_type, value)` collisions** in builder validation and finalize inspection.
Known deliberate decisions are:

- Apple `parsecd` does not own bare `exe_name parsecd` because the third-party
  Parsec entry already does; Apple receives only protected path/launchd
  evidence.
- Apple SMB uses protected `/usr/sbin/smbd` and `com.apple.smbd` rather than
  bare `smbd`, which remains owned by the pre-existing Linux Samba entry.
- The complete-catalog overlaps for the generated `SRC-MSDOCS`
  `edgeupdate`/`edgeupdatem` service rows are disclosed documentation overlaps,
  not unresolved curated-core ownership collisions.
- Generic vendor-chosen process names such as Rockstar `Launcher.exe` and WPS
  `wps`/`et`/`wpp` remain name-only evidence under the standard confidence
  caveat.
- Avast/AVG `afwServ.exe` and Cisco `sfc.exe` were omitted in CB01j because one
  normalized filename could not honestly identify one product. Telegraf,
  Datadog, and Grafana Alloy omit generic process names in favor of specific
  service/systemd/launchd/bundle identifiers in CB01k.
- CB01l keeps exact but generic names such as `nc`, `host`, `john`, and `trip`
  only after normalized collision checks; no bare `zap`, `java`, or script
  interpreter identity was added.

## Skipped applications, platforms, and unverified identities

No required batch application was silently dropped. The remaining skips are
identity-evidence boundaries rather than unreported omissions:

- CB01a: KeePass Linux/macOS Mono-hosted identity; Dashlane Windows/Linux
  standalone desktop processes; LastPass Windows/Linux desktop identities; and
  several non-Windows enterprise endpoint-agent identifiers for Kaspersky,
  Norton, Sophos, SentinelOne, ESET, Bitdefender, and Malwarebytes where
  applicable.
- CB01b: Cursor Linux, Surfshark Linux, ExpressVPN Windows GUI/service
  executables beyond `expressvpnctl.exe`, ProtonVPN Linux graphical/helper
  processes, VMware Fusion GUI bundle id, non-Linux libvirt identities,
  versioned Emacs Windows executables, and QEMU architectures beyond
  x86-64/aarch64. Script/interpreter package-manager rows identify launcher
  filenames only and do not claim complete child/interpreter attribution.
- CB01c: mpv and Kindle macOS identities; Joplin, Logseq, and ONLYOFFICE Linux
  self-updating AppImage identities; Webex Windows helpers beyond
  `CiscoCollabHost.exe`; Kindle remains Windows-only in scope.
- CB01d: Tor Browser Windows is absent because its real process is the shared
  `firefox.exe`; Tor Browser Linux `firefox.real` is catalogued but cannot be
  distinctly represented when the Firefox stem wins precedence. Sunshine macOS,
  generation-ambiguous NVIDIA Web Helper, current Store-packaged HP helper
  names, PowerToys module helpers beyond `PowerToys.exe`, and TigerVNC template
  units were omitted rather than guessed.
- CB01e: GNOME Weather was removed because installed execution is a `gjs`
  script/interpreter rather than a stable application executable in current
  production normalization; KIO protocol slaves are plugins inside verified
  worker hosts rather than standalone process identifiers; `WebKitWebProcess`
  is a renderer helper while `WebKitNetworkProcess` is included; SDDM and pure
  session/UI helpers without a verified network-visible role remain excluded.
- CB01f: Terminal, `ssh-agent`, and Screen Sharing session/menu UI helpers are
  not independently network-visible or would produce misleading process
  identity. `XprotectService` has no verified standalone launchd label, and
  some cloud/photo/store/assistant identifiers are documented as legacy or
  version-dependent rather than universal current-macOS facts.
- CB01g: unverified Copilot Store-app and MyASUS/Armoury Crate interface
  executables were omitted. Shared Dell TechHub/Client Management/remediation
  helpers were not treated as unique SupportAssist identity. WindowsApps-hosted
  inbox applications and vendor executables intentionally do not have strict
  path rules because legitimate install locations vary.
- CB01j: Cybereason, consumer F-Secure, and consumer McAfee were skipped
  entirely; SentinelOne/Norton extensions and multiple vendor-specific
  platform/helper names remain unverified as detailed above. Transient
  installers, kernel drivers, scripts, browser extensions, mobile apps, and
  update bootstrappers were not catalogued as endpoint identities.
- CB01k: fail2ban, Fluentd, `ospd-openvas`, Lynis, rkhunter, and chkrootkit
  were skipped as script/interpreter implementations; Security Onion has no
  distinct native orchestration identity; several products remain Linux-only or
  lack verified Windows/macOS service rows; configurable service instances can
  fall outside documented defaults.
- CB01l: script/Java-only tools and platforms, SEC-08 credential-theft/C2/
  tunnelling/reverse-exposure tools, and unverified platform ports listed above
  were omitted. The generated ngrok cloud-entry mismatch is a known structural
  catalog-source limitation, not a silently skipped product.

## Matching, binary-plist, and Windows evidence

Process matching now covers protected executable paths, macOS outer-bundle
identifiers, service identifiers, executable names, bounded aliases,
Flatpak/Snap package-derived aliases, and one narrow trailing-version fallback.
Nested helper paths resolve catalog identity to the outermost `.app`; this is
statically and fixture-tested, but no real macOS Chrome/Electron runtime helper
validation has been performed on this Linux host.

Binary plist support is implemented directly in `app_metadata.rs` with a bounded
parser rather than by adding the license-compatible but unnecessary `plist`
crate dependency. Binary plists have existed since macOS 10.4 and are common in
real application/system bundles, so skipping them would not have been honest.
The implementation host has no macOS application inventory, so there is still
**no measured installed-app binary-versus-XML prevalence count**; that count is
explicitly deferred to real macOS validation evidence. XML and binary plist
fixtures are covered by tests, including confinement and hostile-text handling.

The repository actually pins `windows-sys =0.101.0` rather than the older
requirement-text example `0.61.2`. Inspection of both versions established that
`GetFileVersionInfoSizeW`/`GetFileVersionInfoW` are under the
`Win32_Storage_FileSystem` feature. Windows version-resource extraction uses
that existing pinned crate/feature and no new dependency. Evidence is
fixture-level and compile-oriented only; no real Windows version-resource or
service-control runtime validation is claimed.

Windows catalog batch evidence used Microsoft binary/package metadata,
Microsoft Learn/service documentation, winget metadata, official vendor
installer/MSI/service-table evidence, and corroborating public installed-copy
observations. Winbindex version labels are index evidence, not live-system
proof. Protected Windows paths are path-shape evidence only; no signature
validation exists.

## CB06 size/performance budget evidence

CB06 added focused production-path budget tests rather than weakening the
requirements into unmeasured prose. They are ignored in ordinary parallel test
runs and executed serially by the final quality gate so timing evidence is not
dependent on unrelated test-thread load. CB06 also converted the small fixed SQL
statements used by hot process-lookup cache misses to rusqlite's bounded
per-connection prepared-statement cache; this avoids reparsing identical query
shapes for every uncatalogued process without adding a dependency or changing
lookup ordering/matching semantics.

- `process_lookup_cache_misses_measure_below_one_millisecond` measures unique
  uncatalogued process identities through the production catalog-only body used
  after the UI process LRU misses on Linux: protected-path/platform gate,
  service-identifier, three distinct exact-name candidates, aliases,
  incompatible-alias, and version-fallback lookups. Catalog database pages
  and the fixed prepared statements are pre-warmed because the budget is an
  application-cache miss, not cold-disk startup I/O. Each identity receives
  one untimed identical lookup first; SQLite does not cache negative query
  results, so the timed call still executes the production queries while
  bypassing the application LRU. It prints p50, p95, and maximum timings. The
  regression gate asserts p95 under 1 ms and reports the maximum so finalize
  review cannot hide outliers.
- `linux_metadata_worker_cache_misses_measure_below_twenty_milliseconds_per_app`
  measures distinct Linux metadata-worker cache misses through
  `read_app_metadata_cached` after priming the shared desktop-entry scan,
  because that scan is a process-local one-time input shared with the icon
  pipeline rather than per-app metadata parsing. It prints p50, p95, and
  maximum timings. The regression gate asserts p95 under 20 ms per app where
  Linux measurement is meaningful and reports the maximum for review.
- The pre-existing CB03 warm-read test remains in place as supplementary
  evidence, but the CB06 cache-miss worker-path measurement is the relevant
  final budget test.

The implementation-phase agent was prohibited from executing `snm-app` tests,
so no timing numbers were fabricated before independent verification. The final
external CB06 gate executed both serial measurements on the Linux x86-64 host
recorded in `.devin/CB06-FINAL.md` with these results:

| Measurement | External CB06 result | Budget |
|---|---:|---:|
| process lookup cache miss samples / p50 / p95 / max / over-budget count | 160 / 137.14 µs / 151.47 µs / 169.348 µs / 0 | CAT-47 target < 1 ms; test asserts p95 < 1 ms |
| Linux metadata worker cache miss samples / p50 / p95 / max / over-budget count | 64 / 3.93376 ms / 5.05817 ms / 7.74068 ms / 0 | CAT-47 target < 20 ms/app; test asserts p95 < 20 ms |
| cumulative catalog growth at CB06 | 368,640 bytes from pre-batch CB02 artifact; 376,832 bytes from pre-program artifact | < 1 MiB |

These are host-specific cache-miss measurements, not cold-start or cross-platform
promises. The process-lookup benchmark explicitly pre-warms catalog pages and
fixed prepared statements because it measures an application-level LRU miss;
the metadata benchmark is Linux-only and pre-warms only the shared desktop-entry
scan. Its probes are real empty executable files with no matching desktop entry;
that is deliberate because Linux per-application cost after the shared scan is
the indexed lookup/cache path, while positive XML/binary-plist and desktop-entry
parsing correctness is covered by fixtures rather than presented as Windows/macOS
runtime performance evidence.

## Historical 1.0.2 CB07 final catalog quality-gate wiring

This section is preserved 1.0.2 evidence, not the current feature/2.0.0 CB07
reconciliation closeout. CB06 established the catalog-final gate. The historical
1.0.2 CB07 did not duplicate ad hoc quality commands: `.devin/verify-task.sh`
delegated that closeout row to the generalized `.devin/final-quality-gate.sh`
with `SNM_FINAL_GATE_ROW=CB07`. That historical CB07 mode reused the same audit
machinery and unconditional evidence sequence as CB06 catalog mode: formatting,
workspace check, complete workspace tests, the read-only
catalog static consistency gate, both serial cache-miss budget tests, Windows
cross-target compile checks, TLS feature-on/feature-off checks, release build,
`.devin/quality-gate.sh` (static clippy, leak, CPU/RSS/wake-up, and security
gates), explicit Linux namespace tests, LAN discovery namespace evidence,
reduced-width Xvfb Scorecard GUI smoke, and scorecard/adblock benchmarks.

The first external CB07 run also exposed a pre-existing measurement-boundary
defect in `.devin/check-cpu.sh`: the release GUI process was measured after a
fixed three-second sleep even though the same bounded first-run/startup work
(feed-seed insertion, catalog validation, renderer setup, and initial index
construction) can finish before or after that sleep depending on host
scheduling. That made the *idle* CPU gate sensitive to startup wall-time
placement rather than steady-state behavior; the failing run spent 64 and 101
CPU ticks in its first two measured seconds and then settled to ordinary
monitoring work. The empty isolated database also started a network-dependent
one-time GeoIP download whose low-CPU network wait could hide until a later
decompression/write burst. The repair does not relax the CPU/RSS/wake-up
budgets or hide the work: the gate now polls for process startup, suppresses
only that one-time download in the throwaway database for deterministic
offline measurement, requires proof that one-time bundled-feed seeding has
completed (bulk database I/O can be low-CPU, so CPU deltas alone cannot prove
it) plus configurable consecutive low-CPU seconds for the following index and
renderer workers before the timed idle window, reports the excluded startup
cost and per-second deltas in `CPU.md`, and fails closed if the GUI does not
settle within a bounded timeout. Startup-performance evidence remains the separate PF07 harness's
responsibility.

The CB07 queue preflight requires QL06 as the completed project-final baseline
and every catalog row other than active CB07 as done, while honestly allowing
RL102 to remain pending. This closeout is therefore a catalog/security-batch
quality gate, not the release-final gate. **RL102 remains the only row allowed
to tag or release v1.0.2**, and it must still perform or confirm release-final
validation after every prerequisite row is terminal.

The implementation phase wired the gate without executing it inside the
agent cgroup. Independent external verification then passed at
`2026-12-19T17:33:31+01:00` after the CPU-harness repair described above. The
successful `SNM_FINAL_GATE_ROW=CB07` run completed in 827 seconds with a
3,832 MiB cgroup memory peak. Every generated step in `.devin/CB07-FINAL.md`
passed: queue preflight, formatting, workspace check, complete workspace tests,
catalog static consistency, both serial cache-miss budgets, Windows GNU
cross-checks for `snm-fw`/`snm-daemon`/`snm-app`, TLS feature-on and
feature-off daemon checks/tests, release build, `.devin/quality-gate.sh`, the
daemon/firewall/DNS-bypass/LAN namespace gates, reduced-width Xvfb Scorecard
smoke, the scorecard benchmark, and both adblock benchmark gates.

Exact key CB07 outcomes are: workspace tests **784 passed, 0 failed, 8 ignored,
95 filtered out across 24 test-target summaries**; catalog static consistency
PASS with exact TSV/SQLite multisets, matching embedded checksums, zero
normalized duplicate core identifiers, 751 core entries, 2,290 non-alias
identifiers, 112 aliases, 1,131 coverage rows, 14,464 main SQLite entries,
64,144 main identifiers, 13,955,072 bytes, and security-batch growth
8,192/90,112/28,672 bytes for CB01j/CB01k/CB01l (126,976 bytes total);
process-lookup cache misses p50 142.999 µs, p95 144.461 µs, maximum
159.98 µs, zero over 1 ms; Linux metadata-worker cache misses p50
3.227782 ms, p95 3.398527 ms, maximum 4.231724 ms, zero over 20 ms. The
quality gate reported static-analysis PASS, all four Memcheck package runs
PASS, security PASS, and CPU/RSS/wake-up PASS at 2.53% average CPU,
+0.27 percentage-point half-to-half growth, 179,968 KiB peak RSS, 0.03% RSS
growth, and 28.13 steady-state scheduler events/s under the 48/s budget. The
daemon namespace suite passed 22/22, the firewall namespace target passed its
three live tests, the focused DNS-bypass namespace test passed, the LAN
discovery namespace test passed, and the Xvfb Scorecard smoke passed. Release
artifacts measured 47,991,800 bytes for `spacenetmon`, 6,617,768 bytes for
`spacenetmond`, and 2,431,055 bytes for the offline icon pack. Those numbers
are evidence for this Linux/x86-64 gate host, not cross-platform runtime
validation. Full machine-generated output remains in
`.devin/verification/CB07.log` and `.devin/CB07-FINAL.md`.

## Verification scope and remaining platform caveats

CB06's independent verification passed at `2026-12-19T06:22:45+01:00` after
repair iterations. The successful `SNM_FINAL_GATE_ROW=CB06` run included
`cargo fmt --check`, `cargo check --workspace`, the complete workspace test run,
the catalog static consistency gate, both serial cache-miss budget tests,
Windows GNU cross-checks for `snm-fw`, `snm-daemon`, and `snm-app`, TLS
feature-on/feature-off daemon checks and focused tests, `cargo build --release`,
`.devin/quality-gate.sh` (static clippy, Memcheck leak, CPU/RSS, and security
gates), the 22-test Linux daemon namespace suite, firewall/DNS-bypass/LAN
namespace tests, the reduced-width Xvfb Scorecard GUI smoke, and the existing
scorecard/adblock benchmarks. Exact command results are in
`.devin/verification/CB06.log` and `.devin/CB06-FINAL.md`; this document is a
summary, not a substitute for those machine-generated artifacts.

That CB06 workspace aggregate was **757 passed, 0 failed, 8 ignored,
95 filtered out across 23 test targets**. The CB06 catalog static consistency
gate passed with exact normalized project TSV/SQLite entry/identifier/alias
multisets, matching schema-2 embedded content checksums, zero normalized core
identifier collisions, 632 curated core entries, 1,675 non-alias identifiers,
112 aliases, and 949 coverage rows. The release GUI was 47,883,640 bytes and
`spacenetmond` 6,550,696 bytes. Quality-gate summaries were static PASS, all
four leak-package runs PASS, security PASS, and CPU PASS at 3.17% average,
-2.07 percentage-point growth, 197,168 KiB peak RSS, and 0.42% RSS growth.
The daemon namespace suite passed 22/22; firewall namespace tests passed 3/3;
the DNS-bypass focused namespace test, LAN discovery namespace test, and Xvfb
Scorecard smoke all passed. The final cgroup peak was reported as exactly
4,096 MiB.

CB01j/CB01k/CB01l each reran the catalog builder, catalog consistency gate,
coverage/catalog/identify tests, warnings-denied clippy, workspace check,
workspace tests, and release build as summarized in their sections above. Their
final workspace aggregate remained **784 passed, 0 failed, 8 ignored, 95
filtered across 24 test-target summaries**. The base curated-core portion of
the current catalog static consistency evidence is exact TSV/SQLite multisets,
zero normalized duplicate core identifiers, matching recomputed content
checksums, 751 core entries, 2,290 non-alias identifiers, 112 aliases, and
1,131 coverage rows. At the schema-4 DT10/CB07 state those base checks were
accompanied by exactly 235 expected-domain, 49 install-location, 300
entry-profile, and 300 domain-purpose rows; the consolidated schema-4 closeout
is `docs/catalog-cb07-closeout.md`. DT11's schema-5 layer additionally
carries exactly 120 global port-metadata rows documented in
`docs/catalog-port-metadata-report.md`; CAT09 raises the current additive
schema to 6 with publisher profiles documented in
`docs/catalog-cat09-publisher-profiles-report.md`.

The first CB06 verification attempts exposed real gate failures rather than
being hidden: Rust 1.99 clippy rejected several pre-existing/newly touched lint
forms in `app_metadata.rs`, `catalog.rs`, and `catalog_report.rs`, and those
lint-only expressions were modernized without changing semantics. A subsequent
CPU run failed at 13.47% average because first-run bundled-feed seeding also
launched an immediate upstream refresh. The repair treats the bundled offline
seed as the current feed timestamp and leaves upstream refreshes to the normal
hourly/daily/weekly scheduler instead of starting a second download burst in
the same startup path. The final CPU result above is the post-repair evidence;
no claim is made that this changes feed semantics beyond deferring that
same-startup refresh to the configured schedule. Finalize subsequently clarified
only the README/help wording for this already-verified behavior; no feed logic
changed after the successful heavyweight gate.

The cumulative catalog evidence remains Linux-host compile/test/static/builder
and SQLite inspection evidence unless a batch explicitly recorded real evidence
donated by platform inventory. The Xvfb smoke is automated Linux GUI evidence
for the Scorecard window only, not interactive catalog UI validation or tray
validation. No real Windows 10/11 `Get-Process`/`Win32_Service` inventory,
real macOS launchd/application runtime inventory, or Windows/macOS
enforcement/runtime validation is implied. Windows evidence is cross-compile,
fixture, package/documentation, and installer/metadata evidence only. Linux is
the only measured metadata-worker platform. Windows and macOS firewall/TLS
enforcement remain compile-checked/source-reviewed only within the boundaries
documented in `REQUIREMENTS.md` and `docs/platform-validation.md`.
