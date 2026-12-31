# CAT07 new-entry catalog batch report

Date: 2026-12-31. Row: CAT07. Sections through the implementation/budget
record preserve what was verified in the implementation phase. Heavyweight
catalog rebuilds, workspace tests, release builds, semantic-hash comparison,
and production coverage lookup execution were intentionally deferred to
external verification under the agent memory boundary. The final alias-evidence
repair has now been rebuilt and externally verified; exact final results are in
the final verification section below. Earlier 600-alias results remain
explicitly marked pre-repair historical evidence.

## Scope and deterministic batches

CAT07 adds exactly 600 new process entries in twelve batches of 50:

| Platform | New entries | Primary evidence family |
| --- | ---: | --- |
| Windows | 250 | Microsoft Learn service tables |
| macOS | 150 | Apple launchd inventory plus pinned Homebrew cask metadata |
| Linux | 200 | Debian trixie amd64 package file-list evidence |
| **Total** | **600** | |

Batch layout is deterministic: batches 1-5 are Windows entries, batch 6 is the
Apple launchd group, batches 7-8 are the Homebrew cask group, and batches 9-12
are Linux entries. Every batch has exactly 50 entries. The exact additive rows
are frozen in `.devin/task-inputs/catalog/cat07/` as
`batchN-entries.expected.tsv`, `batchN-identifiers.expected.tsv`,
`batchN-aliases.expected.tsv`, and `batchN-coverage.expected.tsv`. The complete
pre-CAT07 source files are frozen beside them as `pre-cat07-*.expected.tsv`.
The builder reads only `catalog-sources/`; the frozen files are audit inputs.

Aggregate additive rows:

| Row family | Added rows |
| --- | ---: |
| `core-entries.tsv` | 600 |
| `core-identifiers.tsv` | 1,067 |
| `core-process-aliases.tsv` | 255 |
| `coverage-names.tsv` | 600 |
| `docs/cat07-identifier-evidence.tsv` | 1,067 |
| `docs/cat07-target-snapshot.tsv` | 600 |
| `docs/cat07-skipped.tsv` | 349 |

Identifier distribution:

| Platform/type | Rows |
| --- | ---: |
| Windows `win_service` | 250 |
| macOS `exe_name` | 59 |
| macOS `exe_path` | 50 |
| macOS `launchd_label` | 94 |
| macOS `bundle_id` | 73 |
| Linux `exe_name` | 196 |
| Linux `exe_path` | 200 |
| Linux `systemd_unit` | 145 |

Every new entry has at least one identifier and exactly one positive coverage
row. After the alias-evidence repair, the additive alias total is 255 and the
complete catalog source has 367 aliases. Every remaining additive alias is the
lowercase spelling of an executable-name identifier owned by the same entry;
the redundancy is deliberate only where the owner-required alias shape leaves
no distinct evidenced process name. The other 345 entries have no alias row:
250 Windows rows have only service-name evidence, 91 Homebrew-cask rows have
bundle/launchd metadata but no executable spelling, and four Linux rows have
only generic/ambiguous process spellings. Those omissions are partial
fact-level outcomes recorded in the target and skip files; no entry lacks an
identifier.

## Evidence and pins

### Windows

The 250 Windows rows use the existing pinned Microsoft service markdown inputs:

- `catalog-sources/microsoft-windows-server-services.md`, SHA-256
  `c322506d1c67dd349111e1ea5422045d3922258a5d5f745eb7fe2730d4797751`
- `catalog-sources/microsoft-windows-iot-services.md`, SHA-256
  `d1fcddffdea370b2d8df6925aa36d992806966053375d2ffc530be3758a2e9e5`

The evidence reference for each row is the Microsoft Learn service guidance URL
in `docs/cat07-identifier-evidence.tsv`. Only exact service names printed by
those tables are used. No executable path is inferred from a service name. The
official display names remain display names even when the builder's text lint
prevents repeating a marketing/verdict word in project-authored summary or
description text; the two affected forms are written around rather than copied.

### macOS Apple launchd group

The 50 Apple rows use a pinned transcription of launchd property-list inventory
at commit `ec336d9e0ebfdee7cd982ad9cdf6b3605b71cb75`, file SHA-256
`f4fe70499e70c26da15bfd15955984081d1068960aa7aa1c31e94c2cf614ee87`. Each row
records the executable name, protected `/System` or `/usr` path, launchd label,
and plist path named by that inventory. This is historical/transcribed system
inventory evidence, not a current macOS runtime inventory captured on this
Linux implementation host. Entry descriptions therefore state that availability
varies by macOS version and configuration. They must not be read as proof that
every daemon exists in every current macOS installation.

### macOS Homebrew cask group

The 100 third-party macOS rows use the Homebrew cask repository pinned at
commit `5e2267aa5593ec3c2179645a2c0478ea062ea82f`. Accepted identifiers are
reverse-DNS values explicitly present in cask `uninstall quit` or `launchctl`
metadata, or executable names explicitly present in cask `binary` metadata.
No application executable or bundle identifier is guessed from the cask token.
Homebrew metadata is evidence for the declared package metadata; CAT07 does not
claim that every vendor artifact was downloaded or that its installed outer app
manifest was inspected in this row.

The pinned Homebrew BSD-2-Clause license text is stored as
`catalog-sources/homebrew-cask-LICENSE.txt` with SHA-256
`abd8be86c5738400f30c426bc88d90495b2dcfca9fe20b8d9b925599a55528b0`. The builder
copies it into the catalog license payload as
`homebrew-cask-BSD-2-Clause.txt`; the 100 cask-backed entries also carry
attribution text stating that they include factual Homebrew cask metadata.

### Linux

The 200 Linux rows use per-entry facts from the Debian trixie amd64 Contents
index, SHA-256 `3fb7f46705dee87d0721df64b7bc461a862edb4933c358973d55954e1fb0db48`,
plus package metadata from the corresponding Packages index, SHA-256
`be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412`. This is the
same narrow interpretation recorded for CAT04/CAT06: discrete package file-list
facts are evidence citations, not a bulk import or a claim that the indices as
databases are redistributed. Paths are Debian amd64 package facts, not universal
Linux install truths. `xinetd` was substituted for the initially considered
`containerd-shim-runc-v2` component because that shim was already represented
as an alias of the existing `containerd` entry; creating a second same-runtime
identity would have been misleading.

Linux executable names judged too generic or family-specific for global
`exe_name` ownership are omitted and machine-readably logged in
`docs/cat07-skipped.tsv`: Postfix `master`, Dovecot `imap`, Dovecot `pop3`, and
MIT Kerberos `kadmind`. Those entries retain protected-path and, where present,
systemd-unit evidence. Template systemd unit names such as `ceph-osd@.service`
are recorded as unit-file names only; they are not claims that a literal unit
with that exact instantiated name is running.

## Builder alias bound

The pre-CAT07 builder allowed at most 256 total process aliases. Even the
evidence-repaired CAT07 shape needs 255 additive aliases in addition to the
112 existing rows, so the owner-required catalog batch could not be represented
without changing that constant. Following the series uncertainty rule, CAT07
makes the smallest builder change needed: the table remains explicitly bounded
but the total bound is now 1024 rows. The two-alias-per-entry limit, lowercase
normalization, duplicate rejection, platform validation, and missing-entry
validation are unchanged. A focused builder regression test now proves both
acceptance at the bounded size and rejection of row 1025. This is a catalog
data-structure bound change only; it adds no runtime network code, firewall
behavior, Scorecard factor or weight, approved-card text, user-facing string,
automatic decision, or enforcement behavior.

The first implementation incorrectly treated the owner-required per-entry
alias shape as sufficient justification for 600 aliases: 170 rows repeated an
owned evidenced executable-name spelling, 85 used lowercase punctuation or
normalization variants despite an exact owned executable identifier, 250 were
Windows service-name forms without same-named executable-image evidence, and
95 were canonical/compressed forms for entries without an owned executable
name. Finalize review correctly rejected that as substantive missing evidence:
`process_alias` rows are imported into the runtime identifier table and produce
real name-only catalog matches, even though they are lower in lookup order.
Generic `master`, `imap`, and `pop3` aliases also contradicted their deliberate
omission as strong executable identifiers, and `mitkadmind` was an unsupported
compressed form.

The repair applies the closest evidence-first rule without discarding
independently evidenced entries. The 85 normalization variants were replaced
by exact owned executable spellings, joining the 170 rows that already had
that form. All 345 unsupported aliases for entries with no owned executable
name were removed and machine-readably logged. Consequently the additive alias
counts by batch are 0, 0, 0, 0, 0, 50, 5, 4, 47, 49, 50, and 50. The 250
Windows service entries, 91 metadata-only macOS entries, and four generic-name
Linux entries remain because their `win_service`, bundle/launchd, protected
path, or systemd identifiers are independently evidenced and useful; the
owner series says an unevidenced fact is skipped, and it does not require
deleting an otherwise evidenced entry merely because one unevidenced alias fact
is unavailable. This is a deliberate partial alias-shape shortfall, not hidden
compliance with the nominal 600-alias shape.

## Repair corrections after the first external verification

The first external verification rebuilt the catalog and then failed the
production coverage test at `AppXSvc`: the first matching legacy `SRC-MSDOCS`
row was named `AppX Deployment Service (AppXSVC)` while the curated row and the
IoT source row use `AppX Deployment Service`. The root cause was the Microsoft
Server markdown importer, not the coverage expectation. It removed a service
parenthetical from a heading only when the service-name field used exactly the
same casing; the documented field value `AppXSvc` did not byte-match heading
text `(AppXSVC)`. The importer now removes the heading's parenthetical when it
is ASCII-case-insensitively the documented service name. Distinct display
acronyms remain intact: the regression also proves that `Remote Procedure Call
(RPC)` is not stripped merely because its service name is `RpcSs`.

Repair inspection also found a latent cross-platform false positive in the
coverage harness. It chose the production lookup family from every catalog row
matching the coverage string, so the unrelated Windows DNS Client `dnscache`
service rows would have made the Linux djbdns `dnscache` row use `win_service`
lookup even though the djbdns entry owns that string only as a Linux executable
name. The harness now chooses the lookup family only from identifier rows owned
by the coverage row's entry and compatible platform. It still requires
ownership, production lookup resolution, protected-path/bundle confidence, and
the exact expected display name, so this is not a loosened assertion.

The rebuilt artifact was 14,860,288 bytes before repair: below the owner-series
22 MB budget, but above the older cumulative one-MiB growth measurement in
`check-catalog-final.sh`. The repair does not raise or weaken that measurement
and does not delete entries. It removes the redundant physical SQLite index
`idx_identifier_type_value`; the retained composite
`idx_identifier_type_value_protocol` index begins with the same
`(id_type, value)` prefix and SQLite query plans use that prefix for both
two-column and three-column identifier lookups. Logical rows, schema version,
validation, content-checksum inputs, lint, and source data are unchanged. A
scratch copy of the pre-repair artifact measured 12,062,720 bytes after
dropping that index and vacuuming; the actual post-repair builder artifact and
performance evidence are deferred to external verification rather than claimed
here.

## Collision, lint, and coverage source checks performed in implementation

Implementation-phase source validation (not a substitute for external builder
or production-test execution) found:

- 600 unique lowercase machine entry names; no mixed-case additions;
- zero normalized `(id_type, value)` collisions across the complete
  3,515-row core identifier source;
- 244 of the 250 Windows service identifiers overlap generated legacy
  `SRC-MSDOCS` rows rather than another curated-core owner; this legacy-source
  duplication is explicit and is not counted as a curated-core collision;
- every Linux and macOS `exe_path` inside the protected-path boundary;
- 367 total aliases, no duplicate aliases, no entry above two aliases, and
  every CAT07 additive alias equal to a lowercase owned executable spelling;
- exact 13/5/3/4 column shapes for entries, identifiers, aliases, and coverage;
- all new summaries at most 60 characters and descriptions at most 240
  characters in one or two complete sentences;
- no forbidden marketing or safety-verdict word in new summary/description
  text;
- HTTPS homepages and valid category vocabulary on all 600 entries;
- exactly one evidence row for every additive identifier row;
- exact platform counts of 250 Windows, 150 macOS, and 200 Linux;
- exact batch counts of twelve batches of 50.

`cargo fmt --check` was run in the implementation phase and passed. No cargo
check, test, build, clippy, catalog-builder execution, or other command that
compiles `snm-app`/`snm-app-ui` was run in this phase. After the alias repair,
the updated read-only CAT07 gate was executed directly: every source, frozen
manifest, target/skip, evidence, documentation, and wiring check passed, and
the only failures were the two expected stale generated-catalog counts
(65,969/712 still present instead of 65,624/367) because implementation-phase
catalog-builder execution is forbidden. This is a useful source-validation
signal, not a passing gate result or a substitute for the post-rebuild external
run.

## Budget evidence and deferral

The pre-CAT07 generated primary artifact was 14,286,848 bytes. Additive source
TSV growth for CAT07 is 333,377 bytes before SQLite indexing/page overhead.
The 22 MB budget therefore has several megabytes of static headroom, but CAT07
does not claim a post-rebuild size, load-time, lookup-p95, idle-RSS, or
production coverage measurement in the implementation phase because rebuilding
the catalog requires the forbidden app-linked builder target in this agent.
External verification is wired to rebuild the catalog, compare successive
semantic row multisets, run the production coverage/catalog tests, and enforce
the exact post-rebuild counts plus the under-22-MB file-size budget through
`.devin/check-cat07-new-entries.py`. Those results must be recorded by the
verification/finalize evidence rather than inferred here.

## Pre-repair external verification

The first external verification attempt exposed the `AppXSvc` production
coverage failure described above. After that mechanical repair, but before the
substantive alias-evidence repair, external verification passed at
2026-12-31T07:37:24+01:00. These results describe the superseded 600-alias
artifact and are retained only as implementation history:

- `cargo fmt --check` passed;
- `cargo check --workspace` passed in 2.30 seconds;
- the first catalog-builder rebuild passed and wrote schema-5 artifacts;
- `cargo test --workspace --no-fail-fast` passed with aggregate 1486 passed,
  0 failed, 14 ignored, and 100 filtered across 23 targets;
- the Windows `snm-fw` cross-check was correctly skipped because no firewall,
  core, or daemon source changed;
- `cargo build --release` passed in 6 minutes 13 seconds;
- the second catalog-builder rebuild passed;
- successive-builder semantic comparison passed: complete logical row multisets
  were unchanged even though SQLite file bytes and the embedded checksum value
  differed across rebuilds as artifact layout details;
- the then-current `.devin/check-cat07-new-entries.py` passed with exactly
  600 entries (250 Windows, 150 macOS, 200 Linux), 1,067 identifiers, 600
  aliases, 600 coverage rows, and twelve frozen batches of 50;
- `.devin/check-catalog-final.sh` passed with 1,351 core entries, 3,515 core
  identifiers, 712 aliases, 1,889 coverage rows, zero normalized duplicate core
  identifiers, exact project TSV/SQLite multisets, and matching embedded content
  checksums;
- catalog-builder tests passed 37/37;
- focused catalog tests passed 55/55 with one pre-existing ignored benchmark;
- cgroup memory peak was 4096 MiB.

The superseded pre-alias-repair primary artifact was 12,410,880 bytes with file SHA-256
`d4cfbc7db2041c9bc9edf40eeb744a6f1b8632f7bff03c21dc9561e82e23b48b`, embedded
content SHA-256 `19dec5ff9de81d730b7a3d47aab8bdba51bd095904c22cc370de23c3f1f39275`,
semantic SHA-256 `996701615f21f187200600494136cfc7c44f6a89f2eca3005d69856afbd3ade5`,
15,064 entries, and 65,969 identifiers. The pre-repair CC BY-SA artifact was 114,688
bytes with file SHA-256 `e6467692d06f9caba3659b3fd08f9ecf9700bff399d26e74e21395bb3be05034`
and unchanged semantic SHA-256
`98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814` for 36
entries/36 identifiers. That superseded primary artifact was below the 22 MB
budget; at that pre-repair point the repaired artifact still had to be rebuilt
and remeasured before final size, checksum, or performance claims. The final
section below now records those post-repair results.

### Pre-repair finalize budget measurement

Implementation did not measure catalog load/lookup/RSS because compiling the
application-linked target was forbidden in that phase. Finalize therefore used
the CAT00-style temporary harness method: a small harness in `/tmp` linked the
already compiled post-repair debug `snm-app` library with `rustc`; it did not
compile `snm-app` or `snm-app-ui`. Load measurements were 30 fresh processes
with copied artifacts and `POSIX_FADV_DONTNEED` invalidation. Lookup
measurements were three runs of 240 steady-state samples per row after warm-up.
The artifacts remained isolated through `SPACENETMON_DATA_DIR` and the harness
ran inside the existing memory-capped scope.

The pre-repair primary artifact was far below 22 MB at 12,410,880 bytes. The
unpaired measurement of that superseded artifact produced load median 402.634 ms, p95 422.572 ms,
maximum 433.158 ms, post-load/250 ms RSS median 7,836 KiB, and RSS-increase
median 4,376 KiB. Against the strict CAT00 plus-10% limits, load median/p95
and RSS were within budget, process miss (75.486 µs versus 77.922 µs limit),
exe-name miss (19.065/20.275 µs), and bundle-id miss (18.812/19.064 µs) were
within budget, but process hit (40.085/18.805 µs), exe-name hit
(16.251/15.844 µs), bundle-id hit (16.225/15.696 µs), domain hit
(241.254/224.320 µs), and domain miss (259.409/223.093 µs) were not.

Those strict lookup results cannot be claimed as a pass against the old
recorded numbers. They are also not evidence that CAT07 itself caused the
excess. A same-method alternating control against the immediate pre-CAT07 HEAD
artifact measured the pre artifact even more slowly for every lookup kind:
median paired p95 comparisons were process hit 40.095 -> 38.326 µs, process
miss 78.408 -> 77.576 µs, exe-name hit 16.780 -> 16.464 µs, exe-name miss
19.074 -> 19.033 µs, bundle-id hit 16.838 -> 16.270 µs, bundle-id miss
19.107 -> 18.949 µs, domain hit 257.329 -> 240.086 µs, and domain miss
294.747 -> 260.504 µs (pre-CAT07 -> pre-repair CAT07). In that control, cold-load
median increased from 409.537 to 425.682 ms (about +3.94%) and post-load
harness RSS median increased from 7,788 to 7,840 KiB (about +0.67%).

A stronger methodology control extracted the original 14,172,160-byte CAT00
artifact from commit `ae2a0be` and alternated it with the pre-repair CAT07 artifact
in the same harness. The original artifact itself now measured process hit
39.739 µs, process miss 77.947 µs, exe-name hit 16.707 µs, exe-name miss
19.127 µs, bundle-id hit 15.962 µs, bundle-id miss 19.061 µs, domain hit
255.548 µs, and domain miss 270.605 µs, demonstrating that the old recorded
lookup baseline is not reproducible on this host/measurement day. The pre-repair CAT07 artifact
measured process hit 38.816 µs, process miss 77.787 µs, exe-name hit 16.567
µs, exe-name miss 18.984 µs, bundle-id hit 16.308 µs (+2.17%), bundle-id
miss 19.505 µs (+2.33%), domain hit 252.137 µs, and domain miss 265.125 µs.
Cold-load median increased from 387.419 to 402.714 ms (+3.95%, inside +10%);
post-load harness RSS median changed from 7,876 to 7,888 KiB (+0.15%), while
RSS increase across load fell slightly. Thus the closest comparable evidence
showed no CAT07-caused lookup regression and a within-budget load/RSS change
for the superseded artifact, but this is still an adaptation: it is not exact
after-every-batch evidence, does not rewrite the recorded strict budget, is not
release GUI idle-performance evidence, and does not measure the current
alias-repaired artifact. This adaptation is recorded in
`docs/catalog-decisions.md`.

Finalize did not rerun heavyweight workspace verification, release builds, or
quality gates. Besides the catalog-only harness measurement above, it performed
lightweight read-only hash/diff validation, the read-only CAT07 gate, and
shell/Python syntax checks.

## Alias-evidence repair implementation

The current repair changes only catalog source/audit data, the read-only CAT07
gate expectations, and documentation. It does not weaken the builder lint,
runtime lookup precedence, coverage assertions, or any budget gate. Exactly
255 additive aliases remain, each equal to the lowercase spelling of an
executable-name identifier owned by the same entry; 345 entries are marked
`partial` in `docs/cat07-target-snapshot.tsv` because their alias fact is
unevidenced. `docs/cat07-skipped.tsv` now has 349 rows: the original four
generic Linux executable-name omissions plus 345 explicit process-alias
omissions. Skip-code distribution is 250
`service-name-not-process-evidence`, 91 `no-evidenced-process-alias`, and
eight `generic-or-ambiguous-name` rows (four executable-name gaps plus four
alias consequences). Frozen batch alias manifests were regenerated with the
sparse evidence-backed row counts listed above.

The generated SQLite files in the working tree still represent the superseded
600-alias build at the time of this implementation edit. They are deliberately
not hand-edited. External verification must rebuild them through the normal
catalog-builder path, then rerun workspace validation, semantic comparison,
the updated CAT07 gate, the cumulative catalog gate, builder tests, focused
catalog tests, and fresh artifact/budget measurement. No post-repair build,
test, checksum, lookup, load-time, RSS, or artifact-size result is claimed in
this implementation phase. A partial alias-shape shortfall is explicit and is
preferred over unsupported aliases under the owner series evidence rule.

## Final external verification and repaired-artifact budget evidence

External verification of the current alias-repaired implementation passed at
2026-12-31T09:05:16+01:00:

- `cargo fmt --check` passed;
- `cargo check --workspace` passed in 0.72 seconds;
- the initial catalog-builder rebuild passed and regenerated schema-5 artifacts;
- `cargo test --workspace --no-fail-fast` passed with aggregate 1,486 passed,
  0 failed, 14 ignored, and 100 filtered across 23 targets;
- the Windows `snm-fw` cross-check was correctly skipped because no firewall,
  core, or daemon source changed;
- `cargo build --release` passed in 0.68 seconds from the already-current
  external-verification build state;
- the second catalog-builder rebuild passed;
- successive-builder semantic comparison passed: complete logical row multisets
  were unchanged even though SQLite file bytes and embedded checksum values are
  artifact layout details rather than a byte reproducibility requirement;
- `.devin/check-cat07-new-entries.py` passed with exactly 600 entries (250
  Windows, 150 macOS, 200 Linux), 1,067 identifiers, 255 evidence-backed
  aliases, 600 coverage rows, and twelve frozen batches of 50;
- `.devin/check-catalog-final.sh` passed with 1,351 core entries, 3,515 core
  identifiers, 367 aliases, 1,889 coverage rows, zero normalized duplicate core
  identifiers, exact project TSV/SQLite entry/identifier/alias multisets, and
  matching embedded content checksums;
- catalog-builder tests passed 37/37;
- focused catalog tests passed 55/55 with one pre-existing ignored benchmark;
- the verification cgroup memory peak was 1,268 MiB.

The committed repaired primary artifact is 12,341,248 bytes with file SHA-256
`0d96f87defc868bfa2dd8fbd93b900cecbd13e1512eadfc723242877dcfe5b3c`, embedded
content SHA-256
`812ab49fefb9f23ddb0ea72c5217ecadb58a533afd22e921b7ac669fa38a7336`, semantic
SHA-256
`5cb76ccfe4b8bdfbae61b7d286e8526a3ed5c18c4f3249c3f3ab95b36e1d1a7c`, 15,064
entries, and 65,624 identifiers. It is far below the 22 MB budget. The repaired
CC BY-SA artifact is 114,688 bytes with file SHA-256
`760d3518e2441ef63caa383ab1ece49ba32d349c0f30169db41f05a167674760`; its logical
content is unchanged at semantic SHA-256
`98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814` for 36
entries/36 identifiers. Both artifacts shrank partly because the redundant
physical prefix index was removed; logical catalog rows were unchanged by that
index repair.

Finalize measured the repaired artifact with the same catalog-only harness
method used for the pre-repair control: the production `Catalog` API in a
debug-profile library harness, copied artifacts, fresh process per load, and
`POSIX_FADV_DONTNEED` cache invalidation. This did not compile `snm-app` or
`snm-app-ui` and was not a workspace verification rerun. The strict recorded
CAT00 lookup baseline is not reproducible on this host/measurement day, so the
meaningful budget evidence is an alternating same-method control using the
original CAT00 artifact. In eight alternating fresh loads per artifact and five
alternating lookup runs per artifact, CAT00-to-repaired-CAT07 medians changed
as follows: cold load 390.599 to 403.398 ms (+3.28%, within +10%); post-load
harness RSS 7,838 to 7,850 KiB (+0.15%); process-hit p95 40.376 to 40.025 µs;
process-miss 80.148 to 78.712 µs; exe-name-hit 16.761 to 16.574 µs;
exe-name-miss 19.260 to 19.377 µs (+0.61%); bundle-id-hit 17.109 to 17.302 µs
(+1.13%); bundle-id-miss 19.269 to 18.894 µs; domain-hit 267.605 to 253.279 µs;
and domain-miss 271.374 to 262.789 µs. Thus all measured load, RSS, and lookup
changes are within the CAT00-plus-10% envelope under the closest reproducible
same-method comparison. A supplemental immediate pre-CAT07 control was mostly
equal or faster but had a noisy process-miss sample (82.515 to 92.785 µs median
across five runs); because the authoritative CAT00 control for the same artifact
measured process-miss faster and all CAT00 comparisons are within budget, this
is recorded as measurement variability rather than hidden or treated as proof
of a regression.

This remains an adaptation, not exact after-every-batch evidence: implementation
could not rebuild app-linked artifacts inside the implementation agent and the
twelve batches were already frozen before final measurement. It is also
Linux debug catalog-only evidence, not release GUI idle CPU/wake-up validation.
Dedicated leak, CPU, security, static-analysis, and quality gates remain their
own rows.

## Boundaries

CAT07 catalog rows are advisory factual identification metadata. They are not
signatures, cryptographic identity, trust verdicts, firewall inputs,
automatic-decision inputs, or proof that software is safe or unsafe. Protected
paths are path-shape/package facts only. Homebrew, Debian, Microsoft, and
transcribed launchd evidence have the source-specific limitations above.
Windows and macOS runtime validation was not performed on this Linux host.
The row verification is compile/unit/builder/artifact plus debug catalog-harness
evidence, not release GUI runtime performance validation; idle CPU, wake-up,
whole-application RSS, leak, and security quality measurements remain the
responsibility of their dedicated quality rows.
