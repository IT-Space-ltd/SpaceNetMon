# Catalog v3 decisions log

This file is the running decision log required by the catalog v3 series. Each
entry records the date, row, uncertainty, choice, and reason. It is also the
CAT00 record of the series-wide “verify first” source-code answers.

## 2026-12-30 — CAT00 — candidate boundaries

Uncertainty: the owner wording groups “Flathub and AppStream metadata” and
“Debian and Ubuntu package file lists” with `and`, so the candidate count could
be read as either grouped sources or separate platforms/projects.

Choice: treat them as separate candidates: Flathub metadata, AppStream
metadata, Homebrew cask definitions, winget manifests, Debian package file
lists, Ubuntu package file lists, and Wikidata.

Why: the licensing and redistribution evidence differs by project/platform,
and separate verdicts preserve the fixed rule without hiding a usable or
unusable source inside a group.

## 2026-12-30 — CAT00 — missing aggregate licence files

Uncertainty: the owner asked for a licence quoted from each project's own
licence file, but Flathub metadata and the Debian/Ubuntu Contents indices have
no single project licence file covering the aggregate data.

Choice: quote the closest official licensing/policy evidence, state explicitly
that no covering licence file was retrieved, and mark those candidates
`not-usable` under the fixed rule.

Why: the series rule says unclear cases must be resolved by the closest owner
rule without stopping. The fixed verdict rule already says any licence text
that cannot be retrieved, or any per-item/unclear licence, is `not-usable`.

## 2026-12-30 — CAT00 — Homebrew and winget repository coverage

Uncertainty: neither BSD-2-Clause nor MIT is a data-specific licence, while
casks/manifests are declarative factual data as well as source-like repository
files.

Choice: treat the root repository licences as covering the cask and manifest
fields. Homebrew casks are Ruby source files in the licensed repository, and
the winget licence expressly covers software and associated documentation
files in a repository whose purpose is those manifests. No description prose
will be copied even though the licence permits redistribution.

Why: this is the closest consistent reading of the fixed rule: the licence is
one of the accepted permissive licences and there is no per-item carve-out.
CAT10 remains limited to factual names, publisher, homepage, identifiers, and
categories.

## 2026-12-30 — CAT00 — Wikidata scope

Uncertainty: Wikidata has both CC0 structured data and CC-BY-SA text in other
namespaces. It is also a hosted data project rather than a single source
repository, so this review did not find one repository `LICENSE` file covering
the data exports.

Choice: use Wikidata's official licensing policy and Wikidata-hosted CC0 text
as the project's own licence evidence, and mark only structured factual data
usable under CC0. Do not import article text, descriptions, or non-CC0
namespace content.

Why: Wikidata's own licensing policy clearly separates those two data classes;
the fixed rule can be applied cleanly if the import scope is limited to the CC0
class. This is the closest reading of the owner licence-file requirement for a
service whose authoritative licence text is published as project policy rather
than as a repository file.

## 2026-12-30 — CAT00 — no share-alike source

Choice: no candidate was marked `usable-share-alike`.

Why: AppStream metadata can contain individual CC-BY-SA items, but the source
has a mixed per-item licence model, which the fixed rule classifies as
`not-usable`. Wikidata's CC0 structured data is usable without share-alike;
its CC-BY-SA unstructured text is outside the factual-field import scope.

## 2026-12-30 — CAT00 — baseline methodology adaptation

Uncertainty: the owner asked for cold load time, lookup p95, and idle RSS but
did not specify release versus debug compilation, hit versus miss lookups, or
whether idle RSS means the GUI or a catalog-only measurement.

Choice: record an explicitly labelled Linux catalog-only baseline using the
production `Catalog` API from the already compiled development library:
fresh-process/cache-invalidated load timing, hit and miss steady-state lookup
p95, and minimal-harness RSS after load plus 250 ms idle. Do not call this
release performance or GUI idle RSS.

Why: implementation-phase resource rules prohibit compiling `snm-app` or
`snm-app-ui` in the agent. The recorded method is reproducible enough for
CAT-series before/after comparisons and avoids fake precision. Exact numbers
and limitations are in `docs/catalog-source-research.md`.

## 2026-12-30 — CAT00 — 22 MB budget unit left unchanged

Uncertainty: the series budget says `catalog.sqlite` must stay under 22 MB but
does not state decimal MB versus binary MiB.

Choice: record both interpretations in the baseline and make no unit change:
the current 14,172,160-byte primary file has 7,827,840 bytes of headroom to
22,000,000 bytes and 8,896,512 bytes of headroom to 22 MiB.

Why: there is no need to resolve the unit in CAT00 because the current file is
far below both interpretations. Changing the owner budget would violate the
series rule.

## CAT00 verify-first answers

The series required these source-code answers before later catalog rows. They
are recorded here and must also be copied into the CAT00 commit/final notes.

### 1. Builder lint limits for `if_blocked` and allowed `source_type` values

In `crates/snm-app/src/bin/catalog-builder.rs`, `if_blocked` must be 1-120
characters, contain no control characters, state a factual effect rather than
advice, and avoid the forbidden verdict/marketing words `best`, `easiest`,
`fastest`, `intuitive`, `leading`, `malware`, `powerful`, `recommended`,
`revolutionary`, `safe`, `seamless`, `secure`, and `ultimate`. The lint rejects
advice phrases including `you should`, `you can`, `you may`, `if you want`,
`make sure`, `be sure`, `it is recommended`, and `we recommend`, and rejects
an imperative first word such as `use`, `enable`, `disable`, `allow`, `block`,
`review`, `check`, `try`, `avoid`, `consider`, `choose`, `add`, `remove`, or
`turn`.

The allowed fact `source_type` values are exactly `official-doc` and
`real-install`. `official-doc` references must be non-empty HTTPS URLs;
`real-install` references must use `install:<evidence-id>`. Source references
are limited to 500 characters and may not contain whitespace or control
characters.

### 2. How the 3 original `related` rows are built

Before CAT01, `add_known_relations` in the catalog builder executed one
INSERT/SELECT: entries whose names were `dnscache` or `dnscache/2` were related
to the `svchost.exe` entry with relation `hosted_by`. That created exactly
three rows because three separate main-catalog entries are named `dnscache`
(one `SRC-PROJECT` row and two `SRC-MSDOCS` rows) and all three matched the
predicate. No entry named `dnscache/2` exists in the current artifacts, so the
alternative predicate matched nothing. The CC BY-SA artifact has zero `related`
rows.

CAT01 replaced that hardcoded mechanism without changing those three rows:
`catalog-sources/core-related.tsv` now carries the curated row from `dnscache`
to `svchost.exe` with relation `hosted_by`, and the builder applies a curated
relation to every catalog row sharing the source entry name. The same file can
carry curated `uses_domains` rows, while the builder separately generates
automatic process-to-domain `uses_domains` rows under the exact-name or
first-word-plus-homepage rule documented in `docs/catalog-contributing.md`.

### 3. Exact ids and logic of catalog cards that use expected domains

There are two distinct uses:

1. Catalog evaluator cards `PB-C01` and `PB-C06` in
   `crates/snm-app/src/assistant/catalog.rs`. Both evaluate scored catalog
   items with a nonempty catalog entry and at least one expected-domain suffix.
   If the item's `host_key` exactly matches an expected suffix or matches it at
   a dot-boundary subdomain, neither card fires. If there is no match, a
   security-category entry fires `PB-C06` at Medium severity instead of the
   generic card; other entries fire `PB-C01` at Low severity. Entries with no
   expected-domain rows do not fire either card. CAT02 adds the CAT01 linked
   service suffixes as a second suppress-only negative condition only inside
   these two evaluators: exact or dot-boundary linked-service matches do not
   fire, while nonmatching links behave exactly like missing links. Linked
   suffixes never create a finding, never feed PB-T16/T17/T18 or any other
   evaluator, and never enter scoring or firewall inputs.
2. Threat evaluator suppression for scorecard-factor cards in
   `crates/snm-app/src/assistant/threats_dns_network_tls.rs`. Factor `S04`
   (new destination) maps to `PB-T16`, `S05` (new network owner) maps to
   `PB-T17`, and `S06` (new country) maps to `PB-T18`. When the item has a
   catalog entry and its `host_key` exactly or dot-boundary matches an expected
   suffix, those cards are suppressed after scoring. The suppression predicate
   also names retired duplicate `PB-T08`; current playbook metadata retires
   `PB-T08` in favor of `PB-T16`. Expected-domain evidence does not change the
   Scorecard factors or scores themselves.

### 4. Whether `unexpected_location` feeds a Scorecard factor

No. `ItemIdentity.unexpected_location` is set by the hardcoded
`mark_unexpected_location` logic in `crates/snm-app/src/identify.rs` and is
displayed in the details panel, but no `crates/snm-app/src/scorecard` factor
reads that field. The current Scorecard factor list contains no install-folder
or unexpected-location factor. Separately, schema-5 catalog install hints can
produce display-only Scorecard context lines and the Assistant catalog card
`PB-C03`, but those are not factor hits and do not alter the numeric score.
CAT08 must therefore report that expanded hardcoded unexpected-location coverage
does not change Scorecard scores unless later code deliberately wires it into a
factor; CAT08 itself must not add or reweight any factor.

### 5. Format of `coverage-names.tsv` and `import_catalog_file` validation

`catalog-sources/coverage-names.tsv` is an LF-only TSV with exact header
`platform	app_name	exe_name_or_bundle_id	expected_display_name`.
Rows have exactly four nonempty columns; blank lines are skipped. Platform must
be `any`, `linux`, `windows`, or `macos`; duplicate
`(platform, app_name, exe_or_bundle_id)` rows are rejected. The production
coverage test requires at least 40 rows, checks that each identifier exists
and is owned by the expected entry/platform, and resolves it through the
correct production lookup path. The special expected display value
`<no protected-path match>` marks protected-path negative rows and asserts
that a nonprotected path must not match.

`import_catalog_file` in `crates/snm-app/src/catalog.rs` validates before
copying through `validate_catalog_file`. Validation opens the candidate
read-only, reads `meta.schema_version`, requires the supported base and
additive table/column-name shape for schema 1, 2, 3, 4, 5, or 6, and verifies
the embedded content checksum. "Shape" here means exact table presence plus
exact column-name lists and order through `PRAGMA table_info`; it does not
compare SQLite column types, constraints, indexes, or triggers. It does not
trust the version label alone: schema 1/2 must have none of the recognized
additive tables; schema 3 must have exactly the three entry fact tables and no
`domain_purpose_tags`, `port_metadata`, or `publisher_profile`; schema 4
additionally requires exact `domain_purpose_tags` and no `port_metadata` or
`publisher_profile`; schema 5 additionally requires exact `port_metadata` and
no `publisher_profile`; and schema 6 additionally requires exact
`publisher_profile`. The checksum covers the base entry/identifier/related rows
plus the recognized additive rows for that shape; unrelated extra tables are
not part of the recognized shape or checksum calculation. Only after
validation does import copy the file byte-for-byte to the user data directory
as `imported-catalog.sqlite`; it does not mutate or migrate the source file.

## 2026-12-30 — CAT00 — no import or behavior change

Choice: no catalog source rows, generated SQLite bytes, runtime behavior, UI
text, Scorecard logic, firewall behavior, or Assistant card logic were changed
in CAT00. The only repository changes are research/decision documentation plus
the queue status notes.

Why: the row explicitly says “Import nothing in this row.” The research is a
prerequisite for CAT10 and later rows.

## 2026-12-31 — CAT04 — install-location evidence scope and counting

Choice: CAT04 uses the strict interpretation of “at least 250 entries”: the batch itself covers 254 distinct target entries, not merely rows or cumulative entries. Two of those entries (`firefox` and `git-scm`) already had non-Linux hints, so 252 entries are newly hinted and all 254 target entries receive a new Linux row.

Choice: Debian package file lists are used only as per-entry evidence citations, not as a bulk-import source. CAT00 classified Debian/Ubuntu package indices as unsuitable for bulk import licensing, while the CAT04 owner text explicitly permits “a package file list” as evidence. The reconciliation is narrow: CAT04 reviewed discrete factual executable paths in the Debian trixie main/contrib/non-free evidence, cited the public per-package file-list URL for each row, did not copy complete file lists, and did not import or redistribute the Contents/Packages indices. Generated catalog rows remain project-curated factual install-location metadata.

Choice: the 250 Debian-evidenced rows use the executable payload directory where package evidence distinguishes it from a compatibility or wrapper link. Thus rows such as Chromium, Firefox ESR, Thunderbird, Go, Bluetooth, and Xorg record `/usr/lib/...` or `/usr/libexec/...` payload folders rather than treating `/usr/bin` or `/usr/sbin` as the whole install location merely because a wrapper or symlink exists there.

Choice: all new CAT04 rows are Linux rows. Existing macOS and Windows rows are preserved but CAT04 does not claim cross-platform completion. Debian trixie paths are evidence for Debian packaging and often overlap other Linux distributions; they are not universal install truths. Four non-Debian rows use vendor install documentation for fixed Linux prefixes (`/var/ossec` or `/opt/...`). User, distribution, package-manager, and source installs can differ.

Choice: install-location hints remain explanatory catalog facts. They may feed the existing PB-C03/install-folder context presentation, but they are not protected-path identifiers, signatures, firewall inputs, Scorecard factors, automatic-decision inputs, or proof that software is safe/unsafe. Absence of a hint is not evidence of an unusual installation.

Choice: “prioritising” is implemented as evidence-first prioritisation, not a claim that every priority-category entry was exhaustively researched or can have a fixed Linux folder. The final batch contains 90 rows in the owner-prioritised categories, including 10 security and 21 remote-access rows, then uses high-confidence Linux system/application rows to reach the required count. Unhinted priority entries remain future work; absence is not evidence that no install folder exists.

Choice: CAT04 skipped 25 prioritised candidates with precise machine-readable reasons rather than stretching ambiguous package names, platform mismatches, or missing evidence into hints. Snort specifically remains skipped because the reviewed official source-install documentation uses a customizable prefix rather than one fixed install folder.

Implementation note: semantic catalog content is deterministic across the CAT04 rebuild comparison, while exact SQLite file bytes and file size can vary slightly because insertion order affects SQLite page layout. CAT04 therefore records an observed implementation size range plus semantic-hash evidence instead of treating one byte-for-byte SQLite layout as the catalog contract.

## 2026-12-31 — CAT05 — process-specific evidence threshold and conservative dual-use rule

What was unclear: CAT05 requires a sourced `background_class` for every process entry that lacked one, while the series rules also say that facts without evidence must be skipped. Many macOS and Windows internal operating-system processes have only broad vendor landing pages or catalog-curated descriptions publicly available; those pages do not name the process or establish its runtime role. It was unclear whether a bare OS-vendor homepage/root documentation URL could count as the required source.

Choice: bare OS-vendor landing pages, specifically `https://www.apple.com/` and the bare `https://learn.microsoft.com/` root, are not accepted as evidence for process-specific `background_class` or `if_blocked` behavior. CAT05 leaves those facts empty and records the entries in `docs/cat05-unpopulated.tsv` with `no-process-specific-official-evidence` rather than inventing support. Direct process/service documentation is used where it exists: freedesktop systemd manual pages for systemd entries, Microsoft Restart Manager critical-system-service documentation for the named critical Windows processes, and Microsoft Defender service/command-line documentation for the named Defender processes. This produces 311 populated new profile rows and 115 unpopulated background targets instead of nominal but unsupported full coverage.

Why: this is the closest consistent application of the owner's “each with a source” rule and the series-wide “no evidence means skip, not stop” rule. A homepage for a large operating-system vendor is official in the loose sense but does not evidence the behavior of an undocumented daemon or service. The shortfall is explicit and auditable; keeping unsupported rows would make the catalog look more complete than the evidence permits.

Choice: `dual_use` is populated only where official project/vendor documentation explicitly presents the tool as an administration, testing, security-assessment, scanning, interception, password-audit, or equivalent testing/administration tool. The mere fact that a security product, remote-access service, or network utility could be misused is not enough. CAT05 therefore adds 27 `dual_use=true` facts, all in network-tools, and leaves the other 99 CAT05 dual-use targets empty with `no-official-admin-testing-dual-use-fact`.

Why: the owner wording is permissive but narrow (“set only where an official document describes the tool as an administration or testing tool”). The catalog fact is sourced explanatory metadata, not a generic abuse-potential judgement. Empty remains no curated assertion rather than a negative verdict.

Implementation note: the macOS/Windows entries skipped by this decision remain candidates for future `real-install` or direct vendor-document evidence. CAT05 does not claim that they lack network behavior, launchd/service persistence, or dual-use potential.

## 2026-12-31 — CAT06 — Linux protected-path boundary and identifier-coverage interpretation

What was unclear: the owner requirement explicitly allows Linux rows to use “the systemd unit or the executable path”, but the pre-CAT06 catalog accepted `exe_path` only for macOS and Windows protected operating-system locations. Linux package executables are often root-owned system files, but unlike macOS SIP locations or Windows System32 they do not have one uniform operating-system integrity boundary across distributions. It was unclear whether adding any Linux path would violate the catalog's protected-path limit.

Choice: CAT06 adds a narrow Linux protected-path boundary limited to normalized absolute paths beneath `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/lib`, `/usr/games`, `/bin`, `/sbin`, `/lib`, `/lib64`, and `/libexec`. It rejects `/usr/local`, `/opt`, snap, Flatpak, user, portable, temporary, relative, control-character, and traversal paths. The allowed set is intended to cover root-owned distribution/system executable payload locations, not every place a vendor or user can install software. The runtime host gate is explicit, so FreeBSD and other non-Linux Unix-like platforms do not inherit Linux package-path evidence.

Why: this is the smallest consistent implementation of the owner-approved Linux path evidence without turning `exe_path` into a vendor-installation convenience identifier. It reuses the existing protected-path precedence/confidence shape while keeping writable or user-controlled locations outside the boundary. The rule is shape/package evidence only: it is not signature verification, not cryptographic identity, not a trust decision, and not proof that software is safe or unsafe. Debian trixie package file-list rows are per-entry evidence citations rather than universal Linux truths or bulk imports; three accepted amd64 rows are explicitly architecture-specific `/usr/lib/x86_64-linux-gnu` paths.

Choice: CAT06 does not use interpreter-launched script front ends or symlinked script entry points as Linux protected-path identifiers. Actual Debian payload inspection is required to distinguish regular native executable members from compatibility wrappers. Where inspection identifies a native payload inside the boundary, the payload path is used instead (Epiphany and GNOME session); where no such protected native path or systemd unit is evidenced (GNOME Maps and DNF), the target remains skipped. The same interpretation is recorded for the otherwise plausible single-identifier Linux front ends of Gradle, Maven, npm, Lutris, and Yarn. This conservative boundary avoids presenting argv/interpreter-shaped script attribution as the same kind of executable-image path evidence as a native binary.

Choice: CAT06 treats “single identifier” using the runtime catalog identifier inventory, where process aliases are represented as `process_alias` rows. The strict explicit-platform macOS target interpretation still does not count a platform-`any` executable name as an explicit macOS evidence row. However, when artifact inspection proves that a macOS `CFBundleExecutable` normalizes to an already present executable-name key for the same entry, CAT06 records `already-represented-by-normalized-exe-name` instead of duplicating the normalized `(id_type, value)` key. The builder's collision rule remains platform-independent and is not weakened. If the same normalized executable belongs to a different catalog entry, the candidate is omitted and recorded as a collision outcome.

Why: duplicating the same normalized key under a platform label would add no distinct ownership information and would make coverage statistics misleading. At the same time, treating every platform-`any` row as proof of macOS behavior would hide cases where a cross-platform entry uses a different macOS application process. The explicit evidence/structural-representation split keeps both limitations auditable.

Choice: macOS application evidence uses inspectable outer `.app` manifests from vendor artifacts located through pinned Homebrew cask metadata. Installer-only plists, wrong white-label artifacts, generic wrapper/launcher executables, and outer applications that do not evidence a daemon entry are excluded. Rows whose cask has no pinned artifact hash are marked `no-pinned-hash` with the observed artifact SHA-256 rather than being presented as immutable pinned evidence.

Implementation note: CAT06 leaves unresolved target gaps in `docs/cat06-skipped.tsv` with machine-readable reasons. Those are bounded evidence outcomes, not negative security verdicts or proof that no identifier exists. Enabling exact Linux protected-path matches can change existing Scorecard identification/factor outcomes and downstream deterministic Assistant fact/suggestion ordering through the pre-existing protected-path confidence path; CAT06 does not add or modify any Scorecard factor definition, weight, approved card/text, firewall rule, or enforcement behavior.

## 2026-12-31 — CAT07 — alias bound, evidence scope, and new-entry interpretation

What was unclear: CAT07 requires 600 new entries and says each entry must have identifiers, aliases, and a coverage row. The pre-existing builder allowed at most 256 total process aliases and the catalog already had 112 aliases, so even the evidence-repaired CAT07 total of 367 aliases could not be represented without changing that total bound. Separately, exact evidence for a distinct process alias does not exist for every otherwise evidenced new entry. The series rules also say the builder lint stays unchanged, unevidenced facts are skipped rather than guessed, and data edits belong in `catalog-sources/`; the exact requirements therefore conflicted.

Choice: CAT07 treats the total table-size constant as a resource bound rather than the project-authored text/category lint, and raises only that explicit bound to 1024 rows. The per-entry maximum remains two, duplicate aliases remain rejected, platform validation remains unchanged, and a regression test proves that row 1025 is rejected. This is the smallest adaptation that makes the evidence-supported batch shape representable while keeping the table bounded. It is not an unbounded alias table and not a change to summary/description/category/homepage lint.

What was unclear: the Windows default-order candidate classes are already substantially represented in the existing catalog (Microsoft 365/Teams, game launchers, PC-maker utilities, cloud/chat/remote-access clients, developer tools, and update/delivery processes). Exact evidence for hundreds of additional third-party Windows components was not available within one autonomous batch, while the pinned Microsoft service tables contain exact service names not represented in the curated core source.

Choice: CAT07 uses 250 exact Microsoft-documented Windows service rows as the closest evidence-first implementation of the Windows target. This is an adaptation of the default order, not a claim that every priority class was exhausted. Service names are added only when the Microsoft tables print them; no executable path or service-host identity is inferred. Most of these service identifiers were already present in generated `SRC-MSDOCS` entries, so CAT07 adds curated project entries, evidence, coverage, and aliases only where process-name evidence exists for identities that often already had legacy generated rows; it does not claim that all 250 identities were absent from the complete pre-CAT07 catalog.

Rejected initial choice: the first implementation used lowercase Windows service-name aliases to satisfy the owner-required per-entry alias shape. That was not evidence that any service has a same-named executable image; many services run inside service-host processes or service DLLs. Finalize review correctly rejected those rows, and the repair removes all 250 Windows service-form aliases rather than relabelling them. The authoritative strong identifier remains the `win_service` row.

Choice: Apple launchd rows use a pinned transcribed system inventory because no real macOS inventory exists on this Linux implementation host. The evidence is recorded as system inventory with exact commit and file hash, and the entries explicitly say availability varies by macOS version/configuration. CAT07 does not present those rows as current macOS runtime validation. Third-party macOS rows use pinned Homebrew cask metadata only where the metadata itself names a reverse-DNS quit/launchctl identity or binary executable; no bundle id is guessed from an application or token name. Because factual cask metadata is redistributed, the pinned Homebrew BSD-2-Clause license is copied into the catalog license payload and the relevant entries carry Homebrew factual-metadata attribution.

Choice: Linux rows reuse the narrow CAT04/CAT06 package-file-list interpretation. Debian trixie amd64 Contents rows are discrete evidence citations for executable paths/units, not bulk redistribution of the index and not universal Linux install truth. Generic executable names (`master`, `imap`, `pop3`, and `kadmind`) are omitted as global `exe_name` rows and logged; protected paths or units remain. `xinetd` replaces the initially considered `containerd-shim-runc-v2` component because that exact shim was already an alias of the existing `containerd` entry.

Repair decision after the first external verification failure: the failure was not corrected by changing coverage expectations. The Microsoft Server importer removed a heading parenthetical only when its casing exactly matched the service-name field; the documented `AppXSvc`/`AppXSVC` case difference therefore left `(AppXSVC)` in the legacy display name. The importer now removes the heading's own parenthetical when it is ASCII-case-insensitively the documented service name, while unrelated acronyms such as `(RPC)` remain display text. A builder regression covers both cases.

Repair decision: the production coverage test previously chose the lookup family from every catalog owner matching a string. Unrelated Windows `dnscache` service rows could therefore make the Linux djbdns executable coverage row use `win_service` lookup. The test now chooses the lookup family only from identifier rows owned by the coverage row's entry and compatible platform; ownership, production lookup, confidence, and exact display assertions are unchanged. This corrects a cross-platform false positive rather than weakening the gate.

Repair decision: the first post-rebuild artifact was below the owner-series 22 MB budget but exceeded the older cumulative `check-catalog-final.sh` one-MiB growth measurement. Rather than weakening or raising that gate, or deleting required entries, the builder no longer creates the redundant `idx_identifier_type_value` prefix index. SQLite uses the leftmost `(id_type, value)` prefix of the retained `(id_type, value, protocol)` index for both query shapes, so logical catalog rows, schema version, validation, lint, and content-checksum inputs are unchanged while the physical artifact becomes smaller. A scratch-copy measurement after dropping and vacuuming that index was 12,062,720 bytes; final builder output and lookup evidence remain external-verification evidence.

Implementation note: CAT07 does not change Scorecard factors or weights, approved cards or golden files, firewall behavior, enforcement, network code, or user-facing help/status text. External verification must rebuild the generated catalog because implementation-phase compilation of the app-linked catalog builder is forbidden; implementation documentation intentionally avoids unmeasured post-rebuild size/performance claims.

Finalize review decision — process-alias evidence is substantive, not a documentation-only caveat: `process_alias` source rows are imported into the runtime identifier table and are real process lookup matches. They are lower in lookup order than canonical executable identifiers, but they still produce the same name-only catalog match, can influence catalog presence in Scorecard context, and annotate firewall/catalog UI identity. The evidence-first rule therefore cannot be satisfied merely by relabelling unsupported aliases as low-priority hints. Of the 600 additive rows, only 170 repeat an owned evidenced executable-name spelling; 85 are lowercase punctuation/normalization variants even though the entry also has an exact executable-name identifier, 250 Windows service alias rows are service-name forms with no same-named executable-image evidence, and 95 are canonical/normalized forms for entries without an owned executable-name identifier. The contradiction is sharpest for `master`, `imap`, and `pop3`: those names were deliberately omitted as strong `exe_name` rows because they are generic or ambiguous, yet adding them as process aliases preserves the same otherwise-unmatched false-positive attribution path. Closest-rule resolution must favour evidence and false-positive avoidance over the nominal 600-entry shape. Implementation must replace aliases with evidence-backed process names (an exact already-evidenced executable spelling is acceptable where the owner-required row shape leaves no distinct alias), obtain real evidence for a distinct alias, or skip the affected entry/accept a shortfall; unsupported compressed display forms and generic ambiguous names must not remain. This requires data/frozen-batch/source/report updates, catalog rebuild, and fresh external verification, so finalize cannot mark the row done.

Implementation repair decision: the closest evidence-first resolution keeps the independently evidenced entries but skips the unevidenced alias facts. The series rule says an entry, identifier, or fact without evidence is left out; it does not say that an otherwise evidenced service/bundle/path entry must be deleted solely because a separate process-alias fact cannot be evidenced, and deleting those entries would discard exact `win_service`, bundle/launchd, protected-path, and systemd identification evidence. The repair therefore replaces the 85 punctuation/normalization variants with exact lowercase owned executable spellings, keeps the 170 rows that already used exact owned executable spellings, and removes all 345 aliases for entries without owned executable-name evidence. Every remaining CAT07 alias is consequently redundant with a strong executable identifier; that redundancy is accepted only because the owner-required alias shape leaves no distinct evidenced alias. The 345 omitted facts are explicit `partial` target outcomes and `process-alias` skip rows: 250 `service-name-not-process-evidence`, 91 `no-evidenced-process-alias`, and four `generic-or-ambiguous-name` rows. This is an evidence-first partial alias-shape shortfall, not an unsupported claim that all 600 entries have aliases, and it requires fresh builder/external verification before completion.

Finalize uncertainty decision — pre-repair budget evidence: the owner series states the recorded CAT00 baseline plus 10% as the budget and asks for checks after every batch. Implementation could not execute the app-linked catalog builder inside its phase, so exact per-batch rebuild measurements were not available; the closest adaptation is external final-artifact verification plus finalize same-method controls, recorded rather than hidden. Direct comparison with the old recorded CAT00 lookup numbers is not methodologically valid on the finalize host: when the original 14,172,160-byte CAT00 artifact itself was extracted from commit `ae2a0be` and remeasured in the same debug harness, it produced process-hit median p95 39.739 µs, process-miss 77.947 µs, exe-name-hit 16.707 µs, exe-name-miss 19.127 µs, bundle-id-hit 15.962 µs, bundle-id-miss 19.061 µs, domain-hit 255.548 µs, and domain-miss 270.605 µs — far above several of its originally recorded baseline values. In that alternating original-CAT00/final-CAT07 control, the pre-repair CAT07 artifact was not worse than the original artifact beyond noise: process hit 38.816 µs, process miss 77.787 µs, exe-name hit 16.567 µs, exe-name miss 18.984 µs, bundle-id hit 16.308 µs (+2.17%), bundle-id miss 19.505 µs (+2.33%), domain hit 252.137 µs, and domain miss 265.125 µs; cold-load median increased from 387.419 to 402.714 ms (+3.95%, inside +10%), post-load harness RSS median changed from 7,876 to 7,888 KiB (+0.15%), and RSS increase across load fell slightly. A separate immediate pre-CAT07/final control also measured every pre-repair CAT07 lookup p95 faster than pre-CAT07. The primary file shrank from 14,286,848 to 12,410,880 bytes. This is evidence of no CAT07-caused regression for the superseded 600-alias artifact under the closest comparable methodology, not a rewrite of the strict recorded budget, exact per-batch evidence, current alias-repaired-artifact measurement, or release GUI idle CPU/wake-up validation. Dedicated leak/CPU/resource gates remain later quality rows.


Finalize verification decision — repaired-artifact budget evidence: after the alias repair was externally rebuilt and verified, finalize measured the current artifact with the same debug catalog-only harness and alternating original-CAT00 control rather than rerunning workspace verification. The repaired artifact is 12,341,248 bytes, below the 22 MB budget. CAT00-to-CAT07 medians were cold load 390.599 to 403.398 ms (+3.28%), post-load harness RSS 7,838 to 7,850 KiB (+0.15%), process-hit p95 40.376 to 40.025 µs, process-miss 80.148 to 78.712 µs, exe-name-hit 16.761 to 16.574 µs, exe-name-miss 19.260 to 19.377 µs (+0.61%), bundle-id-hit 17.109 to 17.302 µs (+1.13%), bundle-id-miss 19.269 to 18.894 µs, domain-hit 267.605 to 253.279 µs, and domain-miss 271.374 to 262.789 µs; all are inside the CAT00-plus-10% envelope under the closest reproducible methodology. This is not exact after-every-batch evidence or release GUI idle validation. A supplemental immediate pre-CAT07 control was mostly equal/faster but produced one noisy slower process-miss median; it is retained as measurement context in `docs/catalog-cat07-new-entries-report.md` rather than treated as a budget failure because the authoritative same-method CAT00 comparison passes.
## 2026-12-31 — CAT08 — expected-location scope, evidence, and scoring boundary

What was unclear: “the system daemons the catalog already has as `systemd_unit` or `exe_path` entries” can be read as every catalog row with one of those identifier types. After CAT07 that would include hundreds of ordinary applications, third-party endpoint agents, servers, monitoring tools, and user-session helpers rather than only operating-system/service daemons. Applying the broad reading to a hardcoded impersonation warning would create many low-value name collisions and require evidence decisions far outside the owner examples.

Choice: CAT08 uses the narrower closest-rule interpretation: Linux coverage is for operating-system or system-service daemons already represented by curated catalog `systemd_unit` or `exe_path` evidence and whose executable image name is evidenced, including every owner example and adjacent core platform services; service-only rows are not inventively mapped to process names. Third-party security agents, application servers, ordinary applications, user-session helpers, and CAT07 bulk security/monitoring entries are not added merely because they have a service or path identifier. macOS coverage is the owner-listed Apple network-reaching background daemon set plus `sshd`, which the pre-CAT08 non-Windows fallback already covered; broader Apple daemon expansion remains future evidence work rather than guessed scope. FreeBSD uses the corresponding small base/ports daemon set because systemd/NetworkManager/polkit-style Linux services are not FreeBSD platform services. This scope decision is a conservative implementation of the protection rule, not a claim that unlisted daemons are unimportant.

The runtime check remains hardcoded in `identify.rs` and does not read catalog `entry_location_hints`; those hints remain descriptive metadata. The platform-keyed rule table stores process names plus allowed path prefixes. Windows entries preserve the pre-CAT08 groups and exact Explorer executable paths. Linux allows the owner-specified `/usr/`, `/lib/`, `/lib64/`, `/sbin/`, `/bin/`, `/nix/store/`, `/run/current-system/`, `/gnu/store/`, `/snap/`, and `/var/lib/flatpak/` prefixes. macOS allows `/System/`, `/usr/libexec/`, `/usr/sbin/`, `/usr/bin/`, `/sbin/`, `/bin/`, and `/Library/Apple/`, deliberately not `/usr/local/`. FreeBSD allows `/usr/`, `/sbin/`, `/bin/`, and `/libexec/`.

Linux install-path verification used discrete Debian trixie amd64 package file-list pages on 2026-12-31. These are factual path evidence citations only, not bulk redistribution or universal every-distribution install truth:

| Process | Verified Debian path | Evidence |
|---|---|---|
| `accounts-daemon` | `/usr/libexec/accounts-daemon` | <https://packages.debian.org/trixie/amd64/accountsservice/filelist> |
| `avahi-daemon` | `/usr/sbin/avahi-daemon` | <https://packages.debian.org/trixie/amd64/avahi-daemon/filelist> |
| `bluetoothd` | `/usr/libexec/bluetooth/bluetoothd` | <https://packages.debian.org/trixie/amd64/bluez/filelist> |
| `chronyd` | `/usr/sbin/chronyd` | <https://packages.debian.org/trixie/amd64/chrony/filelist> |
| `cron` | `/usr/sbin/cron` | <https://packages.debian.org/trixie/amd64/cron/filelist> |
| `cups-browsed` | `/usr/sbin/cups-browsed` | <https://packages.debian.org/trixie/amd64/cups-browsed/filelist> |
| `cupsd` | `/usr/sbin/cupsd` | <https://packages.debian.org/trixie/amd64/cups-daemon/filelist> |
| `dbus-daemon` | `/usr/bin/dbus-daemon` | <https://packages.debian.org/trixie/amd64/dbus-daemon/filelist> |
| `dnsmasq` | `/usr/sbin/dnsmasq` | <https://packages.debian.org/trixie/amd64/dnsmasq-base/filelist> |
| `fwupd` | `/usr/libexec/fwupd/fwupd` | <https://packages.debian.org/trixie/amd64/fwupd/filelist> |
| `ModemManager` | `/usr/sbin/ModemManager` | <https://packages.debian.org/trixie/amd64/modemmanager/filelist> |
| `NetworkManager` | `/usr/sbin/NetworkManager` | <https://packages.debian.org/trixie/amd64/network-manager/filelist> |
| `packagekitd` | `/usr/libexec/packagekitd` | <https://packages.debian.org/trixie/amd64/packagekit/filelist> |
| `polkitd` | `/usr/lib/polkit-1/polkitd` | <https://packages.debian.org/trixie/amd64/polkitd/filelist> |
| `rsyslogd` | `/usr/sbin/rsyslogd` | <https://packages.debian.org/trixie/amd64/rsyslog/filelist> |
| `snapd` | `/usr/lib/snapd/snapd` | <https://packages.debian.org/trixie/amd64/snapd/filelist> |
| `sshd` | `/usr/sbin/sshd` | <https://packages.debian.org/trixie/amd64/openssh-server/filelist> |
| `systemd` | `/usr/lib/systemd/systemd` | <https://packages.debian.org/trixie/amd64/systemd/filelist> |
| `systemd-journald` | `/usr/lib/systemd/systemd-journald` | <https://packages.debian.org/trixie/amd64/systemd/filelist> |
| `systemd-logind` | `/usr/lib/systemd/systemd-logind` | <https://packages.debian.org/trixie/amd64/systemd/filelist> |
| `systemd-networkd` | `/usr/lib/systemd/systemd-networkd` | <https://packages.debian.org/trixie/amd64/systemd/filelist> |
| `systemd-resolved` | `/usr/lib/systemd/systemd-resolved` | <https://packages.debian.org/trixie/amd64/systemd-resolved/filelist> |
| `systemd-timesyncd` | `/usr/lib/systemd/systemd-timesyncd` | <https://packages.debian.org/trixie/amd64/systemd-timesyncd/filelist> |
| `systemd-udevd` | `/usr/lib/systemd/systemd-udevd` | <https://packages.debian.org/trixie/amd64/udev/filelist> |
| `udisksd` | `/usr/libexec/udisks2/udisksd` | <https://packages.debian.org/trixie/amd64/udisks2/filelist> |
| `upowerd` | `/usr/libexec/upowerd` | <https://packages.debian.org/trixie/amd64/upower/filelist> |
| `wpa_supplicant` | `/usr/sbin/wpa_supplicant` | <https://packages.debian.org/trixie/amd64/wpasupplicant/filelist> |

macOS verification used the pinned transcribed launchd inventory already recorded for catalog evidence at <https://raw.githubusercontent.com/deosai/macos-security-and-privacy/ec336d9e0ebfdee7cd982ad9cdf6b3605b71cb75/16A323_launchd.csv> (pinned CSV SHA-256 `f4fe70499e70c26da15bfd15955984081d1068960aa7aa1c31e94c2cf614ee87`) for 14 of the 15 owner-listed names. That inventory is historical macOS evidence, not current-runtime validation. `rapportd` is absent from that old inventory because it became active later; it is verified by the Apple-shipped manual-page mirror at <https://keith.github.io/xcode-man-pages/rapportd.8.html>, which records `/usr/libexec/rapportd`, and by the macOS executable inventory at <https://geocam.cloud/cheatsheets/macos-bin-reference.html>. The exact normal paths asserted in focused tests are `/usr/sbin/mDNSResponder`, `/usr/libexec/configd`, `/usr/libexec/rapportd`, `/usr/libexec/sharingd`, `/System/Library/PrivateFrameworks/ApplePushService.framework/apsd`, `/usr/libexec/trustd`, `/usr/libexec/nsurlsessiond`, `/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd`, `/usr/libexec/symptomsd`, `/usr/libexec/networkserviceproxy`, `/usr/sbin/netbiosd`, `/usr/libexec/airportd`, `/usr/libexec/locationd`, `/usr/libexec/syspolicyd`, and `/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated`. `sshd` uses `/usr/sbin/sshd`; the current macOS executable inventory identifies it as the OpenSSH server, while the pinned launchd inventory records the Apple `ssh.plist` job and its keygen wrapper.

FreeBSD rows cover `avahi-daemon`, `chronyd`, `cron`, `cupsd`, `dbus-daemon`, `dhclient`, `nfsd`, `rpcbind`, `rsyslogd`, `sshd`, `syslogd`, and `wpa_supplicant`. They use the owner-specified broad system/ports prefixes; this is compile/test evidence only and not FreeBSD runtime validation.

Scoring impact verification: `unexpected_location` does not feed a Scorecard factor directly. The field is produced in `identify.rs` and rendered by the details panel; `scorecard/context.rs` and `scorecard/factors.rs` have no unexpected-location input, and CAT08 extends the existing catalog-additive boundary regression to scan for that spelling. Therefore CAT08 changes only whether the existing warning appears for the newly covered names outside their expected folders; it does not change numeric Scorecard scores through this flag. Existing factor S12 can still score any application independently when its executable path is in a temporary or download folder, including a fake `/tmp` path, but that is pre-existing path evidence rather than a CAT08 `unexpected_location` effect. No Scorecard factor was added or reweighted, no golden file changed, and no existing assertion was loosened.

No catalog source row or generated SQLite artifact changed. No new user-facing help/status string was needed because the pre-existing details warning already says that an executable is not in the usual operating-system location. Implementation-phase compile/test execution was deferred to external verification under the task-loop memory rules.

External verification result (2026-12-31T09:59:15+01:00): PASS. `cargo fmt --check` passed, `cargo check --workspace` passed in 7.93s, workspace tests passed with an aggregate 1494 passed/0 failed/14 ignored/100 filtered across 23 targets, the Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed, the release build passed in 7m45s, all 15 focused identify tests passed, the Scorecard no-input boundary test passed, and cgroup memory peak was 2227 MiB. These results are Linux compile/unit evidence only; Windows/macOS/FreeBSD runtime behavior remains unvalidated, and static-analysis, leak/CPU, security, and final quality gates remain dedicated rows rather than CAT08 evidence.

## 2026-12-31 — CAT09 — publisher profile normalization, evidence, and display boundary

What was unclear: the owner rule says to strip punctuation but does not define a Unicode punctuation database or say how `publisher_key` and `canonical_name` must relate. The implementation uses deterministic Unicode punctuation removal plus Unicode lowercase/whitespace handling, implemented as a small local Unicode 15 punctuation range table so no Unicode-category dependency is needed. Punctuation is deleted rather than replaced with spaces, so `AT&T` normalizes to `att` and `s.r.o.` normalizes to `sro`; whitespace alone separates words. Unicode letters and digits are retained. This is catalog lookup normalization only, not legal identity resolution.

`canonical_name` is constrained to normalize back to the row's `publisher_key`. That keeps one canonical publisher form per key and prevents opaque aliases from entering the table through the display-name field. Trailing legal-form words are dropped repeatedly only from the end; internal words such as `corporation` in `Corporation for Digital Scholarship` remain significant. A profile carries exactly one documented network suffix and purpose because the owner schema has one `domain_suffix`/`purpose` pair; additional publisher endpoints remain future rows or future schema/evidence work rather than being compressed into this row.

The 84 initial rows use HTTPS official vendor/project documentation already used or reviewed for catalog network-endpoint evidence. Rows record factual publisher/homepage/endpoint metadata only. A profile is not a trust verdict, does not prove package or code-signing identity, and must not become firewall input, Scorecard input, or automatic allow/block evidence.

CAT09 display is intentionally out of scope. No UI, help, status, Assistant card, or user-facing string was added; `Catalog::publisher_profile_for` is read-side catalog plumbing for later deterministic review use. Legacy schema-1 through schema-5 catalogs expose an empty compatibility view and remain readable without migration, while exact schema-6 files include publisher rows in the embedded content checksum. Implementation-phase compile/test execution was deferred to external verification under the task-loop memory rules.

External verification result (2026-12-31T10:54:41+01:00): PASS. `cargo fmt --check` passed, `cargo check --workspace` passed in 9.28s, workspace tests passed with an aggregate 1501 passed/0 failed/14 ignored/100 filtered across 23 targets, the Windows `snm-fw` cross-check passed in 1.81s, the release build passed in 9m31s, repeated catalog-builder runs produced unchanged semantic row multisets, the CAT09 and cumulative catalog gates passed exactly, and focused normalization/builder/catalog/boundary tests passed. The committed artifact hashes and exact counts are in `docs/catalog-cat09-publisher-profiles-report.md`. These results are Linux compile/unit/builder/artifact evidence plus Windows compile-only evidence; Windows/macOS/FreeBSD runtime behavior remains unvalidated, and static-analysis, leak/CPU, security, and final quality gates remain dedicated rows rather than CAT09 evidence.

## 2026-12-31 — CAT10 — usable-source bulk import evidence, provenance identifiers, and zero-row outcomes

What was unclear: the owner says to import CAT00 `usable` sources, but the three usable source families do not provide the same kinds of facts. Homebrew cask metadata has useful names, homepages, bundle identifiers, and launchd labels but no authoritative publisher field; Wikidata has CC0 software statements but sparse publisher coverage and no installed executable/service identifier evidence; winget manifests have publishers and package metadata but `Commands` are install aliases rather than proof of process image names. The owner also mandates a publisher-bearing description template and series coverage/evidence rows, so importing attractive metadata without those facts would make the catalog less evidence-honest.

Choice: CAT10 implements the first bulk slice from `microsoft/winget-pkgs` only, as one deterministic 45-row Windows batch. Accepted executable identifiers are limited to explicit portable evidence: `NestedInstallerFiles.RelativeFilePath` values naming `.exe` payloads or portable `InstallerUrl` leaf names that are themselves `.exe` artifacts. Winget Commands alone are not runtime evidence. They may inform the internal machine key or corroborate a package, but they are never imported as `exe_name` facts by themselves. Architecture/version-specific executable names are preserved only when explicit in the manifest. Tags are not copied as prose; category assignment is a conservative fixed-vocabulary mapping reviewed per batch, with unresolved cases left out or mapped conservatively rather than invented.

Choice: Homebrew cask bulk import is zero rows in CAT10. The cask schema has no authoritative publisher fact, while the owner-fixed template is `{name} is {category} software published by {publisher}`. Publisher must not be inferred from a domain, GitHub organization, cask token, or display name. Many otherwise usable cask identities are also already hand-written CAT07 `SRC-PROJECT` rows. This is a no-evidence skip outcome, not a claim that Homebrew metadata is unusable for future curated rows if independent factual publisher evidence is accepted.

Choice: Wikidata direct bulk import is zero rows in CAT10. CC0 structured statements can supply names, developers/publishers, and official websites, but they do not evidence installed runtime executable, service, bundle, or launchd identifiers. Hostname or homepage matching produced false-positive identity joins in probing and is not used. Developer and publisher statements are not conflated, and Wikidata descriptions/article text remain outside the CC0 structured-data boundary. Wikidata therefore does not supply publisher enrichment or standalone rows in this batch.

Choice: `winget_package` rows are provenance identifiers, not runtime identifiers. They make each imported row traceable to the exact factual package record and support source-level collision detection, but production lookup code must not query `winget_package` as a process, domain, service, bundle, or path identity. Runtime identification uses only explicit `.exe` facts. This avoids treating package-manager names as evidence of an installed process image.

Choice: bulk input lives in separate `catalog-sources/bulk-import-entries.tsv` and `catalog-sources/bulk-import-identifiers.tsv` files rather than being mixed into hand-written `core-entries.tsv`. The builder generates the summary and exact owner-fixed description template internally so source descriptions cannot enter the catalog. Hand-written `SRC-PROJECT` entries always win: the builder skips and reports a bulk row when the project core already owns the machine name, normalized display identity, or runtime identifier. Duplicates reviewed during candidate selection are logged in `docs/cat10-winget-skipped.tsv`. Unknown future collisions are not merged into project rows.

Choice: one 45-row batch is the coherent CAT10 slice. The series rule calls for 40-50-entry batches; this batch is complete and frozen, while additional eligible winget candidates are logged as lower-priority batch-cap remainders rather than imported merely to increase volume. Candidates with missing publisher/HTTPS homepage, no explicit executable evidence, excluded/ambiguous scope, or hand-written duplicates are explicit skips. No `usable-share-alike` source qualified in CAT00, so `catalog-ccbysa.sqlite` remains logically unchanged.

Why: this applies the evidence-first rule to the bulk row without weakening the hand-written catalog. It imports only facts the source actually states, keeps provenance distinct from runtime identity, avoids license/text copying problems through generated project-authored text, and leaves auditable zero-row outcomes where a nominally usable source lacks the facts required by the owner template and catalog coverage rules.

Implementation note: implementation-phase compile/test execution is deferred under the task-loop memory rules. External verification owns catalog rebuilds, semantic comparison, artifact totals/hash evidence, builder/catalog tests, and decision-boundary tests. CAT10 does not add UI/help/status text, Scorecard factors or weights, Assistant cards, firewall behavior, threads, polling, network access, or enforcement behavior.

Finalize uncertainty decision — budget evidence: the series asks for load/lookup/RSS checks after every batch, but the single CAT10 batch was frozen before the implementation agent could run the app-linked catalog builder. The closest honest adaptation is the final-artifact same-method control now recorded in `docs/catalog-cat10-bulk-import-report.md`: a debug catalog-only harness alternating the original CAT00 artifact and the CAT10 artifact, fresh process loads, cache invalidation, and no compilation of `snm-app` or `snm-app-ui`. Cold-load median increased 3.61% and post-load harness RSS decreased 0.17%; every lookup p95 stayed within the CAT00-plus-10% envelope (the only increase was process miss +1.51%). This is final Linux debug catalog-only evidence, not exact after-every-batch evidence or release GUI idle CPU/wake-up validation. The primary file also shrank because SQLite page layout/packing changed during rebuild; that byte-size decrease is not evidence of removed logical rows.

## 2026-12-31 — CAT11 — standalone primary catalog asset and checksum roles

Choice: GitHub release automation publishes only the primary offline catalog as
`catalog-<version-date>.sqlite`, with a separate `catalog-<version-date>.sqlite.sha256`
download-integrity file. The CC BY-SA catalog remains a separately licensed bundled
catalog and is not replaced by the primary-catalog import path.

Why: the owner requirement names one importable catalog asset, and the existing
**Import offline catalog** control imports the replacement primary catalog. The
sidecar checksum verifies that the downloaded bytes were not corrupted in transit;
it is separate from, and not a substitute for, the embedded content checksum that
`validate_catalog_file` verifies before import. Catalog freshness maintenance is a
quarterly documented rebuild/gate/version-date checklist rather than an automatic
network update path.
