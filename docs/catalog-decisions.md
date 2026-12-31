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

`import_catalog_file` in `crates/snm-app/src/catalog.rs` first calls
`validate_catalog_file`. Validation opens the candidate read-only, reads
`meta.schema_version`, requires the supported base and additive table/column
name shape for schema 1, 2, 3, 4, or 5, and verifies the embedded content
checksum. "Shape" here means exact table presence plus exact column-name lists
and order through `PRAGMA table_info`; it does not compare SQLite column types,
constraints, indexes, or triggers. It does not trust the version label alone:
schema 1/2 must have none of the recognized additive tables; schema 3 must
have exactly the three entry fact tables and no `domain_purpose_tags` or
`port_metadata`; schema 4 additionally requires exact `domain_purpose_tags`
and no `port_metadata`; and schema 5 additionally requires exact
`port_metadata`. The checksum covers the base entry/identifier/related rows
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
