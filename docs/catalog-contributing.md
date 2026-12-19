# Contributing to the offline application catalog

This document is the maintenance contract for the curated application/service
catalog. The catalog is a local/offline identification database: entries explain
what a process, service, bundle, or network endpoint appears to be, but they do
not establish cryptographic identity, safety, or trust. Catalog data must never
be used as an automatic allow/block/trust decision; it never automatically
allows, blocks, or scores a program.

## Files and data model

Curated project data lives in these tab-separated files under `catalog-sources/`:

- `core-entries.tsv` — one row per program/service entry. The 13 columns are
  `kind`, `platform`, `name`, `display_name`, `summary`, `description`,
  `publisher`, `category`, `homepage_url`, `source_id`, `licence`,
  `attribution`, and `icon`.
- `core-identifiers.tsv` — identifier rows with `entry_name`, `id_type`,
  `value`, `protocol`, and `platform`.
- `core-process-aliases.tsv` — bounded process aliases with `alias`,
  `entry_name`, and `platform`.
- `coverage-names.tsv` — regression rows with `platform`, `app_name`,
  `exe_name_or_bundle_id`, and `expected_display_name`.
- `source-retrieval.tsv` — retrieval/snapshot dates for pinned inputs.

Use LF line endings and exact tab counts. Empty trailing columns are still
columns; `.gitattributes` marks catalog TSV trailing whitespace as significant
for this reason. Do not edit the generated SQLite files by hand.

Entry names are stable lowercase machine keys and must be unique after
lowercase normalization. Three legacy source keys (`com.apple.mDNSResponder`,
`NetworkManager`, and `ModemManager`) predate that convention; the builder
stores their lowercase-normalized forms, and new mixed-case names must not be
added. Project-written rows use `source_id` `SRC-PROJECT`, licence `CC0`, and
the project-curated attribution text. Homepage links must be non-empty HTTPS
URLs. Write factual
project-authored prose; do not copy vendor or wiki text, marketing claims, or
safety verdicts. Builder lint enforces a summary of at most 60 characters, a
description of at most 240 characters in one or two sentences ending in
punctuation, and rejection of token-matched forbidden words such as `safe`,
`secure`, `malware`, `recommended`, `best`, `fastest`, and similar marketing or
verdict language.

## Identifier verification standards

Never add an identifier from memory or inference alone. Acceptable evidence
includes operating-system package file lists, official installer or archive
contents, vendor/project documentation or repositories, Homebrew cask/formula
metadata, winget/Scoop manifests, real launchd/property-list inventory, and
corroborating installed-copy/version-resource observations. Record skipped
platforms and uncertain identities in the batch report instead of guessing.

Supported `id_type` values are:

- `exe_name` — executable file name. Windows rows must use the `.exe` form
  required by the builder. Executable names are lowercase-normalized by the
  builder and runtime matching on every platform.
- `exe_path` — only for operating-system-protected locations. macOS paths must
  be under `/System`, `/usr/libexec`, `/usr/sbin`, `/usr/bin`, `/sbin`, or
  `/bin`; Windows paths must be in `C:\Windows\System32`,
  `C:\Windows\SysWOW64`, or directly in `C:\Windows`. Never use `exe_path` for
  `/Applications`, user libraries, `/usr/local`, Homebrew, Program Files,
  AppData, ProgramData, or other writable locations. Windows paths normalize to
  lowercase forward-slash form; POSIX paths keep case and collapse duplicate
  slashes. A protected-path match means only “matches the protected system file
  path”; it is not signature verification.
- `bundle_id` — macOS bundle identifier. For nested helpers, identify the
  outermost `.app` (for example the outer Chrome/Electron application, not a
  nested helper bundle). Bundle-id matches remain name-only evidence because a
  program can claim another bundle identifier.
- `systemd_unit` — exact unit leaf name where the platform identity collector
  can observe it. Verify user units especially carefully; do not turn D-Bus
  names into guessed systemd units.
- `win_service` — Windows service name, matched case-insensitively.
- `launchd_label` — exact-case macOS launchd label from real plist/launchd
  evidence.
- `domain` and `domain_suffix` — service/domain intelligence rows. A suffix row
  covers the named domain and subdomains; an exact domain row does not.
- `signing_identity` — reserved for signing metadata. It is not a runtime trust
  decision and does not implement signature verification by itself.

A normalized `(id_type, value)` pair may have only one owner across the curated
core source. When a collision is found, do not silently reassign existing data:
choose the narrower verified identifier, merge genuinely identical programs into
one entry, or document why one candidate was omitted. Full-catalog non-core rows
with the same display brand are not necessarily collisions; inspect the exact
identifier type/value before deciding.

Process aliases are for real alternative process names and are capped at two per
entry. They are weaker evidence than canonical identifiers. Flatpak and Snap
package names are runtime alias candidates derived from paths and therefore use
this same alias table rather than a new identifier type.

## Matching behavior contributors must understand

Production process lookup is deliberately ordered from stronger to weaker local
evidence: user catalog overrides first in UI integration, protected executable
paths, macOS bundle identifiers, operating-system service identifiers,
canonical executable names, platform-scoped aliases/package aliases, and one
version-stripped executable-name fallback. The version fallback removes only a
trailing `[-_]?v?\d+(\.\d+)*` form, requires at least three remaining
characters, and performs only one additional lookup.

Only protected-path matches use protected-path confidence wording. Bundle,
name, alias, package, and version fallback matches all retain the exact
name-only confidence caveat: `name only; another program can imitate this name`.
Do not weaken that wording and do not describe any catalog match as verified
identity.

The catalog lookup cache remains bounded. Hot catalog SQL helpers reuse a
small fixed set of statements through rusqlite's bounded per-connection
prepared-statement cache rather than reparsing identical query shapes for every
process cache miss. New lookup paths must not run SQLite or file I/O in the UI
paint path; use the established worker/cache boundaries.

## Categories and icons

Use the existing controlled category vocabulary in `catalog-builder.rs`; unknown
or uncertain categories must be `other`, not a newly invented word. Before
choosing a category, check nearby entries and the UI glyph mapping. Categories
are informational grouping labels, not security verdicts.

The `icon` column is optional and must reference an existing `brand/<id>` in
`crates/snm-app/assets/icons/icons-manifest.tsv`. If no suitable bundled brand
icon exists, leave the field empty and use the normal category/type glyph
fallback. Do not add new icons as part of a catalog-data batch unless that is
explicitly in scope. Brand marks remain trademarks of their owners and are used
only to identify the software being run.

## Coverage regression rows

Every curated batch should add representative rows to `coverage-names.tsv` so a
rename or lookup-order regression fails tests. Include positive rows for each
platform and negative/path-sensitive rows where relevant, such as a user-folder
copy of a Windows system executable that must not match a protected System32
path. Keep expected display names exact.

The production harness is
`coverage_names_resolve_through_production_catalog_lookup`; it parses the TSV,
validates shape/duplicates/platforms/ownership, opens the checksummed bundled
catalog, and resolves rows through the same production lookup semantics used by
the application.

## Rebuild, lint, and test workflow

After finishing a coherent source batch, rebuild both catalog artifacts with:

```sh
cargo run -p snm-app --bin catalog-builder
```

The builder rewrites:

- `crates/snm-app/assets/catalog.sqlite`
- `crates/snm-app/assets/catalog-ccbysa.sqlite`
- catalog license/notice outputs derived from the pinned sources

It validates LF-only input, required columns, unique entry names, identifier
types and ownership, protected-path locations, Windows `.exe` shape, category
and text lint, HTTPS homepages, at least one primary identifier per entry,
bounded aliases, and the existence of referenced icon ids. It also writes schema
and content checksum metadata. `catalog_version` is the UTC date of the builder
run, while `source-retrieval.tsv` records the pinned input dates. Commit source
TSV changes, retrieval-date updates, and regenerated artifacts together; do not
mix hand-edited database content with builder output.

Useful focused checks are:

```sh
cargo test -p snm-app --lib coverage_names_resolve_through_production_catalog_lookup -- --nocapture --test-threads=1
cargo test -p snm-app --bin catalog-builder -- --test-threads=1
cargo test -p snm-app --lib process_lookup_cache_misses_measure_below_one_millisecond -- --ignored --nocapture --test-threads=1
cargo test -p snm-app --lib linux_metadata_worker_cache_misses_measure_below_twenty_milliseconds_per_app -- --ignored --nocapture --test-threads=1
```

The two cache-miss measurements are ignored in ordinary parallel test runs;
the final quality gate executes them serially with `--ignored`. The ordinary
workspace verification remains the authoritative gate. Current catalog budgets
are:

- cumulative catalog growth from the curated-catalog program must stay well
  under 1 MiB;
- a process lookup that misses the application-level LRU should stay under
  1 ms on the measurement host;
- application-metadata worker cache-miss reads should stay under 20 ms per app
  where the host platform makes measurement meaningful.

Timing output must be recorded honestly with host/platform context. Linux test
evidence does not validate Windows or macOS runtime behavior.

## Metadata fallback, coverage report, and privacy

When an application is absent from the catalog and has no user override, the
application may read local metadata supplied by the application itself: macOS
`Info.plist` data, Windows version resources, or Linux desktop-entry metadata.
That text is untrusted, sanitized, length-capped, labelled as unverified, and
used only as informational display/report evidence. It never changes catalog
coverage semantics, scorecard output, firewall trust, rule suggestions,
automatic allows, or default decisions.

`spacenetmon --catalog-report` and Settings → Data & storage export are local
reports of observed applications without catalog information. Paths are omitted
by default and home directories are redacted to `~` only when the user explicitly
requests path inclusion. Catalog lookup, metadata fallback, and report generation
must remain offline: no endpoint address, process name, executable path,
metadata, or report content may be uploaded or sent to a network service.
