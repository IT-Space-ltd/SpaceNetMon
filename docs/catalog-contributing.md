# Contributing to the offline application catalog

This document is the maintenance contract for the curated application/service
catalog. The catalog is a local/offline identification database: entries explain
what a process, service, bundle, or network endpoint appears to be, but they do
not establish cryptographic identity, safety, or trust. Catalog data must never
be used as an automatic allow/block/trust decision; it does not itself decide
or treat a program as safe or unsafe. The pre-existing generic catalog identity
lookup can supply advisory identity-confidence evidence to the Scorecard, but
that evidence is not a product exception, automatic decision, or firewall state
change.

## Files and data model

Curated project data lives in these tab-separated files under `catalog-sources/`:

- `core-entries.tsv` — one row per program/service entry. The 13 columns are
  `kind`, `platform`, `name`, `display_name`, `summary`, `description`,
  `publisher`, `category`, `homepage_url`, `source_id`, `licence`,
  `attribution`, and `icon`.
- `core-identifiers.tsv` — identifier rows with `entry_name`, `id_type`,
  `value`, `protocol`, and `platform`.
- `core-process-aliases.tsv` — bounded process aliases with `alias`,
  `entry_name`, and `platform`. The table is capped at 1,024 rows and at
  two aliases per entry. Aliases are lowercase-normalized process names with
  the same evidence burden as executable identifiers. They are normally
  distinct alternate process names; repeating an exact already-evidenced
  executable spelling is exceptional and acceptable only when an owner-required
  batch shape leaves no distinct evidenced alias. Unsupported normalized,
  compressed, service-name, or generic ambiguous forms must be omitted rather
  than guessed. They are not signatures or proof of executable-path identity.
- `core-related.tsv` — curated base-catalog relation rows with `entry_name`,
  `relation`, and `related_entry_name`.
- `core-expected-domains.tsv` — schema-3 additive expected-domain facts with
  `entry_name`, `domain_suffix`, `purpose`, `source_type`, and `source_ref`.
- `core-location-hints.tsv` — schema-3 additive install-location facts with
  `entry_name`, `os`, `install_folder`, `source_type`, and `source_ref`.
- `core-entry-profile.tsv` — schema-3 additive per-entry profile facts with
  optional sourced `if_blocked`, `background_class`, and `dual_use` columns.
- `domain-purpose-tags.tsv` — schema-4 additive global domain-purpose facts
  with `domain_suffix`, `purpose`, `source_type`, and `source_ref`.
- `port-metadata.tsv` — schema-5 additive global port/service facts with
  `port`, `protocols`, `purpose`, `cleartext`, `usually_internal`, `note`,
  `source_type`, and `source_ref`.
- `publisher-profile.tsv` — schema-6 additive global publisher facts with
  `publisher_key`, `canonical_name`, `homepage_url`, `domain_suffix`, `purpose`,
  `source_type`, and `source_ref`.
- `coverage-names.tsv` — regression rows with `platform`, `app_name`,
  `exe_name_or_bundle_id`, and `expected_display_name`. The third column keeps
  its legacy name but may contain a process, bundle, service, launchd, or
  protected-path identifier accepted by the production coverage lookup.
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

## Entry relations

`core-related.tsv` records curated relations between catalog entries. The
currently supported relation values are `hosted_by` and `uses_domains`.
`uses_domains` is valid only from a `process` entry to a `cloud_app` domain
entry. Both endpoints are lowercase-normalized stable entry names. Builder lint
rejects rows whose source does not exist, rows whose target does not exist in
the built catalog, non-domain `uses_domains` targets, duplicate normalized
`(entry, relation, target)` pairs, and self links. When duplicate legacy source
rows share one entry name, a curated relation is applied to each row for
compatibility with the original `dnscache`/`svchost.exe` relation import.

The builder also creates automatic `uses_domains` rows only by deterministic
name evidence. It links a process to one unambiguous domain entry when their
names are exactly equal after lowercasing and removing punctuation. If there is
no exact match, it tries the process name's first alphanumeric word as the
complete normalized domain-entry name, and uses that candidate only when the
process entry's homepage host is the same as, or a subdomain of, one of the
domain entry's `domain_suffix` identifiers. Multiple catalog rows with the same
lowercase entry name are treated as rows for one logical domain entry and are
linked together; punctuation-colliding or otherwise distinct candidates are
ambiguous. Ambiguous candidates, missing homepage hosts, homepage/suffix
mismatches, and domain entries without suffix identifiers are skipped and
reported by the builder. This relation is catalog correlation evidence, not an
expectation verdict, trust decision, or firewall input.

Runtime code can read the valid domain-entry suffixes for a process with
`Catalog::linked_service_domains(entry_name)`. The read side only returns
`domain_suffix` identifiers from rows whose source is a process entry and whose
target is a cloud-service domain entry. The deterministic Assistant uses these
suffixes only as suppress-only evidence for the PB-C01/PB-C06 expected-list
cards: a matching linked destination does not fire those cards, while the
relation never creates a finding, changes scoring, affects firewall behavior,
or suppresses any other card.

## Additive schema-6 fact tables

Schema 6 is additive-only: it keeps the schema-2 base entry, identifier,
related, metadata, and icon shape unchanged, retains the three schema-3
project-curated entry fact tables, the schema-4 global domain-purpose tag
table, and the schema-5 global port metadata table, and adds one global
publisher profile table. Schema-1, schema-2, and exact-shape
schema-3/schema-4/schema-5 catalog files remain readable as legacy files; they
are not migrated or rewritten in place. The read side validates the exact
version/table-shape combination and includes additive rows in the same embedded
content checksum as the base catalog. Unknown TSV header fields are schema
errors rather than ignored columns.

These facts explain catalog entries, documented network-service suffixes,
common service ports, or publishers for review and later deterministic Assistant evidence.
They are not trust verdicts, signatures, firewall inputs, or Scorecard decision
inputs. Do not wire them into automatic allow/block, rule enforcement, scoring,
or default-decision logic.

### Expected domains, install locations, and entry profiles

`core-expected-domains.tsv` maps one catalog entry to a lowercase domain suffix
and exactly one purpose from `sync`, `update`, `licence`, `telemetry`, `auth`,
`api`, `cdn`, or `crash-report`. A suffix must be a normal DNS name suffix: no
wildcard, empty label, underscore, whitespace, trailing dot after normalization,
or label with a leading/trailing hyphen. The same `(entry, suffix)` pair may not
repeat with the same or a conflicting purpose.

`core-location-hints.tsv` records usual install folders for `linux`, `macos`,
`windows`, or `freebsd`. These are factual location hints, not protected-path
identifiers and not signature evidence. POSIX hints must be absolute `/` paths
or explicit `~/` paths without backslashes, repeated separators, or traversal
segments. Windows hints must use backslashes and start either with a drive such
as `C:\` or one of the approved install variables `%ProgramFiles%`,
`%ProgramFiles(x86)%`, `%ProgramData%`, `%LocalAppData%`, `%AppData%`, or
`%UserProfile%`; Windows rows are lowercase-normalized because the platform is
case-insensitive. Duplicate normalized `(entry, os, folder)` facts are rejected.

`core-entry-profile.tsv` has at most one row per entry. `if_blocked` is a fact
of at most 120 characters stating the user-visible effect when the application
is blocked, for example that synchronization stops; it must not contain advice,
instructions, marketing, or safety verdicts. `background_class` must be one of
`always-on`, `on-demand`, `scheduled`, `updater`, or `interactive`. `dual_use`
is `true` or `false` when a sourced factual dual-use statement exists; leaving
the value and its source columns empty means there is no curated dual-use fact.
Rows that contain no fact at all are rejected.

`domain-purpose-tags.tsv` is global rather than entry-specific. It records
well-known infrastructure suffixes with purposes from `update`, `telemetry`,
`crash-report`, `ads`, `cdn`, `cloud-api`, `auth`, `ocsp-crl`, `time-sync`,
`captive-portal`, `push`, `package-registry`, or `dns-resolver`. This enum is
intentionally different from entry expected-domain purposes: entry rows may use
`api`, `sync`, or `licence`, while global tags use `cloud-api` and do not use
`api`, `sync`, or `licence`. A `(suffix, purpose)` pair may appear once, a
suffix may carry at most four sourced purposes, and the bounded table may hold
at most 1,024 rows. Tags describe documented service infrastructure only. An
`ads`, `telemetry`, or `crash-report` tag is not a block recommendation, and an
`update`, `auth`, or `cloud-api` tag is not an allow recommendation.

Runtime lookup lowercases one queried host, removes trailing root-dot characters, and
uses the longest matching tagged suffix. A tag therefore describes documented
infrastructure associated with that suffix; it does not prove that the current
process was expected to contact it.

### Port metadata

`port-metadata.tsv` is global rather than entry-specific. Each row covers one
unique TCP/UDP port number from 1 through 65535. `protocols` must be `tcp`,
`udp`, or `tcp+udp`; `purpose` must be one of `web`, `dns`, `mail`,
`file-sharing`, `remote-access`, `network-infrastructure`, `directory-auth`,
`database`, `messaging`, `voice-video`, `printing`, `network-management`,
`backup`, `application-service`, `proxy`, `monitoring`, `iot`, or `vpn`.
`cleartext` and `usually_internal` are literal `true`/`false` values. The
`note` is one factual statement of at most 120 characters; it must not contain
instructions, marketing, or safety verdicts.

`cleartext=true` means the documented baseline protocol/service uses plaintext,
starts plaintext before an optional upgrade, or has a documented ordinary
plaintext listener mode. It does not prove that one observed connection is
plaintext. `cleartext=false` means encrypted transport is intrinsic to the
protocol or normal for that dedicated port; it is not a deployment guarantee.
`usually_internal` records ordinary deployment locality only. Neither flag is
an exposure verdict, a malware indicator, or a rule recommendation. This table
must remain independent from `MALWARE_PORTS` and must never feed enforcement,
scoring, automatic-rule, or default-decision logic.

DT11 ships exactly 120 official-document-sourced rows; the bounded table may
hold at most 512 rows. Future additions or corrections need the same source,
count, distribution, and report evidence as other additive facts.

### Publisher profiles

`publisher-profile.tsv` is global rather than entry-specific. `publisher_key`
is the already-normalized form of `canonical_name`: lowercase text with Unicode
punctuation removed, whitespace collapsed, and trailing legal-form words (`inc`,
`llc`, `ltd`, `gmbh`, `corp`, `corporation`, `co`, `sa`, `ag`, and `bv`) dropped
repeatedly only from the end. The canonical name is display/source metadata,
not signing identity or proof of publisher control. `homepage_url` must be a
bounded HTTPS URL. `domain_suffix` and `purpose` use exactly the same suffix and
purpose rules as entry expected-domain rows. Rows are keyed uniquely by
publisher, the table is bounded at 256 rows, and CAT09 requires at least 80
officially sourced rows.

Publisher profiles are stricter than the general additive-fact source rule:
`source_type` must be `official-doc`, and `source_ref` must be an HTTPS vendor
or project document supporting the network endpoint fact. Display of publisher
profiles is intentionally out of scope for CAT09; they are catalog metadata for
later deterministic review use only. They are not trust verdicts, legal entity
resolution, signing evidence, firewall inputs, Scorecard decision inputs, or
automatic allow/block recommendations.

Every populated additive fact requires `source_type` `official-doc` or
`real-install` plus a bounded whitespace-free `source_ref` unless a
table-specific rule is stricter. Official documents
use an HTTPS URL. The URL must be specific enough to support the recorded fact:
a broad vendor landing page or documentation-root page is not evidence for an
undocumented operating-system process merely because the vendor publishes the
operating system. Real-install evidence uses `install:<evidence-id>` and the
corresponding batch report must explain the host/platform evidence. Source
columns without their fact, facts without source columns, invalid enums,
malformed suffixes/paths/ports, duplicates/conflicts, and rows exceeding the
table bounds are builder-lint failures. As with the rest of the catalog, these are
CC0 project-curated facts; do not copy restricted databases or vendor prose.

Each populated data batch must have a batch report with exact counts by fact
type, purpose, and source type plus the skipped or unpopulated items. The DT09
common-application batch report is `docs/catalog-data-batch1-report.md`; the
DT10 batch/schema-4 report is `docs/catalog-data-batch2-report.md`; the DT11
port-metadata/schema-5 report is `docs/catalog-port-metadata-report.md`; the
CAT05 profile-fact report is `docs/catalog-cat05-profile-facts-report.md`; the
CAT09 publisher-profile/schema-6 report is
`docs/catalog-cat09-publisher-profiles-report.md`. Later
batches must add their own reports or update the cumulative report honestly
rather than treating missing evidence as a negative fact. The CB01j
endpoint-security, CB01k monitoring/logging, and CB01l network/security-testing
rows are different historical evidence: they are schema-2 base identity batches
already merged by HF102, so `docs/catalog-cb01j-reconciliation.md`,
`docs/catalog-cb01k-reconciliation.md`, and
`docs/catalog-cb01l-reconciliation.md` record exact row preservation and
source/skipped-product evidence rather than new schema-3/4/5 additive facts.

## Durable security and network-tool batch rules

These rules are the maintenance form of SEC-02 through SEC-08. They apply to
security agents, monitoring/logging tools, scanners, and dual-use network tools
in addition to every general catalog rule above.

### Extend existing products

Check the existing catalog before adding a row. One product gets one entry:
extend the existing entry with missing executables, services, bundle ids, or
launchd/systemd identities instead of creating a second entry for the same
product. This applied to endpoint-security products such as Avast, AVG,
Bitdefender, ClamAV, CrowdStrike, ESET, Kaspersky, Malwarebytes, Microsoft
Defender, Norton, SentinelOne, and Sophos. Existing network/system tools such
as Nmap, Wireshark, tcpdump, mtr, iperf3, Tor, curl, wget, ssh, nslookup, and
ncat were reused or extended only where the evidence justified it. Do not
attach process identifiers to a generated domain/cloud entry
merely because its display name resembles the product; if the source model
cannot represent the distinction, report the structural limitation instead of
duplicating or misusing an entry.

Use the existing category boundary: `security` for antivirus/endpoint agents,
`logging` or `system-management` for monitoring/management agents as
appropriate, and `network-tools` for scanners and diagnostics. Do not invent a
new category for these batches; uncertain entries use `other` under the general
category rule.

### Neutral dual-use and forbidden verdict wording

Descriptions state what the program is and who uses it. They must not advise,
endorse, or condemn. A dual-use scanner, proxy, password-auditing, or wireless
tool says both uses in one neutral sentence, for example that administrators
and security testers use it and that attackers also use it. Security agents
state that they report to a management console or cloud service configured by
the organisation or user; do not name vendor server addresses in process-entry
prose.

Never use verdict or marketing words such as `safe`, `secure`, `malware`,
`recommended`, `dangerous`, `hacking tool`, `trusted`, `best`, or `fastest` in
catalog text. The builder token lint blocks many of these, but contributors
must enforce the complete policy even where the linter has no special-case
phrase matching. The narrow approved dual-use phrase “used by attackers” is
factual context, not a verdict.

### Script and generic-name exclusion policy

Scripts and interpreter entry points are not identifiable product process
names. Do not catalogue a tool whose runtime identity is `python`, `perl`,
`ruby`, `java`, `sh`, or another interpreter merely because the launcher has a
useful filename. Add the tool only when it ships a native executable, packaged
application identity, or a Go/Rust-style binary whose platform-specific name is
verified. This is why tools or platforms such as sqlmap, nikto, enum4linux,
Metasploit script entry points, Responder, fail2ban, Fluentd, `ospd-openvas`,
Lynis, rkhunter, chkrootkit, Zenmap, `ndiff`, and speedtest-cli were skipped or
narrowed. Record each skipped script tool/platform in the batch report.

Very short or generic names (`nc`, `host`, `john`, `trip`, `agent`, `zap`,
`telegraf`, and similar forms) require an explicit normalized-collision check
and a batch-report warning. Prefer a verified service, systemd unit, launchd
label, bundle identifier, or exact architecture/versioned native executable
over a generic process name. If only a generic manually started process name is
available, omit it; name-only matches always retain the standard “another
program can imitate this name” caveat.

### Protected-path limits

`exe_path` is never a vendor-installation convenience identifier. It is limited
to the operating-system-protected locations documented below. Security agents
and monitoring products normally install under Program Files, `/Library`,
`/Applications`, `/opt`, or `/usr/local`, so they must use executable,
service, bundle, systemd, or launchd identifiers instead. The CAT06 Linux
roots are narrow root-owned distribution/system executable locations; they do
not make every packaged path eligible, and architecture/distribution-specific
paths are evidence only for the reviewed package evidence. A protected path is
path-shape evidence only; it is not signature verification and must never be
used merely because a security or system vendor feels important.

### Excluded credential-theft, command-and-control, and tunnelling classes

Do not add credential-stealing tools (for example Mimikatz, LaZagne, or
Rubeus), tunnelling/command-and-control tools (for example Chisel, Ligolo,
Cobalt Strike, Sliver, or Empire), or reverse-proxy tools whose primary use is
exposing internal services (for example frp), even when they appear in a
candidate list. If a maintainer believes a borderline vendor-supported tool
belongs, document the question in the batch report instead of adding it
unilaterally. Vendor-supported cloudflared was catalogued only after exact
native process/service evidence and neutral wording were verified; that narrow
precedent does not reopen the excluded classes.

### Verification-source expectations

Every identifier needs product-specific evidence: a real installed copy,
official installer/archive/bundle contents, operating-system package file
lists, vendor/project documentation or repositories, Homebrew/winget/package
metadata, or documented installed-copy/version-resource observations. Record
the exact source type, retrieval date or version where practical, OS/platform
coverage, skipped products/platforms, collisions, and generic-name risks in the
batch report. If a platform cannot be verified, leave it out and say so;
absence means insufficient evidence, not proof that the platform does not
exist. Blog posts, forums, memory, and third-party process lists are not enough
by themselves, although they may corroborate an official source when the batch
report labels them as corroboration.

## CAT10 bulk factual import

CAT10 adds a separate bulk-import lane in `catalog-sources/bulk-import-entries.tsv` and `catalog-sources/bulk-import-identifiers.tsv`. Do not mix bulk rows into hand-written `core-entries.tsv`: project-curated rows remain the highest-priority factual corpus, while bulk rows are generated from externally licensed factual metadata. The current accepted bulk source is `SRC-WINGET` from `microsoft/winget-pkgs` under the MIT license; its exact copyright/permission notice is copied to the catalog license payload as `winget-pkgs-MIT.txt`.

Bulk entry rows contain only factual fields: kind/platform, internal machine name, display name, publisher, fixed category, HTTPS homepage, source record URL/version, licence, and attribution. They deliberately do not contain source descriptions. The builder generates the exact owner-fixed description template `{name} is {category} software published by {publisher}.` and a project-authored category summary. Never copy winget, Homebrew, Wikidata, or other source prose into descriptions. The bulk lane is fail-closed: malformed/unsupported rows, non-HTTPS factual URLs, missing executable evidence, missing or mismatched package provenance, or a missing winget license input fail the catalog build rather than silently importing partial data.

Runtime identifiers require explicit evidence. For winget, accept only `NestedInstallerFiles.RelativeFilePath` values that name `.exe` payloads or portable `InstallerUrl` leaf names that are themselves `.exe` artifacts. Winget `Commands` alone are post-install aliases and are not executable-image evidence. `winget_package` is a non-runtime provenance identifier only; do not use it in production lookup logic or treat package-manager IDs as process, service, domain, bundle, or path identity.

Hand-written entries always win. Before curating a bulk row, compare its machine name, normalized display identity, and runtime identifiers against `SRC-PROJECT`; duplicates belong in the row's skipped log. The builder also skips and reports a future collision instead of overwriting or merging into a project row. Every bulk batch must stay within the series 40-50 entry size unless a documented evidence shortfall applies, must have frozen expected TSVs under `.devin/task-inputs/catalog/<row>/`, one evidence row per identifier fact, skipped-candidate records, positive coverage rows for runnable identifiers, a row-specific read-only gate, cumulative catalog-final validation, and honest size/performance evidence.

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
  `/bin`; Linux paths must be under `/usr/bin`, `/usr/sbin`, `/usr/libexec`,
  `/usr/lib`, `/usr/games`, `/bin`, `/sbin`, `/lib`, `/lib64`, or `/libexec`;
  Windows paths must be in `C:\Windows\System32`, `C:\Windows\SysWOW64`, or
  directly in `C:\Windows`. Never use `exe_path` for `/Applications`, user
  libraries, `/usr/local`, Homebrew, `/opt` vendor installs, snap, Flatpak,
  portable/user locations, Program Files, AppData, ProgramData, or other
  writable locations. Windows paths normalize to lowercase forward-slash form;
  POSIX paths keep case and collapse duplicate slashes. A protected-path match
  means only “matches the protected system file path”; it is not signature
  verification.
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

## Quarterly refresh checklist

Refresh the catalog once every calendar quarter. This cadence keeps the
`catalog_version` date normally no more than about 90 days old, leaving a wide
margin before the application's 180-day "list is old" warning. Do not wait for
that warning before refreshing.

- [ ] Review `source-retrieval.tsv`, pinned upstream inputs, license payloads,
  and the current coverage report. Update factual rows only with the evidence
  and redistribution rules in this document; do not copy descriptive source
  text or let bulk rows displace hand-written `SRC-PROJECT` entries.
- [ ] Rebuild both generated artifacts with
  `cargo run -p snm-app --bin catalog-builder` inside the repository's normal
  memory-capped task workflow. Never edit SQLite artifacts by hand.
- [ ] Check the version date written by the builder. Both
  `crates/snm-app/assets/catalog.sqlite` and
  `crates/snm-app/assets/catalog-ccbysa.sqlite` must expose the refresh build's
  UTC `YYYY-MM-DD` value in `SELECT value FROM meta WHERE key='catalog_version'`.
- [ ] Run the gates before commit: semantic snapshot/rebuild/compare with
  `.devin/catalog-semantic-hash.py`, `.devin/check-catalog-final.sh`, any
  applicable row-specific catalog gate, focused catalog and catalog-builder
  tests, and the ordinary external workspace verification. Treat a semantic
  mismatch, checksum mismatch, or shape validation failure as a build/input
  regression, not as successful refresh output.
- [ ] Commit source TSV changes, retrieval-date updates, license payload
  changes, regenerated artifacts, and documentation together. The release
  workflow uses the resulting primary artifact's metadata date for the
  importable release asset names `catalog-<version-date>.sqlite` and
  `catalog-<version-date>.sqlite.sha256`.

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
bounded aliases, the existence of referenced icon ids, and the additive fact
rules described above. It also writes schema and content checksum metadata; the
current builder reports the additive schema transition as schema version 5 to
schema version 6. `catalog_version` is the UTC date of the builder run, while
`source-retrieval.tsv` records the pinned input dates. Commit source TSV
changes, retrieval-date updates, and regenerated artifacts together; do not mix
hand-edited database content with builder output.

### Semantic reproducibility audit

The builder is not byte-for-byte reproducible in the strong reproducible-build
sense. SQLite page layout, numeric row ids/insertion order, build timestamps,
and page packing are artifact-layout details; embedded checksum values can also
vary with row-id or insertion-order layout even though they remain
corruption-validation evidence. The required logical reproducibility standard
is the complete semantic row multiset
implemented by `.devin/catalog-semantic-hash.py`:

```sh
snapshot_dir=$(mktemp -d)
python3 .devin/catalog-semantic-hash.py snapshot "$snapshot_dir"
cargo run -p snm-app --bin catalog-builder
python3 .devin/catalog-semantic-hash.py compare "$snapshot_dir"
```

A semantic mismatch is a build/input regression and must not be committed as a
successful rebuild. Byte equality is reported as useful extra evidence but is
not required; numeric row ids and insertion order are not logical catalog
content. `.devin/check-catalog-final.sh` still validates the embedded content
checksum actually stored in each artifact. `.devin/check-cb07-closeout.sh`
freezes the CB01j/CB01k/CB01l security/network corpus, license payload,
packaging markers, service-overlap accounting, and threat-feed documentation
boundary; run it after any change that intentionally affects those areas and
update its exact evidence only as part of a reviewed catalog closeout change.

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
