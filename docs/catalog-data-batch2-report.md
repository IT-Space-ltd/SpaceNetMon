# Catalog data batch 2 report (DT10)

This report records the second additive catalog data batch and the schema-4
`domain_purpose_tags` input. It is evidence for explanatory catalog metadata
only. The facts are not signatures, trust verdicts, firewall inputs, Scorecard
decision inputs, automatic-decision inputs, or statements that the listed
software or domains are safe or unsafe.

## Scope and method

DT10 annotates 150 additional existing entries already present in the curated
catalog corpus. It deliberately adds no duplicate base entries and leaves the
base HF102/CB07 corpus TSV inputs (`core-entries.tsv`, `core-identifiers.tsv`,
`core-process-aliases.tsv`, and `coverage-names.tsv`) unchanged. The batch-2
targets do not overlap the DT09 batch-1 targets.

DT10 also adds exactly 300 sourced purpose tags for well-known domain suffixes
in the additive CC0 `catalog-sources/domain-purpose-tags.tsv` input. Tags are
broad explanatory infrastructure classifications such as update delivery,
public DNS resolvers, certificate revocation/status endpoints, time services,
captive-portal probes, push services, package registries, and vendor telemetry
or crash-report endpoints. They are not reputation labels and do not mean that
every use of a suffix is expected for any particular process.

All rows are CC0 project-curated facts. Rows were written or selected for this
catalog and checked against vendor-controlled documentation or vendor-controlled
machine-readable package/service metadata. This batch did not use copied
restricted databases and did not use real-install evidence; every populated row
therefore has `official-doc` as its source type. Expected-domain rows are
minimum documented service destinations, not exhaustive traffic predictions.
Package-manager rows cover the documented default public registry endpoints
only; custom registries and mirrors are intentionally outside the fact. Browser
rows cover browser service/update infrastructure only and never imply that a
user-opened website is application infrastructure.

`background_class` is a conservative product-role classification sourced to the
vendor's product, installation, or network documentation. It is not a runtime
measurement. Four batch-2 entries received a sourced `dual_use` assertion:
`mstsc`, `nmap`, `parsec`, and `tcpdump`. The evidence is respectively
Microsoft's warning that malicious actors misuse RDP files, Nmap's own
discussion of attacker misuse of firewall/IDS evasion features, Parsec's own
warning that an attacker might leverage connection daisy chaining for lateral
movement, and the tcpdump/libpcap project documentation's explicit
password-sniffing and hijacking examples for packet capture. Blank fields
elsewhere are absence of an additive sourced fact, not a negative or positive
trust judgement.

## Batch evidence date and target entries

Vendor-controlled documentation and machine-readable vendor metadata for this
batch were reviewed on 2026-12-22 UTC. The 150 target entries are:

`airmail`, `amazon-music`, `amd-software`, `ansible`, `appcleaner`, `apple-books`, `apple-calendar`, `apple-contacts`, `apple-facetime`, `apple-mail`, `apple-maps`, `apple-messages`, `apple-music-app`, `apple-news`, `apple-notes`, `apple-photos`, `apple-podcasts`, `apple-reminders`, `apple-shortcuts`, `apple-stocks`, `apple-tv`, `apple-weather`, `aria2`, `asus-armoury-crate`, `bbedit`, `betterbird`, `bruno`, `bun`, `cargo`, `ccleaner`, `clamav`, `cleanmymac`, `clion`, `cockpit`, `corsair-icue`, `coteditor`, `curl`, `dashlane`, `davinci-resolve`, `deno`, `deskflow`, `dig`, `ea-app`, `elisa`, `em-client`, `emacs`, `emby-server`, `epiphany-web`, `everything`, `evolution`, `freerdp`, `geary`, `gnome-boxes`, `gnome-calls`, `gnome-connections`, `gnome-podcasts`, `gnome-software`, `go`, `goland`, `google-chrome-browser`, `gradle`, `helm`, `host`, `input-leap`, `intel-driver-support-assistant`, `iperf3`, `istat-menus`, `java-runtime`, `jellyfin-media-player`, `jellyfin-server`, `keepass`, `keka`, `kmail`, `konversation`, `krdc`, `kubectl`, `lastpass`, `league-client`, `league-of-legends-game`, `librewolf`, `libvirt`, `line`, `logitech-g-hub`, `mailspring`, `mattermost`, `maven`, `moonlight`, `msi-center`, `mstsc`, `mtr`, `multipass`, `nautilus`, `netflix`, `nmap`, `nodejs-app`, `npm`, `nvidia-app`, `openssl`, `orion`, `parole`, `parsec`, `phone-link`, `phpstorm`, `pip`, `playnite`, `plex`, `plex-media-server`, `pnpm`, `postbox`, `powershell`, `process-explorer`, `qemu`, `razer-synapse`, `rhythmbox`, `rider`, `riot-client`, `rockstar-launcher`, `rsync`, `rufus`, `rustup`, `safari`, `skype`, `spark-mail`, `spice-gtk-client`, `steelseries-gg`, `sunshine`, `tcpdump`, `termius`, `the-unarchiver`, `tigervnc`, `transmit`, `treesize-free`, `ubisoft-connect`, `utm`, `valorant-game`, `ventoy`, `viber`, `virt-viewer`, `waterfox`, `waypipe`, `wayvnc`, `webstorm`, `wget`, `whois`, `wsl`, `x11vnc`, `xbox-game-bar`, `xpra`, `yarn`, `zed`

## Exact populated counts

| Measure | Count |
|---|---:|
| batch target entries | 150 |
| batch entry profiles populated | 150 |
| total entry profiles after DT10 | 300 |
| batch `background_class` facts | 150 |
| batch factual `if_blocked` lines | 111 |
| batch `dual_use=true` flags | 4 |
| batch expected-domain facts | 64 |
| batch entries with expected-domain facts | 17 |
| total expected-domain facts after DT10 | 235 |
| batch install-location hints | 14 |
| batch entries with install-location hints | 8 |
| total install-location hints after DT10 | 49 |
| domain-purpose tag rows | 300 |
| unique tagged domain suffixes | 298 |
| unique `(domain_suffix, purpose)` keys | 300 |

Two tagged suffixes have two purposes; the other 296 tagged suffixes have one
purpose. No suffix has more than four purposes. The domain-tag table is global:
unlike entry expected domains, its rows are not tied to a single application.

### Batch expected-domain purpose distribution

| Purpose | Facts |
|---|---:|
| `api` | 22 |
| `auth` | 5 |
| `cdn` | 12 |
| `licence` | 5 |
| `sync` | 5 |
| `update` | 15 |

The combined DT09+DT10 expected-domain distribution is `api`:83, `auth`:27,
`cdn`:44, `crash-report`:1, `licence`:7, `sync`:28, `telemetry`:6, and
`update`:39.

### Domain-purpose distribution

| Purpose | Tags |
|---|---:|
| `ads` | 7 |
| `auth` | 38 |
| `captive-portal` | 7 |
| `cdn` | 45 |
| `cloud-api` | 70 |
| `crash-report` | 3 |
| `dns-resolver` | 8 |
| `ocsp-crl` | 20 |
| `package-registry` | 25 |
| `push` | 5 |
| `telemetry` | 16 |
| `time-sync` | 16 |
| `update` | 40 |

### Batch location-hint operating-system distribution

| OS | Hints |
|---|---:|
| `linux` | 1 |
| `macos` | 4 |
| `windows` | 9 |

### Batch background-class distribution

| Class | Entries |
|---|---:|
| `always-on` | 19 |
| `interactive` | 93 |
| `on-demand` | 37 |
| `updater` | 1 |

The combined DT09+DT10 entry-profile distribution is `always-on`:48,
`interactive`:197, `on-demand`:49, `scheduled`:3, and `updater`:3.

### Exact source-type coverage

| Fact family | `official-doc` | `real-install` |
|---|---:|---:|
| batch expected domains | 64 | 0 |
| batch location hints | 14 | 0 |
| batch `if_blocked` lines | 111 | 0 |
| batch `background_class` facts | 150 | 0 |
| batch `dual_use` flags | 4 | 0 |
| domain-purpose tags | 300 | 0 |

## Schema-4 and artifact evidence

The catalog schema version is additively raised from 3 to 4 only by adding the
`domain_purpose_tags` table. Schema 3 remains exactly distinguishable and is
not silently accepted as schema 4. The new table is included in the embedded
catalog content checksum, and the runtime exposes a read-only longest-suffix
lookup for explanatory consumers. A legacy compatibility view remains empty in
schema-1/2 catalogs and mirrors the table only in an exact schema-4 catalog.
None of this is a firewall, rule, Scorecard, automatic-decision, or verdict
input.

The base project corpus remains 751 core entries, 2,290 non-alias identifiers,
112 bounded process aliases, and 1,131 coverage regression rows. External
artifact validation preserved the generated main catalog at 14,464 entries
and 64,144 identifiers and the CC BY-SA catalog at 36 entries and 36
identifiers, with empty entry-level additive tables in the CC BY-SA artifact
because no DT09/DT10 entry-level additive fact belongs to a CC BY-SA entry. Domain-purpose tags are global explanatory CC0 project facts stored in the
main catalog. Both schema-4 artifacts contain the exact additive table shape;
the CC BY-SA artifact intentionally has zero rows in every additive fact table.

External verification regenerated both SQLite artifacts and confirmed the
expected schema-4 state. The generated main catalog contains 14,464 entries,
64,144 identifiers, 235 expected-domain rows, 49 location hints, 300 entry
profiles, and 300 domain-purpose tag rows. The CC BY-SA catalog contains 36
entries/identifiers and exact empty additive tables. The cumulative catalog
gate confirmed matching embedded content checksums, exact project TSV/SQLite
multisets, catalog version 2026-12-22, main artifact size 14,143,488 bytes, and
embedded main content SHA-256
`ca373840fffa4fc069e396c022477b2fee69d57f4f2100235cfb9ca0148e006a`. SQLite
bytes, build timestamps, and embedded checksum values remain rebuild-dependent
and are not batch identity; stable DT10 evidence is the exact source row
evidence above.

## Skipped and unpopulated items

No target application was skipped entirely: every one of the 150 selected
entries has a sourced `background_class` row. The following fact-specific gaps
are intentional. They mean that this batch found no sufficiently direct public
vendor evidence, no fixed vendor endpoint exists because the service is
user-selected or dynamic, a default install location is not fixed, or the fact
does not materially apply. They are not claims that the applications never use
the network or cannot be misused.

### Entries without expected-domain rows (133)

These are often user-configured, locally oriented, dynamic-CDN, media-player, remote-access, driver/utility, or network-diagnostic entries without a sufficiently fixed documented vendor endpoint. No inference was made.

`airmail`, `amazon-music`, `amd-software`, `ansible`, `appcleaner`, `apple-books`, `apple-calendar`, `apple-contacts`, `apple-facetime`, `apple-mail`, `apple-maps`, `apple-messages`, `apple-music-app`, `apple-news`, `apple-notes`, `apple-photos`, `apple-podcasts`, `apple-reminders`, `apple-shortcuts`, `apple-stocks`, `apple-tv`, `apple-weather`, `aria2`, `asus-armoury-crate`, `bbedit`, `betterbird`, `bruno`, `ccleaner`, `cleanmymac`, `cockpit`, `corsair-icue`, `coteditor`, `curl`, `dashlane`, `davinci-resolve`, `deno`, `deskflow`, `dig`, `ea-app`, `elisa`, `em-client`, `emacs`, `emby-server`, `epiphany-web`, `everything`, `evolution`, `freerdp`, `geary`, `gnome-boxes`, `gnome-calls`, `gnome-connections`, `gnome-podcasts`, `gnome-software`, `helm`, `host`, `input-leap`, `intel-driver-support-assistant`, `iperf3`, `istat-menus`, `java-runtime`, `jellyfin-media-player`, `jellyfin-server`, `keepass`, `keka`, `kmail`, `konversation`, `krdc`, `kubectl`, `lastpass`, `league-client`, `league-of-legends-game`, `librewolf`, `libvirt`, `line`, `logitech-g-hub`, `mailspring`, `mattermost`, `moonlight`, `msi-center`, `mstsc`, `mtr`, `multipass`, `nautilus`, `netflix`, `nmap`, `nodejs-app`, `nvidia-app`, `openssl`, `orion`, `parole`, `parsec`, `phone-link`, `playnite`, `plex`, `plex-media-server`, `postbox`, `powershell`, `process-explorer`, `qemu`, `razer-synapse`, `rhythmbox`, `riot-client`, `rockstar-launcher`, `rsync`, `rufus`, `safari`, `skype`, `spark-mail`, `spice-gtk-client`, `steelseries-gg`, `sunshine`, `tcpdump`, `termius`, `the-unarchiver`, `tigervnc`, `transmit`, `treesize-free`, `ubisoft-connect`, `utm`, `valorant-game`, `ventoy`, `viber`, `virt-viewer`, `waterfox`, `waypipe`, `wayvnc`, `wget`, `whois`, `wsl`, `x11vnc`, `xbox-game-bar`, `xpra`, `zed`

### Entries without install-location hints (142)

`airmail`, `amazon-music`, `amd-software`, `ansible`, `appcleaner`, `apple-books`, `apple-calendar`, `apple-contacts`, `apple-facetime`, `apple-mail`, `apple-maps`, `apple-messages`, `apple-music-app`, `apple-news`, `apple-notes`, `apple-photos`, `apple-podcasts`, `apple-reminders`, `apple-shortcuts`, `apple-stocks`, `apple-tv`, `apple-weather`, `aria2`, `asus-armoury-crate`, `bbedit`, `betterbird`, `bruno`, `bun`, `cargo`, `clamav`, `cleanmymac`, `clion`, `cockpit`, `corsair-icue`, `coteditor`, `curl`, `dashlane`, `davinci-resolve`, `deno`, `deskflow`, `dig`, `ea-app`, `elisa`, `em-client`, `emacs`, `emby-server`, `epiphany-web`, `evolution`, `freerdp`, `geary`, `gnome-boxes`, `gnome-calls`, `gnome-connections`, `gnome-podcasts`, `gnome-software`, `go`, `goland`, `gradle`, `helm`, `host`, `input-leap`, `intel-driver-support-assistant`, `iperf3`, `istat-menus`, `java-runtime`, `jellyfin-media-player`, `jellyfin-server`, `keka`, `kmail`, `konversation`, `krdc`, `kubectl`, `lastpass`, `league-client`, `league-of-legends-game`, `librewolf`, `libvirt`, `line`, `logitech-g-hub`, `mailspring`, `mattermost`, `maven`, `moonlight`, `msi-center`, `mstsc`, `mtr`, `nautilus`, `netflix`, `nmap`, `nodejs-app`, `npm`, `nvidia-app`, `openssl`, `orion`, `parole`, `parsec`, `phone-link`, `phpstorm`, `pip`, `playnite`, `plex`, `pnpm`, `postbox`, `process-explorer`, `qemu`, `razer-synapse`, `rhythmbox`, `rider`, `riot-client`, `rockstar-launcher`, `rsync`, `rufus`, `rustup`, `safari`, `skype`, `spark-mail`, `spice-gtk-client`, `steelseries-gg`, `sunshine`, `tcpdump`, `termius`, `the-unarchiver`, `tigervnc`, `transmit`, `ubisoft-connect`, `utm`, `valorant-game`, `ventoy`, `viber`, `virt-viewer`, `waterfox`, `waypipe`, `wayvnc`, `webstorm`, `wget`, `whois`, `wsl`, `x11vnc`, `xbox-game-bar`, `xpra`, `yarn`, `zed`

### Entries without an `if_blocked` line (39)

These entries are primarily local-first tools, portable/manual-install tools, or entries for which no concise vendor-supported network-loss effect was identified. A blank field means no additive fact is asserted.

`appcleaner`, `apple-shortcuts`, `asus-armoury-crate`, `bbedit`, `ccleaner`, `cleanmymac`, `corsair-icue`, `coteditor`, `davinci-resolve`, `deno`, `elisa`, `emacs`, `everything`, `istat-menus`, `java-runtime`, `keepass`, `keka`, `libvirt`, `logitech-g-hub`, `msi-center`, `multipass`, `nautilus`, `nodejs-app`, `openssl`, `parole`, `powershell`, `process-explorer`, `qemu`, `razer-synapse`, `rhythmbox`, `rufus`, `steelseries-gg`, `tcpdump`, `the-unarchiver`, `treesize-free`, `utm`, `ventoy`, `wsl`, `zed`

### Entries without a sourced dual-use flag (146)

No dual-use assertion is made for the following batch-2 entries. This is not a finding that they cannot be misused; it only means this batch did not populate the fact without direct evidence.

`airmail`, `amazon-music`, `amd-software`, `ansible`, `appcleaner`, `apple-books`, `apple-calendar`, `apple-contacts`, `apple-facetime`, `apple-mail`, `apple-maps`, `apple-messages`, `apple-music-app`, `apple-news`, `apple-notes`, `apple-photos`, `apple-podcasts`, `apple-reminders`, `apple-shortcuts`, `apple-stocks`, `apple-tv`, `apple-weather`, `aria2`, `asus-armoury-crate`, `bbedit`, `betterbird`, `bruno`, `bun`, `cargo`, `ccleaner`, `clamav`, `cleanmymac`, `clion`, `cockpit`, `corsair-icue`, `coteditor`, `curl`, `dashlane`, `davinci-resolve`, `deno`, `deskflow`, `dig`, `ea-app`, `elisa`, `em-client`, `emacs`, `emby-server`, `epiphany-web`, `everything`, `evolution`, `freerdp`, `geary`, `gnome-boxes`, `gnome-calls`, `gnome-connections`, `gnome-podcasts`, `gnome-software`, `go`, `goland`, `google-chrome-browser`, `gradle`, `helm`, `host`, `input-leap`, `intel-driver-support-assistant`, `iperf3`, `istat-menus`, `java-runtime`, `jellyfin-media-player`, `jellyfin-server`, `keepass`, `keka`, `kmail`, `konversation`, `krdc`, `kubectl`, `lastpass`, `league-client`, `league-of-legends-game`, `librewolf`, `libvirt`, `line`, `logitech-g-hub`, `mailspring`, `mattermost`, `maven`, `moonlight`, `msi-center`, `mtr`, `multipass`, `nautilus`, `netflix`, `nodejs-app`, `npm`, `nvidia-app`, `openssl`, `orion`, `parole`, `phone-link`, `phpstorm`, `pip`, `playnite`, `plex`, `plex-media-server`, `pnpm`, `postbox`, `powershell`, `process-explorer`, `qemu`, `razer-synapse`, `rhythmbox`, `rider`, `riot-client`, `rockstar-launcher`, `rsync`, `rufus`, `rustup`, `safari`, `skype`, `spark-mail`, `spice-gtk-client`, `steelseries-gg`, `sunshine`, `termius`, `the-unarchiver`, `tigervnc`, `transmit`, `treesize-free`, `ubisoft-connect`, `utm`, `valorant-game`, `ventoy`, `viber`, `virt-viewer`, `waterfox`, `waypipe`, `wayvnc`, `webstorm`, `wget`, `whois`, `wsl`, `x11vnc`, `xbox-game-bar`, `xpra`, `yarn`, `zed`

## Domain-tag selection notes

The 300 tag rows are seeded in part from documented vendor endpoints already
used by the additive entry expected-domain data, then broadened to common
operating-system, browser, package-registry, public-DNS, time-service,
certificate-status, captive-portal, push, advertising-measurement, and
application-service endpoints. The largest single vendor evidence groups are
Microsoft 365 endpoint documentation, Apple's platform networking endpoint
list, and Microsoft Windows endpoint documentation. Smaller vendor groups cover
Adobe, JetBrains, Mozilla, Visual Studio Code, Signal, Docker, Steam, Proton,
Bitwarden, Dropbox, Cloudflare WARP, package registries, public resolvers, NTP
services, Apple push/time/update/certificate endpoints, Firebase Cloud
Messaging, Windows push/update/captive-portal endpoints, and vendor-documented
advertising pixels.

A suffix can have more than one purpose only where the vendor documentation
itself supports distinct uses (for example Docker registry authentication and
registry API use). The 298/300 domain/key distinction is deliberate: 300 rows
represent 298 unique suffixes because two suffixes carry two sourced purposes.

There was no fixed pre-approved inventory of exactly 300 tag candidates. Rows
without sufficiently direct vendor evidence were simply not promoted into the
retained set, so there is no enumerable skipped-tag target list separate from
the fixed application-target gaps above. Every one of the 300 retained tag rows
is source-attributed.

## External verification outcome

External verification passed on 2026-12-22 at 06:54:00+01:00. The verified
sequence was `cargo fmt --check`; `cargo check --workspace`; `cargo test
--workspace --no-fail-fast` with an aggregate 962 passed, 0 failed, and 8
ignored across 25 test-result targets (the aggregate includes the separate
95-test namespace-enabled snm-fw result); `cargo build --release`; catalog-builder regeneration;
`.devin/check-catalog-final.sh`; `.devin/check-dt10-catalog-batch2.sh`; all 27
catalog-builder tests; catalog-focused tests with 34 passed and one pre-existing
performance benchmark ignored; and both focused Scorecard decision-boundary
tests. The catalog rebuild reported schema before=3 after=4, licence check ok,
and the exact additive counts recorded above. The row gate confirmed the exact
batch counts, source coverage, target/skipped-report lists, unchanged base
corpus, and schema-4 artifact counts. The Windows `snm-fw` cross-check was
correctly skipped because no firewall/core/daemon source changed. Final cgroup
memory peak was exactly 4096 MiB.

Finalize review did not rerun compilation or workspace tests. It re-inspected
the verification log, source data, schema/runtime implementation, generated
artifact state, documentation, and row gates. After this outcome section was
finalized, the lightweight read-only row-specific and cumulative catalog gates
were rerun without compilation and passed.

## Boundary confirmation

The batch changes additive catalog schema/input data and read-only explanatory
lookup support. It does not change matching precedence, firewall behavior,
Scorecard scoring, rule suggestions, auto-allow behavior, default decisions, or
enforcement. Additive facts remain explanatory metadata. The presence of an
`ads`, `telemetry`, or `crash-report` tag is a source-attributed service-purpose
description, not a block recommendation; conversely, an `update`, `auth`, or
`cloud-api` tag is not an allow recommendation.
