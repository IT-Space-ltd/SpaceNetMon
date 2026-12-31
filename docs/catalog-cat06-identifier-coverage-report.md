# Catalog CAT06 identifier-coverage report

This report records the CAT06 identifier-coverage implementation reviewed on 2026-12-31 UTC. It is catalog evidence documentation only. Catalog identifiers explain what a local process, service, bundle, or protected system path appears to be; they are not cryptographic identity, signatures, trust verdicts, or statements that software is safe or unsafe. In particular, this data is not a firewall input, automatic allow/block decision input, or enforcement policy. Name, bundle, service, and path-shape matches remain imitable except for the narrow protected-path confidence wording already used by the catalog.

## Scope and deterministic target snapshot

The owner requirement was to improve identifier coverage across macOS, Linux, and Windows, add second identifiers where entries had only one, add coverage rows, and skip rather than guess. CAT06 freezes exactly 544 deterministic target entries in `docs/cat06-target-snapshot.tsv`. The target union is reproducible from the pre-CAT06 project process catalog plus process aliases:

- 76 macOS-only process entries without a bundle identifier;
- 319 cross-platform process entries without an explicit macOS executable-name row;
- 108 Linux process entries without a systemd-unit or protected-path identifier;
- 37 Windows process entries without a service or protected-path identifier; and
- 151 process entries with only one identifier when process aliases count as identifiers.

Those are overlapping sets, so the union is 544 entries rather than a required 544 or 691 rows. The target snapshot records every applicable gap per entry, the deterministic batch, the outcome, exact additions, and the precise skip/structural outcome. Batches contain 40 to 50 target entries: batches 1-10 contain 46 entries each and batches 11-12 contain 42 each. They are data review/reporting boundaries, not behavior boundaries.

`.devin/task-inputs/catalog/cat06/` freezes the exact pre-CAT06 core identifier and coverage sources plus twelve batch manifests. Those manifests are reconciliation evidence only; the builder reads only `catalog-sources/core-identifiers.tsv` and `catalog-sources/coverage-names.tsv`.

## Exact outcome

| Measure | Count |
|---|---:|
| deterministic target entries | 544 |
| additive identifier rows | 158 |
| distinct target entries with at least one additive row | 154 |
| additive Linux rows | 113 |
| additive macOS rows | 39 |
| additive Windows rows | 6 |
| target entries fully enriched for every frozen gap | 139 |
| target entries partially enriched | 15 |
| target entries structurally represented without a distinct new key | 34 |
| target entries skipped without an additive row | 356 |
| target-gap outcome records in `docs/cat06-skipped.tsv` | 435 |
| pre-CAT06 project non-alias identifier rows preserved | 2,290 |
| project non-alias identifier rows after CAT06 | 2,448 |
| pre-CAT06 coverage rows preserved | 1,131 |
| coverage rows after CAT06 | 1,289 |

Exactly 435 target-gap outcome records are stored in the skip/outcome artifact. Every additive identifier has one new positive coverage row in `coverage-names.tsv`. Four entries receive two additive rows (`gnome-session`, `qbittorrent`, `the-unarchiver`, and `wsl`); the other 150 additive-target entries receive one. No pre-CAT06 identifier or coverage row was rewritten.

### Gap-level resolution

| Frozen gap | Target records | Resolved by an additive row | Remaining outcome records |
|---|---:|---:|---:|
| Linux unit/path | 108 | 101 | 7 |
| Windows service/path | 37 | 5 | 32 |
| explicit macOS process name | 319 | 33 | 286 |
| macOS-only bundle identifier | 76 | 0 | 76 |
| single-identifier entry | 151 | 117 | 34 |

The macOS process column counts only explicit additive macOS `exe_name` rows. Thirty-five outcome records use `already-represented-by-normalized-exe-name`: the inspected `CFBundleExecutable` normalized to an executable-name key already present for the same entry. The catalog intentionally has one normalized `(id_type, value)` owner independent of platform, so CAT06 did not duplicate those keys merely to make the row count look larger. One additional inspected desktop executable, `Devin`, was omitted because it collides with the separate existing `devin` CLI entry.

The zero resolved macOS-only bundle rows are an evidence result, not a missing-loop defect. Those 76 targets are mostly Apple system daemons/agents rather than inspectable `.app` bundles, and no accepted official document, package list, or inspectable current app manifest named a bundle identifier. Six cross-platform entries did receive bundle identifiers as second identifiers, but they were never part of the macOS-only bundle target subset.

### Batch outcome

| Batch | Target entries | Additive rows |
|---:|---:|---:|
| 1 | 46 | 17 |
| 2 | 46 | 7 |
| 3 | 46 | 8 |
| 4 | 46 | 23 |
| 5 | 46 | 21 |
| 6 | 46 | 21 |
| 7 | 46 | 6 |
| 8 | 46 | 9 |
| 9 | 46 | 13 |
| 10 | 46 | 10 |
| 11 | 42 | 12 |
| 12 | 42 | 11 |

The additive-row counts are intentionally uneven because targets have different platform gaps and because unresolved targets contribute no rows. The owner batching rule applies to target entry count, not evidence-row count.

### Target platform and category distribution

Platform counts: `any` 319, `linux` 108, `macos` 80, `windows` 37.

| Category | Target entries |
|---|---:|
| `audio-video` | 5 |
| `backup` | 6 |
| `cloud-sync` | 16 |
| `collaboration` | 3 |
| `communication` | 12 |
| `containers` | 2 |
| `creative` | 6 |
| `desktop` | 19 |
| `desktop-integration` | 38 |
| `development` | 51 |
| `drivers` | 10 |
| `email` | 14 |
| `file-management` | 5 |
| `file-sharing` | 16 |
| `file-transfer` | 8 |
| `gaming` | 16 |
| `logging` | 10 |
| `network-discovery` | 1 |
| `network-tools` | 45 |
| `networking` | 28 |
| `notifications` | 1 |
| `office` | 6 |
| `operating-system` | 3 |
| `password-manager` | 7 |
| `privacy` | 4 |
| `productivity` | 20 |
| `remote-access` | 28 |
| `runtime` | 1 |
| `security` | 53 |
| `session-management` | 5 |
| `software-management` | 8 |
| `storage` | 3 |
| `streaming-media` | 14 |
| `system-management` | 27 |
| `telemetry` | 4 |
| `time-synchronization` | 1 |
| `update` | 14 |
| `user-management` | 1 |
| `virtualization` | 9 |
| `vpn` | 12 |
| `web-browser` | 12 |

## Evidence rules and source selection

No identifier was added from memory, inference, a blog, a forum, or a third-party process list. CAT06 uses three evidence classes, all recorded row-by-row in `docs/cat06-identifier-evidence.tsv`:

- `package-file-list`: 113 Linux rows (112 protected-path rows plus the evidenced `gnome-session-binary` executable-name row) cite per-package Debian trixie file-list pages already reviewed for CAT04 or the small manually reviewed Linux remainder;
- `app-manifest`: 39 macOS rows cite the exact vendor artifact URL whose inspectable outer application `Info.plist` produced the executable or bundle value; and
- `official-doc`: 6 Windows rows cite Microsoft or Riot documentation naming the exact service or protected path.

CAT00 classified Debian and Ubuntu package indices as unsuitable for bulk import licensing. As in CAT04, CAT06 uses the narrow evidence-citation interpretation: individual factual executable paths were reviewed, the public per-package file-list URL is cited, complete file lists are not copied, and package indices are not imported or redistributed.

### macOS artifact inspection

The probe used the pinned Homebrew cask API snapshot at tap commit `4ccf1a359b29fc9c842d563d0342a3c5490f9646` only to locate current vendor artifacts and cask metadata. It downloaded candidate artifacts sequentially, computed their SHA-256, listed archive/package contents without installing them, extracted only candidate outer `.app/Contents/Info.plist` files, and accepted an executable/bundle pair only when the outer application manifest was inspectable. Entries whose plist belonged to an installer rather than the installed product, a wrong white-label artifact, a generic wrapper/launcher, or a daemon/application identity mismatch were excluded.

Of the 39 macOS evidence rows, 34 are `pinned-match` rows where the downloaded artifact hash matched the cask-pinned SHA-256. Five are `no-pinned-hash` rows (`chromium`, `istat-menus`, `lastpass`, `resilio-sync`, and `viber`) whose cask uses a rolling/no-check artifact. For those rows the evidence manifest still records the exact downloaded artifact SHA-256, but the URL is not immutable through the cask pin; that limitation is explicit rather than hidden. Homebrew metadata is a locator/reference, not bulk-imported catalog content.

Deliberate macOS exclusions include expressvpn and private-internet-access because the inspectable plist belongs to the installer app rather than the installed VPN app; webex because the artifact was a wrong white-label bundle; audacity and minecraft because they produced generic wrapper/launcher executables; devin-desktop's `Devin` executable because it collides with the separate `devin` CLI entry; and tresorit-daemon because the inspectable outer `Tresorit.app` manifest does not evidence the background daemon identity.

### Linux package paths and the new protected-path boundary

Before CAT06, Linux `exe_path` identifiers were impossible by design: only macOS and Windows protected paths were accepted. CAT06 adds a narrow Linux boundary limited to root-owned system executable locations: `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/lib`, `/usr/games`, `/bin`, `/sbin`, `/lib`, `/lib64`, and `/libexec`. It deliberately excludes `/usr/local`, `/opt`, snap, Flatpak, user, portable, temporary, and distributionless vendor locations. This is documented in `docs/catalog-decisions.md` and `docs/catalog-contributing.md`.

The runtime host gate is explicit: FreeBSD and other non-Linux Unix-like platforms do not inherit these Linux package paths. All 112 Linux protected-path rows are beneath `/usr`: 84 in `/usr/bin`, 16 in `/usr/libexec`, 7 in `/usr/lib`, and 5 in `/usr/sbin`; the separate `gnome-session-binary` row is an executable-name identifier rather than a path. Three rows use Debian amd64 architecture-specific `/usr/lib/x86_64-linux-gnu/...` paths (`kio-workers`, `plasma-discover-notifier`, and `webkitgtk-network-process`). Debian package paths are evidence for that packaging and architecture, not universal Linux install truths. Other distributions, architectures, source installs, user installs, and package managers can differ.

CAT06 also inspected the referenced Debian amd64 `.deb` payload members sequentially rather than relying only on path names. All final 112 Linux `exe_path` rows are regular ELF executable members in their referenced packages. That audit corrected two initial candidates to their native payload paths (`/usr/bin/epiphany` and `/usr/libexec/gnome-session-binary`, with the latter also added as an evidenced executable name) and rejected `/usr/bin/gnome-maps` because it is only a symlink to a `gjs` script under `/usr/share`. CAT06 conservatively does not promote interpreter-launched front ends such as DNF to protected-path confidence because script-path attribution can be interpreter/argv shaped rather than the native executable-image evidence represented by these rows. The same boundary is explicit in the single-identifier outcomes for Gradle, Maven, npm, Lutris, and Yarn, whose reviewed Linux entry points resolve to interpreter-launched scripts or scripts outside the protected roots.

A Linux protected path is still path-shape evidence only. It is not signature verification or trust evidence, and absence of a path is not suspicious. Runtime lookup merely allows an exact normalized protected Linux executable path to use the existing protected-path confidence branch. That can change existing catalog/Scorecard identification and factor outcomes and downstream deterministic Assistant fact/suggestion ordering for exact matches, but CAT06 adds no new Scorecard factor or weight, no approved Assistant card/text, no firewall rule, and no enforcement behavior; it does not weaken collision lint or name-only caveats.

### Windows service/path evidence

The six Windows rows are exact official-document rows: Microsoft troubleshooting documentation names `%windir%\System32\CompatTelRunner.exe`; Microsoft Defender documentation names `MdCoreSvc`; Microsoft 365 troubleshooting uses `ClickToRunSvc`; Microsoft WSL documentation names `WSLService` and `C:\Windows\System32\wsl.exe`; and Riot clean-boot documentation names the `vgc` service. Ordinary Program Files/vendor install paths remain outside the protected-path boundary, so most Windows security and consumer entries remained skipped rather than being strengthened with writable-path guesses.

## Skipped and structural outcomes

Skip does not mean that no identifier exists anywhere. It means this reviewed evidence batch did not produce an acceptable distinct identifier under the catalog rules. The exact machine-readable distribution is:

| Skip/outcome code | Records |
|---|---:|
| `already-represented-by-normalized-exe-name` | 35 |
| `app-daemon-identity-mismatch` | 2 |
| `no-app-bundle-manifest-evidence` | 76 |
| `no-exact-service-or-protected-path-evidence` | 35 |
| `no-inspectable-macos-app-evidence` | 263 |
| `no-reviewed-package-file-list` | 7 |
| `no-second-identifier-evidence` | 4 |
| `outside-protected-path-boundary` | 1 |
| `script-or-interpreter-entry` | 8 |
| `separate-catalog-process-entry` | 1 |
| `separate-catalog-service-entry` | 3 |

The 435 records are target-gap records, not 435 distinct fully skipped entries. Multiple gaps can belong to one entry, partial entries can have one resolved and one unresolved gap, and structural representation records document why an apparently missing explicit row is already normalized to an existing key. The seven unresolved Linux entries are `dnf-package-manager`, `gdata-security-client`, `gnome-maps`, `kismet`, `openvas-scanner`, `openvasd`, and `snort`; their reasons are script/interpreter identity, outside the protected boundary, or no reviewed package file list.

## Runtime and artifact effect

CAT06 changes Rust catalog validation/runtime lookup code for the narrow Linux protected-path rule, adds focused builder/runtime tests, updates the independent final catalog consistency gate, adds the 158 identifier rows and 158 positive coverage rows, and freezes the evidence/skip/batch artifacts above. It does not add entries, aliases, expected domains, install-location hints, profiles, domain-purpose tags, port metadata, icons, Assistant cards or approved card text, daemon/IPC interfaces, threads, timers, network activity, or user-facing help/status copy. It does not change firewall behavior, enforcement, or Scorecard factor/weight definitions; existing Scorecard logic may still consume the newly available protected-path matches.

The implementation agent did not compile `snm-app` or regenerate the SQLite artifacts inside its memory-capped implementation phase. External verification therefore performed an initial catalog-builder refresh before workspace tests, snapshotted the refreshed artifact, rebuilt the catalog again, compared complete semantic row multisets, ran this read-only gate and the cumulative final catalog gate, and executed the focused catalog/builder tests.

External verification passed on 2026-12-31T05:40:27+01:00. `cargo fmt --check` passed, `cargo check --workspace` passed in 3.38s, workspace tests passed with aggregate 1484 passed/0 failed/14 ignored/100 filtered across 23 targets, `cargo check -p snm-fw --target x86_64-pc-windows-gnu` passed in 39.51s, and `cargo build --release` passed in 7m08s. The CAT06 gate passed exactly (`targets=544 additions=158 entries=154 linux=101/108 windows=5/37 mac_process=33/319 mac_bundle=0/76 single=117/151 skip_records=435 frozen_batches=exact sqlite_rows=exact`), the cumulative final catalog gate passed with matching embedded checksums, exact project TSV/SQLite multisets, and zero normalized duplicate core identifiers, catalog-builder tests passed 35/35, and focused catalog tests passed 55/55 with one pre-existing ignored performance benchmark. The verification cgroup memory peak was exactly 4096 MiB.

The committed primary SQLite artifact is 14,286,848 bytes with file SHA-256 `0514ce8e71ab18cd10266b89452af514032cb54430bde969a2206bce91f34976`, embedded content SHA-256 `f08b2e6a8b2bc5961662a434cf55132db3de4f20fb1d877cccf8f5d5622345db`, and semantic SHA-256 `d449d11aeafb79f46acb719ea9c13a63dd31598105b9dec9c90d80b3ccb38e1e` (14,464 entries, 64,302 identifiers, schema 5, catalog version 2026-12-31). The CC BY-SA artifact remains semantically unchanged at 118,784 bytes with file SHA-256 `ce2c9f7471ba45c60717cc93ef44e1eb123a969547b1e42789437a00b89682a7` and semantic SHA-256 `98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814`. Successive-builder semantic row multisets matched. Byte-for-byte reproducibility is not claimed because numeric row ids, insertion order, and build metadata are artifact layout details.

This is Linux compile/unit/builder/artifact evidence plus a Windows `snm-fw` compile-only cross-check. No Windows/macOS/FreeBSD runtime validation or real-hardware validation is claimed.

## Evidence inventory

| Entry | Type | Value | Evidence |
|---|---|---|---|
| `aide` | `exe_path` | `/usr/bin/aide` | https://packages.debian.org/trixie/amd64/aide/filelist |
| `aircrack-ng` | `exe_path` | `/usr/bin/aircrack-ng` | https://packages.debian.org/trixie/amd64/aircrack-ng/filelist |
| `akonadi-control` | `exe_path` | `/usr/bin/akonadi_control` | https://packages.debian.org/trixie/amd64/akonadi-server/filelist |
| `akonadi-davgroupware` | `exe_path` | `/usr/bin/akonadi_davgroupware_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-ews-resource` | `exe_path` | `/usr/bin/akonadi_ews_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-ewsmta-resource` | `exe_path` | `/usr/bin/akonadi_ewsmta_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-google-resource` | `exe_path` | `/usr/bin/akonadi_google_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-imap-resource` | `exe_path` | `/usr/bin/akonadi_imap_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-kolab-resource` | `exe_path` | `/usr/bin/akonadi_kolab_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-maildispatcher` | `exe_path` | `/usr/bin/akonadi_maildispatcher_agent` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-openxchange` | `exe_path` | `/usr/bin/akonadi_openxchange_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-pop3-resource` | `exe_path` | `/usr/bin/akonadi_pop3_resource` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-server` | `exe_path` | `/usr/bin/akonadiserver` | https://packages.debian.org/trixie/amd64/akonadi-server/filelist |
| `akregator` | `exe_path` | `/usr/bin/akregator` | https://packages.debian.org/trixie/amd64/akregator/filelist |
| `alfred` | `exe_name` | `Alfred` | https://cachefly.alfredapp.com/Alfred_4.8_1312.dmg |
| `alligator` | `exe_path` | `/usr/bin/alligator` | https://packages.debian.org/trixie/amd64/alligator/filelist |
| `appcleaner` | `exe_name` | `AppCleaner` | https://www.freemacsoft.net/downloads/AppCleaner_3.7.zip |
| `arp-scan` | `exe_path` | `/usr/sbin/arp-scan` | https://packages.debian.org/trixie/amd64/arp-scan/filelist |
| `bartender` | `exe_name` | `Bartender 7` | https://downloads.macbartender.com/Bartender7/updates/7-3-0/Bartender%207.zip |
| `bbedit` | `exe_name` | `BBEdit` | https://s3.amazonaws.com/BBSW-download/BBEdit_16.1.1.dmg |
| `bettertouchtool` | `exe_name` | `BetterTouchTool` | https://folivora.ai/releases/btt6.1267-2026122906.zip |
| `bmon` | `exe_path` | `/usr/bin/bmon` | https://packages.debian.org/trixie/amd64/bmon/filelist |
| `chromium` | `bundle_id` | `org.chromium.Chromium` | https://download-chromium.appspot.com/dl/Mac_Arm?type=snapshots |
| `cockpit` | `exe_path` | `/usr/lib/cockpit/cockpit-ws` | https://packages.debian.org/trixie/amd64/cockpit-ws/filelist |
| `compattelrunner` | `exe_path` | `C:\Windows\System32\CompatTelRunner.exe` | https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/wubr-troubleshooting-device-config-using-script |
| `coteditor` | `exe_name` | `CotEditor` | https://github.com/coteditor/CotEditor/releases/download/7.2.1/CotEditor_7.2.1.dmg |
| `darkstat` | `exe_path` | `/usr/sbin/darkstat` | https://packages.debian.org/trixie/amd64/darkstat/filelist |
| `deskflow` | `exe_path` | `/usr/bin/deskflow` | https://packages.debian.org/trixie/amd64/deskflow/filelist |
| `devin-desktop` | `bundle_id` | `com.exafunction.windsurf` | https://windsurf-stable.codeiumdata.com/darwin-arm64-dmg/stable/ff4183aacc5a3ecc18c8e9f9a1e94136878b822a-960dfbb97cdd712c2dc19fc0635548f3/Devin-darwin-arm64-3.18.13.dmg |
| `dig` | `exe_path` | `/usr/bin/dig` | https://packages.debian.org/trixie/amd64/bind9-dnsutils/filelist |
| `duckduckgo-browser` | `exe_name` | `DuckDuckGo` | https://staticcdn.duckduckgo.com/macos-desktop-browser/duckduckgo-1.220.0.907.dmg |
| `elisa` | `exe_path` | `/usr/bin/elisa` | https://packages.debian.org/trixie/amd64/elisa/filelist |
| `epiphany-web` | `exe_path` | `/usr/bin/epiphany` | https://packages.debian.org/trixie/amd64/epiphany-browser/filelist |
| `ettercap` | `exe_path` | `/usr/bin/ettercap` | https://packages.debian.org/trixie/amd64/ettercap-graphical/filelist |
| `evolution` | `exe_path` | `/usr/bin/evolution` | https://packages.debian.org/trixie/amd64/evolution/filelist |
| `falkon` | `exe_path` | `/usr/bin/falkon` | https://packages.debian.org/trixie/amd64/falkon/filelist |
| `figma` | `exe_name` | `Figma` | https://desktop.figma.com/mac-arm/Figma-126.13.7.zip |
| `flatpak-app` | `exe_path` | `/usr/bin/flatpak` | https://packages.debian.org/trixie/amd64/flatpak/filelist |
| `fping` | `exe_path` | `/usr/bin/fping` | https://packages.debian.org/trixie/amd64/fping/filelist |
| `freerdp` | `exe_path` | `/usr/bin/xfreerdp3` | https://packages.debian.org/trixie/amd64/freerdp3-x11/filelist |
| `geary` | `exe_path` | `/usr/bin/geary` | https://packages.debian.org/trixie/amd64/geary/filelist |
| `gimp` | `exe_name` | `gimp-3.2` | https://download.gimp.org/gimp/v3.2/macos/gimp-3.2.8-arm64.dmg |
| `gnome-boxes` | `exe_path` | `/usr/bin/gnome-boxes` | https://packages.debian.org/trixie/amd64/gnome-boxes/filelist |
| `gnome-builder` | `exe_path` | `/usr/bin/gnome-builder` | https://packages.debian.org/trixie/amd64/gnome-builder/filelist |
| `gnome-calculator` | `exe_path` | `/usr/bin/gnome-calculator` | https://packages.debian.org/trixie/amd64/gnome-calculator/filelist |
| `gnome-calendar` | `exe_path` | `/usr/bin/gnome-calendar` | https://packages.debian.org/trixie/amd64/gnome-calendar/filelist |
| `gnome-calls` | `exe_path` | `/usr/bin/gnome-calls` | https://packages.debian.org/trixie/amd64/gnome-calls/filelist |
| `gnome-connections` | `exe_path` | `/usr/bin/gnome-connections` | https://packages.debian.org/trixie/amd64/gnome-connections/filelist |
| `gnome-contacts` | `exe_path` | `/usr/bin/gnome-contacts` | https://packages.debian.org/trixie/amd64/gnome-contacts/filelist |
| `gnome-control-center` | `exe_path` | `/usr/bin/gnome-control-center` | https://packages.debian.org/trixie/amd64/gnome-control-center/filelist |
| `gnome-photos` | `exe_path` | `/usr/bin/gnome-photos` | https://packages.debian.org/trixie/amd64/gnome-photos/filelist |
| `gnome-podcasts` | `exe_path` | `/usr/bin/gnome-podcasts` | https://packages.debian.org/trixie/amd64/gnome-podcasts/filelist |
| `gnome-session` | `exe_name` | `gnome-session-binary` | https://packages.debian.org/trixie/amd64/gnome-session-bin/filelist |
| `gnome-session` | `exe_path` | `/usr/libexec/gnome-session-binary` | https://packages.debian.org/trixie/amd64/gnome-session-bin/filelist |
| `gnome-shell` | `exe_path` | `/usr/bin/gnome-shell` | https://packages.debian.org/trixie/amd64/gnome-shell/filelist |
| `goa-daemon` | `exe_path` | `/usr/libexec/goa-daemon` | https://packages.debian.org/trixie/amd64/gnome-online-accounts/filelist |
| `gsd-datetime` | `exe_path` | `/usr/libexec/gsd-datetime` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gsd-print-notifications` | `exe_path` | `/usr/libexec/gsd-print-notifications` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gsd-printer` | `exe_path` | `/usr/libexec/gsd-printer` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gsd-sharing` | `exe_path` | `/usr/libexec/gsd-sharing` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gvfs-afp` | `exe_path` | `/usr/libexec/gvfsd-afp` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-dav` | `exe_path` | `/usr/libexec/gvfsd-dav` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-dnssd` | `exe_path` | `/usr/libexec/gvfsd-dnssd` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-ftp` | `exe_path` | `/usr/libexec/gvfsd-ftp` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-google` | `exe_path` | `/usr/libexec/gvfsd-google` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-network` | `exe_path` | `/usr/libexec/gvfsd-network` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-nfs` | `exe_path` | `/usr/libexec/gvfsd-nfs` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-sftp` | `exe_path` | `/usr/libexec/gvfsd-sftp` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-wsdd` | `exe_path` | `/usr/libexec/gvfsd-wsdd` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfsd-smb` | `exe_path` | `/usr/libexec/gvfsd-smb` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `handbrake` | `exe_name` | `HandBrake` | https://handbrake.fr/rotation.php?file=HandBrake-1.12.0.dmg&update=true |
| `host` | `exe_path` | `/usr/bin/host` | https://packages.debian.org/trixie/amd64/bind9-host/filelist |
| `hping3` | `exe_path` | `/usr/sbin/hping3` | https://packages.debian.org/trixie/amd64/hping3/filelist |
| `iftop` | `exe_path` | `/usr/sbin/iftop` | https://packages.debian.org/trixie/amd64/iftop/filelist |
| `insync` | `bundle_id` | `com.insynchq.insync` | https://cdn.insynchq.com/builds/mac/Insync-3.9.9.60038.dmg |
| `istat-menus` | `exe_name` | `iStat Menus` | https://cdn.istatmenus.app/files/istatmenus7/versions/iStatMenus7.50.3.zip |
| `jellyfin-media-player` | `exe_name` | `Jellyfin Media Player` | https://github.com/jellyfin/jellyfin-media-player/releases/download/v1.12.0/JellyfinMediaPlayer-1.12.0-AppleSilicon.dmg |
| `kasts` | `exe_path` | `/usr/bin/kasts` | https://packages.debian.org/trixie/amd64/kasts/filelist |
| `kde-inotify-survey` | `exe_path` | `/usr/bin/kde-inotify-survey` | https://packages.debian.org/trixie/amd64/kde-inotify-survey/filelist |
| `kdeconnect` | `exe_path` | `/usr/bin/kdeconnectd` | https://packages.debian.org/trixie/amd64/kdeconnect/filelist |
| `kget` | `exe_path` | `/usr/bin/kget` | https://packages.debian.org/trixie/amd64/kget/filelist |
| `kgpg` | `exe_path` | `/usr/bin/kgpg` | https://packages.debian.org/trixie/amd64/kgpg/filelist |
| `kio-workers` | `exe_path` | `/usr/lib/x86_64-linux-gnu/libexec/kf6/kiod6` | https://packages.debian.org/trixie/amd64/kio6/filelist |
| `kleopatra` | `exe_path` | `/usr/bin/kleopatra` | https://packages.debian.org/trixie/amd64/kleopatra/filelist |
| `kmail` | `exe_path` | `/usr/bin/kmail` | https://packages.debian.org/trixie/amd64/kmail/filelist |
| `konqueror` | `exe_path` | `/usr/bin/konqueror` | https://packages.debian.org/trixie/amd64/konqueror/filelist |
| `kontact` | `exe_path` | `/usr/bin/kontact` | https://packages.debian.org/trixie/amd64/kontact/filelist |
| `konversation` | `exe_path` | `/usr/bin/konversation` | https://packages.debian.org/trixie/amd64/konversation/filelist |
| `kopia` | `exe_name` | `KopiaUI` | https://github.com/kopia/kopia/releases/download/v0.23.1/KopiaUI-0.23.1-arm64.dmg |
| `korganizer` | `exe_path` | `/usr/bin/korganizer` | https://packages.debian.org/trixie/amd64/korganizer/filelist |
| `krdc` | `exe_path` | `/usr/bin/krdc` | https://packages.debian.org/trixie/amd64/krdc/filelist |
| `krfb` | `exe_path` | `/usr/bin/krfb` | https://packages.debian.org/trixie/amd64/krfb/filelist |
| `krfb-virtualmonitor` | `exe_path` | `/usr/bin/krfb-virtualmonitor` | https://packages.debian.org/trixie/amd64/krfb/filelist |
| `ktorrent` | `exe_path` | `/usr/bin/ktorrent` | https://packages.debian.org/trixie/amd64/ktorrent/filelist |
| `kweather` | `exe_path` | `/usr/bin/kweather` | https://packages.debian.org/trixie/amd64/kweather/filelist |
| `lastpass` | `exe_name` | `LastPass` | https://download.cloud.lastpass.com/mac/LastPass.dmg |
| `logseq` | `exe_name` | `Logseq` | https://github.com/logseq/logseq/releases/download/2.0.4/Logseq-darwin-arm64-2.0.4.dmg |
| `mattermost` | `exe_name` | `Mattermost` | https://releases.mattermost.com/desktop/6.4.3/mattermost-desktop-6.4.3-mac-arm64.zip |
| `msmpeng` | `win_service` | `MdCoreSvc` | https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows |
| `nautilus` | `exe_path` | `/usr/bin/nautilus` | https://packages.debian.org/trixie/amd64/nautilus/filelist |
| `nbtscan` | `exe_path` | `/usr/bin/nbtscan` | https://packages.debian.org/trixie/amd64/nbtscan/filelist |
| `neochat` | `exe_path` | `/usr/bin/neochat` | https://packages.debian.org/trixie/amd64/neochat/filelist |
| `nethogs` | `exe_path` | `/usr/sbin/nethogs` | https://packages.debian.org/trixie/amd64/nethogs/filelist |
| `ngrep` | `exe_path` | `/usr/bin/ngrep` | https://packages.debian.org/trixie/amd64/ngrep/filelist |
| `notion` | `exe_name` | `Notion` | https://desktop-release.notion-static.com/Notion-7.48.0-arm64.dmg |
| `officeclicktorun` | `win_service` | `ClickToRunSvc` | https://learn.microsoft.com/en-us/troubleshoot/microsoft-365-apps/office-suite-issues/error-when-starting-apps |
| `orion` | `exe_name` | `Orion` | https://cdn.kagi.com/updates/26_0/156.zip |
| `parallels-desktop` | `exe_name` | `prl_client_app` | https://download.parallels.com/desktop/v27/27.1.0-58756/ParallelsDesktop-27.1.0-58756.dmg |
| `parole` | `exe_path` | `/usr/bin/parole` | https://packages.debian.org/trixie/amd64/parole/filelist |
| `plasma-discover` | `exe_path` | `/usr/bin/plasma-discover` | https://packages.debian.org/trixie/amd64/plasma-discover/filelist |
| `plasma-discover-notifier` | `exe_path` | `/usr/lib/x86_64-linux-gnu/libexec/DiscoverNotifier` | https://packages.debian.org/trixie/amd64/plasma-discover/filelist |
| `plasma-discover-update` | `exe_path` | `/usr/bin/plasma-discover-update` | https://packages.debian.org/trixie/amd64/plasma-discover/filelist |
| `postbox` | `exe_name` | `postbox` | https://dist.postbox-inc.com/7.0.65/mac/postbox-7.0.65-mac64.dmg |
| `prometheus` | `exe_path` | `/usr/bin/prometheus` | https://packages.debian.org/trixie/amd64/prometheus/filelist |
| `proton-mail-bridge` | `exe_name` | `Proton Mail Bridge` | https://github.com/ProtonMail/proton-bridge/releases/download/v3.27.3/Bridge-Installer.dmg |
| `qbittorrent` | `bundle_id` | `org.qbittorrent.qBittorrent` | https://downloads.sourceforge.net/qbittorrent/qbittorrent-mac/qbittorrent-5.3.2/qbittorrent-5.3.2.dmg |
| `qbittorrent` | `exe_path` | `/usr/bin/qbittorrent` | https://packages.debian.org/trixie/amd64/qbittorrent/filelist |
| `qtwebengineprocess` | `exe_path` | `/usr/lib/qt6/libexec/QtWebEngineProcess` | https://packages.debian.org/trixie/amd64/libqt6webenginecore6-bin/filelist |
| `raycast` | `exe_name` | `Raycast` | https://x.raycast-releases.com/download?platform=macos&architecture=arm64&version=2.18.1.0 |
| `rectangle` | `exe_name` | `Rectangle` | https://github.com/rxhanson/Rectangle/releases/download/v2.0.7/Rectangle2.0.7.dmg |
| `remmina` | `exe_path` | `/usr/bin/remmina` | https://packages.debian.org/trixie/amd64/remmina/filelist |
| `resilio-sync` | `exe_name` | `Resilio Sync` | https://download-cdn.resilio.com/stable/mac/osx/0/Resilio-Sync.dmg |
| `rhythmbox` | `exe_path` | `/usr/bin/rhythmbox` | https://packages.debian.org/trixie/amd64/rhythmbox/filelist |
| `riot-vanguard` | `win_service` | `vgc` | https://support-valorant.riotgames.com/hc/en-us/articles/45612222649619-How-to-Perform-Clean-Boot |
| `roblox` | `exe_name` | `RobloxPlayer` | https://setup.rbxcdn.com/mac/arm64/version-fa2c38e97b164862-RobloxPlayer.zip |
| `signon-ui` | `exe_path` | `/usr/bin/signon-ui` | https://packages.debian.org/trixie/amd64/signon-ui-qt/filelist |
| `signond` | `exe_path` | `/usr/bin/signond` | https://packages.debian.org/trixie/amd64/signond/filelist |
| `smbclient` | `exe_path` | `/usr/bin/smbclient` | https://packages.debian.org/trixie/amd64/smbclient/filelist |
| `sourcetree` | `exe_name` | `Sourcetree` | https://product-downloads.atlassian.com/software/sourcetree/ga/Sourcetree_4.2.21_326.zip |
| `spark-mail` | `exe_name` | `Spark Desktop` | https://downloads.sparkmailapp.com/Spark3/mac/dist/3.34.0.142143/Spark.zip |
| `spice-gtk-client` | `exe_path` | `/usr/bin/spicy` | https://packages.debian.org/trixie/amd64/spice-client-gtk/filelist |
| `systemd-resolved` | `exe_path` | `/usr/lib/systemd/systemd-resolved` | https://packages.debian.org/trixie/amd64/systemd-resolved/filelist |
| `tcpdump` | `exe_path` | `/usr/bin/tcpdump` | https://packages.debian.org/trixie/amd64/tcpdump/filelist |
| `tcpflow` | `exe_path` | `/usr/bin/tcpflow` | https://packages.debian.org/trixie/amd64/tcpflow/filelist |
| `telegram-desktop` | `bundle_id` | `com.tdesktop.Telegram` | https://td.telegram.org/mac/td-setup-mac-7.6.0.dmg |
| `the-unarchiver` | `bundle_id` | `com.macpaw.site.theunarchiver` | https://dl.devmate.com/com.macpaw.site.theunarchiver/147/1742287964/TheUnarchiver-147.zip |
| `the-unarchiver` | `exe_name` | `The Unarchiver` | https://dl.devmate.com/com.macpaw.site.theunarchiver/147/1742287964/TheUnarchiver-147.zip |
| `thunar` | `exe_path` | `/usr/bin/thunar` | https://packages.debian.org/trixie/amd64/thunar/filelist |
| `tidal` | `exe_name` | `TIDAL` | https://download.tidal.com/desktop/mac/TIDAL.arm64.2.49.0.zip |
| `tigervnc` | `exe_name` | `vncviewer` | https://downloads.sourceforge.net/tigervnc/TigerVNC-1.16.2.dmg |
| `tokodon` | `exe_path` | `/usr/bin/tokodon` | https://packages.debian.org/trixie/amd64/tokodon/filelist |
| `totem` | `exe_path` | `/usr/bin/totem` | https://packages.debian.org/trixie/amd64/totem/filelist |
| `transmit` | `exe_name` | `Transmit` | https://download-cdn.panic.com/transmit/Transmit%205.11.7.zip |
| `utm` | `exe_name` | `UTM` | https://github.com/utmapp/UTM/releases/download/v5.0.9-2/UTM.dmg |
| `viber` | `exe_name` | `Viber` | https://download.viber.com/desktop/mac/online/Viber.dmg |
| `virt-viewer` | `exe_path` | `/usr/bin/virt-viewer` | https://packages.debian.org/trixie/amd64/virt-viewer/filelist |
| `waypipe` | `exe_path` | `/usr/bin/waypipe` | https://packages.debian.org/trixie/amd64/waypipe/filelist |
| `wayvnc` | `exe_path` | `/usr/bin/wayvnc` | https://packages.debian.org/trixie/amd64/wayvnc/filelist |
| `webkitgtk-network-process` | `exe_path` | `/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1/WebKitNetworkProcess` | https://packages.debian.org/trixie/amd64/libwebkit2gtk-4.1-0/filelist |
| `weston` | `exe_path` | `/usr/bin/weston` | https://packages.debian.org/trixie/amd64/weston/filelist |
| `whois` | `exe_path` | `/usr/bin/whois` | https://packages.debian.org/trixie/amd64/whois/filelist |
| `wsl` | `exe_path` | `C:\Windows\System32\wsl.exe` | https://learn.microsoft.com/en-us/windows/wsl/opensource |
| `wsl` | `win_service` | `WSLService` | https://learn.microsoft.com/en-us/windows/wsl/faq |
| `x11vnc` | `exe_path` | `/usr/bin/x11vnc` | https://packages.debian.org/trixie/amd64/x11vnc/filelist |
| `x2x` | `exe_path` | `/usr/bin/x2x` | https://packages.debian.org/trixie/amd64/x2x/filelist |
| `xfce4-panel` | `exe_path` | `/usr/bin/xfce4-panel` | https://packages.debian.org/trixie/amd64/xfce4-panel/filelist |
| `xorg-server` | `exe_path` | `/usr/lib/xorg/Xorg` | https://packages.debian.org/trixie/amd64/xserver-xorg-core/filelist |
| `xwayland` | `exe_path` | `/usr/bin/Xwayland` | https://packages.debian.org/trixie/amd64/xwayland/filelist |

## Caveats

- Evidence is Linux-host source/package/artifact/document review plus compile-time/test evidence after external verification; no Windows, macOS, or FreeBSD runtime inventory validation is claimed.
- The macOS probe inspected application artifacts without installing or executing them. Artifact contents are evidence for the inspected distribution artifact, not proof of every installed copy or future version.
- Five rolling/no-check macOS artifacts are not immutable through a cask hash even though their downloaded SHA-256 is recorded.
- Debian package file paths are distribution/version/architecture evidence, not universal Linux truths.
- Windows service names and protected paths are documented identifiers, not signatures; writable vendor install locations remain excluded.
- Unresolved skips are future evidence work. They are not negative security verdicts and must not be treated as suspicious by themselves.
