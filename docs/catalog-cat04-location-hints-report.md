# Catalog CAT04 install-location report

This report records the CAT04 install-location enrichment reviewed on 2026-12-31 UTC. It is evidence for explanatory catalog metadata only. Install-location facts are documented usual locations, not exhaustive installation proofs. They are not signatures, trust verdicts, or statements that software is safe or unsafe. In particular, this data is not a firewall input, Scorecard input, automatic-decision input, or enforcement policy. Absence of a hint is not evidence that an installation is unusual.

## Scope and deterministic target snapshot

The owner requirement was to add rows to `core-location-hints.tsv` for at least 250 entries, from the pre-CAT04 baseline of 49 rows, prioritising the CAT03 network-facing categories plus security and remote-access. CAT04 uses the strict interpretation: the batch itself covers exactly 254 distinct target entries, so the requirement is satisfied even before counting pre-existing hinted entries. The target snapshot is `docs/cat04-target-snapshot.tsv`; it is sorted by entry name and records target index, batch, catalog metadata, selected folder, and the package-file evidence path where package evidence was used.

The exact pre-CAT04 baseline is frozen in `.devin/task-inputs/catalog/cat04/pre-cat04-location-hints.expected.tsv`. The exact new-row manifests are frozen in `batch1.expected.tsv` through `batch6.expected.tsv` in the same directory. Those files are reconciliation evidence only; the builder reads only `catalog-sources/core-location-hints.tsv`.

The 254 targets are grouped in six contiguous batches in sorted target-index order. Batches of 40 to 50 entries are used: Batch 1 size 43, Batch 2 size 43, and Batches 3-6 size 42 each. This is a data batching/reporting boundary, not a behavior boundary.

## Exact outcome

| Measure | Count |
|---|---:|
| target entries enriched in CAT04 | 254 |
| new install-location rows | 254 |
| pre-CAT04 rows preserved | 49 |
| total rows in `core-location-hints.tsv` after CAT04 | 303 |
| distinct entries with at least one hint after CAT04 | 278 |
| target entries that already had a non-Linux hint | 2 (`firefox`, `git-scm`) |
| newly hinted distinct entries | 252 |
| rows using Debian package-file-list evidence | 250 |
| rows using vendor install-documentation evidence | 4 |
| rows using `real-install` evidence | 0 |
| skipped entries in `docs/cat04-skipped.tsv` | 25 |
| maximum rows for one entry after CAT04 | 4 |

Every target has exactly one new Linux row. No target is also present in the skipped list. CAT04 adds no new catalog entries, so `coverage-names.tsv` correctly has no CAT04 coverage-row additions; the owner series coverage-row rule applies to newly created entries rather than additive facts for existing entries.

### Batch outcome

| Batch | Targets | Target indexes |
|---:|---:|---|
| 1 | 43 | 1-43 |
| 2 | 43 | 44-86 |
| 3 | 42 | 87-128 |
| 4 | 42 | 129-170 |
| 5 | 42 | 171-212 |
| 6 | 42 | 213-254 |

### Category distribution of the 254 target rows

| Category | Rows |
|---|---:|
| `audio-video` | 2 |
| `backup` | 3 |
| `bluetooth` | 1 |
| `cloud-sync` | 1 |
| `containers` | 3 |
| `desktop` | 17 |
| `desktop-integration` | 30 |
| `development` | 19 |
| `email` | 4 |
| `file-sharing` | 17 |
| `file-transfer` | 5 |
| `firmware-update` | 1 |
| `gaming` | 1 |
| `ipc` | 1 |
| `logging` | 4 |
| `network-discovery` | 1 |
| `network-tools` | 35 |
| `networking` | 25 |
| `operating-system` | 2 |
| `password-manager` | 1 |
| `power-management` | 1 |
| `printing` | 2 |
| `productivity` | 2 |
| `remote-access` | 21 |
| `scheduling` | 1 |
| `security` | 10 |
| `server` | 5 |
| `session-management` | 11 |
| `software-management` | 4 |
| `storage` | 1 |
| `streaming-media` | 1 |
| `system-management` | 11 |
| `time-synchronization` | 2 |
| `update` | 1 |
| `user-management` | 1 |
| `virtualization` | 3 |
| `vpn` | 2 |
| `web-browser` | 2 |

Exactly 90 target rows are in the owner-prioritised CAT03-plus-security category set. That priority subset includes 10 `security` rows and 21 `remote-access` rows. The remaining rows are high-confidence Linux system, desktop, networking, server, and application entries used to complete the owner-required coverage count after the evidence-first priority review. Priority coverage is best-effort rather than exhaustive: many commercial cross-platform entries have no reviewed Debian package evidence, do not support Linux, use user-selected/portable locations, or did not have sufficiently fixed official install-location evidence incorporated in this batch. Their absence is not evidence that no install location exists.

## Evidence rule and source selection

All 254 new rows use `source_type=official-doc` and an HTTPS source reference. No row uses `real-install`.

### Debian package file lists

250 rows use per-entry Debian package file-list pages as evidence. The review used the Debian trixie `main`, `contrib`, and `non-free` `Contents-amd64`, `Contents-all`, and `binary-amd64/Packages` indices retrieved from `deb.debian.org` on 2026-12-31, then checked that every `evidence_package`/`evidence_path` pair in the target snapshot appeared in those indices. All 250 package-evidence mappings were present. Architecture-independent packages use the Debian `/all/` file-list URL; architecture-dependent packages use `/amd64/`. The indices themselves are not committed or bulk-imported.

CAT00 classified Debian and Ubuntu package file-list indices as not usable for bulk import licensing. CAT04 nevertheless explicitly allows “a package file list” as evidence. The adaptation applied here is narrow: the public per-package file-list page is cited as evidence for one reviewed install-folder fact, the full file list is not copied, and no package database is bulk-imported. This interpretation is recorded in `docs/catalog-decisions.md`.

Where a package installs both a compatibility/wrapper link in `usr/bin` or `usr/sbin` and the real payload executable in an application or versioned library directory, CAT04 records the payload directory. In particular, `bluetoothd` uses `/usr/libexec/bluetooth`, `chromium` uses `/usr/lib/chromium`, `firefox` uses `/usr/lib/firefox-esr`, `go` uses `/usr/lib/go-1.24/bin`, `mozilla-thunderbird` uses `/usr/lib/thunderbird`, and `xorg-server` uses `/usr/lib/xorg`. This avoids treating a wrapper-link directory as the usual runtime payload folder.

### Vendor install documentation

Four rows use vendor install documentation rather than Debian evidence because the software is not present in the reviewed Debian trixie package evidence but the vendor documents a fixed Linux install prefix:

| Entry | Install folder | Evidence |
|---|---|---|
| `wazuh-agent` | `/var/ossec` | https://documentation.wazuh.com/current/user-manual/reference/unattended-installation.html |
| `ossec-hids` | `/var/ossec` | https://www.ossec.net/docs/docs/manual/installation/install-source.html |
| `zeek` | `/opt/zeek` | https://docs.zeek.org/en/current/install.html |
| `osquery` | `/opt/osquery` | https://osquery.readthedocs.io/en/stable/installation/install-linux/ |

The Wazuh reference documents `/var/ossec` as the agent install location. The OSSEC install documentation uses `/var/ossec/bin/ossec-control`. The Zeek install documentation names `/opt/zeek` as the primary binary-package prefix. The osquery Linux install documentation lists daemon and shell files under `/opt/osquery`. These are install prefixes, not claims that every deployment uses the default.

## Skipped entries

The machine-readable skipped list is `docs/cat04-skipped.tsv`. It records entries that were considered during prioritised review but for which CAT04 did not incorporate evidence. Skip-not-stop was applied; absence from this list does not mean every unhinted catalog entry was reviewed exhaustively.

| Skip code | Entries | Entry names |
|---|---:|---|
| `ambiguous-package-name` | 6 | `alfred`, `arc`, `microsoft-onedrive`, `notion`, `parsec`, `profiles` |
| `no-reviewed-package-file-list` | 14 | `element`, `falco`, `greenbone-vulnerability-manager`, `heroic`, `input-leap`, `joplin`, `openvas-scanner`, `openvasd`, `snort`, `tailscale`, `telegram-desktop`, `tetragon`, `xpra`, `zotero` |
| `platform-and-package-mismatch` | 5 | `certutil`, `contactsd`, `dwm`, `nslookup`, `wsl` |

`ambiguous-package-name` means a Debian package with a colliding name was identified as a different product and was not used. `platform-and-package-mismatch` means the available package evidence was for a different platform or tool than the catalog entry. `no-reviewed-package-file-list` means no matching entry was found in the reviewed Debian trixie main/contrib/non-free evidence and no sufficiently fixed official install-location document was incorporated in this batch. The Snort row is more specific: the reviewed official source-install documentation uses a customizable prefix rather than one fixed install folder.

## Platform and distribution limitations

All 254 new rows are Linux rows. Existing macOS and Windows rows were preserved but not expanded in this batch. This is a coverage limitation, not a claim that the applications are Linux-only. The Debian paths are evidence for Debian trixie packaging and often match other Linux distributions, but they are not universal Linux truths; package-manager, distribution, user, and source installs can differ. `/opt/zeek`, `/opt/osquery`, and `/var/ossec` are vendor-documented defaults or package prefixes and can also be customized in some installation methods.

One row records one entry and one OS. Multiple rows for an entry remain possible when evidence supports multiple usual folders or platforms. These hints are explanatory data for the existing catalog install-folder review/context logic; they do not expand hardcoded protected-path matching and do not themselves create a Scorecard factor.

## Budget evidence

The generated catalog was rebuilt during implementation with the already compiled debug `target/debug/catalog-builder` binary, without invoking cargo compilation in the implementation agent. The builder lint and licence check passed. The read-only cumulative `.devin/check-catalog-final.sh` gate passed with exact TSV/SQLite multisets and matching embedded checksums. External CAT04 verification then independently reran the builder, semantic snapshot/compare, cumulative catalog-final gate, builder tests, and focused catalog tests; all passed.

| Budget measure | CAT00 baseline | CAT04 implementation measurement | Result |
|---|---:|---:|---|
| primary `catalog.sqlite` size | 14,172,160 bytes | 14,258,176-14,290,944 bytes across implementation rebuilds | under 22 MB |
| size change from post-CAT03 artifact | 14,225,408 bytes post-CAT03 | +32,768 to +65,536 bytes across implementation rebuilds | small additive growth |
| cold load median | 367.116 ms | 351.011 ms | within baseline +10% |
| cold load p95 | 415.596 ms | 365.413 ms | within baseline +10% |
| harness RSS after load/250 ms idle median | 8,008 KiB | 7,982 KiB | no increase |

The primary artifact remains below the series 22 MB budget even at the largest observed implementation rebuild size: 7,709,056 bytes of headroom when MB is decimal, or 8,777,728 bytes when interpreted as 22 MiB. The small size variation is SQLite artifact layout/page allocation caused by non-deterministic insertion order; the semantic row multisets were snapshot/rebuilt/compared unchanged, so these sizes are not different catalog content. The final implementation semantic fingerprints are main catalog `7cb96af2be552b3efec8d2ab087c286f4f215a0dc9f67c0037394e50fe486062` and CC BY-SA catalog `98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814`. The CC BY-SA artifact remains 118,784 bytes and has no additive CAT04 rows. Load/RSS measurements reused the CAT00 temporary debug-profile catalog-only harness on the same Linux host, with 30 sequential cold-process/cache-invalidated load runs inside `.devin/run-capped.sh`; they are comparison measurements, not release-binary GUI idle-performance claims.

Lookup timings used the same CAT00 harness method: three sequential runs, 240 samples per row after a warm-up hit and miss. Values below are the median of the three run-level values. Every measured p95 is within the CAT00 baseline plus 10%.

| Lookup kind | CAT00 median run p95 | CAT04 median run p95 | +10% limit |
|---|---:|---:|---:|
| process hit | 17.095 µs | 16.157 µs | 18.805 µs |
| process miss | 70.838 µs | 66.619 µs | 77.922 µs |
| exe-name hit | 14.404 µs | 14.291 µs | 15.844 µs |
| exe-name miss | 18.432 µs | 17.136 µs | 20.275 µs |
| bundle-id hit | 14.269 µs | 14.186 µs | 15.696 µs |
| bundle-id miss | 17.331 µs | 17.276 µs | 19.064 µs |
| domain hit | 203.927 µs | 216.428 µs | 224.320 µs |
| domain miss | 202.812 µs | 203.818 µs | 223.093 µs |

CAT04 changes no runtime code, threads, timers, polling, daemon interface, or network activity. It therefore has no mechanism to add idle CPU or wake-ups; the dedicated CPU/leak/resource gates remain later quality rows rather than CAT04 evidence.

## Final verification outcome

External CAT04 verification passed at 2026-12-31T01:32:29+01:00. `cargo fmt --check` passed, `cargo check --workspace` passed in 0.86 seconds, workspace tests passed with aggregate 1481 passed/0 failed/14 ignored/100 filtered across 23 targets, the Windows snm-fw cross-check was correctly skipped because no firewall/core/daemon source changed, and `cargo build --release` passed in 0.51 seconds. The CAT04 read-only gate passed with 254 targets, 254 new Linux rows, 25 skipped entries, and 278 distinct hinted entries. Semantic snapshot/rebuild/compare passed: the complete semantic row multisets were unchanged, with main semantic SHA-256 `7cb96af2be552b3efec8d2ab087c286f4f215a0dc9f67c0037394e50fe486062` and CC BY-SA semantic SHA-256 `98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814`; byte-for-byte SQLite reproducibility is explicitly not claimed because insertion order/page layout are artifact details. The final primary artifact is 14,278,656 bytes with file SHA-256 `d31531c838bcdcb114d0b136ece68597243cb5acff954177d5e49952aa55135e`; the CC BY-SA artifact is 118,784 bytes with file SHA-256 `67cf0a4b91332a3a1697bed35e5908ad8e577f0c8a577260db7aeb881edca607`. The cumulative catalog-final gate passed with exact multisets/checksums and zero normalized duplicate core identifiers. Catalog-builder tests passed 35/35, and focused catalog library tests passed 53/53 plus one pre-existing ignored performance benchmark. The verification cgroup peak was 1294 MiB.

This remains Linux compile/unit/builder/artifact evidence plus document/package review. It is not runtime install validation, not release GUI runtime validation, and not Windows/macOS/FreeBSD validation. Quality/security/leak/CPU gates remain dedicated later rows.

## Evidence appendix

The following table maps every target entry to its selected Linux folder and exact source reference. The target snapshot additionally records the package and exact package-evidence path for the 250 Debian rows.

| Entry | Linux install folder | Source reference |
|---|---|---|
| `accounts-daemon` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/accountsservice/filelist |
| `aide` | `/usr/bin` | https://packages.debian.org/trixie/amd64/aide/filelist |
| `aircrack-ng` | `/usr/bin` | https://packages.debian.org/trixie/amd64/aircrack-ng/filelist |
| `akonadi-control` | `/usr/bin` | https://packages.debian.org/trixie/amd64/akonadi-server/filelist |
| `akonadi-davgroupware` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-ews-resource` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-ewsmta-resource` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-google-resource` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-imap-resource` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-kolab-resource` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-maildispatcher` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-openxchange` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-pop3-resource` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdepim-runtime/filelist |
| `akonadi-server` | `/usr/bin` | https://packages.debian.org/trixie/amd64/akonadi-server/filelist |
| `akregator` | `/usr/bin` | https://packages.debian.org/trixie/amd64/akregator/filelist |
| `alligator` | `/usr/bin` | https://packages.debian.org/trixie/amd64/alligator/filelist |
| `ansible` | `/usr/bin` | https://packages.debian.org/trixie/all/ansible-core/filelist |
| `apache-httpd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/apache2-bin/filelist |
| `apt-package-manager` | `/usr/bin` | https://packages.debian.org/trixie/amd64/apt/filelist |
| `aria2` | `/usr/bin` | https://packages.debian.org/trixie/amd64/aria2/filelist |
| `arp-scan` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/arp-scan/filelist |
| `auditd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/auditd/filelist |
| `avahi-daemon` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/avahi-daemon/filelist |
| `bettercap` | `/usr/bin` | https://packages.debian.org/trixie/amd64/bettercap/filelist |
| `bluetoothd` | `/usr/libexec/bluetooth` | https://packages.debian.org/trixie/amd64/bluez/filelist |
| `bmon` | `/usr/bin` | https://packages.debian.org/trixie/amd64/bmon/filelist |
| `borgbackup` | `/usr/bin` | https://packages.debian.org/trixie/amd64/borgbackup/filelist |
| `calibre` | `/usr/bin` | https://packages.debian.org/trixie/all/calibre/filelist |
| `cargo` | `/usr/bin` | https://packages.debian.org/trixie/amd64/cargo/filelist |
| `chromium` | `/usr/lib/chromium` | https://packages.debian.org/trixie/amd64/chromium/filelist |
| `chronyd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/chrony/filelist |
| `clamav` | `/usr/bin` | https://packages.debian.org/trixie/amd64/clamav/filelist |
| `cockpit` | `/usr/lib/cockpit` | https://packages.debian.org/trixie/amd64/cockpit-ws/filelist |
| `containerd` | `/usr/bin` | https://packages.debian.org/trixie/amd64/containerd/filelist |
| `cron` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/cron/filelist |
| `crowdsec` | `/usr/bin` | https://packages.debian.org/trixie/amd64/crowdsec/filelist |
| `cups-browsed` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/cups-browsed/filelist |
| `cupsd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/cups-daemon/filelist |
| `curl` | `/usr/bin` | https://packages.debian.org/trixie/amd64/curl/filelist |
| `darkstat` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/darkstat/filelist |
| `dbus-daemon` | `/usr/bin` | https://packages.debian.org/trixie/amd64/dbus-daemon/filelist |
| `deluge` | `/usr/bin` | https://packages.debian.org/trixie/all/deluge-gtk/filelist |
| `deskflow` | `/usr/bin` | https://packages.debian.org/trixie/amd64/deskflow/filelist |
| `dig` | `/usr/bin` | https://packages.debian.org/trixie/amd64/bind9-dnsutils/filelist |
| `dirmngr` | `/usr/bin` | https://packages.debian.org/trixie/amd64/dirmngr/filelist |
| `dnsmasq` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/dnsmasq-base/filelist |
| `dockerd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/docker.io/filelist |
| `drkonqi-sentry-postman` | `/usr/lib/x86_64-linux-gnu/libexec` | https://packages.debian.org/trixie/amd64/drkonqi/filelist |
| `elisa` | `/usr/bin` | https://packages.debian.org/trixie/amd64/elisa/filelist |
| `emacs` | `/usr/bin` | https://packages.debian.org/trixie/amd64/emacs-gtk/filelist |
| `epiphany-web` | `/usr/bin` | https://packages.debian.org/trixie/amd64/epiphany-browser/filelist |
| `ettercap` | `/usr/bin` | https://packages.debian.org/trixie/amd64/ettercap-graphical/filelist |
| `evolution` | `/usr/bin` | https://packages.debian.org/trixie/amd64/evolution/filelist |
| `evolution-addressbook-factory` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/evolution-data-server/filelist |
| `evolution-calendar-factory` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/evolution-data-server/filelist |
| `falkon` | `/usr/bin` | https://packages.debian.org/trixie/amd64/falkon/filelist |
| `ffuf` | `/usr/bin` | https://packages.debian.org/trixie/amd64/ffuf/filelist |
| `filezilla` | `/usr/bin` | https://packages.debian.org/trixie/amd64/filezilla/filelist |
| `firefox` | `/usr/lib/firefox-esr` | https://packages.debian.org/trixie/amd64/firefox-esr/filelist |
| `flameshot` | `/usr/bin` | https://packages.debian.org/trixie/amd64/flameshot/filelist |
| `flatpak-app` | `/usr/bin` | https://packages.debian.org/trixie/amd64/flatpak/filelist |
| `fping` | `/usr/bin` | https://packages.debian.org/trixie/amd64/fping/filelist |
| `freerdp` | `/usr/bin` | https://packages.debian.org/trixie/amd64/freerdp3-x11/filelist |
| `fwupd` | `/usr/libexec/fwupd` | https://packages.debian.org/trixie/amd64/fwupd/filelist |
| `gdm` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/gdm3/filelist |
| `geary` | `/usr/bin` | https://packages.debian.org/trixie/amd64/geary/filelist |
| `geoclue` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/geoclue-2.0/filelist |
| `git-scm` | `/usr/bin` | https://packages.debian.org/trixie/amd64/git/filelist |
| `github-cli` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gh/filelist |
| `gnome-boxes` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-boxes/filelist |
| `gnome-builder` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-builder/filelist |
| `gnome-calculator` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-calculator/filelist |
| `gnome-calendar` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-calendar/filelist |
| `gnome-calls` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-calls/filelist |
| `gnome-connections` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-connections/filelist |
| `gnome-contacts` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-contacts/filelist |
| `gnome-control-center` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-control-center/filelist |
| `gnome-initial-setup` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-initial-setup/filelist |
| `gnome-keyring-daemon` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-keyring/filelist |
| `gnome-maps` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-maps/filelist |
| `gnome-photos` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-photos/filelist |
| `gnome-podcasts` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-podcasts/filelist |
| `gnome-remote-desktop-daemon` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-remote-desktop/filelist |
| `gnome-session` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-session-bin/filelist |
| `gnome-shell` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-shell/filelist |
| `gnome-software` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gnome-software/filelist |
| `gnome-user-share-webdav` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-user-share/filelist |
| `go` | `/usr/lib/go-1.24/bin` | https://packages.debian.org/trixie/amd64/golang-1.24-go/filelist |
| `goa-daemon` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-online-accounts/filelist |
| `gobuster` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gobuster/filelist |
| `gping` | `/usr/bin` | https://packages.debian.org/trixie/amd64/gping/filelist |
| `gradle` | `/usr/bin` | https://packages.debian.org/trixie/all/gradle/filelist |
| `gsd-datetime` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gsd-print-notifications` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gsd-printer` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gsd-sharing` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gnome-settings-daemon/filelist |
| `gvfs-afp` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-dav` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-dnssd` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-ftp` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-google` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-network` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-nfs` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-sftp` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfs-wsdd` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `gvfsd-smb` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/gvfs-backends/filelist |
| `hashcat` | `/usr/bin` | https://packages.debian.org/trixie/amd64/hashcat/filelist |
| `host` | `/usr/bin` | https://packages.debian.org/trixie/amd64/bind9-host/filelist |
| `hping3` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/hping3/filelist |
| `iftop` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/iftop/filelist |
| `iperf2` | `/usr/bin` | https://packages.debian.org/trixie/amd64/iperf/filelist |
| `iperf3` | `/usr/bin` | https://packages.debian.org/trixie/amd64/iperf3/filelist |
| `java-runtime` | `/usr/lib/jvm/java-21-openjdk-amd64/bin` | https://packages.debian.org/trixie/amd64/openjdk-21-jre-headless/filelist |
| `john-the-ripper` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/john/filelist |
| `kasts` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kasts/filelist |
| `kde-inotify-survey` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kde-inotify-survey/filelist |
| `kdeconnect` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kdeconnect/filelist |
| `kded` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kded6/filelist |
| `keepassxc` | `/usr/bin` | https://packages.debian.org/trixie/amd64/keepassxc-full/filelist |
| `kget` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kget/filelist |
| `kgpg` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kgpg/filelist |
| `kio-fuse` | `/usr/lib/x86_64-linux-gnu/libexec` | https://packages.debian.org/trixie/amd64/kio-fuse/filelist |
| `kio-workers` | `/usr/lib/x86_64-linux-gnu/libexec/kf6` | https://packages.debian.org/trixie/amd64/kio6/filelist |
| `kleopatra` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kleopatra/filelist |
| `kmail` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kmail/filelist |
| `kodi` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kodi/filelist |
| `konqueror` | `/usr/bin` | https://packages.debian.org/trixie/amd64/konqueror/filelist |
| `kontact` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kontact/filelist |
| `konversation` | `/usr/bin` | https://packages.debian.org/trixie/amd64/konversation/filelist |
| `korganizer` | `/usr/bin` | https://packages.debian.org/trixie/amd64/korganizer/filelist |
| `krdc` | `/usr/bin` | https://packages.debian.org/trixie/amd64/krdc/filelist |
| `krdpserver` | `/usr/bin` | https://packages.debian.org/trixie/amd64/krdp/filelist |
| `krfb` | `/usr/bin` | https://packages.debian.org/trixie/amd64/krfb/filelist |
| `krfb-virtualmonitor` | `/usr/bin` | https://packages.debian.org/trixie/amd64/krfb/filelist |
| `ktorrent` | `/usr/bin` | https://packages.debian.org/trixie/amd64/ktorrent/filelist |
| `kubectl` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kubectl/filelist |
| `kweather` | `/usr/bin` | https://packages.debian.org/trixie/amd64/kweather/filelist |
| `libvirt` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/libvirt-daemon/filelist |
| `lightdm` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/lightdm/filelist |
| `localsearch-extractor` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/tracker-extract/filelist |
| `localsearch-indexer` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/tracker-extract/filelist |
| `localsearch-writeback` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/tracker-extract/filelist |
| `lutris` | `/usr/games` | https://packages.debian.org/trixie/all/lutris/filelist |
| `masscan` | `/usr/bin` | https://packages.debian.org/trixie/amd64/masscan/filelist |
| `maven` | `/usr/share/maven/bin` | https://packages.debian.org/trixie/all/maven/filelist |
| `modemmanager` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/modemmanager/filelist |
| `mozilla-thunderbird` | `/usr/lib/thunderbird` | https://packages.debian.org/trixie/amd64/thunderbird/filelist |
| `mtr` | `/usr/bin` | https://packages.debian.org/trixie/amd64/mtr/filelist |
| `mysql-mariadb` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/mariadb-server-core/filelist |
| `nagios-nrpe` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/nagios-nrpe-server/filelist |
| `nbtscan` | `/usr/bin` | https://packages.debian.org/trixie/amd64/nbtscan/filelist |
| `neochat` | `/usr/bin` | https://packages.debian.org/trixie/amd64/neochat/filelist |
| `neovim` | `/usr/bin` | https://packages.debian.org/trixie/amd64/neovim/filelist |
| `net-snmp-agent` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/snmpd/filelist |
| `net-snmp-trap-receiver` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/snmptrapd/filelist |
| `netcat` | `/usr/bin` | https://packages.debian.org/trixie/amd64/netcat-openbsd/filelist |
| `nethogs` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/nethogs/filelist |
| `networkmanager` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/network-manager/filelist |
| `nextcloud-client` | `/usr/bin` | https://packages.debian.org/trixie/amd64/nextcloud-desktop/filelist |
| `nginx-app` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/nginx/filelist |
| `ngrep` | `/usr/bin` | https://packages.debian.org/trixie/amd64/ngrep/filelist |
| `nmap` | `/usr/bin` | https://packages.debian.org/trixie/amd64/nmap/filelist |
| `nodejs-app` | `/usr/bin` | https://packages.debian.org/trixie/amd64/nodejs/filelist |
| `npm` | `/usr/bin` | https://packages.debian.org/trixie/all/npm/filelist |
| `nuttcp` | `/usr/bin` | https://packages.debian.org/trixie/amd64/nuttcp/filelist |
| `openssh-client` | `/usr/bin` | https://packages.debian.org/trixie/amd64/openssh-client/filelist |
| `openssl` | `/usr/bin` | https://packages.debian.org/trixie/amd64/openssl/filelist |
| `openvpn` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/openvpn/filelist |
| `osquery` | `/opt/osquery` | https://osquery.readthedocs.io/en/stable/installation/install-linux/ |
| `ossec-hids` | `/var/ossec` | https://www.ossec.net/docs/docs/manual/installation/install-source.html |
| `packagekitd` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/packagekit/filelist |
| `parole` | `/usr/bin` | https://packages.debian.org/trixie/amd64/parole/filelist |
| `pip` | `/usr/bin` | https://packages.debian.org/trixie/all/python3-pip/filelist |
| `pipewire` | `/usr/bin` | https://packages.debian.org/trixie/amd64/pipewire-bin/filelist |
| `plasma-discover` | `/usr/bin` | https://packages.debian.org/trixie/amd64/plasma-discover/filelist |
| `plasma-discover-notifier` | `/usr/lib/x86_64-linux-gnu/libexec` | https://packages.debian.org/trixie/amd64/plasma-discover/filelist |
| `plasma-discover-update` | `/usr/bin` | https://packages.debian.org/trixie/amd64/plasma-discover/filelist |
| `plasmashell` | `/usr/bin` | https://packages.debian.org/trixie/amd64/plasma-workspace/filelist |
| `podman` | `/usr/bin` | https://packages.debian.org/trixie/amd64/podman/filelist |
| `polkitd` | `/usr/lib/polkit-1` | https://packages.debian.org/trixie/amd64/polkitd/filelist |
| `postgresql` | `/usr/lib/postgresql/17/bin` | https://packages.debian.org/trixie/amd64/postgresql-17/filelist |
| `prometheus` | `/usr/bin` | https://packages.debian.org/trixie/amd64/prometheus/filelist |
| `putty` | `/usr/bin` | https://packages.debian.org/trixie/amd64/putty/filelist |
| `python-interpreter` | `/usr/bin` | https://packages.debian.org/trixie/amd64/python3-minimal/filelist |
| `qbittorrent` | `/usr/bin` | https://packages.debian.org/trixie/amd64/qbittorrent/filelist |
| `qemu` | `/usr/bin` | https://packages.debian.org/trixie/amd64/qemu-system-x86/filelist |
| `qtwebengineprocess` | `/usr/lib/qt6/libexec` | https://packages.debian.org/trixie/amd64/libqt6webenginecore6-bin/filelist |
| `rclone` | `/usr/bin` | https://packages.debian.org/trixie/amd64/rclone/filelist |
| `redis-app` | `/usr/bin` | https://packages.debian.org/trixie/amd64/redis-server/filelist |
| `remmina` | `/usr/bin` | https://packages.debian.org/trixie/amd64/remmina/filelist |
| `restic` | `/usr/bin` | https://packages.debian.org/trixie/amd64/restic/filelist |
| `rhythmbox` | `/usr/bin` | https://packages.debian.org/trixie/amd64/rhythmbox/filelist |
| `rsync` | `/usr/bin` | https://packages.debian.org/trixie/amd64/rsync/filelist |
| `rsyslogd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/rsyslog/filelist |
| `rustup` | `/usr/bin` | https://packages.debian.org/trixie/amd64/rustup/filelist |
| `rygel` | `/usr/bin` | https://packages.debian.org/trixie/amd64/rygel/filelist |
| `samba-smbd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/samba/filelist |
| `signon-ui` | `/usr/bin` | https://packages.debian.org/trixie/amd64/signon-ui-qt/filelist |
| `signond` | `/usr/bin` | https://packages.debian.org/trixie/amd64/signond/filelist |
| `smbclient` | `/usr/bin` | https://packages.debian.org/trixie/amd64/smbclient/filelist |
| `snapd` | `/usr/lib/snapd` | https://packages.debian.org/trixie/amd64/snapd/filelist |
| `socat` | `/usr/bin` | https://packages.debian.org/trixie/amd64/socat/filelist |
| `spice-gtk-client` | `/usr/bin` | https://packages.debian.org/trixie/amd64/spice-client-gtk/filelist |
| `sshd` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/openssh-server/filelist |
| `suricata` | `/usr/bin` | https://packages.debian.org/trixie/amd64/suricata/filelist |
| `syncthing` | `/usr/bin` | https://packages.debian.org/trixie/amd64/syncthing/filelist |
| `syslog-ng` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/syslog-ng-core/filelist |
| `systemd` | `/usr/lib/systemd` | https://packages.debian.org/trixie/amd64/systemd/filelist |
| `systemd-journald` | `/usr/lib/systemd` | https://packages.debian.org/trixie/amd64/systemd/filelist |
| `systemd-logind` | `/usr/lib/systemd` | https://packages.debian.org/trixie/amd64/systemd/filelist |
| `systemd-networkd` | `/usr/lib/systemd` | https://packages.debian.org/trixie/amd64/systemd/filelist |
| `systemd-resolved` | `/usr/lib/systemd` | https://packages.debian.org/trixie/amd64/systemd-resolved/filelist |
| `systemd-timesyncd` | `/usr/lib/systemd` | https://packages.debian.org/trixie/amd64/systemd-timesyncd/filelist |
| `systemd-udevd` | `/usr/lib/systemd` | https://packages.debian.org/trixie/amd64/udev/filelist |
| `tcpdump` | `/usr/bin` | https://packages.debian.org/trixie/amd64/tcpdump/filelist |
| `tcpflow` | `/usr/bin` | https://packages.debian.org/trixie/amd64/tcpflow/filelist |
| `termshark` | `/usr/bin` | https://packages.debian.org/trixie/amd64/termshark/filelist |
| `thunar` | `/usr/bin` | https://packages.debian.org/trixie/amd64/thunar/filelist |
| `tigervnc` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/tigervnc-standalone-server/filelist |
| `timeshift` | `/usr/bin` | https://packages.debian.org/trixie/amd64/timeshift/filelist |
| `tokodon` | `/usr/bin` | https://packages.debian.org/trixie/amd64/tokodon/filelist |
| `totem` | `/usr/bin` | https://packages.debian.org/trixie/amd64/totem/filelist |
| `transmission-bittorrent` | `/usr/bin` | https://packages.debian.org/trixie/amd64/transmission-gtk/filelist |
| `trippy` | `/usr/bin` | https://packages.debian.org/trixie/amd64/trippy/filelist |
| `tripwire` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/tripwire/filelist |
| `udisksd` | `/usr/libexec/udisks2` | https://packages.debian.org/trixie/amd64/udisks2/filelist |
| `unattended-upgrades` | `/usr/bin` | https://packages.debian.org/trixie/all/unattended-upgrades/filelist |
| `upowerd` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/upower/filelist |
| `vagrant` | `/usr/bin` | https://packages.debian.org/trixie/amd64/vagrant/filelist |
| `vim` | `/usr/bin` | https://packages.debian.org/trixie/amd64/vim/filelist |
| `virt-viewer` | `/usr/bin` | https://packages.debian.org/trixie/amd64/virt-viewer/filelist |
| `vnstat` | `/usr/bin` | https://packages.debian.org/trixie/amd64/vnstat/filelist |
| `waypipe` | `/usr/bin` | https://packages.debian.org/trixie/amd64/waypipe/filelist |
| `wayvnc` | `/usr/bin` | https://packages.debian.org/trixie/amd64/wayvnc/filelist |
| `wazuh-agent` | `/var/ossec` | https://documentation.wazuh.com/current/user-manual/reference/unattended-installation.html |
| `weston` | `/usr/bin` | https://packages.debian.org/trixie/amd64/weston/filelist |
| `wget` | `/usr/bin` | https://packages.debian.org/trixie/amd64/wget/filelist |
| `whois` | `/usr/bin` | https://packages.debian.org/trixie/amd64/whois/filelist |
| `wireguard` | `/usr/bin` | https://packages.debian.org/trixie/amd64/wireguard-go/filelist |
| `wireplumber` | `/usr/bin` | https://packages.debian.org/trixie/amd64/wireplumber/filelist |
| `wireshark` | `/usr/bin` | https://packages.debian.org/trixie/amd64/wireshark/filelist |
| `wpa-supplicant` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/wpasupplicant/filelist |
| `x11vnc` | `/usr/bin` | https://packages.debian.org/trixie/amd64/x11vnc/filelist |
| `x2x` | `/usr/bin` | https://packages.debian.org/trixie/amd64/x2x/filelist |
| `xdg-desktop-portal` | `/usr/libexec` | https://packages.debian.org/trixie/amd64/xdg-desktop-portal/filelist |
| `xdm` | `/usr/bin` | https://packages.debian.org/trixie/amd64/xdm/filelist |
| `xorg-server` | `/usr/lib/xorg` | https://packages.debian.org/trixie/amd64/xserver-xorg-core/filelist |
| `xrdp` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/xrdp/filelist |
| `xwayland` | `/usr/bin` | https://packages.debian.org/trixie/amd64/xwayland/filelist |
| `yt-dlp` | `/usr/bin` | https://packages.debian.org/trixie/all/yt-dlp/filelist |
| `zabbix-agent` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/zabbix-agent/filelist |
| `zabbix-agent-2` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/zabbix-agent2/filelist |
| `zeek` | `/opt/zeek` | https://docs.zeek.org/en/current/install.html |
| `zmap` | `/usr/sbin` | https://packages.debian.org/trixie/amd64/zmap/filelist |
