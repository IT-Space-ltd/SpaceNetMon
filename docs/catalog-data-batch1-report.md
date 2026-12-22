# Catalog data batch 1 report (DT09)

This report records the first additive schema-3 catalog data batch. It is evidence
for explanatory catalog metadata only. The facts are not signatures, trust
verdicts, firewall inputs, Scorecard decision inputs, or statements that the
listed software is safe or unsafe.

## Scope and method

DT09 annotates 150 existing common-application entries already present in the
curated catalog corpus. It deliberately adds no duplicate base entries. The
base HF102/CB07 corpus TSV inputs (`core-entries.tsv`, `core-identifiers.tsv`,
`core-process-aliases.tsv`, and `coverage-names.tsv`) are byte-for-byte
unchanged by this batch.

All rows are CC0 project-curated facts. Domain names, install locations, concise
effect lines, and classifications were written or selected for this catalog and
checked against vendor-controlled documentation or vendor machine-readable
metadata. This batch did not use copied restricted databases and did not use
real-install evidence; every populated row therefore has `official-doc` as its
source type. Expected-domain rows are minimum documented service destinations,
not exhaustive traffic predictions. Browser rows cover browser service
infrastructure only; they do not mean every user-opened website is an expected
application service. Server-dependent products whose endpoint is chosen by the
user, dynamic CDN-only products, and vendors without a public fixed-endpoint
document were left without rows rather than inferred.

`background_class` is a conservative product-role classification sourced to the
vendor's product page, installation documentation, or network documentation. It
is not a runtime measurement.
`dual_use` is populated only where vendor-controlled documentation discusses
abuse/scam misuse or the project's own documentation makes the sensitive capture
capability explicit. Absence of the flag is absence of sourced evidence, not a
negative or positive trust judgement.

## Batch evidence date and target entries

Vendor-controlled documentation and machine-readable vendor metadata for this
batch were reviewed on 2026-12-22 UTC. The 150 target entries are:

`1password`, `7zip`, `adobe-acrobat`, `adobe-creative-cloud`, `adobe-updaters`, `android-studio`, `anydesk`, `apple-keynote`, `apple-numbers`, `apple-pages`, `arc`, `audacity`, `avast`, `backblaze`, `battle-net`, `bitdefender`, `bitwarden`, `blender`, `borgbackup`, `brave-browser`, `calibre`, `chromium`, `cloudflare-warp`, `code`, `cryptomator`, `cursor`, `cyberduck`, `deezer`, `discord-app`, `docker-desktop`, `dropbox-client`, `duckduckgo-browser`, `duplicacy`, `duplicati`, `element`, `epic-games-launcher`, `evernote`, `expressvpn`, `figma`, `filezilla`, `firefox`, `flameshot`, `gimp`, `git-scm`, `github-cli`, `github-desktop`, `gitkraken`, `gog-galaxy`, `google-chrome`, `google-drive-desktop`, `handbrake`, `heroic`, `homebrew`, `icloud`, `inkscape`, `insomnia`, `intellij-idea`, `joplin`, `keepassxc`, `kindle`, `kodi`, `kopia`, `krita`, `libreoffice`, `logseq`, `lutris`, `malwarebytes`, `megasync`, `microsoft-edge`, `microsoft-excel`, `microsoft-onedrive`, `microsoft-outlook`, `microsoft-powerpoint`, `microsoft-teams`, `microsoft-word`, `minecraft-launcher`, `mozilla-thunderbird`, `mpv`, `mullvad-vpn`, `neovim`, `nextcloud-client`, `nordvpn`, `notepadplusplus`, `notion`, `obs-studio`, `obsidian`, `onlyoffice`, `openvpn`, `opera-browser`, `parallels-desktop`, `pcloud-drive`, `postman`, `powertoys`, `private-internet-access`, `proton-mail`, `proton-mail-bridge`, `proton-pass`, `protonvpn`, `putty`, `pycharm`, `python-interpreter`, `qbittorrent`, `raycast`, `rclone`, `rectangle`, `remmina`, `resilio-sync`, `restic`, `roblox`, `rustdesk`, `signal-desktop`, `slack-app`, `sourcetree`, `spotify-app`, `steam-client`, `sublime-text`, `surfshark`, `syncthing`, `synology-drive`, `tailscale`, `teamviewer-app`, `telegram-desktop`, `terraform`, `tidal`, `tor-browser`, `transmission-bittorrent`, `vagrant`, `vim`, `virtualbox`, `vivaldi-browser`, `vlc-media-player`, `vmware-workstation`, `vscodium`, `webex`, `wechat`, `whatsapp-desktop`, `windows-terminal`, `windscribe`, `winrar`, `winscp`, `wireguard`, `wireshark`, `wps-office`, `xbox-app`, `xcode`, `yt-dlp`, `zen-browser`, `zerotier`, `zoom-app`, `zotero`

## Exact populated counts

| Measure | Count |
|---|---:|
| batch target entries | 150 |
| entry profiles populated | 150 |
| `background_class` facts | 150 |
| factual `if_blocked` lines | 108 |
| `dual_use=true` flags | 4 |
| expected-domain facts | 171 |
| entries with expected-domain facts | 41 |
| install-location hints | 35 |
| entries with install-location hints | 18 |

The four dual-use entries are `anydesk`, `rustdesk`, `teamviewer-app`, and
`wireshark`.

### Expected-domain purpose distribution

| Purpose | Facts |
|---|---:|
| `api` | 61 |
| `auth` | 22 |
| `cdn` | 32 |
| `crash-report` | 1 |
| `licence` | 2 |
| `sync` | 23 |
| `telemetry` | 6 |
| `update` | 24 |

### Location-hint operating-system distribution

| OS | Hints |
|---|---:|
| `linux` | 2 |
| `macos` | 16 |
| `windows` | 17 |

### Background-class distribution

| Class | Entries |
|---|---:|
| `always-on` | 29 |
| `interactive` | 104 |
| `on-demand` | 12 |
| `scheduled` | 3 |
| `updater` | 2 |

### Source-type coverage

| Fact family | `official-doc` | `real-install` |
|---|---:|---:|
| expected domains | 171 | 0 |
| location hints | 35 | 0 |
| `if_blocked` lines | 108 | 0 |
| `background_class` facts | 150 | 0 |
| `dual_use` flags | 4 | 0 |

## Artifact and corpus-preservation evidence

The implementation-phase rebuild with the existing DT08 builder completed its
lint/import path and reported 171 expected-domain facts, 35 location hints, and
150 entry profiles. The generated main schema-3 artifact contains exactly
14,464 entries and 64,144 identifiers; the CC BY-SA artifact still contains
exactly 36 entries and 36 identifiers. Those are the same base artifact counts
as the externally verified HF102/CB07 corpus. The curated project source inputs
remain 751 core entries, 2,290 non-alias identifiers, 112 bounded process
aliases, and 1,131 coverage regression rows.

At the implementation rebuild, `.devin/check-catalog-final.sh` passed with exact
project TSV/SQLite entry, identifier, alias, expected-domain, location-hint, and
entry-profile multisets; matching embedded content checksums; schema version 3;
and zero normalized duplicate core identifiers. SQLite bytes, build timestamps,
and embedded checksum values are rebuild-dependent and are not treated as batch
identity; the stable DT09 evidence is the exact source/artifact row evidence
above. The CC BY-SA artifact has empty additive tables because no additive fact
in this batch belongs to a CC BY-SA entry.

## Skipped and unpopulated items

No target application was skipped entirely: every one of the 150 selected
entries has a sourced `background_class` row. The following fact-specific gaps
are intentional. They mean that this batch found no sufficiently direct public
vendor evidence, no fixed vendor endpoint exists because the service is
user-selected or dynamic, or the fact does not materially apply. They are not
claims that the applications never use the network.

### Entries without expected-domain rows (109)

`7zip`, `android-studio`, `anydesk`, `apple-keynote`, `apple-numbers`, `apple-pages`, `arc`, `audacity`, `avast`, `battle-net`, `bitdefender`, `blender`, `borgbackup`, `brave-browser`, `calibre`, `chromium`, `cryptomator`, `cursor`, `cyberduck`, `deezer`, `duckduckgo-browser`, `duplicacy`, `duplicati`, `element`, `evernote`, `expressvpn`, `filezilla`, `flameshot`, `gimp`, `git-scm`, `gitkraken`, `gog-galaxy`, `handbrake`, `heroic`, `homebrew`, `inkscape`, `insomnia`, `joplin`, `keepassxc`, `kindle`, `kodi`, `kopia`, `krita`, `libreoffice`, `logseq`, `lutris`, `malwarebytes`, `minecraft-launcher`, `mozilla-thunderbird`, `mpv`, `mullvad-vpn`, `neovim`, `nextcloud-client`, `nordvpn`, `notepadplusplus`, `obs-studio`, `obsidian`, `onlyoffice`, `openvpn`, `opera-browser`, `parallels-desktop`, `pcloud-drive`, `postman`, `powertoys`, `private-internet-access`, `proton-mail`, `proton-mail-bridge`, `protonvpn`, `putty`, `python-interpreter`, `qbittorrent`, `raycast`, `rclone`, `rectangle`, `remmina`, `restic`, `rustdesk`, `sourcetree`, `spotify-app`, `sublime-text`, `surfshark`, `synology-drive`, `teamviewer-app`, `telegram-desktop`, `terraform`, `tidal`, `tor-browser`, `transmission-bittorrent`, `vagrant`, `vim`, `virtualbox`, `vivaldi-browser`, `vlc-media-player`, `vmware-workstation`, `vscodium`, `wechat`, `whatsapp-desktop`, `windows-terminal`, `windscribe`, `winrar`, `winscp`, `wireguard`, `wireshark`, `wps-office`, `xcode`, `yt-dlp`, `zen-browser`, `zerotier`, `zotero`

### Entries without install-location hints (132)

`adobe-acrobat`, `adobe-creative-cloud`, `adobe-updaters`, `android-studio`, `anydesk`, `apple-keynote`, `apple-numbers`, `apple-pages`, `arc`, `audacity`, `avast`, `backblaze`, `battle-net`, `bitdefender`, `bitwarden`, `blender`, `borgbackup`, `brave-browser`, `calibre`, `chromium`, `cloudflare-warp`, `cryptomator`, `cursor`, `cyberduck`, `deezer`, `discord-app`, `dropbox-client`, `duckduckgo-browser`, `duplicacy`, `duplicati`, `element`, `epic-games-launcher`, `evernote`, `expressvpn`, `filezilla`, `flameshot`, `gimp`, `github-cli`, `gitkraken`, `gog-galaxy`, `google-drive-desktop`, `handbrake`, `heroic`, `icloud`, `inkscape`, `insomnia`, `intellij-idea`, `joplin`, `keepassxc`, `kindle`, `kodi`, `kopia`, `krita`, `libreoffice`, `logseq`, `lutris`, `malwarebytes`, `megasync`, `microsoft-edge`, `microsoft-excel`, `microsoft-onedrive`, `microsoft-outlook`, `microsoft-powerpoint`, `microsoft-teams`, `microsoft-word`, `minecraft-launcher`, `mozilla-thunderbird`, `mpv`, `mullvad-vpn`, `neovim`, `nextcloud-client`, `nordvpn`, `notepadplusplus`, `notion`, `obs-studio`, `obsidian`, `onlyoffice`, `openvpn`, `opera-browser`, `parallels-desktop`, `pcloud-drive`, `postman`, `powertoys`, `private-internet-access`, `proton-mail`, `proton-pass`, `protonvpn`, `putty`, `pycharm`, `python-interpreter`, `qbittorrent`, `raycast`, `rclone`, `rectangle`, `remmina`, `resilio-sync`, `restic`, `roblox`, `rustdesk`, `sourcetree`, `spotify-app`, `sublime-text`, `surfshark`, `syncthing`, `synology-drive`, `tailscale`, `teamviewer-app`, `telegram-desktop`, `terraform`, `tidal`, `tor-browser`, `transmission-bittorrent`, `vagrant`, `vim`, `vivaldi-browser`, `vmware-workstation`, `vscodium`, `webex`, `wechat`, `whatsapp-desktop`, `windows-terminal`, `windscribe`, `winrar`, `winscp`, `wireguard`, `wireshark`, `wps-office`, `xbox-app`, `yt-dlp`, `zen-browser`, `zerotier`, `zotero`

### Entries without an `if_blocked` line (42)

These entries are primarily local-first tools, or no concise vendor-supported
network-loss effect was identified. A blank field means no additive fact is
asserted.

`7zip`, `apple-keynote`, `apple-numbers`, `apple-pages`, `audacity`, `blender`, `calibre`, `cryptomator`, `cursor`, `flameshot`, `gimp`, `handbrake`, `inkscape`, `joplin`, `keepassxc`, `kodi`, `krita`, `libreoffice`, `logseq`, `mpv`, `neovim`, `notepadplusplus`, `obsidian`, `onlyoffice`, `parallels-desktop`, `powertoys`, `python-interpreter`, `raycast`, `rectangle`, `sublime-text`, `vagrant`, `vim`, `virtualbox`, `vlc-media-player`, `vmware-workstation`, `vscodium`, `windows-terminal`, `winrar`, `wireshark`, `wps-office`, `xcode`, `zotero`

### Entries without a sourced dual-use flag (146)

No dual-use assertion is made for the following entries. This is not a finding
that they cannot be misused; it only means this batch did not populate the
fact without direct evidence.

`1password`, `7zip`, `adobe-acrobat`, `adobe-creative-cloud`, `adobe-updaters`, `android-studio`, `apple-keynote`, `apple-numbers`, `apple-pages`, `arc`, `audacity`, `avast`, `backblaze`, `battle-net`, `bitdefender`, `bitwarden`, `blender`, `borgbackup`, `brave-browser`, `calibre`, `chromium`, `cloudflare-warp`, `code`, `cryptomator`, `cursor`, `cyberduck`, `deezer`, `discord-app`, `docker-desktop`, `dropbox-client`, `duckduckgo-browser`, `duplicacy`, `duplicati`, `element`, `epic-games-launcher`, `evernote`, `expressvpn`, `figma`, `filezilla`, `firefox`, `flameshot`, `gimp`, `git-scm`, `github-cli`, `github-desktop`, `gitkraken`, `gog-galaxy`, `google-chrome`, `google-drive-desktop`, `handbrake`, `heroic`, `homebrew`, `icloud`, `inkscape`, `insomnia`, `intellij-idea`, `joplin`, `keepassxc`, `kindle`, `kodi`, `kopia`, `krita`, `libreoffice`, `logseq`, `lutris`, `malwarebytes`, `megasync`, `microsoft-edge`, `microsoft-excel`, `microsoft-onedrive`, `microsoft-outlook`, `microsoft-powerpoint`, `microsoft-teams`, `microsoft-word`, `minecraft-launcher`, `mozilla-thunderbird`, `mpv`, `mullvad-vpn`, `neovim`, `nextcloud-client`, `nordvpn`, `notepadplusplus`, `notion`, `obs-studio`, `obsidian`, `onlyoffice`, `openvpn`, `opera-browser`, `parallels-desktop`, `pcloud-drive`, `postman`, `powertoys`, `private-internet-access`, `proton-mail`, `proton-mail-bridge`, `proton-pass`, `protonvpn`, `putty`, `pycharm`, `python-interpreter`, `qbittorrent`, `raycast`, `rclone`, `rectangle`, `remmina`, `resilio-sync`, `restic`, `roblox`, `signal-desktop`, `slack-app`, `sourcetree`, `spotify-app`, `steam-client`, `sublime-text`, `surfshark`, `syncthing`, `synology-drive`, `tailscale`, `telegram-desktop`, `terraform`, `tidal`, `tor-browser`, `transmission-bittorrent`, `vagrant`, `vim`, `virtualbox`, `vivaldi-browser`, `vlc-media-player`, `vmware-workstation`, `vscodium`, `webex`, `wechat`, `whatsapp-desktop`, `windows-terminal`, `windscribe`, `winrar`, `winscp`, `wireguard`, `wps-office`, `xbox-app`, `xcode`, `yt-dlp`, `zen-browser`, `zerotier`, `zoom-app`, `zotero`

## External verification outcome

The external DT09 verification in `.devin/verification/DT09.log` passed at
2026-12-22T05:16:56+01:00. It ran `cargo fmt --check`, `cargo check --workspace`
(0.38s), the workspace test suite (aggregate 959 passed, 0 failed, 8 ignored,
plus the normal 95 filtered namespace entries across 25 test-result targets),
and `cargo build --release` (0.36s). The catalog rebuild completed with licence
check ok and preserved the base artifact at 14,464 entries and 64,144
identifiers while importing exactly 171 expected-domain facts, 35 location
hints, and 150 entry profiles. `.devin/check-catalog-final.sh` passed exact
schema-3 checksum and TSV/SQLite multiset validation, and
`.devin/check-dt09-catalog-batch1.sh` passed exact row counts, purpose/source
distributions, base-corpus preservation, and skipped-report markers. Focused
verification also passed all 27 catalog-builder tests, 31 catalog tests with
one pre-existing ignored performance benchmark, and both Scorecard decision
boundary tests. The Windows `snm-fw` cross-check was correctly skipped because
no firewall/core/daemon source changed. This is Linux compile/unit/builder
validation only; it does not claim Windows/macOS runtime validation or prove
the semantic accuracy of every vendor-document interpretation.

## Boundary confirmation

The batch changes only additive schema-3 TSV inputs and generated catalog
artifacts. It does not change matching, firewall, Scorecard, rule-suggestion,
auto-allow, or default-decision logic. Additive facts remain available only
through the separate explanatory-fact accessor added in DT08. The existing
source-shape boundary tests remain part of the external verification for this
row.
