# CAT09 publisher-profile batch report

CAT09 is an additive schema-6 catalog data/read-schema slice. It adds the global `publisher_profile` table and 84 project-curated rows in `catalog-sources/publisher-profile.tsv`. It does not change UI text, Assistant cards, firewall behavior, Scorecard factors, process matching precedence, or enforcement behavior.

## Exact counts

| Measure | Count |
|---|---:|
| publisher profiles | 84 |
| unique normalized publisher keys | 84 |
| unique documented domain suffixes | 81 |
| HTTPS homepage URLs | 84 |
| `official-doc` rows | 84 |
| HTTPS source references | 84 |
| `real-install` rows | 0 |
| purpose `api` | 44 |
| purpose `licence` | 1 |
| purpose `sync` | 5 |
| purpose `update` | 34 |

The 84 publisher keys were selected because each one is the normalized form of a publisher value already present in `core-entries.tsv`; they are therefore lookup-useful rows rather than arbitrary vendor names. The shared `registry.npmjs.org` suffix is intentionally recorded for the distinct Bun, npm, pnpm, and Yarn project publisher profiles because each row is keyed by publisher rather than by suffix. No fixed owner-named publisher target list existed for this batch; there is therefore no batch target snapshot or skipped-target list. Publishers not present are merely unpopulated catalog facts, not negative verdicts.

## Evidence and normalization rules

Every row uses an HTTPS official vendor/project source reference. `publisher_key` is lowercase, has Unicode punctuation removed, collapses whitespace, and repeatedly drops only trailing legal-form words `inc`, `llc`, `ltd`, `gmbh`, `corp`, `corporation`, `co`, `sa`, `ag`, and `bv`. Builder lint additionally requires `canonical_name` to normalize back to the same key. `domain_suffix` and `purpose` use the same validation rules and enum as entry expected-domain facts. Rows are bounded at 256; CAT09 ships 84.

The profiles are factual catalog metadata only. They are not legal identity resolution, package/code-signing identity, trust verdicts, firewall inputs, Scorecard decision inputs, or automatic allow/block recommendations. Display is intentionally out of scope for CAT09.

## Rows and sources

| Publisher key | Canonical name | Domain suffix | Purpose | Source |
|---|---|---|---|---|
| `adobe` | Adobe | `adobe.io` | `api` | <https://helpx.adobe.com/enterprise/kb/network-endpoints.html> |
| `agilebits` | AgileBits | `1password.com` | `sync` | <https://support.1password.com/ports-domains/> |
| `anydesk` | AnyDesk | `net.anydesk.com` | `api` | <https://support.anydesk.com/docs/firewall> |
| `anysphere` | Anysphere | `cursorapi.com` | `api` | <https://cursor.com/docs/enterprise/network-configuration> |
| `apache software foundation` | Apache Software Foundation | `repo.maven.apache.org` | `api` | <https://maven.apache.org/guides/introduction/introduction-to-repositories.html> |
| `apple` | Apple | `swcdn.apple.com` | `update` | <https://support.apple.com/en-us/101555> |
| `backblaze` | Backblaze | `backblaze.com` | `sync` | <https://www.backblaze.com/computer-backup/docs/backblaze-ip-addresses> |
| `bending spoons` | Bending Spoons | `evernote.com` | `api` | <https://help.evernote.com/hc/en-us/articles/34644526845715-Using-Evernote-with-VPNs-Adblockers-and-firewalls> |
| `bitwarden` | Bitwarden | `api.bitwarden.com` | `api` | <https://bitwarden.com/help/bitwarden-addresses/> |
| `bun project` | Bun project | `registry.npmjs.org` | `api` | <https://bun.com/docs/pm/cli/install> |
| `canonical` | Canonical | `archive.ubuntu.com` | `update` | <https://help.ubuntu.com/community/Repositories/Ubuntu> |
| `cisco` | Cisco | `webexapis.com` | `api` | <https://help.webex.com/en-us/article/WBX000028782/Network-Requirements-for-Webex-Services> |
| `cisco systems` | Cisco Systems | `database.clamav.net` | `update` | <https://docs.clamav.net/faq/faq-freshclam.html> |
| `cloudflare` | Cloudflare | `api.devices.cloudflare.com` | `api` | <https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/deployment/firewall/> |
| `cognition` | Cognition | `api.devin.ai` | `api` | <https://docs.devin.ai/desktop/troubleshooting/windsurf-common-issues> |
| `corporation for digital scholarship` | Corporation for Digital Scholarship | `zotero.org` | `sync` | <https://www.zotero.org/support/kb/zotero_and_firewalls> |
| `dashlane` | Dashlane, Inc. | `api.dashlane.com` | `api` | <https://support.dashlane.com/hc/en-us/articles/27983351888786-Dashlane-domains-and-port> |
| `datadog` | Datadog | `apt.datadoghq.com` | `update` | <https://docs.datadoghq.com/agent/basic_agent_usage/deb/> |
| `debian project` | Debian project | `deb.debian.org` | `update` | <https://www.debian.org/distrib/packages> |
| `dell` | Dell | `downloads.dell.com` | `update` | <https://www.dell.com/support/manuals/en-us/supportassist-business-pcs/sab_winos_dg2/prerequisites-to-deploy-supportassist?guid=guid-ce236884-dfce-495c-a7d1-5245523f06ac&lang=en-us> |
| `discord` | Discord | `discord.com` | `api` | <https://support.discord.com/hc/en-us/articles/360042987951-Discordapp-com-is-now-Discord-com> |
| `docker` | Docker | `hub.docker.com` | `api` | <https://docs.docker.com/desktop/setup/allow-list/> |
| `dropbox` | Dropbox | `api.dropboxapi.com` | `api` | <https://help.dropbox.com/security/official-domains> |
| `elastic` | Elastic | `artifacts.elastic.co` | `update` | <https://www.elastic.co/guide/en/elasticsearch/reference/current/deb.html> |
| `epic games` | Epic Games | `epicgames.com` | `api` | <https://www.epicgames.com/help/c-36624475/a15422130> |
| `fedora project` | Fedora Project | `download.fedoraproject.org` | `update` | <https://docs.fedoraproject.org/en-US/fedora/latest/downloading/> |
| `figma` | Figma | `figma.com` | `api` | <https://help.figma.com/hc/en-us/articles/19424714305943-Adjust-your-network-settings> |
| `flathub` | Flathub | `dl.flathub.org` | `update` | <https://docs.flathub.org/docs/for-users/installation> |
| `github` | GitHub | `github.com` | `api` | <https://api.github.com/meta> |
| `gnome` | GNOME | `download.gnome.org` | `update` | <https://download.gnome.org/> |
| `gnu project` | GNU Project | `ftp.gnu.org` | `update` | <https://www.gnu.org/software/wget/> |
| `go project` | Go project | `proxy.golang.org` | `api` | <https://go.dev/ref/mod> |
| `google` | Google | `dl.google.com` | `update` | <https://support.google.com/chrome/a/answer/6350036?hl=en> |
| `gradle` | Gradle | `plugins.gradle.org` | `api` | <https://plugins.gradle.org/docs/publish-plugin> |
| `grafana labs` | Grafana Labs | `packages.grafana.com` | `update` | <https://grafana.com/docs/grafana/latest/setup-grafana/installation/debian/> |
| `hashicorp` | HashiCorp | `releases.hashicorp.com` | `update` | <https://developer.hashicorp.com/terraform/install> |
| `influxdata` | InfluxData | `repos.influxdata.com` | `update` | <https://docs.influxdata.com/influxdb/v2/install/> |
| `insync` | Insync | `r4.insynchq.com` | `api` | <https://forums.insynchq.com/t/firewall-settings-for-network-administrators/1504> |
| `intego` | Intego | `netupdate2.intego.com` | `update` | <https://support.intego.com/hc/en-us/articles/207115298-I-Cannot-Connect-to-NetUpdate-What-Ports-Does-It-Use> |
| `jetbrains` | JetBrains | `account.jetbrains.com` | `licence` | <https://support.jetbrains.com/hc/en-us/articles/40250675463570-Firewall-or-proxy-allowlist-for-IntelliJ-based-IDEs-required-hosts-and-ports> |
| `kde` | KDE | `download.kde.org` | `update` | <https://download.kde.org/> |
| `kong` | Kong | `api.insomnia.rest` | `api` | <https://developer.konghq.com/insomnia/allowlist/> |
| `kubernetes project` | Kubernetes project | `dl.k8s.io` | `update` | <https://kubernetes.io/releases/download/> |
| `lastpass` | LastPass | `lastpass.com` | `api` | <https://support.lastpass.com/s/document-item?_LANG=enus&bundleId=lastpass&language=en_US&topicId=LastPass%2Fallowlisting-firewall-configuration.html> |
| `lenovo` | Lenovo | `download.lenovo.com` | `update` | <https://docs.lenovocdrt.com/guides/sus/su_dg/su_dg_ch4/> |
| `mega` | MEGA | `mega.nz` | `sync` | <https://help.mega.io/security/data-protection/official-domains> |
| `microsoft` | Microsoft | `update.microsoft.com` | `update` | <https://learn.microsoft.com/en-us/windows/privacy/windows-11-endpoints-non-enterprise-editions> |
| `mozilla` | Mozilla | `aus5.mozilla.org` | `update` | <https://support.mozilla.org/en-US/kb/domains-allow-firefox> |
| `nlnet labs` | NLnet Labs | `packages.nlnetlabs.nl` | `update` | <https://packages.nlnetlabs.nl/> |
| `nord security` | Nord Security | `repo.nordvpn.com` | `update` | <https://support.nordvpn.com/hc/en-us/articles/19476245618321-How-to-install-NordVPN-on-Linux> |
| `notion labs` | Notion Labs | `notion.com` | `api` | <https://www.notion.com/help/allowlist-ip> |
| `npm project` | npm project | `registry.npmjs.org` | `api` | <https://docs.npmjs.com/cli/v10/using-npm/registry> |
| `nvidia` | NVIDIA | `download.nvidia.com` | `update` | <https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html> |
| `obsidian` | Obsidian | `obsidian.md` | `sync` | <https://obsidian.md/help/teams/security> |
| `oracle` | Oracle | `yum.oracle.com` | `update` | <https://yum.oracle.com/> |
| `plex` | Plex | `plex.tv` | `api` | <https://support.plex.tv/articles/200931138-troubleshooting-remote-access/> |
| `pnpm project` | pnpm project | `registry.npmjs.org` | `api` | <https://pnpm.io/npmrc#registry> |
| `postgresql global development group` | PostgreSQL Global Development Group | `apt.postgresql.org` | `update` | <https://www.postgresql.org/download/linux/debian/> |
| `postman` | Postman | `postman.com` | `api` | <https://learning.postman.com/docs/getting-started/installation/firewall> |
| `powerdns` | PowerDNS | `repo.powerdns.com` | `update` | <https://repo.powerdns.com/> |
| `proton` | Proton AG | `account-api.proton.me` | `api` | <https://proton.me/support/pass-deploy-behind-firewall> |
| `python packaging authority` | Python Packaging Authority | `pypi.org` | `api` | <https://docs.pypi.org/api/> |
| `readdle` | Readdle | `app.smartmailcloud.com` | `api` | <https://sparkmailapp.com/help/troubleshooting/network-settings-and-how-they-may-affect-spark> |
| `redis` | Redis | `packages.redis.io` | `update` | <https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/debian/> |
| `resilio` | Resilio | `config.resilio.com` | `api` | <https://help.resilio.com/hc/en-us/articles/204754759-What-ports-and-protocols-are-used-by-Sync> |
| `roblox` | Roblox Corporation | `roblox.com` | `api` | <https://en.help.roblox.com/hc/en-us/articles/115005744663-Troubleshooting-Education-Networks> |
| `rust project` | Rust project | `static.rust-lang.org` | `update` | <https://rust-lang.github.io/rustup/installation/index.html> |
| `samba team` | Samba Team | `download.samba.org` | `update` | <https://www.samba.org/samba/download/> |
| `signal foundation` | Signal Foundation | `signal.org` | `api` | <https://support.signal.org/hc/en-us/articles/360007320291-Firewall-and-Internet-settings> |
| `slack technologies` | Slack Technologies | `slack.com` | `api` | <https://slack.com/help/articles/360001603387-Manage-Slack-connection-issues> |
| `syncthing foundation` | Syncthing Foundation | `upgrades.syncthing.net` | `update` | <https://docs.syncthing.net/dev/infrastructure.html> |
| `tailscale` | Tailscale | `controlplane.tailscale.com` | `api` | <https://tailscale.com/kb/1082/firewall-ports> |
| `teamviewer` | TeamViewer | `teamviewer.com` | `api` | <https://www.teamviewer.com/en-us/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/> |
| `termius` | Termius Corporation | `api.termius.com` | `api` | <https://docs.termius.com/help-center/troubleshooting/i-cant-log-in-or-synchronize-data> |
| `tresorit` | Tresorit | `webapi.tresorit.com` | `api` | <https://ncc.tresorit.com/firewall-hostnames.csv> |
| `unity` | Unity | `parsec.app` | `api` | <https://support.parsec.app/hc/en-us/articles/32381460716180-Parsec-Connectivity-Requirements> |
| `valve` | Valve | `steampowered.com` | `api` | <https://help.steampowered.com/en/faqs/view/2EA8-4D75-DA21-31EB> |
| `videolan` | VideoLAN | `download.videolan.org` | `update` | <https://www.videolan.org/vlc/download-windows.html> |
| `whatsapp` | WhatsApp | `whatsapp.net` | `api` | <https://faq.whatsapp.com/852892549070029/?cms_platform=windows-desktop> |
| `wireguard` | WireGuard | `download.wireguard.com` | `update` | <https://www.wireguard.com/install/> |
| `yarn project` | Yarn project | `registry.npmjs.org` | `api` | <https://yarnpkg.com/configuration/yarnrc#npmRegistryServer> |
| `zabbix` | Zabbix | `repo.zabbix.com` | `update` | <https://www.zabbix.com/download> |
| `zerotier` | ZeroTier | `root.zerotier.com` | `api` | <https://docs.zerotier.com/whitelist/> |
| `zoom` | Zoom | `zoom.us` | `api` | <https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0060548> |

## Verification state

Implementation-phase validation was limited to formatting, small-crate checks, TSV shape/count/source validation, and read-only gate preflight because app-linked catalog-builder/test execution is intentionally deferred under the task-loop memory rules. External verification then regenerated and validated the schema-6 artifacts and passed at 2026-12-31T10:54:41+01:00.

Exact external results: `cargo fmt --check` PASS; `cargo check --workspace` PASS in 9.28s; initial catalog-builder rebuild PASS; workspace tests PASS with an aggregate 1501 passed/0 failed/14 ignored/100 filtered across 23 targets; Windows `snm-fw` cross-check PASS in 1.81s; `cargo build --release` PASS in 9m31s; second catalog-builder rebuild PASS; successive-builder semantic multiset compare PASS; CAT09 gate PASS with `rows=84 unique_keys=84 official_doc=84 schema=6 artifact_rows=84/0 normalize_test_forms=37 lookup_useful=84 boundary_refs=0`; cumulative catalog-final PASS with exact TSV/SQLite multisets, matching embedded checksums, schema 6, and zero normalized duplicate core identifiers; `snm-core` publisher-normalization tests 2 passed/0 failed; catalog-builder tests 39 passed/0 failed; focused catalog tests 58 passed/0 failed plus 1 pre-existing ignored performance benchmark; Scorecard and Assistant no-input boundary tests 1+1 passed/0 failed. Cgroup memory peak was exactly 4096 MiB.

The final committed primary artifact is 12,406,784 bytes with file SHA-256 `9a80d9f9de49a935131ac014a281c55abba4b2b7784918c1274c44560721d037`, embedded content SHA-256 `da1dc73a3b3dbdf40af3bc1d6776bea5bbd2356df38dad3d15aae185f541b0a7`, semantic SHA-256 `45ce78cf661e582d102cb194ed3291c84b2da83a0933a8544f0dc004587615ba`, schema 6, catalog version 2026-12-31, 15,064 entries, 65,624 identifiers, and additive counts 490/303/611/300/120/84. The final CC BY-SA artifact is 122,880 bytes with file SHA-256 `4eb4a88413cbb1a600dee78ba3ea2f9f77b2abc96c68a31218dec0c86037dbd8`, embedded content SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`, semantic SHA-256 `f4b622914509ceb37643f2beb86626b62edf7c0aa56c8716af52308b5ff2fdef`, schema 6, 36 entries/36 identifiers, and an empty publisher table. Semantic row multisets were unchanged across successive builder runs; byte-for-byte reproducibility is not claimed because numeric row ids/insertion order/build metadata are artifact layout details.

Caveats: these are Linux compile/unit/builder/artifact results plus Windows compile-only `snm-fw` evidence. No Windows/macOS/FreeBSD runtime validation or GUI visual smoke is claimed. The official-source rows document publisher/homepage/network-endpoint facts at review time; they are not runtime traffic validation, signatures, legal or package identity proof, trust verdicts, firewall inputs, automatic allow/block evidence, or Scorecard decision inputs. Static-analysis, leak/CPU, security, and final quality gates remain dedicated quality rows rather than CAT09 evidence.
