# Catalog CAT03 expected-domain report

This report records the CAT03 catalog-data enrichment reviewed on 2026-12-30 UTC.
It is evidence for explanatory catalog metadata only. Expected-domain facts are
minimum documented service destinations, not exhaustive traffic predictions.
They are not signatures, trust verdicts, or statements that software or
domains are safe or unsafe. In particular, this data is not a firewall input, Scorecard input,
automatic-decision input, or enforcement policy.

## Scope and deterministic target snapshot

The owner-selected target was exactly 254 process entries in the `update`,
`cloud-sync`, `remote-access`, `vpn`, `password-manager`, `backup`,
`web-browser`, `email`, `communication`, `file-sharing`, `streaming-media`,
`gaming`, `productivity`, `development`, and `file-transfer` categories that
had no `entry_expected_domains` row in the pre-CAT03 generated catalog. Because
adding rows necessarily changes that live query result, the original target set
was captured before editing in `docs/cat03-target-snapshot.tsv`. The snapshot
contains target index, batch, entry name, category, platform, and description.

The work was grouped in Batches of 50 in target-index order. Batch 1 size 50; batches 2-5 also contain 50 targets each; Batch 6 size 4. This is a data
batching/reporting boundary, not a behavior boundary.

## Exact outcome

| Measure | Count |
|---|---:|
| original target entries | 254 |
| entries enriched | 53 |
| entries skipped with a reason | 201 |
| new expected-domain rows | 255 |
| total rows in `core-expected-domains.tsv` after CAT03 | 490 |
| maximum rows added for one entry | 18 |

Every one of the 254 target entries is therefore either enriched or present in
the machine-readable skipped list. The skipped list is
`docs/cat03-skipped.tsv`; it has one row per skipped target with the original
target index, batch, category, a skip code, and the precise reason. No target is
both enriched and skipped.

### Batch outcome

| Batch | Targets | Enriched | Skipped | Enriched entries |
|---:|---:|---:|---:|---|
| 1 | 50 | 13 | 37 | `ampartworkagent`, `anydesk`, `apple-books`, `apple-facetime`, `apple-messages`, `apple-music-app`, `apple-news`, `apple-photos`, `bookassetd`, `cloudd`, `cloudpaird`, `cloudphotod`, `cursor` |
| 2 | 50 | 8 | 42 | `dashlane`, `dell-supportassist`, `devin-desktop`, `evernote`, `google-update`, `identityservicesd`, `imagent`, `insomnia` |
| 3 | 50 | 12 | 38 | `insync`, `intego-netupdate`, `itunescloudd`, `lastpass`, `lenovo-system-update`, `lenovo-vantage`, `mapssyncd`, `microsoft-autoupdate`, `microsoftedgeupdate`, `mobileassetd`, `mstreamd`, `newsd` |
| 4 | 50 | 9 | 41 | `obsidian`, `officeclicktorun`, `parsec`, `plex`, `plex-media-server`, `postman`, `safari`, `softwareupdated`, `spark-mail` |
| 5 | 50 | 8 | 42 | `tailscaled`, `teamviewer-app`, `termius`, `tresorit-daemon`, `uso-core-worker`, `whatsapp-desktop`, `xbox-game-bar`, `xcode` |
| 6 | 4 | 3 | 1 | `zerotier`, `zoom-updater`, `zotero` |

### Purpose distribution of the 255 new rows

| Purpose | Rows |
|---|---:|
| `api` | 85 |
| `auth` | 52 |
| `cdn` | 25 |
| `crash-report` | 1 |
| `licence` | 6 |
| `sync` | 21 |
| `telemetry` | 9 |
| `update` | 56 |

### Skip-code distribution

| Skip code | Entries |
|---|---:|
| `user-configured-endpoint` | 70 |
| `arbitrary-content-endpoint` | 46 |
| `local-or-peer-endpoint` | 40 |
| `dynamic-vendor-endpoints` | 22 |
| `no-official-domain-list` | 15 |
| `local-update-helper` | 7 |
| `retired-service` | 1 |

The `no-official-domain-list` code is deliberately small and is used only where
the product appears to have fixed vendor service infrastructure but the CAT03
review did not find a vendor-published network-requirements or firewall page
naming those domains. Most skips are more specific: user-selected mail, cloud,
backup, repository, server, peer, remote-desktop, or content destinations do not
have a fixed vendor domain to catalog; local update helpers do not themselves
have vendor evidence establishing fixed network endpoints; and Skype is retired.

## Evidence rule and source selection

Rows were added only where the evidence was a vendor-controlled network,
firewall, proxy, allowlist, connectivity-requirements, or endpoint page. Apple
rows use Apple's enterprise network-requirements document,
`https://support.apple.com/en-us/101555`, as allowed by the owner specification.
All new rows use `source_type=official-doc` and an HTTPS source reference.

The evidence pages used are:

| Evidence source | Entries |
|---|---|
| [Apple enterprise network requirements][CAT03-APPLE] | Apple iCloud/media/search/update/Xcode entries |
| [AnyDesk firewall documentation][CAT03-ANYDESK] | `anydesk` |
| [Cursor enterprise network configuration][CAT03-CURSOR] | `cursor` |
| [Dashlane domains and port][CAT03-DASHLANE] | `dashlane` |
| [Dell SupportAssist network requirements][CAT03-DELL] | `dell-supportassist` |
| [Devin Desktop network-filter troubleshooting][CAT03-DEVIN] | `devin-desktop` |
| [Evernote VPN/adblocker/firewall allowlist][CAT03-EVERNOTE] | `evernote` |
| [Google Chrome update firewall guidance][CAT03-GOOGLE] | `google-update` |
| [Insomnia proxy and allowlist][CAT03-INSOMNIA] | `insomnia` |
| [Insync vendor firewall-settings post][CAT03-INSYNC] | `insync` |
| [Intego NetUpdate connection documentation][CAT03-INTEGO] | `intego-netupdate` |
| [LastPass allowlisting and firewall configuration][CAT03-LASTPASS] | `lastpass` |
| [Lenovo System Update deployment troubleshooting][CAT03-LENOVO-SU] | `lenovo-system-update` |
| [Lenovo Commercial Vantage networking FAQ][CAT03-LENOVO-CV] | `lenovo-vantage` |
| [Microsoft AutoUpdate organization-update documentation][CAT03-MAU] | `microsoft-autoupdate` |
| [Microsoft Edge security endpoints][CAT03-EDGE] | `microsoftedgeupdate` |
| [Microsoft 365 URLs and IP address ranges][CAT03-M365] | `officeclicktorun` |
| [Microsoft Windows endpoint documentation][CAT03-WINDOWS] | `uso-core-worker`, `xbox-game-bar` |
| [Microsoft Delivery Optimization firewall/VPN endpoint guidance][CAT03-WINDOWS-DO] | `uso-core-worker` |
| [Obsidian team security network documentation][CAT03-OBSIDIAN] | `obsidian` |
| [Parsec connectivity requirements][CAT03-PARSEC] | `parsec` |
| [Plex remote-access/firewall troubleshooting][CAT03-PLEX] | `plex`, `plex-media-server` |
| [Postman firewall documentation][CAT03-POSTMAN] | `postman` |
| [Spark network-settings documentation][CAT03-SPARK] | `spark-mail` |
| [Tailscale firewall ports][CAT03-TAILSCALE] | `tailscaled` |
| [Termius login/sync troubleshooting][CAT03-TERMIUS] | `termius` |
| [TeamViewer ports/firewall documentation][CAT03-TEAMVIEWER] | `teamviewer-app` |
| [Tresorit network troubleshooter][CAT03-TRESORIT] and [hostname CSV][CAT03-TRESORIT-CSV] | `tresorit-daemon` |
| [WhatsApp desktop connection troubleshooting][CAT03-WHATSAPP] | `whatsapp-desktop` |
| [ZeroTier root-server whitelist documentation][CAT03-ZEROTIER] | `zerotier` |
| [Zoom firewall/network documentation][CAT03-ZOOM] | `zoom-updater` |
| [Zotero firewall documentation][CAT03-ZOTERO] | `zotero` |

[CAT03-APPLE]: https://support.apple.com/en-us/101555
[CAT03-ANYDESK]: https://support.anydesk.com/docs/firewall
[CAT03-CURSOR]: https://cursor.com/docs/enterprise/network-configuration
[CAT03-DASHLANE]: https://support.dashlane.com/hc/en-us/articles/27983351888786-Dashlane-domains-and-port
[CAT03-DELL]: https://www.dell.com/support/manuals/en-us/supportassist-business-pcs/sab_winos_dg2/prerequisites-to-deploy-supportassist?guid=guid-ce236884-dfce-495c-a7d1-5245523f06ac&lang=en-us
[CAT03-DEVIN]: https://docs.devin.ai/desktop/troubleshooting/windsurf-common-issues
[CAT03-EVERNOTE]: https://help.evernote.com/hc/en-us/articles/34644526845715-Using-Evernote-with-VPNs-Adblockers-and-firewalls
[CAT03-GOOGLE]: https://support.google.com/chrome/answer/111996?hl=en
[CAT03-INSOMNIA]: https://developer.konghq.com/insomnia/allowlist/
[CAT03-INSYNC]: https://forums.insynchq.com/t/firewall-settings-for-network-administrators/1504
[CAT03-INTEGO]: https://support.intego.com/hc/en-us/articles/207115298-I-Cannot-Connect-to-NetUpdate-What-Ports-Does-It-Use
[CAT03-LASTPASS]: https://support.lastpass.com/s/document-item?_LANG=enus&bundleId=lastpass&language=en_US&topicId=LastPass%2Fallowlisting-firewall-configuration.html
[CAT03-LENOVO-SU]: https://docs.lenovocdrt.com/guides/sus/su_dg/su_dg_ch4/
[CAT03-LENOVO-CV]: https://docs.lenovocdrt.com/guides/lcv/commercial_vantage_faq/
[CAT03-MAU]: https://learn.microsoft.com/en-us/microsoft-365-apps/mac/mau-configure-organization-specific-updates
[CAT03-EDGE]: https://learn.microsoft.com/en-us/deployedge/microsoft-edge-security-endpoints
[CAT03-M365]: https://learn.microsoft.com/en-us/microsoft-365/enterprise/urls-and-ip-address-ranges
[CAT03-WINDOWS]: https://learn.microsoft.com/en-us/windows/privacy/windows-11-endpoints-non-enterprise-editions
[CAT03-WINDOWS-DO]: https://learn.microsoft.com/en-us/windows/deployment/do/waas-delivery-optimization-faq
[CAT03-OBSIDIAN]: https://obsidian.md/help/teams/security
[CAT03-PARSEC]: https://support.parsec.app/hc/en-us/articles/32381460716180-Parsec-Connectivity-Requirements
[CAT03-PLEX]: https://support.plex.tv/articles/200931138-troubleshooting-remote-access/
[CAT03-POSTMAN]: https://learning.postman.com/docs/getting-started/installation/firewall
[CAT03-SPARK]: https://sparkmailapp.com/help/troubleshooting/network-settings-and-how-they-may-affect-spark
[CAT03-TAILSCALE]: https://tailscale.com/kb/1082/firewall-ports
[CAT03-TERMIUS]: https://docs.termius.com/help-center/troubleshooting/i-cant-log-in-or-synchronize-data
[CAT03-TEAMVIEWER]: https://www.teamviewer.com/en-us/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/
[CAT03-TRESORIT]: https://support.tresorit.com/hc/en-us/articles/216114237-Network-troubleshooter-guide
[CAT03-TRESORIT-CSV]: https://ncc.tresorit.com/firewall-hostnames.csv
[CAT03-WHATSAPP]: https://faq.whatsapp.com/852892549070029/?cms_platform=windows-desktop
[CAT03-ZEROTIER]: https://docs.zerotier.com/whitelist/
[CAT03-ZOOM]: https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0060548
[CAT03-ZOTERO]: https://www.zotero.org/support/kb/zotero_and_firewalls

## Wildcard and shared-infrastructure representation

The catalog schema stores lowercase suffixes and intentionally does not allow a
literal `*` wildcard row. Where the vendor evidence itself is wildcard-only or
uses a numbered/variable subdomain family, CAT03 uses the narrowest concrete
parent suffix that the catalog format can represent and records only that
parent. Examples are `net.anydesk.com` for AnyDesk's documented
`*.net.anydesk.com`, `teamviewer.com` for TeamViewer's documented `master*` and
`router*` service families, Apple service suffixes such as `icloud.com`,
`push.apple.com`, `itunes.apple.com`, `apps.apple.com`, `mzstatic.com`, and
`smoot.apple.com`, Postman's four vendor parent suffixes, the broad
`lastpass.com`, `zoom.us`, and `zoom.com` service suffixes, and Devin Desktop
wildcard suffixes such as `codeiumdata.com`, `windsurf.com`, `codeium.com`,
`googleapis.com`, and `devinenterprise.com`. This wildcard parent suffix
representation is a limitation of the existing catalog format; it does not mean
the vendor documented every possible host beneath that parent.

The opposite representation choice was made for shared infrastructure: CAT03
did not promote broad third-party platform suffixes such as
`blob.core.windows.net`, Amazon CloudFront/AWS service-wide suffixes, or
Cloudflare-wide suffixes merely because a vendor hostname list contains many
customer-specific hosts beneath them. Doing so would suppress destinations
belonging to unrelated tenants. Exact customer-specific hostnames were used only
where they were few enough to be meaningful and within the per-entry bound.
Exact shared-service hosts were included only where the vendor network evidence
explicitly required those hosts for sign-in, security verification, crash/error
reporting, billing, or the application interface, such as the documented
Cloudflare challenge, Stripe, Sentry, Segment, reCAPTCHA, Google static-content,
and OneTrust cookie-banner hosts. For
Tresorit this means the catalog contains the fixed Tresorit control/account/sync
hosts but not the large, mutable Azure file-storage inventory. For Tailscale it
contains the fixed coordination-service hostnames but not the mutable DERP relay
inventory; peer-to-peer and relay endpoints remain dynamic network destinations.
For Cursor it contains the few documented fixed AWS/Azure object-download hosts
but not broad AWS or Azure service-wide parents. ZeroTier uses the individually documented root-server hostnames plus the documented
aggregate root hostname rather than the whole `zerotier.com` parent. Devin
Desktop is the narrow exception for a shared-platform parent: Cognition itself
documents wildcard `googleapis.com` for authentication, so the catalog records
that parent with purpose `auth`; this remains a representation limitation rather
than evidence that every Google API host is Devin infrastructure.

Expected-domain rows remain minimum documented service destinations. They are
not complete predictions of all network traffic. User-opened websites,
user-selected mail servers, package registries, backup repositories, game
servers, VPN relays, remote-desktop peers, and third-party CDN or cloud-storage
endpoints remain outside these facts unless the vendor evidence names a fixed
service domain.

## Conservative skip decisions

Several kinds of targets were intentionally skipped even though they obviously
use the network:

- Apple Mail, Calendar, Contacts, Notes, Reminders, their background daemons,
  and Exchange/CardDAV/CalDAV sync daemons connect to accounts configured by the
  user or organization. Apple's enterprise document proves fixed Apple service
  endpoints, but it does not turn arbitrary configured account servers into
  fixed expected domains for those entries.
- Browsers, WebKit networking, download tools, shells, interpreters, API tools,
  Git tools, package managers, and media library tools intentionally contact
  arbitrary user-selected destinations. Browser service/update rows were added
  only where a vendor firewall document named fixed service infrastructure;
  arbitrary web content was never treated as application infrastructure.
- Remote-access servers and clients such as SSH, RDP, VNC, SPICE, X11/Wayland
  forwarding, screen sharing, game-streaming, SMB, WebDAV, and BitTorrent tools
  primarily connect to user-selected or peer endpoints.
- Backup tools connect to user-selected local, network, or cloud repositories;
  no fixed vendor service endpoint exists for those repository destinations.
- Commercial games, music/video streaming, communication, OEM-update, and VPN
  products were skipped where the vendor does not publish a fixed firewall
  domain list or where the official evidence lists changing relays/edge/CDN
  infrastructure rather than stable domains.
- Windows servicing helpers that primarily trigger or apply local update work
  were not assigned Windows Update download domains without evidence that those
  helper processes themselves contact those fixed endpoints. Only
  `uso-core-worker`, whose catalog description includes scan/download work, was
  enriched from Microsoft's update endpoint evidence.
- `skype` is skipped because the consumer service was retired in May 2025; a
  current supported firewall-domain set is not applicable.

## Validation and final external verification

The implementation-phase validation was deliberately source-only because the
task workflow defers app-linked compilation to external verification. The new
`.devin/check-cat03-expected-domains.py` gate reads the target snapshot, skipped
list, core entry input, `core-expected-domains.tsv`, and the catalog asset from the immutable
pre-CAT03 commit without rebuilding the catalog. It checks that the snapshot
exactly reproduces the owner-specified SQLite gap query, exact target/batch
cardinality and metadata, exact enriched/skipped coverage, deterministic row
ordering, row widths, process-entry references, unique `(entry_name, domain_suffix)`
keys, the purpose allowlist, lowercase non-wildcard suffix shape, per-entry bounds,
HTTPS `official-doc` references, exact CAT03 counts, and required report evidence.

External heavyweight verification subsequently passed at
2026-12-31T00:30:38+01:00 in `.devin/verification/CAT03.log`:

- `cargo fmt --check` passed.
- `cargo check --workspace` passed in 0.81 seconds.
- Workspace tests, the Windows `snm-fw` cross-check, and the release build were
  correctly skipped because CAT03 changed no Rust/Cargo source.
- The CAT03 source/evidence gate passed: 254 targets, 53 enriched with 255 rows,
  and 201 skipped.
- `cargo run -p snm-app --bin catalog-builder` rebuilt both catalog assets. The
  resulting primary schema-5 catalog has 14,464 entries, 64,144 identifiers,
  and 490 expected-domain facts.
- `.devin/check-catalog-final.sh` passed with matching embedded content
  checksums, exact project TSV/SQLite multisets, and zero normalized duplicate
  core identifiers.
- `cargo test -p snm-app --bin catalog-builder -- --test-threads=1` passed
  35/35 tests.
- `cargo test -p snm-app --lib catalog::tests -- --test-threads=1` passed
  53 tests with 0 failures; one pre-existing performance benchmark remains
  intentionally ignored outside the serial final gate.
- Verification cgroup memory peak was 3,048 MiB.

The primary generated asset grew from 14,180,352 to 14,225,408 bytes
(+45,056 bytes). Its schema version remains 5, `catalog_version` remains
`2026-12-30`, build date is `2026-12-30T23:30:21.161945464Z`, embedded content
SHA-256 is `daa2b6888fef37ebba9bd7dd68c743e00a631a02af24f7d694da71e596a491e0`,
and file SHA-256 is `d9be5973c14e8a3f3133cc790c8205933e3e402ebe024938d945004447a28791`.
The CC BY-SA asset remains semantically unchanged at 36 entries/36 identifiers
with embedded content SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`;
its regenerated file bytes differ only because catalog-builder refreshes build
metadata.

## Boundary confirmation

CAT03 changes additive catalog source data and documentation/check evidence
only. It does not change matching precedence, firewall behavior, Scorecard
scoring, rules, suggestions, automatic decisions, default decisions,
enforcement, icons, process identifiers, or runtime code. The existing Assistant
already consumes expected-domain facts: after the catalog is rebuilt, exact or
dot-boundary matches can suppress PB-C01/PB-C06 and the post-score PB-T16/T17/T18
cards documented in `docs/catalog-decisions.md`. That suppression is the intended
data effect of CAT03, not a code or precedence change. The facts still do not
change numeric Scorecard factors or scores and are not firewall inputs,
automatic-decision inputs, rules, or enforcement policy. Presence of an
expected-domain fact is explanatory metadata, not an allow recommendation;
absence of a fact is not a block recommendation.
