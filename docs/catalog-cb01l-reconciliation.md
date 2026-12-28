# CB01l network and security-testing catalog reconciliation

This report is the feature/2.0.0 reconciliation and gap-closure record for the
network scanner, security-testing, web-proxy, password/wireless-auditing,
network-utility, Windows-administration, packet-capture-component, and
vendor-supported tunnel-client catalog batch. It is evidence about offline
catalog content only. Catalog entries are factual identification/explanatory
metadata; they are not signatures, trust verdicts, safety findings, firewall
decisions, automatic rules, or enforcement policy.

## Conclusion

The released 1.0.2 batch is already present in `feature/2.0.0` through the real
HF102 merge. The implementation commit `af4c432` (`feat(catalog): add network
security testing tools`) is an ancestor of the release commit `c74e09e`, and
`c74e09e` is an ancestor of the current branch through merge commit `ab6939b`.
A byte-for-byte row comparison on 2026-12-22 found every historical CB01l row
still present in the current curated catalog sources. This row therefore adds
**no duplicate product entries and no replacement catalog data**. Its product
change is limited to preserving the exact row manifest, source/skipped-tool
evidence, script/Java/generic-name boundaries, the generated-ngrok structural
limitation, and a repeatable row-specific audit; the runtime application and
catalog schema are unchanged.

The original batch is a schema-2 base identity batch: entries, process/service
identifiers, and coverage rows. It is not a DT08/DT09/DT10 schema-3/4 additive
`expected domain`, `install location`, `if_blocked`, `background_class`, or
`domain purpose` batch. Read-only inspection on 2026-12-22 found no CB01l
expected-domain or location-hint rows for the 46 new product entries or for the
extended `wireshark` entry. Four ordinary utility entries that were part of
CB01l (`dig`, `host`, `openssl`, and `whois`) later received DT09/DT10
`entry_profile` rows; none of the four has a dual-use flag in that additive
table. The pre-existing `wireshark` entry also has a later official-documented
`entry_profile` row with `dual_use=true`. Those rows are subsequent additive
explanatory facts, not part of the original CB01l identity batch. No other new
CB01l product entry has a schema-3/4 additive row. This reconciliation did not
re-download vendor evidence, install or execute
network/security-testing products, or revalidate whether vendor process names
are still current after the original 2026-12-19 evidence date; it proves
preservation of the released evidence-backed batch and keeps the original
evidence limitations visible.

## Authoritative inputs and frozen row evidence

The authoritative hotfix input documents were restored byte-for-byte by CB01j
and remain immutable inputs for this row:

| File | SHA-256 |
|---|---|
| `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md` | `3aa5cd9cc88f70ee2b378fd4c86abbbc70fc1a252124fd0a844737536516ad23` |
| `.devin/task-inputs/catalog/02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md` | `d97140aa6941217a077447a9d99232d0b0572ffda4c62672220c4229f830ed29` |

The exact frozen row additions are preserved as audit evidence, not as a second
builder input, under `.devin/task-inputs/catalog/cb01l/`:

| Manifest | Rows | SHA-256 |
|---|---:|---|
| `entries.expected.tsv` | 46 | `48e402a6e20dc2b846f9c4efc134fa2fc6f82f0b1ce35304f4f17e8639ac3c16` |
| `identifiers.expected.tsv` | 184 | `fb707433ef0cfffaab0854b273d181b3f19d25825e1c56ef9ac7ccc049be091d` |
| `coverage.expected.tsv` | 71 | `8342cfe49ab7783187645327667874565a5bf8c736b397d7838360c7f34c3e46` |

## Exact reconciled batch counts

| Measure | Count |
|---|---:|
| new product-level entries | 46 |
| existing entries extended | 1 |
| identifier rows added by the original batch | 184 |
| identifiers on new entries | 149 |
| identifiers extending `wireshark` | 35 |
| coverage rows added by the original batch | 71 |
| positive coverage rows | 70 |
| negative user-copy coverage rows | 1 |
| `exe_path` identifiers in the batch | 2 |

Identifier type distribution: 172 `exe_name`, 5 `bundle_id`, 2 `win_service`,
2 protected `exe_path`, 2 `systemd_unit`, and 1 `launchd_label`. Identifier
platform distribution: 67 Linux, 60 Windows, 39 cross-platform, and 18 macOS
rows. Positive coverage distribution is 32 Linux, 26 Windows, and 12 macOS
rows; the one negative row is the Windows user-copy `NpcapHelper.exe`
protected-path sentinel.

New-entry platform distribution is 27 `any`, 13 Linux, 5 Windows, and 1 macOS.
All 46 rows use the pre-existing `network-tools` category. All are
project-curated `SRC-PROJECT` CC0 rows with HTTPS homepages and no icon. No new
category, icon, signature, trust verdict, or runtime behavior was added.

The current complete curated source baseline containing CB01j/CB01k/CB01l is
751 core entries, 2,290 non-alias identifiers, 112 bounded process aliases, and
1,131 coverage rows. Implementation-time read-only inspection of the generated
schema-4 artifacts before this row's external rebuild found 14,464 main entries
and 64,144 main identifiers, plus 235 expected-domain rows, 49 location hints,
300 entry profiles, and 300 domain-purpose tags; the CC BY-SA artifact had 36
entries/identifiers and empty additive tables. At that inspection the main
artifact was 14,151,680 bytes with embedded content SHA-256
`7016dbec7dc21a028aa63c43dd4e5bfd5dd2ea4f0938bfc5facb7a65cffb69cf` and file
SHA-256 `f953ceca22f96cf48feb97bfd962d44372004069fb3947e0ea0a0822f9cce4b7`.
The file hash and build date can change when the mandated external builder
reruns even if the semantic row multiset remains unchanged; they were therefore
implementation-time context, not a claim of final verification.

After the mandated feature/2.0.0 external rebuild, the final main artifact was
14,172,160 bytes with schema 4, build date `2026-12-22T07:11:03.362626162Z`,
embedded content SHA-256
`59ea4ccb0384d92d34fbfb2844c329e0b58666755454b01006b0f70a89101ed5`, and file
SHA-256 `d1d58a65fe37bdb0af880fb2197d80f163e14f937784a011c82f96637072ddba`.
The CC BY-SA artifact remained 114,688 bytes with unchanged embedded content
SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`;
its regenerated file SHA-256 was
`27ba9bcac30beea464c7475fda7c3efcb4128e90c20922c37aae3a49027edc6e`. Finalize
comparison against the pre-row HEAD artifacts found the same complete semantic
row multiset for entries, identifiers, relations, expected-domain facts,
location hints, entry profiles, and domain-purpose tags when keyed by complete
owner-entry content rather than SQLite row ids/order. Main-artifact row counts
were 14,464/64,144/3/235/49/300/300 and the finalize canonical comparison hash
was `c6f10d4547bf4ec29fbe059f5119ca1cff57a1b7707790f4ff5181a919ffa896` in both
artifacts; CC BY-SA row counts were 36/36/0/0/0/0/0 and its canonical comparison
hash was `ef73255f809f7bfcf2474e4ee4e95acd2a6e50bedc00afaa7ab385d119e95043` in
both artifacts. The main embedded checksum changed because the builder checksum
is sensitive to numeric row ids/insertion order, and SQLite page layout increased
the file by 20,480 bytes despite identical semantic content. Byte-for-byte
builder reproducibility is not claimed.

## Current gap closure

The durable catalog documentation and final report were already merged, but
three feature-branch gaps remained before this row:

1. the exhaustive per-product CB01l source/skipped-tool evidence existed only
   in hotfix task history, while `docs/catalog-final-report.md` said the CB01l
   detail evidence remained outside the feature-branch documentation;
2. the exact batch rows were not frozen as row-specific audit evidence, so the
   script/Java launcher boundaries, generic-name decisions, Npcap protected-path
   boundary, Wireshark extension shape, and generated-ngrok structural
   limitation were easy to lose during later schema work;
3. the hotfix row-specific external verification hook did not survive the
   feature-branch automation reconciliation, so a documentation-only
   reconciliation row would not explicitly exercise the catalog builder,
   cumulative consistency gate, production coverage lookup, focused catalog /
   identify tests, or static-analysis boundary.

This row closes those gaps without changing catalog data. The repeatable audit
is `.devin/check-cb01l-catalog.sh`. It compares the frozen historical rows
against the live TSV sources and generated SQLite artifact, checks exact batch
counts/distributions, coverage ownership shape, entry metadata/licensing,
forbidden verdict wording, required factual dual-use wording, the exact SEC-31
PsExec sentence, the protected `C:\Windows\System32\Npcap` path boundary,
normalized cross-owner identifier collisions, excluded script/Java/generic
identities, the Wireshark extension shape, cloudflared service evidence,
required report/source markers, and the restored requirement-document hashes.

## Decision-boundary reconciliation

SEC-09's original shorthand said catalog-derived information must not become a
scorecard/firewall input. The CB07 closeout already corrected the precise
boundary: the pre-existing application uses generic catalog identity-confidence
evidence (for example name-only versus protected-path confidence) as advisory
Scorecard context. CB01l entries are visible to that generic mechanism in the
same way as older catalog entries. This batch did not and does not add any
batch-specific Scorecard factor, firewall prompt/rule input, automatic allow or
block, trust decision, default action, signature claim, or enforcement input.
Catalog rows remain explanatory identity metadata. They do not make a dual-use
program trusted or untrusted and never justify an automatic firewall action.

## Preserved original implementation/finalize evidence (2026-12-19)

The following evidence is preserved from the released 1.0.2 CB01l detail report.
It describes the original schema-2 implementation/finalize pass and its
then-current artifact measurements. Feature/2.0.0 schema-4 artifact measurements are separate
context above; the historical measurements remain useful because they record the
sources, exact skips, collisions, and size transition of the released batch.

Implemented scope:

- Added 46 product-level entries and extended the existing Wireshark entry. Total source additions are 46 entry rows, 184 identifier rows (172 `exe_name`, 5 `bundle_id`, 2 `win_service`, 2 `systemd_unit`, 1 `launchd_label`, and 2 `exe_path`), and 71 coverage rows (70 positive rows plus the required negative user-copy row). 149 identifiers belong to the new entries and 35 are Wireshark extensions.
- New entries: `masscan`, `zmap`, `rustscan`, `hping3`, `arp-scan`, `nbtscan`, `fping`, `advanced-ip-scanner`, `angry-ip-scanner`, `nuclei`, `gobuster`, `ffuf`, `feroxbuster`, `amass`, `burp-suite`, `owasp-zap`, `mitmproxy`, `charles-proxy`, `fiddler-everywhere`, `proxyman`, `john-the-ripper`, `hashcat`, `aircrack-ng`, `kismet`, `bettercap`, `ettercap`, `netcat`, `socat`, `dig`, `host`, `whois`, `openssl`, `smbclient`, `iperf2`, `nuttcp`, `ngrep`, `tcpflow`, `termshark`, `trippy`, `gping`, `nethogs`, `iftop`, `bmon`, `psexec`, `npcap`, and `cloudflared`.
- Every new entry uses the pre-existing `network-tools` category. No category or icon was added. No runtime code, scorecard input, firewall input, rule input, default-decision input, or enforcement input was added. PsExec uses the exact SEC-31 wording; scanner, web-testing, password, and wireless entries use the required neutral dual-use wording, while ordinary utilities use plain factual wording.
- The two Npcap `exe_path` rows are the only added path identifiers. Both are below the protected `C:\Windows\System32` location; no Program Files, `/Library`, user-directory, or unprotected path identifier was added.
- The catalog was rebuilt with the already compiled `target/debug/catalog-builder` executable after the final source correction. The implementation changed no Rust source and ran no `snm-app`/`snm-app-ui` compile, cargo test, workspace check, clippy/static analysis, release build, GUI smoke, or Windows/macOS runtime validation in this implementation phase.

Exact identifiers added (`exe` is `exe_name`, `service` is `win_service`, `systemd` is `systemd_unit`, `bundle` is `bundle_id`, `launchd` is `launchd_label`, and `path` is `exe_path`):

- `masscan` (2): `any:exe=masscan`; `windows:exe=masscan.exe`.
- `zmap` (3): `any:exe=zmap`; `any:exe=ztee`; `any:exe=zblacklist`.
- `rustscan` (2): `any:exe=rustscan`; `windows:exe=rustscan.exe`.
- `hping3` (1): `linux:exe=hping3`.
- `arp-scan` (1): `linux:exe=arp-scan`.
- `nbtscan` (1): `linux:exe=nbtscan`.
- `fping` (2): `linux:exe=fping`; `linux:exe=fping6`.
- `advanced-ip-scanner` (2): `windows:exe=advanced_ip_scanner.exe`; `windows:exe=advanced_ip_scanner_console.exe`.
- `angry-ip-scanner` (1): `windows:exe=ipscan.exe`.
- `nuclei` (2): `any:exe=nuclei`; `windows:exe=nuclei.exe`.
- `gobuster` (2): `any:exe=gobuster`; `windows:exe=gobuster.exe`.
- `ffuf` (2): `any:exe=ffuf`; `windows:exe=ffuf.exe`.
- `feroxbuster` (2): `any:exe=feroxbuster`; `windows:exe=feroxbuster.exe`.
- `amass` (2): `any:exe=amass`; `windows:exe=amass.exe`.
- `burp-suite` (1): `macos:bundle=com.install4j.6592-1155-2163-3973.70`.
- `owasp-zap` (1): `windows:exe=ZAP.exe`.
- `mitmproxy` (7): `any:exe=mitmproxy`; `any:exe=mitmdump`; `any:exe=mitmweb`; `windows:exe=mitmproxy.exe`; `windows:exe=mitmdump.exe`; `windows:exe=mitmweb.exe`; `macos:bundle=org.mitmproxy`.
- `charles-proxy` (3): `macos:exe=Charles`; `windows:exe=Charles.exe`; `macos:bundle=com.xk72.Charles`.
- `fiddler-everywhere` (4): `linux:exe=fiddler-everywhere`; `macos:exe=Fiddler Everywhere`; `windows:exe=Fiddler Everywhere.exe`; `macos:bundle=com.progress-telerik.fiddler`.
- `proxyman` (5): `any:exe=proxyman`; `any:exe=proxyman-cli`; `windows:exe=Proxyman.exe`; `windows:exe=proxyman-cli.exe`; `macos:bundle=com.proxyman.NSProxy`.
- `john-the-ripper` (10): `linux:exe=john`; `windows:exe=john.exe`; `windows:exe=john-avx.exe`; `windows:exe=john-avx-omp.exe`; `windows:exe=john-avx2.exe`; `windows:exe=john-avx2-omp.exe`; `windows:exe=john-avx512bw.exe`; `windows:exe=john-avx512bw-omp.exe`; `macos:exe=john-arm64`; `macos:exe=john-omp`.
- `hashcat` (3): `linux:exe=hashcat`; `linux:exe=hashcat.bin`; `windows:exe=hashcat.exe`.
- `aircrack-ng` (21): `linux:exe=aircrack-ng`; `linux:exe=airbase-ng`; `linux:exe=airdecap-ng`; `linux:exe=airdecloak-ng`; `linux:exe=aireplay-ng`; `linux:exe=airodump-ng`; `linux:exe=airolib-ng`; `linux:exe=airserv-ng`; `linux:exe=airtun-ng`; `linux:exe=besside-ng`; `linux:exe=besside-ng-crawler`; `linux:exe=easside-ng`; `linux:exe=packetforge-ng`; `linux:exe=tkiptun-ng`; `linux:exe=wesside-ng`; `linux:exe=airventriloquist-ng`; `linux:exe=buddy-ng`; `linux:exe=ivstools`; `linux:exe=kstats`; `linux:exe=makeivs-ng`; `linux:exe=wpaclean`.
- `kismet` (23): `linux:exe=kismet`; `linux:exe=kismet_cap_linux_wifi`; `linux:exe=kismet_cap_pcapfile`; `linux:exe=kismet_cap_linux_bluetooth`; `linux:exe=kismet_cap_nrf_51822`; `linux:exe=kismet_cap_nrf_mousejack`; `linux:exe=kismet_cap_rz_killerbee`; `linux:exe=kismet_cap_ti_cc_2531`; `linux:exe=kismet_cap_ti_cc_2540`; `linux:exe=kismet_cap_ubertooth_one`; `linux:exe=kismet_cap_freaklabs_zigbee`; `linux:exe=kismet_cap_nxp_kw41z`; `linux:exe=kismetdb_strip_packets`; `linux:exe=kismetdb_to_wiglecsv`; `linux:exe=kismetdb_statistics`; `linux:exe=kismetdb_dump_devices`; `linux:exe=kismetdb_to_gpx`; `linux:exe=kismetdb_to_kml`; `linux:exe=kismetdb_clean`; `linux:exe=kismet_list_sources`; `linux:exe=kismet_usbserial`; `linux:exe=kismet_cap_kismetdb`; `linux:exe=kismet_cap_wired`.
- `bettercap` (2): `any:exe=bettercap`; `windows:exe=bettercap.exe`.
- `ettercap` (3): `linux:exe=ettercap`; `linux:exe=etterfilter`; `linux:exe=etterlog`.
- `netcat` (4): `any:exe=nc`; `any:exe=netcat`; `linux:exe=nc.openbsd`; `linux:exe=nc.traditional`.
- `socat` (2): `any:exe=socat`; `linux:exe=socat1`.
- `dig` (1): `any:exe=dig`.
- `host` (1): `any:exe=host`.
- `whois` (1): `any:exe=whois`.
- `openssl` (2): `any:exe=openssl`; `windows:exe=openssl.exe`.
- `smbclient` (1): `linux:exe=smbclient`.
- `iperf2` (2): `any:exe=iperf`; `windows:exe=iperf-2.2.2-win64.exe`.
- `nuttcp` (2): `any:exe=nuttcp`; `windows:exe=nuttcp-8.1.4.exe`.
- `ngrep` (1): `linux:exe=ngrep`.
- `tcpflow` (1): `linux:exe=tcpflow`.
- `termshark` (2): `any:exe=termshark`; `windows:exe=termshark.exe`.
- `trippy` (2): `any:exe=trip`; `windows:exe=trip.exe`.
- `gping` (2): `any:exe=gping`; `windows:exe=gping.exe`.
- `nethogs` (1): `linux:exe=nethogs`.
- `iftop` (1): `linux:exe=iftop`.
- `bmon` (1): `linux:exe=bmon`.
- `psexec` (4): `windows:exe=PsExec.exe`; `windows:exe=PsExec64.exe`; `windows:exe=psexesvc.exe`; `windows:service=PSEXESVC`.
- `npcap` (4): `windows:exe=NpcapHelper.exe`; `windows:exe=WlanHelper.exe`; `windows:path=C:\Windows\System32\Npcap\NpcapHelper.exe`; `windows:path=C:\Windows\System32\Npcap\WlanHelper.exe`.
- `cloudflared` (6): `any:exe=cloudflared`; `windows:exe=cloudflared.exe`; `windows:service=Cloudflared`; `linux:systemd=cloudflared.service`; `linux:systemd=cloudflared-update.service`; `macos:launchd=com.cloudflare.cloudflared`.
- `wireshark` (35): `any:exe=capinfos`; `any:exe=captype`; `any:exe=editcap`; `any:exe=mergecap`; `any:exe=mmdbresolve`; `any:exe=randpkt`; `any:exe=rawshark`; `any:exe=reordercap`; `any:exe=sharkd`; `any:exe=text2pcap`; `windows:exe=capinfos.exe`; `windows:exe=captype.exe`; `windows:exe=editcap.exe`; `windows:exe=mergecap.exe`; `windows:exe=mmdbresolve.exe`; `windows:exe=randpkt.exe`; `windows:exe=rawshark.exe`; `windows:exe=reordercap.exe`; `windows:exe=sharkd.exe`; `windows:exe=text2pcap.exe`; `macos:exe=androiddump`; `macos:exe=ciscodump`; `macos:exe=randpktdump`; `macos:exe=sshdump`; `macos:exe=udpdump`; `macos:exe=wifidump`; `windows:exe=androiddump.exe`; `windows:exe=ciscodump.exe`; `windows:exe=randpktdump.exe`; `windows:exe=sshdump.exe`; `windows:exe=udpdump.exe`; `windows:exe=wifidump.exe`; `windows:exe=etwdump.exe`; `macos:exe=dftest`; `macos:exe=idl2wrs`.

Sources used, exact evidence types, and OS/version evidence:

- masscan and ZMap: masscan upstream at <https://github.com/robertdavidgraham/masscan/tree/8e6b3b0c07a81e8ea61d557c06134a21a6881614> and release <https://github.com/robertdavidgraham/masscan/releases/tag/1.3.2> verify `bin/masscan`, Windows MSVC project output naming, and documented Windows/macOS support; Ubuntu package `masscan_2%3a1.3.2+ds1-1_amd64.deb` contained a native x86-64 ELF `masscan`. ZMap release <https://github.com/zmap/zmap/releases/tag/v4.4.0> and upstream README at <https://github.com/zmap/zmap/tree/cc98770120db25dc10b1361cc98e0aad2830f555> state Linux/macOS support; Ubuntu package `zmap_2.1.1-2.1build2_amd64.deb` contained native ELF `zmap`, `ztee`, and `zblacklist`. No ZMap Windows identifier was added.
- RustScan, Nuclei, Gobuster, ffuf, feroxbuster, and OWASP Amass: inspected official release archives without executing them: RustScan 2.4.1 at <https://github.com/bee-san/RustScan/releases/tag/2.4.1>, Nuclei v3.11.1 at <https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1>, Gobuster v3.8.2 at <https://github.com/OJ/gobuster/releases/tag/v3.8.2>, ffuf v2.3.0 at <https://github.com/ffuf/ffuf/releases/tag/v2.3.0>, feroxbuster v2.14.0 at <https://github.com/epi052/feroxbuster/releases/tag/v2.14.0>, and Amass v5.1.3 at <https://github.com/owasp-amass/amass/releases/tag/v5.1.3>. The inspected Linux archives contained same-named native ELF executables, macOS archives same-named Mach-O executables, and Windows archives same-named `.exe` executables.
- hping3, arp-scan, NBTscan, and fping: Ubuntu packages `hping3_3.a2.ds2-10build2_amd64.deb`, `arp-scan_1.10.0-2build2_amd64.deb`, `nbtscan_1.7.2-2_amd64.deb`, and `fping_5.1-1_amd64.deb` were extracted and file-inspected. The catalogued executables are native ELF files. arp-scan helper programs `arp-fingerprint`, `get-iab`, and `get-oui` are Perl scripts and were deliberately excluded. These four products remain Linux-only because no macOS/Windows installed-copy evidence was verified.
- Advanced IP Scanner and Angry IP Scanner: Famatech `Advanced_IP_Scanner_2.5.4594.1.exe` was extracted and file-inspected, verifying native `advanced_ip_scanner.exe` and `advanced_ip_scanner_console.exe`. Angry IP Scanner Windows installer `ipscan-3.12.2-setup.exe` verified native `ipscan.exe`. The macOS `Angry IP Scanner.app` ZIP for version 3.12.2 has bundle id `net.azib.ipscan`, but its `Contents/MacOS/ipscan` is a POSIX shell script that executes `java`; macOS was therefore skipped under SEC-32 rather than cataloguing a misleading script/Java identity. No Linux native launcher was verified.
- Burp Suite, OWASP ZAP, mitmproxy, Charles, Fiddler, and Proxyman: Burp Suite Professional/Community 2026.12.4 vendor artifacts from <https://portswigger.net/burp/releases/professional-community-2026-12-4> were inspected. The macOS DMG has bundle id `com.install4j.6592-1155-2163-3973.70` and a native Mach-O `JavaApplicationStub`; only the precise bundle identifier was catalogued. The Linux installed launcher `BurpSuite` is a shell script whose final action is `exec .../java`, so Linux was skipped. The Windows install4j payload is an undocumented internal archive and the installed launcher name could not be directly verified from a real installed copy or vendor documentation, so Windows was skipped rather than guessing `BurpSuite.exe`. OWASP ZAP v2.17.1 at <https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1> yielded a native Windows PE launcher `ZAP.exe`; the macOS bundle executable is `ZAP.sh` and the Linux launcher is script/Java based, so those platforms were skipped. mitmproxy v12.3.2 at <https://github.com/mitmproxy/mitmproxy/releases/tag/v12.3.2> contained native ELF `mitmproxy`/`mitmdump`/`mitmweb` on Linux, native Mach-O executables plus bundle id `org.mitmproxy` on macOS, and the three corresponding `.exe` files on Windows. Charles Proxy 5.2.4 vendor Windows MSI and macOS DMG verified native `Charles.exe`, native universal Mach-O `Charles`, and bundle id `com.xk72.Charles`; the Linux launcher is a shell script leading to Java and was skipped. Fiddler Everywhere 8.5.2 vendor artifacts verified native Electron executables `fiddler-everywhere` on Linux, `Fiddler Everywhere` plus bundle id `com.progress-telerik.fiddler` on macOS, and `Fiddler Everywhere.exe` on Windows. Proxyman Windows/Linux release 26.4.0 at <https://github.com/ProxymanApp/proxyman-windows-linux/releases/tag/26.4.0> and macOS `Proxyman_26.7.0.dmg` verified native `proxyman`/`proxyman-cli` executables, bundle id `com.proxyman.NSProxy`, and Windows `Proxyman.exe`/`proxyman-cli.exe`.
- John the Ripper and hashcat: Openwall john-packages v1.9.1-ce at <https://github.com/openwall/john-packages/releases/tag/v1.9.1-ce> supplied the inspected `winX64_1_JtR.7z` and `macOS-ARM_1_JtR.7z`. Windows contained `john.exe` plus AVX, AVX2, and AVX512BW OpenMP/non-OpenMP variants as PE executables; the upstream release notes state that SSE2 and AVX512F builds are no longer produced, so those unverified names were removed rather than catalogued. macOS contained native Mach-O `john-arm64` and `john-omp`; the 8-byte `run/john` dispatcher was not treated as a native product executable. Ubuntu `john_1.9.0-2build1_amd64.deb` contained native ELF `john`. hashcat v8.1.0 at <https://github.com/hashcat/hashcat/releases/tag/v8.1.0> contained Windows `hashcat.exe` and Linux `hashcat.bin`; Ubuntu `hashcat_6.2.6+ds1-1build2_amd64.deb` contained native ELF `hashcat`. No macOS hashcat identifier was verified.
- Aircrack-ng, Kismet, bettercap, and Ettercap: Ubuntu `aircrack-ng_1%3a1.7+git20230807.4bf83f1a-1build2_amd64.deb` was extracted and every catalogued aircrack family executable was file-inspected as a native ELF. `airmon-ng` and `airodump-ng-oui-update` are shell scripts and `dcrack` is a Python script, so those names were excluded. The official Windows ZIP could not be retrieved because `download.aircrack-ng.org` returned HTTP 403 even with a browser user-agent/referer, and no macOS installed-copy evidence was verified, so the entry is Linux-only. Kismet upstream at <https://github.com/kismetwireless/kismet/tree/3d240e8c65a6a96d01e1833be9a2d0194b6e655a> (`Makefile.in`) verifies native C/C++ server, capture-helper, log-tool, `kismet_list_sources`, and `kismet_usbserial` outputs. Names not present as native outputs in that verified makefile (`kismetdb_to_elk`, `kismetdb_to_ppi`, `kismetdb_merge`, `kismetdb_views`, and the non-current `kismet_cap_serial_radino`) were removed; the macOS corewlan helper was not catalogued because no complete macOS product/package identity was verified. bettercap v2.42.0 at <https://github.com/bettercap/bettercap/releases/tag/v2.42.0> contained native Linux/macOS/Windows executables. Ubuntu `ettercap-text-only_1%3a0.8.3.1-13build3_amd64.deb` contained native ELF `ettercap`, `etterfilter`, and `etterlog`; macOS/Windows identifiers were not verified.
- Netcat, socat, dig, host, whois, OpenSSL, and smbclient: host evidence from 2026-12-19 on Ubuntu Linux verified native ELF `/usr/bin/nc` resolving to `nc.openbsd` (OpenBSD netcat Debian patchlevel 1.226-1ubuntu2), `/usr/bin/socat` resolving to `socat1` version 1.8.0.0, `/usr/bin/dig` and `/usr/bin/host` version 9.18.39-0ubuntu0.24.04.9-Ubuntu, and `/usr/bin/openssl` OpenSSL 3.0.13. Ubuntu `netcat-traditional_1.10-48_amd64.deb` verified native `nc.traditional`; `whois_5.5.22_amd64.deb` verified native `whois`; and `smbclient_2%3a4.19.5+dfsg-4ubuntu9.12_amd64.deb` verified native `smbclient`. Samba suite programs outside the requested `smbclient` product scope were not catalogued, and script `smbtar` was excluded. OpenSSL release 3.0.13 `apps/build.info` defines `PROGRAMS=openssl` for the command-line application. The official OpenSSL installer release publish/4.1.1-2 at <https://github.com/openssl/installer/releases/tag/publish/4.1.1-2> supplied the inspected x64 hybridCRT MSI, whose cab contained native PE32+ `openssl.exe` (extracted file SHA-256 `a0a122e330b9be1553051d1db5b98eb133347661102a82364e41eefaabc5e5a5`); Windows therefore uses the exact verified `.exe` form in addition to the cross-platform project command name.
- iperf2, nuttcp, ngrep, tcpflow, nethogs, iftop, and bmon: Ubuntu `iperf_2.1.9+dfsg-1_amd64.deb` verified native `iperf`; the official SourceForge file list at <https://sourceforge.net/projects/iperf2/files/> identifies Windows artifact `iperf-2.2.2-win64.exe`, whose inspected download is itself the native PE32+ iperf binary. The generic unverified `iperf.exe` name was not catalogued. Ubuntu `nuttcp_6.1.2-4build1_amd64.deb` verified native `nuttcp`; the official nuttcp HTTP index at <http://www.nuttcp.net/nuttcp/latest/binaries/> (the HTTPS certificate was expired at retrieval) identifies `nuttcp-8.1.4.win64.zip`, which contained `nuttcp-8.1.4.exe` and `cygwin1.dll`. The unverified generic `nuttcp.exe` name was not catalogued. Ubuntu packages `ngrep_1.47+ds1-5build2_amd64.deb`, `tcpflow_1.6.1-3build2_amd64.deb`, `nethogs_0.8.7-2build2_amd64.deb`, `iftop_1.0~pre4-9build2_amd64.deb`, and `bmon_1%3a4.0-10_amd64.deb` each contained the catalogued native ELF executable.
- termshark, Trippy, and gping: termshark v2.4.0 at <https://github.com/gcla/termshark/releases/tag/v2.4.0>, Trippy 0.13.0 at <https://github.com/fujiapple852/trippy/releases/tag/0.13.0>, and gping v1.21.0 at <https://github.com/orf/gping/releases/tag/gping-v1.21.0> supplied inspected Linux/macOS/Windows archives. Trippy's actual executable is `trip`/`trip.exe`, not `trippy`; this is why the generic-name warning below applies.
- PsExec and Npcap: Microsoft Sysinternals PSTools ZIP retrieved on 2026-12-19 contains PsExec version 2.43 artifacts `PsExec.exe` and `PsExec64.exe` as native PE executables. `PsExec64.exe` contains embedded resource `psexesvc.exe` and string/service evidence for `PSEXESVC`; both the service binary and default service name were catalogued. Nmap 7.98 Windows installer extraction included Npcap 1.83 (`npcap-1.83.exe`), whose NSIS payload contained native `NpcapHelper.exe` and `WlanHelper.exe` plus `$SYSDIR\Npcap` install locations, represented as protected `C:\Windows\System32\Npcap` path identifiers.
- cloudflared: Cloudflare cloudflared release 2026.12.2 at <https://github.com/cloudflare/cloudflared/releases/tag/2026.12.2> supplied native Linux/Windows artifacts and macOS packages. Project service source files retrieved from the same repository verify Windows service name `Cloudflared`, Linux `cloudflared.service` and `cloudflared-update.service`, and macOS launchd label `com.cloudflare.cloudflared`.
- Wireshark extension: Wireshark 5.0.1 Windows MSI cab contents, macOS `Wireshark 5.0.1.dmg`, Ubuntu `wireshark-common_4.2.2-1.1build3_amd64.deb`, and Ubuntu `tshark_4.2.2-1.1build3_amd64.deb` were inspected. The ten main analysis utilities (`capinfos` through `text2pcap`) are present as native executables across those packages; Windows extcap executables are present in the MSI, macOS extcap executables plus native `dftest`/`idl2wrs` are present in the DMG, and Linux names are present in the Ubuntu package. The existing `wireshark` entry was extended; no second Wireshark entry was created.

Skipped products, script implementations, existing-entry limitations, and unverified platforms:

- Zenmap was skipped because the Nmap 7.98 Windows installed copy uses Python/script launchers rather than a native product executable. `ndiff` was likewise skipped as a Python/batch script. Nmap itself needed no extension because `nmap`, `ncat`, and `nping` identifiers already existed in both bare and Windows `.exe` forms.
- speedtest-cli was skipped because Ubuntu `speedtest-cli_2.1.3-2_all.deb` is a Python script/package. sqlmap, nikto, enum4linux, Metasploit/`msfconsole`, and Responder remain excluded as script/interpreter tools under SEC-06/SEC-32. Mimikatz, LaZagne, Rubeus, Chisel, Ligolo, Cobalt Strike, Sliver, Empire, and frp remain excluded by explicit SEC-08 decision and were not added.
- The ngrok row in the existing catalog is a generated `cloud_app` entry from the v2fly domain source, not a curated process entry. `core-identifiers.tsv` is validated only against curated core entries, and attaching process identifiers to the generated domain-list entry would make its domain-list description incorrect. Creating a second `ngrok` process entry would violate SEC-02/name uniqueness. Therefore ngrok was not extended in this batch; this is a structural catalog-source limitation to resolve deliberately in a later row rather than by guessing.
- Java/script platform skips are explicit: Burp Linux and Windows, ZAP macOS/Linux, Charles Linux, and Angry IP Scanner macOS/Linux were not catalogued beyond the verified native launcher/bundle cases listed above. macOS bundle identifiers are used only where the packaged bundle identity itself was verified; no claim is made about a persistent daemon.
- hashcat macOS, aircrack-ng Windows/macOS, Kismet macOS/Windows, Ettercap macOS/Windows, hping3 macOS/Windows, arp-scan macOS/Windows, NBTscan macOS/Windows, fping macOS/Windows, ngrep macOS/Windows, tcpflow macOS/Windows, nethogs macOS/Windows, iftop macOS/Windows, and bmon macOS/Windows remain absent because installed-copy or vendor packaging evidence was not verified in this pass. Absence means insufficient evidence, not proof that no port exists.
- masscan Windows/macOS and ZMap macOS support is source/documentation evidence rather than inspected binary packaging. The Unix utility rows (`dig`, `host`, `whois`, `openssl`, `socat`, `netcat`) use cross-platform project names. Only Linux native executable evidence was directly inspected for the Unix forms in this pass, except that OpenSSL upstream build-system evidence and the official Windows MSI additionally verify `openssl`/`openssl.exe`; no unverified versioned Windows filename was invented.

Collision and generic-name report:

- Final normalized core identifier collision count is zero in both the TSV source and rebuilt SQLite catalog. No `(id_type,value)` key has multiple owners.
- SEC-07 generic/short-name warnings apply to `nc`, `host`, `john`, and `trip`. They are exact project-defined native names with no in-catalog normalized collision, but they remain name-only matches and can collide with unrelated software outside the catalog. `john` is narrowed to the verified Linux bare name; Windows uses exact `.exe` artifacts and macOS uses exact `john-arm64`/`john-omp` names rather than treating the 8-byte `run/john` dispatcher as the native program. `trip` is the actual Trippy executable name. `dig` is also short but project-defined.
- The `netcat` entry intentionally describes Netcat variants because `nc`, `netcat`, `nc.openbsd`, and `nc.traditional` are implementation-family names rather than one single upstream binary. `iperf` is catalogued only on the new `iperf2` entry and does not collide with the existing `iperf3` identifier.
- `ivstools`, `kstats`, and `wpaclean` are descriptive aircrack-ng suite component names rather than vendor-unique coinages. They were retained because the Ubuntu package file inspection proved they are native suite executables and no normalized in-catalog collision exists; they remain name-only evidence.
- No bare `zap` identifier was added. OWASP ZAP is represented only by the verified native Windows `ZAP.exe` launcher. Burp Suite is represented only by its precise macOS bundle identifier, not by generic `java` or `JavaApplicationStub` process names.

Coverage rows:

- 71 rows were added: 70 positive rows across Windows (26), macOS (12), and Linux (32), plus one negative row: `windows npcap C:\Users\coverage-user\NpcapHelper.exe <no protected-path match>`. The negative row is deliberate and must not be converted into a positive match.
- Implementation-local exact ownership inspection of the rebuilt SQLite artifact resolved all 70 positive rows to the expected entry/display name and found zero errors; the negative row was counted as the explicit no-protected-path sentinel. Full production coverage lookup remains delegated to external verification because executing it compiles/uses the app test target.

Catalog artifact and size evidence:

- Final core source counts: 751 entries, 2,290 identifiers, 112 aliases, 1,131 coverage rows.
- Final complete catalog build report: 14,464 entries and 64,144 identifiers; licence check ok; builder exit status 0. The builder also reported 751 SRC-PROJECT core entries, 397 icon-mapped core entries, 112 bounded aliases, and two non-port entries without bundled descriptions.
- Authoritative post-verification `catalog.sqlite`: 13,955,072 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T14:39:20.564715448Z`, embedded content SHA-256 `09477fb0c00cbd0f000c85bc1bd3304c816cf137e1153a762faf870bf0dbd57c`, file SHA-256 `6aca5697317b5a10967d86bfe585d44181232ad04c703c7a3c6aa331c29aa4cf`. These values describe the artifact rebuilt and validated by external verification; they supersede the implementation-phase artifact measurements initially drafted here.
- Authoritative post-verification `catalog-ccbysa.sqlite`: 65,536 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T14:39:20.583991443Z`, embedded content SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`, file SHA-256 `0d4f8cbc82808dd677c35fa01460a5be418cae1f3cc647b7ee65667469499554`. No CC-BY-SA source rows changed in this batch; its embedded content checksum therefore remained unchanged while its build timestamp/file hash changed.
- Growth from the HEAD/pre-CB01l artifact (13,926,400 bytes) is 28,672 bytes (28 KiB), below the 150 KiB batch budget. The final consistency gate additionally reports cumulative growth of 495,616 bytes since its pre-CB01a batch baseline and 503,808 bytes since its pre-program baseline. SQLite page packing means byte growth is not proportional to row count; exact TSV/SQLite multiset consistency is the authoritative content evidence.
- `catalog_version` is generated by the builder as a UTC date. It remains `2026-12-19` because CB01j/CB01k/CB01l were built on the same UTC date; the exact new build timestamp and content checksum above distinguish this artifact.

Implementation-local validation actually run:

- Final catalog builder completed successfully after the final source edit: 14,464 entries, 64,144 identifiers, licence check ok.
- `.devin/check-catalog-final.sh` PASS: exact TSV/SQLite multisets, schema 2, embedded checksums match, zero normalized duplicate core identifiers, 751 core entries, 2,290 identifiers, 112 aliases, and 1,131 coverage rows.
- Batch coverage source/SQLite ownership inspection: 71 rows, 70 positive identifier rows, 1 negative sentinel row, 0 errors.
- TSV structural audit: every row has the required column count, added summaries are at most 60 characters, added descriptions are at most 240 characters, all added homepages use HTTPS, every Windows `exe_name` ends in `.exe`, and the only added `exe_path` rows are protected Npcap System32 paths.
- `cargo fmt --check` PASS and `git diff --check` PASS.
- No `snm-app`/`snm-app-ui` compile, cargo test, workspace check, clippy/static analysis, release build, GUI smoke, real systemd/launchd/Windows-service runtime validation, or platform runtime validation was run in this implementation phase, as required. Production coverage lookup, focused catalog/identify tests, workspace check, and static analysis are explicitly delegated to external verification.

Platform honesty caveats:

- The evidence establishes identifier names and packaging forms, not runtime operation. None of these products was installed or executed on Linux, macOS, or Windows by this agent.
- Linux executable evidence is mostly extracted Ubuntu package or host file inspection. Windows/macOS evidence is official installer/archive/bundle inspection. No installer's runtime installation logic was executed.
- cloudflared service names are source/packaging-verified only; no systemd, launchd, or Windows service was installed or observed at runtime. PsExec's `PSEXESVC` service is transient and exists only while the remote execution mechanism creates it.
- Native launcher processes for Java applications can differ by launcher generation and invocation method. The catalog deliberately uses only the verified native launcher executable or precise bundle identifier and skips script/Java-process platforms rather than claiming broad coverage.
- `catalog_version` remaining the same UTC date is expected builder behavior, not a missing version update; the build timestamp and content checksum changed.

## Feature/2.0.0 implementation-phase validation

This reconciliation implementation extracted the 46 entry rows, 184 identifier
rows, and 71 coverage rows directly from the released `af4c432` diff and
compared every line byte-for-byte with the live curated TSV sources before
freezing the manifests. It added the row archive README, row-specific read-only
gate, reconciliation documentation, external-verification hook, catalog archive
documentation, contributor/final-report references, HANDOVER notes, and the
`.gitattributes` terminal-tab preservation rule. It intentionally changed no
`catalog-sources/` row, Rust/Cargo source, UI text, daemon/firewall code,
scorecard factor, runtime behavior, or generated catalog artifact.

Implementation-local validation actually run for this row is limited to shell
syntax checks, inline Python syntax compilation of the read-only gate,
`.devin/check-cb01l-catalog.sh` PASS, read-only `.devin/check-catalog-final.sh`
PASS (schema 4, 14,464 entries, 64,144 identifiers, exact checksums/multisets,
and zero normalized duplicate project identifiers), `cargo fmt --check` PASS,
`git diff --check` PASS, and file/SQLite inspection. No catalog-builder execution, `snm-app`/`snm-app-ui` compilation, cargo test,
workspace check, clippy/static analysis, release build, GUI smoke, product
installation, or platform runtime validation was run in this implementation
phase. Those app-linked or heavyweight steps are delegated to external
verification under the task-loop memory model.

## Feature/2.0.0 final external verification

Final external verification in `.devin/verification/CB01l.log` passed at
`2026-12-22T08:11:09+01:00`:

- `cargo fmt --check` PASS and `cargo check --workspace` PASS in 0.22 s.
- The full workspace test suite, release build, and Windows `snm-fw` cross-check
  were explicitly skipped by the verification harness because this row changed
  no Rust/Cargo source. Those results are not claimed for CB01l.
- `cargo run -p snm-app --bin catalog-builder` PASS: licence check ok, schema
  output before=3 after=4, 14,464 entries, 64,144 identifiers, 235 expected
  domains, 49 location hints, 300 entry profiles, 300 domain-purpose tags, 112
  bounded aliases, and two non-port entries without bundled descriptions.
- `.devin/check-catalog-final.sh` PASS: exact embedded content checksums,
  exact project TSV/SQLite entry/identifier/alias multisets, zero normalized
  duplicate core identifiers, schema 4, catalog version `2026-12-22`, 751 core
  entries, 2,290 identifiers, 112 aliases, 1,131 coverage rows, main artifact
  14,172,160 bytes, CB01l batch growth 28,672 bytes, and closeout growth since
  pre-CB01j 344,064 bytes.
- `.devin/check-cb01l-catalog.sh` PASS with its exact restored-input,
  byte-identical-row, count, coverage-shape, generated-artifact, factual
  dual-use/PsExec/Npcap-boundary, source-evidence, and decision-boundary checks.
- Production coverage lookup test PASS 1/1. Focused catalog tests PASS 34/34
  with the pre-existing performance benchmark ignored; focused identify tests
  PASS 6/6.
- `.devin/check-static.sh` PASS (`cargo clippy --workspace --all-targets --
  -D warnings`, cached completion in 0.24 s). Final cgroup memory peak was
  134 MiB.

Finalize did not rerun compilation, workspace tests, release verification, or
any app-linked cargo command. It performed read-only inspection of the log,
implementation, documentation, and generated artifacts plus the canonical
semantic comparison recorded above. Help/status text did not need changes:
this row adds reconciliation evidence and audit automation only; no user-facing
feature, control, daemon behavior, enforcement behavior, or support claim was
added.

## Remaining gaps and platform honesty

The source links and package evidence above are preserved historical evidence,
not a fresh 2026-12-22 vendor-documentation audit. Structural gates prove row
preservation, shape, counts, ownership, and absence of excluded identities;
they cannot prove semantic accuracy of every vendor-document interpretation.
No network or security-testing product was runtime-tested on Windows, macOS, or Linux in either the original batch or this reconciliation. Linux package/file
inspection and official installer/archive inspection establish identifier names
and packaging forms only, not runtime behavior.

Zenmap was wholly skipped as a script/Python launcher product in the inspected
Nmap package, `ndiff` was wholly skipped as a Python/batch script, and
speedtest-cli was wholly skipped as a Python implementation. sqlmap, nikto,
enum4linux, Metasploit/`msfconsole`, and Responder remain script/interpreter
exclusions. Mimikatz, LaZagne, Rubeus, Chisel, Ligolo, Cobalt Strike, Sliver,
Empire, and frp remain excluded by the explicit credential-theft,
command-and-control/tunnelling, or reverse-exposure decision. No bare `zap`
identifier was added, and no `java` or script-interpreter identifier was added
for Burp Suite, OWASP ZAP, Charles, Angry IP Scanner, or any other batch tool.

The existing generated ngrok cloud entry remains a structural catalog-source
limitation: it is not a curated process entry, so process identifiers were not
attached and a duplicate product entry was not created. Unverified platform
ports listed in the preserved evidence remain absent for lack of evidence, not
proof that no port exists. Short/generic exact names such as `nc`, `host`,
`john`, `trip`, and `dig`, plus descriptive Aircrack-ng component names, remain
name-only evidence and can collide with unrelated software outside the catalog.
PsExec's `PSEXESVC` service is transient, and cloudflared service identifiers
are source/package evidence rather than observed running services.
