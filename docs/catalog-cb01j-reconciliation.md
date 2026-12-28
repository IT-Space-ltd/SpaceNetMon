# CB01j antivirus and endpoint-security catalog reconciliation

This report is the feature/2.0.0 reconciliation and gap-closure record for the
antivirus/endpoint-security catalog batch. It is evidence about offline catalog
content only. Catalog entries are factual identification/explanatory metadata;
they are not signatures, trust verdicts, safety findings, firewall decisions,
automatic rules, or enforcement policy.

## Conclusion

The released 1.0.2 batch is already present in `feature/2.0.0` through the real
HF102 merge. The implementation commit `f81bac3` (`feat(catalog): add endpoint
security vendor batch`) is an ancestor of the release commit `c74e09e`, and
`c74e09e` is an ancestor of the current branch through merge commit `ab6939b`.
A byte-for-byte row comparison on 2026-12-22 found every historical CB01j row
still present in the current curated catalog sources. This row therefore adds
**no duplicate product entries and no replacement catalog data**. Its product
change is limited to preserving the authoritative inputs, exact row manifest,
source/skipped-product evidence, and a repeatable row-specific audit; the
runtime application and catalog schema are unchanged.

The original batch is a schema-2 base identity batch: entries, process/service
identifiers, and coverage rows. It is not a DT08/DT09/DT10 schema-3/4 additive
`expected domain`, `install location`, `if_blocked`, `background_class`, or
`domain purpose` batch. DT09/DT10 later annotated a few pre-existing security
entries such as ClamAV through the separate additive mechanism; that does not
duplicate or replace the CB01j base identity rows. This reconciliation did not
re-download vendor evidence, install or execute endpoint products, or revalidate
whether vendor process names are still current after the original 2026-12-19
evidence date; it proves preservation of the released evidence-backed batch and
keeps the original evidence limitations visible.

## Authoritative inputs restored

The hotfix input documents were absent from the feature-branch worktree even
though the catalog data itself had merged. They are now restored byte-for-byte
from the 1.0.2 hotfix history:

| File | SHA-256 |
|---|---|
| `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md` | `3aa5cd9cc88f70ee2b378fd4c86abbbc70fc1a252124fd0a844737536516ad23` |
| `.devin/task-inputs/catalog/02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md` | `d97140aa6941217a077447a9d99232d0b0572ffda4c62672220c4229f830ed29` |

The complete security/network input document is restored because it is the
authoritative shared SEC-01 through SEC-21 context for CB01j; its later
CB01k/CB01l/TI-R/CB07 text is preserved input only and is not implemented by
this row.

The exact frozen row additions are preserved as audit evidence, not as a second
builder input, under `.devin/task-inputs/catalog/cb01j/`:

| Manifest | Rows | SHA-256 |
|---|---:|---|
| `entries.expected.tsv` | 28 | `cee839e3972252d900a5774fd5fa34c1825fe9895d824c41fdb4b03b7517029b` |
| `identifiers.expected.tsv` | 212 | `6778270ffc48b6fedce55d6cc3585ab2ba3628dd37c10c2770ed4f6c5b311fb0` |
| `coverage.expected.tsv` | 49 | `6f439fa5d11a9be40ec62ee5d7de7ad1490bcdb76816668b1faa43ce336fb5cf` |

## Exact reconciled batch counts

| Measure | Count |
|---|---:|
| new product-level entries | 28 |
| existing entries extended | 9 |
| identifier rows added by the original batch | 212 |
| identifiers on new entries | 156 |
| identifiers extending existing entries | 56 |
| coverage rows added by the original batch | 49 |
| positive coverage rows | 48 |
| negative user-copy coverage rows | 1 |
| `exe_path` identifiers in the batch | 0 |

Identifier type distribution: 146 `exe_name`, 36 `systemd_unit`, 14
`win_service`, 10 `bundle_id`, and 6 `launchd_label`. Identifier platform
distribution: 105 Windows, 54 Linux, 44 macOS, and 9 cross-platform rows.
Positive coverage distribution is 23 Windows, 13 macOS, and 12 Linux rows; the
one negative row is the Windows user-copy `MsSense.exe` protected-path sentinel.

New-entry platform distribution is 12 `any`, 10 Windows, 3 macOS, and 3 Linux.
Twenty-seven new entries use the existing `security` category. The remaining
`intego-netupdate` row is an update-service companion and uses the pre-existing
`update` category rather than a newly invented category. All 28 rows are
project-curated `SRC-PROJECT` CC0 rows with HTTPS homepages. No icon, category,
signature, trust verdict, or runtime behavior was added.

The current complete curated source baseline containing CB01j/CB01k/CB01l is
751 core entries, 2,290 non-alias identifiers, 112 bounded process aliases, and
1,131 coverage rows. Implementation-time read-only inspection of the generated
schema-4 artifacts before this row's external rebuild found 14,464 main entries
and 64,144 main identifiers, plus 235 expected-domain rows, 49 location hints,
300 entry profiles, and 300 domain-purpose tags; the CC BY-SA artifact had 36
entries/identifiers and empty additive tables. At that inspection the main
artifact was 14,143,488 bytes with embedded content SHA-256
`ca373840fffa4fc069e396c022477b2fee69d57f4f2100235cfb9ca0148e006a` and file
SHA-256 `09052a1e564022c72ec8daa4a63dbdea2a65bc39918754230d22dec4f7d531a9`.
The file hash and build date can change when the mandated external builder
reruns even if the content checksum remains unchanged; they are inspection
context, not a claim of final verification.

## Current gap closure

The durable catalog documentation and final report were already merged, but
three feature-branch gaps remained before this row:

1. the authoritative catalog input documents were not present under
   `.devin/task-inputs/catalog/`;
2. the exhaustive per-product CB01j source/skipped-product evidence existed
   only in hotfix task history, while `docs/catalog-final-report.md` incorrectly
   implied that it remained in the current task-file detail sections;
3. the hotfix row-specific external verification hook did not survive the
   feature-branch automation reconciliation, so a documentation-only
   reconciliation row would not explicitly exercise the catalog builder,
   cumulative consistency gate, production coverage lookup, focused catalog /
   identify tests, or static-analysis boundary.

This row closes those gaps without changing catalog data. The repeatable audit
is `.devin/check-cb01j-catalog.sh`. It compares the frozen historical rows
against the live TSV sources and generated SQLite artifact, checks exact batch
counts/distributions, coverage ownership shape, entry metadata/licensing,
forbidden verdict wording, absence of batch `exe_path` rows, normalized
cross-owner identifier collisions, required report/source markers, and the
restored requirement-document hashes.

## Decision-boundary reconciliation

SEC-09's original shorthand said catalog-derived information must not become a
scorecard/firewall input. The CB07 closeout already corrected the precise
boundary: the pre-existing application uses generic catalog identity-confidence
evidence (for example name-only versus protected-path confidence) as advisory
Scorecard context. CB01j entries are visible to that generic mechanism in the
same way as older catalog entries. This batch did not and does not add any
batch-specific Scorecard factor, firewall prompt/rule input, automatic allow or
block, trust decision, default action, signature claim, or enforcement input.
The reconciliation itself changes no runtime behavior or decision boundary. The
final external static-analysis round required syntax-only collapses of two
pre-existing nested conditional patterns in Assistant evidence formatting and
additive catalog loading; those repairs do not alter formatting, loading,
matching, firewall, or Scorecard behavior.

## Historical batch evidence transplanted from the 1.0.2 task record

The text below is preserved nearly verbatim from the completed hotfix CB01j
detail report so the per-product evidence, omissions, collisions, original
artifact measurements, and original verification outcome remain available on
the feature branch. Statements about schema 2, 2026-12-19 artifact hashes, row
counts before later CB01k/CB01l batches, implementation validation, and the
then-current verification hook are historical 1.0.2 evidence. They are not
claims that this feature/2.0.0 reconciliation row reran those heavyweight steps
in the implementation phase.

Implemented scope:

- Added 28 product-level entries and extended 9 existing entries. Total source additions are 28 entry rows, 212 identifier rows (146 `exe_name`, 36 `systemd_unit`, 14 `win_service`, 10 `bundle_id`, 6 `launchd_label`), and 49 coverage rows (48 positive rows plus the required negative user-copy row). Of the identifiers, 156 belong to new entries and 56 extend existing entries.
- New entries: `microsoft-defender-endpoint`, `cortex-xdr`, `carbon-black-cloud`, `trend-micro-apex-one`, `trellix-endpoint-security`, `trellix-agent`, `symantec-endpoint-protection`, `cisco-secure-endpoint`, `elastic-defend`, `jamf-protect`, `kaspersky-network-agent`, `eset-management-agent`, `webroot-endpoint-protection`, `gdata-total-security`, `gdata-security-client`, `watchguard-endpoint-security`, `comodo-internet-security`, `drweb-security-space`, `drweb-enterprise-agent`, `cylance-protect`, `cylance-optics`, `withsecure-endpoint-protection`, `withsecure-linux-protection`, `trend-micro-security`, `drweb-server-security`, `intego-virusbarrier`, `intego-netupdate`, and `avira-security`.
- Existing entries extended: `bitdefender`, `clamav`, `crowdstrike-falcon`, `eset`, `kaspersky`, `malwarebytes`, `msmpeng`, `sophos-endpoint`, and `windows-security`.
- No existing product entry was duplicated, deleted, or reassigned. No category, icon, runtime code, scorecard input, firewall input, rule input, default-decision input, or enforcement input was added. Security-agent identifiers use names/services/bundles only; no security product received an `exe_path` identifier.
- `.devin/verify-task.sh` now explicitly runs the catalog builder, cumulative catalog consistency gate, production coverage lookup test, focused catalog and identify tests, workspace check, and `.devin/check-static.sh` for CB01j/CB01k/CB01l during the external phase. Those heavyweight commands were not run by this implementation agent.

Exact identifiers added (`exe` is `exe_name`, `service` is `win_service`, `systemd` is `systemd_unit`, `bundle` is `bundle_id`, and `launchd` is `launchd_label`):

New entries:
- `microsoft-defender-endpoint` (19): `windows:exe=MsSense.exe`; `windows:exe=SenseIR.exe`; `windows:exe=SenseNdr.exe`; `windows:exe=SenseCM.exe`; `windows:exe=SenseCncProxy.exe`; `windows:exe=SenseTVM.exe`; `windows:exe=SenseSampleUploader.exe`; `windows:exe=SenseCE.exe`; `windows:exe=SenseTracer.exe`; `windows:exe=SenseDlpProcessor.exe`; `macos:exe=wdavdaemon_enterprise`; `macos:exe=wdavdaemon_unprivileged`; `macos:exe=telemetryd_v1`; `macos:exe=Netext`; `macos:exe=Epsext`; `linux:exe=wdavdaemon`; `linux:exe=mdatp`; `linux:exe=mde_netfilter`; `linux:systemd=mdatp.service`.
- `cortex-xdr` (10): `windows:exe=cytool.exe`; `any:exe=cytool`; `macos:exe=Cortex XDR`; `macos:exe=Cortex XDR Agent`; `macos:bundle=com.paloaltonetworks.traps.securityextension`; `macos:bundle=com.paloaltonetworks.traps.networkextension`; `macos:bundle=com.paloaltonetworks.cortex.agent`; `macos:bundle=com.paloaltonetworks.cortex.app`; `linux:exe=pmd`; `linux:systemd=traps_pmd.service`.
- `carbon-black-cloud` (5): `windows:exe=RepMgr.exe`; `windows:exe=RepCLI.exe`; `any:exe=repcli`; `linux:exe=cbagentd`; `linux:systemd=cbagentd.service`.
- `trend-micro-apex-one` (14): `windows:exe=TmListen.exe`; `windows:exe=NTRtScan.exe`; `windows:exe=TmPfw.exe`; `windows:exe=TMBMSRV.exe`; `windows:exe=TmCCSF.exe`; `windows:exe=TmWSCSvc.exe`; `windows:exe=dsagent.exe`; `windows:exe=ATASAgent.exe`; `windows:exe=TMiACAgentSvc.exe`; `windows:exe=TMESE.exe`; `windows:exe=TMESC.exe`; `windows:exe=iVPAgent.exe`; `windows:exe=TmCoreFrameworkHost.exe`; `windows:exe=tm_netsrv.exe`.
- `trellix-endpoint-security` (3): `windows:exe=mcshield.exe`; `windows:exe=mfetp.exe`; `windows:exe=amcfg.exe`.
- `trellix-agent` (12): `windows:exe=masvc.exe`; `windows:exe=macmnsvc.exe`; `windows:exe=macompatsvc.exe`; `windows:exe=McScript_InUse.exe`; `windows:exe=UpdaterUI.exe`; `windows:exe=mctray.exe`; `windows:service=masvc`; `windows:service=macmnsvc`; `any:exe=masvc`; `any:exe=macmnsvc`; `any:exe=macompatsvc`; `any:exe=Mue_InUse`.
- `symantec-endpoint-protection` (5): `windows:exe=SmcGui.exe`; `windows:exe=ccSvcHst.exe`; `windows:service=smc`; `linux:exe=rtvscand`; `linux:exe=smcd`.
- `cisco-secure-endpoint` (2): `windows:service=CiscoAMP`; `any:exe=ampcli`.
- `elastic-defend` (3): `windows:exe=elastic-endpoint.exe`; `any:exe=elastic-endpoint`; `macos:bundle=co.elastic.systemextension`.
- `jamf-protect` (4): `macos:exe=JamfProtect`; `macos:exe=JamfProtectAgent`; `macos:launchd=com.jamf.protect.daemon`; `macos:bundle=com.jamf.protect.security-extension`.
- `kaspersky-network-agent` (5): `windows:exe=klnagent.exe`; `linux:exe=klnagent`; `windows:service=klnagent`; `linux:systemd=klnagent.service`; `linux:systemd=klnagent64.service`.
- `eset-management-agent` (3): `windows:exe=ERAAgent.exe`; `linux:systemd=eraagent.service`; `macos:exe=ERAAgent`.
- `webroot-endpoint-protection` (1): `windows:exe=WRSA.exe`.
- `gdata-total-security` (4): `windows:exe=avk.exe`; `windows:exe=AVKTray.exe`; `windows:exe=AVKWCtlx64.exe`; `windows:exe=avkcmd.exe`.
- `gdata-security-client` (2): `linux:exe=gdavclientd`; `linux:exe=gdb2bclientd`.
- `watchguard-endpoint-security` (3): `windows:exe=PSANHost.exe`; `windows:exe=PSUAService.exe`; `macos:exe=AgentSvc`.
- `comodo-internet-security` (3): `windows:exe=cmdagent.exe`; `windows:exe=cis.exe`; `windows:exe=cfpconfg.exe`.
- `drweb-security-space` (2): `windows:exe=dwscanner.exe`; `windows:exe=drwupsrv.exe`.
- `drweb-enterprise-agent` (1): `windows:exe=es-service.exe`.
- `cylance-protect` (8): `windows:exe=CylanceSvc.exe`; `windows:exe=CylanceUI.exe`; `windows:exe=CyUpdate.exe`; `windows:exe=CyProtect.exe`; `windows:service=CylanceSvc`; `linux:systemd=cylancesvc.service`; `macos:bundle=com.cylance.CylanceEndpointSecurity`; `macos:bundle=com.cylance.CylanceEndpointSecurity.extension`.
- `cylance-optics` (3): `windows:exe=CyOptics.exe`; `any:exe=CyOptics`; `linux:systemd=cyoptics.service`.
- `withsecure-endpoint-protection` (7): `windows:exe=fsscan.exe`; `windows:service=fshoster`; `windows:service=fsnethoster`; `windows:service=fsulhoster`; `windows:service=fsulnethoster`; `windows:service=wsulavprothoster`; `windows:service=fsulprothoster`.
- `withsecure-linux-protection` (15): `linux:exe=fsanalyze`; `linux:exe=lsctl`; `linux:systemd=f-secure-baseguard-accd.service`; `linux:systemd=f-secure-baseguard-doormand.service`; `linux:systemd=f-secure-baseguard-icap.service`; `linux:systemd=f-secure-baseguard-telemetry.service`; `linux:systemd=f-secure-linuxsecurity-fsicd.service`; `linux:systemd=f-secure-linuxsecurity-scand.service`; `linux:systemd=f-secure-linuxsecurity-lspmd.service`; `linux:systemd=f-secure-linuxsecurity-statusd.service`; `linux:systemd=f-secure-linuxsecurity-webserver.service`; `linux:systemd=fsbg-pmd.service`; `linux:systemd=fsbg-statusd.service`; `linux:systemd=fsbg-updated.service`; `linux:systemd=fsma2.service`.
- `trend-micro-security` (5): `windows:exe=coreServiceShell.exe`; `windows:exe=uiWinMgr.exe`; `windows:exe=uiProtectedBrowser.exe`; `windows:exe=uiseagnt.exe`; `windows:exe=ToolbarNativeMsgHost.exe`.
- `drweb-server-security` (3): `linux:exe=drweb-ctl`; `linux:exe=drweb-configd`; `linux:systemd=drweb-configd.service`.
- `intego-virusbarrier` (8): `macos:exe=virusbarrierd`; `macos:exe=virusbarrierl`; `macos:exe=virusbarriers`; `macos:exe=VirusBarrier`; `macos:bundle=com.intego.virusbarrier.application`; `macos:launchd=com.intego.virusbarrier.daemon`; `macos:launchd=com.intego.virusbarrier.daemon.scanner`; `macos:launchd=com.intego.virusbarrier.daemon.logger`.
- `intego-netupdate` (5): `macos:exe=NetUpdate`; `macos:exe=com.intego.netupdated`; `macos:bundle=com.intego.NetUpdate`; `macos:launchd=com.intego.netupdate.daemon`; `macos:launchd=com.intego.netupdate.installer`.
- `avira-security` (1): `windows:exe=IPMgui.exe`.

Existing entries extended:
- `bitdefender` (14): `windows:exe=bdredline.exe`; `windows:exe=epconsole.exe`; `windows:exe=epintegrationservice.exe`; `windows:exe=epprotectedservice.exe`; `windows:exe=epsecurityservice.exe`; `windows:exe=epupdateservice.exe`; `windows:exe=epupdateserver.exe`; `linux:systemd=bdsec.service`; `linux:systemd=bdsec-daemon.service`; `linux:systemd=bdsec-epagng.service`; `linux:systemd=bdsec-minidump.service`; `linux:systemd=bdsec-osqueryd.service`; `linux:systemd=bdsec-update.service`; `linux:systemd=bdsec-arrakis.service`.
- `clamav` (3): `linux:exe=clamonacc`; `linux:exe=clamdscan`; `linux:exe=clamav-milter`.
- `crowdstrike-falcon` (2): `linux:systemd=falcon.service`; `linux:systemd=falcon-sensor.service`.
- `eset` (2): `linux:systemd=eea.service`; `linux:systemd=efs.service`.
- `kaspersky` (3): `windows:exe=avpui.exe`; `linux:systemd=kesl.service`; `linux:systemd=kesl-supervisor.service`.
- `malwarebytes` (5): `windows:exe=MBCloudEA.exe`; `windows:exe=EAServiceMonitor.exe`; `windows:exe=EATray.exe`; `windows:service=MBEndpointAgent`; `windows:service=EAServiceMonitor`.
- `msmpeng` (1): `windows:exe=MpDefenderCoreService.exe`.
- `sophos-endpoint` (24): `windows:exe=SophosUI.exe`; `windows:exe=SophosUITray.exe`; `windows:exe=McsAgent.exe`; `windows:exe=McsClient.exe`; `windows:exe=SophosHealth.exe`; `windows:exe=SophosFileScanner.exe`; `windows:exe=SophosFS.exe`; `windows:exe=hmpalert.exe`; `windows:exe=SophosNtpService.exe`; `windows:exe=SophosNetFilter.exe`; `windows:exe=SophosLiveQueryService.exe`; `macos:exe=Sophos Endpoint`; `macos:exe=SophosAntiVirus`; `macos:exe=SophosHealthD`; `macos:exe=SophosCleanD`; `macos:exe=SophosUpdater`; `macos:exe=SophosConfigD`; `macos:exe=SophosEventMonitor`; `macos:exe=SophosServiceManager`; `macos:exe=SophosCBR`; `macos:exe=SophosMDR`; `macos:exe=SophosLiveQuery`; `linux:systemd=sophos-spl.service`; `linux:exe=avscanner`.
- `windows-security` (2): `windows:exe=SecurityHealthSystray.exe`; `windows:exe=SecurityHealthHost.exe`.

Identifier evidence matrix (all pages/packages were retrieved or inspected on 2026-12-19 unless otherwise stated). These are evidence types only; no Windows/macOS/Linux runtime execution or runtime support claim is made:

- Microsoft Defender for Endpoint and Microsoft Defender/Windows Security additions: Microsoft Learn vendor documentation, especially the streamlined-connectivity client-process tables at <https://learn.microsoft.com/en-us/defender-endpoint/streamlined-device-connectivity-urls-commercial> (document updated 2026-11-25) and the Windows client-analyzer process list at <https://learn.microsoft.com/en-us/defender-endpoint/data-collection-analyzer>; Microsoft Windows servicing/support material and public installed-copy/version-resource observations for the Windows Security health/tray executables. Evidence covers current Windows, macOS, and Linux agent process names.
- Cortex XDR: Palo Alto Networks Cortex XDR Agent Administrator Guide versions 7.9/8.5/8.7/9.0/9.1, including <https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR/9.1/Cortex-XDR-Agent-Administrator-Guide/Install-the-Cortex-XDR-agent-for-Linux?contentId=D35DTBujP4enfHyVM3i1vA>, <https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR/9.0/Cortex-XDR-Agent-Administrator-Guide/Troubleshooting-Resources-for-Mac?contentId=oG3H8nKCQtcUQ5AFx2boPw>, and the Windows troubleshooting/Cytool pages. Evidence type: vendor documentation for Windows/macOS/Linux processes, macOS extension bundle identifiers, and the Linux `traps_pmd.service` unit.
- Carbon Black Cloud: VMware Carbon Black Cloud Sensor Installation Guide pages including <https://docs.vmware.com/en/VMware-Carbon-Black-Cloud/services/cbc-sensor-installation-guide/GUID-06D2CB73-968A-466E-BD69-B7480CBA800A.html>, Broadcom Carbon Black Cloud Windows Sensor 4.2.0 release notes, and Broadcom/VMware RepCLI documentation at <https://knowledge.broadcom.com/external/article/291756/using-the-repcli-commandline-utility-in.html>. Evidence type: vendor documentation for Windows, macOS/Linux RepCLI, and Linux daemon/service names.
- Trend Micro Apex One: Trend Micro Apex One Service Pack 1 2025 Server online help, “Security Agent Services” / third-party exclusion tables, especially <https://docs.trendmicro.com/en-us/documentation/article/apex-one-service-pack-1-2025-server-online-help-trend-client-program_016>. Evidence type: vendor documentation for Windows process names.
- Trend Micro Security consumer: Trend Micro Help Center articles <https://helpcenter.trendlife.com/en-us/article/tmka-14440/> (`coreServiceShell.exe`), <https://helpcenter.trendlife.com/en-us/article/tmka-11350/> (`uiProtectedBrowser.exe` / UI framework), <https://helpcenter.trendlife.com/en-us/article/tmka-11355> (`uiseagnt.exe`), and <https://helpcenter.trendlife.com/en-us/article/tmka-12278> (`ToolbarNativeMsgHost.exe`). Evidence type: vendor support documentation for current Windows consumer-product processes.
- Trellix Endpoint Security and Trellix Agent: Trellix product documentation, including the Endpoint Security 26.x Windows product guide at <https://docs.trellix.com/docs/trellix-endpoint-security-ens-26-x-product-guide-windows> and Trellix Agent log/service documentation at <https://docs.trellix.com/docs/trellix-agent-logs>. Evidence type: vendor documentation for Windows services/processes and cross-platform agent executable names.
- Symantec Endpoint Protection: Broadcom TechDocs Windows command/service documentation at <https://techdocs.broadcom.com/us/en/symantec-security-software/endpoint-security-and-management/endpoint-protection/all/appendices/windows-commands-for-the-endpoint-protection-clien-v9567615-d19e6200.html>, Linux command reference at <https://techdocs.broadcom.com/us/en/symantec-security-software/endpoint-security-and-management/endpoint-protection/all/symantec-single-agent-for-linux-guide/linux-command-line-reference-v92054576-d33e3.html>, and SEP 14.3.x installation/administration PDFs. Evidence type: vendor documentation for Windows and Linux.
- Cisco Secure Endpoint: Cisco Secure Endpoint User Guide and Quick Start PDFs at <https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf> and <https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20Quick%20Start.pdf>, plus Cisco service/update documentation. Evidence type: vendor documentation for the Windows `CiscoAMP` service and cross-platform `ampcli`; the generic `sfc.exe` name was deliberately not used (collision report below).
- Elastic Defend: Elastic Security 8.19 documentation, especially <https://www.elastic.co/guide/en/security/8.19/endpoint-command-ref.html> and <https://www.elastic.co/guide/en/security/8.19/allowlist-endpoint-3rd-party-av-apps.html>. Evidence type: vendor documentation for Windows/macOS/Linux executable paths and the macOS system-extension bundle id.
- Jamf Protect: Jamf Protect documentation “Installation Files” and “Making Jamf Protect Non-Removable System Extension” at <https://learn.jamf.com/r/en-US/jamf-protect-documentation/Installation_Files> and <https://learn.jamf.com/r/en-US/jamf-protect-documentation/Making_Jamf_Protect_Non-Removable_System_Extension>. Evidence type: vendor documentation for macOS executables, launchd label, and system-extension bundle id.
- Kaspersky Network Agent and Kaspersky Endpoint Security for Linux: Kaspersky Security Center documentation at <https://support.kaspersky.com/help/KSC/14/en-US/3305.htm> and <https://support.kaspersky.com/KSCLinux/15.3/en-US/all-in-one.htm>, plus Kaspersky Endpoint Security for Linux service documentation at <https://support.kaspersky.com/kes11linux/197929>. Evidence type: vendor documentation for Windows/Linux process and service names; macOS was not verified.
- ESET Management Agent and ESET Linux services: ESET PROTECT 13.x installation/administration documentation, including <https://help.eset.com/protect_install/13.1/en-US/component_installation_agent_windows.html>, <https://help.eset.com/protect_install/13.1/en-US/component_installation_agent_mac.html>, and Linux file-structure documentation at <https://help.eset.com/essl/13.2/en-US/file_and_folder_structure.html>. In addition, the official Windows `agent_x64.msi` (57,438,208 bytes, SHA-256 `7803b79348bced617d0d9120d85c035e2a4ff429808a86945133e2ab89db30ec`) was inspected without executing it. Its `F_AgentServiceFile` payload had SHA-256 `73637b83a442a55c48db2289bf1ca17c09500c1ef9ec8c1e7ed63a0055127b87` and PE version resource OriginalFilename `ERAAgent.exe`, ProductName `ESET Management Agent`, FileVersion/ProductVersion `13.3.1192.0`.
- Webroot/OpenText Core Endpoint Protection: OpenText/ Webroot Business Endpoint Protection Admin Guide at <https://docs.webroot.com/jp/ja/business/wsab_endpointprotection_adminguide/Content/ManagingEndpoints/DeployingSecureAnywhereToEndpoints.htm> and endpoint-command documentation. Evidence type: vendor documentation for Windows `WRSA.exe`.
- G DATA Total Security: G DATA consumer online documentation, especially the Backup Extractor file-list examples at <https://www.gdata.de/help-en/tools/BackupExtract/> showing `AVK.exe`, `avkcmd.exe`, `AVKWCtlx64.exe`, and `AVKTray.exe` under `C:\Program Files (x86)\G DATA\TotalSecurity`. Evidence type: vendor documentation for Windows.
- G DATA Security Client for Linux: G DATA Business Solutions manual/reference guide version 14.1 and Linux client log documentation at <https://www.gdata.de/help-en/business/ProblemSolving/LogfilesAndDebugging/logfilesClient/>; the manual documents `gdavclientd`, `gdb2bclientd`, `gdavclient-cli`, and related components. Evidence type: vendor documentation for Linux.
- WatchGuard Endpoint Security: WatchGuard Endpoint Security help, including <https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/Endpoint-Security/troubleshooting/collect-process-dump-PSAN.html>, Linux troubleshooting, and platform installation documentation at <https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/common/wg-agent-installation.html>. Evidence type: vendor documentation for Windows and macOS; Linux identifiers were not sufficiently verified for this batch.
- Comodo Internet Security: Comodo Internet Security 12.2 User Guide at <https://help.comodo.com/uploads/helpers/Comodo_Internet_Security_ver.12.2_User_Guide.pdf> and Comodo-operated file-intelligence entries for `cmdagent.exe`/`cfpconfg.exe`. Evidence type: vendor documentation/vendor-operated file intelligence for Windows.
- Dr.Web Security Space and Dr.Web Enterprise Agent: Doctor Web official documentation, including the Windows Security Space 12.0 manual at <https://cdn-download.drweb.com/pub/drweb/windows/workstation/12.0/documentation/drweb-12.0-ss-win-en.pdf> and Enterprise Agent 13.0.1 manual at <https://cdn-download.drweb.com/pub/drweb/esuite/13.0.1/documentation/drweb-13.0.1-esuite-agent-windows-en.pdf>. Evidence type: vendor documentation for Windows.
- Dr.Web Server Security Suite: Doctor Web Unix server documentation version 11.1, including <https://cdn-download.drweb.com/pub/drweb/unix/server/11.1/documentation/drweb-11.1-sss-unix-en.pdf> and the ConfigD command/service documentation. Evidence type: vendor documentation for Linux/Unix `drweb-ctl` and `drweb-configd`.
- Aurora Protect/Focus (Cylance): Arctic Wolf Aurora Endpoint Security setup/administration and platform release documentation, including <https://docs.arcticwolf.com/en/aurora-endpoint-security/aurora-endpoint-security-setup/aurora-endpoint-security-setup-guide/best-practices-for-deploying-aurora-protect-on-windows-virtual-machines/deploy-aurora-protect-on-virtual-machines> and the macOS/Windows/Linux agent configuration documentation. Evidence type: current-vendor documentation for Windows services/processes, Linux units, and macOS bundle identifiers.
- WithSecure Endpoint Protection and Linux Protection: WithSecure support documentation for monitored Windows services at <https://support.withsecure.com/en/support-articles/which-withsecure-elements-agent-windows-services-should-be-monitored-and-running-all-the-time/>, process articles for `fsscan.exe`/hoster services, and Linux Security 64 / Linux Protection administrator guides at <https://support.withsecure.com/userguides/data/pdf/wsls64-adminguide-eng.pdf> and <https://support.withsecure.com/userguides/data/pdf/wslinux-protection-adminguide-eng.pdf>. Evidence type: vendor documentation for Windows services and Linux executables/systemd units.
- Intego VirusBarrier/NetUpdate: official VirusBarrier X9 DMG downloaded from Intego, SHA-256 `c5d2ca3d52a6c8315a6f0f6a78000395159825b45f1c91129885fc332b46341d`, inspected offline without execution. Package metadata/file lists identified VirusBarrier package version 10.9.22/application 10.9.103 (3742), NetUpdate package 10.9.29/bundle 10.9.40 (773), executable names, bundle ids `com.intego.virusbarrier.application`/`com.intego.NetUpdate`, and launchd labels including `com.intego.virusbarrier.daemon`, `.scanner`, `.logger`, `com.intego.netupdate.daemon`, and `.installer`. Evidence type: vendor package inspection on macOS installer data.
- Avira Security: Avira support article “What is Avira in-product Messaging (IPM)” at <https://support.avira.com/hc/en-us/articles/360000807849-What-is-Avira-in-product-Messaging-IPM>. Evidence type: vendor documentation for `IPMgui.exe`; broader current service process names were not verified strongly enough and were not guessed.
- Existing-entry extensions, by product:
  - Bitdefender: GravityZone security-agent installation documentation at <https://www.bitdefender.com/business/support/en/77211-157497-install-security-agents---standard-procedure.html>, BEST Linux service migration documentation at <https://www.bitdefender.com/business/support/en/77211-351976-enabling-best-linux-v7-services-after-an-init-d-to-systemd-os-upgrade.html>, the BEST Linux quick-start guide at <https://www.bitdefender.com/business/support/en/77212-157515-bitdefender-endpoint-security-tools-for-linux-quick-start-guide.html>, and Windows endpoint documentation listing `epconsole.exe`/`epsecurityservice.exe` and related services. Evidence type: vendor documentation for Windows service executables and Linux systemd units.
  - ClamAV: official manual pages <https://docs.clamav.net/manual/OnAccess.html> and <https://docs.clamav.net/manual/Usage/Scanning.html>. Evidence type: vendor documentation for `clamonacc`, `clamdscan`, and `clamav-milter`.
  - CrowdStrike Falcon: CrowdStrike Developer Center container systemd documentation at <https://developer.crowdstrike.com/falcon-sensor/scripts/systemd/docker/> and <https://developer.crowdstrike.com/falcon-sensor/scripts/systemd/podman/>, deployment script documentation at <https://developer.crowdstrike.com/falcon-sensor/scripts/overview/>, and Chef service documentation at <https://developer.crowdstrike.com/falcon-sensor/chef/resources/> documenting service name `falcon-sensor`; public macOS installation/product material at <https://www.crowdstrike.com/en-us/resources/tech-hub/endpoint-security/install-falcon-sensor-for-mac/> was used only for platform context because it does not expose the exact daemon executable name. Evidence type: vendor documentation for Linux service units; no new macOS executable was inferred.
  - ESET: ESET Endpoint Antivirus/Server Security for Linux 13.2 file-structure pages <https://help.eset.com/eeau/13.2/en-US/file_and_folder_structure.html> and <https://help.eset.com/essl/13.2/en-US/file_and_folder_structure.html>, which document `eea.service` and `efs.service`. Evidence type: vendor documentation for Linux systemd units.
  - Kaspersky: current consumer documentation at <https://support.kaspersky.com/kaspersky-for-windows/21.28/faq/13825> for `avpui.exe` and Endpoint Security for Linux service documentation at <https://support.kaspersky.com/kes11linux/197929> for `kesl.service`/`kesl-supervisor.service`. Evidence type: vendor documentation.
  - Malwarebytes/ThreatDown: Endpoint Agent system-component documentation at <https://support.threatdown.com/hc/en-us/articles/7419721172883-Endpoint-Agent-system-components>. Evidence type: vendor documentation for endpoint-agent executables and services.
  - Sophos: Linux process/service confirmation at <https://support.sophos.com/support/s/article/KBA-000007858?language=en_US>, `avscanner` documentation at <https://support.sophos.com/support/s/article/KBA-000008715?language=en_US>, macOS process overview at <https://support.sophos.com/support/s/article/KBA-000004009?language=en_US>, and Linux Server Protection Agent documentation at <https://docs.sophos.com/esg/spl/en-us/help/ServerProtectionAgent/index.html>. Evidence type: vendor documentation for Windows/macOS process names and Linux service/scanner names.
  - Microsoft Windows Security/Defender core: Microsoft endpoint documentation listed above plus Microsoft Windows servicing/support material and public installed-copy/version-resource observations for `SecurityHealthSystray.exe` and `SecurityHealthHost.exe`; `MpDefenderCoreService.exe` is documented in Microsoft Defender antivirus exclusion documentation. Evidence type: vendor documentation plus installed-copy observation for the two health/tray executables.

OS/version evidence summary: no product was runtime-tested on any operating system in this phase. Platform evidence came from the vendor-current documentation or inspectable vendor packages cited above, including Cortex XDR agent-guide versions 7.9 through 9.1, Trend Micro Apex One SP1 2025, Trellix ENS 26.x, Symantec SEP 14.3.x documentation, Elastic Security 8.19, Kaspersky Security Center 14 / KESL 11-15.3 documentation, ESET 13.x documentation and agent 13.3.1192.0 package payload, Comodo 12.2, Dr.Web 11.1/12.0/13.0.1 documentation, Intego X9 package versions listed above, and current Microsoft/Bitdefender/CrowdStrike/Sophos/WithSecure web documentation as retrieved on 2026-12-19. Where a source was explicitly legacy rather than current (notably ESET `esets_daemon`), that limitation is called out in the skipped list instead of treating it as current platform evidence.

Skipped products, skipped platforms, and unverified identifiers:

- Cybereason was wholly skipped. The current product/company transition to LevelBlue and the customer-only nature of the accessible documentation portal did not provide authoritative current Windows/macOS/Linux sensor process names; no installer or installed copy was available.
- F-Secure consumer was wholly skipped. Current installers require the customer portal and the only precise `fshoster32.exe` evidence found was vendor-community discussion rather than formal current vendor documentation. WithSecure business/Linux products are catalogued separately where formal documentation exists.
- McAfee consumer was wholly skipped because no current vendor-official process/bundle documentation or inspectable installed copy was available. Trellix business endpoint/agent products are catalogued separately.
- SentinelOne was not extended beyond the pre-existing Windows identifiers. Public documentation confirmed platform support but not exact current macOS/Linux daemon/service names or the requested Windows service-host/UI names; those documents/installers are customer-portal controlled.
- Norton was not extended beyond the pre-existing identifiers because no additional persistent current service process was verified from formal vendor documentation. `SymSilent.exe` was rejected as a preinstallation/activation utility rather than a persistent network-security process.
- Avast/AVG firewall service `afwServ.exe` is documented by both sibling vendors for their respective products. Because normalized catalog identifiers must have exactly one owner and the same filename cannot distinguish Avast from AVG, it was omitted from both rather than creating a misleading attribution.
- Cisco Secure Endpoint `sfc.exe` was not catalogued because it collides semantically with the Windows System File Checker executable name. The specific `CiscoAMP` Windows service and cross-platform `ampcli` identifier were used instead.
- Additional platform gaps left unverified rather than guessed include Symantec macOS, Kaspersky Network Agent macOS, WatchGuard Linux, Webroot macOS, Dr.Web consumer macOS/Linux desktop variants, Avira macOS and the main current Windows service processes, Carbon Black macOS bundle/service details beyond `repcli`, Trellix Endpoint Security non-Windows variants, and ESET Management Agent Linux executable naming beyond its verified systemd unit. The absence of an identifier means evidence was insufficient; it does not mean the vendor lacks that platform.
- `avast.setup` was not catalogued because it does not end in `.exe`; transient installer-only names, kernel drivers, scripts, browser extensions, mobile apps, and update-installer bootstrapper names were not catalogued as endpoint identifiers.
- CrowdStrike Falcon macOS `falcond` was not added. Public CrowdStrike documentation confirmed macOS sensor installation and the existing bundle identifier, but did not expose the exact persistent daemon executable name outside customer-controlled documentation; no non-vendor process-name claim was used. The Linux container `falcon.service` and host `falcon-sensor.service` names were separately documented and added.
- ESET Linux `esets_daemon` was not added as a current identifier. The exact string is documented in legacy vendor-hosted ESET File/Mail Security manuals such as <https://download.eset.com/manuals/eset_file_security.pdf>, while current ESET Endpoint Antivirus/Server Security 13.2 documentation uses `eea.service`/`efs.service` and component basenames such as `startd`, `scand`, `confd`, `logd`, `updated`, `execd`, `watchd`, and `schedd`. Those current basenames are generic or collision-prone, so only the product-specific systemd units were added; the legacy daemon name was not presented as current evidence.

Collision and generic-name report:

- Final normalized core identifier collision count is zero in both the TSV source and rebuilt SQLite catalog. No `(id_type,value)` key has multiple owners.
- Resolved collisions/ambiguities: `afwServ.exe` omitted because it is shared by Avast and AVG; `sfc.exe` omitted because it is also a Windows system utility; no duplicate product entries were created for existing Avast/AVG/Bitdefender/ClamAV/CrowdStrike/ESET/Kaspersky/Malwarebytes/Microsoft/Norton/SentinelOne/Sophos products.
- Short/generic-name warnings: Linux `pmd` (Cortex XDR, three letters), Windows `cis.exe` (Comodo, three letters before extension), and Windows service `smc` (Symantec, three letters) are retained because they are exact vendor-documented product identifiers and have no in-catalog collision. They remain name-only matches and can theoretically collide with unrelated software outside the catalog. `ampcli`, `cytool`, `mdatp`, `repcli`, `masvc`, `klnagent`, and `lsctl` were collision-checked and have no normalized in-catalog collisions.
- `AgentSvc` (WatchGuard macOS) is vendor-documented and has no in-catalog collision, but it is a relatively generic display name and therefore remains only a name-only catalog match. `avscanner` (Sophos Linux) is also a generic descriptive filename rather than a vendor-specific coinage; it is retained only because Sophos documents that exact command/path and it has no normalized in-catalog collision.

Coverage rows:

- 48 positive rows were added across Windows, macOS, and Linux, covering each platform represented by the new identifiers, plus one negative row: `C:\Users\coverage-user\MsSense.exe` must not receive protected-path wording merely because it shares the Microsoft `MsSense.exe` basename.
- Implementation-local exact ownership inspection of the rebuilt SQLite artifact resolved all 48 positive source rows to the expected entry/display name and found zero errors; the negative row was recognized as the explicit no-protected-path sentinel. The full production coverage lookup test is intentionally deferred to external verification.

Catalog artifact and size evidence:

- Final core source counts: 660 entries, 1,887 identifiers, 112 aliases, 998 coverage rows.
- Final complete catalog build report: 14,373 entries and 63,741 identifiers; licence check ok; builder exit status 0.
- Final authoritative artifact facts below are from the last mandated external-verification builder run, which regenerated the implementation-phase artifact. `catalog.sqlite`: 13,836,288 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T12:00:39.740381541Z`, embedded content SHA-256 `6ee0c370d36c66900d5019b87b79b6ff301a8206aae9c299cc621aa5423645a8`, file SHA-256 `706dc1d928589001c914f0fa5d288c47d8aeb359eeefe4dc5b79b8adc1cfc648`.
- `catalog-ccbysa.sqlite`: 65,536 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T12:00:39.760952641Z`, embedded content SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`, file SHA-256 `d719af837848a3a636bee43468ae970e6ff586469d6ee8111b5a1f45d35b2bf4`.
- Growth from the HEAD/pre-CB01j artifact (13,828,096 bytes) is 8,192 bytes (8 KiB), below the 150 KiB batch budget. Cumulative growth reported by the final consistency gate is 376,832 bytes since the pre-CB01a batch baseline and 385,024 bytes since the pre-program baseline, still below that gate's 1 MiB limit. SQLite page packing means byte growth is not proportional to row count; the exact entry/identifier/count consistency evidence above is the authoritative content check.
- The final build rewrote `catalog_version` through the builder. Its value remains the date `2026-12-19` because the pre-batch HEAD artifact had also been built on that same UTC date; the exact new build timestamp above distinguishes this final artifact. The builder intentionally uses a UTC date as the documented version format.

Implementation-local validation actually run:

- Final catalog builder completed successfully after the final source edit: 14,373 entries, 63,741 identifiers, licence check ok.
- `.devin/check-catalog-final.sh` PASS: exact TSV/SQLite multisets, schema 2, embedded checksums match, zero normalized duplicate core identifiers.
- Batch coverage source/SQLite ownership inspection: 49 rows, 48 positive identifier rows, 1 negative row, 0 errors.
- `cargo fmt --check` PASS and `git diff --check` PASS.
- No `snm-app`/`snm-app-ui` compile, cargo test, workspace check, clippy/static analysis, release build, GUI smoke, or Windows/macOS runtime validation was run in this implementation phase, as required. Production coverage lookup, focused catalog/identify tests, workspace check, and static analysis are explicitly delegated to the extended external verification script.

### Historical external verification and finalize review (2026-12-19)

- External verification `.devin/verification/CB01j.log` passed at `2026-12-19T13:06:39+01:00`. Final passing sequence: `cargo fmt --check`; `cargo run -p snm-app --bin catalog-builder` (14,373 entries, 63,741 identifiers, licence check ok); `.devin/check-catalog-final.sh` (schema 2, embedded checksums match, exact project TSV/SQLite multisets, zero normalized duplicate core identifiers); `cargo check --workspace` (1.28 s); production coverage lookup test (1 passed/0 failed); focused catalog tests (28 passed/0 failed/1 ignored); focused identify tests (6 passed/0 failed); `.devin/check-static.sh` clippy warnings-denied PASS (36.47 s); `cargo test --workspace --no-fail-fast` (aggregate 784 passed/0 failed/8 ignored/95 filtered across 24 test-target summaries); `cargo check -p snm-fw --target x86_64-pc-windows-gnu` (1.02 s, compile-only); and `cargo build --release` (3m56s). Final cgroup memory peak was exactly 4096 MiB.
- The first external rounds exposed head-of-branch compile/static issues that preceded this catalog row: the PF07 finalize-only firewall catalog-picker repair partially moved `catalog_entry`; clippy denied `unwrap_or_else(Shutdown::new)`, overlong TLS-proxy parameter lists, a redundant `into_iter()`, and a collapsible nested scorecard `if`. The repair made only semantics-preserving compile/lint corrections: borrow the catalog entry in the picker, use `unwrap_or_default`, group TLS proxy runtime state in one cloneable struct, remove the redundant conversion, and collapse the conditional. Those repairs are included because the mandated CB01j external gates could not compile the workspace otherwise; they do not make catalog data a scorecard, firewall-prompt, rule, default-decision, or enforcement input.
- Finalize read-only inspection independently confirmed exactly 28 added entry rows, 212 added identifier rows (146 `exe_name`, 36 `systemd_unit`, 14 `win_service`, 10 `bundle_id`, 6 `launchd_label`), 49 coverage rows, 156 identifiers on new entries versus 56 existing-entry extensions, zero added `exe_path` identifiers, no forbidden word-boundary terms in added summaries/descriptions, the final artifact metadata/file hashes above, +8,192-byte batch growth, and `git diff --check` PASS. Finalize did not rerun cargo verification, as required.
- Platform honesty remains bounded: identifiers derive from vendor documentation, inspectable vendor packages/installers, or documented installed-copy evidence; no endpoint product was runtime-tested on Windows, macOS, or Linux. The verification evidence is Linux-host compile/test/static evidence plus a Windows `snm-fw` compile check only. No GUI smoke, real Windows/macOS inventory, real launchd/systemd service runtime validation, or enforcement behavior validation is claimed.

## Feature/2.0.0 implementation-phase validation

This section records only the lightweight validation actually executed by the
feature/2.0.0 reconciliation implementation agent. It does not borrow the
historical 1.0.2 heavyweight results above and does not claim the new external
verification has already run.

- `bash -n .devin/check-cb01j-catalog.sh` passed.
- `bash -n .devin/verify-task.sh` passed after adding the CB01j external block.
- `./.devin/check-cb01j-catalog.sh` passed with the exact output `cb01j: PASS
  restored inputs, byte-identical merged rows, exact counts, coverage shape,
  generated artifact rows, source evidence, and decision-boundary
  documentation`.
- `./.devin/run-capped.sh ./.devin/check-catalog-final.sh` passed. Its inspected
  current state was schema 4; 751 core entries; 2,290 project identifiers; 112
  aliases; 1,131 coverage rows; 235 expected-domain rows; 49 location hints;
  300 entry profiles; 300 domain-purpose tags; 14,464 main entries; 64,144 main
  identifiers; 36 CC BY-SA entries/identifiers; main artifact size 14,143,488
  bytes; CB01j growth 8,192 bytes; embedded checksums matching; zero normalized
  duplicate project identifiers; and exact project TSV/SQLite multisets.
- `./.devin/run-capped.sh cargo fmt --check` passed. No Rust source changed, so
  this is a hygiene check rather than evidence about a code edit.
- `git diff --check` passed after `.gitattributes` marked the frozen TSV
  manifests as intentionally allowing significant end-of-line tabs.
- No catalog-builder execution, `snm-app`/`snm-app-ui` compilation, cargo test,
  workspace check, clippy/static analysis, release build, GUI smoke, endpoint
  installation, or Windows/macOS runtime validation was run in this
  implementation phase. The external verification hook added by this row owns
  the catalog rebuild, cumulative gate, row gate, production coverage lookup,
  focused catalog/identify tests, and static-analysis gate after this agent
  exits.

## Feature/2.0.0 external verification outcome (2026-12-22)

The first external round reached the row-specific gates successfully but failed
the static gate on four pre-existing `collapsible_if` findings: one in
`crates/snm-app/src/assistant/evidence.rs` and three in
`crates/snm-app/src/catalog.rs`. The repair only collapsed those nested
conditionals into `let` chains. It did not change evidence formatting, additive
catalog loading, matching, firewall behavior, Scorecard inputs, UI copy, or any
catalog source row.

Final external verification `.devin/verification/CB01j.log` passed at
`2026-12-22T07:45:01+01:00`:

- `cargo fmt --check` PASS.
- `cargo check --workspace` PASS in 1.79 s.
- `cargo test --workspace --no-fail-fast` PASS: aggregate 962 passed, 0 failed,
  8 ignored, and 95 filtered namespace-test entries across 25 test-result
  targets.
- `cargo build --release` PASS in 5m46s.
- `cargo run -p snm-app --bin catalog-builder` PASS with licence check ok:
  schema before=3 after=4, 751 project entries, 112 bounded aliases, 235
  expected-domain facts, 49 location hints, 300 entry profiles, 300
  domain-purpose tags, 14,464 total entries, and 64,144 total identifiers.
- `.devin/check-catalog-final.sh` PASS: schema 4,
  `catalog_version=2026-12-22`, embedded checksums match, zero normalized
  duplicate core identifiers, exact project TSV/SQLite multisets, 36 CC BY-SA
  entries/identifiers, CB01j batch growth 8,192 bytes, and main artifact size
  14,143,488 bytes.
- `.devin/check-cb01j-catalog.sh` PASS with its exact restored-input,
  byte-identical-row, count, coverage-shape, generated-artifact, source-evidence,
  and decision-boundary output.
- Production catalog coverage lookup passed (1/1), focused catalog tests passed
  34/34 with the pre-existing benchmark ignored, and focused identify tests
  passed 6/6.
- `.devin/check-static.sh` PASS: `cargo clippy --workspace --all-targets -- -D
  warnings` completed in 42.21 s.
- The Windows `snm-fw` cross-check was correctly skipped because no
  firewall/core/daemon source changed. Final cgroup memory peak was exactly
  4096 MiB.

The external rebuild rewrote both generated SQLite files even though no catalog
source row changed. Final artifact metadata is main schema 4,
`catalog_version=2026-12-22`, build date `2026-12-22T06:44:08.966912074Z`,
embedded content SHA-256
`5bc3fde9a846eeef6e8883064c0a2ea3212d07af798b271ec88b4544e9d3542b`, file SHA-256
`53b83fc6a44bbe1a4e2d0f2660967c230d60bbe698bf3b062228827ba53eefae`, size
14,143,488 bytes; CC BY-SA embedded content SHA-256 remains
`2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`, file SHA-256
`e3fbb0baf2c0322fabb4d132009ef23f4f42037ed91fa290f4559b81a7175881`, size
114,688 bytes. Finalize comparison against the pre-row HEAD artifacts found the
same complete semantic row multiset for entries, identifiers, relations,
expected-domain facts, location hints, entry profiles, and domain-purpose tags
when keyed by complete owner-entry content rather than SQLite row ids/order:
row counts 14,464/64,144/3/235/49/300/300 and comparison hash
`be8c24443866cd18658499c1bbed71f476100c0230d5b546a4174800e585f2ed` in both
artifacts. The main embedded checksum changed because the builder checksum is
sensitive to numeric row ids/insertion order; the external rebuild also updated
build metadata, although metadata is not part of that content checksum. This is
artifact-order/build noise rather than a CB01j catalog-data change.
Byte-for-byte builder reproducibility is therefore not claimed by this row.

No endpoint product was runtime-tested on Windows, macOS, or Linux in either the
historical batch or this reconciliation. The feature/2.0.0 verification evidence
is Linux compile/test/builder/static evidence only; there is no GUI smoke,
fresh vendor-document download, installed-endpoint inventory validation, or
Windows/macOS runtime validation.
