# CB01k monitoring and logging catalog reconciliation

This report is the feature/2.0.0 reconciliation and gap-closure record for the
defender-side monitoring, logging, network-detection, intrusion-prevention,
and vulnerability-scanning catalog batch. It is evidence about offline catalog
content only. Catalog entries are factual identification/explanatory metadata;
they are not signatures, trust verdicts, safety findings, firewall decisions,
automatic rules, or enforcement policy.

## Conclusion

The released 1.0.2 batch is already present in `feature/2.0.0` through the real
HF102 merge. The implementation commit `5de0ff3` (`feat(catalog): add
monitoring and logging tools`) is an ancestor of the release commit `c74e09e`,
and `c74e09e` is an ancestor of the current branch through merge commit
`ab6939b`. A byte-for-byte row comparison on 2026-12-22 found every historical
CB01k row still present in the current curated catalog sources. This row
therefore adds **no duplicate product entries and no replacement catalog data**. Its product change is limited to preserving the exact row manifest,
source/skipped-product evidence, the Splunk systemd-unit case investigation,
the overlapping bundle/launchd regression boundary, and a repeatable
row-specific audit; the runtime application and catalog schema are unchanged.

The original batch is a schema-2 base identity batch: entries, process/service
identifiers, and coverage rows. It is not a DT08/DT09/DT10 schema-3/4 additive
`expected domain`, `install location`, `if_blocked`, `background_class`, or
`domain purpose` batch. Read-only inspection on 2026-12-22 found no DT09/DT10
additive row whose entry name is one of the 45 CB01k entries. This
reconciliation did not re-download vendor evidence, install or execute
monitoring/logging products, or revalidate whether vendor process names are
still current after the original 2026-12-19 evidence date; it proves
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
builder input, under `.devin/task-inputs/catalog/cb01k/`:

| Manifest | Rows | SHA-256 |
|---|---:|---|
| `entries.expected.tsv` | 45 | `1e9e9d3f627da4a3da1ce1c58904fc1548058662e465d76d5f347f2ccc2695bc` |
| `identifiers.expected.tsv` | 219 | `0f0d8ab87f23563309dff2c8543ce6f851f805c097b77a6e4e561f8d46992633` |
| `coverage.expected.tsv` | 62 | `3183742f4a7398b5e317a54505aca88091a47caf32e732e380c6dbdfdfcf294b` |

## Exact reconciled batch counts

| Measure | Count |
|---|---:|
| new product-level entries | 45 |
| existing entries extended | 0 |
| identifier rows added by the original batch | 219 |
| coverage rows added by the original batch | 62 |
| positive coverage rows | 61 |
| negative user-copy coverage rows | 1 |
| `exe_path` identifiers in the batch | 0 |

Identifier type distribution: 104 `exe_name`, 60 `systemd_unit`, 36
`win_service`, 16 `launchd_label`, and 3 `bundle_id`. Identifier platform
distribution: 79 Windows, 76 Linux, 43 cross-platform, and 21 macOS rows.
Positive coverage distribution is 25 Windows, 21 Linux, and 15 macOS rows; the
one negative row is the Windows user-copy `Sysmon64.exe` protected-path
sentinel.

New-entry platform distribution is 35 `any`, 8 Linux, and 2 Windows. Nineteen
entries use the existing `system-management` category, 16 use `security`, and
10 use `logging`; no category was invented. All 45 rows are project-curated
`SRC-PROJECT` CC0 rows with HTTPS homepages. No icon, signature, trust verdict,
or runtime behavior was added.

The current complete curated source baseline containing CB01j/CB01k/CB01l is
751 core entries, 2,290 non-alias identifiers, 112 bounded process aliases, and
1,131 coverage rows. Implementation-time read-only inspection of the generated
schema-4 artifacts before this row's external rebuild found 14,464 main entries
and 64,144 main identifiers, plus 235 expected-domain rows, 49 location hints,
300 entry profiles, and 300 domain-purpose tags; the CC BY-SA artifact had 36
entries/identifiers and empty additive tables. At that inspection the main
artifact was 14,143,488 bytes with embedded content SHA-256
`5bc3fde9a846eeef6e8883064c0a2ea3212d07af798b271ec88b4544e9d3542b` and file
SHA-256 `53b83fc6a44bbe1a4e2d0f2660967c230d60bbe698bf3b062228827ba53eefae`.
The file hash and build date can change when the mandated external builder
reruns even if the semantic row multiset remains unchanged; they were therefore
implementation-time context, not a claim of final verification.

After the mandated feature/2.0.0 external rebuild, the final main artifact was
14,151,680 bytes with schema 4, build date `2026-12-22T06:56:26.008305731Z`,
embedded content SHA-256
`7016dbec7dc21a028aa63c43dd4e5bfd5dd2ea4f0938bfc5facb7a65cffb69cf`, and file
SHA-256 `f953ceca22f96cf48feb97bfd962d44372004069fb3947e0ea0a0822f9cce4b7`.
The CC BY-SA artifact remained 114,688 bytes with unchanged embedded content
SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`;
its regenerated file SHA-256 was
`5dc723f75f86f3876cc336f9340bd95d4a98287c2b9d406f118daa312148041c`. Finalize
comparison against the pre-row HEAD artifacts found the same complete semantic
row multiset for entries, identifiers, relations, expected-domain facts,
location hints, entry profiles, and domain-purpose tags when keyed by complete
owner-entry content rather than SQLite row ids/order. Main-artifact row counts
were 14,464/64,144/3/235/49/300/300 and the canonical comparison hash was
`d8cc44ad663a4c08337ac5c5798cde7a163176b126bbe02ee06de0a256bdca67` in both
artifacts; CC BY-SA row counts were 36/36/0/0/0/0/0 and its canonical comparison
hash was `c8fc2525e61a9ddf83c2576a211df430928553aa28f371f0ea163c22a2785e46` in
both artifacts. The main embedded checksum changed because the builder checksum
is sensitive to numeric row ids/insertion order, and SQLite page layout increased
the file by 8,192 bytes despite identical semantic content. Byte-for-byte builder
reproducibility is not claimed.

## Current gap closure

The durable catalog documentation and final report were already merged, but
three feature-branch gaps remained before this row:

1. the exhaustive per-product CB01k source/skipped-product evidence existed
   only in hotfix task history, while `docs/catalog-final-report.md` said the
   CB01k detail evidence remained outside the feature-branch documentation;
2. the exact batch rows were not frozen as row-specific audit evidence, so the
   splunk capitalization question and the overlapping bundle/launchd repair
   boundary were easy to lose during later schema work;
3. the hotfix row-specific external verification hook did not survive the
   feature-branch automation reconciliation, so a documentation-only
   reconciliation row would not explicitly exercise the catalog builder,
   cumulative consistency gate, production coverage lookup, focused catalog /
   identify tests, or static-analysis boundary.

This row closes those gaps without changing catalog data. The repeatable audit
is `.devin/check-cb01k-catalog.sh`. It compares the frozen historical rows
against the live TSV sources and generated SQLite artifact, checks exact batch
counts/distributions, coverage ownership shape, entry metadata/licensing,
forbidden verdict wording, absence of batch `exe_path` rows, normalized
cross-owner identifier collisions, the deliberate Splunk case pair, the two
bundle/launchd overlap pairs, production/coverage bundle-before-launchd source
ordering, required report/source markers, and the restored requirement-document
hashes.

## Decision-boundary reconciliation

SEC-09's original shorthand said catalog-derived information must not become a
scorecard/firewall input. The CB07 closeout already corrected the precise
boundary: the pre-existing application uses generic catalog identity-confidence
evidence (for example name-only versus protected-path confidence) as advisory
Scorecard context. CB01k entries are visible to that generic mechanism in the
same way as older catalog entries. This batch did not and does not add any
batch-specific Scorecard factor, firewall prompt/rule input, automatic allow or
block, trust decision, default action, signature claim, or enforcement input.
The reconciliation itself changes no runtime behavior or decision boundary.

## Splunk systemd capitalization investigation

The pre-existing pair `Splunkd.service` and `splunkd.service` is unusual but is
not an accidental duplicate introduced by HF102 or the later schema-3/4 work.
The historical vendor-documentation evidence says Splunk's documented default
systemd unit is `Splunkd.service` and also documents the lowercase
`splunkd.service` fallback when `SPLUNK_SERVER_NAME` is absent or reset.
`Splunkd.service` and `splunkd.service` are both deliberate rows because
systemd unit names are case-sensitive and production service lookup deliberately
preserves launchd/systemd case. They are owned by the same `splunk` entry, so
they are not a cross-owner collision; the normalized duplicate gate also treats
systemd values case-sensitively rather than lowercase-folding them. Their
separated positions in `core-identifiers.tsv` are historical insertion-order
evidence and have no matching semantics. Reordering or deleting either row
would make this reconciliation a data edit without new vendor evidence, so this
row preserves both byte-for-byte and documents the boundary instead. The vendor
link was not freshly re-downloaded in this reconciliation; this conclusion is a
preservation review of the original 2026-12-19 evidence, not a new current-vendor
audit.

## Overlapping bundle/launchd regression boundary

`io.osquery.agent` is legitimately both an osquery bundle identifier and
launchd label; `co.elastic.elastic-agent` has the same overlap for Elastic
Agent. Production catalog lookup tries bundle identity before launchd service
identity, and the coverage harness must use that same order when both
identifier types exist. The 1.0.2 external verification originally exposed this
as a test-only dispatch-order bug; the repair did not change runtime matching
or catalog rows. This reconciliation changes no Rust source, while the row
gate statically checks that production lookup and the coverage harness still
try bundle identity before launchd service identity. External verification
owns execution of the production coverage test.

## Historical batch evidence transplanted from the 1.0.2 task record

The text below is preserved nearly verbatim from the completed hotfix CB01k
detail report so the per-product evidence, omissions, collisions, original
artifact measurements, and original verification outcome remain available on
the feature branch. Statements about schema 2, 2026-12-19 artifact hashes, row
counts before the later CB01l batch, implementation validation, and the
then-current verification hook are historical 1.0.2 evidence. They are not
claims that this feature/2.0.0 reconciliation row reran those heavyweight steps
in the implementation phase. In particular, no monitoring or logging product was runtime-tested on Windows, macOS, or Linux in either the historical batch
or this reconciliation.

Implemented scope:

- Added 45 product-level entries and extended zero existing entries. Total source additions are 45 entry rows, 219 identifier rows (104 `exe_name`, 60 `systemd_unit`, 36 `win_service`, 16 `launchd_label`, 3 `bundle_id`), and 62 coverage rows (61 positive rows plus the required negative user-copy row). The SEC-23 note that Tripwire and auditd were already present did not match the actual HEAD catalog: neither entry existed, so both were added as new entries rather than treated as extensions.
- New entries: `sysmon`, `wazuh-agent`, `ossec-hids`, `osquery`, `velociraptor`, `falco`, `tetragon`, `aide`, `tripwire`, `auditd`, `suricata`, `snort`, `zeek`, `ntopng`, `darkstat`, `vnstat`, `elastic-agent`, `filebeat`, `winlogbeat`, `metricbeat`, `packetbeat`, `auditbeat`, `splunk`, `graylog-sidecar`, `fluent-bit`, `syslog-ng`, `telegraf`, `grafana-alloy`, `grafana-agent`, `datadog-agent`, `zabbix-agent`, `zabbix-agent-2`, `nagios-nrpe`, `prometheus`, `node-exporter`, `netdata`, `net-snmp-agent`, `net-snmp-trap-receiver`, `microsoft-monitoring-agent`, `azure-monitor-agent`, `crowdsec`, `nessus`, `greenbone-vulnerability-manager`, `openvas-scanner`, and `openvasd`.
- No existing product entry was duplicated, deleted, or reassigned. Categories used are the pre-existing `security`, `logging`, and `system-management` categories; no category or icon was added. No runtime code, scorecard input, firewall input, rule input, default-decision input, or enforcement input was added, and no added product received an `exe_path` identifier.
- The catalog was rebuilt once after the final source edit with the already compiled `target/debug/catalog-builder` executable. The initial implementation changed no Rust source and ran no `snm-app`/`snm-app-ui` compile, test, workspace check, clippy/static analysis, release build, GUI smoke, or Windows/macOS runtime validation in the implementation phase.
- Repair note (2026-12-19): external verification failed at coverage line 1025 because `io.osquery.agent` is legitimately verified as both an osquery launchd label and bundle identifier. The coverage harness selected the launchd branch whenever both identifier types existed, producing exact service confidence before it could exercise the bundle-id branch required by the row. The test-only dispatch in `crates/snm-app/src/catalog.rs` now follows the documented production evidence order by trying bundle identity before launchd service identity for overlapping values; no catalog rows, runtime matching code, confidence semantics, or product identifiers changed during repair. Repair-local validation was `.devin/run-capped.sh cargo fmt --check` (PASS) plus a SQLite/source inspection proving exactly the two overlapping coverage rows (`io.osquery.agent` and `co.elastic.elastic-agent`) resolve through bundle identifiers to their expected display names; compile/test verification remains delegated externally under the memory workflow.

Exact identifiers added (`exe` is `exe_name`, `service` is `win_service`, `systemd` is `systemd_unit`, `bundle` is `bundle_id`, and `launchd` is `launchd_label`):

- `sysmon` (7): `windows:exe=Sysmon.exe`; `windows:exe=Sysmon64.exe`; `windows:exe=Sysmon64a.exe`; `windows:service=Sysmon`; `windows:service=Sysmon64`; `linux:exe=sysmon`; `linux:systemd=sysmon.service`.
- `wazuh-agent` (11): `any:exe=wazuh-agentd`; `any:exe=wazuh-agent-auth`; `windows:exe=wazuh-agent.exe`; `windows:exe=wazuh-agent-auth.exe`; `windows:service=WazuhSvc`; `linux:systemd=wazuh-agent.service`; `macos:launchd=com.wazuh.agent`; `any:exe=wazuh-logcollector`; `any:exe=wazuh-syscheckd`; `any:exe=wazuh-execd`; `any:exe=wazuh-modulesd`.
- `ossec-hids` (11): `any:exe=ossec-agentd`; `any:exe=ossec-logcollector`; `any:exe=ossec-syscheckd`; `any:exe=ossec-execd`; `windows:exe=ossec-agent.exe`; `windows:service=OssecSvc`; `linux:systemd=ossec-agentd.service`; `linux:systemd=ossec-hids.service`; `linux:systemd=ossec-logcollector.service`; `linux:systemd=ossec-syscheckd.service`; `linux:systemd=ossec-execd.service`.
- `osquery` (6): `any:exe=osqueryd`; `windows:exe=osqueryd.exe`; `windows:service=osqueryd`; `linux:systemd=osqueryd.service`; `macos:launchd=io.osquery.agent`; `macos:bundle=io.osquery.agent`.
- `velociraptor` (6): `any:exe=velociraptor`; `windows:exe=Velociraptor.exe`; `windows:service=Velociraptor`; `linux:systemd=velociraptor_client.service`; `macos:launchd=com.velocidex.velociraptor`; `linux:exe=velociraptor_client`.
- `falco` (7): `linux:exe=falco`; `linux:systemd=falco.service`; `linux:systemd=falco-kmod.service`; `linux:systemd=falco-modern-bpf.service`; `linux:exe=falcoctl`; `linux:systemd=falco-custom.service`; `linux:systemd=falcoctl-artifact-follow.service`.
- `tetragon` (2): `linux:exe=tetragon`; `linux:systemd=tetragon.service`.
- `aide` (1): `linux:exe=aide`.
- `tripwire` (4): `any:exe=tripwire`; `any:exe=twadmin`; `any:exe=twprint`; `macos:launchd=org.tripwire.Tripwire`.
- `auditd` (2): `linux:exe=auditd`; `linux:systemd=auditd.service`.
- `suricata` (4): `any:exe=suricata`; `windows:exe=suricata.exe`; `linux:systemd=suricata.service`; `windows:service=Suricata`.
- `snort` (1): `linux:exe=snort`.
- `zeek` (7): `any:exe=zeek`; `linux:systemd=zeek-manager.service`; `linux:systemd=zeek-setup.service`; `linux:systemd=zeek-archiver.service`; `linux:systemd=zeek-logger@.service`; `linux:systemd=zeek-proxy@.service`; `linux:systemd=zeek-worker@.service`.
- `ntopng` (6): `any:exe=ntopng`; `windows:exe=ntopng.exe`; `linux:systemd=ntopng.service`; `macos:launchd=org.ntop.ntopng`; `linux:systemd=ntopng@.service`; `windows:service=ntopng`.
- `darkstat` (1): `any:exe=darkstat`.
- `vnstat` (5): `any:exe=vnstat`; `any:exe=vnstatd`; `linux:systemd=vnstat.service`; `macos:launchd=net.humdi.vnstat`; `linux:systemd=vnstatd.service`.
- `elastic-agent` (6): `any:exe=elastic-agent`; `windows:exe=elastic-agent.exe`; `windows:service=Elastic Agent`; `linux:systemd=elastic-agent.service`; `macos:bundle=co.elastic.elastic-agent`; `macos:launchd=co.elastic.elastic-agent`.
- `filebeat` (4): `any:exe=filebeat`; `windows:exe=filebeat.exe`; `windows:service=filebeat`; `linux:systemd=filebeat.service`.
- `winlogbeat` (2): `windows:exe=winlogbeat.exe`; `windows:service=winlogbeat`.
- `metricbeat` (4): `any:exe=metricbeat`; `windows:exe=metricbeat.exe`; `windows:service=metricbeat`; `linux:systemd=metricbeat.service`.
- `packetbeat` (4): `any:exe=packetbeat`; `windows:exe=packetbeat.exe`; `windows:service=packetbeat`; `linux:systemd=packetbeat.service`.
- `auditbeat` (4): `any:exe=auditbeat`; `windows:exe=auditbeat.exe`; `windows:service=auditbeat`; `linux:systemd=auditbeat.service`.
- `splunk` (5): `any:exe=splunkd`; `windows:exe=splunkd.exe`; `windows:service=splunkd`; `linux:systemd=Splunkd.service`; `linux:systemd=splunkd.service`.
- `graylog-sidecar` (4): `any:exe=graylog-sidecar`; `windows:exe=graylog-sidecar.exe`; `windows:service=graylog-sidecar`; `linux:systemd=graylog-sidecar.service`.
- `fluent-bit` (5): `any:exe=fluent-bit`; `windows:exe=fluent-bit.exe`; `windows:service=fluent-bit`; `linux:systemd=fluent-bit.service`; `macos:launchd=io.fluentbit.fluent-bit`.
- `syslog-ng` (4): `any:exe=syslog-ng`; `linux:systemd=syslog-ng.service`; `macos:launchd=com.syslog-ng.syslog-ng`; `linux:systemd=syslog-ng@.service`.
- `telegraf` (3): `windows:service=telegraf`; `linux:systemd=telegraf.service`; `macos:bundle=com.influxdata.telegraf`.
- `grafana-alloy` (6): `windows:exe=alloy-windows-amd64.exe`; `windows:exe=alloy-service-windows-amd64.exe`; `windows:service=Alloy`; `linux:systemd=alloy.service`; `macos:launchd=sh.brew.alloy`; `macos:launchd=homebrew.mxcl.alloy`.
- `datadog-agent` (14): `windows:service=DatadogAgent`; `linux:systemd=datadog-agent.service`; `linux:systemd=datadog-agent-process.service`; `linux:systemd=datadog-agent-trace.service`; `linux:systemd=datadog-agent-security.service`; `macos:launchd=com.datadoghq.agent`; `linux:systemd=datadog-agent-sysprobe.service`; `linux:systemd=datadog-agent-ddot.service`; `linux:systemd=datadog-agent-data-plane.service`; `windows:service=datadog-otel-agent`; `windows:service=datadog-trace-agent`; `windows:service=datadog-process-agent`; `windows:service=datadog-security-agent`; `windows:service=datadog-system-probe`.
- `zabbix-agent` (4): `any:exe=zabbix_agentd`; `windows:exe=zabbix_agentd.exe`; `windows:service=Zabbix Agent`; `linux:systemd=zabbix-agent.service`.
- `zabbix-agent-2` (4): `any:exe=zabbix_agent2`; `windows:exe=zabbix_agent2.exe`; `windows:service=Zabbix Agent 2`; `linux:systemd=zabbix-agent2.service`.
- `nagios-nrpe` (4): `linux:exe=nrpe`; `linux:exe=check_nrpe`; `linux:systemd=nrpe.service`; `macos:launchd=org.nagios.nrpe`.
- `prometheus` (1): `any:exe=prometheus`.
- `node-exporter` (3): `any:exe=node_exporter`; `linux:systemd=node_exporter.service`; `macos:launchd=io.prometheus.node_exporter`.
- `netdata` (5): `any:exe=netdata`; `windows:exe=netdata.exe`; `windows:service=Netdata`; `linux:systemd=netdata.service`; `macos:launchd=com.github.netdata`.
- `net-snmp-agent` (4): `any:exe=snmpd`; `windows:exe=snmpd.exe`; `windows:service=Net-SNMP Agent`; `linux:systemd=snmpd.service`.
- `net-snmp-trap-receiver` (4): `any:exe=snmptrapd`; `windows:exe=snmptrapd.exe`; `windows:service=Net-SNMP Trap Handler`; `linux:systemd=snmptrapd.service`.
- `microsoft-monitoring-agent` (4): `windows:exe=HealthService.exe`; `windows:exe=MonitoringHost.exe`; `windows:exe=MMAExtensionHeartbeatService.exe`; `windows:service=HealthService`.
- `azure-monitor-agent` (8): `linux:exe=mdsd`; `linux:systemd=azuremonitoragent.service`; `windows:exe=AMAExtHealthMonitor.exe`; `windows:exe=MonAgentHost.exe`; `windows:exe=MonAgentLauncher.exe`; `windows:exe=MonAgentManager.exe`; `windows:exe=MonAgentCore.exe`; `windows:service=azuremonitoragent`.
- `crowdsec` (6): `any:exe=crowdsec`; `any:exe=cscli`; `windows:exe=crowdsec.exe`; `windows:exe=cscli.exe`; `windows:service=Crowdsec`; `linux:systemd=crowdsec.service`.
- `nessus` (11): `any:exe=nessusd`; `any:exe=nessus-service`; `any:exe=nessuscli`; `any:exe=nasl`; `windows:exe=nessusd.exe`; `windows:exe=nessus-service.exe`; `windows:exe=nessuscli.exe`; `windows:exe=nasl.exe`; `windows:service=Tenable Nessus`; `linux:systemd=nessusd.service`; `macos:launchd=com.tenablesecurity.nessusd`.
- `greenbone-vulnerability-manager` (2): `linux:exe=gvmd`; `linux:systemd=gvmd.service`.
- `openvas-scanner` (1): `linux:exe=openvas`.
- `openvasd` (1): `linux:exe=openvasd`.
- `grafana-agent` (11): `linux:exe=grafana-agent`; `linux:exe=grafana-agent-flow`; `windows:exe=grafana-agent-windows-amd64.exe`; `windows:exe=grafana-agent-flow-windows-amd64.exe`; `windows:exe=grafana-agent-service-windows-amd64.exe`; `windows:service=Grafana Agent`; `windows:service=Grafana Agent Flow`; `linux:systemd=grafana-agent.service`; `linux:systemd=grafana-agent-flow.service`; `macos:exe=grafana-agent-darwin-amd64`; `macos:exe=grafana-agent-darwin-arm64`.

Identifier evidence matrix (all upstream repositories, packages, and documentation were retrieved or inspected on 2026-12-19 unless otherwise stated). These are evidence types only; no product was installed or executed and no runtime support claim is made:

- Microsoft Sysmon: Microsoft Learn Sysmon documentation at <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon> and the official Microsoft ZIP at <https://download.sysinternals.com/files/Sysmon.zip>, inspected without execution. The ZIP was 3,652,642 bytes, SHA-256 `7f9a33d68973834b02f0b37409aaf46f1d0b69e5f2ea3b1b5006b48b9da8660c`, and contained exactly `sysmon.exe`, `sysmon64.exe`, `sysmon64a.exe`, and `Eula.txt`; this directly verifies the ARM64 `Sysmon64a.exe` filename. Microsoft Sysmon for Linux source at <https://github.com/microsoft/Sysmon-Linux/tree/312fe35f85fa9e5ff2d7aa9ab817bbce3d6a313d> verifies the native Linux `sysmon` binary and `sysmon.service` unit. Evidence type: vendor documentation plus vendor package inspection and project-controlled source.
- Wazuh and OSSEC: Wazuh upstream at <https://github.com/wazuh/wazuh/tree/ce5e4b54d99398616033a48d02b8d554888f1526> (`src/init/templates/wazuh-agent.service` and `src/win32/wazuh-installer.wxs`, whose WiX service definition uses `WazuhSvc` and ships `wazuh-agent.exe`/`wazuh-agent-auth.exe`) plus Wazuh macOS deployment/uninstall documentation at <https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-macos.html> for `/Library/LaunchDaemons/com.wazuh.agent.plist`. Wazuh daemon-reference pages document `wazuh-agentd`, `wazuh-logcollector`, `wazuh-syscheckd`, `wazuh-execd`, and `wazuh-modulesd`. OSSEC upstream at <https://github.com/ossec/ossec-hids/tree/3ecdd9248227f81768d4a78b31ebafbcee497991> (`src/systemd/agent/*.service`, `src/systemd/ossec-hids.service`, and `src/win32/win_service.c`) verifies the OSSEC daemon names, Linux units, `ossec-agent.exe`, and `OssecSvc`. Evidence type: project-controlled packaging/source plus vendor documentation.
- osquery and Velociraptor: osquery upstream at <https://github.com/osquery/osquery/tree/3317ed8565c63776ffcc6b6e8be5d3a86a58f634> (`tools/deployment/linux_packaging/deb/osqueryd.service`, `tools/deployment/windows_packaging/manage-osqueryd.ps1`, `tools/deployment/windows_packaging/osquery_utils.ps1`, `tools/deployment/macos_packaging/pkg/io.osquery.agent.plist`, and `tools/deployment/macos_packaging/Info.plist.in`) verifies `osqueryd`, the Windows service, Linux unit, launchd label, and bundle id. Velociraptor upstream at <https://github.com/Velocidex/velociraptor/tree/f49eb271a4c4785995e836e49b2ff6c530cde063> (`config/config.go`, `vql/tools/packaging/templates.go`, and generated client fixtures) verifies the Go executable names, Windows default service/config values, `velociraptor_client`, `velociraptor_client.service`, and the `DarwinInstaller` service name `com.velocidex.velociraptor`. Evidence type: project-controlled source and packaging fixtures.
- Falco, Tetragon, AIDE, Tripwire, and auditd: Falco upstream at <https://github.com/falcosecurity/falco/tree/7b0da58d853ca24d1a0284d18ec8e5941dc76710> (`scripts/systemd/*.service`) verifies the Falco units and use of `falcoctl`; `falcoctl` itself is the separate official Go project at <https://github.com/falcosecurity/falcoctl>. Tetragon upstream at <https://github.com/cilium/tetragon/tree/6ea5d07d4b2d5c6d0932c86d5b8dc4693246918e> (`install/linux-tarball/systemd/tetragon.service`) verifies the Linux executable/unit. AIDE upstream at <https://github.com/aide/aide/tree/e4c5cfc80f443aab46bfa9d8f27fe1e0f7c1cb55> verifies the native C executable but no cross-platform service identity. Tripwire open-source upstream at <https://github.com/Tripwire/tripwire-open-source/tree/4c84a884711ad11cd9914fb18cebbd1052149525> verifies the native executables and `contrib/osx/org.tripwire.Tripwire.plist`. Linux audit upstream at <https://github.com/linux-audit/audit-userspace/tree/0b99c08b3b3fd2609350d7697cff299c31e73256> (`init.d/auditd.service.in`) verifies `auditd` and `auditd.service`. Evidence type: project-controlled source/packaging.
- Suricata, Snort, and Zeek: Suricata upstream at <https://github.com/OISF/suricata/tree/1699232e2e7565f30823dbc2964ce0639dc382a1> (`etc/suricata.service.in`) verifies the Linux unit; official Suricata Windows build documentation at <https://docs.suricata.io/en/latest/install/windows.html> and rule-reload/log-rotation documentation at <https://docs.suricata.io/en/latest/rule-management/rule-reload.html> explicitly use `sc.exe control Suricata`, verifying the Windows service name. Snort upstream at <https://github.com/snort3/snort3/tree/8c5d93cfcd3acf10b6e2e5521cf77ade0d270b16> verifies the native C++ `snort` executable; no upstream systemd/launchd service file was found. Zeek upstream at <https://github.com/zeek/zeek/tree/13366d62d5eff903623ccc9bd00491f438098b85> and especially its `tools.systemd-generator` test fixtures verify generated fixed units `zeek-archiver.service`, `zeek-manager.service`, `zeek-setup.service` and templates `zeek-logger@.service`, `zeek-proxy@.service`, `zeek-worker@.service`. Evidence type: project-controlled source plus official documentation.
- ntopng, darkstat, and vnStat: ntopng upstream at <https://github.com/ntop/ntopng/tree/045bc7ec546bb0152d0e0cee6e2025f77465ad53> verifies `packages/etc/systemd/system/ntopng.service.in`, `ntopng@.service.in`, `packages/macos/org.ntop.ntopng.plist`, `src/service_win32.c`, and `include/ntop_defines.h` (`SZSERVICENAME "ntopng"`). Vendor Windows documentation at <https://www.ntop.org/guides/ntopng/how_to_start/running_on_windows.html> confirms service installation. darkstat evidence is the project-controlled C source at <https://github.com/emikulic/darkstat/tree/550d8c6018d0eed2b4ed54fa5c4ce2f6fe34ddc7>, linked from the official project page <https://unix4lyfe.org/darkstat/>; only the executable name was verified, not a service identity. vnStat upstream at <https://github.com/vergoh/vnstat/tree/92293ba7113a29be6378b72cb094282fd0f76a68> verifies `examples/systemd/vnstat.service` and `examples/launchd/net.humdi.vnstat.plist`; the upstream `vnstat.service` example contains `Alias=vnstatd.service`, directly verifying both unit names. Evidence type: project-controlled source/packaging plus vendor documentation.
- Elastic Agent and Beats: Elastic Agent upstream at <https://github.com/elastic/elastic-agent/tree/6847f187f5becbaf5cdc7d1704c69c3343c2bbaf> verifies `dev-tools/packaging/templates/windows/install-service.ps1.tmpl` (`Elastic Agent`), `dev-tools/packaging/templates/darwin/Info.plist.tmpl`, and `internal/pkg/agent/application/paths/paths_darwin.go` (`co.elastic.elastic-agent`). Beats upstream at <https://github.com/elastic/beats/tree/7bf1953c3a58f8c0adf31678186285f98c7f2070> verifies the shared `dev-tools/packaging/templates/linux/systemd.unit.tmpl`, Windows `install-service.ps1.tmpl`, and per-product `docs/reference/*/running-with-systemd.md`; current Elastic quick-start/start documentation, for example Auditbeat 9.5.x at <https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-installation-configuration>, confirms the per-product Windows service commands. Evidence type: project-controlled packaging templates plus vendor documentation.
- Splunk: Splunk Enterprise systemd documentation at <https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/start-splunk-enterprise-and-perform-initial-tasks/run-splunk-enterprise-as-a-systemd-service> documents default `Splunkd.service` and explicitly documents the lowercase `splunkd.service` fallback when `SPLUNK_SERVER_NAME` is absent/reset. The same Splunk documentation explains that the unit name is configurable; only the two documented defaults are catalogued. Windows service and process naming derive from the vendor boot-start/service documentation. Evidence type: vendor documentation.
- Graylog Sidecar, Fluent Bit, and syslog-ng: Graylog Sidecar upstream at <https://github.com/Graylog2/collector-sidecar/tree/0f001a08d7ec7a6269ee519314dd0a0344b749d9> (`main.go`, `daemon/daemon.go`, `services/service_options_windows.go`, MSI packaging, and Chocolatey packaging) derives the exact lowercase service name `graylog-sidecar` through the vendor/product service-name code path. The Linux unit is not a packaged unit file: `main.go` exposes `-service install`, passes `common.LowerFullName()` into `kardianos/service`, and that install path generates the platform service unit, so `graylog-sidecar.service` is deterministic install-command-generated evidence rather than a shipped systemd-unit file. Fluent Bit upstream at <https://github.com/fluent/fluent-bit/tree/e7117a6d3b8dbec1bc51e73d56793377e80e5fc1> verifies `cpack/macos/fluent-bit.plist.cmakein`, WiX packaging under `cpack/wix`, and generated `fluent-bit.service` install logic. syslog-ng upstream at <https://github.com/syslog-ng/syslog-ng/tree/8a920ed4535c827bf06a62c362fbf9c4226933c1> verifies `packaging/rhel/syslog-ng.service`, the template unit `syslog-ng@.service`, and `contrib/com.syslog-ng.syslog-ng.plist`. Evidence type: project-controlled packaging/source.
- Telegraf: InfluxData Telegraf upstream at <https://github.com/influxdata/telegraf/tree/d90e59ab2b900efaecc496a803a6428366130238> verifies `scripts/telegraf.service` and `info.plist` (`com.influxdata.telegraf`), while vendor Windows service documentation at <https://docs.influxdata.com/telegraf/v1/commands/service/> verifies default service name `telegraf` and custom `--service-name` behavior. The macOS bundle executable is a small launcher that opens Terminal rather than a verified launchd daemon, so only the bundle identifier was catalogued for macOS and no launchd behavior is claimed. Direct process-name matching for bare `telegraf` was deliberately omitted under SEC-25. Evidence type: project-controlled packaging plus vendor documentation.
- Grafana Alloy and legacy Grafana Agent: Alloy upstream at <https://github.com/grafana/alloy/tree/cf7134e1f803181155fea9dd3a640f389f241538> verifies `packaging/deb/alloy.service` and `packaging/rpm/alloy.service`; upstream NSIS packaging verifies `alloy-windows-amd64.exe`, `alloy-service-windows-amd64.exe`, and service name `Alloy`. The bare executable name `alloy` was deliberately not catalogued because it is a common English word and non-unique. Homebrew formula evidence at <https://github.com/grafana/homebrew-grafana/tree/495bb061616508351a59ca046985a597dd308b7a> (`alloy.rb`, version 1.23.0 at retrieval) shows a service block, while Homebrew upstream at <https://github.com/Homebrew/brew/tree/72d39354bad5dab5fa47756bbfaa8fecda762cab> (`Library/Homebrew/service.rb`) generates canonical `sh.brew.alloy` and legacy `homebrew.mxcl.alloy` service/plist names. Legacy Grafana Agent upstream at <https://github.com/grafana-cold-storage/agent/tree/372611b64f2cace1b684c43f6cf0b265b07dbee1> verifies `packaging/grafana-agent/deb/grafana-agent.service`, `packaging/grafana-agent-flow/deb/grafana-agent-flow.service`, corresponding RPM units, and Windows NSIS scripts with `Grafana Agent`, `Grafana Agent Flow`, `grafana-agent-windows-amd64.exe`, `grafana-agent-flow-windows-amd64.exe`, and `grafana-agent-service-windows-amd64.exe`; the archived v0.43.4 macOS release ZIPs were inspected without execution: `grafana-agent-darwin-amd64.zip` (60,499,703 bytes, SHA-256 `10bfd4acebfb0250fe7a39713289706c7f969709e8995c705454ce630c1c0452`) contains exactly `grafana-agent-darwin-amd64`, and `grafana-agent-darwin-arm64.zip` (56,765,197 bytes, SHA-256 `a5d543b0650710672234f62033c48e8eba44913debe2e744215a448c1d6b514b`) contains exactly `grafana-agent-darwin-arm64`. Later v0.44.x tags publish source archives rather than those binary assets, so this is legacy-release evidence for already distributed Agent binaries, not a claim about current active development. Evidence type: project-controlled packaging and package-manager source.
- Datadog Agent: Datadog upstream at <https://github.com/DataDog/datadog-agent/tree/49197ab9d82fdc09552154f1652865e176575b77> verifies the macOS `com.datadoghq.agent.plist`, embedded Linux templates `datadog-agent.service`, `datadog-agent-process.service`, `datadog-agent-trace.service`, `datadog-agent-security.service`, `datadog-agent-sysprobe.service`, `datadog-agent-ddot.service`, `datadog-agent-data-plane.service`, and Windows service constants/manager entries `DatadogAgent`, `datadog-otel-agent`, `datadog-trace-agent`, `datadog-process-agent`, `datadog-security-agent`, and `datadog-system-probe` in `cmd/agent/windows/service` and `pkg/fleet/installer/packages/service/windows/impl.go`. Direct executable names such as `agent`, `process-agent`, `trace-agent`, and `system-probe` were deliberately not used under SEC-25. Evidence type: project-controlled packaging/source.
- Zabbix agents and Nagios NRPE: Zabbix documentation at <https://www.zabbix.com/documentation/current/en/manual/concepts/agent2> and <https://www.zabbix.com/documentation/8.2/en/manual/concepts/agent/windows_agent> documents `zabbix_agentd`, `zabbix_agent2`, Linux `systemctl` unit usage, Windows service installation, and the multiple-instance service-name suffix behavior. Zabbix upstream at <https://github.com/zabbix/zabbix/tree/bb5adc46383e147f6d13825873ff6d2874e67c5d> corroborates native executable naming. NRPE upstream at <https://github.com/NagiosEnterprises/nrpe/tree/cf47f059637fe4ad23dd4a5f2612e2787ce7c09d> verifies `src/nrpe.c`, `startup/default-service.in`, `check_nrpe`, and the macOS launchd packaging/example label. Evidence type: vendor documentation plus project-controlled source/packaging.
- Prometheus, node_exporter, and Netdata: Prometheus upstream at <https://github.com/prometheus/prometheus/tree/032e10b20723050d460ef9c273c4321e5af207b5> verifies native `cmd/prometheus`; no official Windows service identity was catalogued. node_exporter upstream at <https://github.com/prometheus/node_exporter/tree/84e12f95bc6028fc87526b4e23087ae0c9d91309> verifies `examples/systemd/node_exporter.service` and `examples/launchctl/io.prometheus.node_exporter.plist`. Netdata upstream at <https://github.com/netdata/netdata/tree/8b985e2c84f12646dcf866aa8bcdf5aab1a0cca4> verifies `system/systemd/netdata.service.in`, `system/launchd/netdata.plist.in`, and `packaging/windows/netdata.wxs.in` (`netdata.exe`/service `Netdata`). Evidence type: project-controlled source/packaging.
- Net-SNMP: Net-SNMP upstream at <https://github.com/net-snmp/net-snmp/tree/4ff0d118799515a53c4e504e99f7d81c05acd903> verifies `agent/snmpd.c`, `dist/snmpd.service`, snmptrapd distribution/service material, and Windows service registration code. The exact service display/product names are `Net-SNMP Agent` and `Net-SNMP Trap Handler`; the systemd names are `snmpd.service` and `snmptrapd.service`. Evidence type: project-controlled source/packaging.
- Microsoft Monitoring Agent and Azure Monitor Agent: Microsoft System Center Operations Manager documentation at <https://learn.microsoft.com/en-us/system-center/scom/key-concepts?view=sc-om-2025> and antivirus-exclusion documentation at <https://learn.microsoft.com/en-us/system-center/scom/plan-security-antivirus?view=sc-om-2025> verify the Microsoft Monitoring Agent/Health Service, `HealthService.exe`, and `MonitoringHost.exe`. Microsoft Azure troubleshooting documentation verifies `MMAExtensionHeartbeatService.exe` for the legacy extension. Azure Monitor Agent management/troubleshooting documentation at <https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-manage>, <https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-troubleshoot-windows-vm>, and <https://learn.microsoft.com/en-us/troubleshoot/azure/azure-monitor/azure-monitor-agent/ama-windows-installation-issues-prepare-troubleshooting> verifies Linux `mdsd`/`azuremonitoragent` and Windows `AMAExtHealthMonitor.exe`, `MonAgentHost.exe`, `MonAgentLauncher.exe`, `MonAgentManager.exe`, `MonAgentCore.exe`, plus service `azuremonitoragent`. Evidence type: vendor documentation. The Microsoft Monitoring Agent entry deliberately describes the shared SCOM/Log Analytics management service rather than claiming a cloud-only identity.
- CrowdSec: CrowdSec upstream at <https://github.com/crowdsecurity/crowdsec/tree/78d381b65791a6a7363628c21cb7d9f7b9e43c86> verifies `build/debian/crowdsec.service`, `build/windows/installer/product.wxs`, and Chocolatey packaging. Evidence type: project-controlled packaging/source.
- Tenable Nessus: Tenable Nessus 10.12 documentation at <https://docs.tenable.com/nessus/Content/StartOrStopNessus.htm>, <https://docs.tenable.com/nessus/Content/NessusService.htm>, and <https://docs.tenable.com/nessus/Content/NessusNonPrivilegedLinuxSystemd.htm> verifies Windows service display `Tenable Nessus`, Linux `nessusd`/systemd usage, macOS `com.tenablesecurity.nessusd`, and executable names `nessusd`, `nessus-service`, `nessuscli`, and `nasl`. Evidence type: vendor documentation.
- Greenbone/OpenVAS: Greenbone gvmd upstream at <https://github.com/greenbone/gvmd/tree/59497a0e04a69abf4a776a4c19d388879a5cf8b8> verifies `config/gvmd.service.in` and the gvmd man page. OpenVAS scanner upstream at <https://github.com/greenbone/openvas-scanner/tree/a3512414b841b1c262f354df12fcf45abfeb9a85> verifies native C `src/openvas.c` and Rust `rust/src/openvasd/main.rs`/`rust/Cargo.toml` binary `openvasd`. Evidence type: project-controlled source.

OS/version evidence summary: no product was runtime-tested on any operating system in this phase. Evidence came from upstream default branches pinned above, vendor-current documentation, or inspected vendor packages as retrieved on 2026-12-19. Explicit version evidence includes Sysmon v15.31/current Sysinternals ZIP, Wazuh macOS documentation naming Sonoma 14/Sequoia 15/Tahoe 26 and macOS 27 Apple Silicon support, Splunk Enterprise 10.4/10.6 systemd documentation, Elastic Auditbeat 9.5.x quick-start examples, Zabbix 8.2/current agent documentation, Tenable Nessus 10.12 documentation, Grafana Alloy Homebrew formula version 1.23.0, and Azure Monitor Agent extension-version documentation including the March 2025 Windows 1.34.0/Linux 1.34.5 entries. Most open-source repository evidence is source-structure evidence rather than a runtime OS-version matrix.

Skipped products, script implementations, platforms, and unverified identifiers:

- `fail2ban` was wholly skipped. Upstream `bin/fail2ban-server` is a Python script (`#!/usr/bin/env python3`) and the implementation is Python; cataloguing `fail2ban-server` or its service would misidentify the interpreter process and violate SEC-06.
- Fluentd was wholly skipped and no Fluentd rows remain. Upstream `bin/fluentd` is `#!/usr/bin/env ruby` and `fluentd.gemspec` requires Ruby, so service/process matching would identify a Ruby interpreter rather than a native product executable.
- `ospd-openvas` was wholly skipped as a catalog entry. Its upstream `pyproject.toml` is a Python project and the wrapper is not a native executable; the native Greenbone/OpenVAS components are represented separately by `gvmd`, `openvas`, and `openvasd`.
- Lynis was wholly skipped because upstream `lynis` is a POSIX shell script (`#!/bin/sh`). rkhunter was wholly skipped because its primary `rkhunter` executable is a shell/Perl orchestrator; although it uses compiled helper programs, there is no singular persistent native daemon/service identity suitable for product attribution. chkrootkit was likewise skipped because `chkrootkit` itself is a shell script; its small C helper programs are scan utilities rather than a persistent product daemon and do not provide a non-misleading product-level service identity.
- Security Onion was not given a separate entry. Its official architecture/introduction documentation at <https://docs.securityonion.net/en/2.4/introduction.html> describes it as a platform composed of Suricata, Zeek, Elastic Agent/osquery, Elasticsearch, and Docker containers; those native components are already represented, while the platform-specific orchestration does not provide one distinct native executable suitable for catalog attribution.
- Snort remains Linux-only in this batch because the upstream tree/install material did not verify a macOS or Windows service identity. AIDE, Falco, Tetragon, auditd, Greenbone gvmd, OpenVAS scanner, and openvasd likewise remain Linux-only here; absence of macOS/Windows identifiers means insufficient vendor packaging evidence in this pass, not proof that no port exists.
- Zeek, syslog-ng, Nagios NRPE, Prometheus, node_exporter, Greenbone/OpenVAS, and most Unix network daemons have no verified Windows service rows. Prometheus/node_exporter also have no vendor-defined Windows service identity; only exact executable names and the documented Linux/macOS service forms were used. ntopng and Suricata Windows services were added only after explicit vendor/source verification.
- Grafana Alloy has no bare `alloy` executable identifier. Telegraf has no direct `telegraf` process-name identifier. Datadog has no direct generic executable-name identifiers. These omissions are intentional SEC-25 collision avoidance, not missing evidence that the programs exist.
- No upstream `openvasd.service` unit was verified in the inspected source, so `openvasd` currently has only the exact native executable identifier. Distribution-created units were not guessed.
- Graylog Sidecar Linux service attribution depends on the generated `graylog-sidecar.service` unit from the upstream `-service install` path; no generated unit file was executed or inspected on a host.
- Velociraptor, Zabbix, and Telegraf service names are configurable in multi-instance/custom deployments. The catalogued Windows service names are the documented defaults only. Splunk's systemd unit name is configurable; only documented `Splunkd.service` and fallback `splunkd.service` forms are catalogued.
- Telegraf macOS evidence is a bundle identifier whose bundled executable is a launcher opening Terminal, not evidence of a launchd daemon. Datadog macOS launchd attribution is verified for the root service label; exact attribution of every subprocess to that label depends on launchd's process/job accounting and was not runtime-tested.

Collision and generic-name report:

- Final normalized core identifier collision count is zero in both the TSV source and rebuilt SQLite catalog. No `(id_type,value)` key has multiple owners.
- `alloy` was omitted as a bare executable because it is a common English word and collision-prone; architecture-specific Windows filenames, the Windows service, Linux systemd unit, and Homebrew launchd labels are used instead.
- Telegraf and Datadog direct process names were omitted as generic/agent-family names; verified service, systemd, launchd, or bundle identifiers are used instead. This is exactly the SEC-25 trade-off and means manually started non-service instances may remain unidentified.
- `nessusd` is shared across the broader Tenable Nessus product family and product modes; the catalog entry is therefore intentionally the product-level Nessus family entry rather than a claim that every `nessusd` process is one exact commercial edition. `mdsd` is a shared Microsoft monitoring daemon implementation, and `HealthService.exe`/`MonitoringHost.exe` are shared by SCOM and the legacy Log Analytics agent; the entry descriptions disclose that shared management-service scope.
- Exact but short/common project names retained after collision checks include `aide`, `zeek`, `snort`, `prometheus`, `nrpe`, `snmpd`, and `cscli`. They are vendor/project-defined native names with no normalized in-catalog collision, but they remain name-only matches and can theoretically collide with unrelated software outside the catalog.
- Wazuh and OSSEC are related by code lineage but use distinct product executable/service names in the catalogued identifiers. Net-SNMP agent and trap receiver are separate product-level entries because `snmpd` and `snmptrapd` have distinct persistent network roles and service names.

Coverage rows:

- 61 positive rows were added across Windows (25), macOS (15), and Linux (21), plus one negative row: `windows sysmon C:\Users\coverage-user\Sysmon64.exe <no protected-path match>`. The negative row is deliberate and must not be converted into a positive match.
- Implementation-local exact ownership inspection of the rebuilt SQLite artifact resolved all 61 positive source rows to the expected entry/platform and found zero errors; the negative row was counted as the explicit sentinel. Full production coverage lookup remains delegated to external verification because executing it compiles/uses the app test target.

Catalog artifact and size evidence:

- Final core source counts: 705 entries, 2,106 identifiers, 112 aliases, 1,060 coverage rows.
- Final complete catalog build report: 14,418 entries and 63,960 identifiers; licence check ok; builder exit status 0. The builder also reported 705 SRC-PROJECT core entries, 397 icon-mapped core entries, 112 bounded aliases, and two non-port entries without bundled descriptions.
- `catalog.sqlite`: 13,926,400 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T13:14:13.893456506Z`, embedded content SHA-256 `848f6a44d64d73974f6b4e615a1d1b593eec5faa06dd90d12be59162d181b13d`, file SHA-256 `30c6f5d2bc24bf9b49f1d41c43aca1c59f72ecb2167655802ad76240d46980ec`.
- `catalog-ccbysa.sqlite`: 65,536 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T13:14:14.333685463Z`, embedded content SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`, file SHA-256 `05d2580555d514022b86a819dc2da87ff7ceb8bbb007d01e06a1f59ea8fc14bc`. No CC-BY-SA source rows changed in this batch; its embedded content checksum therefore remained unchanged while its build timestamp/file hash changed.
- Growth from the HEAD/pre-CB01k artifact (13,836,288 bytes) is 90,112 bytes (88 KiB), below the 150 KiB batch budget. The final consistency gate additionally reports cumulative growth of 466,944 bytes since its pre-CB01a batch baseline and 475,136 bytes since its pre-program baseline. SQLite page packing means byte growth is not proportional to row count; exact TSV/SQLite multiset consistency is the authoritative content evidence.
- `catalog_version` is generated by the builder as a UTC date. It remains `2026-12-19` because CB01j and CB01k were built on the same UTC date; the exact new build timestamp and content checksum above distinguish this artifact.

Implementation-local validation actually run:

- Final catalog builder completed successfully after the final source edit: 14,418 entries, 63,960 identifiers, licence check ok.
- `.devin/check-catalog-final.sh` PASS: exact TSV/SQLite multisets, schema 2, embedded checksums match, zero normalized duplicate core identifiers, 705 core entries, 2,106 identifiers, 112 aliases, and 1,060 coverage rows.
- Batch coverage source/SQLite ownership inspection: 62 rows, 61 positive identifier rows, 1 negative sentinel row, 0 errors.
- TSV structural audit: every row has the required column count, no duplicate normalized `(id_type,value)` pairs, no added `exe_path` rows, and every Windows `exe_name` ends in `.exe`.
- No `snm-app`/`snm-app-ui` compile, cargo test, workspace check, clippy/static analysis, release build, GUI smoke, real systemd/launchd/Windows-service runtime validation, or platform runtime validation was run in this implementation phase, as required. Production coverage lookup, focused catalog/identify tests, workspace check, and static analysis are explicitly delegated to external verification.

Platform honesty caveats:

- The evidence establishes identifier names and packaging forms, not runtime operation. None of these products was installed or executed on Linux, macOS, or Windows by this agent.
- Linux systemd identifiers are source/packaging-verified. Template rows such as `zeek-worker@.service`, `ntopng@.service`, and `syslog-ng@.service` are catalogued because runtime instances read from `/proc/PID/cgroup` are normalized to template form by the production lookup; real instance generation was not runtime-tested.
- macOS launchd labels and bundle identifiers are packaging/documentation-verified only. The Telegraf launcher caveat above is explicit, and no claim is made that every bundle is a persistent background service.
- Windows service names are documentation/package-verified only. Configurable service instances (Velociraptor, Zabbix multi-instance agents, custom Telegraf services, and Splunk custom unit names) can fall outside the catalogued defaults.


#### Finalize verification report (2026-12-19)

- SEC-26 lookup confirmation: production Linux service identity reads the final `.service` path component from `/proc/PID/cgroup` and normalizes instantiated units such as `name@instance.service` to template form. That mechanism is independent of whether systemd placed the service in a system or user slice, so verified system/user unit forms are usable when they are the cgroup leaf; catalog lookup also checks service identity before falling back to process names. Real unit instantiation was not runtime-tested.
- The first external verification run correctly exposed the overlapping osquery bundle/launchd coverage-dispatch failure. After the test-only coverage harness was aligned with production evidence order, the historical 1.0.2 external verification log then at `.devin/verification/CB01k.log` passed at `2026-12-19T14:21:18+01:00`: `cargo fmt --check` PASS; catalog-builder rebuild/lint PASS with 14,418 entries/63,960 identifiers and licence check ok; `.devin/check-catalog-final.sh` PASS with exact project TSV/SQLite entry/identifier/alias multisets, matching embedded checksums, and zero normalized duplicate core identifiers; `cargo check --workspace` PASS in 2.54 s; production coverage lookup PASS 1/1; focused catalog tests PASS 28 passed/1 ignored; focused identify tests PASS 6/6; `.devin/check-static.sh` PASS (`cargo clippy --workspace --all-targets -- -D warnings`); `cargo test --workspace --no-fail-fast` PASS with aggregate 784 passed/0 failed/8 ignored/95 filtered across 24 test-target summaries; `cargo build --release` PASS in 5m33s. The Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Final cgroup memory peak was 4,081 MiB.
- Finalize did not rerun heavyweight workspace verification. Read-only inspection confirmed the final SQLite metadata/artifact hashes and byte sizes recorded above, all 45 new entries exactly once, 219 batch identifiers by type (104 executable names, 60 systemd units, 36 Windows services, 16 launchd labels, 3 bundle identifiers), no batch `exe_path` rows, no added icons, only pre-existing `security`/`logging`/`system-management` categories, and no quality/necessity verdict wording in inspected batch descriptions. `git diff --check` PASS.
- Help/status text did not need changes: these entries are additional offline catalog data consumed by the existing catalog display/lookup path only. No new user-facing feature, control, daemon behavior, enforcement behavior, or support claim was added.
- Platform caveats remain exactly as documented above: identifier evidence is source/package/vendor-documentation evidence, not runtime proof. Linux compile/test/static/build evidence is available, but no product was installed or executed on Linux, macOS, or Windows; no GUI smoke, real systemd/launchd/Windows-service inventory, or Windows/macOS runtime validation is claimed. Configurable service instances and manually started generic-name instances can remain unidentified by design.

## Feature/2.0.0 implementation-phase validation

This section records only the lightweight validation actually executed by the
feature/2.0.0 reconciliation implementation agent. It does not borrow the
historical 1.0.2 heavyweight results above and does not claim the new external
verification has already run.

- `bash -n .devin/check-cb01k-catalog.sh` passed.
- `bash -n .devin/verify-task.sh` passed after adding the CB01k external block.
- `./.devin/check-cb01k-catalog.sh` passed with the exact output `cb01k: PASS
  restored inputs, byte-identical merged rows, exact counts, coverage shape,
  generated artifact rows, source evidence, and decision-boundary
  documentation`.
- `./.devin/run-capped.sh ./.devin/check-catalog-final.sh` passed. Its inspected
  current state was schema 4; 751 core entries; 2,290 project identifiers; 112
  aliases; 1,131 coverage rows; 235 expected-domain rows; 49 location hints;
  300 entry profiles; 300 domain-purpose tags; 14,464 main entries; 64,144 main
  identifiers; 36 CC BY-SA entries/identifiers; main artifact size 14,143,488
  bytes; CB01k growth 90,112 bytes; embedded checksums matching; zero normalized
  duplicate project identifiers; and exact project TSV/SQLite multisets.
- `./.devin/run-capped.sh cargo fmt --check` passed. No Rust source changed, so
  this is a hygiene check rather than evidence about a code edit.
- `git diff --check` passed after `.gitattributes` marked the frozen TSV
  manifests as intentionally allowing significant end-of-line tabs.
- No catalog-builder execution, `snm-app`/`snm-app-ui` compilation, cargo test,
  workspace check, clippy/static analysis, release build, GUI smoke, product
  installation, or Windows/macOS runtime validation was run in this
  implementation phase. The external verification hook added by this row owns
  the catalog rebuild, cumulative gate, row gate, production coverage lookup,
  focused catalog/identify tests, and static-analysis gate after this agent
  exits.

## Feature/2.0.0 final external verification

Final external verification in `.devin/verification/CB01k.log` passed at
`2026-12-22T07:56:32+01:00`:

- `cargo fmt --check` PASS and `cargo check --workspace` PASS in 0.43 s.
- The full workspace test suite, release build, and Windows `snm-fw` cross-check
  were explicitly skipped by the verification harness because this row changed
  no Rust/Cargo source. Those results are not claimed for CB01k.
- `cargo run -p snm-app --bin catalog-builder` PASS: licence check ok, schema
  output before=3 after=4, 14,464 entries, 64,144 identifiers, 235 expected
  domains, 49 location hints, 300 entry profiles, 300 domain-purpose tags, 112
  bounded aliases, and two non-port entries without bundled descriptions.
- `.devin/check-catalog-final.sh` PASS: exact embedded content checksums,
  exact project TSV/SQLite entry/identifier/alias multisets, zero normalized
  duplicate core identifiers, schema 4, catalog version `2026-12-22`, 751 core
  entries, 2,290 identifiers, 112 aliases, 1,131 coverage rows, main artifact
  14,151,680 bytes, CB01k batch growth 90,112 bytes, and closeout growth since
  pre-CB01j 323,584 bytes.
- `.devin/check-cb01k-catalog.sh` PASS with its exact restored-input,
  byte-identical-row, count, coverage-shape, generated-artifact,
  source-evidence, and decision-boundary checks.
- Production coverage lookup test PASS 1/1. Focused catalog tests PASS 34/34
  with the pre-existing performance benchmark ignored; focused identify tests
  PASS 6/6.
- `.devin/check-static.sh` PASS (`cargo clippy --workspace --all-targets --
  -D warnings`, cached completion in 0.30 s). Final cgroup memory peak was
  154 MiB.

Finalize did not rerun compilation, workspace tests, release verification, or
any app-linked cargo command. It performed read-only inspection of the log,
implementation, documentation, and generated artifacts plus the canonical
semantic comparison recorded above. Help/status text did not need changes:
this row adds reconciliation evidence and audit automation only; no user-facing
feature, control, daemon behavior, enforcement behavior, or support claim was
added.

## Remaining gaps and platform honesty

- Source links and pinned upstream revisions are preserved historical evidence
  from 2026-12-19, not a fresh vendor-document re-download or current-vendor
  audit performed for this reconciliation.
- Structural gates prove exact preservation, counts, ownership shape, licensing
  fields, and documented regression boundaries; they cannot prove semantic
  accuracy of every vendor-document interpretation.
- fail2ban was wholly skipped as a Python/interpreter implementation; Fluentd,
  `ospd-openvas`, Lynis, rkhunter, and chkrootkit remained script/interpreter
  skips; Security Onion has no separate native orchestration identity. Those
  are explicit evidence boundaries, not silent omissions.
- Grafana Alloy has no bare `alloy` executable identifier, Telegraf has no
  direct `telegraf` process-name identifier, and Datadog has no direct generic
  executable-name identifiers. Manually started generic-name instances may
  remain unidentified by design.
- Configurable service instances (Velociraptor, Zabbix multi-instance agents,
  custom Telegraf service names, and Splunk custom unit names) can fall outside
  documented defaults. Absence of a platform identifier means insufficient
  evidence in the original pass, not proof that no port exists.
- No monitoring or logging product was runtime-tested on Windows, macOS, or
  Linux. No real systemd/launchd/Windows-service inventory validation, GUI
  smoke, or Windows/macOS runtime validation is claimed by this implementation
  row.
