# Assistant fact availability report

> Later scope note: this report covers only the original 44-card starting set. It is retained as the authoritative inventory for the original cards. DT19 later implemented PB-R07, PB-R08, PB-R09, and PB-D02 through app-local Store A status history; DT20 later implemented PB-T05 and PB-T06 through app-local Store B network-use history, leaving 18 original deferred cards. The separately owner-approved batch-2 matrix and merged candidate live in `.devin/task-inputs/assistant/batch2-review/`; the batch-2 cards are implemented from existing typed collectors and are not additional deferrals from this report. The later DT14 catalog/protocol/baseline/purpose/hygiene series is not part of this inventory; its dedup, owner-wording templates, and fact audit live in `.devin/task-inputs/assistant/dt14-review/` and do not approve or implement those cards.

## Scope and evidence rules

This report checks every variable and `fires_when` fact for the 44 starting playbook cards against data already exposed to `snm-app`. It follows the owner guidance that a deferred card is better than a guessed card. "Supported" here means the positive evidence needed by the card exists in the current data model and can be collected deterministically; it does not mean the finding rule has been implemented yet.

The collector implementation is in `crates/snm-app/src/assistant/facts.rs`. It is pure with respect to the app and daemon: callers pass references they already hold, collection performs no IPC, filesystem access, network access, or daemon polling, and untrusted display strings are control-stripped, whitespace-collapsed, and length-capped. Scoped fact keys are deterministic truncated SHA-256 tokens, while the exact machine identity is emitted as a separate fact.

`FirewallRule` has no separate display-name field. For rule cards, `rule_name` is therefore the existing stable rule ID/display identity shown by the firewall UI, not an invented friendly name.

## Required verification answers

### Does `AdblockQueryLogEntry` record the asking process?

**Yes, conditionally.** `snm_core::AdblockQueryLogEntry` has optional `client_pid`, `client_process_name`, and `client_exe` fields. The comments and resolver implementation say they are captured from loopback socket credentials and `/proc` on Linux. They can be absent on other platforms, for older peers, or when the process cannot be resolved. Therefore DNS findings may attribute an asking process only when those exact fields are present; they must never infer the process from the domain, socket, or time.

### Daemon AUDIT access

The daemon has an internal audit table, but the versioned IPC command/response surface has **no read-only audit command or audit row wire type**. No direct privileged-file access was added. The collector therefore always marks `FactSource::DaemonAudit` unavailable. Exposing existing audit rows would be an additive read-only daemon IPC/wire change; it should not require a schema change for rows already recorded, but it does require owner approval because it is a daemon interface change.

### Scorecard decision provenance

The requirements mention scorecard `decided_by`. The current `ScoredItem` has an integer `decision`/feedback value (`0` looks fine, `1` suspicious, `-1` absent), but no actor/provenance field named `decided_by`. The collector exposes only the existing typed integer and does not invent provenance.

### DT19 status-history verification

- `FirewallDaemonStatus` already carries the firewall `enabled` flag and rule list used by the existing firewall-status worker; DT19 records observations from that worker without adding IPC or polling. Daemon reachability is the existing `firewall_client::status()` success/error outcome.
- There is **no firewall timed-pause model** in the existing status/control path. `status.firewall.pause_end_ms` is therefore deliberately absent and PB-R07 does not implement the optional timed-pause suppression; it does not guess user intent.
- `FirewallRule` has `created_unix_ms` plus `RuleLifetime::Timed { seconds }`, not a separate `expires_at` field. DT19 computes expiry as created time plus the timed lifetime and records `rule_expiry` only when a previously observed timed rule disappears after that computed expiry time. Early deletion is not misreported as expiry. Because expired rules have already disappeared and `FirewallRule` has no separate display-name field, the only honest rule identity is the existing stable rule ID/display identity; the approved PB-R09 rendered variable is only `{count}`.
- There is no independent offline/no-network fact. As the owner-approved DT19 fallback requires, PB-D02 counts only trailing failures classified as `http_status`, `parse`, or `timeout`; `network` failures break that countable streak. The raw consecutive count remains in Store A detail rows, while the exposed evaluator fact is the offline-excluded countable streak.
- There is no separate app-closing fact or review pass after the process starts exiting. PB-R08 therefore cannot fire during shutdown because no Assistant review is evaluated there; its approved first-30-second service-start suppression is implemented from process uptime.
- Store A rows use exactly `id`, `ts_ms`, `source`, `subject`, `state`, `reason_code`, and `detail_int`; sources/states/reason codes are fixed enums. The table is retained for 90 days, capped at 2,000 rows oldest-first, counted in the assistant-local 10 MiB logical bound, and emptied by Clear learned data/Reset assistant data. It is not gated by Learn normal behaviour because it records only the app's own protection/update state.

### DT20 network-history verification

- Store B uses the same normalized application key as Scorecard/baseline learning. `first_seen_ms` is the first network use observed by this application in Store B, not a reconstructed pre-upgrade or pre-monitoring first-ever fact. The separate `assistant_network_history_since_ms` marker is the first time the store wrote anything, and PB-T05/PB-T06 suppress until the effective seven-day store-age minimum has elapsed.
- `exe_mtime_ms` is read once when an application row is first created through file metadata only; the implementation never reads executable contents for this fact and stores NULL when metadata is unavailable. Store B stops writing immediately when Learn normal behaviour is off, flushes at most once per 60 seconds in one transaction, and is emptied by Clear learned data/Reset assistant data.
- Store B tables/limits are `assistant_app_seen` (5,000 applications, 90 days), `assistant_app_port` (50 ports per application, 90 days), `assistant_country_seen` (300 rows), and `assistant_device_history` (500 devices, 180 days). Device rows are populated only from existing inventory refreshes, never a new scan.
- Catalog schema verification found no per-application expected-ports column and no typed updater/browser/mail/sync/always-on class suitable for PB-T05/PB-T06 suppression. PB-T05 therefore implements only the owner-specified catalog-identified executable-modification suppression. There is also no typed operating-system-application identity fact, so the original card's operating-system suppression is not inferred. PB-T06 uses user firewall allow rules and exposes `catalog_expected_ports_available=false` rather than guessing catalog/common-port evidence.
- PB-T06 does not use the incorrect total `count == 1` proxy. A persisted exact application/protocol/port first use inside the effective recency window qualifies even when repeated starts later increase `count`. For an already-known port, the collector-side ingestor compares the latest new connection start in each flush batch with the prior persisted exact-row `last_seen_ms` at the Store B transaction boundary; a gap meeting the smallest direct sensitivity-scaled inactivity threshold is retained with exact timestamps, and the evaluator applies the active sensitivity precisely. The marker expires after the widest recency window rather than being cleared by ordinary inside-window reuse. Because the owner-fixed Store B columns cannot persist this event or per-connection start identity, the marker is process-local and capped at 8,192 rows; after restart or a learning-off transition, pre-boundary reuse events are unavailable and suppress rather than being reconstructed. New post-boundary reuse events are detected normally. The recency window is the conservative implementable boundary for aggregate first-use rows: an old persisted row alone cannot prove that the active use is the same first-use episode rather than a later inside-window restart. Runtime ingestion is bounded at 8,192 active socket rows and bounded pending maps; rows beyond those bounds are dropped rather than allowing unbounded memory growth.

## Collector coverage implemented

Implemented collectors cover:

- firewall daemon status, ordered firewall rules, rule groups, inbound services, blocked-decision history rows, forwarding configuration/rules/traffic rows, forwarded-device observations, threat-hit rows, and DNS-bypass configuration/exceptions;
- adblock status, list metadata, bounded recent-query aggregation, personal allow/block entries, encrypted-DNS runtime counters, and upstream error counters;
- daemon version/uptime/capability status;
- TLS inspection configuration/runtime status, scope entries, effective never-intercept list, and bounded flow decisions;
- scorecard item identity, scores/bands, factor IDs, main factor, feedback decision, ports, destination, and timestamps;
- network inventory devices, addresses, vendor/hostname/mDNS/SSDP evidence, open ports, kind/user labels, first/last seen, and gateway/cluster state;
- DT19 Store A app-local protection status history: firewall on/off/unavailable transitions, daemon reachability transitions, computed temporary-rule expiry events, and remote adblock-list update outcomes/reason codes;
- DT20 Store B network-use history: application first/last network-use times, day counts, metadata-only executable modification time, per-application protocol/port first/last/count rows, country first/last rows, inventory-device first/current IP/port history, and the store-start marker.

Rows are bounded and truncated row counts are explicit facts. Time-ordered row families retain the newest rows first when a collector cap is tighter than the source cap. Display strings are control-stripped and length-capped; exact machine identifiers are retained only where needed for correlation/editor prefill and must not be reused as display text without sanitization/escaping. Empty platform/backend vectors are not converted into false claims of coverage.

## Supported cards

The following 26 cards have the positive variable and firing facts in existing data or the approved app-local DT19/DT20 stores. Some still have explicitly bounded coverage or missing user-suppression context noted after the table.

| Card | Existing facts supporting it |
|---|---|
| PB-R01 Unused rule | Rule ID/display, action/lifetime/group/note, creation time, hit count, lifetime hit baseline, last-hit time. |
| PB-R02 Duplicate rule | Action, direction, protocol, port ranges, program/script identity, destination, enabled state, group. |
| PB-R03 Shadowed rule | Full rule match scope plus deterministic firewall precedence order and temporary lifetime data. |
| PB-R04 Allow-any rule | Enabled/action/direction plus absence or presence of program, destination, port, protocol, interface, and user limits. |
| PB-R05 Inbound service open to all interfaces | Inbound rule direction/action/ports/protocol, interface, and remote endpoint/source scope. |
| PB-R06 Default policy is allow | Inbound `input_policy` and outbound firewall `mode` (`silent_allow`, `silent_deny`, `ask`). |
| PB-R07 Firewall is off | Store A firewall-enabled transition history, off-since timestamp, process uptime/startup grace. Timed-pause evidence does not exist and is honestly omitted. |
| PB-R08 Firewall service is not running | Store A daemon-reachability transition history, unreachable-since timestamp, process uptime for the approved first-30-second suppression. |
| PB-R09 Temporary rules expired | Store A computed temporary-rule expiry events with rule identity and expiry time inside the bounded recent window. |
| PB-R10 Priority conflict | Opposite actions, priority, precedence, and all static match-scope fields needed to compare overlap. |
| PB-R11 Rule without a note | Permanent lifetime, empty/nonempty note, creation time, built-in group/profile context. |
| PB-R12 Rule not in a group | Rule group assignment and rule count. |
| PB-R13 Very broad port range | Enabled/action plus exact port ranges. |
| PB-R15 Forwarded device without rules | Forwarding state, forwarded talker/observation address family/address, inventory addresses, and per-device forwarding rules. Positive rows are reliable evidence, but bounded talker inventory is not complete coverage. |
| PB-T03 Low scorecard result | Scorecard item display identity, attention score, band (`high_attention` is the poor/high-risk band), active factor IDs/count, main factor/reason, and user feedback decision. |
| PB-T05 New app connecting out | Store B first-observed network-use time, store-start age, active external Scorecard item identity/destination, metadata-only executable modification time, and catalog-identified state. Operating-system identity is unavailable and not inferred. |
| PB-T06 Unusual port | Store B application/port first-seen/history-age evidence plus runtime exact-row reuse-gap evidence when needed, active external Scorecard port evidence, and typed user firewall allow rules. Catalog expected-port/common-port typed evidence is unavailable and not inferred. |
| PB-D01 Block list is out of date | Enabled state, list name, and last update timestamp per list. |
| PB-D02 List update failed | Enabled state, list name, Store A per-list update outcome history, trailing offline-excluded consecutive failure count, last failure time, and fixed reason code. |
| PB-D06 Allow list is too broad | Exact personal allow-list lines. Broadness can be evaluated deterministically from the pattern text. |
| PB-D07 Custom list has problems | Custom-list category/name and exact unsupported-line count. |
| PB-N01 New device on the network | Inventory first-seen time, display name/hostname/mDNS name, IP addresses, MAC, and offline vendor label. |
| PB-N02 Device with many open services | Inventory open-port list/count and automatic/user device kind. Positive rows are exact; an empty list does not prove a scan was run. |
| PB-N03 Unmanaged forwarded device | Forwarded talker/observation evidence, inventory membership, and managed device-rule refs/MAC/IPs. As with PB-R15, positive evidence is exact but bounded. |
| PB-N04 Two devices share an address | Per-device IP lists, MAC/device identity, online state, and last-seen timestamps. |
| PB-N05 Device with unknown vendor | Vendor label, user label/name, MAC, and the inventory's explicit `Private address` label for locally administered/randomized MACs. |

### Caveats applying to supported cards

- Bounded status evidence can prove a positive condition without proving fleet-wide completeness. PB-R15/PB-N03 therefore require wording/coverage handling that does not claim every forwarded device was seen; kernel set saturation is exposed as a fact.
- Several `not_when` clauses refer to user intent or approval state that has no dedicated fact yet (for example "group marked keep", "user marked as separate", or approval under another address). The assistant dismissal/feedback storage can represent some user decisions, but the rules evaluator must not reinterpret existing fields as those facts. This caveat was not counted against the variable/`fires_when` check, but it must be handled conservatively before cards ship.
- PB-R01's "firewall was off for most of the period" suppression cannot be reconstructed historically from current status. A finding can use the exact hit/creation facts, but historical enablement coverage remains app-local future work if the owner wants that suppression.
- PB-T03's support claim uses the existing adverse scorecard semantics: the product has `Low`, `Review`, and `High attention` bands rather than a literal `poor` band, and higher attention scores are worse. Owner wording review must confirm this mapping and the score direction before the card ships; if the owner intended a literal low numeric quality score, that fact does not exist and the card must be deferred or rewritten.
- PB-R15/PB-N03 can fill `device_name` only when forwarded-path evidence correlates exactly with a network-inventory display name. Otherwise the only honest identity is the observed address itself; no finding may invent a friendly device name, and owner wording may need to allow an address fallback.
- PB-N01 uses inventory-local `first_seen` evidence. When the app first builds its inventory, every currently discovered device is new to the inventory; that does not prove the device is new to the network.
- PB-N02 can fire only when open-port evidence exists. The inventory does not distinguish "scanned, zero open" from "not scanned" in its device row, so absence of a finding is not scan coverage.
- PB-R07 cannot apply the card's deliberate timed-pause suppression because no timed-pause state exists. It still uses the DT19 startup-grace suppression and never infers intent.
- PB-R09 follows the DT19 owner trigger of expiry within the effective recent window. It does not prove the original card prose's post-expiry blocked/prompt consequence from a durable traffic event; Store A records only the expiry transition. Rendered card wording remains byte-locked and is not broadened by the evaluator.
- PB-D02's offline exclusion is reason-based because no independent offline fact exists. Repeated remote-refresh failures are stored with the consecutive-count detail changing as part of the list-update state; success/unchanged resets that count.
- PB-T05 proves first use within Store B only after the store-age gate; it cannot reconstruct applications whose first use predates monitoring/feature startup. Its original operating-system suppression remains unavailable and is not guessed.
- PB-T05/PB-T06 require positive outbound-initiation evidence in addition to active off-computer Scorecard state. The evidence is the existing continuous-lifetime TCP SYN_SENT observation; UDP, already-established, missed-SYN, accepted-inbound, and capacity-overflow rows suppress rather than guessing direction. PB-T06 uses that evidence only for a single-TCP-port aggregate because multi-port item-level evidence cannot be attributed to an exact port. PB-T06 proves first-recorded use from exactly recorded application/protocol/port rows in Store B and proves reuse only with a runtime gap observation. A process restart or learning-off transition discards that runtime observation because the owner-fixed schema has no reuse-event column; pre-boundary reuse evidence then suppresses rather than being reconstructed. Typed catalog expected-port/common-port facts do not exist in the current catalog schema.

## Deferred cards

The remaining 18 cards are deferred. "App-local" means the missing fact could be collected or retained in the unprivileged app/local database without a daemon schema change, subject to owner approval. "Daemon IPC" means data already exists inside the daemon but is not exposed over IPC. "Daemon collection" means new or changed daemon collection/schema/telemetry would be needed and is not pre-approved.

| Card | Exact missing fact(s) | Possible home |
|---|---|---|
| PB-R14 Rule for an app that is gone | Program-path existence and filesystem type/removable-or-network-drive availability. Firewall rules contain the path but not current filesystem evidence, and the fact collectors do not probe the filesystem. | App-local filesystem check/retained evidence; no daemon schema. |
| PB-R16 High-risk service open | Exact `service_name` for the opened high-risk port/rule. The firewall rule has ports but no service identity, and the approved fact-source list does not include the app's service catalog as an assistant fact source. | App-local static service-port metadata if the owner approves that source; no daemon schema. |
| PB-T01 Connection to a listed bad address | Exact `list_name` for the matching threat indicator; exact per-app/IP count over a defined window; cross-platform process attribution; allowlist/low-confidence-list context. Threat-hit rows carry only kind/value/count-delta/last time, and blocked rows do not map kind/value back to a source list. | List-source mapping may be app-local if approved; exact cross-platform attribution/counters require daemon collection or additive daemon IPC metadata. |
| PB-T02 Lookup of a listed bad domain | Exact per-domain count for the stated period. The bounded recent-query log can produce only a retained-log count/lower bound after eviction. Attribution is optional/Linux-only and cannot fill gaps. | Daemon-side per-domain counters or app-local lossless ingestion going forward; lossless ingestion is not guaranteed by polling a bounded log. |
| PB-T04 Repeated blocked attempts | Exact count for one app+destination within the rolling one-hour window and the window start/end. Existing blocked-history `count` is a throttle/retention aggregate keyed by decision evidence with only the latest timestamp; it can span an unknown period. | App-local event aggregation may work only if no event loss; exact evidence requires daemon-side window counters or richer event metadata. |
| PB-T07 Many destinations in a short time | Per-app connection/host timestamps needed to count distinct hosts inside a rolling 10-minute window. Scorecard rows are app+destination aggregates, not event series. | App-local connection-activity aggregation if approved; no daemon schema. |
| PB-T08 Known app talking to a new destination | Exact 30-day app/destination history length, catalog destination/CDN/update-host profile membership, and typed trusted/known state. S04 is a learned baseline factor whose observed day count is embedded in prose, not typed, and may cover fewer/more than 30 days. | App-local baseline/profile storage; no daemon schema. |
| PB-T09 Unencrypted connection | Positive plaintext-protocol evidence for the app+destination+port. Port number alone does not prove plaintext; scorecard S10 covers only selected admin/file protocols, and TLS `recent_http` concerns inspected TLS proxy flows rather than general plaintext network evidence. | App-local capture/flow metadata exposure if approved; otherwise new collection is required. Must not be inferred. |
| PB-T10 Inbound attempts from a listed address | Exact `list_name`; exact inbound attempt count in the review window; list confidence/allowlist context. Inbound threat rows often have no process identity by design, but that card does not need one. | Source mapping may be app-local if approved; exact counters/attribution metadata require daemon collection or additive daemon IPC. |
| PB-T11 Program listening on all interfaces | Typed listening IP/port/protocol per app and the user's known-server list. S11 embeds the endpoint in human-readable factor text and means "not exact-catalog verified", not "not user-known server". | App-local scorecard/context type exposure and user server-list storage; no daemon schema. |
| PB-T12 Score got worse | Prior score/band at the last review, prior-score timestamp, and current/previous band transition. Current scorecard data has only the latest result. | App-local assistant snapshot storage (explicitly allowed in principle); no daemon schema. |
| PB-D03 Heavy blocking of one domain | Exact per-domain blocked count in the last 24 hours. The bounded log can prove a lower bound but cannot truthfully fill `{count}` as a total after eviction. | Daemon-side counters or owner-approved card wording that states bounded/lower-bound evidence. |
| PB-D04 DNS bypass is active | Positive process-attributed evidence that a lookup bypassed the system/app resolver, the exact resolver used, and whether protection redirected it. A port-53/853 connection is only a hint, not proof of DNS semantics or bypass outcome. | Daemon/firewall/capture correlation would be new collection or additive telemetry; must not be inferred. |
| PB-D05 Encrypted DNS is off | Explicit fact that the system DNS is actually using the app resolver and that the resolver in use is plaintext. Configuration and resolver-running state do not prove system-DNS ownership; the daemon has internal verification logic but no exported boolean. | Additive daemon status export of existing verification state, or an app-local OS resolver reader if approved. No schema change expected. |
| PB-D08 Resolver not reachable | Per-resolver failure start time/duration, proof of no answers for five minutes, and independent evidence that other network traffic works/offline state. Current counters are cumulative and lack per-resolver windows. | App-local resolver health history plus possibly additive daemon resolver metrics. |
| PB-L01 Inspection is on without a trusted certificate | System trust-store installation/trust state of the local CA; inspection-enabled-since timestamp. `ca_present` only means the CA exists in daemon state, not that the OS trusts it. | Platform trust-store check (app or daemon depending on privilege/design) plus app-local transition history. |
| PB-L02 Sensitive site is being inspected | Sensitive-category mapping for each domain, proof that the domain is actually in inspected scope/state, and explicit user-confirmed intent. The built-in never-intercept list has no category labels, and effective configuration alone does not prove a recent flow was inspected. | App-local category metadata plus existing TLS scope/flow facts; complete positive evidence may need richer daemon flow state. |
| PB-L03 Certificate errors | Structured certificate-error kind per domain and exact count in a rolling hour. `TlsFlowDecision.detail` is prose, bounded, and also covers non-certificate failures; it is not a countable certificate-error fact. | Daemon TLS telemetry/schema or additive structured flow/error export; owner approval required. |

## Owner decisions raised by this inventory

1. DT19 approved and implemented the app-local protection status-history store. DT20 approved and implemented the app-local network-use history store. Remaining additive app-local longitudinal-store questions concern review snapshots, resolver health, rolling first-seen connection windows, and typed listening evidence. These are the lowest-impact additions and do not require daemon schema changes.
2. Whether a read-only audit IPC command should expose existing daemon audit rows. This would help transition/change-time questions but is a daemon interface change.
3. Whether exact bounded-window counters should live in the daemon for DNS query counts, blocked retries, and threat hits. Polling bounded logs cannot be made lossless retroactively.
4. Whether the service catalog, blacklist-source mapping, capture HTTP/plaintext evidence, and scorecard internal typed context may be added to the assistant's approved fact sources. They are existing app data but are not named in the approved fact-source list today.
5. Whether card text may say "at least N observed in the bounded recent log" where exact totals are unavailable. Without that wording change, those cards stay deferred.
