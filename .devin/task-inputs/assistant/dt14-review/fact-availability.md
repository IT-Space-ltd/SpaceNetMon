# DT14 fact-availability report

Date: 2026-12-22  
Status: **read-only audit — no fact source, evaluator, daemon interface, or card text was implemented**

## Evidence boundary

The current Assistant collector is `collect_facts` in
`crates/snm-app/src/assistant/facts.rs`. It accepts only already-held references
for firewall status/rules, adblock status/recent queries, daemon status, TLS
status, Scorecard items, and network inventory. It performs no IPC, filesystem,
network, or daemon polling itself. `FactSource::DaemonAudit` is always unavailable
because the versioned IPC surface has no read-only audit command.

“Available” below means enough typed positive evidence exists in the current
application/collector model to evaluate the stated condition honestly. “Underlying
data exists” is weaker: the data may exist in the catalog/database but still need
the later DT15/DT16/DT17 rows to expose it as typed Assistant facts and implement
an evaluator. Owner guidance remains that missing facts should prefer minimal
local application storage; daemon schema/collection changes are not pre-approved.

## Required verification answers

### PB-P02 — connection to an IP address with no preceding DNS lookup

**Verdict: exact facts unavailable; the unbounded negative cannot be proven by
current evidence.**

Current related evidence:

- Scorecard items expose `remote_ip`, `host_key`, ports, first/last seen, and
  application identity. Direct-IP destinations are deliberately represented as
  privacy-preserving network-prefix host keys when no hostname is known.
- Adblock recent-query facts contain domain/result/count/timestamps and optional
  Linux client attribution, but **no answer IP addresses** and no per-connection
  correlation key.
- The daemon has an internal DNS-answer snapshot for firewall hostname-rule
  correlation, but it is not exported as an Assistant fact and does not encode
  which application used the answer before a particular connection.
- Optional capture has passive-DNS answer cache entries keyed by IP, but capture
  is optional, passive observation is incomplete, and those entries are not an
  approved/collected Assistant fact input.
- Forward-confirmed reverse-DNS naming in the ordinary collector is evidence
  gathered after seeing an IP; it is not proof that the application performed a
  forward DNS lookup before connecting.

Absence of a hostname or absence from the bounded query log is not proof of “no
preceding DNS lookup”. A lookup can be served by an OS/cache/browser resolver,
use a non-system resolver, evade passive capture, or fall outside retained rows.
Conversely, a direct numeric IP is positive evidence of the connection shape but
not of the negative DNS condition.

Minimum honest fact needed: a per-connection or per-first-connect typed resolution
state such as `resolved_by_system_resolver`, `resolved_by_observed_passive_dns`,
`numeric_literal_or_no_observed_lookup`, and `unknown_or_unobserved`, with coverage
state and time/answer correlation. Even then, honest wording could normally say
only that no preceding lookup was **observed in available evidence**, unless the
product can prove comprehensive resolver mediation. Comprehensive absence of any
application-private lookup is architecturally not something current monitoring can
prove.

### PB-P05 — many refused connections to the same port on different hosts

**Verdict: exact rolling-window facts unavailable.**

Current related evidence:

- Firewall blocked-history rows expose destination, destination port, protocol,
  direction, decision kind/subject/action, latest timestamp, and a `count` field.
- The daemon aggregates repeated rows by flow/decision shape. On a repeat it
  increments `count` and keeps only the latest timestamp. The history is bounded
  to 100 daemon-retained rows and the Assistant collector can retain at most 512.
- Before aggregation, prompt-worker blocked-event creation is itself throttled:
  the same flow-plus-reason key is logged at most once per minute and keys are
  retained in a bounded 4096-key LRU. The history count therefore is not an exact
  count of all refused connection attempts even within one minute.
- The aggregate `count` has no first-seen/window-start timestamp and can span an
  unknown period. It therefore cannot answer the DET-21 threshold semantics of
  20 refused connections **per minute**.
- Rows can represent different decision kinds/actions. A refusal evaluator must
  distinguish actual `reject` decisions from silent drop/block, prompt timeout,
  threat enforcement, policy decisions, and legacy rows with empty taxonomy.
- `docs/assistant-fact-report.md` already records the same structural limitation
  for PB-T04: existing blocked-history count is a throttle/retention aggregate
  keyed by decision evidence with only the latest timestamp.

Minimum honest fact needed: either immutable per-refusal event facts with exact
timestamps and grouping fields, or bounded rolling per-minute counters keyed by
application/process identity, port, protocol, and destination host. An app-local
store could count observed future deltas, but it would not be lossless while the
desktop app is absent; exact daemon-side counters or richer daemon event metadata
would need explicit owner approval.

### PB-S01 — same app caused five or more prompts in a day

**Verdict: exact facts unavailable.**

Current related evidence:

- The daemon has live pending `FirewallPrompt` objects with application identity,
  creation/expiry time, destination, port, protocol, and flow key. The desktop
  already receives/lists pending prompts for the prompt UI.
- That pending list is not currently part of `FactCollectorInput`, and in any
  event it contains only currently pending prompts. It is not a historical daily
  count.
- `prompt_overflow_count` counts queue overflow events, not prompts caused.
- Cached prompt decisions are bounded runtime flow decisions, not a durable
  per-app prompt-creation history.
- No existing fact records each prompt creation after it is answered, times out,
  or is replaced.

Minimum honest fact needed: prompt-created event/counter evidence with exact
timestamp plus stable app identity (preferably executable/script identity where
available). A daily counter reset/migration contract must define local day versus
UTC day. App-local observation of future prompt IDs could work only while the
desktop application is running and polling promptly; exact daemon-side event or
counter retention would be a daemon interface/collection change requiring owner
approval.

### PB-S03 — temporary allow expired and the app is still active

**Verdict: exact facts unavailable; also removed as an overlapping duplicate of
PB-R09 in `dedup-report.md`.**

Current related evidence:

- Current `FirewallRule` rows expose lifetime, action, program/script identity,
  hit count, lifetime hit baseline, creation time, and last-hit time **while the
  rule still exists**.
- The daemon maintenance loop removes expired temporary host rules. The audit
  action records only `firewall_rule_lifetime_expired` with a count such as
  “removed N expired rule(s)”; it does not expose rule id, action, application,
  destination, expiry time, or expiration reason.
- The daemon audit table is not readable through IPC, and the collector always
  marks `FactSource::DaemonAudit` unavailable.
- There is no one-shot host-rule lifecycle event equivalent to the bounded
  forwarded-device-rule event path.
- Scorecard `last_seen` can be circumstantial activity evidence, but it is an
  app+destination aggregate and is not linked to the expired rule or expiry time.

App-local snapshots going forward could notice that a temporary allow disappeared
and sometimes infer likely expiry, but disappearance alone cannot distinguish
expiry from user deletion/edit without lifecycle evidence. Exact implementation
needs rule identity/action/application/destination plus expiry time/reason and a
separate current-activity fact. Complete historical proof requires additive
read-only daemon audit/lifecycle export or richer daemon expiry events; neither is
pre-approved.

## Other candidate data-source audit

| Card | Current data status | Implementation implication |
|---|---|---|
| PB-C01 | **Partially available.** Schema-3/4/5 expected-domain rows exist (235 source rows). DT13 already copies normalized expected suffixes onto Scorecard items solely as Assistant metadata, together with the catalog entry name. Host matching can use exact/dot-boundary normalization. | Evaluator still belongs to DT15. It must not invert the DT13 suppression into enforcement/scoring; catalog facts remain explanatory. |
| PB-C03 | **Underlying data exists.** 49 location-hint source rows exist; Scorecard items expose executable path and catalog entry name. Location hints are not yet copied into typed Assistant facts. | DT15 must add read-only catalog lookup/plumbing and exact OS/path comparison rules. Symlinks, portable installs, user installs, and case-insensitive platforms must not be overclaimed. |
| PB-C04 | **Underlying data exists.** 8 profile rows are marked `dual_use=true` (`anydesk`, `mstsc`, `nmap`, `parsec`, `rustdesk`, `tcpdump`, `teamviewer-app`, `wireshark`); outbound connection evidence exists in Scorecard rows. The flag is not yet copied into Assistant facts. | DT15 must add catalog lookup/plumbing. Severity is fixed Low and hidden at Low sensitivity. |
| PB-C05 | **Mostly available.** Base catalog categories include 35 `remote-access` entries, and Scorecard facts already expose `catalog_category`; active Scorecard connection rows exist. | DT15 evaluator can use existing metadata if exact active/current semantics are defined. Severity is fixed Low and hidden at Low sensitivity. |
| PB-C06 | **Underlying data exists but sparse.** Base catalog categories include 77 `security` entries, but only one of those entries (`clamav`) currently has an expected-domain row. | The card can fire only for security entries with at least one expected suffix. Owner review should understand the sparse current coverage rather than expecting broad detection. |
| PB-P02 | **Unavailable** — see required answer above. | Do not implement from absence/inference. |
| PB-P05 | **Unavailable** — see required answer above. | Do not implement from aggregate count/unknown windows. |
| PB-B03 | **Underlying data exists.** 197 profile rows have `background_class=interactive`; DT12 baseline hourly rows retain exactly current-plus-335 hours with rx/tx/connection counts. Neither background class nor baseline rows are yet exposed by the Assistant collector. | DT16 must add typed baseline/catalog fact plumbing and enforce baseline maturity exactly. |
| PB-B04 | **Underlying data exists.** DT12 stores executable file size/modification time/observation time when readable and rescans only on event-driven boundaries. Current-versus-previous comparison facts are not yet exposed. | DT16 must define whether the finding means changed since the baseline's last stored sample, and must not continuously scan or hash files. |
| PB-U01 | **Underlying data exists.** 300 domain-purpose rows include 40 `update` tags, and the catalog has longest-suffix lookup. Tags are not yet Assistant facts. | DT16 must use exact/dot-boundary suffix matching and preserve the rule that tags are descriptive infrastructure metadata, not allow/block advice. Severity Low. |
| PB-U02 | **Underlying data exists.** Purpose rows include 16 `telemetry` and 3 `crash-report` tags. | Same DT16 plumbing/boundary. Severity Low. |
| PB-U03 | **Underlying data exists.** Purpose rows include 16 `time-sync`, 20 `ocsp-crl`, and 7 `captive-portal` tags. | Same DT16 plumbing/boundary. Severity Low. |
| PB-S01 | **Unavailable** — see required answer above. | Do not implement from pending prompts or overflow count. |

## Cross-cutting structural fact: new playbook groups

The current playbook renderer recognizes only PB-R, PB-T, PB-D, PB-N, and PB-L
when selecting user-visible consequence labels. PB-C, PB-P, PB-B, PB-U, and PB-S
currently have no group mapping, so a card using those prefixes cannot render
honestly until later implementation adds explicit groups and owner-approved
consequence labels. This is not a missing runtime fact, but it is a required
approval/implementation input that the batch templates call out.

## Bottom line

No current code change is justified by DT14 itself. DT15/DT16/DT17 may implement
the retained catalog/baseline/purpose cards only after owner-approved wording and
only after adding any missing typed fact plumbing honestly. PB-P02, PB-P05, and
PB-S01 must remain deferred unless the exact minimal evidence described above is
added with the appropriate owner approval; PB-S03 is additionally removed as an
overlap with PB-R09.
