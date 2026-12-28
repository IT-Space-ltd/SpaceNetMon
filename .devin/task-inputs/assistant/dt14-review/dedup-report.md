# DT14 new-card deduplication report

Date: 2026-12-22  
Status: **review material only — no owner wording supplied, nothing approved, nothing shipped**

## Method

The 15 proposed new cards in section D of
`.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md` were
compared with the existing embedded owner-approved R and D inventory before any
wording template was prepared. The exact title/firing-condition inventory is in
`existing-rd-card-titles.tsv` and was generated read-only from
`crates/snm-app/src/assistant/playbooks/cards.json`:

- 50 existing rules/policy cards PB-R01 through PB-R50;
- 30 existing DNS/Adblock cards PB-D01 through PB-D30.

The audit used firing behavior, not merely title similarity. A narrower card is
treated as duplicate when it would make the Assistant report the same user-visible
condition under a second kind without a distinct evidence boundary or suppression
rule. Existing approved cards remain byte-locked; deduplication does not edit them.

## Removed before owner-wording templates

### PB-P03 — removed as a duplicate subset of existing PB-D04

Proposed behavior: an application uses its own encrypted DNS instead of the
system resolver.

Existing overlapping card: **PB-D04, “DNS bypass is active”** — an application
sends DNS lookups directly to a resolver instead of using the system or app
resolver.

Every positive PB-P03 case in which an application bypasses the system resolver
with its own encrypted resolver is also the DNS-bypass behavior already assigned
to PB-D04. PB-D04 is currently **deferred**, not implemented, because positive
process-attributed bypass evidence is missing; adding a narrower overlapping
PB-P03 kind would not solve that evidence problem and would create duplicate or
inconsistent findings if both are later implemented. PB-P03 therefore has no
owner-wording slot in the batch templates.

The owner may explicitly reverse this deduplication only by deciding that the
encrypted-DNS case is a distinct informational protocol observation and by
defining which card is suppressed when both conditions match. Otherwise future
fact-source work should be attached to the existing deferred PB-D04 card rather
than a new overlapping kind.

### PB-S03 — removed as an overlapping duplicate of existing PB-R09

Proposed behavior: a temporary allow expired and the application is still
active.

Existing overlapping card: **PB-R09, “Temporary rules expired”** — one or more
temporary rules expired since the last review and the traffic is now blocked or
prompting again.

The actionable overlap is direct: a temporary allow that expires while the
application continues networking is already the temporary-rule-expiry behavior
assigned to PB-R09. PB-S03 is narrower in one respect (temporary **allow** plus
active application) and broader in another (it does not explicitly require
post-expiry blocked/prompt traffic), so the two rows are not character-for-character
identical. They nevertheless would report the same central user-visible event for
the ordinary case unless one were suppressed. PB-R09 is also currently
**deferred** because durable per-rule expiry evidence is missing; creating a
second overlapping kind would not fill that gap. PB-S03 therefore has no
owner-wording slot in the batch templates.

The owner may explicitly reverse this deduplication only by defining a distinct
active-application hygiene boundary and the suppression relationship with PB-R09.
Otherwise future fact-source work should be used to make PB-R09 honest rather
than introducing PB-S03.

## Retained candidates

| Card | Retained firing requirement | Dedup notes |
|---|---|---|
| PB-C01 | Known app connects to a domain outside its expected list (app has at least one) | Related to PB-T08/T16/T17/T18 but not the same condition: those threat cards concern baseline novelty/network-owner/country evidence and are suppressed on expected destinations, while PB-C01 is a catalog-expectation mismatch that does not require the destination to be new. Retain. |
| PB-C03 | Catalog entry has location hints, but file is in another folder | No existing R/D card covers catalog install-location mismatch. PB-R14 concerns a missing program file, not a different existing folder. Retain. |
| PB-C04 | Dual-use tool makes an outbound connection | No existing R/D card covers dual-use catalog metadata. Retain; fixed informational severity is Low. |
| PB-C05 | Remote-access-category app has an active connection | PB-R16 concerns inbound high-risk service exposure, not an outbound/active remote-access application. Retain; fixed informational severity is Low. |
| PB-C06 | Security-category app connects outside its expected list | No existing R/D card covers this security-category catalog mismatch. Retain, but see the internal-overlap note below. |
| PB-P02 | Connection to an IP address with no preceding DNS lookup | No existing R/D card covers direct-IP/no-preceding-DNS evidence. Retain as a conditional candidate; exact facts are currently unavailable. |
| PB-P05 | Many refused connections to the same port on different hosts | No existing R/D card covers this cross-host refused-port concentration. PB-T04 concerns repeated attempts for one app+destination and is also deferred. Retain as a conditional candidate; exact rolling-window facts are currently unavailable. |
| PB-B03 | Interactive-class app has traffic in an hour with none in 14 days | No existing R/D card covers background-class/hourly-baseline inactivity. Retain. |
| PB-B04 | Program file size or modified time changed since last seen | PB-R14 concerns a missing program path, not changed file metadata. Retain. |
| PB-U01 | Connection looks like an update service | No existing R/D card covers domain-purpose update tagging. Retain; fixed informational severity is Low. |
| PB-U02 | Connection looks like telemetry or crash reporting | No existing R/D card covers telemetry/crash-report purpose tagging. Retain; fixed informational severity is Low. |
| PB-U03 | Connection to time, certificate-check or captive-portal service | No existing R/D card covers those purpose tags. Retain; fixed informational severity is Low. |
| PB-S01 | Same app caused 5 or more prompts in a day | PB-R33 concerns the breadth of one prompt rule, and prompt-overflow status concerns queue overflow, not per-app daily prompt fatigue. Retain as a conditional candidate; exact facts are currently unavailable. |

## Internal overlap the owner should understand

PB-C06 is a category-specific subset of PB-C01 for security-category applications.
If both evaluators are implemented literally, one security-application connection
outside an expected list can produce both findings. The final owner-approved
`not_when`/evaluator contract needs an explicit precedence decision: either PB-C01
suppresses rows already represented by PB-C06, or the owner intentionally accepts
both perspectives in one merged case. The templates therefore mark PB-C01's
`not_when` field as requiring an explicit owner decision rather than silently
choosing a suppression rule.

PB-C04 and PB-C05 can also overlap for remote-access tools marked dual-use. That
overlap is not automatically a duplicate because the evidence dimensions differ
(dual-use catalog flag versus remote-access category), but the owner may want the
wording to make the different purposes clear.

## Resulting batch shape

After deduplication, 13 candidate cards remain. No replacement cards or filler
requirements were invented merely to pad a batch. For review convenience the
templates keep the implementation-row families together:

- batch 1, catalog/protocol: 7 cards — PB-C01, PB-C03, PB-C04, PB-C05, PB-C06,
  PB-P02, PB-P05;
- batch 2, baseline/purpose/hygiene: 6 cards — PB-B03, PB-B04, PB-U01, PB-U02,
  PB-U03, PB-S01.

This packaging does **not** reinterpret the owner's “batches of 8” requirement.
Because deduplication leaves no eighth family-complete candidate, the owner must
explicitly accept these as short batches, choose a different split, or supply
additional complete requirements. The implementation agent did not invent any.
