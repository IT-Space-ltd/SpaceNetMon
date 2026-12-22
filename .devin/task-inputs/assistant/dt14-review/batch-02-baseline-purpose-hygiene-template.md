# DT14 batch 2 — baseline/purpose/hygiene owner-wording template

Status: **blank owner-wording template — nothing approved or shipped**.

Target embedded playbook document schema version: 2. The YAML blocks below are
owner-input forms, not literal embeddable card objects; implementation-only
machine fields are derived later without changing approved prose bytes.

This batch contains the six retained DT16/DT17 candidates after deduplication. PB-S03 is deliberately absent; see `dedup-report.md`.

## Shared consequence-label wording required for new families

The current renderer has no consequence labels for these new prefixes. Supply
or explicitly approve exact shared label text for each family represented in
this batch. These labels are user-visible owner wording. They are intentionally
blank here; the implementation agent did not invent or reuse a label silently.

### PB-B — Baseline

```yaml
if_allowed_label: ""
if_blocked_label: ""
if_ignored_label: ""
```
### PB-U — Purpose

```yaml
if_allowed_label: ""
if_blocked_label: ""
if_ignored_label: ""
```
### PB-S — Hygiene

```yaml
if_allowed_label: ""
if_blocked_label: ""
if_ignored_label: ""
```

## Cards in this batch

## PB-B03

Requirement reference, not approved wording: Interactive-class app has traffic in an hour with none in 14 days.

Evidence constraint: Requires DT12 baseline maturity/retention and catalog background-class plumbing. It must not scan continuously or treat missing baseline data as inactivity proof.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-B03"
title: ""
severity_hint: ""  # Low, Medium, or High unless fixed above
fires_when: ""
not_when: ""
meaning: ""
why: ""
if_allowed: ""
if_blocked: ""
if_ignored: ""
steps:
  - ""
false_positive: ""  # optional schema-v2 field; use exactly one sentence or omit
adjust_instructions:
  - ""              # optional; owner text for each declared adjust action
placeholder_inventory:
  - ""              # every {snake_case} placeholder used above
```

Implementation-only metadata to be completed after owner wording, without
changing any approved bytes: machine `vars`, up to five `evidence` fact ids,
`confidence_rule`, up to three `related` ids, ordered `suggest` ids, registered
adjust target(s), prefill keys, and non-automatic action names. The final
machine-readable candidate still requires explicit owner verbatim review before
embedding.


## PB-B04

Requirement reference, not approved wording: Program file size or modified time changed since last seen.

Evidence constraint: Requires event-driven comparison with the DT12 stored file stamp. No continuous filesystem scanning or hashing is authorized.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-B04"
title: ""
severity_hint: ""  # Low, Medium, or High unless fixed above
fires_when: ""
not_when: ""
meaning: ""
why: ""
if_allowed: ""
if_blocked: ""
if_ignored: ""
steps:
  - ""
false_positive: ""  # optional schema-v2 field; use exactly one sentence or omit
adjust_instructions:
  - ""              # optional; owner text for each declared adjust action
placeholder_inventory:
  - ""              # every {snake_case} placeholder used above
```

Implementation-only metadata to be completed after owner wording, without
changing any approved bytes: machine `vars`, up to five `evidence` fact ids,
`confidence_rule`, up to three `related` ids, ordered `suggest` ids, registered
adjust target(s), prefill keys, and non-automatic action names. The final
machine-readable candidate still requires explicit owner verbatim review before
embedding.


## PB-U01

Requirement reference, not approved wording: Connection looks like an update service.

Evidence constraint: Domain-purpose tags are documented-infrastructure descriptions only, never block/allow recommendations.

Severity/visibility constraint: Fixed informational severity Low; hidden when Sensitivity is Low.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-U01"
title: ""
severity_hint: ""  # Low, Medium, or High unless fixed above
fires_when: ""
not_when: ""
meaning: ""
why: ""
if_allowed: ""
if_blocked: ""
if_ignored: ""
steps:
  - ""
false_positive: ""  # optional schema-v2 field; use exactly one sentence or omit
adjust_instructions:
  - ""              # optional; owner text for each declared adjust action
placeholder_inventory:
  - ""              # every {snake_case} placeholder used above
```

Implementation-only metadata to be completed after owner wording, without
changing any approved bytes: machine `vars`, up to five `evidence` fact ids,
`confidence_rule`, up to three `related` ids, ordered `suggest` ids, registered
adjust target(s), prefill keys, and non-automatic action names. The final
machine-readable candidate still requires explicit owner verbatim review before
embedding.


## PB-U02

Requirement reference, not approved wording: Connection looks like telemetry or crash reporting.

Evidence constraint: Domain-purpose tags are documented-infrastructure descriptions only, never block/allow recommendations.

Severity/visibility constraint: Fixed informational severity Low; hidden when Sensitivity is Low.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-U02"
title: ""
severity_hint: ""  # Low, Medium, or High unless fixed above
fires_when: ""
not_when: ""
meaning: ""
why: ""
if_allowed: ""
if_blocked: ""
if_ignored: ""
steps:
  - ""
false_positive: ""  # optional schema-v2 field; use exactly one sentence or omit
adjust_instructions:
  - ""              # optional; owner text for each declared adjust action
placeholder_inventory:
  - ""              # every {snake_case} placeholder used above
```

Implementation-only metadata to be completed after owner wording, without
changing any approved bytes: machine `vars`, up to five `evidence` fact ids,
`confidence_rule`, up to three `related` ids, ordered `suggest` ids, registered
adjust target(s), prefill keys, and non-automatic action names. The final
machine-readable candidate still requires explicit owner verbatim review before
embedding.


## PB-U03

Requirement reference, not approved wording: Connection to time, certificate-check or captive-portal service.

Evidence constraint: Domain-purpose tags are documented-infrastructure descriptions only, never block/allow recommendations.

Severity/visibility constraint: Fixed informational severity Low; hidden when Sensitivity is Low.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-U03"
title: ""
severity_hint: ""  # Low, Medium, or High unless fixed above
fires_when: ""
not_when: ""
meaning: ""
why: ""
if_allowed: ""
if_blocked: ""
if_ignored: ""
steps:
  - ""
false_positive: ""  # optional schema-v2 field; use exactly one sentence or omit
adjust_instructions:
  - ""              # optional; owner text for each declared adjust action
placeholder_inventory:
  - ""              # every {snake_case} placeholder used above
```

Implementation-only metadata to be completed after owner wording, without
changing any approved bytes: machine `vars`, up to five `evidence` fact ids,
`confidence_rule`, up to three `related` ids, ordered `suggest` ids, registered
adjust target(s), prefill keys, and non-automatic action names. The final
machine-readable candidate still requires explicit owner verbatim review before
embedding.


## PB-S01

Requirement reference, not approved wording: Same app caused 5 or more prompts in a day.

Evidence constraint: Exact per-app daily prompt-created facts unavailable. Pending prompts and overflow count must not be represented as daily prompt history.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-S01"
title: ""
severity_hint: ""  # Low, Medium, or High unless fixed above
fires_when: ""
not_when: ""
meaning: ""
why: ""
if_allowed: ""
if_blocked: ""
if_ignored: ""
steps:
  - ""
false_positive: ""  # optional schema-v2 field; use exactly one sentence or omit
adjust_instructions:
  - ""              # optional; owner text for each declared adjust action
placeholder_inventory:
  - ""              # every {snake_case} placeholder used above
```

Implementation-only metadata to be completed after owner wording, without
changing any approved bytes: machine `vars`, up to five `evidence` fact ids,
`confidence_rule`, up to three `related` ids, ordered `suggest` ids, registered
adjust target(s), prefill keys, and non-automatic action names. The final
machine-readable candidate still requires explicit owner verbatim review before
embedding.

