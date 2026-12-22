# DT14 batch 1 — catalog/protocol owner-wording template

Status: **blank owner-wording template — nothing approved or shipped**.

Target embedded playbook document schema version: 2. The YAML blocks below are
owner-input forms, not literal embeddable card objects; implementation-only
machine fields are derived later without changing approved prose bytes.

This batch contains the seven retained DT15 candidates after deduplication. PB-P03 is deliberately absent; see `dedup-report.md`.

## Shared consequence-label wording required for new families

The current renderer has no consequence labels for these new prefixes. Supply
or explicitly approve exact shared label text for each family represented in
this batch. These labels are user-visible owner wording. They are intentionally
blank here; the implementation agent did not invent or reuse a label silently.

### PB-C — Catalog

```yaml
if_allowed_label: ""
if_blocked_label: ""
if_ignored_label: ""
```
### PB-P — Protocol

```yaml
if_allowed_label: ""
if_blocked_label: ""
if_ignored_label: ""
```

## Cards in this batch

## PB-C01

Requirement reference, not approved wording: Known app connects to a domain outside its expected list (app has at least one).

Evidence constraint: Expected-domain data exists for matched catalog entries; exact/dot-boundary matching is required. Decide whether this card is suppressed when PB-C06 represents the same security-category row.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-C01"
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


## PB-C03

Requirement reference, not approved wording: Name matches a catalog entry that has location hints, but the file is in another folder.

Evidence constraint: Location-hint coverage is sparse and platform/path comparison rules must be exact; do not imply a portable/user install is wrong merely because it differs.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-C03"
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


## PB-C04

Requirement reference, not approved wording: Tool marked dual-use makes an outbound connection.

Evidence constraint: Only eight current catalog profile rows are marked dual-use; the flag is descriptive and not a verdict.

Severity/visibility constraint: Fixed informational severity Low; hidden when Sensitivity is Low.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-C04"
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


## PB-C05

Requirement reference, not approved wording: Remote-access-category app has an active connection.

Evidence constraint: Catalog category evidence is descriptive identity metadata, not proof of misuse. “Active connection” semantics must remain tied to current Scorecard rows.

Severity/visibility constraint: Fixed informational severity Low; hidden when Sensitivity is Low.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-C05"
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


## PB-C06

Requirement reference, not approved wording: Security-category app connects outside its expected list.

Evidence constraint: Current data is sparse: only one security-category entry presently has expected-domain rows. This is a narrower category-specific overlap with PB-C01.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-C06"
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


## PB-P02

Requirement reference, not approved wording: Connection to an IP address with no preceding DNS lookup.

Evidence constraint: Exact fact unavailable. The template may be filled only for later use after honest resolution-state evidence exists; wording must not claim unobserved evidence or prove a universal negative.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-P02"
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


## PB-P05

Requirement reference, not approved wording: Many refused connections to the same port on different hosts.

Evidence constraint: Exact rolling per-minute refused-connection facts unavailable. Existing blocked-history counts span unknown periods and must not be represented as per-minute evidence.

Severity/visibility constraint: Owner chooses Low/Medium/High.

Owner-filled exact card text. Leave no required field empty if this card is
submitted for approval. The implementation agent must not copy the requirement
reference into user-facing prose unless the owner deliberately writes that text
in a field below.

```yaml
id: "PB-P05"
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

