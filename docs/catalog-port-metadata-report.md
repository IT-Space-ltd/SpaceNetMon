# Port metadata table report (DT11)

This report records the curated `catalog-sources/port-metadata.tsv` input for
the additive catalog schema-5 `port_metadata` table. The table is explanatory
service metadata for later Assistant evidence display. It is not a trust list,
not malware detection, not a firewall input, not a Scorecard decision input,
and not an automatic allow or block recommendation.

## Flag definitions and boundaries

- `cleartext=true` means the curated baseline service/protocol on that port
  uses plaintext, starts plaintext before an optional upgrade, or has a
  documented ordinary plaintext listener mode. It does **not** prove that one
  observed connection is plaintext; TLS or another protection may be configured.
- `cleartext=false` means encrypted transport is intrinsic to the protocol or
  is the documented normal behavior for that dedicated port. It is not a
  guarantee that a particular deployment is correctly configured.
- `usually_internal=true` means the service is ordinarily a LAN, host,
  cluster, database, or administrative control-plane service. It is not a
  safety verdict; internal services can still be exposed or abused.
- `usually_internal=false` means the service is commonly public-facing or has
  no primarily internal deployment expectation. It does not mean exposure is
  expected or appropriate for every installation.
- Notes are bounded factual statements of at most 120 characters. They are not
  advice and do not use verdict or marketing wording.

## Exact curated counts

| Metric | Count |
|---|---:|
| port metadata rows | 120 |
| unique ports | 120 |
| duplicate ports | 0 |
| `cleartext=true` | 87 |
| `cleartext=false` | 33 |
| `usually_internal=true` | 71 |
| `usually_internal=false` | 49 |
| TCP rows | 78 |
| UDP rows | 24 |
| TCP+UDP rows | 18 |
| HTTPS official-doc sourced rows | 120 |
| real-install sourced rows | 0 |
| selected rows skipped for missing source | 0 |
| maximum note length | 108 characters |

## Purpose distribution

| Purpose | Rows |
|---|---:|
| `application-service` | 13 |
| `backup` | 1 |
| `database` | 14 |
| `directory-auth` | 9 |
| `dns` | 2 |
| `file-sharing` | 12 |
| `iot` | 2 |
| `mail` | 7 |
| `messaging` | 11 |
| `monitoring` | 3 |
| `network-infrastructure` | 17 |
| `network-management` | 5 |
| `printing` | 3 |
| `proxy` | 2 |
| `remote-access` | 4 |
| `voice-video` | 4 |
| `vpn` | 7 |
| `web` | 4 |

## Source coverage

Every selected row has `source_type=official-doc` and a non-empty HTTPS
`source_ref`. The row-level source mix is 61 RFC Editor protocol-specification
references, 8 IANA service-registry references, 9 Microsoft Learn references,
and 42 other vendor or project documentation references across 86 unique
reference URLs. The pinned offline IANA registry snapshot remains in
`catalog-sources/service-names-port-numbers.csv`; individual rows use the
canonical HTTPS registry URL when IANA is their source.

No selected port row was skipped for missing source documentation. The
following candidates were considered but not selected for the exact 120-row
scope:

| Candidate port | Disposition |
|---|---|
| 37 | Legacy time protocol; excluded from the modern common-service scope. |
| 70 | Gopher is obsolete for the modern common-service scope. |
| 79 | Finger is obsolete and deployment-specific in modern networks. |
| 113 | IDENT is obsolete and deployment-specific in modern networks. |
| 548 | Apple Filing Protocol is legacy/deprecated in the modern common-service scope. |
| 563 | SNEWS is legacy/rare in the modern common-service scope. |
| 6000 | X11 traffic varies by display number and is often local or SSH-forwarded, so one static row would overgeneralize it. |
| 9102 | Bacula file-daemon port omitted to keep one representative Bacula control-plane row in the 120-row scope. |
| 9103 | Bacula storage-daemon port omitted to keep one representative Bacula control-plane row in the 120-row scope. |
| 25565 | Minecraft encryption and listener behavior is mode/version specific, so the row was not stable factual metadata. |
| 27015 | Source-engine game-server behavior is game and deployment specific, so the row was not stable factual metadata. |

## Cleartext/encrypted counterpart consistency

The curated set intentionally contains plaintext and encrypted counterpart
pairs so later display code cannot collapse the flag into a single meaning:
20/989, 21/990, 53/853, 80/443, 110/995, 143/993, 389/636, 587/465,
1883/8883, 2375/2376, 3268/3269, 5060/5061, 5672/5671, 5985/5986, and
6667/6697. In each pair the first row has `cleartext=true` and the second has
`cleartext=false`.

Internal-exposure examples also deliberately cross both cleartext states:
67, 135, 445, 2049, 2375, 3389, 5432, 5986, 6443, and 9100 have
`usually_internal=true`; 20, 25, 53, 80, 123, 443, 6881, 9418, and 51820 have
`usually_internal=false`. These rows document deployment locality only and do
not create exposure verdicts.

## Exact target port set

`20 21 22 23 25 43 49 53 67 68 69 80 88 110 111 119 123 135 137 138 139 143 161 162 179 389 427 443 445 464 465 500 514 515 546 547 554 587 631 636 853 873 989 990 993 995 1080 1194 1433 1434 1521 1701 1723 1812 1813 1883 1900 2049 2375 2376 2379 2380 3128 3260 3268 3269 3306 3389 3478 3702 4222 4369 4500 4789 5060 5061 5222 5269 5353 5355 5432 5671 5672 5900 5984 5985 5986 6379 6443 6667 6697 6881 7687 7946 8080 8091 8200 8443 8500 8883 9042 9090 9092 9100 9101 9200 9300 9418 9440 10050 10051 11211 15672 22000 25672 26257 27017 33060 41641 51820`

## Schema and display contract

The builder additively raises generated catalogs from schema 4 to schema 5 by
creating `port_metadata` with exact controlled columns and enum checks. The
base entry/identifier/related shape and all schema-3/schema-4 additive tables
remain unchanged. Legacy schema-1/2/3/4 catalogs are not migrated; exact-shape
legacy files remain readable and expose an empty temporary compatibility view
for port metadata. Schema/version/table-shape mismatches are rejected. The new
rows are covered by the embedded deterministic content checksum.

`Catalog::port_metadata_for_port` is the read-only accessor. The stable
evidence display shape is illustrated by these exact examples:

```text
port 443 (TCP+UDP, web): encrypted transport; not usually internal; HTTPS uses TLS on TCP, while HTTP/3 uses encrypted QUIC transport on UDP.
port 443 (TCP, web): encrypted transport; not usually internal; HTTPS uses TLS on TCP, while HTTP/3 uses encrypted QUIC transport on UDP.
port 53 (UDP, DNS): cleartext baseline; not usually internal; DNS queries and responses use cleartext UDP or TCP transport on this port.
```

An observed TCP/UDP transport is shown only when the curated row supports it;
otherwise the row's complete transport label is retained. The strings are
display-only input for later Assistant evidence blocks. No Assistant card,
firewall rule, Scorecard factor, malware-port entry, or automatic decision is
wired to this table in DT11.

## Verification evidence

Implementation-phase validation was intentionally limited to lightweight source
and data checks plus `cargo fmt --check`; catalog-builder compilation, catalog
rebuilds, focused Rust tests, workspace tests, and release verification were
deferred to the external DT11 verification phase under the task-loop memory
model.

Final external verification passed at `2026-12-22T09:30:54+01:00` in
`.devin/verification/DT11.log`: `cargo fmt --check`; `cargo check --workspace`
in 5.53 s; `cargo test --workspace --no-fail-fast` with an aggregate 969
passed, 0 failed, 8 ignored, and 95 filtered across 25 test-result targets;
`cargo build --release` in 5m48s; and catalog-builder rebuild with licence
check ok. The rebuild reported schema `before=4 after=5`, 14,464 entries,
64,144 identifiers, 235 expected-domain facts, 49 location hints, 300 entry
profiles, 300 domain-purpose tags, 120 port metadata rows, and 112 bounded
process aliases. The Windows `snm-fw` cross-check was correctly skipped because
no firewall, core, or daemon source changed. Final cgroup memory peak was
exactly 4096 MiB.

The cumulative catalog gate passed with exact checksums and TSV/SQLite
multisets, schema 5, catalog version `2026-12-22`, zero normalized duplicate
core identifiers, main artifact size 14,172,160 bytes, and embedded main
content SHA-256
`b91af79e7c0bcc01dcbd3f326d8621a740f4629b5ac5c07fc8ac0206c107bbe5`. The DT11
read-only gate passed with 120 unique rows, cleartext distribution 87/33,
usually-internal distribution 71/49, protocol distribution 78 TCP/24 UDP/18
TCP+UDP, official-document source coverage 120/120, zero real-install rows,
zero selected unsourced skips, 15 plaintext/encrypted counterpart pairs, empty
CC BY-SA port rows, unchanged `MALWARE_PORTS`, and zero enforcement/scoring
references. Focused verification passed all 30 catalog-builder tests, 38
catalog tests plus one pre-existing ignored performance benchmark, 8 Assistant
evidence tests, and both 1-test Scorecard decision-boundary checks.

Finalize did not rerun compilation, workspace tests, release verification, or
the quality gates. Finalize lightweight validation after the documentation
corrections passed shell syntax checks, Python syntax compilation,
`git diff --check`, and the read-only DT11 plus cumulative catalog gates.
Read-only artifact inspection reported semantic SHA-256
`fc1175ae7757846056205023de7d483fc242ab09e13dc9860299607b75c3b4d7` for the
main catalog and `98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814`
for the CC BY-SA catalog; the latter is 118,784 bytes, schema 5, and has the
unchanged embedded content SHA-256
`2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`. These
semantic fingerprints are logical-row evidence; byte-for-byte builder
reproducibility is not claimed because SQLite row ids, insertion order, page
layout, build metadata, and embedded checksums are artifact details.
