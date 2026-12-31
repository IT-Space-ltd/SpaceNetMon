# CAT04 frozen batch evidence rows

The `batch*.expected.tsv` files are the exact 254 `core-location-hints.tsv`
row additions made for CAT04, split into six deterministic contiguous batches
of 43, 43, 42, 42, 42, and 42 rows for auditability.
`pre-cat04-location-hints.expected.tsv` is the exact 49-row pre-CAT04
baseline. These files are immutable reconciliation evidence, not a second
catalog input: the builder reads only `catalog-sources/`.

The batch files use the normal location-hint header so they can be compared
byte-for-byte as TSV row sets. Do not edit them when correcting future catalog
data; update the real catalog source instead and only change this manifest if
the CAT04 audit itself is deliberately corrected with documented evidence.
