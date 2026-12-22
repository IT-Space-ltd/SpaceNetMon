# CB01k frozen batch evidence rows

The three `*.expected.tsv` files are the exact row additions made by the
released 1.0.2 monitoring/logging batch commit `5de0ff3` (`feat(catalog): add
monitoring and logging tools`). They are immutable reconciliation evidence,
not a second catalog input: the builder reads only `catalog-sources/`.

Keeping the frozen rows separate lets `.devin/check-cb01k-catalog.sh` prove
that the HF102 merge into `feature/2.0.0` preserved the complete historical
batch byte-for-byte without duplicating or re-adding those products. Do not
edit these files when curating future catalog data; update the real catalog
sources instead and only update this manifest if the row-specific audit itself
is deliberately corrected with documented evidence.
