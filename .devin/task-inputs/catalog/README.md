# Catalog task-input archive

`01-CATALOG-REQUIREMENTS.md` and `02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md`
are immutable 1.0.2 hotfix input documents restored byte-for-byte for the
feature/2.0.0 CB01j-CB01l reconciliation rows. They are historical scope and
evidence contracts, not a statement that their unfinished-at-the-time CB02-CB06
or release-queue work still needs implementation.

Current schema-3/4 additive catalog behavior is controlled by the source tree,
`docs/catalog-contributing.md`, `docs/catalog-final-report.md`, and the DT08-
DT10 batch reports. Treat conflicts in favour of current branch documentation
and record any reconciliation explicitly instead of editing these immutable
inputs.

`cb01j/` contains frozen row evidence for the endpoint-security batch already
merged by HF102. `cb01k/` contains the corresponding frozen row evidence for
the monitoring/logging batch, and `cb01l/` contains the corresponding frozen
row evidence for the network/security-testing batch. Those files are audit
inputs only; the catalog builder reads `catalog-sources/`, not this directory.
