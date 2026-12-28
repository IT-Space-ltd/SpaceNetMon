# CB01l frozen reconciliation evidence

The TSV files in this directory are immutable reconciliation evidence for the
network and security-testing catalog batch. They preserve the exact rows added
by the released 1.0.2 implementation commit `af4c432` (`feat(catalog): add
network security testing tools`) so feature/2.0.0 can prove that HF102 carried
that batch forward byte-for-byte.

These files are audit inputs only. The catalog builder reads
`catalog-sources/`; it does not read this directory. Do not edit the frozen
rows to follow later style or normalization preferences. Reconcile differences
explicitly in `docs/catalog-cb01l-reconciliation.md` instead.
