# IEEE OUI/MAC registry data notice

`oui.pack` is a compact sorted binary lookup table generated only from the IEEE Registration Authority public MAC registry CSV listings:

- MA-L: <https://standards-oui.ieee.org/oui/oui.csv>
- MA-M: <https://standards-oui.ieee.org/oui28/mam.csv>
- MA-S: <https://standards-oui.ieee.org/oui36/oui36.csv>
- IAB: <https://standards-oui.ieee.org/iab/iab.csv>

No GPL-licensed vendor list, Wireshark `manuf` data, Linux `hwdata` data, or third-party OUI database is used.

## Redistribution terms review

Reviewed on 2026-12-16 before bundling. The IEEE Registration Authority site publicly offers these complete registry CSV downloads. The long-standing license record for the IEEE public listing, preserved in the Debian `ieee-data` copyright file at <https://metadata.ftp-master.debian.org/changelogs/main/i/ieee-data/stable_copyright>, states:

> Public Domain
> IEEE does not assert any copyright in the OUI Public Listing or attempt
> to restrict distribution of the listing in any way. The IEEE
> Registration Authority does, however, strongly encourage those who use
> the list to obtain it directly from IEEE (and to update it on a regular
> basis) to ensure the integrity of the information.

SpaceNetMon therefore treats the registry facts as redistributable public-domain data and records the exact input hashes in `oui-manifest.tsv`. This is a redistribution review record, not legal advice. If the upstream files are refreshed, the redistribution terms must be reviewed again before accepting new hashes.

## Snapshot and normalization

The exact upstream CSV bytes were retrieved on 2026-12-16. Their upstream `Last-Modified` headers were 2026-12-16 09:01:19 UTC (`oui.csv`), 09:01:04 UTC (`mam.csv`), 09:01:25 UTC (`oui36.csv`), and 09:00:58 UTC (`iab.csv`). Gzip-compressed copies of those exact bytes are kept in the top-level `oui-sources/` directory so `oui-builder --check` can reproduce the pack offline; gzip is only transport packaging and the manifest hashes are for the decompressed upstream CSV bytes.

The builder discards postal addresses, normalizes whitespace in organization names, and maps rows whose organization is `PRIVATE` to the display label `IEEE private registrant`. Two MA-L prefixes have duplicate assignment rows in the current upstream file (three excess rows total); they are not hidden: names for one prefix are merged into a `multiple IEEE registrants: ...` label rather than arbitrarily choosing one. The generated table contains 59,370 unique prefix entries in 635,782 compressed bytes. Organization names are factual vendor labels; they do not prove the current owner, model, or trustworthiness of a device.

## Rebuild/check

From the repository root:

```bash
cargo run -p snm-app --bin oui-builder -- --check
```

To refresh, download the four upstream CSV files (or their gzip-compressed exact byte copies) into `oui-sources/`, review the redistribution terms again, run the builder without `--check`, and inspect the changed manifest. Runtime lookup never downloads anything.
