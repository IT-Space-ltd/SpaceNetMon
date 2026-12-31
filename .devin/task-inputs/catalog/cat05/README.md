# CAT05 frozen batch evidence rows

The `batch*.expected.tsv` files are the exact `core-entry-profile.tsv` row
additions made for CAT05, grouped by nine deterministic contiguous target
batches of 47, 47, 47, 47, 47, 47, 47, 47, and 50 target entries in lowercase
entry-name order. Because CAT05 follows the series skip-not-stop evidence rule,
28, 33, 38, 42, 39, 36, 29, 30, and 36 of those target entries have populated
profile rows in batches 1 through 9 respectively; the other targets remain
unpopulated and are coded in `docs/cat05-unpopulated.tsv`.
`pre-cat05-entry-profile.expected.tsv` is the exact complete pre-CAT05 profile
source. CAT05 adds no base catalog entries or identifiers, so no new
`coverage-names.tsv` rows are required.
