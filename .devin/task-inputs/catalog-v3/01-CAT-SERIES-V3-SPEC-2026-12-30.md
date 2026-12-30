# CAT series v3 — owner spec, verbatim, received 2026-12-30

(Owner instruction, autonomous execution — no blocked-manual, no owner questions;
uncertainty resolution rule: apply closest rule in this spec, record in
docs/catalog-decisions.md with date/row/what-was-unclear/choice/why, continue.)

## Background: what is missing (measured on main 2.0.2, catalog schema 5)

1. The 725 process entries are not linked to the 1,577 domain entries. Only 3 `related` rows exist, all `hosted_by`. 28 process entries match a domain entry by exact name (firefox, nordvpn, bitwarden, notion, plex and others). About 104 more match by first word (for example `google-chrome`, `steam-client`, `discord-app`).
2. Only 58 of 725 process entries have expected domains. 254 of the missing ones are in network-facing categories: update 24, cloud-sync 14, remote-access 35, vpn 11, password-manager 4, backup 8, web-browser 13, email 14, communication 12, file-sharing 19, streaming-media 17, gaming 14, productivity 29, development 32, file-transfer 8.
3. Install-location hints exist for 49 entries. Profile facts exist for 300 entries. 126 entries in security, network-tools and remote-access have no dual-use decision.
4. Weak identifiers. 76 of 104 macOS entries have no bundle id. 108 of 178 Linux entries have no systemd unit or path. 37 of 87 Windows entries have no service name or path. 151 entries have only one identifier. Of 356 cross-platform entries, only 37 can be matched by a macOS process name.
5. The "program in an unexpected folder" check is hardcoded and thin. Windows has about 60 names, Linux has 4 (`systemd`, `systemd-resolved`, `sshd`, `dbus-daemon`) and macOS has none. The Linux check accepts only `/usr/`, `/lib/` and `/sbin/`, so it would flag the same programs on NixOS, Guix or snap installs.

Brand icons stay as they are.

## How to run this series

1. Never stop for the owner. No blocked-manual on any CAT row. No questions. When something is unclear, apply the rule in this message, record the decision in docs/catalog-decisions.md (date, row, what was unclear, what you chose and why), and continue.
2. Windows and macOS never block this work. The catalog is data plus a builder, all built and tested on Linux. Don't wait for real Windows or macOS machines and don't touch PF15, WM02 or MAC rows.
3. No evidence means skip, not stop. For any entry, identifier or fact that cannot be evidenced, leave it out and log it in the batch's skipped list with the reason. A batch below target is a valid result. Record the shortfall and continue.
4. Gate failures: fix the data (never weaken a lint or gate) and retry up to 3 times per batch. If it still fails, move the failing entries to the skipped list. If the whole batch cannot pass, revert it, record why, mark the row done-partial, and go on to the next row.
5. Web access: if a page can't be fetched, try one other official source. If that also fails, skip the fact.
6. One row per run, in queue order. Use .devin/taskfile.sh, run-capped.sh and all existing gates, including check-catalog-final.sh and the semantic-hash check.
7. No new tooling. Do not add Python or other helper tools. Use the existing catalog builder and the SQLite files for any queries.

## Data rules (every row)

1. Edit only sources in catalog-sources/. Never edit generated SQLite files by hand. Rebuild with the builder.
2. Project-authored factual text only, in the existing format: SRC-PROJECT, CC0, summary at most 60 characters, description at most 240 characters in one or two sentences, no verdict or marketing words. Don't copy vendor or wiki text. The builder lint stays unchanged.
3. Every new expected-domain, location, profile or domain-purpose fact needs a source_type and an HTTPS source_ref, as today.
4. Identifiers need evidence. An exe name, bundle id, systemd unit, launchd label or win_service is added only if an official document, a package file list or the app's own manifest names it. Don't trust any name in this message. Verify each.
5. Catalog data is advisory only. No change to Scorecard scoring or factors, no new or changed card, no new user-facing string, no network code in the app, and no edits to existing frozen files under .devin/task-inputs/catalog/. The only exception is CAT08, which is described there.
6. Batches of 40 to 50 entries, each with frozen expected TSVs under .devin/task-inputs/catalog/<row>/ (as cb01j does), a coverage row in coverage-names.tsv for every new entry, and a batch report in docs/catalog-final-report.md.
7. Budgets, checked after every batch and recorded: catalog.sqlite under 22 MB (14.2 MB today); load time and lookup p95 no worse than the CAT00 baseline plus 10%; idle CPU, wake-ups and RSS within the existing gates. If exceeded, remove the lowest-priority entries of that batch. Never raise a budget.

## Verify first (record answers in the PR notes, then proceed)

1. The builder lint limits for if_blocked, and the allowed source_type values.
2. How the 3 existing related rows are built.
3. The exact ids and logic of the catalog cards that use expected domains.
4. Whether unexpected_location feeds a Scorecard factor.
5. The format of coverage-names.tsv, and how import_catalog_file validates files.

If an answer differs from this spec, use the closest rule in this message, record the adaptation in docs/catalog-decisions.md and carry on.

## Acceptance for each batch or row

The builder lint, check-catalog-final.sh, the semantic-hash check and the batch's expected-TSV comparison pass. The skipped list is committed. Budget numbers are recorded. docs/catalog-final-report.md has a new row.

## Two behaviour changes (no owner answer needed)

- CAT02 changes when two approved cards fire, by removing alarms only. No card text or golden file changes.
- CAT08 changes code, not just data. It can change scores for processes found outside their expected folders if that flag is scored. Report the effect in docs/catalog-decisions.md.

(Per-row details CAT00..CAT11: see the queue row detail sections in
.devin/SpaceNetMon-Task.md — they carry the same text as the owner's message.)
